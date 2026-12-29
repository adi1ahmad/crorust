use crate::model::dependency::DependencyScopeKind;
use crate::registry::client::ResolvedArtifact;
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;

pub const MAVEN_LOCKFILE_NAME: &str = "crorust-mvn.lock";
pub const MAVEN_LOCKFILE_VERSION: u32 = 1;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MavenLockfile {
    pub version: u32,
    pub root_fingerprint: String,
    #[serde(default, rename = "artifact")]
    pub artifacts: Vec<LockedMavenArtifact>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct LockedMavenArtifact {
    pub group: String,
    pub name: String,
    pub version: String,
    pub packaging: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classifier: Option<String>,
    pub scope: String,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topo_order: Option<u32>,
}

impl LockedMavenArtifact {
    pub fn parsed_scope(&self) -> DependencyScopeKind {
        DependencyScopeKind::parse_opt(Some(&self.scope))
    }
}

impl MavenLockfile {
    pub fn compute_root_fingerprint(
        dependencies: &[String],
        repositories: &[String],
        kotlin_version: &str,
    ) -> String {
        Self::compute_root_fingerprint_with_exclusions(
            dependencies,
            repositories,
            kotlin_version,
            &[],
        )
    }

    /// Same as [`Self::compute_root_fingerprint`] but also hashes the root-level exclusions
    /// (`group:artifact`), since changing them changes which artifacts the solve may pick and a
    /// stale lockfile would otherwise be reused.
    pub fn compute_root_fingerprint_with_exclusions(
        dependencies: &[String],
        repositories: &[String],
        kotlin_version: &str,
        exclusions: &[String],
    ) -> String {
        let mut sorted_exclusions = exclusions.to_vec();
        sorted_exclusions.sort();
        let mut sorted_deps = dependencies.to_vec();
        sorted_deps.sort();

        let mut hasher = Sha256::new();
        let feed = |h: &mut Sha256, tag: &[u8], val: &str| {
            h.update(tag);
            h.update((val.len() as u64).to_le_bytes());
            h.update(val.as_bytes());
        };
        feed(&mut hasher, b"kotlin:", kotlin_version);
        for d in &sorted_deps {
            feed(&mut hasher, b"dep:", d);
        }
        // Hash repositories in declared order so swapping mirror priority invalidates the lockfile.
        for r in repositories {
            feed(&mut hasher, b"repo:", r);
        }
        // Appended only when present so fingerprints of exclusion-free projects stay stable.
        for e in &sorted_exclusions {
            feed(&mut hasher, b"exclude:", e);
        }
        hex::encode(hasher.finalize())
    }

    pub fn from_resolved(root_fingerprint: String, resolved: &[ResolvedArtifact]) -> Self {
        let mut seen = std::collections::HashSet::new();
        let mut artifacts: Vec<LockedMavenArtifact> = Vec::with_capacity(resolved.len());
        for a in resolved {
            let dedup_key = (
                a.coordinate.group_id().to_string(),
                a.coordinate.artifact_id().to_string(),
                a.version.as_raw().to_string(),
                a.packaging.clone(),
                a.classifier.clone(),
            );
            if seen.insert(dedup_key) {
                let order = artifacts.len() as u32;
                artifacts.push(LockedMavenArtifact {
                    group: a.coordinate.group_id().to_string(),
                    name: a.coordinate.artifact_id().to_string(),
                    version: a.version.as_raw().to_string(),
                    packaging: a.packaging.clone(),
                    classifier: a.classifier.clone(),
                    scope: a.scope.as_str().to_string(),
                    sha256: a.sha256.clone().unwrap_or_default(),
                    url: a.source_url.clone(),
                    topo_order: Some(order),
                });
            }
        }
        Self {
            version: MAVEN_LOCKFILE_VERSION,
            root_fingerprint,
            artifacts,
        }
    }

    pub fn load(path: &Path) -> Result<Option<Self>> {
        if !path.exists() {
            return Ok(None);
        }
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("Failed reading Maven lockfile `{}`", path.display()))?;
        let parsed: Self = toml::from_str(&raw)
            .with_context(|| format!("Failed parsing Maven lockfile `{}`", path.display()))?;
        ensure!(
            parsed.version == MAVEN_LOCKFILE_VERSION,
            "Unsupported {} version {} (expected {})",
            MAVEN_LOCKFILE_NAME,
            parsed.version,
            MAVEN_LOCKFILE_VERSION
        );
        Ok(Some(parsed))
    }

    pub fn save(&mut self, path: &Path) -> Result<()> {
        let mut seen = std::collections::HashSet::new();
        self.artifacts.retain(|a| {
            seen.insert((
                a.group.clone(),
                a.name.clone(),
                a.version.clone(),
                a.packaging.clone(),
                a.classifier.clone(),
            ))
        });
        for (idx, a) in self.artifacts.iter_mut().enumerate() {
            a.topo_order = Some(idx as u32);
        }
        let header = "# Automatically generated by crorust. Do not edit manually.\n";
        let body = toml::to_string_pretty(self).context("Failed serializing Maven lockfile")?;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let tmp = crorust_common::unique_temp_path(parent, ".lock-tmp");
        let mut tmp_guard = crorust_common::TempPathGuard::new(tmp.clone());
        std::fs::write(&tmp, format!("{header}{body}"))
            .with_context(|| format!("Failed writing temp lockfile `{}`", tmp.display()))?;
        crorust_common::atomic_replace_file(&tmp, path)
            .with_context(|| format!("Failed finalizing lockfile `{}`", path.display()))?;
        tmp_guard.disarm();
        Ok(())
    }
}
