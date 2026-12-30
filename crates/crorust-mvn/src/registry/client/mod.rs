mod checksum;
mod pom_resolver;
mod provider;
mod transport;

pub use checksum::{parse_maven_checksum_file, verify_file_digest, ExpectedChecksum};
pub use transport::{Download, DownloadBatchItem, DownloadError};

use crate::lockfile::MavenLockfile;
use crate::model::coordinate::{MavenCoordinates, RemoteArtifactRef, SemverVersion};
use crate::model::dependency::{DependencyExclusion, DependencyRequirement, DependencyScopeKind};
use crate::model::pom::EffectivePom;
use crate::registry::cache::PersistentMavenCache;
use anyhow::{ensure, Context, Result};
use provider::{ExclusionAwareProvider, SolverPackage};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, RwLock};

#[non_exhaustive]
#[derive(Clone, PartialEq, Eq)]
pub enum RepositoryHttpCredentials {
    Basic {
        username: String,
        password: zeroize::Zeroizing<String>,
    },
    Bearer {
        token: zeroize::Zeroizing<String>,
    },
}

impl std::fmt::Debug for RepositoryHttpCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Basic { username, .. } => f
                .debug_struct("Basic")
                .field("username", username)
                .field("password", &"<redacted>")
                .finish(),
            Self::Bearer { .. } => f
                .debug_struct("Bearer")
                .field("token", &"<redacted>")
                .finish(),
        }
    }
}

#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteArtifactRepository {
    pub url: String,
    pub auth: Option<RepositoryHttpCredentials>,
}

impl RemoteArtifactRepository {
    pub fn new(raw_url: impl Into<String>) -> Self {
        let mut trimmed_url = raw_url.into();
        while trimmed_url.ends_with('/') {
            trimmed_url.pop();
        }
        Self {
            url: trimmed_url,
            auth: None,
        }
    }

    pub fn with_auth(raw_url: impl Into<String>, auth: RepositoryHttpCredentials) -> Self {
        let mut trimmed_url = raw_url.into();
        while trimmed_url.ends_with('/') {
            trimmed_url.pop();
        }
        Self {
            url: trimmed_url,
            auth: Some(auth),
        }
    }
}

pub const GOOGLE_MAVEN: &str = "https://maven.google.com";

pub const MAVEN_CENTRAL: &str = "https://repo1.maven.org/maven2";

pub const GRADLE_PLUGIN_PORTAL: &str = "https://plugins.gradle.org/m2";

/// Output of a detailed Maven dependency resolution including non-fatal warnings.
#[non_exhaustive]
#[derive(Clone, Debug)]
pub struct ResolutionOutput {
    pub artifacts: Vec<ResolvedArtifact>,
    pub warnings: Vec<crorust_common::BuildWarning>,
}

impl ResolutionOutput {
    /// Creates a new resolution output bundle from resolved artifacts and warnings.
    pub fn new(
        artifacts: Vec<ResolvedArtifact>,
        warnings: Vec<crorust_common::BuildWarning>,
    ) -> Self {
        Self {
            artifacts,
            warnings,
        }
    }
}

/// Structured metadata for a resolved Maven artifact on disk.
#[non_exhaustive]
#[derive(Clone, Debug)]
pub struct ResolvedArtifact {
    pub coordinate: MavenCoordinates,
    pub version: SemverVersion,
    pub packaging: String,
    pub classifier: Option<String>,
    pub scope: DependencyScopeKind,
    pub path: PathBuf,
    pub sha256: Option<String>,
    pub source_url: Option<String>,
}

pub struct RepositoryClient<D: Download> {
    pub(super) fetcher: D,
    pub(super) cache_directory: PathBuf,
    pub(super) offline: bool,
    pub metadata_ttl_secs: u64,
    pub refresh_dependencies: bool,
    pub(super) root_exclusions: Vec<DependencyExclusion>,
    pub(super) active_repositories: Vec<RemoteArtifactRepository>,
    registered_urls: Vec<String>,
    pub(super) pinned_keys: HashSet<(MavenCoordinates, SemverVersion)>,
    /// Structured root requirements (preserving scopes and exclusions for post-solve reachability).
    pub(super) pinned_requirements:
        HashMap<(MavenCoordinates, SemverVersion), Vec<DependencyRequirement>>,
    /// Maps group ID (e.g. "org.jetbrains.kotlin") to the index in active_repositories
    repo_affinity: RwLock<HashMap<String, usize>>,
    /// Maps exact artifact coordinate & version to the index in active_repositories where its POM was found
    artifact_repo: RwLock<HashMap<(MavenCoordinates, SemverVersion), usize>>,
    /// In-memory cache of resolved Effective POMs (after `<parent>`, `${...}`, and BOM expansion)
    pub(super) effective_pom_cache:
        RwLock<HashMap<(MavenCoordinates, SemverVersion), Arc<EffectivePom>>>,
    /// Persistent metadata cache backed by `<cache_dir>/cache.toml`
    pub(super) persistent_cache: RwLock<PersistentMavenCache>,
    /// Non-fatal warnings accumulated during resolution
    pub(super) warnings: RwLock<Vec<crorust_common::BuildWarning>>,
}

impl<D: Download> RepositoryClient<D> {
    pub fn new(cache_dir: PathBuf, fetcher: D) -> Result<Self> {
        std::fs::create_dir_all(&cache_dir).with_context(|| {
            format!(
                "Failed creating Maven cache directory: {}",
                cache_dir.display()
            )
        })?;
        let persistent =
            PersistentMavenCache::load_or_create(&cache_dir.join(PersistentMavenCache::FILE_NAME));
        Ok(Self {
            cache_directory: cache_dir,
            offline: false,
            metadata_ttl_secs: 86_400,
            refresh_dependencies: false,
            root_exclusions: Vec::new(),
            fetcher,
            active_repositories: Vec::new(),
            registered_urls: Vec::new(),
            pinned_keys: HashSet::new(),
            pinned_requirements: HashMap::new(),
            repo_affinity: RwLock::new(HashMap::new()),
            artifact_repo: RwLock::new(HashMap::new()),
            effective_pom_cache: RwLock::new(HashMap::new()),
            persistent_cache: RwLock::new(persistent),
            warnings: RwLock::new(Vec::new()),
        })
    }

    pub(super) fn push_warning(
        &self,
        code: &str,
        message: impl Into<String>,
        remediation: Option<&str>,
    ) {
        if let Ok(mut guard) = self.warnings.write() {
            guard.push(crorust_common::BuildWarning {
                code: code.to_string(),
                message: message.into(),
                remediation: remediation.map(str::to_string),
            });
        }
    }

    pub fn with_offline(mut self, offline: bool) -> Self {
        self.offline = offline;
        self
    }

    pub fn with_metadata_ttl_secs(mut self, ttl_secs: u64) -> Self {
        self.metadata_ttl_secs = ttl_secs;
        self
    }

    pub fn with_refresh_dependencies(mut self, refresh: bool) -> Self {
        self.refresh_dependencies = refresh;
        self
    }

    pub fn add_root_exclusion(&mut self, exclusion: DependencyExclusion) {
        if !self.root_exclusions.contains(&exclusion) {
            self.root_exclusions.push(exclusion);
        }
    }

    pub fn with_root_exclusions(mut self, exclusions: Vec<DependencyExclusion>) -> Self {
        for ex in exclusions {
            self.add_root_exclusion(ex);
        }
        self
    }

    pub fn root_exclusions(&self) -> &[DependencyExclusion] {
        &self.root_exclusions
    }

    pub fn is_offline(&self) -> bool {
        self.offline
    }

    /// Validates that a Maven-derived cache filename is a single normal path
    /// component with no path separators, traversal segments, drive prefixes,
    /// or NUL bytes before joining it onto `self.cache_directory`.
    pub(super) fn safe_cache_path(&self, file_name: &str) -> Result<PathBuf> {
        ensure!(
            !file_name.is_empty()
                && !file_name.contains(['/', '\\', '\0', ':'])
                && file_name != "."
                && file_name != "..",
            "Security Violation: unsafe Maven cache filename `{file_name}`"
        );
        let mut comps = Path::new(file_name).components();
        match (comps.next(), comps.next()) {
            (Some(std::path::Component::Normal(_)), None) => {
                Ok(self.cache_directory.join(file_name))
            }
            _ => anyhow::bail!("Security Violation: unsafe Maven cache filename `{file_name}`"),
        }
    }

    /// Determines the optimal repository search order for a given group ID.
    pub fn prioritized_repositories(&self, group: &str) -> Vec<(usize, &RemoteArtifactRepository)> {
        // 1. Check dynamic affinity cache
        if let Ok(guard) = self.repo_affinity.read() {
            if let Some(&preferred_idx) = guard.get(group) {
                if preferred_idx < self.active_repositories.len() {
                    let mut order = Vec::with_capacity(self.active_repositories.len());
                    order.push((preferred_idx, &self.active_repositories[preferred_idx]));
                    for (i, repo) in self.active_repositories.iter().enumerate() {
                        if i != preferred_idx {
                            order.push((i, repo));
                        }
                    }
                    return order;
                }
            }
        }

        // 2. Check static well-known prefixes
        let prefers_central = group.starts_with("org.jetbrains")
            || group.starts_with("org.apache")
            || group.starts_with("commons-")
            || group.starts_with("org.jspecify")
            || group.starts_with("com.google.guava");

        let prefers_google = group.starts_with("androidx.")
            || group.starts_with("com.android.")
            || group.starts_with("com.google.android.")
            || group.starts_with("android.arch.");

        let has_custom = self.active_repositories.iter().any(|r| {
            !r.url.contains("repo1.maven.org")
                && !r.url.contains("maven.google.com")
                && !r.url.contains("jcenter.bintray.com")
        });

        let mut order: Vec<(usize, &RemoteArtifactRepository)> =
            self.active_repositories.iter().enumerate().collect();

        if !has_custom {
            if prefers_central {
                order.sort_by_key(|(_, repo)| !repo.url.contains("repo1.maven.org"));
            } else if prefers_google {
                order.sort_by_key(|(_, repo)| !repo.url.contains("maven.google.com"));
            }
        }

        order
    }

    /// Records that an artifact group was successfully resolved from a specific repository.
    pub fn record_affinity(&self, group: &str, repo_idx: usize) {
        if let Ok(mut guard) = self.repo_affinity.write() {
            guard.insert(group.to_string(), repo_idx);
        }
    }

    /// Records the exact repository where an artifact's POM descriptor was discovered.
    pub fn record_artifact_repository(
        &self,
        package: &MavenCoordinates,
        version: &SemverVersion,
        repo_idx: usize,
    ) {
        if let Ok(mut guard) = self.artifact_repo.write() {
            guard.insert((package.clone(), version.clone()), repo_idx);
        }
    }

    /// Retrieves the recorded repository index for a specific package version, if known.
    pub fn get_artifact_repository(
        &self,
        package: &MavenCoordinates,
        version: &SemverVersion,
    ) -> Option<usize> {
        self.artifact_repo
            .read()
            .ok()
            .and_then(|guard| guard.get(&(package.clone(), version.clone())).copied())
    }

    pub fn add_repository(&mut self, endpoint: impl Into<String>) {
        let repo = RemoteArtifactRepository::new(endpoint);
        if !repo.url.is_empty() && !self.registered_urls.iter().any(|u| u == &repo.url) {
            self.registered_urls.push(repo.url.clone());
            self.active_repositories.push(repo);
        }
    }

    pub fn add_repository_with_auth(
        &mut self,
        endpoint: impl Into<String>,
        credentials: RepositoryHttpCredentials,
    ) {
        let repo = RemoteArtifactRepository::with_auth(endpoint, credentials);
        if repo.url.is_empty() {
            return;
        }
        if let Some(existing) = self
            .active_repositories
            .iter_mut()
            .find(|r| r.url == repo.url)
        {
            existing.auth = repo.auth;
        } else {
            self.registered_urls.push(repo.url.clone());
            self.active_repositories.push(repo);
        }
    }

    pub fn add_repositories<I, S>(&mut self, endpoints: I)
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        for ep in endpoints {
            self.add_repository(ep);
        }
    }

    pub fn add_default_repositories(&mut self) {
        self.add_repository(GOOGLE_MAVEN);
        self.add_repository(MAVEN_CENTRAL);
    }

    pub fn repositories(&self) -> &[String] {
        &self.registered_urls
    }

    pub fn add_package(
        &mut self,
        package: MavenCoordinates,
        version: SemverVersion,
        requirements: Vec<DependencyRequirement>,
    ) -> Result<()> {
        let mut stored_reqs = Vec::with_capacity(requirements.len());
        for req in requirements {
            let scope = req.effective_scope();
            if matches!(
                scope,
                DependencyScopeKind::Test | DependencyScopeKind::Import
            ) {
                continue;
            }
            let coord = req.package();
            if coord == package {
                continue;
            }
            let _ = req.range()?;
            stored_reqs.push(req);
        }
        self.pinned_keys.insert((package.clone(), version.clone()));
        self.pinned_requirements
            .insert((package, version), stored_reqs);
        Ok(())
    }

    pub fn resolve(
        &self,
        root_coordinate: MavenCoordinates,
        target_version: SemverVersion,
    ) -> Result<Vec<PathBuf>> {
        Ok(self
            .resolve_detailed(root_coordinate, target_version)?
            .into_iter()
            .map(|a| a.path)
            .collect())
    }

    pub fn resolve_detailed(
        &self,
        root_coordinate: MavenCoordinates,
        target_version: SemverVersion,
    ) -> Result<Vec<ResolvedArtifact>> {
        self.resolve_detailed_with_warnings(root_coordinate, target_version)
            .map(|out| out.artifacts)
    }

    pub fn resolve_detailed_with_warnings(
        &self,
        root_coordinate: MavenCoordinates,
        target_version: SemverVersion,
    ) -> Result<ResolutionOutput> {
        if let Ok(mut guard) = self.warnings.write() {
            guard.clear();
        }
        let provider = ExclusionAwareProvider { client: self };
        let raw_solution = pubgrub::resolve(
            &provider,
            SolverPackage::Canonical(root_coordinate.clone()),
            target_version.clone(),
        )
        .map_err(|err| {
            anyhow::anyhow!(
                "PubGrub resolution failed:\n{}",
                crate::solver::report::format_resolution_conflict(&err)
            )
        })?;

        let mut solution: HashMap<MavenCoordinates, SemverVersion> = HashMap::new();
        for (pkg, ver) in raw_solution {
            match pkg {
                SolverPackage::Canonical(coord) | SolverPackage::Excluded(coord, _) => {
                    solution.insert(coord, ver);
                }
                SolverPackage::VersionLock(_) => {}
            }
        }

        let reachable_scopes =
            self.compute_reachable_scopes(&root_coordinate, &target_version, &solution)?;

        // 1. Classify packages into already-cached vs needing download
        let mut download_items = Vec::new();
        let mut resolved_artifacts = Vec::with_capacity(reachable_scopes.len());
        let mut direct_dep_coords: HashMap<(String, String), Vec<(String, String)>> =
            HashMap::new();
        let mut pom_umbrella_deps: HashMap<(String, String), Vec<(String, String)>> =
            HashMap::new();

        for (coord, ver) in &solution {
            if self.pinned_keys.contains(&(coord.clone(), ver.clone())) {
                continue;
            }
            let Some((scope, classifiers)) = reachable_scopes.get(coord) else {
                // Pruned because every path from root excluded this coordinate.
                continue;
            };
            let scope = *scope;

            let base_ref = RemoteArtifactRef::new(coord, ver);
            let eff_pom = match self.resolve_effective_pom(base_ref, 0) {
                Ok(eff) => eff,
                Err(err) if is_not_found_error(&err) => Arc::new(crate::model::pom::EffectivePom {
                    packaging: "jar".to_string(),
                    ..Default::default()
                }),
                Err(err) => return Err(err),
            };
            let packaging =
                crate::model::pom::artifact_extension_for_packaging(eff_pom.packaging.as_str());
            let dep_edges: Vec<(String, String)> = eff_pom
                .dependencies
                .iter()
                .map(|d| (d.group.to_string(), d.name.to_string()))
                .collect();
            if packaging == "pom" {
                pom_umbrella_deps.insert(
                    (
                        coord.group_id().to_string(),
                        coord.artifact_id().to_string(),
                    ),
                    dep_edges,
                );
                continue;
            }
            direct_dep_coords.insert(
                (
                    coord.group_id().to_string(),
                    coord.artifact_id().to_string(),
                ),
                dep_edges,
            );

            let repo_choice = if let Some(repo_idx) = self.get_artifact_repository(coord, ver) {
                if repo_idx < self.active_repositories.len() {
                    Some((repo_idx, &self.active_repositories[repo_idx]))
                } else if !self.active_repositories.is_empty() {
                    let first = self.prioritized_repositories(coord.group_id())[0];
                    Some((first.0, first.1))
                } else {
                    None
                }
            } else if !self.active_repositories.is_empty() {
                let first = self.prioritized_repositories(coord.group_id())[0];
                Some((first.0, first.1))
            } else {
                None
            };

            for classifier in classifiers {
                let artifact_ref = base_ref.with_classifier(classifier.as_deref());
                let local_path = self.safe_cache_path(&artifact_ref.file_name(packaging))?;

                let (chosen_url, chosen_auth) = match repo_choice {
                    Some((repo_idx, repo)) => (
                        Some(self.resolve_artifact_url(artifact_ref, repo_idx, repo, packaging)),
                        repo.auth.clone(),
                    ),
                    None => (None, None),
                };

                let force_refresh = self.refresh_dependencies && base_ref.is_snapshot();
                if force_refresh || !local_path.exists() {
                    anyhow::ensure!(
                        !self.offline,
                        "Offline mode: missing Maven artifact {} (expected at {})",
                        artifact_ref,
                        local_path.display()
                    );
                    let target_url = chosen_url.clone().ok_or_else(|| {
                        anyhow::anyhow!(
                            "No Maven repositories available to download {}",
                            artifact_ref
                        )
                    })?;

                    let item = DownloadBatchItem::new(target_url, local_path.clone())
                        .with_auth(chosen_auth);
                    download_items.push(item);
                }

                resolved_artifacts.push(ResolvedArtifact {
                    coordinate: coord.clone(),
                    version: ver.clone(),
                    packaging: packaging.to_string(),
                    classifier: classifier.clone(),
                    scope,
                    path: local_path,
                    sha256: None,
                    source_url: chosen_url,
                });
            }
        }

        // 1b. Fetch sidecar checksums (.sha256 / .sha1) concurrently across all missing artifacts
        if !download_items.is_empty() && !self.offline {
            use rayon::prelude::*;
            let digests: Vec<Option<ExpectedChecksum>> = download_items
                .par_iter()
                .map(|item| self.fetch_sidecar_checksum(&item.url, item.auth.as_ref()))
                .collect();
            for (item, digest) in download_items.iter_mut().zip(digests) {
                item.expected_checksum = digest;
            }
        }

        // 2. Perform concurrent bounded batch download for missing artifacts
        // Tracks destinations downloaded and verified against the winning repository during
        // fallback so step 2b does not re-check them against a stale pre-fallback checksum.
        let mut fallback_verified_dests: HashSet<PathBuf> = HashSet::new();
        let mut verified_sha256: HashMap<PathBuf, String> = HashMap::new();
        if !download_items.is_empty() {
            tracing::info!(
                "Downloading {} missing Maven artifacts in parallel...",
                download_items.len()
            );
            match self.download_batch_locked(&download_items) {
                Ok(batch_digests) => {
                    verified_sha256.extend(batch_digests);
                }
                Err(batch_err) => {
                    if is_checksum_auth_or_offline_error(&batch_err) {
                        for item in &download_items {
                            if let Some(ref expected) = item.expected_checksum {
                                if item.dest.is_file()
                                    && verify_file_digest(&item.dest, expected).is_err()
                                {
                                    warn_remove_file(&item.dest);
                                }
                            }
                        }
                        return Err(batch_err);
                    }
                    tracing::warn!(
                        "Batch download encountered an issue, falling back to individual artifact resolution: {batch_err}"
                    );
                    for (coord, ver) in &solution {
                        if self.pinned_keys.contains(&(coord.clone(), ver.clone())) {
                            continue;
                        }
                        let Some((_, classifiers)) = reachable_scopes.get(coord) else {
                            continue;
                        };
                        let base_ref = RemoteArtifactRef::new(coord, ver);
                        let eff_pom = match self.resolve_effective_pom(base_ref, 0) {
                            Ok(eff) => eff,
                            Err(err) if is_not_found_error(&err) => {
                                Arc::new(crate::model::pom::EffectivePom {
                                    packaging: "jar".to_string(),
                                    ..Default::default()
                                })
                            }
                            Err(err) => return Err(err),
                        };
                        let packaging = crate::model::pom::artifact_extension_for_packaging(
                            eff_pom.packaging.as_str(),
                        );
                        if packaging != "pom" {
                            for classifier in classifiers {
                                let artifact_ref = base_ref.with_classifier(classifier.as_deref());
                                let local_path =
                                    self.safe_cache_path(&artifact_ref.file_name(packaging))?;
                                self.artifact(artifact_ref, packaging)?;
                                // `self.artifact` already fetched and verified the winning repo's
                                // sidecar checksum before committing `local_path` (including refreshed `-SNAPSHOT`s).
                                fallback_verified_dests.insert(local_path);
                                if let Some(winning_idx) = self.get_artifact_repository(coord, ver)
                                {
                                    if let Some(repo) = self.active_repositories.get(winning_idx) {
                                        let winning_url = self.resolve_artifact_url(
                                            artifact_ref,
                                            winning_idx,
                                            repo,
                                            packaging,
                                        );
                                        if let Some(entry) =
                                            resolved_artifacts.iter_mut().find(|a| {
                                                &a.coordinate == coord
                                                    && &a.version == ver
                                                    && &a.classifier == classifier
                                            })
                                        {
                                            entry.source_url = Some(winning_url);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // 2b. Verify expected sidecar checksums only for items whose digest was not already
        // computed and verified inside `download_batch_locked`.
        let mut first_checksum_err: Option<anyhow::Error> = None;
        for item in &download_items {
            if fallback_verified_dests.contains(&item.dest)
                || verified_sha256.contains_key(&item.dest)
            {
                continue;
            }
            if let Some(ref expected) = item.expected_checksum {
                match checksum::hash_and_verify_file_single_pass(&item.dest, Some(expected)) {
                    Ok(digest) => {
                        verified_sha256.insert(item.dest.clone(), digest);
                    }
                    Err(err) => {
                        warn_remove_file(&item.dest);
                        if first_checksum_err.is_none() {
                            first_checksum_err = Some(err.context(format!(
                                "Checksum verification failed for downloaded Maven artifact `{}`",
                                item.dest.display()
                            )));
                        }
                    }
                }
            }
        }
        if let Some(err) = first_checksum_err {
            return Err(err);
        }

        for art in &mut resolved_artifacts {
            if let Some(hex) = verified_sha256.get(&art.path) {
                art.sha256 = Some(hex.clone());
            } else if art.path.is_file() {
                let (digest, _) =
                    crorust_common::hash_file_streaming(&art.path).with_context(|| {
                        format!(
                            "Failed computing SHA-256 digest for `{}`",
                            art.path.display()
                        )
                    })?;
                art.sha256 = Some(digest);
            }
        }

        // Persist updated metadata cache
        if let Ok(guard) = self.persistent_cache.read() {
            let cache_path = self.cache_directory.join(PersistentMavenCache::FILE_NAME);
            if let Err(err) = guard.save_merged(&cache_path) {
                tracing::warn!(
                    "Failed persisting Maven metadata cache to `{}`: {err:#}",
                    cache_path.display()
                );
            }
        }

        let mut coord_to_indices: HashMap<(&str, &str), Vec<usize>> = HashMap::new();
        for (idx, art) in resolved_artifacts.iter().enumerate() {
            coord_to_indices
                .entry((art.coordinate.group_id(), art.coordinate.artifact_id()))
                .or_default()
                .push(idx);
        }
        let mut deps_of: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for (idx, art) in resolved_artifacts.iter().enumerate() {
            let key = (
                art.coordinate.group_id().to_string(),
                art.coordinate.artifact_id().to_string(),
            );
            if let Some(children) = direct_dep_coords.get(&key) {
                let mut child_indices = Vec::new();
                let mut queue: VecDeque<(String, String)> = children.iter().cloned().collect();
                let mut visited: HashSet<(String, String)> = HashSet::new();
                while let Some(child_key) = queue.pop_front() {
                    if !visited.insert(child_key.clone()) {
                        continue;
                    }
                    if let Some(indices) =
                        coord_to_indices.get(&(child_key.0.as_str(), child_key.1.as_str()))
                    {
                        child_indices.extend_from_slice(indices);
                    } else if let Some(umbrella_children) = pom_umbrella_deps.get(&child_key) {
                        queue.extend(umbrella_children.iter().cloned());
                    }
                }
                if !child_indices.is_empty() {
                    deps_of.insert(idx, child_indices);
                }
            }
        }
        let resolved_artifacts = topological_sort_artifacts(&resolved_artifacts, &deps_of);

        tracing::info!(
            "Resolved {} dependencies successfully",
            resolved_artifacts.len()
        );
        let warnings = self
            .warnings
            .write()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default();
        Ok(ResolutionOutput {
            artifacts: resolved_artifacts,
            warnings,
        })
    }

    /// Materializes a previously resolved `MavenLockfile` directly from cache (or downloads
    /// missing artifacts using pinned SHA-256 verification) without querying `maven-metadata.xml`
    /// or re-running PubGrub.
    pub fn materialize_locked(&self, lockfile: &MavenLockfile) -> Result<Vec<ResolvedArtifact>> {
        let mut sorted_locked: Vec<&crate::lockfile::LockedMavenArtifact> =
            lockfile.artifacts.iter().collect();
        sorted_locked.sort_by_key(|a| a.topo_order.unwrap_or(u32::MAX));

        let mut download_items = Vec::new();
        let mut resolved = Vec::with_capacity(sorted_locked.len());

        for locked in &sorted_locked {
            let coord = MavenCoordinates::new(&locked.group, &locked.name);
            let ver = SemverVersion::from_str(&locked.version)?;
            let artifact_ref =
                RemoteArtifactRef::new(&coord, &ver).with_classifier(locked.classifier.as_deref());
            let local_path = self.safe_cache_path(&artifact_ref.file_name(&locked.packaging))?;
            ensure!(
                !locked.sha256.is_empty(),
                "Lockfile entry {}:{}:{} has an empty sha256; refusing to trust or download an unverified artifact (re-resolve to regenerate the lockfile)",
                locked.group,
                locked.name,
                locked.version
            );

            if local_path.is_file() {
                let expected = ExpectedChecksum::Sha256(locked.sha256.clone());
                if let Err(err) = verify_file_digest(&local_path, &expected) {
                    warn_remove_file(&local_path);
                    if locked.packaging == "aar" {
                        if let Ok(jar_path) = self.safe_cache_path(&artifact_ref.file_name("jar")) {
                            warn_remove_file(&jar_path);
                        }
                    }
                    return Err(err).with_context(|| {
                        format!(
                            "Cached Maven artifact `{}` failed lockfile SHA-256 verification",
                            local_path.display()
                        )
                    });
                }
            } else {
                ensure!(
                    !self.offline,
                    "Offline mode enabled: locked Maven artifact {}:{}:{} ({}) is missing from `{}`",
                    locked.group,
                    locked.name,
                    locked.version,
                    locked.packaging,
                    local_path.display()
                );

                let (url, auth) = if let Some(ref u) = locked.url {
                    let group_dir = locked.group.replace('.', "/");
                    let expected_dir_prefix =
                        format!("{group_dir}/{}/{}/", locked.name, locked.version);
                    let expected_exact_suffix = format!(
                        "{expected_dir_prefix}{}-{}.{}",
                        locked.name, locked.version, locked.packaging
                    );
                    let matched_repo = self
                        .active_repositories
                        .iter()
                        .find(|r| {
                            if !url_matches_repo_prefix(u, &r.url) {
                                return false;
                            }
                            let suffix = &u[r.url.trim_end_matches('/').len() + 1..];
                            if suffix == expected_exact_suffix {
                                return true;
                            }
                            // Allow timestamped -SNAPSHOT filenames or classifiers under the exact coordinate dir.
                            suffix.starts_with(&expected_dir_prefix)
                                && suffix.ends_with(&format!(".{}", locked.packaging))
                                && !suffix[expected_dir_prefix.len()..].contains('/')
                        })
                        .ok_or_else(|| {
                            anyhow::anyhow!(
                                "Lockfile URL `{u}` for {}:{}:{} does not match any configured Maven repository or expected coordinate path",
                                locked.group,
                                locked.name,
                                locked.version
                            )
                        })?;
                    (u.clone(), matched_repo.auth.clone())
                } else {
                    ensure!(
                        !self.active_repositories.is_empty(),
                        "No Maven repositories configured to download locked artifact {artifact_ref}"
                    );
                    let repos = self.prioritized_repositories(coord.group_id());
                    let repo = repos[0].1;
                    (
                        artifact_ref.url(&repo.url, &locked.packaging),
                        repo.auth.clone(),
                    )
                };

                let mut item = DownloadBatchItem::new(url, local_path.clone()).with_auth(auth);
                item.expected_checksum = Some(ExpectedChecksum::Sha256(locked.sha256.clone()));
                download_items.push(item);
            }

            resolved.push(ResolvedArtifact {
                coordinate: coord,
                version: ver,
                packaging: locked.packaging.clone(),
                classifier: locked.classifier.clone(),
                scope: locked.parsed_scope(),
                path: local_path,
                sha256: Some(locked.sha256.clone()),
                source_url: locked.url.clone(),
            });
        }

        if !download_items.is_empty() {
            let mut fallback_verified_dests: HashSet<PathBuf> = HashSet::new();
            let mut batch_verified_sha256: HashMap<PathBuf, String> = HashMap::new();
            match self.download_batch_locked(&download_items) {
                Ok(digests) => {
                    batch_verified_sha256.extend(digests);
                }
                Err(err) => {
                    for item in &download_items {
                        if let Some(ref expected) = item.expected_checksum {
                            if item.dest.is_file()
                                && verify_file_digest(&item.dest, expected).is_err()
                            {
                                warn_remove_file(&item.dest);
                            }
                        }
                    }
                    if is_checksum_auth_or_offline_error(&err)
                        || self.active_repositories.is_empty()
                    {
                        return Err(err);
                    }

                    // Multi-repo fallback when a locked URL or primary repo returns 404 / transport
                    // error. Every candidate is still verified against the lockfile's pinned SHA-256.
                    tracing::warn!(
                        "Locked batch download failed ({err}); falling back across configured repositories"
                    );
                    for (locked, entry) in sorted_locked.iter().zip(resolved.iter_mut()) {
                        if entry.path.is_file() {
                            continue;
                        }
                        let expected = ExpectedChecksum::Sha256(locked.sha256.clone());
                        let artifact_ref =
                            RemoteArtifactRef::new(&entry.coordinate, &entry.version)
                                .with_classifier(locked.classifier.as_deref());
                        let repos = self.prioritized_repositories(entry.coordinate.group_id());
                        let mut downloaded = false;
                        let mut last_err: Option<anyhow::Error> = None;

                        for (idx, repo) in repos {
                            let candidate_url = self.resolve_artifact_url(
                                artifact_ref,
                                idx,
                                repo,
                                &locked.packaging,
                            );
                            match self.download_to_cache_locked(
                                &candidate_url,
                                &entry.path,
                                repo.auth.as_ref(),
                                false,
                                Some(&expected),
                                false,
                            ) {
                                Ok(()) => {
                                    entry.source_url = Some(candidate_url);
                                    fallback_verified_dests.insert(entry.path.clone());
                                    downloaded = true;
                                    break;
                                }
                                Err(repo_err) => {
                                    if is_checksum_auth_or_offline_error(&repo_err) {
                                        return Err(repo_err);
                                    }
                                    last_err = Some(repo_err);
                                }
                            }
                        }
                        if !downloaded {
                            return Err(last_err.unwrap_or(err)).with_context(|| {
                                format!(
                                    "Failed downloading locked Maven artifact {}:{}:{} across all repositories",
                                    locked.group, locked.name, locked.version
                                )
                            });
                        }
                    }
                }
            }
            let mut first_checksum_err: Option<anyhow::Error> = None;
            for item in &download_items {
                if fallback_verified_dests.contains(&item.dest)
                    || batch_verified_sha256.contains_key(&item.dest)
                {
                    continue;
                }
                if let Some(ref expected) = item.expected_checksum {
                    if let Err(err) = verify_file_digest(&item.dest, expected) {
                        warn_remove_file(&item.dest);
                        if first_checksum_err.is_none() {
                            first_checksum_err = Some(err.context(format!(
                                "Checksum verification failed for locked Maven artifact `{}`",
                                item.dest.display()
                            )));
                        }
                    }
                }
            }
            if let Some(err) = first_checksum_err {
                return Err(err);
            }
        }

        Ok(resolved)
    }

    pub fn package(&self, package: &MavenCoordinates, version: &SemverVersion) -> Result<PathBuf> {
        let artifact = RemoteArtifactRef::new(package, version);
        let pom = self.pom(artifact)?;
        self.artifact(artifact, pom.packaging())
    }
}

pub(super) fn is_not_found_error(err: &anyhow::Error) -> bool {
    if let Some(dl_err) = err.downcast_ref::<DownloadError>() {
        return matches!(dl_err, DownloadError::NotFound { .. });
    }
    let lower = format!("{err:#}").to_ascii_lowercase();
    lower.contains("404") || lower.contains("not found")
}

fn is_checksum_auth_or_offline_error(err: &anyhow::Error) -> bool {
    if let Some(dl_err) = err.downcast_ref::<DownloadError>() {
        return matches!(
            dl_err,
            DownloadError::ChecksumMismatch { .. }
                | DownloadError::AuthFailed { .. }
                | DownloadError::OfflineMiss { .. }
        );
    }
    let lower = format!("{err:#}").to_ascii_lowercase();
    lower.contains("sha-256")
        || lower.contains("sha256")
        || lower.contains("sha-1")
        || lower.contains("sha1")
        || lower.contains("checksum")
        || lower.contains("digest")
        || lower.contains("401")
        || lower.contains("403")
        || lower.contains("unauthorized")
        || lower.contains("forbidden")
        || lower.contains("offline mode")
}

fn warn_remove_file(path: &Path) {
    if let Err(err) = std::fs::remove_file(path) {
        if err.kind() != std::io::ErrorKind::NotFound {
            tracing::warn!(
                path = %path.display(),
                error = %err,
                "Failed removing stale or corrupted Maven cache file"
            );
        }
    }
}

pub(crate) const MAX_CHECKSUM_SIDECAR_BYTES: u64 = 4 * 1024;
pub(crate) const MAX_METADATA_XML_BYTES: u64 = 16 * 1024 * 1024;

pub(crate) fn read_to_string_bounded(path: &Path, max_bytes: u64) -> Result<String> {
    use std::io::Read as _;
    let file = std::fs::File::open(path)
        .with_context(|| format!("Failed opening `{}`", path.display()))?;
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .with_context(|| format!("Failed reading `{}`", path.display()))?;
    ensure!(
        (bytes.len() as u64) <= max_bytes,
        "File `{}` exceeds maximum allowed size ({max_bytes} bytes)",
        path.display()
    );
    String::from_utf8(bytes)
        .with_context(|| format!("File `{}` contains invalid UTF-8", path.display()))
}

/// Checks that `artifact_url` lies under `repo_url` on a proper path boundary without
/// traversal segments or ambiguous characters so `https://maven.corp.com.evil.com/...`
/// or `https://nexus.corp/maven/../../admin` never matches `https://nexus.corp/maven`.
pub(crate) fn url_matches_repo_prefix(artifact_url: &str, repo_url: &str) -> bool {
    let repo_trimmed = repo_url.trim_end_matches('/');
    let Some(rest) = artifact_url.strip_prefix(repo_trimmed) else {
        return false;
    };
    let Some(suffix) = rest.strip_prefix('/') else {
        return false;
    };
    if suffix.is_empty() {
        return false;
    }
    let lower = suffix.to_ascii_lowercase();
    if suffix.bytes().any(|b| {
        matches!(b, b'?' | b'#' | b'@' | b'\\') || b.is_ascii_whitespace() || b.is_ascii_control()
    }) || lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
    {
        return false;
    }
    suffix
        .split('/')
        .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

/// Orders resolved artifacts leaves-first (dependencies before dependents), breaking ties
/// deterministically by `(group_id, artifact_id, version)` using a min-heap (`Reverse`).
pub(crate) fn topological_sort_artifacts(
    nodes: &[ResolvedArtifact],
    deps_of: &BTreeMap<usize, Vec<usize>>,
) -> Vec<ResolvedArtifact> {
    use std::cmp::Reverse;
    use std::collections::BinaryHeap;

    let n = nodes.len();
    let mut indegree = vec![0usize; n];
    let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (&parent, children) in deps_of {
        for &child in children {
            if child != parent && child < n && parent < n {
                dependents[child].push(parent);
                indegree[parent] += 1;
            }
        }
    }
    let key = |i: usize| {
        (
            nodes[i].coordinate.group_id(),
            nodes[i].coordinate.artifact_id(),
            nodes[i].version.as_raw(),
            i,
        )
    };
    let mut heap: BinaryHeap<Reverse<(&str, &str, &str, usize)>> = BinaryHeap::new();
    for (i, &deg) in indegree.iter().enumerate() {
        if deg == 0 {
            heap.push(Reverse(key(i)));
        }
    }
    let mut ordered = Vec::with_capacity(n);
    let mut visited = vec![false; n];
    while let Some(Reverse((_, _, _, u))) = heap.pop() {
        visited[u] = true;
        ordered.push(nodes[u].clone());
        for &v in &dependents[u] {
            indegree[v] -= 1;
            if indegree[v] == 0 {
                heap.push(Reverse(key(v)));
            }
        }
    }
    let mut rest: Vec<usize> = (0..n).filter(|&i| !visited[i]).collect();
    rest.sort_by_key(|&i| key(i));
    for i in rest {
        ordered.push(nodes[i].clone());
    }
    ordered
}

#[cfg(test)]
mod tests {
    use super::{topological_sort_artifacts, url_matches_repo_prefix, ResolvedArtifact};
    use crate::lockfile::MavenLockfile;
    use crate::model::coordinate::{MavenCoordinates, SemverVersion};
    use crate::model::dependency::DependencyScopeKind;
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::str::FromStr;

    #[test]
    fn test_url_matches_repo_prefix_blocks_domain_spoofing() {
        assert!(url_matches_repo_prefix(
            "https://maven.corp.com/org/demo/1.0/demo-1.0.jar",
            "https://maven.corp.com"
        ));
        assert!(url_matches_repo_prefix(
            "https://maven.corp.com/org/demo/1.0/demo-1.0.jar",
            "https://maven.corp.com/"
        ));
        assert!(!url_matches_repo_prefix(
            "https://maven.corp.com.evil.com/org/demo/1.0/demo-1.0.jar",
            "https://maven.corp.com"
        ));
        assert!(!url_matches_repo_prefix(
            "https://maven.corp.com:8443/org/demo/1.0/demo-1.0.jar",
            "https://maven.corp.com"
        ));
    }

    #[test]
    fn test_topological_sort_places_core_before_appcompat_and_lockfile_preserves_order() {
        let mk = |group: &str, name: &str, ver: &str| ResolvedArtifact {
            coordinate: MavenCoordinates::new(group, name),
            version: SemverVersion::from_str(ver).unwrap(),
            packaging: "aar".to_string(),
            classifier: None,
            scope: DependencyScopeKind::Compile,
            path: PathBuf::from(format!("{name}.aar")),
            sha256: Some("deadbeef".to_string()),
            source_url: None,
        };
        // Alphabetically appcompat < core < material, but material -> appcompat -> core
        let nodes = vec![
            mk("androidx.appcompat", "appcompat", "1.7.0"),
            mk("androidx.core", "core", "1.13.1"),
            mk("com.google.android.material", "material", "1.12.0"),
        ];
        let mut deps_of = BTreeMap::new();
        deps_of.insert(0, vec![1]); // appcompat depends on core
        deps_of.insert(2, vec![0, 1]); // material depends on appcompat & core

        let ordered = topological_sort_artifacts(&nodes, &deps_of);
        let names: Vec<&str> = ordered.iter().map(|a| a.coordinate.artifact_id()).collect();
        assert_eq!(names, vec!["core", "appcompat", "material"]);

        let lock = MavenLockfile::from_resolved("fp".to_string(), &ordered);
        let locked_names: Vec<&str> = lock.artifacts.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(locked_names, vec!["core", "appcompat", "material"]);
    }

    #[test]
    fn test_add_repository_with_auth_updates_existing_credentials() {
        struct NoopDownload;
        impl super::Download for NoopDownload {
            fn download(&self, _url: &str, _dest: &std::path::Path) -> anyhow::Result<()> {
                Ok(())
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let mut client =
            super::RepositoryClient::new(dir.path().to_path_buf(), NoopDownload).unwrap();
        let url = "https://maven.example.com/releases";
        client.add_repository(url);
        let initial_len = client.active_repositories.len();
        assert!(client
            .active_repositories
            .iter()
            .any(|r| r.url == url && r.auth.is_none()));

        let creds = super::RepositoryHttpCredentials::Bearer {
            token: zeroize::Zeroizing::new("secret-token".to_string()),
        };
        client.add_repository_with_auth(url, creds.clone());

        assert_eq!(client.active_repositories.len(), initial_len);
        let updated = client
            .active_repositories
            .iter()
            .find(|r| r.url == url)
            .expect("repository must remain registered");
        assert_eq!(updated.auth.as_ref(), Some(&creds));
    }

    #[test]
    fn test_download_batch_locked_cleans_mvn_part_on_concurrent_cache_hit() {
        let dir = tempfile::tempdir().unwrap();
        let cache_dir = dir.path().join("cache");
        let final_dest = cache_dir.join("demo-1.0.jar");
        let payload = b"concurrently-written-jar-bytes";
        let expected_sha = {
            use sha2::{Digest, Sha256};
            Sha256::digest(payload)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        };

        struct ConcurrentRaceDownload {
            final_dest: PathBuf,
            payload: Vec<u8>,
        }
        impl super::Download for ConcurrentRaceDownload {
            fn download(&self, _url: &str, dest: &std::path::Path) -> anyhow::Result<()> {
                std::fs::write(dest, &self.payload)?;
                std::fs::write(&self.final_dest, &self.payload)?;
                Ok(())
            }
        }

        let client = super::RepositoryClient::new(
            cache_dir.clone(),
            ConcurrentRaceDownload {
                final_dest: final_dest.clone(),
                payload: payload.to_vec(),
            },
        )
        .unwrap();

        let item = super::transport::DownloadBatchItem {
            url: "https://maven.example.com/demo-1.0.jar".to_string(),
            dest: final_dest.clone(),
            auth: None,
            expected_checksum: Some(super::ExpectedChecksum::Sha256(expected_sha)),
        };
        client.download_batch_locked(&[item]).unwrap();

        assert!(final_dest.is_file());
        let leftover_parts: Vec<_> = std::fs::read_dir(&cache_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".mvn-part"))
            .collect();
        assert!(
            leftover_parts.is_empty(),
            "expected zero leftover .mvn-part files, found: {leftover_parts:?}"
        );
    }

    #[test]
    fn test_gradle_platform_bom_range_version_does_not_panic() {
        struct MockBomDownload {
            module_json: String,
        }
        impl super::Download for MockBomDownload {
            fn download(&self, url: &str, dest: &std::path::Path) -> anyhow::Result<()> {
                if url.ends_with(".module") {
                    std::fs::write(dest, &self.module_json)?;
                    Ok(())
                } else if url.ends_with(".pom") {
                    std::fs::write(
                        dest,
                        r#"<project><groupId>com.example</groupId><artifactId>demo</artifactId><version>1.0.0</version></project>"#,
                    )?;
                    Ok(())
                } else {
                    anyhow::bail!("404 not found: {url}")
                }
            }
        }

        let module_json = r#"{
            "formatVersion": "1.1",
            "variants": [{
                "name": "runtimeElements",
                "attributes": { "org.gradle.usage": "java-runtime" },
                "dependencies": [{
                    "group": "com.example",
                    "module": "bom",
                    "version": { "requires": "[1.0,2.0)" },
                    "attributes": { "org.gradle.category": "platform" }
                }]
            }]
        }"#
        .to_string();

        let dir = tempfile::tempdir().unwrap();
        let mut client =
            super::RepositoryClient::new(dir.path().to_path_buf(), MockBomDownload { module_json })
                .unwrap();
        client.add_repository("https://maven.example.com");

        let coord = MavenCoordinates::new("com.example", "demo");
        let ver = SemverVersion::from_str("1.0.0").unwrap();
        let eff = client
            .resolve_effective_pom(super::RemoteArtifactRef::new(&coord, &ver), 0)
            .expect("range-valued Gradle platform BOM must be ignored cleanly without panicking");
        assert!(eff.managed_versions.is_empty());
    }
}
