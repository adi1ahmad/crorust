use crate::lockfile::MavenLockfile;
use crate::model::coordinate::{MavenCoordinates, RemoteArtifactRef, SemverVersion};
use crate::model::dependency::{DependencyExclusion, DependencyRequirement, DependencyScopeKind};
use crate::model::gradle_module::GradleModuleMetadata;
use crate::model::pom::{interpolate_properties, EffectivePom, ProjectObjectModel};
use crate::registry::cache::{CachedMetadataEntry, PersistentMavenCache};
use crate::registry::metadata::MavenMetadataDocument;
use anyhow::{ensure, Context, Result};
use pubgrub::error::PubGrubError;
use pubgrub::range::Range;
use pubgrub::report::{DefaultStringReporter, Reporter};
use pubgrub::solver::{Dependencies, DependencyProvider};
use std::borrow::Borrow;
use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

static SIDECAR_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RepositoryHttpCredentials {
    Basic { username: String, password: String },
    Bearer { token: String },
}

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

/// A single download request within a batch download operation.
#[derive(Clone, Debug)]
pub struct DownloadBatchItem {
    pub url: String,
    pub dest: PathBuf,
    pub auth: Option<RepositoryHttpCredentials>,
    pub expected_sha256: Option<String>,
}

impl DownloadBatchItem {
    pub fn new(url: impl Into<String>, dest: impl Into<PathBuf>) -> Self {
        Self {
            url: url.into(),
            dest: dest.into(),
            auth: None,
            expected_sha256: None,
        }
    }

    pub fn with_auth(mut self, auth: Option<RepositoryHttpCredentials>) -> Self {
        self.auth = auth;
        self
    }

    pub fn with_sha256(mut self, sha256: Option<String>) -> Self {
        self.expected_sha256 = sha256;
        self
    }
}

pub trait Download: Send + Sync {
    fn download(&self, url: &str, dest: &Path) -> Result<()>;

    fn download_with_auth(
        &self,
        url: &str,
        dest: &Path,
        _auth: Option<&RepositoryHttpCredentials>,
    ) -> Result<()> {
        self.download(url, dest)
    }

    /// Download a file quietly without displaying individual progress bars.
    /// Ideal for small metadata XMLs and POM descriptors.
    fn download_quiet(
        &self,
        url: &str,
        dest: &Path,
        auth: Option<&RepositoryHttpCredentials>,
    ) -> Result<()> {
        self.download_with_auth(url, dest, auth)
    }

    /// Download multiple files concurrently using an aggregate progress reporter.
    fn download_batch(&self, items: &[DownloadBatchItem]) -> Result<()> {
        for item in items {
            self.download_with_auth(&item.url, &item.dest, item.auth.as_ref())?;
        }
        Ok(())
    }
}

pub const GOOGLE_MAVEN: &str = "https://maven.google.com";

pub const MAVEN_CENTRAL: &str = "https://repo1.maven.org/maven2";

pub const GRADLE_PLUGIN_PORTAL: &str = "https://plugins.gradle.org/m2";

/// Structured metadata for a resolved Maven artifact on disk.
#[derive(Clone, Debug)]
pub struct ResolvedArtifact {
    pub coordinate: MavenCoordinates,
    pub version: SemverVersion,
    pub packaging: String,
    pub scope: DependencyScopeKind,
    pub path: PathBuf,
    pub sha256: Option<String>,
    pub source_url: Option<String>,
}

pub struct RepositoryClient<D: Download> {
    fetcher: D,
    cache_directory: PathBuf,
    offline: bool,
    active_repositories: Vec<RemoteArtifactRepository>,
    registered_urls: Vec<String>,
    pinned_dependencies:
        HashMap<(MavenCoordinates, SemverVersion), Dependencies<MavenCoordinates, SemverVersion>>,
    /// Structured root requirements (preserving scopes and exclusions for post-solve reachability).
    pinned_requirements: HashMap<(MavenCoordinates, SemverVersion), Vec<DependencyRequirement>>,
    /// Maps group ID (e.g. "org.jetbrains.kotlin") to the index in active_repositories
    repo_affinity: RwLock<HashMap<String, usize>>,
    /// Maps exact artifact coordinate & version to the index in active_repositories where its POM was found
    artifact_repo: RwLock<HashMap<(MavenCoordinates, SemverVersion), usize>>,
    /// In-memory cache of resolved Effective POMs (after `<parent>`, `${...}`, and BOM expansion)
    effective_pom_cache: RwLock<HashMap<(MavenCoordinates, SemverVersion), Arc<EffectivePom>>>,
    /// Persistent metadata cache backed by `<cache_dir>/cache.toml`
    persistent_cache: RwLock<PersistentMavenCache>,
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
            fetcher,
            active_repositories: Vec::new(),
            registered_urls: Vec::new(),
            pinned_dependencies: HashMap::new(),
            pinned_requirements: HashMap::new(),
            repo_affinity: RwLock::new(HashMap::new()),
            artifact_repo: RwLock::new(HashMap::new()),
            effective_pom_cache: RwLock::new(HashMap::new()),
            persistent_cache: RwLock::new(persistent),
        })
    }

    pub fn with_offline(mut self, offline: bool) -> Self {
        self.offline = offline;
        self
    }

    pub fn is_offline(&self) -> bool {
        self.offline
    }

    /// Validates that a Maven-derived cache filename is a single normal path
    /// component with no path separators, traversal segments, drive prefixes,
    /// or NUL bytes before joining it onto `self.cache_directory`.
    fn safe_cache_path(&self, file_name: &str) -> Result<PathBuf> {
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

        let mut order: Vec<(usize, &RemoteArtifactRepository)> =
            self.active_repositories.iter().enumerate().collect();

        if prefers_central {
            order.sort_by_key(|(_, repo)| !repo.url.contains("repo1.maven.org"));
        } else if prefers_google {
            order.sort_by_key(|(_, repo)| !repo.url.contains("maven.google.com"));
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
        if !repo.url.is_empty() && !self.registered_urls.iter().any(|u| u == &repo.url) {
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
        let mut mapped_deps = Vec::with_capacity(requirements.len());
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
            mapped_deps.push((coord, req.range()?));
            stored_reqs.push(req);
        }
        self.pinned_dependencies.insert(
            (package.clone(), version.clone()),
            Dependencies::Known(mapped_deps.into_iter().collect()),
        );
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

    /// Walks the solved dependency graph from `(root_coord, root_ver)` using per-path
    /// exclusion sets so diamond dependencies and dual-scoped (`provided` + `compile`)
    /// coordinates follow Maven's exact reachability semantics.
    fn compute_reachable_scopes(
        &self,
        root_coord: &MavenCoordinates,
        root_ver: &SemverVersion,
        solution: &pubgrub::type_aliases::SelectedDependencies<MavenCoordinates, SemverVersion>,
    ) -> Result<HashMap<MavenCoordinates, DependencyScopeKind>> {
        use std::collections::VecDeque;

        let outgoing =
            |coord: &MavenCoordinates, ver: &SemverVersion| -> Result<Vec<DependencyRequirement>> {
                if let Some(reqs) = self.pinned_requirements.get(&(coord.clone(), ver.clone())) {
                    return Ok(reqs.clone());
                }
                match self.resolve_effective_pom(RemoteArtifactRef::new(coord, ver), 0) {
                    Ok(eff) => Ok(eff.dependencies.clone()),
                    Err(err) if is_not_found_error(&format!("{err:#}")) => Ok(Vec::new()),
                    Err(err) => Err(err),
                }
            };

        let mut runtime_reachable: HashSet<MavenCoordinates> = HashSet::new();
        if !self
            .pinned_dependencies
            .contains_key(&(root_coord.clone(), root_ver.clone()))
        {
            runtime_reachable.insert(root_coord.clone());
        }
        let mut compile_only_reachable: HashSet<MavenCoordinates> = HashSet::new();
        let mut visited: HashSet<(MavenCoordinates, bool, Vec<DependencyExclusion>)> =
            HashSet::new();
        let mut queue: VecDeque<(MavenCoordinates, bool, Vec<DependencyExclusion>)> =
            VecDeque::new();

        queue.push_back((root_coord.clone(), true, Vec::new()));

        while let Some((curr_coord, is_runtime_path, active_exclusions)) = queue.pop_front() {
            let Some(curr_ver) = solution.get(&curr_coord) else {
                continue;
            };
            let is_root = &curr_coord == root_coord && curr_ver == root_ver;

            for req in outgoing(&curr_coord, curr_ver)? {
                let scope = req.effective_scope();
                let next_is_runtime = if is_root {
                    match scope {
                        DependencyScopeKind::Compile | DependencyScopeKind::Runtime => true,
                        DependencyScopeKind::Provided | DependencyScopeKind::System => false,
                        DependencyScopeKind::Test | DependencyScopeKind::Import => continue,
                    }
                } else {
                    if !matches!(
                        scope,
                        DependencyScopeKind::Compile | DependencyScopeKind::Runtime
                    ) {
                        continue;
                    }
                    is_runtime_path
                };

                let child_coord = req.package();
                if active_exclusions.iter().any(|ex| ex.matches(&child_coord)) {
                    continue;
                }
                if !solution.contains_key(&child_coord) {
                    continue;
                }

                if next_is_runtime {
                    runtime_reachable.insert(child_coord.clone());
                } else {
                    compile_only_reachable.insert(child_coord.clone());
                }

                let mut next_exclusions = active_exclusions.clone();
                for ex in req.exclusions() {
                    if !next_exclusions.contains(ex) {
                        next_exclusions.push(ex.clone());
                    }
                }
                next_exclusions
                    .sort_by(|a, b| a.group.cmp(&b.group).then_with(|| a.name.cmp(&b.name)));

                let state_key = (
                    child_coord.clone(),
                    next_is_runtime,
                    next_exclusions.clone(),
                );
                if visited.insert(state_key) {
                    queue.push_back((child_coord, next_is_runtime, next_exclusions));
                }
            }
        }

        let mut scopes = HashMap::new();
        for coord in compile_only_reachable {
            scopes.insert(coord, DependencyScopeKind::Provided);
        }
        // Runtime reachability always wins over Provided (dual-scoped deps must be packaged into DEX).
        for coord in runtime_reachable {
            scopes.insert(coord, DependencyScopeKind::Compile);
        }
        Ok(scopes)
    }

    pub fn resolve_detailed(
        &self,
        root_coordinate: MavenCoordinates,
        target_version: SemverVersion,
    ) -> Result<Vec<ResolvedArtifact>> {
        let solution =
            pubgrub::solver::resolve(self, root_coordinate.clone(), target_version.clone())
                .map_err(|err| {
                    if let PubGrubError::NoSolution(mut derivation_tree) = err {
                        derivation_tree.collapse_no_versions();
                        anyhow::anyhow!("{}", DefaultStringReporter::report(&derivation_tree))
                    } else {
                        anyhow::anyhow!("PubGrub resolution error: {:?}", err)
                    }
                })?;

        let reachable_scopes =
            self.compute_reachable_scopes(&root_coordinate, &target_version, &solution)?;

        // 1. Classify packages into already-cached vs needing download
        let mut download_items = Vec::new();
        let mut resolved_artifacts = Vec::with_capacity(reachable_scopes.len());
        let mut aars_needing_unpack = Vec::new();

        for (coord, ver) in &solution {
            if self
                .pinned_dependencies
                .contains_key(&(coord.clone(), ver.clone()))
            {
                continue;
            }
            let Some(&scope) = reachable_scopes.get(coord) else {
                // Pruned because every path from root excluded this coordinate.
                continue;
            };

            let artifact_ref = RemoteArtifactRef::new(coord, ver);
            let eff_pom = self.resolve_effective_pom(artifact_ref, 0)?;
            let packaging =
                crate::model::pom::artifact_extension_for_packaging(eff_pom.packaging.as_str());
            if packaging == "pom" {
                continue;
            }

            let local_path = self.safe_cache_path(&artifact_ref.file_name(packaging))?;
            let repo_choice = if let Some(repo_idx) = self.get_artifact_repository(coord, ver) {
                if repo_idx < self.active_repositories.len() {
                    Some(&self.active_repositories[repo_idx])
                } else if !self.active_repositories.is_empty() {
                    Some(self.prioritized_repositories(coord.group_id())[0].1)
                } else {
                    None
                }
            } else if !self.active_repositories.is_empty() {
                Some(self.prioritized_repositories(coord.group_id())[0].1)
            } else {
                None
            };

            let (chosen_url, chosen_auth) = match repo_choice {
                Some(repo) => (
                    Some(artifact_ref.url(&repo.url, packaging)),
                    repo.auth.clone(),
                ),
                None => (None, None),
            };

            if !local_path.exists() {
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

                let sidecar_digest = self.fetch_sidecar_checksum(&target_url, chosen_auth.as_ref());
                let mut item =
                    DownloadBatchItem::new(target_url, local_path.clone()).with_auth(chosen_auth);
                item.expected_sha256 = sidecar_digest;
                download_items.push(item);
            }

            if packaging == "aar" {
                let unpacked_jar = self.safe_cache_path(&artifact_ref.file_name("jar"))?;
                if !unpacked_jar.exists() {
                    aars_needing_unpack.push((local_path.clone(), unpacked_jar));
                }
            }

            resolved_artifacts.push(ResolvedArtifact {
                coordinate: coord.clone(),
                version: ver.clone(),
                packaging: packaging.to_string(),
                scope,
                path: local_path,
                sha256: None,
                source_url: chosen_url,
            });
        }

        // 2. Perform concurrent bounded batch download for missing artifacts
        if !download_items.is_empty() {
            log::info!(
                "Downloading {} missing Maven artifacts in parallel...",
                download_items.len()
            );
            if let Err(batch_err) = self.fetcher.download_batch(&download_items) {
                let msg = format!("{batch_err:#}");
                if is_checksum_auth_or_offline_error(&msg) {
                    for item in &download_items {
                        if let Some(ref expected) = item.expected_sha256 {
                            if item.dest.is_file()
                                && verify_file_digest(&item.dest, expected).is_err()
                            {
                                let _ = std::fs::remove_file(&item.dest);
                            }
                        }
                    }
                    return Err(batch_err);
                }
                log::warn!(
                    "Batch download encountered an issue, falling back to individual artifact resolution: {batch_err}"
                );
                for (coord, ver) in &solution {
                    if self
                        .pinned_dependencies
                        .contains_key(&(coord.clone(), ver.clone()))
                        || !reachable_scopes.contains_key(coord)
                    {
                        continue;
                    }
                    let artifact_ref = RemoteArtifactRef::new(coord, ver);
                    let eff_pom = self.resolve_effective_pom(artifact_ref, 0)?;
                    let packaging = crate::model::pom::artifact_extension_for_packaging(
                        eff_pom.packaging.as_str(),
                    );
                    if packaging != "pom" {
                        self.artifact(artifact_ref, packaging)?;
                        if let Some(winning_idx) = self.get_artifact_repository(coord, ver) {
                            if let Some(repo) = self.active_repositories.get(winning_idx) {
                                let winning_url = artifact_ref.url(&repo.url, packaging);
                                if let Some(entry) = resolved_artifacts
                                    .iter_mut()
                                    .find(|a| &a.coordinate == coord && &a.version == ver)
                                {
                                    entry.source_url = Some(winning_url);
                                }
                            }
                        }
                    }
                }
            }
        }

        // 2b. Verify expected sidecar checksums and purge ALL corrupted batch items before returning
        let mut first_checksum_err: Option<anyhow::Error> = None;
        for item in &download_items {
            if let Some(ref expected) = item.expected_sha256 {
                if let Err(err) = verify_file_digest(&item.dest, expected) {
                    let _ = std::fs::remove_file(&item.dest);
                    if first_checksum_err.is_none() {
                        first_checksum_err = Some(err.context(format!(
                            "Checksum verification failed for downloaded Maven artifact `{}`",
                            item.dest.display()
                        )));
                    }
                }
            }
        }
        if let Some(err) = first_checksum_err {
            return Err(err);
        }

        for art in &mut resolved_artifacts {
            if art.path.is_file() {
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
            let _ = guard.save(&self.cache_directory.join(PersistentMavenCache::FILE_NAME));
        }

        // 3. Parallel extract classes.jar from newly downloaded AARs
        if !aars_needing_unpack.is_empty() {
            use rayon::prelude::*;
            aars_needing_unpack
                .par_iter()
                .try_for_each(|(aar_path, target_jar)| {
                    extract_aar_classes_jar(aar_path, target_jar)
                })?;
        }

        resolved_artifacts.sort_by(|a, b| {
            a.coordinate
                .group_id()
                .cmp(b.coordinate.group_id())
                .then_with(|| a.coordinate.artifact_id().cmp(b.coordinate.artifact_id()))
                .then_with(|| a.version.cmp(&b.version))
        });

        log::info!(
            "Resolved {} dependencies successfully",
            resolved_artifacts.len()
        );
        Ok(resolved_artifacts)
    }

    /// Materializes a previously resolved `MavenLockfile` directly from cache (or downloads
    /// missing artifacts using pinned SHA-256 verification) without querying `maven-metadata.xml`
    /// or re-running PubGrub.
    pub fn materialize_locked(&self, lockfile: &MavenLockfile) -> Result<Vec<ResolvedArtifact>> {
        let mut download_items = Vec::new();
        let mut resolved = Vec::with_capacity(lockfile.artifacts.len());
        let mut aars_needing_unpack = Vec::new();

        for locked in &lockfile.artifacts {
            let coord = MavenCoordinates::new(&locked.group, &locked.name);
            let ver = SemverVersion::from_str(&locked.version)?;
            let artifact_ref = RemoteArtifactRef::new(&coord, &ver);
            let local_path = self.safe_cache_path(&artifact_ref.file_name(&locked.packaging))?;

            if local_path.is_file() {
                if !locked.sha256.is_empty() {
                    if let Err(err) = verify_file_digest(&local_path, &locked.sha256) {
                        let _ = std::fs::remove_file(&local_path);
                        if locked.packaging == "aar" {
                            if let Ok(jar_path) =
                                self.safe_cache_path(&artifact_ref.file_name("jar"))
                            {
                                let _ = std::fs::remove_file(jar_path);
                            }
                        }
                        return Err(err).with_context(|| {
                            format!(
                                "Cached Maven artifact `{}` failed lockfile SHA-256 verification",
                                local_path.display()
                            )
                        });
                    }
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
                    let matching_auth = self
                        .active_repositories
                        .iter()
                        .find(|r| url_matches_repo_prefix(u, &r.url))
                        .and_then(|r| r.auth.clone());
                    (u.clone(), matching_auth)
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
                if !locked.sha256.is_empty() {
                    item.expected_sha256 = Some(locked.sha256.clone());
                }
                download_items.push(item);
            }

            if locked.packaging == "aar" {
                let unpacked_jar = self.safe_cache_path(&artifact_ref.file_name("jar"))?;
                if !unpacked_jar.exists() {
                    aars_needing_unpack.push((local_path.clone(), unpacked_jar));
                }
            }

            resolved.push(ResolvedArtifact {
                coordinate: coord,
                version: ver,
                packaging: locked.packaging.clone(),
                scope: locked.parsed_scope(),
                path: local_path,
                sha256: if locked.sha256.is_empty() {
                    None
                } else {
                    Some(locked.sha256.clone())
                },
                source_url: locked.url.clone(),
            });
        }

        if !download_items.is_empty() {
            if let Err(err) = self.fetcher.download_batch(&download_items) {
                for item in &download_items {
                    if let Some(ref expected) = item.expected_sha256 {
                        if item.dest.is_file() && verify_file_digest(&item.dest, expected).is_err()
                        {
                            let _ = std::fs::remove_file(&item.dest);
                        }
                    }
                }
                return Err(err);
            }
            let mut first_checksum_err: Option<anyhow::Error> = None;
            for item in &download_items {
                if let Some(ref expected) = item.expected_sha256 {
                    if let Err(err) = verify_file_digest(&item.dest, expected) {
                        let _ = std::fs::remove_file(&item.dest);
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

        if !aars_needing_unpack.is_empty() {
            use rayon::prelude::*;
            aars_needing_unpack
                .par_iter()
                .try_for_each(|(aar_path, target_jar)| {
                    extract_aar_classes_jar(aar_path, target_jar)
                })?;
        }

        Ok(resolved)
    }

    fn fetch_sidecar_checksum(
        &self,
        artifact_url: &str,
        auth: Option<&RepositoryHttpCredentials>,
    ) -> Option<String> {
        if self.offline {
            return None;
        }
        let pid = std::process::id();
        for ext in [".sha256", ".sha1"] {
            let sidecar_url = format!("{artifact_url}{ext}");
            let seq = SIDECAR_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let tmp_path = self.cache_directory.join(format!(
                ".checksum-{pid}-{seq}-{}.tmp",
                ext.trim_start_matches('.')
            ));
            let ok = self
                .fetcher
                .download_quiet(&sidecar_url, &tmp_path, auth)
                .is_ok();
            if ok {
                let parsed = std::fs::read_to_string(&tmp_path)
                    .ok()
                    .and_then(|s| parse_maven_checksum_file(&s));
                let _ = std::fs::remove_file(&tmp_path);
                if parsed.is_some() {
                    return parsed;
                }
            } else {
                let _ = std::fs::remove_file(&tmp_path);
            }
        }
        None
    }

    pub fn package(&self, package: &MavenCoordinates, version: &SemverVersion) -> Result<PathBuf> {
        let artifact = RemoteArtifactRef::new(package, version);
        let pom = self.pom(artifact)?;
        self.artifact(artifact, pom.packaging())
    }

    fn versions(
        &self,
        package: &MavenCoordinates,
        constraint_range: &Range<SemverVersion>,
    ) -> Result<Vec<SemverVersion>> {
        let mut pinned_versions: Vec<SemverVersion> = self
            .pinned_dependencies
            .keys()
            .filter(|(coord, ver)| coord == package && constraint_range.contains(ver))
            .map(|(_, ver)| ver.clone())
            .collect();
        if !pinned_versions.is_empty() {
            pinned_versions.sort_by(|a, b| b.cmp(a));
            return Ok(pinned_versions);
        }

        match self.metadata(package) {
            Ok(metadata) => {
                let mut all_candidates: Vec<SemverVersion> = metadata
                    .versions()
                    .iter()
                    .filter_map(|v| SemverVersion::from_str(v).ok())
                    .filter(|v| constraint_range.contains(v))
                    .collect();
                // Sort descending by Maven ComparableVersion rather than trusting XML order
                all_candidates.sort_by(|a, b| b.cmp(a));

                let stable_candidates: Vec<SemverVersion> = all_candidates
                    .iter()
                    .filter(|v| v.is_stable_release())
                    .cloned()
                    .collect();

                if !stable_candidates.is_empty() {
                    Ok(stable_candidates)
                } else {
                    Ok(all_candidates)
                }
            }
            Err(err) => {
                let msg = format!("{err:#}");
                if !is_not_found_error(&msg) {
                    return Err(err);
                }
                log::debug!("Metadata not found for {}: {err}", package);
                match constraint_range.lowest_version() {
                    Some(v) if !v.is_lowest() && !v.is_bumped() => Ok(vec![v.clone()]),
                    _ => Err(err),
                }
            }
        }
    }

    fn metadata(&self, package: &MavenCoordinates) -> Result<MavenMetadataDocument> {
        let cache_key = package.to_string();
        let cached_path = self.safe_cache_path(&package.file_name())?;
        if !cached_path.exists() {
            // Check PersistentMavenCache before hitting the network
            if let Ok(guard) = self.persistent_cache.read() {
                if let Some(entry) = guard.metadata_cache.get(&cache_key) {
                    if let Ok(doc) =
                        quick_xml::de::from_str::<MavenMetadataDocument>(&entry.xml_payload)
                    {
                        return Ok(doc);
                    }
                }
            }
            ensure!(
                !self.offline,
                "Offline mode enabled: maven-metadata.xml for {package} is not cached"
            );

            let mut fetch_success = false;
            let mut last_non_404_err: Option<anyhow::Error> = None;
            let repos = self.prioritized_repositories(package.group_id());

            for (idx, repo) in repos {
                let target_url = package.url(&repo.url);
                match self
                    .fetcher
                    .download_quiet(&target_url, &cached_path, repo.auth.as_ref())
                {
                    Ok(()) => {
                        self.record_affinity(package.group_id(), idx);
                        fetch_success = true;
                        break;
                    }
                    Err(err) => {
                        let msg = format!("{err:#}");
                        if !is_not_found_error(&msg) {
                            last_non_404_err = Some(err);
                        }
                    }
                }
            }
            if !fetch_success {
                if let Some(err) = last_non_404_err {
                    return Err(
                        err.context(format!("Failed fetching maven-metadata.xml for {package}"))
                    );
                }
                anyhow::bail!("404 Not Found: could not fetch maven-metadata.xml for {package}");
            }
        }

        let xml_raw = std::fs::read_to_string(&cached_path).with_context(|| {
            format!("Failed reading cached metadata: {}", cached_path.display())
        })?;
        let doc: MavenMetadataDocument = quick_xml::de::from_str(&xml_raw)
            .with_context(|| format!("Failed parsing metadata XML for {package}"))?;

        if let Ok(mut guard) = self.persistent_cache.write() {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            guard.metadata_cache.insert(
                cache_key,
                CachedMetadataEntry {
                    fetched_timestamp_utc: now,
                    xml_payload: xml_raw,
                },
            );
        }

        Ok(doc)
    }

    fn pom(&self, artifact: RemoteArtifactRef) -> Result<ProjectObjectModel> {
        match self.artifact(artifact, "pom") {
            Ok(pom_path) => {
                let content = std::fs::read_to_string(&pom_path)?;
                ProjectObjectModel::from_xml(&content)
                    .with_context(|| format!("Failed parsing POM from {}", pom_path.display()))
            }
            Err(err) => {
                let msg = format!("{err:#}");
                if !is_not_found_error(&msg) {
                    return Err(err);
                }
                log::debug!("POM not found for {artifact}: {err}");
                Ok(Default::default())
            }
        }
    }

    fn resolve_effective_pom(
        &self,
        artifact: RemoteArtifactRef,
        depth: usize,
    ) -> Result<Arc<EffectivePom>> {
        let mut visiting = HashSet::new();
        let mut chain = Vec::new();
        self.resolve_effective_pom_inner(artifact, depth, &mut visiting, &mut chain)
    }

    fn resolve_effective_pom_inner(
        &self,
        artifact: RemoteArtifactRef,
        depth: usize,
        visiting: &mut HashSet<(MavenCoordinates, SemverVersion)>,
        chain: &mut Vec<String>,
    ) -> Result<Arc<EffectivePom>> {
        let key = (artifact.package.clone(), artifact.version.clone());
        if let Ok(guard) = self.effective_pom_cache.read() {
            if let Some(cached) = guard.get(&key) {
                return Ok(cached.clone());
            }
        }
        if !visiting.insert(key.clone()) {
            let mut cycle_chain = chain.clone();
            cycle_chain.push(artifact.to_string());
            anyhow::bail!(
                "POM inheritance / BOM cycle detected: {}",
                cycle_chain.join(" -> ")
            );
        }
        chain.push(artifact.to_string());

        let result = (|| -> Result<Arc<EffectivePom>> {
            ensure!(
                depth <= 16,
                "POM inheritance / BOM depth limit exceeded while resolving {artifact}"
            );

            let raw_pom = self.pom(artifact)?;
            let mut properties: HashMap<String, String> = HashMap::new();
            let mut parent_managed: HashMap<
                (String, String),
                crate::model::pom::ManagedDependencySpec,
            > = HashMap::new();
            let mut parent_dependencies: Vec<DependencyRequirement> = Vec::new();

            // Pass 1: Inherit from <parent> chain
            if let Some(ref parent) = raw_pom.parent {
                let parent_ver =
                    SemverVersion::from_str(parent.version.trim()).with_context(|| {
                        format!(
                            "Invalid parent POM version `{}` in {artifact}",
                            parent.version
                        )
                    })?;
                let parent_coord = MavenCoordinates::new(parent.group.trim(), parent.name.trim());
                let parent_ref = RemoteArtifactRef::new(&parent_coord, &parent_ver);
                match self.resolve_effective_pom_inner(parent_ref, depth + 1, visiting, chain) {
                    Ok(parent_eff) => {
                        properties.extend(parent_eff.properties.clone());
                        parent_managed.extend(parent_eff.managed_versions.clone());
                        parent_dependencies = parent_eff.dependencies.clone();
                    }
                    Err(err) if is_not_found_error(&format!("{err:#}")) => {
                        log::debug!("Parent POM {parent_ref} not found for {artifact}: {err}");
                    }
                    Err(err) => return Err(err),
                }
            }

            // Child properties override parent properties
            properties.extend(raw_pom.properties.clone());
            if let Some(ref parent) = raw_pom.parent {
                properties.insert("project.parent.groupId".to_string(), parent.group.clone());
                properties.insert("project.parent.artifactId".to_string(), parent.name.clone());
                properties.insert("project.parent.version".to_string(), parent.version.clone());
            }

            let raw_group = raw_pom
                .effective_group_id()
                .unwrap_or_else(|| artifact.package.group_id());
            let raw_name = raw_pom
                .artifact_id
                .as_deref()
                .unwrap_or_else(|| artifact.package.artifact_id());
            let raw_version = raw_pom
                .effective_version()
                .unwrap_or_else(|| artifact.version.as_raw());

            let group = interpolate_properties(raw_group, &properties);
            let name = interpolate_properties(raw_name, &properties);
            let version = interpolate_properties(raw_version, &properties);

            properties.insert("project.groupId".to_string(), group.clone());
            properties.insert("pom.groupId".to_string(), group.clone());
            properties.insert("project.artifactId".to_string(), name.clone());
            properties.insert("pom.artifactId".to_string(), name.clone());
            properties.insert("project.version".to_string(), version.clone());
            properties.insert("pom.version".to_string(), version.clone());

            // Pass 2 & 3: Expand <dependencyManagement> (direct entries + BOM imports; first-declared wins)
            let mut direct_managed: HashMap<
                (String, String),
                crate::model::pom::ManagedDependencySpec,
            > = HashMap::new();
            let mut bom_imports: Vec<(MavenCoordinates, SemverVersion)> = Vec::new();

            for dep in &raw_pom.dependency_management.dependencies.dependencies {
                let g = interpolate_properties(&dep.group, &properties);
                let n = interpolate_properties(&dep.name, &properties);
                let v = dep
                    .version
                    .as_deref()
                    .map(|raw| interpolate_properties(raw, &properties));
                let s = dep
                    .scope
                    .as_deref()
                    .map(|raw| interpolate_properties(raw, &properties));
                if dep.is_bom_import() {
                    if let Some(bom_v_str) = v {
                        match SemverVersion::from_str(&bom_v_str) {
                            Ok(bom_ver) => {
                                bom_imports.push((MavenCoordinates::new(&g, &n), bom_ver));
                            }
                            Err(err) => {
                                log::warn!(
                                    "Ignoring BOM import `{g}:{n}` with unparseable version `{bom_v_str}`: {err}"
                                );
                            }
                        }
                    }
                } else if v.is_some() || s.is_some() || !dep.exclusions().is_empty() {
                    direct_managed.entry((g, n)).or_insert(
                        crate::model::pom::ManagedDependencySpec {
                            version: v,
                            scope: s,
                            exclusions: dep.exclusions().to_vec(),
                        },
                    );
                }
            }

            // Precedence: child direct managed entries > child BOM imports > parent managed entries
            let mut managed_versions = direct_managed;
            for (bom_coord, bom_ver) in bom_imports {
                let bom_ref = RemoteArtifactRef::new(&bom_coord, &bom_ver);
                match self.resolve_effective_pom_inner(bom_ref, depth + 1, visiting, chain) {
                    Ok(bom_eff) => {
                        for (k, v) in &bom_eff.managed_versions {
                            managed_versions
                                .entry(k.clone())
                                .or_insert_with(|| v.clone());
                        }
                    }
                    Err(err) if is_not_found_error(&format!("{err:#}")) => {
                        log::debug!("BOM {bom_ref} not found for {artifact}: {err}");
                    }
                    Err(err) => return Err(err),
                }
            }
            for (k, v) in parent_managed {
                managed_versions.entry(k).or_insert(v);
            }

            let apply_managed = |dep: &mut DependencyRequirement| {
                let key = (dep.group.to_string(), dep.name.to_string());
                if let Some(managed) = managed_versions.get(&key) {
                    if dep.version.is_none() {
                        if let Some(ref managed_ver) = managed.version {
                            dep.version = Some(managed_ver.clone());
                        }
                    }
                    if dep.scope.is_none() {
                        if let Some(ref managed_scope) = managed.scope {
                            dep.scope = Some(managed_scope.clone());
                        }
                    }
                    if dep.exclusions.exclusions.is_empty() && !managed.exclusions.is_empty() {
                        dep.exclusions.exclusions = managed.exclusions.clone();
                    }
                }
            };

            // Interpolate direct <dependencies> and fill missing versions/scopes from managed_versions
            let mut dependencies = Vec::new();
            let mut child_declared_coords: HashSet<(String, String)> = HashSet::new();
            for mut dep in raw_pom.dependencies.dependencies.clone() {
                let g = interpolate_properties(&dep.group, &properties);
                let n = interpolate_properties(&dep.name, &properties);
                child_declared_coords.insert((g.clone(), n.clone()));
                if dep.is_optional() {
                    continue;
                }
                dep.group = Arc::from(g.as_str());
                dep.name = Arc::from(n.as_str());
                if let Some(ref v) = dep.version {
                    dep.version = Some(interpolate_properties(v, &properties));
                }
                if let Some(ref s) = dep.scope {
                    dep.scope = Some(interpolate_properties(s, &properties));
                }
                apply_managed(&mut dep);
                dependencies.push(dep);
            }

            // Inherit parent <dependencies> not explicitly redeclared by the child,
            // applying the child's <dependencyManagement> overrides.
            for mut parent_dep in parent_dependencies {
                let dep_key = (parent_dep.group.to_string(), parent_dep.name.to_string());
                if !child_declared_coords.contains(&dep_key) {
                    apply_managed(&mut parent_dep);
                    dependencies.push(parent_dep);
                }
            }

            // Pass 4: Check Gradle Module Metadata (.module) for KMP available-at redirects
            if raw_pom.has_gradle_metadata_marker
                || (raw_pom.packaging() == "pom" && dependencies.is_empty())
            {
                match self.artifact(artifact, "module") {
                    Ok(module_path) => {
                        let json_str =
                            std::fs::read_to_string(&module_path).with_context(|| {
                                format!(
                                    "Failed reading Gradle module metadata `{}`",
                                    module_path.display()
                                )
                            })?;
                        let module_meta =
                            GradleModuleMetadata::from_json(&json_str).with_context(|| {
                                format!(
                                    "Failed parsing Gradle module metadata `{}`",
                                    module_path.display()
                                )
                            })?;
                        if let Some(variant) = module_meta.select_android_jvm_variant() {
                            if let Some(ref avail) = variant.available_at {
                                let already_listed = dependencies.iter().any(|d| {
                                    d.group.as_ref() == avail.group
                                        && d.name.as_ref() == avail.module
                                });
                                if !already_listed {
                                    dependencies.push(DependencyRequirement {
                                        group: Arc::from(avail.group.as_str()),
                                        name: Arc::from(avail.module.as_str()),
                                        version: Some(format!("[{}]", avail.version)),
                                        scope: Some("compile".to_string()),
                                        artifact_type: None,
                                        classifier: None,
                                        optional: None,
                                        exclusions: Default::default(),
                                    });
                                }
                            }
                        }
                    }
                    Err(err) if is_not_found_error(&format!("{err:#}")) => {
                        log::debug!("No Gradle .module file for {artifact}: {err}");
                    }
                    Err(err)
                        if self.offline
                            && (raw_pom.packaging() != "pom" || !dependencies.is_empty()) =>
                    {
                        log::debug!(
                            "Offline mode: optional Gradle .module not cached for {artifact}: {err}"
                        );
                    }
                    Err(err) if raw_pom.has_gradle_metadata_marker => {
                        return Err(err).with_context(|| {
                            format!("Failed fetching Gradle .module metadata for {artifact}")
                        });
                    }
                    Err(err) => {
                        log::debug!("Skipping optional .module lookup for {artifact}: {err}");
                    }
                }
            }

            let effective = Arc::new(EffectivePom {
                group,
                name,
                version,
                packaging: raw_pom.packaging().to_string(),
                properties,
                managed_versions,
                dependencies,
                has_gradle_metadata_marker: raw_pom.has_gradle_metadata_marker,
            });

            if let Ok(mut guard) = self.effective_pom_cache.write() {
                guard.insert(key.clone(), effective.clone());
            }
            Ok(effective)
        })();

        visiting.remove(&key);
        chain.pop();
        result
    }

    fn artifact(&self, artifact: RemoteArtifactRef, packaging_ext: &str) -> Result<PathBuf> {
        let local_path = self.safe_cache_path(&artifact.file_name(packaging_ext))?;
        if !local_path.exists() {
            log::info!("Fetching remote artifact {} ({})", artifact, packaging_ext);
            let mut retrieved = false;

            let preferred_order = if let Some(exact_idx) =
                self.get_artifact_repository(artifact.package, artifact.version)
            {
                if exact_idx < self.active_repositories.len() {
                    let mut order = vec![(exact_idx, &self.active_repositories[exact_idx])];
                    for (i, repo) in self.active_repositories.iter().enumerate() {
                        if i != exact_idx {
                            order.push((i, repo));
                        }
                    }
                    order
                } else {
                    self.prioritized_repositories(artifact.package.group_id())
                }
            } else {
                self.prioritized_repositories(artifact.package.group_id())
            };

            ensure!(
                !self.offline,
                "Offline mode enabled: Maven artifact {artifact} ({packaging_ext}) is not cached at `{}`",
                local_path.display()
            );

            let mut last_fatal_err: Option<anyhow::Error> = None;
            for (idx, repo) in preferred_order {
                let target_url = artifact.url(&repo.url, packaging_ext);
                let download_res = if packaging_ext == "pom" || packaging_ext == "module" {
                    self.fetcher
                        .download_quiet(&target_url, &local_path, repo.auth.as_ref())
                } else {
                    self.fetcher
                        .download_with_auth(&target_url, &local_path, repo.auth.as_ref())
                };

                match download_res {
                    Ok(()) => {
                        if packaging_ext != "pom" && packaging_ext != "module" {
                            if let Some(expected_digest) =
                                self.fetch_sidecar_checksum(&target_url, repo.auth.as_ref())
                            {
                                if let Err(err) = verify_file_digest(&local_path, &expected_digest)
                                {
                                    let _ = std::fs::remove_file(&local_path);
                                    return Err(err).with_context(|| {
                                        format!(
                                            "Checksum verification failed for downloaded Maven artifact `{}`",
                                            local_path.display()
                                        )
                                    });
                                }
                            }
                        }
                        self.record_affinity(artifact.package.group_id(), idx);
                        self.record_artifact_repository(artifact.package, artifact.version, idx);
                        retrieved = true;
                        break;
                    }
                    Err(err) => {
                        let msg = format!("{err:#}");
                        if !is_not_found_error(&msg) {
                            last_fatal_err = Some(err);
                        }
                    }
                }
            }
            if !retrieved {
                if let Some(fatal) = last_fatal_err {
                    return Err(fatal.context(format!(
                        "Failed fetching Maven artifact {artifact} ({packaging_ext})"
                    )));
                }
                anyhow::bail!(
                    "404 Not Found: artifact not found across repositories: {artifact} ({packaging_ext})"
                );
            }
        }

        if packaging_ext == "aar" {
            let unpacked_jar = self.safe_cache_path(&artifact.file_name("jar"))?;
            if !unpacked_jar.exists() {
                extract_aar_classes_jar(&local_path, &unpacked_jar)?;
            }
        }

        Ok(local_path)
    }
}

impl<D: Download> DependencyProvider<MavenCoordinates, SemverVersion> for RepositoryClient<D> {
    fn choose_package_version<T: Borrow<MavenCoordinates>, U: Borrow<Range<SemverVersion>>>(
        &self,
        potential_packages: impl Iterator<Item = (T, U)>,
    ) -> Result<(T, Option<SemverVersion>), Box<dyn Error>> {
        let collected: Vec<(T, U)> = potential_packages.collect();

        // Concurrently prefetch any missing metadata descriptors for candidates
        let missing_candidates: Vec<&MavenCoordinates> = collected
            .iter()
            .map(|(pkg, _)| pkg.borrow())
            .filter(|pkg| {
                !self.pinned_dependencies.keys().any(|(c, _)| c == *pkg)
                    && self
                        .safe_cache_path(&pkg.file_name())
                        .map(|p| !p.exists())
                        .unwrap_or(false)
            })
            .collect();

        if missing_candidates.len() > 1 {
            use rayon::prelude::*;
            missing_candidates.par_iter().for_each(|pkg| {
                let _ = self.metadata(pkg);
            });
        }

        let mut best_selection: Option<(_, Vec<_>)> = None;
        for (pkg, range) in collected {
            let available = self.versions(pkg.borrow(), range.borrow())?;
            if let Some((_, ref prior)) = best_selection {
                if prior.len() < available.len() {
                    continue;
                }
            }
            let can_short_circuit = available.len() < 2;
            best_selection = Some((pkg, available));
            if can_short_circuit {
                break;
            }
        }

        let (chosen_pkg, version_list) = best_selection
            .ok_or_else(|| anyhow::anyhow!("No packages provided in candidate iteration"))?;
        let primary_version = version_list.into_iter().next();
        Ok((chosen_pkg, primary_version))
    }

    fn get_dependencies(
        &self,
        package: &MavenCoordinates,
        version: &SemverVersion,
    ) -> Result<Dependencies<MavenCoordinates, SemverVersion>, Box<dyn Error>> {
        if let Some(pinned) = self
            .pinned_dependencies
            .get(&(package.clone(), version.clone()))
        {
            return Ok(pinned.clone());
        }

        let eff_pom = match self.resolve_effective_pom(RemoteArtifactRef::new(package, version), 0)
        {
            Ok(p) => p,
            Err(err) => {
                let msg = format!("{err:#}");
                if !is_not_found_error(&msg) {
                    return Err(err.into());
                }
                log::warn!("POM descriptor not found for {package} {version}: {err}");
                return Ok(Dependencies::Known(Default::default()));
            }
        };

        let deps = eff_pom
            .dependencies
            .iter()
            .filter(|dep| {
                // Transitive Maven scope rules: only Compile and Runtime propagate transitively
                matches!(
                    dep.effective_scope(),
                    DependencyScopeKind::Compile | DependencyScopeKind::Runtime
                )
            })
            .filter_map(|dep| {
                let coord = dep.package();
                match dep.range() {
                    Ok(r) => Some((coord, r)),
                    Err(err) => {
                        log::warn!("Skipping dependency {:?} with invalid range: {err}", coord);
                        None
                    }
                }
            })
            .collect();

        Ok(Dependencies::Known(deps))
    }
}

/// Parses a Maven `.sha256` or `.sha1` sidecar file (e.g. `<hex>  <filename>` or bare `<hex>`).
pub fn parse_maven_checksum_file(content: &str) -> Option<String> {
    let token = content.split_whitespace().next()?.trim();
    if (token.len() == 64 || token.len() == 40) && token.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(token.to_ascii_lowercase())
    } else {
        None
    }
}

/// Verifies a file on disk against a 64-char SHA-256 or 40-char SHA-1 hex digest.
pub fn verify_file_digest(path: &Path, expected_hex: &str) -> Result<()> {
    let expected = expected_hex.trim().to_ascii_lowercase();
    match expected.len() {
        64 => {
            let (actual, _) = crorust_common::hash_file_streaming(path)?;
            ensure!(
                actual.eq_ignore_ascii_case(&expected),
                "SHA-256 mismatch for `{}`: expected {}, got {}",
                path.display(),
                expected,
                actual
            );
            Ok(())
        }
        40 => {
            use sha1::{Digest, Sha1};
            use std::io::Read;
            let mut file = std::fs::File::open(path)?;
            let mut hasher = Sha1::new();
            let mut buf = [0u8; 65536];
            loop {
                let n = file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            let actual = hex::encode(hasher.finalize());
            ensure!(
                actual.eq_ignore_ascii_case(&expected),
                "SHA-1 mismatch for `{}`: expected {}, got {}",
                path.display(),
                expected,
                actual
            );
            Ok(())
        }
        other => anyhow::bail!(
            "Unsupported checksum length {other} for `{}`",
            path.display()
        ),
    }
}

fn is_not_found_error(err_msg: &str) -> bool {
    let lower = err_msg.to_ascii_lowercase();
    lower.contains("404") || lower.contains("not found")
}

fn is_checksum_auth_or_offline_error(err_msg: &str) -> bool {
    let lower = err_msg.to_ascii_lowercase();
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

/// Checks that `artifact_url` lies under `repo_url` on a proper path boundary so
/// `https://maven.corp.com.evil.com/...` never matches `https://maven.corp.com`.
fn url_matches_repo_prefix(artifact_url: &str, repo_url: &str) -> bool {
    let repo_trimmed = repo_url.trim_end_matches('/');
    if artifact_url == repo_trimmed {
        return true;
    }
    artifact_url
        .strip_prefix(repo_trimmed)
        .is_some_and(|rest| rest.starts_with('/'))
}

fn extract_aar_classes_jar(aar_path: &Path, target_jar: &Path) -> Result<()> {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    match crorust_common::unpack_single_entry_secure(aar_path, "classes.jar") {
        Ok(jar_bytes) => {
            let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let tmp_jar =
                target_jar.with_extension(format!("jar.tmp.{}.{}", std::process::id(), seq));
            if let Err(err) = std::fs::write(&tmp_jar, jar_bytes)
                .map_err(anyhow::Error::from)
                .and_then(|()| crorust_common::atomic_replace_file(&tmp_jar, target_jar))
            {
                let _ = std::fs::remove_file(&tmp_jar);
                return Err(err);
            }
            Ok(())
        }
        Err(err) => {
            let msg = format!("{err:#}");
            if msg.contains("not found in archive") {
                Ok(())
            } else {
                Err(err).with_context(|| {
                    format!(
                        "Failed inspecting AAR archive `{}` for classes.jar",
                        aar_path.display()
                    )
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::url_matches_repo_prefix;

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
}
