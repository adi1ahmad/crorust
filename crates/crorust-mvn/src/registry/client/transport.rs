use super::{
    is_not_found_error, verify_file_digest, ExpectedChecksum, RemoteArtifactRepository,
    RepositoryClient, RepositoryHttpCredentials,
};
use crate::model::coordinate::{MavenCoordinates, RemoteArtifactRef};
use crate::registry::cache::CachedMetadataEntry;
use crate::registry::metadata::MavenMetadataDocument;
use anyhow::{ensure, Context, Result};
use std::error::Error;
use std::path::{Path, PathBuf};

/// Structured error categories for Maven artifact and metadata downloads.
#[derive(Debug)]
pub enum DownloadError {
    NotFound {
        url: String,
    },
    AuthFailed {
        url: String,
        status: u16,
    },
    ChecksumMismatch {
        url: String,
        expected: String,
        actual: String,
    },
    OfflineMiss {
        url: String,
    },
    Transport {
        url: String,
        detail: String,
    },
}

impl std::fmt::Display for DownloadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound { url } => write!(f, "HTTP 404 Not Found: {url}"),
            Self::AuthFailed { url, status } => {
                write!(f, "HTTP {status} authentication failed: {url}")
            }
            Self::ChecksumMismatch {
                url,
                expected,
                actual,
            } => {
                let kind = match expected.len() {
                    64 => "SHA-256",
                    40 => "SHA-1",
                    _ => "Checksum",
                };
                write!(
                    f,
                    "{kind} mismatch for {url}: expected {expected}, got {actual}"
                )
            }
            Self::OfflineMiss { url } => write!(f, "Offline cache miss for {url}"),
            Self::Transport { url, detail } => write!(f, "Transport error for {url}: {detail}"),
        }
    }
}

impl Error for DownloadError {}

/// A single download request within a batch download operation.
#[derive(Clone, Debug)]
pub struct DownloadBatchItem {
    pub url: String,
    pub dest: PathBuf,
    pub auth: Option<RepositoryHttpCredentials>,
    pub expected_checksum: Option<ExpectedChecksum>,
}

impl DownloadBatchItem {
    pub fn new(url: impl Into<String>, dest: impl Into<PathBuf>) -> Self {
        Self {
            url: url.into(),
            dest: dest.into(),
            auth: None,
            expected_checksum: None,
        }
    }

    pub fn with_auth(mut self, auth: Option<RepositoryHttpCredentials>) -> Self {
        self.auth = auth;
        self
    }

    pub fn with_checksum(mut self, checksum: Option<ExpectedChecksum>) -> Self {
        self.expected_checksum = checksum;
        self
    }

    pub fn with_sha256(mut self, sha256: Option<String>) -> Self {
        self.expected_checksum = sha256.map(ExpectedChecksum::Sha256);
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

impl<D: Download> RepositoryClient<D> {
    /// Stages batch downloads into lock-free `.mvn-part` temporary files and acquires the
    /// per-artifact lock sidecar only at atomic promotion into the cache. Anything another process
    /// finished while we waited is skipped instead of being downloaded twice.
    ///
    /// Computes SHA-256 (and SHA-1 when `expected_checksum` is `Sha1`) in a single streaming pass
    /// before atomic replace and returns a map from promoted destination path to lowercase SHA-256 hex.
    pub(super) fn download_batch_locked(
        &self,
        items: &[DownloadBatchItem],
    ) -> Result<std::collections::HashMap<PathBuf, String>> {
        let mut staged: Vec<(&DownloadBatchItem, crorust_common::TempPathGuard)> = Vec::new();
        let mut verified_sha256: std::collections::HashMap<PathBuf, String> =
            std::collections::HashMap::new();

        for item in items {
            let force_refresh = self.refresh_dependencies && item.url.contains("-SNAPSHOT");
            if !force_refresh && item.dest.is_file() {
                if let Ok(digest) = super::checksum::hash_and_verify_file_single_pass(
                    &item.dest,
                    item.expected_checksum.as_ref(),
                ) {
                    verified_sha256.insert(item.dest.clone(), digest);
                    continue;
                }
            }
            let parent = item
                .dest
                .parent()
                .context("Maven cache destination has no parent directory")?;
            std::fs::create_dir_all(parent).with_context(|| {
                format!(
                    "Failed creating Maven cache parent directory `{}`",
                    parent.display()
                )
            })?;
            let part_path = crorust_common::unique_temp_path(parent, ".mvn-part");
            staged.push((item, crorust_common::TempPathGuard::new(part_path)));
        }

        if staged.is_empty() {
            return Ok(verified_sha256);
        }

        let batch_requests: Vec<DownloadBatchItem> = staged
            .iter()
            .map(|(item, guard)| DownloadBatchItem {
                url: item.url.clone(),
                dest: guard.path().to_path_buf(),
                auth: item.auth.clone(),
                expected_checksum: item.expected_checksum.clone(),
            })
            .collect();

        // Write exclusively to unique .mvn-part files with zero locks held across network I/O.
        self.fetcher.download_batch(&batch_requests)?;

        // Verify checksums and compute SHA-256 on staged files in one pass, then commit atomically.
        for (item, mut guard) in staged {
            let part_path = guard.path().to_path_buf();
            let sha256_hex = super::checksum::hash_and_verify_file_single_pass(
                &part_path,
                item.expected_checksum.as_ref(),
            )
            .with_context(|| {
                format!(
                    "Checksum verification failed for downloaded Maven artifact `{}`",
                    item.dest.display()
                )
            })?;
            let parent = item
                .dest
                .parent()
                .context("Maven cache destination has no parent directory")?;
            let lock_name = item
                .dest
                .file_name()
                .and_then(|n| n.to_str())
                .context("Maven cache destination has a non-UTF-8 file name")?;
            let final_digest =
                crorust_common::with_file_lock(parent, lock_name, || -> Result<Option<String>> {
                    let force_refresh = self.refresh_dependencies && item.url.contains("-SNAPSHOT");
                    if !force_refresh && item.dest.is_file() {
                        if let Ok(existing_digest) =
                            super::checksum::hash_and_verify_file_single_pass(
                                &item.dest,
                                item.expected_checksum.as_ref(),
                            )
                        {
                            return Ok(Some(existing_digest));
                        }
                    }
                    crorust_common::atomic_replace_file(&part_path, &item.dest).with_context(
                        || {
                            format!(
                                "Failed committing staged Maven artifact `{}` to `{}`",
                                part_path.display(),
                                item.dest.display()
                            )
                        },
                    )?;
                    Ok(None)
                })?;
            if let Some(existing_digest) = final_digest {
                verified_sha256.insert(item.dest.clone(), existing_digest);
            } else {
                guard.disarm();
                verified_sha256.insert(item.dest.clone(), sha256_hex);
            }
        }

        Ok(verified_sha256)
    }

    /// Downloads `url` into a unique sibling temp file under both an in-process per-key `Mutex`
    /// and a cross-process `fd-lock` on `<dest>.lock`, optionally verifies `expected`, and
    /// commits atomically via `atomic_replace_file`.
    pub(super) fn download_to_cache_locked(
        &self,
        url: &str,
        dest: &Path,
        auth: Option<&RepositoryHttpCredentials>,
        quiet: bool,
        expected: Option<&ExpectedChecksum>,
        force_refresh: bool,
    ) -> Result<()> {
        let parent = dest
            .parent()
            .context("Maven cache destination has no parent directory")?;
        std::fs::create_dir_all(parent)?;

        let lock_name = dest
            .file_name()
            .and_then(|n| n.to_str())
            .context("Maven cache destination has a non-UTF-8 file name")?
            .to_string();
        crorust_common::with_file_lock(parent, &lock_name, || {
            self.download_to_cache_unlocked(url, dest, parent, auth, quiet, expected, force_refresh)
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn download_to_cache_unlocked(
        &self,
        url: &str,
        dest: &Path,
        parent: &Path,
        auth: Option<&RepositoryHttpCredentials>,
        quiet: bool,
        expected: Option<&ExpectedChecksum>,
        force_refresh: bool,
    ) -> Result<()> {
        if !force_refresh && dest.is_file() {
            if let Some(exp) = expected {
                if verify_file_digest(dest, exp).is_ok() {
                    return Ok(());
                }
            } else {
                return Ok(());
            }
        }

        let tmp_path = crorust_common::unique_temp_path(parent, ".mvn-part");
        let mut guard = crorust_common::TempPathGuard::new(tmp_path.clone());

        if quiet {
            self.fetcher.download_quiet(url, &tmp_path, auth)?;
        } else {
            self.fetcher.download_with_auth(url, &tmp_path, auth)?;
        }

        if let Some(exp) = expected {
            verify_file_digest(&tmp_path, exp)?;
        }

        crorust_common::atomic_replace_file(&tmp_path, dest)?;
        guard.disarm();
        Ok(())
    }

    pub(super) fn metadata(&self, package: &MavenCoordinates) -> Result<MavenMetadataDocument> {
        let cache_key = package.to_string();
        let cached_path = self.safe_cache_path(&package.file_name())?;
        let now_utc = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);

        let is_stale_timestamp = |fetched_ts: i64| -> bool {
            if self.offline {
                return false;
            }
            if self.refresh_dependencies {
                return true;
            }
            now_utc.saturating_sub(fetched_ts) > self.metadata_ttl_secs as i64
        };

        // 1. Check PersistentMavenCache first
        if let Ok(guard) = self.persistent_cache.read() {
            if let Some(entry) = guard.metadata_cache.get(&cache_key) {
                if !is_stale_timestamp(entry.fetched_timestamp_utc) {
                    if let Ok(doc) =
                        quick_xml::de::from_str::<MavenMetadataDocument>(&entry.xml_payload)
                    {
                        return Ok(doc);
                    }
                }
            }
        }

        // 2. Check on-disk cached metadata file (respecting TTL when online)
        let mut need_fetch = !cached_path.exists();
        if !need_fetch && !self.offline {
            if self.refresh_dependencies {
                need_fetch = true;
            } else if let Ok(guard) = self.persistent_cache.read() {
                match guard.metadata_cache.get(&cache_key) {
                    Some(entry) if !is_stale_timestamp(entry.fetched_timestamp_utc) => {}
                    _ => need_fetch = true,
                }
            }
        }

        if need_fetch {
            ensure!(
                !self.offline,
                "Offline mode enabled: maven-metadata.xml for {package} is not cached"
            );

            let mut fetch_success = false;
            let mut last_non_404_err: Option<anyhow::Error> = None;
            let repos = self.prioritized_repositories(package.group_id());

            for (idx, repo) in repos {
                let target_url = package.url(&repo.url);
                match self.download_to_cache_locked(
                    &target_url,
                    &cached_path,
                    repo.auth.as_ref(),
                    true,
                    None,
                    true,
                ) {
                    Ok(()) => {
                        self.record_affinity(package.group_id(), idx);
                        fetch_success = true;
                        break;
                    }
                    Err(err) => {
                        if !is_not_found_error(&err) {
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

        let xml_raw = super::read_to_string_bounded(&cached_path, super::MAX_METADATA_XML_BYTES)
            .with_context(|| {
                format!("Failed reading cached metadata: {}", cached_path.display())
            })?;
        let doc: MavenMetadataDocument = quick_xml::de::from_str(&xml_raw)
            .with_context(|| format!("Failed parsing metadata XML for {package}"))?;

        if let Ok(mut guard) = self.persistent_cache.write() {
            guard.metadata_cache.insert(
                cache_key,
                CachedMetadataEntry {
                    fetched_timestamp_utc: now_utc,
                    xml_payload: xml_raw,
                },
            );
        }

        Ok(doc)
    }

    pub(super) fn artifact(
        &self,
        artifact: RemoteArtifactRef,
        packaging_ext: &str,
    ) -> Result<PathBuf> {
        let local_path = self.safe_cache_path(&artifact.file_name(packaging_ext))?;
        let force_refresh = self.refresh_dependencies && artifact.is_snapshot();
        if force_refresh || !local_path.exists() {
            tracing::info!("Fetching remote artifact {} ({})", artifact, packaging_ext);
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
                let target_url = self.resolve_artifact_url(artifact, idx, repo, packaging_ext);
                let is_quiet = packaging_ext == "pom" || packaging_ext == "module";
                let expected_digest = if !is_quiet {
                    self.fetch_sidecar_checksum(&target_url, repo.auth.as_ref())
                } else {
                    None
                };
                let download_res = self.download_to_cache_locked(
                    &target_url,
                    &local_path,
                    repo.auth.as_ref(),
                    is_quiet,
                    expected_digest.as_ref(),
                    force_refresh,
                );

                match download_res {
                    Ok(()) => {
                        self.record_affinity(artifact.package.group_id(), idx);
                        self.record_artifact_repository(artifact.package, artifact.version, idx);
                        retrieved = true;
                        break;
                    }
                    Err(err) => {
                        if !is_not_found_error(&err) {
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

        Ok(local_path)
    }

    /// Resolves the download URL for `artifact` on `repo`. For `-SNAPSHOT` versions, checks
    /// the version-level `maven-metadata.xml` to map to the latest timestamped snapshot filename
    /// (falling back to the literal `-SNAPSHOT` filename when unavailable or `<localCopy>true</localCopy>`).
    pub(super) fn resolve_artifact_url(
        &self,
        artifact: RemoteArtifactRef,
        repo_idx: usize,
        repo: &RemoteArtifactRepository,
        extension: &str,
    ) -> String {
        if artifact.is_snapshot() {
            if let Some(doc) = self.snapshot_metadata(artifact, repo_idx, repo) {
                if let Some(ts_ver) = doc.resolve_snapshot_version(
                    artifact.version.as_raw(),
                    extension,
                    artifact.classifier,
                ) {
                    return artifact.url_with_file_version(&repo.url, &ts_ver, extension);
                }
            }
        }
        artifact.url(&repo.url, extension)
    }

    fn snapshot_metadata(
        &self,
        artifact: RemoteArtifactRef,
        repo_idx: usize,
        repo: &RemoteArtifactRepository,
    ) -> Option<MavenMetadataDocument> {
        let cache_key = format!("snapshot:{}@{}", artifact, repo.url);
        let cached_path = self
            .safe_cache_path(&format!(
                "{}.{repo_idx}",
                artifact.snapshot_metadata_file_name()
            ))
            .ok()?;
        let now_utc = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);

        let is_stale = |fetched_ts: i64| -> bool {
            if self.offline {
                return false;
            }
            if self.refresh_dependencies {
                return true;
            }
            now_utc.saturating_sub(fetched_ts) > self.metadata_ttl_secs as i64
        };

        if let Ok(guard) = self.persistent_cache.read() {
            if let Some(entry) = guard.metadata_cache.get(&cache_key) {
                if !is_stale(entry.fetched_timestamp_utc) {
                    if let Ok(doc) =
                        quick_xml::de::from_str::<MavenMetadataDocument>(&entry.xml_payload)
                    {
                        return Some(doc);
                    }
                }
            }
        }

        if !self.offline {
            let meta_url = artifact.snapshot_metadata_url(&repo.url);
            if self
                .download_to_cache_locked(
                    &meta_url,
                    &cached_path,
                    repo.auth.as_ref(),
                    true,
                    None,
                    true,
                )
                .is_err()
            {
                return None;
            }
        } else if !cached_path.is_file() {
            return None;
        }

        let xml_raw =
            super::read_to_string_bounded(&cached_path, super::MAX_METADATA_XML_BYTES).ok()?;
        let doc: MavenMetadataDocument = quick_xml::de::from_str(&xml_raw).ok()?;
        if let Ok(mut guard) = self.persistent_cache.write() {
            guard.metadata_cache.insert(
                cache_key,
                CachedMetadataEntry {
                    fetched_timestamp_utc: now_utc,
                    xml_payload: xml_raw,
                },
            );
        }
        Some(doc)
    }
}
