use crate::download::{extract_atomic, VerifiableDownload};
use crate::toolchain::catalog::{ArchiveKind, ExtractionPolicy, ToolArtifact, ToolCategory};
use crate::SessionExecutionContext;
use anyhow::Result;
use reqwest::blocking::Client;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use zstd::Decoder;

/// Manages downloading, verification, caching, and atomic staging of external SDKs and tools.
///
/// `ToolManager` implements the multi-host caching architecture:
/// - Host-executable utilities (JDK, kotlinc, Gradle) are staged in `tools/<host-triple>/`.
/// - Platform sysroots (Windows SDK, macOS SDK, Android NDK headers) are staged in `sysroots/`.
/// - In-flight downloads are SHA-256 hashed on the fly and staged atomically with `fd-lock`.
pub struct ToolManager {
    cache_dir: PathBuf,
    host_triple: String,
    mirror_url: Option<String>,
    is_offline: bool,
    skip_artifact_verification: bool,
    client: Client,
    cache_sysroots_dir: PathBuf,
    cache_download_dir: PathBuf,
}

impl ToolManager {
    /// Creates a new `ToolManager` configured from the active execution session context.
    pub fn new(env: &SessionExecutionContext) -> Result<Self> {
        let client = crate::core::services::BuildServices::shared_http_client()?;
        Self::new_with_client(env, client)
    }

    /// Creates a new `ToolManager` reusing an existing hardened `reqwest::blocking::Client`.
    pub fn new_with_client(env: &SessionExecutionContext, client: Client) -> Result<Self> {
        let host_triple = env.cargo_session().host_triple();
        let mirror_url = env.manifest_config().toolchain().mirror_url.clone();
        let is_offline =
            env.is_offline() || env.manifest_config().toolchain().is_offline_enforced();
        let skip_artifact_verification = env.skip_artifact_verification();
        let mut mgr = Self::with_cache_dir_and_client(
            env.cache_directory().to_path_buf(),
            host_triple,
            mirror_url,
            is_offline,
            client,
        )?;
        mgr.skip_artifact_verification = skip_artifact_verification;
        Ok(mgr)
    }

    /// Initializes a `ToolManager` with explicit cache path, host triple, and offline policies.
    pub fn with_cache_dir(
        cache_dir: PathBuf,
        host_triple: &str,
        mirror_url: Option<String>,
        is_offline: bool,
    ) -> Result<Self> {
        let client = crate::core::services::BuildServices::shared_http_client()?;
        Self::with_cache_dir_and_client(cache_dir, host_triple, mirror_url, is_offline, client)
    }

    /// Initializes a `ToolManager` with an explicit cache path and a caller-supplied HTTP client.
    ///
    /// Cache subdirectories (`tools/`, `download/`, `sysroots/`, `locks/`) are created lazily
    /// on first download, lock acquisition, or extraction so read-only queries and `--dry-run`
    /// never mutate the filesystem.
    pub fn with_cache_dir_and_client(
        cache_dir: PathBuf,
        host_triple: &str,
        mirror_url: Option<String>,
        is_offline: bool,
        client: Client,
    ) -> Result<Self> {
        let cache_download_dir = cache_dir.join("download");
        let cache_sysroots_dir = cache_dir.join("sysroots");

        Ok(Self {
            cache_dir,
            host_triple: host_triple.to_string(),
            mirror_url,
            is_offline,
            skip_artifact_verification: false,
            client,
            cache_sysroots_dir,
            cache_download_dir,
        })
    }

    pub(crate) fn set_skip_artifact_verification(&mut self, skip: bool) {
        self.skip_artifact_verification = skip;
    }

    /// Computes the canonical installation directory for a catalog artifact under `cache_root`.
    pub fn canonical_install_dir_for_root(
        cache_root: &Path,
        host_triple: &str,
        artifact: &ToolArtifact,
    ) -> PathBuf {
        match artifact.category {
            ToolCategory::Sysroot => cache_root
                .join("sysroots")
                .join(artifact.name.as_ref())
                .join(artifact.version.as_ref()),
            ToolCategory::Ndk => {
                Self::canonical_ndk_dir(cache_root, host_triple, artifact.version.as_ref())
            }
            ToolCategory::PlatformTools if artifact.name.starts_with("platforms/android-") => {
                cache_root.join("Android.sdk").join(artifact.name.as_ref())
            }
            _ => cache_root
                .join("tools")
                .join(host_triple)
                .join(artifact.name.as_ref())
                .join(artifact.version.as_ref()),
        }
    }

    /// Computes the canonical installation directory for an Android NDK version.
    pub fn canonical_ndk_dir(cache_root: &Path, host_triple: &str, version: &str) -> PathBuf {
        cache_root
            .join("tools")
            .join(host_triple)
            .join("ndk")
            .join(version)
    }

    pub fn canonical_install_dir(&self, artifact: &ToolArtifact) -> PathBuf {
        Self::canonical_install_dir_for_root(&self.cache_dir, &self.host_triple, artifact)
    }

    /// Pure disk lookup for an installed catalog artifact without creating directories or HTTP clients.
    pub fn find_installed_in(
        cache_dir: &Path,
        host_triple: &str,
        artifact: &ToolArtifact,
    ) -> Option<PathBuf> {
        let canonical = Self::canonical_install_dir_for_root(cache_dir, host_triple, artifact);
        if canonical.join(".complete").exists() {
            return Some(canonical);
        }

        if artifact.category == ToolCategory::Sysroot {
            let cache_sysroots_dir = cache_dir.join("sysroots");
            let unversioned = cache_sysroots_dir.join(artifact.name.as_ref());
            if unversioned.join(".complete").exists() {
                return Some(unversioned);
            }
            if artifact.name.starts_with("Linux.sysroot-") {
                let generic_sysroot = cache_sysroots_dir.join("Linux.sysroot");
                if generic_sysroot.join(".complete").exists() {
                    return Some(generic_sysroot);
                }
            }
        }

        None
    }

    pub fn find_installed(&self, artifact: &ToolArtifact) -> Option<PathBuf> {
        let canonical = self.canonical_install_dir(artifact);
        if canonical.join(".complete").exists() {
            return Some(canonical);
        }

        if artifact.category == ToolCategory::Sysroot {
            let unversioned = self.cache_sysroots_dir.join(artifact.name.as_ref());
            if unversioned.join(".complete").exists() {
                return Some(unversioned);
            }
            if artifact.name.starts_with("Linux.sysroot-") {
                let generic_sysroot = self.cache_sysroots_dir.join("Linux.sysroot");
                if generic_sysroot.join(".complete").exists() {
                    return Some(generic_sysroot);
                }
            }
        }

        None
    }

    pub fn ensure_tool(&self, artifact: &ToolArtifact) -> Result<PathBuf> {
        if let Some(existing) = self.find_installed(artifact) {
            return Ok(existing);
        }

        let target_dir = self.canonical_install_dir(artifact);
        self.ensure_tool_to_dir(artifact, &target_dir)
    }

    pub fn ensure_tool_to_dir(
        &self,
        artifact: &ToolArtifact,
        target_dir: &Path,
    ) -> Result<PathBuf> {
        if target_dir.join(".complete").exists() {
            return Ok(target_dir.to_path_buf());
        }

        let mirror_base = self.mirror_url.as_deref();
        let download_url = artifact.resolved_url(mirror_base);

        // Enforce fail-closed SHA-256 policy BEFORE checking whether `archive_file` already
        // exists in `<cache>/download/`, preventing pre-existing files from bypassing verification.
        let expected_sha = resolve_verified_digest(
            &artifact.name,
            &download_url,
            Some(artifact.sha256.as_ref()),
            self.skip_artifact_verification,
        )?;

        let lock_dir = self.cache_dir.join("locks");
        let archive_name = artifact.archive_filename();
        let archive_file = self.cache_download_dir.join(archive_name);

        // Serialize archive verification & download across threads and processes.
        super::atomic::with_tool_lock(&lock_dir, &format!("download-{archive_name}"), || {
            if target_dir.join(".complete").exists() {
                return Ok(());
            }
            let mut needs_download = !archive_file.exists();
            if !needs_download && !self.skip_artifact_verification {
                if let Some(expected) = expected_sha {
                    if let Err(err) =
                        super::http::verify_file_digest_streaming(&archive_file, expected)
                    {
                        let _ = std::fs::remove_file(&archive_file);
                        if self.is_offline {
                            anyhow::bail!(
                                "Offline mode: cached archive `{}` failed digest verification: {err}",
                                archive_file.display()
                            );
                        }
                        tracing::warn!(
                            archive = %archive_file.display(),
                            error = %err,
                            "Cached tool archive failed digest verification; re-downloading"
                        );
                        needs_download = true;
                    }
                }
            }

            if needs_download {
                if self.is_offline {
                    anyhow::bail!(
                        "Offline build failed: Required tool `{}` version `{}` is not cached locally.\n\
                         Expected location: {} (or pre-seeded archive: {})\n\
                         Offline mode is enforced via manifest.toml (`toolchain.offline = true`) or `--offline` flag.\n\
                         Please provision this tool on an internet-connected host or pre-seed the cache.",
                        artifact.name,
                        artifact.version,
                        target_dir.display(),
                        archive_file.display()
                    );
                }
                if expected_sha.is_none() {
                    eprintln!(
                        "\x1b[33m⚠️  [crorust] Supply Chain Notice: Verification bypassed for `{}` (--skip-artifact-verification active). Supply chain guarantees are reduced.\x1b[0m",
                        artifact.name
                    );
                }
                std::fs::create_dir_all(&self.cache_download_dir)?;
                let verifier = VerifiableDownload::new(&download_url, expected_sha);
                verifier.download(&self.client, &archive_file)?;
            }
            Ok(())
        })?;

        extract_atomic(
            &archive_file,
            target_dir,
            &lock_dir,
            artifact.name.as_ref(),
            |archive, staging| {
                self.unpack_archive(archive, staging, artifact)?;
                #[cfg(unix)]
                self.apply_unix_permissions(staging, artifact)?;
                for rel_binary in artifact.binary_rel_paths {
                    let binary_path = staging.join(rel_binary);
                    anyhow::ensure!(
                        binary_path.exists(),
                        "Required tool binary `{}` is missing from extracted archive for `{}` at: {}",
                        rel_binary,
                        artifact.name,
                        binary_path.display()
                    );
                }
                Ok(())
            },
        )?;

        self.verify_installed_tool(artifact, target_dir)?;

        Ok(target_dir.to_path_buf())
    }

    /// Explicitly verifies that a tool has been successfully extracted into the cache,
    /// contains the `.complete` sentinel marker, and that all expected binaries exist
    /// on disk and have executable permissions.
    pub fn verify_installed_tool(
        &self,
        artifact: &ToolArtifact,
        installed_dir: &Path,
    ) -> Result<()> {
        anyhow::ensure!(
            installed_dir.is_dir(),
            "Expected tool directory does not exist or is not a directory: {}",
            installed_dir.display()
        );

        let marker = installed_dir.join(".complete");
        anyhow::ensure!(
            marker.is_file(),
            "Missing `.complete` marker in cache directory: {}",
            installed_dir.display()
        );

        for rel_binary in artifact.binary_rel_paths {
            let binary_path = installed_dir.join(rel_binary);
            anyhow::ensure!(
                binary_path.exists(),
                "Required tool binary `{}` is missing from installed cache at: {}",
                rel_binary,
                binary_path.display()
            );

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(metadata) = std::fs::metadata(&binary_path) {
                    let permissions = metadata.permissions();
                    let mode = permissions.mode();
                    if !rel_binary.ends_with(".jar")
                        && !rel_binary.ends_with(".json")
                        && (mode & 0o111) == 0
                    {
                        let mut new_perms = permissions;
                        new_perms.set_mode(mode | 0o755);
                        let _ = std::fs::set_permissions(&binary_path, new_perms);
                    }
                }
            }
        }

        if installed_dir == self.canonical_install_dir(artifact) {
            anyhow::ensure!(
                self.find_installed(artifact).is_some(),
                "Cache lookup `find_installed` failed for `{}` despite physical files existing.",
                artifact.name
            );
        }

        Ok(())
    }

    pub fn ensure_tools_parallel(&self, artifacts: &[&ToolArtifact]) -> Result<Vec<PathBuf>> {
        if artifacts.is_empty() {
            return Ok(Vec::new());
        }

        use rayon::prelude::*;
        artifacts
            .par_iter()
            .map(|artifact| self.ensure_tool(artifact))
            .collect()
    }

    pub fn ensure_dynamic_zip(
        &self,
        name: &str,
        url: &str,
        target_dir: &Path,
        expected_sha256: Option<&str>,
    ) -> Result<()> {
        if target_dir.join(".complete").exists() {
            return Ok(());
        }

        let lock_dir = self.cache_dir.join("locks");
        let archive_name = safe_archive_filename(url, name)?;
        let archive_file = self.cache_download_dir.join(&archive_name);
        let expected_sha =
            resolve_verified_digest(name, url, expected_sha256, self.skip_artifact_verification)?;

        super::atomic::with_tool_lock(&lock_dir, &format!("download-{archive_name}"), || {
            if target_dir.join(".complete").exists() {
                return Ok(());
            }

            let mut needs_download = !archive_file.exists();
            if !needs_download && !self.skip_artifact_verification {
                if let Some(expected) = expected_sha {
                    if let Err(err) =
                        super::http::verify_file_digest_streaming(&archive_file, expected)
                    {
                        let _ = std::fs::remove_file(&archive_file);
                        if self.is_offline {
                            anyhow::bail!(
                                "Offline mode: cached archive `{}` failed digest verification: {err}",
                                archive_file.display()
                            );
                        }
                        tracing::warn!(
                            archive = %archive_file.display(),
                            error = %err,
                            "Cached dynamic archive failed digest verification; re-downloading"
                        );
                        needs_download = true;
                    }
                }
            }

            if needs_download {
                if self.is_offline {
                    anyhow::bail!(
                        "Offline build failed: Required archive `{}` is not cached locally.\n\
                         Expected location: {} (or pre-seeded archive: {})\n\
                         Offline mode is enforced via manifest.toml (`toolchain.offline = true`) or `--offline` flag.",
                        name,
                        target_dir.display(),
                        archive_file.display()
                    );
                }
                if self.skip_artifact_verification {
                    eprintln!(
                        "\x1b[33m⚠️  [crorust] Supply Chain Notice: Verification bypassed for `{}` (--skip-artifact-verification active). Supply chain guarantees are reduced.\x1b[0m",
                        name
                    );
                }
                std::fs::create_dir_all(&self.cache_download_dir)?;
                let verifier = VerifiableDownload::new(url, expected_sha);
                verifier.download(&self.client, &archive_file)?;
            }
            Ok(())
        })?;

        extract_atomic(
            &archive_file,
            target_dir,
            &lock_dir,
            name,
            crorust_common::unpack_archive_stream,
        )?;

        Ok(())
    }

    pub fn unpack_archive(
        &self,
        archive_path: &Path,
        staging_dir: &Path,
        artifact: &ToolArtifact,
    ) -> Result<()> {
        match artifact.archive_kind {
            ArchiveKind::TarGz => {
                let file = BufReader::new(File::open(archive_path)?);
                let gz = flate2::read::GzDecoder::new(file);
                crorust_common::tar_archive::unpack_tar_reader_with_limits(
                    gz,
                    staging_dir,
                    artifact.strip_components,
                    artifact.extraction_policy,
                    crorust_common::ArchiveExtractionLimits::SDK_ARCHIVE,
                )?;
            }
            ArchiveKind::TarZst => {
                let file = BufReader::new(File::open(archive_path)?);
                let zst = Decoder::new(file)?;
                crorust_common::tar_archive::unpack_tar_reader_with_limits(
                    zst,
                    staging_dir,
                    artifact.strip_components,
                    artifact.extraction_policy,
                    crorust_common::ArchiveExtractionLimits::SDK_ARCHIVE,
                )?;
            }
            ArchiveKind::TarXz => {
                let file = BufReader::new(File::open(archive_path)?);
                let xz = xz2::read::XzDecoder::new(file);
                crorust_common::tar_archive::unpack_tar_reader_with_limits(
                    xz,
                    staging_dir,
                    artifact.strip_components,
                    artifact.extraction_policy,
                    crorust_common::ArchiveExtractionLimits::SDK_ARCHIVE,
                )?;
            }
            ArchiveKind::Zip => {
                crorust_common::boundary_archive::unpack_archive_stream_with_strip(
                    archive_path,
                    staging_dir,
                    artifact.strip_components,
                )?;
            }
            ArchiveKind::RawBinary => {
                let rel_path = artifact.binary_rel_paths.first().ok_or_else(|| {
                    anyhow::anyhow!(
                        "RawBinary tool artifact `{}` must declare at least one entry in `binary_rel_paths`",
                        artifact.name
                    )
                })?;
                anyhow::ensure!(
                    !rel_path.is_empty(),
                    "RawBinary tool artifact `{}` has an empty target path in `binary_rel_paths`",
                    artifact.name
                );
                let target_file = staging_dir.join(rel_path);
                if let Some(parent) = target_file.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::copy(archive_path, target_file)?;
            }
        }
        Ok(())
    }

    #[cfg(unix)]
    fn apply_unix_permissions(&self, base_dir: &Path, artifact: &ToolArtifact) -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        for rel_path in artifact.binary_rel_paths {
            let bin = base_dir.join(rel_path);
            if bin.exists() {
                let mut perms = std::fs::metadata(&bin)?.permissions();
                perms.set_mode(0o755);
                std::fs::set_permissions(&bin, perms)?;
            }
        }
        Ok(())
    }
}

/// Extracts a safe local archive filename from `url` (stripping `?query` and `#fragment`),
/// falling back to `fallback` if the URL has no path segment, and rejecting traversal or
/// Windows-illegal characters.
pub(crate) fn safe_archive_filename(url: &str, fallback: &str) -> Result<String> {
    let without_frag = url.split('#').next().unwrap_or(url);
    let without_query = without_frag.split('?').next().unwrap_or(without_frag);
    let candidate = without_query
        .rsplit_once('/')
        .map(|(_, seg)| seg)
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback);
    anyhow::ensure!(
        !candidate.is_empty()
            && candidate != "."
            && candidate != ".."
            && !candidate.contains('/')
            && !candidate.contains('\\')
            && !candidate.contains(':')
            && !candidate.contains('\0'),
        "Unsafe archive filename '{candidate}' derived from URL '{url}'"
    );
    Ok(candidate.to_string())
}

#[cfg_attr(not(feature = "unstable-internals"), allow(unused_imports))]
pub use crorust_common::tar_archive::{
    unpack_tar_archive_with_limits, unpack_tar_archive_with_strip,
};

pub fn extract_any_archive_with_strip(
    archive_path: &Path,
    staging_dir: &Path,
    strip: usize,
    policy: ExtractionPolicy,
) -> Result<()> {
    let mut header = [0u8; 6];
    if let Ok(mut f) = File::open(archive_path) {
        let _ = f.read_exact(&mut header);
    }
    let filename = archive_path
        .file_name()
        .and_then(|f| f.to_str())
        .unwrap_or("");

    if header.starts_with(b"PK\x03\x04") || filename.ends_with(".zip") {
        crorust_common::boundary_archive::unpack_archive_stream_with_strip(
            archive_path,
            staging_dir,
            strip,
        )
    } else if header.starts_with(b"\xfd7zXZ\x00")
        || filename.ends_with(".tar.xz")
        || filename.ends_with(".xz")
    {
        let file = BufReader::new(File::open(archive_path)?);
        let xz = xz2::read::XzDecoder::new(file);
        crorust_common::tar_archive::unpack_tar_reader_with_limits(
            xz,
            staging_dir,
            strip,
            policy,
            crorust_common::ArchiveExtractionLimits::SDK_ARCHIVE,
        )
    } else if header.starts_with(b"\x28\xb5\x2f\xfd")
        || filename.ends_with(".tar.zst")
        || filename.ends_with(".zst")
    {
        let file = BufReader::new(File::open(archive_path)?);
        let zst = Decoder::new(file)?;
        crorust_common::tar_archive::unpack_tar_reader_with_limits(
            zst,
            staging_dir,
            strip,
            policy,
            crorust_common::ArchiveExtractionLimits::SDK_ARCHIVE,
        )
    } else if header.starts_with(b"\x1f\x8b")
        || filename.ends_with(".tar.gz")
        || filename.ends_with(".tgz")
    {
        let file = BufReader::new(File::open(archive_path)?);
        let gz = flate2::read::GzDecoder::new(file);
        crorust_common::tar_archive::unpack_tar_reader_with_limits(
            gz,
            staging_dir,
            strip,
            policy,
            crorust_common::ArchiveExtractionLimits::SDK_ARCHIVE,
        )
    } else {
        // Fallback: try tar archive directly, or zip
        if let Ok(file) = File::open(archive_path) {
            match crorust_common::tar_archive::unpack_tar_reader_with_limits(
                BufReader::new(file),
                staging_dir,
                strip,
                policy,
                crorust_common::ArchiveExtractionLimits::SDK_ARCHIVE,
            ) {
                Ok(()) => return Ok(()),
                Err(err) => {
                    let msg = format!("{err:#}");
                    if msg.contains("Security violation")
                        || msg.contains("path traversal")
                        || msg.contains("escapes extraction root")
                    {
                        return Err(err);
                    }
                }
            }
        }
        crorust_common::boundary_archive::unpack_archive_stream_with_strip(
            archive_path,
            staging_dir,
            strip,
        )
    }
}

pub(crate) fn resolve_verified_digest<'a>(
    label: &str,
    url: &str,
    sha256: Option<&'a str>,
    skip_artifact_verification: bool,
) -> anyhow::Result<Option<&'a str>> {
    match sha256.map(str::trim).filter(|s| !s.is_empty()) {
        Some(digest) => Ok(Some(digest)),
        None if skip_artifact_verification => {
            tracing::warn!(
                "Skipping SHA-256 verification for {label} ({url}): --skip-artifact-verification enabled"
            );
            Ok(None)
        }
        None => {
            let sidecar_hint = if url.starts_with("https://services.gradle.org/distributions/") {
                format!(" Official checksum sidecar: {url}.sha256")
            } else {
                String::new()
            };
            anyhow::bail!(
                "Refusing to download unverified {label} from `{url}` without a pinned SHA-256 digest.{sidecar_hint} \
                 Pin `sha256` / `distribution_sha256` in manifest.toml or pass `--skip-artifact-verification`."
            );
        }
    }
}

#[cfg(test)]
mod security_tests {
    use super::*;
    use std::io::Cursor;
    use tar::Archive;

    fn build_raw_tar_entry(
        path: &str,
        entry_type: tar::EntryType,
        link: Option<&str>,
        data: &[u8],
    ) -> Vec<u8> {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(entry_type);
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        // Write path bytes directly into raw header name field so we can craft adversarial `..` paths
        let raw = header.as_gnu_mut().unwrap();
        let path_bytes = path.as_bytes();
        raw.name[..path_bytes.len()].copy_from_slice(path_bytes);
        if let Some(l) = link {
            let lbytes = l.as_bytes();
            raw.linkname[..lbytes.len()].copy_from_slice(lbytes);
        }
        header.set_cksum();

        let mut out = Vec::new();
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(data);
        let rem = data.len() % 512;
        if rem != 0 {
            out.resize(out.len() + (512 - rem), 0);
        }
        // Two 512-byte zero blocks terminate a tar archive
        out.resize(out.len() + 1024, 0);
        out
    }

    #[test]
    fn test_tar_rejects_post_strip_parent_dir_and_escaping_links() -> Result<()> {
        let dir = tempfile::tempdir()?;

        // Case A: post-strip `..` traversal
        let tar_bytes = build_raw_tar_entry(
            "top/../../escaped.txt",
            tar::EntryType::Regular,
            None,
            b"evil",
        );
        let mut archive = Archive::new(Cursor::new(tar_bytes));
        let err = unpack_tar_archive_with_strip(
            &mut archive,
            &dir.path().join("stage_a"),
            1,
            ExtractionPolicy::default(),
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("Security violation"),
            "unexpected error for Case A: {err}"
        );

        // Case B: escaping symlink
        let sym_bytes = build_raw_tar_entry(
            "top/link",
            tar::EntryType::Symlink,
            Some("../../etc/passwd"),
            b"",
        );
        let mut sym_archive = Archive::new(Cursor::new(sym_bytes));
        let err = unpack_tar_archive_with_strip(
            &mut sym_archive,
            &dir.path().join("stage_b"),
            1,
            ExtractionPolicy::default(),
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("Security violation"),
            "unexpected error for Case B: {err}"
        );

        // Case C: escaping hardlink
        let hlink_bytes = build_raw_tar_entry(
            "top/hlink",
            tar::EntryType::Link,
            Some("top/../../outside"),
            b"",
        );
        let mut hlink_archive = Archive::new(Cursor::new(hlink_bytes));
        let err = unpack_tar_archive_with_strip(
            &mut hlink_archive,
            &dir.path().join("stage_c"),
            1,
            ExtractionPolicy::default(),
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("Security violation"),
            "unexpected error for Case C: {err}"
        );

        Ok(())
    }

    #[test]
    fn test_verify_installed_tool_accepts_custom_target_dir() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mgr = ToolManager::with_cache_dir(
            dir.path().to_path_buf(),
            "x86_64-unknown-linux-gnu",
            None,
            true,
        )?;
        let artifact = ToolArtifact {
            category: ToolCategory::PlatformTools,
            name: std::borrow::Cow::Borrowed("platforms/android-dynamic"),
            version: std::borrow::Cow::Borrowed("36"),
            url: std::borrow::Cow::Borrowed("https://example.invalid/platform-36.zip"),
            sha256: std::borrow::Cow::Borrowed(""),
            archive_kind: ArchiveKind::Zip,
            strip_components: 1,
            binary_rel_paths: &["android.jar"],
            extraction_policy: ExtractionPolicy::default(),
        };

        let custom_dir = dir
            .path()
            .join("Android.sdk")
            .join("platforms")
            .join("android-36");
        std::fs::create_dir_all(&custom_dir)?;
        std::fs::write(custom_dir.join(".complete"), b"ok")?;
        std::fs::write(custom_dir.join("android.jar"), b"jar")?;

        mgr.verify_installed_tool(&artifact, &custom_dir)?;

        // Missing binary must still fail
        std::fs::remove_file(custom_dir.join("android.jar"))?;
        assert!(mgr.verify_installed_tool(&artifact, &custom_dir).is_err());

        Ok(())
    }

    #[test]
    fn test_tar_bomb_and_symlink_over_dir_rejected() -> Result<()> {
        let dir = tempfile::tempdir()?;

        // 1. TAR bomb exceeding max_entry_bytes must error and delete partial file
        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            let payload = vec![0u8; 32 * 1024];
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(payload.len() as u64);
            hdr.set_mode(0o6755);
            hdr.set_cksum();
            builder.append_data(&mut hdr, "huge.bin", &payload[..])?;
            builder.finish()?;
        }
        let limits = crorust_common::ArchiveExtractionLimits {
            max_entry_bytes: 4096,
            max_total_bytes: 8192,
            max_entries: 16,
        };
        let stage_bomb = dir.path().join("stage_bomb");
        let mut archive = Archive::new(Cursor::new(&tar_buf));
        let err = unpack_tar_archive_with_limits(
            &mut archive,
            &stage_bomb,
            0,
            ExtractionPolicy::default(),
            limits,
        )
        .unwrap_err();
        assert!(err.to_string().contains("exceeded extraction byte limit"));
        assert!(!stage_bomb.join("huge.bin").exists());

        // 2. Deferred TAR symlink conflicting with existing directory must be rejected
        let mut sym_tar = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut sym_tar);
            let mut fhdr = tar::Header::new_gnu();
            fhdr.set_size(4);
            fhdr.set_mode(0o644);
            fhdr.set_cksum();
            builder.append_data(&mut fhdr, "real_dir/file.txt", &b"data"[..])?;

            let mut shdr = tar::Header::new_gnu();
            shdr.set_entry_type(tar::EntryType::Symlink);
            shdr.set_size(0);
            shdr.set_mode(0o777);
            builder.append_link(&mut shdr, "real_dir", "other")?;
            builder.finish()?;
        }
        let stage_sym = dir.path().join("stage_sym");
        let mut sym_archive = Archive::new(Cursor::new(&sym_tar));
        let err = unpack_tar_archive_with_limits(
            &mut sym_archive,
            &stage_sym,
            0,
            ExtractionPolicy::default(),
            crorust_common::ArchiveExtractionLimits::DEFAULT,
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("conflicts with an already-extracted directory"),
            "unexpected error: {err}"
        );
        assert!(stage_sym.join("real_dir/file.txt").is_file());
        Ok(())
    }

    #[test]
    fn test_unpack_raw_binary_rejects_empty_binary_rel_paths() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mgr = ToolManager::with_cache_dir(
            dir.path().to_path_buf(),
            "x86_64-unknown-linux-gnu",
            None,
            true,
        )?;
        let raw_file = dir.path().join("tool.bin");
        std::fs::write(&raw_file, b"binary-payload")?;
        let staging = dir.path().join("staging");
        std::fs::create_dir_all(&staging)?;

        // Empty `binary_rel_paths` must return an error instead of panicking on index 0.
        let empty_paths_artifact = ToolArtifact {
            category: ToolCategory::PlatformTools,
            name: std::borrow::Cow::Borrowed("empty-raw"),
            version: std::borrow::Cow::Borrowed("1.0"),
            url: std::borrow::Cow::Borrowed("https://example.invalid/tool.bin"),
            sha256: std::borrow::Cow::Borrowed(""),
            archive_kind: ArchiveKind::RawBinary,
            strip_components: 0,
            binary_rel_paths: &[],
            extraction_policy: ExtractionPolicy::default(),
        };
        let err = mgr
            .unpack_archive(&raw_file, &staging, &empty_paths_artifact)
            .expect_err("RawBinary with empty binary_rel_paths must error");
        assert!(
            err.to_string().contains("binary_rel_paths"),
            "unexpected error: {err}"
        );

        // An empty string entry must also be rejected cleanly.
        let blank_path_artifact = ToolArtifact {
            binary_rel_paths: &[""],
            ..empty_paths_artifact
        };
        let err = mgr
            .unpack_archive(&raw_file, &staging, &blank_path_artifact)
            .expect_err("RawBinary with blank target path must error");
        assert!(
            err.to_string().contains("empty target path"),
            "unexpected error: {err}"
        );

        Ok(())
    }

    #[test]
    fn test_sec01_ensure_tool_to_dir_fails_closed_when_archive_preexists_without_sha256(
    ) -> Result<()> {
        let dir = tempfile::tempdir()?;
        let download_dir = dir.path().join("download");
        std::fs::create_dir_all(&download_dir)?;
        std::fs::write(download_dir.join("foo.zip"), b"preexisting-unverified")?;

        let mgr = ToolManager::with_cache_dir(
            dir.path().to_path_buf(),
            "x86_64-unknown-linux-gnu",
            None,
            false,
        )?;
        let artifact = ToolArtifact {
            category: ToolCategory::PlatformTools,
            name: std::borrow::Cow::Borrowed("foo"),
            version: std::borrow::Cow::Borrowed("1.0"),
            url: std::borrow::Cow::Borrowed("https://example.invalid/foo.zip"),
            sha256: std::borrow::Cow::Borrowed(""),
            archive_kind: ArchiveKind::Zip,
            strip_components: 0,
            binary_rel_paths: &[],
            extraction_policy: ExtractionPolicy::default(),
        };

        let target = dir.path().join("out-foo");
        let err = mgr
            .ensure_tool_to_dir(&artifact, &target)
            .expect_err("ensure_tool_to_dir must fail closed even when archive already exists");
        assert!(
            err.to_string().contains("without a pinned SHA-256"),
            "unexpected error: {err:#}"
        );
        Ok(())
    }
}
