use crate::boundary_archive::{
    ensure_no_symlink_ancestors, materialize_deferred_symlinks, ArchiveExtractionLimits,
    ArchiveSecurityError, ExtractionLimitTracker,
};
use crate::path::is_path_contained;
use anyhow::{Context, Result};
use std::io::Read;
use std::path::{Path, PathBuf};
use tar::Archive;

/// Controls platform-specific filtering and link handling during TAR extraction.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ExtractionPolicy {
    pub skip_symlinks_on_non_linux: bool,
    /// When `true`, skips TAR entries whose path contains `:` (e.g. Perl manpages like
    /// `B::Xref.3pm`) deterministically across Linux, macOS, and Windows so extracted
    /// SDK trees stay identical across hosts while keeping NTFS ADS rejection intact.
    pub skip_colon_entries: bool,
    /// When `true`, any symbolic link or hard link entry is rejected as a security violation.
    pub reject_links: bool,
}

impl ExtractionPolicy {
    /// Strict policy for template and untrusted archives that must never contain symlinks or hardlinks.
    pub const fn strict_no_links() -> Self {
        Self {
            skip_symlinks_on_non_linux: false,
            skip_colon_entries: false,
            reject_links: true,
        }
    }

    /// Sets whether symlinks are skipped on non-Linux hosts.
    pub const fn with_skip_symlinks_on_non_linux(mut self, skip: bool) -> Self {
        self.skip_symlinks_on_non_linux = skip;
        self
    }

    /// Sets whether entries containing `:` are skipped deterministically on all hosts.
    pub const fn with_skip_colon_entries(mut self, skip: bool) -> Self {
        self.skip_colon_entries = skip;
        self
    }

    /// Sets whether symlink and hardlink entries are rejected as security violations.
    pub const fn with_reject_links(mut self, reject: bool) -> Self {
        self.reject_links = reject;
        self
    }
}

/// Validates that a TAR entry path is strictly relative with no `..`, root, or prefix components.
pub fn validate_safe_relative_tar_path(path: &Path) -> Result<PathBuf> {
    crorust_path_policy::validate_safe_relative_tar_path(path)
        .map_err(|err| anyhow::Error::new(ArchiveSecurityError::from(err)))
}

/// Streams regular files from a TAR reader with strict traversal, entry-type, entry-count,
/// per-entry byte cap, and total byte cap enforcement. Rejects symlinks, hardlinks, and device nodes.
pub fn for_each_safe_tar_entry<R, F>(
    reader: R,
    limits: ArchiveExtractionLimits,
    mut on_file: F,
) -> Result<()>
where
    R: Read,
    F: FnMut(&Path, Vec<u8>, u32) -> Result<()>,
{
    let stream_cap = limits
        .max_total_bytes
        .saturating_mul(2)
        .max(16 * 1024 * 1024);
    let mut archive = Archive::new(reader.take(stream_cap));
    let mut tracker = ExtractionLimitTracker::new(limits);

    for entry_res in archive.entries().context("Failed reading TAR entries")? {
        let entry = entry_res.context("Failed parsing TAR entry header")?;
        tracker.record_entry("TAR archive")?;

        let etype = entry.header().entry_type();
        if etype.is_dir()
            || matches!(
                etype,
                tar::EntryType::XGlobalHeader
                    | tar::EntryType::XHeader
                    | tar::EntryType::GNULongName
                    | tar::EntryType::GNULongLink
            )
        {
            continue;
        }
        if !etype.is_file() {
            return Err(anyhow::Error::new(ArchiveSecurityError(format!(
                "TAR template archive contains unsupported non-file entry type {:?}",
                etype
            ))));
        }

        let raw_path = entry
            .path()
            .context("Failed reading TAR entry path")?
            .into_owned();
        let clean_rel = validate_safe_relative_tar_path(&raw_path)?;
        // Windows TAR builders often emit mode 0; fall back to 0o644 so files stay readable.
        let mode = entry
            .header()
            .mode()
            .ok()
            .filter(|&m| (m & 0o0777) != 0)
            .unwrap_or(0o644);

        let cap = tracker.remaining_entry_cap("TAR archive")?;
        let mut buf = Vec::new();
        let mut limited = entry.take(cap.saturating_add(1));
        limited
            .read_to_end(&mut buf)
            .with_context(|| format!("Failed reading TAR entry '{}'", clean_rel.display()))?;

        if (buf.len() as u64) > cap {
            return Err(anyhow::Error::new(ArchiveSecurityError(format!(
                "TAR entry '{}' exceeds safety limit ({} bytes)",
                clean_rel.display(),
                cap
            ))));
        }
        tracker.record_bytes(buf.len() as u64, "TAR archive")?;
        on_file(&clean_rel, buf, mode)?;
    }

    Ok(())
}

/// Unpacks a TAR stream into `staging_dir` using default `SDK_ARCHIVE` limits, wrapping
/// `reader` in a decompressed-stream byte budget before handing it to the TAR parser.
pub fn unpack_tar_reader_with_strip<R: Read>(
    reader: R,
    staging_dir: &Path,
    strip: usize,
    policy: ExtractionPolicy,
) -> Result<()> {
    unpack_tar_reader_with_limits(
        reader,
        staging_dir,
        strip,
        policy,
        ArchiveExtractionLimits::SDK_ARCHIVE,
    )
}

/// Unpacks a TAR stream into `staging_dir` under `policy` and `limits`, wrapping `reader`
/// in a decompressed-stream byte budget so PAX / GNU long-name metadata bombs cannot
/// allocate unbounded memory before the entry loop runs.
pub fn unpack_tar_reader_with_limits<R: Read>(
    reader: R,
    staging_dir: &Path,
    strip: usize,
    policy: ExtractionPolicy,
    limits: ArchiveExtractionLimits,
) -> Result<()> {
    let stream_cap = limits
        .max_total_bytes
        .saturating_mul(2)
        .max(16 * 1024 * 1024);
    let mut archive = Archive::new(reader.take(stream_cap));
    unpack_tar_archive_inner(&mut archive, staging_dir, strip, policy, limits)
}

/// Unpacks a TAR archive into `staging_dir` under explicit `policy` and `limits`, enforcing
/// traversal containment, symlink ancestor verification, entry/byte caps, and deferred link
/// validation.
fn unpack_tar_archive_inner<R: Read>(
    archive: &mut Archive<R>,
    staging_dir: &Path,
    strip: usize,
    policy: ExtractionPolicy,
    limits: ArchiveExtractionLimits,
) -> Result<()> {
    std::fs::create_dir_all(staging_dir).with_context(|| {
        format!(
            "Failed creating TAR staging directory `{}`",
            staging_dir.display()
        )
    })?;
    let canonical_staging = dunce::canonicalize(staging_dir).with_context(|| {
        format!(
            "Failed canonicalizing TAR staging directory `{}`",
            staging_dir.display()
        )
    })?;

    let skip_symlinks = policy.skip_symlinks_on_non_linux && !cfg!(target_os = "linux");
    let skip_colons = policy.skip_colon_entries;
    let mut deferred_symlinks: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut deferred_hardlinks: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut tracker = ExtractionLimitTracker::new(limits);

    for entry in archive.entries()? {
        tracker.record_entry("TAR archive")?;

        let mut entry = entry?;
        let entry_type = entry.header().entry_type();
        let path = entry.path()?.into_owned();

        if policy.reject_links
            && matches!(entry_type, tar::EntryType::Symlink | tar::EntryType::Link)
        {
            return Err(anyhow::Error::new(ArchiveSecurityError(format!(
                "TAR archive contains disallowed link entry '{}' ({:?})",
                path.display(),
                entry_type
            ))));
        }
        if skip_symlinks && entry_type == tar::EntryType::Symlink {
            continue;
        }
        if matches!(
            entry_type,
            tar::EntryType::Char | tar::EntryType::Block | tar::EntryType::Fifo
        ) {
            return Err(anyhow::Error::new(ArchiveSecurityError(format!(
                "Rejected special device/FIFO entry '{}'",
                path.display()
            ))));
        }
        if skip_colons {
            if let Some(s) = path.to_str() {
                if s.contains(':') {
                    continue;
                }
            }
        }
        let clean_path = match crorust_path_policy::validate_safe_relative_tar_path(&path) {
            Ok(clean) => clean,
            Err(crorust_path_policy::PathPolicyError::EmptyPath { .. }) if entry_type.is_dir() => {
                // Benign top-level "." directory entry emitted by `tar -cf archive.tar .`
                continue;
            }
            Err(err) => {
                return Err(anyhow::Error::new(ArchiveSecurityError::from(err)));
            }
        };
        let stripped_path: PathBuf = clean_path.components().skip(strip).collect();
        if stripped_path.as_os_str().is_empty() {
            continue;
        }
        let link_target =
            if entry_type == tar::EntryType::Symlink || entry_type == tar::EntryType::Link {
                Some(
                    entry
                        .link_name()?
                        .ok_or_else(|| {
                            anyhow::Error::new(ArchiveSecurityError(format!(
                                "TAR link entry `{}` is missing a link target",
                                path.display()
                            )))
                        })?
                        .into_owned(),
                )
            } else {
                None
            };

        let out_path = canonical_staging.join(&stripped_path);
        if let Some(parent) = out_path.parent() {
            ensure_no_symlink_ancestors(&canonical_staging, parent)?;
            std::fs::create_dir_all(parent)?;
            let canon_parent = dunce::canonicalize(parent).with_context(|| {
                format!(
                    "Failed canonicalizing TAR parent directory `{}`",
                    parent.display()
                )
            })?;
            if !is_path_contained(&canon_parent, &canonical_staging) {
                return Err(anyhow::Error::new(ArchiveSecurityError(format!(
                    "TAR entry `{}` escapes staging directory `{}`",
                    path.display(),
                    canonical_staging.display()
                ))));
            }
        }

        if let Ok(meta) = std::fs::symlink_metadata(&out_path) {
            if meta.file_type().is_symlink() {
                return Err(anyhow::Error::new(ArchiveSecurityError(format!(
                    "TAR destination `{}` is a pre-existing symlink",
                    out_path.display()
                ))));
            }
        }

        if entry_type.is_dir() {
            std::fs::create_dir_all(&out_path)?;
        } else if entry_type == tar::EntryType::Symlink {
            if let Some(target) = link_target {
                deferred_symlinks.push((out_path, target));
            }
        } else if entry_type == tar::EntryType::Link {
            if let Some(target) = link_target {
                deferred_hardlinks.push((out_path, target));
            }
        } else if entry_type.is_file() {
            let effective_cap = tracker.remaining_entry_cap("TAR archive")?;

            let entry_mode = entry.header().mode().ok();
            let mut out_file = crate::fs::create_file_nofollow(&out_path).with_context(|| {
                format!(
                    "Failed creating TAR extracted file `{}`",
                    out_path.display()
                )
            })?;
            let copied = std::io::copy(
                &mut (&mut entry).take(effective_cap.saturating_add(1)),
                &mut out_file,
            )?;
            if copied > effective_cap {
                drop(out_file);
                let _ = std::fs::remove_file(&out_path);
                return Err(anyhow::Error::new(ArchiveSecurityError(format!(
                    "TAR entry '{}' exceeded extraction byte limit ({} > {} bytes)",
                    path.display(),
                    copied,
                    effective_cap
                ))));
            }
            tracker.record_bytes(copied, "TAR archive")?;

            #[cfg(unix)]
            if let Some(mode) = entry_mode {
                use std::os::unix::fs::PermissionsExt;
                // Strictly mask out SUID/SGID/sticky bits; skip mode 0 (e.g. Windows-created
                // archives) so the file keeps its OS umask default instead of becoming 0000.
                let safe_mode = mode & 0o0777;
                if safe_mode != 0 {
                    out_file
                        .set_permissions(std::fs::Permissions::from_mode(safe_mode))
                        .with_context(|| {
                            format!("Failed setting permissions on `{}`", out_path.display())
                        })?;
                }
            }
            #[cfg(not(unix))]
            let _ = entry_mode;
        } else if entry_type == tar::EntryType::XGlobalHeader
            || entry_type == tar::EntryType::XHeader
            || entry_type == tar::EntryType::GNULongName
            || entry_type == tar::EntryType::GNULongLink
        {
            continue;
        } else {
            return Err(anyhow::Error::new(ArchiveSecurityError(format!(
                "Rejected unsupported TAR entry type {:?} for '{}'",
                entry_type,
                path.display()
            ))));
        }
    }

    for (hardlink_path, target_rel) in deferred_hardlinks {
        let clean_target = validate_safe_relative_tar_path(&target_rel)?;
        let stripped_target: PathBuf = clean_target.components().skip(strip).collect();
        if stripped_target.as_os_str().is_empty() {
            return Err(anyhow::Error::new(ArchiveSecurityError(format!(
                "TAR hardlink target `{}` became empty after stripping {} component(s)",
                target_rel.display(),
                strip
            ))));
        }
        let resolved_target = canonical_staging.join(&stripped_target);
        if let Some(target_parent) = resolved_target.parent() {
            ensure_no_symlink_ancestors(&canonical_staging, target_parent)?;
        }
        match dunce::canonicalize(&resolved_target) {
            Ok(canon_target) => {
                if !is_path_contained(&canon_target, &canonical_staging) {
                    return Err(anyhow::Error::new(ArchiveSecurityError(format!(
                        "TAR hardlink target `{}` escapes staging directory",
                        canon_target.display()
                    ))));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "Failed canonicalizing TAR hardlink target `{}`",
                        resolved_target.display()
                    )
                });
            }
        }
        if let Some(parent) = hardlink_path.parent() {
            ensure_no_symlink_ancestors(&canonical_staging, parent)?;
            std::fs::create_dir_all(parent)?;
        }
        if let Ok(meta) = std::fs::symlink_metadata(&hardlink_path) {
            if meta.file_type().is_dir() {
                return Err(anyhow::Error::new(ArchiveSecurityError(format!(
                    "TAR hardlink `{}` conflicts with existing directory",
                    hardlink_path.display()
                ))));
            }
            if meta.file_type().is_symlink() {
                return Err(anyhow::Error::new(ArchiveSecurityError(format!(
                    "TAR hardlink `{}` refuses to overwrite existing symlink",
                    hardlink_path.display()
                ))));
            }
            if let Err(err) = std::fs::remove_file(&hardlink_path) {
                if err.kind() != std::io::ErrorKind::NotFound {
                    return Err(err).with_context(|| {
                        format!(
                            "Failed removing existing file at TAR hardlink destination `{}`",
                            hardlink_path.display()
                        )
                    });
                }
            }
        }
        if let Ok(meta) = std::fs::symlink_metadata(&resolved_target) {
            if !meta.file_type().is_file() {
                return Err(anyhow::Error::new(ArchiveSecurityError(format!(
                    "Rejected hardlink to non-regular target '{}'",
                    resolved_target.display()
                ))));
            }
            if std::fs::hard_link(&resolved_target, &hardlink_path).is_err() {
                let src_len = meta.len();
                tracker.check_additional_total_bytes(src_len, "TAR hardlink copy")?;
                std::fs::copy(&resolved_target, &hardlink_path)?;
                tracker.record_bytes(src_len, "TAR hardlink copy")?;
            }
        } else {
            tracing::warn!(
                "Hardlink target missing in archive: `{}` -> `{}` (skipped)",
                hardlink_path.display(),
                resolved_target.display()
            );
        }
    }

    let pending_symlinks: Vec<(PathBuf, PathBuf)> = deferred_symlinks
        .into_iter()
        .map(|(link_path, target_rel)| (target_rel, link_path))
        .collect();
    materialize_deferred_symlinks(
        &canonical_staging,
        &pending_symlinks,
        &mut tracker,
        "TAR symlink copy",
    )?;

    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn test_tar_zero_mode_keeps_readable_permissions() -> Result<()> {
        let mut tar_bytes = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_bytes);
            let payload = b"tar-zero-mode-content";
            let mut header = tar::Header::new_gnu();
            header.set_size(payload.len() as u64);
            header.set_mode(0);
            header.set_entry_type(tar::EntryType::Regular);
            header.set_cksum();
            builder.append_data(&mut header, "zero.txt", &payload[..])?;
            builder.finish()?;
        }

        let out_dir = tempfile::tempdir()?;
        let mut archive = tar::Archive::new(std::io::Cursor::new(tar_bytes));
        unpack_tar_archive_inner(
            &mut archive,
            out_dir.path(),
            0,
            ExtractionPolicy::default(),
            ArchiveExtractionLimits::default(),
        )?;

        let extracted = out_dir.path().join("zero.txt");
        let mode = std::fs::metadata(&extracted)?.permissions().mode() & 0o777;
        assert_ne!(mode, 0, "mode 0 TAR entry must not produce a 0000 file");
        assert_eq!(std::fs::read(&extracted)?, b"tar-zero-mode-content");
        Ok(())
    }
}

#[cfg(test)]
mod stream_budget_tests {
    use super::*;
    use std::io::{self, Read};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// Tracks how many bytes the TAR parser pulls from a possibly unbounded stream.
    struct CountingReader<R> {
        inner: R,
        bytes_read: Arc<AtomicUsize>,
    }

    impl<R: Read> Read for CountingReader<R> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.inner.read(buf)?;
            self.bytes_read.fetch_add(n, Ordering::Relaxed);
            Ok(n)
        }
    }

    #[test]
    fn test_pax_metadata_bomb_is_stream_capped() -> Result<()> {
        const PAX_BODY_LEN: u64 = 20 * 1024 * 1024;

        // A PAX extended header (`typeflag = b'x'`) whose metadata body is 20 MiB. The tar
        // crate reads the entire metadata body before yielding the next entry, so without a
        // stream budget a tiny compressed archive can expand into unbounded memory here.
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::XHeader);
        header.set_size(PAX_BODY_LEN);
        header.set_mode(0o644);
        header.set_path("PaxHeaders/entry")?;
        header.set_cksum();
        let prefix = header.as_bytes().to_vec();

        let limits = ArchiveExtractionLimits {
            max_entry_bytes: 256 * 1024,
            max_total_bytes: 1024 * 1024,
            max_entries: 8,
        };
        let stream_cap = limits
            .max_total_bytes
            .saturating_mul(2)
            .max(16 * 1024 * 1024);

        // Endless stream after the header: reading the full 20 MiB metadata body would be
        // possible, so the only bound is the decompressed-stream cap under test.
        let bytes_read = Arc::new(AtomicUsize::new(0));
        let reader = CountingReader {
            inner: io::Cursor::new(prefix).chain(io::repeat(0u8)),
            bytes_read: Arc::clone(&bytes_read),
        };

        let staging = tempfile::tempdir()?;
        let result = unpack_tar_reader_with_limits(
            reader,
            staging.path(),
            0,
            ExtractionPolicy::default(),
            limits,
        );
        assert!(
            result.is_err(),
            "PAX metadata larger than the decompressed-stream budget must fail"
        );

        let consumed = bytes_read.load(Ordering::Relaxed) as u64;
        assert!(
            consumed <= stream_cap,
            "TAR reader consumed {consumed} bytes, exceeding the stream cap of {stream_cap} bytes"
        );
        assert!(
            consumed < PAX_BODY_LEN,
            "stream cap must stop the reader before the full {PAX_BODY_LEN}-byte PAX body is consumed"
        );
        Ok(())
    }

    #[test]
    fn test_f15_for_each_safe_tar_entry_skips_pax_headers() -> Result<()> {
        let mut tar_bytes = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_bytes);
            // Emit a PAX global header (`g`) followed by a regular file.
            let mut pax_hdr = tar::Header::new_ustar();
            pax_hdr.set_entry_type(tar::EntryType::XGlobalHeader);
            let pax_body = b"15 comment=hi\n";
            pax_hdr.set_size(pax_body.len() as u64);
            pax_hdr.set_mode(0o644);
            pax_hdr.set_cksum();
            builder.append_data(&mut pax_hdr, "pax_global_header", &pax_body[..])?;

            let payload = b"hello-pax";
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(payload.len() as u64);
            hdr.set_mode(0o644);
            hdr.set_entry_type(tar::EntryType::Regular);
            hdr.set_cksum();
            builder.append_data(&mut hdr, "src/main.rs", &payload[..])?;
            builder.finish()?;
        }

        let mut seen = Vec::new();
        for_each_safe_tar_entry(
            std::io::Cursor::new(tar_bytes),
            ArchiveExtractionLimits::TEMPLATE_ARCHIVE,
            |rel, bytes, _mode| {
                seen.push((rel.to_path_buf(), bytes));
                Ok(())
            },
        )?;
        assert_eq!(
            seen,
            vec![(PathBuf::from("src/main.rs"), b"hello-pax".to_vec())]
        );
        Ok(())
    }

    #[test]
    fn test_skip_colon_entries_skips_perl_manpage_on_all_oses() -> Result<()> {
        let mut tar_bytes = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_bytes);
            for (name, body) in [
                ("sdk/share/man/man3/B::Xref.3pm", &b"manpage"[..]),
                ("sdk/include/ok.h", &b"header"[..]),
            ] {
                let mut hdr = tar::Header::new_gnu();
                hdr.set_size(body.len() as u64);
                hdr.set_mode(0o644);
                hdr.set_entry_type(tar::EntryType::Regular);
                hdr.set_cksum();
                builder.append_data(&mut hdr, name, body)?;
            }
            builder.finish()?;
        }

        let dir = tempfile::tempdir()?;
        let policy = ExtractionPolicy::default().with_skip_colon_entries(true);
        unpack_tar_reader_with_strip(std::io::Cursor::new(tar_bytes), dir.path(), 1, policy)?;
        assert!(dir.path().join("include/ok.h").is_file());
        assert!(!dir.path().join("share/man/man3/B::Xref.3pm").exists());
        Ok(())
    }
}
