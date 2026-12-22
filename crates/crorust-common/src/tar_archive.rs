use crate::boundary_archive::{
    ensure_no_symlink_ancestors, validate_contained_symlink_target,
    verify_extracted_symlinks_contained, ArchiveExtractionLimits, ArchiveSecurityError,
};
use crate::path::is_path_contained;
use anyhow::{Context, Result};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use tar::Archive;

/// Controls platform-specific filtering and link handling during TAR extraction.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ExtractionPolicy {
    pub skip_symlinks_on_non_linux: bool,
    pub skip_colons_on_windows: bool,
    /// When `true`, any symbolic link or hard link entry is rejected as a security violation.
    pub reject_links: bool,
}

impl ExtractionPolicy {
    /// Strict policy for template and untrusted archives that must never contain symlinks or hardlinks.
    pub const fn strict_no_links() -> Self {
        Self {
            skip_symlinks_on_non_linux: false,
            skip_colons_on_windows: false,
            reject_links: true,
        }
    }
}

/// Validates that a TAR entry path is strictly relative with no `..`, root, or prefix components.
pub fn validate_safe_relative_tar_path(path: &Path) -> Result<PathBuf> {
    let mut clean = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Normal(seg) => clean.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(anyhow::Error::new(ArchiveSecurityError(format!(
                    "TAR entry '{}' escapes destination root",
                    path.display()
                ))));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(anyhow::Error::new(ArchiveSecurityError(format!(
            "TAR entry '{}' resolves to empty path",
            path.display()
        ))));
    }
    Ok(clean)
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
    let mut entry_count: usize = 0;
    let mut total_bytes: u64 = 0;

    for entry_res in archive.entries().context("Failed reading TAR entries")? {
        let entry = entry_res.context("Failed parsing TAR entry header")?;
        entry_count += 1;
        if entry_count > limits.max_entries {
            return Err(anyhow::Error::new(ArchiveSecurityError(format!(
                "TAR archive exceeds safety limit of {} entries",
                limits.max_entries
            ))));
        }

        let etype = entry.header().entry_type();
        if etype.is_dir() {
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

        let remaining = limits.max_total_bytes.saturating_sub(total_bytes);
        let cap = limits.max_entry_bytes.min(remaining);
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
        total_bytes = total_bytes.saturating_add(buf.len() as u64);
        on_file(&clean_rel, buf, mode)?;
    }

    Ok(())
}

/// Unpacks a TAR archive into `staging_dir` using default `SDK_ARCHIVE` limits.
pub fn unpack_tar_archive_with_strip<R: Read>(
    archive: &mut Archive<R>,
    staging_dir: &Path,
    strip: usize,
    policy: ExtractionPolicy,
) -> Result<()> {
    unpack_tar_archive_with_limits(
        archive,
        staging_dir,
        strip,
        policy,
        ArchiveExtractionLimits::SDK_ARCHIVE,
    )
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
    unpack_tar_archive_with_limits(&mut archive, staging_dir, strip, policy, limits)
}

/// Sums regular file sizes under `path`, stopping early with `ArchiveSecurityError` if the
/// accumulated size exceeds `remaining_budget`.
fn measure_copy_bytes_within_budget(path: &Path, remaining_budget: u64) -> Result<u64> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_file() {
        let len = meta.len();
        if len > remaining_budget {
            return Err(anyhow::Error::new(ArchiveSecurityError(format!(
                "TAR link copy fallback for '{}' ({len} bytes) exceeds remaining byte budget ({remaining_budget} bytes)",
                path.display()
            ))));
        }
        return Ok(len);
    }
    if meta.file_type().is_dir() {
        let mut total: u64 = 0;
        for entry in walkdir::WalkDir::new(path).follow_links(false) {
            let entry = entry?;
            if entry.file_type().is_file() {
                let len = entry.metadata()?.len();
                total = total.checked_add(len).ok_or_else(|| {
                    anyhow::Error::new(ArchiveSecurityError(
                        "TAR link copy fallback byte count overflow".into(),
                    ))
                })?;
                if total > remaining_budget {
                    return Err(anyhow::Error::new(ArchiveSecurityError(format!(
                        "TAR directory link copy fallback for '{}' exceeds remaining byte budget ({remaining_budget} bytes)",
                        path.display()
                    ))));
                }
            }
        }
        return Ok(total);
    }
    Ok(0)
}

/// Unpacks a TAR archive into `staging_dir` under explicit `policy` and `limits`, enforcing
/// traversal containment, symlink ancestor verification, entry/byte caps, and deferred link
/// validation.
pub fn unpack_tar_archive_with_limits<R: Read>(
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
    let skip_colons = policy.skip_colons_on_windows && cfg!(target_os = "windows");
    let mut deferred_symlinks: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut deferred_hardlinks: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut entry_count: usize = 0;
    let mut total_extracted: u64 = 0;

    for entry in archive.entries()? {
        entry_count += 1;
        if entry_count > limits.max_entries {
            return Err(anyhow::Error::new(ArchiveSecurityError(format!(
                "TAR archive entry count exceeded limit {}",
                limits.max_entries
            ))));
        }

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
        let mut stripped_path = PathBuf::new();
        for comp in path.components().skip(strip) {
            match comp {
                Component::Normal(seg) => stripped_path.push(seg),
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(anyhow::Error::new(ArchiveSecurityError(format!(
                        "unsafe TAR entry path `{}` after stripping {} component(s)",
                        path.display(),
                        strip
                    ))));
                }
            }
        }
        if stripped_path.as_os_str().is_empty() {
            continue;
        }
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
            if let Some(target) = entry.link_name()? {
                deferred_symlinks.push((out_path, target.into_owned()));
            }
        } else if entry_type == tar::EntryType::Link {
            if let Some(target) = entry.link_name()? {
                deferred_hardlinks.push((out_path, target.into_owned()));
            }
        } else {
            let remaining_total = limits
                .max_total_bytes
                .checked_sub(total_extracted)
                .ok_or_else(|| {
                    anyhow::Error::new(ArchiveSecurityError(format!(
                        "TAR archive total extracted bytes exceeded limit {}",
                        limits.max_total_bytes
                    )))
                })?;
            let effective_cap = limits.max_entry_bytes.min(remaining_total);

            let entry_mode = entry.header().mode().ok();
            let mut out_file = std::fs::File::create(&out_path).with_context(|| {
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
            total_extracted += copied;

            #[cfg(unix)]
            if let Some(mode) = entry_mode {
                use std::os::unix::fs::PermissionsExt;
                // Strictly mask out SUID/SGID/sticky bits; skip mode 0 (e.g. Windows-created
                // archives) so the file keeps its OS umask default instead of becoming 0000.
                let safe_mode = mode & 0o0777;
                if safe_mode != 0 {
                    let _ = out_file.set_permissions(std::fs::Permissions::from_mode(safe_mode));
                }
            }
            #[cfg(not(unix))]
            let _ = entry_mode;
        }
    }

    for (hardlink_path, target_rel) in deferred_hardlinks {
        let mut stripped_target = PathBuf::new();
        for comp in target_rel.components().skip(strip) {
            match comp {
                Component::Normal(seg) => stripped_target.push(seg),
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(anyhow::Error::new(ArchiveSecurityError(format!(
                        "unsafe TAR hardlink target `{}` after stripping {} component(s)",
                        target_rel.display(),
                        strip
                    ))));
                }
            }
        }
        let resolved_target = canonical_staging.join(&stripped_target);
        if let Ok(canon_target) = dunce::canonicalize(&resolved_target) {
            if !is_path_contained(&canon_target, &canonical_staging) {
                return Err(anyhow::Error::new(ArchiveSecurityError(format!(
                    "TAR hardlink target `{}` escapes staging directory",
                    canon_target.display()
                ))));
            }
        }
        if let Some(parent) = hardlink_path.parent() {
            ensure_no_symlink_ancestors(&canonical_staging, parent)?;
            std::fs::create_dir_all(parent)?;
        }
        if hardlink_path.exists() {
            let _ = std::fs::remove_file(&hardlink_path);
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
                let new_total = total_extracted.checked_add(src_len).ok_or_else(|| {
                    anyhow::Error::new(ArchiveSecurityError(
                        "TAR hardlink copy total byte overflow".into(),
                    ))
                })?;
                if new_total > limits.max_total_bytes {
                    return Err(anyhow::Error::new(ArchiveSecurityError(format!(
                        "TAR archive total extracted bytes exceeded limit {} via hardlink copy",
                        limits.max_total_bytes
                    ))));
                }
                std::fs::copy(&resolved_target, &hardlink_path)?;
                total_extracted = new_total;
            }
        } else {
            tracing::warn!(
                "Hardlink target missing in archive: `{}` -> `{}` (skipped)",
                hardlink_path.display(),
                resolved_target.display()
            );
        }
    }

    let mut created_symlinks: Vec<(PathBuf, PathBuf)> = Vec::new();
    for (symlink_path, target_rel) in deferred_symlinks {
        if let Ok(existing_meta) = std::fs::symlink_metadata(&symlink_path) {
            if existing_meta.file_type().is_dir() {
                return Err(anyhow::Error::new(ArchiveSecurityError(format!(
                    "tar symlink '{}' conflicts with existing directory",
                    symlink_path.display()
                ))));
            }
        }

        let contained_target =
            validate_contained_symlink_target(&canonical_staging, &symlink_path, &target_rel)?;

        if let Some(parent) = symlink_path.parent() {
            ensure_no_symlink_ancestors(&canonical_staging, parent)?;
            std::fs::create_dir_all(parent)?;
        }

        let native_success = {
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(&target_rel, &symlink_path).is_ok()
            }
            #[cfg(windows)]
            {
                let normalized_rel = PathBuf::from(
                    target_rel
                        .to_string_lossy()
                        .replace('/', std::path::MAIN_SEPARATOR_STR),
                );
                if contained_target.is_dir() {
                    std::os::windows::fs::symlink_dir(&normalized_rel, &symlink_path).is_ok()
                } else {
                    std::os::windows::fs::symlink_file(&normalized_rel, &symlink_path).is_ok()
                }
            }
            #[cfg(not(any(unix, windows)))]
            {
                false
            }
        };

        if native_success {
            created_symlinks.push((target_rel, symlink_path));
            continue;
        }

        let normalized_rel = if cfg!(windows) {
            PathBuf::from(
                target_rel
                    .to_string_lossy()
                    .replace('/', std::path::MAIN_SEPARATOR_STR),
            )
        } else {
            target_rel.clone()
        };

        let base_parent = symlink_path.parent().unwrap_or(Path::new("."));
        let resolved_target = if contained_target.exists() {
            Some(contained_target)
        } else {
            crate::fs::case_fold_lookup(base_parent, &normalized_rel).filter(|p| {
                dunce::canonicalize(p)
                    .map(|c| is_path_contained(&c, &canonical_staging))
                    .unwrap_or(false)
            })
        };

        if let Some(target) = resolved_target {
            tracing::debug!(
                "Symlink unprivileged fallback: copying `{}` to `{}`",
                target.display(),
                symlink_path.display()
            );
            let remaining = limits.max_total_bytes.saturating_sub(total_extracted);
            let copy_bytes = measure_copy_bytes_within_budget(&target, remaining)?;
            if target.is_dir() {
                crate::symlink::copy_dir_all(&target, &symlink_path)?;
            } else {
                std::fs::copy(&target, &symlink_path)?;
            }
            total_extracted = total_extracted.saturating_add(copy_bytes);
        } else {
            tracing::warn!(
                "Dangling symlink in archive: `{}` -> `{}` (skipped)",
                symlink_path.display(),
                target_rel.display()
            );
        }
    }

    verify_extracted_symlinks_contained(&canonical_staging, &created_symlinks)?;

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
        unpack_tar_archive_with_limits(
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
}
