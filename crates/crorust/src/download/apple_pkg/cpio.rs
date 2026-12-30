//! Pure-Rust CPIO (POSIX `odc` and SVR4 `newc`/`crc`) archive extractor
//! with symlink containment, Windows filename filtering, and bounded extraction limits.

use super::PkgSecurityError;
use anyhow::{bail, Context, Result};
use std::io::Read;
use std::path::{Path, PathBuf};

struct CpioHeaderMeta {
    ino: u64,
    mode: u32,
    nlink: u32,
    devmajor: u32,
    devminor: u32,
    filesize: u64,
    namesize: usize,
    pad_name_boundary: Option<usize>,
    pad_data: bool,
}

pub struct CpioExtractor;

impl CpioExtractor {
    pub fn extract<R: Read>(reader: R, destination: &Path) -> Result<()> {
        Self::extract_internal(
            reader,
            destination,
            crorust_common::ArchiveExtractionLimits::SDK_ARCHIVE,
            true,
        )
    }

    /// Bounded in-memory fuzz entrypoint exercising CPIO (`odc`/`newc`) header and path parsing
    /// without creating files on disk.
    #[cfg(feature = "unstable-internals")]
    pub fn fuzz_headers(data: &[u8]) -> Result<()> {
        let mut reader = std::io::Cursor::new(data);
        let mut magic = [0u8; 6];
        let mut entries = 0usize;
        while entries < 512 {
            match reader.read_exact(&mut magic) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(e.into()),
            }
            entries += 1;
            let (namesize, filesize, pad_name_boundary, pad_data) = if &magic == b"070707" {
                let mut rest = [0u8; 70];
                reader.read_exact(&mut rest)?;
                let namesize =
                    usize::from_str_radix(std::str::from_utf8(&rest[53..59])?.trim(), 8)?;
                let filesize = u64::from_str_radix(std::str::from_utf8(&rest[59..70])?.trim(), 8)?;
                (namesize, filesize, None, false)
            } else if &magic == b"070701" || &magic == b"070702" {
                let mut rest = [0u8; 104];
                reader.read_exact(&mut rest)?;
                let filesize = u64::from_str_radix(std::str::from_utf8(&rest[48..56])?.trim(), 16)?;
                let namesize =
                    usize::from_str_radix(std::str::from_utf8(&rest[88..96])?.trim(), 16)?;
                (namesize, filesize, Some(110usize), true)
            } else {
                bail!("unknown cpio magic");
            };
            anyhow::ensure!(namesize <= 4096, "cpio namesize too large");
            anyhow::ensure!(filesize <= 1024 * 1024, "cpio filesize too large");
            let mut name_buf = vec![0u8; namesize];
            reader.read_exact(&mut name_buf)?;
            if let Some(boundary) = pad_name_boundary {
                let total = boundary + namesize;
                let pad = (4 - (total % 4)) % 4;
                if pad > 0 {
                    let mut p = [0u8; 4];
                    reader.read_exact(&mut p[..pad])?;
                }
            }
            let name_bytes = name_buf.strip_suffix(&[0]).unwrap_or(&name_buf);
            let name = std::str::from_utf8(name_bytes)?;
            if name == "TRAILER!!!" {
                break;
            }
            let _ = super::ApplePkgExtractor::prevalidate_raw_sdk_path(name, "CPIO")?;
            super::copy_exact(&mut reader, &mut std::io::sink(), filesize, "fuzz-cpio")?;
            if pad_data {
                let pad = (4 - (filesize % 4)) % 4;
                if pad > 0 {
                    let mut p = [0u8; 4];
                    reader.read_exact(&mut p[..pad as usize])?;
                }
            }
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn extract_with_limits_for_test<R: Read>(
        reader: R,
        destination: &Path,
        limits: crorust_common::ArchiveExtractionLimits,
        allow_os_hardlink: bool,
    ) -> Result<()> {
        Self::extract_internal(reader, destination, limits, allow_os_hardlink)
    }

    fn extract_internal<R: Read>(
        mut reader: R,
        destination: &Path,
        limits: crorust_common::ArchiveExtractionLimits,
        allow_os_hardlink: bool,
    ) -> Result<()> {
        std::fs::create_dir_all(destination)?;
        let canonical_dest =
            dunce::canonicalize(destination).unwrap_or_else(|_| destination.to_path_buf());

        let mut deferred_symlinks: Vec<(PathBuf, PathBuf)> = Vec::new();
        let mut seen_inodes: std::collections::HashMap<(u32, u32, u64), PathBuf> =
            std::collections::HashMap::new();
        let mut deferred_hardlinks: std::collections::HashMap<
            (u32, u32, u64),
            Vec<(PathBuf, u32)>,
        > = std::collections::HashMap::new();
        let mut skipped_inodes: std::collections::HashSet<(u32, u32, u64)> =
            std::collections::HashSet::new();
        let mut magic = [0u8; 6];
        let mut tracker = crorust_common::ExtractionLimitTracker::new(limits);
        let mut saw_trailer = false;

        loop {
            match reader.read_exact(&mut magic) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(e).context("Error reading CPIO magic"),
            }
            tracker
                .record_entry("CPIO archive")
                .map_err(|e| anyhow::Error::new(PkgSecurityError(e.0)))?;

            let meta = if &magic == b"070707" {
                // POSIX odc format (76 bytes total header): read remaining 70 bytes
                let mut rest = [0u8; 70];
                reader
                    .read_exact(&mut rest)
                    .context("Truncated CPIO odc header")?;

                let ino_str =
                    std::str::from_utf8(&rest[6..12]).context("Malformed CPIO odc ino")?;
                let ino = u64::from_str_radix(ino_str.trim(), 8)
                    .context("Failed parsing CPIO odc ino")?;

                let mode_str =
                    std::str::from_utf8(&rest[12..18]).context("Malformed CPIO odc mode")?;
                let mode = u32::from_str_radix(mode_str.trim(), 8)
                    .context("Failed parsing CPIO odc mode")?;

                let namesize_str =
                    std::str::from_utf8(&rest[53..59]).context("Malformed CPIO odc namesize")?;
                let namesize = usize::from_str_radix(namesize_str.trim(), 8)
                    .context("Failed parsing CPIO odc namesize")?;

                let filesize_str =
                    std::str::from_utf8(&rest[59..70]).context("Malformed CPIO odc filesize")?;
                let filesize = u64::from_str_radix(filesize_str.trim(), 8)
                    .context("Failed parsing CPIO odc filesize")?;

                CpioHeaderMeta {
                    ino,
                    mode,
                    nlink: 1,
                    devmajor: 0,
                    devminor: 0,
                    filesize,
                    namesize,
                    pad_name_boundary: None,
                    pad_data: false,
                }
            } else if &magic == b"070701" || &magic == b"070702" {
                // SVR4 newc / crc format (110 bytes total header): read remaining 104 bytes
                let mut rest = [0u8; 104];
                reader
                    .read_exact(&mut rest)
                    .context("Truncated CPIO newc header")?;

                let ino_str =
                    std::str::from_utf8(&rest[0..8]).context("Malformed CPIO newc ino")?;
                let ino = u64::from_str_radix(ino_str.trim(), 16)
                    .context("Failed parsing CPIO newc ino")?;

                let mode_str =
                    std::str::from_utf8(&rest[8..16]).context("Malformed CPIO newc mode")?;
                let mode = u32::from_str_radix(mode_str.trim(), 16)
                    .context("Failed parsing CPIO newc mode")?;

                let nlink_str =
                    std::str::from_utf8(&rest[32..40]).context("Malformed CPIO newc nlink")?;
                let nlink = u32::from_str_radix(nlink_str.trim(), 16)
                    .context("Failed parsing CPIO newc nlink")?;

                let filesize_str =
                    std::str::from_utf8(&rest[48..56]).context("Malformed CPIO newc filesize")?;
                let filesize = u64::from_str_radix(filesize_str.trim(), 16)
                    .context("Failed parsing CPIO newc filesize")?;

                let devmajor_str =
                    std::str::from_utf8(&rest[56..64]).context("Malformed CPIO newc devmajor")?;
                let devmajor = u32::from_str_radix(devmajor_str.trim(), 16)
                    .context("Failed parsing CPIO newc devmajor")?;

                let devminor_str =
                    std::str::from_utf8(&rest[64..72]).context("Malformed CPIO newc devminor")?;
                let devminor = u32::from_str_radix(devminor_str.trim(), 16)
                    .context("Failed parsing CPIO newc devminor")?;

                let namesize_str =
                    std::str::from_utf8(&rest[88..96]).context("Malformed CPIO newc namesize")?;
                let namesize = usize::from_str_radix(namesize_str.trim(), 16)
                    .context("Failed parsing CPIO newc namesize")?;

                CpioHeaderMeta {
                    ino,
                    mode,
                    nlink,
                    devmajor,
                    devminor,
                    filesize,
                    namesize,
                    pad_name_boundary: Some(110),
                    pad_data: true,
                }
            } else {
                bail!("Invalid CPIO magic: {:?}", String::from_utf8_lossy(&magic));
            };

            const MAX_CPIO_NAME_BYTES: usize = 65_536;
            if meta.namesize > MAX_CPIO_NAME_BYTES {
                return Err(anyhow::Error::new(PkgSecurityError(format!(
                    "CPIO entry name length ({}) exceeds safety limit",
                    meta.namesize
                ))));
            }
            let mut name_buf = vec![0u8; meta.namesize];
            reader.read_exact(&mut name_buf)?;

            if let Some(header_len) = meta.pad_name_boundary {
                let header_plus_name = header_len + meta.namesize;
                let name_pad = ((header_plus_name + 3) & !3) - header_plus_name;
                if name_pad > 0 {
                    let mut pad = [0u8; 4];
                    reader.read_exact(&mut pad[..name_pad])?;
                }
            }

            let raw_name = String::from_utf8_lossy(&name_buf)
                .trim_matches('\0')
                .to_string();

            if raw_name == "TRAILER!!!" {
                saw_trailer = true;
                break;
            }

            let file_type = meta.mode & 0o170000;
            // Pre-validate raw entry structure before skipping documentation or Windows-illegal
            // filenames (such as Perl manpages like `B::Xref.3pm`), because cross-host
            // `crorust-path-policy` intentionally rejects any `[A-Za-z]:` segment prefix.
            let prevalidated =
                super::ApplePkgExtractor::prevalidate_raw_sdk_path(&raw_name, "CPIO")?;
            if !prevalidated.is_empty()
                && (super::ApplePkgExtractor::is_skippable_sdk_entry(&prevalidated)
                    || super::ApplePkgExtractor::has_invalid_windows_filename_chars(&prevalidated))
            {
                if meta.ino != 0 {
                    skipped_inodes.insert((meta.devmajor, meta.devminor, meta.ino));
                }
                Self::skip_entry_payload(
                    &mut reader,
                    meta.filesize,
                    file_type,
                    meta.pad_data,
                    &mut tracker,
                )?;
                continue;
            }

            let sanitized = crorust_path_policy::sanitize_relative_path(Path::new(&raw_name))
                .map_err(|e| {
                    anyhow::Error::new(PkgSecurityError(format!(
                        "Unsafe CPIO entry path `{raw_name}`: {e}"
                    )))
                })?;

            if sanitized.as_os_str().is_empty() {
                Self::skip_entry_payload(
                    &mut reader,
                    meta.filesize,
                    0,
                    meta.pad_data,
                    &mut tracker,
                )?;
                continue;
            }

            let clean_unix = sanitized.to_string_lossy().replace('\\', "/");
            let clean = clean_unix.as_str();

            let target_path = canonical_dest.join(&sanitized);

            if file_type == 0o040000 {
                if meta.filesize != 0 {
                    return Err(anyhow::Error::new(PkgSecurityError(format!(
                        "CPIO directory entry '{clean}' has non-zero payload size ({})",
                        meta.filesize
                    ))));
                }
                crorust_common::boundary_archive::ensure_no_symlink_ancestors(
                    &canonical_dest,
                    &target_path,
                )?;
                if let Ok(existing) = std::fs::symlink_metadata(&target_path) {
                    if existing.file_type().is_symlink() {
                        return Err(anyhow::Error::new(PkgSecurityError(format!(
                            "Refusing to create directory over pre-existing symlink '{}'",
                            target_path.display()
                        ))));
                    }
                }
                std::fs::create_dir_all(&target_path)?;
                if meta.pad_data {
                    Self::skip_payload_padding(&mut reader, meta.filesize)?;
                }
            } else if file_type == 0o120000 {
                const MAX_CPIO_SYMLINK_TARGET_BYTES: u64 = 4096;
                anyhow::ensure!(
                    meta.filesize <= MAX_CPIO_SYMLINK_TARGET_BYTES,
                    PkgSecurityError(format!(
                        "CPIO symlink target exceeds maximum length ({MAX_CPIO_SYMLINK_TARGET_BYTES} bytes)"
                    ))
                );
                tracker
                    .record_bytes(meta.filesize, "CPIO symlink target")
                    .map_err(|e| anyhow::Error::new(PkgSecurityError(e.0)))?;
                let mut link_target_buf = vec![0u8; meta.filesize as usize];
                reader.read_exact(&mut link_target_buf)?;
                if meta.pad_data {
                    Self::skip_payload_padding(&mut reader, meta.filesize)?;
                }

                let link_target_str = String::from_utf8_lossy(&link_target_buf)
                    .trim_matches('\0')
                    .to_string();
                deferred_symlinks.push((target_path, PathBuf::from(link_target_str)));
            } else {
                // Hardlink optimization: in CPIO, repeated inodes emit filesize == 0
                let inode_key = (meta.devmajor, meta.devminor, meta.ino);
                if meta.filesize == 0 && meta.ino != 0 && seen_inodes.contains_key(&inode_key) {
                    let src = &seen_inodes[&inode_key];
                    if src == &target_path {
                        if meta.pad_data {
                            Self::skip_payload_padding(&mut reader, meta.filesize)?;
                        }
                        continue;
                    }
                    Self::materialize_hardlink(
                        &canonical_dest,
                        src,
                        &target_path,
                        meta.mode,
                        allow_os_hardlink,
                        &mut tracker,
                    )?;
                    if meta.pad_data {
                        Self::skip_payload_padding(&mut reader, meta.filesize)?;
                    }
                    continue;
                } else if meta.filesize == 0 && meta.nlink > 1 && meta.ino != 0 {
                    // SVR4 newc emits 0-byte placeholder entries first and attaches the payload
                    // to the final entry sharing (devmajor, devminor, ino).
                    deferred_hardlinks
                        .entry(inode_key)
                        .or_default()
                        .push((target_path, meta.mode));
                    if meta.pad_data {
                        Self::skip_payload_padding(&mut reader, meta.filesize)?;
                    }
                    continue;
                }

                if let Some(parent) = target_path.parent() {
                    crorust_common::boundary_archive::ensure_no_symlink_ancestors(
                        &canonical_dest,
                        parent,
                    )?;
                    std::fs::create_dir_all(parent)?;
                }
                if let Ok(m) = std::fs::symlink_metadata(&target_path) {
                    if m.file_type().is_symlink() {
                        return Err(anyhow::Error::new(PkgSecurityError(format!(
                            "Refusing to overwrite pre-existing symlink '{}'",
                            target_path.display()
                        ))));
                    }
                }
                let effective_cap = tracker
                    .remaining_entry_cap("CPIO archive")
                    .map_err(|e| anyhow::Error::new(PkgSecurityError(e.0)))?;
                if meta.filesize > effective_cap {
                    return Err(anyhow::Error::new(PkgSecurityError(format!(
                        "CPIO entry '{}' size {} exceeds extraction byte limit {}",
                        clean, meta.filesize, effective_cap
                    ))));
                }

                let mut out_file = crorust_common::fs::create_file_nofollow(&target_path)
                    .with_context(|| {
                        format!("Failed creating extracted file `{}`", target_path.display())
                    })?;

                super::copy_exact(&mut reader, &mut out_file, meta.filesize, clean)?;
                tracker
                    .record_bytes(meta.filesize, "CPIO archive")
                    .map_err(|e| anyhow::Error::new(PkgSecurityError(e.0)))?;
                if meta.pad_data {
                    Self::skip_payload_padding(&mut reader, meta.filesize)?;
                }

                if meta.filesize > 0 && meta.ino != 0 {
                    seen_inodes.insert(inode_key, target_path.clone());
                    if let Some(pending) = deferred_hardlinks.remove(&inode_key) {
                        for (link_dst, link_mode) in pending {
                            if link_dst == target_path {
                                continue;
                            }
                            Self::materialize_hardlink(
                                &canonical_dest,
                                &target_path,
                                &link_dst,
                                link_mode,
                                allow_os_hardlink,
                                &mut tracker,
                            )?;
                        }
                    }
                }

                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let safe_mode = meta.mode & 0o0777;
                    if safe_mode != 0 {
                        let perms = std::fs::Permissions::from_mode(safe_mode);
                        let _ = std::fs::set_permissions(&target_path, perms);
                    }
                }
            }
        }

        anyhow::ensure!(
            saw_trailer,
            "Truncated CPIO archive: missing TRAILER!!! record"
        );
        // Remove hardlinks whose inode belonged to a intentionally skipped doc/man/Windows-illegal entry.
        deferred_hardlinks.retain(|ino, _| !skipped_inodes.contains(ino));
        if !deferred_hardlinks.is_empty() {
            let count: usize = deferred_hardlinks.values().map(Vec::len).sum();
            let first = deferred_hardlinks
                .values()
                .flat_map(|v| v.iter())
                .map(|(p, _)| p.display().to_string())
                .next()
                .unwrap_or_default();
            return Err(anyhow::Error::new(PkgSecurityError(format!(
                "CPIO archive contains {count} unresolved deferred hardlink(s) at TRAILER!!! (first: `{first}`)"
            ))));
        }
        Self::resolve_symlinks(&canonical_dest, deferred_symlinks, &mut tracker)?;
        Ok(())
    }

    fn materialize_hardlink(
        canonical_dest: &Path,
        src: &Path,
        target_path: &Path,
        mode: u32,
        allow_os_hardlink: bool,
        tracker: &mut crorust_common::ExtractionLimitTracker,
    ) -> Result<()> {
        if let Some(parent) = target_path.parent() {
            crorust_common::boundary_archive::ensure_no_symlink_ancestors(canonical_dest, parent)?;
            std::fs::create_dir_all(parent)?;
        }
        if let Ok(m) = std::fs::symlink_metadata(target_path) {
            if m.file_type().is_symlink() {
                return Err(anyhow::Error::new(PkgSecurityError(format!(
                    "Refusing to overwrite pre-existing symlink '{}'",
                    target_path.display()
                ))));
            }
            if m.is_file() {
                std::fs::remove_file(target_path)?;
            }
        }
        let linked = allow_os_hardlink && std::fs::hard_link(src, target_path).is_ok();
        if !linked {
            let src_len = std::fs::metadata(src)?.len();
            tracker
                .check_additional_total_bytes(src_len, "CPIO hardlink copy")
                .map_err(|e| anyhow::Error::new(PkgSecurityError(e.0)))?;
            std::fs::copy(src, target_path).with_context(|| {
                format!(
                    "Failed hard linking `{}` to `{}`",
                    target_path.display(),
                    src.display()
                )
            })?;
            tracker
                .record_bytes(src_len, "CPIO hardlink copy")
                .map_err(|e| anyhow::Error::new(PkgSecurityError(e.0)))?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let safe_mode = mode & 0o0777;
            if safe_mode != 0 {
                let _ = std::fs::set_permissions(
                    target_path,
                    std::fs::Permissions::from_mode(safe_mode),
                );
            }
        }
        #[cfg(not(unix))]
        let _ = mode;
        Ok(())
    }

    /// Check if path belongs to SDK documentation or manual pages that are not needed for compiling or linking.
    #[cfg(feature = "unstable-internals")]
    pub fn is_skippable_sdk_entry(clean: &str) -> bool {
        super::ApplePkgExtractor::is_skippable_sdk_entry(clean)
    }

    /// Checks if any segment of the relative entry path contains Windows-reserved characters:
    /// `:`, `<`, `>`, `"`, `|`, `?`, `*`.
    #[cfg(feature = "unstable-internals")]
    pub fn has_invalid_windows_filename_chars(clean: &str) -> bool {
        super::ApplePkgExtractor::has_invalid_windows_filename_chars(clean)
    }

    /// Consumes and discards payload data and padding for skipped archive entries,
    /// charging skipped bytes against `tracker` so compressed garbage cannot evade extraction caps.
    fn skip_entry_payload<R: Read>(
        reader: &mut R,
        filesize: u64,
        file_type: u32,
        pad_data: bool,
        tracker: &mut crorust_common::ExtractionLimitTracker,
    ) -> Result<()> {
        if file_type == 0o040000 {
            if filesize != 0 {
                return Err(anyhow::Error::new(PkgSecurityError(format!(
                    "Skipped CPIO directory entry has non-zero payload size ({filesize})"
                ))));
            }
            if pad_data {
                Self::skip_payload_padding(reader, filesize)?;
            }
        } else {
            // File or symlink: charge against extraction cap and consume exact payload bytes
            if filesize > 0 {
                tracker
                    .check_additional_total_bytes(filesize, "skipped CPIO entry")
                    .map_err(|e| anyhow::Error::new(PkgSecurityError(e.0)))?;
                super::copy_exact(reader, &mut std::io::sink(), filesize, "skipped CPIO entry")?;
                tracker
                    .record_bytes(filesize, "skipped CPIO entry")
                    .map_err(|e| anyhow::Error::new(PkgSecurityError(e.0)))?;
            }
            if pad_data {
                Self::skip_payload_padding(reader, filesize)?;
            }
        }
        Ok(())
    }

    fn skip_payload_padding<R: Read>(reader: &mut R, filesize: u64) -> Result<()> {
        let pad = ((filesize + 3) & !3) - filesize;
        if pad > 0 {
            let mut pad_buf = [0u8; 4];
            reader.read_exact(&mut pad_buf[..pad as usize])?;
        }
        Ok(())
    }

    fn resolve_symlinks(
        canonical_dest: &Path,
        mut deferred: Vec<(PathBuf, PathBuf)>,
        tracker: &mut crorust_common::ExtractionLimitTracker,
    ) -> Result<()> {
        let mut created_links: Vec<(PathBuf, PathBuf)> = Vec::new();
        let max_passes = crorust_common::MAX_SYMLINK_PASSES;
        for _ in 0..max_passes {
            if deferred.is_empty() {
                break;
            }
            let mut remaining = Vec::new();

            let prev_len = deferred.len();
            for (link_path, target_rel) in deferred {
                if let Ok(existing_meta) = std::fs::symlink_metadata(&link_path) {
                    if existing_meta.file_type().is_dir() {
                        return Err(anyhow::Error::new(PkgSecurityError(format!(
                            "CPIO symlink '{}' conflicts with existing directory",
                            link_path.display()
                        ))));
                    }
                }
                let validated_src =
                    crorust_common::boundary_archive::validate_contained_symlink_target(
                        canonical_dest,
                        &link_path,
                        &target_rel,
                    )?;

                if let Some(parent) = link_path.parent() {
                    crorust_common::boundary_archive::ensure_no_symlink_ancestors(
                        canonical_dest,
                        parent,
                    )?;
                    std::fs::create_dir_all(parent)?;
                }

                let base_parent = link_path.parent().unwrap_or(Path::new("."));
                #[cfg(windows)]
                let target_clean = PathBuf::from(target_rel.to_string_lossy().replace('/', "\\"));
                #[cfg(not(windows))]
                let target_clean = PathBuf::from(target_rel.to_string_lossy().replace('\\', "/"));

                let resolved = if validated_src.exists() {
                    Some(validated_src.clone())
                } else {
                    crorust_common::case_fold_lookup(base_parent, &target_clean).filter(|p| {
                        dunce::canonicalize(p)
                            .map(|c| {
                                crorust_common::boundary_archive::is_path_contained(
                                    &c,
                                    canonical_dest,
                                )
                            })
                            .unwrap_or(false)
                    })
                };

                let native_ok = {
                    #[cfg(unix)]
                    {
                        if let Ok(meta) = std::fs::symlink_metadata(&link_path) {
                            if !meta.file_type().is_dir() {
                                if let Err(err) = std::fs::remove_file(&link_path) {
                                    if err.kind() != std::io::ErrorKind::NotFound {
                                        return Err(err).with_context(|| {
                                            format!(
                                                "Failed replacing pre-existing file at CPIO symlink '{}'",
                                                link_path.display()
                                            )
                                        });
                                    }
                                }
                            }
                        }
                        std::os::unix::fs::symlink(&target_rel, &link_path).is_ok()
                    }
                    #[cfg(windows)]
                    {
                        if let Some(ref target) = resolved {
                            if target.is_dir() {
                                std::os::windows::fs::symlink_dir(&target_clean, &link_path).is_ok()
                            } else {
                                // For files on Windows (especially .tbd library stubs), materialize by copying
                                // rather than relying on unprivileged NTFS symlinks which may not resolve across toolchains.
                                false
                            }
                        } else {
                            // Target does not exist on disk yet; defer to next pass
                            false
                        }
                    }
                    #[cfg(not(any(unix, windows)))]
                    {
                        false
                    }
                };

                if native_ok {
                    created_links.push((target_rel, link_path));
                    continue;
                }

                if let Some(target) = resolved {
                    if target.is_dir() {
                        // Guard 1: Prevent copying an ancestor directory into its own descendant
                        // (e.g. `Ruby.framework/Versions/2.6/Headers/ruby/ruby -> .`), which would
                        // create a self-referential directory cycle when symlinks are materialized as copies.
                        if let (Ok(canon_parent), Ok(canon_target)) = (
                            dunce::canonicalize(base_parent),
                            dunce::canonicalize(&target),
                        ) {
                            if crorust_common::boundary_archive::is_path_contained(
                                &canon_parent,
                                &canon_target,
                            ) {
                                continue;
                            }
                        }

                        // Guard 2: Skip duplicating top-level `.sdk` directory aliases on Windows
                        // (e.g. `MacOSX14.sdk -> MacOSX14.5.sdk`), since `find_named_sdk_directory`
                        // locates the primary `MacOSX*.sdk` directory directly.
                        let is_sdk_alias = link_path
                            .file_name()
                            .map(|n| n.to_string_lossy().ends_with(".sdk"))
                            .unwrap_or(false)
                            && target
                                .file_name()
                                .map(|n| n.to_string_lossy().ends_with(".sdk"))
                                .unwrap_or(false);
                        if is_sdk_alias {
                            continue;
                        }

                        crorust_common::copy_dir_all_with_budget(
                            canonical_dest,
                            &target,
                            &link_path,
                            tracker,
                            "CPIO symlink directory copy",
                        )
                        .map_err(|e| {
                            if e.chain().any(|c| {
                                c.downcast_ref::<crorust_common::ArchiveSecurityError>()
                                    .is_some()
                            }) {
                                anyhow::Error::new(PkgSecurityError(format!("{e:#}")))
                            } else {
                                e
                            }
                        })?;
                    } else {
                        let target_len = std::fs::metadata(&target)?.len();
                        tracker
                            .check_additional_total_bytes(target_len, "CPIO symlink copy")
                            .map_err(|e| anyhow::Error::new(PkgSecurityError(e.0)))?;
                        std::fs::copy(&target, &link_path).with_context(|| {
                            format!(
                                "Failed copying resolved symlink `{}` to `{}`",
                                target.display(),
                                link_path.display()
                            )
                        })?;
                        tracker
                            .record_bytes(target_len, "CPIO symlink copy")
                            .map_err(|e| anyhow::Error::new(PkgSecurityError(e.0)))?;
                    }
                } else {
                    remaining.push((link_path, target_rel));
                }
            }

            if remaining.len() == prev_len {
                for (link_path, target_rel) in remaining {
                    tracing::warn!(
                        "Dangling symlink in Apple package: `{}` -> `{}`",
                        link_path.display(),
                        target_rel.display()
                    );
                }
                break;
            }
            deferred = remaining;
        }

        crorust_common::boundary_archive::verify_extracted_symlinks_contained(
            canonical_dest,
            &created_links,
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_newc_entry(
        out: &mut Vec<u8>,
        ino: u32,
        mode: u32,
        nlink: u32,
        name: &str,
        data: &[u8],
    ) {
        let namesize = name.len() + 1;
        let hdr =
            format!(
            "070701{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
            ino, mode, 0, 0, nlink, 0, data.len(), 0, 0, 0, 0, namesize, 0
        );
        out.extend_from_slice(hdr.as_bytes());
        out.extend_from_slice(name.as_bytes());
        out.push(0);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
        out.extend_from_slice(data);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
    }

    #[test]
    fn test_newc_hardlink_backfill_and_dot_payload_skip() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let mut cpio = Vec::new();
        // `.` entry with non-zero payload must be skipped cleanly without desynchronizing stream.
        push_newc_entry(&mut cpio, 1, 0o040755, 2, ".", b"dot-junk");
        // First hardlink entry has filesize == 0, nlink == 2.
        push_newc_entry(&mut cpio, 42, 0o100644, 2, "a.txt", b"");
        // Final hardlink entry carries the actual payload.
        push_newc_entry(&mut cpio, 42, 0o100644, 2, "b.txt", b"hello hardlink");
        push_newc_entry(&mut cpio, 0, 0, 1, "TRAILER!!!", b"");

        CpioExtractor::extract_with_limits_for_test(
            std::io::Cursor::new(cpio),
            tmp.path(),
            crorust_common::ArchiveExtractionLimits::SDK_ARCHIVE,
            false,
        )?;
        assert_eq!(std::fs::read(tmp.path().join("a.txt"))?, b"hello hardlink");
        assert_eq!(std::fs::read(tmp.path().join("b.txt"))?, b"hello hardlink");
        Ok(())
    }

    #[test]
    fn test_skips_perl_manpage_with_double_colon_and_charges_tracker() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let manpage_path = "./Library/Developer/CommandLineTools/SDKs/MacOSX15.5.sdk/usr/share/man/man3/B::Xref.3pm";
        let manpage_bytes = b"x".repeat(1024);

        let mut cpio = Vec::new();
        push_newc_entry(&mut cpio, 1, 0o100644, 1, manpage_path, &manpage_bytes);
        push_newc_entry(&mut cpio, 2, 0o100644, 1, "usr/include/ok.h", b"// ok\n");
        push_newc_entry(&mut cpio, 0, 0, 1, "TRAILER!!!", b"");

        CpioExtractor::extract_with_limits_for_test(
            std::io::Cursor::new(&cpio),
            tmp.path(),
            crorust_common::ArchiveExtractionLimits::SDK_ARCHIVE,
            false,
        )?;
        assert_eq!(
            std::fs::read(tmp.path().join("usr/include/ok.h"))?,
            b"// ok\n"
        );
        assert!(
            !tmp.path()
                .join("Library/Developer/CommandLineTools/SDKs/MacOSX15.5.sdk/usr/share/man/man3/B::Xref.3pm")
                .exists(),
            "skipped manpage must not be extracted"
        );

        let tight_tmp = tempfile::tempdir()?;
        let mut tight_limits = crorust_common::ArchiveExtractionLimits::SDK_ARCHIVE;
        tight_limits.max_total_bytes = 512;
        let err = CpioExtractor::extract_with_limits_for_test(
            std::io::Cursor::new(&cpio),
            tight_tmp.path(),
            tight_limits,
            false,
        )
        .expect_err("skipped payload must still be charged against ExtractionLimitTracker");
        assert!(
            err.downcast_ref::<PkgSecurityError>().is_some(),
            "expected PkgSecurityError, got: {err:#}"
        );
        Ok(())
    }

    #[test]
    fn test_rejects_traversal_and_unsafe_chars_in_skippable_manpage_path() {
        let cases = [
            "./../Library/Developer/CommandLineTools/SDKs/MacOSX15.5.sdk/usr/share/man/man3/B::Xref.3pm",
            "./Library/usr/share/man/man3/B::Xref\0.3pm",
            r".\..\Library\usr\share\man\man3\B::Xref.3pm",
        ];

        for bad_path in cases {
            let tmp = tempfile::tempdir().unwrap();
            let mut cpio = Vec::new();
            push_newc_entry(&mut cpio, 1, 0o100644, 1, bad_path, b"payload");
            push_newc_entry(&mut cpio, 0, 0, 1, "TRAILER!!!", b"");

            let err = CpioExtractor::extract_with_limits_for_test(
                std::io::Cursor::new(cpio),
                tmp.path(),
                crorust_common::ArchiveExtractionLimits::SDK_ARCHIVE,
                false,
            )
            .unwrap_err();
            assert!(
                err.downcast_ref::<PkgSecurityError>().is_some(),
                "expected PkgSecurityError for `{bad_path}`, got: {err:#}"
            );
        }
    }

    #[test]
    fn test_rejects_windows_drive_prefix_even_under_man_or_normal_paths() {
        let cases = [
            "C:/Windows/System32/cmd.exe",
            "C:evil.txt",
            "C:/usr/share/man/man3/B::Xref.3pm",
        ];

        for bad_path in cases {
            let tmp = tempfile::tempdir().unwrap();
            let mut cpio = Vec::new();
            push_newc_entry(&mut cpio, 1, 0o100644, 1, bad_path, b"payload");
            push_newc_entry(&mut cpio, 0, 0, 1, "TRAILER!!!", b"");

            let err = CpioExtractor::extract_with_limits_for_test(
                std::io::Cursor::new(cpio),
                tmp.path(),
                crorust_common::ArchiveExtractionLimits::SDK_ARCHIVE,
                false,
            )
            .unwrap_err();
            assert!(
                err.downcast_ref::<PkgSecurityError>().is_some(),
                "expected PkgSecurityError for `{bad_path}`, got: {err:#}"
            );
        }
    }
}
