//! Pure-Rust reader for Apple Archive (`YAA1` / `AA01`) payloads found inside
//! Xcode `.xip` archives.

use super::PkgSecurityError;
use anyhow::{bail, Context, Result};
#[cfg(any(test, feature = "unstable-internals"))]
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

/// Minimal pure-Rust reader for Apple Archive (`YAA1` / `AA01`) payloads found inside
/// Xcode `.xip` archives. Parses 6-byte header (`magic[4] + header_size: u16 LE`) and
/// field tags (`TYP1`, `PATP`, `LNKP`, `DATA`/`DATB`, `MOD1`/`MOD2`) while enforcing
/// destination path containment.
pub struct YaaExtractor;

impl YaaExtractor {
    #[cfg(any(test, feature = "unstable-internals"))]
    pub fn extract(yaa_path: &Path, destination: &Path) -> Result<()> {
        let reader = std::io::BufReader::new(File::open(yaa_path)?);
        Self::extract_reader(reader, destination)
    }

    pub fn extract_reader<R: Read>(mut reader: R, destination: &Path) -> Result<()> {
        let limits = crorust_common::ArchiveExtractionLimits::SDK_ARCHIVE;
        std::fs::create_dir_all(destination)?;
        let canonical_dest = dunce::canonicalize(destination)?;
        let mut hdr_prefix = [0u8; 6];
        let mut pending_symlinks: Vec<(PathBuf, PathBuf)> = Vec::new();
        let mut tracker = crorust_common::ExtractionLimitTracker::new(limits);

        loop {
            let mut first = [0u8; 1];
            match reader.read(&mut first) {
                Ok(0) => break,
                Ok(_) => {
                    hdr_prefix[0] = first[0];
                    reader
                        .read_exact(&mut hdr_prefix[1..])
                        .context("Truncated YAA header")?;
                }
                Err(e) => return Err(e.into()),
            }
            if &hdr_prefix[0..4] != b"YAA1" && &hdr_prefix[0..4] != b"AA01" {
                anyhow::bail!("Invalid YAA magic bytes: {:?}", &hdr_prefix[..4]);
            }
            tracker
                .record_entry("YAA1 archive")
                .map_err(|e| anyhow::Error::new(PkgSecurityError(e.0)))?;
            let total_hdr_len = u16::from_le_bytes([hdr_prefix[4], hdr_prefix[5]]) as usize;
            if total_hdr_len < 6 {
                bail!("Invalid Apple Archive header length: {total_hdr_len}");
            }
            let mut body = vec![0u8; total_hdr_len - 6];
            reader.read_exact(&mut body)?;

            let mut entry_type: u8 = b'F';
            let mut rel_path: Option<String> = None;
            let mut link_target: Option<String> = None;
            let mut file_mode: Option<u32> = None;
            let mut data_blobs: Vec<([u8; 3], u64)> = Vec::new();

            let mut pos = 0usize;
            while pos + 4 <= body.len() {
                let tag = &body[pos..pos + 4];
                pos += 4;
                let key: [u8; 3] = [tag[0], tag[1], tag[2]];
                let kind = tag[3];

                match kind {
                    b'Z' => {
                        // Zero-length flag field; no value bytes follow.
                    }
                    b'1' => {
                        if pos + 1 > body.len() {
                            bail!(
                                "Truncated YAA1 '1' field for key {:?}",
                                std::str::from_utf8(&key)
                            );
                        }
                        let v = body[pos];
                        pos += 1;
                        if &key == b"TYP" {
                            entry_type = v;
                        } else if &key == b"MOD" {
                            file_mode = Some(v as u32);
                        }
                    }
                    b'2' => {
                        if pos + 2 > body.len() {
                            bail!(
                                "Truncated YAA1 '2' field for key {:?}",
                                std::str::from_utf8(&key)
                            );
                        }
                        let v = u16::from_le_bytes([body[pos], body[pos + 1]]);
                        pos += 2;
                        if &key == b"MOD" {
                            file_mode = Some(v as u32);
                        }
                    }
                    b'4' => {
                        if pos + 4 > body.len() {
                            bail!(
                                "Truncated YAA1 '4' field for key {:?}",
                                std::str::from_utf8(&key)
                            );
                        }
                        let v = u32::from_le_bytes([
                            body[pos],
                            body[pos + 1],
                            body[pos + 2],
                            body[pos + 3],
                        ]);
                        pos += 4;
                        if &key == b"MOD" {
                            file_mode = Some(v);
                        }
                    }
                    b'8' => {
                        if pos + 8 > body.len() {
                            bail!(
                                "Truncated YAA1 '8' field for key {:?}",
                                std::str::from_utf8(&key)
                            );
                        }
                        pos += 8;
                    }
                    b'P' => {
                        if pos + 2 > body.len() {
                            bail!(
                                "Truncated YAA1 'P' length for key {:?}",
                                std::str::from_utf8(&key)
                            );
                        }
                        let slen = u16::from_le_bytes([body[pos], body[pos + 1]]) as usize;
                        pos += 2;
                        if pos + slen > body.len() {
                            bail!(
                                "Truncated YAA1 'P' string for key {:?}",
                                std::str::from_utf8(&key)
                            );
                        }
                        let s = String::from_utf8_lossy(&body[pos..pos + slen]).to_string();
                        pos += slen;
                        if &key == b"PAT" {
                            rel_path = Some(s);
                        } else if &key == b"LNK" {
                            link_target = Some(s);
                        }
                    }
                    b'A' => {
                        if pos + 2 > body.len() {
                            bail!(
                                "Truncated YAA1 'A' blob length for key {:?}",
                                std::str::from_utf8(&key)
                            );
                        }
                        let blen = u16::from_le_bytes([body[pos], body[pos + 1]]) as u64;
                        pos += 2;
                        data_blobs.push((key, blen));
                    }
                    b'B' => {
                        if pos + 4 > body.len() {
                            bail!(
                                "Truncated YAA1 'B' blob length for key {:?}",
                                std::str::from_utf8(&key)
                            );
                        }
                        let blen = u32::from_le_bytes([
                            body[pos],
                            body[pos + 1],
                            body[pos + 2],
                            body[pos + 3],
                        ]) as u64;
                        pos += 4;
                        data_blobs.push((key, blen));
                    }
                    b'C' => {
                        if pos + 8 > body.len() {
                            bail!(
                                "Truncated YAA1 'C' blob length for key {:?}",
                                std::str::from_utf8(&key)
                            );
                        }
                        let blen = u64::from_le_bytes(body[pos..pos + 8].try_into().unwrap());
                        pos += 8;
                        data_blobs.push((key, blen));
                    }
                    b'F'..=b'J' => {
                        let skip = match kind {
                            b'F' => 4,
                            b'G' => 8,
                            b'H' => 16,
                            b'I' => 32,
                            b'J' => 64,
                            _ => 0,
                        };
                        if pos + skip > body.len() {
                            bail!(
                                "Truncated YAA1 '{}' hash field for key {:?}",
                                kind as char,
                                std::str::from_utf8(&key)
                            );
                        }
                        pos += skip;
                    }
                    b'S' | b'T' => {
                        let skip = if kind == b'S' { 8 } else { 12 };
                        if pos + skip > body.len() {
                            bail!(
                                "Truncated YAA1 '{}' timestamp field for key {:?}",
                                kind as char,
                                std::str::from_utf8(&key)
                            );
                        }
                        pos += skip;
                    }
                    _ => {
                        bail!(
                            "Unsupported YAA1 field kind '{}' for key {:?}",
                            kind as char,
                            std::str::from_utf8(&key)
                        );
                    }
                }
            }

            let sanitized_target = match rel_path.as_deref() {
                Some(raw_path) => {
                    let prevalidated =
                        super::ApplePkgExtractor::prevalidate_raw_sdk_path(raw_path, "YAA")?;
                    if !prevalidated.is_empty()
                        && (super::ApplePkgExtractor::is_skippable_sdk_entry(&prevalidated)
                            || super::ApplePkgExtractor::has_invalid_windows_filename_chars(
                                &prevalidated,
                            ))
                    {
                        None
                    } else {
                        let clean =
                            crorust_path_policy::sanitize_relative_path(Path::new(raw_path))
                                .map_err(|e| {
                                    anyhow::Error::new(PkgSecurityError(format!(
                                        "Unsafe YAA path `{raw_path}`: {e}"
                                    )))
                                })?;
                        if clean.as_os_str().is_empty() {
                            None
                        } else {
                            let full = canonical_dest.join(clean);
                            if !crorust_common::boundary_archive::is_path_contained(
                                &full,
                                &canonical_dest,
                            ) {
                                return Err(anyhow::Error::new(PkgSecurityError(format!(
                                    "Unsafe YAA path `{raw_path}`: escapes destination root"
                                ))));
                            }
                            Some(full)
                        }
                    }
                }
                None => None,
            };

            if let Some(target_path) = sanitized_target {
                match entry_type {
                    b'D' => {
                        crorust_common::boundary_archive::ensure_no_symlink_ancestors(
                            &canonical_dest,
                            &target_path,
                        )?;
                        if let Ok(existing) = std::fs::symlink_metadata(&target_path) {
                            if existing.file_type().is_symlink() {
                                return Err(anyhow::Error::new(PkgSecurityError(format!(
                                    "YAA1 directory destination `{}` is a symlink",
                                    target_path.display()
                                ))));
                            }
                        }
                        std::fs::create_dir_all(&target_path)?;
                        for (_, blen) in data_blobs {
                            skip_yaa_blob(&mut reader, blen, "YAA1 directory blob", &mut tracker)?;
                        }
                    }
                    b'F' => {
                        if let Some(parent) = target_path.parent() {
                            crorust_common::boundary_archive::ensure_no_symlink_ancestors(
                                &canonical_dest,
                                parent,
                            )?;
                            std::fs::create_dir_all(parent)?;
                            let canon_parent = dunce::canonicalize(parent)?;
                            if !crorust_common::boundary_archive::is_path_contained(
                                &canon_parent,
                                &canonical_dest,
                            ) {
                                return Err(anyhow::Error::new(PkgSecurityError(format!(
                                    "YAA1 entry escapes extraction root via parent `{}`",
                                    canon_parent.display()
                                ))));
                            }
                        }
                        if let Ok(meta) = std::fs::symlink_metadata(&target_path) {
                            if meta.file_type().is_symlink() {
                                return Err(anyhow::Error::new(PkgSecurityError(format!(
                                    "YAA1 file destination `{}` is a symlink",
                                    target_path.display()
                                ))));
                            }
                        }
                        {
                            let mut out = crorust_common::fs::create_file_nofollow(&target_path)?;
                            let mut entry_written: u64 = 0;
                            for (blob_key, blen) in data_blobs {
                                if blob_key == *b"DAT" {
                                    let effective_cap = tracker
                                        .remaining_entry_cap_with_written(
                                            "YAA1 archive",
                                            entry_written,
                                        )
                                        .map_err(|e| anyhow::Error::new(PkgSecurityError(e.0)))?;
                                    if blen > effective_cap {
                                        drop(out);
                                        let _ = std::fs::remove_file(&target_path);
                                        return Err(anyhow::Error::new(PkgSecurityError(format!(
                                            "YAA1 entry '{}' exceeded extraction byte limit ({} > {} bytes)",
                                            target_path.display(),
                                            blen,
                                            effective_cap
                                        ))));
                                    }
                                    super::copy_exact(
                                        &mut reader,
                                        &mut out,
                                        blen,
                                        &target_path.to_string_lossy(),
                                    )?;
                                    entry_written += blen;
                                    tracker
                                        .record_bytes(blen, "YAA1 archive")
                                        .map_err(|e| anyhow::Error::new(PkgSecurityError(e.0)))?;
                                } else {
                                    skip_yaa_blob(
                                        &mut reader,
                                        blen,
                                        "YAA1 metadata blob",
                                        &mut tracker,
                                    )?;
                                }
                            }
                        }
                        #[cfg(unix)]
                        if let Some(mode) = file_mode {
                            use std::os::unix::fs::PermissionsExt;
                            let safe_mode = mode & 0o0777;
                            if safe_mode != 0 {
                                let _ = std::fs::set_permissions(
                                    &target_path,
                                    std::fs::Permissions::from_mode(safe_mode),
                                );
                            }
                        }
                        #[cfg(not(unix))]
                        let _ = file_mode;
                    }
                    b'L' => {
                        if let Some(lnk) = link_target {
                            pending_symlinks.push((target_path, PathBuf::from(lnk)));
                        }
                        for (_, blen) in data_blobs {
                            skip_yaa_blob(&mut reader, blen, "YAA1 symlink blob", &mut tracker)?;
                        }
                    }
                    _ => {
                        for (_, blen) in data_blobs {
                            skip_yaa_blob(&mut reader, blen, "YAA1 other blob", &mut tracker)?;
                        }
                    }
                }
            } else {
                for (_, blen) in data_blobs {
                    skip_yaa_blob(&mut reader, blen, "YAA1 skipped entry blob", &mut tracker)?;
                }
            }
        }

        let mut created_links: Vec<(PathBuf, PathBuf)> = Vec::new();
        let mut remaining: Vec<(PathBuf, PathBuf)> = pending_symlinks;
        for _pass in 0..crorust_common::MAX_SYMLINK_PASSES {
            if remaining.is_empty() {
                break;
            }
            let mut next_remaining = Vec::new();
            let mut made_progress = false;
            for (link_path, lnk_target) in remaining {
                if let Ok(existing_meta) = std::fs::symlink_metadata(&link_path) {
                    if existing_meta.file_type().is_dir() {
                        return Err(anyhow::Error::new(PkgSecurityError(format!(
                            "YAA1 symlink '{}' conflicts with existing directory",
                            link_path.display()
                        ))));
                    }
                }
                let resolved_src =
                    crorust_common::boundary_archive::validate_contained_symlink_target(
                        &canonical_dest,
                        &link_path,
                        &lnk_target,
                    )?;
                if let Some(parent) = link_path.parent() {
                    crorust_common::boundary_archive::ensure_no_symlink_ancestors(
                        &canonical_dest,
                        parent,
                    )?;
                    std::fs::create_dir_all(parent)?;
                }
                if !resolved_src.exists() {
                    next_remaining.push((link_path, lnk_target));
                    continue;
                }
                // Try native OS symlink first (0 materialized bytes). Only measure and charge the
                // extraction byte budget when falling back to copying on unprivileged NTFS/filesystems.
                let native_ok = try_create_native_symlink(&lnk_target, &resolved_src, &link_path);
                if native_ok {
                    created_links.push((lnk_target, link_path));
                    made_progress = true;
                    continue;
                }

                if resolved_src.is_dir() {
                    if crorust_common::symlink::is_descendant_of_source(&resolved_src, &link_path)?
                    {
                        return Err(anyhow::Error::new(PkgSecurityError(format!(
                            "Refusing ancestor-into-descendant YAA1 symlink directory copy `{}` -> `{}`",
                            resolved_src.display(),
                            link_path.display()
                        ))));
                    }
                    crorust_common::copy_dir_all_with_budget(
                        &canonical_dest,
                        &resolved_src,
                        &link_path,
                        &mut tracker,
                        "YAA symlink directory copy",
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
                    created_links.push((lnk_target, link_path));
                    made_progress = true;
                } else {
                    let target_len = std::fs::metadata(&resolved_src)?.len();
                    tracker
                        .check_additional_total_bytes(target_len, "YAA symlink copy")
                        .map_err(|e| anyhow::Error::new(PkgSecurityError(e.0)))?;
                    crorust_common::symlink::copy_symlink_entry(
                        &lnk_target,
                        &resolved_src,
                        &link_path,
                    )
                    .with_context(|| {
                        format!(
                            "Failed copying YAA symlink target `{}` to `{}`",
                            resolved_src.display(),
                            link_path.display()
                        )
                    })?;
                    let materialized_copy = std::fs::symlink_metadata(&link_path)
                        .map(|m| !m.file_type().is_symlink())
                        .unwrap_or(true);
                    if materialized_copy {
                        tracker
                            .record_bytes(target_len, "YAA symlink copy")
                            .map_err(|e| anyhow::Error::new(PkgSecurityError(e.0)))?;
                    }
                    created_links.push((lnk_target, link_path));
                    made_progress = true;
                }
            }
            remaining = next_remaining;
            if !made_progress {
                break;
            }
        }
        if !remaining.is_empty() {
            tracing::warn!(
                count = remaining.len(),
                "Skipped {} unresolved/dangling YAA1 symlink(s) during extraction",
                remaining.len()
            );
        }
        crorust_common::boundary_archive::verify_extracted_symlinks_contained(
            &canonical_dest,
            &created_links,
        )?;

        Ok(())
    }
}

/// Bounded in-memory fuzz entrypoint exercising YAA1/AA01 record headers and path validation
/// without creating files on disk.
#[cfg(feature = "unstable-internals")]
pub fn fuzz_yaa_records(data: &[u8]) -> Result<()> {
    let mut reader = std::io::Cursor::new(data);
    let mut hdr_prefix = [0u8; 6];
    let mut entries = 0usize;
    while entries < 512 {
        match reader.read_exact(&mut hdr_prefix) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(e.into()),
        }
        entries += 1;
        anyhow::ensure!(
            &hdr_prefix[..4] == b"YAA1" || &hdr_prefix[..4] == b"AA01",
            "invalid yaa magic"
        );
        let total_hdr_len = u16::from_le_bytes([hdr_prefix[4], hdr_prefix[5]]) as usize;
        anyhow::ensure!(total_hdr_len >= 6, "invalid yaa header length");
        let mut body = vec![0u8; total_hdr_len - 6];
        reader.read_exact(&mut body)?;
        let mut pos = 0usize;
        let mut blobs = 0u64;
        while pos + 4 <= body.len() {
            let kind = body[pos + 3];
            pos += 4;
            match kind {
                b'Z' => {}
                b'1' => pos = pos.checked_add(1).context("oob")?,
                b'2' => pos = pos.checked_add(2).context("oob")?,
                b'4' | b'F' => pos = pos.checked_add(4).context("oob")?,
                b'8' | b'G' | b'S' => pos = pos.checked_add(8).context("oob")?,
                b'H' => pos = pos.checked_add(16).context("oob")?,
                b'I' => pos = pos.checked_add(32).context("oob")?,
                b'J' => pos = pos.checked_add(64).context("oob")?,
                b'T' => pos = pos.checked_add(12).context("oob")?,
                b'P' => {
                    anyhow::ensure!(pos + 2 <= body.len(), "oob");
                    let slen = u16::from_le_bytes([body[pos], body[pos + 1]]) as usize;
                    pos += 2;
                    anyhow::ensure!(pos + slen <= body.len(), "oob");
                    if let Ok(s) = std::str::from_utf8(&body[pos..pos + slen]) {
                        let _ = super::ApplePkgExtractor::prevalidate_raw_sdk_path(s, "YAA1");
                    }
                    pos += slen;
                }
                b'A' => {
                    anyhow::ensure!(pos + 2 <= body.len(), "oob");
                    blobs =
                        blobs.saturating_add(u16::from_le_bytes([body[pos], body[pos + 1]]) as u64);
                    pos += 2;
                }
                b'B' => {
                    anyhow::ensure!(pos + 4 <= body.len(), "oob");
                    blobs = blobs.saturating_add(u32::from_le_bytes([
                        body[pos],
                        body[pos + 1],
                        body[pos + 2],
                        body[pos + 3],
                    ]) as u64);
                    pos += 4;
                }
                b'C' => {
                    anyhow::ensure!(pos + 8 <= body.len(), "oob");
                    let blen = u64::from_le_bytes(body[pos..pos + 8].try_into().unwrap());
                    blobs = blobs.saturating_add(blen);
                    pos += 8;
                }
                _ => bail!("unsupported yaa field kind"),
            }
            anyhow::ensure!(pos <= body.len(), "yaa field exceeds header");
        }
        anyhow::ensure!(blobs <= 1024 * 1024, "yaa blob cap exceeded");
        super::copy_exact(&mut reader, &mut std::io::sink(), blobs, "fuzz-yaa")?;
    }
    Ok(())
}

fn skip_yaa_blob<R: Read>(
    reader: &mut R,
    blen: u64,
    label: &str,
    tracker: &mut crorust_common::ExtractionLimitTracker,
) -> Result<()> {
    if blen == 0 {
        return Ok(());
    }
    tracker
        .check_additional_total_bytes(blen, label)
        .map_err(|e| anyhow::Error::new(PkgSecurityError(e.0)))?;
    super::copy_exact(reader, &mut std::io::sink(), blen, label)?;
    tracker
        .record_bytes(blen, label)
        .map_err(|e| anyhow::Error::new(PkgSecurityError(e.0)))?;
    Ok(())
}

fn try_create_native_symlink(raw_target: &Path, resolved_src: &Path, link_path: &Path) -> bool {
    if raw_target.as_os_str().is_empty() {
        return false;
    }
    if let Ok(meta) = std::fs::symlink_metadata(link_path) {
        if meta.file_type().is_dir() {
            return false;
        }
        let _ = std::fs::remove_file(link_path);
    }
    #[cfg(unix)]
    {
        let _ = resolved_src;
        std::os::unix::fs::symlink(raw_target, link_path).is_ok()
    }
    #[cfg(windows)]
    {
        let win_target = PathBuf::from(raw_target.to_string_lossy().replace('/', "\\"));
        if resolved_src.is_dir() {
            std::os::windows::fs::symlink_dir(&win_target, link_path).is_ok()
        } else {
            std::os::windows::fs::symlink_file(&win_target, link_path).is_ok()
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = resolved_src;
        false
    }
}
