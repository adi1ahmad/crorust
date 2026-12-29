use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Generates a process- and thread-unique temporary path inside `dir` using a CSPRNG suffix.
pub fn unique_temp_path(dir: &Path, prefix: &str) -> PathBuf {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("infallible OS CSPRNG entropy");
    let suffix = hex::encode(bytes);
    dir.join(format!("{prefix}-{suffix}"))
}

/// Atomically creates a new unique temporary file in `dir` with `create_new(true)` (`O_CREAT | O_EXCL`)
/// and `O_NOFOLLOW` on Unix, using 16 random bytes from `tempfile::Builder`.
pub fn create_temp_file_nofollow(
    dir: &Path,
    prefix: &str,
) -> anyhow::Result<(std::fs::File, PathBuf)> {
    let named = tempfile::Builder::new()
        .prefix(prefix)
        .rand_bytes(16)
        .make_in(dir, |path| {
            let mut opts = std::fs::OpenOptions::new();
            opts.read(true).write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.custom_flags(libc::O_NOFOLLOW);
                opts.mode(0o600);
            }
            opts.open(path)
        })
        .with_context(|| format!("Failed creating temp file in `{}`", dir.display()))?;
    named.keep().map_err(|e| {
        anyhow::anyhow!(
            "Failed keeping temp file `{}`: {}",
            e.file.path().display(),
            e.error
        )
    })
}

/// Opens or creates a file for writing (truncating if it already exists as a regular file)
/// while refusing to follow symlinks at the final path component (`O_NOFOLLOW` on Unix,
/// explicit `symlink_metadata` check on non-Unix).
pub fn create_file_nofollow(path: &Path) -> anyhow::Result<std::fs::File> {
    #[cfg(not(unix))]
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        anyhow::ensure!(
            !meta.file_type().is_symlink(),
            "Refusing to follow pre-existing symlink at `{}`",
            path.display()
        );
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    opts.open(path)
        .with_context(|| format!("Failed creating file (nofollow) at `{}`", path.display()))
}

#[derive(Default, Clone)]
pub struct CaseFoldCache {
    cache: Arc<Mutex<HashMap<PathBuf, Vec<String>>>>,
}

impl CaseFoldCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn resolve(&self, base_dir: &Path, relative: &Path) -> Option<PathBuf> {
        let mut current = base_dir.to_path_buf();
        // Track component depth below `base_dir` so `..` segments cannot escape it.
        let mut depth: usize = 0;

        let normalized = relative.to_string_lossy().replace('\\', "/");
        let rel_path = Path::new(&normalized);

        for component in rel_path.components() {
            match component {
                Component::Normal(segment) => {
                    let segment_str = segment.to_str()?;
                    let matched_child = self.find_case_insensitive_child(&current, segment_str)?;
                    current.push(matched_child);
                    depth += 1;
                }
                Component::CurDir => {}
                Component::ParentDir => {
                    if depth == 0 {
                        return None;
                    }
                    depth -= 1;
                    current.pop();
                }
                _ => return None,
            }
        }

        if current.exists() {
            Some(current)
        } else {
            None
        }
    }

    fn find_case_insensitive_child(&self, dir: &Path, target: &str) -> Option<String> {
        let cached = self
            .cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(dir)
            .cloned();

        let entries = match cached {
            Some(entries) => entries,
            None => {
                // Perform directory I/O outside the mutex so concurrent threads never serialize on disk.
                let read_dir = match std::fs::read_dir(dir) {
                    Ok(rd) => rd,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => return None,
                    Err(err) => {
                        tracing::warn!(
                            "Failed reading directory `{}` for case-fold lookup: {err}",
                            dir.display()
                        );
                        return None;
                    }
                };
                let mut entries = Vec::new();
                for entry in read_dir {
                    match entry {
                        Ok(entry) => {
                            if let Ok(name) = entry.file_name().into_string() {
                                entries.push(name);
                            }
                        }
                        Err(err) => {
                            tracing::warn!(
                                "Failed reading directory entry in `{}` for case-fold lookup: {err}",
                                dir.display()
                            );
                            return None;
                        }
                    }
                }
                entries.sort();
                let mut guard = self.cache.lock().unwrap_or_else(|e| e.into_inner());
                guard
                    .entry(dir.to_path_buf())
                    .or_insert_with(|| entries.clone());
                entries
            }
        };

        if let Some(exact) = entries.iter().find(|e| *e == target) {
            return Some(exact.clone());
        }

        if let Some(matched) = entries.iter().find(|e| e.eq_ignore_ascii_case(target)) {
            return Some(matched.clone());
        }

        entries
            .iter()
            .find(|e| e.to_lowercase() == target.to_lowercase())
            .cloned()
    }
}

pub fn case_fold_lookup(base_dir: &Path, relative: &Path) -> Option<PathBuf> {
    let cache = CaseFoldCache::new();
    cache.resolve(base_dir, relative)
}

pub fn generate_clang_vfs_overlay(
    out_yaml_path: &Path,
    case_insensitive_dirs: &[PathBuf],
) -> anyhow::Result<()> {
    let mut yaml = String::from("{\n  'version': 0,\n  'case-sensitive': 'false',\n  'roots': [\n");

    for (i, dir) in case_insensitive_dirs.iter().enumerate() {
        let clean_path = crate::path::sanitize_path(dir);
        anyhow::ensure!(
            !clean_path.contains('\n') && !clean_path.contains('\r'),
            "VFS overlay path must not contain newline characters: `{}`",
            dir.display()
        );
        let escaped = clean_path.replace('\'', "''");
        yaml.push_str(&format!(
            "    {{\n      'type': 'directory',\n      'name': '{escaped}',\n      'contents': [\n        {{\n          'type': 'directory-remap',\n          'name': '.',\n          'external-contents': '{escaped}'\n        }}\n      ]\n    }}"
        ));
        if i + 1 < case_insensitive_dirs.len() {
            yaml.push(',');
        }
        yaml.push('\n');
    }

    yaml.push_str("  ]\n}\n");

    if let Some(parent) = out_yaml_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).with_context(|| {
            format!(
                "Failed creating parent directory `{}` for clang VFS overlay",
                parent.display()
            )
        })?;
    }
    std::fs::write(out_yaml_path, yaml).with_context(|| {
        format!(
            "Failed writing clang VFS overlay `{}`",
            out_yaml_path.display()
        )
    })?;
    Ok(())
}

fn is_cross_device_rename_error(err: &std::io::Error) -> bool {
    #[cfg(unix)]
    if err.raw_os_error() == Some(libc::EXDEV) {
        return true;
    }
    #[cfg(windows)]
    if err.raw_os_error() == Some(17) {
        // ERROR_NOT_SAME_DEVICE
        return true;
    }
    err.kind() == std::io::ErrorKind::CrossesDevices
}

fn copy_via_sibling_temp(src: &Path, dst: &Path) -> std::io::Result<()> {
    let parent = dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let (mut tmp_file, sibling_tmp) =
        create_temp_file_nofollow(parent, ".replace-tmp-").map_err(std::io::Error::other)?;
    let mut guard = crate::temp::TempPathGuard::new(sibling_tmp.clone());

    let mut src_file = std::fs::File::open(src)?;
    std::io::copy(&mut src_file, &mut tmp_file)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let src_mode = src_file.metadata()?.permissions().mode() & 0o0777;
        let mut perms = tmp_file.metadata()?.permissions();
        perms.set_mode(src_mode);
        tmp_file.set_permissions(perms)?;
    }
    tmp_file.sync_all()?;
    drop(tmp_file);

    if cfg!(target_os = "windows") {
        for attempt in 0..5 {
            match std::fs::rename(&sibling_tmp, dst) {
                Ok(()) => break,
                Err(_) if attempt < 4 => {
                    std::thread::sleep(std::time::Duration::from_millis(25 * (1 << attempt)));
                }
                Err(err) => return Err(err),
            }
        }
    } else {
        std::fs::rename(&sibling_tmp, dst)?;
    }
    guard.disarm();
    if let Err(err) = std::fs::remove_file(src) {
        if err.kind() != std::io::ErrorKind::NotFound {
            return Err(err);
        }
    }
    Ok(())
}

/// Atomically replaces destination with source. On Windows, if background
/// antivirus or indexers hold transient file locks, retries with exponential backoff.
pub fn atomic_replace_file(src: &Path, dst: &Path) -> anyhow::Result<()> {
    use anyhow::Context;

    if cfg!(target_os = "windows") {
        for attempt in 0..5 {
            match std::fs::rename(src, dst) {
                Ok(()) => return Ok(()),
                Err(err) if is_cross_device_rename_error(&err) => {
                    copy_via_sibling_temp(src, dst).with_context(|| {
                        format!(
                            "Failed cross-device atomic replace `{}` -> `{}`",
                            src.display(),
                            dst.display()
                        )
                    })?;
                    return Ok(());
                }
                Err(_) if attempt < 4 => {
                    std::thread::sleep(std::time::Duration::from_millis(25 * (1 << attempt)));
                }
                Err(err) => {
                    if copy_via_sibling_temp(src, dst).is_ok() {
                        return Ok(());
                    }
                    return Err(err).with_context(|| {
                        format!(
                            "Failed atomic rename `{}` -> `{}` after 5 attempts",
                            src.display(),
                            dst.display()
                        )
                    });
                }
            }
        }
        Ok(())
    } else {
        std::fs::rename(src, dst)
            .or_else(|err| {
                if is_cross_device_rename_error(&err) {
                    copy_via_sibling_temp(src, dst)
                } else {
                    Err(err)
                }
            })
            .with_context(|| {
                format!(
                    "Failed atomic rename `{}` -> `{}`",
                    src.display(),
                    dst.display()
                )
            })
    }
}

/// Writes sensitive bytes (such as private keys or API credentials) to `path` via a sibling
/// temporary file created with `create_new(true)` and Unix mode `0o600` before atomically
/// replacing `path`. This avoids a `0o644` TOCTOU window, refuses to follow pre-existing
/// symlinks at the temp path, and prevents half-written secrets on crash.
pub fn write_secret_file(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    use std::io::Write;

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let tmp_path = unique_temp_path(parent, ".secret-tmp");
    let mut guard = crate::temp::TempPathGuard::new(&tmp_path);

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&tmp_path)
        .with_context(|| format!("Failed creating secret temp file at {}", tmp_path.display()))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    atomic_replace_file(&tmp_path, path)?;
    guard.disarm();
    Ok(())
}

/// Streams a file in 128 KiB chunks to compute its hex SHA-256 digest and total length,
/// requiring strictly 128 KiB of RAM regardless of file size.
pub fn hash_file_streaming(path: &Path) -> Result<(String, u64)> {
    let mut file = std::fs::File::open(path)
        .with_context(|| format!("Failed opening file for streaming hash: {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 131_072];
    let mut bytes_hashed: u64 = 0;

    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hasher.update(&buffer[..n]);
        bytes_hashed += n as u64;
    }

    Ok((hex::encode(hasher.finalize()), bytes_hashed))
}

/// Streams a reader in 128 KiB chunks, zeroing any byte ranges in `zero_ranges` (`(start, len)`)
/// before feeding SHA-256. Returns `(lowercase_hex_digest, total_bytes_read)`.
pub fn hash_reader_streaming_zeroing_ranges<R: std::io::Read>(
    mut reader: R,
    zero_ranges: &[(u64, u64)],
) -> Result<(String, u64)> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 131_072];
    let mut offset: u64 = 0;

    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let chunk_end = offset + n as u64;
        for &(range_start, range_len) in zero_ranges {
            let range_end = range_start.saturating_add(range_len);
            let ov_start = offset.max(range_start);
            let ov_end = chunk_end.min(range_end);
            if ov_start < ov_end {
                let s = (ov_start - offset) as usize;
                let e = (ov_end - offset) as usize;
                buf[s..e].fill(0);
            }
        }
        hasher.update(&buf[..n]);
        offset = chunk_end;
    }
    Ok((hex::encode(hasher.finalize()), offset))
}

/// Streams a file in 128 KiB chunks, zeroing any byte ranges in `zero_ranges` (`(start, len)`)
/// before feeding SHA-256. Returns `(lowercase_hex_digest, total_bytes_read)`.
pub fn hash_file_streaming_zeroing_ranges(
    path: &Path,
    zero_ranges: &[(u64, u64)],
) -> Result<(String, u64)> {
    let file = std::fs::File::open(path)
        .with_context(|| format!("Failed to open '{}' for streaming hash", path.display()))?;
    hash_reader_streaming_zeroing_ranges(file, zero_ranges)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_atomic_replace_file() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let file_a = dir.path().join("a.txt");
        let file_b = dir.path().join("b.txt");

        std::fs::write(&file_a, b"hello a")?;
        atomic_replace_file(&file_a, &file_b)?;

        assert!(!file_a.exists());
        assert_eq!(std::fs::read(&file_b)?, b"hello a");

        // Test overwrite
        let file_c = dir.path().join("c.txt");
        std::fs::write(&file_c, b"hello c")?;
        atomic_replace_file(&file_c, &file_b)?;

        assert!(!file_c.exists());
        assert_eq!(std::fs::read(&file_b)?, b"hello c");
        Ok(())
    }

    #[test]
    fn test_hash_file_streaming() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let file_path = dir.path().join("payload.bin");

        // Test multi-chunk buffer (300 KiB across 128 KiB boundaries)
        let data = vec![0x42u8; 300 * 1024];
        std::fs::write(&file_path, &data)?;

        let (hash, len) = hash_file_streaming(&file_path)?;
        assert_eq!(len, 300 * 1024);
        assert_eq!(hash, hex::encode(Sha256::digest(&data)));

        // Test empty file
        let empty_path = dir.path().join("empty.bin");
        std::fs::write(&empty_path, b"")?;
        let (empty_hash, empty_len) = hash_file_streaming(&empty_path)?;
        assert_eq!(empty_len, 0);
        assert_eq!(empty_hash, hex::encode(Sha256::digest(b"")));

        Ok(())
    }

    #[test]
    fn test_hash_file_streaming_zeroing_ranges_matches_zeroed_copy() {
        let dir = tempfile::tempdir().unwrap();
        let f1 = dir.path().join("signed.bin");
        let f2 = dir.path().join("zeroed.bin");
        let mut data = vec![0xABu8; 300_000];
        data[130_000..132_000].fill(0x55); // spans across 128 KiB chunk boundary
        std::fs::write(&f1, &data).unwrap();
        data[130_000..132_000].fill(0x00);
        std::fs::write(&f2, &data).unwrap();

        let (h1, len1) = hash_file_streaming_zeroing_ranges(&f1, &[(130_000, 2_000)]).unwrap();
        let (h2, len2) = hash_file_streaming(&f2).unwrap();
        assert_eq!((h1, len1), (h2, len2));
    }

    #[test]
    fn test_write_secret_file_atomic_and_permissions() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let secret_path = dir.path().join("nested").join("key.pem");
        write_secret_file(&secret_path, b"super-secret-key-v1")?;
        assert_eq!(std::fs::read(&secret_path)?, b"super-secret-key-v1");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&secret_path)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "secret file must be created with 0o600 mode");
        }

        // Overwriting replaces atomically with a fresh 0o600 inode.
        write_secret_file(&secret_path, b"super-secret-key-v2")?;
        assert_eq!(std::fs::read(&secret_path)?, b"super-secret-key-v2");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&secret_path)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        Ok(())
    }

    #[test]
    fn test_case_fold_cache_bounds_parent_dir_traversal() -> anyhow::Result<()> {
        let outer = tempfile::tempdir()?;
        let secret = outer.path().join("OutsideSecret.txt");
        std::fs::write(&secret, b"top-secret")?;

        let base = outer.path().join("sdk");
        let sub = base.join("Include");
        std::fs::create_dir_all(&sub)?;
        let target = base.join("Target.h");
        std::fs::write(&target, b"// ok")?;

        let cache = CaseFoldCache::new();

        // Direct escape above `base_dir` must be rejected even though the file exists.
        assert_eq!(
            cache.resolve(&base, Path::new("../OutsideSecret.txt")),
            None
        );
        assert_eq!(
            cache.resolve(&base, Path::new("include/../../OutsideSecret.txt")),
            None
        );
        assert_eq!(
            cache.resolve(&base, Path::new(r"include\..\..\outsidesecret.txt")),
            None
        );

        // In-bounds `..` that stays inside `base_dir` must still resolve case-insensitively.
        assert_eq!(
            cache.resolve(&base, Path::new("include/../target.h")),
            Some(target)
        );
        Ok(())
    }

    #[test]
    fn test_create_temp_file_nofollow_unique_and_permissions() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let (f1, p1) = create_temp_file_nofollow(dir.path(), "crorust-test-")?;
        let (f2, p2) = create_temp_file_nofollow(dir.path(), "crorust-test-")?;
        drop(f1);
        drop(f2);

        assert_ne!(p1, p2);
        assert!(p1.exists());
        assert!(p2.exists());
        let name1 = p1.file_name().unwrap().to_string_lossy();
        assert!(name1.starts_with("crorust-test-"));
        assert_eq!(name1.len(), "crorust-test-".len() + 16);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&p1)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let u1 = unique_temp_path(dir.path(), "prefix");
        let u2 = unique_temp_path(dir.path(), "prefix");
        assert_ne!(u1, u2);
        assert_eq!(u1.parent(), Some(dir.path()));
        assert!(!u1.exists());
        assert!(!u2.exists());

        let missing_dir = dir.path().join("nonexistent-subdir");
        let u3 = unique_temp_path(&missing_dir, "prefix");
        assert_eq!(u3.parent(), Some(missing_dir.as_path()));
        assert!(!u3.exists());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn test_create_file_nofollow_rejects_symlinks_on_unix() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let target = dir.path().join("target.txt");
        std::fs::write(&target, b"original")?;

        let symlink_to_file = dir.path().join("link_to_file");
        std::os::unix::fs::symlink(&target, &symlink_to_file)?;
        assert!(
            create_file_nofollow(&symlink_to_file).is_err(),
            "create_file_nofollow must refuse a pre-existing symlink to a regular file"
        );
        assert_eq!(std::fs::read(&target)?, b"original");

        let dangling_symlink = dir.path().join("dangling_link");
        std::os::unix::fs::symlink(dir.path().join("nonexistent"), &dangling_symlink)?;
        assert!(
            create_file_nofollow(&dangling_symlink).is_err(),
            "create_file_nofollow must refuse a dangling symlink"
        );

        let regular = dir.path().join("regular.txt");
        let mut f = create_file_nofollow(&regular)?;
        std::io::Write::write_all(&mut f, b"ok")?;
        assert_eq!(std::fs::read(&regular)?, b"ok");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn copy_via_sibling_temp_preserves_0o755_mode() -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir()?;
        let src = dir.path().join("src_exec");
        let dst = dir.path().join("dst_exec");
        std::fs::write(&src, b"#!/bin/sh\n")?;
        std::fs::set_permissions(&src, std::fs::Permissions::from_mode(0o755))?;

        copy_via_sibling_temp(&src, &dst)?;
        let mode = std::fs::metadata(&dst)?.permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o755,
            "copy_via_sibling_temp must preserve 0o755 mode"
        );
        Ok(())
    }
}
