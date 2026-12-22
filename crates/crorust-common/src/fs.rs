use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Generates a process- and thread-unique temporary path inside `dir`.
pub fn unique_temp_path(dir: &Path, prefix: &str) -> PathBuf {
    let pid = std::process::id();
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    dir.join(format!("{prefix}-{pid}-{seq}"))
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
        let mut cache = self.cache.lock().ok()?;

        if !cache.contains_key(dir) {
            let mut entries = Vec::new();
            if let Ok(read_dir) = std::fs::read_dir(dir) {
                for entry in read_dir.flatten() {
                    if let Ok(name) = entry.file_name().into_string() {
                        entries.push(name);
                    }
                }
            }
            cache.insert(dir.to_path_buf(), entries);
        }

        let entries = cache.get(dir)?;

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

    if let Some(parent) = out_yaml_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(out_yaml_path, yaml)?;
    Ok(())
}

fn copy_via_sibling_temp(src: &Path, dst: &Path) -> std::io::Result<()> {
    let parent = dst.parent().unwrap_or_else(|| Path::new("."));
    let sibling_tmp = unique_temp_path(parent, ".replace-tmp");
    let mut guard = crate::temp::TempPathGuard::new(sibling_tmp.clone());

    std::fs::copy(src, &sibling_tmp)?;
    if let Ok(f) = std::fs::File::open(&sibling_tmp) {
        let _ = f.sync_all();
    }
    std::fs::rename(&sibling_tmp, dst)?;
    guard.disarm();
    let _ = std::fs::remove_file(src);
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
            .or_else(|_| copy_via_sibling_temp(src, dst))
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

/// Streams a file in 128 KiB chunks, zeroing any byte ranges in `zero_ranges` (`(start, len)`)
/// before feeding SHA-256. Returns `(lowercase_hex_digest, total_bytes_read)`.
pub fn hash_file_streaming_zeroing_ranges(
    path: &Path,
    zero_ranges: &[(u64, u64)],
) -> Result<(String, u64)> {
    let mut file = std::fs::File::open(path)
        .with_context(|| format!("Failed to open '{}' for streaming hash", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 131_072];
    let mut offset: u64 = 0;

    loop {
        let n = file.read(&mut buf)?;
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
}
