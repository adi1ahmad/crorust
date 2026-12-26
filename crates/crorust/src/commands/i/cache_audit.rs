use crate::toolchain::catalog::ToolCatalog;
use anyhow::Result;
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::Path;
use std::time::{Duration, SystemTime};

const DEFAULT_INCOMPLETE_GRACE_PERIOD: Duration = Duration::from_secs(60);

fn compute_file_digest_matching(path: &Path, expected_hex: &str) -> Result<Option<String>> {
    use sha1::Sha1;
    let mut file = std::fs::File::open(path)?;
    let mut buf = [0u8; 65536];
    match expected_hex.len() {
        64 => {
            let mut hasher = Sha256::new();
            loop {
                let n = file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            Ok(Some(hex::encode(hasher.finalize())))
        }
        40 => {
            let mut hasher = Sha1::new();
            loop {
                let n = file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            Ok(Some(hex::encode(hasher.finalize())))
        }
        _ => Ok(None),
    }
}

pub fn audit_and_clean_cache(cache_root: &Path, label: &str) -> Result<(usize, u64)> {
    audit_and_clean_cache_with_options(cache_root, label, DEFAULT_INCOMPLETE_GRACE_PERIOD, false)
}

pub fn audit_and_clean_cache_with_options(
    cache_root: &Path,
    _label: &str,
    min_age: Duration,
    force: bool,
) -> Result<(usize, u64)> {
    if !cache_root.exists() {
        return Ok((0, 0));
    }

    crate::commands::cache::prune_cache_dir(cache_root);
    let mut removed_count = 0usize;
    let mut freed_bytes = 0u64;

    let download_dir = cache_root.join("download");
    if download_dir.is_dir() {
        if let Ok(entries) = std::fs::read_dir(&download_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_file() {
                    continue;
                }
                let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                if let Some(expected_sha) = ToolCatalog::expected_sha256_for_filename(fname) {
                    let lock_key = format!("download-{fname}");
                    if !try_run_with_audit_locks(cache_root, &[lock_key.as_str(), fname], || {
                        match compute_file_digest_matching(&path, expected_sha) {
                            Ok(Some(actual_sha))
                                if actual_sha.eq_ignore_ascii_case(expected_sha) => {}
                            Ok(Some(actual_sha)) => {
                                let size = path.metadata().map(|m| m.len()).unwrap_or(0);
                                eprintln!(
                                    "  [clean-cache] Removing corrupted archive {} (expected {}, got {})",
                                    path.display(),
                                    &expected_sha[..8],
                                    &actual_sha[..8]
                                );
                                let _ = std::fs::remove_file(&path);
                                removed_count += 1;
                                freed_bytes += size;
                            }
                            Ok(None) | Err(_) => {}
                        }
                    }) {
                        tracing::debug!(
                            path = %path.display(),
                            "Skipping actively locked download archive during cache audit"
                        );
                    }
                }
            }
        }
    }

    let tools_dir = cache_root.join("tools");
    if tools_dir.is_dir() {
        if let Ok(hosts) = std::fs::read_dir(&tools_dir) {
            for host_entry in hosts.flatten() {
                let host_path = host_entry.path();
                if !host_path.is_dir() {
                    continue;
                }
                if host_path.join(".complete").exists() {
                    continue;
                }
                if let Ok(categories) = std::fs::read_dir(&host_path) {
                    for cat_entry in categories.flatten() {
                        let cat_path = cat_entry.path();
                        if !cat_path.is_dir() {
                            continue;
                        }
                        // 2-level tool layouts (e.g. `tools/gradle/custom-<ver>-<hash>/.complete`):
                        // do not descend into `bin/`, `lib/`, `init.d/` and wipe them as incomplete versions.
                        if cat_path.join(".complete").exists() {
                            continue;
                        }
                        let cat_name = cat_entry.file_name().to_string_lossy().into_owned();
                        if let Ok(versions) = std::fs::read_dir(&cat_path) {
                            for ver_entry in versions.flatten() {
                                let ver_path = ver_entry.path();
                                if !ver_path.is_dir() || ver_path.join(".complete").exists() {
                                    continue;
                                }
                                let ver_name = ver_entry.file_name().to_string_lossy().into_owned();
                                // 4-level tool layouts (e.g. `tools/<host>/platforms/android-34/34/.complete`):
                                // preserve the container dir and only prune incomplete version children.
                                if has_descendant_complete(&ver_path, 2) {
                                    if let Ok(sub_versions) = std::fs::read_dir(&ver_path) {
                                        for sub_entry in sub_versions.flatten() {
                                            let sub_path = sub_entry.path();
                                            if sub_path.is_dir()
                                                && !sub_path.join(".complete").exists()
                                                && !has_descendant_complete(&sub_path, 1)
                                            {
                                                let compound = format!("{cat_name}-{ver_name}");
                                                let keys = [
                                                    compound.as_str(),
                                                    cat_name.as_str(),
                                                    ver_name.as_str(),
                                                ];
                                                if remove_incomplete_dir_guarded(
                                                    cache_root,
                                                    &sub_path,
                                                    &keys,
                                                    min_age,
                                                    force,
                                                    "tool",
                                                    &mut removed_count,
                                                    &mut freed_bytes,
                                                ) {}
                                            }
                                        }
                                    }
                                    continue;
                                }
                                let keys = [cat_name.as_str(), ver_name.as_str(), "Android.ndk"];
                                let _ = remove_incomplete_dir_guarded(
                                    cache_root,
                                    &ver_path,
                                    &keys,
                                    min_age,
                                    force,
                                    "tool",
                                    &mut removed_count,
                                    &mut freed_bytes,
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    let sysroots_dir = cache_root.join("sysroots");
    if sysroots_dir.is_dir() {
        if let Ok(sdk_entries) = std::fs::read_dir(&sysroots_dir) {
            for sdk_entry in sdk_entries.flatten() {
                let sdk_path = sdk_entry.path();
                if !sdk_path.is_dir() {
                    continue;
                }
                // Unversioned SDK layout (e.g. `sysroots/MacOSX.sdk/.complete` or legacy SDK root
                // with `SDKSettings.json`): do not descend into `usr/`, `System/`, `crt/`
                // and treat them as incomplete versions.
                if is_complete_sysroot_dir(&sdk_path) {
                    continue;
                }
                let sdk_name = sdk_entry.file_name().to_string_lossy().into_owned();
                if let Ok(versions) = std::fs::read_dir(&sdk_path) {
                    for ver_entry in versions.flatten() {
                        let ver_path = ver_entry.path();
                        if ver_path.is_dir()
                            && !is_complete_sysroot_dir(&ver_path)
                            && !has_descendant_complete(&ver_path, 2)
                        {
                            let ver_name = ver_entry.file_name().to_string_lossy().into_owned();
                            let keys = [sdk_name.as_str(), ver_name.as_str(), "macos-sdk"];
                            let _ = remove_incomplete_dir_guarded(
                                cache_root,
                                &ver_path,
                                &keys,
                                min_age,
                                force,
                                "sysroot",
                                &mut removed_count,
                                &mut freed_bytes,
                            );
                        }
                    }
                }
            }
        }
    }

    Ok((removed_count, freed_bytes))
}

#[allow(clippy::too_many_arguments)]
fn remove_incomplete_dir_guarded(
    cache_root: &Path,
    dir: &Path,
    lock_keys: &[&str],
    min_age: Duration,
    force: bool,
    kind: &str,
    removed_count: &mut usize,
    freed_bytes: &mut u64,
) -> bool {
    if !force && is_recently_modified(dir, min_age) {
        tracing::debug!(
            path = %dir.display(),
            "Skipping recently modified incomplete {kind} directory during cache audit"
        );
        return false;
    }
    let mut removed = false;
    let locked = try_run_with_audit_locks(cache_root, lock_keys, || {
        // Re-check marker inside the lock in case a concurrent build just finished.
        if is_complete_sysroot_dir(dir) || dir.join(".complete").exists() {
            return;
        }
        let size = crate::commands::cache::compute_dir_size(dir);
        eprintln!(
            "  [clean-cache] Removing incomplete {kind} extraction {}",
            dir.display()
        );
        if std::fs::remove_dir_all(dir).is_ok() {
            *removed_count += 1;
            *freed_bytes += size;
            removed = true;
        }
    });
    if !locked {
        tracing::debug!(
            path = %dir.display(),
            "Skipping actively locked incomplete {kind} directory during cache audit"
        );
    }
    removed
}

fn is_recently_modified(path: &Path, min_age: Duration) -> bool {
    if min_age.is_zero() {
        return false;
    }
    let now = SystemTime::now();
    let check_time = |p: &Path| -> bool {
        let Ok(meta) = std::fs::symlink_metadata(p) else {
            return false;
        };
        let Ok(modified) = meta.modified() else {
            return false;
        };
        match now.duration_since(modified) {
            Ok(age) => age < min_age,
            Err(_) => true,
        }
    };
    if check_time(path) {
        return true;
    }
    if let Ok(entries) = std::fs::read_dir(path) {
        for entry in entries.flatten() {
            if check_time(&entry.path()) {
                return true;
            }
        }
    }
    false
}

/// Attempts non-blocking `fd_lock::RwLock::try_write()` across any existing matching lockfile(s)
/// under `<cache_root>/locks/` (both `<sanitized_key>.lock` and `<sha256(key)>.lock`, matching
/// `crorust_common::with_file_lock`). Returns `false` and skips `f` if any lock is held.
fn try_run_with_audit_locks(cache_root: &Path, keys: &[&str], f: impl FnOnce()) -> bool {
    let lock_dir = cache_root.join("locks");
    if !lock_dir.is_dir() {
        f();
        return true;
    }

    let mut lock_paths = Vec::new();
    for key in keys {
        if key.is_empty() {
            continue;
        }
        let sanitized = key.replace(['/', '\\', ':'], "-");
        let direct = lock_dir.join(format!("{sanitized}.lock"));
        if direct.is_file() && !lock_paths.contains(&direct) {
            lock_paths.push(direct);
        }
        let hashed_raw = lock_dir.join(format!("{}.lock", hex::encode(Sha256::digest(key.as_bytes()))));
        if hashed_raw.is_file() && !lock_paths.contains(&hashed_raw) {
            lock_paths.push(hashed_raw);
        }
        let hashed_san = lock_dir.join(format!(
            "{}.lock",
            hex::encode(Sha256::digest(sanitized.as_bytes()))
        ));
        if hashed_san.is_file() && !lock_paths.contains(&hashed_san) {
            lock_paths.push(hashed_san);
        }
    }

    fn acquire_and_run(paths: &[std::path::PathBuf], f: impl FnOnce()) -> bool {
        let Some((first, rest)) = paths.split_first() else {
            f();
            return true;
        };
        let Ok(file) = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(first)
        else {
            return acquire_and_run(rest, f);
        };
        let mut rw = fd_lock::RwLock::new(file);
        let acquired = match rw.try_write() {
            Ok(_guard) => acquire_and_run(rest, f),
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => false,
            Err(_) => false,
        };
        acquired
    }

    acquire_and_run(&lock_paths, f)
}

fn has_descendant_complete(dir: &Path, max_depth: usize) -> bool {
    if max_depth == 0 {
        return false;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir()
            && (crate::core::env::sdk_locator::has_complete_marker(&path)
                || has_descendant_complete(&path, max_depth - 1))
        {
            return true;
        }
    }
    false
}

fn is_complete_sysroot_dir(dir: &Path) -> bool {
    crate::core::env::sdk_locator::has_complete_marker(dir)
        || dir.join("SDKSettings.json").is_file()
        || dir.join("SDKSettings.plist").is_file()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_audit_preserves_two_level_custom_gradle_with_complete_marker() {
        let tmp = tempfile::tempdir().unwrap();
        let cache_root = tmp.path();

        // 2-level custom Gradle layout: tools/gradle/custom-8.10-abcd1234/.complete
        let custom_gradle = cache_root
            .join("tools")
            .join("gradle")
            .join("custom-8.10-abcd1234");
        std::fs::create_dir_all(custom_gradle.join("bin")).unwrap();
        std::fs::create_dir_all(custom_gradle.join("lib")).unwrap();
        std::fs::write(custom_gradle.join(".complete"), b"ok").unwrap();
        std::fs::write(custom_gradle.join("bin").join("gradle"), b"#!/bin/sh").unwrap();
        std::fs::write(custom_gradle.join("lib").join("launcher.jar"), b"jar").unwrap();

        // Sibling incomplete 3-level tool without .complete must still be removed
        let incomplete_tool = cache_root
            .join("tools")
            .join("x86_64-unknown-linux-gnu")
            .join("kotlinc")
            .join("2.0.0");
        std::fs::create_dir_all(&incomplete_tool).unwrap();
        std::fs::write(incomplete_tool.join("partial.bin"), b"partial").unwrap();

        let (removed, _freed) =
            audit_and_clean_cache_with_options(cache_root, "test", Duration::ZERO, false).unwrap();
        assert_eq!(removed, 1);
        assert!(
            custom_gradle.join("bin").join("gradle").is_file(),
            "custom Gradle bin/ must not be wiped"
        );
        assert!(
            custom_gradle.join("lib").join("launcher.jar").is_file(),
            "custom Gradle lib/ must not be wiped"
        );
        assert!(
            !incomplete_tool.exists(),
            "incomplete 3-level tool without .complete must be cleaned"
        );
    }

    #[test]
    fn test_audit_preserves_four_level_tools_and_legacy_unversioned_sysroots() {
        let tmp = tempfile::tempdir().unwrap();
        let cache_root = tmp.path();

        // 4-level Android platform tool layout: tools/<host>/platforms/android-34/34/.complete
        let android_platform = cache_root
            .join("tools")
            .join("x86_64-unknown-linux-gnu")
            .join("platforms")
            .join("android-34")
            .join("34");
        std::fs::create_dir_all(&android_platform).unwrap();
        std::fs::write(android_platform.join(".complete"), b"ok").unwrap();
        std::fs::write(android_platform.join("android.jar"), b"jar").unwrap();

        // Legacy unversioned MacOSX.sdk with SDKSettings.json (no .complete)
        let mac_sdk = cache_root.join("sysroots").join("MacOSX.sdk");
        std::fs::create_dir_all(mac_sdk.join("usr").join("include")).unwrap();
        std::fs::write(mac_sdk.join("SDKSettings.json"), b"{}").unwrap();

        // Versioned Windows.sdk with per-arch `.complete.x86_64` marker
        let win_sdk = cache_root
            .join("sysroots")
            .join("Windows.sdk")
            .join("10.0.22621.0");
        std::fs::create_dir_all(win_sdk.join("crt").join("include")).unwrap();
        std::fs::write(win_sdk.join(".complete.x86_64"), b"ok").unwrap();

        let (removed, _freed) =
            audit_and_clean_cache_with_options(cache_root, "test", Duration::ZERO, false).unwrap();
        assert_eq!(removed, 0);
        assert!(android_platform.join("android.jar").is_file());
        assert!(mac_sdk.join("usr").join("include").is_dir());
        assert!(win_sdk.join("crt").join("include").is_dir());
    }

    #[test]
    fn test_sec03_audit_skips_recently_modified_and_actively_locked_entries() {
        let tmp = tempfile::tempdir().unwrap();
        let cache_root = tmp.path();

        let incomplete_tool = cache_root
            .join("tools")
            .join("x86_64-unknown-linux-gnu")
            .join("kotlinc")
            .join("2.1.0");
        std::fs::create_dir_all(&incomplete_tool).unwrap();
        std::fs::write(incomplete_tool.join("partial.bin"), b"in-progress").unwrap();

        // 1. Default 60s grace period must protect a freshly modified directory.
        let (removed_recent, _) = audit_and_clean_cache(cache_root, "test").unwrap();
        assert_eq!(removed_recent, 0);
        assert!(incomplete_tool.exists());

        // 2. Actively held `fd_lock` on `<cache>/locks/<sha256(kotlinc)>.lock` must protect
        //    the directory even when `force = true` and `min_age = ZERO`.
        let lock_dir = cache_root.join("locks");
        std::fs::create_dir_all(&lock_dir).unwrap();
        let lock_path = lock_dir.join(format!("{}.lock", hex::encode(Sha256::digest(b"kotlinc"))));
        let lock_file = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .unwrap();
        let mut rw = fd_lock::RwLock::new(lock_file);
        let guard = rw.write().unwrap();

        let (removed_locked, _) =
            audit_and_clean_cache_with_options(cache_root, "test", Duration::ZERO, true).unwrap();
        assert_eq!(removed_locked, 0);
        assert!(incomplete_tool.exists());

        drop(guard);

        // 3. Once unlocked, `force = true` removes the stale incomplete directory cleanly.
        let (removed_after_unlock, _) =
            audit_and_clean_cache_with_options(cache_root, "test", Duration::from_secs(60), true)
                .unwrap();
        assert_eq!(removed_after_unlock, 1);
        assert!(!incomplete_tool.exists());
    }
}
