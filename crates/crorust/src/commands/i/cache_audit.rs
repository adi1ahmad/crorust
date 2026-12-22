use crate::toolchain::catalog::ToolCatalog;
use anyhow::Result;
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::Path;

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

pub fn audit_and_clean_cache(cache_root: &Path, _label: &str) -> Result<(usize, u64)> {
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
                    match compute_file_digest_matching(&path, expected_sha) {
                        Ok(Some(actual_sha)) if actual_sha.eq_ignore_ascii_case(expected_sha) => {}
                        Ok(Some(actual_sha)) => {
                            let size = path.metadata().map(|m| m.len()).unwrap_or(0);
                            println!(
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
                        if let Ok(versions) = std::fs::read_dir(&cat_path) {
                            for ver_entry in versions.flatten() {
                                let ver_path = ver_entry.path();
                                if !ver_path.is_dir() || ver_path.join(".complete").exists() {
                                    continue;
                                }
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
                                                let size = crate::commands::cache::compute_dir_size(
                                                    &sub_path,
                                                );
                                                println!(
                                                    "  [clean-cache] Removing incomplete tool extraction {}",
                                                    sub_path.display()
                                                );
                                                let _ = std::fs::remove_dir_all(&sub_path);
                                                removed_count += 1;
                                                freed_bytes += size;
                                            }
                                        }
                                    }
                                    continue;
                                }
                                let size = crate::commands::cache::compute_dir_size(&ver_path);
                                println!(
                                    "  [clean-cache] Removing incomplete tool extraction {}",
                                    ver_path.display()
                                );
                                let _ = std::fs::remove_dir_all(&ver_path);
                                removed_count += 1;
                                freed_bytes += size;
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
                // with `SDKSettings.json`/`crt/include`): do not descend into `usr/`, `System/`, `crt/`
                // and treat them as incomplete versions.
                if is_complete_sysroot_dir(&sdk_path) {
                    continue;
                }
                if let Ok(versions) = std::fs::read_dir(&sdk_path) {
                    for ver_entry in versions.flatten() {
                        let ver_path = ver_entry.path();
                        if ver_path.is_dir()
                            && !is_complete_sysroot_dir(&ver_path)
                            && !has_descendant_complete(&ver_path, 2)
                        {
                            let size = crate::commands::cache::compute_dir_size(&ver_path);
                            println!(
                                "  [clean-cache] Removing incomplete sysroot extraction {}",
                                ver_path.display()
                            );
                            let _ = std::fs::remove_dir_all(&ver_path);
                            removed_count += 1;
                            freed_bytes += size;
                        }
                    }
                }
            }
        }
    }

    Ok((removed_count, freed_bytes))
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
            && (path.join(".complete").exists() || has_descendant_complete(&path, max_depth - 1))
        {
            return true;
        }
    }
    false
}

fn is_complete_sysroot_dir(dir: &Path) -> bool {
    dir.join(".complete").exists()
        || dir.join("SDKSettings.json").is_file()
        || dir.join("SDKSettings.plist").is_file()
        || dir.join("crt").join("include").is_dir()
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

        let (removed, _freed) = audit_and_clean_cache(cache_root, "test").unwrap();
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

        // Legacy unversioned Windows.sdk with crt/include (no .complete)
        let win_sdk = cache_root.join("sysroots").join("Windows.sdk");
        std::fs::create_dir_all(win_sdk.join("crt").join("include")).unwrap();

        let (removed, _freed) = audit_and_clean_cache(cache_root, "test").unwrap();
        assert_eq!(removed, 0);
        assert!(android_platform.join("android.jar").is_file());
        assert!(mac_sdk.join("usr").join("include").is_dir());
        assert!(win_sdk.join("crt").join("include").is_dir());
    }
}
