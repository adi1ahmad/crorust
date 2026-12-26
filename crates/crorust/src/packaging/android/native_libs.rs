//! Native shared-library (`.so`) collection, transitive ELF dependency tracing,
//! `libc++_shared.so` injection, and cached AAR native-lib lookup for Android packaging.

use crate::cargo::CompilationCrateKind;
use crate::core::env::SessionExecutionContext;
use crate::packaging::PackagingContext;
use anyhow::{Context, Result};
use crorust_android::AndroidAbi;
use std::collections::HashSet;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

/// Resolves compiled cdylibs, traces transitive ELF dependencies, and attaches
/// `libc++_shared.so` when required across all active Android target ABIs.
pub(crate) fn collect_native_libraries(
    env: &SessionExecutionContext,
    ctx: &PackagingContext,
) -> Result<Vec<(AndroidAbi, PathBuf)>> {
    let mut libraries: Vec<(AndroidAbi, PathBuf)> = Vec::new();
    let ndk_home = env.resolve_android_ndk();

    for target_desc in env.build_target().iter_compile_targets() {
        let compiled_cdylib =
            env.resolve_cargo_artifact(&ctx.cargo_dir, target_desc, CompilationCrateKind::Cdylib)?;

        let target_subfolder = match target_desc.rust_target_triple() {
            Ok(triple) if !target_desc.targets_current_host().unwrap_or(false) => {
                ctx.cargo_dir.join(triple)
            }
            _ => ctx.cargo_dir.to_path_buf(),
        };
        let build_deps_folder = target_subfolder
            .join(target_desc.optimization_profile().to_string())
            .join("deps");

        let mut candidate_search_dirs = env
            .cargo_session()
            .collect_build_dependency_search_paths(&ctx.cargo_dir, target_desc)
            .with_context(|| {
                format!(
                    "Locating dependent native shared libraries in `{}` for target {:?}",
                    ctx.cargo_dir.display(),
                    target_desc
                )
            })?;
        candidate_search_dirs.push(build_deps_folder);
        if let Some(ndk_clang_dir) =
            crate::cargo::find_ndk_clang_lib_dir(&ndk_home, target_desc.target_arch())
        {
            candidate_search_dirs.push(ndk_clang_dir);
        }
        let search_paths = candidate_search_dirs
            .iter()
            .map(AsRef::as_ref)
            .collect::<Vec<_>>();

        let ndk_sysroot_libs = ndk_home
            .join("usr/lib")
            .join(target_desc.android_ndk_triple());
        let min_api_str = env
            .manifest_config()
            .android_platform_config()
            .resolved_sdk_levels()
            .min_sdk
            .to_string();
        let min_api_libs = ndk_sysroot_libs.join(&min_api_str);
        let provided_libs_paths = [ndk_sysroot_libs.as_path(), min_api_libs.as_path()];

        let explicit_libs = vec![compiled_cdylib];

        let mut library_filter = HashSet::new();
        for bin_file in &explicit_libs {
            if let Some(name) = bin_file.file_name() {
                library_filter.insert(name.to_os_string());
            }
        }
        for candidate_dir in provided_libs_paths {
            library_filter.extend(crorust_common::elf_resolver::scan_directory_for_libraries(
                candidate_dir,
            )?);
        }
        library_filter.remove(OsStr::new("libc++_shared.so"));

        let mut requires_cxx_runtime = false;
        for bin_file in explicit_libs {
            libraries.push((target_desc.android_target_abi(), bin_file.clone()));

            let resolution = crorust_common::elf_resolver::trace_dynamic_dependencies(
                &bin_file,
                &search_paths,
                &library_filter,
            )
            .with_context(|| {
                format!(
                    "Transitive ELF dependency traversal failed for `{}`",
                    bin_file.display()
                )
            })?;

            requires_cxx_runtime |= resolution.requires_ndk_cxx_runtime;
            for dep_lib in resolution.resolved_paths {
                libraries.push((target_desc.android_target_abi(), dep_lib));
            }
        }

        if requires_cxx_runtime {
            let libcxx = ndk_sysroot_libs.join("libc++_shared.so");
            libraries.push((target_desc.android_target_abi(), libcxx));
        }
    }

    Ok(libraries)
}

/// Scans already-unpacked AAR directories (`<unpacked_aars_dir>/*/jni/<abi>/*.so`) for
/// native libraries matching `target_abis` so `FastPathBinaryOnly` preserves AAR `.so` files.
pub(crate) fn collect_cached_aar_native_libs(
    unpacked_aars_dir: &Path,
    target_abis: &HashSet<AndroidAbi>,
) -> Result<Vec<(AndroidAbi, PathBuf)>> {
    let mut libs = Vec::new();
    let aar_entries = match std::fs::read_dir(unpacked_aars_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(libs),
        Err(err) => {
            return Err(err).with_context(|| {
                format!(
                    "Failed reading unpacked AAR directory `{}`",
                    unpacked_aars_dir.display()
                )
            });
        }
    };
    let mut aar_dirs = Vec::new();
    for entry in aar_entries {
        let entry = entry.with_context(|| {
            format!(
                "Failed iterating unpacked AAR directory `{}`",
                unpacked_aars_dir.display()
            )
        })?;
        let path = entry.path();
        if path.is_dir() {
            aar_dirs.push(path);
        }
    }
    aar_dirs.sort();

    for aar_dir in aar_dirs {
        let jni_dir = aar_dir.join("jni");
        let abi_entries = match std::fs::read_dir(&jni_dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("Failed reading AAR JNI directory `{}`", jni_dir.display())
                });
            }
        };
        let mut abi_dirs = Vec::new();
        for entry in abi_entries {
            let entry = entry.with_context(|| {
                format!("Failed iterating AAR JNI directory `{}`", jni_dir.display())
            })?;
            let path = entry.path();
            if path.is_dir() {
                abi_dirs.push(path);
            }
        }
        abi_dirs.sort();

        for abi_dir in abi_dirs {
            let Some(abi_name) = abi_dir.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let abi = match abi_name {
                "arm64-v8a" => AndroidAbi::Arm64V8a,
                "armeabi-v7a" => AndroidAbi::ArmV7a,
                "x86_64" => AndroidAbi::X86_64,
                "x86" => AndroidAbi::X86,
                _ => continue,
            };
            if !target_abis.contains(&abi) {
                continue;
            }
            let mut so_paths = Vec::new();
            for entry in std::fs::read_dir(&abi_dir).with_context(|| {
                format!("Failed reading AAR ABI directory `{}`", abi_dir.display())
            })? {
                let entry = entry.with_context(|| {
                    format!("Failed iterating AAR ABI directory `{}`", abi_dir.display())
                })?;
                let path = entry.path();
                if path.is_file() && path.extension().is_some_and(|ext| ext == "so") {
                    so_paths.push(path);
                }
            }
            so_paths.sort();
            for so in so_paths {
                libs.push((abi, so));
            }
        }
    }
    Ok(libs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_collect_cached_aar_native_libs_preserves_target_abis_only() {
        let tmp = tempfile::tempdir().unwrap();
        let arm64 = tmp.path().join("games-activity/jni/arm64-v8a");
        let x86 = tmp.path().join("games-activity/jni/x86");
        std::fs::create_dir_all(&arm64).unwrap();
        std::fs::create_dir_all(&x86).unwrap();
        let arm64_so = arm64.join("libgame.so");
        std::fs::write(&arm64_so, b"ELF").unwrap();
        std::fs::write(x86.join("libgame.so"), b"ELF").unwrap();

        let mut abis = HashSet::new();
        abis.insert(AndroidAbi::Arm64V8a);
        let found = collect_cached_aar_native_libs(tmp.path(), &abis).unwrap();
        assert_eq!(found, vec![(AndroidAbi::Arm64V8a, arm64_so)]);
    }
}
