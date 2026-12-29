//! Canonical incremental cache stamping for Android bytecode, resources, and native libraries.

use super::native_libs::{collect_cached_aar_native_libs, collect_native_libraries};
use crate::cargo::CompilationCrateKind;
use crate::core::env::SessionExecutionContext;
use crate::packaging::PackagingContext;
use crate::packaging_cache::AndroidBytecodeStamp;
use anyhow::{Context, Result};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// Concatenates sorted `R.txt` symbol tables from unpacked AAR directories so
/// bytecode stamp computation detects any resource-symbol changes deterministically.
pub(crate) fn collect_unpacked_r_symbols(unpacked_aars_dir: &Path) -> Result<String> {
    let mut r_concat = String::new();
    if unpacked_aars_dir.is_dir() {
        let mut paths = Vec::new();
        for entry in std::fs::read_dir(unpacked_aars_dir).with_context(|| {
            format!(
                "Failed reading unpacked AAR directory `{}`",
                unpacked_aars_dir.display()
            )
        })? {
            let entry = entry.with_context(|| {
                format!(
                    "Failed iterating unpacked AAR directory `{}`",
                    unpacked_aars_dir.display()
                )
            })?;
            paths.push(entry.path());
        }
        paths.sort();
        for dir in paths {
            let r_txt = dir.join("R.txt");
            if r_txt.is_file() {
                let content = std::fs::read_to_string(&r_txt)
                    .with_context(|| format!("Failed reading R.txt at `{}`", r_txt.display()))?;
                r_concat.push_str(&content);
            }
        }
    }
    Ok(r_concat)
}

/// Computes the canonical `AndroidBytecodeStamp` covering Kotlin/Java sources, project `res/`
/// resources, Maven dependencies + lockfile, `R.txt` symbols, SDK levels, and toolchain config.
pub(crate) fn compute_android_bytecode_stamp(
    env: &SessionExecutionContext,
    r_symbols_text: &str,
) -> Result<AndroidBytecodeStamp> {
    let pkg_root = env.cargo_session().package_root_path();
    let mut source_dirs = env.android_kotlin_source_dirs();
    source_dirs.push(pkg_root.join("res"));
    let android_cfg = env.manifest_config().android_platform_config();
    let sdk_levels = android_cfg.resolved_sdk_levels();
    let min_sdk = sdk_levels.min_sdk;
    let desugar_enabled = min_sdk < 26;
    let desugar_rules_hash = if desugar_enabled {
        crate::toolchain::catalog::ToolCatalog::get_desugar_jdk_libs_config(
            crate::toolchain::catalog::DEFAULT_DESUGAR_VERSION,
        )
            .map(|a| a.sha256.to_string())
    } else {
        None
    };

    let deps_for_stamp =
        crate::android::compiler::deps_with_lockfile(&android_cfg.dependencies, pkg_root);
    let root_package = android_cfg.manifest.package.as_deref().unwrap_or("app");

    AndroidBytecodeStamp::compute(
        &source_dirs,
        &deps_for_stamp,
        r_symbols_text,
        min_sdk,
        sdk_levels.compile_sdk,
        desugar_enabled,
        desugar_rules_hash,
        root_package,
        android_cfg.jvm_target(),
        android_cfg.kotlin_version(),
    )
}

/// Collects sorted paths to compiled cdylib artifacts across all active Android ABIs.
pub(crate) fn collect_compiled_cdylib_paths(
    env: &SessionExecutionContext,
    cargo_dir: &Path,
) -> Vec<PathBuf> {
    let mut lib_paths = Vec::new();
    for target in env.build_target().iter_compile_targets() {
        if let Ok(lib) = env.resolve_cargo_artifact(cargo_dir, target, CompilationCrateKind::Cdylib)
        {
            lib_paths.push(lib);
        }
    }
    lib_paths.sort();
    lib_paths
}

/// Collects all native `.so` files that feed into the Android APK stamp:
/// compiled cdylibs, transitive ELF dependencies, and cached unpacked AAR JNI libraries.
pub(crate) fn collect_android_stamp_lib_paths(
    env: &SessionExecutionContext,
    ctx: &PackagingContext,
    unpacked_aars_dir: &Path,
) -> Result<Vec<PathBuf>> {
    let mut lib_paths = match collect_native_libraries(env, ctx) {
        Ok(libs) => libs.into_iter().map(|(_, path)| path).collect(),
        Err(_) => collect_compiled_cdylib_paths(env, &ctx.cargo_dir),
    };
    let target_abis: HashSet<_> = env
        .build_target()
        .iter_compile_targets()
        .map(|t| t.android_target_abi())
        .collect();
    for (_, path) in collect_cached_aar_native_libs(unpacked_aars_dir, &target_abis)? {
        lib_paths.push(path);
    }
    lib_paths.sort();
    lib_paths.dedup();
    Ok(lib_paths)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bytecode_stamp_changes_when_generated_wry_or_tauri_kotlin_changes() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let pkg_root = tmp.path().join("app");
        std::fs::create_dir_all(pkg_root.join("src"))?;
        std::fs::write(
            pkg_root.join("Cargo.toml"),
            "[package]\nname = \"tauri-stamp-app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )?;
        std::fs::write(pkg_root.join("src/lib.rs"), "")?;
        std::fs::write(pkg_root.join("manifest.toml"), "[android]\nmin_sdk = 24\n")?;

        let args = crate::ProjectBuildArguments {
            cargo: crate::CargoPipelineArguments {
                package: None,
                bin: None,
                project: None,
                manifest_path: Some(pkg_root.join("Cargo.toml")),
                target_dir: None,
                offline: true,
                features: Vec::new(),
                no_default_features: false,
                project_cache: false,
                global_cache: false,
                cache_dir: Some(tmp.path().join("cache")),
                skip_artifact_verification: false,
            },
            build_target: <crate::PlatformTargetArguments as clap::Parser>::parse_from([
                "crorust",
                "--platform",
                "android",
                "--arch",
                "arm64",
            ]),
            verbose: false,
        };
        let env = SessionExecutionContext::new(args)?;
        let tauri_dir = env.android_generated_kotlin_root().join("tauri");
        std::fs::create_dir_all(&tauri_dir)?;
        let tauri_kt = tauri_dir.join("TauriActivity.kt");
        std::fs::write(&tauri_kt, "abstract class TauriActivity")?;

        let stamp1 = compute_android_bytecode_stamp(&env, "")?;
        std::fs::write(&tauri_kt, "abstract class TauriActivity { val v = 2 }")?;
        let stamp2 = compute_android_bytecode_stamp(&env, "")?;
        assert_ne!(stamp1, stamp2);

        // Changing compile_sdk must invalidate AndroidBytecodeStamp.
        let s1 = AndroidBytecodeStamp::compute(
            &[],
            &[],
            "",
            23,
            34,
            false,
            None,
            "com.example.app",
            "17",
            "2.1.0",
        )?;
        let s2 = AndroidBytecodeStamp::compute(
            &[],
            &[],
            "",
            23,
            35,
            false,
            None,
            "com.example.app",
            "17",
            "2.1.0",
        )?;
        assert_ne!(s1, s2);
        Ok(())
    }
}
