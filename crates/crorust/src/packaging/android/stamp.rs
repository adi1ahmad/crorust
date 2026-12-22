//! Canonical incremental cache stamping for Android bytecode, resources, and native libraries.

use crate::cargo::CompilationCrateKind;
use crate::core::env::SessionExecutionContext;
use crate::packaging_cache::AndroidBytecodeStamp;
use anyhow::Result;
use std::path::{Path, PathBuf};

/// Concatenates sorted `R.txt` symbol tables from unpacked AAR directories so
/// bytecode stamp computation detects any resource-symbol changes deterministically.
pub(crate) fn collect_unpacked_r_symbols(unpacked_aars_dir: &Path) -> String {
    let mut r_concat = String::new();
    if unpacked_aars_dir.is_dir() {
        if let Ok(entries) = std::fs::read_dir(unpacked_aars_dir) {
            let mut paths: Vec<_> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
            paths.sort();
            for dir in paths {
                let r_txt = dir.join("R.txt");
                if let Ok(content) = std::fs::read_to_string(r_txt) {
                    r_concat.push_str(&content);
                }
            }
        }
    }
    r_concat
}

/// Computes the canonical `AndroidBytecodeStamp` covering Kotlin/Java sources, project `res/`
/// resources, Maven dependencies + lockfile, `R.txt` symbols, SDK levels, and toolchain config.
pub(crate) fn compute_android_bytecode_stamp(
    env: &SessionExecutionContext,
    r_symbols_text: &str,
) -> Result<AndroidBytecodeStamp> {
    let pkg_root = env.cargo_session().package_root_path();
    let source_dirs = [pkg_root.join("kotlin"), pkg_root.join("res")];
    let android_cfg = env.manifest_config().android_platform_config();
    let sdk_levels = android_cfg.resolved_sdk_levels();
    let min_sdk = sdk_levels.min_sdk;
    let desugar_enabled = min_sdk < 26;
    let desugar_rules_hash = if desugar_enabled {
        crate::toolchain::catalog::ToolCatalog::get_desugar_jdk_libs_config("2.1.4")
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
        sdk_levels.target_sdk,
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
