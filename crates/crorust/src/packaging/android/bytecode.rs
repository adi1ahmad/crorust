//! Maven resolution, Kotlin/Java/D8 bytecode compilation, AAR manifest/resource merging,
//! and pre-flight GameActivity JNI ABI parity verification.

use crate::android::compiler::AndroidBytecodeCompiler;
use crate::android::mvn::{AndroidMvnResolver, ResolvedArtifacts};
use crate::core::env::SessionExecutionContext;
use anyhow::Result;
use crorust_android::{AndroidAbi, AndroidXmlManifestDescriptor, ResourceSymbols};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

pub(crate) struct CompiledBytecodeBundle {
    pub(crate) resolved_deps: ResolvedArtifacts,
    pub(crate) dex_paths: Vec<PathBuf>,
    pub(crate) resource_symbols: Option<ResourceSymbols>,
    pub(crate) aar_files: BTreeMap<(String, String, String), (PathBuf, String)>,
    pub(crate) manifest: AndroidXmlManifestDescriptor,
}

/// Returns true when the project's Android Kotlin source root (`<package_root>/kotlin`)
/// contains at least one `.kt` source file.
fn project_has_kotlin_sources(package_root: &Path) -> bool {
    let kotlin_src_dir = package_root.join("kotlin");
    kotlin_src_dir.is_dir()
        && walkdir::WalkDir::new(&kotlin_src_dir)
            .into_iter()
            .filter_map(|e| e.ok())
            .any(|e| e.file_type().is_file() && e.path().extension().is_some_and(|ext| ext == "kt"))
}

/// Resolves Maven AAR dependencies, compiles Kotlin/Java sources to DEX, merges AAR
/// manifests and resource tables, and validates GameActivity JNI ABI parity.
pub(crate) fn prepare_bytecode_and_resources(
    env: &SessionExecutionContext,
    libraries: &mut Vec<(AndroidAbi, PathBuf)>,
) -> Result<CompiledBytecodeBundle> {
    let package_root = env.cargo_session().package_root_path();
    let has_kotlin_sources = project_has_kotlin_sources(package_root);
    let android_cfg = env.manifest_config().android_platform_config();
    let resolved_deps = if !android_cfg.dependencies.is_empty() || has_kotlin_sources {
        let resolver = AndroidMvnResolver::new(env)?;
        resolver.resolve_and_unpack_with_kotlin(android_cfg, has_kotlin_sources)?
    } else {
        ResolvedArtifacts::default()
    };

    let target_abis: HashSet<_> = env
        .build_target()
        .iter_compile_targets()
        .map(|t| t.android_target_abi())
        .collect();
    for (target, lib_path) in &resolved_deps.native_libs {
        if target_abis.contains(target) {
            libraries.push((*target, lib_path.clone()));
        }
    }

    let pkg_root = env.cargo_session().package_root_path();
    let kotlin_src_dir = pkg_root.join("kotlin");
    let app_res_dir = pkg_root.join("res");
    let has_user_kotlin = kotlin_src_dir.exists()
        && walkdir::WalkDir::new(&kotlin_src_dir)
            .into_iter()
            .filter_map(|e| e.ok())
            .any(|e| {
                e.file_type().is_file()
                    && e.path()
                        .extension()
                        .is_some_and(|ext| ext == "kt" || ext == "java")
            });

    let (dex_paths, mut resource_symbols): (Vec<PathBuf>, Option<ResourceSymbols>) =
        if has_user_kotlin
            || !resolved_deps.classpath_jars.is_empty()
            || !resolved_deps.r_txt_files.is_empty()
            || app_res_dir.is_dir()
        {
            let compiler = AndroidBytecodeCompiler::new(env)?;
            compiler.compile(
                env.manifest_config().android_platform_config(),
                &resolved_deps,
            )?
        } else {
            (Vec::new(), None)
        };

    // Merge topological AAR `res/` directories first, then project `res/` last (highest precedence).
    let mut all_res_dirs = resolved_deps.res_dirs.clone();
    if app_res_dir.is_dir() {
        all_res_dirs.push(app_res_dir);
    }

    let aar_strings = crorust_android::manifest::collect_aar_strings(&all_res_dirs)?;
    let aar_files = crorust_android::manifest::collect_aar_file_resources(&all_res_dirs)?;

    let mut file_res_paths = BTreeMap::new();
    for (key, (_src, rel)) in &aar_files {
        file_res_paths.insert(key.clone(), rel.clone());
    }

    if let Some(ref mut symbols) = resource_symbols {
        symbols.string_values = aar_strings;
        symbols.file_resources = file_res_paths;
    } else if !aar_strings.is_empty() || !file_res_paths.is_empty() {
        resource_symbols = Some(ResourceSymbols {
            string_values: aar_strings,
            file_resources: file_res_paths,
            ..Default::default()
        });
    }

    let mut manifest = env
        .manifest_config()
        .android_platform_config()
        .manifest
        .clone();
    if !resolved_deps.manifest_files.is_empty() {
        crorust_android::manifest::merge_manifests(&mut manifest, &resolved_deps.manifest_files)?;
    }

    // Pre-flight GameActivity JNI ABI parity check:
    // Ensure compiled native .so matches bytecode in DEX/AARs before packaging.
    // Scan DEX files once (supporting multi-dex) to resolve GameActivity bytecode variant:
    let mut detected_dex_abi = None;
    for dex_path in &dex_paths {
        if let Ok(Some(abi)) = crate::android::detect_dex_file_game_activity_abi(dex_path) {
            detected_dex_abi = Some(abi);
            break;
        }
    }

    let explicit_ga_ver = env
        .manifest_config()
        .android_platform_config()
        .explicit_game_activity_version();

    for (_target_abi, library_file) in libraries.iter() {
        crate::android::validate_game_activity_abi_with_resolved(
            library_file,
            detected_dex_abi,
            explicit_ga_ver,
        )?;
    }

    Ok(CompiledBytecodeBundle {
        resolved_deps,
        dex_paths,
        resource_symbols,
        aar_files,
        manifest,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_project_has_kotlin_sources_detects_kt_files_only() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(!project_has_kotlin_sources(tmp.path()));

        let kotlin_dir = tmp.path().join("kotlin").join("com").join("example");
        std::fs::create_dir_all(&kotlin_dir).unwrap();
        std::fs::write(kotlin_dir.join("Main.java"), b"class Main {}").unwrap();
        assert!(
            !project_has_kotlin_sources(tmp.path()),
            "Java-only sources must not trigger Kotlin source detection"
        );

        std::fs::write(kotlin_dir.join("Main.kt"), b"fun main() {}").unwrap();
        assert!(project_has_kotlin_sources(tmp.path()));
    }
}
