//! Maven resolution, Kotlin/Java/D8 bytecode compilation, AAR manifest/resource merging,
//! and pre-flight GameActivity JNI ABI parity verification.

use crate::android::compiler::AndroidBytecodeCompiler;
use crate::android::mvn::{AndroidMvnResolver, ResolvedArtifacts};
use crate::core::env::SessionExecutionContext;
use anyhow::Result;
use crorust_android::{AndroidAbi, AndroidXmlManifestDescriptor, ResourceSymbols};
use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;

pub(crate) struct CompiledBytecodeBundle {
    pub(crate) resolved_deps: ResolvedArtifacts,
    pub(crate) dex_paths: Vec<PathBuf>,
    pub(crate) resource_symbols: Option<ResourceSymbols>,
    pub(crate) resource_tree_ir: Option<crorust_android::ResourceTreeIr>,
    pub(crate) aar_files: BTreeMap<(String, String, String), (PathBuf, String)>,
    pub(crate) manifest: AndroidXmlManifestDescriptor,
    pub(crate) maven_warnings: Vec<crorust_common::BuildWarning>,
}

#[cfg(test)]
fn project_has_kotlin_sources(package_root: &std::path::Path) -> bool {
    crate::android::compiler::dirs_have_source_extensions(&[package_root.join("kotlin")], &["kt"])
}

/// Resolves Maven AAR dependencies, compiles Kotlin/Java sources to DEX, merges AAR
/// manifests and resource tables, and validates GameActivity JNI ABI parity.
pub(crate) fn prepare_bytecode_and_resources(
    env: &SessionExecutionContext,
    libraries: &mut Vec<(AndroidAbi, PathBuf)>,
) -> Result<CompiledBytecodeBundle> {
    let package_root = env.cargo_session().package_root_path();
    let kotlin_dirs = env.android_kotlin_source_dirs();
    let has_kotlin_sources =
        crate::android::compiler::dirs_have_source_extensions(&kotlin_dirs, &["kt"]);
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

    let app_res_dir = package_root.join("res");
    let has_user_kotlin =
        crate::android::compiler::dirs_have_source_extensions(&kotlin_dirs, &["kt", "java"]);

    let (dex_paths, mut resource_symbols, resource_tree_ir): (
        Vec<PathBuf>,
        Option<ResourceSymbols>,
        Option<crorust_android::ResourceTreeIr>,
    ) = if has_user_kotlin
        || !resolved_deps.classpath_jars.is_empty()
        || !resolved_deps.r_txt_files.is_empty()
        || !resolved_deps.res_dirs.is_empty()
        || app_res_dir.is_dir()
    {
        let compiler = AndroidBytecodeCompiler::new(env)?;
        let out = compiler.compile_for_packaging(
            env.manifest_config().android_platform_config(),
            &resolved_deps,
            true,
        )?;
        (out.dex_paths, out.resource_symbols, out.resource_tree_ir)
    } else {
        (Vec::new(), None, None)
    };

    let (aar_strings, mut aar_files, resource_tree_ir) = if let Some(res_tree) = resource_tree_ir {
        (
            res_tree.string_values.clone(),
            res_tree.file_resources.clone(),
            Some(res_tree),
        )
    } else {
        let mut all_res_dirs = resolved_deps.res_dirs.clone();
        if app_res_dir.is_dir() {
            all_res_dirs.push(app_res_dir);
        }
        if all_res_dirs.is_empty() {
            (BTreeMap::new(), BTreeMap::new(), None)
        } else {
            let res_tree = crorust_android::ResourceTreeIr::collect_res_dirs(&all_res_dirs)?;
            (
                res_tree.string_values.clone(),
                res_tree.file_resources.clone(),
                Some(res_tree),
            )
        }
    };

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

    let gen_res_dir = env
        .cargo_session()
        .target_directory()
        .join("crorust-android-gen");
    inject_loopback_network_security_config(
        &manifest,
        &gen_res_dir,
        &mut aar_files,
        &mut resource_symbols,
    )?;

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

    let maven_warnings = resolved_deps.warnings.clone();
    Ok(CompiledBytecodeBundle {
        resolved_deps,
        dex_paths,
        resource_symbols,
        resource_tree_ir,
        aar_files,
        manifest,
        maven_warnings,
    })
}

fn inject_loopback_network_security_config(
    manifest: &AndroidXmlManifestDescriptor,
    gen_root_dir: &std::path::Path,
    aar_files: &mut BTreeMap<(String, String, String), (PathBuf, String)>,
    resource_symbols: &mut Option<ResourceSymbols>,
) -> Result<()> {
    if manifest.application.network_security_config.as_deref()
        != Some("@xml/network_security_config")
    {
        return Ok(());
    }
    let has_existing = aar_files
        .keys()
        .any(|(res_type, _qual, name)| res_type == "xml" && name == "network_security_config");
    if has_existing {
        return Ok(());
    }

    let rel_path = "res/xml/network_security_config.xml".to_string();
    let dest_path = gen_root_dir.join(&rel_path);
    if let Some(parent) = dest_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(
        &dest_path,
        crorust_android::manifest::manifest_dom::NetworkSecurityConfig::loopback_only(),
    )?;

    let key = (
        "xml".to_string(),
        String::new(),
        "network_security_config".to_string(),
    );
    aar_files.insert(key.clone(), (dest_path, rel_path.clone()));

    let symbols = resource_symbols.get_or_insert_with(ResourceSymbols::default);
    symbols.file_resources.insert(key, rel_path);
    if symbols
        .get_resource_id("xml", "network_security_config")
        .is_none()
    {
        let existing_xml_type_id = symbols
            .id_map
            .iter()
            .find(|((t, _), _)| t == "xml")
            .map(|(_, &id)| (id >> 16) & 0xff);
        let (type_id, entry_id) = if let Some(tid) = existing_xml_type_id {
            let max_entry = symbols
                .id_map
                .iter()
                .filter(|((t, _), _)| t == "xml")
                .map(|(_, &id)| id & 0xffff)
                .max()
                .map(|m| m + 1)
                .unwrap_or(0);
            (tid, max_entry)
        } else {
            let next_tid = symbols
                .id_map
                .values()
                .map(|&id| (id >> 16) & 0xff)
                .max()
                .unwrap_or(0)
                + 1;
            (next_tid, 0)
        };
        let res_id = 0x7f00_0000 | (type_id << 16) | entry_id;
        symbols.add_symbol("xml", "network_security_config", res_id);
    }

    Ok(())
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

    #[test]
    fn test_loopback_network_security_config_registered_when_missing() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let mut manifest = AndroidXmlManifestDescriptor::default();
        manifest.application.network_security_config =
            Some("@xml/network_security_config".to_string());

        let mut aar_files = BTreeMap::new();
        let mut resource_symbols = None;

        inject_loopback_network_security_config(
            &manifest,
            tmp.path(),
            &mut aar_files,
            &mut resource_symbols,
        )?;

        let key = (
            "xml".to_string(),
            String::new(),
            "network_security_config".to_string(),
        );
        let (src_path, rel_path) = aar_files
            .get(&key)
            .expect("loopback NSC should be in aar_files");
        assert_eq!(rel_path, "res/xml/network_security_config.xml");
        let content = std::fs::read_to_string(src_path)?;
        assert!(content.contains("cleartextTrafficPermitted=\"false\""));
        assert!(content.contains("wry.localhost"));

        let symbols = resource_symbols
            .as_ref()
            .expect("resource_symbols should be initialized");
        assert_eq!(
            symbols.file_resources.get(&key).map(String::as_str),
            Some("res/xml/network_security_config.xml")
        );
        assert!(symbols
            .get_resource_id("xml", "network_security_config")
            .is_some());

        // Verify user-provided network_security_config is never overwritten.
        let user_path = tmp.path().join("user_nsc.xml");
        std::fs::write(&user_path, "<network-security-config/>")?;
        aar_files.insert(key.clone(), (user_path.clone(), rel_path.clone()));
        inject_loopback_network_security_config(
            &manifest,
            tmp.path(),
            &mut aar_files,
            &mut resource_symbols,
        )?;
        assert_eq!(aar_files.get(&key).unwrap().0, user_path);

        Ok(())
    }
}
