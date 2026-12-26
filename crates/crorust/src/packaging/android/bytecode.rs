//! Maven resolution, Kotlin/Java/D8 bytecode compilation, AAR manifest/resource merging,
//! and pre-flight GameActivity JNI ABI parity verification.

use crate::android::compiler::AndroidBytecodeCompiler;
use crate::android::mvn::{AndroidMvnResolver, ResolvedArtifacts};
use crate::core::env::SessionExecutionContext;
use anyhow::{Context, Result};
use crorust_android::{AndroidAbi, AndroidXmlManifestDescriptor, ResourceSymbols};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

pub(crate) struct CompiledBytecodeBundle {
    pub(crate) resolved_deps: ResolvedArtifacts,
    pub(crate) dex_paths: Vec<PathBuf>,
    pub(crate) resource_symbols: Option<ResourceSymbols>,
    pub(crate) resource_tree_ir: Option<crorust_android::ResourceTreeIr>,
    pub(crate) manifest: AndroidXmlManifestDescriptor,
    pub(crate) maven_warnings: Vec<crorust_common::BuildWarning>,
}

#[cfg(test)]
fn project_has_kotlin_sources(package_root: &Path) -> bool {
    crate::android::compiler::dirs_have_source_extensions(&[package_root.join("kotlin")], &["kt"])
        .unwrap()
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
        crate::android::compiler::dirs_have_source_extensions(&kotlin_dirs, &["kt"])?;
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

    let mut manifest = android_cfg.manifest.clone();
    if !resolved_deps.manifest_files.is_empty() {
        crorust_android::manifest::merge_manifests(&mut manifest, &resolved_deps.manifest_files)?;
    }

    let app_res_dir = package_root.join("res");
    let mut existing_res_dirs = resolved_deps.res_dirs.clone();
    if app_res_dir.is_dir() {
        existing_res_dirs.push(app_res_dir.clone());
    }

    // Stage loopback network_security_config.xml BEFORE bytecode/resource compilation
    // so ResourceTreeIr, ResourceTableIr, R.java, resources.arsc, and resources.pb all
    // assign the exact same deterministic 0x7f resource ID.
    let gen_res_dir = env
        .cargo_session()
        .target_directory()
        .join("crorust-android-gen");
    let mut extra_res_dirs = Vec::new();
    if let Some(overlay_res_dir) =
        stage_loopback_network_security_config_dir(&manifest, &gen_res_dir, &existing_res_dirs)?
    {
        extra_res_dirs.push(overlay_res_dir);
    }

    let has_user_kotlin =
        crate::android::compiler::dirs_have_source_extensions(&kotlin_dirs, &["kt", "java"])?;

    let (dex_paths, mut resource_symbols, mut resource_tree_ir): (
        Vec<PathBuf>,
        Option<ResourceSymbols>,
        Option<crorust_android::ResourceTreeIr>,
    ) = if has_user_kotlin
        || !resolved_deps.classpath_jars.is_empty()
        || !resolved_deps.r_txt_files.is_empty()
        || !resolved_deps.res_dirs.is_empty()
        || !extra_res_dirs.is_empty()
        || app_res_dir.is_dir()
    {
        let compiler = AndroidBytecodeCompiler::new(env)?;
        let out = compiler.compile_for_packaging(
            android_cfg,
            &resolved_deps,
            &extra_res_dirs,
            true,
        )?;
        (out.dex_paths, out.resource_symbols, out.resource_tree_ir)
    } else {
        (Vec::new(), None, None)
    };

    if resource_tree_ir.is_none() {
        let mut all_res_dirs = resolved_deps.res_dirs.clone();
        all_res_dirs.extend(extra_res_dirs.iter().cloned());
        if app_res_dir.is_dir() {
            all_res_dirs.push(app_res_dir);
        }
        if !all_res_dirs.is_empty() {
            resource_tree_ir = Some(crorust_android::ResourceTreeIr::collect_res_dirs(
                &all_res_dirs,
            )?);
        }
    }

    if let Some(ref res_tree) = resource_tree_ir {
        let file_res_paths: BTreeMap<_, _> = res_tree
            .file_resources
            .iter()
            .map(|(key, (_src, rel))| (key.clone(), rel.clone()))
            .collect();

        if let Some(ref mut symbols) = resource_symbols {
            symbols.string_values = res_tree.string_values.clone();
            symbols.file_resources = file_res_paths;
        } else if !res_tree.string_values.is_empty() || !file_res_paths.is_empty() {
            resource_symbols = Some(ResourceSymbols {
                string_values: res_tree.string_values.clone(),
                file_resources: file_res_paths,
                ..Default::default()
            });
        }
    }

    // Auto-promote `has_code` when compiled DEX bytecode is present unless the user
    // explicitly configured `has_code = false` in `manifest.toml`.
    if !dex_paths.is_empty() && manifest.application.has_code.is_none() {
        manifest.application.has_code = Some(true);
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

    let explicit_ga_ver = android_cfg.explicit_game_activity_version();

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
        manifest,
        maven_warnings,
    })
}

fn res_dirs_contain_xml_resource(res_dirs: &[PathBuf], file_name: &str) -> Result<bool> {
    for res_dir in res_dirs {
        if !res_dir.is_dir() {
            continue;
        }
        for entry in std::fs::read_dir(res_dir).with_context(|| {
            format!(
                "Failed reading Android resource directory `{}`",
                res_dir.display()
            )
        })? {
            let entry = entry.with_context(|| {
                format!(
                    "Failed iterating Android resource directory `{}`",
                    res_dir.display()
                )
            })?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let dir_name = entry.file_name();
            let dir_name = dir_name.to_string_lossy();
            if (dir_name == "xml" || dir_name.starts_with("xml-"))
                && entry.path().join(file_name).is_file()
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Stages `<gen_root_dir>/res/xml/network_security_config.xml` into a generated overlay
/// `res/` directory when the manifest references `@xml/network_security_config` and no
/// AAR or project `res/` directory already provides it.
pub(crate) fn stage_loopback_network_security_config_dir(
    manifest: &AndroidXmlManifestDescriptor,
    gen_root_dir: &Path,
    existing_res_dirs: &[PathBuf],
) -> Result<Option<PathBuf>> {
    if manifest.application.network_security_config.as_deref()
        != Some("@xml/network_security_config")
    {
        return Ok(None);
    }
    if res_dirs_contain_xml_resource(existing_res_dirs, "network_security_config.xml")? {
        return Ok(None);
    }

    let overlay_res_dir = gen_root_dir.join("res");
    let xml_dir = overlay_res_dir.join("xml");
    std::fs::create_dir_all(&xml_dir).with_context(|| {
        format!(
            "Failed creating generated Android XML resource directory `{}`",
            xml_dir.display()
        )
    })?;
    let dest_path = xml_dir.join("network_security_config.xml");
    std::fs::write(
        &dest_path,
        crorust_android::manifest::manifest_dom::NetworkSecurityConfig::loopback_only(),
    )
    .with_context(|| {
        format!(
            "Failed writing generated loopback network_security_config at `{}`",
            dest_path.display()
        )
    })?;

    Ok(Some(overlay_res_dir))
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
    fn test_stage_loopback_network_security_config_and_consistent_ids() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let mut manifest = AndroidXmlManifestDescriptor {
            package: Some("com.example.nsc".to_string()),
            ..Default::default()
        };
        manifest.application.network_security_config =
            Some("@xml/network_security_config".to_string());

        let gen_root = tmp.path().join("gen");
        let app_res = tmp.path().join("res");
        let overlay = stage_loopback_network_security_config_dir(&manifest, &gen_root, &[])?
            .expect("loopback overlay res dir should be staged when missing");
        let staged_xml = overlay.join("xml").join("network_security_config.xml");
        let content = std::fs::read_to_string(&staged_xml)?;
        assert!(content.contains("cleartextTrafficPermitted=\"false\""));
        assert!(content.contains("wry.localhost"));

        // Compiling the staged overlay through build_resource_symbols_with_tree must assign
        // the exact same 0x7f ID in ResourceSymbols, ResourceTableIr (ARSC), and ProtoTable (AAB).
        let artifacts = ResolvedArtifacts::default();
        let (symbols, tree_ir) = crate::android::compiler::build_resource_symbols_with_tree(
            &artifacts,
            &app_res,
            std::slice::from_ref(&overlay),
            "com.example.nsc",
        )?;
        let tree_ir = tree_ir.expect("tree_ir must be present");
        let sym_id = symbols
            .get_resource_id("xml", "network_security_config")
            .expect("xml/network_security_config must have a symbol ID");
        let table_ir = tree_ir.to_resource_table_ir()?;
        assert!(
            table_ir
                .entries
                .get("xml")
                .is_some_and(|entries| entries.contains_key("network_security_config")),
            "ResourceTableIr must contain xml/network_security_config from the staged overlay"
        );
        assert_eq!(
            symbols.type_id_for("xml"),
            Some(((sym_id >> 16) & 0xff) as u8),
            "ResourceSymbols::type_id_for(\"xml\") must match the assigned type ID"
        );
        assert!(
            tree_ir.file_resources.contains_key(&(
                "xml".to_string(),
                String::new(),
                "network_security_config".to_string(),
            )),
            "ResourceTreeIr must carry the staged res/xml/network_security_config.xml file"
        );

        // User-provided res/xml/network_security_config.xml must prevent staging the overlay.
        std::fs::create_dir_all(app_res.join("xml"))?;
        std::fs::write(
            app_res.join("xml").join("network_security_config.xml"),
            "<network-security-config/>",
        )?;
        let skipped = stage_loopback_network_security_config_dir(
            &manifest,
            &tmp.path().join("gen2"),
            &[app_res],
        )?;
        assert!(
            skipped.is_none(),
            "user-provided network_security_config.xml must not be shadowed"
        );

        Ok(())
    }
}
