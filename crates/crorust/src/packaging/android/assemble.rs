//! Final APK/AAB archive assembly, fast-path binary repackaging, and Gradle legacy dispatch.

use super::bytecode::CompiledBytecodeBundle;
use super::native_libs::collect_cached_aar_native_libs;
use super::stamp::{
    collect_compiled_cdylib_paths, collect_unpacked_r_symbols, compute_android_bytecode_stamp,
};
use crate::core::env::SessionExecutionContext;
use crate::core::target::{PackageFormat, TargetOpt};
use crate::packaging::PackagingContext;
use crate::packaging_cache::PackagingStamp;
use anyhow::{Context, Result};
use crorust_android::{
    Aab, AndroidAbi, AndroidPackageContainer, AndroidSigningScheme, ApkSigningOptions,
    SigningCertificateLineage,
};
use crorust_common::{ArchiveEntryOptions, IdentityKeypair};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// Result of compiling a single AAR plain-text XML resource for APK packaging.
#[derive(Debug)]
struct CompiledApkXmlResource {
    /// Compiled binary AXML bytes for the primary resource (or the original bytes when the
    /// source was already binary AXML).
    primary_axml: Vec<u8>,
    /// Synthetic sibling resources extracted from inline `<aapt:attr>` elements, as
    /// `(synthetic_base_name, compiled_axml_bytes)` pairs.
    synthetic_siblings: Vec<(String, Vec<u8>)>,
}

/// Reads and compiles an AAR XML resource for inclusion in an APK.
///
/// Pre-compiled binary AXML is passed through untouched. Plain-text XML is split on inline
/// `<aapt:attr>` elements and compiled to AXML, with every failure surfaced as a contextual
/// error instead of silently falling back to storing raw plaintext XML in the APK.
fn compile_apk_xml_resource(
    src_path: &Path,
    res_type: &str,
    base_name: &str,
    res_table: &crorust_android::ResourceCatalogTable,
    resource_symbols: Option<&crorust_android::ResourceSymbols>,
) -> Result<CompiledApkXmlResource> {
    let raw_bytes = std::fs::read(src_path).with_context(|| {
        format!(
            "Failed reading XML resource `{}` for APK compilation",
            src_path.display()
        )
    })?;
    if crorust_android::is_binary_axml(&raw_bytes) {
        return Ok(CompiledApkXmlResource {
            primary_axml: raw_bytes,
            synthetic_siblings: Vec::new(),
        });
    }

    let xml_content = String::from_utf8(raw_bytes).with_context(|| {
        format!(
            "Non-UTF8 XML resource `{}` for APK compilation",
            src_path.display()
        )
    })?;
    let split = crorust_android::split_aapt_inline_attrs(&xml_content, res_type, base_name)
        .with_context(|| {
            format!(
                "Failed splitting inline aapt attributes in XML resource `{}` for APK",
                src_path.display()
            )
        })?;
    let primary_axml = crorust_android::compile_xml_resource_for_apk(
        split.primary_xml.as_bytes(),
        res_table,
        resource_symbols,
        crorust_android::manifest::typed_values::Strictness::Permissive,
    )
    .with_context(|| {
        format!(
            "Failed compiling XML resource `{}` to AXML for APK",
            src_path.display()
        )
    })?;

    let mut synthetic_siblings = Vec::with_capacity(split.synthetic_siblings.len());
    for (sib_name, sib_xml) in split.synthetic_siblings {
        let sib_axml = crorust_android::compile_xml_resource_for_apk(
            sib_xml.as_bytes(),
            res_table,
            resource_symbols,
            crorust_android::manifest::typed_values::Strictness::Permissive,
        )
        .with_context(|| {
            format!(
                "Failed compiling synthetic XML sibling `{sib_name}` from `{}` to AXML for APK",
                src_path.display()
            )
        })?;
        synthetic_siblings.push((sib_name, sib_axml));
    }

    Ok(CompiledApkXmlResource {
        primary_axml,
        synthetic_siblings,
    })
}

/// Dispatches legacy Gradle-based APK/AAB synthesis when `android.use_gradle` is enabled.
pub(crate) fn assemble_via_gradle(
    env: &SessionExecutionContext,
    ctx: &PackagingContext,
    libraries: Vec<(AndroidAbi, PathBuf)>,
    out: &Path,
) -> Result<()> {
    let _ = std::fs::remove_file(ctx.platform_dir.join(PackagingStamp::FILE_NAME));
    crate::android::gradle::build(env, libraries, out)
}

/// Fast-path APK repackaging: clones existing non-lib entries and replaces native `.so` files.
pub(crate) fn repackage_fast_path(
    env: &SessionExecutionContext,
    out: &Path,
    mut libraries: Vec<(AndroidAbi, PathBuf)>,
    stamp: &PackagingStamp,
    stamp_path: &Path,
) -> Result<()> {
    tracing::debug!(
        "Fast-path Android repackaging: cloning non-lib APK entries and updating native libraries"
    );
    if !env
        .manifest_config()
        .android_platform_config()
        .dependencies
        .is_empty()
    {
        let target_abis: HashSet<_> = env
            .build_target()
            .iter_compile_targets()
            .map(|t| t.android_target_abi())
            .collect();
        let unpacked_aars_dir = env.target_platform_dir().join("unpacked_aars");
        for (abi, lib_path) in collect_cached_aar_native_libs(&unpacked_aars_dir, &target_abis) {
            libraries.push((abi, lib_path));
        }
    }
    let min_sdk = env
        .manifest_config()
        .android_platform_config()
        .resolved_sdk_levels()
        .min_sdk;
    let signing_opts = resolve_apk_signing_options(env, min_sdk)?;
    AndroidPackageContainer::repackage_libs_with_options(
        out,
        &libraries,
        &signing_opts,
        crorust_android::ANDROID_SO_ALIGNMENT,
        env.build_target().optimization_profile() != TargetOpt::Debug,
    )?;
    stamp.save(stamp_path)?;
    Ok(())
}

/// Assembles a full Android App Bundle (`.aab`) or Android Package (`.apk`).
pub(crate) fn assemble_full_package(
    env: &SessionExecutionContext,
    ctx: &PackagingContext,
    out: &Path,
    libraries: &[(AndroidAbi, PathBuf)],
    bundle: CompiledBytecodeBundle,
    prev_stamp: &PackagingStamp,
    stamp_path: &Path,
) -> Result<()> {
    if env.build_target().package_format() == PackageFormat::Aab {
        assemble_aab(env, out, libraries, bundle)
    } else {
        assemble_apk(env, ctx, out, libraries, bundle, prev_stamp, stamp_path)
    }
}

fn ensure_release_not_debuggable(
    env: &SessionExecutionContext,
    manifest: &crorust_android::AndroidXmlManifestDescriptor,
) -> Result<()> {
    if env.build_target().optimization_profile() != TargetOpt::Debug
        && !env.build_target().allow_debug_signing()
        && manifest.application.debuggable == Some(true)
    {
        anyhow::bail!(
            "Refusing to package a --release Android artifact with `android.manifest.application.debuggable = true` \
             (Google Play rejects debuggable release builds). Remove or comment out `debuggable = true` in manifest.toml \
             (or pass `--allow-debug-signing` for non-production smoke builds)."
        );
    }
    Ok(())
}

fn assemble_aab(
    env: &SessionExecutionContext,
    out: &Path,
    libraries: &[(AndroidAbi, PathBuf)],
    bundle: CompiledBytecodeBundle,
) -> Result<()> {
    let CompiledBytecodeBundle {
        resolved_deps,
        dex_paths,
        resource_symbols,
        aar_files,
        manifest,
    } = bundle;

    ensure_release_not_debuggable(env, &manifest)?;

    let mut aab = Aab::new(out.to_path_buf(), manifest)?;
    aab.add_bundle_config()?;
    aab.add_manifest_with_symbols(resource_symbols.as_ref())?;
    aab.add_resources(env.app_icon_path(), resource_symbols.as_ref())?;

    if !aar_files.is_empty() {
        let mut res_table = crorust_android::ResourceCatalogTable::default();
        res_table.import_apk(&env.resolve_android_jar())?;
        for ((res_type, _qual, base_name), (src_path, apk_rel_path)) in &aar_files {
            let dest = Path::new(apk_rel_path);
            if !is_raw_res_path(apk_rel_path) && src_path.extension().is_some_and(|e| e == "xml") {
                let raw_bytes = std::fs::read(src_path).with_context(|| {
                    format!(
                        "Failed reading XML resource `{}` for AAB compilation",
                        src_path.display()
                    )
                })?;
                if crorust_android::is_binary_axml(&raw_bytes) {
                    let proto_bytes = crorust_android::compile_xml_resource_for_aab(
                        &raw_bytes,
                        &res_table,
                        resource_symbols.as_ref(),
                    )?;
                    aab.add_resource_bytes(dest, proto_bytes)?;
                } else {
                    let xml_content = String::from_utf8(raw_bytes).with_context(|| {
                        format!(
                            "Non-UTF8 XML resource `{}` for AAB compilation",
                            src_path.display()
                        )
                    })?;
                    let split = crorust_android::split_aapt_inline_attrs(
                        &xml_content,
                        res_type,
                        base_name,
                    )?;
                    let proto_bytes = crorust_android::aab::proto::encode_xml_resource_proto(
                        &split.primary_xml,
                        &res_table,
                        resource_symbols.as_ref(),
                    )
                    .with_context(|| {
                        format!(
                            "Failed compiling XML resource `{}` to proto-XML for AAB",
                            src_path.display()
                        )
                    })?;
                    aab.add_resource_bytes(dest, proto_bytes)?;
                    let folder = apk_rel_path
                        .strip_prefix("res/")
                        .and_then(|r| r.split_once('/'))
                        .map(|(f, _)| f)
                        .unwrap_or(res_type.as_str());
                    for (sib_name, sib_xml) in split.synthetic_siblings {
                        let sib_proto = crorust_android::aab::proto::encode_xml_resource_proto(
                            &sib_xml,
                            &res_table,
                            resource_symbols.as_ref(),
                        )?;
                        let sib_dest = format!("res/{folder}/{sib_name}.xml");
                        aab.add_resource_bytes(Path::new(&sib_dest), sib_proto)?;
                    }
                }
                continue;
            }
            if !is_raw_res_path(apk_rel_path) && apk_rel_path.ends_with(".9.png") {
                let raw_png = std::fs::read(src_path).with_context(|| {
                    format!(
                        "Failed reading 9-patch PNG `{}` for AAB",
                        src_path.display()
                    )
                })?;
                let crunched =
                    crorust_android::crunch_nine_patch_png(&raw_png).with_context(|| {
                        format!("Failed crunching 9-patch PNG `{}`", src_path.display())
                    })?;
                aab.add_resource_bytes(dest, crunched)?;
                continue;
            }
            aab.add_resource_file(src_path, dest)?;
        }
    }

    for (idx, dex_path) in dex_paths.iter().enumerate() {
        aab.add_dex(dex_path, idx)?;
    }

    for asset in &env.manifest_config().android_platform_config().assets {
        let path = env
            .cargo_session()
            .package_root_path()
            .join(asset.source_path());

        if !asset.is_optional_asset() || path.exists() {
            let dest_rel = match asset.destination_target() {
                Some(t) => t.to_path_buf(),
                None => {
                    let is_root_dir =
                        path.is_dir() && path.file_name().is_some_and(|n| n == "assets");
                    if is_root_dir {
                        PathBuf::from("")
                    } else {
                        PathBuf::from(path.file_name().context("Invalid asset path")?)
                    }
                }
            };
            if path.is_file() {
                aab.add_asset(&path, &dest_rel)?;
            } else if path.is_dir() {
                for entry in walkdir::WalkDir::new(&path)
                    .into_iter()
                    .filter_map(|e| e.ok())
                {
                    if entry.path().is_file() {
                        let rel = entry.path().strip_prefix(&path)?;
                        aab.add_asset(entry.path(), &dest_rel.join(rel))?;
                    }
                }
            }
        }
    }

    for aar_asset_dir in &resolved_deps.asset_dirs {
        if aar_asset_dir.is_dir() {
            for entry in walkdir::WalkDir::new(aar_asset_dir)
                .into_iter()
                .filter_map(|e| e.ok())
            {
                if entry.path().is_file() {
                    let rel = entry.path().strip_prefix(aar_asset_dir)?;
                    aab.add_asset(entry.path(), rel)?;
                }
            }
        }
    }

    for (target, lib) in libraries {
        aab.add_lib(target.as_str(), lib)?;
    }

    aab.finish(env.build_target().target_signer().cloned())?;
    Ok(())
}

fn assemble_apk(
    env: &SessionExecutionContext,
    ctx: &PackagingContext,
    out: &Path,
    libraries: &[(AndroidAbi, PathBuf)],
    bundle: CompiledBytecodeBundle,
    prev_stamp: &PackagingStamp,
    stamp_path: &Path,
) -> Result<()> {
    let CompiledBytecodeBundle {
        resolved_deps,
        dex_paths,
        resource_symbols,
        aar_files,
        manifest,
    } = bundle;

    ensure_release_not_debuggable(env, &manifest)?;

    let project_asset_roots: Vec<PathBuf> = env
        .manifest_config()
        .android_platform_config()
        .assets
        .iter()
        .map(|a| {
            env.cargo_session()
                .package_root_path()
                .join(a.source_path())
        })
        .collect();

    let default_theme =
        resolve_apk_default_theme(manifest.application.theme.as_deref()).map(str::to_string);
    let mut apk = AndroidPackageContainer::new(
        out.to_path_buf(),
        manifest,
        env.build_target().optimization_profile() != TargetOpt::Debug,
    )?;
    apk.set_icon_cache_dir(env.icon_cache_dir());
    apk.bundle_resources_with_symbols(
        env.app_icon_path(),
        &env.resolve_android_jar(),
        default_theme.as_deref(),
        resource_symbols.as_ref(),
    )?;

    let mut res_table = crorust_android::ResourceCatalogTable::default();
    res_table.import_apk(&env.resolve_android_jar())?;

    for ((res_type, _qual, base_name), (src_path, apk_rel_path)) in &aar_files {
        let dest = Path::new(apk_rel_path);
        if !is_raw_res_path(apk_rel_path) && src_path.extension().is_some_and(|e| e == "xml") {
            let compiled = compile_apk_xml_resource(
                src_path,
                res_type,
                base_name,
                &res_table,
                resource_symbols.as_ref(),
            )?;
            apk.add_raw_file(
                dest,
                ArchiveEntryOptions::Compressed,
                &compiled.primary_axml,
            )
            .with_context(|| {
                format!(
                    "Failed adding compiled XML resource `{}` to APK",
                    dest.display()
                )
            })?;
            let folder = apk_rel_path
                .strip_prefix("res/")
                .and_then(|r| r.split_once('/'))
                .map(|(f, _)| f)
                .unwrap_or(res_type.as_str());
            for (sib_name, sib_axml) in compiled.synthetic_siblings {
                let sib_dest = format!("res/{folder}/{sib_name}.xml");
                apk.add_raw_file(
                    Path::new(&sib_dest),
                    ArchiveEntryOptions::Compressed,
                    &sib_axml,
                )
                .with_context(|| {
                    format!(
                        "Failed adding compiled XML sibling `{sib_dest}` from `{}` to APK",
                        src_path.display()
                    )
                })?;
            }
            continue;
        }
        if !is_raw_res_path(apk_rel_path) && apk_rel_path.ends_with(".9.png") {
            let raw_png = std::fs::read(src_path).with_context(|| {
                format!(
                    "Failed reading 9-patch PNG `{}` for APK",
                    src_path.display()
                )
            })?;
            let crunched = crorust_android::crunch_nine_patch_png(&raw_png).with_context(|| {
                format!("Failed crunching 9-patch PNG `{}`", src_path.display())
            })?;
            apk.add_raw_file(dest, ArchiveEntryOptions::Compressed, &crunched)
                .with_context(|| {
                    format!("Failed adding crunched 9-patch `{}` to APK", dest.display())
                })?;
            continue;
        }
        apk.add_file_at(src_path, dest, ArchiveEntryOptions::Compressed)
            .with_context(|| {
                format!("Failed adding AAR resource `{}` to APK", src_path.display())
            })?;
    }

    for dex_path in &dex_paths {
        apk.bundle_dex(dex_path)?;
    }

    for asset in &env.manifest_config().android_platform_config().assets {
        let path = env
            .cargo_session()
            .package_root_path()
            .join(asset.source_path());

        if !asset.is_optional_asset() || path.exists() {
            let dest_rel = match asset.destination_target() {
                Some(t) => t.to_path_buf(),
                None => {
                    let is_root_dir =
                        path.is_dir() && path.file_name().is_some_and(|n| n == "assets");
                    if is_root_dir {
                        PathBuf::from("")
                    } else {
                        PathBuf::from(path.file_name().context("Invalid asset path")?)
                    }
                }
            };
            apk.add_asset_with_dest(
                &path,
                &dest_rel,
                asset.entry_alignment().into_archive_entry_options(),
            )?;
        }
    }

    for aar_asset_dir in &resolved_deps.asset_dirs {
        apk.add_asset_with_dest(
            aar_asset_dir,
            Path::new(""),
            ArchiveEntryOptions::Compressed,
        )?;
    }

    for (target_abi, library_file) in libraries {
        apk.bundle_shared_library(*target_abi, library_file)?;
    }

    let min_sdk = env
        .manifest_config()
        .android_platform_config()
        .resolved_sdk_levels()
        .min_sdk;
    let signing_opts = resolve_apk_signing_options(env, min_sdk)?;
    apk.finalize_apk_with_options(&signing_opts)?;

    let unpacked_aars_dir = ctx.platform_dir.join("unpacked_aars");
    let final_r_concat = collect_unpacked_r_symbols(&unpacked_aars_dir);
    let lib_paths = collect_compiled_cdylib_paths(env, &ctx.cargo_dir);
    let final_dex_stamp = compute_android_bytecode_stamp(env, &final_r_concat)?;
    let post_stamp = PackagingStamp::compute_incremental(
        &ctx.config_bytes,
        env.app_icon_path(),
        &project_asset_roots,
        &lib_paths,
        Some(final_dex_stamp.fingerprint()?),
        Some(prev_stamp),
    )?;
    post_stamp.save(stamp_path)?;
    Ok(())
}

/// Resolves the theme name to pass to `AndroidPackageContainer::bundle_resources_with_symbols`.
///
/// - When the user did not configure a theme, default to `"Theme.AppCompat.NoActionBar"`.
/// - When the user configured a local style (`@style/<Name>`), pass `<Name>` so the theme bag
///   is synthesized without clobbering their choice.
/// - When the user configured a framework theme (e.g. `@android:style/Theme.Material.NoActionBar`),
///   return `None` so `bundle_resources_with_symbols` does not overwrite `manifest.application.theme`.
pub fn resolve_apk_default_theme(configured_theme: Option<&str>) -> Option<&str> {
    match configured_theme {
        None => Some("Theme.AppCompat.NoActionBar"),
        Some(existing) if existing.starts_with("@style/") => {
            Some(existing.trim_start_matches("@style/"))
        }
        Some(_) => None,
    }
}

/// Resolves `ApkSigningOptions` from CLI overrides and `[android.signing]` config.
fn resolve_apk_signing_options(
    env: &SessionExecutionContext,
    min_sdk: u32,
) -> Result<ApkSigningOptions> {
    let target = env.build_target();
    let project_root = env.cargo_session().package_root_path();

    let resolve_path = |p: &Path| -> PathBuf {
        if p.is_absolute() || p.exists() {
            p.to_path_buf()
        } else {
            project_root.join(p)
        }
    };

    let lineage = match target.android_lineage_path() {
        Some(path) => {
            let resolved = resolve_path(path);
            Some(SigningCertificateLineage::load_from_file(&resolved)?)
        }
        None => None,
    };

    let legacy_v2_signer = match target.android_legacy_v2_signer_path() {
        Some(path) => {
            let resolved = resolve_path(path);
            Some(IdentityKeypair::load_from_pem_file(&resolved)?)
        }
        None => None,
    };

    let scheme = target
        .android_signing_scheme()
        .map(AndroidSigningScheme::from)
        .unwrap_or(AndroidSigningScheme::Auto);

    Ok(ApkSigningOptions {
        primary_signer: target.target_signer().cloned(),
        legacy_v2_signer,
        lineage,
        min_sdk,
        scheme,
        rsa_pss: target.android_rsa_pss(),
        rotation_min_sdk: target.android_rotation_min_sdk(),
        explicit_algorithm_override: None,
    })
}

/// Returns true for Android `res/raw/` and `res/raw-<config>/` resource paths,
/// which must be stored verbatim without AXML/proto-XML compilation.
fn is_raw_res_path(apk_rel_path: &str) -> bool {
    apk_rel_path.starts_with("res/raw/") || apk_rel_path.starts_with("res/raw-")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compile_apk_xml_resource_rejects_malformed_xml() {
        let tmp = tempfile::tempdir().unwrap();
        let layout_dir = tmp.path().join("res").join("layout");
        std::fs::create_dir_all(&layout_dir).unwrap();
        let broken = layout_dir.join("broken.xml");
        // Unclosed root element: a plain-text XML resource that must not be stored verbatim.
        std::fs::write(
            &broken,
            b"<LinearLayout xmlns:android=\"http://schemas.android.com/apk/res/android\">",
        )
        .unwrap();

        let res_table = crorust_android::ResourceCatalogTable::default();
        let err = compile_apk_xml_resource(&broken, "layout", "broken", &res_table, None)
            .expect_err("malformed AAR XML must fail APK compilation");
        let message = format!("{err:#}");
        assert!(
            message.contains("broken.xml"),
            "error must name the offending resource, got: {message}"
        );
        assert!(
            message.contains("Failed compiling XML resource")
                || message.contains("Failed splitting inline aapt attributes"),
            "error must explain the XML compile failure, got: {message}"
        );
    }

    #[test]
    fn test_compile_apk_xml_resource_preserves_binary_axml_fast_path() {
        let tmp = tempfile::tempdir().unwrap();
        let layout_dir = tmp.path().join("res").join("layout");
        std::fs::create_dir_all(&layout_dir).unwrap();
        let binary = layout_dir.join("precompiled.xml");
        // AXML magic: RES_XML_TYPE (0x0003) followed by a placeholder payload.
        let raw = [0x03u8, 0x00, 0x08, 0x00, 0xde, 0xad, 0xbe, 0xef];
        std::fs::write(&binary, raw).unwrap();

        let res_table = crorust_android::ResourceCatalogTable::default();
        let compiled = compile_apk_xml_resource(&binary, "layout", "precompiled", &res_table, None)
            .expect("binary AXML must pass through without recompilation");
        assert_eq!(compiled.primary_axml, raw);
        assert!(compiled.synthetic_siblings.is_empty());
    }
}
