//! Thin Android APK/AAB assembly adapter delegating to `crorust_android`, plus Gradle fallback.

use super::bytecode::CompiledBytecodeBundle;
use super::native_libs::collect_cached_aar_native_libs;
use super::stamp::{
    collect_android_stamp_lib_paths, collect_unpacked_r_symbols, compute_android_bytecode_stamp,
};
use crate::core::env::SessionExecutionContext;
use crate::core::plan::SigningMaterial;
use crate::core::target::{PackageFormat, TargetOpt};
use crate::packaging::PackagingContext;
use crate::packaging_cache::PackagingStamp;
use anyhow::{Context, Result};
use crorust_android::{
    AndroidAbi, AndroidFullPackageSpec, AndroidOutputFormat, AndroidPayloadSource,
    AndroidRepackageSpec, AndroidResourceInput, AndroidSigningScheme, ApkSigningOptions,
    SigningCertificateLineage,
};
use crorust_common::{IdentityKeypair, PackageOutputDescriptor, TempPathGuard};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// Dispatches legacy Gradle-based APK/AAB synthesis when `android.use_gradle` is enabled.
pub(crate) fn assemble_via_gradle(
    env: &SessionExecutionContext,
    ctx: &PackagingContext,
    libraries: Vec<(AndroidAbi, PathBuf)>,
    out: &Path,
    signing: Option<&SigningMaterial>,
) -> Result<()> {
    let _ = std::fs::remove_file(ctx.platform_dir.join(PackagingStamp::FILE_NAME));
    crate::android::gradle::build(env, libraries, out, signing)
}

/// Fast-path APK repackaging: clones existing non-lib entries and replaces native `.so` files.
pub(crate) fn repackage_fast_path(
    env: &SessionExecutionContext,
    out: &Path,
    mut libraries: Vec<(AndroidAbi, PathBuf)>,
    signing: &SigningMaterial,
    stamp: &PackagingStamp,
    stamp_path: &Path,
) -> Result<PackageOutputDescriptor> {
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
        for (abi, lib_path) in collect_cached_aar_native_libs(&unpacked_aars_dir, &target_abis)? {
            libraries.push((abi, lib_path));
        }
    }

    // Validate GameActivity JNI ABI parity on the fast path too so a Rust upgrade
    // cannot silently ship a mismatched .so against cached classes.dex bytecode.
    let mut detected_dex_abi = None;
    let dex_out_dir = env.target_platform_dir().join("dex");
    if dex_out_dir.is_dir() {
        let mut dex_paths = Vec::new();
        for entry in std::fs::read_dir(&dex_out_dir).with_context(|| {
            format!(
                "Failed reading cached DEX directory `{}`",
                dex_out_dir.display()
            )
        })? {
            let entry = entry.with_context(|| {
                format!(
                    "Failed iterating cached DEX directory `{}`",
                    dex_out_dir.display()
                )
            })?;
            let path = entry.path();
            if path.is_file() && path.extension().is_some_and(|ext| ext == "dex") {
                dex_paths.push(path);
            }
        }
        dex_paths.sort();
        for dex_path in &dex_paths {
            if let Ok(Some(abi)) = crate::android::detect_dex_file_game_activity_abi(dex_path) {
                detected_dex_abi = Some(abi);
                break;
            }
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
    let min_sdk = env
        .manifest_config()
        .android_platform_config()
        .resolved_sdk_levels()
        .min_sdk;
    let signing_opts = resolve_apk_signing_options(env, min_sdk, signing)?;
    let spec = AndroidRepackageSpec {
        apk_path: out,
        native_libraries: &libraries,
        signing_options: &signing_opts,
        alignment: crorust_android::ANDROID_SO_ALIGNMENT,
    };
    let desc = crorust_android::repackage_android_libraries(&spec)?;
    stamp.save(stamp_path)?;
    Ok(desc)
}

pub(crate) fn ensure_release_not_debuggable(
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

/// Assembles a full Android App Bundle (`.aab`) or Android Package (`.apk`) via `crorust_android`.
pub(crate) fn assemble_full_package(
    env: &SessionExecutionContext,
    ctx: &PackagingContext,
    out: &Path,
    libraries: &[(AndroidAbi, PathBuf)],
    bundle: CompiledBytecodeBundle,
    signing: &SigningMaterial,
    prev_stamp: &PackagingStamp,
) -> Result<PackageOutputDescriptor> {
    let CompiledBytecodeBundle {
        resolved_deps,
        dex_paths,
        resource_symbols,
        resource_tree_ir,
        manifest,
        maven_warnings,
    } = bundle;

    ensure_release_not_debuggable(env, &manifest)?;

    let format = if env.build_target().package_format() == PackageFormat::Aab {
        AndroidOutputFormat::Aab
    } else {
        AndroidOutputFormat::Apk
    };

    let min_sdk = env
        .manifest_config()
        .android_platform_config()
        .resolved_sdk_levels()
        .min_sdk;
    let signing_opts = resolve_apk_signing_options(env, min_sdk, signing)?;
    let android_jar = env.resolve_android_jar();
    let icon_cache_dir = env.icon_cache_dir();
    let default_theme =
        resolve_apk_default_theme(manifest.application.theme.as_deref()).map(str::to_string);

    let dex_inputs: Vec<AndroidPayloadSource<'_>> = dex_paths
        .iter()
        .map(|p| AndroidPayloadSource::File(p.as_path()))
        .collect();
    let native_libraries: Vec<(String, AndroidPayloadSource<'_>)> = libraries
        .iter()
        .map(|(abi, p)| (abi.to_string(), AndroidPayloadSource::File(p.as_path())))
        .collect();
    let resource_inputs: Vec<AndroidResourceInput<'_>> = resource_tree_ir
        .as_ref()
        .map(|tree| {
            tree.file_resources
                .values()
                .map(|(src_path, apk_rel_path)| AndroidResourceInput {
                    archive_rel_path: apk_rel_path.clone(),
                    source_path: src_path.as_path(),
                    package_name: None,
                })
                .collect()
        })
        .unwrap_or_default();

    let staged_assets_dir = ctx.platform_dir.join("staged_assets");
    if staged_assets_dir.exists() {
        let _ = std::fs::remove_dir_all(&staged_assets_dir);
    }
    let _staged_guard = TempPathGuard::new(staged_assets_dir.clone());
    let mut has_staged_assets = false;
    let mut direct_asset_dirs: Vec<PathBuf> = Vec::new();
    let mut project_asset_roots: Vec<PathBuf> = Vec::new();

    for asset in &env.manifest_config().android_platform_config().assets {
        let path = env
            .cargo_session()
            .package_root_path()
            .join(asset.source_path());
        project_asset_roots.push(path.clone());
        if asset.is_optional_asset() && !path.exists() {
            continue;
        }
        anyhow::ensure!(
            path.exists(),
            "Configured Android asset `{}` does not exist",
            path.display()
        );
        let is_root_dir = path.is_dir()
            && asset.destination_target().is_none()
            && path.file_name().is_some_and(|n| n == "assets");
        if is_root_dir {
            direct_asset_dirs.push(path);
        } else {
            let dest_rel = match asset.destination_target() {
                Some(t) => t.to_path_buf(),
                None => PathBuf::from(path.file_name().context("Invalid asset path")?),
            };
            let dest_full = staged_assets_dir.join(&dest_rel);
            if path.is_dir() {
                crorust_common::copy_dir_all(&path, &dest_full)?;
            } else {
                if let Some(parent) = dest_full.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::copy(&path, &dest_full)?;
            }
            has_staged_assets = true;
        }
    }

    let mut asset_dir_refs: Vec<&Path> = direct_asset_dirs.iter().map(PathBuf::as_path).collect();
    if has_staged_assets {
        asset_dir_refs.push(staged_assets_dir.as_path());
    }
    for dir in &resolved_deps.asset_dirs {
        asset_dir_refs.push(dir.as_path());
    }

    let spec = AndroidFullPackageSpec {
        format,
        manifest: &manifest,
        dex_inputs: &dex_inputs,
        native_libraries: &native_libraries,
        resource_inputs: &resource_inputs,
        assets_dirs: &asset_dir_refs,
        resource_symbols: resource_symbols.as_ref(),
        resource_tree_ir: resource_tree_ir.as_ref(),
        android_jar: Some(android_jar.as_path()),
        framework_table: None,
        icon_path: env.app_icon_path(),
        icon_cache_dir: Some(icon_cache_dir.as_path()),
        theme: default_theme.as_deref(),
        signing_options: &signing_opts,
        output_path: out,
    };

    let mut desc = crorust_android::assemble_android_package_full(&spec)?;
    desc.warnings.extend(maven_warnings);

    if format == AndroidOutputFormat::Apk {
        let unpacked_aars_dir = ctx.platform_dir.join("unpacked_aars");
        let final_r_concat = collect_unpacked_r_symbols(&unpacked_aars_dir)?;
        let lib_paths = collect_android_stamp_lib_paths(env, ctx, &unpacked_aars_dir)?;
        let final_dex_stamp = compute_android_bytecode_stamp(env, &final_r_concat)?;
        let post_stamp = PackagingStamp::compute_incremental(
            &ctx.config_bytes,
            env.app_icon_path(),
            &project_asset_roots,
            &lib_paths,
            Some(final_dex_stamp.fingerprint()?),
            Some(prev_stamp),
        )?;
        let stamp_path = ctx.platform_dir.join(PackagingStamp::FILE_NAME);
        post_stamp.save(&stamp_path)?;
    }

    Ok(desc)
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

/// Resolves `ApkSigningOptions` from `SigningMaterial`, CLI overrides, and `[android.signing]` config.
pub(crate) fn resolve_apk_signing_options(
    env: &SessionExecutionContext,
    min_sdk: u32,
    signing: &SigningMaterial,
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
        primary_signer: signing
            .identity
            .clone()
            .or_else(|| target.target_signer().cloned()),
        legacy_v2_signer,
        lineage,
        min_sdk,
        scheme,
        rsa_pss: target.android_rsa_pss(),
        rotation_min_sdk: target.android_rotation_min_sdk(),
        explicit_algorithm_override: None,
    })
}
