use super::{PackagingContext, PackagingOutput, PlatformPackager};
use crate::android::compiler::AndroidBytecodeCompiler;
use crate::cargo::CompilationCrateKind;
use crate::core::env::SessionExecutionContext;
use crate::core::target::{PackageFormat, TargetOpt, TargetPlatform};
use crate::packaging_cache::{AndroidBytecodeStamp, IncrementalDecision, PackagingStamp};
use anyhow::{ensure, Context, Result};
use crorust_android::{Aab, AndroidAbi, AndroidPackageContainer};
use crorust_common::ArchiveEntryOptions;
use std::collections::{BTreeMap, HashSet};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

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

#[derive(Default)]
pub struct AndroidPackager;

impl AndroidPackager {
    pub fn new() -> Self {
        Self
    }
}

impl PlatformPackager for AndroidPackager {
    fn name(&self) -> &'static str {
        "Android APK / AAB"
    }

    fn target_platform(&self) -> TargetPlatform {
        TargetPlatform::Android
    }

    fn check_incremental(
        &self,
        env: &SessionExecutionContext,
        ctx: &PackagingContext,
    ) -> Result<(IncrementalDecision, PackagingStamp)> {
        let out = ctx.platform_dir.join(format!(
            "{}.{}",
            env.app_name(),
            env.build_target().package_format()
        ));
        let stamp_path = ctx.platform_dir.join(PackagingStamp::FILE_NAME);

        let asset_roots: Vec<PathBuf> = env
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

        let mut lib_paths = Vec::new();
        for target in env.build_target().iter_compile_targets() {
            if let Ok(lib) =
                env.resolve_cargo_artifact(&ctx.cargo_dir, target, CompilationCrateKind::Cdylib)
            {
                lib_paths.push(lib);
            }
            let current_abi = target.android_target_abi().as_str();
            for runtime_rel_path in env
                .manifest_config()
                .external_runtime_libs(env.build_target().target_platform())
            {
                let candidate_dir = env
                    .cargo_session()
                    .package_root_path()
                    .join(runtime_rel_path)
                    .join(current_abi);
                if let Ok(dir_iter) = std::fs::read_dir(&candidate_dir) {
                    for entry in dir_iter.flatten() {
                        let p = entry.path();
                        if p.is_file() && p.extension() == Some(OsStr::new("so")) {
                            lib_paths.push(p);
                        }
                    }
                }
            }
        }
        lib_paths.sort();

        let kotlin_src_dir = env.cargo_session().package_root_path().join("kotlin");
        let min_sdk = env
            .manifest_config()
            .android_platform_config()
            .min_sdk
            .or(env
                .manifest_config()
                .android_platform_config()
                .manifest
                .sdk
                .min_sdk_version)
            .unwrap_or(23);
        let desugar_enabled = min_sdk < 26;
        let desugar_rules_hash = if desugar_enabled {
            crate::download::catalog::ToolCatalog::get_desugar_jdk_libs_config("2.1.4")
                .map(|a| a.sha256.to_string())
        } else {
            None
        };

        let unpacked_aars_dir = ctx.platform_dir.join("unpacked_aars");
        let r_concat = collect_unpacked_r_symbols(&unpacked_aars_dir);

        let deps_for_stamp = crate::android::compiler::deps_with_lockfile(
            &env.manifest_config().android_platform_config().dependencies,
            env.cargo_session().package_root_path(),
        );
        let android_cfg = env.manifest_config().android_platform_config();
        let root_package = android_cfg.manifest.package.as_deref().unwrap_or("app");
        let dex_stamp = AndroidBytecodeStamp::compute(
            std::slice::from_ref(&kotlin_src_dir),
            &deps_for_stamp,
            &r_concat,
            min_sdk,
            android_cfg.manifest.sdk.target_sdk_version.unwrap_or(34),
            desugar_enabled,
            desugar_rules_hash,
            root_package,
            android_cfg.jvm_target(),
            android_cfg.kotlin_version(),
        )?;

        let prev_stamp = PackagingStamp::load(&stamp_path);
        let current_stamp = PackagingStamp::compute_incremental(
            &ctx.config_bytes,
            env.app_icon_path(),
            &asset_roots,
            &lib_paths,
            Some(dex_stamp.fingerprint()),
            prev_stamp.as_ref(),
        )?;
        let decision = if env.build_target().package_format() == PackageFormat::Apk
            && !env.build_target().is_android_gradle_enabled()
        {
            current_stamp.evaluate(prev_stamp.as_ref(), &out)
        } else {
            IncrementalDecision::FullRebuild
        };
        Ok((decision, current_stamp))
    }

    fn package(
        &self,
        env: &SessionExecutionContext,
        ctx: &PackagingContext,
        decision: IncrementalDecision,
        stamp: PackagingStamp,
    ) -> Result<PackagingOutput> {
        let out = ctx.platform_dir.join(format!(
            "{}.{}",
            env.app_name(),
            env.build_target().package_format()
        ));
        ensure!(ctx.has_lib, "Android APKs/AABs require a library");
        let mut libraries: Vec<(AndroidAbi, PathBuf)> = Vec::new();
        let ndk_home = env.resolve_android_ndk();

        for target_desc in env.build_target().iter_compile_targets() {
            let compiled_cdylib = env.resolve_cargo_artifact(
                &ctx.cargo_dir,
                target_desc,
                CompilationCrateKind::Cdylib,
            )?;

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
                .manifest
                .sdk
                .min_sdk_version
                .unwrap_or(21)
                .to_string();
            let min_api_libs = ndk_sysroot_libs.join(&min_api_str);
            let provided_libs_paths = [ndk_sysroot_libs.as_path(), min_api_libs.as_path()];

            let mut explicit_libs = vec![compiled_cdylib];

            for runtime_rel_path in env
                .manifest_config()
                .external_runtime_libs(env.build_target().target_platform())
            {
                let current_abi = target_desc.android_target_abi().as_str();
                let candidate_dir = env
                    .cargo_session()
                    .package_root_path()
                    .join(runtime_rel_path)
                    .join(current_abi);
                let dir_iterator = std::fs::read_dir(&candidate_dir).with_context(|| {
                    format!(
                        "Target ABI runtime library directory does not exist at `{}`",
                        candidate_dir.display()
                    )
                })?;
                for item in dir_iterator {
                    let entry_item = item?;
                    let file_candidate = entry_item.path();
                    if file_candidate.is_file()
                        && file_candidate.extension() == Some(OsStr::new("so"))
                    {
                        explicit_libs.push(file_candidate);
                    }
                }
            }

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

        if env.build_target().is_android_gradle_enabled() {
            let _ = std::fs::remove_file(ctx.platform_dir.join(PackagingStamp::FILE_NAME));
            crate::android::gradle::build(env, libraries.clone(), &out)?;
            return Ok(PackagingOutput::single(out));
        }

        let stamp_path = ctx.platform_dir.join(PackagingStamp::FILE_NAME);

        match decision {
            IncrementalDecision::SkipAll => {
                tracing::debug!(
                    "APK is up to date ({}); skipping repackaging",
                    out.display()
                );
            }
            IncrementalDecision::FastPathBinaryOnly => {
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
                    for (abi, lib_path) in
                        collect_cached_aar_native_libs(&unpacked_aars_dir, &target_abis)
                    {
                        libraries.push((abi, lib_path));
                    }
                }
                AndroidPackageContainer::repackage_libs(
                    &out,
                    &libraries,
                    env.build_target().target_signer().cloned(),
                    crorust_android::ANDROID_SO_ALIGNMENT,
                    env.build_target().optimization_profile() != TargetOpt::Debug,
                )?;
                stamp.save(&stamp_path)?;
            }
            IncrementalDecision::FullRebuild => {
                let resolved_deps = if !env
                    .manifest_config()
                    .android_platform_config()
                    .dependencies
                    .is_empty()
                {
                    let resolver = crate::android::mvn::AndroidMvnResolver::new(env)?;
                    resolver.resolve_and_unpack(env.manifest_config().android_platform_config())?
                } else {
                    crate::android::mvn::ResolvedArtifacts::default()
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

                let kotlin_src_dir = env.cargo_session().package_root_path().join("kotlin");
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
                let mut asset_roots = project_asset_roots.clone();
                asset_roots.extend(resolved_deps.asset_dirs.iter().cloned());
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

                let (dex_paths, mut resource_symbols): (
                    Vec<PathBuf>,
                    Option<crorust_android::ResourceSymbols>,
                ) = if has_user_kotlin
                    || !resolved_deps.classpath_jars.is_empty()
                    || !resolved_deps.r_txt_files.is_empty()
                {
                    let compiler = AndroidBytecodeCompiler::new(env)?;
                    let (dex, sym) = compiler.compile(
                        env.manifest_config().android_platform_config(),
                        &resolved_deps,
                    )?;
                    (dex, sym)
                } else {
                    (Vec::new(), None)
                };

                let aar_strings =
                    crorust_android::manifest::collect_aar_strings(&resolved_deps.res_dirs)?;
                let aar_files =
                    crorust_android::manifest::collect_aar_file_resources(&resolved_deps.res_dirs)?;

                let mut file_res_paths = BTreeMap::new();
                for (key, (_src, rel)) in &aar_files {
                    file_res_paths.insert(key.clone(), rel.clone());
                }

                if let Some(ref mut symbols) = resource_symbols {
                    symbols.string_values = aar_strings;
                    symbols.file_resources = file_res_paths;
                } else if !aar_strings.is_empty() || !file_res_paths.is_empty() {
                    resource_symbols = Some(crorust_android::ResourceSymbols {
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
                    crorust_android::manifest::merge_manifests(
                        &mut manifest,
                        &resolved_deps.manifest_files,
                    )?;
                }

                // Pre-flight GameActivity JNI ABI parity check:
                // Ensure compiled native .so matches bytecode in DEX/AARs before packaging.
                // Scan DEX files once (supporting multi-dex) to resolve GameActivity bytecode variant:
                let mut detected_dex_abi = None;
                for dex_path in &dex_paths {
                    if let Ok(Some(abi)) =
                        crate::android::detect_dex_file_game_activity_abi(dex_path)
                    {
                        detected_dex_abi = Some(abi);
                        break;
                    }
                }

                let explicit_ga_ver = env
                    .manifest_config()
                    .android_platform_config()
                    .explicit_game_activity_version();

                for (_target_abi, library_file) in &libraries {
                    crate::android::validate_game_activity_abi_with_resolved(
                        library_file,
                        detected_dex_abi,
                        explicit_ga_ver,
                    )?;
                }

                if env.build_target().package_format() == PackageFormat::Aab {
                    let mut aab = Aab::new(out.clone(), manifest)?;
                    aab.add_bundle_config()?;
                    aab.add_manifest_with_symbols(resource_symbols.as_ref())?;
                    aab.add_resources(env.app_icon_path(), resource_symbols.as_ref())?;

                    if !aar_files.is_empty() {
                        let mut res_table = crorust_android::ResourceCatalogTable::default();
                        res_table.import_apk(&env.resolve_android_jar())?;
                        for (src_path, apk_rel_path) in aar_files.values() {
                            let dest = Path::new(apk_rel_path);
                            if !is_raw_res_path(apk_rel_path)
                                && src_path.extension().is_some_and(|e| e == "xml")
                            {
                                let xml_content =
                                    std::fs::read_to_string(src_path).with_context(|| {
                                        format!(
                                            "Failed reading AAR XML resource `{}` for AAB compilation",
                                            src_path.display()
                                        )
                                    })?;
                                let proto_bytes =
                                    crorust_android::aab::proto::encode_xml_resource_proto(
                                        &xml_content,
                                        &res_table,
                                        resource_symbols.as_ref(),
                                    )
                                    .with_context(|| {
                                        format!(
                                            "Failed compiling AAR XML resource `{}` to proto-XML for AAB",
                                            src_path.display()
                                        )
                                    })?;
                                aab.add_resource_bytes(dest, proto_bytes)?;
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
                                    let is_root_dir = path.is_dir()
                                        && path.file_name().is_some_and(|n| n == "assets");
                                    if is_root_dir {
                                        PathBuf::from("")
                                    } else {
                                        PathBuf::from(
                                            path.file_name().context("Invalid asset path")?,
                                        )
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

                    for (target, lib) in &libraries {
                        aab.add_lib(target.as_str(), lib)?;
                    }

                    aab.finish(env.build_target().target_signer().cloned())?;
                } else {
                    let default_theme =
                        resolve_apk_default_theme(manifest.application.theme.as_deref())
                            .map(str::to_string);
                    let mut apk = AndroidPackageContainer::new(
                        out.clone(),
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

                    for (src_path, apk_rel_path) in aar_files.values() {
                        let dest = Path::new(apk_rel_path);
                        if !is_raw_res_path(apk_rel_path)
                            && src_path.extension().is_some_and(|e| e == "xml")
                        {
                            if let Ok(xml_content) = std::fs::read_to_string(src_path) {
                                match crorust_android::compile_xml_with_symbols(
                                    &xml_content,
                                    &res_table,
                                    resource_symbols.as_ref(),
                                ) {
                                    Ok(chunk) => {
                                        let mut axml_bytes = Vec::new();
                                        let mut cursor = std::io::Cursor::new(&mut axml_bytes);
                                        if chunk.write(&mut cursor).is_ok() {
                                            apk.add_raw_file(
                                                dest,
                                                ArchiveEntryOptions::Compressed,
                                                &axml_bytes,
                                            )
                                            .with_context(|| {
                                                format!(
                                                    "Failed adding compiled AAR XML resource `{}` to APK",
                                                    dest.display()
                                                )
                                            })?;
                                            continue;
                                        }
                                    }
                                    Err(e) => {
                                        tracing::debug!(
                                            "Could not compile XML `{}`: {}, storing verbatim",
                                            src_path.display(),
                                            e
                                        );
                                    }
                                }
                            }
                        }
                        apk.add_file_at(src_path, dest, ArchiveEntryOptions::Compressed)
                            .with_context(|| {
                                format!(
                                    "Failed adding AAR resource `{}` to APK",
                                    src_path.display()
                                )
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
                                    let is_root_dir = path.is_dir()
                                        && path.file_name().is_some_and(|n| n == "assets");
                                    if is_root_dir {
                                        PathBuf::from("")
                                    } else {
                                        PathBuf::from(
                                            path.file_name().context("Invalid asset path")?,
                                        )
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

                    for (target_abi, library_file) in &libraries {
                        apk.bundle_shared_library(*target_abi, library_file)?;
                    }

                    let packaging_keypair = env.build_target().target_signer().cloned();
                    apk.finalize_apk(packaging_keypair)?;
                    let unpacked_aars_dir = ctx.platform_dir.join("unpacked_aars");
                    let final_r_concat = collect_unpacked_r_symbols(&unpacked_aars_dir);
                    let min_sdk = env
                        .manifest_config()
                        .android_platform_config()
                        .min_sdk
                        .or(env
                            .manifest_config()
                            .android_platform_config()
                            .manifest
                            .sdk
                            .min_sdk_version)
                        .unwrap_or(23);
                    let desugar_enabled = min_sdk < 26;
                    let desugar_rules_hash = if desugar_enabled {
                        crate::download::catalog::ToolCatalog::get_desugar_jdk_libs_config("2.1.4")
                            .map(|a| a.sha256.to_string())
                    } else {
                        None
                    };
                    let mut lib_paths = Vec::new();
                    for target in env.build_target().iter_compile_targets() {
                        if let Ok(lib) = env.resolve_cargo_artifact(
                            &ctx.cargo_dir,
                            target,
                            CompilationCrateKind::Cdylib,
                        ) {
                            lib_paths.push(lib);
                        }
                        let current_abi = target.android_target_abi().as_str();
                        for runtime_rel_path in env
                            .manifest_config()
                            .external_runtime_libs(env.build_target().target_platform())
                        {
                            let candidate_dir = env
                                .cargo_session()
                                .package_root_path()
                                .join(runtime_rel_path)
                                .join(current_abi);
                            if let Ok(dir_iter) = std::fs::read_dir(&candidate_dir) {
                                for entry in dir_iter.flatten() {
                                    let p = entry.path();
                                    if p.is_file() && p.extension() == Some(OsStr::new("so")) {
                                        lib_paths.push(p);
                                    }
                                }
                            }
                        }
                    }
                    lib_paths.sort();
                    let final_deps_for_stamp = crate::android::compiler::deps_with_lockfile(
                        &env.manifest_config().android_platform_config().dependencies,
                        env.cargo_session().package_root_path(),
                    );
                    let android_cfg = env.manifest_config().android_platform_config();
                    let root_package = android_cfg.manifest.package.as_deref().unwrap_or("app");
                    let final_dex_stamp = AndroidBytecodeStamp::compute(
                        std::slice::from_ref(&kotlin_src_dir),
                        &final_deps_for_stamp,
                        &final_r_concat,
                        min_sdk,
                        android_cfg.manifest.sdk.target_sdk_version.unwrap_or(34),
                        desugar_enabled,
                        desugar_rules_hash,
                        root_package,
                        android_cfg.jvm_target(),
                        android_cfg.kotlin_version(),
                    )?;
                    let post_stamp = PackagingStamp::compute_incremental(
                        &ctx.config_bytes,
                        env.app_icon_path(),
                        &project_asset_roots,
                        &lib_paths,
                        Some(final_dex_stamp.fingerprint()),
                        Some(&stamp),
                    )?;
                    post_stamp.save(&stamp_path)?;
                }
            }
        }

        Ok(PackagingOutput::single(out))
    }

    fn verify(&self, artifact: &Path) -> Result<()> {
        if artifact.extension() == Some(OsStr::new("apk")) {
            let certs =
                AndroidPackageContainer::verify_apk_target(artifact).with_context(|| {
                    format!(
                        "APK signature verification failed for {}",
                        artifact.display()
                    )
                })?;
            tracing::debug!(
                "APK signature verified successfully with {} certificate(s)",
                certs.len()
            );
            crorust_android::verify_apk_boundary_alignments(artifact).with_context(|| {
                format!(
                    "APK alignment verification failed for {}",
                    artifact.display()
                )
            })?;
        }
        Ok(())
    }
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

/// Scans already-unpacked AAR directories (`<unpacked_aars_dir>/*/jni/<abi>/*.so`) for
/// native libraries matching `target_abis` so `FastPathBinaryOnly` preserves AAR `.so` files.
fn collect_cached_aar_native_libs(
    unpacked_aars_dir: &Path,
    target_abis: &HashSet<crorust_android::AndroidAbi>,
) -> Vec<(crorust_android::AndroidAbi, PathBuf)> {
    let mut libs = Vec::new();
    let Ok(aar_entries) = std::fs::read_dir(unpacked_aars_dir) else {
        return libs;
    };
    let mut aar_dirs: Vec<PathBuf> = aar_entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    aar_dirs.sort();

    for aar_dir in aar_dirs {
        let jni_dir = aar_dir.join("jni");
        let Ok(abi_entries) = std::fs::read_dir(&jni_dir) else {
            continue;
        };
        let mut abi_dirs: Vec<PathBuf> = abi_entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        abi_dirs.sort();

        for abi_dir in abi_dirs {
            let Some(abi_name) = abi_dir.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let abi = match abi_name {
                "arm64-v8a" => crorust_android::AndroidAbi::Arm64V8a,
                "armeabi-v7a" => crorust_android::AndroidAbi::ArmV7a,
                "x86_64" => crorust_android::AndroidAbi::X86_64,
                "x86" => crorust_android::AndroidAbi::X86,
                _ => continue,
            };
            if !target_abis.contains(&abi) {
                continue;
            }
            let Ok(so_entries) = std::fs::read_dir(&abi_dir) else {
                continue;
            };
            let mut so_paths: Vec<PathBuf> = so_entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.is_file() && p.extension().is_some_and(|ext| ext == "so"))
                .collect();
            so_paths.sort();
            for so in so_paths {
                libs.push((abi, so));
            }
        }
    }
    libs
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
        abis.insert(crorust_android::AndroidAbi::Arm64V8a);
        let found = collect_cached_aar_native_libs(tmp.path(), &abis);
        assert_eq!(
            found,
            vec![(crorust_android::AndroidAbi::Arm64V8a, arm64_so)]
        );
    }
}
