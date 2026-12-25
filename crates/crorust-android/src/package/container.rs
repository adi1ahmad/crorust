use crate::aab::Aab;
use crate::manifest::manifest_dom::AndroidXmlManifestDescriptor;
use crate::manifest::typed_values::Strictness;
use crate::package::apk_container::AndroidPackageContainer;
use crate::package::authenticity::{AndroidSigningScheme, ApkSigningOptions};
use crate::package::boundary_align::{ANDROID_DEX_ALIGNMENT, ANDROID_SO_ALIGNMENT};
use crate::resources::{
    compile_xml_resource_for_aab, compile_xml_resource_for_apk, crunch_nine_patch_png,
    is_binary_axml, split_aapt_inline_attrs, ResourceCatalogTable, ResourceSymbols, ResourceTreeIr,
};
use crate::utils::AndroidAbi;
use anyhow::{Context, Result};
use crorust_common::identity_keypair::IdentityKeypair;
use crorust_common::ArchiveEntryOptions;
use std::path::{Path, PathBuf};

pub use crorust_common::PackageOutputDescriptor;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeLibraryArtifact {
    pub abi: String,
    pub filename: String,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct AndroidPackageSpec<'a> {
    pub manifest: &'a AndroidXmlManifestDescriptor,
    pub bytecode_dex: &'a [u8],
    pub native_libraries: &'a [NativeLibraryArtifact],
    pub assets_directory: Option<&'a Path>,
    pub resource_catalog: Option<&'a ResourceSymbols>,
    pub signing_identity: &'a IdentityKeypair,
    pub output_path: &'a Path,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AndroidOutputFormat {
    #[default]
    Apk,
    Aab,
}

#[derive(Clone, Debug)]
pub enum AndroidPayloadSource<'a> {
    File(&'a Path),
    Bytes { name: String, data: &'a [u8] },
}

#[derive(Clone, Debug)]
pub struct AndroidResourceInput<'a> {
    /// Archive-relative path starting with `res/`, e.g. `res/layout/activity_main.xml`.
    pub archive_rel_path: String,
    pub source_path: &'a Path,
    pub package_name: Option<&'a str>,
}

#[derive(Clone, Debug)]
pub struct AndroidFullPackageSpec<'a> {
    pub format: AndroidOutputFormat,
    pub manifest: &'a AndroidXmlManifestDescriptor,
    pub dex_inputs: &'a [AndroidPayloadSource<'a>],
    pub native_libraries: &'a [(String, AndroidPayloadSource<'a>)],
    pub resource_inputs: &'a [AndroidResourceInput<'a>],
    pub assets_dirs: &'a [&'a Path],
    pub resource_symbols: Option<&'a ResourceSymbols>,
    pub resource_tree_ir: Option<&'a ResourceTreeIr>,
    pub android_jar: Option<&'a Path>,
    pub framework_table: Option<&'a ResourceCatalogTable>,
    pub icon_path: Option<&'a Path>,
    pub icon_cache_dir: Option<&'a Path>,
    pub theme: Option<&'a str>,
    pub signing_options: &'a ApkSigningOptions,
    pub output_path: &'a Path,
}

#[derive(Clone, Debug)]
pub struct AndroidRepackageSpec<'a> {
    pub apk_path: &'a Path,
    pub native_libraries: &'a [(AndroidAbi, PathBuf)],
    pub signing_options: &'a ApkSigningOptions,
    pub alignment: u32,
}

pub(crate) fn validate_single_path_segment(segment: &str, label: &str) -> Result<()> {
    anyhow::ensure!(
        !segment.is_empty()
            && segment != "."
            && segment != ".."
            && !segment.contains(['/', '\\', '\0']),
        "Invalid {label} `{segment}`: must be a single path segment without separators or traversal"
    );
    let mut comps = Path::new(segment).components();
    match (comps.next(), comps.next()) {
        (Some(std::path::Component::Normal(_)), None) => Ok(()),
        _ => anyhow::bail!("Invalid {label} `{segment}`: must be a single normal path component"),
    }
}

fn is_raw_res_path(rel_path: &str) -> bool {
    let rest = rel_path.strip_prefix("res/").unwrap_or(rel_path);
    rest.starts_with("raw/") || rest.starts_with("raw-")
}

fn res_type_and_base_from_rel_path(rel_path: &str) -> (&str, &str) {
    let rest = rel_path.strip_prefix("res/").unwrap_or(rel_path);
    let (folder, file) = rest.split_once('/').unwrap_or(("xml", rest));
    let res_type = folder.split('-').next().unwrap_or(folder);
    let base_name = file.split('.').next().unwrap_or(file);
    (res_type, base_name)
}

enum CompiledResourceAction {
    CopyFile,
    WriteBytes(Vec<u8>),
}

fn prepare_resource_entry(
    input: &AndroidResourceInput<'_>,
    format: AndroidOutputFormat,
    table: &ResourceCatalogTable,
    symbols: Option<&ResourceSymbols>,
) -> Result<Vec<(String, CompiledResourceAction)>> {
    if is_raw_res_path(&input.archive_rel_path) {
        return Ok(vec![(
            input.archive_rel_path.clone(),
            CompiledResourceAction::CopyFile,
        )]);
    }

    if input.archive_rel_path.ends_with(".9.png") {
        let raw_bytes = std::fs::read(input.source_path).with_context(|| {
            format!(
                "Failed reading 9-patch PNG `{}`",
                input.source_path.display()
            )
        })?;
        let crunched = crunch_nine_patch_png(&raw_bytes).with_context(|| {
            format!(
                "Failed crunching 9-patch PNG `{}`",
                input.source_path.display()
            )
        })?;
        return Ok(vec![(
            input.archive_rel_path.clone(),
            CompiledResourceAction::WriteBytes(crunched),
        )]);
    }

    if input.archive_rel_path.ends_with(".xml") {
        let raw_bytes = std::fs::read(input.source_path).with_context(|| {
            format!(
                "Failed reading XML resource `{}`",
                input.source_path.display()
            )
        })?;
        if is_binary_axml(&raw_bytes) {
            let compiled = match format {
                AndroidOutputFormat::Apk => raw_bytes,
                AndroidOutputFormat::Aab => {
                    compile_xml_resource_for_aab(&raw_bytes, table, symbols)?
                }
            };
            return Ok(vec![(
                input.archive_rel_path.clone(),
                CompiledResourceAction::WriteBytes(compiled),
            )]);
        }

        let xml_str = std::str::from_utf8(&raw_bytes).with_context(|| {
            format!(
                "Non-UTF8 plain-text XML resource `{}`",
                input.source_path.display()
            )
        })?;
        let (res_type, base_name) = res_type_and_base_from_rel_path(&input.archive_rel_path);
        let split = split_aapt_inline_attrs(xml_str, res_type, base_name)?;
        let mut out = Vec::with_capacity(1 + split.synthetic_siblings.len());
        let compile_one = |xml: &str| -> Result<Vec<u8>> {
            match format {
                AndroidOutputFormat::Apk => compile_xml_resource_for_apk(
                    xml.as_bytes(),
                    table,
                    symbols,
                    Strictness::Permissive,
                ),
                AndroidOutputFormat::Aab => {
                    compile_xml_resource_for_aab(xml.as_bytes(), table, symbols)
                }
            }
        };
        out.push((
            input.archive_rel_path.clone(),
            CompiledResourceAction::WriteBytes(compile_one(&split.primary_xml)?),
        ));
        for (sib_rel, sib_xml) in split.synthetic_siblings {
            out.push((
                sib_rel,
                CompiledResourceAction::WriteBytes(compile_one(&sib_xml)?),
            ));
        }
        return Ok(out);
    }

    Ok(vec![(
        input.archive_rel_path.clone(),
        CompiledResourceAction::CopyFile,
    )])
}

pub fn assemble_android_package_full(
    spec: &AndroidFullPackageSpec<'_>,
) -> Result<PackageOutputDescriptor> {
    let owned_framework;
    let framework_table = match spec.framework_table {
        Some(fw) => Some(fw),
        None => match spec.android_jar {
            Some(jar) => {
                let mut t = ResourceCatalogTable::default();
                t.import_apk(jar)?;
                owned_framework = t;
                Some(&owned_framework)
            }
            None => None,
        },
    };

    match spec.format {
        AndroidOutputFormat::Apk => assemble_apk_canonical(spec, framework_table),
        AndroidOutputFormat::Aab => assemble_aab_canonical(spec, framework_table),
    }
}

fn assemble_apk_canonical(
    spec: &AndroidFullPackageSpec<'_>,
    framework_table: Option<&ResourceCatalogTable>,
) -> Result<PackageOutputDescriptor> {
    let mut apk =
        AndroidPackageContainer::new(spec.output_path.to_path_buf(), spec.manifest.clone(), true)?;
    if let Some(cache_dir) = spec.icon_cache_dir {
        apk.set_icon_cache_dir(cache_dir);
    }

    let table = apk.bundle_resources_with_symbols_and_framework(
        spec.icon_path,
        None,
        framework_table,
        spec.theme,
        spec.resource_symbols,
    )?;

    for (idx, dex) in spec.dex_inputs.iter().enumerate() {
        match dex {
            AndroidPayloadSource::File(path) => apk.bundle_dex(path)?,
            AndroidPayloadSource::Bytes { name, data } => {
                let dest_name = if name.is_empty() {
                    if idx == 0 {
                        "classes.dex".to_string()
                    } else {
                        format!("classes{}.dex", idx + 1)
                    }
                } else {
                    validate_single_path_segment(name, "DEX filename")?;
                    name.clone()
                };
                apk.add_raw_file(
                    Path::new(&dest_name),
                    ArchiveEntryOptions::Aligned(ANDROID_DEX_ALIGNMENT as u16),
                    data,
                )?;
            }
        }
    }

    for (abi, payload) in spec.native_libraries {
        validate_single_path_segment(abi, "native library ABI")?;
        match payload {
            AndroidPayloadSource::File(path) => {
                let filename = path
                    .file_name()
                    .and_then(|f| f.to_str())
                    .context("native library path missing valid UTF-8 filename")?;
                validate_single_path_segment(filename, "native library filename")?;
                let dest = Path::new("lib").join(abi).join(filename);
                apk.add_file_at(
                    path,
                    &dest,
                    ArchiveEntryOptions::Aligned(ANDROID_SO_ALIGNMENT as u16),
                )?;
            }
            AndroidPayloadSource::Bytes { name, data } => {
                validate_single_path_segment(name, "native library filename")?;
                let dest = Path::new("lib").join(abi).join(name);
                apk.add_raw_file(
                    &dest,
                    ArchiveEntryOptions::Aligned(ANDROID_SO_ALIGNMENT as u16),
                    data,
                )?;
            }
        }
    }

    for input in spec.resource_inputs {
        let actions = prepare_resource_entry(
            input,
            AndroidOutputFormat::Apk,
            &table,
            spec.resource_symbols,
        )?;
        for (rel_path, action) in actions {
            match action {
                CompiledResourceAction::CopyFile => {
                    let opts = if rel_path.ends_with(".png") {
                        ArchiveEntryOptions::Aligned(4)
                    } else {
                        ArchiveEntryOptions::Compressed
                    };
                    apk.add_file_at(input.source_path, Path::new(&rel_path), opts)?;
                }
                CompiledResourceAction::WriteBytes(bytes) => {
                    let opts = if rel_path.ends_with(".png") {
                        ArchiveEntryOptions::Aligned(4)
                    } else {
                        ArchiveEntryOptions::Compressed
                    };
                    apk.add_raw_file(Path::new(&rel_path), opts, &bytes)?;
                }
            }
        }
    }

    for assets_dir in spec.assets_dirs {
        if assets_dir.is_dir() {
            apk.add_asset_with_dest(assets_dir, Path::new(""), ArchiveEntryOptions::Compressed)?;
        }
    }

    apk.finalize_apk_with_options(spec.signing_options)
}

fn add_aab_assets_recursive(aab: &mut Aab, base_dir: &Path, cur_dir: &Path) -> Result<()> {
    let mut entries: Vec<_> = std::fs::read_dir(cur_dir)
        .with_context(|| format!("Failed reading assets directory `{}`", cur_dir.display()))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        if path.is_dir() {
            add_aab_assets_recursive(aab, base_dir, &path)?;
        } else if path.is_file() {
            let rel = path.strip_prefix(base_dir).unwrap_or(&path);
            aab.add_asset(&path, rel)?;
        }
    }
    Ok(())
}

fn assemble_aab_canonical(
    spec: &AndroidFullPackageSpec<'_>,
    framework_table: Option<&ResourceCatalogTable>,
) -> Result<PackageOutputDescriptor> {
    let mut aab = Aab::new(spec.output_path.to_path_buf(), spec.manifest.clone())?;
    if let Some(cache_dir) = spec.icon_cache_dir {
        aab.set_icon_cache_dir(cache_dir);
    }
    aab.add_bundle_config()?;
    aab.add_manifest_with_symbols(spec.resource_symbols)?;
    aab.add_resources_with_framework(
        spec.icon_path,
        spec.resource_symbols,
        framework_table,
        spec.theme,
    )?;

    let fallback_catalog = ResourceCatalogTable::default();
    let table = framework_table.unwrap_or(&fallback_catalog);

    for (idx, dex) in spec.dex_inputs.iter().enumerate() {
        match dex {
            AndroidPayloadSource::File(path) => aab.add_dex(path, idx)?,
            AndroidPayloadSource::Bytes { data, .. } => {
                let dex_name = if idx == 0 {
                    "classes.dex".to_string()
                } else {
                    format!("classes{}.dex", idx + 1)
                };
                aab.add_resource_bytes(Path::new(&format!("dex/{dex_name}")), data.to_vec())?;
            }
        }
    }

    for (abi, payload) in spec.native_libraries {
        validate_single_path_segment(abi, "native library ABI")?;
        match payload {
            AndroidPayloadSource::File(path) => aab.add_lib(abi, path)?,
            AndroidPayloadSource::Bytes { name, data } => {
                validate_single_path_segment(name, "native library filename")?;
                let rel = Path::new("lib").join(abi).join(name);
                aab.add_resource_bytes(&rel, data.to_vec())?;
            }
        }
    }

    for input in spec.resource_inputs {
        let actions = prepare_resource_entry(
            input,
            AndroidOutputFormat::Aab,
            table,
            spec.resource_symbols,
        )?;
        for (rel_path, action) in actions {
            match action {
                CompiledResourceAction::CopyFile => {
                    aab.add_resource_file(input.source_path, Path::new(&rel_path))?;
                }
                CompiledResourceAction::WriteBytes(bytes) => {
                    aab.add_resource_bytes(Path::new(&rel_path), bytes)?;
                }
            }
        }
    }

    for assets_dir in spec.assets_dirs {
        if assets_dir.is_dir() {
            add_aab_assets_recursive(&mut aab, assets_dir, assets_dir)?;
        }
    }

    aab.finish(spec.signing_options.primary_signer.clone())
}

/// Legacy `AndroidPackageSpec` wrapper delegating directly to `assemble_android_package_full`
/// so existing external tests & README doctests keep compiling without duplicating archive logic.
pub fn assemble_android_package(spec: &AndroidPackageSpec<'_>) -> Result<PackageOutputDescriptor> {
    let dex_slice: Vec<AndroidPayloadSource<'_>> = if spec.bytecode_dex.is_empty() {
        Vec::new()
    } else {
        vec![AndroidPayloadSource::Bytes {
            name: "classes.dex".to_string(),
            data: spec.bytecode_dex,
        }]
    };
    let native_libs: Vec<(String, AndroidPayloadSource<'_>)> = spec
        .native_libraries
        .iter()
        .map(|lib| {
            (
                lib.abi.clone(),
                AndroidPayloadSource::Bytes {
                    name: lib.filename.clone(),
                    data: &lib.data,
                },
            )
        })
        .collect();
    let assets_dirs: Vec<&Path> = spec.assets_directory.into_iter().collect();
    let signing_options = ApkSigningOptions {
        primary_signer: Some(spec.signing_identity.clone()),
        min_sdk: spec.manifest.sdk.min_sdk_version.unwrap_or(21),
        scheme: AndroidSigningScheme::Auto,
        ..Default::default()
    };
    let full = AndroidFullPackageSpec {
        format: AndroidOutputFormat::Apk,
        manifest: spec.manifest,
        dex_inputs: &dex_slice,
        native_libraries: &native_libs,
        resource_inputs: &[],
        assets_dirs: &assets_dirs,
        resource_symbols: spec.resource_catalog,
        resource_tree_ir: None,
        android_jar: None,
        framework_table: None,
        icon_path: None,
        icon_cache_dir: None,
        theme: None,
        signing_options: &signing_options,
        output_path: spec.output_path,
    };
    assemble_android_package_full(&full)
}

pub fn repackage_android_libraries(
    spec: &AndroidRepackageSpec<'_>,
) -> Result<PackageOutputDescriptor> {
    AndroidPackageContainer::repackage_libs_with_options(
        spec.apk_path,
        spec.native_libraries,
        spec.signing_options,
        spec.alignment,
        true,
    )
}
