use crate::aab::Aab;
use crate::manifest::manifest_dom::AndroidXmlManifestDescriptor;
use crate::manifest::typed_values::Strictness;
use crate::package::apk_container::AndroidPackageContainer;
use crate::package::authenticity::{AndroidSigningScheme, ApkSigningOptions};
use crate::package::boundary_align::{ANDROID_DEX_ALIGNMENT, ANDROID_SO_ALIGNMENT};
use crate::resources::{
    compile_xml_resource_for_aab, compile_xml_resource_for_apk, crunch_nine_patch_png,
    is_binary_axml, split_aapt_inline_attrs, ResourceCatalogTable, ResourceSymbols,
};
use crate::utils::AndroidAbi;
use anyhow::{Context, Result};
use crorust_common::identity_keypair::IdentityKeypair;
use crorust_common::ArchiveEntryOptions;
use std::path::{Path, PathBuf};

pub use crorust_common::PackageOutputDescriptor;

#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeLibraryArtifact {
    pub abi: String,
    pub filename: String,
    pub data: Vec<u8>,
}

impl NativeLibraryArtifact {
    /// Creates a new in-memory native library artifact for an ABI directory.
    pub fn new(abi: impl Into<String>, filename: impl Into<String>, data: Vec<u8>) -> Self {
        Self {
            abi: abi.into(),
            filename: filename.into(),
            data,
        }
    }
}

#[non_exhaustive]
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

impl<'a> AndroidPackageSpec<'a> {
    /// Creates a new legacy APK packaging specification.
    pub fn new(
        manifest: &'a AndroidXmlManifestDescriptor,
        bytecode_dex: &'a [u8],
        native_libraries: &'a [NativeLibraryArtifact],
        signing_identity: &'a IdentityKeypair,
        output_path: &'a Path,
    ) -> Self {
        Self {
            manifest,
            bytecode_dex,
            native_libraries,
            assets_directory: None,
            resource_catalog: None,
            signing_identity,
            output_path,
        }
    }

    /// Sets the optional assets directory.
    pub fn with_assets_directory(mut self, dir: Option<&'a Path>) -> Self {
        self.assets_directory = dir;
        self
    }

    /// Sets the optional resource symbol catalog.
    pub fn with_resource_catalog(mut self, catalog: Option<&'a ResourceSymbols>) -> Self {
        self.resource_catalog = catalog;
        self
    }
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AndroidOutputFormat {
    #[default]
    Apk,
    Aab,
}

#[non_exhaustive]
#[derive(Clone, Debug)]
pub enum AndroidPayloadSource<'a> {
    File(&'a Path),
    Bytes { name: String, data: &'a [u8] },
}

#[non_exhaustive]
#[derive(Clone, Debug)]
pub struct AndroidResourceInput<'a> {
    /// Archive-relative path starting with `res/`, e.g. `res/layout/activity_main.xml`.
    pub archive_rel_path: String,
    pub source_path: &'a Path,
    pub package_name: Option<&'a str>,
}

impl<'a> AndroidResourceInput<'a> {
    /// Creates a new compiled/raw resource input mapped to `archive_rel_path`.
    pub fn new(archive_rel_path: impl Into<String>, source_path: &'a Path) -> Self {
        Self {
            archive_rel_path: archive_rel_path.into(),
            source_path,
            package_name: None,
        }
    }

    /// Sets the optional owning package name for resource resolution.
    pub fn with_package_name(mut self, package_name: Option<&'a str>) -> Self {
        self.package_name = package_name;
        self
    }
}

#[non_exhaustive]
#[derive(Clone, Debug)]
pub struct AndroidFullPackageSpec<'a> {
    pub format: AndroidOutputFormat,
    pub manifest: &'a AndroidXmlManifestDescriptor,
    pub dex_inputs: &'a [AndroidPayloadSource<'a>],
    pub native_libraries: &'a [(String, AndroidPayloadSource<'a>)],
    pub resource_inputs: &'a [AndroidResourceInput<'a>],
    pub assets_dirs: &'a [&'a Path],
    pub resource_symbols: Option<&'a ResourceSymbols>,
    pub android_jar: Option<&'a Path>,
    pub framework_table: Option<&'a ResourceCatalogTable>,
    pub icon_path: Option<&'a Path>,
    pub icon_cache_dir: Option<&'a Path>,
    pub theme: Option<&'a str>,
    pub signing_options: &'a ApkSigningOptions,
    pub output_path: &'a Path,
}

impl<'a> AndroidFullPackageSpec<'a> {
    /// Creates a new full APK/AAB packaging specification with empty optional inputs.
    pub fn new(
        format: AndroidOutputFormat,
        manifest: &'a AndroidXmlManifestDescriptor,
        signing_options: &'a ApkSigningOptions,
        output_path: &'a Path,
    ) -> Self {
        Self {
            format,
            manifest,
            dex_inputs: &[],
            native_libraries: &[],
            resource_inputs: &[],
            assets_dirs: &[],
            resource_symbols: None,
            android_jar: None,
            framework_table: None,
            icon_path: None,
            icon_cache_dir: None,
            theme: None,
            signing_options,
            output_path,
        }
    }

    /// Sets the DEX bytecode inputs.
    pub fn with_dex_inputs(mut self, dex_inputs: &'a [AndroidPayloadSource<'a>]) -> Self {
        self.dex_inputs = dex_inputs;
        self
    }

    /// Sets the ABI-keyed native library inputs.
    pub fn with_native_libraries(
        mut self,
        native_libraries: &'a [(String, AndroidPayloadSource<'a>)],
    ) -> Self {
        self.native_libraries = native_libraries;
        self
    }

    /// Sets the resource inputs.
    pub fn with_resource_inputs(mut self, resource_inputs: &'a [AndroidResourceInput<'a>]) -> Self {
        self.resource_inputs = resource_inputs;
        self
    }

    /// Sets the assets directories.
    pub fn with_assets_dirs(mut self, assets_dirs: &'a [&'a Path]) -> Self {
        self.assets_dirs = assets_dirs;
        self
    }

    /// Sets the optional resource symbol catalog.
    pub fn with_resource_symbols(mut self, symbols: Option<&'a ResourceSymbols>) -> Self {
        self.resource_symbols = symbols;
        self
    }

    /// Sets the optional `android.jar` path for framework resource resolution.
    pub fn with_android_jar(mut self, android_jar: Option<&'a Path>) -> Self {
        self.android_jar = android_jar;
        self
    }

    /// Sets an optional pre-loaded framework resource table.
    pub fn with_framework_table(
        mut self,
        framework_table: Option<&'a ResourceCatalogTable>,
    ) -> Self {
        self.framework_table = framework_table;
        self
    }

    /// Sets the optional launcher icon source path.
    pub fn with_icon_path(mut self, icon_path: Option<&'a Path>) -> Self {
        self.icon_path = icon_path;
        self
    }

    /// Sets the optional icon resize cache directory.
    pub fn with_icon_cache_dir(mut self, icon_cache_dir: Option<&'a Path>) -> Self {
        self.icon_cache_dir = icon_cache_dir;
        self
    }

    /// Sets the optional application theme name.
    pub fn with_theme(mut self, theme: Option<&'a str>) -> Self {
        self.theme = theme;
        self
    }
}

#[non_exhaustive]
#[derive(Clone, Debug)]
pub struct AndroidRepackageSpec<'a> {
    pub apk_path: &'a Path,
    pub native_libraries: &'a [(AndroidAbi, PathBuf)],
    pub signing_options: &'a ApkSigningOptions,
    pub alignment: u32,
}

impl<'a> AndroidRepackageSpec<'a> {
    /// Creates a new APK native-library repackaging specification.
    pub fn new(
        apk_path: &'a Path,
        native_libraries: &'a [(AndroidAbi, PathBuf)],
        signing_options: &'a ApkSigningOptions,
        alignment: u32,
    ) -> Self {
        Self {
            apk_path,
            native_libraries,
            signing_options,
            alignment,
        }
    }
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
        let parent_dir = input
            .archive_rel_path
            .rsplit_once('/')
            .map(|(dir, _)| dir)
            .unwrap_or("res/drawable");
        for (sib_rel, sib_xml) in split.synthetic_siblings {
            let sib_archive_path = if sib_rel.starts_with("res/") && sib_rel.ends_with(".xml") {
                sib_rel
            } else {
                format!("{parent_dir}/{sib_rel}.xml")
            };
            out.push((
                sib_archive_path,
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

    let mut overridden_paths = std::collections::BTreeSet::new();
    for input in spec.resource_inputs {
        let norm = crorust_common::normalize_zip_entry_path(Path::new(&input.archive_rel_path))?;
        overridden_paths.insert(norm);
    }

    let table = apk.bundle_resources_with_symbols_framework_and_overrides(
        spec.icon_path,
        None,
        framework_table,
        spec.theme,
        spec.resource_symbols,
        &overridden_paths,
    )?;

    for (idx, dex) in spec.dex_inputs.iter().enumerate() {
        let default_name = if idx == 0 {
            "classes.dex".to_string()
        } else {
            format!("classes{}.dex", idx + 1)
        };
        match dex {
            AndroidPayloadSource::File(path) => {
                apk.add_file_at(
                    path,
                    Path::new(&default_name),
                    ArchiveEntryOptions::Aligned(ANDROID_DEX_ALIGNMENT as u16),
                )?;
            }
            AndroidPayloadSource::Bytes { name, data } => {
                let dest_name = normalize_dex_entry_name(idx, name, &default_name)?;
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

    let mut staged_assets: std::collections::BTreeMap<String, PathBuf> =
        std::collections::BTreeMap::new();
    for assets_dir in spec.assets_dirs {
        if assets_dir.is_dir() {
            for entry in crorust_common::walk_contained_files(assets_dir)? {
                let dest = Path::new("assets").join(&entry.relative_path);
                let norm = crorust_common::normalize_zip_entry_path(&dest)?;
                staged_assets.insert(norm, entry.canonical_source);
            }
        }
    }
    for (norm_dest, src_path) in staged_assets {
        apk.add_file_at(
            &src_path,
            Path::new(&norm_dest),
            ArchiveEntryOptions::Compressed,
        )?;
    }

    apk.finalize_apk_with_options(spec.signing_options)
}

fn normalize_dex_entry_name(idx: usize, provided: &str, default_name: &str) -> Result<String> {
    if provided.is_empty() {
        return Ok(default_name.to_string());
    }
    validate_single_path_segment(provided, "DEX filename")?;
    if idx > 0 {
        if let Some(num_str) = provided
            .strip_prefix("classes")
            .and_then(|s| s.strip_suffix(".dex"))
        {
            if let Ok(n) = num_str.parse::<usize>() {
                if n >= 2 && n == idx + 1 {
                    return Ok(provided.to_string());
                }
            }
        }
    }
    Ok(default_name.to_string())
}

fn add_aab_assets_recursive(aab: &mut Aab, base_dir: &Path) -> Result<()> {
    for entry in crorust_common::walk_contained_files(base_dir)? {
        aab.add_asset(&entry.canonical_source, &entry.relative_path)?;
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
    aab.add_manifest_with_symbols_and_framework(spec.resource_symbols, framework_table)?;
    aab.add_resources_with_framework(
        spec.icon_path,
        spec.resource_symbols,
        framework_table,
        spec.theme,
    )?;

    let fallback_catalog = ResourceCatalogTable::default();
    let table = framework_table.unwrap_or(&fallback_catalog);

    for (idx, dex) in spec.dex_inputs.iter().enumerate() {
        let default_name = if idx == 0 {
            "classes.dex".to_string()
        } else {
            format!("classes{}.dex", idx + 1)
        };
        match dex {
            AndroidPayloadSource::File(path) => aab.add_dex(path, idx)?,
            AndroidPayloadSource::Bytes { name, data } => {
                let dex_name = normalize_dex_entry_name(idx, name, &default_name)?;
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
            add_aab_assets_recursive(&mut aab, assets_dir)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::AndroidApplicationDescriptor;
    use crate::resources::{ResourceConfig, ResourceTableIr, ResourceValueIr};
    use std::io::Read;

    #[test]
    fn test_aapt_inline_attr_synthetic_sibling_paths_match_arsc_and_aab() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let drawable_src = tmp.path().join("avd_test.xml");
        let avd_xml = r##"<?xml version="1.0" encoding="utf-8"?>
<animated-vector
    xmlns:android="http://schemas.android.com/apk/res/android"
    xmlns:aapt="http://schemas.android.com/aapt">
    <aapt:attr name="android:drawable">
        <vector
            android:width="24dp"
            android:height="24dp"
            android:viewportWidth="24"
            android:viewportHeight="24">
            <path android:pathData="M0,0 L24,24" android:fillColor="#FFFFFFFF" />
        </vector>
    </aapt:attr>
</animated-vector>"##;
        std::fs::write(&drawable_src, avd_xml)?;

        let mut ir = ResourceTableIr::default();
        ir.insert_entry(
            "drawable",
            "avd_test",
            ResourceConfig::default(),
            ResourceValueIr::FileRef {
                relative_path: "res/drawable/avd_test.xml".to_string(),
                is_proto_xml: true,
            },
        );
        ir.insert_entry(
            "drawable",
            "$avd_test__0",
            ResourceConfig::default(),
            ResourceValueIr::FileRef {
                relative_path: "res/drawable/$avd_test__0.xml".to_string(),
                is_proto_xml: true,
            },
        );

        let mut symbols = ResourceSymbols {
            table_ir: Some(ir),
            ..Default::default()
        };
        symbols.add_symbol("drawable", "avd_test", 0x7f02_0000);
        symbols.add_symbol("drawable", "$avd_test__0", 0x7f02_0001);

        let manifest = AndroidXmlManifestDescriptor {
            package: Some("com.example.aapt".to_string()),
            application: AndroidApplicationDescriptor {
                label: Some("AaptTest".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        let signing = ApkSigningOptions {
            min_sdk: 24,
            scheme: AndroidSigningScheme::Auto,
            ..Default::default()
        };
        let res_inputs = [AndroidResourceInput {
            archive_rel_path: "res/drawable/avd_test.xml".to_string(),
            source_path: &drawable_src,
            package_name: Some("com.example.aapt"),
        }];

        // 1. APK assembly
        let apk_path = tmp.path().join("aapt_test.apk");
        assemble_android_package_full(&AndroidFullPackageSpec {
            format: AndroidOutputFormat::Apk,
            manifest: &manifest,
            dex_inputs: &[],
            native_libraries: &[],
            resource_inputs: &res_inputs,
            assets_dirs: &[],
            resource_symbols: Some(&symbols),
            android_jar: None,
            framework_table: None,
            icon_path: None,
            icon_cache_dir: None,
            theme: None,
            signing_options: &signing,
            output_path: &apk_path,
        })?;
        {
            let mut zip = zip::ZipArchive::new(std::fs::File::open(&apk_path)?)?;
            let names: Vec<String> = (0..zip.len())
                .map(|i| zip.by_index(i).unwrap().name().unwrap().into_owned())
                .collect();
            assert!(
                names.contains(&"res/drawable/avd_test.xml".to_string()),
                "APK missing primary drawable: {names:?}"
            );
            assert!(
                names.contains(&"res/drawable/$avd_test__0.xml".to_string()),
                "APK missing synthetic sibling under res/drawable/: {names:?}"
            );
            assert!(
                !names.contains(&"$avd_test__0".to_string()),
                "APK must not contain root-level $avd_test__0 entry: {names:?}"
            );
            let mut arsc_bytes = Vec::new();
            zip.by_name("resources.arsc")?
                .read_to_end(&mut arsc_bytes)?;
            let arsc_str = String::from_utf8_lossy(&arsc_bytes);
            assert!(
                arsc_str.contains("res/drawable/$avd_test__0.xml"),
                "resources.arsc must reference res/drawable/$avd_test__0.xml"
            );
        }

        // 2. AAB assembly
        let aab_path = tmp.path().join("aapt_test.aab");
        assemble_android_package_full(&AndroidFullPackageSpec {
            format: AndroidOutputFormat::Aab,
            manifest: &manifest,
            dex_inputs: &[],
            native_libraries: &[],
            resource_inputs: &res_inputs,
            assets_dirs: &[],
            resource_symbols: Some(&symbols),
            android_jar: None,
            framework_table: None,
            icon_path: None,
            icon_cache_dir: None,
            theme: None,
            signing_options: &signing,
            output_path: &aab_path,
        })?;
        {
            let mut zip = zip::ZipArchive::new(std::fs::File::open(&aab_path)?)?;
            let names: Vec<String> = (0..zip.len())
                .map(|i| zip.by_index(i).unwrap().name().unwrap().into_owned())
                .collect();
            assert!(
                names.contains(&"base/res/drawable/avd_test.xml".to_string()),
                "AAB missing primary drawable: {names:?}"
            );
            assert!(
                names.contains(&"base/res/drawable/$avd_test__0.xml".to_string()),
                "AAB missing synthetic sibling under base/res/drawable/: {names:?}"
            );
            assert!(
                !names
                    .iter()
                    .any(|n| n == "$avd_test__0" || n == "base/$avd_test__0"),
                "AAB must not contain bare $avd_test__0 entry: {names:?}"
            );
            let mut pb_bytes = Vec::new();
            zip.by_name("base/resources.pb")?
                .read_to_end(&mut pb_bytes)?;
            let pb_str = String::from_utf8_lossy(&pb_bytes);
            assert!(
                pb_str.contains("res/drawable/$avd_test__0.xml"),
                "base/resources.pb must reference res/drawable/$avd_test__0.xml"
            );
        }

        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn test_asset_dir_internal_symlink_succeeds_and_escaping_symlink_fails() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let outside_secret = tmp.path().join("secret.txt");
        std::fs::write(&outside_secret, b"top-secret")?;

        let manifest = AndroidXmlManifestDescriptor {
            package: Some("com.example.symlinks".to_string()),
            ..Default::default()
        };
        let signing = ApkSigningOptions {
            min_sdk: 24,
            scheme: AndroidSigningScheme::Auto,
            ..Default::default()
        };

        // 1. Valid internal symlink succeeds for both APK and AAB.
        let safe_assets = tmp.path().join("safe_assets");
        std::fs::create_dir_all(&safe_assets)?;
        std::fs::write(safe_assets.join("real.txt"), b"hello")?;
        std::os::unix::fs::symlink(Path::new("real.txt"), safe_assets.join("alias.txt"))?;

        for (fmt, fname, expected_entry) in [
            (AndroidOutputFormat::Apk, "safe.apk", "assets/alias.txt"),
            (
                AndroidOutputFormat::Aab,
                "safe.aab",
                "base/assets/alias.txt",
            ),
        ] {
            let out = tmp.path().join(fname);
            #[allow(deprecated)]
            assemble_android_package_full(&AndroidFullPackageSpec {
                format: fmt,
                manifest: &manifest,
                dex_inputs: &[],
                native_libraries: &[],
                resource_inputs: &[],
                assets_dirs: &[safe_assets.as_path()],
                resource_symbols: None,
                android_jar: None,
                framework_table: None,
                icon_path: None,
                icon_cache_dir: None,
                theme: None,
                signing_options: &signing,
                output_path: &out,
            })?;
            let mut zip = zip::ZipArchive::new(std::fs::File::open(&out)?)?;
            let mut content = String::new();
            zip.by_name(expected_entry)?.read_to_string(&mut content)?;
            assert_eq!(content, "hello");
        }

        // 2. Escaping `..` symlink fails closed for both APK and AAB.
        let evil_assets = tmp.path().join("evil_assets");
        std::fs::create_dir_all(&evil_assets)?;
        std::os::unix::fs::symlink(Path::new("../secret.txt"), evil_assets.join("leak.txt"))?;

        for (fmt, fname) in [
            (AndroidOutputFormat::Apk, "evil.apk"),
            (AndroidOutputFormat::Aab, "evil.aab"),
        ] {
            let out = tmp.path().join(fname);
            let err = assemble_android_package_full(&AndroidFullPackageSpec {
                format: fmt,
                manifest: &manifest,
                dex_inputs: &[],
                native_libraries: &[],
                resource_inputs: &[],
                assets_dirs: &[evil_assets.as_path()],
                resource_symbols: None,
                android_jar: None,
                framework_table: None,
                icon_path: None,
                icon_cache_dir: None,
                theme: None,
                signing_options: &signing,
                output_path: &out,
            })
            .expect_err("escaping symlink in assets dir must fail closed");
            assert!(
                err.to_string().contains("outside root"),
                "unexpected error for {fmt:?}: {err:#}"
            );
        }

        Ok(())
    }

    #[test]
    fn test_apk_dedup_explicit_mipmap_and_later_assets_override() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let icon_path = tmp.path().join("icon.png");
        let mut icon_bytes = Vec::new();
        image::DynamicImage::ImageRgba8(image::RgbaImage::new(16, 16)).write_to(
            &mut std::io::Cursor::new(&mut icon_bytes),
            image::ImageFormat::Png,
        )?;
        std::fs::write(&icon_path, &icon_bytes)?;

        let override_bytes = b"explicit-mipmap-override-bytes";
        let override_path = tmp.path().join("override_icon.png");
        std::fs::write(&override_path, override_bytes)?;

        let assets_1 = tmp.path().join("assets_lib");
        let assets_2 = tmp.path().join("assets_app");
        std::fs::create_dir_all(&assets_1)?;
        std::fs::create_dir_all(&assets_2)?;
        std::fs::write(assets_1.join("config.json"), b"lib-v1")?;
        std::fs::write(assets_2.join("config.json"), b"app-v2")?;

        let manifest = AndroidXmlManifestDescriptor {
            package: Some("com.example.dedup".to_string()),
            application: AndroidApplicationDescriptor {
                activities: vec![crate::manifest::ActivityComponentDescriptor {
                    name: Some(".MainActivity".to_string()),
                    exported: Some(true),
                    ..Default::default()
                }],
                ..Default::default()
            },
            ..Default::default()
        };
        let signing = ApkSigningOptions {
            primary_signer: Some(IdentityKeypair::test_ecdsa_p256_identity()),
            min_sdk: 24,
            scheme: AndroidSigningScheme::Auto,
            ..Default::default()
        };
        let out_apk = tmp.path().join("dedup.apk");
        let res_inputs = [AndroidResourceInput {
            archive_rel_path: "res/mipmap-xxxhdpi/icon.png".to_string(),
            source_path: &override_path,
            package_name: None,
        }];
        let spec = AndroidFullPackageSpec {
            format: AndroidOutputFormat::Apk,
            manifest: &manifest,
            dex_inputs: &[],
            native_libraries: &[],
            resource_inputs: &res_inputs,
            assets_dirs: &[assets_1.as_path(), assets_2.as_path()],
            resource_symbols: None,
            android_jar: None,
            framework_table: None,
            icon_path: Some(&icon_path),
            icon_cache_dir: None,
            theme: None,
            signing_options: &signing,
            output_path: &out_apk,
        };
        assemble_android_package_full(&spec)?;

        crate::package::verify_apk_signature(&out_apk)?;
        let mut zip = zip::ZipArchive::new(std::fs::File::open(&out_apk)?)?;
        let mipmap_count = zip
            .file_names()
            .filter(|n| matches!(n.as_deref(), Ok("res/mipmap-xxxhdpi/icon.png")))
            .count();
        let asset_count = zip
            .file_names()
            .filter(|n| matches!(n.as_deref(), Ok("assets/config.json")))
            .count();
        assert_eq!(mipmap_count, 1);
        assert_eq!(asset_count, 1);

        let mut got_mipmap = Vec::new();
        zip.by_name("res/mipmap-xxxhdpi/icon.png")?
            .read_to_end(&mut got_mipmap)?;
        assert_eq!(got_mipmap, override_bytes);

        let mut got_asset = Vec::new();
        zip.by_name("assets/config.json")?
            .read_to_end(&mut got_asset)?;
        assert_eq!(got_asset, b"app-v2");
        Ok(())
    }

    #[test]
    fn test_repackage_libs_rejects_duplicate_zip_cd_entries() -> Result<()> {
        use std::io::Write;
        let tmp = tempfile::tempdir()?;
        let mut raw = std::io::Cursor::new(Vec::new());
        {
            let mut w = zip::ZipWriter::new(&mut raw);
            let opts = zip::write::SimpleFileOptions::default();
            w.start_file("classes.dex", opts)?;
            w.write_all(b"real")?;
            w.start_file("classes.dax", opts)?;
            w.write_all(b"dup")?;
            w.finish()?;
        }
        let mut patched = raw.into_inner();
        for i in 0..patched.len().saturating_sub(11) {
            if &patched[i..i + 11] == b"classes.dax" {
                patched[i..i + 11].copy_from_slice(b"classes.dex");
            }
        }
        let apk_path = tmp.path().join("dup_repack.apk");
        std::fs::write(&apk_path, patched)?;

        let signing = ApkSigningOptions {
            primary_signer: Some(IdentityKeypair::test_ecdsa_p256_identity()),
            min_sdk: 24,
            scheme: AndroidSigningScheme::Auto,
            ..Default::default()
        };
        let err = repackage_android_libraries(&AndroidRepackageSpec {
            apk_path: &apk_path,
            native_libraries: &[],
            signing_options: &signing,
            alignment: 16384,
        })
        .expect_err("duplicate ZIP CD entry must be rejected by repackage_libs_with_options");
        assert!(
            err.to_string().to_lowercase().contains("duplicate"),
            "unexpected error: {err:#}"
        );
        Ok(())
    }
}
