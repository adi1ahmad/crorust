use crate::manifest::manifest_dom::AndroidXmlManifestDescriptor;
use crate::package::authenticity::{
    seal_apk_signing_block_with_options, sign_apk_file, verify_apk_signature, AndroidSigningScheme,
    ApkSigningOptions,
};
use crate::package::jar_sign::{generate_jar_signature_from_digests, is_jar_signature_file};
use crate::protocol::chunk_stream::ResourceValueType;
use crate::protocol::chunks::AndroidChunk;
use crate::resources::symbol_catalog::ResourceSymbols;
use crate::resources::table_compiler::{
    compile_mipmap_resources, compile_resources_with_framework, ResourceCatalogTable,
};
use crate::utils::AndroidAbi;
use anyhow::{bail, Context, Result};
use crorust_common::{
    atomic_replace_file, hash_file_streaming, normalize_zip_entry_path, unique_temp_path,
    ArchiveEntryOptions, BoundaryZipArchive, BuildWarning, IdentityKeypair,
    PackageOutputDescriptor, RasterResizer, TempPathGuard, TransformConstraint,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Cursor;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppEntryPoint {
    pub package: String,
    pub activity: String,
}

impl std::fmt::Display for AppEntryPoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.package, self.activity)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AxmlAttribute<'a> {
    pub name: &'a str,
    pub namespace: Option<&'a str>,
    pub value: &'a str,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AxmlElement<'a> {
    pub name: &'a str,
    pub attributes: Vec<AxmlAttribute<'a>>,
    pub children: Vec<AxmlElement<'a>>,
}

impl<'a> AxmlElement<'a> {
    pub fn find_attribute(&self, name: &str) -> Option<&'a str> {
        self.attributes
            .iter()
            .find(|a| a.name == name)
            .map(|a| a.value)
    }

    pub fn namespaced_attr(&self, ns: &str, name: &str) -> Option<&'a str> {
        self.attributes
            .iter()
            .find(|a| a.name == name && a.namespace == Some(ns))
            .map(|a| a.value)
    }

    pub fn children_by_tag<'b>(
        &'b self,
        tag: &'b str,
    ) -> impl Iterator<Item = &'b AxmlElement<'a>> {
        self.children.iter().filter(move |c| c.name == tag)
    }
}

pub struct AndroidPackageContainer {
    manifest: AndroidXmlManifestDescriptor,
    path: PathBuf,
    staged_path: PathBuf,
    staged_guard: TempPathGuard,
    zip: BoundaryZipArchive,
    icon_cache_dir: Option<PathBuf>,
    entry_digests: BTreeMap<String, [u8; 32]>,
    seen_entries: BTreeSet<String>,
}

impl AndroidPackageContainer {
    pub fn new(
        path: PathBuf,
        manifest: AndroidXmlManifestDescriptor,
        _compress: bool,
    ) -> Result<Self> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(parent).with_context(|| {
            format!(
                "Failed creating APK output directory `{}`",
                parent.display()
            )
        })?;
        let staged_path = unique_temp_path(parent, ".apk-build");
        let staged_guard = TempPathGuard::new(staged_path.clone());
        let zip = BoundaryZipArchive::new(&staged_path)
            .with_context(|| format!("Failed creating staged APK `{}`", staged_path.display()))?;
        Ok(Self {
            manifest,
            path,
            staged_path,
            staged_guard,
            zip,
            icon_cache_dir: None,
            entry_digests: BTreeMap::new(),
            seen_entries: BTreeSet::new(),
        })
    }

    fn mark_entry_emitted(&mut self, normalized_path: &str) -> bool {
        self.seen_entries.insert(normalized_path.to_string())
    }

    fn record_bytes_digest(&mut self, dest: &Path, data: &[u8]) -> Result<()> {
        let name = normalize_zip_entry_path(dest)?;
        if !is_jar_signature_file(&name) {
            let mut out = [0u8; 32];
            out.copy_from_slice(&Sha256::digest(data));
            self.entry_digests.insert(name, out);
        }
        Ok(())
    }

    fn add_file_streaming(
        &mut self,
        src: &Path,
        dest: &Path,
        options: ArchiveEntryOptions,
    ) -> Result<()> {
        let name = normalize_zip_entry_path(dest)?;
        anyhow::ensure!(
            self.mark_entry_emitted(&name),
            "Duplicate APK entry path `{name}`"
        );
        if is_jar_signature_file(&name) {
            self.zip.write_file_entry(src, dest, options)?;
        } else {
            let digest = stream_file_into_zip_with_sha256(&mut self.zip, src, dest, options)?;
            self.entry_digests.insert(name, digest);
        }
        Ok(())
    }

    pub fn set_icon_cache_dir(&mut self, dir: impl Into<PathBuf>) {
        self.icon_cache_dir = Some(dir.into());
    }

    pub fn bundle_resources(&mut self, icon: Option<&Path>, android: &Path) -> Result<()> {
        self.bundle_resources_with_symbols(icon, android, None, None)
    }

    pub fn bundle_resources_with_symbols(
        &mut self,
        icon: Option<&Path>,
        android: &Path,
        theme: Option<&str>,
        symbols: Option<&ResourceSymbols>,
    ) -> Result<()> {
        self.bundle_resources_with_symbols_and_framework(
            icon,
            Some(android),
            None,
            theme,
            symbols,
        )?;
        Ok(())
    }

    /// Reuses a caller-supplied `framework_table` when already loaded (avoiding a second
    /// 40 MiB `android.jar` parse) and threads it into `compile_resources_with_framework`
    /// so `@android:dimen/*`, `@android:integer/*`, etc. resolve cleanly.
    pub fn bundle_resources_with_symbols_and_framework(
        &mut self,
        icon: Option<&Path>,
        android: Option<&Path>,
        framework_table: Option<&ResourceCatalogTable>,
        theme: Option<&str>,
        symbols: Option<&ResourceSymbols>,
    ) -> Result<ResourceCatalogTable> {
        self.bundle_resources_with_symbols_framework_and_overrides(
            icon,
            android,
            framework_table,
            theme,
            symbols,
            &BTreeSet::new(),
        )
    }

    pub(crate) fn bundle_resources_with_symbols_framework_and_overrides(
        &mut self,
        icon: Option<&Path>,
        android: Option<&Path>,
        framework_table: Option<&ResourceCatalogTable>,
        theme: Option<&str>,
        symbols: Option<&ResourceSymbols>,
        overridden_paths: &BTreeSet<String>,
    ) -> Result<ResourceCatalogTable> {
        let mut table = ResourceCatalogTable::default();
        if let Some(fw) = framework_table {
            table.merge_from(fw);
        } else if let Some(android_jar) = android {
            table.import_apk(android_jar)?;
        }

        let package = self
            .manifest
            .package
            .as_deref()
            .context("missing manifest.package")?
            .to_string();

        let icon_name = if icon.is_some() { Some("icon") } else { None };
        let res_chunk =
            compile_resources_with_framework(&package, icon_name, theme, symbols, Some(&table))?;

        let mut buf = Vec::new();
        res_chunk.write(&mut buf)?;
        anyhow::ensure!(
            self.mark_entry_emitted("resources.arsc"),
            "Duplicate APK entry path `resources.arsc`"
        );
        self.zip.create_file(
            Path::new("resources.arsc"),
            ArchiveEntryOptions::Aligned(4),
            &buf,
        )?;
        self.record_bytes_digest(Path::new("resources.arsc"), &buf)?;

        table.import_chunk(&res_chunk);

        if let Some(path) = icon {
            let mipmap = compile_mipmap_resources(&package, "icon")?;
            let mut variant_specs: Vec<(String, TransformConstraint)> = Vec::new();
            for (name, size) in mipmap.variants() {
                let norm = normalize_zip_entry_path(Path::new(&name))?;
                if !overridden_paths.contains(&norm) {
                    variant_specs.push((name, TransformConstraint::new(size)));
                }
            }

            if !variant_specs.is_empty() {
                let mut scaler = RasterResizer::open(path)?;
                if let Some(cache_dir) = &self.icon_cache_dir {
                    scaler.set_cache_dir(Some(cache_dir.clone()));
                }
                scaler.optimize();

                let constraints: Vec<TransformConstraint> =
                    variant_specs.iter().map(|v| v.1).collect();
                let rendered_images = scaler.render_batch_parallel(&constraints)?;

                for ((name, _), (_, png_bytes)) in variant_specs.into_iter().zip(rendered_images) {
                    let norm = normalize_zip_entry_path(Path::new(&name))?;
                    anyhow::ensure!(
                        self.mark_entry_emitted(&norm),
                        "Duplicate APK entry path `{norm}`"
                    );
                    self.zip.create_file(
                        Path::new(&name),
                        ArchiveEntryOptions::Aligned(4),
                        &png_bytes,
                    )?;
                    self.record_bytes_digest(Path::new(&name), &png_bytes)?;
                }
            }
            self.manifest.application.icon = Some("@mipmap/icon".into());
        }

        if let Some(theme_name) = theme {
            self.manifest.application.theme = Some(format!("@style/{theme_name}"));
        }

        let xml = self.manifest.to_xml_string()?;
        let manifest_chunk = crate::manifest::compile_xml_with_symbols(&xml, &table, symbols)?;
        buf.clear();
        manifest_chunk.write(&mut buf)?;

        anyhow::ensure!(
            self.mark_entry_emitted("AndroidManifest.xml"),
            "Duplicate APK entry path `AndroidManifest.xml`"
        );
        self.zip.create_file(
            Path::new("AndroidManifest.xml"),
            ArchiveEntryOptions::Compressed,
            &buf,
        )?;
        self.record_bytes_digest(Path::new("AndroidManifest.xml"), &buf)?;

        Ok(table)
    }

    pub fn add_raw_file(
        &mut self,
        dest: &Path,
        options: ArchiveEntryOptions,
        data: &[u8],
    ) -> Result<()> {
        let name = normalize_zip_entry_path(dest)?;
        anyhow::ensure!(
            self.mark_entry_emitted(&name),
            "Duplicate APK entry path `{name}`"
        );
        self.zip.create_file(dest, options, data)?;
        self.record_bytes_digest(dest, data)?;
        Ok(())
    }

    pub fn add_file_at(
        &mut self,
        src: &Path,
        dest: &Path,
        options: ArchiveEntryOptions,
    ) -> Result<()> {
        self.add_file_streaming(src, dest, options)
    }

    pub fn bundle_dex(&mut self, dex_path: &Path) -> Result<()> {
        let name = dex_path.file_name().context("invalid dex file path")?;
        self.add_file_streaming(dex_path, Path::new(name), ArchiveEntryOptions::Aligned(4))
    }

    pub fn add_asset_with_dest(
        &mut self,
        path: &Path,
        dest: &Path,
        options: ArchiveEntryOptions,
    ) -> Result<()> {
        let target_in_apk = Path::new("assets").join(dest);
        if path.is_file() {
            self.add_file_streaming(path, &target_in_apk, options)?;
        } else if path.is_dir() {
            add_directory_recursive(
                &mut self.zip,
                &mut self.entry_digests,
                &mut self.seen_entries,
                path,
                &target_in_apk,
                options,
            )?;
        }
        Ok(())
    }

    pub fn bundle_shared_library(&mut self, target: AndroidAbi, lib: &Path) -> Result<()> {
        let filename = lib.file_name().context("invalid lib path")?;
        let dest = Path::new("lib").join(target.as_str()).join(filename);
        self.add_file_streaming(lib, &dest, ArchiveEntryOptions::Aligned(16384))
    }

    pub fn finalize_apk(self, signer: Option<IdentityKeypair>) -> Result<PackageOutputDescriptor> {
        let min_sdk = self.manifest.sdk.min_sdk_version.unwrap_or(21);
        let opts = ApkSigningOptions {
            primary_signer: signer,
            min_sdk,
            scheme: AndroidSigningScheme::Auto,
            ..Default::default()
        };
        self.finalize_apk_with_options(&opts)
    }

    pub fn finalize_apk_with_options(
        mut self,
        opts: &ApkSigningOptions,
    ) -> Result<PackageOutputDescriptor> {
        let mut warnings = Vec::new();
        if opts.primary_signer.is_none() {
            warnings.push(BuildWarning {
                code: "ANDROID_DEBUG_KEY_FALLBACK".to_string(),
                message: "No production signing key configured; signed APK with built-in CroRust debug identity.".to_string(),
                remediation: Some("Pass `--pem` / `--keystore` or set `CRORUST_PEM` for release distribution.".to_string()),
            });
        }
        if opts.should_sign_v1() {
            let v1_signer = opts.resolved_v1_signer();
            let jar_opts = opts.v1_jar_options();
            let jar_entries = generate_jar_signature_from_digests(
                &self.entry_digests,
                Some(v1_signer),
                &jar_opts,
            )?;
            for (name, data) in jar_entries {
                self.zip
                    .create_file(Path::new(&name), ArchiveEntryOptions::Compressed, &data)?;
            }
        }
        self.zip.finalize_archive()?;
        seal_apk_signing_block_with_options(&self.staged_path, opts)?;
        atomic_replace_file(&self.staged_path, &self.path).with_context(|| {
            format!(
                "Failed committing staged APK `{}` -> `{}`",
                self.staged_path.display(),
                self.path.display()
            )
        })?;
        self.staged_guard.disarm();
        let (sha256, file_size_bytes) = hash_file_streaming(&self.path)?;
        Ok(PackageOutputDescriptor {
            path: self.path,
            sha256,
            file_size_bytes,
            warnings,
        })
    }

    /// Replaces native libraries inside an existing APK and re-signs it.
    ///
    /// Native libraries are always stored uncompressed and aligned to `alignment` bytes
    /// (required for Android `mmap` / 16 KiB page alignment); `compress` is retained for API
    /// compatibility and ignored for native libraries.
    pub fn repackage_libs(
        apk_path: &Path,
        libs: &[(AndroidAbi, PathBuf)],
        signer: Option<IdentityKeypair>,
        alignment: u32,
        compress: bool,
    ) -> Result<PackageOutputDescriptor> {
        let base_opts = ApkSigningOptions {
            primary_signer: signer,
            min_sdk: 24,
            scheme: AndroidSigningScheme::Auto,
            ..Default::default()
        };
        Self::repackage_libs_inner(apk_path, libs, &base_opts, alignment, compress, true)
    }

    /// Replaces native libraries inside an existing APK using explicit [`ApkSigningOptions`].
    ///
    /// Native libraries are always stored uncompressed and aligned to `alignment` bytes;
    /// `compress` is retained for API compatibility and ignored for native libraries.
    pub fn repackage_libs_with_options(
        apk_path: &Path,
        libs: &[(AndroidAbi, PathBuf)],
        opts: &ApkSigningOptions,
        alignment: u32,
        compress: bool,
    ) -> Result<PackageOutputDescriptor> {
        Self::repackage_libs_inner(apk_path, libs, opts, alignment, compress, false)
    }

    fn repackage_libs_inner(
        apk_path: &Path,
        libs: &[(AndroidAbi, PathBuf)],
        opts: &ApkSigningOptions,
        alignment: u32,
        compress: bool,
        auto_detect_v1_min_sdk: bool,
    ) -> Result<PackageOutputDescriptor> {
        if compress {
            tracing::debug!(
                "Ignoring compress=true for native libraries in repackage_libs (Android requires uncompressed aligned .so entries)"
            );
        }
        let mut warnings = Vec::new();
        if opts.primary_signer.is_none() {
            warnings.push(BuildWarning {
                code: "ANDROID_DEBUG_KEY_FALLBACK".to_string(),
                message: "No production signing key configured; signed APK with built-in CroRust debug identity.".to_string(),
                remediation: Some("Pass `--pem` / `--keystore` or set `CRORUST_PEM` for release distribution.".to_string()),
            });
        }
        let align_u16 = u16::try_from(alignment)
            .context("ZIP entry alignment exceeds u16::MAX (65535 bytes)")?;
        let parent_dir = apk_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let mut staging_guard = crorust_common::TempPathGuard::new(
            crorust_common::unique_temp_path(parent_dir, ".apk-repack"),
        );
        let staging_path = staging_guard.path().to_path_buf();
        let effective_opts: std::borrow::Cow<'_, ApkSigningOptions>;
        {
            let mut src_file = std::fs::File::open(apk_path)
                .with_context(|| format!("Failed to open existing APK `{}`", apk_path.display()))?;
            crate::package::jar_sign::reject_duplicate_zip_cd_entries(&mut src_file)?;
            let mut archive = zip::ZipArchive::new(src_file).with_context(|| {
                format!(
                    "Failed parsing existing APK `{}` as ZIP",
                    apk_path.display()
                )
            })?;
            effective_opts = if auto_detect_v1_min_sdk {
                let has_existing_v1 = archive
                    .file_names()
                    .any(|n| n.is_ok_and(|s| s.eq_ignore_ascii_case("META-INF/MANIFEST.MF")));
                let mut cloned = opts.clone();
                cloned.min_sdk = if has_existing_v1 { 21 } else { 24 };
                std::borrow::Cow::Owned(cloned)
            } else {
                std::borrow::Cow::Borrowed(opts)
            };
            let sign_v1 = effective_opts.should_sign_v1();
            let mut new_zip = BoundaryZipArchive::new(&staging_path).with_context(|| {
                format!("Failed creating staged APK `{}`", staging_path.display())
            })?;
            let mut entry_digests: BTreeMap<String, [u8; 32]> = BTreeMap::new();
            let mut tracker = crorust_common::ExtractionLimitTracker::new(
                crorust_common::ArchiveExtractionLimits::DEFAULT,
            );
            tracker
                .check_entry_count(archive.len(), "APK repackage")
                .map_err(|e| anyhow::anyhow!("{e}"))?;

            for i in 0..archive.len() {
                let (name, is_lib, is_stored, is_dir, declared_size, compressed_size) = {
                    let entry = archive.by_index_raw(i)?;
                    let name = entry.name()?.into_owned();
                    let is_lib = name.starts_with("lib/");
                    (
                        name,
                        is_lib,
                        entry.compression() == zip::CompressionMethod::Stored,
                        entry.is_dir(),
                        entry.size(),
                        entry.compressed_size(),
                    )
                };
                if is_dir || is_lib || is_jar_signature_file(&name) {
                    continue;
                }
                tracker
                    .record_entry(&name)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                let effective_cap = tracker
                    .remaining_entry_cap(&name)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                if is_stored {
                    let mut entry = archive.by_index(i)?;
                    let mut limited =
                        std::io::Read::take(&mut entry, effective_cap.saturating_add(1));
                    new_zip.start_file(Path::new(&name), ArchiveEntryOptions::Aligned(4))?;
                    let copied = if sign_v1 {
                        let (digest, n) = copy_and_hash_counted(&mut limited, &mut new_zip)?;
                        entry_digests.insert(name.clone(), digest);
                        n
                    } else {
                        std::io::copy(&mut limited, &mut new_zip).with_context(|| {
                            format!(
                                "Failed copying stored APK entry `{name}` into `{}`",
                                staging_path.display()
                            )
                        })?
                    };
                    anyhow::ensure!(
                        copied <= effective_cap,
                        "APK entry `{name}` exceeded repackage byte limit ({effective_cap} bytes)"
                    );
                    tracker
                        .record_bytes(copied, "APK repackage")
                        .map_err(|e| anyhow::anyhow!("{e}"))?;
                } else {
                    if sign_v1 {
                        let mut entry = archive.by_index(i)?;
                        let mut limited =
                            std::io::Read::take(&mut entry, effective_cap.saturating_add(1));
                        let mut hasher = Sha256::new();
                        let mut buf = [0u8; 64 * 1024];
                        let mut copied = 0u64;
                        loop {
                            let n = std::io::Read::read(&mut limited, &mut buf)?;
                            if n == 0 {
                                break;
                            }
                            copied = copied.saturating_add(n as u64);
                            anyhow::ensure!(
                                copied <= effective_cap,
                                "APK entry `{name}` exceeded repackage byte limit ({effective_cap} bytes)"
                            );
                            hasher.update(&buf[..n]);
                        }
                        tracker
                            .record_bytes(copied, "APK repackage")
                            .map_err(|e| anyhow::anyhow!("{e}"))?;
                        let mut out = [0u8; 32];
                        out.copy_from_slice(&hasher.finalize());
                        entry_digests.insert(name.clone(), out);
                    } else {
                        let charged_size = compressed_size.max(declared_size);
                        anyhow::ensure!(
                            charged_size <= effective_cap,
                            "APK entry `{name}` size ({charged_size} bytes) exceeded repackage byte limit ({effective_cap} bytes)"
                        );
                        tracker
                            .record_bytes(charged_size, "APK repackage")
                            .map_err(|e| anyhow::anyhow!("{e}"))?;
                    }
                    let entry = archive.by_index_raw(i)?;
                    new_zip.add_zip_file(entry).with_context(|| {
                        format!(
                            "Failed copying compressed APK entry `{name}` into `{}`",
                            staging_path.display()
                        )
                    })?;
                }
            }

            let mut emitted_libs: BTreeSet<String> = BTreeSet::new();
            for (target, lib_path) in libs {
                let name = lib_path
                    .file_name()
                    .context("invalid native library path")?
                    .to_str()
                    .context("Non-UTF8 native library filename")?;
                crate::package::container::validate_single_path_segment(
                    name,
                    "native library filename",
                )?;
                let dest = Path::new("lib").join(target.as_str()).join(name);
                let norm = normalize_zip_entry_path(&dest)?;
                anyhow::ensure!(
                    emitted_libs.insert(norm.clone()),
                    "Duplicate native library destination `{norm}` in repackage_libs"
                );
                if sign_v1 {
                    let digest = stream_file_into_zip_with_sha256(
                        &mut new_zip,
                        lib_path,
                        &dest,
                        ArchiveEntryOptions::Aligned(align_u16),
                    )?;
                    entry_digests.insert(norm, digest);
                } else {
                    new_zip.write_file_entry(
                        lib_path,
                        &dest,
                        ArchiveEntryOptions::Aligned(align_u16),
                    )?;
                }
            }

            if sign_v1 {
                let v1_signer = effective_opts.resolved_v1_signer();
                let jar_opts = effective_opts.v1_jar_options();
                let jar_entries = generate_jar_signature_from_digests(
                    &entry_digests,
                    Some(v1_signer),
                    &jar_opts,
                )?;
                for (name, data) in jar_entries {
                    new_zip.create_file(
                        Path::new(&name),
                        ArchiveEntryOptions::Compressed,
                        &data,
                    )?;
                }
            }

            new_zip.finalize_archive()?;
        }

        seal_apk_signing_block_with_options(&staging_path, &effective_opts)?;
        crorust_common::atomic_replace_file(&staging_path, apk_path)?;
        staging_guard.disarm();

        let (sha256, file_size_bytes) = hash_file_streaming(apk_path)?;
        Ok(PackageOutputDescriptor {
            path: apk_path.to_path_buf(),
            sha256,
            file_size_bytes,
            warnings,
        })
    }

    pub fn sign_apk_target(path: &Path, signer: Option<IdentityKeypair>) -> Result<()> {
        sign_apk_file(path, signer.as_ref())?;
        Ok(())
    }

    /// Verifies the APK signature blocks and returns DER-encoded X.509 certificates.
    pub fn verify_apk_target(path: &Path) -> Result<Vec<Vec<u8>>> {
        verify_apk_signature(path)
    }

    pub fn query_entry_point(path: &Path) -> Result<AppEntryPoint> {
        let manifest = crorust_common::unpack_single_entry_secure(path, "AndroidManifest.xml")?;
        let chunk = AndroidChunk::parse(&mut Cursor::new(manifest))?;
        let chunks = if let AndroidChunk::Xml(chunks) = chunk {
            chunks
        } else {
            bail!("invalid manifest: root chunk is not XML");
        };
        find_entry_point(&chunks)
    }
}

pub fn build_axml_tree<'a>(
    chunks: &[AndroidChunk],
    strings: &'a [String],
) -> Result<Vec<AxmlElement<'a>>> {
    let mut roots: Vec<AxmlElement<'a>> = Vec::new();
    let mut stack: Vec<AxmlElement<'a>> = Vec::new();

    for chunk in chunks {
        match chunk {
            AndroidChunk::XmlStartElement(_header, el, attrs) => {
                let name = resolve_string(el.element_name_index, strings).unwrap_or("");
                let mut parsed_attrs = Vec::with_capacity(attrs.len());
                for attr in attrs {
                    let attr_name =
                        resolve_string(attr.attribute_name_index, strings).unwrap_or("");
                    let attr_ns = resolve_string(attr.namespace_uri_index, strings);
                    let attr_val = if let Some(s) = resolve_string(attr.raw_string_index, strings) {
                        s
                    } else if attr.typed_value_entry.data_type_tag
                        == ResourceValueType::String as u8
                    {
                        resolve_string(attr.typed_value_entry.data_payload as i32, strings)
                            .unwrap_or("")
                    } else {
                        ""
                    };
                    parsed_attrs.push(AxmlAttribute {
                        name: attr_name,
                        namespace: attr_ns,
                        value: attr_val,
                    });
                }
                stack.push(AxmlElement {
                    name,
                    attributes: parsed_attrs,
                    children: Vec::new(),
                });
            }
            AndroidChunk::XmlEndElement(_header, _el) => {
                if let Some(closed_node) = stack.pop() {
                    if let Some(parent) = stack.last_mut() {
                        parent.children.push(closed_node);
                    } else {
                        roots.push(closed_node);
                    }
                }
            }
            _ => {}
        }
    }

    Ok(roots)
}

fn resolve_string(idx: i32, strings: &[String]) -> Option<&str> {
    if idx >= 0 && (idx as usize) < strings.len() {
        Some(strings[idx as usize].as_str())
    } else {
        None
    }
}

pub fn find_entry_point(chunks: &[AndroidChunk]) -> Result<AppEntryPoint> {
    let strings = if let Some(AndroidChunk::StringPool(strings, _)) = chunks.first() {
        strings
    } else {
        bail!("invalid manifest: missing string pool");
    };

    let roots = build_axml_tree(chunks, strings)?;
    let manifest_el = roots
        .iter()
        .find(|el| el.name == "manifest")
        .context("invalid manifest: missing <manifest> root element")?;

    let package = manifest_el
        .find_attribute("package")
        .context("invalid manifest: missing 'package' attribute")?
        .to_string();

    let app_el = manifest_el
        .children_by_tag("application")
        .next()
        .context("invalid manifest: missing <application> element")?;

    for act in app_el.children_by_tag("activity") {
        for filter in act.children_by_tag("intent-filter") {
            let has_main = filter
                .children_by_tag("action")
                .any(|a| a.find_attribute("name") == Some("android.intent.action.MAIN"));
            let has_launcher = filter
                .children_by_tag("category")
                .any(|c| c.find_attribute("name") == Some("android.intent.category.LAUNCHER"));

            if has_main && has_launcher {
                let act_name = act
                    .find_attribute("name")
                    .context("missing activity name")?;
                let full_act = if act_name.starts_with('.') {
                    format!("{package}{act_name}")
                } else if !act_name.contains('.') {
                    format!("{package}.{act_name}")
                } else {
                    act_name.to_string()
                };
                return Ok(AppEntryPoint {
                    package,
                    activity: full_act,
                });
            }
        }
    }

    bail!("No launchable activity found in manifest")
}

struct HashingWriter<'a, W: std::io::Write> {
    inner: &'a mut W,
    hasher: Sha256,
}

impl<W: std::io::Write> std::io::Write for HashingWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let written = self.inner.write(buf)?;
        self.hasher.update(&buf[..written]);
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

fn copy_and_hash_counted<R: std::io::Read, W: std::io::Write>(
    reader: &mut R,
    writer: &mut W,
) -> std::io::Result<([u8; 32], u64)> {
    let mut tee = HashingWriter {
        inner: writer,
        hasher: Sha256::new(),
    };
    let copied = std::io::copy(reader, &mut tee)?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&tee.hasher.finalize());
    Ok((out, copied))
}

fn copy_and_hash<R: std::io::Read, W: std::io::Write>(
    reader: &mut R,
    writer: &mut W,
) -> std::io::Result<[u8; 32]> {
    Ok(copy_and_hash_counted(reader, writer)?.0)
}

/// Streams `src` into `zip` at `dest` while computing its SHA-256 digest in a single read pass.
pub(crate) fn stream_file_into_zip_with_sha256(
    zip: &mut BoundaryZipArchive,
    src: &Path,
    dest: &Path,
    options: ArchiveEntryOptions,
) -> Result<[u8; 32]> {
    let mut file = std::fs::File::open(src)
        .with_context(|| format!("Failed opening `{}` for archive streaming", src.display()))?;
    zip.start_file(dest, options)?;
    let digest = copy_and_hash(&mut file, zip)?;
    Ok(digest)
}

fn add_directory_recursive(
    zip: &mut BoundaryZipArchive,
    entry_digests: &mut BTreeMap<String, [u8; 32]>,
    seen_entries: &mut BTreeSet<String>,
    root: &Path,
    target_base: &Path,
    options: ArchiveEntryOptions,
) -> Result<()> {
    for entry in crorust_common::walk_contained_files(root)? {
        let full_dest = target_base.join(&entry.relative_path);
        let norm = normalize_zip_entry_path(&full_dest)?;
        anyhow::ensure!(
            seen_entries.insert(norm.clone()),
            "Duplicate APK entry path `{norm}`"
        );
        if is_jar_signature_file(&norm) {
            zip.write_file_entry(&entry.canonical_source, &full_dest, options)?;
        } else {
            let digest = stream_file_into_zip_with_sha256(
                zip,
                &entry.canonical_source,
                &full_dest,
                options,
            )?;
            entry_digests.insert(norm, digest);
        }
    }
    Ok(())
}
