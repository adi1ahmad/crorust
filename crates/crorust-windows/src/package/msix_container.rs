use super::block_map::{
    deflate_blocks_full_flush_with_algorithm, MsixBlockMapBuilder, MsixDigestAlgorithm,
};
use super::manifest::{extract_appx_manifest_publisher, WindowsPackageManifestDocument};
use super::msix_zip::{MsixZipWriter, ZIP_METHOD_DEFLATED, ZIP_METHOD_STORED};
use super::opc::{OpcContentTypesBuilder, OpcContentTypesManifest};
use super::read_bounded_stream;
#[cfg(feature = "experimental-mrm")]
use crate::mrm::MrmPriPackageBuilder;
use crate::security::{compute_authenticode_envelope_with_tsa, AuthenticodeDigests};
use anyhow::{ensure, Context, Result};
use crorust_common::crypto::cms::TsaTransportCallback;
use crorust_common::crypto::identity_keypair::{
    extract_x509_name_rdns_from_cert_der, X509RdnSequence,
};
use crorust_common::identity_keypair::DEFAULT_DEBUG_PEM;
use crorust_common::{
    atomic_replace_file, normalize_zip_entry_path, rdns_match_windows_publisher,
    synthesize_transparent_png, unique_temp_path, walk_contained_files, ArchiveEntryOptions,
    ArchiveExtractionLimits, BuildWarning, ExtractionLimitTracker, IdentityKeypair,
    PackageOutputDescriptor, ResizeFilter, TempPathGuard,
};
use std::collections::{BTreeMap, HashSet};
use std::fs::File;
use std::path::{Path, PathBuf};
use zip::ZipArchive;

pub const EMBEDDED_DEBUG_CERTIFICATE_PEM: &str = DEFAULT_DEBUG_PEM;

const OPC_CONTENT_TYPES_PART: &str = "[Content_Types].xml";
const PACKAGE_MANIFEST_PART: &str = "AppxManifest.xml";
const PACKAGE_BLOCK_MAP_PART: &str = "AppxBlockMap.xml";
const PACKAGE_SIGNATURE_PART: &str = "AppxSignature.p7x";
const CODE_INTEGRITY_PART: &str = "AppxMetadata/CodeIntegrity.cat";
const MAX_CODE_INTEGRITY_BYTES: u64 = 64 * 1024 * 1024;

fn is_reserved_msix_part(name: &str) -> bool {
    name.eq_ignore_ascii_case(PACKAGE_MANIFEST_PART)
        || name.eq_ignore_ascii_case(PACKAGE_BLOCK_MAP_PART)
        || name.eq_ignore_ascii_case(OPC_CONTENT_TYPES_PART)
        || name.eq_ignore_ascii_case(PACKAGE_SIGNATURE_PART)
}

struct VisualAssetSpec {
    slot_name: &'static str,
    logical_width: u32,
    logical_height: u32,
    inset_padding: f32,
}

const WINDOWS_APP_ICONS: &[VisualAssetSpec] = &[
    VisualAssetSpec {
        slot_name: "SmallTile",
        logical_width: 71,
        logical_height: 71,
        inset_padding: 0.34,
    },
    VisualAssetSpec {
        slot_name: "Square150x150Logo",
        logical_width: 150,
        logical_height: 150,
        inset_padding: 0.34,
    },
    VisualAssetSpec {
        slot_name: "Wide310x150Logo",
        logical_width: 310,
        logical_height: 150,
        inset_padding: 0.34,
    },
    VisualAssetSpec {
        slot_name: "LargeTile",
        logical_width: 310,
        logical_height: 310,
        inset_padding: 0.0,
    },
    VisualAssetSpec {
        slot_name: "Square44x44Logo",
        logical_width: 44,
        logical_height: 44,
        inset_padding: 0.0,
    },
    VisualAssetSpec {
        slot_name: "SplashScreen",
        logical_width: 620,
        logical_height: 300,
        inset_padding: 0.34,
    },
    VisualAssetSpec {
        slot_name: "BadgeLogo",
        logical_width: 24,
        logical_height: 24,
        inset_padding: 0.0,
    },
    VisualAssetSpec {
        slot_name: "StoreLogo",
        logical_width: 50,
        logical_height: 50,
        inset_padding: 0.0,
    },
];

type ScaledIconEntry = (u32, String);
type IconVariantGroup = (String, String, Vec<ScaledIconEntry>);

pub struct WindowsPackageContainer {
    manifest: WindowsPackageManifestDocument,
    path: PathBuf,
    staging_path: PathBuf,
    // `zip` must be declared before `staging_guard` so the file handle is closed
    // before `TempPathGuard::drop` deletes the staging file (required on Windows).
    zip: Option<MsixZipWriter>,
    staging_guard: TempPathGuard,
    content_types: OpcContentTypesBuilder,
    block_map: MsixBlockMapBuilder,
    digest_algorithm: MsixDigestAlgorithm,
    axci_digest: Option<Vec<u8>>,
    icon_variants: Vec<IconVariantGroup>,
    has_pri: bool,
    #[cfg(feature = "experimental-mrm")]
    emit_experimental_pri: bool,
    compress: bool,
    icon_cache_dir: Option<PathBuf>,
}

impl WindowsPackageContainer {
    pub fn new(
        path: PathBuf,
        manifest: WindowsPackageManifestDocument,
        compress: bool,
    ) -> Result<Self> {
        Self::new_with_algorithm(path, manifest, compress, MsixDigestAlgorithm::Sha256)
    }

    pub fn new_with_algorithm(
        path: PathBuf,
        manifest: WindowsPackageManifestDocument,
        compress: bool,
        digest_algorithm: MsixDigestAlgorithm,
    ) -> Result<Self> {
        let parent_dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(parent_dir).with_context(|| {
            format!(
                "Failed to create MSIX output directory `{}`",
                parent_dir.display()
            )
        })?;
        let staging_path = unique_temp_path(parent_dir, ".msix-stage");
        let staging_guard = TempPathGuard::new(staging_path.clone());
        let zip = MsixZipWriter::create_with_algorithm(&staging_path, digest_algorithm)?;

        Ok(Self {
            manifest,
            staging_path,
            zip: Some(zip),
            staging_guard,
            content_types: OpcContentTypesBuilder::default(),
            block_map: MsixBlockMapBuilder::new_with_algorithm(digest_algorithm),
            digest_algorithm,
            axci_digest: None,
            icon_variants: Vec::new(),
            has_pri: false,
            #[cfg(feature = "experimental-mrm")]
            emit_experimental_pri: false,
            path,
            compress,
            icon_cache_dir: None,
        })
    }

    /// Opt-in flag to emit the experimental pure-Rust `resources.pri` container during
    /// finalization. Disabled by default so Windows `AppXDeployment-Server` resolves
    /// single-scale assets via relative paths in `AppxManifest.xml` instead of rejecting
    /// a non-MakePri PRI table.
    #[cfg(feature = "experimental-mrm")]
    pub fn set_emit_experimental_pri(&mut self, emit: bool) {
        self.emit_experimental_pri = emit;
    }

    pub fn set_icon_cache_dir(&mut self, dir: impl Into<PathBuf>) {
        self.icon_cache_dir = Some(dir.into());
    }

    pub fn package_path(&self) -> &Path {
        &self.path
    }

    pub fn embed_application_icon(&mut self, path: &Path) -> Result<()> {
        let mut scaler = crorust_common::RasterResizer::open(path)
            .with_context(|| format!("Failed to read icon file at `{}`", path.display()))?;

        if let Some(cache_dir) = &self.icon_cache_dir {
            scaler.set_cache_dir(Some(cache_dir.clone()));
        }

        let mut jobs = Vec::with_capacity(WINDOWS_APP_ICONS.len() * 5);
        let mut constraints = Vec::with_capacity(WINDOWS_APP_ICONS.len() * 5);

        for preset in WINDOWS_APP_ICONS {
            for scale in [1.0f32, 1.25, 1.5, 2.0, 4.0] {
                let scale_int = (scale * 100.0) as u32;
                let target_w = (preset.logical_width as f32 * scale).round() as u32;
                let target_h = (preset.logical_height as f32 * scale).round() as u32;
                let (scaled_w, scaled_h) = if preset.inset_padding > 0.0 {
                    (
                        ((target_w as f32) * (1.0 - preset.inset_padding)).round() as u32,
                        ((target_h as f32) * (1.0 - preset.inset_padding)).round() as u32,
                    )
                } else {
                    (target_w, target_h)
                };

                let file_name = format!("{}.scale-{scale_int}.png", preset.slot_name);
                let relative_dest = Path::new("Assets").join(&file_name);

                let constraint = crorust_common::TransformConstraint {
                    target_width: target_w,
                    target_height: target_h,
                    scaled_size: scaled_w.min(scaled_h),
                    filter: ResizeFilter::Lanczos3,
                };

                jobs.push((relative_dest, preset.slot_name, scale_int));
                constraints.push(constraint);
            }
        }

        let rendered = scaler.render_batch_parallel(&constraints)?;

        let mut groups: BTreeMap<&'static str, Vec<(u32, String)>> = BTreeMap::new();
        for ((relative_dest, group_name, scale_percent), (_, png_bytes)) in
            jobs.into_iter().zip(rendered)
        {
            let rel_str = relative_dest.to_string_lossy();
            if !self
                .zip
                .as_ref()
                .is_some_and(|z| z.contains_entry(&rel_str))
            {
                self.add_data(&relative_dest, &png_bytes, ArchiveEntryOptions::Compressed)?;
            }
            // Without `resources.pri`, Windows `AppXDeployment-Server` resolves logo paths
            // in `AppxManifest.xml` literally (e.g. `Assets\StoreLogo.png`), so also emit
            // the 100% scale bitmap at the unqualified filename.
            if scale_percent == 100 {
                let unqualified_dest = Path::new("Assets").join(format!("{group_name}.png"));
                let unqualified_str = unqualified_dest.to_string_lossy();
                if !self
                    .zip
                    .as_ref()
                    .is_some_and(|z| z.contains_entry(&unqualified_str))
                {
                    self.add_data(
                        &unqualified_dest,
                        &png_bytes,
                        ArchiveEntryOptions::Compressed,
                    )?;
                }
            }
            let win_rel_path = rel_str.replace('/', "\\");
            groups
                .entry(group_name)
                .or_default()
                .push((scale_percent, win_rel_path));
        }

        for (group_name, mut candidates) in groups {
            candidates.sort_by_key(|(s, _)| *s);
            let pri_slot = format!("{group_name}.png");
            self.icon_variants
                .push(("Assets".to_string(), pri_slot, candidates));
        }

        Ok(())
    }

    pub fn add_pri(&mut self, data: &[u8]) -> Result<()> {
        self.add_data(
            Path::new("resources.pri"),
            data,
            ArchiveEntryOptions::Compressed,
        )?;
        self.has_pri = true;
        Ok(())
    }

    #[cfg(feature = "experimental-mrm")]
    pub fn generate_pri(&mut self) -> Result<()> {
        let pkg_id = self
            .manifest
            .identity
            .name
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("App");
        let mut builder = MrmPriPackageBuilder::new(pkg_id);
        for (scope, file_name, candidates) in &self.icon_variants {
            builder.add_asset_scale_variants(scope, file_name, candidates);
        }
        let pri_file = builder.finish()?;
        let mut pri_bytes = Vec::new();
        pri_file.write(&mut pri_bytes)?;
        self.add_pri(&pri_bytes)
    }

    pub fn embed_file(
        &mut self,
        source: &Path,
        dest: &Path,
        opts: ArchiveEntryOptions,
    ) -> Result<()> {
        let zip_name = normalize_zip_entry_path(dest)?;
        ensure!(
            !is_reserved_msix_part(&zip_name),
            "Cannot overwrite synthesized MSIX metadata part `{zip_name}` via embed_file"
        );
        let is_code_integrity = zip_name.eq_ignore_ascii_case(CODE_INTEGRITY_PART);
        let zip_name = if is_code_integrity {
            CODE_INTEGRITY_PART.to_string()
        } else {
            zip_name
        };
        let norm_path = Path::new(&zip_name);
        if zip_name.eq_ignore_ascii_case("resources.pri") {
            self.has_pri = true;
        }
        self.content_types.register_path(norm_path);
        let mut src = File::open(source)
            .with_context(|| format!("Failed opening MSIX payload file `{}`", source.display()))?;
        let compress = self.compress && opts == ArchiveEntryOptions::Compressed;
        if is_code_integrity {
            ensure!(
                self.axci_digest.is_none(),
                "Duplicate MSIX CodeIntegrity.cat entry via embed_file"
            );
            let ci_bytes =
                read_bounded_stream(&mut src, CODE_INTEGRITY_PART, MAX_CODE_INTEGRITY_BYTES)?;
            self.axci_digest = Some(self.digest_algorithm.hash_bytes(&ci_bytes));
            let zip = self.zip.as_mut().context("MSIX archive sink is closed")?;
            return write_msix_entry(
                zip,
                CODE_INTEGRITY_PART,
                &ci_bytes,
                compress,
                self.digest_algorithm,
                None,
            );
        }
        let known_len = src
            .metadata()
            .with_context(|| format!("Failed reading metadata for `{}`", source.display()))?
            .len();
        let zip = self.zip.as_mut().context("MSIX archive sink is closed")?;
        let (uncompressed_size, lfh_size, blocks) = zip.write_streamed_entry_with_len(
            &zip_name,
            &mut src,
            Some(known_len),
            compress,
            self.digest_algorithm,
            true,
        )?;
        if compress && uncompressed_size > 0 {
            self.block_map
                .add_compressed_entry(norm_path, uncompressed_size, lfh_size, blocks);
        } else {
            self.block_map
                .add_stored_entry_blocks(norm_path, uncompressed_size, lfh_size, blocks);
        }
        Ok(())
    }

    pub fn add_data(&mut self, dest: &Path, data: &[u8], opts: ArchiveEntryOptions) -> Result<()> {
        let zip_name = normalize_zip_entry_path(dest)?;
        ensure!(
            !is_reserved_msix_part(&zip_name),
            "Cannot overwrite synthesized MSIX metadata part `{zip_name}` via add_data"
        );
        let is_code_integrity = zip_name.eq_ignore_ascii_case(CODE_INTEGRITY_PART);
        let zip_name = if is_code_integrity {
            CODE_INTEGRITY_PART.to_string()
        } else {
            zip_name
        };
        let norm_path = Path::new(&zip_name);
        if zip_name.eq_ignore_ascii_case("resources.pri") {
            self.has_pri = true;
        }
        self.content_types.register_path(norm_path);
        let compress = self.compress && opts == ArchiveEntryOptions::Compressed;
        if is_code_integrity {
            ensure!(
                self.axci_digest.is_none(),
                "Duplicate MSIX CodeIntegrity.cat entry via add_data"
            );
            ensure!(
                data.len() as u64 <= MAX_CODE_INTEGRITY_BYTES,
                "{CODE_INTEGRITY_PART} exceeds maximum allowed size ({MAX_CODE_INTEGRITY_BYTES} bytes)"
            );
            self.axci_digest = Some(self.digest_algorithm.hash_bytes(data));
            let zip = self.zip.as_mut().context("MSIX archive sink is closed")?;
            return write_msix_entry(
                zip,
                CODE_INTEGRITY_PART,
                data,
                compress,
                self.digest_algorithm,
                None,
            );
        }
        let zip = self.zip.as_mut().context("MSIX archive sink is closed")?;
        write_msix_entry(
            zip,
            &zip_name,
            data,
            compress,
            self.digest_algorithm,
            Some((&mut self.block_map, norm_path)),
        )
    }

    pub fn embed_directory(
        &mut self,
        source: &Path,
        dest: &Path,
        opts: ArchiveEntryOptions,
    ) -> Result<()> {
        for entry in walk_contained_files(source)? {
            let dest_child = dest.join(&entry.relative_path);
            self.embed_file(&entry.canonical_source, &dest_child, opts)?;
        }
        Ok(())
    }

    pub fn add_assets_dir(&mut self, source_dir: &Path, dest_prefix: &Path) -> Result<()> {
        if !source_dir.is_dir() {
            return Ok(());
        }
        for entry in walk_contained_files(source_dir)? {
            self.embed_asset_file(&entry.canonical_source, &entry.relative_path, dest_prefix)?;
        }
        Ok(())
    }

    fn embed_asset_file(
        &mut self,
        source_file: &Path,
        relative: &Path,
        dest_prefix: &Path,
    ) -> Result<()> {
        let dest_target = dest_prefix.join(relative);
        self.embed_file(source_file, &dest_target, ArchiveEntryOptions::Compressed)?;

        let scope_name = dest_target
            .parent()
            .unwrap_or(Path::new(""))
            .to_string_lossy()
            .to_string();
        let file_label = dest_target
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();
        let win_path_str = dest_target.to_string_lossy().replace('/', "\\");

        self.icon_variants
            .push((scope_name, file_label, vec![(100, win_path_str)]));
        Ok(())
    }

    pub fn finalize_package(self, signer: Option<IdentityKeypair>) -> Result<()> {
        self.finalize_package_with_tsa(signer, None)
    }

    pub fn finalize_package_with_tsa(
        self,
        signer: Option<IdentityKeypair>,
        tsa_client: Option<TsaTransportCallback<'_>>,
    ) -> Result<()> {
        let _ = self.finalize_package_with_digest(signer, tsa_client)?;
        Ok(())
    }

    pub fn finalize_package_with_digest(
        mut self,
        signer: Option<IdentityKeypair>,
        tsa_client: Option<TsaTransportCallback<'_>>,
    ) -> Result<(String, u64)> {
        #[cfg(feature = "experimental-mrm")]
        if self.emit_experimental_pri && !self.has_pri && !self.icon_variants.is_empty() {
            self.generate_pri()?;
        }

        // Synthesize minimal valid transparent PNGs for any default Assets\*.png logo slots
        // referenced by AppxManifest.xml that are not already present in the archive, so
        // MakeAppx / AppXDeployment-Server never fail on missing referenced visual assets.
        let mut needed_logos: Vec<(&str, u32, u32)> = Vec::new();
        if self.manifest.properties.logo.as_deref().is_some_and(|p| {
            p.replace('/', "\\")
                .eq_ignore_ascii_case("Assets\\StoreLogo.png")
        }) {
            needed_logos.push(("Assets/StoreLogo.png", 50, 50));
        }
        for app in &self.manifest.applications.application {
            if let Some(ve) = &app.visual_elements {
                if ve.square_150x150_logo.as_deref().is_some_and(|p| {
                    p.replace('/', "\\")
                        .eq_ignore_ascii_case("Assets\\Square150x150Logo.png")
                }) {
                    needed_logos.push(("Assets/Square150x150Logo.png", 150, 150));
                }
                if ve.square_44x44_logo.as_deref().is_some_and(|p| {
                    p.replace('/', "\\")
                        .eq_ignore_ascii_case("Assets\\Square44x44Logo.png")
                }) {
                    needed_logos.push(("Assets/Square44x44Logo.png", 44, 44));
                }
            }
        }
        for (rel_path, w, h) in needed_logos {
            if !self
                .zip
                .as_ref()
                .is_some_and(|z| z.contains_entry(rel_path))
            {
                let png = synthesize_transparent_png(w, h)?;
                self.add_data(Path::new(rel_path), &png, ArchiveEntryOptions::Compressed)?;
            }
        }

        let signing_key = match signer {
            Some(s) => s,
            None => {
                tracing::warn!(
                    "No Windows signing identity configured; falling back to built-in debug certificate"
                );
                IdentityKeypair::debug_identity().clone()
            }
        };

        // Fail fast if the signer's required HashMethod disagrees with how the block map was built.
        let _ = self.digest_algorithm.cms_signing_algorithm(&signing_key)?;

        let cert_rdns = extract_x509_name_rdns_from_cert_der(signing_key.leaf_certificate_der())?;
        let cert_dn = format_windows_x500_dn_from_rdns(&cert_rdns);
        match self.manifest.identity.publisher {
            Some(ref declared_publisher) => {
                let matched = rdns_match_windows_publisher(&cert_rdns, declared_publisher)
                    .with_context(|| {
                        format!(
                            "Invalid MSIX manifest Identity/@Publisher DN `{declared_publisher}`"
                        )
                    })?;
                ensure!(
                    matched,
                    "MSIX Publisher mismatch (would fail Windows install with 0x80073CF0): \
                     manifest Identity Publisher is `{declared_publisher}`, \
                     but signing certificate Subject DN is `{cert_dn}`"
                );
            }
            None => {
                self.manifest.identity.publisher = Some(cert_dn);
            }
        }

        let mut archive = self.zip.take().context("MSIX archive sink is closed")?;
        let alg = self.digest_algorithm;

        let manifest_xml = self.manifest.to_xml_string()?;
        let manifest_path = Path::new(PACKAGE_MANIFEST_PART);
        self.content_types.register_path(manifest_path);
        write_msix_entry(
            &mut archive,
            PACKAGE_MANIFEST_PART,
            manifest_xml.as_bytes(),
            self.compress,
            alg,
            Some((&mut self.block_map, manifest_path)),
        )?;

        // Per Microsoft's APPX/MSIX spec, [Content_Types].xml is authenticated via AXCT
        // and MUST NOT be listed in AppxBlockMap.xml.
        let bm_bytes = self.block_map.finish().to_xml_string()?;
        let bm_digest = alg.hash_bytes(bm_bytes.as_bytes());
        write_msix_entry(
            &mut archive,
            PACKAGE_BLOCK_MAP_PART,
            bm_bytes.as_bytes(),
            self.compress,
            alg,
            None,
        )?;

        let ct_bytes = self.content_types.finish().to_xml_string()?;
        let ct_digest = alg.hash_bytes(ct_bytes.as_bytes());
        write_msix_entry(
            &mut archive,
            OPC_CONTENT_TYPES_PART,
            ct_bytes.as_bytes(),
            self.compress,
            alg,
            None,
        )?;

        let (sha256_hex, file_size_bytes) = sign_and_finish_writer(
            archive,
            &signing_key,
            alg,
            bm_digest,
            ct_digest,
            self.axci_digest,
            tsa_client,
        )?;
        atomic_replace_file(&self.staging_path, &self.path)?;
        self.staging_guard.disarm();
        Ok((sha256_hex, file_size_bytes))
    }

    pub fn repackage_binaries(
        msix_path: &Path,
        updated_binaries: &[(&Path, String)],
        signer: Option<IdentityKeypair>,
        compress: bool,
    ) -> Result<PackageOutputDescriptor> {
        Self::repackage_binaries_with_tsa(msix_path, updated_binaries, signer, compress, None)
    }

    /// Single-pass streaming binary update: streams unchanged entries directly from `msix_path`
    /// and replacement files from disk into `MsixZipWriter`, recomputing `AppxBlockMap.xml`,
    /// `[Content_Types].xml`, and `AppxSignature.p7x` without an intermediate ZIP or full-file RAM buffering.
    pub fn repackage_binaries_with_tsa(
        msix_path: &Path,
        updated_binaries: &[(&Path, String)],
        signer: Option<IdentityKeypair>,
        compress: bool,
        tsa_client: Option<TsaTransportCallback<'_>>,
    ) -> Result<PackageOutputDescriptor> {
        let mut warnings = Vec::new();
        let signing_key = match signer {
            Some(s) => s,
            None => {
                let msg = "No Windows signing identity configured; falling back to built-in debug certificate";
                tracing::warn!("{msg}");
                warnings.push(BuildWarning {
                    code: "WINDOWS_DEBUG_KEY_FALLBACK".to_string(),
                    message: msg.to_string(),
                    remediation: Some(
                        "Configure a production code-signing certificate for release builds"
                            .to_string(),
                    ),
                });
                IdentityKeypair::debug_identity().clone()
            }
        };
        let alg = MsixDigestAlgorithm::from_signer(&signing_key);
        let cert_rdns = extract_x509_name_rdns_from_cert_der(signing_key.leaf_certificate_der())?;
        let cert_dn = format_windows_x500_dn_from_rdns(&cert_rdns);

        let parent_dir = msix_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let staging_path = unique_temp_path(parent_dir, ".msix-repack");
        let mut staging_guard = TempPathGuard::new(staging_path.clone());
        let (sha256_hex, file_size_bytes) = {
            let src_file = File::open(msix_path).with_context(|| {
                format!("Failed to open existing MSIX `{}`", msix_path.display())
            })?;
            let mut archive = ZipArchive::new(src_file).with_context(|| {
                format!(
                    "Failed to open existing MSIX `{}` as ZIP archive",
                    msix_path.display()
                )
            })?;
            let mut tracker = ExtractionLimitTracker::new(ArchiveExtractionLimits::DEFAULT);
            tracker.check_entry_count(archive.len(), "MSIX repackage")?;
            let mut new_zip = MsixZipWriter::create_with_algorithm(&staging_path, alg)?;
            let mut content_types = OpcContentTypesBuilder::default();
            let mut block_map = MsixBlockMapBuilder::new_with_algorithm(alg);
            let mut saw_appx_manifest = false;
            let mut axci_digest: Option<Vec<u8>> = None;

            let mut updated_names_lower = HashSet::with_capacity(updated_binaries.len());
            let mut normalized_updates = Vec::with_capacity(updated_binaries.len());
            for (src_path, name) in updated_binaries {
                let slash_name = name.replace('\\', "/");
                let norm = normalize_zip_entry_path(Path::new(&slash_name))?;
                ensure!(
                    !norm.eq_ignore_ascii_case(PACKAGE_BLOCK_MAP_PART)
                        && !norm.eq_ignore_ascii_case(OPC_CONTENT_TYPES_PART)
                        && !norm.eq_ignore_ascii_case(PACKAGE_SIGNATURE_PART),
                    "Cannot replace synthesized MSIX metadata part `{norm}` via repackage_binaries"
                );
                let norm_lower = norm.to_ascii_lowercase();
                ensure!(
                    updated_names_lower.insert(norm_lower),
                    "Duplicate replacement target path in MSIX repackage: `{norm}`"
                );
                normalized_updates.push((*src_path, norm));
            }

            let mut written_names_lower = HashSet::new();
            for i in 0..archive.len() {
                let (raw_name, is_file) = {
                    let entry = archive.by_index_raw(i)?;
                    (entry.name()?.into_owned(), entry.is_file())
                };
                if !is_file {
                    continue;
                }

                let src_slash = raw_name.replace('\\', "/");
                let name = normalize_zip_entry_path(Path::new(&src_slash))?;
                let name_lower = name.to_ascii_lowercase();

                if name.eq_ignore_ascii_case(OPC_CONTENT_TYPES_PART) {
                    tracker.record_entry("MSIX repackage [Content_Types].xml")?;
                    let mut entry = archive.by_index(i)?;
                    let ct_bytes = read_bounded_stream(
                        &mut entry,
                        OPC_CONTENT_TYPES_PART,
                        MAX_APPX_MANIFEST_BYTES,
                    )?;
                    tracker.record_bytes(
                        ct_bytes.len() as u64,
                        "MSIX repackage [Content_Types].xml",
                    )?;
                    let existing_ct = OpcContentTypesManifest::from_xml(&ct_bytes)?;
                    content_types.seed_from_manifest(&existing_ct);
                    continue;
                }

                if updated_names_lower.contains(&name_lower)
                    || name.eq_ignore_ascii_case(PACKAGE_BLOCK_MAP_PART)
                    || name.eq_ignore_ascii_case(PACKAGE_SIGNATURE_PART)
                {
                    continue;
                }
                ensure!(
                    written_names_lower.insert(name_lower),
                    "Duplicate normalized entry `{name}` in input MSIX archive"
                );
                tracker.record_entry(&name)?;

                let is_manifest = name.eq_ignore_ascii_case(PACKAGE_MANIFEST_PART);
                let is_code_integrity = name.eq_ignore_ascii_case(CODE_INTEGRITY_PART);
                let written_name = if is_manifest {
                    PACKAGE_MANIFEST_PART
                } else if is_code_integrity {
                    CODE_INTEGRITY_PART
                } else {
                    name.as_str()
                };
                let mut entry = archive.by_index(i)?;
                let entry_path = Path::new(written_name);
                content_types.register_path(entry_path);
                let (uncompressed_size, lfh_size, blocks) = if is_manifest {
                    let manifest_bytes = read_bounded_stream(
                        &mut entry,
                        PACKAGE_MANIFEST_PART,
                        MAX_APPX_MANIFEST_BYTES,
                    )?;
                    validate_appx_manifest_publisher(&manifest_bytes, &cert_rdns, &cert_dn)?;
                    saw_appx_manifest = true;
                    let mut cursor = std::io::Cursor::new(&manifest_bytes);
                    new_zip.write_streamed_entry(written_name, &mut cursor, compress, alg, true)?
                } else if is_code_integrity {
                    let ci_bytes = read_bounded_stream(
                        &mut entry,
                        CODE_INTEGRITY_PART,
                        MAX_CODE_INTEGRITY_BYTES,
                    )?;
                    axci_digest = Some(alg.hash_bytes(&ci_bytes));
                    let mut cursor = std::io::Cursor::new(&ci_bytes);
                    new_zip.write_streamed_entry(written_name, &mut cursor, compress, alg, false)?
                } else {
                    new_zip.write_streamed_entry(written_name, &mut entry, compress, alg, true)?
                };
                tracker.record_bytes(uncompressed_size, written_name)?;
                if is_code_integrity {
                    continue;
                }
                if compress && uncompressed_size > 0 {
                    block_map.add_compressed_entry(entry_path, uncompressed_size, lfh_size, blocks);
                } else {
                    block_map.add_stored_entry_blocks(
                        entry_path,
                        uncompressed_size,
                        lfh_size,
                        blocks,
                    );
                }
            }

            for (src_path, norm) in normalized_updates {
                let is_manifest = norm.eq_ignore_ascii_case(PACKAGE_MANIFEST_PART);
                let is_code_integrity = norm.eq_ignore_ascii_case(CODE_INTEGRITY_PART);
                let written_name = if is_manifest {
                    PACKAGE_MANIFEST_PART
                } else if is_code_integrity {
                    CODE_INTEGRITY_PART
                } else {
                    norm.as_str()
                };
                let entry_path = Path::new(written_name);
                content_types.register_path(entry_path);
                let mut src = File::open(src_path).with_context(|| {
                    format!("Failed opening replacement binary `{}`", src_path.display())
                })?;
                let (uncompressed_size, lfh_size, blocks) = if is_manifest {
                    let manifest_bytes = read_bounded_stream(
                        &mut src,
                        PACKAGE_MANIFEST_PART,
                        MAX_APPX_MANIFEST_BYTES,
                    )?;
                    validate_appx_manifest_publisher(&manifest_bytes, &cert_rdns, &cert_dn)?;
                    saw_appx_manifest = true;
                    let mut cursor = std::io::Cursor::new(&manifest_bytes);
                    new_zip.write_streamed_entry(written_name, &mut cursor, compress, alg, true)?
                } else if is_code_integrity {
                    let ci_bytes = read_bounded_stream(
                        &mut src,
                        CODE_INTEGRITY_PART,
                        MAX_CODE_INTEGRITY_BYTES,
                    )?;
                    axci_digest = Some(alg.hash_bytes(&ci_bytes));
                    let mut cursor = std::io::Cursor::new(&ci_bytes);
                    new_zip.write_streamed_entry(written_name, &mut cursor, compress, alg, false)?
                } else {
                    let known_len = src
                        .metadata()
                        .with_context(|| {
                            format!("Failed reading metadata for `{}`", src_path.display())
                        })?
                        .len();
                    new_zip.write_streamed_entry_with_len(
                        written_name,
                        &mut src,
                        Some(known_len),
                        compress,
                        alg,
                        true,
                    )?
                };
                if is_code_integrity {
                    continue;
                }
                if compress && uncompressed_size > 0 {
                    block_map.add_compressed_entry(entry_path, uncompressed_size, lfh_size, blocks);
                } else {
                    block_map.add_stored_entry_blocks(
                        entry_path,
                        uncompressed_size,
                        lfh_size,
                        blocks,
                    );
                }
            }

            ensure!(saw_appx_manifest, "Input MSIX is missing AppxManifest.xml");

            let bm_xml = block_map.finish().to_xml_string()?;
            let bm_digest = alg.hash_bytes(bm_xml.as_bytes());
            write_msix_entry(
                &mut new_zip,
                PACKAGE_BLOCK_MAP_PART,
                bm_xml.as_bytes(),
                compress,
                alg,
                None,
            )?;

            let ct_xml = content_types.finish().to_xml_string()?;
            let ct_digest = alg.hash_bytes(ct_xml.as_bytes());
            write_msix_entry(
                &mut new_zip,
                OPC_CONTENT_TYPES_PART,
                ct_xml.as_bytes(),
                compress,
                alg,
                None,
            )?;

            sign_and_finish_writer(
                new_zip,
                &signing_key,
                alg,
                bm_digest,
                ct_digest,
                axci_digest,
                tsa_client,
            )?
        };

        atomic_replace_file(&staging_path, msix_path)?;
        staging_guard.disarm();
        Ok(PackageOutputDescriptor {
            path: msix_path.to_path_buf(),
            sha256: sha256_hex,
            file_size_bytes,
            warnings,
        })
    }

    pub fn sign_package_file(
        path: &Path,
        signer: Option<IdentityKeypair>,
        compress: bool,
    ) -> Result<PackageOutputDescriptor> {
        Self::sign_package_file_with_tsa(path, signer, compress, None)
    }

    pub fn sign_package_file_with_tsa(
        path: &Path,
        signer: Option<IdentityKeypair>,
        compress: bool,
        tsa_client: Option<TsaTransportCallback<'_>>,
    ) -> Result<PackageOutputDescriptor> {
        Self::repackage_binaries_with_tsa(path, &[], signer, compress, tsa_client)
    }
}

const MAX_APPX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;

fn validate_appx_manifest_publisher(
    manifest_bytes: &[u8],
    cert_rdns: &X509RdnSequence,
    expected_publisher: &str,
) -> Result<()> {
    let declared_publisher = extract_appx_manifest_publisher(manifest_bytes)?;
    let matched =
        rdns_match_windows_publisher(cert_rdns, &declared_publisher).with_context(|| {
            format!("Invalid MSIX manifest Identity/@Publisher DN `{declared_publisher}`")
        })?;
    ensure!(
        matched,
        "MSIX Publisher mismatch (would fail Windows install with 0x80073CF0): \
         manifest Identity Publisher is `{declared_publisher}`, \
         but signing certificate Subject DN is `{expected_publisher}`"
    );
    Ok(())
}

/// Formats an X.509 RDN value using Windows `CertNameToStrW(CERT_X500_NAME_STR)` rules:
/// quotes values containing `,`, `;`, `"`, `=`, `<`, `>`, `+`, `\r`, `\n`, leading `#`,
/// or leading/trailing whitespace, doubling internal `"` characters.
pub fn format_windows_x500_rdn_value(raw: &str) -> String {
    let needs_quotes = raw.starts_with('#')
        || raw.starts_with(char::is_whitespace)
        || raw.ends_with(char::is_whitespace)
        || raw.contains([',', ';', '"', '=', '<', '>', '+', '\r', '\n']);
    if needs_quotes {
        format!("\"{}\"", raw.replace('"', "\"\""))
    } else {
        raw.to_string()
    }
}

/// Formats an X.509 certificate Subject `Name` (parsed from raw DER certificate bytes) into
/// the canonical Windows `CertNameToStrW(CERT_X500_NAME_STR)` string expected by
/// `AppxManifest.xml`'s `Identity/@Publisher` attribute.
pub fn format_windows_x500_dn_from_cert_der(cert_der: &[u8]) -> Result<String> {
    let rdns = extract_x509_name_rdns_from_cert_der(cert_der)?;
    Ok(format_windows_x500_dn_from_rdns(&rdns))
}

fn format_windows_x500_dn_from_rdns(rdns: &[Vec<(Vec<u32>, String)>]) -> String {
    let mut parts = Vec::new();
    for rdn in rdns {
        let mut rdn_attrs = Vec::new();
        for (oid_arcs, raw_val) in rdn {
            let attr_key = match oid_arcs.as_slice() {
                [2, 5, 4, 3] => "CN".to_string(),
                [2, 5, 4, 5] => "SERIALNUMBER".to_string(),
                [2, 5, 4, 10] => "O".to_string(),
                [2, 5, 4, 11] => "OU".to_string(),
                [2, 5, 4, 7] => "L".to_string(),
                [2, 5, 4, 8] => "S".to_string(),
                [2, 5, 4, 6] => "C".to_string(),
                [2, 5, 4, 9] => "STREET".to_string(),
                [1, 2, 840, 113549, 1, 9, 1] => "E".to_string(),
                [0, 9, 2342, 19200300, 100, 1, 25] => "DC".to_string(),
                other => format!(
                    "OID.{}",
                    other
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(".")
                ),
            };
            let quoted = format_windows_x500_rdn_value(raw_val);
            rdn_attrs.push(format!("{attr_key}={quoted}"));
        }
        if !rdn_attrs.is_empty() {
            parts.push(rdn_attrs.join("+"));
        }
    }
    parts.join(", ")
}

fn write_msix_entry(
    archive: &mut MsixZipWriter,
    zip_name: &str,
    data: &[u8],
    compress: bool,
    algorithm: MsixDigestAlgorithm,
    block_map: Option<(&mut MsixBlockMapBuilder, &Path)>,
) -> Result<()> {
    let uncompressed_len = u32::try_from(data.len()).context("MSIX entry exceeds ZIP32 limits")?;
    // Per Microsoft MakeAppx/MSIX rules, 0-byte files have zero <Block> entries in
    // AppxBlockMap.xml and must be stored uncompressed (comp=0) rather than deflated (comp=2).
    if compress && !data.is_empty() {
        let (deflated, crc32, blocks) = deflate_blocks_full_flush_with_algorithm(data, algorithm)?;
        let lfh_size = archive.write_raw_entry(
            zip_name,
            ZIP_METHOD_DEFLATED,
            crc32,
            uncompressed_len,
            &deflated,
        )?;
        if let Some((bm, dest)) = block_map {
            bm.add_compressed_entry(dest, data.len() as u64, lfh_size, blocks);
        }
    } else {
        let mut crc_hasher = flate2::Crc::new();
        crc_hasher.update(data);
        let crc32 = crc_hasher.sum();
        let lfh_size =
            archive.write_raw_entry(zip_name, ZIP_METHOD_STORED, crc32, uncompressed_len, data)?;
        if let Some((bm, dest)) = block_map {
            bm.add_stored_entry(dest, data, lfh_size);
        }
    }
    Ok(())
}

fn sign_and_finish_writer(
    mut writer: MsixZipWriter,
    signer: &IdentityKeypair,
    algorithm: MsixDigestAlgorithm,
    block_map_hash: Vec<u8>,
    content_types_hash: Vec<u8>,
    axci: Option<Vec<u8>>,
    tsa_client: Option<TsaTransportCallback<'_>>,
) -> Result<(String, u64)> {
    let (axpc, axcd) = writer.compute_axpc_axcd_with_algorithm(algorithm)?;

    let digest_spec = AuthenticodeDigests {
        algorithm,
        axpc,
        axcd,
        axct: content_types_hash,
        axbm: block_map_hash,
        axci,
    };

    let p7x_envelope = compute_authenticode_envelope_with_tsa(signer, &digest_spec, tsa_client)
        .context("failed to generate MSIX AppxSignature.p7x block")?;

    // Store AppxSignature.p7x uncompressed (matching jsign) to avoid Z_FULL_FLUSH deflate
    // artifacts in AppxSip.dll's signature reader.
    write_msix_entry(
        &mut writer,
        PACKAGE_SIGNATURE_PART,
        &p7x_envelope,
        false,
        algorithm,
        None,
    )?;
    let (_file, sha256_hex, file_size_bytes) = writer.finish_into_file_with_digest()?;
    Ok((sha256_hex, file_size_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read as _, Write as _};

    #[test]
    fn test_repackage_binaries_preserves_custom_content_types() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let msix_path = dir.path().join("custom_ct.msix");

        let manifest_xml = r#"<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10">
  <Identity Name="Test.CustomCt" Publisher="CN=CroRust Debug Certificate, O=CroRust Development, C=US" Version="1.0.0.0" />
  <Properties>
    <DisplayName>Test</DisplayName>
    <PublisherDisplayName>Test</PublisherDisplayName>
    <Logo>Assets\StoreLogo.png</Logo>
  </Properties>
  <Dependencies>
    <TargetDeviceFamily Name="Windows.Desktop" MinVersion="10.0.17763.0" MaxVersionTested="10.0.19041.0" />
  </Dependencies>
</Package>"#;

        let ct_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="webp" ContentType="image/webp" />
  <Default Extension="exe" ContentType="application/x-msdownload" />
  <Override PartName="/custom.xml" ContentType="application/vnd.custom+xml" />
  <Override PartName="/AppxManifest.xml" ContentType="application/vnd.ms-appx.manifest+xml" />
</Types>"#;

        {
            let file = File::create(&msix_path)?;
            let mut zip = zip::ZipWriter::new(file);
            let opts = zip::write::SimpleFileOptions::default();
            zip.start_file("AppxManifest.xml", opts)?;
            zip.write_all(manifest_xml.as_bytes())?;
            zip.start_file("[Content_Types].xml", opts)?;
            zip.write_all(ct_xml.as_bytes())?;
            zip.start_file("custom.xml", opts)?;
            zip.write_all(b"<custom/>")?;
            zip.start_file("app.exe", opts)?;
            zip.write_all(b"old-exe")?;
            zip.finish()?;
        }

        let new_exe = dir.path().join("new_app.exe");
        std::fs::write(&new_exe, b"new-exe-payload")?;

        WindowsPackageContainer::repackage_binaries(
            &msix_path,
            &[(&new_exe, "app.exe".to_string())],
            None,
            true,
        )?;

        let mut zip = ZipArchive::new(File::open(&msix_path)?)?;
        let mut out_ct = String::new();
        zip.by_name(OPC_CONTENT_TYPES_PART)?
            .read_to_string(&mut out_ct)?;
        let parsed: OpcContentTypesManifest = quick_xml::de::from_str(&out_ct)?;

        assert!(
            parsed
                .defaults
                .iter()
                .any(|d| d.extension == "webp" && d.content_type == "image/webp"),
            "custom <Default Extension=\"webp\"/> must survive repackaging: {out_ct}"
        );
        assert!(
            parsed
                .overrides
                .iter()
                .any(|o| o.part_name == "/custom.xml"
                    && o.content_type == "application/vnd.custom+xml"),
            "custom <Override PartName=\"/custom.xml\"/> must survive repackaging: {out_ct}"
        );

        Ok(())
    }

    #[test]
    fn test_mixed_case_resources_pri_sets_has_pri_without_collision() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let pri_bytes = b"MRM_PRI_MIXED_CASE_PAYLOAD";

        // 1. Via add_data
        let msix_add = dir.path().join("mixed_pri_add.msix");
        let manifest_add = WindowsPackageManifestDocument::default();
        let mut c_add = WindowsPackageContainer::new(msix_add.clone(), manifest_add, true)?;
        assert!(!c_add.has_pri);
        c_add.add_data(
            Path::new("Resources.pri"),
            pri_bytes,
            ArchiveEntryOptions::Compressed,
        )?;
        assert!(
            c_add.has_pri,
            "add_data(\"Resources.pri\") must set has_pri"
        );
        c_add.icon_variants.push((
            "Assets".to_string(),
            "StoreLogo.png".to_string(),
            vec![(100, "Assets\\StoreLogo.png".to_string())],
        ));
        #[cfg(feature = "experimental-mrm")]
        c_add.set_emit_experimental_pri(true);
        c_add.finalize_package(None)?;

        let mut zip_add = ZipArchive::new(File::open(&msix_add)?)?;
        let mut pri_entries = Vec::new();
        for i in 0..zip_add.len() {
            let name = zip_add.by_index_raw(i)?.name()?.into_owned();
            if name.eq_ignore_ascii_case("resources.pri") {
                pri_entries.push(name);
            }
        }
        assert_eq!(pri_entries, vec!["Resources.pri"]);
        let mut read_back = Vec::new();
        zip_add
            .by_name("Resources.pri")?
            .read_to_end(&mut read_back)?;
        assert_eq!(read_back, pri_bytes);

        // 2. Via embed_file
        let pri_src = dir.path().join("Resources.pri");
        std::fs::write(&pri_src, pri_bytes)?;
        let msix_embed = dir.path().join("mixed_pri_embed.msix");
        let manifest_embed = WindowsPackageManifestDocument::default();
        let mut c_embed = WindowsPackageContainer::new(msix_embed.clone(), manifest_embed, true)?;
        assert!(!c_embed.has_pri);
        c_embed.embed_file(
            &pri_src,
            Path::new("Resources.PRI"),
            ArchiveEntryOptions::Compressed,
        )?;
        assert!(
            c_embed.has_pri,
            "embed_file(\"Resources.PRI\") must set has_pri"
        );
        #[cfg(feature = "experimental-mrm")]
        c_embed.set_emit_experimental_pri(true);
        c_embed.finalize_package(None)?;

        let mut zip_embed = ZipArchive::new(File::open(&msix_embed)?)?;
        let mut embed_pri_entries = Vec::new();
        for i in 0..zip_embed.len() {
            let name = zip_embed.by_index_raw(i)?.name()?.into_owned();
            if name.eq_ignore_ascii_case("resources.pri") {
                embed_pri_entries.push(name);
            }
        }
        assert_eq!(embed_pri_entries, vec!["Resources.PRI"]);

        Ok(())
    }
}
