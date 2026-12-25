use super::block_map::{
    deflate_blocks_sync_flush_with_algorithm, MsixBlockMapBuilder, MsixDigestAlgorithm,
};
use super::manifest::{extract_appx_manifest_publisher, WindowsPackageManifestDocument};
use super::msix_zip::{MsixZipWriter, ZIP_METHOD_DEFLATED, ZIP_METHOD_STORED};
use super::opc::{OpcContentTypesBuilder, OpcContentTypesManifest};
use super::read_bounded_stream;
#[cfg(feature = "experimental-mrm")]
use crate::mrm::MrmPriPackageBuilder;
use crate::security::{compute_authenticode_envelope_with_tsa, AuthenticodeDigests};
use anyhow::{ensure, Context, Result};
use crorust_common::crypto::cms::{strip_der_tlv_header, TsaTransportCallback};
use crorust_common::identity_keypair::DEFAULT_DEBUG_PEM;
use crorust_common::{
    atomic_replace_file, is_path_contained, normalize_zip_entry_path, unique_temp_path,
    ArchiveEntryOptions, ArchiveExtractionLimits, BuildWarning, ExtractionLimitTracker,
    IdentityKeypair, PackageOutputDescriptor, TempPathGuard,
};
use std::collections::{BTreeMap, HashSet};
use std::fs::File;
use std::path::{Path, PathBuf};
use zip::ZipArchive;

pub const DEBUG_PEM: &str = DEFAULT_DEBUG_PEM;
pub const EMBEDDED_DEBUG_CERTIFICATE_PEM: &str = DEBUG_PEM;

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
        std::fs::create_dir_all(parent_dir)?;
        let staging_path = unique_temp_path(parent_dir, ".msix-stage");
        let staging_guard = TempPathGuard::new(staging_path.clone());
        let zip = MsixZipWriter::create(&staging_path)?;

        Ok(Self {
            manifest,
            staging_path,
            zip: Some(zip),
            staging_guard,
            content_types: OpcContentTypesBuilder::default(),
            block_map: MsixBlockMapBuilder::new_with_algorithm(digest_algorithm),
            digest_algorithm,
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
                    filter: image::imageops::FilterType::Lanczos3,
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
            self.add_data(&relative_dest, &png_bytes, ArchiveEntryOptions::Compressed)?;
            // Without `resources.pri`, Windows `AppXDeployment-Server` resolves logo paths
            // in `AppxManifest.xml` literally (e.g. `Assets\StoreLogo.png`), so also emit
            // the 100% scale bitmap at the unqualified filename.
            if scale_percent == 100 {
                let unqualified_dest = Path::new("Assets").join(format!("{group_name}.png"));
                self.add_data(
                    &unqualified_dest,
                    &png_bytes,
                    ArchiveEntryOptions::Compressed,
                )?;
            }
            let win_rel_path = relative_dest.to_string_lossy().replace('/', "\\");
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
        let norm_path = Path::new(&zip_name);
        if norm_path == Path::new("resources.pri") {
            self.has_pri = true;
        }
        self.content_types.register_path(norm_path);
        let mut src = File::open(source)
            .with_context(|| format!("Failed opening MSIX payload file `{}`", source.display()))?;
        let zip = self.zip.as_mut().context("MSIX archive sink is closed")?;
        let compress = self.compress && opts == ArchiveEntryOptions::Compressed;
        let (uncompressed_size, lfh_size, blocks) =
            zip.write_streamed_entry(&zip_name, &mut src, compress, self.digest_algorithm, true)?;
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
        let norm_path = Path::new(&zip_name);
        if norm_path == Path::new("resources.pri") {
            self.has_pri = true;
        }
        self.content_types.register_path(norm_path);
        let zip = self.zip.as_mut().context("MSIX archive sink is closed")?;
        let compress = self.compress && opts == ArchiveEntryOptions::Compressed;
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
        let canonical_root = std::fs::canonicalize(source)
            .with_context(|| format!("Canonicalizing MSIX directory `{}`", source.display()))?;
        let mut visited_dirs = HashSet::new();
        visited_dirs.insert(canonical_root.clone());
        self.append_directory_contents(&canonical_root, dest, source, opts, &mut visited_dirs)
    }

    fn append_directory_contents(
        &mut self,
        canonical_root: &Path,
        dest_prefix: &Path,
        current_dir: &Path,
        opts: ArchiveEntryOptions,
        visited_dirs: &mut HashSet<PathBuf>,
    ) -> Result<()> {
        let mut entries: Vec<std::fs::DirEntry> = std::fs::read_dir(current_dir)
            .with_context(|| format!("Reading MSIX directory tree `{}`", current_dir.display()))?
            .collect::<std::io::Result<Vec<_>>>()
            .with_context(|| {
                format!("Iterating MSIX directory tree `{}`", current_dir.display())
            })?;
        entries.sort_by_key(|e| e.file_name());
        for item in entries {
            let sub_name = item.file_name();
            let source_child = item.path();
            let dest_child = dest_prefix.join(&sub_name);
            let ftype = item.file_type()?;
            if ftype.is_dir() {
                let canon_dir = std::fs::canonicalize(&source_child)?;
                if visited_dirs.insert(canon_dir) {
                    self.append_directory_contents(
                        canonical_root,
                        &dest_child,
                        &source_child,
                        opts,
                        visited_dirs,
                    )?;
                }
            } else if ftype.is_file() {
                self.embed_file(&source_child, &dest_child, opts)?;
            } else if ftype.is_symlink() {
                let resolved = std::fs::canonicalize(&source_child).with_context(|| {
                    format!(
                        "Resolving symlink `{}` in MSIX directory",
                        source_child.display()
                    )
                })?;
                ensure!(
                    is_path_contained(canonical_root, &resolved),
                    "Symlink `{}` resolves outside root `{}`",
                    source_child.display(),
                    canonical_root.display()
                );
                let meta = std::fs::metadata(&resolved)?;
                if meta.is_dir() {
                    ensure!(
                        visited_dirs.insert(resolved.clone()),
                        "Symlink directory cycle detected at `{}`",
                        source_child.display()
                    );
                    self.append_directory_contents(
                        canonical_root,
                        &dest_child,
                        &resolved,
                        opts,
                        visited_dirs,
                    )?;
                } else if meta.is_file() {
                    self.embed_file(&resolved, &dest_child, opts)?;
                }
            }
        }
        Ok(())
    }

    pub fn add_assets_dir(&mut self, source_dir: &Path, dest_prefix: &Path) -> Result<()> {
        if !source_dir.is_dir() {
            return Ok(());
        }
        let canonical_root = std::fs::canonicalize(source_dir).with_context(|| {
            format!(
                "Canonicalizing Windows asset dir `{}`",
                source_dir.display()
            )
        })?;
        let mut visited_dirs = HashSet::new();
        visited_dirs.insert(canonical_root.clone());
        self.ingest_assets_tree(
            &canonical_root,
            source_dir,
            source_dir,
            dest_prefix,
            &mut visited_dirs,
        )
    }

    fn ingest_assets_tree(
        &mut self,
        canonical_root: &Path,
        root_dir: &Path,
        current_dir: &Path,
        dest_prefix: &Path,
        visited_dirs: &mut HashSet<PathBuf>,
    ) -> Result<()> {
        if !current_dir.is_dir() {
            return Ok(());
        }

        let mut entries: Vec<std::fs::DirEntry> = std::fs::read_dir(current_dir)
            .with_context(|| format!("Scanning Windows asset tree `{}`", current_dir.display()))?
            .collect::<std::io::Result<Vec<_>>>()
            .with_context(|| format!("Iterating Windows asset tree `{}`", current_dir.display()))?;
        entries.sort_by_key(|e| e.file_name());
        for item in entries {
            let disk_path = item.path();
            let ftype = item.file_type()?;

            if ftype.is_dir() {
                let canon_dir = std::fs::canonicalize(&disk_path)?;
                if visited_dirs.insert(canon_dir) {
                    self.ingest_assets_tree(
                        canonical_root,
                        root_dir,
                        &disk_path,
                        dest_prefix,
                        visited_dirs,
                    )?;
                }
            } else if ftype.is_file() {
                let relative = disk_path.strip_prefix(root_dir)?;
                self.embed_asset_file(&disk_path, relative, dest_prefix)?;
            } else if ftype.is_symlink() {
                let resolved = std::fs::canonicalize(&disk_path).with_context(|| {
                    format!(
                        "Resolving symlink `{}` in Windows asset tree",
                        disk_path.display()
                    )
                })?;
                ensure!(
                    is_path_contained(canonical_root, &resolved),
                    "Symlink `{}` resolves outside asset root `{}`",
                    disk_path.display(),
                    canonical_root.display()
                );
                let relative = disk_path.strip_prefix(root_dir)?;
                let meta = std::fs::metadata(&resolved)?;
                if meta.is_dir() {
                    ensure!(
                        visited_dirs.insert(resolved.clone()),
                        "Symlink directory cycle detected at `{}`",
                        disk_path.display()
                    );
                    let sub_dest = dest_prefix.join(relative);
                    self.ingest_assets_tree(
                        canonical_root,
                        &resolved,
                        &resolved,
                        &sub_dest,
                        visited_dirs,
                    )?;
                } else if meta.is_file() {
                    self.embed_asset_file(&resolved, relative, dest_prefix)?;
                }
            }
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
        if let Some(app) = self.manifest.applications.application.first() {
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

        let cert_dn =
            format_windows_x500_dn(&signing_key.x509_certificate().tbs_certificate.subject);
        match self.manifest.identity.publisher {
            Some(ref declared_publisher) => {
                ensure!(
                    declared_publisher == &cert_dn,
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
            None,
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
        let cert_dn =
            format_windows_x500_dn(&signing_key.x509_certificate().tbs_certificate.subject);

        let parent_dir = msix_path.parent().unwrap_or_else(|| Path::new("."));
        let staging_path = unique_temp_path(parent_dir, ".msix-repack");
        let mut staging_guard = TempPathGuard::new(staging_path.clone());
        let (sha256_hex, file_size_bytes) = {
            let src_file = File::open(msix_path).with_context(|| {
                format!("Failed to open existing MSIX `{}`", msix_path.display())
            })?;
            let mut archive = ZipArchive::new(src_file)?;
            let mut tracker = ExtractionLimitTracker::new(ArchiveExtractionLimits::DEFAULT);
            tracker.check_entry_count(archive.len(), "MSIX repackage")?;
            let mut new_zip = MsixZipWriter::create(&staging_path)?;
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
                    let ct_str = std::str::from_utf8(&ct_bytes)
                        .context("[Content_Types].xml is not valid UTF-8")?;
                    let existing_ct: OpcContentTypesManifest = quick_xml::de::from_str(ct_str)
                        .context("Failed parsing existing [Content_Types].xml")?;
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

                let mut entry = archive.by_index(i)?;
                let entry_path = Path::new(&name);
                content_types.register_path(entry_path);
                let (uncompressed_size, lfh_size, blocks) =
                    if name.eq_ignore_ascii_case(PACKAGE_MANIFEST_PART) {
                        let manifest_bytes = read_bounded_stream(
                            &mut entry,
                            PACKAGE_MANIFEST_PART,
                            MAX_APPX_MANIFEST_BYTES,
                        )?;
                        validate_appx_manifest_publisher(&manifest_bytes, &cert_dn)?;
                        saw_appx_manifest = true;
                        let mut cursor = std::io::Cursor::new(&manifest_bytes);
                        new_zip.write_streamed_entry(&name, &mut cursor, compress, alg, true)?
                    } else if name.eq_ignore_ascii_case(CODE_INTEGRITY_PART) {
                        let ci_bytes = read_bounded_stream(
                            &mut entry,
                            CODE_INTEGRITY_PART,
                            MAX_CODE_INTEGRITY_BYTES,
                        )?;
                        axci_digest = Some(alg.hash_bytes(&ci_bytes));
                        let mut cursor = std::io::Cursor::new(&ci_bytes);
                        new_zip.write_streamed_entry(&name, &mut cursor, compress, alg, false)?
                    } else {
                        new_zip.write_streamed_entry(&name, &mut entry, compress, alg, true)?
                    };
                tracker.record_bytes(uncompressed_size, &name)?;
                if name.eq_ignore_ascii_case(CODE_INTEGRITY_PART) {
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
                let entry_path = Path::new(&norm);
                content_types.register_path(entry_path);
                let mut src = File::open(src_path).with_context(|| {
                    format!("Failed opening replacement binary `{}`", src_path.display())
                })?;
                let is_code_integrity = norm.eq_ignore_ascii_case(CODE_INTEGRITY_PART);
                let (uncompressed_size, lfh_size, blocks) =
                    if norm.eq_ignore_ascii_case(PACKAGE_MANIFEST_PART) {
                        let manifest_bytes = read_bounded_stream(
                            &mut src,
                            PACKAGE_MANIFEST_PART,
                            MAX_APPX_MANIFEST_BYTES,
                        )?;
                        validate_appx_manifest_publisher(&manifest_bytes, &cert_dn)?;
                        saw_appx_manifest = true;
                        let mut cursor = std::io::Cursor::new(&manifest_bytes);
                        new_zip.write_streamed_entry(&norm, &mut cursor, compress, alg, true)?
                    } else if is_code_integrity {
                        let ci_bytes = read_bounded_stream(
                            &mut src,
                            CODE_INTEGRITY_PART,
                            MAX_CODE_INTEGRITY_BYTES,
                        )?;
                        axci_digest = Some(alg.hash_bytes(&ci_bytes));
                        let mut cursor = std::io::Cursor::new(&ci_bytes);
                        new_zip.write_streamed_entry(&norm, &mut cursor, compress, alg, false)?
                    } else {
                        new_zip.write_streamed_entry(&norm, &mut src, compress, alg, true)?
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

fn validate_appx_manifest_publisher(manifest_bytes: &[u8], expected_publisher: &str) -> Result<()> {
    let declared_publisher = extract_appx_manifest_publisher(manifest_bytes)?;
    ensure!(
        declared_publisher == expected_publisher,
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

/// Formats an X.509 `Name` into the canonical Windows `CertNameToStrW(CERT_X500_NAME_STR)`
/// string expected by `AppxManifest.xml`'s `Identity/@Publisher` attribute.
pub fn format_windows_x500_dn(name: &rasn_pkix::Name) -> String {
    let rasn_pkix::Name::RdnSequence(rdns) = name;
    let mut parts = Vec::new();
    for rdn in rdns.iter().rev() {
        let mut rdn_attrs = Vec::new();
        for atv in rdn.to_vec() {
            let oid_arcs: &[u32] = atv.r#type.as_ref();
            let attr_key = match oid_arcs {
                [2, 5, 4, 3] => "CN".to_string(),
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
            let raw_val = decode_directory_string(atv.value.as_bytes());
            let quoted = format_windows_x500_rdn_value(&raw_val);
            rdn_attrs.push(format!("{attr_key}={quoted}"));
        }
        if !rdn_attrs.is_empty() {
            parts.push(rdn_attrs.join("+"));
        }
    }
    parts.join(", ")
}

fn decode_directory_string(der: &[u8]) -> String {
    if let Ok(body) = strip_der_tlv_header(der) {
        if der.first() == Some(&0x1E) && body.len() % 2 == 0 {
            let u16s: Vec<u16> = body
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_be_bytes(*c))
                .collect();
            return String::from_utf16_lossy(&u16s);
        }
        String::from_utf8_lossy(body).into_owned()
    } else {
        String::from_utf8_lossy(der).into_owned()
    }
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
        let (deflated, crc32, blocks) = deflate_blocks_sync_flush_with_algorithm(data, algorithm)?;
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

fn synthesize_transparent_png(width: u32, height: u32) -> Result<Vec<u8>> {
    let img = image::RgbaImage::new(width, height);
    let mut buf = Vec::new();
    img.write_to(&mut std::io::Cursor::new(&mut buf), image::ImageFormat::Png)
        .context("Failed encoding fallback transparent PNG for MSIX logo")?;
    Ok(buf)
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
}
