use super::block_map::{deflate_blocks_sync_flush, MsixBlockMapBuilder};
use super::manifest::WindowsPackageManifestDocument;
use super::msix_zip::{MsixZipWriter, ZIP_METHOD_DEFLATED, ZIP_METHOD_STORED};
use super::opc::OpcContentTypesBuilder;
use crate::mrm::MrmPriPackageBuilder;
use crate::security::{compute_authenticode_envelope, AuthenticodeDigests};
use anyhow::{Context, Result};
use crorust_common::identity_keypair::DEFAULT_DEBUG_PEM;
use crorust_common::{
    atomic_replace_file, normalize_zip_entry_path, ArchiveEntryOptions, BoundaryZipArchive,
    IdentityKeypair, TempPathGuard,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use zip::ZipArchive;

pub const DEBUG_PEM: &str = DEFAULT_DEBUG_PEM;
pub const EMBEDDED_DEBUG_CERTIFICATE_PEM: &str = DEBUG_PEM;

const OPC_CONTENT_TYPES_PART: &str = "[Content_Types].xml";
const PACKAGE_MANIFEST_PART: &str = "AppxManifest.xml";
const PACKAGE_BLOCK_MAP_PART: &str = "AppxBlockMap.xml";
const PACKAGE_SIGNATURE_PART: &str = "AppxSignature.p7x";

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
    zip: Option<MsixZipWriter>,
    content_types: OpcContentTypesBuilder,
    block_map: MsixBlockMapBuilder,
    icon_variants: Vec<IconVariantGroup>,
    has_pri: bool,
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
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let zip = MsixZipWriter::create(&path)?;

        Ok(Self {
            manifest,
            zip: Some(zip),
            content_types: OpcContentTypesBuilder::default(),
            block_map: MsixBlockMapBuilder::new(),
            icon_variants: Vec::new(),
            has_pri: false,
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

    pub fn generate_pri(&mut self) -> Result<()> {
        let mut builder = MrmPriPackageBuilder::new("App");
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
        let data = std::fs::read(source)
            .with_context(|| format!("Failed reading MSIX payload file `{}`", source.display()))?;
        self.add_data(dest, &data, opts)
    }

    pub fn add_data(&mut self, dest: &Path, data: &[u8], opts: ArchiveEntryOptions) -> Result<()> {
        let zip_name = normalize_zip_entry_path(dest)?;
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
            Some((&mut self.block_map, norm_path)),
        )
    }

    pub fn embed_directory(
        &mut self,
        source: &Path,
        dest: &Path,
        opts: ArchiveEntryOptions,
    ) -> Result<()> {
        self.append_directory_contents(dest, source, opts)
    }

    fn append_directory_contents(
        &mut self,
        dest_prefix: &Path,
        current_dir: &Path,
        opts: ArchiveEntryOptions,
    ) -> Result<()> {
        for entry in std::fs::read_dir(current_dir)
            .with_context(|| format!("Reading MSIX directory tree `{}`", current_dir.display()))?
        {
            let item = entry?;
            let sub_name = item.file_name();
            let source_child = item.path();
            let dest_child = dest_prefix.join(&sub_name);
            let ftype = item.file_type()?;
            if ftype.is_dir() {
                self.append_directory_contents(&dest_child, &source_child, opts)?;
            } else if ftype.is_file() {
                self.embed_file(&source_child, &dest_child, opts)?;
            }
        }
        Ok(())
    }

    pub fn add_assets_dir(&mut self, source_dir: &Path, dest_prefix: &Path) -> Result<()> {
        self.ingest_assets_tree(source_dir, source_dir, dest_prefix)
    }

    fn ingest_assets_tree(
        &mut self,
        root_dir: &Path,
        current_dir: &Path,
        dest_prefix: &Path,
    ) -> Result<()> {
        if !current_dir.is_dir() {
            return Ok(());
        }

        for entry in std::fs::read_dir(current_dir)
            .with_context(|| format!("Scanning Windows asset tree `{}`", current_dir.display()))?
        {
            let item = entry?;
            let disk_path = item.path();
            let ftype = item.file_type()?;

            if ftype.is_dir() {
                self.ingest_assets_tree(root_dir, &disk_path, dest_prefix)?;
            } else if ftype.is_file() {
                let relative = disk_path.strip_prefix(root_dir)?;
                let dest_target = dest_prefix.join(relative);
                self.embed_file(&disk_path, &dest_target, ArchiveEntryOptions::Compressed)?;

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
            }
        }
        Ok(())
    }

    pub fn finalize_package(mut self, signer: Option<IdentityKeypair>) -> Result<()> {
        if self.emit_experimental_pri && !self.has_pri && !self.icon_variants.is_empty() {
            self.generate_pri()?;
        }

        // If no application icon was embedded, synthesize minimal valid transparent PNGs
        // for any default Assets\*.png logo slots referenced by AppxManifest.xml so
        // MakeAppx / AppXDeployment-Server never fail on missing referenced visual assets.
        if self.icon_variants.is_empty() {
            let mut needed_logos: Vec<(&str, u32, u32)> = Vec::new();
            if self.manifest.properties.logo.as_deref() == Some("Assets\\StoreLogo.png") {
                needed_logos.push(("Assets/StoreLogo.png", 50, 50));
            }
            if let Some(app) = self.manifest.applications.application.first() {
                if let Some(ve) = &app.visual_elements {
                    if ve.square_150x150_logo.as_deref() == Some("Assets\\Square150x150Logo.png") {
                        needed_logos.push(("Assets/Square150x150Logo.png", 150, 150));
                    }
                    if ve.square_44x44_logo.as_deref() == Some("Assets\\Square44x44Logo.png") {
                        needed_logos.push(("Assets/Square44x44Logo.png", 44, 44));
                    }
                }
            }
            for (rel_path, w, h) in needed_logos {
                let png = synthesize_transparent_png(w, h)?;
                self.add_data(Path::new(rel_path), &png, ArchiveEntryOptions::Compressed)?;
            }
        }

        let signing_key = match signer {
            Some(s) => s,
            None => IdentityKeypair::new(DEBUG_PEM)
                .context("Failed initializing embedded debug signer")?,
        };

        let cert_dn = signing_key.subject_dn().to_string();
        self.manifest.identity.publisher.get_or_insert(cert_dn);

        let mut archive = self.zip.take().context("MSIX archive sink is closed")?;

        let manifest_xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>{}",
            quick_xml::se::to_string(&self.manifest)?
        );
        let manifest_path = Path::new(PACKAGE_MANIFEST_PART);
        self.content_types.register_path(manifest_path);
        write_msix_entry(
            &mut archive,
            PACKAGE_MANIFEST_PART,
            manifest_xml.as_bytes(),
            self.compress,
            Some((&mut self.block_map, manifest_path)),
        )?;

        // Per Microsoft's APPX/MSIX spec, [Content_Types].xml is authenticated via AXCT
        // and MUST NOT be listed in AppxBlockMap.xml.
        let bm_bytes = self.block_map.finish().to_xml_string()?;
        let bm_digest = Sha256::digest(bm_bytes.as_bytes());
        write_msix_entry(
            &mut archive,
            PACKAGE_BLOCK_MAP_PART,
            bm_bytes.as_bytes(),
            self.compress,
            None,
        )?;

        let ct_bytes = self.content_types.finish().to_xml_string()?;
        let ct_digest = Sha256::digest(ct_bytes.as_bytes());
        write_msix_entry(
            &mut archive,
            OPC_CONTENT_TYPES_PART,
            ct_bytes.as_bytes(),
            self.compress,
            None,
        )?;

        sign_and_finish_writer(
            archive,
            &signing_key,
            bm_digest.into(),
            ct_digest.into(),
            self.compress,
        )
    }

    pub fn repackage_binaries(
        msix_path: &Path,
        updated_binaries: &[(&Path, String)],
        signer: Option<IdentityKeypair>,
        compress: bool,
    ) -> Result<()> {
        let staging_path = msix_path.with_extension(format!("msix.repack.{}", std::process::id()));
        let mut staging_guard = TempPathGuard::new(staging_path.clone());
        {
            let src_file = File::open(msix_path).with_context(|| {
                format!("Failed to open existing MSIX `{}`", msix_path.display())
            })?;
            let mut archive = ZipArchive::new(src_file)?;
            let mut new_zip = BoundaryZipArchive::new(&staging_path, compress)?;

            let mut updated_names =
                std::collections::HashSet::with_capacity(updated_binaries.len());
            for (_, name) in updated_binaries {
                let slash_name = name.replace('\\', "/");
                let norm = normalize_zip_entry_path(Path::new(&slash_name))?;
                updated_names.insert(norm);
            }

            for i in 0..archive.len() {
                let name = {
                    let entry = archive.by_index_raw(i)?;
                    entry.name().to_string()
                };

                if updated_names.contains(&name)
                    || name == PACKAGE_BLOCK_MAP_PART
                    || name == OPC_CONTENT_TYPES_PART
                    || name == PACKAGE_SIGNATURE_PART
                {
                    continue;
                }

                let entry = archive.by_index_raw(i)?;
                new_zip.add_zip_file(entry)?;
            }

            for (src_path, dest_name) in updated_binaries {
                let slash_name = dest_name.replace('\\', "/");
                let norm = normalize_zip_entry_path(Path::new(&slash_name))?;
                new_zip.add_file(src_path, Path::new(&norm), ArchiveEntryOptions::Compressed)?;
            }

            new_zip.finish()?;
        }

        Self::sign_package_file(&staging_path, signer, compress)?;
        atomic_replace_file(&staging_path, msix_path)?;
        staging_guard.disarm();
        Ok(())
    }

    pub fn sign_package_file(
        path: &Path,
        signer: Option<IdentityKeypair>,
        compress: bool,
    ) -> Result<()> {
        let signing_key = match signer {
            Some(s) => s,
            None => IdentityKeypair::new(DEBUG_PEM)
                .context("Failed initializing embedded debug signer")?,
        };

        let staging_path = path.with_extension(format!("msix.resign.{}", std::process::id()));
        let mut staging_guard = TempPathGuard::new(staging_path.clone());
        {
            let src_file = File::open(path)?;
            let mut archive = ZipArchive::new(src_file)?;
            let mut new_zip = MsixZipWriter::create(&staging_path)?;
            let mut content_types = OpcContentTypesBuilder::default();
            let mut block_map = MsixBlockMapBuilder::new();

            for i in 0..archive.len() {
                let (name, is_file) = {
                    let entry = archive.by_index_raw(i)?;
                    (entry.name().to_string(), entry.is_file())
                };

                if name == PACKAGE_BLOCK_MAP_PART
                    || name == OPC_CONTENT_TYPES_PART
                    || name == PACKAGE_SIGNATURE_PART
                {
                    continue;
                }

                if is_file {
                    let mut data = Vec::new();
                    {
                        let mut entry = archive.by_index(i)?;
                        entry.read_to_end(&mut data)?;
                    }
                    let entry_path = Path::new(&name);
                    content_types.register_path(entry_path);
                    write_msix_entry(
                        &mut new_zip,
                        &name,
                        &data,
                        compress,
                        Some((&mut block_map, entry_path)),
                    )?;
                }
            }

            let bm_xml = block_map.finish().to_xml_string()?;
            let bm_digest = Sha256::digest(bm_xml.as_bytes());
            write_msix_entry(
                &mut new_zip,
                PACKAGE_BLOCK_MAP_PART,
                bm_xml.as_bytes(),
                compress,
                None,
            )?;

            let ct_xml = content_types.finish().to_xml_string()?;
            let ct_digest = Sha256::digest(ct_xml.as_bytes());
            write_msix_entry(
                &mut new_zip,
                OPC_CONTENT_TYPES_PART,
                ct_xml.as_bytes(),
                compress,
                None,
            )?;

            sign_and_finish_writer(
                new_zip,
                &signing_key,
                bm_digest.into(),
                ct_digest.into(),
                compress,
            )?;
        }

        atomic_replace_file(&staging_path, path)?;
        staging_guard.disarm();
        Ok(())
    }
}

fn write_msix_entry(
    archive: &mut MsixZipWriter,
    zip_name: &str,
    data: &[u8],
    compress: bool,
    block_map: Option<(&mut MsixBlockMapBuilder, &Path)>,
) -> Result<()> {
    let uncompressed_len = u32::try_from(data.len()).context("MSIX entry exceeds ZIP32 limits")?;
    if compress {
        let (deflated, crc32, blocks) = deflate_blocks_sync_flush(data)?;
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
    block_map_hash: [u8; 32],
    content_types_hash: [u8; 32],
    compress: bool,
) -> Result<()> {
    let (axpc, axcd) = writer.compute_axpc_axcd()?;

    let digest_spec = AuthenticodeDigests {
        axpc,
        axcd,
        axct: content_types_hash,
        axbm: block_map_hash,
        axci: None,
    };

    let p7x_envelope = compute_authenticode_envelope(signer, &digest_spec)
        .context("failed to generate MSIX AppxSignature.p7x block")?;

    write_msix_entry(
        &mut writer,
        PACKAGE_SIGNATURE_PART,
        &p7x_envelope,
        compress,
        None,
    )?;
    writer.finish_into_file()?;
    Ok(())
}

fn synthesize_transparent_png(width: u32, height: u32) -> Result<Vec<u8>> {
    let img = image::RgbaImage::new(width, height);
    let mut buf = Vec::new();
    img.write_to(
        &mut std::io::Cursor::new(&mut buf),
        image::ImageOutputFormat::Png,
    )
    .context("Failed encoding fallback transparent PNG for MSIX logo")?;
    Ok(buf)
}
