pub mod proto;
pub mod sign;

use crate::manifest::AndroidXmlManifestDescriptor;
use crate::package::apk_container::stream_file_into_zip_with_sha256;
use crate::package::jar_sign::{
    generate_jar_signature_from_digests, is_jar_signature_file, JarSignOptions,
};
use crate::resources::{ResourceCatalogTable, ResourceSymbols};
use anyhow::{Context, Result};
use crorust_common::{
    hash_file_streaming, ArchiveEntryOptions, BoundaryZipArchive, BuildWarning, IdentityKeypair,
    PackageOutputDescriptor, RasterResizer, TransformConstraint,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub enum AabEntrySource {
    InMemory(Vec<u8>),
    FilePath(PathBuf),
}

pub struct Aab {
    manifest: AndroidXmlManifestDescriptor,
    path: PathBuf,
    icon_cache_dir: Option<PathBuf>,
    entries: BTreeMap<String, (AabEntrySource, ArchiveEntryOptions)>,
}

impl Aab {
    pub fn new(path: PathBuf, manifest: AndroidXmlManifestDescriptor) -> Result<Self> {
        Ok(Self {
            manifest,
            path,
            icon_cache_dir: None,
            entries: BTreeMap::new(),
        })
    }

    pub fn set_icon_cache_dir(&mut self, dir: impl Into<PathBuf>) {
        self.icon_cache_dir = Some(dir.into());
    }

    pub fn add_bundle_config(&mut self) -> Result<()> {
        let config_bytes = proto::encode_bundle_config()?;
        self.entries.insert(
            "BundleConfig.pb".to_string(),
            (
                AabEntrySource::InMemory(config_bytes),
                ArchiveEntryOptions::Compressed,
            ),
        );
        Ok(())
    }

    pub fn add_manifest(&mut self) -> Result<()> {
        self.add_manifest_with_symbols(None)
    }

    pub fn add_manifest_with_symbols(&mut self, symbols: Option<&ResourceSymbols>) -> Result<()> {
        self.add_manifest_with_symbols_and_framework(symbols, None)
    }

    pub fn add_manifest_with_symbols_and_framework(
        &mut self,
        symbols: Option<&ResourceSymbols>,
        framework_table: Option<&ResourceCatalogTable>,
    ) -> Result<()> {
        let manifest_proto = proto::encode_manifest_xml_with_symbols_and_framework(
            &self.manifest,
            symbols,
            framework_table,
        )?;
        self.entries.insert(
            "base/manifest/AndroidManifest.xml".to_string(),
            (
                AabEntrySource::InMemory(manifest_proto),
                ArchiveEntryOptions::Compressed,
            ),
        );
        Ok(())
    }

    pub fn add_resources(
        &mut self,
        icon: Option<&Path>,
        symbols: Option<&ResourceSymbols>,
    ) -> Result<()> {
        self.add_resources_with_framework(icon, symbols, None, None)
    }

    pub fn add_resources_with_framework(
        &mut self,
        icon: Option<&Path>,
        symbols: Option<&ResourceSymbols>,
        framework_table: Option<&ResourceCatalogTable>,
        theme: Option<&str>,
    ) -> Result<()> {
        let has_icon = icon.is_some();
        let mut manifest_changed = false;
        if has_icon && self.manifest.application.icon.is_none() {
            self.manifest.application.icon = Some("@mipmap/icon".to_string());
            manifest_changed = true;
        }
        if let Some(theme_name) = theme {
            self.manifest.application.theme = Some(format!("@style/{theme_name}"));
            manifest_changed = true;
        }
        if manifest_changed
            && self
                .entries
                .contains_key("base/manifest/AndroidManifest.xml")
        {
            self.add_manifest_with_symbols_and_framework(symbols, framework_table)?;
        }
        let res_table_bytes = proto::encode_resource_table_with_framework(
            &self.manifest,
            has_icon,
            symbols,
            framework_table,
        )?;
        self.entries.insert(
            "base/resources.pb".to_string(),
            (
                AabEntrySource::InMemory(res_table_bytes),
                ArchiveEntryOptions::Compressed,
            ),
        );

        if let Some(path) = icon {
            let mut scaler = RasterResizer::open(path)?;
            if let Some(cache_dir) = &self.icon_cache_dir {
                scaler.set_cache_dir(Some(cache_dir.clone()));
            }
            scaler.optimize();
            let pkg = self.manifest.package.as_deref().unwrap_or("app");
            let mipmap = crate::resources::compile_mipmap_resources(pkg, "icon")?;
            let variants: Vec<(String, u32)> = mipmap.variants().collect();
            let constraints: Vec<TransformConstraint> = variants
                .iter()
                .map(|(_, size)| TransformConstraint::new(*size))
                .collect();
            let rendered = scaler.render_batch_parallel(&constraints)?;

            for ((name, _), (_, png_bytes)) in variants.into_iter().zip(rendered) {
                let path_ref: &Path = name.as_ref();
                let norm_rel = crorust_common::normalize_zip_entry_path(path_ref)?;
                let dest = format!("base/{}", norm_rel);
                self.entries.insert(
                    dest,
                    (
                        AabEntrySource::InMemory(png_bytes),
                        ArchiveEntryOptions::Compressed,
                    ),
                );
            }
        }
        Ok(())
    }

    pub fn add_dex(&mut self, dex_path: &Path, dex_index: usize) -> Result<()> {
        anyhow::ensure!(
            dex_path.is_file(),
            "DEX file does not exist: {:?}",
            dex_path
        );
        let file_name = if dex_index == 0 {
            "classes.dex".to_string()
        } else {
            format!("classes{}.dex", dex_index + 1)
        };
        let dest = format!("base/dex/{}", file_name);
        self.entries.insert(
            dest,
            (
                AabEntrySource::FilePath(dex_path.to_path_buf()),
                ArchiveEntryOptions::Compressed,
            ),
        );
        Ok(())
    }

    pub fn add_lib(&mut self, abi: &str, lib_path: &Path) -> Result<()> {
        crate::package::container::validate_single_path_segment(abi, "native library ABI")?;
        anyhow::ensure!(
            lib_path.is_file(),
            "Shared library does not exist: {:?}",
            lib_path
        );
        let lib_name = lib_path
            .file_name()
            .context("Missing library filename")?
            .to_str()
            .context("Non-UTF8 library filename")?;
        crate::package::container::validate_single_path_segment(
            lib_name,
            "native library filename",
        )?;
        let dest = format!("base/lib/{}/{}", abi, lib_name);
        self.entries.insert(
            dest,
            (
                AabEntrySource::FilePath(lib_path.to_path_buf()),
                ArchiveEntryOptions::Unaligned,
            ),
        );
        Ok(())
    }

    pub fn add_resource_file(&mut self, source_path: &Path, apk_rel_path: &Path) -> Result<()> {
        anyhow::ensure!(
            source_path.is_file(),
            "Resource source file does not exist: {:?}",
            source_path
        );
        let norm_rel = crorust_common::normalize_zip_entry_path(apk_rel_path)?;
        let dest = format!("base/{}", norm_rel);
        self.entries.insert(
            dest,
            (
                AabEntrySource::FilePath(source_path.to_path_buf()),
                ArchiveEntryOptions::Compressed,
            ),
        );
        Ok(())
    }

    pub fn add_resource_bytes(&mut self, apk_rel_path: &Path, data: Vec<u8>) -> Result<()> {
        let norm_rel = crorust_common::normalize_zip_entry_path(apk_rel_path)?;
        let dest = format!("base/{}", norm_rel);
        self.entries.insert(
            dest,
            (
                AabEntrySource::InMemory(data),
                ArchiveEntryOptions::Compressed,
            ),
        );
        Ok(())
    }

    pub fn add_asset(&mut self, source_path: &Path, rel_dest: &Path) -> Result<()> {
        anyhow::ensure!(
            source_path.is_file(),
            "Asset source file does not exist: {:?}",
            source_path
        );
        let dest = if rel_dest.as_os_str().is_empty() || rel_dest == Path::new(".") {
            let file_name = source_path
                .file_name()
                .with_context(|| {
                    format!(
                        "Asset source path `{}` has no valid filename component",
                        source_path.display()
                    )
                })?
                .to_str()
                .with_context(|| {
                    format!(
                        "Asset filename `{}` contains invalid UTF-8",
                        source_path.display()
                    )
                })?;
            format!("base/assets/{}", file_name)
        } else {
            let norm_rel = crorust_common::normalize_zip_entry_path(rel_dest)?;
            format!("base/assets/{}", norm_rel)
        };
        self.entries.insert(
            dest,
            (
                AabEntrySource::FilePath(source_path.to_path_buf()),
                ArchiveEntryOptions::Compressed,
            ),
        );
        Ok(())
    }

    pub fn finish(self, signer: Option<IdentityKeypair>) -> Result<PackageOutputDescriptor> {
        let mut warnings = Vec::new();
        if signer.is_none() {
            warnings.push(BuildWarning {
                code: "ANDROID_DEBUG_KEY_FALLBACK".to_string(),
                message: "No production signing key configured; signed AAB with built-in CroRust debug identity.".to_string(),
                remediation: Some("Pass `--pem` / `--keystore` or set `CRORUST_PEM` for release distribution.".to_string()),
            });
        }
        // Build into a sibling temporary archive and atomically publish it only after the
        // ZIP trailer (and JAR v1 signature entries) have been fully written. On failure the
        // guard removes the temporary file and any pre-existing final `.aab` remains intact.
        if let Some(parent) = self.path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).with_context(|| {
                format!("Failed to create output directory `{}`", parent.display())
            })?;
        }
        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let tmp_path = crorust_common::unique_temp_path(parent, ".aab-tmp");
        let mut tmp_guard = crorust_common::TempPathGuard::new(tmp_path.clone());

        let mut zip = BoundaryZipArchive::new(&tmp_path).with_context(|| {
            format!(
                "Failed creating temporary AAB archive `{}`",
                tmp_path.display()
            )
        })?;
        let mut entry_digests: BTreeMap<String, [u8; 32]> = BTreeMap::new();

        // Stream each payload entry into the ZIP while computing its SHA-256 digest in a single
        // pass, then append the JAR v1 signature entries using the accumulated digests.
        for (name, (source, opts)) in self.entries {
            let skip_digest = is_jar_signature_file(&name);
            match source {
                AabEntrySource::InMemory(data) => {
                    zip.create_file(Path::new(&name), opts, &data)
                        .with_context(|| format!("Failed writing AAB entry `{name}`"))?;
                    if !skip_digest {
                        let mut out = [0u8; 32];
                        out.copy_from_slice(&Sha256::digest(&data));
                        entry_digests.insert(name, out);
                    }
                }
                AabEntrySource::FilePath(path) => {
                    if skip_digest {
                        zip.write_file_entry(&path, Path::new(&name), opts)
                            .with_context(|| {
                                format!("Failed writing AAB file entry `{}`", path.display())
                            })?;
                    } else {
                        let digest = stream_file_into_zip_with_sha256(
                            &mut zip,
                            &path,
                            Path::new(&name),
                            opts,
                        )
                        .with_context(|| {
                            format!("Failed streaming AAB file entry `{}`", path.display())
                        })?;
                        entry_digests.insert(name, digest);
                    }
                }
            }
        }

        let jar_sig_files = generate_jar_signature_from_digests(
            &entry_digests,
            signer.as_ref(),
            &JarSignOptions::aab_v1_only(),
        )?;
        for (name, sig_data) in jar_sig_files {
            zip.create_file(Path::new(&name), ArchiveEntryOptions::Compressed, &sig_data)?;
        }
        zip.finalize_archive().with_context(|| {
            format!(
                "Failed finalizing temporary AAB archive `{}`",
                tmp_path.display()
            )
        })?;

        crorust_common::atomic_replace_file(&tmp_path, &self.path).with_context(|| {
            format!(
                "Failed atomically publishing AAB archive `{}` to `{}`",
                tmp_path.display(),
                self.path.display()
            )
        })?;
        tmp_guard.disarm();

        let (sha256, file_size_bytes) = hash_file_streaming(&self.path)?;
        Ok(PackageOutputDescriptor {
            path: self.path,
            sha256,
            file_size_bytes,
            warnings,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{
        ActivityComponentDescriptor, AndroidApplicationDescriptor, AndroidMetaDataDescriptor,
        AndroidPermissionDescriptor, AndroidProviderDescriptor, AndroidXmlManifestDescriptor,
    };
    use image::{ImageBuffer, Rgba};
    use std::fs::File;
    use std::io::Read;
    use zip::ZipArchive;

    #[test]
    fn test_aab_generation_manifest_providers_symbols_and_rfc5652_jar_signing() -> Result<()> {
        let temp_dir = tempfile::tempdir()?;
        let aab_path = temp_dir.path().join("test_app.aab");

        let manifest = AndroidXmlManifestDescriptor {
            package: Some("com.example.testapp".to_string()),
            version_code: Some(42),
            version_name: Some("1.0.0".to_string()),
            uses_permission: vec![AndroidPermissionDescriptor {
                name: Some("android.permission.INTERNET".to_string()),
                max_sdk_version: None,
            }],
            application: AndroidApplicationDescriptor {
                label: Some("TestBundle".to_string()),
                providers: vec![AndroidProviderDescriptor {
                    name: Some("androidx.startup.InitializationProvider".to_string()),
                    authorities: Some("com.example.testapp.androidx-startup".to_string()),
                    exported: Some(false),
                    grant_uri_permissions: None,
                    enabled: None,
                    permission: None,
                    meta_data: vec![AndroidMetaDataDescriptor {
                        name: Some("androidx.emoji2.text.EmojiCompatInitializer".to_string()),
                        value: Some("androidx.startup".to_string()),
                        resource: None,
                    }],
                    ..Default::default()
                }],
                activities: vec![
                    ActivityComponentDescriptor {
                        name: Some("com.example.testapp.MainActivity".to_string()),
                        exported: Some(true),
                        ..Default::default()
                    },
                    ActivityComponentDescriptor {
                        name: Some("com.example.testapp.SettingsActivity".to_string()),
                        exported: Some(false),
                        ..Default::default()
                    },
                ],
                ..Default::default()
            },
            ..Default::default()
        };

        let icon_path = temp_dir.path().join("icon.png");
        let img: ImageBuffer<Rgba<u8>, Vec<u8>> =
            ImageBuffer::from_pixel(512, 512, Rgba([30, 144, 255, 255]));
        img.save(&icon_path)?;

        let mut symbols = ResourceSymbols::default();
        symbols.id_map.insert(
            ("string".to_string(), "custom_greeting".to_string()),
            0x7f050001,
        );
        symbols
            .string_values
            .insert("custom_greeting".to_string(), "Hello AAB".to_string());

        let mut aab = Aab::new(aab_path.clone(), manifest)?;
        aab.add_bundle_config()?;
        aab.add_manifest()?;
        aab.add_resources(Some(&icon_path), Some(&symbols))?;

        assert!(aab.add_asset(Path::new("/"), Path::new("")).is_err());

        let dex_file = temp_dir.path().join("classes.dex");
        std::fs::write(&dex_file, b"dex\n035\0dummy_dex_bytecode")?;
        aab.add_dex(&dex_file, 0)?;

        let _desc = aab.finish(None)?;

        let file = File::open(&aab_path)?;
        let mut zip = ZipArchive::new(file)?;

        let mut entry_names = Vec::new();
        for i in 0..zip.len() {
            entry_names.push(zip.by_index(i)?.name()?.into_owned());
        }

        assert!(entry_names.contains(&"BundleConfig.pb".to_string()));
        assert!(entry_names.contains(&"base/manifest/AndroidManifest.xml".to_string()));
        assert!(entry_names.contains(&"base/resources.pb".to_string()));
        assert!(entry_names.contains(&"base/res/mipmap-xxxhdpi/icon.png".to_string()));
        assert!(entry_names.contains(&"base/dex/classes.dex".to_string()));

        let mut pb_manifest = Vec::new();
        zip.by_name("base/manifest/AndroidManifest.xml")?
            .read_to_end(&mut pb_manifest)?;
        let pb_manifest_lossy = String::from_utf8_lossy(&pb_manifest);
        assert!(pb_manifest_lossy.contains("com.example.testapp.MainActivity"));
        assert!(pb_manifest_lossy.contains("com.example.testapp.SettingsActivity"));
        assert!(pb_manifest_lossy.contains("androidx.startup.InitializationProvider"));
        assert!(pb_manifest_lossy.contains("androidx.emoji2.text.EmojiCompatInitializer"));

        let mut pb_resources = Vec::new();
        zip.by_name("base/resources.pb")?
            .read_to_end(&mut pb_resources)?;
        let pb_resources_lossy = String::from_utf8_lossy(&pb_resources);
        assert!(pb_resources_lossy.contains("Hello AAB"));
        assert!(pb_resources_lossy.contains("res/mipmap-xxxhdpi/icon.png"));

        let mut cert_sf = Vec::new();
        zip.by_name("META-INF/CERT.SF")?.read_to_end(&mut cert_sf)?;
        let mut cert_rsa = Vec::new();
        zip.by_name("META-INF/CERT.RSA")?
            .read_to_end(&mut cert_rsa)?;
        sign::verify_jar_pkcs7(&cert_rsa, &cert_sf)?;
        crate::package::jar_sign::verify_jar_signature_archive(&aab_path)?;

        Ok(())
    }

    #[test]
    fn test_aab_finish_failure_preserves_existing_archive_and_cleans_temp() -> Result<()> {
        let temp_dir = tempfile::tempdir()?;
        let aab_path = temp_dir.path().join("existing.aab");
        std::fs::write(&aab_path, b"previous-final-aab-bytes")?;

        let dex_file = temp_dir.path().join("vanishing.dex");
        std::fs::write(&dex_file, b"dex\n035\0payload")?;

        let mut aab = Aab::new(aab_path.clone(), AndroidXmlManifestDescriptor::default())?;
        aab.add_bundle_config()?;
        aab.add_dex(&dex_file, 0)?;
        std::fs::remove_file(&dex_file)?;

        let err = aab
            .finish(None)
            .expect_err("missing DEX payload must fail AAB finalization");
        assert!(
            format!("{err:#}").contains("vanishing.dex"),
            "unexpected error: {err:#}"
        );
        assert_eq!(
            std::fs::read(&aab_path)?,
            b"previous-final-aab-bytes",
            "existing final AAB must remain untouched on failure"
        );

        let leftovers: Vec<String> = std::fs::read_dir(temp_dir.path())?
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".aab-tmp"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "temporary AAB files must be cleaned up after failure: {leftovers:?}"
        );
        Ok(())
    }
}
