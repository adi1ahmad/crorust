use crate::bundle::icns::IcnsWriter;
use crate::codesign::bundle::{sign_bundle, BundleSignOptions};
use crate::codesign::macho::is_macho_file;
use crate::plist::DarwinPropertyList;
use anyhow::{Context, Result};
use crorust_common::crypto::cms::{extract_cms_ber_encapsulated_content, TsaTransportCallback};
use crorust_common::{IdentityKeypair, RasterResizer, TransformConstraint};
use plist::Value;
use std::fs::File;
use std::io::BufWriter;
use std::path::{Path, PathBuf};

/// Square pixel dimensions generated for macOS `AppIcon.icns` artwork.
pub const MACOS_ICON_SIZES: [u32; 7] = [16, 32, 64, 128, 256, 512, 1024];
/// Square pixel dimensions generated for iOS `CFBundleIconFiles` PNG assets.
pub const IOS_ICON_SIZES: [u32; 8] = [58, 76, 80, 120, 152, 167, 180, 1024];

/// Target Apple operating system layout for an `.app` bundle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DarwinPlatform {
    /// macOS bundle layout using `Contents/MacOS`, `Contents/Resources`, and `Contents/Info.plist`.
    MacOs,
    /// Flat iOS bundle layout with executable and `Info.plist` directly inside `<Name>.app/`.
    Ios,
}

/// Coordinates staging, icon generation, provisioning profiles, and signing for an `.app` bundle.
pub struct AppBundleDirector {
    appdir: PathBuf,
    plist: DarwinPropertyList,
    platform: DarwinPlatform,
    entitlements: Option<Value>,
    is_development: bool,
    icon_cache_dir: Option<PathBuf>,
    profile_dev_certs: Option<Vec<Vec<u8>>>,
    profile_team_ids: Option<Vec<String>>,
}

impl AppBundleDirector {
    fn init_bundle(
        output_dir: &Path,
        plist: DarwinPropertyList,
        clean_existing: bool,
    ) -> Result<Self> {
        let name = plist
            .bundle_name
            .as_deref()
            .context("PropertyList missing CFBundleName")?;
        let stem = validate_bundle_stem(name, "CFBundleName")?;
        let bundle_folder = format!("{stem}.app");

        let appdir = output_dir.join(bundle_folder);
        if clean_existing {
            match std::fs::remove_dir_all(&appdir) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!(
                            "Failed cleaning existing bundle directory {}",
                            appdir.display()
                        )
                    });
                }
            }
        }
        std::fs::create_dir_all(&appdir).with_context(|| {
            format!("Failed to create bundle directory at {}", appdir.display())
        })?;

        let platform = if plist.is_ios() {
            DarwinPlatform::Ios
        } else {
            DarwinPlatform::MacOs
        };

        Ok(Self {
            appdir,
            plist,
            platform,
            entitlements: None,
            is_development: false,
            icon_cache_dir: None,
            profile_dev_certs: None,
            profile_team_ids: None,
        })
    }

    /// Creates a fresh `.app` bundle directory, removing any existing directory at that path.
    pub fn new(output_dir: &Path, plist: DarwinPropertyList) -> Result<Self> {
        Self::init_bundle(output_dir, plist, true)
    }

    /// Opens an existing `.app` bundle directory for incremental reuse, or creates a new one.
    pub fn open_or_new(output_dir: &Path, plist: DarwinPropertyList) -> Result<Self> {
        Self::init_bundle(output_dir, plist, false)
    }

    /// Enables or disables development signing mode and returns `self`.
    pub fn with_development_signing(mut self, is_development: bool) -> Self {
        self.is_development = is_development;
        self
    }

    /// Sets whether development signing mode is enabled.
    pub fn set_development_signing(&mut self, is_development: bool) {
        self.is_development = is_development;
    }

    /// Returns the path to the root `<Name>.app` directory.
    pub fn bundle_appdir(&self) -> &Path {
        &self.appdir
    }

    /// Returns an immutable reference to the bundle's `Info.plist` metadata.
    pub fn property_list(&self) -> &DarwinPropertyList {
        &self.plist
    }

    /// Returns a mutable reference to the bundle's `Info.plist` metadata.
    pub fn property_list_mut(&mut self) -> &mut DarwinPropertyList {
        &mut self.plist
    }

    /// Returns the target Darwin platform inferred from the property list.
    pub fn target_darwin_platform(&self) -> DarwinPlatform {
        self.platform
    }

    /// Configures a directory for caching resized intermediate icon PNGs.
    pub fn set_icon_cache_dir(&mut self, dir: impl Into<PathBuf>) {
        self.icon_cache_dir = Some(dir.into());
    }

    /// Returns the bundle's contents directory (`Contents/` on macOS, bundle root on iOS).
    pub fn contents_dir(&self) -> PathBuf {
        match self.platform {
            DarwinPlatform::MacOs => self.appdir.join("Contents"),
            DarwinPlatform::Ios => self.appdir.clone(),
        }
    }

    /// Returns the directory holding the main bundle executable.
    pub fn bundle_executable_dir(&self) -> PathBuf {
        match self.platform {
            DarwinPlatform::MacOs => self.contents_dir().join("MacOS"),
            DarwinPlatform::Ios => self.appdir.clone(),
        }
    }

    /// Returns the directory holding bundle resources (`Contents/Resources` on macOS, root on iOS).
    pub fn resources_dir(&self) -> PathBuf {
        match self.platform {
            DarwinPlatform::MacOs => self.contents_dir().join("Resources"),
            DarwinPlatform::Ios => self.appdir.clone(),
        }
    }

    /// Returns the directory holding embedded frameworks and dynamic libraries.
    pub fn frameworks_dir(&self) -> PathBuf {
        match self.platform {
            DarwinPlatform::MacOs => self.contents_dir().join("Frameworks"),
            DarwinPlatform::Ios => self.appdir.join("Frameworks"),
        }
    }

    /// Returns `true` if expected icon files are already present inside the bundle.
    pub fn has_existing_icon(&self) -> bool {
        match self.platform {
            DarwinPlatform::MacOs => self
                .contents_dir()
                .join("Resources")
                .join("AppIcon.icns")
                .is_file(),
            DarwinPlatform::Ios => IOS_ICON_SIZES.iter().all(|size| {
                self.appdir
                    .join(format!("icon_{size}x{size}.png"))
                    .is_file()
            }),
        }
    }

    /// Returns `true` when existing bundled icons are at least as new as `source_icon`.
    /// Returns `false` if any metadata or modification timestamp cannot be read.
    pub fn existing_icon_is_fresh(&self, source_icon: &Path) -> bool {
        let Ok(src_mtime) = std::fs::metadata(source_icon).and_then(|m| m.modified()) else {
            return false;
        };
        match self.platform {
            DarwinPlatform::MacOs => {
                let icns = self.contents_dir().join("Resources").join("AppIcon.icns");
                std::fs::metadata(icns)
                    .and_then(|m| m.modified())
                    .is_ok_and(|t| t >= src_mtime)
            }
            DarwinPlatform::Ios => IOS_ICON_SIZES.iter().all(|size| {
                let p = self.appdir.join(format!("icon_{size}x{size}.png"));
                std::fs::metadata(p)
                    .and_then(|m| m.modified())
                    .is_ok_and(|t| t >= src_mtime)
            }),
        }
    }

    /// Registers already-present bundle icon assets in `Info.plist` without re-rasterizing.
    pub fn register_existing_icons(&mut self) {
        match self.platform {
            DarwinPlatform::Ios => {
                for size in IOS_ICON_SIZES {
                    let name = format!("icon_{size}x{size}.png");
                    if !self.plist.icon_files.contains(&name) {
                        self.plist.icon_files.push(name);
                    }
                }
            }
            DarwinPlatform::MacOs => {
                self.plist.icon_file = Some("AppIcon".to_string());
            }
        }
    }

    /// Resizes `source_icon` in parallel into platform icon assets and registers them in `Info.plist`.
    pub fn rasterize_and_attach_icon(&mut self, source_icon: &Path) -> Result<()> {
        let mut scaler = RasterResizer::open(source_icon)
            .with_context(|| format!("Failed to read icon from {}", source_icon.display()))?;

        if let Some(cache_dir) = &self.icon_cache_dir {
            scaler.set_cache_dir(Some(cache_dir.clone()));
        }

        match self.platform {
            DarwinPlatform::Ios => {
                let constraints: Vec<TransformConstraint> = IOS_ICON_SIZES
                    .iter()
                    .map(|&s| TransformConstraint::new(s))
                    .collect();
                let rendered = scaler.render_batch_parallel(&constraints)?;

                for (&size, (_, png_bytes)) in IOS_ICON_SIZES.iter().zip(rendered) {
                    let file_name = format!("icon_{size}x{size}.png");
                    let out_path = self.appdir.join(&file_name);
                    std::fs::write(&out_path, png_bytes).with_context(|| {
                        format!("Failed writing iOS icon {}", out_path.display())
                    })?;
                    if !self.plist.icon_files.contains(&file_name) {
                        self.plist.icon_files.push(file_name);
                    }
                }
            }
            DarwinPlatform::MacOs => {
                let constraints: Vec<TransformConstraint> = MACOS_ICON_SIZES
                    .iter()
                    .map(|&s| TransformConstraint::new(s))
                    .collect();
                let rendered = scaler.render_batch_parallel(&constraints)?;

                let mut icns_writer = IcnsWriter::new();
                for (&size, (_, png_bytes)) in MACOS_ICON_SIZES.iter().zip(rendered) {
                    icns_writer
                        .add_png(size, png_bytes)
                        .with_context(|| format!("Failed to add ICNS icon at size {size}"))?;
                }

                let icns_path = self.resources_dir().join("AppIcon.icns");
                if let Some(parent) = icns_path.parent() {
                    std::fs::create_dir_all(parent).with_context(|| {
                        format!("Failed creating Resources directory {}", parent.display())
                    })?;
                }
                let icns_file = File::create(&icns_path).with_context(|| {
                    format!("Failed creating ICNS icon file {}", icns_path.display())
                })?;
                icns_writer
                    .write_to(BufWriter::new(icns_file))
                    .with_context(|| format!("Failed writing ICNS icon {}", icns_path.display()))?;
                self.plist.icon_file = Some("AppIcon".to_string());
            }
        }

        Ok(())
    }

    /// Copies the main Mach-O executable into the bundle and marks it executable on Unix.
    pub fn stage_bundle_executable(&mut self, source_binary: &Path) -> Result<()> {
        let target_name = if let Some(ref exe) = self.plist.executable_name {
            crate::codesign::bundle::validate_bundle_executable_name(exe)?;
            exe.clone()
        } else {
            let file_name = source_binary
                .file_name()
                .and_then(|n| n.to_str())
                .with_context(|| format!("Invalid binary path: {}", source_binary.display()))?;
            crate::codesign::bundle::validate_bundle_executable_name(file_name)?;
            file_name.to_string()
        };

        let exe_dir = self.bundle_executable_dir();
        std::fs::create_dir_all(&exe_dir)
            .with_context(|| format!("Failed creating executable dir {}", exe_dir.display()))?;
        let destination = exe_dir.join(&target_name);
        std::fs::copy(source_binary, &destination).with_context(|| {
            format!(
                "Failed copying executable {} -> {}",
                source_binary.display(),
                destination.display()
            )
        })?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&destination, std::fs::Permissions::from_mode(0o755))
                .with_context(|| {
                    format!(
                        "Failed setting executable permissions on {}",
                        destination.display()
                    )
                })?;
        }

        if self.plist.executable_name.is_none() {
            self.plist.executable_name = Some(target_name);
        }

        Ok(())
    }

    /// Copies a single resource file to a validated relative path inside the bundle resources directory.
    pub fn add_resource_file(&self, source: &Path, relative_dest: &Path) -> Result<()> {
        let dest = self.resolve_resource_dest(relative_dest, false)?;
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent).with_context(|| {
                format!(
                    "Failed creating resource parent directory {}",
                    parent.display()
                )
            })?;
        }
        std::fs::copy(source, &dest).with_context(|| {
            format!(
                "Failed copying resource {} -> {}",
                source.display(),
                dest.display()
            )
        })?;
        Ok(())
    }

    /// Recursively copies a resource directory into the bundle resources directory.
    pub fn add_resource_dir(&self, source: &Path, relative_dest: &Path) -> Result<()> {
        let target = self.resolve_resource_dest(relative_dest, true)?;
        std::fs::create_dir_all(&target)
            .with_context(|| format!("Failed creating resource directory {}", target.display()))?;
        crorust_common::copy_dir_all(source, &target).with_context(|| {
            format!(
                "Failed copying resource directory {} -> {}",
                source.display(),
                target.display()
            )
        })?;
        Ok(())
    }

    fn resolve_resource_dest(&self, relative_dest: &Path, allow_root: bool) -> Result<PathBuf> {
        let sanitized = validate_relative_resource_path(relative_dest, allow_root)?;
        Ok(self.resources_dir().join(sanitized))
    }

    /// Embeds a `.framework` directory or `.dylib` file inside the bundle's `Frameworks/` directory.
    pub fn add_framework_or_dylib(&self, path: &Path) -> Result<()> {
        let file_name = path
            .file_name()
            .with_context(|| format!("Invalid library path: {}", path.display()))?;

        let fw_dir = self.frameworks_dir();
        std::fs::create_dir_all(&fw_dir).with_context(|| {
            format!("Failed creating Frameworks directory {}", fw_dir.display())
        })?;
        let dest = fw_dir.join(file_name);

        if path.is_dir() {
            crorust_common::copy_dir_all(path, &dest).with_context(|| {
                format!(
                    "Failed copying framework {} -> {}",
                    path.display(),
                    dest.display()
                )
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                for entry in walkdir::WalkDir::new(&dest).follow_links(false) {
                    let entry = entry.with_context(|| {
                        format!(
                            "Failed walking copied framework directory {}",
                            dest.display()
                        )
                    })?;
                    if entry.file_type().is_file() && is_macho_file(entry.path()) {
                        let mut perms = entry
                            .metadata()
                            .with_context(|| {
                                format!(
                                    "Failed reading metadata for framework binary {}",
                                    entry.path().display()
                                )
                            })?
                            .permissions();
                        perms.set_mode(0o755);
                        std::fs::set_permissions(entry.path(), perms).with_context(|| {
                            format!(
                                "Failed setting 0o755 on framework binary {}",
                                entry.path().display()
                            )
                        })?;
                    }
                }
            }
        } else {
            std::fs::copy(path, &dest).with_context(|| {
                format!(
                    "Failed copying library {} -> {}",
                    path.display(),
                    dest.display()
                )
            })?;
            #[cfg(unix)]
            if is_macho_file(&dest) {
                use std::os::unix::fs::PermissionsExt;
                let mut perms = std::fs::metadata(&dest)
                    .with_context(|| format!("Failed reading metadata for {}", dest.display()))?
                    .permissions();
                perms.set_mode(0o755);
                std::fs::set_permissions(&dest, perms).with_context(|| {
                    format!("Failed setting 0o755 on library {}", dest.display())
                })?;
            }
        }
        Ok(())
    }

    /// Validates and embeds a CMS-signed `.provisionprofile` or `.mobileprovision` file,
    /// extracting its resolved entitlements, authorized certificates, and team identifiers.
    pub fn write_embedded_provisioning_profile(&mut self, profile_cms_bytes: &[u8]) -> Result<()> {
        anyhow::ensure!(
            (profile_cms_bytes.len() as u64)
                <= crate::codesign::bundle::MAX_PROVISIONING_PROFILE_BYTES,
            "Provisioning profile exceeds maximum allowed size ({} bytes)",
            crate::codesign::bundle::MAX_PROVISIONING_PROFILE_BYTES
        );
        crorust_common::crypto::cms::verify_cms_signed_data(profile_cms_bytes, None)
            .context("Provisioning profile CMS signature verification failed")?;

        // Apple Developer Portal `.mobileprovision` CMS envelopes use BER (often with
        // indefinite-length encodings), which strict DER decoding rejects.
        let raw_xml = extract_cms_ber_encapsulated_content(profile_cms_bytes)
            .context("Failed extracting XML plist from provisioning profile CMS envelope")?;
        anyhow::ensure!(
            (raw_xml.len() as u64) <= crate::codesign::bundle::MAX_PROVISIONING_PROFILE_BYTES,
            "Extracted provisioning profile XML plist exceeds maximum allowed size ({} bytes)",
            crate::codesign::bundle::MAX_PROVISIONING_PROFILE_BYTES
        );

        let parsed_profile: plist::Value = plist::from_bytes(&raw_xml)
            .context("Failed to parse embedded mobileprovision plist")?;

        let dict = parsed_profile
            .as_dictionary()
            .context("Provisioning profile root is not a dictionary")?;

        if let Some(exp) = dict.get("ExpirationDate").and_then(|v| v.as_date()) {
            let exp_time: std::time::SystemTime = exp.into();
            anyhow::ensure!(
                exp_time > std::time::SystemTime::now(),
                "Provisioning profile has expired"
            );
        }

        self.profile_dev_certs = dict
            .get("DeveloperCertificates")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_data().map(|d| d.to_vec()))
                    .collect()
            });
        self.profile_team_ids = dict
            .get("TeamIdentifier")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_string().map(|s| s.to_string()))
                    .collect()
            });

        let bundle_id = self
            .plist
            .bundle_identifier
            .as_deref()
            .filter(|s| !s.is_empty())
            .context(
                "PropertyList missing CFBundleIdentifier before embedding provisioning profile",
            )?;

        let mut entitlements = dict
            .get("Entitlements")
            .context("Missing Entitlements key in provisioning profile")?
            .clone();
        resolve_profile_entitlements(&mut entitlements, bundle_id)?;

        // Ad-Hoc distribution profiles also list `ProvisionedDevices`; development
        // profiles are distinguished by `get-task-allow` (iOS) or
        // `com.apple.security.get-task-allow` (macOS) set to `true` in Entitlements.
        self.is_development = entitlements.as_dictionary().is_some_and(|ent_dict| {
            ent_dict
                .get("get-task-allow")
                .and_then(|v| v.as_boolean())
                .unwrap_or(false)
                || ent_dict
                    .get("com.apple.security.get-task-allow")
                    .and_then(|v| v.as_boolean())
                    .unwrap_or(false)
        });
        self.entitlements = Some(entitlements);

        let out_path = match self.platform {
            DarwinPlatform::MacOs => self.contents_dir().join("embedded.provisionprofile"),
            DarwinPlatform::Ios => self.appdir.join("embedded.mobileprovision"),
        };
        if let Some(parent) = out_path.parent() {
            std::fs::create_dir_all(parent).with_context(|| {
                format!(
                    "Failed creating provisioning profile parent directory {}",
                    parent.display()
                )
            })?;
        }
        std::fs::write(&out_path, profile_cms_bytes).with_context(|| {
            format!("Failed writing provisioning profile {}", out_path.display())
        })?;
        Ok(())
    }

    /// Replaces the bundle's code-signing entitlements dictionary.
    pub fn set_entitlements(&mut self, entitlements: Value) {
        self.entitlements = Some(entitlements);
    }

    /// Overlays caller-provided entitlements onto any entitlements already populated from an
    /// embedded provisioning profile, preserving resolved `application-identifier` and
    /// `com.apple.developer.team-identifier` keys unless explicitly overridden by `caller_ent`.
    pub fn overlay_entitlements(&mut self, caller_ent: Value) {
        match (&mut self.entitlements, caller_ent) {
            (Some(Value::Dictionary(profile_dict)), Value::Dictionary(caller_dict)) => {
                for (k, v) in caller_dict {
                    profile_dict.insert(k, v);
                }
            }
            (_, other) => {
                self.entitlements = Some(other);
            }
        }
        if let Some(gta) = self
            .entitlements
            .as_ref()
            .and_then(|v| v.as_dictionary())
            .and_then(|d| {
                d.get("get-task-allow")
                    .or_else(|| d.get("com.apple.security.get-task-allow"))
            })
            .and_then(plist::Value::as_boolean)
        {
            self.is_development = gta;
        }
    }

    /// Returns the currently configured code-signing entitlements, if any.
    pub fn entitlements(&self) -> Option<&Value> {
        self.entitlements.as_ref()
    }

    /// Returns `true` when development signing mode is active.
    pub fn is_development(&self) -> bool {
        self.is_development
    }

    fn main_executable_is_macho(&self) -> bool {
        let Some(exe_name) = self.plist.executable_name.as_deref() else {
            return false;
        };
        let exe_path = match self.platform {
            DarwinPlatform::MacOs => self.contents_dir().join("MacOS").join(exe_name),
            DarwinPlatform::Ios => self.appdir.join(exe_name),
        };
        is_macho_file(&exe_path)
    }

    /// Writes `Info.plist` (and `PkgInfo` on macOS) and signs the bundle without a TSA callback.
    pub fn seal_and_sign(&self, signer: Option<IdentityKeypair>) -> Result<()> {
        self.seal_and_sign_with_tsa(signer, None)
    }

    /// Writes `Info.plist` (and `PkgInfo` on macOS) and signs the bundle with an optional RFC 3161 TSA callback.
    pub fn seal_and_sign_with_tsa(
        &self,
        signer: Option<IdentityKeypair>,
        tsa_client: Option<TsaTransportCallback<'_>>,
    ) -> Result<()> {
        let contents = self.contents_dir();
        std::fs::create_dir_all(&contents)
            .with_context(|| format!("Failed creating bundle directory {}", contents.display()))?;

        let plist_path = match self.platform {
            DarwinPlatform::MacOs => contents.join("Info.plist"),
            DarwinPlatform::Ios => self.appdir.join("Info.plist"),
        };
        self.plist.write_to_file(&plist_path)?;

        if matches!(self.platform, DarwinPlatform::MacOs) {
            let pkg_info = contents.join("PkgInfo");
            std::fs::write(&pkg_info, b"APPL????")
                .with_context(|| format!("Failed writing PkgInfo at {}", pkg_info.display()))?;
        }

        let has_identity = signer.is_some();
        anyhow::ensure!(
            self.main_executable_is_macho(),
            "Bundle main executable `{}` is not a valid Mach-O binary; cannot seal/sign bundle",
            self.appdir.display()
        );

        if let Some(ref identity) = signer {
            if let Some(ref dev_certs) = self.profile_dev_certs {
                if !dev_certs.is_empty() {
                    let leaf_der = &identity.certificate_chain_der()[0];
                    anyhow::ensure!(
                        dev_certs.iter().any(|c| c.as_slice() == leaf_der.as_slice()),
                        "Signing certificate is not listed in embedded provisioning profile DeveloperCertificates"
                    );
                }
            }
            if let Some(ref teams) = self.profile_team_ids {
                if !teams.is_empty() {
                    let signer_team =
                        crate::codesign::requirements::extract_team_id_from_signer(identity);
                    anyhow::ensure!(
                        signer_team
                            .as_deref()
                            .is_some_and(|t| teams.iter().any(|pt| pt == t)),
                        "Signing certificate TeamIdentifier ({signer_team:?}) does not match provisioning profile TeamIdentifier ({teams:?})"
                    );
                }
            }
            let bundle_id = self
                .plist
                .bundle_identifier
                .as_deref()
                .context("Cannot sign Darwin bundle without CFBundleIdentifier")?;

            tracing::info!(
                bundle = %self.appdir.display(),
                bundle_id = %bundle_id,
                development = self.is_development,
                "Signing Darwin AppBundle"
            );
        } else {
            tracing::info!(
                bundle = %self.appdir.display(),
                "Applying ad-hoc code signature for Apple Silicon / Simulator compatibility"
            );
        }

        let hardened_runtime = matches!(self.platform, DarwinPlatform::MacOs) && has_identity;
        let opts = BundleSignOptions {
            signer: signer.as_ref(),
            entitlements: self.entitlements.as_ref(),
            hardened_runtime,
        };
        sign_bundle(&self.appdir, &opts, tsa_client)?;

        Ok(())
    }

    /// Signs a UDIF `.dmg` archive using this bundle's `CFBundleIdentifier` and signing mode.
    pub fn sign_dmg_archive(&self, path: &Path, signer: &IdentityKeypair) -> Result<()> {
        self.sign_dmg_archive_with_tsa(path, signer, None)
    }

    /// Signs a UDIF `.dmg` archive with an optional RFC 3161 TSA callback.
    pub fn sign_dmg_archive_with_tsa(
        &self,
        path: &Path,
        signer: &IdentityKeypair,
        tsa_client: Option<TsaTransportCallback<'_>>,
    ) -> Result<()> {
        let bundle_id = self
            .plist
            .bundle_identifier
            .as_deref()
            .context("CFBundleIdentifier must be set before signing DMG")?;
        crate::dmg::sign_disk_image_with_tsa(
            path,
            signer,
            bundle_id,
            self.is_development,
            tsa_client,
        )
    }
}

fn validate_bundle_stem<'a>(name: &'a str, label: &str) -> Result<&'a str> {
    let stem = name.strip_suffix(".app").unwrap_or(name);
    crate::codesign::bundle::validate_single_path_component(stem, label)?;
    Ok(stem)
}

fn resolve_profile_entitlements(entitlements: &mut plist::Value, bundle_id: &str) -> Result<()> {
    anyhow::ensure!(
        !bundle_id.is_empty() && !bundle_id.contains('*'),
        "Invalid CFBundleIdentifier `{bundle_id}`"
    );
    let Some(dict) = entitlements.as_dictionary_mut() else {
        return Ok(());
    };
    for key in ["application-identifier", "com.apple.application-identifier"] {
        let Some(raw_val) = dict.get(key).and_then(|v| v.as_string()).map(str::to_owned) else {
            continue;
        };
        let Some((team_id, id_pattern)) = raw_val.split_once('.') else {
            anyhow::bail!("Malformed `{key}` entitlement `{raw_val}` (missing TEAMID prefix)");
        };
        anyhow::ensure!(
            !team_id.is_empty(),
            "Malformed `{key}` entitlement `{raw_val}` (empty TEAMID)"
        );
        let resolved = if id_pattern == "*" {
            format!("{team_id}.{bundle_id}")
        } else if let Some(prefix) = id_pattern.strip_suffix(".*") {
            // Apple AMFI treats the dot before `*` as a literal required dot:
            // `TEAMID.com.example.*` matches `com.example.foo`, NOT `com.example`.
            anyhow::ensure!(
                !prefix.is_empty()
                    && bundle_id.starts_with(&format!("{prefix}."))
                    && bundle_id.len() > prefix.len() + 1,
                "Provisioning profile `{key}` pattern `{raw_val}` does not match CFBundleIdentifier `{bundle_id}`"
            );
            format!("{team_id}.{bundle_id}")
        } else {
            anyhow::ensure!(
                id_pattern == bundle_id,
                "Provisioning profile `{key}` (`{raw_val}`) does not match CFBundleIdentifier `{bundle_id}`"
            );
            raw_val
        };
        anyhow::ensure!(
            !resolved.contains('*'),
            "Resolved `{key}` entitlement `{resolved}` still contains wildcard `*`"
        );
        dict.insert(key.to_string(), plist::Value::String(resolved));
    }
    Ok(())
}

fn validate_relative_resource_path(relative_dest: &Path, allow_root: bool) -> Result<PathBuf> {
    if allow_root
        && relative_dest
            .components()
            .all(|c| matches!(c, std::path::Component::CurDir))
    {
        return Ok(PathBuf::new());
    }
    anyhow::ensure!(
        !relative_dest.is_absolute()
            && !relative_dest
                .to_str()
                .is_some_and(|s| s.starts_with('/') || s.starts_with('\\')),
        "Bundle resource destination must be relative, got `{}`",
        relative_dest.display()
    );
    let normalized =
        crorust_common::normalize_zip_entry_path(relative_dest).with_context(|| {
            format!(
                "Invalid relative bundle resource path: {}",
                relative_dest.display()
            )
        })?;
    Ok(PathBuf::from(normalized))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resource_dest_rejects_path_traversal() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let src_file = tmp.path().join("asset.txt");
        std::fs::write(&src_file, b"hello")?;
        let src_dir = tmp.path().join("dir_src");
        std::fs::create_dir_all(&src_dir)?;
        std::fs::write(src_dir.join("nested.txt"), b"nested")?;

        let plist = DarwinPropertyList {
            bundle_name: Some("GuardApp".to_string()),
            bundle_identifier: Some("com.example.guard".to_string()),
            ..Default::default()
        };
        let director = AppBundleDirector::new(tmp.path(), plist)?;

        for bad in ["../escape.txt", "sub/../../escape.txt", "/abs/path.txt", ""] {
            assert!(
                director
                    .add_resource_file(&src_file, Path::new(bad))
                    .is_err(),
                "add_resource_file must reject `{bad}`"
            );
        }
        assert!(director
            .add_resource_file(&src_file, Path::new("."))
            .is_err());

        for bad in ["../escape_dir", "a/../../escape_dir", "/abs/dir"] {
            assert!(
                director.add_resource_dir(&src_dir, Path::new(bad)).is_err(),
                "add_resource_dir must reject `{bad}`"
            );
        }

        // Valid relative destinations succeed and stay inside Contents/Resources.
        director.add_resource_file(&src_file, Path::new("sub/asset.txt"))?;
        assert!(director.resources_dir().join("sub/asset.txt").is_file());

        director.add_resource_dir(&src_dir, Path::new("."))?;
        assert!(director.resources_dir().join("nested.txt").is_file());

        Ok(())
    }
}
