use crate::bundle::AppBundleDirector;
use crate::plist::DarwinPropertyList;
use anyhow::{Context, Result};
use crorust_common::crypto::cms::TsaTransportCallback;
use crorust_common::identity_keypair::IdentityKeypair;
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::Path;

/// Inputs describing a Darwin `.app` bundle to assemble and sign.
#[non_exhaustive]
#[derive(Clone, Debug)]
pub struct DarwinPackageSpec<'a> {
    /// Human-readable bundle stem (used if `metadata.bundle_name` is unset).
    pub bundle_name: &'a str,
    /// Path to the main Mach-O executable binary to stage into the bundle.
    pub executable_binary: &'a Path,
    /// Property list metadata written to `Info.plist`.
    pub metadata: DarwinPropertyList,
    /// Optional path to a source PNG icon converted into ICNS (macOS) or PNG icons (iOS).
    pub icon_path: Option<&'a Path>,
    /// Frameworks or dynamic libraries to copy into `Frameworks/`.
    pub frameworks: &'a [&'a Path],
    /// Optional path to a `.provisionprofile` or `.mobileprovision` file.
    pub provisioning_profile: Option<&'a Path>,
    /// Directory where `<bundle_name>.app` will be created or updated.
    pub output_dir: &'a Path,
    /// Optional signing identity (uses ad-hoc signing when `None`).
    pub signing_identity: Option<&'a IdentityKeypair>,
}

impl<'a> DarwinPackageSpec<'a> {
    /// Creates a new `DarwinPackageSpec` with required fields and empty optional fields.
    pub fn new(
        bundle_name: &'a str,
        executable_binary: &'a Path,
        metadata: DarwinPropertyList,
        output_dir: &'a Path,
    ) -> Self {
        Self {
            bundle_name,
            executable_binary,
            metadata,
            icon_path: None,
            frameworks: &[],
            provisioning_profile: None,
            output_dir,
            signing_identity: None,
        }
    }

    /// Sets the optional source icon PNG path.
    pub fn with_icon_path(mut self, icon_path: Option<&'a Path>) -> Self {
        self.icon_path = icon_path;
        self
    }

    /// Sets additional frameworks or dynamic libraries to embed inside the bundle.
    pub fn with_frameworks(mut self, frameworks: &'a [&'a Path]) -> Self {
        self.frameworks = frameworks;
        self
    }

    /// Sets the optional provisioning profile file path.
    pub fn with_provisioning_profile(mut self, provisioning_profile: Option<&'a Path>) -> Self {
        self.provisioning_profile = provisioning_profile;
        self
    }

    /// Sets the optional code-signing identity (defaults to ad-hoc signing when `None`).
    pub fn with_signing_identity(mut self, signing_identity: Option<&'a IdentityKeypair>) -> Self {
        self.signing_identity = signing_identity;
        self
    }
}

/// Optional behavioral flags and overrides for [`assemble_darwin_package_with_options`].
#[non_exhaustive]
#[derive(Clone, Debug, Default)]
pub struct DarwinPackageOptions<'a> {
    /// Overrides the development signing mode inferred from any provisioning profile.
    pub development_signing: Option<bool>,
    /// Optional cache directory for intermediate resized icon PNGs.
    pub icon_cache_dir: Option<&'a Path>,
    /// Raw CMS-signed provisioning profile bytes (takes precedence over `spec.provisioning_profile`).
    pub provisioning_profile_bytes: Option<&'a [u8]>,
    /// Additional `(source, relative_dest)` resource files to copy into the bundle.
    pub extra_resources: &'a [(&'a Path, &'a Path)],
    /// Caller-supplied entitlements overlaid on top of profile-derived entitlements.
    pub entitlements: Option<plist::Value>,
    /// When true, opens an existing `.app` via `open_or_new` and reuses cached icons
    /// instead of wiping and re-rasterizing the bundle (unifies full + incremental builds).
    pub incremental_reuse: bool,
}

impl<'a> DarwinPackageOptions<'a> {
    /// Overrides development signing mode.
    pub fn with_development_signing(mut self, dev: Option<bool>) -> Self {
        self.development_signing = dev;
        self
    }

    /// Sets the icon resize cache directory.
    pub fn with_icon_cache_dir(mut self, dir: Option<&'a Path>) -> Self {
        self.icon_cache_dir = dir;
        self
    }

    /// Supplies raw CMS-signed provisioning profile bytes directly.
    pub fn with_provisioning_profile_bytes(mut self, bytes: Option<&'a [u8]>) -> Self {
        self.provisioning_profile_bytes = bytes;
        self
    }

    /// Sets extra `(source, relative_dest)` resource files to copy into the bundle.
    pub fn with_extra_resources(mut self, extra: &'a [(&'a Path, &'a Path)]) -> Self {
        self.extra_resources = extra;
        self
    }

    /// Sets caller entitlements to overlay onto any provisioning-profile entitlements.
    pub fn with_entitlements(mut self, entitlements: Option<plist::Value>) -> Self {
        self.entitlements = entitlements;
        self
    }

    /// Enables or disables incremental bundle and icon reuse.
    pub fn with_incremental_reuse(mut self, incremental_reuse: bool) -> Self {
        self.incremental_reuse = incremental_reuse;
        self
    }
}

pub use crorust_common::PackageOutputDescriptor;

/// Assembles and signs a Darwin `.app` bundle using default packaging options.
pub fn assemble_darwin_package(spec: &DarwinPackageSpec) -> Result<PackageOutputDescriptor> {
    assemble_darwin_package_with_options(spec, &DarwinPackageOptions::default(), None)
}

/// Assembles and signs a Darwin `.app` bundle with custom options and an optional RFC 3161 TSA callback.
pub fn assemble_darwin_package_with_options(
    spec: &DarwinPackageSpec,
    opts: &DarwinPackageOptions,
    tsa_client: Option<TsaTransportCallback<'_>>,
) -> Result<PackageOutputDescriptor> {
    let mut metadata = spec.metadata.clone();
    if metadata.bundle_name.is_none() && !spec.bundle_name.is_empty() {
        metadata.bundle_name = Some(spec.bundle_name.to_string());
    }
    let mut bundle = if opts.incremental_reuse {
        AppBundleDirector::open_or_new(spec.output_dir, metadata)
    } else {
        AppBundleDirector::new(spec.output_dir, metadata)
    }
    .with_context(|| {
        format!(
            "failed to initialize Darwin app bundle at {}",
            spec.output_dir.display()
        )
    })?;

    if let Some(cache_dir) = opts.icon_cache_dir {
        bundle.set_icon_cache_dir(cache_dir);
    }

    // Install provisioning profile FIRST so profile-derived entitlements and team prefixes
    // are populated before overlaying caller entitlements and explicit development flags.
    if let Some(profile_bytes) = opts.provisioning_profile_bytes {
        bundle.write_embedded_provisioning_profile(profile_bytes)?;
    } else if let Some(profile_path) = spec.provisioning_profile {
        let profile_bytes = crate::codesign::bundle::read_file_bounded(
            profile_path,
            crate::codesign::bundle::MAX_PROVISIONING_PROFILE_BYTES,
        )
        .with_context(|| {
            format!(
                "failed reading provisioning profile `{}`",
                profile_path.display()
            )
        })?;
        bundle.write_embedded_provisioning_profile(&profile_bytes)?;
    } else if opts.incremental_reuse {
        let stale_profile = if bundle.property_list().is_ios() {
            bundle.bundle_appdir().join("embedded.mobileprovision")
        } else {
            bundle.contents_dir().join("embedded.provisionprofile")
        };
        match std::fs::remove_file(&stale_profile) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "failed removing stale provisioning profile at {}",
                        stale_profile.display()
                    )
                });
            }
        }
    }

    if let Some(ref entitlements) = opts.entitlements {
        bundle.overlay_entitlements(entitlements.clone());
    }
    if let Some(is_dev) = opts.development_signing {
        bundle.set_development_signing(is_dev);
    }

    bundle
        .stage_bundle_executable(spec.executable_binary)
        .with_context(|| {
            format!(
                "failed to add executable `{}` to bundle",
                spec.executable_binary.display()
            )
        })?;

    if let Some(icon) = spec.icon_path {
        if opts.incremental_reuse
            && bundle.has_existing_icon()
            && bundle.existing_icon_is_fresh(icon)
        {
            bundle.register_existing_icons();
        } else {
            bundle
                .rasterize_and_attach_icon(icon)
                .with_context(|| format!("failed to add icon `{}` to bundle", icon.display()))?;
        }
    }

    for framework in spec.frameworks {
        bundle.add_framework_or_dylib(framework).with_context(|| {
            format!(
                "failed to add framework `{}` to bundle",
                framework.display()
            )
        })?;
    }

    for (src, rel_dest) in opts.extra_resources {
        bundle.add_resource_file(src, rel_dest)?;
    }

    // Remove any stale stapled CloudKit notarization ticket before re-signing so an
    // un-notarized or incremental rebuild never leaves an outdated ticket behind.
    let stale_ticket = bundle.contents_dir().join("CodeResources");
    match std::fs::remove_file(&stale_ticket) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err).with_context(|| {
                format!(
                    "failed removing stale stapled ticket at {}",
                    stale_ticket.display()
                )
            });
        }
    }

    bundle
        .seal_and_sign_with_tsa(spec.signing_identity.cloned(), tsa_client)
        .context("failed to codesign and finalize Darwin app bundle")?;

    let appdir = bundle.bundle_appdir().to_path_buf();
    let (resource_root, _, is_macos, _) = crate::codesign::bundle::resolve_bundle_root(&appdir)?;
    let exe_name = bundle
        .property_list()
        .executable_name
        .as_deref()
        .context("Bundle Info.plist missing CFBundleExecutable after finalization")?;

    let mut total_size = 0u64;
    for entry in walkdir::WalkDir::new(&appdir).follow_links(false) {
        let entry = entry.with_context(|| {
            format!(
                "failed walking Darwin bundle directory `{}`",
                appdir.display()
            )
        })?;
        if entry.file_type().is_file() {
            total_size += entry
                .metadata()
                .with_context(|| format!("failed reading metadata for {}", entry.path().display()))?
                .len();
        }
    }

    // [PERF-09]: Hash the sealed _CodeSignature/CodeResources and main Mach-O executable
    // with length-prefixed framing rather than re-reading the entire .app tree single-threaded.
    let code_resources_path = resource_root.join("_CodeSignature").join("CodeResources");
    let main_exe_path = if is_macos {
        resource_root.join("MacOS").join(exe_name)
    } else {
        resource_root.join(exe_name)
    };

    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 131072];
    for sealed_path in [&code_resources_path, &main_exe_path] {
        let rel = sealed_path.strip_prefix(&appdir).unwrap_or(sealed_path);
        let normalized = rel.to_string_lossy().replace('\\', "/");
        hasher.update(b"F");
        hasher.update((normalized.len() as u64).to_le_bytes());
        hasher.update(normalized.as_bytes());

        let mut f = std::fs::File::open(sealed_path).with_context(|| {
            format!(
                "failed opening sealed bundle file `{}` for hashing",
                sealed_path.display()
            )
        })?;
        let file_len = f
            .metadata()
            .with_context(|| format!("failed reading metadata for `{}`", sealed_path.display()))?
            .len();
        hasher.update(file_len.to_le_bytes());
        loop {
            let n = f.read(&mut buffer).with_context(|| {
                format!(
                    "failed reading sealed bundle file `{}` for hashing",
                    sealed_path.display()
                )
            })?;
            if n == 0 {
                break;
            }
            hasher.update(&buffer[..n]);
        }
    }
    let digest_hex = hex::encode(hasher.finalize());

    Ok(PackageOutputDescriptor {
        path: appdir,
        sha256: digest_hex,
        file_size_bytes: total_size,
        warnings: Vec::new(),
    })
}
