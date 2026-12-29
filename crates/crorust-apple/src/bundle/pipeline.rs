use crate::bundle::AppBundleDirector;
use crate::plist::DarwinPropertyList;
use anyhow::{Context, Result};
use crorust_common::crypto::cms::TsaTransportCallback;
use crorust_common::identity_keypair::IdentityKeypair;
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::Path;

#[derive(Clone, Debug)]
pub struct DarwinPackageSpec<'a> {
    pub bundle_name: &'a str,
    pub executable_binary: &'a Path,
    pub metadata: DarwinPropertyList,
    pub icon_path: Option<&'a Path>,
    pub frameworks: &'a [&'a Path],
    pub provisioning_profile: Option<&'a Path>,
    pub output_dir: &'a Path,
    pub signing_identity: Option<&'a IdentityKeypair>,
}

#[non_exhaustive]
#[derive(Clone, Debug, Default)]
pub struct DarwinPackageOptions<'a> {
    pub development_signing: Option<bool>,
    pub icon_cache_dir: Option<&'a Path>,
    pub provisioning_profile_bytes: Option<&'a [u8]>,
    pub extra_resources: &'a [(&'a Path, &'a Path)],
    pub entitlements: Option<plist::Value>,
    /// When true, opens an existing `.app` via `open_or_new` and reuses cached icons
    /// instead of wiping and re-rasterizing the bundle (unifies full + incremental builds).
    pub incremental_reuse: bool,
}

impl<'a> DarwinPackageOptions<'a> {
    pub fn with_development_signing(mut self, dev: Option<bool>) -> Self {
        self.development_signing = dev;
        self
    }

    pub fn with_icon_cache_dir(mut self, dir: Option<&'a Path>) -> Self {
        self.icon_cache_dir = dir;
        self
    }

    pub fn with_provisioning_profile_bytes(mut self, bytes: Option<&'a [u8]>) -> Self {
        self.provisioning_profile_bytes = bytes;
        self
    }

    pub fn with_extra_resources(mut self, extra: &'a [(&'a Path, &'a Path)]) -> Self {
        self.extra_resources = extra;
        self
    }

    pub fn with_entitlements(mut self, entitlements: Option<plist::Value>) -> Self {
        self.entitlements = entitlements;
        self
    }

    pub fn with_incremental_reuse(mut self, incremental_reuse: bool) -> Self {
        self.incremental_reuse = incremental_reuse;
        self
    }
}

pub use crorust_common::PackageOutputDescriptor;

pub fn assemble_darwin_package(spec: &DarwinPackageSpec) -> Result<PackageOutputDescriptor> {
    assemble_darwin_package_with_options(spec, &DarwinPackageOptions::default(), None)
}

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
        bundle
            .rasterize_and_attach_icon(icon)
            .with_context(|| format!("failed to add icon `{}` to bundle", icon.display()))?;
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
