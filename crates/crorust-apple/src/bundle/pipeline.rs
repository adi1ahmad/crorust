use crate::bundle::AppleBundleContainer;
use crate::plist::DarwinPropertyList;
use anyhow::{Context, Result};
use crorust_common::crypto::cms::TsaTransportCallback;
use crorust_common::identity_keypair::IdentityKeypair;
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};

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

#[derive(Clone, Debug, Default)]
pub struct DarwinPackageOptions<'a> {
    pub development_signing: Option<bool>,
    pub icon_cache_dir: Option<&'a Path>,
    pub provisioning_profile_bytes: Option<&'a [u8]>,
    pub extra_resources: &'a [(&'a Path, &'a Path)],
    pub entitlements: Option<plist::Value>,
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
    let mut bundle = AppleBundleContainer::new(spec.output_dir, metadata).with_context(|| {
        format!(
            "failed to initialize Darwin app bundle at {}",
            spec.output_dir.display()
        )
    })?;

    if let Some(cache_dir) = opts.icon_cache_dir {
        bundle.set_icon_cache_dir(cache_dir);
    }
    if let Some(is_dev) = opts.development_signing {
        bundle.set_development_signing(is_dev);
    }
    if let Some(ref entitlements) = opts.entitlements {
        bundle.set_entitlements(entitlements.clone());
    }

    bundle
        .stage_executable_binary(spec.executable_binary)
        .with_context(|| {
            format!(
                "failed to add executable `{}` to bundle",
                spec.executable_binary.display()
            )
        })?;

    if let Some(icon) = spec.icon_path {
        bundle
            .attach_application_icon(icon)
            .with_context(|| format!("failed to add icon `{}` to bundle", icon.display()))?;
    }

    for framework in spec.frameworks {
        bundle.stage_library(framework).with_context(|| {
            format!(
                "failed to add framework `{}` to bundle",
                framework.display()
            )
        })?;
    }

    for (src, rel_dest) in opts.extra_resources {
        bundle.install_resource_file(src, rel_dest)?;
    }

    if let Some(profile_bytes) = opts.provisioning_profile_bytes {
        bundle.install_provisioning_profile(profile_bytes)?;
    } else if let Some(profile_path) = spec.provisioning_profile {
        let profile_bytes = std::fs::read(profile_path).with_context(|| {
            format!(
                "failed reading provisioning profile `{}`",
                profile_path.display()
            )
        })?;
        bundle.install_provisioning_profile(&profile_bytes)?;
    }

    bundle
        .finalize_bundle_with_tsa(spec.signing_identity.cloned(), tsa_client)
        .context("failed to codesign and finalize Darwin app bundle")?;

    let appdir = bundle.bundle_appdir().to_path_buf();

    let mut hasher = Sha256::new();
    let mut total_size = 0u64;
    let mut buffer = [0u8; 131072];

    let mut entries: Vec<(String, PathBuf, bool)> = Vec::new();
    for entry in walkdir::WalkDir::new(&appdir).follow_links(false) {
        let entry = entry.with_context(|| {
            format!(
                "failed walking Darwin bundle directory `{}`",
                appdir.display()
            )
        })?;
        let ft = entry.file_type();
        if ft.is_file() || ft.is_symlink() {
            let path = entry.into_path();
            let rel = path.strip_prefix(&appdir).unwrap_or(&path);
            let normalized = rel.to_string_lossy().replace('\\', "/");
            entries.push((normalized, path, ft.is_symlink()));
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    for (normalized, path, is_symlink) in entries {
        if is_symlink {
            hasher.update(b"L");
            hasher.update(normalized.as_bytes());
            hasher.update([0u8]);
            let target = std::fs::read_link(&path).with_context(|| {
                format!("failed reading symlink `{}` for hashing", path.display())
            })?;
            let target_norm = target.to_string_lossy().replace('\\', "/");
            hasher.update(target_norm.as_bytes());
            hasher.update([0u8]);
            continue;
        }
        hasher.update(b"F");
        hasher.update(normalized.as_bytes());
        hasher.update([0u8]);
        let mut f = std::fs::File::open(&path).with_context(|| {
            format!(
                "failed opening bundled file `{}` for hashing",
                path.display()
            )
        })?;
        total_size += f.metadata()?.len();
        loop {
            let n = f.read(&mut buffer).with_context(|| {
                format!(
                    "failed reading bundled file `{}` for hashing",
                    path.display()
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
    })
}
