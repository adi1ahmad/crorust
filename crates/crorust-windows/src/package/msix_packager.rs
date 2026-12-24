use super::manifest::WindowsPackageManifestDocument;
use super::msix_container::WindowsPackageContainer;
use anyhow::{Context, Result};
use crorust_common::crypto::cms::TsaTransportCallback;
use crorust_common::identity_keypair::IdentityKeypair;
use crorust_common::ArchiveEntryOptions;
use std::path::Path;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowsPayloadEntry {
    pub relative_path: String,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct WindowsPackageSpec<'a> {
    pub manifest: &'a WindowsPackageManifestDocument,
    pub payload_files: &'a [WindowsPayloadEntry],
    pub resource_index: Option<&'a [u8]>,
    pub signing_identity: &'a IdentityKeypair,
    pub output_path: &'a Path,
}

#[derive(Clone, Debug, Default)]
pub struct WindowsPackageOptions<'a> {
    pub streaming_files: &'a [(&'a Path, String)],
    pub assets_dirs: &'a [&'a Path],
    pub icon_path: Option<&'a Path>,
    pub icon_cache_dir: Option<&'a Path>,
    pub release_mode: Option<bool>,
}

pub use crorust_common::PackageOutputDescriptor;

pub fn assemble_windows_package(spec: &WindowsPackageSpec) -> Result<PackageOutputDescriptor> {
    assemble_windows_package_with_options(spec, &WindowsPackageOptions::default(), None)
}

pub fn assemble_windows_package_with_options(
    spec: &WindowsPackageSpec,
    opts: &WindowsPackageOptions,
    tsa_client: Option<TsaTransportCallback<'_>>,
) -> Result<PackageOutputDescriptor> {
    if let Some(parent) = spec.output_path.parent() {
        std::fs::create_dir_all(parent).with_context(|| {
            format!(
                "failed to create output parent directory {}",
                parent.display()
            )
        })?;
    }

    let alg = super::block_map::MsixDigestAlgorithm::from_signer(spec.signing_identity);
    let release_mode = opts.release_mode.unwrap_or(true);
    let mut msix = WindowsPackageContainer::new_with_algorithm(
        spec.output_path.to_path_buf(),
        spec.manifest.clone(),
        release_mode,
        alg,
    )
    .with_context(|| {
        format!(
            "failed to initialize MSIX container at {}",
            spec.output_path.display()
        )
    })?;

    if let Some(cache_dir) = opts.icon_cache_dir {
        msix.set_icon_cache_dir(cache_dir.to_path_buf());
    }
    if let Some(icon) = opts.icon_path {
        msix.embed_application_icon(icon)?;
    }
    for asset_dir in opts.assets_dirs {
        if asset_dir.is_dir() {
            msix.add_assets_dir(asset_dir, Path::new("assets"))?;
        }
    }
    for (src_path, archive_rel) in opts.streaming_files {
        msix.embed_file(
            src_path,
            Path::new(archive_rel),
            ArchiveEntryOptions::Compressed,
        )
        .with_context(|| {
            format!(
                "failed to stream file '{}' as '{}' into MSIX",
                src_path.display(),
                archive_rel
            )
        })?;
    }

    for entry in spec.payload_files {
        let dest = Path::new(&entry.relative_path);
        msix.add_data(dest, &entry.data, ArchiveEntryOptions::Compressed)
            .with_context(|| format!("failed to add entry '{}' to MSIX", entry.relative_path))?;
    }

    if let Some(pri_bytes) = spec.resource_index {
        msix.add_pri(pri_bytes)
            .context("failed to write resources.pri to MSIX")?;
    }

    let (sha256_hex, file_size_bytes) = msix
        .finalize_package_with_digest(Some(spec.signing_identity.clone()), tsa_client)
        .with_context(|| {
            format!(
                "failed to seal and sign MSIX at {}",
                spec.output_path.display()
            )
        })?;

    Ok(PackageOutputDescriptor {
        path: spec.output_path.to_path_buf(),
        sha256: sha256_hex,
        file_size_bytes,
    })
}
