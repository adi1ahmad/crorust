use super::manifest::WindowsPackageManifestDocument;
use super::msix_container::WindowsPackageContainer;
use anyhow::{Context, Result};
use crorust_common::crypto::cms::TsaTransportCallback;
use crorust_common::identity_keypair::IdentityKeypair;
use crorust_common::{ArchiveEntryOptions, BuildWarning};
use std::path::Path;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowsPayloadEntry {
    pub relative_path: String,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct WindowsPackageSpec<'a> {
    pub manifest: &'a WindowsPackageManifestDocument,
    pub payload_files: &'a [WindowsPayloadEntry],
    pub resource_index: Option<&'a [u8]>,
    pub signing_identity: &'a IdentityKeypair,
    pub output_path: &'a Path,
}

impl<'a> WindowsPackageSpec<'a> {
    pub fn new(
        manifest: &'a WindowsPackageManifestDocument,
        payload_files: &'a [WindowsPayloadEntry],
        signing_identity: &'a IdentityKeypair,
        output_path: &'a Path,
    ) -> Self {
        Self {
            manifest,
            payload_files,
            resource_index: None,
            signing_identity,
            output_path,
        }
    }

    pub fn with_resource_index(mut self, resource_index: Option<&'a [u8]>) -> Self {
        self.resource_index = resource_index;
        self
    }
}

#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct WindowsPackageOptions<'a> {
    pub streaming_files: &'a [(&'a Path, String)],
    pub assets_dirs: &'a [&'a Path],
    pub icon_path: Option<&'a Path>,
    pub icon_cache_dir: Option<&'a Path>,
    pub release_mode: Option<bool>,
}

#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct UnifiedWindowsPackageSpec<'a> {
    pub manifest: &'a WindowsPackageManifestDocument,
    pub payload_files: &'a [WindowsPayloadEntry],
    pub streaming_files: &'a [(&'a Path, String)],
    pub assets_dirs: &'a [&'a Path],
    pub icon_path: Option<&'a Path>,
    pub icon_cache_dir: Option<&'a Path>,
    pub resource_index: Option<&'a [u8]>,
    pub target_arch: Option<&'a str>,
    pub default_executable: Option<&'a str>,
    pub release_mode: bool,
    pub signing_identity: Option<&'a IdentityKeypair>,
    pub output_path: &'a Path,
}

impl<'a> UnifiedWindowsPackageSpec<'a> {
    pub fn new(manifest: &'a WindowsPackageManifestDocument, output_path: &'a Path) -> Self {
        Self {
            manifest,
            payload_files: &[],
            streaming_files: &[],
            assets_dirs: &[],
            icon_path: None,
            icon_cache_dir: None,
            resource_index: None,
            target_arch: None,
            default_executable: None,
            release_mode: true,
            signing_identity: None,
            output_path,
        }
    }
}

#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct WindowsRepackageSpec<'a> {
    pub msix_path: &'a Path,
    pub updated_binaries: &'a [(&'a Path, String)],
    pub signing_identity: Option<&'a IdentityKeypair>,
    pub compress: bool,
}

impl<'a> WindowsRepackageSpec<'a> {
    pub fn new(msix_path: &'a Path, updated_binaries: &'a [(&'a Path, String)]) -> Self {
        Self {
            msix_path,
            updated_binaries,
            signing_identity: None,
            compress: true,
        }
    }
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
    let unified = UnifiedWindowsPackageSpec {
        manifest: spec.manifest,
        payload_files: spec.payload_files,
        streaming_files: opts.streaming_files,
        assets_dirs: opts.assets_dirs,
        icon_path: opts.icon_path,
        icon_cache_dir: opts.icon_cache_dir,
        resource_index: spec.resource_index,
        target_arch: None,
        default_executable: None,
        release_mode: opts.release_mode.unwrap_or(true),
        signing_identity: Some(spec.signing_identity),
        output_path: spec.output_path,
    };
    assemble_windows_package_unified(&unified, tsa_client)
}

pub fn assemble_windows_package_unified(
    spec: &UnifiedWindowsPackageSpec<'_>,
    tsa_client: Option<TsaTransportCallback<'_>>,
) -> Result<PackageOutputDescriptor> {
    if let Some(parent) = spec
        .output_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent).with_context(|| {
            format!(
                "failed to create output parent directory {}",
                parent.display()
            )
        })?;
    }

    let mut warnings = Vec::new();
    let signing_key = match spec.signing_identity {
        Some(signer) => signer.clone(),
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

    let mut manifest = spec.manifest.clone();
    if let (Some(arch), Some(exe)) = (spec.target_arch, spec.default_executable) {
        manifest.normalize_for_target(arch, exe)?;
    }

    let alg = super::block_map::MsixDigestAlgorithm::from_signer(&signing_key);
    let mut msix = WindowsPackageContainer::new_with_algorithm(
        spec.output_path.to_path_buf(),
        manifest,
        spec.release_mode,
        alg,
    )
    .with_context(|| {
        format!(
            "failed to initialize MSIX container at {}",
            spec.output_path.display()
        )
    })?;

    if let Some(cache_dir) = spec.icon_cache_dir {
        msix.set_icon_cache_dir(cache_dir.to_path_buf());
    }
    for asset_dir in spec.assets_dirs {
        if asset_dir.is_dir() {
            msix.add_assets_dir(asset_dir, Path::new("assets"))?;
        }
    }
    for (src_path, archive_rel) in spec.streaming_files {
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

    if let Some(icon) = spec.icon_path {
        msix.embed_application_icon(icon)?;
    }

    if let Some(pri_bytes) = spec.resource_index {
        msix.add_pri(pri_bytes)
            .context("failed to write resources.pri to MSIX")?;
    }

    let (sha256_hex, file_size_bytes) = msix
        .finalize_package_with_digest(Some(signing_key), tsa_client)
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
        warnings,
    })
}

pub fn repackage_windows_binaries(
    spec: &WindowsRepackageSpec<'_>,
    tsa_client: Option<TsaTransportCallback<'_>>,
) -> Result<PackageOutputDescriptor> {
    WindowsPackageContainer::repackage_binaries_with_tsa(
        spec.msix_path,
        spec.updated_binaries,
        spec.signing_identity.cloned(),
        spec.compress,
        tsa_client,
    )
}
