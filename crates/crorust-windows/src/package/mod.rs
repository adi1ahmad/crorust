pub mod block_map;
pub mod manifest;
pub mod msix_container;
pub mod msix_packager;
pub(crate) mod msix_zip;
pub mod opc;

pub use block_map::{
    deflate_blocks_full_flush, deflate_blocks_full_flush_with_algorithm, BlockRecord,
    MsixBlockMapBuilder, MsixBlockMapDescriptor, MsixDigestAlgorithm, BLOCK_SIZE,
    SHA256_HASH_METHOD, SHA384_HASH_METHOD,
};
pub use manifest::{
    extract_appx_manifest_publisher, ManifestApplicationCollection, ManifestApplicationEntry,
    ManifestCapability, ManifestDependencyCollection, ManifestResourceCollection,
    ManifestResourceLanguage, ManifestVisualElements, PackageDisplayProperties,
    PackageIdentityDescriptor, TargetPlatformFamilyConstraint, WindowsPackageManifestDocument,
};
pub use msix_container::{
    format_windows_x500_dn_from_cert_der, format_windows_x500_rdn_value, WindowsPackageContainer,
    EMBEDDED_DEBUG_CERTIFICATE_PEM,
};
pub use msix_packager::{
    assemble_windows_package, assemble_windows_package_unified,
    assemble_windows_package_with_options, repackage_windows_binaries, PackageOutputDescriptor,
    UnifiedWindowsPackageSpec, WindowsPackageOptions, WindowsPackageSpec, WindowsPayloadEntry,
    WindowsRepackageSpec,
};
pub use opc::{
    DefaultContentType, OpcContentTypesBuilder, OpcContentTypesManifest, OverrideContentType,
};

pub(crate) fn read_bounded_stream<R: std::io::Read>(
    reader: &mut R,
    part_name: &str,
    max_bytes: u64,
) -> anyhow::Result<Vec<u8>> {
    use std::io::Read as _;
    let mut bytes = Vec::new();
    reader
        .by_ref()
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    anyhow::ensure!(
        bytes.len() as u64 <= max_bytes,
        "{part_name} exceeds maximum allowed size ({max_bytes} bytes)"
    );
    Ok(bytes)
}

pub(crate) fn read_bounded_zip_entry<R: std::io::Read + std::io::Seek>(
    archive: &mut zip::ZipArchive<R>,
    name: &str,
    max_bytes: u64,
) -> anyhow::Result<Vec<u8>> {
    use anyhow::Context as _;
    let mut entry = archive
        .by_name(name)
        .with_context(|| format!("MSIX archive missing `{name}`"))?;
    read_bounded_stream(&mut entry, name, max_bytes)
}
