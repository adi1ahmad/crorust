//! # crorust-windows: Pure-Rust Windows MSIX Packaging & Authenticode Engine
//!
//! Assembles Windows MSIX application packages conforming to ECMA-376 Open Packaging
//! Conventions (OPC), computes 64KB block maps, and applies Authenticode PKCS#7 signatures
//! without Windows SDK tools. The experimental MRM PRI compiler is opt-in behind the
//! `experimental-mrm` feature and is omitted from default MSIX assemblies.
//!
//! ```mermaid
//! flowchart TB
//!     subgraph Assembly["MSIX Container Assembly (OPC)"]
//!         Exe[Windows PE/COFF .exe] --> Cont[WindowsPackageContainer]
//!         Man[AppxManifest.xml] --> Cont
//!         CT["[Content_Types].xml"] --> Cont
//!         PRI["optional experimental resources.pri"] --> Cont
//!     end
//!
//!     subgraph Verification["Block Map & Hashing"]
//!         Cont --> BM["AppxBlockMap.xml<br/><i>64KB SHA-256 block hashes</i>"]
//!     end
//!
//!     subgraph Security["Authenticode Signing"]
//!         BM --> Auth["compute_authenticode_envelope<br/><i>PKCS#7 / CMS Signature</i>"]
//!         Key[RSA Key & X.509 Cert] --> Auth
//!         Auth --> P7X["AppxSignature.p7x"]
//!     end
//!
//!     P7X --> MSIX[Production .msix Package]
//! ```
//!
//! ## Core Modules
//! - `mrm` *(feature = `experimental-mrm`)*: Experimental Modern Resource Management (MRM) PRI file compiler.
//! - [`package`]: Open Packaging Conventions (OPC) container builder and 64KB block map engine.
//! - [`portable`]: Portable Windows executable packaging.
//! - [`security`]: Authenticode PKCS#7 signature construction and verification.
//! - [`manual`]: In-depth architectural guide for pure-Rust Windows MSIX packaging.
//!
//! Official Website: [crorust.com](https://crorust.com)

#![forbid(unsafe_code)]

pub mod manual {
    #![doc = include_str!("../docs/windows.md")]
}
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
mod readme_doctests {}
#[cfg(feature = "experimental-mrm")]
pub mod mrm;
pub mod package;
pub mod portable;
pub mod security;

#[cfg(feature = "experimental-mrm")]
pub use mrm::{AssetVariantRecord, MrmPriPackage, MrmPriPackageBuilder};
pub use package::{
    assemble_windows_package, assemble_windows_package_with_options, format_windows_x500_dn,
    format_windows_x500_rdn_value, BlockRecord, ManifestApplicationCollection,
    ManifestApplicationEntry, ManifestCapability, ManifestDependencyCollection,
    ManifestResourceCollection, ManifestResourceLanguage, ManifestVisualElements,
    MsixBlockMapBuilder, MsixBlockMapDescriptor, MsixDigestAlgorithm, OpcContentTypesBuilder,
    OpcContentTypesManifest, PackageDisplayProperties, PackageIdentityDescriptor,
    PackageOutputDescriptor, TargetPlatformFamilyConstraint, WindowsPackageContainer,
    WindowsPackageManifestDocument, WindowsPackageOptions, WindowsPackageSpec, WindowsPayloadEntry,
    BLOCK_SIZE, DEBUG_PEM, EMBEDDED_DEBUG_CERTIFICATE_PEM, SHA256_HASH_METHOD, SHA384_HASH_METHOD,
};
pub use security::{
    compute_authenticode_envelope, compute_authenticode_envelope_with_tsa,
    parse_authenticode_signature, read_p7x_from_archive, verify_msix_authenticity,
    verify_msix_authenticity_reader, verify_msix_integrity, verify_msix_integrity_reader,
    AuthenticodeDigests,
};
