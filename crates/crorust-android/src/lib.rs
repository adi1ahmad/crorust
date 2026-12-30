#![doc(
    html_logo_url = "https://raw.githubusercontent.com/adi1ahmad/crorust/main/crorust.png",
    html_favicon_url = "https://raw.githubusercontent.com/adi1ahmad/crorust/main/templates/crorust.ruxt/assets/icon_192.png"
)]

//! # crorust-android: Pure-Rust Android Packaging & Signing Engine
//!
//! Part of [crorust](https://crorust.com) · [crates.io](https://crates.io/crates/crorust-android) · [GitHub](https://github.com/adi1ahmad/crorust)
//!
//! Assembles Android Application Packages (`.apk`) and Android App Bundles (`.aab`)
//! without requiring the Android SDK, Gradle, `aapt2`, or `apksigner`.
//!
//! ```mermaid
//! flowchart TB
//!     subgraph Inputs["Compiler & Asset Inputs"]
//!         SO["libapp.so (Uncompressed Native Library)"]
//!         XML["AndroidManifest.xml (Plaintext XML)"]
//!         Res["Icons & Asset Files"]
//!     end
//!
//!     subgraph Protocols["Pure-Rust Protocol Encoders"]
//!         AXML["AXML Encoder<br/><i>Binary XML chunk stream</i>"]
//!         ARSC["ARSC Compiler<br/><i>Compiled resource table</i>"]
//!         Align["Boundary Aligner<br/><i>4KB / 16KB mmap page padding</i>"]
//!     end
//!
//!     subgraph Signing["APK Signature Scheme v2 / v3 / v3.1"]
//!         Merkle["Rayon Parallel Merkle Tree<br/><i>1MB chunk hashing</i>"]
//!         Block["APK Sig Block 42<br/><i>RSA / ECDSA signature</i>"]
//!     end
//!
//!     SO & XML & Res --> Protocols --> Signing --> APK[Production .apk]
//! ```
//!
//! ## Core Modules
//! - [`manifest`]: Binary XML (`AXML`) encoder, manifest merging, and DOM types.
//! - [`package`]: APK container assembly, boundary alignment, and APK Signature Scheme v2 / v3 / v3.1.
//! - [`protocol`]: Android binary chunk format primitives and string pool builders.
//! - [`resources`]: Resource table (`resources.arsc`) compiler and framework symbol catalogs.
//! - [`aab`]: Android App Bundle protocol buffer container generator.
//! - [`manual`]: In-depth architectural guide for pure-Rust Android packaging.
//!
//! Official Website: [crorust.com](https://crorust.com)

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::print_stdout, clippy::print_stderr))]

/// Android App Bundle (`.aab`) protobuf encoders, builder, and JAR v1 signer.
pub mod aab;
/// Android manifest DOM types, XML/AXML compiler, and AAR manifest merger.
pub mod manifest;
/// In-depth architectural manual for pure-Rust Android packaging.
pub mod manual {
    #![doc = include_str!("../docs/android.md")]
}
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
mod readme_doctests {}
/// APK container assembly, alignment verification, and v1/v2/v3/v3.1 signing.
pub mod package;
/// Low-level Android binary chunk stream and string pool builders.
pub mod protocol;
/// Resource table (`resources.arsc`) compiler, IR, qualifiers, and framework catalogs.
pub mod resources;
/// Shared Android ABI and version-code helpers.
pub mod utils;

pub use aab::Aab;
pub use manifest::{
    collect_aar_file_resources, collect_aar_strings, compile_manifest, compile_xml,
    compile_xml_with_symbols, merge_manifest_xml_str, merge_manifests, ActivityComponentDescriptor,
    AndroidApplicationDescriptor, AndroidCustomPermissionDescriptor, AndroidFeatureDescriptor,
    AndroidIntentFilterDataDescriptor, AndroidIntentFilterDescriptor, AndroidMetaDataDescriptor,
    AndroidPermissionDescriptor, AndroidProviderDescriptor, AndroidSdkDescriptor,
    AndroidUsesLibraryDescriptor, AndroidXmlManifestDescriptor,
};
pub use package::{
    assemble_android_package, assemble_android_package_full, build_axml_tree,
    compute_apk_digest_parallel, compute_apk_digests_parallel, find_entry_point,
    inspect_signing_block_envelope, read_signed_data_payload, read_v2_signature_block,
    read_v3_signature_block, repackage_android_libraries, sign_apk_file, sign_apk_with_options,
    verify_apk_authenticity, verify_apk_authenticity_reader, verify_apk_boundary_alignments,
    verify_apk_signature, verify_apk_signature_reader, verify_jar_authenticity,
    verify_jar_authenticity_reader, AndroidFullPackageSpec, AndroidOutputFormat,
    AndroidPackageContainer, AndroidPackageSpec, AndroidPayloadSource, AndroidRepackageSpec,
    AndroidResourceInput, AndroidSigningScheme, ApkContentDigests, ApkSigningOptions,
    AppEntryPoint, AxmlAttribute, AxmlElement, NativeLibraryArtifact, PackageOutputDescriptor,
    SigningCertificateLineage, SigningCertificateNode, ANDROID_ARSC_ALIGNMENT,
    ANDROID_DEX_ALIGNMENT, ANDROID_SO_ALIGNMENT,
};
pub use protocol::{
    AndroidChunk, ChunkHeader, ChunkTag, ResourceIdentifier, ResourceValueType, StringPoolBuilder,
    TypedResourceValue,
};
pub use resources::{
    axml_chunk_to_proto_xml, clean_android_string, compile_mipmap_resources, compile_resources,
    compile_resources_with_framework, compile_xml_resource_for_aab, compile_xml_resource_for_apk,
    crunch_nine_patch_png, effective_style_parent, expand_macros, is_binary_axml,
    lookup_framework_attribute, lookup_framework_color, lookup_framework_id,
    lookup_framework_resource, res_make_array, split_aapt_inline_attrs, AttrDefIr,
    MipmapResourceRecord, ProtoConfiguration, ResourceCatalogEntry, ResourceCatalogTable,
    ResourceConfig, ResourceIdentifierReference, ResourceSymbols, ResourceTableIr, ResourceTreeIr,
    ResourceValueIr, SplitXmlResources, AAPT_RES_NAMESPACE,
};
pub use utils::{AndroidAbi, AndroidVersionCode};

pub use crorust_common::{ArchiveEntryOptions, IdentityKeypair};
