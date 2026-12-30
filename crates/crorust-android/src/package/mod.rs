pub mod apk_container;
pub mod authenticity;
pub mod boundary_align;
pub mod container;
pub mod jar_sign;
pub mod lineage;

pub use apk_container::{
    build_axml_tree, find_entry_point, AndroidPackageContainer, AppEntryPoint, AxmlAttribute,
    AxmlElement,
};
pub use authenticity::{
    compute_apk_digest_parallel, compute_apk_digests_parallel, inspect_signing_block_envelope,
    read_signed_data_payload, read_v2_signature_block, read_v3_signature_block,
    seal_apk_signing_block_with_options, sign_apk_file, sign_apk_with_options,
    verify_apk_authenticity, verify_apk_authenticity_reader, verify_apk_signature,
    verify_apk_signature_reader, verify_apk_v1_and_v2, AndroidSigningScheme, ApkContentDigests,
    ApkSigningOptions, AuxiliarySigningRecord, ParsedSig, ParsedSignedData, ParsedSigner,
    ParsedV2Block, ParsedV3Block, ParsedV3Signer, SigningEnvelopeMetadata,
};
pub use boundary_align::{
    verify_apk_boundary_alignments, ANDROID_ARSC_ALIGNMENT, ANDROID_DEX_ALIGNMENT,
    ANDROID_SO_ALIGNMENT,
};
pub use container::{
    assemble_android_package, assemble_android_package_full, repackage_android_libraries,
    AndroidFullPackageSpec, AndroidOutputFormat, AndroidPackageSpec, AndroidPayloadSource,
    AndroidRepackageSpec, AndroidResourceInput, NativeLibraryArtifact, PackageOutputDescriptor,
};
pub use jar_sign::{verify_jar_authenticity, verify_jar_authenticity_reader};
pub use lineage::{
    SigningCertificateLineage, SigningCertificateNode, DEFAULT_CAPABILITIES, LINEAGE_MAGIC,
    POR_ATTR_VERSION,
};
