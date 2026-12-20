pub mod apk_container;
pub mod authenticity;
pub mod boundary_align;
pub mod container;
pub mod jar_sign;

pub use apk_container::{
    build_axml_tree, find_entry_point, AndroidPackageContainer, AppEntryPoint, AxmlAttribute,
    AxmlElement,
};
pub use authenticity::{
    compute_apk_digest_parallel, inspect_signing_block_envelope, sign_apk_file, sign_apk_v2_only,
    verify_apk_signature, verify_apk_v1_and_v2, AuxiliarySigningRecord, SigningEnvelopeMetadata,
};
pub use boundary_align::{
    verify_apk_boundary_alignments, ANDROID_ARSC_ALIGNMENT, ANDROID_DEX_ALIGNMENT,
    ANDROID_SO_ALIGNMENT,
};
pub use container::{
    assemble_android_package, AndroidPackageSpec, NativeLibraryArtifact, PackageOutputDescriptor,
};
