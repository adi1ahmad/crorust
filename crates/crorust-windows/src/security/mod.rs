pub mod authenticode;

pub use authenticode::{
    compute_authenticode_envelope, compute_authenticode_envelope_with_tsa,
    parse_authenticode_signature, verify_msix_authenticity, verify_msix_authenticity_reader,
    verify_msix_integrity, verify_msix_integrity_reader, AuthenticodeDigests, P7X_MAGIC_HEADER,
    SPC_INDIRECT_DATA_OID_ARCS, SPC_INDIVIDUAL_SP_KEY_PURPOSE_OID_ARCS, SPC_SIPINFO_OID_ARCS,
    SPC_STATEMENT_TYPE_OID_ARCS,
};
