pub mod authenticode;

pub use authenticode::{
    compute_authenticode_envelope, compute_authenticode_envelope_with_tsa,
    parse_authenticode_signature, read_p7x_from_archive, verify_msix_authenticity,
    verify_msix_authenticity_reader, verify_msix_integrity, verify_msix_integrity_reader,
    AuthenticodeDigests, P7X_MAGIC_HEADER,
};
