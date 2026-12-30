#![cfg_attr(not(windows), forbid(unsafe_code))]
#![cfg_attr(windows, deny(unsafe_code))]
#![cfg_attr(not(test), deny(clippy::print_stdout, clippy::print_stderr))]
#![allow(missing_docs)]
#![doc(
    html_logo_url = "https://raw.githubusercontent.com/adi1ahmad/crorust/main/crorust.png",
    html_favicon_url = "https://raw.githubusercontent.com/adi1ahmad/crorust/main/templates/crorust.ruxt/assets/icon_192.png"
)]

//! # crorust-common: Cross-Cutting Primitives & Systems Utilities
//!
//! Part of [crorust](https://crorust.com) · [crates.io](https://crates.io/crates/crorust-common) · [GitHub](https://github.com/adi1ahmad/crorust)
//!
//! Provides memory-alignment ZIP archiving, pure-Rust ELF inspection, Clang VFS overlay
//! synthesis, and cryptographic identity generation.
//!
//! ```mermaid
//! flowchart TB
//!     subgraph Archives["Archive & Alignment"]
//!         Align["AlignedArchiveSink<br/><i>Dynamic page-boundary padding</i>"]
//!         Zip["BoundaryZipArchive<br/><i>Streaming aligned ZIP archive</i>"]
//!     end
//!
//!     subgraph Systems["Systems & Compiler Utilities"]
//!         VFS["generate_clang_vfs_overlay<br/><i>Case-insensitive header mapping</i>"]
//!         ELF["read_elf_dt_needed_direct<br/><i>PT_DYNAMIC parsing</i>"]
//!         Link["safe_symlink_or_copy<br/><i>Windows NTFS unprivileged fallback</i>"]
//!     end
//!
//!     subgraph Crypto["Cryptographic Primitives"]
//!         Key["IdentityKeypair<br/><i>RSA-2048 & self-signed X.509</i>"]
//!     end
//! ```
//!
//! ## Core Modules
//! - `archive_directory`: Central directory search and EOCD record discovery.
//! - `boundary_archive`: Page-aligned ZIP sink (`SimpleFileOptions::with_alignment`, `ZIP32_MAX_BYTES` guard) and bounded ZIP extraction (`ExtractionLimitTracker`).
//! - [`crypto`]: Canonical DER/CMS signing & verification (`cms`, `pki`, `trust`, `tsa`, `identity_keypair`).
//! - `elf_resolver`: Pure-Rust ELF parser querying `DT_NEEDED` dynamic library tags.
//! - [`fs`]: Filesystem utilities, atomic temp-file replacement, case-fold caching, and Clang YAML VFS overlay emission.
//! - `lock`: Advisory file locking (`fd-lock`) utilities.
//! - [`path`]: Host and target executable path normalization.
//! - [`process`]: Cross-platform subprocess command builder (`create_platform_command`).
//! - `raster_transform`: Thread-safe Rayon-parallel image resampling and canvas scaling (`RasterResizer`).
//! - [`mod@symlink`]: Cross-platform symlink creation with copy fallback for unprivileged Windows NTFS.
//! - `tar_archive`: Bounded TAR/Gzip/XZ/Zstd archive extraction.
//! - [`temp`]: RAII-guarded temporary path lifecycle manager (`TempPathGuard`).
//! - [`manual`]: In-depth architectural guide for shared CroRust primitives.
//!
//! Official Website: [crorust.com](https://crorust.com)

#[cfg(feature = "archive")]
pub mod archive_directory;
#[cfg(feature = "archive")]
pub mod boundary_archive;
#[cfg(feature = "crypto")]
pub mod crypto;
#[cfg(feature = "elf")]
pub mod elf_resolver;
pub mod fs;
/// Backwards-compatible module alias preserving `crorust_common::identity_keypair::*`.
#[cfg(feature = "crypto")]
pub use crypto::identity_keypair;
#[cfg(feature = "crypto")]
pub use crypto::{cms, pki, trust, tsa};
#[cfg(feature = "lock")]
pub mod lock;
pub mod manual {
    #![doc = include_str!("../docs/crorust-common.md")]
}
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
mod readme_doctests {}
pub mod parse_budget;
pub mod path;
pub mod process;
#[cfg(feature = "imaging")]
pub mod raster_transform;
#[cfg(feature = "imaging")]
pub use raster_transform::synthesize_transparent_png;
pub mod symlink;
#[cfg(feature = "tar")]
pub mod tar_archive;
pub mod temp;
pub mod tree_walk;

/// Structured non-fatal warning emitted by any format packager or dependency resolver (ADR-0002).
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct BuildWarning {
    pub code: String,
    pub message: String,
    pub remediation: Option<String>,
}

/// Canonical metadata describing a finalized distribution artifact emitted by any platform packager.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageOutputDescriptor {
    pub path: std::path::PathBuf,
    pub sha256: String,
    pub file_size_bytes: u64,
    pub warnings: Vec<BuildWarning>,
}

impl PackageOutputDescriptor {
    pub fn new(path: std::path::PathBuf, sha256: String, file_size_bytes: u64) -> Self {
        Self {
            path,
            sha256,
            file_size_bytes,
            warnings: Vec::new(),
        }
    }

    pub fn with_warnings(mut self, warnings: Vec<BuildWarning>) -> Self {
        self.warnings = warnings;
        self
    }
}

#[cfg(feature = "archive")]
pub use archive_directory::{locate_central_directory_anchor, CentralDirectoryLocator};
#[cfg(feature = "archive")]
pub use boundary_archive::{
    copy_dir_all_with_budget, normalize_zip_entry_path, unpack_archive_stream,
    unpack_archive_stream_with_limits, unpack_archive_stream_with_strip,
    unpack_single_entry_secure, unpack_single_entry_to_file_secure, AlignedArchiveSink,
    ArchiveEntryOptions, ArchiveExtractionLimits, ArchiveSecurityError, BoundaryZipArchive,
    EntryCompressionStrategy, ExtractionLimitTracker, MAX_SYMLINK_PASSES,
};
pub use crorust_path_policy::ContainedRoot;
#[cfg(feature = "crypto")]
pub use crypto::identity_keypair::{
    parse_rfc4514_dn_to_rdns, rdns_match_windows_publisher, validate_x509_certificate_der,
    verify_cert_rsa_pkcs1_signature, verify_rsa_pkcs1_sha256, IdentityKeypair,
    RawPublicKeyComponents, RsaPkcs1HashAlg, SigningKeyAlgorithm, DEFAULT_DEBUG_PEM,
};
#[cfg(feature = "crypto")]
pub use crypto::trust::{
    evaluate_x509_trust_policy, is_default_debug_cert_der, verify_x509_chain,
    verify_x509_chain_with_ekus, TrustPolicy, TrustStatus, VerificationReport, VerifiedSigner,
    VerifiedTimestamp, OID_EKU_APPLE_INSTALLER, OID_EKU_APPLE_SOFTWARE_UPDATE,
    OID_EKU_CODE_SIGNING, OID_EKU_TIME_STAMPING,
};
#[cfg(feature = "elf")]
pub use elf_resolver::{
    locate_shared_object, query_dt_needed_entries, read_elf_dt_needed_direct,
    scan_directory_for_libraries, trace_available_dynamic_dependencies, trace_dynamic_dependencies,
    AvailableDynamicLibraryResolution, DynamicLibraryResolution,
};
pub use fs::{
    atomic_replace_file, case_fold_lookup, create_file_nofollow, create_temp_file_nofollow,
    generate_clang_vfs_overlay, hash_file_streaming, hash_file_streaming_zeroing_ranges,
    unique_temp_path, write_secret_file, CaseFoldCache,
};
#[cfg(feature = "lock")]
pub use lock::with_file_lock;
pub use parse_budget::ParseBudget;
pub use path::{
    host_executable_name, is_path_contained, normalize_for_containment, platform_executable_name,
    sanitize_path,
};
pub use process::create_platform_command;
#[cfg(feature = "imaging")]
pub use raster_transform::{
    decode_image_bounded, RasterResizer, ResampleConfigurationBuilder, ResizeFilter,
    TransformConstraint, MAX_RASTER_SOURCE_DIM,
};
pub use symlink::{
    copy_dir_all, copy_symlink_entry, safe_symlink_or_copy, symlink, SymlinkRollbackGuard,
};
pub use temp::TempPathGuard;
pub use tree_walk::{
    walk_contained_files, walk_contained_files_with_limits, ContainedFileEntry, MAX_WALK_DEPTH,
    MAX_WALK_ENTRIES,
};

#[cfg(feature = "archive")]
pub use ::zip::read::ZipFile;

#[cfg(all(test, feature = "crypto"))]
mod tests {
    use super::*;

    const TEST_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCjKIEYb/5zSPiE\ndk7DOTo5+xwEHGfq1Nk+vKPs5FeiKsoXLrL55sC4+I/D2ErA+l0xKXPfe78p/qY9\noimria4qyGKliYbsulxJAEfDu3ps7IKJZ4qPVJHJrpONlCI2uioMsByqOB0bbOpW\nQmBODawoQ2Gx4iEdWPSrqKl6IKFzufGxYJ5wybJA9jxp8TzKr1iPMb2CLFtxZb5b\n4cBIGVrB+Iodycf3Islfa2coe3/H5Q1F2xEoCq0wj2V0riIJNEQRNevXuvumm6Bt\nTirqitAKWQC1kk1OBBzy09TnD2qMQpidFhhNK+sXdl0aS8OLdo5SO8SEsYUh76/1\nnxTpE59ZAgMBAAECggEAAgUcewxY6L26qO4ribZ1ynW5yjG9Vh6SPXj5qRNHI/h2\nZczT1az2DhwysHSnMUYwPO1z1CycqGURExKExE1JMRmnwf+mwlvIzHUSzmEt8fcI\nIzIbWKyt/OKazE4NEeMiZeOQyUk2UAp8SLrb5R99dgamiRyg9xNsvQrSpVLN2OhL\nfoP6jQhh1hFZ0ZZ+Ic9KJHwXsPUTrzF+Geq2eIV1iKFtSndvg/9vKyhoUvnw91x7\ntAjMUXPoTTbFXl73JTSNwL2dI1AVf1wZ00g3wfZl6SM4aURwavZyrs0Jwxngx+SU\n5PjNEEA9Nv8eI/7eE1JGLaVkG+YwV11xdS6LuktbQQKBgQDO5wvQU2il6nzvn5Fm\n6H182r/RtdkwRRVQbnqQXV6BGgFjHUBMfAdg+VH229zOpYL2u3KSkJ63u8i5Oinf\n/N04cy9ubOEiam10XXRfWFRmEGxcYOWPYLTYKO8Ywk7E8qTTdRYB/By/Y6CvFkFI\nrsPFbGmS4JxCso+FneGGQ163QQKBgQDJ4BIhwwFo9PXihWpL3oMeOyySIxXf9MRy\nDr+bHiQszh2XR50rC78bYmhSo2GeYlSAJ0HuFf1oxxAVIa7Oytj4rCWvaPd84tvi\nCC+aNxkmkDmw1j2LMx62adQmi81sScuWNOoHjMsH0Tr0sc6/HHrH+fPfmDx3EcaG\n0+TeAo86GQKBgQCib4o62AEEoX/MsL36yPQcHbES9224E8SUDOh0hpk3Si9knQZq\nBcXVQGg1Io/MPO0AwFFG9/tjzC3eHefaTi9vrh7C1wA5gMzF2skOQc6hAqvQKtKP\nKiFQw3JTQdmNjeIRkY7hqAj5yUHRs+s1IN/aEy8ffO+w/XboM/dm7WVjAQKBgBkT\nsYzqGWm9TDIIWqz0BhuiRCYfH5+DW0fD1z9gniPGstxQ9BAd1G6FaeoiC4VON6r3\ntXPq3WC/oZrOZVWg0xUI5WGFy4CC+cd5NtiUUZZ9wfzakCiTgBQuz0C+ixURka2m\nAxBPCAV/kzBESidpVUM0JHw5AAHWfm/PMJX3gW05AoGBAMSa2VqCbYg6NEw5tCoG\nbrZTUgHElNzLDgIdmX0iqwGRVfkh5j/S48keNE1+XFljelmdl7Ivww/OW3LlqUZ5\nCTt3XocnB2uxXtpDwjmRJIBOYkWTAQEf1RnmR7EDSiK4hlDGtvM94ulntdlDSbHI\nlIJvpU0xiFn9EQYl4ORYLfG+\n-----END PRIVATE KEY-----\n-----BEGIN CERTIFICATE-----\nMIIDZzCCAk+gAwIBAgIUFJAR4YTdIM08o/S/gbaVTCgHUWAwDQYJKoZIhvcNAQEL\nBQAwQzELMAkGA1UEBhMCVVMxCzAJBgNVBAgMAkNBMRAwDgYDVQQKDAdDcm9ydXN0\nMRUwEwYDVQQDDAxDcm9ydXN0IFRlc3QwHhcNMjYxMDE3MTQxNjQzWhcNMjcxMDE3\nMTQxNjQzWjBDMQswCQYDVQQGEwJVUzELMAkGA1UECAwCQ0ExEDAOBgNVBAoMB0Ny\nb3J1c3QxFTATBgNVBAMMDENyb3J1c3QgVGVzdDCCASIwDQYJKoZIhvcNAQEBBQAD\nggEPADCCAQoCggEBAKMogRhv/nNI+IR2TsM5Ojn7HAQcZ+rU2T68o+zkV6Iqyhcu\nsvnmwLj4j8PYSsD6XTEpc997vyn+pj2iKauJrirIYqWJhuy6XEkAR8O7emzsgoln\nio9Ukcmuk42UIja6KgywHKo4HRts6lZCYE4NrChDYbHiIR1Y9KuoqXogoXO58bFg\nnnDJskD2PGnxPMqvWI8xvYIsW3FlvlvhwEgZWsH4ih3Jx/ciyV9rZyh7f8flDUXb\nESgKrTCPZXSuIgk0RBE169e6+6aboG1OKuqK0ApZALWSTU4EHPLT1OcPaoxCmJ0W\nGE0r6xd2XRpLw4t2jlI7xISxhSHvr/WfFOkTn1kCAwEAAaNTMFEwHQYDVR0OBBYE\nFNmjVNJJ0Crfyr1hPz2BL1pX6niZMB8GA1UdIwQYMBaAFNmjVNJJ0Crfyr1hPz2B\nL1pX6niZMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBAC+4M52H\nI3XphHCLoWj5zSumosTQQHWS77iKzxPHoW8Cs9Kag9JsO/Cb012yfItqG3EzdhbJ\n0XIv9BVzb98CAFpss+Ff3LLxZB3B5T0SnOKpvp6XUAJvfYSyHbntDcy0PTN0MZyL\niswjWptSMz0mN2Vme7HTWDM/x3EEf1EQY7fAYWCXBSJm0pjROSbCxBomgGPhxGQa\nM55bxJ5NGWOe4Y+7cbgPtzMzAE/xjQK5poVd7OvtXfhuaAu7Pj5KFfwBXMwh4eD6\nae3kj7a6U1rOWB9bVAZJpN9JBZtYnDewnxOAENxlpGY6TQRMrY8UmjJNVdANbNdi\nP6f3JY0VoYOzw/U=\n-----END CERTIFICATE-----";

    #[test]
    fn test_signer_sign_success_and_verify() {
        let signer = IdentityKeypair::new(TEST_PEM).unwrap();
        let payload = b"Hello, world cryptographic test payload!";
        let sig = signer
            .sign_payload_digest(payload)
            .expect("signing should succeed");
        assert_eq!(sig.len(), 256);

        signer
            .verify_payload_signature(payload, &sig)
            .expect("signature must verify successfully with public key");
        assert!(
            signer
                .verify_payload_signature(b"tampered payload", &sig)
                .is_err(),
            "tampered payload must fail verification"
        );
    }

    #[test]
    fn test_signer_missing_key_or_cert_fails() {
        let err_no_key = IdentityKeypair::new(
            "-----BEGIN CERTIFICATE-----\nMIIB...fake\n-----END CERTIFICATE-----\n",
        );
        assert!(err_no_key.is_err(), "Must fail when private key is missing");

        let err_no_cert = IdentityKeypair::new(
            "-----BEGIN RSA PRIVATE KEY-----\nMIIE...fake\n-----END RSA PRIVATE KEY-----\n",
        );
        assert!(
            err_no_cert.is_err(),
            "Must fail when certificate is missing"
        );
    }
}
