use crate::crypto::cms::strip_der_tlv_header;
use crate::crypto::identity_keypair::{
    format_x509_name_rfc4514, parse_x509_time_unix, split_next_der_tlv, IdentityKeypair,
    SigningKeyAlgorithm, OID_EC_PUBLIC_KEY, OID_RSA_ENCRYPTION, OID_SECP256R1, OID_SECP384R1,
};
use anyhow::{bail, Context, Result};
use rasn_pkix::Certificate;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const OID_EXT_SUBJECT_KEY_ID: &[u32] = &[2, 5, 29, 14];
const OID_EXT_KEY_USAGE: &[u32] = &[2, 5, 29, 15];
const OID_EXT_BASIC_CONSTRAINTS: &[u32] = &[2, 5, 29, 19];
const OID_EXT_EXTENDED_KEY_USAGE: &[u32] = &[2, 5, 29, 37];

const OID_MD5_WITH_RSA: &[u32] = &[1, 2, 840, 113549, 1, 1, 4];
const OID_SHA1_WITH_RSA: &[u32] = &[1, 2, 840, 113549, 1, 1, 5];
const OID_SHA256_WITH_RSA: &[u32] = &[1, 2, 840, 113549, 1, 1, 11];
const OID_SHA384_WITH_RSA: &[u32] = &[1, 2, 840, 113549, 1, 1, 12];
const OID_SHA512_WITH_RSA: &[u32] = &[1, 2, 840, 113549, 1, 1, 13];
const OID_ECDSA_WITH_SHA256: &[u32] = &[1, 2, 840, 10045, 4, 3, 2];
const OID_ECDSA_WITH_SHA384: &[u32] = &[1, 2, 840, 10045, 4, 3, 3];
const OID_ECDSA_WITH_SHA512: &[u32] = &[1, 2, 840, 10045, 4, 3, 4];

pub const OID_EKU_CODE_SIGNING: &[u32] = &[1, 3, 6, 1, 5, 5, 7, 3, 3];
pub const OID_EKU_TIME_STAMPING: &[u32] = &[1, 3, 6, 1, 5, 5, 7, 3, 8];
pub const OID_EKU_APPLE_SOFTWARE_UPDATE: &[u32] = &[1, 2, 840, 113635, 100, 4, 1];
pub const OID_EKU_APPLE_INSTALLER: &[u32] = &[1, 2, 840, 113635, 100, 4, 13];

#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustStatus {
    Trusted,
    IntegrityOnly,
    UnverifiedSelfSigned,
    DebugKey,
    AdHoc,
    Untrusted,
}

impl TrustStatus {
    const fn severity_rank(self) -> u8 {
        match self {
            Self::Trusted => 0,
            Self::IntegrityOnly => 1,
            Self::DebugKey => 2,
            Self::UnverifiedSelfSigned => 3,
            Self::AdHoc => 4,
            Self::Untrusted => 5,
        }
    }

    /// Combines two trust statuses, retaining the less trusted (more severe) result.
    ///
    /// Rank order: `Untrusted > AdHoc > UnverifiedSelfSigned > DebugKey > IntegrityOnly > Trusted`.
    pub const fn combine(self, other: Self) -> Self {
        if self.severity_rank() >= other.severity_rank() {
            self
        } else {
            other
        }
    }
}

#[non_exhaustive]
#[derive(Debug, Clone, Serialize)]
pub struct VerifiedSigner {
    pub subject_dn: String,
    pub fingerprint_sha256: String,
    pub key_algorithm: String,
}

#[non_exhaustive]
#[derive(Debug, Clone, Serialize)]
pub struct VerifiedTimestamp {
    pub gen_time_unix: i64,
    pub policy_oid: String,
    pub tsa_subject: String,
    pub tsa_trusted: bool,
}

#[non_exhaustive]
#[must_use = "VerificationReport must be inspected or returned so trust failures are never silently dropped"]
#[derive(Debug, Clone, Serialize)]
pub struct VerificationReport {
    pub artifact_path: PathBuf,
    pub verified_integrity: bool,
    pub trust_status: TrustStatus,
    pub signer: Option<VerifiedSigner>,
    pub timestamp: Option<VerifiedTimestamp>,
    pub diagnostics: Vec<String>,
}

impl VerificationReport {
    /// Creates a new `VerificationReport` with empty diagnostics.
    pub fn new(
        artifact_path: PathBuf,
        verified_integrity: bool,
        trust_status: TrustStatus,
        signer: Option<VerifiedSigner>,
        timestamp: Option<VerifiedTimestamp>,
    ) -> Self {
        Self {
            artifact_path,
            verified_integrity,
            trust_status,
            signer,
            timestamp,
            diagnostics: Vec::new(),
        }
    }

    /// Appends diagnostic messages and returns `self`.
    pub fn with_diagnostics(mut self, diagnostics: Vec<String>) -> Self {
        self.diagnostics = diagnostics;
        self
    }

    /// Merges a sub-component's verification report into `self`, AND-ing integrity,
    /// combining trust status via [`TrustStatus::combine`], and prefixing sub-component
    /// diagnostics with `[{component}]`.
    pub fn merge_subreport(&mut self, component: &str, sub: VerificationReport) {
        self.verified_integrity = self.verified_integrity && sub.verified_integrity;
        self.trust_status = self.trust_status.combine(sub.trust_status);
        for diag in sub.diagnostics {
            self.diagnostics.push(format!("[{component}] {diag}"));
        }
    }
}

impl VerifiedSigner {
    /// Creates a new `VerifiedSigner` summary.
    pub fn new(subject_dn: String, fingerprint_sha256: String, key_algorithm: String) -> Self {
        Self {
            subject_dn,
            fingerprint_sha256,
            key_algorithm,
        }
    }
}

impl VerifiedTimestamp {
    /// Creates a new `VerifiedTimestamp` summary.
    pub fn new(
        gen_time_unix: i64,
        policy_oid: String,
        tsa_subject: String,
        tsa_trusted: bool,
    ) -> Self {
        Self {
            gen_time_unix,
            policy_oid,
            tsa_subject,
            tsa_trusted,
        }
    }
}

#[non_exhaustive]
#[derive(Debug, Clone)]
pub enum TrustPolicy {
    IntegrityOnly,
    PinnedFingerprints(Vec<String>),
    X509TrustStore {
        roots_pem: Vec<Vec<u8>>,
        check_time: Option<SystemTime>,
        clock_skew: Duration,
        require_publisher_match: bool,
    },
    PinnedOpenPgpKeys {
        armored_pubkeys: Vec<String>,
        allowed_fingerprints: Vec<String>,
    },
}

/// Returns `true` if `cert_der` matches the publicly committed built-in `DEFAULT_DEBUG_PEM`
/// certificate (`IdentityKeypair::debug_identity()`).
pub fn is_default_debug_cert_der(cert_der: &[u8]) -> bool {
    let debug_cert = IdentityKeypair::debug_identity().leaf_certificate_der();
    Sha256::digest(cert_der) == Sha256::digest(debug_cert)
}

/// Uppercases hex digits and strips `:`, `-`, and ASCII whitespace.
pub fn normalize_hex_fingerprint(fp: &str) -> String {
    fp.chars()
        .filter(|c| !matches!(c, ':' | '-') && !c.is_ascii_whitespace())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// Returns `true` if `actual_hex` matches any entry in `allowed` after colon/case normalization.
pub fn matches_pinned_sha256_fingerprint(allowed: &[String], actual_hex: &str) -> bool {
    let norm_actual = normalize_hex_fingerprint(actual_hex);
    allowed
        .iter()
        .any(|fp| normalize_hex_fingerprint(fp).eq_ignore_ascii_case(&norm_actual))
}

/// Validates a non-negative ASN.1 DER `INTEGER` value slice is minimally encoded (rejecting empty,
/// negative, and non-minimal leading `0x00` bytes) and strips any single sign-extension `0x00` byte.
pub(crate) fn strip_minimal_der_non_negative_int<'a>(
    bytes: &'a [u8],
    label: &str,
) -> Result<&'a [u8]> {
    anyhow::ensure!(!bytes.is_empty(), "Empty DER INTEGER in {label}");
    anyhow::ensure!((bytes[0] & 0x80) == 0, "Negative DER INTEGER in {label}");
    if bytes.len() > 1 && bytes[0] == 0x00 {
        anyhow::ensure!(
            (bytes[1] & 0x80) != 0,
            "Non-minimal leading zero in DER INTEGER for {label}"
        );
        return Ok(&bytes[1..]);
    }
    Ok(bytes)
}

/// Canonical policy-before-debug X.509 trust evaluation shared by Android, Apple, and Windows
/// authenticity verifiers.
///
/// Explicit policies (`PinnedFingerprints` and `X509TrustStore`) always run BEFORE falling back
/// to [`is_default_debug_cert_der`], so pinning a debug certificate explicitly yields
/// `TrustStatus::Trusted`, while an unpinned/untrusted debug certificate reports `TrustStatus::DebugKey`.
///
/// # Security Precondition
/// This function does **not** enforce `require_publisher_match` (such as MSIX
/// `AppxManifest.xml` `Identity/@Publisher` DN equality). Callers that support publisher binding
/// must verify the subject DN against the package manifest separately after chain evaluation.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_x509_trust_policy(
    leaf_der: &[u8],
    intermediates_der: &[Vec<u8>],
    policy: &TrustPolicy,
    required_eku_oids: Option<&[&[u32]]>,
    effective_check_time: Option<SystemTime>,
    allow_legacy_sha1_sig: bool,
    detect_unverified_self_signed: bool,
    diagnostics: &mut Vec<String>,
) -> TrustStatus {
    let fingerprint_sha256 = hex::encode(Sha256::digest(leaf_der));
    let is_debug = is_default_debug_cert_der(leaf_der);

    match policy {
        TrustPolicy::IntegrityOnly => {
            if is_debug {
                diagnostics
                    .push("Artifact is signed with built-in DEFAULT_DEBUG_PEM key".to_string());
                TrustStatus::DebugKey
            } else if detect_unverified_self_signed {
                match rasn::der::decode::<Certificate>(leaf_der) {
                    Ok(cert) if cert.tbs_certificate.subject == cert.tbs_certificate.issuer => {
                        diagnostics.push(format!(
                            "Artifact is signed with unverified self-signed certificate ({fingerprint_sha256})"
                        ));
                        TrustStatus::UnverifiedSelfSigned
                    }
                    _ => TrustStatus::IntegrityOnly,
                }
            } else {
                TrustStatus::IntegrityOnly
            }
        }
        TrustPolicy::PinnedFingerprints(allowed) => {
            let matched = matches_pinned_sha256_fingerprint(allowed, &fingerprint_sha256);
            if matched {
                TrustStatus::Trusted
            } else if is_debug {
                diagnostics.push(format!(
                    "Signer {fingerprint_sha256} is the built-in DEFAULT_DEBUG_PEM key and is not pinned"
                ));
                TrustStatus::DebugKey
            } else {
                diagnostics.push(format!(
                    "Signer fingerprint {fingerprint_sha256} does not match any pinned fingerprint"
                ));
                TrustStatus::Untrusted
            }
        }
        TrustPolicy::X509TrustStore {
            roots_pem,
            check_time,
            clock_skew,
            ..
        } => match verify_x509_chain_with_ekus(
            leaf_der,
            intermediates_der,
            roots_pem,
            required_eku_oids,
            effective_check_time.or(*check_time),
            *clock_skew,
            allow_legacy_sha1_sig,
        ) {
            Ok(chain_diags) => {
                diagnostics.extend(chain_diags);
                TrustStatus::Trusted
            }
            Err(err) => {
                diagnostics.push(format!("X.509 trust validation failed: {err:#}"));
                if is_debug {
                    TrustStatus::DebugKey
                } else {
                    TrustStatus::Untrusted
                }
            }
        },
        TrustPolicy::PinnedOpenPgpKeys { .. } => {
            diagnostics
                .push("PinnedOpenPgpKeys policy is not applicable to X.509 signatures".to_string());
            TrustStatus::Untrusted
        }
    }
}

/// Offline RFC 5280 X.509 certificate path validator.
///
/// Never performs network I/O (no AIA chasing, OCSP, or CRL downloads).
/// Validates signature chain from `leaf_der` through `intermediates_der` to a root in `roots_pem`,
/// checking `BasicConstraints` (`cA`, `pathLenConstraint`), `KeyUsage` (`keyCertSign` on CAs,
/// `digitalSignature` on leaf), `ExtendedKeyUsage` (when `required_eku_oid` is `Some`),
/// unrecognized critical extensions, minimum key strength (RSA >= 2048, P-256/P-384 only),
/// and validity windows with `clock_skew`.
pub fn verify_x509_chain(
    leaf_der: &[u8],
    intermediates_der: &[Vec<u8>],
    roots_pem: &[Vec<u8>],
    required_eku_oid: Option<&[u32]>,
    check_time: Option<SystemTime>,
    clock_skew: Duration,
    allow_legacy_sha1_sig: bool,
) -> Result<Vec<String>> {
    let single: Option<[&[u32]; 1]> = required_eku_oid.map(|oid| [oid]);
    verify_x509_chain_with_ekus(
        leaf_der,
        intermediates_der,
        roots_pem,
        single.as_ref().map(|a| a.as_slice()),
        check_time,
        clock_skew,
        allow_legacy_sha1_sig,
    )
}

/// Multi-EKU variant of [`verify_x509_chain`].
///
/// When `required_eku_oids` is `Some(allowed)`, the leaf's `ExtendedKeyUsage` extension must
/// exist and contain at least one OID in `allowed` (and any intermediate CA declaring EKU must
/// include an OID in `allowed` or `anyExtendedKeyUsage`).
/// When `required_eku_oids` is `None`, a leaf certificate marking `ExtendedKeyUsage` as
/// `critical` is rejected per RFC 5280 §4.2.1.12.
pub fn verify_x509_chain_with_ekus(
    leaf_der: &[u8],
    intermediates_der: &[Vec<u8>],
    roots_pem: &[Vec<u8>],
    required_eku_oids: Option<&[&[u32]]>,
    check_time: Option<SystemTime>,
    clock_skew: Duration,
    allow_legacy_sha1_sig: bool,
) -> Result<Vec<String>> {
    anyhow::ensure!(
        !roots_pem.is_empty(),
        "X509TrustStore has no root certificates"
    );

    let leaf_cert = rasn::der::decode::<Certificate>(leaf_der)
        .map_err(|err| anyhow::anyhow!("Failed decoding leaf X.509 certificate: {err}"))?;

    struct PrecomputedCert {
        cert: Certificate,
        der: Vec<u8>,
        subject_der: Vec<u8>,
        sha256: [u8; 32],
    }

    let mut roots: Vec<PrecomputedCert> = Vec::new();
    for root_bytes in roots_pem {
        for der in parse_pem_or_der_certs(root_bytes)? {
            let cert = rasn::der::decode::<Certificate>(&der)
                .map_err(|err| anyhow::anyhow!("Failed decoding root X.509 certificate: {err}"))?;
            let subject_der = rasn::der::encode(&cert.tbs_certificate.subject)
                .map_err(|err| anyhow::anyhow!("Failed encoding root subject: {err}"))?;
            let sha256: [u8; 32] = Sha256::digest(&der).into();
            roots.push(PrecomputedCert {
                cert,
                der,
                subject_der,
                sha256,
            });
        }
    }
    anyhow::ensure!(!roots.is_empty(), "No valid root X.509 certificates parsed");

    let mut intermediates: Vec<PrecomputedCert> = Vec::with_capacity(intermediates_der.len());
    for der in intermediates_der {
        if let Ok(cert) = rasn::der::decode::<Certificate>(der) {
            if let Ok(subject_der) = rasn::der::encode(&cert.tbs_certificate.subject) {
                let sha256: [u8; 32] = Sha256::digest(der).into();
                intermediates.push(PrecomputedCert {
                    cert,
                    der: der.clone(),
                    subject_der,
                    sha256,
                });
            }
        }
    }

    let check_unix = check_time
        .unwrap_or_else(SystemTime::now)
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let skew_secs = i64::try_from(clock_skew.as_secs()).unwrap_or(i64::MAX);

    let mut diagnostics = Vec::new();

    // Build chain: [leaf, intermediate_1, ..., root]
    let mut chain: Vec<(Certificate, Vec<u8>)> = vec![(leaf_cert, leaf_der.to_vec())];
    let mut visited_hashes: HashSet<[u8; 32]> = HashSet::new();
    let leaf_hash: [u8; 32] = Sha256::digest(leaf_der).into();
    visited_hashes.insert(leaf_hash);

    let leaf_is_root = roots.iter().any(|r| r.sha256 == leaf_hash);

    if !leaf_is_root {
        const MAX_CHAIN_DEPTH: usize = 10;
        const MAX_VISITS: usize = 64;
        let mut visits = 0usize;
        let mut last_validation_err: Option<anyhow::Error> = None;

        #[allow(clippy::too_many_arguments)]
        fn dfs_trust_path(
            chain: &mut Vec<(Certificate, Vec<u8>)>,
            roots: &[PrecomputedCert],
            intermediates: &[PrecomputedCert],
            visited_hashes: &mut HashSet<[u8; 32]>,
            visits: &mut usize,
            required_eku_oids: Option<&[&[u32]]>,
            check_unix: i64,
            skew_secs: i64,
            allow_legacy_sha1_sig: bool,
            diagnostics: &mut Vec<String>,
            last_validation_err: &mut Option<anyhow::Error>,
        ) -> Result<bool> {
            if chain.len() > MAX_CHAIN_DEPTH || *visits >= MAX_VISITS {
                return Ok(false);
            }
            *visits += 1;

            let (current_cert, current_der) = chain.last().unwrap().clone();
            let current_issuer_der = rasn::der::encode(&current_cert.tbs_certificate.issuer)
                .map_err(|err| anyhow::anyhow!("Failed encoding certificate issuer: {err}"))?;

            for root in roots {
                let mut branch_diags = Vec::new();
                if root.subject_der == current_issuer_der
                    && verify_cert_signature(
                        &current_cert,
                        &current_der,
                        &root.cert,
                        false,
                        &mut branch_diags,
                    )
                    .is_ok()
                {
                    chain.push((root.cert.clone(), root.der.clone()));
                    match validate_resolved_chain(
                        chain,
                        false,
                        required_eku_oids,
                        check_unix,
                        skew_secs,
                        allow_legacy_sha1_sig,
                        &mut branch_diags,
                    ) {
                        Ok(()) => {
                            diagnostics.extend(branch_diags);
                            return Ok(true);
                        }
                        Err(err) => {
                            *last_validation_err = Some(err);
                            chain.pop();
                        }
                    }
                }
            }

            for inter in intermediates {
                if visited_hashes.contains(&inter.sha256) {
                    continue;
                }
                let mut sig_diags = Vec::new();
                if inter.subject_der == current_issuer_der
                    && verify_cert_signature(
                        &current_cert,
                        &current_der,
                        &inter.cert,
                        false,
                        &mut sig_diags,
                    )
                    .is_ok()
                {
                    visited_hashes.insert(inter.sha256);
                    chain.push((inter.cert.clone(), inter.der.clone()));
                    if dfs_trust_path(
                        chain,
                        roots,
                        intermediates,
                        visited_hashes,
                        visits,
                        required_eku_oids,
                        check_unix,
                        skew_secs,
                        allow_legacy_sha1_sig,
                        diagnostics,
                        last_validation_err,
                    )? {
                        return Ok(true);
                    }
                    chain.pop();
                    visited_hashes.remove(&inter.sha256);
                }
            }

            Ok(false)
        }

        if !dfs_trust_path(
            &mut chain,
            &roots,
            &intermediates,
            &mut visited_hashes,
            &mut visits,
            required_eku_oids,
            check_unix,
            skew_secs,
            allow_legacy_sha1_sig,
            &mut diagnostics,
            &mut last_validation_err,
        )? {
            if let Some(err) = last_validation_err {
                return Err(err);
            }
            let (current_cert, _) = chain.last().unwrap();
            bail!(
                "Unable to build X.509 trust path for '{}' (issuer '{}') to any trusted root",
                format_x509_name_rfc4514(&current_cert.tbs_certificate.subject),
                format_x509_name_rfc4514(&current_cert.tbs_certificate.issuer),
            );
        }
    } else {
        validate_resolved_chain(
            &chain,
            true,
            required_eku_oids,
            check_unix,
            skew_secs,
            allow_legacy_sha1_sig,
            &mut diagnostics,
        )?;
    }

    Ok(diagnostics)
}

fn validate_resolved_chain(
    chain: &[(Certificate, Vec<u8>)],
    leaf_is_root: bool,
    required_eku_oids: Option<&[&[u32]]>,
    check_unix: i64,
    skew_secs: i64,
    allow_legacy_sha1_sig: bool,
    diagnostics: &mut Vec<String>,
) -> Result<()> {
    // Always verify the root anchor's own self-signature (on both single-cert and multi-cert chains).
    // `allow_legacy_sha1_sig` only ever applies here on the pinned root anchor (e.g. Apple Root G1),
    // never on untrusted leaf or intermediate links.
    if let Some((root_cert, root_der)) = chain.last() {
        verify_cert_signature(
            root_cert,
            root_der,
            root_cert,
            allow_legacy_sha1_sig,
            diagnostics,
        )
        .context("X.509 root anchor self-signature verification failed")?;
    }

    // Validate every certificate in the resolved chain.
    for (idx, (cert, _der)) in chain.iter().enumerate() {
        let is_leaf = idx == 0;
        let is_ca = idx > 0 || leaf_is_root;

        // 1. Validity window
        let not_before = parse_x509_time_unix(&cert.tbs_certificate.validity.not_before)?;
        let not_after = parse_x509_time_unix(&cert.tbs_certificate.validity.not_after)?;
        anyhow::ensure!(
            not_before <= not_after,
            "X.509 certificate '{}' has inverted validity window ({not_before} > {not_after})",
            format_x509_name_rfc4514(&cert.tbs_certificate.subject)
        );
        anyhow::ensure!(
            check_unix >= not_before.saturating_sub(skew_secs)
                && check_unix <= not_after.saturating_add(skew_secs),
            "X.509 certificate '{}' is outside its validity window ({not_before}..={not_after}, check_time={check_unix})",
            format_x509_name_rfc4514(&cert.tbs_certificate.subject)
        );

        // 2. Minimum key strength
        validate_spki_strength(&cert.tbs_certificate.subject_public_key_info)?;

        // 3. Duplicate and unrecognized critical extensions (RFC 5280 §4.2)
        if let Some(exts) = &cert.tbs_certificate.extensions {
            let mut seen_ext_oids: HashSet<&[u32]> = HashSet::new();
            for ext in exts.iter() {
                let oid = ext.extn_id.as_ref();
                anyhow::ensure!(
                    seen_ext_oids.insert(oid),
                    "Duplicate X.509 extension OID {:?} in certificate '{}'",
                    oid,
                    format_x509_name_rfc4514(&cert.tbs_certificate.subject)
                );
                if ext.critical && !is_recognized_extension_oid(oid) {
                    bail!(
                        "Unrecognized critical X.509 extension {:?} in certificate '{}'",
                        oid,
                        format_x509_name_rfc4514(&cert.tbs_certificate.subject)
                    );
                }
            }
        }

        // 4. BasicConstraints
        let bc = parse_basic_constraints(cert)?;
        if is_leaf && !leaf_is_root && bc.is_some_and(|(ca_flag, _)| ca_flag) {
            bail!(
                "End-entity leaf certificate '{}' must not have BasicConstraints cA=true",
                format_x509_name_rfc4514(&cert.tbs_certificate.subject)
            );
        }
        if is_ca {
            let (ca_flag, path_len) = bc.with_context(|| {
                format!(
                    "CA certificate '{}' is missing BasicConstraints extension",
                    format_x509_name_rfc4514(&cert.tbs_certificate.subject)
                )
            })?;
            anyhow::ensure!(
                ca_flag,
                "Issuer certificate '{}' does not have BasicConstraints cA=true",
                format_x509_name_rfc4514(&cert.tbs_certificate.subject)
            );
            if let Some(max_len) = path_len {
                // RFC 5280 §6.1.4(l): self-issued intermediate rollover CAs do not count toward pathLenConstraint.
                let intermediates_below = if idx > 1 {
                    chain[1..idx]
                        .iter()
                        .filter(|(c, _)| c.tbs_certificate.subject != c.tbs_certificate.issuer)
                        .count() as u64
                } else {
                    0
                };
                anyhow::ensure!(
                    intermediates_below <= max_len,
                    "CA '{}' pathLenConstraint={max_len} violated by {intermediates_below} intermediate CAs below it",
                    format_x509_name_rfc4514(&cert.tbs_certificate.subject)
                );
            }
        }

        // 5. KeyUsage (if present)
        if let Some(ku_byte0) = parse_key_usage_byte0(cert)? {
            if is_ca {
                // Bit 5: keyCertSign (0x04)
                anyhow::ensure!(
                    ku_byte0 & 0x04 != 0,
                    "CA certificate '{}' KeyUsage lacks keyCertSign",
                    format_x509_name_rfc4514(&cert.tbs_certificate.subject)
                );
            }
            if is_leaf {
                // Bit 0: digitalSignature (0x80)
                anyhow::ensure!(
                    ku_byte0 & 0x80 != 0,
                    "Leaf certificate '{}' KeyUsage lacks digitalSignature",
                    format_x509_name_rfc4514(&cert.tbs_certificate.subject)
                );
            }
        }

        // 6. ExtendedKeyUsage on leaf and intermediate CAs
        if is_leaf {
            if let Some(allowed) = required_eku_oids {
                let (ekus, _critical) = parse_extended_key_usage(cert)?.with_context(|| {
                    format!(
                        "Leaf certificate '{}' is missing required ExtendedKeyUsage extension",
                        format_x509_name_rfc4514(&cert.tbs_certificate.subject)
                    )
                })?;
                anyhow::ensure!(
                    ekus.iter().any(|oid| allowed.contains(&oid.as_slice())),
                    "Leaf certificate '{}' ExtendedKeyUsage {:?} does not include any required OID {:?}",
                    format_x509_name_rfc4514(&cert.tbs_certificate.subject),
                    ekus,
                    allowed
                );
            } else if let Some((_, true)) = parse_extended_key_usage(cert)? {
                bail!(
                    "Leaf certificate '{}' has critical ExtendedKeyUsage extension but no required EKU was evaluated",
                    format_x509_name_rfc4514(&cert.tbs_certificate.subject)
                );
            }
        } else if is_ca {
            if let Some(allowed) = required_eku_oids {
                if let Some((ekus, _)) = parse_extended_key_usage(cert)? {
                    const OID_ANY_EKU: &[u32] = &[2, 5, 29, 37, 0];
                    anyhow::ensure!(
                        ekus.iter().any(|oid| {
                            oid.as_slice() == OID_ANY_EKU || allowed.contains(&oid.as_slice())
                        }),
                        "Intermediate CA '{}' ExtendedKeyUsage {:?} does not permit any required OID {:?}",
                        format_x509_name_rfc4514(&cert.tbs_certificate.subject),
                        ekus,
                        allowed
                    );
                }
            } else if let Some((_, true)) = parse_extended_key_usage(cert)? {
                bail!(
                    "Intermediate CA '{}' has unsupported critical ExtendedKeyUsage extension",
                    format_x509_name_rfc4514(&cert.tbs_certificate.subject)
                );
            }
        }
    }

    Ok(())
}

fn parse_pem_or_der_certs(bytes: &[u8]) -> Result<Vec<Vec<u8>>> {
    if let Ok(text) = std::str::from_utf8(bytes) {
        if text.contains("-----BEGIN CERTIFICATE-----") {
            let certs: Vec<Vec<u8>> = super::decode_pem_blocks(text)
                .context("Failed parsing PEM root certificates")?
                .into_iter()
                .filter(|(tag, _)| tag == "CERTIFICATE")
                .map(|(_, contents)| contents.to_vec())
                .collect();
            return Ok(certs);
        }
    }
    Ok(vec![bytes.to_vec()])
}

fn is_recognized_extension_oid(oid: &[u32]) -> bool {
    matches!(
        oid,
        OID_EXT_SUBJECT_KEY_ID
            | OID_EXT_KEY_USAGE
            | OID_EXT_BASIC_CONSTRAINTS
            | OID_EXT_EXTENDED_KEY_USAGE
    )
}

fn validate_spki_strength(spki: &rasn_pkix::SubjectPublicKeyInfo) -> Result<()> {
    let alg_oid: &[u32] = spki.algorithm.algorithm.as_ref();
    if alg_oid == OID_RSA_ENCRYPTION {
        let raw = spki.subject_public_key.as_raw_slice();
        anyhow::ensure!(
            raw.first() == Some(&0x30),
            "RSA SPKI public key must be a DER SEQUENCE"
        );
        let body = strip_der_tlv_header(raw)?;
        let (mod_tlv, _) = split_next_der_tlv(body)?;
        anyhow::ensure!(
            mod_tlv.first() == Some(&0x02),
            "RSA SPKI modulus must be INTEGER"
        );
        let mod_bytes = strip_der_tlv_header(mod_tlv)?;
        let trimmed = strip_minimal_der_non_negative_int(mod_bytes, "RSA SPKI modulus")?;
        let bits = if trimmed.is_empty() || (trimmed.len() == 1 && trimmed[0] == 0) {
            0
        } else {
            (trimmed.len() - 1) * 8 + (8 - trimmed[0].leading_zeros() as usize)
        };
        anyhow::ensure!(
            bits >= 2048,
            "RSA key strength {bits} bits is below minimum 2048 bits"
        );
        Ok(())
    } else if alg_oid == OID_EC_PUBLIC_KEY {
        let params = spki
            .algorithm
            .parameters
            .as_ref()
            .context("ECDSA SPKI missing curve OID parameter")?;
        let curve_oid = rasn::der::decode::<rasn::types::ObjectIdentifier>(params.as_bytes())
            .map_err(|err| anyhow::anyhow!("Failed decoding ECDSA curve OID: {err}"))?;
        let curve: &[u32] = curve_oid.as_ref();
        anyhow::ensure!(
            curve == OID_SECP256R1 || curve == OID_SECP384R1,
            "Unsupported or weak ECDSA curve OID: {curve:?}"
        );
        Ok(())
    } else {
        bail!("Unsupported X.509 public key algorithm OID: {alg_oid:?}")
    }
}

fn verify_cert_signature(
    cert: &Certificate,
    cert_der: &[u8],
    issuer: &Certificate,
    allow_legacy_sha1_root_only: bool,
    diagnostics: &mut Vec<String>,
) -> Result<()> {
    anyhow::ensure!(
        cert.tbs_certificate.signature == cert.signature_algorithm,
        "X.509 certificate '{}' tbsCertificate.signature does not match outer signatureAlgorithm",
        format_x509_name_rfc4514(&cert.tbs_certificate.subject)
    );
    let cert_body = strip_der_tlv_header(cert_der)?;
    let (tbs_der, _) = split_next_der_tlv(cert_body)?;
    let sig_bytes = cert.signature_value.as_raw_slice();
    let sig_oid: &[u32] = cert.signature_algorithm.algorithm.as_ref();

    if sig_oid == OID_MD5_WITH_RSA {
        bail!("Rejected weak MD5-with-RSA X.509 signature");
    }

    let issuer_spki_alg_oid: &[u32] = issuer
        .tbs_certificate
        .subject_public_key_info
        .algorithm
        .algorithm
        .as_ref();
    let issuer_spki_der = rasn::der::encode(&issuer.tbs_certificate.subject_public_key_info)
        .map_err(|err| anyhow::anyhow!("Failed encoding issuer SPKI DER: {err}"))?;
    let issuer_pub_raw = issuer
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .as_raw_slice();

    if sig_oid == OID_SHA1_WITH_RSA {
        if !allow_legacy_sha1_root_only {
            bail!("Rejected weak SHA-1-with-RSA X.509 signature");
        }
        anyhow::ensure!(
            issuer_spki_alg_oid == OID_RSA_ENCRYPTION,
            "Issuer SPKI algorithm OID {issuer_spki_alg_oid:?} does not match rsaEncryption for SHA-1 RSA signature"
        );
        diagnostics.push(format!(
            "Legacy SHA-1 signature accepted on X.509 root anchor '{}'",
            format_x509_name_rfc4514(&cert.tbs_certificate.subject)
        ));
        ring::signature::UnparsedPublicKey::new(
            &ring::signature::RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY,
            issuer_pub_raw,
        )
        .verify(tbs_der, sig_bytes)
        .map_err(|_| anyhow::anyhow!("Legacy SHA-1 RSA X.509 signature verification failed"))?;
        return Ok(());
    }

    if matches!(
        sig_oid,
        OID_ECDSA_WITH_SHA256 | OID_ECDSA_WITH_SHA384 | OID_ECDSA_WITH_SHA512
    ) {
        anyhow::ensure!(
            issuer_spki_alg_oid == OID_EC_PUBLIC_KEY,
            "Issuer SPKI algorithm OID {issuer_spki_alg_oid:?} does not match id-ecPublicKey for ECDSA signature"
        );
        let issuer_curve_oid = issuer
            .tbs_certificate
            .subject_public_key_info
            .algorithm
            .parameters
            .as_ref()
            .and_then(|p| rasn::der::decode::<rasn::types::ObjectIdentifier>(p.as_bytes()).ok())
            .map(|o| o.as_ref().to_vec())
            .context("ECDSA issuer SPKI missing curve OID parameter")?;

        let ring_alg: &'static dyn ring::signature::VerificationAlgorithm =
            match (issuer_curve_oid.as_slice(), sig_oid) {
                (OID_SECP256R1, OID_ECDSA_WITH_SHA256) => &ring::signature::ECDSA_P256_SHA256_ASN1,
                (OID_SECP256R1, OID_ECDSA_WITH_SHA384) => &ring::signature::ECDSA_P256_SHA384_ASN1,
                (OID_SECP384R1, OID_ECDSA_WITH_SHA256) => &ring::signature::ECDSA_P384_SHA256_ASN1,
                (OID_SECP384R1, OID_ECDSA_WITH_SHA384) => &ring::signature::ECDSA_P384_SHA384_ASN1,
                (OID_SECP384R1, OID_ECDSA_WITH_SHA512) => {
                    return IdentityKeypair::verify_with_algorithm(
                        &issuer_spki_der,
                        SigningKeyAlgorithm::EcdsaP384Sha512,
                        tbs_der,
                        sig_bytes,
                    );
                }
                _ => bail!(
                    "Unsupported ECDSA (curve, hash) combination: curve={issuer_curve_oid:?}, sig={sig_oid:?}"
                ),
            };
        ring::signature::UnparsedPublicKey::new(ring_alg, issuer_pub_raw)
            .verify(tbs_der, sig_bytes)
            .map_err(|_| {
                anyhow::anyhow!("ECDSA X.509 certificate signature verification failed")
            })?;
        return Ok(());
    }

    let alg = match sig_oid {
        OID_SHA256_WITH_RSA => SigningKeyAlgorithm::RsaPkcs1v15Sha256,
        OID_SHA384_WITH_RSA => SigningKeyAlgorithm::RsaPkcs1v15Sha384,
        OID_SHA512_WITH_RSA => SigningKeyAlgorithm::RsaPkcs1v15Sha512,
        other => bail!("Unsupported X.509 signature algorithm OID: {other:?}"),
    };

    IdentityKeypair::verify_with_algorithm(&issuer_spki_der, alg, tbs_der, sig_bytes)
}

fn parse_basic_constraints(cert: &Certificate) -> Result<Option<(bool, Option<u64>)>> {
    let Some(exts) = &cert.tbs_certificate.extensions else {
        return Ok(None);
    };
    for ext in exts.iter() {
        if ext.extn_id.as_ref() == OID_EXT_BASIC_CONSTRAINTS {
            let raw = ext.extn_value.as_ref();
            anyhow::ensure!(
                raw.first() == Some(&0x30),
                "BasicConstraints must be SEQUENCE"
            );
            let mut body = strip_der_tlv_header(raw)?;
            let mut ca = false;
            let mut path_len = None;
            if !body.is_empty() && body.first() == Some(&0x01) {
                let (bool_tlv, rest) = split_next_der_tlv(body)?;
                body = rest;
                let bool_val = strip_der_tlv_header(bool_tlv)?;
                anyhow::ensure!(
                    bool_val == [0x00] || bool_val == [0xFF],
                    "BasicConstraints cA BOOLEAN must be minimal DER (0x00 or 0xFF)"
                );
                ca = bool_val == [0xFF];
            }
            if !body.is_empty() && body.first() == Some(&0x02) {
                anyhow::ensure!(
                    ca,
                    "BasicConstraints pathLenConstraint must not be present when cA=false"
                );
                let (int_tlv, rest) = split_next_der_tlv(body)?;
                body = rest;
                let int_bytes = strip_der_tlv_header(int_tlv)?;
                let val_bytes = strip_minimal_der_non_negative_int(
                    int_bytes,
                    "BasicConstraints pathLenConstraint",
                )?;
                anyhow::ensure!(
                    val_bytes.len() <= 8,
                    "BasicConstraints pathLenConstraint exceeds 8-byte u64 range"
                );
                let mut val = 0u64;
                for &b in val_bytes {
                    val = (val << 8) | u64::from(b);
                }
                path_len = Some(val);
            }
            anyhow::ensure!(
                body.is_empty(),
                "Trailing bytes in BasicConstraints SEQUENCE"
            );
            return Ok(Some((ca, path_len)));
        }
    }
    Ok(None)
}

fn parse_key_usage_byte0(cert: &Certificate) -> Result<Option<u8>> {
    let Some(exts) = &cert.tbs_certificate.extensions else {
        return Ok(None);
    };
    for ext in exts.iter() {
        if ext.extn_id.as_ref() == OID_EXT_KEY_USAGE {
            let raw = ext.extn_value.as_ref();
            anyhow::ensure!(raw.first() == Some(&0x03), "KeyUsage must be BIT STRING");
            let body = strip_der_tlv_header(raw)?;
            anyhow::ensure!(body.len() >= 2, "KeyUsage BIT STRING too short");
            let unused = body[0];
            anyhow::ensure!(
                unused <= 7,
                "KeyUsage BIT STRING has invalid unused bit count ({unused})"
            );
            let last_byte = body[body.len() - 1];
            let unused_mask = if unused == 0 { 0 } else { (1u8 << unused) - 1 };
            anyhow::ensure!(
                (last_byte & unused_mask) == 0,
                "KeyUsage BIT STRING has non-zero unused padding bits"
            );
            return Ok(Some(body[1]));
        }
    }
    Ok(None)
}

/// Parses the `ExtendedKeyUsage` extension (`2.5.29.37`), returning `(eku_oids, is_critical)`.
pub fn parse_extended_key_usage(cert: &Certificate) -> Result<Option<(Vec<Vec<u32>>, bool)>> {
    let Some(exts) = &cert.tbs_certificate.extensions else {
        return Ok(None);
    };
    for ext in exts.iter() {
        if ext.extn_id.as_ref() == OID_EXT_EXTENDED_KEY_USAGE {
            let raw = ext.extn_value.as_ref();
            anyhow::ensure!(
                raw.first() == Some(&0x30),
                "ExtendedKeyUsage must be SEQUENCE OF OID"
            );
            let mut body = strip_der_tlv_header(raw)?;
            let mut oids = Vec::new();
            while !body.is_empty() {
                let (oid_tlv, next) = split_next_der_tlv(body)?;
                body = next;
                let oid = rasn::der::decode::<rasn::types::ObjectIdentifier>(oid_tlv)
                    .map_err(|err| anyhow::anyhow!("Failed decoding EKU OID: {err}"))?;
                oids.push(oid.as_ref().to_vec());
            }
            anyhow::ensure!(
                !oids.is_empty(),
                "ExtendedKeyUsage extension must contain at least one OID"
            );
            return Ok(Some((oids, ext.critical)));
        }
    }
    Ok(None)
}

#[cfg(test)]
pub(crate) mod test_pki {
    use super::*;
    use crate::crypto::cms::encode_der_tlv;
    use crate::crypto::tsa::encode_oid_der;
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

    pub(crate) fn generate_p256_pkcs8_and_spki() -> Result<(Vec<u8>, Vec<u8>)> {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .map_err(|_| anyhow::anyhow!("Failed generating P-256 keypair"))?;
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .map_err(|_| anyhow::anyhow!("Failed loading generated P-256 keypair"))?;

        let mut alg_body = encode_oid_der(OID_EC_PUBLIC_KEY)?;
        alg_body.extend_from_slice(&encode_oid_der(OID_SECP256R1)?);
        let alg_id = encode_der_tlv(0x30, &alg_body);

        let mut bit_str = vec![0x00u8];
        bit_str.extend_from_slice(kp.public_key().as_ref());
        let spki = encode_der_tlv(0x30, &[alg_id, encode_der_tlv(0x03, &bit_str)].concat());
        Ok((pkcs8.as_ref().to_vec(), spki))
    }

    pub(crate) fn encode_x509_name_cn(cn: &str) -> Result<Vec<u8>> {
        let mut atv_body = encode_oid_der(&[2, 5, 4, 3])?;
        atv_body.extend_from_slice(&encode_der_tlv(0x0C, cn.as_bytes()));
        let rdn = encode_der_tlv(0x31, &encode_der_tlv(0x30, &atv_body));
        Ok(encode_der_tlv(0x30, &rdn))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn build_signed_x509_cert(
        serial: u8,
        issuer_der: &[u8],
        subject_der: &[u8],
        not_before_utc: &[u8],
        not_after_utc: &[u8],
        subject_spki_der: &[u8],
        extensions: &[Vec<u8>],
        issuer_pkcs8_der: &[u8],
    ) -> Result<Vec<u8>> {
        let rng = SystemRandom::new();
        let issuer_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, issuer_pkcs8_der, &rng)
                .map_err(|_| anyhow::anyhow!("Failed loading issuer P-256 keypair"))?;

        let sig_alg = encode_der_tlv(0x30, &encode_oid_der(OID_ECDSA_WITH_SHA256)?);
        let validity = encode_der_tlv(
            0x30,
            &[
                encode_der_tlv(0x17, not_before_utc),
                encode_der_tlv(0x17, not_after_utc),
            ]
            .concat(),
        );

        let mut tbs_body = Vec::new();
        tbs_body.extend_from_slice(&encode_der_tlv(0xA0, &[0x02, 0x01, 0x02])); // v3
        tbs_body.extend_from_slice(&[0x02, 0x01, serial]);
        tbs_body.extend_from_slice(&sig_alg);
        tbs_body.extend_from_slice(issuer_der);
        tbs_body.extend_from_slice(&validity);
        tbs_body.extend_from_slice(subject_der);
        tbs_body.extend_from_slice(subject_spki_der);
        if !extensions.is_empty() {
            let exts_seq = encode_der_tlv(0x30, &extensions.concat());
            tbs_body.extend_from_slice(&encode_der_tlv(0xA3, &exts_seq));
        }
        let tbs_der = encode_der_tlv(0x30, &tbs_body);

        let sig = issuer_kp
            .sign(&rng, &tbs_der)
            .map_err(|_| anyhow::anyhow!("Failed signing X.509 certificate"))?;
        let mut sig_bits = vec![0x00u8];
        sig_bits.extend_from_slice(sig.as_ref());

        Ok(encode_der_tlv(
            0x30,
            &[tbs_der, sig_alg, encode_der_tlv(0x03, &sig_bits)].concat(),
        ))
    }

    pub(crate) fn encode_extension(
        oid: &[u32],
        critical: bool,
        value_der: &[u8],
    ) -> Result<Vec<u8>> {
        let mut body = encode_oid_der(oid)?;
        if critical {
            body.extend_from_slice(&[0x01, 0x01, 0xFF]);
        }
        body.extend_from_slice(&encode_der_tlv(0x04, value_der));
        Ok(encode_der_tlv(0x30, &body))
    }
}

#[cfg(test)]
mod tests {
    use super::test_pki::*;
    use super::*;
    use crate::crypto::cms::encode_der_tlv;
    use crate::crypto::tsa::encode_oid_der;

    #[test]
    fn test_debug_cert_detection_and_trust_policy_rejection() -> Result<()> {
        let debug_cert = IdentityKeypair::debug_identity().leaf_certificate_der();
        assert!(is_default_debug_cert_der(debug_cert));

        let p256_cert = IdentityKeypair::test_ecdsa_p256_identity()
            .leaf_certificate_der()
            .to_vec();
        assert!(!is_default_debug_cert_der(&p256_cert));

        // Debug cert must be rejected by X509TrustStore when not in roots_pem.
        let (root_key, root_spki) = generate_p256_pkcs8_and_spki()?;
        let root_name = encode_x509_name_cn("Test Root CA")?;
        let bc_ca = encode_extension(
            OID_EXT_BASIC_CONSTRAINTS,
            true,
            &encode_der_tlv(0x30, &[0x01, 0x01, 0xFF]),
        )?;
        let root_der = build_signed_x509_cert(
            1,
            &root_name,
            &root_name,
            b"240101000000Z",
            b"350101000000Z",
            &root_spki,
            &[bc_ca],
            &root_key,
        )?;
        let root_pem = super::super::encode_pem_block("CERTIFICATE", &root_der).into_bytes();

        let err = verify_x509_chain(
            debug_cert,
            &[],
            &[root_pem],
            None,
            None,
            Duration::from_secs(60),
            false,
        )
        .expect_err("debug cert must not chain to unrelated X509TrustStore root");
        assert!(err.to_string().contains("Unable to build X.509 trust path"));

        // Unpinned PinnedFingerprints check
        let debug_fp = hex::encode(Sha256::digest(debug_cert));
        let policy = TrustPolicy::PinnedFingerprints(vec![hex::encode(Sha256::digest(&p256_cert))]);
        if let TrustPolicy::PinnedFingerprints(allowed) = &policy {
            assert!(!allowed.contains(&debug_fp));
        }
        Ok(())
    }

    #[test]
    fn test_verify_x509_chain_valid_and_constraints() -> Result<()> {
        let (root_key, root_spki) = generate_p256_pkcs8_and_spki()?;
        let (leaf_key, leaf_spki) = generate_p256_pkcs8_and_spki()?;
        let _ = leaf_key;
        let root_name = encode_x509_name_cn("CroRust Test Root CA")?;
        let leaf_name = encode_x509_name_cn("CroRust Test Code Signer")?;

        let bc_ca = encode_extension(
            OID_EXT_BASIC_CONSTRAINTS,
            true,
            &encode_der_tlv(0x30, &[0x01, 0x01, 0xFF]),
        )?;
        let ku_ca = encode_extension(
            OID_EXT_KEY_USAGE,
            true,
            &encode_der_tlv(0x03, &[0x02, 0x04]), // keyCertSign (bit 5)
        )?;
        let root_der = build_signed_x509_cert(
            1,
            &root_name,
            &root_name,
            b"240101000000Z",
            b"350101000000Z",
            &root_spki,
            &[bc_ca, ku_ca],
            &root_key,
        )?;

        let ku_leaf = encode_extension(
            OID_EXT_KEY_USAGE,
            true,
            &encode_der_tlv(0x03, &[0x07, 0x80]), // digitalSignature (bit 0)
        )?;
        let eku_cs = encode_extension(
            OID_EXT_EXTENDED_KEY_USAGE,
            false,
            &encode_der_tlv(0x30, &encode_oid_der(OID_EKU_CODE_SIGNING)?),
        )?;
        let leaf_der = build_signed_x509_cert(
            2,
            &root_name,
            &leaf_name,
            b"240101000000Z",
            b"350101000000Z",
            &leaf_spki,
            &[ku_leaf.clone(), eku_cs.clone()],
            &root_key,
        )?;

        let root_pem = super::super::encode_pem_block("CERTIFICATE", &root_der).into_bytes();
        let check_time = UNIX_EPOCH + Duration::from_secs(1_750_000_000); // 2025

        verify_x509_chain(
            &leaf_der,
            &[],
            std::slice::from_ref(&root_pem),
            Some(OID_EKU_CODE_SIGNING),
            Some(check_time),
            Duration::from_secs(60),
            false,
        )?;

        // Missing required EKU must fail
        let err_eku = verify_x509_chain(
            &leaf_der,
            &[],
            std::slice::from_ref(&root_pem),
            Some(OID_EKU_TIME_STAMPING),
            Some(check_time),
            Duration::from_secs(60),
            false,
        )
        .expect_err("wrong EKU must be rejected");
        assert!(err_eku.to_string().contains("ExtendedKeyUsage"));

        // Unrecognized critical extension must fail
        let unknown_crit = encode_extension(&[1, 2, 3, 4, 5, 6], true, &[0x05, 0x00])?;
        let leaf_bad_crit = build_signed_x509_cert(
            3,
            &root_name,
            &leaf_name,
            b"240101000000Z",
            b"350101000000Z",
            &leaf_spki,
            &[ku_leaf, eku_cs, unknown_crit],
            &root_key,
        )?;
        let err_crit = verify_x509_chain(
            &leaf_bad_crit,
            &[],
            &[root_pem],
            Some(OID_EKU_CODE_SIGNING),
            Some(check_time),
            Duration::from_secs(60),
            false,
        )
        .expect_err("unrecognized critical extension must be rejected");
        assert!(err_crit.to_string().contains("Unrecognized critical"));
        Ok(())
    }

    #[test]
    fn test_trust_hardening_constraints_spki_and_backtracking() -> Result<()> {
        const OID_CERT_POLICIES: &[u32] = &[2, 5, 29, 32];
        let (root_key, root_spki) = generate_p256_pkcs8_and_spki()?;
        let (_leaf_key, leaf_spki) = generate_p256_pkcs8_and_spki()?;
        let root_name = encode_x509_name_cn("Hardening Root")?;
        let leaf_name = encode_x509_name_cn("Hardening Leaf")?;
        let root_der = build_signed_x509_cert(
            1,
            &root_name,
            &root_name,
            b"240101000000Z",
            b"350101000000Z",
            &root_spki,
            &[
                encode_extension(
                    OID_EXT_BASIC_CONSTRAINTS,
                    true,
                    &[0x30, 0x03, 0x01, 0x01, 0xFF],
                )?,
                encode_extension(OID_EXT_KEY_USAGE, true, &[0x03, 0x02, 0x01, 0x06])?,
            ],
            &root_key,
        )?;
        let root_pem = super::super::encode_pem_block("CERTIFICATE", &root_der).into_bytes();
        let check_time = UNIX_EPOCH + Duration::from_secs(1_750_000_000);
        let ku_leaf = encode_extension(OID_EXT_KEY_USAGE, true, &[0x03, 0x02, 0x07, 0x80])?;
        let eku_cs = encode_extension(
            OID_EXT_EXTENDED_KEY_USAGE,
            false,
            &encode_der_tlv(0x30, &encode_oid_der(OID_EKU_CODE_SIGNING)?),
        )?;

        // 1. Critical CertificatePolicies must be rejected
        let crit_policy = encode_extension(OID_CERT_POLICIES, true, &[0x30, 0x00])?;
        let leaf_crit_pol = build_signed_x509_cert(
            10,
            &root_name,
            &leaf_name,
            b"240101000000Z",
            b"350101000000Z",
            &leaf_spki,
            &[ku_leaf.clone(), eku_cs.clone(), crit_policy],
            &root_key,
        )?;
        assert!(verify_x509_chain(
            &leaf_crit_pol,
            &[],
            std::slice::from_ref(&root_pem),
            Some(OID_EKU_CODE_SIGNING),
            Some(check_time),
            Duration::from_secs(60),
            false
        )
        .is_err());

        // 2. Non-zero KeyUsage unused padding bits must be rejected
        let bad_ku = encode_extension(OID_EXT_KEY_USAGE, true, &[0x03, 0x02, 0x07, 0x81])?;
        let leaf_bad_ku = build_signed_x509_cert(
            11,
            &root_name,
            &leaf_name,
            b"240101000000Z",
            b"350101000000Z",
            &leaf_spki,
            &[bad_ku, eku_cs.clone()],
            &root_key,
        )?;
        assert!(verify_x509_chain(
            &leaf_bad_ku,
            &[],
            std::slice::from_ref(&root_pem),
            Some(OID_EKU_CODE_SIGNING),
            Some(check_time),
            Duration::from_secs(60),
            false
        )
        .is_err());

        // 3. Negative pathLenConstraint in BasicConstraints must be rejected
        let neg_bc = encode_extension(
            OID_EXT_BASIC_CONSTRAINTS,
            true,
            &[0x30, 0x06, 0x01, 0x01, 0xFF, 0x02, 0x01, 0xFF],
        )?;
        let ca_neg_bc = build_signed_x509_cert(
            12,
            &root_name,
            &leaf_name,
            b"240101000000Z",
            b"350101000000Z",
            &leaf_spki,
            &[neg_bc],
            &root_key,
        )?;
        let cert_neg = rasn::der::decode::<Certificate>(&ca_neg_bc).unwrap();
        assert!(parse_basic_constraints(&cert_neg).is_err());

        // 4. 2041-bit RSA SPKI (256 bytes, top byte = 0x01 -> 2041 bits < 2048) must be rejected
        let mut mod_2041 = vec![0x00u8; 256];
        mod_2041[0] = 0x01;
        let rsa_pub_seq = encode_der_tlv(
            0x30,
            &[
                encode_der_tlv(0x02, &mod_2041),
                encode_der_tlv(0x02, &[0x01, 0x00, 0x01]),
            ]
            .concat(),
        );
        let mut bit_str = vec![0x00];
        bit_str.extend_from_slice(&rsa_pub_seq);
        let alg_id = encode_der_tlv(
            0x30,
            &[encode_oid_der(OID_RSA_ENCRYPTION)?, vec![0x05, 0x00]].concat(),
        );
        let spki_2041_der =
            encode_der_tlv(0x30, &[alg_id, encode_der_tlv(0x03, &bit_str)].concat());
        let spki_2041 =
            rasn::der::decode::<rasn_pkix::SubjectPublicKeyInfo>(&spki_2041_der).unwrap();
        assert!(validate_spki_strength(&spki_2041).is_err());

        // 5. TLS-only intermediate CA must be rejected for Code Signing
        let (inter_key, inter_spki) = generate_p256_pkcs8_and_spki()?;
        let inter_name = encode_x509_name_cn("TLS Inter CA")?;
        let eku_tls = encode_extension(
            OID_EXT_EXTENDED_KEY_USAGE,
            false,
            &encode_der_tlv(0x30, &encode_oid_der(&[1, 3, 6, 1, 5, 5, 7, 3, 1])?),
        )?;
        let inter_tls_der = build_signed_x509_cert(
            13,
            &root_name,
            &inter_name,
            b"240101000000Z",
            b"350101000000Z",
            &inter_spki,
            &[
                encode_extension(
                    OID_EXT_BASIC_CONSTRAINTS,
                    true,
                    &[0x30, 0x03, 0x01, 0x01, 0xFF],
                )?,
                encode_extension(OID_EXT_KEY_USAGE, true, &[0x03, 0x02, 0x01, 0x06])?,
                eku_tls,
            ],
            &root_key,
        )?;
        let leaf_under_tls = build_signed_x509_cert(
            14,
            &inter_name,
            &leaf_name,
            b"240101000000Z",
            b"350101000000Z",
            &leaf_spki,
            &[ku_leaf.clone(), eku_cs.clone()],
            &inter_key,
        )?;
        assert!(verify_x509_chain(
            &leaf_under_tls,
            &[inter_tls_der],
            std::slice::from_ref(&root_pem),
            Some(OID_EKU_CODE_SIGNING),
            Some(check_time),
            Duration::from_secs(60),
            false
        )
        .is_err());

        // 6. Cross-signed intermediate DFS backtracking: dead-end untrusted signer + valid trusted root signer
        let (untrusted_root_key, _) = generate_p256_pkcs8_and_spki()?;
        let untrusted_root_name = encode_x509_name_cn("Untrusted Root")?;
        let dead_end_name = encode_x509_name_cn("Cross Inter CA")?;
        let dead_end_inter = build_signed_x509_cert(
            15,
            &untrusted_root_name,
            &dead_end_name,
            b"240101000000Z",
            b"350101000000Z",
            &inter_spki,
            &[
                encode_extension(
                    OID_EXT_BASIC_CONSTRAINTS,
                    true,
                    &[0x30, 0x03, 0x01, 0x01, 0xFF],
                )?,
                encode_extension(OID_EXT_KEY_USAGE, true, &[0x03, 0x02, 0x01, 0x06])?,
            ],
            &untrusted_root_key,
        )?;
        let valid_cross_inter = build_signed_x509_cert(
            16,
            &root_name,
            &dead_end_name,
            b"240101000000Z",
            b"350101000000Z",
            &inter_spki,
            &[
                encode_extension(
                    OID_EXT_BASIC_CONSTRAINTS,
                    true,
                    &[0x30, 0x03, 0x01, 0x01, 0xFF],
                )?,
                encode_extension(OID_EXT_KEY_USAGE, true, &[0x03, 0x02, 0x01, 0x06])?,
            ],
            &root_key,
        )?;
        let leaf_cross = build_signed_x509_cert(
            17,
            &dead_end_name,
            &leaf_name,
            b"240101000000Z",
            b"350101000000Z",
            &leaf_spki,
            &[ku_leaf, eku_cs],
            &inter_key,
        )?;
        verify_x509_chain(
            &leaf_cross,
            &[dead_end_inter, valid_cross_inter],
            &[root_pem],
            Some(OID_EKU_CODE_SIGNING),
            Some(check_time),
            Duration::from_secs(60),
            false,
        )?;

        Ok(())
    }

    #[test]
    fn test_verify_x509_chain_backtracks_diamond_cross_signed_graph() -> Result<()> {
        let (root_key, root_spki) = generate_p256_pkcs8_and_spki()?;
        let (untrusted_key, _) = generate_p256_pkcs8_and_spki()?;
        let (inter_a_key, inter_a_spki) = generate_p256_pkcs8_and_spki()?;
        let (inter_b_key, inter_b_spki) = generate_p256_pkcs8_and_spki()?;
        let (_, leaf_spki) = generate_p256_pkcs8_and_spki()?;

        let root_name = encode_x509_name_cn("Diamond Trusted Root")?;
        let untrusted_name = encode_x509_name_cn("Diamond Untrusted Root")?;
        let inter_a_name = encode_x509_name_cn("Diamond Inter A")?;
        let inter_b_name = encode_x509_name_cn("Diamond Inter B")?;
        let leaf_name = encode_x509_name_cn("Diamond Leaf")?;

        let ca_exts = vec![
            encode_extension(
                OID_EXT_BASIC_CONSTRAINTS,
                true,
                &[0x30, 0x03, 0x01, 0x01, 0xFF],
            )?,
            encode_extension(OID_EXT_KEY_USAGE, true, &[0x03, 0x02, 0x01, 0x06])?,
        ];
        let ku_leaf = encode_extension(OID_EXT_KEY_USAGE, true, &[0x03, 0x02, 0x07, 0x80])?;
        let eku_cs = encode_extension(
            OID_EXT_EXTENDED_KEY_USAGE,
            false,
            &encode_der_tlv(0x30, &encode_oid_der(OID_EKU_CODE_SIGNING)?),
        )?;

        let root_der = build_signed_x509_cert(
            1,
            &root_name,
            &root_name,
            b"240101000000Z",
            b"350101000000Z",
            &root_spki,
            &ca_exts,
            &root_key,
        )?;
        let root_pem = super::super::encode_pem_block("CERTIFICATE", &root_der).into_bytes();

        // Shared Inter B signed by Untrusted Root (dead-end path 1) AND by Trusted Root (valid path 2)
        let inter_b_untrusted = build_signed_x509_cert(
            2,
            &untrusted_name,
            &inter_b_name,
            b"240101000000Z",
            b"350101000000Z",
            &inter_b_spki,
            &ca_exts,
            &untrusted_key,
        )?;
        let inter_b_trusted = build_signed_x509_cert(
            3,
            &root_name,
            &inter_b_name,
            b"240101000000Z",
            b"350101000000Z",
            &inter_b_spki,
            &ca_exts,
            &root_key,
        )?;
        // Inter A1 (dead-end via inter_b_untrusted) and Inter A2 (valid via inter_b_trusted)
        let inter_a_via_dead_end = build_signed_x509_cert(
            4,
            &inter_b_name,
            &inter_a_name,
            b"240101000000Z",
            b"350101000000Z",
            &inter_a_spki,
            &ca_exts,
            &inter_b_key,
        )?;
        let leaf = build_signed_x509_cert(
            5,
            &inter_a_name,
            &leaf_name,
            b"240101000000Z",
            b"350101000000Z",
            &leaf_spki,
            &[ku_leaf, eku_cs],
            &inter_a_key,
        )?;

        let check_time = SystemTime::UNIX_EPOCH + Duration::from_secs(1_767_225_600);
        // `inter_b_untrusted` is listed first so DFS visits `inter_a_via_dead_end -> inter_b_untrusted`
        // (fails), backtracks `visited_hashes`, and still explores `inter_b_trusted -> root`!
        let diagnostics = verify_x509_chain(
            &leaf,
            &[inter_a_via_dead_end, inter_b_untrusted, inter_b_trusted],
            &[root_pem],
            Some(OID_EKU_CODE_SIGNING),
            Some(check_time),
            Duration::from_secs(60),
            false,
        )?;
        assert!(diagnostics.is_empty());
        Ok(())
    }

    #[test]
    fn test_f05_backtracks_expired_cross_signed_intermediate_and_enforces_critical_eku(
    ) -> Result<()> {
        let (old_root_key, old_root_spki) = generate_p256_pkcs8_and_spki()?;
        let (new_root_key, new_root_spki) = generate_p256_pkcs8_and_spki()?;
        let (inter_key, inter_spki) = generate_p256_pkcs8_and_spki()?;
        let (_, leaf_spki) = generate_p256_pkcs8_and_spki()?;

        let old_root_name = encode_x509_name_cn("Expired Cross Root")?;
        let new_root_name = encode_x509_name_cn("Valid Modern Root")?;
        let inter_name = encode_x509_name_cn("Cross-Signed Inter")?;
        let leaf_name = encode_x509_name_cn("Apple SWU Leaf")?;

        let ca_exts = vec![
            encode_extension(
                OID_EXT_BASIC_CONSTRAINTS,
                true,
                &[0x30, 0x03, 0x01, 0x01, 0xFF],
            )?,
            encode_extension(OID_EXT_KEY_USAGE, true, &[0x03, 0x02, 0x01, 0x06])?,
        ];

        // Old root is expired (2020..2022); new root is valid (2024..2035).
        let old_root_der = build_signed_x509_cert(
            1,
            &old_root_name,
            &old_root_name,
            b"200101000000Z",
            b"220101000000Z",
            &old_root_spki,
            &ca_exts,
            &old_root_key,
        )?;
        let new_root_der = build_signed_x509_cert(
            2,
            &new_root_name,
            &new_root_name,
            b"240101000000Z",
            b"350101000000Z",
            &new_root_spki,
            &ca_exts,
            &new_root_key,
        )?;

        let expired_inter = build_signed_x509_cert(
            3,
            &old_root_name,
            &inter_name,
            b"200101000000Z",
            b"220101000000Z",
            &inter_spki,
            &ca_exts,
            &old_root_key,
        )?;
        let valid_inter = build_signed_x509_cert(
            4,
            &new_root_name,
            &inter_name,
            b"240101000000Z",
            b"350101000000Z",
            &inter_spki,
            &ca_exts,
            &new_root_key,
        )?;

        let ku_leaf = encode_extension(OID_EXT_KEY_USAGE, true, &[0x03, 0x02, 0x07, 0x80])?;
        let crit_swu_eku = encode_extension(
            OID_EXT_EXTENDED_KEY_USAGE,
            true,
            &encode_der_tlv(0x30, &encode_oid_der(OID_EKU_APPLE_SOFTWARE_UPDATE)?),
        )?;
        let leaf_der = build_signed_x509_cert(
            5,
            &inter_name,
            &leaf_name,
            b"240101000000Z",
            b"350101000000Z",
            &leaf_spki,
            &[ku_leaf.clone(), crit_swu_eku],
            &inter_key,
        )?;

        let old_pem = super::super::encode_pem_block("CERTIFICATE", &old_root_der).into_bytes();
        let new_pem = super::super::encode_pem_block("CERTIFICATE", &new_root_der).into_bytes();
        let check_time = UNIX_EPOCH + Duration::from_secs(1_750_000_000); // 2025

        // 1. Backtracks past expired cross-signed intermediate to valid root + matches Apple SWU EKU
        verify_x509_chain_with_ekus(
            &leaf_der,
            &[expired_inter.clone(), valid_inter.clone()],
            &[old_pem.clone(), new_pem.clone()],
            Some(&[OID_EKU_APPLE_INSTALLER, OID_EKU_APPLE_SOFTWARE_UPDATE]),
            Some(check_time),
            Duration::from_secs(60),
            false,
        )?;

        // 2. Critical EKU on leaf must FAIL when required_eku_oids = None (RFC 5280 §4.2.1.12)
        let crit_err = verify_x509_chain_with_ekus(
            &leaf_der,
            std::slice::from_ref(&valid_inter),
            std::slice::from_ref(&new_pem),
            None,
            Some(check_time),
            Duration::from_secs(60),
            false,
        )
        .expect_err("critical EKU must fail when required_eku_oids is None");
        assert!(crit_err.to_string().contains("critical ExtendedKeyUsage"));

        // 3. Empty ExtendedKeyUsage SEQUENCE must be rejected
        let empty_eku = encode_extension(OID_EXT_EXTENDED_KEY_USAGE, false, &[0x30, 0x00])?;
        let leaf_empty_eku = build_signed_x509_cert(
            6,
            &inter_name,
            &leaf_name,
            b"240101000000Z",
            b"350101000000Z",
            &leaf_spki,
            &[ku_leaf, empty_eku],
            &inter_key,
        )?;
        let decoded_empty = rasn::der::decode::<Certificate>(&leaf_empty_eku).unwrap();
        assert!(parse_extended_key_usage(&decoded_empty).is_err());

        // 4. Tampered root self-signature on multi-cert chain must be rejected
        let mut tampered_root = new_root_der.clone();
        let last = tampered_root.len() - 1;
        tampered_root[last] ^= 0xFF;
        let tampered_pem =
            super::super::encode_pem_block("CERTIFICATE", &tampered_root).into_bytes();
        let err_tampered = verify_x509_chain_with_ekus(
            &leaf_der,
            &[valid_inter],
            &[tampered_pem],
            Some(&[OID_EKU_APPLE_SOFTWARE_UPDATE]),
            Some(check_time),
            Duration::from_secs(60),
            false,
        )
        .expect_err("tampered root self-signature must be rejected");
        assert!(err_tampered
            .to_string()
            .contains("root anchor self-signature"));

        Ok(())
    }

    #[test]
    fn test_trust_status_combine_merge_subreport_and_policy_before_debug() {
        assert_eq!(
            TrustStatus::Trusted.combine(TrustStatus::IntegrityOnly),
            TrustStatus::IntegrityOnly
        );
        assert_eq!(
            TrustStatus::DebugKey.combine(TrustStatus::AdHoc),
            TrustStatus::AdHoc
        );
        assert_eq!(
            TrustStatus::AdHoc.combine(TrustStatus::Untrusted),
            TrustStatus::Untrusted
        );

        let mut outer = VerificationReport {
            artifact_path: PathBuf::from("outer.dmg"),
            verified_integrity: true,
            trust_status: TrustStatus::Trusted,
            signer: None,
            timestamp: None,
            diagnostics: vec![],
        };
        let sub = VerificationReport {
            artifact_path: PathBuf::from("inner.app"),
            verified_integrity: false,
            trust_status: TrustStatus::AdHoc,
            signer: None,
            timestamp: None,
            diagnostics: vec!["ad-hoc binary".into()],
        };
        outer.merge_subreport("inner.app", sub);
        assert!(!outer.verified_integrity);
        assert_eq!(outer.trust_status, TrustStatus::AdHoc);
        assert_eq!(outer.diagnostics, vec!["[inner.app] ad-hoc binary"]);

        // Policy-before-debug: explicitly pinning DEFAULT_DEBUG_PEM yields Trusted!
        let debug_der = IdentityKeypair::debug_identity().leaf_certificate_der();
        let debug_fp = hex::encode(Sha256::digest(debug_der));
        let mut diags = Vec::new();
        assert_eq!(
            evaluate_x509_trust_policy(
                debug_der,
                &[],
                &TrustPolicy::PinnedFingerprints(vec![debug_fp]),
                None,
                None,
                false,
                false,
                &mut diags,
            ),
            TrustStatus::Trusted
        );
        assert_eq!(
            evaluate_x509_trust_policy(
                debug_der,
                &[],
                &TrustPolicy::PinnedFingerprints(vec!["00".repeat(32)]),
                None,
                None,
                false,
                false,
                &mut diags,
            ),
            TrustStatus::DebugKey
        );
    }

    #[test]
    fn test_rejects_leaf_ca_true_and_handles_self_issued_pathlen_and_spki_mismatch() -> Result<()> {
        use test_pki::{
            build_signed_x509_cert, encode_extension, encode_x509_name_cn,
            generate_p256_pkcs8_and_spki,
        };

        let (root_key, root_spki) = generate_p256_pkcs8_and_spki()?;
        let (inter_key, inter_spki) = generate_p256_pkcs8_and_spki()?;
        let (roll_key, roll_spki) = generate_p256_pkcs8_and_spki()?;
        let (leaf_key, leaf_spki) = generate_p256_pkcs8_and_spki()?;
        let (_leaf2_key, leaf2_spki) = generate_p256_pkcs8_and_spki()?;

        let root_name = encode_x509_name_cn("PathLen Root")?;
        let inter_name = encode_x509_name_cn("PathLen Inter")?;
        let leaf_name = encode_x509_name_cn("PathLen Leaf")?;

        let ca_no_limit = vec![
            encode_extension(&[2, 5, 29, 19], true, &[0x30, 0x03, 0x01, 0x01, 0xFF])?,
            encode_extension(&[2, 5, 29, 15], true, &[0x03, 0x02, 0x01, 0x06])?,
        ];
        // pathLenConstraint = 0
        let ca_pathlen_0 = vec![
            encode_extension(
                &[2, 5, 29, 19],
                true,
                &[0x30, 0x06, 0x01, 0x01, 0xFF, 0x02, 0x01, 0x00],
            )?,
            encode_extension(&[2, 5, 29, 15], true, &[0x03, 0x02, 0x01, 0x06])?,
        ];
        let root_der = build_signed_x509_cert(
            1,
            &root_name,
            &root_name,
            b"240101000000Z",
            b"350101000000Z",
            &root_spki,
            &ca_no_limit,
            &root_key,
        )?;
        let root_pem = super::super::encode_pem_block("CERTIFICATE", &root_der).into_bytes();
        let check_time = UNIX_EPOCH + Duration::from_secs(1_767_225_600); // 2026-01-01

        // 1. Non-root leaf carrying BasicConstraints cA=true must be rejected.
        let ca_leaf_der = build_signed_x509_cert(
            2,
            &root_name,
            &leaf_name,
            b"240101000000Z",
            b"350101000000Z",
            &leaf_spki,
            &ca_no_limit,
            &root_key,
        )?;
        let err = verify_x509_chain_with_ekus(
            &ca_leaf_der,
            &[],
            std::slice::from_ref(&root_pem),
            None,
            Some(check_time),
            Duration::from_secs(60),
            false,
        )
        .expect_err("non-root leaf with cA=true must be rejected");
        assert!(err.to_string().contains("cA=true"), "got: {err:#}");

        // 2. Self-issued rollover intermediate does NOT consume pathLenConstraint=0.
        let inter_der = build_signed_x509_cert(
            3,
            &root_name,
            &inter_name,
            b"240101000000Z",
            b"350101000000Z",
            &inter_spki,
            &ca_pathlen_0,
            &root_key,
        )?;
        let self_issued_inter = build_signed_x509_cert(
            4,
            &inter_name,
            &inter_name,
            b"240101000000Z",
            b"350101000000Z",
            &roll_spki,
            &ca_pathlen_0,
            &inter_key,
        )?;
        let ee_via_rollover = build_signed_x509_cert(
            5,
            &inter_name,
            &leaf_name,
            b"240101000000Z",
            b"350101000000Z",
            &leaf2_spki,
            &[],
            &roll_key,
        )?;
        verify_x509_chain_with_ekus(
            &ee_via_rollover,
            &[self_issued_inter, inter_der.clone()],
            std::slice::from_ref(&root_pem),
            None,
            Some(check_time),
            Duration::from_secs(60),
            false,
        )
        .expect("self-issued rollover intermediate must not consume pathLenConstraint");

        // 3. Regular (non-self-issued) intermediate below pathLenConstraint=0 MUST be rejected.
        let sub_name = encode_x509_name_cn("PathLen SubInter")?;
        let sub_inter = build_signed_x509_cert(
            6,
            &inter_name,
            &sub_name,
            b"240101000000Z",
            b"350101000000Z",
            &roll_spki,
            &ca_pathlen_0,
            &inter_key,
        )?;
        let ee_via_sub = build_signed_x509_cert(
            7,
            &sub_name,
            &leaf_name,
            b"240101000000Z",
            b"350101000000Z",
            &leaf2_spki,
            &[],
            &roll_key,
        )?;
        let err_pl = verify_x509_chain_with_ekus(
            &ee_via_sub,
            &[sub_inter, inter_der],
            &[root_pem],
            None,
            Some(check_time),
            Duration::from_secs(60),
            false,
        )
        .expect_err("non-self-issued intermediate must violate pathLenConstraint=0");
        assert!(
            err_pl.to_string().contains("pathLenConstraint"),
            "got: {err_pl:#}"
        );

        // 4. Mismatched issuer SPKI OID (RSA signature OID verified against EC key) rejected.
        let mut cert_parsed = rasn::der::decode::<Certificate>(&ca_leaf_der).unwrap();
        let fake_rsa_issuer = {
            let mut c = rasn::der::decode::<Certificate>(&root_der).unwrap();
            c.tbs_certificate.signature = rasn_pkix::AlgorithmIdentifier {
                algorithm: rasn::types::ObjectIdentifier::new_unchecked(OID_SHA256_WITH_RSA.into()),
                parameters: None,
            };
            c
        };
        cert_parsed.tbs_certificate.signature = fake_rsa_issuer.tbs_certificate.signature.clone();
        cert_parsed.signature_algorithm = fake_rsa_issuer.tbs_certificate.signature.clone();
        let mut diags = Vec::new();
        assert!(verify_cert_signature(
            &cert_parsed,
            &ca_leaf_der,
            &fake_rsa_issuer,
            false,
            &mut diags
        )
        .is_err());
        let _ = leaf_key;
        Ok(())
    }
}
