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
const OID_EXT_SUBJECT_ALT_NAME: &[u32] = &[2, 5, 29, 17];
const OID_EXT_BASIC_CONSTRAINTS: &[u32] = &[2, 5, 29, 19];
const OID_EXT_CRL_DIST_POINTS: &[u32] = &[2, 5, 29, 31];
const OID_EXT_CERT_POLICIES: &[u32] = &[2, 5, 29, 32];
const OID_EXT_AUTHORITY_KEY_ID: &[u32] = &[2, 5, 29, 35];
const OID_EXT_EXTENDED_KEY_USAGE: &[u32] = &[2, 5, 29, 37];
const OID_EXT_AUTHORITY_INFO_ACCESS: &[u32] = &[1, 3, 6, 1, 5, 5, 7, 1, 1];
const OID_EXT_CT_SCT: &[u32] = &[1, 3, 6, 1, 4, 1, 11129, 2, 4, 2];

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustStatus {
    Trusted,
    IntegrityOnly,
    UnverifiedSelfSigned,
    DebugKey,
    AdHoc,
    Untrusted,
}

#[derive(Debug, Clone, Serialize)]
pub struct VerifiedSigner {
    pub subject_dn: String,
    pub fingerprint_sha256: String,
    pub key_algorithm: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct VerifiedTimestamp {
    pub gen_time_unix: i64,
    pub policy_oid: String,
    pub tsa_subject: String,
    pub tsa_trusted: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct VerificationReport {
    pub artifact_path: PathBuf,
    pub verified_integrity: bool,
    pub trust_status: TrustStatus,
    pub signer: Option<VerifiedSigner>,
    pub timestamp: Option<VerifiedTimestamp>,
    pub diagnostics: Vec<String>,
}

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
    anyhow::ensure!(
        !roots_pem.is_empty(),
        "X509TrustStore has no root certificates"
    );

    let leaf_cert = rasn::der::decode::<Certificate>(leaf_der)
        .map_err(|err| anyhow::anyhow!("Failed decoding leaf X.509 certificate: {err}"))?;

    let mut roots: Vec<(Certificate, Vec<u8>)> = Vec::new();
    for root_bytes in roots_pem {
        for der in parse_pem_or_der_certs(root_bytes)? {
            let parsed = rasn::der::decode::<Certificate>(&der)
                .map_err(|err| anyhow::anyhow!("Failed decoding root X.509 certificate: {err}"))?;
            roots.push((parsed, der));
        }
    }
    anyhow::ensure!(!roots.is_empty(), "No valid root X.509 certificates parsed");

    let mut intermediates: Vec<(Certificate, Vec<u8>)> =
        Vec::with_capacity(intermediates_der.len());
    for der in intermediates_der {
        if let Ok(parsed) = rasn::der::decode::<Certificate>(der) {
            intermediates.push((parsed, der.clone()));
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
    visited_hashes.insert(Sha256::digest(leaf_der).into());

    let leaf_is_root = roots
        .iter()
        .any(|(_, r_der)| Sha256::digest(r_der) == Sha256::digest(leaf_der));

    if !leaf_is_root {
        const MAX_CHAIN_DEPTH: usize = 10;
        loop {
            anyhow::ensure!(
                chain.len() <= MAX_CHAIN_DEPTH,
                "X.509 certificate chain exceeds maximum depth ({MAX_CHAIN_DEPTH})"
            );
            let (current_cert, current_der) = chain.last().unwrap();
            let current_issuer_der = rasn::der::encode(&current_cert.tbs_certificate.issuer)
                .map_err(|err| anyhow::anyhow!("Failed encoding certificate issuer: {err}"))?;

            // Check trusted roots first.
            let mut found_root = None;
            for (root_cert, root_der) in &roots {
                let root_subj_der = rasn::der::encode(&root_cert.tbs_certificate.subject)
                    .map_err(|err| anyhow::anyhow!("Failed encoding root subject: {err}"))?;
                if root_subj_der == current_issuer_der
                    && verify_cert_signature(
                        current_cert,
                        current_der,
                        root_cert,
                        allow_legacy_sha1_sig,
                        &mut diagnostics,
                    )
                    .is_ok()
                {
                    found_root = Some((root_cert.clone(), root_der.clone()));
                    break;
                }
            }
            if let Some(root) = found_root {
                chain.push(root);
                break;
            }

            // Otherwise search intermediates.
            let mut found_inter = None;
            for (inter_cert, inter_der) in &intermediates {
                let inter_hash: [u8; 32] = Sha256::digest(inter_der).into();
                if visited_hashes.contains(&inter_hash) {
                    continue;
                }
                let inter_subj_der = rasn::der::encode(&inter_cert.tbs_certificate.subject)
                    .map_err(|err| {
                        anyhow::anyhow!("Failed encoding intermediate subject: {err}")
                    })?;
                if inter_subj_der == current_issuer_der
                    && verify_cert_signature(
                        current_cert,
                        current_der,
                        inter_cert,
                        allow_legacy_sha1_sig,
                        &mut diagnostics,
                    )
                    .is_ok()
                {
                    visited_hashes.insert(inter_hash);
                    found_inter = Some((inter_cert.clone(), inter_der.clone()));
                    break;
                }
            }

            let next_ca = found_inter.with_context(|| {
                format!(
                    "Unable to build X.509 trust path for '{}' (issuer '{}') to any trusted root",
                    format_x509_name_rfc4514(&current_cert.tbs_certificate.subject),
                    format_x509_name_rfc4514(&current_cert.tbs_certificate.issuer),
                )
            })?;
            chain.push(next_ca);
        }
    } else {
        // Self-signed trusted root used directly as leaf: still verify its own signature & constraints.
        let (cert, der) = &chain[0];
        verify_cert_signature(cert, der, cert, allow_legacy_sha1_sig, &mut diagnostics)?;
    }

    // Validate every certificate in the resolved chain.
    for (idx, (cert, _der)) in chain.iter().enumerate() {
        let is_leaf = idx == 0;
        let is_ca = idx > 0 || leaf_is_root;

        // 1. Validity window
        let not_before = parse_x509_time_unix(&cert.tbs_certificate.validity.not_before)?;
        let not_after = parse_x509_time_unix(&cert.tbs_certificate.validity.not_after)?;
        anyhow::ensure!(
            check_unix >= not_before.saturating_sub(skew_secs)
                && check_unix <= not_after.saturating_add(skew_secs),
            "X.509 certificate '{}' is outside its validity window ({not_before}..={not_after}, check_time={check_unix})",
            format_x509_name_rfc4514(&cert.tbs_certificate.subject)
        );

        // 2. Minimum key strength
        validate_spki_strength(&cert.tbs_certificate.subject_public_key_info)?;

        // 3. Unrecognized critical extensions (RFC 5280 §4.2)
        if let Some(exts) = &cert.tbs_certificate.extensions {
            for ext in exts.iter() {
                if ext.critical && !is_recognized_extension_oid(ext.extn_id.as_ref()) {
                    bail!(
                        "Unrecognized critical X.509 extension {:?} in certificate '{}'",
                        ext.extn_id.as_ref(),
                        format_x509_name_rfc4514(&cert.tbs_certificate.subject)
                    );
                }
            }
        }

        // 4. BasicConstraints
        let bc = parse_basic_constraints(cert)?;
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
                // Number of non-self-issued intermediate CA certs below `idx` (excluding leaf at 0)
                let intermediates_below = idx.saturating_sub(1) as u64;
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

        // 6. ExtendedKeyUsage on leaf
        if is_leaf {
            if let Some(req_eku) = required_eku_oid {
                let (ekus, _critical) = parse_extended_key_usage(cert)?.with_context(|| {
                    format!(
                        "Leaf certificate '{}' is missing required ExtendedKeyUsage extension",
                        format_x509_name_rfc4514(&cert.tbs_certificate.subject)
                    )
                })?;
                anyhow::ensure!(
                    ekus.iter().any(|oid| oid.as_slice() == req_eku),
                    "Leaf certificate '{}' ExtendedKeyUsage {:?} does not include required OID {:?}",
                    format_x509_name_rfc4514(&cert.tbs_certificate.subject),
                    ekus,
                    req_eku
                );
            }
        }
    }

    Ok(diagnostics)
}

fn parse_pem_or_der_certs(bytes: &[u8]) -> Result<Vec<Vec<u8>>> {
    if let Ok(text) = std::str::from_utf8(bytes) {
        if text.contains("-----BEGIN CERTIFICATE-----") {
            let certs: Vec<Vec<u8>> = pem::parse_many(text)
                .context("Failed parsing PEM root certificates")?
                .into_iter()
                .filter(|b| b.tag() == "CERTIFICATE")
                .map(|b| b.contents().to_vec())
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
            | OID_EXT_SUBJECT_ALT_NAME
            | OID_EXT_BASIC_CONSTRAINTS
            | OID_EXT_CRL_DIST_POINTS
            | OID_EXT_CERT_POLICIES
            | OID_EXT_AUTHORITY_KEY_ID
            | OID_EXT_EXTENDED_KEY_USAGE
            | OID_EXT_AUTHORITY_INFO_ACCESS
            | OID_EXT_CT_SCT
    )
}

fn validate_spki_strength(spki: &rasn_pkix::SubjectPublicKeyInfo) -> Result<()> {
    let alg_oid: &[u32] = spki.algorithm.algorithm.as_ref();
    if alg_oid == OID_RSA_ENCRYPTION {
        let raw = spki.subject_public_key.as_raw_slice();
        let body = strip_der_tlv_header(raw)?;
        let (mod_tlv, _) = split_next_der_tlv(body)?;
        anyhow::ensure!(
            mod_tlv.first() == Some(&0x02),
            "RSA SPKI modulus must be INTEGER"
        );
        let mod_bytes = strip_der_tlv_header(mod_tlv)?;
        let trimmed = if mod_bytes.len() > 1 && mod_bytes[0] == 0x00 {
            &mod_bytes[1..]
        } else {
            mod_bytes
        };
        let bits = trimmed.len() * 8;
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
    allow_legacy_sha1_sig: bool,
    diagnostics: &mut Vec<String>,
) -> Result<()> {
    let cert_body = strip_der_tlv_header(cert_der)?;
    let (tbs_der, _) = split_next_der_tlv(cert_body)?;
    let sig_bytes = cert.signature_value.as_raw_slice();
    let sig_oid: &[u32] = cert.signature_algorithm.algorithm.as_ref();

    if sig_oid == OID_MD5_WITH_RSA {
        bail!("Rejected weak MD5-with-RSA X.509 signature");
    }

    let issuer_spki_der = rasn::der::encode(&issuer.tbs_certificate.subject_public_key_info)
        .map_err(|err| anyhow::anyhow!("Failed encoding issuer SPKI DER: {err}"))?;
    let issuer_pub_raw = issuer
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .as_raw_slice();

    if sig_oid == OID_SHA1_WITH_RSA {
        if !allow_legacy_sha1_sig {
            bail!("Rejected weak SHA-1-with-RSA X.509 signature");
        }
        diagnostics.push(format!(
            "Legacy SHA-1 signature accepted on X.509 certificate '{}'",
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

    let alg = match sig_oid {
        OID_SHA256_WITH_RSA => SigningKeyAlgorithm::RsaPkcs1v15Sha256,
        OID_SHA384_WITH_RSA => SigningKeyAlgorithm::RsaPkcs1v15Sha384,
        OID_SHA512_WITH_RSA => SigningKeyAlgorithm::RsaPkcs1v15Sha512,
        OID_ECDSA_WITH_SHA256 => SigningKeyAlgorithm::EcdsaP256Sha256,
        OID_ECDSA_WITH_SHA384 => SigningKeyAlgorithm::EcdsaP384Sha384,
        OID_ECDSA_WITH_SHA512 => SigningKeyAlgorithm::EcdsaP384Sha512,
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
                ca = bool_val.first().copied().unwrap_or(0) != 0;
            }
            if !body.is_empty() && body.first() == Some(&0x02) {
                let (int_tlv, _) = split_next_der_tlv(body)?;
                let int_bytes = strip_der_tlv_header(int_tlv)?;
                let mut val = 0u64;
                for &b in int_bytes {
                    val = (val << 8) | u64::from(b);
                }
                path_len = Some(val);
            }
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
        let root_pem = pem::encode(&pem::Pem::new("CERTIFICATE", root_der)).into_bytes();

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

        let root_pem = pem::encode(&pem::Pem::new("CERTIFICATE", root_der)).into_bytes();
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
}
