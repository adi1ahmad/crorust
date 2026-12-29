//! Apple-specific detached CMS `SignedData` builder over a `CS_CodeDirectory` blob.
//!
//! Delegates all cryptographic signing, RFC 5652 DER canonicalization, and optional
//! offline-pure RFC 3161 timestamping to `crorust_common::crypto::cms::CmsSignedDataBuilder`.

use crate::codesign::apple_certs::resolve_additional_apple_chain;
use crate::codesign::blobs::{
    ParsedCodeDirectory, CS_HASHTYPE_SHA1, CS_HASHTYPE_SHA256, CS_HASHTYPE_SHA256_TRUNCATED,
    CS_HASHTYPE_SHA384,
};
use anyhow::{Context, Result};
use crorust_common::crypto::cms::{
    encode_asn1_oid_der, encode_cms_attribute, encode_der_tlv, extract_signed_attr_values,
    split_der_tlv, strip_der_tlv_header, verify_cms_signed_data_detailed, CmsContentMode,
    CmsSignedDataBuilder, RsaCmsSigOidMode, TsaTransportCallback,
};
use crorust_common::crypto::pki::parse_x509_certificate_summaries;
use crorust_common::crypto::trust::{
    evaluate_x509_trust_policy, TrustPolicy, TrustStatus, VerificationReport, VerifiedSigner,
    VerifiedTimestamp, OID_EKU_CODE_SIGNING,
};
use crorust_common::crypto::tsa::{verify_tsa_token, TimestampAttrOid, OID_SHA256};
use crorust_common::{IdentityKeypair, SigningKeyAlgorithm};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384};
use std::time::{Duration, UNIX_EPOCH};

const OID_SHA1: &[u32] = &[1, 3, 14, 3, 2, 26];
const OID_SHA384: &[u32] = &[2, 16, 840, 1, 101, 3, 4, 2, 2];

const OID_DATA: &[u32] = &[1, 2, 840, 113549, 1, 7, 1];
/// Apple CDHashes XML Plist signed attribute (`1.2.840.113635.100.9.1`).
pub const OID_APPLE_CD_HASHES_PLIST: &[u32] = &[1, 2, 840, 113635, 100, 9, 1];
/// Apple Hash Agility v2 DER signed attribute (`1.2.840.113635.100.9.2`).
pub const OID_APPLE_CD_HASHES_DER: &[u32] = &[1, 2, 840, 113635, 100, 9, 2];

/// Signs `code_directory_blob` into a detached DER-encoded CMS `SignedData` `ContentInfo`
/// carrying Apple's `1.2.840.113635.100.9.1` (CDHashes XML plist with trailing `\n`) and
/// `1.2.840.113635.100.9.2` (Hash Agility v2 SHA-256) signed attributes, plus an optional
/// RFC 3161 `id-aa-timeStampToken` unsigned attribute via `tsa_client`.
pub fn sign_code_directory_cms(
    code_directory_blob: &[u8],
    signer: &IdentityKeypair,
    tsa_client: Option<TsaTransportCallback<'_>>,
) -> Result<Vec<u8>> {
    let cdhash_full = Sha256::digest(code_directory_blob);
    let cdhash_20 = &cdhash_full[..20];

    // 1. Apple 1.2.840.113635.100.9.1: OCTET STRING (0x04) containing UTF-8 XML plist
    //    with 20-byte truncated CDHash AND mandatory trailing '\n'.
    let mut dict = plist::Dictionary::new();
    dict.insert(
        "cdhashes".to_string(),
        plist::Value::Array(vec![plist::Value::Data(cdhash_20.to_vec())]),
    );
    let mut plist_xml = Vec::new();
    plist::to_writer_xml(&mut plist_xml, &plist::Value::Dictionary(dict))?;
    if !plist_xml.ends_with(b"\n") {
        plist_xml.push(b'\n');
    }
    let plist_octet_val = encode_der_tlv(0x04, &plist_xml);
    let attr_cdhashes_plist = encode_cms_attribute(OID_APPLE_CD_HASHES_PLIST, &plist_octet_val)?;

    // 2. Apple 1.2.840.113635.100.9.2: SEQUENCE { OID(id-sha256), OCTET STRING(32B CDHash) }
    let mut agility_body = encode_asn1_oid_der(OID_SHA256)?;
    agility_body.extend_from_slice(&encode_der_tlv(0x04, &cdhash_full));
    let agility_seq = encode_der_tlv(0x30, &agility_body);
    let attr_cdhashes_der = encode_cms_attribute(OID_APPLE_CD_HASHES_DER, &agility_seq)?;

    let extra_certs = resolve_additional_apple_chain(signer.certificate_chain_der());

    let algorithm = match signer.algorithm() {
        SigningKeyAlgorithm::RsaPkcs1v15Sha256 | SigningKeyAlgorithm::RsaPssSha256 => {
            SigningKeyAlgorithm::RsaPkcs1v15Sha256
        }
        SigningKeyAlgorithm::RsaPkcs1v15Sha384 => SigningKeyAlgorithm::RsaPkcs1v15Sha384,
        SigningKeyAlgorithm::RsaPkcs1v15Sha512 | SigningKeyAlgorithm::RsaPssSha512 => {
            SigningKeyAlgorithm::RsaPkcs1v15Sha512
        }
        SigningKeyAlgorithm::EcdsaP256Sha256 => SigningKeyAlgorithm::EcdsaP256Sha256,
        SigningKeyAlgorithm::EcdsaP384Sha384 => SigningKeyAlgorithm::EcdsaP384Sha384,
        SigningKeyAlgorithm::EcdsaP384Sha512 => SigningKeyAlgorithm::EcdsaP384Sha512,
    };

    let builder = CmsSignedDataBuilder {
        signer,
        algorithm,
        content_type_oid: OID_DATA,
        content_mode: CmsContentMode::Detached {
            external_data: code_directory_blob,
        },
        rsa_oid_mode: RsaCmsSigOidMode::Sha256WithRsa,
        extra_signed_attrs: Vec::new(),
        timestamp_attr_oid: Some(TimestampAttrOid::Rfc3161SignatureTimeStampToken),
    };

    builder.build_der_with_extras(
        tsa_client,
        &[attr_cdhashes_plist, attr_cdhashes_der],
        &extra_certs,
    )
}

/// Verifies Apple's `1.2.840.113635.100.9.1` (`cdhashes` XML plist) and
/// `1.2.840.113635.100.9.2` (Hash Agility v2 DER) CMS signed attributes against `Sha256(cd_blob)`.
pub fn verify_apple_cms_cdhash_attrs(signed_attrs_der: &[u8], cd_blob: &[u8]) -> Result<()> {
    let cdhash_full: [u8; 32] = Sha256::digest(cd_blob).into();
    let cdhash_20 = &cdhash_full[..20];

    let plist_vals = extract_signed_attr_values(signed_attrs_der, OID_APPLE_CD_HASHES_PLIST)?;
    let der_vals = extract_signed_attr_values(signed_attrs_der, OID_APPLE_CD_HASHES_DER)?;
    anyhow::ensure!(
        !plist_vals.is_empty() || !der_vals.is_empty(),
        "Apple CMS signedAttrs missing both 1.2.840.113635.100.9.1 and 1.2.840.113635.100.9.2"
    );

    for val_tlv in &plist_vals {
        anyhow::ensure!(
            val_tlv.first() == Some(&0x04),
            "Apple CMS attribute 1.2.840.113635.100.9.1 must be an OCTET STRING"
        );
        let xml_bytes = strip_der_tlv_header(val_tlv)?;
        let plist_val: plist::Value = plist::from_reader_xml(std::io::Cursor::new(xml_bytes))
            .context("Failed parsing Apple CMS 1.2.840.113635.100.9.1 cdhashes XML plist")?;
        let cdhashes = plist_val
            .as_dictionary()
            .and_then(|d| d.get("cdhashes"))
            .and_then(|v| v.as_array())
            .context("Apple CMS 1.2.840.113635.100.9.1 plist missing 'cdhashes' array")?;
        let matched = cdhashes
            .iter()
            .filter_map(|v| v.as_data())
            .any(|d| d == cdhash_20);
        anyhow::ensure!(
            matched,
            "Apple CMS 1.2.840.113635.100.9.1 cdhashes plist does not contain expected 20-byte CDHash"
        );
    }

    if !der_vals.is_empty() {
        let expected_sha256_oid = encode_asn1_oid_der(OID_SHA256)?;
        let mut found_sha256 = false;
        for val_tlv in &der_vals {
            anyhow::ensure!(
                val_tlv.first() == Some(&0x30),
                "Apple CMS attribute 1.2.840.113635.100.9.2 must be a DER SEQUENCE"
            );
            let seq_body = strip_der_tlv_header(val_tlv)?;
            let (oid_tlv, rest) = split_der_tlv(seq_body)?;
            let (hash_tlv, trailing) = split_der_tlv(rest)?;
            anyhow::ensure!(
                trailing.is_empty(),
                "Trailing bytes in Apple CMS 1.2.840.113635.100.9.2 SEQUENCE"
            );
            anyhow::ensure!(
                hash_tlv.first() == Some(&0x04),
                "Apple CMS attribute 1.2.840.113635.100.9.2 digest must be an OCTET STRING"
            );
            if oid_tlv == expected_sha256_oid.as_slice() {
                let actual_hash = strip_der_tlv_header(hash_tlv)?;
                anyhow::ensure!(
                    actual_hash == cdhash_full.as_slice(),
                    "Apple CMS 1.2.840.113635.100.9.2 CDHash mismatch"
                );
                found_sha256 = true;
            }
        }
        anyhow::ensure!(
            found_sha256,
            "Apple CMS attribute 1.2.840.113635.100.9.2 is missing a SHA-256 CDHash entry"
        );
    }

    Ok(())
}

/// Computes the full digest and its corresponding Hash Agility v2 OID for a `CS_CodeDirectory`
/// blob based on `hash_type`.
pub(crate) fn compute_codedirectory_digest(
    cd_blob: &[u8],
    hash_type: u8,
) -> Result<(Vec<u8>, &'static [u32])> {
    match hash_type {
        CS_HASHTYPE_SHA1 => Ok((Sha1::digest(cd_blob).to_vec(), OID_SHA1)),
        CS_HASHTYPE_SHA256 => Ok((Sha256::digest(cd_blob).to_vec(), OID_SHA256)),
        CS_HASHTYPE_SHA256_TRUNCATED => Ok((Sha256::digest(cd_blob)[..20].to_vec(), OID_SHA256)),
        CS_HASHTYPE_SHA384 => Ok((Sha384::digest(cd_blob).to_vec(), OID_SHA384)),
        other => anyhow::bail!("Unsupported CS_CodeDirectory hashType {other}"),
    }
}

/// Verifies that an alternate `CS_CodeDirectory` blob's CDHash is authenticated by Apple's
/// `1.2.840.113635.100.9.1` (`cdhashes` XML plist) and/or `1.2.840.113635.100.9.2`
/// (Hash Agility v2 DER) CMS signed attributes.
pub(crate) fn verify_apple_cms_cdhash_attrs_any(
    signed_attrs_der: &[u8],
    cd_blob: &[u8],
    hash_type: u8,
) -> Result<()> {
    let (full_digest, alg_oid) = compute_codedirectory_digest(cd_blob, hash_type)?;
    anyhow::ensure!(
        full_digest.len() >= 20,
        "CDHash digest shorter than 20 bytes"
    );
    let cdhash_20 = &full_digest[..20];

    let plist_vals = extract_signed_attr_values(signed_attrs_der, OID_APPLE_CD_HASHES_PLIST)?;
    let der_vals = extract_signed_attr_values(signed_attrs_der, OID_APPLE_CD_HASHES_DER)?;
    anyhow::ensure!(
        !plist_vals.is_empty() || !der_vals.is_empty(),
        "Apple CMS signedAttrs missing both 1.2.840.113635.100.9.1 and 1.2.840.113635.100.9.2"
    );

    let mut matched_plist = false;
    for val_tlv in &plist_vals {
        anyhow::ensure!(
            val_tlv.first() == Some(&0x04),
            "Apple CMS attribute 1.2.840.113635.100.9.1 must be an OCTET STRING"
        );
        let xml_bytes = strip_der_tlv_header(val_tlv)?;
        let plist_val: plist::Value = plist::from_reader_xml(std::io::Cursor::new(xml_bytes))
            .context("Failed parsing Apple CMS 1.2.840.113635.100.9.1 cdhashes XML plist")?;
        let cdhashes = plist_val
            .as_dictionary()
            .and_then(|d| d.get("cdhashes"))
            .and_then(|v| v.as_array())
            .context("Apple CMS 1.2.840.113635.100.9.1 plist missing 'cdhashes' array")?;
        let matched = cdhashes
            .iter()
            .filter_map(|v| v.as_data())
            .any(|d| d == cdhash_20);
        anyhow::ensure!(
            matched,
            "Alternate CS_CodeDirectory CDHash is not authenticated by Apple CMS 1.2.840.113635.100.9.1"
        );
        matched_plist = true;
    }

    let mut matched_der = false;
    if !der_vals.is_empty() {
        let expected_oid = encode_asn1_oid_der(alg_oid)?;
        let mut saw_alg_entry = false;
        for val_tlv in &der_vals {
            anyhow::ensure!(
                val_tlv.first() == Some(&0x30),
                "Apple CMS attribute 1.2.840.113635.100.9.2 must be a DER SEQUENCE"
            );
            let seq_body = strip_der_tlv_header(val_tlv)?;
            let (oid_tlv, rest) = split_der_tlv(seq_body)?;
            let (hash_tlv, trailing) = split_der_tlv(rest)?;
            anyhow::ensure!(
                trailing.is_empty(),
                "Trailing bytes in Apple CMS 1.2.840.113635.100.9.2 SEQUENCE"
            );
            anyhow::ensure!(
                hash_tlv.first() == Some(&0x04),
                "Apple CMS attribute 1.2.840.113635.100.9.2 digest must be an OCTET STRING"
            );
            if oid_tlv == expected_oid.as_slice() {
                saw_alg_entry = true;
                let actual_hash = strip_der_tlv_header(hash_tlv)?;
                if actual_hash == full_digest.as_slice() {
                    matched_der = true;
                }
            }
        }
        if saw_alg_entry {
            anyhow::ensure!(
                matched_der,
                "Alternate CS_CodeDirectory CDHash mismatch in Apple CMS 1.2.840.113635.100.9.2"
            );
        }
    }

    anyhow::ensure!(
        matched_plist || matched_der,
        "Alternate CS_CodeDirectory CDHash is not referenced by CMS signed attributes (.9.1/.9.2)"
    );
    Ok(())
}

/// Cryptographically verifies an Apple detached CMS `SignedData` over `slot0_cd_blob`, checks
/// Apple's CDHash signed attributes against `sha256_cd_blob` and every alternate CodeDirectory
/// in `alt_cds`, validates any embedded RFC 3161 timestamp, and evaluates the signer against `policy`.
#[allow(clippy::type_complexity)]
pub(crate) fn evaluate_apple_cms_trust(
    cms_der: &[u8],
    slot0_cd_blob: &[u8],
    sha256_cd_blob: &[u8],
    alt_cds: &[(&ParsedCodeDirectory, &[u8])],
    policy: &TrustPolicy,
) -> Result<(
    TrustStatus,
    Option<VerifiedSigner>,
    Option<VerifiedTimestamp>,
    Vec<String>,
)> {
    let cms_signer = verify_cms_signed_data_detailed(cms_der, Some(slot0_cd_blob), false)
        .context("CMS SignedData cryptographic verification failed")?;

    let signed_attrs = cms_signer
        .signed_attrs_der
        .as_deref()
        .context("Apple CMS SignedData is missing required signedAttrs")?;
    verify_apple_cms_cdhash_attrs(signed_attrs, sha256_cd_blob)?;
    for (alt_cd, alt_blob) in alt_cds {
        verify_apple_cms_cdhash_attrs_any(signed_attrs, alt_blob, alt_cd.hash_type).with_context(
            || {
                format!(
                    "Unauthenticated alternate CS_CodeDirectory (hash_type={})",
                    alt_cd.hash_type
                )
            },
        )?;
    }

    let fingerprint_sha256 = hex::encode(Sha256::digest(&cms_signer.cert_der));
    let key_algorithm = parse_x509_certificate_summaries(&cms_signer.cert_der)
        .ok()
        .and_then(|mut s| s.pop())
        .map(|s| s.key_algorithm)
        .unwrap_or_else(|| "unknown".to_string());

    let signer_info = VerifiedSigner {
        subject_dn: cms_signer.subject_dn.clone(),
        fingerprint_sha256: fingerprint_sha256.clone(),
        key_algorithm,
    };

    let mut diagnostics = Vec::new();
    let mut timestamp: Option<VerifiedTimestamp> = None;
    let mut tsa_time = None;
    if let Some(ref ts_der) = cms_signer.timestamp_token_der {
        let ts_verified = verify_tsa_token(ts_der, &cms_signer.signature_bytes, None, policy)
            .context("Embedded RFC 3161 TimeStampToken verification failed")?;
        // Only a trusted TSA timestamp may excuse an expired signing cert.
        if ts_verified.tsa_trusted && ts_verified.gen_time_unix >= 0 {
            tsa_time = Some(UNIX_EPOCH + Duration::from_secs(ts_verified.gen_time_unix as u64));
        } else if !ts_verified.tsa_trusted {
            diagnostics.push(
                "Embedded RFC 3161 TSA timestamp is untrusted; validating signer against current/check time"
                    .to_string(),
            );
        }
        timestamp = Some(ts_verified);
    }

    let intermediates: Vec<Vec<u8>> = cms_signer
        .chain_der
        .iter()
        .filter(|c| c.as_slice() != cms_signer.cert_der.as_slice())
        .cloned()
        .collect();
    let effective_check_time = match policy {
        TrustPolicy::X509TrustStore { check_time, .. } => tsa_time.or(*check_time),
        _ => tsa_time,
    };
    let trust_status = evaluate_x509_trust_policy(
        &cms_signer.cert_der,
        &intermediates,
        policy,
        Some(&[OID_EKU_CODE_SIGNING]),
        effective_check_time,
        false,
        true,
        &mut diagnostics,
    );

    Ok((trust_status, Some(signer_info), timestamp, diagnostics))
}

/// Convenience helper for building a [`VerificationReport`].
pub(crate) fn make_verification_report(
    artifact_path: &std::path::Path,
    verified_integrity: bool,
    trust_status: TrustStatus,
    signer: Option<VerifiedSigner>,
    timestamp: Option<VerifiedTimestamp>,
    diagnostics: Vec<String>,
) -> VerificationReport {
    VerificationReport {
        artifact_path: artifact_path.to_path_buf(),
        verified_integrity,
        trust_status,
        signer,
        timestamp,
        diagnostics,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crorust_common::crypto::cms::verify_cms_signed_data;

    #[test]
    fn test_apple_cms_signed_data_roundtrip_rsa_and_ecdsa() -> Result<()> {
        let mock_cd = b"mock-code-directory-payload-for-cms-test";

        for signer in [
            IdentityKeypair::debug_identity().clone(),
            IdentityKeypair::test_ecdsa_p256_identity(),
            IdentityKeypair::test_ecdsa_p384_identity(),
        ] {
            let cms_der = sign_code_directory_cms(mock_cd, &signer, None)?;
            verify_cms_signed_data(&cms_der, Some(mock_cd))?;
            assert!(verify_cms_signed_data(&cms_der, Some(b"tampered")).is_err());

            // Verify both Apple CDHash OIDs are present in the DER SignedData.
            let oid1 = encode_asn1_oid_der(OID_APPLE_CD_HASHES_PLIST)?;
            let oid2 = encode_asn1_oid_der(OID_APPLE_CD_HASHES_DER)?;
            assert!(
                cms_der.windows(oid1.len()).any(|w| w == oid1.as_slice()),
                "CMS must contain Apple 1.2.840.113635.100.9.1 CDHashes plist attribute"
            );
            assert!(
                cms_der.windows(oid2.len()).any(|w| w == oid2.as_slice()),
                "CMS must contain Apple 1.2.840.113635.100.9.2 Hash Agility v2 attribute"
            );
            // Verify trailing newline in the embedded XML plist.
            assert!(
                cms_der.windows(9).any(|w| w == b"</plist>\n"),
                "Apple CDHashes XML plist must end with a trailing newline"
            );
        }
        Ok(())
    }
}
