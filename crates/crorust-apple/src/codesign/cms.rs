//! Apple-specific detached CMS `SignedData` builder over a `CS_CodeDirectory` blob.
//!
//! Delegates all cryptographic signing, RFC 5652 DER canonicalization, and optional
//! offline-pure RFC 3161 timestamping to `crorust_common::crypto::cms::CmsSignedDataBuilder`.

use crate::codesign::apple_certs::resolve_additional_apple_chain;
use anyhow::{Context, Result};
use crorust_common::crypto::cms::{
    encode_asn1_oid_der, encode_cms_attribute, encode_der_tlv, extract_signed_attr_values,
    split_der_tlv, strip_der_tlv_header, verify_cms_signed_data_detailed, CmsContentMode,
    CmsSignedDataBuilder, RsaCmsSigOidMode, TsaTransportCallback,
};
use crorust_common::crypto::pki::parse_x509_certificate_summaries;
use crorust_common::crypto::trust::{
    is_default_debug_cert_der, verify_x509_chain, TrustPolicy, TrustStatus, VerificationReport,
    VerifiedSigner, VerifiedTimestamp, OID_EKU_CODE_SIGNING,
};
use crorust_common::crypto::tsa::{verify_tsa_token, TimestampAttrOid, OID_SHA256};
use crorust_common::{IdentityKeypair, SigningKeyAlgorithm};
use sha2::{Digest, Sha256};
use std::time::{Duration, UNIX_EPOCH};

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
        let plist_val: plist::Value = plist::from_bytes(xml_bytes)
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

/// Cryptographically verifies an Apple detached CMS `SignedData` over `slot0_cd_blob`, checks
/// Apple's CDHash signed attributes against `sha256_cd_blob`, validates any embedded RFC 3161
/// timestamp, and evaluates the signer against `policy`.
#[allow(clippy::type_complexity)]
pub(crate) fn evaluate_apple_cms_trust(
    cms_der: &[u8],
    slot0_cd_blob: &[u8],
    sha256_cd_blob: &[u8],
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
        }
        timestamp = Some(ts_verified);
    }

    let trust_status = match policy {
        TrustPolicy::IntegrityOnly => {
            if is_default_debug_cert_der(&cms_signer.cert_der) {
                diagnostics.push("Artifact is signed with built-in CroRust debug key".to_string());
                TrustStatus::DebugKey
            } else {
                TrustStatus::IntegrityOnly
            }
        }
        TrustPolicy::PinnedFingerprints(allowed) => {
            if allowed
                .iter()
                .any(|fp| fp.eq_ignore_ascii_case(&fingerprint_sha256))
            {
                TrustStatus::Trusted
            } else if is_default_debug_cert_der(&cms_signer.cert_der) {
                diagnostics.push("Artifact is signed with built-in CroRust debug key".to_string());
                TrustStatus::DebugKey
            } else {
                diagnostics.push(format!(
                    "Signer fingerprint {fingerprint_sha256} is not in PinnedFingerprints"
                ));
                TrustStatus::Untrusted
            }
        }
        TrustPolicy::X509TrustStore {
            roots_pem,
            check_time,
            clock_skew,
            ..
        } => {
            let intermediates: &[Vec<u8>] = if cms_signer.chain_der.len() > 1 {
                &cms_signer.chain_der[1..]
            } else {
                &[]
            };
            let effective_time = tsa_time.or(*check_time);
            match verify_x509_chain(
                &cms_signer.cert_der,
                intermediates,
                roots_pem,
                Some(OID_EKU_CODE_SIGNING),
                effective_time,
                *clock_skew,
                false,
            ) {
                Ok(chain_diags) => {
                    diagnostics.extend(chain_diags);
                    TrustStatus::Trusted
                }
                Err(err) => {
                    diagnostics.push(format!("X.509 trust validation failed: {err:#}"));
                    if is_default_debug_cert_der(&cms_signer.cert_der) {
                        TrustStatus::DebugKey
                    } else {
                        TrustStatus::Untrusted
                    }
                }
            }
        }
        TrustPolicy::PinnedOpenPgpKeys { .. } => {
            diagnostics
                .push("OpenPGP trust policy is not applicable to Apple CMS signatures".into());
            TrustStatus::Untrusted
        }
    };

    Ok((trust_status, Some(signer_info), timestamp, diagnostics))
}

/// Helper to merge a nested component's [`TrustStatus`] into a parent [`VerificationReport`],
/// ensuring a trusted parent never masks an untrusted, debug-key, or ad-hoc nested binary.
pub(crate) fn combine_trust_status(parent: TrustStatus, child: TrustStatus) -> TrustStatus {
    let rank = |s: &TrustStatus| match s {
        TrustStatus::Trusted => 5,
        TrustStatus::IntegrityOnly => 4,
        TrustStatus::DebugKey => 3,
        TrustStatus::UnverifiedSelfSigned => 2,
        TrustStatus::AdHoc => 1,
        TrustStatus::Untrusted => 0,
    };
    if rank(&child) < rank(&parent) {
        child
    } else {
        parent
    }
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
