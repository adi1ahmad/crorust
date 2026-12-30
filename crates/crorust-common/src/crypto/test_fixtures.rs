//! Synthetic X.509 certificate and CA chain minting helpers for cross-crate unit and
//! integration tests (`feature = "test-fixtures"`).
//!
//! Keeping these helpers inside `crorust-common` ensures `rasn` and `rasn-pkix` stay
//! strictly isolated away from Tier-2 format crates (`crorust-windows`, etc.).

use crate::crypto::cms::encode_der_tlv;
use crate::crypto::identity_keypair::{IdentityKeypair, SigningKeyAlgorithm};
use crate::crypto::trust::OID_EKU_CODE_SIGNING;
use anyhow::Result;
use rasn::prelude::*;
use rasn_pkix::{
    AlgorithmIdentifier, AttributeTypeAndValue, Certificate, Extension, Name,
    RelativeDistinguishedName, SubjectPublicKeyInfo, TbsCertificate, Time, Validity, Version,
};

fn pem_block(label: &str, der: &[u8]) -> String {
    pem_rfc7468::encode_string(label, pem_rfc7468::LineEnding::LF, der)
        .expect("PEM encoding must succeed")
}

fn build_x509_name(attrs: &[(&[u32], &str)]) -> Result<Name> {
    let mut rdns = Vec::with_capacity(attrs.len());
    for (oid, val) in attrs {
        let oid_obj =
            ObjectIdentifier::from(Oid::new(oid).ok_or_else(|| anyhow::anyhow!("Invalid OID"))?);
        let val_der = rasn::der::encode(&rasn::types::Utf8String::from(*val))
            .map_err(|e| anyhow::anyhow!("Failed encoding X.509 RDN value: {e}"))?;
        let atv = AttributeTypeAndValue {
            r#type: oid_obj,
            value: Any::new(val_der),
        };
        let mut set = rasn::types::SetOf::new();
        set.insert(atv);
        rdns.push(RelativeDistinguishedName::from(set));
    }
    Ok(Name::RdnSequence(rdns))
}

fn build_utc_time(yy_mm_dd_hh_mm_ss_z: &[u8]) -> Result<Time> {
    let s = std::str::from_utf8(yy_mm_dd_hh_mm_ss_z)?;
    let der = encode_der_tlv(0x17, s.as_bytes());
    rasn::der::decode::<Time>(&der)
        .map_err(|e| anyhow::anyhow!("Failed decoding UTCTime `{s}`: {e}"))
}

fn build_ext(oid: &[u32], critical: bool, value_der: &[u8]) -> Result<Extension> {
    Ok(Extension {
        extn_id: ObjectIdentifier::from(
            Oid::new(oid).ok_or_else(|| anyhow::anyhow!("Invalid ext OID"))?,
        ),
        critical,
        extn_value: OctetString::from(value_der.to_vec()),
    })
}

#[allow(clippy::too_many_arguments)]
fn sign_cert_with_rsa_ca_validity(
    serial: u64,
    issuer: &Name,
    subject: &Name,
    spki_der: &[u8],
    extensions: Vec<Extension>,
    ca_kp: &IdentityKeypair,
    not_before: &[u8],
    not_after: &[u8],
) -> Result<Vec<u8>> {
    let sha256_rsa_alg = AlgorithmIdentifier {
        algorithm: ObjectIdentifier::from(Oid::const_new(&[1, 2, 840, 113549, 1, 1, 11])),
        parameters: Some(Any::new(vec![0x05, 0x00])),
    };
    let spki: SubjectPublicKeyInfo =
        rasn::der::decode(spki_der).map_err(|e| anyhow::anyhow!("Failed decoding SPKI: {e}"))?;
    let tbs = TbsCertificate {
        version: Version::V3,
        serial_number: rasn::types::Integer::from(serial),
        signature: sha256_rsa_alg.clone(),
        issuer: issuer.clone(),
        validity: Validity {
            not_before: build_utc_time(not_before)?,
            not_after: build_utc_time(not_after)?,
        },
        subject: subject.clone(),
        subject_public_key_info: spki,
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: Some(extensions.into()),
    };
    let tbs_der =
        rasn::der::encode(&tbs).map_err(|e| anyhow::anyhow!("Failed encoding TBS: {e}"))?;
    let sig = ca_kp.sign_with_algorithm(SigningKeyAlgorithm::RsaPkcs1v15Sha256, &tbs_der)?;
    let cert = Certificate {
        tbs_certificate: tbs,
        signature_algorithm: sha256_rsa_alg,
        signature_value: rasn::types::BitString::from_slice(&sig),
    };
    rasn::der::encode(&cert).map_err(|e| anyhow::anyhow!("Failed encoding Certificate: {e}"))
}

/// Builds a synthetic RSA root CA (PEM bytes) and an ECDSA P-256 code-signing leaf
/// `IdentityKeypair` issued by that CA with the requested subject RDN attributes.
pub fn build_test_ca_and_code_signing_leaf(
    leaf_attrs: &[(&[u32], &str)],
) -> Result<(Vec<u8>, IdentityKeypair)> {
    let ca_kp = IdentityKeypair::debug_identity();
    let leaf_base = IdentityKeypair::test_ecdsa_p256_identity();

    let ca_name = build_x509_name(&[(&[2, 5, 4, 6], "US"), (&[2, 5, 4, 3], "CroRust Test CA")])?;
    let leaf_name = build_x509_name(leaf_attrs)?;

    let ca_exts = vec![
        build_ext(&[2, 5, 29, 19], true, &[0x30, 0x03, 0x01, 0x01, 0xFF])?,
        build_ext(&[2, 5, 29, 15], true, &[0x03, 0x02, 0x02, 0x04])?,
    ];
    let ca_der = sign_cert_with_rsa_ca_validity(
        1,
        &ca_name,
        &ca_name,
        ca_kp.spki_der(),
        ca_exts,
        ca_kp,
        b"240101000000Z",
        b"350101000000Z",
    )?;
    let ca_pem = pem_block("CERTIFICATE", &ca_der).into_bytes();

    let eku_oid = rasn::der::encode(&ObjectIdentifier::from(
        Oid::new(OID_EKU_CODE_SIGNING).expect("codeSigning OID"),
    ))
    .map_err(|e| anyhow::anyhow!("Failed encoding EKU OID: {e}"))?;
    let eku_seq = encode_der_tlv(0x30, &eku_oid);
    let leaf_exts = vec![
        build_ext(&[2, 5, 29, 15], true, &[0x03, 0x02, 0x07, 0x80])?,
        build_ext(&[2, 5, 29, 37], false, &eku_seq)?,
    ];
    let leaf_der = sign_cert_with_rsa_ca_validity(
        2,
        &ca_name,
        &leaf_name,
        leaf_base.spki_der(),
        leaf_exts,
        ca_kp,
        b"240101000000Z",
        b"350101000000Z",
    )?;

    let bundle = format!(
        "{}{}",
        pem_block("CERTIFICATE", &leaf_der),
        pem_block("PRIVATE KEY", leaf_base.private_key_pkcs8_der()),
    );
    let leaf_kp = IdentityKeypair::new(&bundle)?;
    Ok((ca_pem, leaf_kp))
}

/// Builds a synthetic RSA root CA (PEM bytes), a code-signing ECDSA leaf, and a trusted
/// RFC 3161 TSA leaf (`critical id-kp-timeStamping` EKU) valid from 2019 through 2035.
pub fn build_test_ca_code_signing_and_tsa() -> Result<(Vec<u8>, IdentityKeypair, IdentityKeypair)> {
    let ca_kp = IdentityKeypair::debug_identity();
    let ca_name = build_x509_name(&[(&[2, 5, 4, 6], "US"), (&[2, 5, 4, 3], "TSA Test CA")])?;
    let ca_exts = vec![
        build_ext(&[2, 5, 29, 19], true, &[0x30, 0x03, 0x01, 0x01, 0xFF])?,
        build_ext(&[2, 5, 29, 15], true, &[0x03, 0x02, 0x02, 0x04])?,
    ];
    let ca_der = sign_cert_with_rsa_ca_validity(
        1,
        &ca_name,
        &ca_name,
        ca_kp.spki_der(),
        ca_exts,
        ca_kp,
        b"240101000000Z",
        b"350101000000Z",
    )?;
    let ca_pem = pem_block("CERTIFICATE", &ca_der).into_bytes();

    let leaf_base = IdentityKeypair::test_ecdsa_p256_identity();
    let leaf_name = build_x509_name(&[(&[2, 5, 4, 6], "US"), (&[2, 5, 4, 3], "TSA Leaf")])?;
    let eku_cs_oid = rasn::der::encode(&ObjectIdentifier::from(
        Oid::new(OID_EKU_CODE_SIGNING).expect("codeSigning OID"),
    ))
    .map_err(|e| anyhow::anyhow!("Failed encoding codeSigning EKU: {e}"))?;
    let leaf_exts = vec![
        build_ext(&[2, 5, 29, 15], true, &[0x03, 0x02, 0x07, 0x80])?,
        build_ext(&[2, 5, 29, 37], false, &encode_der_tlv(0x30, &eku_cs_oid))?,
    ];
    let leaf_der = sign_cert_with_rsa_ca_validity(
        2,
        &ca_name,
        &leaf_name,
        leaf_base.spki_der(),
        leaf_exts,
        ca_kp,
        b"240101000000Z",
        b"350101000000Z",
    )?;
    let leaf_kp = IdentityKeypair::new(&format!(
        "{}{}",
        pem_block("CERTIFICATE", &leaf_der),
        pem_block("PRIVATE KEY", leaf_base.private_key_pkcs8_der()),
    ))?;

    let tsa_name = build_x509_name(&[(&[2, 5, 4, 6], "US"), (&[2, 5, 4, 3], "Trusted Mock TSA")])?;
    let eku_ts_oid = rasn::der::encode(&ObjectIdentifier::from(
        Oid::new(&[1, 3, 6, 1, 5, 5, 7, 3, 8]).expect("timeStamping OID"),
    ))
    .map_err(|e| anyhow::anyhow!("Failed encoding timeStamping EKU: {e}"))?;
    let tsa_exts = vec![
        build_ext(&[2, 5, 29, 15], true, &[0x03, 0x02, 0x07, 0x80])?,
        build_ext(&[2, 5, 29, 37], true, &encode_der_tlv(0x30, &eku_ts_oid))?,
    ];
    let tsa_der = sign_cert_with_rsa_ca_validity(
        3,
        &ca_name,
        &tsa_name,
        ca_kp.spki_der(),
        tsa_exts,
        ca_kp,
        b"190101000000Z",
        b"350101000000Z",
    )?;
    let tsa_kp = IdentityKeypair::new(&format!(
        "{}{}",
        pem_block("CERTIFICATE", &tsa_der),
        pem_block("PRIVATE KEY", ca_kp.private_key_pkcs8_der()),
    ))?;

    Ok((ca_pem, leaf_kp, tsa_kp))
}

/// Clones `IdentityKeypair::debug_identity()`'s X.509 certificate, replaces its `subject`
/// with the given `(OID, UTF-8 string)` RDN sequence, and returns the re-encoded DER bytes
/// (for DN formatting tests — signature is intentionally invalidated).
pub fn test_cert_der_with_subject(subject_attrs: &[(&[u32], &str)]) -> Result<Vec<u8>> {
    let mut cert = IdentityKeypair::debug_identity().x509_certificate().clone();
    cert.tbs_certificate.subject = build_x509_name(subject_attrs)?;
    rasn::der::encode(&cert).map_err(|e| anyhow::anyhow!("Failed encoding cert: {e}"))
}
