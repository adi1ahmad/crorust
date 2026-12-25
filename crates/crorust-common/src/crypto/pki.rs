use crate::crypto::cms::encode_der_tlv;
use crate::crypto::identity_keypair::{
    extract_serial_bytes, format_x509_name_rfc4514, parse_x509_time_unix, OID_EC_PUBLIC_KEY,
    OID_RSA_ENCRYPTION, OID_SECP256R1, OID_SECP384R1,
};
use crate::crypto::tsa::encode_oid_der;
use anyhow::{bail, Context, Result};
use rasn_pkix::Certificate;
use ring::hmac;
use ring::rand::SystemRandom;
use ring::signature::{
    EcdsaKeyPair, KeyPair, RsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING,
    ECDSA_P256_SHA256_FIXED_SIGNING, RSA_PKCS1_SHA256,
};
use sha2::{Digest, Sha256, Sha384};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateSummary {
    pub subject: String,
    pub issuer: String,
    pub serial_hex: String,
    pub not_before_utc: i64,
    pub not_after_utc: i64,
    pub key_algorithm: String,
    pub sha256_fingerprint: String,
    pub sha1_fingerprint: String,
}

/// Computes the 20-byte SHA-1 fingerprint of a DER payload using `ring`.
pub fn sha1_fingerprint(der: &[u8]) -> [u8; 20] {
    let d = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, der);
    let mut out = [0u8; 20];
    out.copy_from_slice(d.as_ref());
    out
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let d = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

pub fn sha384_bytes(data: &[u8]) -> [u8; 48] {
    let d = Sha384::digest(data);
    let mut out = [0u8; 48];
    out.copy_from_slice(&d);
    out
}

/// Parses one or more X.509 certificates from PEM or raw DER bytes into [`CertificateSummary`] values.
pub fn parse_x509_certificate_summaries(pem_or_der: &[u8]) -> Result<Vec<CertificateSummary>> {
    let der_certs: Vec<Vec<u8>> = if let Ok(text) = std::str::from_utf8(pem_or_der) {
        if text.contains("-----BEGIN CERTIFICATE-----") {
            super::decode_pem_blocks(text)
                .context("Failed to parse PEM certificates")?
                .into_iter()
                .filter(|(tag, _)| tag == "CERTIFICATE")
                .map(|(_, contents)| contents)
                .collect()
        } else {
            vec![pem_or_der.to_vec()]
        }
    } else {
        vec![pem_or_der.to_vec()]
    };

    anyhow::ensure!(!der_certs.is_empty(), "No X.509 certificates found");

    let mut summaries = Vec::with_capacity(der_certs.len());
    for der in &der_certs {
        let cert = rasn::der::decode::<Certificate>(der)
            .map_err(|err| anyhow::anyhow!("Failed decoding X.509 certificate DER: {err}"))?;
        let spki = &cert.tbs_certificate.subject_public_key_info;
        let alg_oid: &[u32] = spki.algorithm.algorithm.as_ref();
        let key_algorithm = if alg_oid == OID_RSA_ENCRYPTION {
            "RSA".to_string()
        } else if alg_oid == OID_EC_PUBLIC_KEY {
            "ECDSA".to_string()
        } else {
            alg_oid
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(".")
        };
        summaries.push(CertificateSummary {
            subject: format_x509_name_rfc4514(&cert.tbs_certificate.subject),
            issuer: format_x509_name_rfc4514(&cert.tbs_certificate.issuer),
            serial_hex: hex::encode(extract_serial_bytes(&cert.tbs_certificate.serial_number)),
            not_before_utc: parse_x509_time_unix(&cert.tbs_certificate.validity.not_before)?,
            not_after_utc: parse_x509_time_unix(&cert.tbs_certificate.validity.not_after)?,
            key_algorithm,
            sha256_fingerprint: hex::encode(sha256_bytes(der)),
            sha1_fingerprint: hex::encode(sha1_fingerprint(der)),
        });
    }
    Ok(summaries)
}

/// Builds a DER-encoded PKCS#10 Certificate Signing Request (`CertificationRequest`) for a
/// PKCS#8 RSA or ECDSA P-256 private key with `CN=<subject_cn>`.
pub fn build_pkcs10_csr_der(private_key_pkcs8_der: &[u8], subject_cn: &str) -> Result<Vec<u8>> {
    anyhow::ensure!(!subject_cn.is_empty(), "CSR subject CN must not be empty");
    let rng = SystemRandom::new();

    // Subject: SEQUENCE { SET { SEQUENCE { OID(2.5.4.3 CN), UTF8String(subject_cn) } } }
    let cn_oid = encode_oid_der(&[2, 5, 4, 3])?;
    let cn_val = encode_der_tlv(0x0C, subject_cn.as_bytes());
    let mut atv_body = Vec::with_capacity(cn_oid.len() + cn_val.len());
    atv_body.extend_from_slice(&cn_oid);
    atv_body.extend_from_slice(&cn_val);
    let rdn = encode_der_tlv(0x31, &encode_der_tlv(0x30, &atv_body));
    let subject_der = encode_der_tlv(0x30, &rdn);

    let (spki_der, sig_alg_der, signature) =
        if let Ok(rsa) = RsaKeyPair::from_pkcs8(private_key_pkcs8_der) {
            // SPKI: SEQUENCE { SEQUENCE { OID(rsaEncryption), NULL }, BIT STRING(0x00 || pub_pkcs1) }
            let mut alg_body = encode_oid_der(OID_RSA_ENCRYPTION)?;
            alg_body.extend_from_slice(&[0x05, 0x00]);
            let spki_alg = encode_der_tlv(0x30, &alg_body);
            let mut pub_bits = vec![0x00];
            pub_bits.extend_from_slice(rsa.public_key().as_ref());
            let spki = encode_der_tlv(0x30, &[spki_alg, encode_der_tlv(0x03, &pub_bits)].concat());

            let cri_der = encode_certification_request_info(&subject_der, &spki);
            let mut sig = vec![0u8; rsa.public().modulus_len()];
            rsa.sign(&RSA_PKCS1_SHA256, &rng, &cri_der, &mut sig)
                .map_err(|_| anyhow::anyhow!("RSA PKCS#10 CSR signing failed"))?;

            let mut sig_alg_body = encode_oid_der(&[1, 2, 840, 113549, 1, 1, 11])?;
            sig_alg_body.extend_from_slice(&[0x05, 0x00]);
            (spki, encode_der_tlv(0x30, &sig_alg_body), sig)
        } else if let Ok(ec) =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, private_key_pkcs8_der, &rng)
        {
            let mut alg_body = encode_oid_der(OID_EC_PUBLIC_KEY)?;
            alg_body.extend_from_slice(&encode_oid_der(OID_SECP256R1)?);
            let spki_alg = encode_der_tlv(0x30, &alg_body);
            let mut pub_bits = vec![0x00];
            pub_bits.extend_from_slice(ec.public_key().as_ref());
            let spki = encode_der_tlv(0x30, &[spki_alg, encode_der_tlv(0x03, &pub_bits)].concat());

            let cri_der = encode_certification_request_info(&subject_der, &spki);
            let sig = ec
                .sign(&rng, &cri_der)
                .map_err(|_| anyhow::anyhow!("ECDSA P-256 PKCS#10 CSR signing failed"))?
                .as_ref()
                .to_vec();

            // RFC 5758 §3.2: ECDSA signatureAlgorithm has NO NULL parameters.
            let sig_alg = encode_der_tlv(0x30, &encode_oid_der(&[1, 2, 840, 10045, 4, 3, 2])?);
            (spki, sig_alg, sig)
        } else {
            bail!("build_pkcs10_csr_der requires a PKCS#8 RSA or ECDSA P-256 private key");
        };

    let cri_der = encode_certification_request_info(&subject_der, &spki_der);
    let mut sig_bits = Vec::with_capacity(1 + signature.len());
    sig_bits.push(0x00);
    sig_bits.extend_from_slice(&signature);
    let sig_bit_string = encode_der_tlv(0x03, &sig_bits);

    let mut csr_body = Vec::with_capacity(cri_der.len() + sig_alg_der.len() + sig_bit_string.len());
    csr_body.extend_from_slice(&cri_der);
    csr_body.extend_from_slice(&sig_alg_der);
    csr_body.extend_from_slice(&sig_bit_string);
    Ok(encode_der_tlv(0x30, &csr_body))
}

fn encode_certification_request_info(subject_der: &[u8], spki_der: &[u8]) -> Vec<u8> {
    // CertificationRequestInfo ::= SEQUENCE {
    //   version INTEGER(0), subject Name, subjectPKInfo SubjectPublicKeyInfo, attributes [0] IMPLICIT
    // }
    let mut body = Vec::with_capacity(3 + subject_der.len() + spki_der.len() + 2);
    body.extend_from_slice(&[0x02, 0x01, 0x00]); // version = 0
    body.extend_from_slice(subject_der);
    body.extend_from_slice(spki_der);
    body.extend_from_slice(&[0xA0, 0x00]); // empty [0] IMPLICIT attributes
    encode_der_tlv(0x30, &body)
}

/// Signs `message` with an ECDSA P-256 PKCS#8 PEM key using fixed-width IEEE P1363 `r || s`
/// format (64 bytes), as required for App Store Connect ES256 JWTs.
pub fn sign_es256_fixed(pkcs8_pem: &str, message: &[u8]) -> Result<Vec<u8>> {
    let (_, parsed_der) = super::decode_pem_block(pkcs8_pem)
        .context("Failed parsing ES256 PKCS#8 PEM private key")?;
    let rng = SystemRandom::new();
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &parsed_der, &rng)
        .map_err(|err| anyhow::anyhow!("Invalid ECDSA P-256 PKCS#8 private key: {err}"))?;
    let sig = kp
        .sign(&rng, message)
        .map_err(|_| anyhow::anyhow!("ES256 signing failed"))?;
    Ok(sig.as_ref().to_vec())
}

/// Validates that `pkcs8_pem` contains a loadable ECDSA P-256 PKCS#8 private key.
pub fn validate_p256_pkcs8_pem(pkcs8_pem: &str) -> Result<()> {
    let (_, parsed_der) =
        super::decode_pem_block(pkcs8_pem).context("Failed parsing P-256 PKCS#8 PEM")?;
    let rng = SystemRandom::new();
    let _ = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &parsed_der, &rng)
        .map_err(|err| anyhow::anyhow!("Invalid ECDSA P-256 PKCS#8 private key: {err}"))?;
    let _ = OID_SECP384R1; // keep constant referenced
    Ok(())
}

/// Computes HMAC-SHA256 (`ring::hmac::HMAC_SHA256`) for AWS S3 SigV4 and similar MACs.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&k, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::identity_keypair::{IdentityKeypair, DEFAULT_DEBUG_PEM};

    #[test]
    fn test_pkcs10_csr_and_es256_fixed_and_hmac_sha256() -> Result<()> {
        // 1. RSA-2048 PKCS#10 CSR
        let rsa = IdentityKeypair::debug_identity();
        let csr_der = build_pkcs10_csr_der(rsa.private_key_pkcs8_der(), "CroRust App")?;
        assert_eq!(csr_der[0], 0x30);
        assert!(csr_der.len() > 300);

        // 2. ECDSA P-256 PKCS#10 CSR & ES256 fixed 64-byte signature
        let p256 = IdentityKeypair::test_ecdsa_p256_identity();
        let ec_csr_der = build_pkcs10_csr_der(p256.private_key_pkcs8_der(), "CroRust EC")?;
        assert_eq!(ec_csr_der[0], 0x30);

        let p256_pem = super::super::encode_pem_block("PRIVATE KEY", p256.private_key_pkcs8_der());
        validate_p256_pkcs8_pem(&p256_pem)?;
        let es256_sig = sign_es256_fixed(&p256_pem, b"eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJ0ZXN0In0")?;
        assert_eq!(
            es256_sig.len(),
            64,
            "ES256 fixed signature must be 64 bytes (r || s)"
        );

        // 3. HMAC-SHA256 (RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?")
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex::encode(mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        // 4. Certificate summary parsing
        let summaries = parse_x509_certificate_summaries(DEFAULT_DEBUG_PEM.as_bytes())?;
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].key_algorithm, "RSA");
        assert!(summaries[0].subject.contains("CroRust Debug Certificate"));
        assert_eq!(summaries[0].sha1_fingerprint.len(), 40);
        assert_eq!(summaries[0].sha256_fingerprint.len(), 64);

        Ok(())
    }
}
