use crate::crypto::cms::{encode_der_tlv, strip_der_tlv_header};
use crate::crypto::identity_keypair::split_next_der_tlv;
use anyhow::{bail, Context, Result};
use ring::rand::{SecureRandom, SystemRandom};
use sha2::{Digest, Sha256};

pub const OID_SHA256: &[u32] = &[2, 16, 840, 1, 101, 3, 4, 2, 1];
pub const OID_SHA384: &[u32] = &[2, 16, 840, 1, 101, 3, 4, 2, 2];
pub const OID_SHA512: &[u32] = &[2, 16, 840, 1, 101, 3, 4, 2, 3];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimestampAttrOid {
    /// `1.3.6.1.4.1.311.3.3.1` (`szOID_RFC3161_counterSign`, Windows Authenticode).
    MicrosoftRfc3161CounterSign,
    /// `1.2.840.113549.1.9.16.2.14` (`id-aa-timeStampToken`, Apple CMS / RFC 3161 standard).
    Rfc3161SignatureTimeStampToken,
}

impl TimestampAttrOid {
    pub const fn oid(self) -> &'static [u32] {
        match self {
            Self::MicrosoftRfc3161CounterSign => &[1, 3, 6, 1, 4, 1, 311, 3, 3, 1],
            Self::Rfc3161SignatureTimeStampToken => &[1, 2, 840, 113549, 1, 9, 16, 2, 14],
        }
    }
}

/// Encodes an OID arc slice (e.g. `&[2, 16, 840, 1, 101, 3, 4, 2, 1]`) into a DER `OBJECT IDENTIFIER` TLV.
pub(crate) fn encode_oid_der(arcs: &[u32]) -> Result<Vec<u8>> {
    anyhow::ensure!(arcs.len() >= 2, "OID must have at least 2 arcs");
    anyhow::ensure!(arcs[0] <= 2, "OID first arc must be 0, 1, or 2");
    anyhow::ensure!(
        arcs[0] == 2 || arcs[1] < 40,
        "OID second arc must be < 40 when first arc < 2"
    );
    let mut body = Vec::new();
    let first = arcs[0] * 40 + arcs[1];
    encode_oid_subid(first, &mut body);
    for &arc in &arcs[2..] {
        encode_oid_subid(arc, &mut body);
    }
    Ok(encode_der_tlv(0x06, &body))
}

fn encode_oid_subid(mut val: u32, out: &mut Vec<u8>) {
    let mut tmp = [0u8; 5];
    let mut idx = 0usize;
    tmp[idx] = (val & 0x7F) as u8;
    idx += 1;
    val >>= 7;
    while val > 0 {
        tmp[idx] = ((val & 0x7F) as u8) | 0x80;
        idx += 1;
        val >>= 7;
    }
    for i in (0..idx).rev() {
        out.push(tmp[i]);
    }
}

/// Encodes a non-negative `u64` into a minimal DER `INTEGER` TLV (never negative).
pub(crate) fn encode_u64_integer_der(val: u64) -> Vec<u8> {
    let bytes = val.to_be_bytes();
    let first_nonzero = bytes.iter().position(|&b| b != 0).unwrap_or(7);
    let slice = &bytes[first_nonzero..];
    let mut body = Vec::with_capacity(slice.len() + 1);
    if slice[0] & 0x80 != 0 {
        body.push(0x00);
    }
    body.extend_from_slice(slice);
    encode_der_tlv(0x02, &body)
}

/// Decodes a non-negative DER `INTEGER` TLV into `u64`.
fn decode_u64_integer_der(tlv: &[u8]) -> Result<u64> {
    anyhow::ensure!(tlv.first() == Some(&0x02), "Expected ASN.1 INTEGER");
    let body = strip_der_tlv_header(tlv)?;
    anyhow::ensure!(!body.is_empty(), "Empty ASN.1 INTEGER");
    anyhow::ensure!(body[0] & 0x80 == 0, "Expected non-negative ASN.1 INTEGER");
    let trimmed = if body.len() > 1 && body[0] == 0x00 {
        &body[1..]
    } else {
        body
    };
    anyhow::ensure!(trimmed.len() <= 8, "ASN.1 INTEGER overflows u64");
    let mut val = 0u64;
    for &b in trimmed {
        val = (val << 8) | u64::from(b);
    }
    Ok(val)
}

/// Builds an RFC 3161 `TimeStampReq` DER message with `version = 1`, `certReq = true`,
/// and a positive 63-bit `nonce` (`nonce & 0x7FFF_FFFF_FFFF_FFFF`).
pub fn build_timestamp_request(digest_oid: &[u32], digest: &[u8], nonce: u64) -> Result<Vec<u8>> {
    let safe_nonce = nonce & 0x7FFF_FFFF_FFFF_FFFF;
    let version = [0x02u8, 0x01, 0x01]; // INTEGER 1

    // AlgorithmIdentifier ::= SEQUENCE { algorithm OID }
    let oid_der = encode_oid_der(digest_oid)?;
    let hash_alg = encode_der_tlv(0x30, &oid_der);
    let hashed_msg = encode_der_tlv(0x04, digest);
    let mut imprint_body = Vec::with_capacity(hash_alg.len() + hashed_msg.len());
    imprint_body.extend_from_slice(&hash_alg);
    imprint_body.extend_from_slice(&hashed_msg);
    let message_imprint = encode_der_tlv(0x30, &imprint_body);

    let nonce_der = encode_u64_integer_der(safe_nonce);
    let cert_req = [0x01u8, 0x01, 0xFF]; // BOOLEAN TRUE

    let mut req_body = Vec::with_capacity(
        version.len() + message_imprint.len() + nonce_der.len() + cert_req.len(),
    );
    req_body.extend_from_slice(&version);
    req_body.extend_from_slice(&message_imprint);
    req_body.extend_from_slice(&nonce_der);
    req_body.extend_from_slice(&cert_req);
    Ok(encode_der_tlv(0x30, &req_body))
}

/// Parses an RFC 3161 `TimeStampResp` DER payload, verifies `PKIStatus` is `granted (0)` or
/// `grantedWithMods (1)`, verifies `TSTInfo.messageImprint` and `TSTInfo.nonce`, and returns
/// the extracted `TimeStampToken` (`ContentInfo` DER).
///
/// In `v0.0.3` this validates the RFC 3161 response structure, the message-imprint digest, the
/// request nonce, and the self-consistency of the embedded CMS `SignedData` signature (verified
/// against the certificate carried in the token itself). It does **not** validate a trusted TSA
/// root chain, the `id-kp-timeStamping` Extended Key Usage, or `genTime` bounds; those
/// authenticity checks are deferred to `v0.0.4`.
pub fn parse_and_verify_timestamp_response(
    resp_der: &[u8],
    expected_digest: &[u8],
    expected_nonce: u64,
) -> Result<Vec<u8>> {
    let safe_nonce = expected_nonce & 0x7FFF_FFFF_FFFF_FFFF;
    anyhow::ensure!(
        resp_der.first() == Some(&0x30),
        "TimeStampResp must be a DER SEQUENCE"
    );
    let resp_body = strip_der_tlv_header(resp_der)?;
    let (status_info_tlv, rest) = split_next_der_tlv(resp_body)?;
    anyhow::ensure!(
        status_info_tlv.first() == Some(&0x30),
        "TimeStampResp.status must be a PKIStatusInfo SEQUENCE"
    );
    let status_body = strip_der_tlv_header(status_info_tlv)?;
    let (status_int_tlv, _) = split_next_der_tlv(status_body)?;
    let status = decode_u64_integer_der(status_int_tlv)?;
    anyhow::ensure!(
        status == 0 || status == 1,
        "TSA rejected timestamp request with PKIStatus={status}"
    );

    anyhow::ensure!(
        !rest.is_empty(),
        "TimeStampResp granted status={status} but omitted timeStampToken"
    );
    let (tst_content_info_tlv, _) = split_next_der_tlv(rest)?;
    anyhow::ensure!(
        tst_content_info_tlv.first() == Some(&0x30),
        "TimeStampToken must be a ContentInfo SEQUENCE"
    );

    // Cryptographically verify the TimeStampToken CMS SignedData envelope (self-consistency
    // against the embedded signer certificate) before parsing the encapsulated TSTInfo.
    // detached_data = None because TSTInfo is carried inline. Legacy RSA+SHA-1 is permitted
    // here because Apple's production TSA (timestamp.apple.com) signs TimeStampToken
    // SignerInfo with SHA-1 + rsaEncryption even when TSTInfo.messageImprint uses SHA-256.
    // X.509 chain/EKU/genTime trust enforcement is deferred to v0.0.4.
    crate::crypto::cms::verify_cms_signed_data_allow_legacy_sha1(tst_content_info_tlv, None)
        .context("TimeStampToken CMS signature verification failed")?;

    // Extract TSTInfo from ContentInfo -> SignedData -> encapContentInfo -> eContent (OCTET STRING)
    let tst_info_der = extract_tst_info_from_token(tst_content_info_tlv)?;
    verify_tst_info(&tst_info_der, expected_digest, safe_nonce)?;

    Ok(tst_content_info_tlv.to_vec())
}

fn extract_tst_info_from_token(content_info_der: &[u8]) -> Result<Vec<u8>> {
    let ci_body = strip_der_tlv_header(content_info_der)?;
    let (_oid_tlv, ci_rest) = split_next_der_tlv(ci_body)?;
    let (explicit_0_tlv, _) = split_next_der_tlv(ci_rest)?;
    anyhow::ensure!(
        explicit_0_tlv.first() == Some(&0xA0),
        "TimeStampToken ContentInfo missing [0] EXPLICIT SignedData"
    );
    let signed_data_tlv = strip_der_tlv_header(explicit_0_tlv)?;
    let sd_body = strip_der_tlv_header(signed_data_tlv)?;
    // SignedData ::= SEQUENCE { version, digestAlgorithms, encapContentInfo, ... }
    let (_ver, sd_rest) = split_next_der_tlv(sd_body)?;
    let (_digest_algs, sd_rest) = split_next_der_tlv(sd_rest)?;
    let (encap_ci_tlv, _) = split_next_der_tlv(sd_rest)?;
    let encap_body = strip_der_tlv_header(encap_ci_tlv)?;
    let (_econtent_type, encap_rest) = split_next_der_tlv(encap_body)?;
    anyhow::ensure!(
        !encap_rest.is_empty(),
        "TimeStampToken SignedData.encapContentInfo missing eContent"
    );
    let (econtent_0_tlv, _) = split_next_der_tlv(encap_rest)?;
    anyhow::ensure!(
        econtent_0_tlv.first() == Some(&0xA0),
        "TimeStampToken eContent must be [0] EXPLICIT"
    );
    let inner = strip_der_tlv_header(econtent_0_tlv)?;
    match inner.first().copied() {
        Some(0x04) => Ok(strip_der_tlv_header(inner)?.to_vec()),
        Some(0x30) => Ok(inner.to_vec()),
        Some(tag) => bail!("Unexpected TimeStampToken eContent inner tag: 0x{tag:02x}"),
        None => bail!("TimeStampToken eContent is empty"),
    }
}

fn verify_tst_info(tst_info_der: &[u8], expected_digest: &[u8], expected_nonce: u64) -> Result<()> {
    anyhow::ensure!(
        tst_info_der.first() == Some(&0x30),
        "TSTInfo must be a DER SEQUENCE"
    );
    let body = strip_der_tlv_header(tst_info_der)?;
    // TSTInfo ::= SEQUENCE {
    //   version INTEGER { v1(1) },
    //   policy TSAPolicyId (OID),
    //   messageImprint MessageImprint (SEQUENCE),
    //   serialNumber INTEGER,
    //   genTime GeneralizedTime,
    //   accuracy Accuracy OPTIONAL (SEQUENCE),
    //   ordering BOOLEAN DEFAULT FALSE,
    //   nonce INTEGER OPTIONAL,
    //   ...
    // }
    let (_version, rest) = split_next_der_tlv(body)?;
    let (_policy, rest) = split_next_der_tlv(rest)?;
    let (imprint_tlv, rest) = split_next_der_tlv(rest)?;

    // Verify messageImprint.hashAlgorithm OID and messageImprint.hashedMessage
    let imprint_body = strip_der_tlv_header(imprint_tlv)?;
    let (hash_alg_tlv, imprint_rest) = split_next_der_tlv(imprint_body)?;
    anyhow::ensure!(
        hash_alg_tlv.first() == Some(&0x30),
        "TSTInfo.messageImprint.hashAlgorithm must be an AlgorithmIdentifier SEQUENCE"
    );
    let hash_alg_body = strip_der_tlv_header(hash_alg_tlv)?;
    let (hash_oid_tlv, _) = split_next_der_tlv(hash_alg_body)?;
    let expected_oid = match expected_digest.len() {
        32 => OID_SHA256,
        48 => OID_SHA384,
        64 => OID_SHA512,
        len => bail!("Unsupported expected TSA digest length: {len} bytes"),
    };
    let expected_oid_der = encode_oid_der(expected_oid)?;
    anyhow::ensure!(
        hash_oid_tlv == expected_oid_der.as_slice(),
        "TSTInfo.messageImprint.hashAlgorithm OID mismatch for {}-byte digest",
        expected_digest.len()
    );

    let (hashed_msg_tlv, _) = split_next_der_tlv(imprint_rest)?;
    anyhow::ensure!(
        hashed_msg_tlv.first() == Some(&0x04),
        "TSTInfo.messageImprint.hashedMessage must be an OCTET STRING"
    );
    let actual_digest = strip_der_tlv_header(hashed_msg_tlv)?;
    anyhow::ensure!(
        actual_digest == expected_digest,
        "TSTInfo.messageImprint digest mismatch (replay or corrupted TSA response)"
    );

    // Skip serialNumber (INTEGER) and genTime (GeneralizedTime)
    let (_serial, rest) = split_next_der_tlv(rest)?;
    let (_gen_time, mut rest) = split_next_der_tlv(rest)?;

    // Scan remaining optional fields for INTEGER (nonce)
    let mut found_nonce: Option<u64> = None;
    while !rest.is_empty() {
        let (tlv, next) = split_next_der_tlv(rest)?;
        rest = next;
        if tlv.first() == Some(&0x02) {
            found_nonce = Some(decode_u64_integer_der(tlv)?);
            break;
        }
    }

    let actual_nonce =
        found_nonce.context("TSTInfo missing required nonce for replay protection")?;
    anyhow::ensure!(
        actual_nonce == expected_nonce,
        "TSTInfo nonce mismatch: expected {expected_nonce}, got {actual_nonce}"
    );
    Ok(())
}

/// Generates a random positive 63-bit nonce, builds a SHA-256 `TimeStampReq` over
/// `signature_bytes`, invokes `tsa_client`, validates the `TimeStampResp`, and returns
/// the verified `TimeStampToken` (`ContentInfo` DER).
pub fn request_timestamp_token(
    signature_bytes: &[u8],
    tsa_client: &mut dyn FnMut(&[u8]) -> Result<Vec<u8>>,
) -> Result<Vec<u8>> {
    let rng = SystemRandom::new();
    let mut rand_bytes = [0u8; 8];
    rng.fill(&mut rand_bytes)
        .map_err(|_| anyhow::anyhow!("Failed generating random TSA nonce"))?;
    let nonce = u64::from_be_bytes(rand_bytes) & 0x7FFF_FFFF_FFFF_FFFF;

    let sig_digest = Sha256::digest(signature_bytes);
    let req_der = build_timestamp_request(OID_SHA256, &sig_digest, nonce)?;
    let resp_der = tsa_client(&req_der)?;
    parse_and_verify_timestamp_response(&resp_der, &sig_digest, nonce)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wrap_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        assert!(body.len() < 128);
        out.push(body.len() as u8);
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn test_extract_tst_info_empty_econtent_returns_err_not_panic() {
        // Construct a minimal ContentInfo -> [0] SignedData -> encapContentInfo -> [0] empty eContent.
        let empty_econtent_0 = wrap_tlv(0xA0, &[]);
        let econtent_type_oid = wrap_tlv(
            0x06,
            &[
                0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x01, 0x04,
            ],
        );
        let mut encap_body = Vec::new();
        encap_body.extend_from_slice(&econtent_type_oid);
        encap_body.extend_from_slice(&empty_econtent_0);
        let encap_ci = wrap_tlv(0x30, &encap_body);

        let version = wrap_tlv(0x02, &[0x03]);
        let digest_algs = wrap_tlv(0x31, &[]);
        let mut sd_body = Vec::new();
        sd_body.extend_from_slice(&version);
        sd_body.extend_from_slice(&digest_algs);
        sd_body.extend_from_slice(&encap_ci);
        let signed_data = wrap_tlv(0x30, &sd_body);

        let explicit_0 = wrap_tlv(0xA0, &signed_data);
        let signed_data_oid = wrap_tlv(
            0x06,
            &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02],
        );
        let mut ci_body = Vec::new();
        ci_body.extend_from_slice(&signed_data_oid);
        ci_body.extend_from_slice(&explicit_0);
        let content_info = wrap_tlv(0x30, &ci_body);

        let err = extract_tst_info_from_token(&content_info)
            .expect_err("empty eContent must return Err instead of panicking");
        assert!(
            err.to_string().contains("empty"),
            "unexpected error message: {err:#}"
        );
    }

    const OID_TST_INFO: &[u32] = &[1, 2, 840, 113549, 1, 9, 16, 1, 4];
    const OID_SIGNED_DATA: &[u32] = &[1, 2, 840, 113549, 1, 7, 2];
    const OID_CONTENT_TYPE_ATTR: &[u32] = &[1, 2, 840, 113549, 1, 9, 3];
    const OID_MESSAGE_DIGEST_ATTR: &[u32] = &[1, 2, 840, 113549, 1, 9, 4];
    const OID_SHA256_WITH_RSA: &[u32] = &[1, 2, 840, 113549, 1, 1, 11];
    const OID_SHA1: &[u32] = &[1, 3, 14, 3, 2, 26];

    fn build_tst_info_der(hash_alg_oid: &[u32], digest: &[u8], nonce: u64) -> Result<Vec<u8>> {
        let hash_alg = encode_der_tlv(0x30, &encode_oid_der(hash_alg_oid)?);
        let hashed_msg = encode_der_tlv(0x04, digest);
        let mut imprint_body = Vec::new();
        imprint_body.extend_from_slice(&hash_alg);
        imprint_body.extend_from_slice(&hashed_msg);
        let message_imprint = encode_der_tlv(0x30, &imprint_body);

        let mut tst_body = Vec::new();
        tst_body.extend_from_slice(&[0x02, 0x01, 0x01]); // version = 1
        tst_body.extend_from_slice(&encode_oid_der(&[1, 2, 3, 4])?); // policy
        tst_body.extend_from_slice(&message_imprint);
        tst_body.extend_from_slice(&[0x02, 0x01, 0x2A]); // serialNumber = 42
        tst_body.extend_from_slice(&encode_der_tlv(0x18, b"20260101000000Z")); // genTime
        tst_body.extend_from_slice(&encode_u64_integer_der(nonce));
        Ok(encode_der_tlv(0x30, &tst_body))
    }

    fn wrap_timestamp_resp(token_der: &[u8]) -> Vec<u8> {
        let status_info = encode_der_tlv(0x30, &[0x02, 0x01, 0x00]); // PKIStatus::granted
        let mut resp_body = Vec::new();
        resp_body.extend_from_slice(&status_info);
        resp_body.extend_from_slice(token_der);
        encode_der_tlv(0x30, &resp_body)
    }

    #[test]
    fn test_tsa_verify_rsa_sha256_rsa_sha384_and_ecdsa_p256_ias() -> Result<()> {
        use crate::crypto::cms::{CmsContentMode, CmsSignedDataBuilder, RsaCmsSigOidMode};
        use crate::crypto::identity_keypair::{IdentityKeypair, SigningKeyAlgorithm};
        use sha2::Sha384;

        let rsa = IdentityKeypair::debug_identity();
        let p256 = IdentityKeypair::test_ecdsa_p256_identity();

        let digest_256 = Sha256::digest(b"rsa-and-ecdsa-sha256-imprint").to_vec();
        let digest_384 = Sha384::digest(b"rsa-sha384-imprint").to_vec();

        struct TsaCase<'a> {
            signer: &'a IdentityKeypair,
            alg: SigningKeyAlgorithm,
            hash_oid: &'a [u32],
            digest: &'a [u8],
            nonce: u64,
        }

        let cases = [
            TsaCase {
                signer: rsa,
                alg: SigningKeyAlgorithm::RsaPkcs1v15Sha256,
                hash_oid: OID_SHA256,
                digest: &digest_256,
                nonce: 1001,
            },
            TsaCase {
                signer: rsa,
                alg: SigningKeyAlgorithm::RsaPkcs1v15Sha384,
                hash_oid: OID_SHA384,
                digest: &digest_384,
                nonce: 1002,
            },
            TsaCase {
                signer: &p256,
                alg: SigningKeyAlgorithm::EcdsaP256Sha256,
                hash_oid: OID_SHA256,
                digest: &digest_256,
                nonce: 1003,
            },
        ];

        for case in &cases {
            let tst_info = build_tst_info_der(case.hash_oid, case.digest, case.nonce)?;
            let token_der = CmsSignedDataBuilder {
                signer: case.signer,
                algorithm: case.alg,
                content_type_oid: OID_TST_INFO,
                content_mode: CmsContentMode::AttachedRfc5652OctetString { data: &tst_info },
                rsa_oid_mode: RsaCmsSigOidMode::Sha256WithRsa,
                extra_signed_attrs: Vec::new(),
                timestamp_attr_oid: None,
            }
            .build_der(None)?;
            let resp_der = wrap_timestamp_resp(&token_der);
            let verified_token =
                parse_and_verify_timestamp_response(&resp_der, case.digest, case.nonce)?;
            assert_eq!(verified_token, token_der);
        }

        Ok(())
    }

    #[test]
    fn test_tsa_verify_subject_key_identifier_signer() -> Result<()> {
        use crate::crypto::cms::encode_cms_attribute;
        use crate::crypto::identity_keypair::{IdentityKeypair, SigningKeyAlgorithm};
        use rasn_pkix::{Certificate, Extension};

        let rsa = IdentityKeypair::debug_identity();
        let ski_bytes = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];

        // Attach a SubjectKeyIdentifier extension (2.5.29.14) to the signer certificate.
        let mut cert: Certificate = rasn::der::decode(rsa.leaf_certificate_der())
            .map_err(|e| anyhow::anyhow!("decode leaf cert: {e}"))?;
        let ski_ext = Extension {
            extn_id: rasn::types::ObjectIdentifier::new_unchecked(vec![2u32, 5, 29, 14].into()),
            critical: false,
            extn_value: rasn::types::OctetString::from(encode_der_tlv(0x04, &ski_bytes)),
        };
        let mut exts = cert
            .tbs_certificate
            .extensions
            .take()
            .map(|e| e.to_vec())
            .unwrap_or_default();
        exts.push(ski_ext);
        cert.tbs_certificate.extensions = Some(exts.into());
        let cert_with_ski_der =
            rasn::der::encode(&cert).map_err(|e| anyhow::anyhow!("encode cert with SKI: {e}"))?;

        let digest = Sha256::digest(b"ski-tsa-test").to_vec();
        let nonce = 4242u64;
        let tst_info = build_tst_info_der(OID_SHA256, &digest, nonce)?;
        let tst_digest = Sha256::digest(&tst_info);

        // Build signedAttrs (contentType + messageDigest) sorted in DER SET OF order.
        let mut attrs = vec![
            encode_cms_attribute(OID_CONTENT_TYPE_ATTR, &encode_oid_der(OID_TST_INFO)?)?,
            encode_cms_attribute(OID_MESSAGE_DIGEST_ATTR, &encode_der_tlv(0x04, &tst_digest))?,
        ];
        attrs.sort();
        let mut sa_body = Vec::new();
        for a in &attrs {
            sa_body.extend_from_slice(a);
        }
        let sig_input = encode_der_tlv(0x31, &sa_body);
        let signature =
            rsa.sign_with_algorithm(SigningKeyAlgorithm::RsaPkcs1v15Sha256, &sig_input)?;

        let mut digest_alg_body = encode_oid_der(OID_SHA256)?;
        digest_alg_body.extend_from_slice(&[0x05, 0x00]);
        let digest_alg_id = encode_der_tlv(0x30, &digest_alg_body);

        let mut sig_alg_body = encode_oid_der(OID_SHA256_WITH_RSA)?;
        sig_alg_body.extend_from_slice(&[0x05, 0x00]);
        let sig_alg_id = encode_der_tlv(0x30, &sig_alg_body);

        // SignerInfo with version=3 and sid=[0] IMPLICIT SubjectKeyIdentifier (tag 0x80).
        let mut si_body = Vec::new();
        si_body.extend_from_slice(&[0x02, 0x01, 0x03]); // version = 3 (v3 for SKI)
        si_body.extend_from_slice(&encode_der_tlv(0x80, &ski_bytes));
        si_body.extend_from_slice(&digest_alg_id);
        si_body.extend_from_slice(&encode_der_tlv(0xA0, &sa_body));
        si_body.extend_from_slice(&sig_alg_id);
        si_body.extend_from_slice(&encode_der_tlv(0x04, &signature));
        let signer_info_der = encode_der_tlv(0x30, &si_body);

        let mut eci_body = encode_oid_der(OID_TST_INFO)?;
        eci_body.extend_from_slice(&encode_der_tlv(0xA0, &encode_der_tlv(0x04, &tst_info)));
        let encap_ci_der = encode_der_tlv(0x30, &eci_body);

        let mut sd_body = Vec::new();
        sd_body.extend_from_slice(&[0x02, 0x01, 0x03]); // version = 3
        sd_body.extend_from_slice(&encode_der_tlv(0x31, &digest_alg_id));
        sd_body.extend_from_slice(&encap_ci_der);
        sd_body.extend_from_slice(&encode_der_tlv(0xA0, &cert_with_ski_der));
        sd_body.extend_from_slice(&encode_der_tlv(0x31, &signer_info_der));
        let signed_data_der = encode_der_tlv(0x30, &sd_body);

        let mut ci_body = encode_oid_der(OID_SIGNED_DATA)?;
        ci_body.extend_from_slice(&encode_der_tlv(0xA0, &signed_data_der));
        let token_der = encode_der_tlv(0x30, &ci_body);

        let resp_der = wrap_timestamp_resp(&token_der);
        let verified = parse_and_verify_timestamp_response(&resp_der, &digest, nonce)?;
        assert_eq!(verified, token_der);
        Ok(())
    }

    #[test]
    fn test_tsa_rejects_tampered_token_and_wrong_hash_algorithm_oid() -> Result<()> {
        use crate::crypto::cms::{CmsContentMode, CmsSignedDataBuilder, RsaCmsSigOidMode};
        use crate::crypto::identity_keypair::{IdentityKeypair, SigningKeyAlgorithm};

        let rsa = IdentityKeypair::debug_identity();
        let digest = Sha256::digest(b"tamper-check").to_vec();
        let nonce = 7777u64;

        // 1. Valid token, then flip a byte inside the trailing CMS signature bytes.
        let tst_info = build_tst_info_der(OID_SHA256, &digest, nonce)?;
        let mut tampered_token = CmsSignedDataBuilder {
            signer: rsa,
            algorithm: SigningKeyAlgorithm::RsaPkcs1v15Sha256,
            content_type_oid: OID_TST_INFO,
            content_mode: CmsContentMode::AttachedRfc5652OctetString { data: &tst_info },
            rsa_oid_mode: RsaCmsSigOidMode::Sha256WithRsa,
            extra_signed_attrs: Vec::new(),
            timestamp_attr_oid: None,
        }
        .build_der(None)?;
        let last = tampered_token.len() - 1;
        tampered_token[last] ^= 0xFF;

        let tampered_resp = wrap_timestamp_resp(&tampered_token);
        let err = parse_and_verify_timestamp_response(&tampered_resp, &digest, nonce)
            .expect_err("tampered CMS signature must be rejected");
        assert!(
            err.to_string()
                .contains("CMS signature verification failed"),
            "unexpected error: {err:#}"
        );

        // 2. Cryptographically valid CMS token, but TSTInfo declares SHA-1 OID for a 32-byte digest.
        let wrong_oid_tst = build_tst_info_der(OID_SHA1, &digest, nonce)?;
        let wrong_oid_token = CmsSignedDataBuilder {
            signer: rsa,
            algorithm: SigningKeyAlgorithm::RsaPkcs1v15Sha256,
            content_type_oid: OID_TST_INFO,
            content_mode: CmsContentMode::AttachedRfc5652OctetString {
                data: &wrong_oid_tst,
            },
            rsa_oid_mode: RsaCmsSigOidMode::Sha256WithRsa,
            extra_signed_attrs: Vec::new(),
            timestamp_attr_oid: None,
        }
        .build_der(None)?;
        let wrong_oid_resp = wrap_timestamp_resp(&wrong_oid_token);
        let err = parse_and_verify_timestamp_response(&wrong_oid_resp, &digest, nonce)
            .expect_err("mismatched hashAlgorithm OID must be rejected");
        assert!(
            err.to_string().contains("hashAlgorithm OID mismatch"),
            "unexpected error: {err:#}"
        );

        Ok(())
    }
}
