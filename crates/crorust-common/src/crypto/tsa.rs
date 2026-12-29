use crate::crypto::cms::{
    encode_der_tlv, extract_signed_attr_values, strip_der_tlv_header,
    verify_cms_signed_data_detailed,
};
use crate::crypto::identity_keypair::{parse_x509_time_unix, split_next_der_tlv};
use crate::crypto::trust::{
    parse_extended_key_usage, verify_x509_chain, TrustPolicy, VerifiedTimestamp,
};
use anyhow::{bail, Context, Result};
use rasn_pkix::Certificate;
use ring::rand::{SecureRandom, SystemRandom};
use sha2::{Digest, Sha256, Sha384, Sha512};

pub const OID_SHA256: &[u32] = &[2, 16, 840, 1, 101, 3, 4, 2, 1];
pub const OID_SHA384: &[u32] = &[2, 16, 840, 1, 101, 3, 4, 2, 2];
pub const OID_SHA512: &[u32] = &[2, 16, 840, 1, 101, 3, 4, 2, 3];
pub const OID_ID_CT_TST_INFO: &[u32] = &[1, 2, 840, 113549, 1, 9, 16, 1, 4];
pub const OID_EKU_TIME_STAMPING: &[u32] = &[1, 3, 6, 1, 5, 5, 7, 3, 8];
pub const OID_ESS_SIGNING_CERT: &[u32] = &[1, 2, 840, 113549, 1, 9, 16, 2, 12];
pub const OID_ESS_SIGNING_CERT_V2: &[u32] = &[1, 2, 840, 113549, 1, 9, 16, 2, 47];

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
    let first = arcs[0]
        .checked_mul(40)
        .and_then(|v| v.checked_add(arcs[1]))
        .context("OID first subidentifier overflows u32")?;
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
    let trimmed = super::trust::strip_minimal_der_non_negative_int(body, "TSA ASN.1 INTEGER")?;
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
/// Validates the RFC 3161 response structure, the message-imprint digest, the request nonce,
/// and the self-consistency of the embedded CMS `SignedData` signature (verified against the
/// certificate carried in the token itself). It does **not** validate a trusted TSA root chain,
/// the `id-kp-timeStamping` Extended Key Usage, or X.509 chain validity at `genTime`; those
/// authenticity checks are enforced via `verify_tsa_token(&token_der, &expected_digest, expected_nonce, &trust_policy)`.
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
    let (tst_content_info_tlv, resp_trailing) = split_next_der_tlv(rest)?;
    anyhow::ensure!(
        resp_trailing.is_empty(),
        "Trailing bytes after TimeStampResp.timeStampToken"
    );
    anyhow::ensure!(
        tst_content_info_tlv.first() == Some(&0x30),
        "TimeStampToken must be a ContentInfo SEQUENCE"
    );

    // Cryptographically verify the TimeStampToken CMS SignedData envelope (self-consistency
    // against the embedded signer certificate) before parsing the encapsulated TSTInfo.
    // detached_data = None because TSTInfo is carried inline. Legacy RSA+SHA-1 is permitted
    // here because Apple's production TSA (timestamp.apple.com) signs TimeStampToken
    // SignerInfo with SHA-1 + rsaEncryption even when TSTInfo.messageImprint uses SHA-256.
    // Enforced via verify_tsa_token(&token_der, &expected_digest, expected_nonce, &trust_policy).
    crate::crypto::cms::verify_cms_signed_data_allow_legacy_sha1(tst_content_info_tlv, None)
        .context("TimeStampToken CMS signature verification failed")?;

    // Extract TSTInfo from ContentInfo -> SignedData -> encapContentInfo -> eContent (OCTET STRING)
    let tst_info_der = extract_tst_info_from_token(tst_content_info_tlv)?;
    let _ = verify_tst_info(&tst_info_der, expected_digest, safe_nonce)?;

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
    let (econtent_type_tlv, encap_rest) = split_next_der_tlv(encap_body)?;
    let econtent_type = rasn::der::decode::<rasn::types::ObjectIdentifier>(econtent_type_tlv)
        .map_err(|err| anyhow::anyhow!("Failed decoding TimeStampToken eContentType OID: {err}"))?;
    anyhow::ensure!(
        econtent_type.as_ref() == OID_ID_CT_TST_INFO,
        "TimeStampToken eContentType {:?} is not id-ct-TSTInfo",
        econtent_type.as_ref()
    );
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
        Some(tag) => bail!("TimeStampToken eContent must be OCTET STRING (0x04), got 0x{tag:02x}"),
        None => bail!("TimeStampToken eContent is empty"),
    }
}

fn verify_tst_info(
    tst_info_der: &[u8],
    expected_digest: &[u8],
    expected_nonce: u64,
) -> Result<(String, i64)> {
    verify_tst_info_inner(
        tst_info_der,
        Some(expected_digest),
        None,
        Some(expected_nonce),
    )
}

fn verify_tst_info_inner(
    tst_info_der: &[u8],
    expected_digest: Option<&[u8]>,
    expected_signature_bytes: Option<&[u8]>,
    expected_nonce: Option<u64>,
) -> Result<(String, i64)> {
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
    //   accuracy Accuracy OPTIONAL (SEQUENCE 0x30),
    //   ordering BOOLEAN DEFAULT FALSE (0x01),
    //   nonce INTEGER OPTIONAL (0x02),
    //   tsa [0] GeneralName OPTIONAL (0xA0),
    //   extensions [1] IMPLICIT Extensions OPTIONAL (0xA1)
    // }
    let (version_tlv, rest) = split_next_der_tlv(body)?;
    let version = decode_u64_integer_der(version_tlv)?;
    anyhow::ensure!(version == 1, "TSTInfo.version must be 1, got {version}");

    let (policy_tlv, rest) = split_next_der_tlv(rest)?;
    let policy_parsed = rasn::der::decode::<rasn::types::ObjectIdentifier>(policy_tlv)
        .map_err(|err| anyhow::anyhow!("Failed decoding TSTInfo.policy OID: {err}"))?;
    let policy_oid = policy_parsed
        .as_ref()
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(".");

    let (imprint_tlv, rest) = split_next_der_tlv(rest)?;
    anyhow::ensure!(
        imprint_tlv.first() == Some(&0x30),
        "TSTInfo.messageImprint must be a DER SEQUENCE"
    );

    // Verify messageImprint.hashAlgorithm OID and messageImprint.hashedMessage
    let imprint_body = strip_der_tlv_header(imprint_tlv)?;
    let (hash_alg_tlv, imprint_rest) = split_next_der_tlv(imprint_body)?;
    anyhow::ensure!(
        hash_alg_tlv.first() == Some(&0x30),
        "TSTInfo.messageImprint.hashAlgorithm must be an AlgorithmIdentifier SEQUENCE"
    );
    let hash_alg_body = strip_der_tlv_header(hash_alg_tlv)?;
    let (hash_oid_tlv, _) = split_next_der_tlv(hash_alg_body)?;
    let hash_oid = rasn::der::decode::<rasn::types::ObjectIdentifier>(hash_oid_tlv)
        .map_err(|err| anyhow::anyhow!("Failed decoding TSTInfo hashAlgorithm OID: {err}"))?;

    let (hashed_msg_tlv, imprint_trailing) = split_next_der_tlv(imprint_rest)?;
    anyhow::ensure!(
        imprint_trailing.is_empty(),
        "Trailing bytes in TSTInfo.messageImprint SEQUENCE"
    );
    anyhow::ensure!(
        hashed_msg_tlv.first() == Some(&0x04),
        "TSTInfo.messageImprint.hashedMessage must be an OCTET STRING"
    );
    let actual_digest = strip_der_tlv_header(hashed_msg_tlv)?;

    if let Some(exp_digest) = expected_digest {
        let expected_oid = match exp_digest.len() {
            32 => OID_SHA256,
            48 => OID_SHA384,
            64 => OID_SHA512,
            len => bail!("Unsupported expected TSA digest length: {len} bytes"),
        };
        let expected_oid_der = encode_oid_der(expected_oid)?;
        anyhow::ensure!(
            hash_oid_tlv == expected_oid_der.as_slice(),
            "TSTInfo.messageImprint.hashAlgorithm OID mismatch for {}-byte digest",
            exp_digest.len()
        );
        anyhow::ensure!(
            actual_digest == exp_digest,
            "TSTInfo.messageImprint digest mismatch (replay or corrupted TSA response)"
        );
    } else if let Some(sig_bytes) = expected_signature_bytes {
        let computed = match hash_oid.as_ref() {
            OID_SHA256 => Sha256::digest(sig_bytes).to_vec(),
            OID_SHA384 => Sha384::digest(sig_bytes).to_vec(),
            OID_SHA512 => Sha512::digest(sig_bytes).to_vec(),
            other => bail!("Unsupported TSTInfo.messageImprint.hashAlgorithm OID: {other:?}"),
        };
        anyhow::ensure!(
            actual_digest == computed.as_slice(),
            "TSTInfo.messageImprint digest mismatch against signer signature"
        );
    }

    // serialNumber (INTEGER) and genTime (GeneralizedTime)
    let (serial_tlv, rest) = split_next_der_tlv(rest)?;
    anyhow::ensure!(
        serial_tlv.first() == Some(&0x02),
        "TSTInfo.serialNumber must be an INTEGER"
    );
    let (gen_time_tlv, mut rest) = split_next_der_tlv(rest)?;
    anyhow::ensure!(
        gen_time_tlv.first() == Some(&0x18),
        "TSTInfo.genTime must be GeneralizedTime (tag 0x18)"
    );
    let gen_time = rasn::der::decode::<rasn::types::GeneralizedTime>(gen_time_tlv)
        .map_err(|err| anyhow::anyhow!("Failed decoding TSTInfo.genTime: {err}"))?;
    let gen_time_unix = gen_time.timestamp();

    // Strict RFC 3161 §2.4.2 optional field order:
    // accuracy (0x30) -> ordering (0x01) -> nonce (0x02) -> tsa (0xA0) -> extensions (0xA1)
    let mut found_nonce: Option<u64> = None;
    let mut min_stage = 0u8;
    while !rest.is_empty() {
        let (tlv, next) = split_next_der_tlv(rest)?;
        rest = next;
        let tag = tlv[0];
        let stage = match tag {
            0x30 => 1, // accuracy
            0x01 => 2, // ordering
            0x02 => {
                found_nonce = Some(decode_u64_integer_der(tlv)?);
                3 // nonce
            }
            0xA0 => 4, // tsa
            0xA1 => {
                // RFC 3161 §2.4.2: TSTInfo.extensions [1] IMPLICIT Extensions (SEQUENCE OF Extension)
                let mut exts_body = strip_der_tlv_header(tlv)?;
                while !exts_body.is_empty() {
                    let (ext_tlv, next_ext) = split_next_der_tlv(exts_body)?;
                    exts_body = next_ext;
                    anyhow::ensure!(
                        ext_tlv.first() == Some(&0x30),
                        "TSTInfo Extension must be SEQUENCE (0x30)"
                    );
                    let ext_body = strip_der_tlv_header(ext_tlv)?;
                    let (oid_tlv, ext_rest) = split_next_der_tlv(ext_body)?;
                    if let Some((second_tlv, _)) = (!ext_rest.is_empty())
                        .then(|| split_next_der_tlv(ext_rest))
                        .transpose()?
                    {
                        if second_tlv.first() == Some(&0x01) {
                            let bool_val = strip_der_tlv_header(second_tlv)?;
                            anyhow::ensure!(
                                bool_val == [0x00] || bool_val == [0xFF],
                                "TSTInfo Extension critical BOOLEAN must be minimal DER (0x00 or 0xFF)"
                            );
                            if bool_val != [0x00] {
                                bail!(
                                    "Unsupported critical TSTInfo extension (OID TLV {:02x?})",
                                    oid_tlv
                                );
                            }
                        }
                    }
                }
                5 // extensions
            }
            other => bail!("Unexpected tag 0x{other:02x} in TSTInfo optional fields"),
        };
        anyhow::ensure!(
            stage > min_stage,
            "Out-of-order or duplicate optional field (tag 0x{tag:02x}) in TSTInfo"
        );
        min_stage = stage;
    }

    if let Some(exp_nonce) = expected_nonce {
        let actual_nonce =
            found_nonce.context("TSTInfo missing required nonce for replay protection")?;
        anyhow::ensure!(
            actual_nonce == exp_nonce,
            "TSTInfo nonce mismatch: expected {exp_nonce}, got {actual_nonce}"
        );
    }

    Ok((policy_oid, gen_time_unix))
}

/// Cryptographically verifies an RFC 3161 `TimeStampToken` (`ContentInfo` DER) against the
/// outer signature bytes, ESS `SigningCertificate` / `SigningCertificateV2` binding, TSA
/// `id-kp-timeStamping` EKU, `genTime` within the TSA leaf certificate validity window, and
/// the caller's [`TrustPolicy`].
pub fn verify_tsa_token(
    token_der: &[u8],
    expected_signature_bytes: &[u8],
    expected_nonce: Option<u64>,
    policy: &TrustPolicy,
) -> Result<VerifiedTimestamp> {
    let verified_cms = match verify_cms_signed_data_detailed(token_der, None, false) {
        Ok(v) => v,
        Err(strict_err) => verify_cms_signed_data_detailed(token_der, None, true).map_err(
            |fallback_err| {
                anyhow::anyhow!(
                    "TimeStampToken CMS signature verification failed (strict: {strict_err:#}; sha1-fallback: {fallback_err:#})"
                )
            },
        )?,
    };

    let tst_info_der = extract_tst_info_from_token(token_der)?;
    let (policy_oid, gen_time_unix) = verify_tst_info_inner(
        &tst_info_der,
        None,
        Some(expected_signature_bytes),
        expected_nonce,
    )?;

    // Validate ESS SigningCertificate / SigningCertificateV2 binding in signedAttrs
    let signed_attrs_der = verified_cms
        .signed_attrs_der
        .as_deref()
        .context("TimeStampToken SignerInfo missing signedAttrs for ESS certificate binding")?;
    verify_ess_signing_cert_binding(signed_attrs_der, &verified_cms.cert_der)?;

    // Validate TSA certificate EKU (id-kp-timeStamping, critical per RFC 3161 §2.3) and genTime window
    let tsa_cert = rasn::der::decode::<Certificate>(&verified_cms.cert_der)
        .map_err(|err| anyhow::anyhow!("Failed decoding TSA leaf certificate: {err}"))?;
    let (ekus, is_critical) = parse_extended_key_usage(&tsa_cert)?
        .context("TSA certificate missing required ExtendedKeyUsage extension")?;
    anyhow::ensure!(
        is_critical,
        "TSA certificate ExtendedKeyUsage extension must be marked critical per RFC 3161 §2.3"
    );
    anyhow::ensure!(
        ekus.iter()
            .any(|oid| oid.as_slice() == OID_EKU_TIME_STAMPING),
        "TSA certificate ExtendedKeyUsage does not include id-kp-timeStamping (1.3.6.1.5.5.7.3.8)"
    );

    let not_before = parse_x509_time_unix(&tsa_cert.tbs_certificate.validity.not_before)?;
    let not_after = parse_x509_time_unix(&tsa_cert.tbs_certificate.validity.not_after)?;
    anyhow::ensure!(
        gen_time_unix >= 0,
        "TSTInfo.genTime ({gen_time_unix}) must not precede Unix epoch (1970-01-01T00:00:00Z)"
    );
    let skew_secs = match policy {
        TrustPolicy::X509TrustStore { clock_skew, .. } => {
            i64::try_from(clock_skew.as_secs()).unwrap_or(i64::MAX)
        }
        _ => 0,
    };
    anyhow::ensure!(
        gen_time_unix >= not_before.saturating_sub(skew_secs)
            && gen_time_unix <= not_after.saturating_add(skew_secs),
        "TSTInfo.genTime ({gen_time_unix}) is outside TSA certificate validity window ({not_before}..={not_after}, skew={skew_secs}s)"
    );

    let tsa_trusted = match policy {
        TrustPolicy::X509TrustStore {
            roots_pem,
            clock_skew,
            ..
        } => {
            let intermediates: Vec<Vec<u8>> = verified_cms
                .chain_der
                .iter()
                .filter(|c| c.as_slice() != verified_cms.cert_der.as_slice())
                .cloned()
                .collect();
            let tsa_eval_time =
                Some(std::time::UNIX_EPOCH + std::time::Duration::from_secs(gen_time_unix as u64));
            let chain_ok = verify_x509_chain(
                &verified_cms.cert_der,
                &intermediates,
                roots_pem,
                Some(OID_EKU_TIME_STAMPING),
                tsa_eval_time,
                *clock_skew,
                true,
            );
            match chain_ok {
                Ok(_) => true,
                Err(err) => {
                    tracing::debug!("TSA X.509 trust chain verification failed: {err:#}");
                    false
                }
            }
        }
        TrustPolicy::PinnedFingerprints(fps) => {
            let leaf_fp = hex::encode(Sha256::digest(&verified_cms.cert_der));
            super::trust::matches_pinned_sha256_fingerprint(fps, &leaf_fp)
        }
        TrustPolicy::IntegrityOnly | TrustPolicy::PinnedOpenPgpKeys { .. } => false,
    };

    Ok(VerifiedTimestamp {
        gen_time_unix,
        policy_oid,
        tsa_subject: verified_cms.subject_dn,
        tsa_trusted,
    })
}

fn verify_ess_signing_cert_binding(signed_attrs_der: &[u8], cert_der: &[u8]) -> Result<()> {
    let v2_vals = extract_signed_attr_values(signed_attrs_der, OID_ESS_SIGNING_CERT_V2)?;
    anyhow::ensure!(
        v2_vals.len() <= 1,
        "TimeStampToken SigningCertificateV2 attribute SET must contain at most 1 value"
    );
    if let Some(sc_v2_tlv) = v2_vals.first() {
        // SigningCertificateV2 ::= SEQUENCE { certs SEQUENCE OF ESSCertIDv2, ... }
        anyhow::ensure!(
            sc_v2_tlv.first() == Some(&0x30),
            "SigningCertificateV2 must be SEQUENCE"
        );
        let sc_body = strip_der_tlv_header(sc_v2_tlv)?;
        let (certs_seq_tlv, sc_trailing) = split_next_der_tlv(sc_body)?;
        // RFC 5035 §5: optional trailing `policies SEQUENCE OF PolicyInformation`.
        if !sc_trailing.is_empty() {
            anyhow::ensure!(
                sc_trailing.first() == Some(&0x30),
                "SigningCertificateV2 trailing field must be policies SEQUENCE (0x30)"
            );
            let (_policies_tlv, after_policies) = split_next_der_tlv(sc_trailing)?;
            anyhow::ensure!(
                after_policies.is_empty(),
                "Trailing bytes after SigningCertificateV2.policies"
            );
        }
        anyhow::ensure!(
            certs_seq_tlv.first() == Some(&0x30),
            "SigningCertificateV2.certs must be SEQUENCE"
        );
        let certs_body = strip_der_tlv_header(certs_seq_tlv)?;
        let (ess_id_tlv, mut certs_trailing) = split_next_der_tlv(certs_body)?;
        let mut cert_id_count = 1usize;
        while !certs_trailing.is_empty() {
            anyhow::ensure!(
                cert_id_count < 64,
                "SigningCertificateV2.certs exceeds maximum count (64)"
            );
            let (extra_tlv, next) = split_next_der_tlv(certs_trailing)?;
            anyhow::ensure!(
                extra_tlv.first() == Some(&0x30),
                "SigningCertificateV2.certs entry must be ESSCertIDv2 SEQUENCE"
            );
            cert_id_count += 1;
            certs_trailing = next;
        }
        anyhow::ensure!(
            ess_id_tlv.first() == Some(&0x30),
            "ESSCertIDv2 must be SEQUENCE"
        );
        let ess_id_body = strip_der_tlv_header(ess_id_tlv)?;
        let (first_tlv, rest) = split_next_der_tlv(ess_id_body)?;
        let (hash_oid, cert_hash_tlv) = if first_tlv.first() == Some(&0x30) {
            let alg_body = strip_der_tlv_header(first_tlv)?;
            let (oid_tlv, _) = split_next_der_tlv(alg_body)?;
            let oid =
                rasn::der::decode::<rasn::types::ObjectIdentifier>(oid_tlv).map_err(|err| {
                    anyhow::anyhow!("Failed decoding ESSCertIDv2 hashAlgorithm: {err}")
                })?;
            let (hash_tlv, _) = split_next_der_tlv(rest)?;
            (oid.as_ref().to_vec(), hash_tlv)
        } else {
            (OID_SHA256.to_vec(), first_tlv)
        };
        anyhow::ensure!(
            cert_hash_tlv.first() == Some(&0x04),
            "ESSCertIDv2.certHash must be OCTET STRING"
        );
        let expected_hash = strip_der_tlv_header(cert_hash_tlv)?;
        let actual_hash = match hash_oid.as_slice() {
            OID_SHA256 => Sha256::digest(cert_der).to_vec(),
            OID_SHA384 => Sha384::digest(cert_der).to_vec(),
            OID_SHA512 => Sha512::digest(cert_der).to_vec(),
            other => bail!("Unsupported ESSCertIDv2 hashAlgorithm OID: {other:?}"),
        };
        anyhow::ensure!(
            actual_hash.as_slice() == expected_hash,
            "ESS SigningCertificateV2 certHash mismatch against TSA leaf certificate"
        );
        return Ok(());
    }

    let v1_vals = extract_signed_attr_values(signed_attrs_der, OID_ESS_SIGNING_CERT)?;
    anyhow::ensure!(
        v1_vals.len() <= 1,
        "TimeStampToken SigningCertificate attribute SET must contain at most 1 value"
    );
    if let Some(sc_v1_tlv) = v1_vals.first() {
        // SigningCertificate ::= SEQUENCE { certs SEQUENCE OF ESSCertID, ... }
        anyhow::ensure!(
            sc_v1_tlv.first() == Some(&0x30),
            "SigningCertificate must be SEQUENCE"
        );
        let sc_body = strip_der_tlv_header(sc_v1_tlv)?;
        let (certs_seq_tlv, sc_trailing) = split_next_der_tlv(sc_body)?;
        // RFC 2634 §5.4: optional trailing `policies SEQUENCE OF PolicyInformation`.
        if !sc_trailing.is_empty() {
            anyhow::ensure!(
                sc_trailing.first() == Some(&0x30),
                "SigningCertificate trailing field must be policies SEQUENCE (0x30)"
            );
            let (_policies_tlv, after_policies) = split_next_der_tlv(sc_trailing)?;
            anyhow::ensure!(
                after_policies.is_empty(),
                "Trailing bytes after SigningCertificate.policies"
            );
        }
        anyhow::ensure!(
            certs_seq_tlv.first() == Some(&0x30),
            "SigningCertificate.certs must be SEQUENCE"
        );
        let certs_body = strip_der_tlv_header(certs_seq_tlv)?;
        let (ess_id_tlv, mut certs_trailing) = split_next_der_tlv(certs_body)?;
        let mut cert_id_count = 1usize;
        while !certs_trailing.is_empty() {
            anyhow::ensure!(
                cert_id_count < 64,
                "SigningCertificate.certs exceeds maximum count (64)"
            );
            let (extra_tlv, next) = split_next_der_tlv(certs_trailing)?;
            anyhow::ensure!(
                extra_tlv.first() == Some(&0x30),
                "SigningCertificate.certs entry must be ESSCertID SEQUENCE"
            );
            cert_id_count += 1;
            certs_trailing = next;
        }
        anyhow::ensure!(
            ess_id_tlv.first() == Some(&0x30),
            "ESSCertID must be SEQUENCE"
        );
        let ess_id_body = strip_der_tlv_header(ess_id_tlv)?;
        let (cert_hash_tlv, _) = split_next_der_tlv(ess_id_body)?;
        anyhow::ensure!(
            cert_hash_tlv.first() == Some(&0x04),
            "ESSCertID.certHash must be OCTET STRING"
        );
        let expected_hash = strip_der_tlv_header(cert_hash_tlv)?;
        let actual_sha1 = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, cert_der);
        anyhow::ensure!(
            actual_sha1.as_ref() == expected_hash,
            "ESS SigningCertificate (SHA-1) certHash mismatch against TSA leaf certificate"
        );
        return Ok(());
    }

    bail!(
        "TimeStampToken signedAttrs missing required ESS SigningCertificate / SigningCertificateV2"
    )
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

    #[test]
    fn test_cr06_verify_tsa_token_chain_eku_ess_gentime_and_tst_order() -> Result<()> {
        use crate::crypto::cms::{
            encode_cms_attribute, CmsContentMode, CmsSignedDataBuilder, RsaCmsSigOidMode,
        };
        use crate::crypto::identity_keypair::{IdentityKeypair, SigningKeyAlgorithm};
        use crate::crypto::trust::test_pki::{
            build_signed_x509_cert, encode_extension, encode_x509_name_cn,
            generate_p256_pkcs8_and_spki,
        };
        use std::time::{Duration, UNIX_EPOCH};

        let (ca_key, ca_spki) = generate_p256_pkcs8_and_spki()?;
        let (tsa_key, tsa_spki) = generate_p256_pkcs8_and_spki()?;
        let ca_name = encode_x509_name_cn("CroRust Test TSA Root")?;
        let tsa_name = encode_x509_name_cn("CroRust Test TSA")?;

        let bc_ca = encode_extension(
            &[2, 5, 29, 19],
            true,
            &encode_der_tlv(0x30, &[0x01, 0x01, 0xFF]),
        )?;
        let ku_ca = encode_extension(&[2, 5, 29, 15], true, &encode_der_tlv(0x03, &[0x02, 0x04]))?;
        let ca_der = build_signed_x509_cert(
            1,
            &ca_name,
            &ca_name,
            b"240101000000Z",
            b"350101000000Z",
            &ca_spki,
            &[bc_ca, ku_ca],
            &ca_key,
        )?;
        let ca_pem = super::super::encode_pem_block("CERTIFICATE", &ca_der).into_bytes();

        let build_tsa_id = |with_eku: bool, eku_crit: bool| -> Result<IdentityKeypair> {
            let mut exts = vec![encode_extension(
                &[2, 5, 29, 15],
                true,
                &encode_der_tlv(0x03, &[0x07, 0x80]),
            )?];
            if with_eku {
                exts.push(encode_extension(
                    &[2, 5, 29, 37],
                    eku_crit,
                    &encode_der_tlv(0x30, &encode_oid_der(OID_EKU_TIME_STAMPING)?),
                )?);
            }
            let tsa_der = build_signed_x509_cert(
                2,
                &ca_name,
                &tsa_name,
                b"250101000000Z",
                b"270101000000Z",
                &tsa_spki,
                &exts,
                &ca_key,
            )?;
            let bundle = format!(
                "{}\n{}",
                super::super::encode_pem_block("CERTIFICATE", &tsa_der),
                super::super::encode_pem_block("PRIVATE KEY", &tsa_key)
            );
            IdentityKeypair::new(&bundle)
        };

        let tsa_kp = build_tsa_id(true, true)?;
        let sig_bytes = b"outer-cms-signature-bytes";
        let digest = Sha256::digest(sig_bytes).to_vec();
        let nonce = 4242u64;
        let tst_info = build_tst_info_der(OID_SHA256, &digest, nonce)?;

        let ess_v2_attr = |cert_hash: &[u8]| -> Result<Vec<u8>> {
            let ess_id = encode_der_tlv(0x30, &encode_der_tlv(0x04, cert_hash));
            let certs_seq = encode_der_tlv(0x30, &ess_id);
            let sc_v2 = encode_der_tlv(0x30, &certs_seq);
            encode_cms_attribute(OID_ESS_SIGNING_CERT_V2, &sc_v2)
        };

        let valid_ess = ess_v2_attr(&Sha256::digest(tsa_kp.leaf_certificate_der()))?;
        let valid_token = CmsSignedDataBuilder {
            signer: &tsa_kp,
            algorithm: SigningKeyAlgorithm::EcdsaP256Sha256,
            content_type_oid: OID_ID_CT_TST_INFO,
            content_mode: CmsContentMode::AttachedRfc5652OctetString { data: &tst_info },
            rsa_oid_mode: RsaCmsSigOidMode::Sha256WithRsa,
            extra_signed_attrs: Vec::new(),
            timestamp_attr_oid: None,
        }
        .build_der_with_extras(None, std::slice::from_ref(&valid_ess), &[])?;

        let check_time = UNIX_EPOCH + Duration::from_secs(1_767_225_600); // 2026-01-01
        let policy = TrustPolicy::X509TrustStore {
            roots_pem: vec![ca_pem],
            check_time: Some(check_time),
            clock_skew: Duration::from_secs(60),
            require_publisher_match: false,
        };

        let verified = verify_tsa_token(&valid_token, sig_bytes, Some(nonce), &policy)?;
        assert!(verified.tsa_trusted);
        assert_eq!(verified.policy_oid, "1.2.3.4");
        assert_eq!(verified.gen_time_unix, 1_767_225_600);

        // 1. Tampered messageImprint (wrong signature bytes)
        assert!(verify_tsa_token(&valid_token, b"wrong-sig", Some(nonce), &policy).is_err());

        // 2. Missing ESS SigningCertificateV2
        let no_ess_token = CmsSignedDataBuilder {
            signer: &tsa_kp,
            algorithm: SigningKeyAlgorithm::EcdsaP256Sha256,
            content_type_oid: OID_ID_CT_TST_INFO,
            content_mode: CmsContentMode::AttachedRfc5652OctetString { data: &tst_info },
            rsa_oid_mode: RsaCmsSigOidMode::Sha256WithRsa,
            extra_signed_attrs: Vec::new(),
            timestamp_attr_oid: None,
        }
        .build_der(None)?;
        assert!(verify_tsa_token(&no_ess_token, sig_bytes, Some(nonce), &policy).is_err());

        // 3. Mismatched ESS SigningCertificateV2
        let wrong_ess = ess_v2_attr(&[0xABu8; 32])?;
        let wrong_ess_token = CmsSignedDataBuilder {
            signer: &tsa_kp,
            algorithm: SigningKeyAlgorithm::EcdsaP256Sha256,
            content_type_oid: OID_ID_CT_TST_INFO,
            content_mode: CmsContentMode::AttachedRfc5652OctetString { data: &tst_info },
            rsa_oid_mode: RsaCmsSigOidMode::Sha256WithRsa,
            extra_signed_attrs: Vec::new(),
            timestamp_attr_oid: None,
        }
        .build_der_with_extras(None, &[wrong_ess], &[])?;
        assert!(verify_tsa_token(&wrong_ess_token, sig_bytes, Some(nonce), &policy).is_err());

        // 4. Missing id-kp-timeStamping EKU
        let no_eku_kp = build_tsa_id(false, false)?;
        let no_eku_ess = ess_v2_attr(&Sha256::digest(no_eku_kp.leaf_certificate_der()))?;
        let no_eku_token = CmsSignedDataBuilder {
            signer: &no_eku_kp,
            algorithm: SigningKeyAlgorithm::EcdsaP256Sha256,
            content_type_oid: OID_ID_CT_TST_INFO,
            content_mode: CmsContentMode::AttachedRfc5652OctetString { data: &tst_info },
            rsa_oid_mode: RsaCmsSigOidMode::Sha256WithRsa,
            extra_signed_attrs: Vec::new(),
            timestamp_attr_oid: None,
        }
        .build_der_with_extras(None, &[no_eku_ess], &[])?;
        assert!(verify_tsa_token(&no_eku_token, sig_bytes, Some(nonce), &policy).is_err());

        // 5. Out-of-order TSTInfo optional fields (ordering 0x01 after nonce 0x02)
        let mut bad_tst_body = Vec::new();
        bad_tst_body.extend_from_slice(&[0x02, 0x01, 0x01]);
        bad_tst_body.extend_from_slice(&encode_oid_der(&[1, 2, 3, 4])?);
        let hash_alg = encode_der_tlv(0x30, &encode_oid_der(OID_SHA256)?);
        let hashed_msg = encode_der_tlv(0x04, &digest);
        bad_tst_body.extend_from_slice(&encode_der_tlv(0x30, &[hash_alg, hashed_msg].concat()));
        bad_tst_body.extend_from_slice(&[0x02, 0x01, 0x2A]);
        bad_tst_body.extend_from_slice(&encode_der_tlv(0x18, b"20260101000000Z"));
        bad_tst_body.extend_from_slice(&encode_u64_integer_der(nonce));
        bad_tst_body.extend_from_slice(&[0x01, 0x01, 0xFF]); // ordering AFTER nonce -> invalid!
        let bad_tst = encode_der_tlv(0x30, &bad_tst_body);
        let bad_order_token = CmsSignedDataBuilder {
            signer: &tsa_kp,
            algorithm: SigningKeyAlgorithm::EcdsaP256Sha256,
            content_type_oid: OID_ID_CT_TST_INFO,
            content_mode: CmsContentMode::AttachedRfc5652OctetString { data: &bad_tst },
            rsa_oid_mode: RsaCmsSigOidMode::Sha256WithRsa,
            extra_signed_attrs: Vec::new(),
            timestamp_attr_oid: None,
        }
        .build_der_with_extras(None, std::slice::from_ref(&valid_ess), &[])?;
        assert!(verify_tsa_token(&bad_order_token, sig_bytes, Some(nonce), &policy).is_err());

        // 6. genTime outside TSA cert validity window (2030 > 2027)
        let mut oob_tst_body = Vec::new();
        oob_tst_body.extend_from_slice(&[0x02, 0x01, 0x01]);
        oob_tst_body.extend_from_slice(&encode_oid_der(&[1, 2, 3, 4])?);
        let hash_alg2 = encode_der_tlv(0x30, &encode_oid_der(OID_SHA256)?);
        let hashed_msg2 = encode_der_tlv(0x04, &digest);
        oob_tst_body.extend_from_slice(&encode_der_tlv(0x30, &[hash_alg2, hashed_msg2].concat()));
        oob_tst_body.extend_from_slice(&[0x02, 0x01, 0x2A]);
        oob_tst_body.extend_from_slice(&encode_der_tlv(0x18, b"20300101000000Z"));
        oob_tst_body.extend_from_slice(&encode_u64_integer_der(nonce));
        let oob_tst = encode_der_tlv(0x30, &oob_tst_body);
        let oob_token = CmsSignedDataBuilder {
            signer: &tsa_kp,
            algorithm: SigningKeyAlgorithm::EcdsaP256Sha256,
            content_type_oid: OID_ID_CT_TST_INFO,
            content_mode: CmsContentMode::AttachedRfc5652OctetString { data: &oob_tst },
            rsa_oid_mode: RsaCmsSigOidMode::Sha256WithRsa,
            extra_signed_attrs: Vec::new(),
            timestamp_attr_oid: None,
        }
        .build_der_with_extras(None, &[valid_ess], &[])?;
        assert!(verify_tsa_token(&oob_token, sig_bytes, Some(nonce), &policy).is_err());

        Ok(())
    }

    #[test]
    fn test_tsa_critical_a1_extension_rejected() -> Result<()> {
        let sig_bytes = b"sig-payload";
        let digest = Sha256::digest(sig_bytes).to_vec();
        let mut tst_body = Vec::new();
        tst_body.extend_from_slice(&[0x02, 0x01, 0x01]);
        tst_body.extend_from_slice(&encode_oid_der(&[1, 2, 3, 4])?);
        let hash_alg = encode_der_tlv(0x30, &encode_oid_der(OID_SHA256)?);
        let hashed_msg = encode_der_tlv(0x04, &digest);
        tst_body.extend_from_slice(&encode_der_tlv(0x30, &[hash_alg, hashed_msg].concat()));
        tst_body.extend_from_slice(&[0x02, 0x01, 0x2A]);
        tst_body.extend_from_slice(&encode_der_tlv(0x18, b"20250601000000Z"));
        // Critical extension inside [1] EXPLICIT/IMPLICIT 0xA1
        let ext = encode_der_tlv(
            0x30,
            &[
                encode_oid_der(&[1, 2, 3, 99])?,
                vec![0x01, 0x01, 0xFF],
                encode_der_tlv(0x04, &[0x05, 0x00]),
            ]
            .concat(),
        );
        tst_body.extend_from_slice(&encode_der_tlv(0xA1, &ext));
        let tst = encode_der_tlv(0x30, &tst_body);
        assert!(verify_tst_info_inner(&tst, None, Some(sig_bytes), None).is_err());
        Ok(())
    }

    #[test]
    fn test_verify_tsa_token_succeeds_after_tsa_leaf_expiry_using_gentime() -> Result<()> {
        use crate::crypto::cms::{
            encode_cms_attribute, CmsContentMode, CmsSignedDataBuilder, RsaCmsSigOidMode,
        };
        use crate::crypto::identity_keypair::{IdentityKeypair, SigningKeyAlgorithm};
        use crate::crypto::trust::test_pki::{
            build_signed_x509_cert, encode_extension, encode_x509_name_cn,
            generate_p256_pkcs8_and_spki,
        };

        let (root_key, root_spki) = generate_p256_pkcs8_and_spki()?;
        let (tsa_key, tsa_spki) = generate_p256_pkcs8_and_spki()?;

        let root_name = encode_x509_name_cn("TSA Test Root")?;
        let tsa_name = encode_x509_name_cn("TSA Test Leaf")?;

        let ca_exts = vec![
            encode_extension(&[2, 5, 29, 19], true, &[0x30, 0x03, 0x01, 0x01, 0xFF])?,
            encode_extension(&[2, 5, 29, 15], true, &[0x03, 0x02, 0x01, 0x06])?,
        ];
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

        let ku_tsa = encode_extension(&[2, 5, 29, 15], true, &[0x03, 0x02, 0x07, 0x80])?;
        let eku_tsa = encode_extension(
            &[2, 5, 29, 37],
            true,
            &encode_der_tlv(0x30, &encode_oid_der(OID_EKU_TIME_STAMPING)?),
        )?;
        // TSA leaf expires in 2027-01-01
        let tsa_der = build_signed_x509_cert(
            2,
            &root_name,
            &tsa_name,
            b"240101000000Z",
            b"270101000000Z",
            &tsa_spki,
            &[ku_tsa, eku_tsa],
            &root_key,
        )?;
        let tsa_pem = format!(
            "{}\n{}",
            super::super::encode_pem_block("PRIVATE KEY", &tsa_key),
            super::super::encode_pem_block("CERTIFICATE", &tsa_der)
        );
        let tsa_kp = IdentityKeypair::new(&tsa_pem)?;

        let sig_bytes = b"outer-signature-bytes";
        let digest = Sha256::digest(sig_bytes).to_vec();
        let nonce = 99u64;
        let mut tst_body = Vec::new();
        tst_body.extend_from_slice(&[0x02, 0x01, 0x01]);
        tst_body.extend_from_slice(&encode_oid_der(&[1, 2, 3, 4])?);
        let hash_alg = encode_der_tlv(0x30, &encode_oid_der(OID_SHA256)?);
        let hashed_msg = encode_der_tlv(0x04, &digest);
        tst_body.extend_from_slice(&encode_der_tlv(0x30, &[hash_alg, hashed_msg].concat()));
        tst_body.extend_from_slice(&[0x02, 0x01, 0x2A]);
        // genTime is 2026-01-01 (within 2024..2027)
        tst_body.extend_from_slice(&encode_der_tlv(0x18, b"20260101000000Z"));
        tst_body.extend_from_slice(&encode_u64_integer_der(nonce));
        let tst = encode_der_tlv(0x30, &tst_body);

        let cert_hash = Sha256::digest(&tsa_der).to_vec();
        let ess_cert_v2 = encode_der_tlv(0x30, &encode_der_tlv(0x04, &cert_hash));
        let signing_cert_v2 = encode_der_tlv(0x30, &encode_der_tlv(0x30, &ess_cert_v2));
        let ess_attr = encode_cms_attribute(OID_ESS_SIGNING_CERT_V2, &signing_cert_v2)?;

        let token_der = CmsSignedDataBuilder {
            signer: &tsa_kp,
            algorithm: SigningKeyAlgorithm::EcdsaP256Sha256,
            content_type_oid: OID_ID_CT_TST_INFO,
            content_mode: CmsContentMode::AttachedRfc5652OctetString { data: &tst },
            rsa_oid_mode: RsaCmsSigOidMode::Sha256WithRsa,
            extra_signed_attrs: Vec::new(),
            timestamp_attr_oid: None,
        }
        .build_der_with_extras(None, &[ess_attr], &[])?;

        // Check time is 2030 (long AFTER the TSA leaf expired in 2027)
        let post_expiry_check_time =
            std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_893_456_000);
        let policy = TrustPolicy::X509TrustStore {
            roots_pem: vec![root_pem],
            require_publisher_match: false,
            check_time: Some(post_expiry_check_time),
            clock_skew: std::time::Duration::from_secs(60),
        };
        let verified = verify_tsa_token(&token_der, sig_bytes, Some(nonce), &policy)?;
        assert!(
            verified.tsa_trusted,
            "TSA token must remain trusted after TSA leaf expiry when evaluated at genTime"
        );
        Ok(())
    }

    #[test]
    fn test_ess_signing_cert_v2_multi_cert_and_optional_policies_and_v1() -> Result<()> {
        use crate::crypto::encode_cms_attribute;
        let cert_der = b"dummy-tsa-leaf-cert-bytes";
        let leaf_hash = Sha256::digest(cert_der).to_vec();
        let ca_hash = Sha256::digest(b"dummy-ca-cert").to_vec();
        let ess_leaf = encode_der_tlv(0x30, &encode_der_tlv(0x04, &leaf_hash));
        let ess_ca = encode_der_tlv(0x30, &encode_der_tlv(0x04, &ca_hash));
        let certs_seq = encode_der_tlv(0x30, &[ess_leaf, ess_ca].concat());
        let policies_seq = encode_der_tlv(0x30, &[]);
        let sc_v2_with_policies =
            encode_der_tlv(0x30, &[certs_seq.clone(), policies_seq.clone()].concat());
        let attr = encode_cms_attribute(OID_ESS_SIGNING_CERT_V2, &sc_v2_with_policies)?;
        let sa = encode_der_tlv(0xA0, &attr);
        verify_ess_signing_cert_binding(&sa, cert_der)?;

        // Trailing bytes after policies SEQUENCE must be rejected.
        let sc_v2_trailing =
            encode_der_tlv(0x30, &[certs_seq, policies_seq, vec![0x05, 0x00]].concat());
        let attr_bad = encode_cms_attribute(OID_ESS_SIGNING_CERT_V2, &sc_v2_trailing)?;
        let sa_bad = encode_der_tlv(0xA0, &attr_bad);
        assert!(verify_ess_signing_cert_binding(&sa_bad, cert_der).is_err());

        // ESSCertID v1 (SHA-1) accepted when matching.
        let leaf_sha1 = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, cert_der);
        let ess_v1 = encode_der_tlv(0x30, &encode_der_tlv(0x04, leaf_sha1.as_ref()));
        let sc_v1 = encode_der_tlv(0x30, &encode_der_tlv(0x30, &ess_v1));
        let attr_v1 = encode_cms_attribute(OID_ESS_SIGNING_CERT, &sc_v1)?;
        let sa_v1 = encode_der_tlv(0xA0, &attr_v1);
        verify_ess_signing_cert_binding(&sa_v1, cert_der)?;
        Ok(())
    }

    #[test]
    fn test_tsa_rejects_pre_1970_and_applies_clock_skew() -> Result<()> {
        use crate::crypto::trust::test_pki::{
            build_signed_x509_cert, encode_extension, encode_x509_name_cn,
            generate_p256_pkcs8_and_spki,
        };
        use crate::crypto::{
            encode_cms_attribute, CmsContentMode, CmsSignedDataBuilder, IdentityKeypair,
            RsaCmsSigOidMode, SigningKeyAlgorithm,
        };

        let (root_key, root_spki) = generate_p256_pkcs8_and_spki()?;
        let (tsa_key, tsa_spki) = generate_p256_pkcs8_and_spki()?;
        let root_name = encode_x509_name_cn("Skew Test Root")?;
        let tsa_name = encode_x509_name_cn("Skew Test Leaf")?;
        let ca_exts = vec![
            encode_extension(&[2, 5, 29, 19], true, &[0x30, 0x03, 0x01, 0x01, 0xFF])?,
            encode_extension(&[2, 5, 29, 15], true, &[0x03, 0x02, 0x01, 0x06])?,
        ];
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
        let ku_tsa = encode_extension(&[2, 5, 29, 15], true, &[0x03, 0x02, 0x07, 0x80])?;
        let eku_tsa = encode_extension(
            &[2, 5, 29, 37],
            true,
            &encode_der_tlv(0x30, &encode_oid_der(OID_EKU_TIME_STAMPING)?),
        )?;
        let tsa_der = build_signed_x509_cert(
            2,
            &root_name,
            &tsa_name,
            b"250101000000Z",
            b"260101000000Z",
            &tsa_spki,
            &[ku_tsa, eku_tsa],
            &root_key,
        )?;
        let tsa_pem = format!(
            "{}\n{}",
            super::super::encode_pem_block("PRIVATE KEY", &tsa_key),
            super::super::encode_pem_block("CERTIFICATE", &tsa_der)
        );
        let tsa_kp = IdentityKeypair::new(&tsa_pem)?;
        let sig_bytes = b"sig";
        let digest = Sha256::digest(sig_bytes).to_vec();
        let make_token = |gen_time: &[u8]| -> Result<Vec<u8>> {
            let mut tst_body = Vec::new();
            tst_body.extend_from_slice(&[0x02, 0x01, 0x01]);
            tst_body.extend_from_slice(&encode_oid_der(&[1, 2, 3, 4])?);
            let hash_alg = encode_der_tlv(0x30, &encode_oid_der(OID_SHA256)?);
            let hashed_msg = encode_der_tlv(0x04, &digest);
            tst_body.extend_from_slice(&encode_der_tlv(0x30, &[hash_alg, hashed_msg].concat()));
            tst_body.extend_from_slice(&[0x02, 0x01, 0x01]);
            tst_body.extend_from_slice(&encode_der_tlv(0x18, gen_time));
            let tst = encode_der_tlv(0x30, &tst_body);
            let cert_hash = Sha256::digest(&tsa_der).to_vec();
            let ess_cert_v2 = encode_der_tlv(0x30, &encode_der_tlv(0x04, &cert_hash));
            let signing_cert_v2 = encode_der_tlv(0x30, &encode_der_tlv(0x30, &ess_cert_v2));
            let ess_attr = encode_cms_attribute(OID_ESS_SIGNING_CERT_V2, &signing_cert_v2)?;
            CmsSignedDataBuilder {
                signer: &tsa_kp,
                algorithm: SigningKeyAlgorithm::EcdsaP256Sha256,
                content_type_oid: OID_ID_CT_TST_INFO,
                content_mode: CmsContentMode::AttachedRfc5652OctetString { data: &tst },
                rsa_oid_mode: RsaCmsSigOidMode::Sha256WithRsa,
                extra_signed_attrs: Vec::new(),
                timestamp_attr_oid: None,
            }
            .build_der_with_extras(None, &[ess_attr], &[])
        };

        let policy_tight = TrustPolicy::X509TrustStore {
            roots_pem: vec![root_pem.clone()],
            require_publisher_match: false,
            check_time: None,
            clock_skew: std::time::Duration::from_secs(0),
        };
        let policy_skew = TrustPolicy::X509TrustStore {
            roots_pem: vec![root_pem],
            require_publisher_match: false,
            check_time: None,
            clock_skew: std::time::Duration::from_secs(120),
        };

        // Pre-1970 rejected even with large skew.
        let pre1970 = make_token(b"19691231235959Z")?;
        assert!(verify_tsa_token(&pre1970, sig_bytes, None, &policy_skew).is_err());

        // 30s past notAfter: rejected with 0s skew, accepted with 120s skew.
        let slightly_late = make_token(b"20260101000030Z")?;
        assert!(verify_tsa_token(&slightly_late, sig_bytes, None, &policy_tight).is_err());
        assert!(verify_tsa_token(&slightly_late, sig_bytes, None, &policy_skew).is_ok());
        Ok(())
    }
}
