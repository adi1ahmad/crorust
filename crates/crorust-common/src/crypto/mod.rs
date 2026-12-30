pub mod cms;
pub mod identity_keypair;
pub mod pki;
pub mod trust;
pub mod tsa;

pub use cms::{
    encode_asn1_oid_der, encode_cms_attribute, encode_der_tlv,
    extract_cms_ber_encapsulated_content, extract_signed_attr_values, parse_der_tlv_header,
    split_der_tlv, strip_der_tlv_header, verify_cms_signed_data, verify_cms_signed_data_detailed,
    verify_cms_signed_data_returning_signer, CmsContentMode, CmsSignedDataBuilder,
    RsaCmsSigOidMode, TsaTransportCallback, VerifiedCmsSigner, OID_ID_DATA, OID_SIGNING_TIME_ATTR,
};
pub use identity_keypair::{
    decode_x509_directory_string, extract_x509_name_rdns_from_cert_der, extract_x509_spki_der,
    parse_rfc4514_dn_to_rdns, rdns_match_windows_publisher, validate_x509_certificate_der,
    verify_cert_rsa_pkcs1_signature, verify_rsa_pkcs1_sha256, IdentityKeypair,
    RawPublicKeyComponents, RsaPkcs1HashAlg, SigningKeyAlgorithm, DEFAULT_DEBUG_PEM,
};
pub use pki::{
    build_pkcs10_csr_der, hmac_sha256, parse_x509_certificate_summaries, sha1_fingerprint,
    sha256_bytes, sha384_bytes, sign_es256_fixed, validate_p256_pkcs8_pem, CertificateSummary,
};
pub use trust::{
    evaluate_x509_trust_policy, is_default_debug_cert_der, normalize_hex_fingerprint,
    verify_x509_chain, verify_x509_chain_with_ekus, TrustPolicy, TrustStatus, VerificationReport,
    VerifiedSigner, VerifiedTimestamp, OID_EKU_APPLE_INSTALLER, OID_EKU_APPLE_SOFTWARE_UPDATE,
    OID_EKU_CODE_SIGNING, OID_EKU_TIME_STAMPING,
};
pub use tsa::{
    build_timestamp_request, parse_and_verify_timestamp_response, request_timestamp_token,
    verify_tsa_token, TimestampAttrOid, OID_EKU_TIME_STAMPING as OID_TSA_EKU_TIME_STAMPING,
    OID_ESS_SIGNING_CERT, OID_ESS_SIGNING_CERT_V2, OID_ID_CT_TST_INFO,
};

/// Decodes a single PEM block into `(label, der_bytes)` with zeroization on drop.
pub(crate) fn decode_pem_block(
    input: &str,
) -> anyhow::Result<(String, zeroize::Zeroizing<Vec<u8>>)> {
    if let Ok((label, der)) = pem_rfc7468::decode_vec(input.as_bytes()) {
        return Ok((label.to_string(), zeroize::Zeroizing::new(der)));
    }
    // `pem-rfc7468` requires 64-char wrapped lines; normalize unwrapped or differently wrapped
    // PEM bodies while preserving strict header/footer and Base64 validation.
    let trimmed = input.trim();
    let (label, after_begin) = trimmed
        .strip_prefix("-----BEGIN ")
        .and_then(|rest| rest.find("-----").map(|i| (&rest[..i], &rest[i + 5..])))
        .ok_or_else(|| anyhow::anyhow!("Invalid PEM block: missing BEGIN header"))?;
    let end_marker = format!("-----END {label}-----");
    let body_end = after_begin
        .find(&end_marker)
        .ok_or_else(|| anyhow::anyhow!("Invalid PEM block: missing matching END footer"))?;
    let compact_b64 = zeroize::Zeroizing::new(
        after_begin[..body_end]
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect::<String>(),
    );
    let mut normalized = zeroize::Zeroizing::new(String::with_capacity(trimmed.len() + 16));
    normalized.push_str("-----BEGIN ");
    normalized.push_str(label);
    normalized.push_str("-----\n");
    for chunk in compact_b64.as_bytes().chunks(64) {
        normalized.push_str(std::str::from_utf8(chunk)?);
        normalized.push('\n');
    }
    normalized.push_str(&end_marker);
    normalized.push('\n');
    let (decoded_label, der) = pem_rfc7468::decode_vec(normalized.as_bytes())
        .map_err(|e| anyhow::anyhow!("Invalid PEM block: {e}"))?;
    Ok((decoded_label.to_string(), zeroize::Zeroizing::new(der)))
}

/// Decodes all consecutive PEM blocks (e.g., PRIVATE KEY + leaf CERTIFICATE + intermediate CAs)
/// from `input`, matching the multi-block behavior of `pem::parse_many`.
pub(crate) fn decode_pem_blocks(
    input: &str,
) -> anyhow::Result<Vec<(String, zeroize::Zeroizing<Vec<u8>>)>> {
    let mut blocks = Vec::new();
    let mut remaining = input;
    while let Some(start) = remaining.find("-----BEGIN ") {
        let slice = &remaining[start..];
        let end_marker_start = slice
            .find("-----END ")
            .ok_or_else(|| anyhow::anyhow!("Unterminated PEM block (missing -----END ...)"))?;
        let after_end_prefix = &slice[end_marker_start..];
        let end_line_len = after_end_prefix
            .find("-----")
            .and_then(|_| after_end_prefix[9..].find("-----").map(|idx| 9 + idx + 5))
            .ok_or_else(|| anyhow::anyhow!("Malformed PEM END delimiter"))?;
        let block_str = &slice[..end_marker_start + end_line_len];
        blocks.push(decode_pem_block(block_str)?);
        remaining = &slice[end_marker_start + end_line_len..];
    }
    Ok(blocks)
}

#[cfg(feature = "test-fixtures")]
pub mod test_fixtures;

#[cfg(test)]
pub(crate) fn encode_pem_block(label: &str, der: &[u8]) -> String {
    pem_rfc7468::encode_string(label, pem_rfc7468::LineEnding::LF, der)
        .expect("PEM encoding must succeed")
}
