#![no_main]

use crorust_common::crypto::cms::{
    extract_cms_ber_encapsulated_content, verify_cms_signed_data_detailed,
};
use crorust_common::crypto::pki::parse_x509_certificate_summaries;
use crorust_common::crypto::trust::{verify_x509_chain, OID_EKU_CODE_SIGNING};
use crorust_common::crypto::tsa::{parse_and_verify_timestamp_response, verify_tsa_token};
use crorust_common::{
    locate_central_directory_anchor, parse_rfc4514_dn_to_rdns, CentralDirectoryLocator,
    IdentityKeypair, TrustPolicy, DEFAULT_DEBUG_PEM,
};
use libfuzzer_sys::fuzz_target;
use std::io::Cursor;
use std::time::{Duration, UNIX_EPOCH};

fn split_slice(data: &[u8]) -> (&[u8], &[u8]) {
    if data.len() < 2 {
        return (data, &[]);
    }
    let len = u16::from_le_bytes([data[0], data[1]]) as usize;
    let rest = &data[2..];
    let split = len.min(rest.len());
    rest.split_at(split)
}

fuzz_target!(|data: &[u8]| {
    // 1. ZIP / ZIP64 EOCD and Central Directory bounds validation
    let _ = CentralDirectoryLocator::new(&mut Cursor::new(data));
    let _ = locate_central_directory_anchor(&mut Cursor::new(data));

    // Deterministic timestamp for reproducible corpus playback
    let check_time = Some(UNIX_EPOCH + Duration::from_secs(1_700_000_000));
    let clock_skew = Duration::from_secs(300);

    // 2. CMS SignedData & BER encapsulated-content extraction (detached, attached, legacy SHA-1)
    let _ = verify_cms_signed_data_detailed(data, Some(b"detached"), false);
    let _ = verify_cms_signed_data_detailed(data, None, false);
    let _ = verify_cms_signed_data_detailed(data, Some(b"detached"), true);
    let _ = verify_cms_signed_data_detailed(data, None, true);
    let _ = extract_cms_ber_encapsulated_content(data);

    // 3. RFC 3161 TimeStampResp and TimeStampToken (CMS + TSTInfo + ESSCertID + EKU)
    let _ = parse_and_verify_timestamp_response(data, &[0u8; 32], 0u64);
    let _ = verify_tsa_token(
        data,
        b"fuzz-signature-bytes",
        None,
        &TrustPolicy::IntegrityOnly,
    );
    let _ = verify_tsa_token(
        data,
        b"fuzz-signature-bytes",
        Some(0u64),
        &TrustPolicy::X509TrustStore {
            roots_pem: vec![DEFAULT_DEBUG_PEM.as_bytes().to_vec()],
            check_time,
            clock_skew,
            require_publisher_match: false,
        },
    );

    // 3. X.509 certificate summary parsing and RFC 5280 chain/extension validation
    let _ = parse_x509_certificate_summaries(data);
    let self_roots = [data.to_vec()];
    let _ = verify_x509_chain(
        data,
        &[],
        &self_roots,
        Some(OID_EKU_CODE_SIGNING),
        check_time,
        clock_skew,
        false,
    );
    let debug_roots = [DEFAULT_DEBUG_PEM.as_bytes().to_vec()];
    let _ = verify_x509_chain(
        data,
        &self_roots,
        &debug_roots,
        None,
        check_time,
        clock_skew,
        true,
    );
    let (leaf, rest) = split_slice(data);
    let (inter1, rest2) = split_slice(rest);
    let (inter2, root) = split_slice(rest2);
    let multi_intermediates = [inter1.to_vec(), inter2.to_vec()];
    let multi_roots = [root.to_vec()];
    let _ = verify_x509_chain(
        leaf,
        &multi_intermediates,
        &multi_roots,
        Some(OID_EKU_CODE_SIGNING),
        check_time,
        clock_skew,
        false,
    );

    // 4. UTF-8 string parsers: RFC 4514 / Windows DN and PEM keypair + cert loader
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = parse_rfc4514_dn_to_rdns(text);
        let _ = IdentityKeypair::new(text);
    }
});
