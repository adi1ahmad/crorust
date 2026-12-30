#![no_main]

use crorust_common::cms::{
    extract_cms_ber_encapsulated_content, split_der_tlv, strip_der_tlv_header,
    verify_cms_signed_data,
};
use crorust_common::{parse_rfc4514_dn_to_rdns, TrustPolicy, DEFAULT_DEBUG_PEM};
use crorust_windows::mrm::{MrmPriPackage, MrmPriPackageBuilder};
use crorust_windows::package::opc::encode_opc_part_name;
use crorust_windows::{
    extract_appx_manifest_publisher, parse_authenticode_signature, verify_msix_authenticity_reader,
    verify_msix_integrity_reader, AuthenticodeDigests, MsixBlockMapDescriptor, MsixDigestAlgorithm,
    OpcContentTypesManifest,
};
use libfuzzer_sys::fuzz_target;
use std::io::Cursor;
use std::time::{Duration, UNIX_EPOCH};

fuzz_target!(|data: &[u8]| {
    let _ = parse_authenticode_signature(data);
    let _ = AuthenticodeDigests::read_from_spc(&mut Cursor::new(data));
    let _ = AuthenticodeDigests::read_from_spc_with_algorithm(
        &mut Cursor::new(data),
        MsixDigestAlgorithm::Sha384,
    );
    let _ = MsixBlockMapDescriptor::from_xml(data);
    let _ = OpcContentTypesManifest::from_xml(data);
    let _ = extract_appx_manifest_publisher(data);
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = parse_rfc4514_dn_to_rdns(s);
        let _ = encode_opc_part_name(s);
        let mut pri_builder = MrmPriPackageBuilder::new("fuzz");
        pri_builder.add_asset_scale_variants(s, s, &[(100, s.to_owned()), (200, s.to_owned())]);
        let _ = pri_builder.finish();
    }
    let _ = verify_cms_signed_data(data, None);
    let _ = extract_cms_ber_encapsulated_content(data);
    let _ = split_der_tlv(data);
    let _ = strip_der_tlv_header(data);

    let mut cursor = Cursor::new(data);
    let _ = MrmPriPackage::read(&mut cursor);

    let _ = verify_msix_integrity_reader(Cursor::new(data));
    let _ = verify_msix_authenticity_reader(Cursor::new(data), &TrustPolicy::IntegrityOnly);
    let _ = verify_msix_authenticity_reader(
        Cursor::new(data),
        &TrustPolicy::X509TrustStore {
            roots_pem: vec![DEFAULT_DEBUG_PEM.as_bytes().to_vec()],
            check_time: Some(UNIX_EPOCH + Duration::from_secs(1_700_000_000)),
            clock_skew: Duration::from_secs(300),
            require_publisher_match: true,
        },
    );
});
