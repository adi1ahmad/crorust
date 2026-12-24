#![no_main]

use crorust_common::cms::{
    extract_cms_ber_encapsulated_content, split_der_tlv, strip_der_tlv_header,
    verify_cms_signed_data,
};
use crorust_windows::mrm::MrmPriPackage;
use crorust_windows::{parse_authenticode_signature, verify_msix_integrity};
use libfuzzer_sys::fuzz_target;
use std::io::Cursor;

fuzz_target!(|data: &[u8]| {
    let _ = parse_authenticode_signature(data);
    let _ = verify_cms_signed_data(data, None);
    let _ = extract_cms_ber_encapsulated_content(data);
    let _ = split_der_tlv(data);
    let _ = strip_der_tlv_header(data);

    let mut cursor = Cursor::new(data);
    let _ = MrmPriPackage::read(&mut cursor);

    if let Ok(tmp) = tempfile::NamedTempFile::new() {
        if std::fs::write(tmp.path(), data).is_ok() {
            let _ = verify_msix_integrity(tmp.path());
        }
    }
});
