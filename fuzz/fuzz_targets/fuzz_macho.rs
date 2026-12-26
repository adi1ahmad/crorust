#![no_main]

use crorust_apple::codesign::blobs::{parse_code_directory, parse_superblob};
use crorust_apple::codesign::macho::{
    is_macho_bytes, verify_macho_bytes_authenticity, verify_macho_signature, MachFile,
};
use crorust_apple::codesign::requirements::parse_x509_cert_info;
use crorust_apple::codesign::staple::validate_cloudkit_cms_ticket_with_policy;
use crorust_apple::{validate_cloudkit_cms_ticket, verify_dmg_authenticity_reader};
use crorust_common::cms::extract_cms_ber_encapsulated_content;
use crorust_common::TrustPolicy;
use libfuzzer_sys::fuzz_target;
use std::io::Cursor;
use std::path::Path;

fuzz_target!(|data: &[u8]| {
    let _ = is_macho_bytes(data);
    let _ = MachFile::parse(data);
    let _ = verify_macho_signature(data);
    let _ =
        verify_macho_bytes_authenticity(data, Path::new("fuzz.macho"), &TrustPolicy::IntegrityOnly);
    let _ = parse_superblob(data);
    let _ = parse_code_directory(data);
    let _ = parse_x509_cert_info(data);
    let _ = validate_cloudkit_cms_ticket(data);
    let _ = validate_cloudkit_cms_ticket_with_policy(data, None, &TrustPolicy::IntegrityOnly);
    let _ = extract_cms_ber_encapsulated_content(data);
    let _ = verify_dmg_authenticity_reader(
        Cursor::new(data),
        data.len() as u64,
        &TrustPolicy::IntegrityOnly,
    );
});
