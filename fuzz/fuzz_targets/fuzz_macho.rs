#![no_main]

use crorust_apple::codesign::blobs::{parse_code_directory, parse_superblob, parse_superblob_exact};
use crorust_apple::codesign::cms::verify_apple_cms_cdhash_attrs;
use crorust_apple::codesign::macho::{
    is_macho_bytes, sign_macho_bytes, verify_macho_bytes_authenticity, verify_macho_signature,
    MachFile, MachoSignOptions,
};
use crorust_apple::codesign::requirements::parse_x509_cert_info;
use crorust_apple::codesign::staple::validate_cloudkit_cms_ticket_with_policy;
use crorust_apple::{validate_cloudkit_cms_ticket, verify_dmg_authenticity_reader, DarwinPropertyList};
use crorust_common::cms::extract_cms_ber_encapsulated_content;
use crorust_common::TrustPolicy;
use libfuzzer_sys::fuzz_target;
use std::io::Cursor;
use std::path::Path;

fn split_two(data: &[u8]) -> (&[u8], &[u8]) {
    if data.len() < 2 {
        return (data, &[]);
    }
    let len = u16::from_le_bytes([data[0], data[1]]) as usize;
    let rest = &data[2..];
    let split = len.min(rest.len());
    rest.split_at(split)
}

fuzz_target!(|data: &[u8]| {
    let _ = is_macho_bytes(data);
    let _ = MachFile::parse(data);
    let _ = verify_macho_signature(data);
    let _ =
        verify_macho_bytes_authenticity(data, Path::new("fuzz.macho"), &TrustPolicy::IntegrityOnly);
    let opts = MachoSignOptions::new("com.example.fuzz");
    let _ = sign_macho_bytes(data, &opts, None);
    let _ = parse_superblob(data);
    let _ = parse_superblob_exact(data);
    let _ = parse_code_directory(data);
    let (attrs, cd) = split_two(data);
    let _ = verify_apple_cms_cdhash_attrs(attrs, cd);
    let _ = DarwinPropertyList::from_bytes(data);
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
