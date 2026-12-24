#![no_main]

use crorust_apple::codesign::blobs::{parse_code_directory, parse_superblob};
use crorust_apple::codesign::macho::{is_macho_bytes, verify_macho_signature, MachFile};
use crorust_apple::validate_cloudkit_cms_ticket;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = is_macho_bytes(data);

    let _ = MachFile::parse(data);

    let _ = verify_macho_signature(data);
    let _ = parse_superblob(data);
    let _ = parse_code_directory(data);
    let _ = validate_cloudkit_cms_ticket(data);
});
