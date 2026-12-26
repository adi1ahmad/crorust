#![no_main]

use crorust_common::TrustPolicy;
use crorust_linux::appimage::openpgp::{
    parse_and_verify_openpgp_transferable_key_armor, verify_appimage_authenticity_reader,
    verify_appimage_integrity_reader_raw, verify_transferable_public_key_packets_raw,
};
use libfuzzer_sys::fuzz_target;
use std::io::Cursor;

fuzz_target!(|data: &[u8]| {
    let _ = verify_transferable_public_key_packets_raw(data);
    let _ = verify_appimage_integrity_reader_raw(Cursor::new(data), data.len() as u64);
    let _ = verify_appimage_authenticity_reader(
        Cursor::new(data),
        data.len() as u64,
        &TrustPolicy::IntegrityOnly,
    );

    if let Ok(armor) = std::str::from_utf8(data) {
        let _ = parse_and_verify_openpgp_transferable_key_armor(armor);
    }
});
