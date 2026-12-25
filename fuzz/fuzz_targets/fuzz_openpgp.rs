#![no_main]

use crorust_linux::appimage::openpgp::{
    parse_and_verify_openpgp_transferable_key_armor, verify_appimage_integrity_reader,
};
use libfuzzer_sys::fuzz_target;
use std::io::Cursor;

fuzz_target!(|data: &[u8]| {
    let _ = verify_appimage_integrity_reader(Cursor::new(data), data.len() as u64);

    if let Ok(armor) = std::str::from_utf8(data) {
        let _ = parse_and_verify_openpgp_transferable_key_armor(armor);
    }
});
