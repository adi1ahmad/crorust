#![no_main]

use crorust_common::TrustPolicy;
use crorust_linux::appimage::openpgp::{
    parse_and_verify_openpgp_transferable_key_armor, parse_v4_signature_packet_body,
    verify_appimage_authenticity_reader_at, verify_transferable_public_key_packets_raw_at,
};
use libfuzzer_sys::fuzz_target;
use std::io::Cursor;

const PINNED_CHECK_TIME: u64 = 1_700_000_000;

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
    let _ = parse_v4_signature_packet_body(data);
    let _ = verify_transferable_public_key_packets_raw_at(data, PINNED_CHECK_TIME);
    let _ = verify_appimage_authenticity_reader_at(
        Cursor::new(data),
        data.len() as u64,
        &TrustPolicy::IntegrityOnly,
        PINNED_CHECK_TIME,
    );
    let (appimage, armored_pubkey) = split_two(data);
    let _ = verify_appimage_authenticity_reader_at(
        Cursor::new(appimage),
        appimage.len() as u64,
        &TrustPolicy::PinnedOpenPgpKeys {
            armored_pubkeys: vec![String::from_utf8_lossy(armored_pubkey).into_owned()],
            allowed_fingerprints: Vec::new(),
        },
        PINNED_CHECK_TIME,
    );

    if let Ok(armor) = std::str::from_utf8(armored_pubkey) {
        let _ = parse_and_verify_openpgp_transferable_key_armor(armor);
    }
    if let Ok(armor) = std::str::from_utf8(data) {
        let _ = parse_and_verify_openpgp_transferable_key_armor(armor);
    }
});
