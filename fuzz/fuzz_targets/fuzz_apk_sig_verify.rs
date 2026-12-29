#![no_main]

use crorust_android::{
    inspect_signing_block_envelope, read_signed_data_payload, read_v2_signature_block,
    read_v3_signature_block, verify_apk_authenticity_reader, verify_apk_signature_reader,
    verify_jar_authenticity_reader, SigningCertificateLineage,
};
use crorust_common::TrustPolicy;
use libfuzzer_sys::fuzz_target;
use std::io::Cursor;

fuzz_target!(|data: &[u8]| {
    let mut cursor = Cursor::new(data);
    let _ = inspect_signing_block_envelope(&mut cursor);

    let _ = read_v2_signature_block(&mut Cursor::new(data), data.len() as u64);
    let _ = read_v3_signature_block(&mut Cursor::new(data), data.len() as u64);
    let _ = read_signed_data_payload(&mut Cursor::new(data), false);
    let _ = read_signed_data_payload(&mut Cursor::new(data), true);

    let _ = SigningCertificateLineage::from_disk_bytes(data);
    let _ = SigningCertificateLineage::from_por_attr_bytes(data);

    let _ = verify_apk_signature_reader(Cursor::new(data), data.len() as u64);
    let _ = verify_apk_authenticity_reader(Cursor::new(data), &TrustPolicy::IntegrityOnly);
    let _ = verify_jar_authenticity_reader(Cursor::new(data), &TrustPolicy::IntegrityOnly);
});
