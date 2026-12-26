#![no_main]

use crorust_android::{
    inspect_signing_block_envelope, verify_apk_signature_reader, verify_jar_authenticity_reader,
    SigningCertificateLineage,
};
use crorust_common::TrustPolicy;
use libfuzzer_sys::fuzz_target;
use std::io::Cursor;

fuzz_target!(|data: &[u8]| {
    let mut cursor = Cursor::new(data);
    let _ = inspect_signing_block_envelope(&mut cursor);

    let _ = SigningCertificateLineage::from_disk_bytes(data);
    let _ = SigningCertificateLineage::from_por_attr_bytes(data);

    let _ = verify_apk_signature_reader(Cursor::new(data), data.len() as u64);
    let _ = verify_jar_authenticity_reader(Cursor::new(data), &TrustPolicy::IntegrityOnly);
});
