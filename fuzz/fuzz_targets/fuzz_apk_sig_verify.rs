#![no_main]

use crorust_android::{
    inspect_signing_block_envelope, verify_apk_signature, verify_jar_authenticity,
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

    if let Ok(tmp) = tempfile::NamedTempFile::new() {
        if std::fs::write(tmp.path(), data).is_ok() {
            let _ = verify_apk_signature(tmp.path());
            let _ = verify_jar_authenticity(tmp.path(), &TrustPolicy::IntegrityOnly);
        }
    }
});
