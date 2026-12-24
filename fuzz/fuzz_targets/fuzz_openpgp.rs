#![no_main]

use crorust_linux::{
    appimage_has_embedded_signature, verify_appimage_integrity, verify_appimage_signature,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(tmp) = tempfile::NamedTempFile::new() {
        if std::fs::write(tmp.path(), data).is_ok() {
            let _ = appimage_has_embedded_signature(tmp.path());
            let _ = verify_appimage_integrity(tmp.path());
            let _ = verify_appimage_signature(tmp.path());
        }
    }
});
