#![no_main]

use crorust::toolchain::apple_pkg::{ApplePkgExtractor, CpioExtractor};
use libfuzzer_sys::fuzz_target;
use std::io::Cursor;

fuzz_target!(|data: &[u8]| {
    if let Ok(dir) = tempfile::tempdir() {
        let _ = CpioExtractor::extract(Cursor::new(data), dir.path());

        let pkg_path = dir.path().join("fuzz.pkg");
        let out_dir = dir.path().join("out");
        if std::fs::write(&pkg_path, data).is_ok() {
            let _ = ApplePkgExtractor::extract_pkg(&pkg_path, &out_dir);
        }
    }
});
