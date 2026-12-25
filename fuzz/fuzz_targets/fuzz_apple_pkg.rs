#![no_main]

use crorust::toolchain::apple_pkg::{ApplePkgExtractor, CpioExtractor, YaaExtractor};
use libfuzzer_sys::fuzz_target;
use std::io::Cursor;

fuzz_target!(|data: &[u8]| {
    if let Ok(dir) = tempfile::tempdir() {
        let cpio_out = dir.path().join("cpio_out");
        let _ = CpioExtractor::extract(Cursor::new(data), &cpio_out);

        let yaa_out = dir.path().join("yaa_out");
        let _ = YaaExtractor::extract_reader(Cursor::new(data), &yaa_out);

        if data.starts_with(b"xar!") {
            let pkg_path = dir.path().join("fuzz.pkg");
            let pkg_out = dir.path().join("pkg_out");
            if std::fs::write(&pkg_path, data).is_ok() {
                let _ = ApplePkgExtractor::extract_pkg(&pkg_path, &pkg_out);
            }
        }
    }
});
