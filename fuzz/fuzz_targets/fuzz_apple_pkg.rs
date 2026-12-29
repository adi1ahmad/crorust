#![no_main]

use crorust::parse_toc_metadata_for_fuzz;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(xml) = std::str::from_utf8(data) {
        let _ = parse_toc_metadata_for_fuzz(xml);
    }
});
