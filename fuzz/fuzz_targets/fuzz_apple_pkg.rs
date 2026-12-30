#![no_main]

use crorust::{fuzz_pbzx_stream, fuzz_yaa_records, parse_toc_metadata_for_fuzz, CpioExtractor};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(xml) = std::str::from_utf8(data) {
        let _ = parse_toc_metadata_for_fuzz(xml);
    }
    let _ = fuzz_pbzx_stream(data);
    let _ = CpioExtractor::fuzz_headers(data);
    let _ = fuzz_yaa_records(data);
});
