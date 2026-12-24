#![no_main]

use crorust_android::{axml_chunk_to_proto_xml, is_binary_axml, AndroidChunk};
use libfuzzer_sys::fuzz_target;
use std::io::Cursor;

fuzz_target!(|data: &[u8]| {
    let _ = is_binary_axml(data);

    let mut cursor = Cursor::new(data);
    if let Ok(chunk) = AndroidChunk::parse(&mut cursor) {
        let _ = axml_chunk_to_proto_xml(&chunk);
    }
});
