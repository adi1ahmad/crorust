#![no_main]

use crorust_android::{
    axml_chunk_to_proto_xml, is_binary_axml, AndroidChunk, ResourceCatalogTable,
    SigningCertificateLineage, StringPoolBuilder,
};
use libfuzzer_sys::fuzz_target;
use std::io::Cursor;

fuzz_target!(|data: &[u8]| {
    let _ = is_binary_axml(data);
    let _ = StringPoolBuilder::parse(&mut Cursor::new(data));
    let _ = SigningCertificateLineage::from_disk_bytes(data);
    let _ = SigningCertificateLineage::from_por_attr_bytes(data);

    let mut cursor = Cursor::new(data);
    if let Ok(chunk) = AndroidChunk::parse(&mut cursor) {
        let _ = axml_chunk_to_proto_xml(&chunk);
        let mut table = ResourceCatalogTable::new();
        table.import_chunk(&chunk);
        let _ = table.lookup_attribute_id("name");
    }
});
