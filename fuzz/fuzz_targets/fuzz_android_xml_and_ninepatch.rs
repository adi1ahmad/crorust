#![no_main]

use crorust_android::{
    compile_xml, crunch_nine_patch_png, merge_manifests, AndroidXmlManifestDescriptor,
    ResourceCatalogTable, ResourceConfig, ResourceTableIr,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = crunch_nine_patch_png(data);

    if let Ok(xml) = std::str::from_utf8(data) {
        let _ = compile_xml(xml, &ResourceCatalogTable::default());

        let mut ir = ResourceTableIr::default();
        let inputs = vec![(
            "com.example.fuzz".to_string(),
            ResourceConfig::default(),
            xml.to_string(),
        )];
        let _ = ir.parse_values_xml_batch(&inputs);

        if let Ok(dir) = tempfile::tempdir() {
            let manifest_path = dir.path().join("AndroidManifest.xml");
            if std::fs::write(&manifest_path, xml).is_ok() {
                let mut base = AndroidXmlManifestDescriptor::default();
                let _ = merge_manifests(&mut base, &[manifest_path]);
            }
        }
    }
});
