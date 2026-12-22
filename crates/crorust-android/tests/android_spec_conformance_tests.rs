use anyhow::Result;
use crorust_android::manifest::{
    ActivityComponentDescriptor, AndroidCustomPermissionDescriptor, AndroidXmlManifestDescriptor,
};
use crorust_android::package::container::{assemble_android_package, AndroidPackageSpec};
use crorust_android::protocol::chunk_stream::ResourceValueType;
use crorust_android::protocol::chunks::{AndroidChunk, ResourceTableValue};
use crorust_android::resources::{compile_resources, ResourceCatalogTable, ResourceSymbols};
use crorust_android::{compile_xml_with_symbols, verify_apk_boundary_alignments};
use crorust_common::identity_keypair::IdentityKeypair;
use std::io::Cursor;
use zip::{CompressionMethod, ZipArchive};

#[test]
fn test_assemble_android_package_arsc_uncompressed_and_4byte_aligned() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let out_apk = dir.path().join("aligned.apk");

    let mut symbols = ResourceSymbols::default();
    symbols.types.push("string".to_string());
    symbols
        .id_map
        .insert(("string".to_string(), "app_name".to_string()), 0x7f01_0000);
    symbols
        .string_values
        .insert("app_name".to_string(), "TestApp".to_string());

    let manifest = AndroidXmlManifestDescriptor {
        package: Some("com.example.aligned".to_string()),
        version_code: Some(1),
        version_name: Some("1.0".to_string()),
        ..Default::default()
    };

    let spec = AndroidPackageSpec {
        manifest: &manifest,
        bytecode_dex: b"dex\n035\0dummy_dex_payload",
        native_libraries: &[],
        assets_directory: None,
        resource_catalog: Some(&symbols),
        signing_identity: IdentityKeypair::debug_identity(),
        output_path: &out_apk,
    };

    assemble_android_package(&spec)?;
    assert!(verify_apk_boundary_alignments(&out_apk)?);

    let mut zip = ZipArchive::new(std::fs::File::open(&out_apk)?)?;
    let arsc = zip.by_name("resources.arsc")?;
    assert_eq!(arsc.compression(), CompressionMethod::Stored);
    assert_eq!(arsc.data_start().expect("arsc data_start") % 4, 0);
    Ok(())
}

#[test]
fn test_arsc_preserves_symbol_type_ids_and_sorts_theme_bag() -> Result<()> {
    let mut symbols = ResourceSymbols {
        types: vec!["attr".into(), "string".into(), "style".into()],
        ..Default::default()
    };
    // Intentionally place `style` at type ID 0x05 and `string` at 0x02 with unsorted attr IDs
    symbols.id_map.insert(
        ("attr".into(), "windowActionBarOverlay".into()),
        0x7f01_0001,
    );
    symbols
        .id_map
        .insert(("attr".into(), "windowNoTitle".into()), 0x7f01_0002);
    symbols
        .id_map
        .insert(("attr".into(), "windowActionBar".into()), 0x7f01_0003);
    symbols
        .id_map
        .insert(("string".into(), "app_name".into()), 0x7f02_0000);
    symbols.id_map.insert(
        ("style".into(), "Theme_AppCompat_NoActionBar".into()),
        0x7f05_0000,
    );
    symbols
        .string_values
        .insert("app_name".into(), "MyApp".into());

    let table_chunk = compile_resources(
        "com.example.test",
        None,
        Some("Theme.AppCompat.NoActionBar"),
        Some(&symbols),
    )?;

    let mut bytes = Vec::new();
    table_chunk.write(&mut Cursor::new(&mut bytes))?;
    let parsed = AndroidChunk::parse(&mut Cursor::new(&bytes))?;

    let mut saw_style_type_5 = false;
    let mut saw_string_type_2 = false;
    if let AndroidChunk::Table(_, children) = parsed {
        for child in children {
            if let AndroidChunk::TablePackage(_, pkg_children) = child {
                for sub in pkg_children {
                    if let AndroidChunk::TableType(hdr, _, entries) = sub {
                        if hdr.type_id_number == 5 {
                            saw_style_type_5 = true;
                            for entry in entries.into_iter().flatten() {
                                if let ResourceTableValue::Complex(_, bag) = entry.table_value {
                                    let keys: Vec<u32> = bag.iter().map(|m| m.map_key_id).collect();
                                    let mut sorted = keys.clone();
                                    sorted.sort();
                                    assert_eq!(
                                        keys, sorted,
                                        "ResTable_map theme bag must be sorted ascending by map_key_id"
                                    );
                                }
                            }
                        } else if hdr.type_id_number == 2 {
                            saw_string_type_2 = true;
                        }
                    }
                }
            }
        }
    }
    assert!(saw_style_type_5, "Expected style TableType with type_id 5");
    assert!(
        saw_string_type_2,
        "Expected string TableType with type_id 2"
    );
    Ok(())
}

#[test]
fn test_axml_version_name_stays_string_and_unknown_attr_errors() -> Result<()> {
    let xml = r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android"
        package="com.example.str"
        android:versionCode="42"
        android:versionName="1.0">
        <application android:label="2026">
            <activity android:name=".MainActivity" android:exported="true">
                <intent-filter>
                    <data android:scheme="https" android:host="example.com" android:port="8080" />
                </intent-filter>
            </activity>
        </application>
    </manifest>"#;

    let table = ResourceCatalogTable::default();
    let chunk = compile_xml_with_symbols(xml, &table, None)?;

    if let AndroidChunk::Xml(chunks) = chunk {
        let mut string_pool: Vec<String> = Vec::new();
        for c in &chunks {
            if let AndroidChunk::StringPool(s, _) = c {
                string_pool = s.clone();
            }
        }
        for c in &chunks {
            if let AndroidChunk::XmlStartElement(_, _, attrs) = c {
                for a in attrs {
                    let attr_name = &string_pool[a.attribute_name_index as usize];
                    if matches!(
                        attr_name.as_str(),
                        "versionName" | "label" | "scheme" | "port"
                    ) {
                        assert_eq!(
                            a.typed_value_entry.data_type_tag,
                            ResourceValueType::String as u8,
                            "Attribute android:{attr_name} must remain ResourceValueType::String"
                        );
                    }
                }
            }
        }
    }

    let bad_xml = r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android"
        package="com.example.bad"
        android:totallyFakeFrameworkAttr="123" />"#;
    assert!(
        compile_xml_with_symbols(bad_xml, &table, None).is_err(),
        "Unknown android:* framework attribute must return Err instead of fake hash"
    );
    Ok(())
}

fn decode_varint(buf: &[u8], pos: &mut usize) -> u64 {
    let mut val = 0u64;
    let mut shift = 0u32;
    loop {
        let b = buf[*pos];
        *pos += 1;
        val |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            return val;
        }
        shift += 7;
    }
}

/// Collects `(attr_name, raw_value, compiled_item_bytes)` from a proto-encoded `aapt.pb.XmlNode`.
fn collect_xml_attrs_from_pb(node_bytes: &[u8], out: &mut Vec<(String, String, Option<Vec<u8>>)>) {
    let mut pos = 0;
    while pos < node_bytes.len() {
        let tag = decode_varint(node_bytes, &mut pos);
        let field = (tag >> 3) as u32;
        let wire = (tag & 7) as u8;
        match (field, wire) {
            (1, 2) => {
                // XmlNode.element
                let len = decode_varint(node_bytes, &mut pos) as usize;
                collect_xml_element_attrs(&node_bytes[pos..pos + len], out);
                pos += len;
            }
            (_, 0) => {
                decode_varint(node_bytes, &mut pos);
            }
            (_, 2) => {
                let len = decode_varint(node_bytes, &mut pos) as usize;
                pos += len;
            }
            _ => panic!("Unexpected wire type {wire}"),
        }
    }
}

fn collect_xml_element_attrs(elem_bytes: &[u8], out: &mut Vec<(String, String, Option<Vec<u8>>)>) {
    let mut pos = 0;
    while pos < elem_bytes.len() {
        let tag = decode_varint(elem_bytes, &mut pos);
        let field = (tag >> 3) as u32;
        let wire = (tag & 7) as u8;
        match (field, wire) {
            (4, 2) => {
                // aapt.pb.XmlElement.attribute = 4
                let len = decode_varint(elem_bytes, &mut pos) as usize;
                let attr_slice = &elem_bytes[pos..pos + len];
                pos += len;
                let mut apos = 0;
                let mut name = String::new();
                let mut value = String::new();
                let mut compiled = None;
                while apos < attr_slice.len() {
                    let atag = decode_varint(attr_slice, &mut apos);
                    let afield = (atag >> 3) as u32;
                    let awire = (atag & 7) as u8;
                    match (afield, awire) {
                        (2, 2) => {
                            let alen = decode_varint(attr_slice, &mut apos) as usize;
                            name =
                                String::from_utf8(attr_slice[apos..apos + alen].to_vec()).unwrap();
                            apos += alen;
                        }
                        (3, 2) => {
                            let alen = decode_varint(attr_slice, &mut apos) as usize;
                            value =
                                String::from_utf8(attr_slice[apos..apos + alen].to_vec()).unwrap();
                            apos += alen;
                        }
                        (6, 2) => {
                            let alen = decode_varint(attr_slice, &mut apos) as usize;
                            compiled = Some(attr_slice[apos..apos + alen].to_vec());
                            apos += alen;
                        }
                        (_, 0) => {
                            decode_varint(attr_slice, &mut apos);
                        }
                        (_, 2) => {
                            let alen = decode_varint(attr_slice, &mut apos) as usize;
                            apos += alen;
                        }
                        _ => panic!("Unexpected attr wire type {awire}"),
                    }
                }
                out.push((name, value, compiled));
            }
            (5, 2) => {
                // aapt.pb.XmlElement.child = 5 (XmlNode)
                let len = decode_varint(elem_bytes, &mut pos) as usize;
                collect_xml_attrs_from_pb(&elem_bytes[pos..pos + len], out);
                pos += len;
            }
            (_, 0) => {
                decode_varint(elem_bytes, &mut pos);
            }
            (_, 2) => {
                let len = decode_varint(elem_bytes, &mut pos) as usize;
                pos += len;
            }
            _ => panic!("Unexpected elem wire type {wire}"),
        }
    }
}

#[test]
fn test_aab_proto_emits_compiled_item_permission_and_valid_field_tags() -> Result<()> {
    let mut manifest = AndroidXmlManifestDescriptor {
        package: Some("com.example.aab".to_string()),
        version_code: Some(7),
        version_name: Some("1.0".to_string()),
        permission: vec![AndroidCustomPermissionDescriptor {
            name: Some("com.example.aab.CUSTOM_PERM".to_string()),
            protection_level: Some("signature".to_string()),
        }],
        ..Default::default()
    };
    manifest.application.label = Some("@string/app_name".to_string());
    manifest.application.icon = Some("@mipmap/icon".to_string());
    manifest
        .application
        .activities
        .push(ActivityComponentDescriptor {
            name: Some(".MainActivity".to_string()),
            exported: Some(true),
            config_changes: Some("orientation|screenLayout|smallestScreenSize".to_string()),
            orientation: Some("unspecified".to_string()),
            ..Default::default()
        });

    let manifest_pb = crorust_android::aab::proto::encode_manifest_xml(&manifest)?;
    let mut attrs = Vec::new();
    collect_xml_attrs_from_pb(&manifest_pb, &mut attrs);

    let find_attr = |k: &str| {
        attrs
            .iter()
            .find(|(name, _, _)| name == k)
            .unwrap_or_else(|| panic!("Missing attribute `{k}` in decoded manifest_pb"))
    };

    // Custom permission present
    assert!(
        attrs
            .iter()
            .any(|(n, v, _)| n == "name" && v == "com.example.aab.CUSTOM_PERM"),
        "Encoded AAB manifest must include custom <permission>"
    );

    // Integer (versionCode = 7)
    let (_, _, vc_compiled) = find_attr("versionCode");
    assert!(vc_compiled.is_some(), "versionCode must have compiled_item");

    // Boolean (exported = true)
    let (_, _, exp_compiled) = find_attr("exported");
    assert!(exp_compiled.is_some(), "exported must have compiled_item");

    // Reference (icon = @mipmap/icon)
    let (_, _, icon_compiled) = find_attr("icon");
    assert!(icon_compiled.is_some(), "icon must have compiled_item");

    // StringOrReference (label = @string/app_name)
    let (_, _, label_compiled) = find_attr("label");
    let label_bytes = label_compiled
        .as_ref()
        .expect("label=@string/app_name must have compiled_item");
    assert!(
        label_bytes
            .windows(b"string/app_name".len())
            .any(|w| w == b"string/app_name"),
        "label compiled_item must reference string/app_name"
    );

    // FlagsOrEnum (configChanges = orientation|screenLayout|smallestScreenSize => 0x0980)
    let (_, _, cfg_compiled) = find_attr("configChanges");
    let cfg_bytes = cfg_compiled
        .as_ref()
        .expect("configChanges must have compiled_item");
    // Item.prim (field 7) -> Primitive.int_hexadecimal_value (field 7, tag 0x38) -> varint 0x0980 = [0x80, 0x13]
    assert!(
        cfg_bytes.windows(3).any(|w| w == [0x38, 0x80, 0x13]),
        "configChanges compiled_item must encode 0x0980 (orientation|screenLayout|smallestScreenSize), got {:02x?}",
        cfg_bytes
    );

    // Negative int32 (screenOrientation = unspecified => -1 => 10-byte sign-extended varint)
    let (_, _, orient_compiled) = find_attr("screenOrientation");
    let orient_bytes = orient_compiled
        .as_ref()
        .expect("screenOrientation must have compiled_item");
    let neg_one_varint = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01];
    assert!(
        orient_bytes
            .windows(neg_one_varint.len())
            .any(|w| w == neg_one_varint),
        "Negative int32 (-1) must be 10-byte sign-extended varint, got {:02x?}",
        orient_bytes
    );

    let table_pb = crorust_android::aab::proto::encode_resource_table(&manifest, true, None)?;
    // ResourceTable.package is field 2 (length-delimited wire type 2 => tag byte (2 << 3) | 2 = 0x12)
    assert_eq!(
        table_pb[0], 0x12,
        "ResourceTable must encode Package on field 2 (0x12), not field 1"
    );
    Ok(())
}

#[test]
fn test_axml_config_changes_bitmasks_match_aosp_activity_info() -> Result<()> {
    let xml = r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.cfg">
        <application>
            <activity android:name=".A" android:configChanges="screenLayout" />
            <activity android:name=".B" android:configChanges="smallestScreenSize" />
            <activity android:name=".C" android:configChanges="density" />
        </application>
    </manifest>"#;

    let table = ResourceCatalogTable::default();
    let chunk = compile_xml_with_symbols(xml, &table, None)?;

    let mut config_values = Vec::new();
    if let AndroidChunk::Xml(chunks) = chunk {
        let mut string_pool = Vec::new();
        for c in &chunks {
            if let AndroidChunk::StringPool(s, _) = c {
                string_pool = s.clone();
            }
        }
        for c in &chunks {
            if let AndroidChunk::XmlStartElement(_, _, attrs) = c {
                for a in attrs {
                    if string_pool[a.attribute_name_index as usize] == "configChanges" {
                        config_values.push(a.typed_value_entry.data_payload);
                    }
                }
            }
        }
    }

    assert_eq!(
        config_values,
        vec![0x0100, 0x0800, 0x1000],
        "screenLayout=0x0100, smallestScreenSize=0x0800, density=0x1000"
    );
    Ok(())
}

#[test]
fn test_arsc_preserves_multiple_styles_and_index_zero_strings() -> Result<()> {
    let mut symbols = ResourceSymbols {
        types: vec!["style".into(), "string".into()],
        ..Default::default()
    };
    symbols.id_map.insert(
        ("style".into(), "Theme_AppCompat_NoActionBar".into()),
        0x7f01_0000,
    );
    symbols
        .id_map
        .insert(("style".into(), "Theme_Secondary".into()), 0x7f01_0001);
    symbols
        .id_map
        .insert(("style".into(), "Theme_Dialog".into()), 0x7f01_0003);
    // Unmapped string (not in id_map) must be placed at index 0, not index 1
    symbols
        .string_values
        .insert("unmapped_first".into(), "Hello".into());

    let table_chunk = compile_resources(
        "com.example.multi",
        None,
        Some("Theme.AppCompat.NoActionBar"),
        Some(&symbols),
    )?;

    let mut bytes = Vec::new();
    table_chunk.write(&mut Cursor::new(&mut bytes))?;
    let parsed = AndroidChunk::parse(&mut Cursor::new(&bytes))?;

    let mut style_populated_indices = Vec::new();
    let mut string_populated_indices = Vec::new();
    if let AndroidChunk::Table(_, children) = parsed {
        for child in children {
            if let AndroidChunk::TablePackage(_, pkg_children) = child {
                for sub in pkg_children {
                    if let AndroidChunk::TableType(hdr, _, entries) = sub {
                        if hdr.type_id_number == 1 {
                            for (i, e) in entries.iter().enumerate() {
                                if e.is_some() {
                                    style_populated_indices.push(i);
                                }
                            }
                        } else if hdr.type_id_number == 2 {
                            for (i, e) in entries.iter().enumerate() {
                                if e.is_some() {
                                    string_populated_indices.push(i);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    assert_eq!(
        style_populated_indices,
        vec![0, 1, 3],
        "All style entries in symbols.id_map must be preserved at their exact indices"
    );
    assert_eq!(
        string_populated_indices,
        vec![0],
        "First unmapped string entry must start at index 0, not 1"
    );
    Ok(())
}

#[test]
fn test_verify_apk_boundary_alignments_rejects_compressed_arsc() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let apk_path = dir.path().join("bad_arsc.apk");
    {
        let file = std::fs::File::create(&apk_path)?;
        let mut zip = zip::ZipWriter::new(file);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(CompressionMethod::Deflated);
        zip.start_file("resources.arsc", opts)?;
        std::io::Write::write_all(&mut zip, b"compressed_arsc_payload_0123456789")?;
        zip.finish()?;
    }
    assert!(
        verify_apk_boundary_alignments(&apk_path).is_err(),
        "Compressed resources.arsc must fail verify_apk_boundary_alignments"
    );
    Ok(())
}

#[test]
fn test_android_manifest_denies_unknown_fields() {
    let valid_toml = r#"
        package = "com.example.x"
    "#;
    let ok: Result<AndroidXmlManifestDescriptor, _> = toml::from_str(valid_toml);
    assert!(ok.is_ok(), "valid baseline manifest must parse: {ok:?}");

    let invalid_toml = r#"
        package = "com.example.x"
        unknown_field = "boom"
    "#;
    let err = toml::from_str::<AndroidXmlManifestDescriptor>(invalid_toml)
        .expect_err("AndroidXmlManifestDescriptor must reject unknown fields");
    assert!(
        err.to_string().contains("unknown_field"),
        "expected error to name `unknown_field`, got: {err}"
    );
}

#[test]
fn test_arsc_generic_type_reserves_id_map_before_unmapped_file_resources() -> Result<()> {
    let mut symbols = ResourceSymbols {
        types: vec!["drawable".into()],
        ..Default::default()
    };
    // Explicit R.class ID at index 0 for drawable/pinned_bg
    symbols.id_map.insert(
        ("drawable".to_string(), "pinned_bg".to_string()),
        0x7f01_0000,
    );
    symbols.file_resources.insert(
        (
            "drawable".to_string(),
            String::new(),
            "pinned_bg".to_string(),
        ),
        "res/drawable/pinned_bg.xml".to_string(),
    );
    // Unmapped file resource that would have stolen index 0 if processed before id_map
    symbols.file_resources.insert(
        (
            "drawable".to_string(),
            String::new(),
            "aaa_unmapped".to_string(),
        ),
        "res/drawable/aaa_unmapped.xml".to_string(),
    );

    let table_chunk = compile_resources("com.example.arsc", None, None, Some(&symbols))?;
    let mut bytes = Vec::new();
    table_chunk.write(&mut Cursor::new(&mut bytes))?;
    let parsed = AndroidChunk::parse(&mut Cursor::new(&bytes))?;

    let mut found_indices = Vec::new();
    if let AndroidChunk::Table(_, children) = parsed {
        for child in children {
            if let AndroidChunk::TablePackage(_, pkg_children) = child {
                for sub in pkg_children {
                    if let AndroidChunk::TableType(hdr, _, entries) = sub {
                        if hdr.type_id_number == 1 {
                            for (idx, entry) in entries.iter().enumerate() {
                                if entry.is_some() {
                                    found_indices.push(idx);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    assert_eq!(
        found_indices,
        vec![0, 1],
        "Both explicit id_map index 0 and unmapped file resource (index 1) must survive"
    );
    Ok(())
}

#[test]
fn test_aab_file_reference_uses_spec_file_types() -> Result<()> {
    let mut symbols = ResourceSymbols {
        types: vec!["drawable".into(), "raw".into()],
        ..Default::default()
    };
    symbols
        .id_map
        .insert(("drawable".to_string(), "logo".to_string()), 0x7f01_0000);
    symbols.file_resources.insert(
        ("drawable".to_string(), String::new(), "logo".to_string()),
        "res/drawable/logo.png".to_string(),
    );
    symbols
        .id_map
        .insert(("drawable".to_string(), "vec".to_string()), 0x7f01_0001);
    symbols.file_resources.insert(
        ("drawable".to_string(), String::new(), "vec".to_string()),
        "res/drawable/vec.xml".to_string(),
    );
    symbols
        .id_map
        .insert(("raw".to_string(), "blob".to_string()), 0x7f02_0000);
    symbols.file_resources.insert(
        ("raw".to_string(), String::new(), "blob".to_string()),
        "res/raw/blob.webp".to_string(),
    );

    let manifest = AndroidXmlManifestDescriptor {
        package: Some("com.example.aab".to_string()),
        ..Default::default()
    };
    let pb = crorust_android::aab::proto::encode_resource_table(&manifest, true, Some(&symbols))?;

    fn try_decode_varint(bytes: &[u8], pos: &mut usize) -> Option<u64> {
        let mut result = 0u64;
        let mut shift = 0u32;
        while *pos < bytes.len() && shift < 64 {
            let b = bytes[*pos];
            *pos += 1;
            result |= u64::from(b & 0x7f) << shift;
            if b & 0x80 == 0 {
                return Some(result);
            }
            shift += 7;
        }
        None
    }

    fn walk_file_refs(
        bytes: &[u8],
        png_types: &mut Vec<u64>,
        xml_types: &mut Vec<u64>,
        webp_types: &mut Vec<u64>,
    ) {
        let mut pos = 0;
        let mut path_str: Option<String> = None;
        let mut ftype: Option<u64> = None;
        let mut submessages: Vec<&[u8]> = Vec::new();
        while pos < bytes.len() {
            let Some(tag) = try_decode_varint(bytes, &mut pos) else {
                return;
            };
            let fnum = tag >> 3;
            let wt = tag & 0x7;
            if fnum == 0 {
                return;
            }
            match wt {
                0 => {
                    let Some(v) = try_decode_varint(bytes, &mut pos) else {
                        return;
                    };
                    if fnum == 2 {
                        ftype = Some(v);
                    }
                }
                2 => {
                    let Some(len_u64) = try_decode_varint(bytes, &mut pos) else {
                        return;
                    };
                    let len = len_u64 as usize;
                    if pos.checked_add(len).is_none_or(|end| end > bytes.len()) {
                        return;
                    }
                    let slice = &bytes[pos..pos + len];
                    pos += len;
                    if fnum == 1 {
                        if let Ok(s) = std::str::from_utf8(slice) {
                            if s.starts_with("res/") {
                                path_str = Some(s.to_string());
                            }
                        }
                    }
                    submessages.push(slice);
                }
                1 => {
                    if pos.checked_add(8).is_none_or(|end| end > bytes.len()) {
                        return;
                    }
                    pos += 8;
                }
                5 => {
                    if pos.checked_add(4).is_none_or(|end| end > bytes.len()) {
                        return;
                    }
                    pos += 4;
                }
                _ => return,
            }
        }
        if let (Some(p), Some(t)) = (path_str, ftype) {
            if p.ends_with(".png") {
                png_types.push(t);
            } else if p.ends_with(".xml") {
                xml_types.push(t);
            } else if p.ends_with(".webp") {
                webp_types.push(t);
            }
        } else {
            for sub in submessages {
                walk_file_refs(sub, png_types, xml_types, webp_types);
            }
        }
    }

    let mut png_types = Vec::new();
    let mut xml_types = Vec::new();
    let mut webp_types = Vec::new();
    walk_file_refs(&pb, &mut png_types, &mut xml_types, &mut webp_types);
    assert!(!png_types.is_empty(), "expected PNG FileReference entries");
    assert!(
        png_types.iter().all(|&t| t == 1),
        "PNG FileReferences must have type=1 (PNG), got: {png_types:?}"
    );
    assert_eq!(
        xml_types,
        vec![3],
        "XML FileReference must have type=3 (PROTO_XML)"
    );
    assert_eq!(
        webp_types,
        vec![0],
        "WebP FileReference must have type=0 (UNKNOWN)"
    );
    Ok(())
}

#[test]
fn test_aab_encode_xml_resource_proto_emits_compiled_item_for_android_refs() -> Result<()> {
    let mut symbols = ResourceSymbols::default();
    symbols
        .id_map
        .insert(("drawable".to_string(), "bg".to_string()), 0x7f02_0001);
    symbols
        .id_map
        .insert(("id".to_string(), "root_view".to_string()), 0x7f04_0002);

    let xml = r#"<selector xmlns:android="http://schemas.android.com/apk/res/android">
        <item android:id="@+id/root_view" android:state_pressed="true" android:drawable="@drawable/bg" />
    </selector>"#;
    let res_table = ResourceCatalogTable::default();
    let pb =
        crorust_android::aab::proto::encode_xml_resource_proto(xml, &res_table, Some(&symbols))?;

    let mut attrs = Vec::new();
    collect_xml_attrs_from_pb(&pb, &mut attrs);
    for expected_name in ["id", "state_pressed", "drawable"] {
        let entry = attrs
            .iter()
            .find(|(n, _, _)| n == expected_name)
            .unwrap_or_else(|| panic!("missing attribute `{expected_name}`"));
        assert!(
            entry.2.is_some(),
            "attribute `android:{expected_name}` must emit compiled_item in AAB proto XML"
        );
    }
    Ok(())
}

#[test]
fn test_aab_secondary_activity_does_not_receive_launcher_filter() -> Result<()> {
    let mut manifest = AndroidXmlManifestDescriptor {
        package: Some("com.example.multi".to_string()),
        ..Default::default()
    };
    manifest.application.activities = vec![
        ActivityComponentDescriptor {
            name: Some(".MainActivity".to_string()),
            exported: Some(true),
            intent_filters: vec![crorust_android::manifest::AndroidIntentFilterDescriptor {
                actions: vec!["android.intent.action.MAIN".to_string()],
                categories: vec!["android.intent.category.LAUNCHER".to_string()],
                data: Vec::new(),
            }],
            ..Default::default()
        },
        ActivityComponentDescriptor {
            name: Some(".SettingsActivity".to_string()),
            exported: Some(false),
            intent_filters: Vec::new(),
            ..Default::default()
        },
    ];

    let pb = crorust_android::aab::proto::encode_manifest_xml(&manifest)?;
    let launcher_count = pb
        .windows(b"android.intent.category.LAUNCHER".len())
        .filter(|w| *w == b"android.intent.category.LAUNCHER")
        .count();
    assert_eq!(
        launcher_count, 1,
        "Only MainActivity should have LAUNCHER; secondary SettingsActivity must not get one"
    );
    Ok(())
}

#[test]
fn test_axml_large_fractional_dimension_uses_radix_zero_without_overflow() -> Result<()> {
    let xml = r#"<vector xmlns:android="http://schemas.android.com/apk/res/android"
        android:width="40000.5dp"
        android:height="12.5dp" />"#;
    let table = ResourceCatalogTable::default();
    let chunk = compile_xml_with_symbols(xml, &table, None)?;

    let mut dims = std::collections::HashMap::new();
    if let AndroidChunk::Xml(chunks) = chunk {
        let mut pool = Vec::new();
        for c in &chunks {
            if let AndroidChunk::StringPool(s, _) = c {
                pool = s.clone();
            }
        }
        for c in &chunks {
            if let AndroidChunk::XmlStartElement(_, _, attrs) = c {
                for a in attrs {
                    let name = pool[a.attribute_name_index as usize].clone();
                    dims.insert(name, a.typed_value_entry.data_payload);
                }
            }
        }
    }

    let width = *dims.get("width").expect("width dim");
    let width_radix = (width >> 4) & 0x3;
    let width_mantissa = (width as i32) >> 8;
    assert_eq!(width_radix, 0, "40000.5dp must use COMPLEX_RADIX_23p0 (0)");
    assert_eq!(width_mantissa, 40001);

    let height = *dims.get("height").expect("height dim");
    let height_radix = (height >> 4) & 0x3;
    assert_eq!(height_radix, 2, "12.5dp must use COMPLEX_RADIX_8p15 (2)");
    Ok(())
}

#[test]
fn test_aab_manifest_proto_uses_official_aapt_pb_xml_element_field_numbers() -> Result<()> {
    let manifest = AndroidXmlManifestDescriptor {
        package: Some("com.example.spec".to_string()),
        version_code: Some(1),
        version_name: Some("1.0".to_string()),
        ..Default::default()
    };
    let pb = crorust_android::aab::proto::encode_manifest_xml(&manifest)?;

    // Decode root XmlNode.element (field 1)
    let mut pos = 0;
    let tag = decode_varint(&pb, &mut pos);
    assert_eq!((tag >> 3) as u32, 1, "XmlNode.element must be field 1");
    assert_eq!((tag & 7) as u8, 2);
    let elem_len = decode_varint(&pb, &mut pos) as usize;
    let elem = &pb[pos..pos + elem_len];

    let mut epos = 0;
    let mut saw_ns_decl_field1 = false;
    let mut saw_ns_uri_field2 = false;
    let mut elem_name_field3 = None;
    let mut attr_count_field4 = 0usize;
    let mut child_count_field5 = 0usize;
    while epos < elem.len() {
        let etag = decode_varint(elem, &mut epos);
        let field = (etag >> 3) as u32;
        let wire = (etag & 7) as u8;
        assert_eq!(wire, 2, "All XmlElement fields are length-delimited");
        let flen = decode_varint(elem, &mut epos) as usize;
        let slice = &elem[epos..epos + flen];
        epos += flen;
        match field {
            1 => saw_ns_decl_field1 = true,
            2 => saw_ns_uri_field2 = true,
            3 => elem_name_field3 = Some(std::str::from_utf8(slice)?.to_string()),
            4 => attr_count_field4 += 1,
            5 => child_count_field5 += 1,
            other => panic!("Unexpected XmlElement field number {other}"),
        }
    }

    assert!(
        saw_ns_decl_field1,
        "namespace_declaration must be field 1 on XmlElement"
    );
    assert!(
        !saw_ns_uri_field2,
        "manifest element has no namespace_uri (field 2)"
    );
    assert_eq!(
        elem_name_field3.as_deref(),
        Some("manifest"),
        "XmlElement.name must be field 3"
    );
    assert!(
        attr_count_field4 >= 3,
        "XmlElement.attribute must be field 4"
    );
    assert!(child_count_field5 >= 2, "XmlElement.child must be field 5");
    Ok(())
}

#[test]
fn test_aab_jar_signature_is_detached_with_rsa_encryption_oid() -> Result<()> {
    let mut entries = std::collections::BTreeMap::new();
    entries.insert(
        "base/manifest/AndroidManifest.xml".to_string(),
        (
            crorust_android::aab::AabEntrySource::InMemory(b"manifest-bytes".to_vec()),
            crorust_common::ArchiveEntryOptions::Compressed,
        ),
    );
    let sig_files = crorust_android::aab::sign::generate_jar_signature(&entries, None)?;
    let cert_sf = &sig_files
        .iter()
        .find(|(n, _)| n == "META-INF/CERT.SF")
        .expect("CERT.SF")
        .1;
    let cert_rsa = &sig_files
        .iter()
        .find(|(n, _)| n == "META-INF/CERT.RSA")
        .expect("CERT.RSA")
        .1;

    // Must pass strict detached + OID verification via canonical crorust_common::crypto::cms
    crorust_android::aab::sign::verify_jar_pkcs7(cert_rsa, cert_sf)?;
    crorust_common::crypto::cms::verify_cms_signed_data(cert_rsa, Some(cert_sf))?;

    // Verify SignerInfo uses sha256WithRSAEncryption (1.2.840.113549.1.1.11) with NULL params
    let sha256_rsa_alg_id: &[u8] = &[
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00,
    ];
    assert!(
        cert_rsa
            .windows(sha256_rsa_alg_id.len())
            .any(|w| w == sha256_rsa_alg_id),
        "CERT.RSA SignerInfo must use sha256WithRSAEncryption OID (1.2.840.113549.1.1.11) with NULL params"
    );
    Ok(())
}

#[test]
fn test_arsc_and_aab_icon_density_offsets_and_field_numbers() -> Result<()> {
    // 1. ARSC: ResTable_config::density must be at bytes 14..16 (not 32..34 screenWidthDp).
    let parsed = compile_resources("com.example.density", Some("icon"), None, None)?;
    let mut found_densities = Vec::new();
    if let AndroidChunk::Table(_, packages) = parsed {
        for pkg in packages {
            if let AndroidChunk::TablePackage(_, chunks) = pkg {
                for chunk in chunks {
                    if let AndroidChunk::TableType(hdr, _, _) = chunk {
                        if hdr.config_payload.len() >= 34 {
                            let density = u16::from_le_bytes([
                                hdr.config_payload[14],
                                hdr.config_payload[15],
                            ]);
                            let screen_width_dp = u16::from_le_bytes([
                                hdr.config_payload[32],
                                hdr.config_payload[33],
                            ]);
                            if density != 0 {
                                assert_eq!(
                                    screen_width_dp, 0,
                                    "density must not be written into screenWidthDp (bytes 32..34)"
                                );
                                found_densities.push(density);
                            }
                        }
                    }
                }
            }
        }
    }
    assert_eq!(found_densities, vec![160, 240, 320, 480, 640]);

    // 2. AAB proto: aapt.pb.Configuration.density must use protobuf field 18
    //    (tag varint (18 << 3) | 0 = 0x90 0x01), not field 12 (screen_round).
    let manifest = AndroidXmlManifestDescriptor {
        package: Some("com.example.density".to_string()),
        ..Default::default()
    };
    let pb = crorust_android::aab::proto::encode_resource_table(&manifest, true, None)?;
    // Field 18 varint tag (0x90, 0x01) followed by varint 160 (0xA0, 0x01)
    let density_160_wire = [0x90u8, 0x01, 0xA0, 0x01];
    assert!(
        pb.windows(density_160_wire.len())
            .any(|w| w == density_160_wire),
        "AAB resources.pb must encode Configuration.density on protobuf field 18"
    );
    // Must not encode 160 on field 12 (tag 0x60 = (12 << 3) | 0)
    let wrong_field12_wire = [0x60u8, 0xA0, 0x01];
    assert!(
        !pb.windows(wrong_field12_wire.len())
            .any(|w| w == wrong_field12_wire),
        "AAB resources.pb must not write density into field 12 (screen_round)"
    );
    Ok(())
}

#[test]
fn test_aab_bundle_config_version_and_primitive_empty_field_numbers() -> Result<()> {
    // 1. BundleConfig.pb -> Bundletool (field 1) -> version (field 2, tag 0x12).
    //    Field 1 in android.bundle.Bundletool is `reserved 1;`.
    let config_pb = crorust_android::aab::proto::encode_bundle_config()?;
    let mut pos = 0usize;
    let mut found_btool_version = None;
    while pos < config_pb.len() {
        let tag = decode_varint(&config_pb, &mut pos);
        let field = tag >> 3;
        let wire = tag & 0x7;
        assert_eq!(wire, 2, "BundleConfig top-level fields are messages");
        let len = decode_varint(&config_pb, &mut pos) as usize;
        let slice = &config_pb[pos..pos + len];
        pos += len;
        if field == 1 {
            let mut bpos = 0usize;
            while bpos < slice.len() {
                let btag = decode_varint(slice, &mut bpos);
                let bfield = btag >> 3;
                let bwire = btag & 0x7;
                assert_ne!(
                    bfield, 1,
                    "android.bundle.Bundletool field 1 is reserved and must not be written"
                );
                assert_eq!(bwire, 2);
                let blen = decode_varint(slice, &mut bpos) as usize;
                let val = std::str::from_utf8(&slice[bpos..bpos + blen])?.to_string();
                bpos += blen;
                if bfield == 2 {
                    found_btool_version = Some(val);
                }
            }
        }
    }
    assert_eq!(
        found_btool_version.as_deref(),
        Some("1.15.6"),
        "BundleConfig.pb must encode Bundletool.version on protobuf field 2"
    );

    // 2. encode_xml_resource_proto: `@empty` must encode Primitive.empty_value = field 2 (0x12 0x00),
    //    not field 13 (dimension_value).
    let xml = r#"<selector xmlns:android="http://schemas.android.com/apk/res/android">
        <item android:drawable="@empty" />
    </selector>"#;
    let table = crorust_android::ResourceCatalogTable::default();
    let pb = crorust_android::aab::proto::encode_xml_resource_proto(xml, &table, None)?;
    let mut attrs = Vec::new();
    collect_xml_attrs_from_pb(&pb, &mut attrs);
    let (_, _, compiled) = attrs
        .iter()
        .find(|(n, _, _)| n == "drawable")
        .expect("drawable attribute must be present");
    let item_bytes = compiled.as_ref().expect("@empty must emit a compiled_item");
    // Item.prim = field 7 (tag 0x3A), Primitive.empty_value = field 2 (tag 0x12, len 0x00)
    assert_eq!(
        item_bytes.as_slice(),
        &[0x3A, 0x02, 0x12, 0x00],
        "Primitive.empty_value must be encoded on field 2 (EmptyType), not field 13"
    );

    // 3. encode_resource_table: Entry.config_value = field 6, Value.item = field 4,
    //    Value.compound_value = field 5, and res/raw/*.xml uses FileReference.Type.UNKNOWN (0).
    let manifest = AndroidXmlManifestDescriptor {
        package: Some("com.example.fields".to_string()),
        ..Default::default()
    };
    let mut syms = crorust_android::ResourceSymbols::default();
    syms.id_map
        .insert(("style".into(), "AppTheme".into()), 0x7f04_0000);
    syms.file_resources.insert(
        ("raw".into(), String::new(), "sample".into()),
        "res/raw/sample.xml".to_string(),
    );
    syms.id_map
        .insert(("raw".into(), "sample".into()), 0x7f05_0000);

    let table_pb =
        crorust_android::aab::proto::encode_resource_table(&manifest, true, Some(&syms))?;
    let mut saw_value_item_field4 = false;
    let mut saw_value_compound_field5 = false;
    let mut saw_raw_xml_type = None;

    let mut tpos = 0usize;
    while tpos < table_pb.len() {
        let tag = decode_varint(&table_pb, &mut tpos);
        let len = decode_varint(&table_pb, &mut tpos) as usize;
        let pkg_slice = &table_pb[tpos..tpos + len];
        tpos += len;
        if (tag >> 3) != 2 {
            continue;
        }
        let mut ppos = 0usize;
        while ppos < pkg_slice.len() {
            let ptag = decode_varint(pkg_slice, &mut ppos);
            let pwire = ptag & 0x7;
            if pwire != 2 {
                decode_varint(pkg_slice, &mut ppos);
                continue;
            }
            let plen = decode_varint(pkg_slice, &mut ppos) as usize;
            let type_slice = &pkg_slice[ppos..ppos + plen];
            ppos += plen;
            if (ptag >> 3) != 3 {
                continue;
            }
            let mut ypos = 0usize;
            while ypos < type_slice.len() {
                let ytag = decode_varint(type_slice, &mut ypos);
                let ylen = decode_varint(type_slice, &mut ypos) as usize;
                let entry_slice = &type_slice[ypos..ypos + ylen];
                ypos += ylen;
                if (ytag >> 3) != 3 {
                    continue;
                }
                let mut epos = 0usize;
                let mut entry_config_values = 0usize;
                while epos < entry_slice.len() {
                    let etag = decode_varint(entry_slice, &mut epos);
                    let efield = etag >> 3;
                    let elen = decode_varint(entry_slice, &mut epos) as usize;
                    let cv_slice = &entry_slice[epos..epos + elen];
                    epos += elen;
                    assert_ne!(
                        efield, 5,
                        "Entry.config_value must be field 6, not field 5 (overlayable_item)"
                    );
                    if efield == 6 {
                        entry_config_values += 1;
                        let mut cpos = 0usize;
                        while cpos < cv_slice.len() {
                            let ctag = decode_varint(cv_slice, &mut cpos);
                            let clen = decode_varint(cv_slice, &mut cpos) as usize;
                            let v_slice = &cv_slice[cpos..cpos + clen];
                            cpos += clen;
                            if (ctag >> 3) == 2 {
                                let mut vpos = 0usize;
                                while vpos < v_slice.len() {
                                    let vtag = decode_varint(v_slice, &mut vpos);
                                    let vfield = vtag >> 3;
                                    let vlen = decode_varint(v_slice, &mut vpos) as usize;
                                    let inner = &v_slice[vpos..vpos + vlen];
                                    vpos += vlen;
                                    assert!(
                                        vfield == 4 || vfield == 5,
                                        "Value must use field 4 (item) or 5 (compound_value), got {vfield}"
                                    );
                                    if vfield == 4 {
                                        saw_value_item_field4 = true;
                                        // Check Item.file (field 5) for res/raw/sample.xml
                                        let mut ipos = 0usize;
                                        while ipos < inner.len() {
                                            let itag = decode_varint(inner, &mut ipos);
                                            let ilen = decode_varint(inner, &mut ipos) as usize;
                                            let fref = &inner[ipos..ipos + ilen];
                                            ipos += ilen;
                                            if (itag >> 3) == 5 {
                                                let mut fpos = 0usize;
                                                let mut fpath = String::new();
                                                let mut ftype = 0u64;
                                                while fpos < fref.len() {
                                                    let ftag = decode_varint(fref, &mut fpos);
                                                    match (ftag >> 3, ftag & 0x7) {
                                                        (1, 2) => {
                                                            let flen =
                                                                decode_varint(fref, &mut fpos)
                                                                    as usize;
                                                            fpath = std::str::from_utf8(
                                                                &fref[fpos..fpos + flen],
                                                            )?
                                                            .to_string();
                                                            fpos += flen;
                                                        }
                                                        (2, 0) => {
                                                            ftype = decode_varint(fref, &mut fpos);
                                                        }
                                                        (_, 0) => {
                                                            decode_varint(fref, &mut fpos);
                                                        }
                                                        (_, 2) => {
                                                            let flen =
                                                                decode_varint(fref, &mut fpos)
                                                                    as usize;
                                                            fpos += flen;
                                                        }
                                                        _ => {}
                                                    }
                                                }
                                                if fpath == "res/raw/sample.xml" {
                                                    saw_raw_xml_type = Some(ftype);
                                                }
                                            }
                                        }
                                    } else if vfield == 5 {
                                        saw_value_compound_field5 = true;
                                    }
                                }
                            }
                        }
                    }
                }
                assert!(
                    entry_config_values > 0,
                    "Every Entry must emit at least one ConfigValue on field 6"
                );
            }
        }
    }
    assert!(saw_value_item_field4, "Expected Value.item on field 4");
    assert!(
        saw_value_compound_field5,
        "Expected Value.compound_value on field 5"
    );
    assert_eq!(
        saw_raw_xml_type,
        Some(0),
        "res/raw/sample.xml must use FileReference.Type.UNKNOWN (0), not PROTO_XML (3)"
    );
    Ok(())
}

#[test]
fn test_aab_manifest_proto_populates_reference_ids_for_app_and_framework_refs() -> Result<()> {
    let mut manifest = AndroidXmlManifestDescriptor {
        package: Some("com.example.refs".to_string()),
        version_code: Some(1),
        version_name: Some("1.0".to_string()),
        ..Default::default()
    };
    manifest.application.label = Some("@string/app_name".to_string());
    manifest.application.icon = Some("@mipmap/icon".to_string());
    manifest.application.theme = Some("@style/Theme.App".to_string());
    manifest.application.activities = vec![crorust_android::ActivityComponentDescriptor {
        name: Some(".MainActivity".to_string()),
        theme: Some("@android:style/Theme.Material.NoActionBar".to_string()),
        ..Default::default()
    }];

    let mut symbols = crorust_android::ResourceSymbols::default();
    symbols
        .id_map
        .insert(("string".to_string(), "app_name".to_string()), 0x7f04_0001);
    symbols
        .id_map
        .insert(("mipmap".to_string(), "icon".to_string()), 0x7f02_0000);
    symbols
        .id_map
        .insert(("style".to_string(), "Theme.App".to_string()), 0x7f06_0002);

    let pb =
        crorust_android::aab::proto::encode_manifest_xml_with_symbols(&manifest, Some(&symbols))?;

    // Walk XmlNode -> XmlElement -> XmlAttribute -> compiled_item (field 6) -> ref (field 1)
    let mut refs_by_name: std::collections::BTreeMap<String, Option<u32>> =
        std::collections::BTreeMap::new();

    fn collect_refs(node_bytes: &[u8], out: &mut std::collections::BTreeMap<String, Option<u32>>) {
        let mut pos = 0;
        while pos < node_bytes.len() {
            let tag = decode_varint(node_bytes, &mut pos);
            let field = (tag >> 3) as u32;
            let wire = (tag & 7) as u8;
            if wire != 2 {
                break;
            }
            let len = decode_varint(node_bytes, &mut pos) as usize;
            let slice = &node_bytes[pos..pos + len];
            pos += len;
            if field == 1 {
                // XmlElement
                let mut epos = 0;
                while epos < slice.len() {
                    let etag = decode_varint(slice, &mut epos);
                    let efield = (etag >> 3) as u32;
                    let elen = decode_varint(slice, &mut epos) as usize;
                    let eslice = &slice[epos..epos + elen];
                    epos += elen;
                    if efield == 4 {
                        // XmlAttribute
                        let mut apos = 0;
                        while apos < eslice.len() {
                            let atag = decode_varint(eslice, &mut apos);
                            let afield = (atag >> 3) as u32;
                            let awire = (atag & 7) as u8;
                            if awire == 0 {
                                let _ = decode_varint(eslice, &mut apos);
                                continue;
                            }
                            let alen = decode_varint(eslice, &mut apos) as usize;
                            let aslice = &eslice[apos..apos + alen];
                            apos += alen;
                            if afield == 6 {
                                // Item
                                let mut ipos = 0;
                                while ipos < aslice.len() {
                                    let itag = decode_varint(aslice, &mut ipos);
                                    let ifield = (itag >> 3) as u32;
                                    let ilen = decode_varint(aslice, &mut ipos) as usize;
                                    let islice = &aslice[ipos..ipos + ilen];
                                    ipos += ilen;
                                    if ifield == 1 {
                                        // Reference
                                        let mut rpos = 0;
                                        let mut rid = None;
                                        let mut rname = String::new();
                                        while rpos < islice.len() {
                                            let rtag = decode_varint(islice, &mut rpos);
                                            let rfield = (rtag >> 3) as u32;
                                            let rwire = (rtag & 7) as u8;
                                            match (rfield, rwire) {
                                                (2, 0) => {
                                                    rid = Some(
                                                        decode_varint(islice, &mut rpos) as u32
                                                    );
                                                }
                                                (3, 2) => {
                                                    let nlen =
                                                        decode_varint(islice, &mut rpos) as usize;
                                                    rname = std::str::from_utf8(
                                                        &islice[rpos..rpos + nlen],
                                                    )
                                                    .unwrap()
                                                    .to_string();
                                                    rpos += nlen;
                                                }
                                                (_, 0) => {
                                                    let _ = decode_varint(islice, &mut rpos);
                                                }
                                                (_, 2) => {
                                                    let skip =
                                                        decode_varint(islice, &mut rpos) as usize;
                                                    rpos += skip;
                                                }
                                                _ => break,
                                            }
                                        }
                                        out.insert(rname, rid);
                                    }
                                }
                            }
                        }
                    } else if efield == 5 {
                        collect_refs(eslice, out);
                    }
                }
            }
        }
    }

    collect_refs(&pb, &mut refs_by_name);
    assert_eq!(
        refs_by_name.get("string/app_name"),
        Some(&Some(0x7f04_0001))
    );
    assert_eq!(refs_by_name.get("mipmap/icon"), Some(&Some(0x7f02_0000)));
    assert_eq!(
        refs_by_name.get("style/Theme.App"),
        Some(&Some(0x7f06_0002))
    );
    let expected_fw_theme = crorust_android::resources::attribute_index::lookup_framework_resource(
        "style",
        "Theme.Material.NoActionBar",
    );
    assert!(expected_fw_theme.is_some());
    assert_eq!(
        refs_by_name.get("android:style/Theme.Material.NoActionBar"),
        Some(&expected_fw_theme)
    );
    Ok(())
}

#[test]
fn test_aab_style_entry_uses_aosp_field_numbers_3_and_4() -> Result<()> {
    use crorust_android::resources::config_qualifier::ResourceConfig;
    use crorust_android::resources::values_parser::{ResourceTableIr, ResourceValueIr};

    let manifest = AndroidXmlManifestDescriptor {
        package: Some("com.example.styleproto".to_string()),
        ..Default::default()
    };

    // Build a ResourceSymbols with an IR Style entry to exercise `write_ir_entry`,
    // alongside the default `symbols = None` path that exercises `write_theme_style_entry`.
    let mut ir = ResourceTableIr::default();
    let mut style_cfgs = std::collections::BTreeMap::new();
    style_cfgs.insert(
        ResourceConfig::default(),
        ResourceValueIr::Style {
            parent: Some("android:Theme.Material.NoActionBar".to_string()),
            items: [
                ("android:windowNoTitle".to_string(), "true".to_string()),
                ("android:windowActionBar".to_string(), "false".to_string()),
            ]
            .into_iter()
            .collect(),
        },
    );
    ir.entries
        .entry("style".to_string())
        .or_default()
        .insert("CustomTheme".to_string(), style_cfgs);

    let mut syms = crorust_android::ResourceSymbols::default();
    syms.id_map.insert(
        ("style".to_string(), "CustomTheme".to_string()),
        0x7f04_0000,
    );
    syms.table_ir = Some(ir);

    let tables = [
        crorust_android::aab::proto::encode_resource_table(&manifest, false, None)?,
        crorust_android::aab::proto::encode_resource_table(&manifest, false, Some(&syms))?,
    ];

    let mut total_style_entries_checked = 0usize;

    for table_pb in &tables {
        let mut tpos = 0usize;
        while tpos < table_pb.len() {
            let tag = decode_varint(table_pb, &mut tpos);
            let len = decode_varint(table_pb, &mut tpos) as usize;
            let pkg_slice = &table_pb[tpos..tpos + len];
            tpos += len;
            if (tag >> 3) != 2 {
                continue;
            }
            let mut ppos = 0usize;
            while ppos < pkg_slice.len() {
                let ptag = decode_varint(pkg_slice, &mut ppos);
                let pwire = ptag & 0x7;
                if pwire != 2 {
                    let _ = decode_varint(pkg_slice, &mut ppos);
                    continue;
                }
                let plen = decode_varint(pkg_slice, &mut ppos) as usize;
                let type_slice = &pkg_slice[ppos..ppos + plen];
                ppos += plen;
                if (ptag >> 3) != 3 {
                    continue;
                }
                let mut ypos = 0usize;
                while ypos < type_slice.len() {
                    let ytag = decode_varint(type_slice, &mut ypos);
                    let ylen = decode_varint(type_slice, &mut ypos) as usize;
                    let entry_slice = &type_slice[ypos..ypos + ylen];
                    ypos += ylen;
                    if (ytag >> 3) != 3 {
                        continue;
                    }
                    let mut epos = 0usize;
                    while epos < entry_slice.len() {
                        let etag = decode_varint(entry_slice, &mut epos);
                        let elen = decode_varint(entry_slice, &mut epos) as usize;
                        let cv_slice = &entry_slice[epos..epos + elen];
                        epos += elen;
                        if (etag >> 3) != 6 {
                            continue;
                        }
                        let mut cpos = 0usize;
                        while cpos < cv_slice.len() {
                            let ctag = decode_varint(cv_slice, &mut cpos);
                            let clen = decode_varint(cv_slice, &mut cpos) as usize;
                            let v_slice = &cv_slice[cpos..cpos + clen];
                            cpos += clen;
                            if (ctag >> 3) != 2 {
                                continue;
                            }
                            let mut vpos = 0usize;
                            while vpos < v_slice.len() {
                                let vtag = decode_varint(v_slice, &mut vpos);
                                let vlen = decode_varint(v_slice, &mut vpos) as usize;
                                let cmp_slice = &v_slice[vpos..vpos + vlen];
                                vpos += vlen;
                                if (vtag >> 3) != 5 {
                                    continue;
                                }
                                let mut mpos = 0usize;
                                while mpos < cmp_slice.len() {
                                    let mtag = decode_varint(cmp_slice, &mut mpos);
                                    let mlen = decode_varint(cmp_slice, &mut mpos) as usize;
                                    let style_slice = &cmp_slice[mpos..mpos + mlen];
                                    mpos += mlen;
                                    if (mtag >> 3) != 2 {
                                        continue;
                                    }
                                    let mut spos = 0usize;
                                    while spos < style_slice.len() {
                                        let stag = decode_varint(style_slice, &mut spos);
                                        let slen = decode_varint(style_slice, &mut spos) as usize;
                                        let se_slice = &style_slice[spos..spos + slen];
                                        spos += slen;
                                        if (stag >> 3) != 3 {
                                            continue;
                                        }
                                        // Inspect aapt.pb.Style.Entry:
                                        // 1=source, 2=string comment, 3=Reference key, 4=Item item
                                        let mut sepos = 0usize;
                                        let mut key_id = None;
                                        let mut has_item = false;
                                        while sepos < se_slice.len() {
                                            let setag = decode_varint(se_slice, &mut sepos);
                                            let sefield = setag >> 3;
                                            let selen =
                                                decode_varint(se_slice, &mut sepos) as usize;
                                            let field_bytes = &se_slice[sepos..sepos + selen];
                                            sepos += selen;
                                            match sefield {
                                                2 => {
                                                    // Must be valid UTF-8 if present (string comment)
                                                    std::str::from_utf8(field_bytes).expect(
                                                        "Style.Entry field 2 (comment) must be valid UTF-8",
                                                    );
                                                }
                                                3 => {
                                                    // Reference key: field 2 = uint32 id
                                                    let mut kpos = 0usize;
                                                    while kpos < field_bytes.len() {
                                                        let ktag =
                                                            decode_varint(field_bytes, &mut kpos);
                                                        if (ktag >> 3) == 2 && (ktag & 0x7) == 0 {
                                                            key_id = Some(decode_varint(
                                                                field_bytes,
                                                                &mut kpos,
                                                            )
                                                                as u32);
                                                        } else if (ktag & 0x7) == 0 {
                                                            let _ = decode_varint(
                                                                field_bytes,
                                                                &mut kpos,
                                                            );
                                                        } else if (ktag & 0x7) == 2 {
                                                            let klen = decode_varint(
                                                                field_bytes,
                                                                &mut kpos,
                                                            )
                                                                as usize;
                                                            kpos += klen;
                                                        }
                                                    }
                                                }
                                                4 => {
                                                    has_item = !field_bytes.is_empty();
                                                }
                                                _ => {}
                                            }
                                        }
                                        assert!(
                                            key_id.is_some(),
                                            "Style.Entry must encode Reference key on field 3"
                                        );
                                        assert!(
                                            has_item,
                                            "Style.Entry must encode Item on field 4"
                                        );
                                        total_style_entries_checked += 1;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    assert!(
        total_style_entries_checked >= 8,
        "Expected at least 8 Style.Entry messages checked across both paths, got {total_style_entries_checked}"
    );
    Ok(())
}
