use crorust_android::protocol::chunks::AndroidChunk;
use crorust_android::resources::{
    compile_mipmap_resources, compile_resources, ResourceCatalogTable, ResourceSymbols,
};
use std::io::Cursor;

#[test]
fn test_compile_resources_table() {
    let mut symbols = ResourceSymbols::new();
    symbols.add_symbol("string", "app_name", 0x7f010001);
    symbols.add_symbol("drawable", "ic_notification", 0x7f020001);

    let chunk = compile_resources(
        "com.crorust.app",
        Some("icon"),
        Some("Theme.AppCompat.NoActionBar"),
        Some(&symbols),
    )
    .expect("resource table compilation should succeed");

    let mut out = Vec::new();
    chunk.write(&mut out).expect("write arsc chunk");
    assert!(!out.is_empty());
    assert_eq!(&out[0..2], &[0x02, 0x00]);

    let mut cursor = Cursor::new(&out);
    let parsed = AndroidChunk::parse(&mut cursor).expect("parse arsc table");

    let mut table = ResourceCatalogTable::default();
    table.import_chunk(&parsed);

    let attr_id = table
        .lookup_attribute_id("windowNoTitle")
        .expect("windowNoTitle lookup");
    assert_eq!(attr_id, 0x0101_0056);
}

#[test]
fn test_mipmap_density_variants() {
    let mipmap = compile_mipmap_resources("com.crorust.app", "icon").expect("mipmap spec creation");
    let variants: Vec<_> = mipmap.variants().collect();
    assert_eq!(variants.len(), 5);

    assert_eq!(variants[0], ("res/mipmap-mdpi/icon.png".to_string(), 48));
    assert_eq!(variants[1], ("res/mipmap-hdpi/icon.png".to_string(), 72));
    assert_eq!(variants[2], ("res/mipmap-xhdpi/icon.png".to_string(), 96));
    assert_eq!(variants[3], ("res/mipmap-xxhdpi/icon.png".to_string(), 144));
    assert_eq!(
        variants[4],
        ("res/mipmap-xxxhdpi/icon.png".to_string(), 192)
    );
}

#[test]
fn test_sparse_table_type_chunk_parsing() {
    use crorust_android::protocol::chunks::{
        ResourceTableEntry, ResourceTableValue, ResourceTypeHeader, TypedResourceValue,
    };
    use crorust_android::protocol::ResourceValueType;

    let config = vec![0u8; 48];
    let entries_start = 20 + config.len() as u32 + 8; // header(68) + 2 entries * 4 bytes

    // Sparse entry 0: idx = 3, offset = 0 (word 0) -> raw_val: (0 << 16) | 3
    let raw_0 = 3u32;
    // Sparse entry 1: idx = 10, offset = 16 bytes = 4 words -> raw_val: (4 << 16) | 10
    let raw_1 = (4u32 << 16) | 10u32;
    let offsets = vec![raw_0, raw_1];

    let entry_3 = ResourceTableEntry {
        entry_byte_size: 8,
        entry_flags: 0,
        key_string_index: 30,
        table_value: ResourceTableValue::Simple(TypedResourceValue::new(
            ResourceValueType::String,
            100,
        )),
    };
    let entry_10 = ResourceTableEntry {
        entry_byte_size: 8,
        entry_flags: 0,
        key_string_index: 100,
        table_value: ResourceTableValue::Simple(TypedResourceValue::new(
            ResourceValueType::String,
            200,
        )),
    };

    let mut entries = vec![None; 11];
    entries[3] = Some(entry_3.clone());
    entries[10] = Some(entry_10.clone());

    let chunk = AndroidChunk::TableType(
        ResourceTypeHeader {
            type_id_number: 1,
            configuration_flags: 0x01, // FLAG_SPARSE
            reserved_word: 0,
            total_entry_count: 2,
            entries_byte_offset: entries_start,
            config_payload: config,
        },
        offsets,
        entries,
    );

    let mut buf = Vec::new();
    chunk.write(&mut buf).expect("write sparse TableType");

    let parsed = AndroidChunk::parse(&mut Cursor::new(&buf)).expect("parse sparse TableType");
    if let AndroidChunk::TableType(header, parsed_offsets, parsed_entries) = parsed {
        assert_eq!(header.configuration_flags, 0x01);
        assert_eq!(header.total_entry_count, 2);
        assert_eq!(parsed_offsets.len(), 2);
        assert_eq!(parsed_entries.len(), 11);
        assert_eq!(parsed_entries[3], Some(entry_3));
        assert_eq!(parsed_entries[10], Some(entry_10));
        assert!(parsed_entries[0].is_none());
        assert!(parsed_entries[1].is_none());
        assert!(parsed_entries[2].is_none());
        assert!(parsed_entries[4].is_none());
    } else {
        panic!("expected AndroidChunk::TableType");
    }
}

#[test]
fn test_offset16_table_type_chunk_parsing() {
    use crorust_android::protocol::chunks::{
        ResourceTableEntry, ResourceTableValue, ResourceTypeHeader, TypedResourceValue,
    };
    use crorust_android::protocol::ResourceValueType;

    let config = vec![0u8; 48];
    // header(68) + 3 offsets * 2 bytes (6 bytes) + 2 bytes padding = 76
    let entries_start = 20 + config.len() as u32 + 8;

    // Index 0: offset 0 (0 words)
    // Index 1: NO_ENTRY (0xffff)
    // Index 2: offset 16 (4 words)
    let offsets = vec![0u32, 0xffff, 4];

    let entry_0 = ResourceTableEntry {
        entry_byte_size: 8,
        entry_flags: 0,
        key_string_index: 1,
        table_value: ResourceTableValue::Simple(TypedResourceValue::new(
            ResourceValueType::String,
            1,
        )),
    };
    let entry_2 = ResourceTableEntry {
        entry_byte_size: 8,
        entry_flags: 0,
        key_string_index: 2,
        table_value: ResourceTableValue::Simple(TypedResourceValue::new(
            ResourceValueType::String,
            2,
        )),
    };

    let entries = vec![Some(entry_0.clone()), None, Some(entry_2.clone())];

    let chunk = AndroidChunk::TableType(
        ResourceTypeHeader {
            type_id_number: 2,
            configuration_flags: 0x02, // FLAG_OFFSET16
            reserved_word: 0,
            total_entry_count: 3,
            entries_byte_offset: entries_start,
            config_payload: config,
        },
        offsets,
        entries,
    );

    let mut buf = Vec::new();
    chunk.write(&mut buf).expect("write offset16 TableType");

    let parsed = AndroidChunk::parse(&mut Cursor::new(&buf)).expect("parse offset16 TableType");
    if let AndroidChunk::TableType(header, _parsed_offsets, parsed_entries) = parsed {
        assert_eq!(header.configuration_flags, 0x02);
        assert_eq!(header.total_entry_count, 3);
        assert_eq!(parsed_entries.len(), 3);
        assert_eq!(parsed_entries[0], Some(entry_0));
        assert!(parsed_entries[1].is_none());
        assert_eq!(parsed_entries[2], Some(entry_2));
    } else {
        panic!("expected AndroidChunk::TableType");
    }
}

#[test]
fn test_corrupt_count_allocation_guard() {
    use byteorder::{LittleEndian, WriteBytesExt};
    use crorust_android::protocol::chunks::ResourceTableEntry;

    let mut buf = Vec::new();
    buf.write_u16::<LittleEndian>(16).unwrap(); // entry_byte_size
    buf.write_u16::<LittleEndian>(0x0001).unwrap(); // FLAG_COMPLEX
    buf.write_u32::<LittleEndian>(0).unwrap(); // key_string_index
    buf.write_u32::<LittleEndian>(0).unwrap(); // parent
    buf.write_u32::<LittleEndian>(0x7fff_ffff).unwrap(); // corrupt count: 2 billion items

    let res = ResourceTableEntry::read(&mut Cursor::new(&buf));
    assert!(
        res.is_err(),
        "ResourceTableEntry::read must return error on count > 65536 instead of crashing with OOM"
    );
}

#[test]
fn test_compile_resources_with_string_values() {
    let mut symbols = ResourceSymbols::new();
    // Simulate real AAR resource layout:
    // "string" type at type_id = 12 (0x0c)
    // androidx_startup at entry_idx = 28 (0x001c) -> id = 0x7f0c001c
    symbols.types = vec![
        "anim".into(),
        "attr".into(),
        "bool".into(),
        "color".into(),
        "dimen".into(),
        "drawable".into(),
        "id".into(),
        "integer".into(),
        "interpolator".into(),
        "layout".into(),
        "mipmap".into(),
        "string".into(),
        "style".into(),
    ];
    symbols.add_symbol("string", "androidx_startup", 0x7f0c001c);
    symbols.string_values.insert(
        "androidx_startup".to_string(),
        "androidx.startup".to_string(),
    );
    symbols
        .string_values
        .insert("app_name".to_string(), "My Cool App".to_string());

    let chunk = compile_resources(
        "com.crorust.app",
        Some("icon"),
        Some("Theme.AppCompat.NoActionBar"),
        Some(&symbols),
    )
    .expect("compile resources with strings should succeed");

    let mut out = Vec::new();
    chunk.write(&mut out).expect("write arsc chunk");
    assert!(!out.is_empty());

    let mut cursor = Cursor::new(&out);
    let parsed = AndroidChunk::parse(&mut cursor).expect("parse arsc table");

    // Verify global string pool contains "androidx.startup"
    if let AndroidChunk::Table(_, ref packages) = parsed {
        if let Some(AndroidChunk::StringPool(ref global_strings, _)) = packages.first() {
            assert!(
                global_strings.contains(&"androidx.startup".to_string()),
                "global string pool must contain 'androidx.startup'"
            );
            assert!(
                global_strings.contains(&"My Cool App".to_string()),
                "global string pool must contain 'My Cool App'"
            );
        } else {
            panic!("expected global string pool as first table child");
        }

        // Verify package chunks contain TableTypeSpec and TableType for type_id = 12 (0x0c)
        if let Some(AndroidChunk::TablePackage(_, ref children)) = packages.get(1) {
            let mut found_spec = false;
            let mut found_type = false;

            for child in children {
                if let AndroidChunk::TableTypeSpec(header, specs) = child {
                    if header.type_id_number == 12 {
                        found_spec = true;
                        assert!(
                            header.total_entry_count >= 29,
                            "type spec must have at least 29 entries for 0x1c"
                        );
                        assert_eq!(specs.len(), header.total_entry_count as usize);
                    }
                } else if let AndroidChunk::TableType(header, offsets, entries) = child {
                    if header.type_id_number == 12 {
                        found_type = true;
                        assert!(
                            header.total_entry_count >= 29,
                            "type chunk must have at least 29 entries for 0x1c"
                        );
                        assert_ne!(
                            offsets[28], 0xffff_ffff,
                            "offset for entry 28 (androidx_startup) must not be NO_ENTRY"
                        );
                        let entry = entries[28]
                            .as_ref()
                            .expect("entry 28 must be Some(ResourceTableEntry)");
                        if let crorust_android::protocol::chunks::ResourceTableValue::Simple(tv) =
                            &entry.table_value
                        {
                            assert_eq!(
                                tv.data_type_tag,
                                crorust_android::protocol::ResourceValueType::String as u8
                            );
                        } else {
                            panic!("expected Simple string value for androidx_startup");
                        }
                    }
                }
            }

            assert!(found_spec, "string TableTypeSpec (id=12) must be present");
            assert!(found_type, "string TableType (id=12) must be present");
        } else {
            panic!("expected TablePackage as second table child");
        }
    } else {
        panic!("expected AndroidChunk::Table");
    }

    let mut table = ResourceCatalogTable::default();
    table.import_chunk(&parsed);

    let res = table
        .entry_by_ref(crorust_android::resources::ResourceIdentifierReference {
            package: Some("com.crorust.app"),
            ty: "string",
            name: "androidx_startup",
        })
        .expect("androidx_startup lookup");
    assert_eq!(u32::from(res.id()), 0x7f0c001c);
}

#[test]
fn test_chunk_size_zero_returns_err_without_hanging() {
    // chunk_type=0x0002 (Table), header_size=12, chunk_size=0
    let malformed = [
        0x02, 0x00, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    let mut cur = Cursor::new(&malformed);
    assert!(AndroidChunk::parse(&mut cur).is_err());
}

#[test]
fn test_oversized_string_count_returns_err_without_oom() {
    // StringPool chunk (0x0001), header_size=28, chunk_size=32, string_count=0x7FFF_FFFF
    let mut buf = vec![0u8; 32];
    buf[0..2].copy_from_slice(&0x0001u16.to_le_bytes());
    buf[2..4].copy_from_slice(&28u16.to_le_bytes());
    buf[4..8].copy_from_slice(&32u32.to_le_bytes());
    buf[8..12].copy_from_slice(&0x7FFF_FFFFu32.to_le_bytes());
    let mut cur = Cursor::new(&buf);
    assert!(AndroidChunk::parse(&mut cur).is_err());
}

#[test]
fn test_chunk_depth_exceeds_32_returns_err() {
    // Nest 40 XML container chunks (0x0003, header_size=8) inside each other.
    let depth = 40usize;
    let mut buf = Vec::new();
    for i in 0..depth {
        let remaining_bytes = ((depth - i) * 8) as u32;
        buf.extend_from_slice(&0x0003u16.to_le_bytes());
        buf.extend_from_slice(&8u16.to_le_bytes());
        buf.extend_from_slice(&remaining_bytes.to_le_bytes());
    }
    let mut cur = Cursor::new(&buf);
    let err = AndroidChunk::parse(&mut cur).unwrap_err();
    assert!(
        err.to_string().contains("nesting depth") || err.to_string().contains("max depth"),
        "unexpected error: {err}"
    );
}

#[test]
fn test_string_pool_header_gt_28_and_crafted_utf16_len_0xffffffff() {
    // 1. header_size < 28 must fail cleanly
    let mut small_hdr = vec![0u8; 32];
    small_hdr[0..2].copy_from_slice(&0x0001u16.to_le_bytes());
    small_hdr[2..4].copy_from_slice(&20u16.to_le_bytes());
    small_hdr[4..8].copy_from_slice(&32u32.to_le_bytes());
    assert!(AndroidChunk::parse(&mut Cursor::new(&small_hdr)).is_err());

    // 2. header_size = 32 (> 28) with 1 UTF-16 string whose length prefix is 0xFFFF 0xFFFF must fail without OOM or underflow
    let mut buf = vec![0u8; 44];
    buf[0..2].copy_from_slice(&0x0001u16.to_le_bytes()); // StringPool
    buf[2..4].copy_from_slice(&32u16.to_le_bytes()); // header_size = 32 (> 28)
    buf[4..8].copy_from_slice(&44u32.to_le_bytes()); // chunk_size = 44
    buf[8..12].copy_from_slice(&1u32.to_le_bytes()); // string_count = 1
    buf[16..20].copy_from_slice(&0u32.to_le_bytes()); // flags = UTF-16
    buf[20..24].copy_from_slice(&36u32.to_le_bytes()); // strings_start = 36
                                                       // Offset table at 32: offset[0] = 0
    buf[32..36].copy_from_slice(&0u32.to_le_bytes());
    // String data at 36: crafted 0xFFFF 0xFFFF UTF-16 length prefix
    buf[36..40].copy_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]);
    assert!(AndroidChunk::parse(&mut Cursor::new(&buf)).is_err());
}

#[test]
fn test_table_package_284_byte_legacy_header_parses() {
    let mut buf = vec![0u8; 284];
    buf[0..2].copy_from_slice(&0x0200u16.to_le_bytes()); // TablePackage
    buf[2..4].copy_from_slice(&284u16.to_le_bytes()); // legacy 284-byte header (no type_id_offset)
    buf[4..8].copy_from_slice(&284u32.to_le_bytes());
    buf[8..12].copy_from_slice(&0x7fu32.to_le_bytes()); // package_id
                                                        // package_name "com.legacy" in UTF-16LE at offset 12
    for (i, cu) in "com.legacy".encode_utf16().enumerate() {
        buf[12 + i * 2..14 + i * 2].copy_from_slice(&cu.to_le_bytes());
    }
    let parsed = AndroidChunk::parse(&mut Cursor::new(&buf)).expect("legacy 284-byte TablePackage");
    match parsed {
        AndroidChunk::TablePackage(hdr, children) => {
            assert_eq!(hdr.package_id, 0x7f);
            assert_eq!(hdr.package_name, "com.legacy");
            assert_eq!(hdr.type_id_offset_val, 0);
            assert!(children.is_empty());
        }
        other => panic!("expected TablePackage, got {other:?}"),
    }
}

#[test]
fn test_utf8_string_pool_emoji_uses_utf16_code_unit_count() {
    use crorust_android::protocol::StringPoolBuilder;

    let mut pool = StringPoolBuilder::new_utf8();
    // "🚀" is 1 Unicode scalar, 2 UTF-16 code units (surrogate pair), 4 UTF-8 bytes.
    pool.intern("🚀");
    let compiled = pool.compile().expect("compile emoji utf8 string pool");

    // Header (28) + 1 offset (4) = strings_start at byte 32.
    assert_eq!(
        compiled[32], 2,
        "UTF-8 string pool length prefix must encode UTF-16 code unit count (2 for emoji), not scalar count (1)"
    );
    // Android Modified UTF-8 (CESU-8) writes each surrogate as its own 3-byte sequence,
    // so a supplementary codepoint takes 6 bytes (H12), not the 4 of standard UTF-8.
    assert_eq!(
        compiled[33], 6,
        "Modified UTF-8 byte length for rocket emoji must be 6 (two 3-byte surrogates)"
    );

    let parsed = StringPoolBuilder::parse(&mut Cursor::new(&compiled)).expect("parse emoji pool");
    assert_eq!(parsed.strings(), &["🚀".to_string()]);
}

#[test]
fn test_qualifier_bcp47_and_3char_big_endian_packing() {
    use crorust_android::resources::{
        ResourceConfig, CONFIG_DENSITY, CONFIG_LOCALE, CONFIG_ORIENTATION, CONFIG_UI_MODE,
        CONFIG_VERSION,
    };

    let fil = ResourceConfig::parse_qualifier("fil").unwrap();
    // 'f'-'a'=5, 'i'-'a'=8, 'l'-'a'=11 -> 0x8000 | (11<<10) | (8<<5) | 5 = 0xAD05 -> BE [0xAD, 0x05]
    assert_eq!(fil.language, [0xAD, 0x05]);
    assert_eq!(fil.to_arsc_bytes()[8..10], [0xAD, 0x05]);
    assert_eq!(fil.bcp47_locale().as_deref(), Some("fil"));

    let ast = ResourceConfig::parse_qualifier("ast").unwrap();
    assert_eq!(ast.language[0] & 0x80, 0x80);
    assert_eq!(ast.bcp47_locale().as_deref(), Some("ast"));

    let es419 = ResourceConfig::parse_qualifier("b+es+419").unwrap();
    assert_eq!(es419.language, *b"es");
    assert_eq!(
        es419.country[0] & 0x80,
        0x80,
        "UN M.49 3-digit region must set 0x80 in byte 0 (big-endian)"
    );
    assert_eq!(es419.bcp47_locale().as_deref(), Some("es-419"));

    let sr_latn = ResourceConfig::parse_qualifier("b+sr+Latn").unwrap();
    assert_eq!(sr_latn.locale_script, *b"Latn");
    assert_eq!(sr_latn.bcp47_locale().as_deref(), Some("sr-Latn"));

    let complex = ResourceConfig::parse_qualifier("land-night-hdpi-v26").unwrap();
    assert_eq!(complex.orientation, 2);
    assert_eq!(complex.ui_mode & 0x30, 0x20);
    assert_eq!(complex.density, 240);
    assert_eq!(complex.sdk_version, 26);

    let arsc = complex.to_arsc_bytes();
    assert_eq!(u32::from_le_bytes(arsc[0..4].try_into().unwrap()), 64);
    assert_eq!(arsc[12], 2);
    assert_eq!(u16::from_le_bytes(arsc[14..16].try_into().unwrap()), 240);
    assert_eq!(u16::from_le_bytes(arsc[24..26].try_into().unwrap()), 26);
    assert_eq!(arsc[29] & 0x30, 0x20);

    let diff = ResourceConfig::default().diff(&complex);
    assert_ne!(diff & CONFIG_ORIENTATION, 0);
    assert_ne!(diff & CONFIG_UI_MODE, 0);
    assert_ne!(diff & CONFIG_DENSITY, 0);
    assert_ne!(diff & CONFIG_VERSION, 0);
    assert_ne!(ResourceConfig::default().diff(&fil) & CONFIG_LOCALE, 0);
}

#[test]
fn test_material_appcompat_values_xml_multi_config_arsc_and_aab_roundtrip() {
    use crorust_android::manifest::AndroidXmlManifestDescriptor;
    use crorust_android::protocol::chunks::ResourceTableValue;
    use crorust_android::protocol::ResourceValueType;
    use crorust_android::resources::{
        res_make_array, ResourceSymbols, ResourceTableIr, CONFIG_UI_MODE, PLURAL_ONE, PLURAL_OTHER,
    };

    let tmp = tempfile::tempdir().unwrap();
    // Simulate topological order: androidx.core (leaf) -> androidx.appcompat -> app res/
    let core_res = tmp.path().join("core_res");
    let appcompat_res = tmp.path().join("appcompat_res");
    let app_res = tmp.path().join("app_res");
    std::fs::create_dir_all(core_res.join("values")).unwrap();
    std::fs::create_dir_all(appcompat_res.join("values")).unwrap();
    std::fs::create_dir_all(appcompat_res.join("values-night")).unwrap();
    std::fs::create_dir_all(appcompat_res.join("values-v31")).unwrap();
    std::fs::create_dir_all(app_res.join("values")).unwrap();

    std::fs::write(
        core_res.join("values/values.xml"),
        r#"<resources>
            <color name="shared_primary">#FF0000FF</color>
        </resources>"#,
    )
    .unwrap();

    std::fs::write(
        appcompat_res.join("values/values.xml"),
        r#"<resources xmlns:xliff="urn:oasis:names:tc:xliff:document:1.2">
            <eat-comment/>
            <macro name="m3_comp_primary">#FF6750A4</macro>
            <color name="shared_primary">@macro/m3_comp_primary</color>
            <dimen name="btn_padding">16dp</dimen>
            <item name="disabled_alpha" format="float" type="dimen">0.38</item>
            <bool name="is_tablet">false</bool>
            <integer name="max_lines">3</integer>
            <string name="greeting">Hello <xliff:g id="user">%1$s</xliff:g> <b>world</b></string>
            <string name="attr_backed">?attr/colorPrimary</string>
            <plurals name="items_count">
                <item quantity="one"><xliff:g id="count">%d</xliff:g> item</item>
                <item quantity="other"><xliff:g id="count">%d</xliff:g> items</item>
            </plurals>
            <array name="typed_items">
                <item>@color/shared_primary</item>
                <item>#FF00FF00</item>
            </array>
            <attr name="colorPrimary" format="color|reference"/>
            <attr name="customMode" format="enum">
                <enum name="auto" value="0"/>
                <enum name="dark" value="2"/>
            </attr>
            <style name="Theme.Material3.DayNight" parent="">
                <item name="colorPrimary">#FF111111</item>
                <item name="colorPrimary">@color/shared_primary</item>
                <item name="android:background">@null</item>
                <item name="customMode">dark</item>
            </style>
            <style name="Theme.Material3.DayNight.NoActionBar">
                <item name="android:windowNoTitle">true</item>
            </style>
        </resources>"#,
    )
    .unwrap();

    std::fs::write(
        appcompat_res.join("values-night/values.xml"),
        r#"<resources>
            <color name="shared_primary">#FFD0BCFF</color>
        </resources>"#,
    )
    .unwrap();

    std::fs::write(
        appcompat_res.join("values-v31/values.xml"),
        r#"<resources>
            <color name="shared_primary">#FFAABBCC</color>
        </resources>"#,
    )
    .unwrap();

    let ir = ResourceTableIr::parse_res_dirs(&[
        ("androidx.core".to_string(), core_res),
        ("androidx.appcompat".to_string(), appcompat_res),
        ("com.example.app".to_string(), app_res),
    ])
    .unwrap();

    // Macro must NOT emit a resource entry of its own
    assert!(!ir.entries.contains_key("macro"));
    // Topological overlay: appcompat overrides core
    let mut symbols = ResourceSymbols::default();
    for (tid, (res_type, entries)) in (1u32..).zip(ir.entries.iter()) {
        symbols.types.push(res_type.clone());
        for (eid, name) in entries.keys().enumerate() {
            symbols.id_map.insert(
                (res_type.clone(), name.clone()),
                (0x7f << 24) | (tid << 16) | (eid as u32),
            );
        }
    }
    symbols.table_ir = Some(ir);

    // Compile ARSC and round-trip parse it
    let arsc_chunk = compile_resources(
        "com.example.app",
        Some("icon"),
        Some("Theme.Material3.DayNight"),
        Some(&symbols),
    )
    .unwrap();
    let mut arsc_bytes = Vec::new();
    arsc_chunk.write(&mut arsc_bytes).unwrap();
    let parsed = AndroidChunk::parse(&mut Cursor::new(&arsc_bytes)).unwrap();

    let AndroidChunk::Table(_, table_children) = parsed else {
        panic!("expected Table");
    };
    let AndroidChunk::StringPool(global_strings, _) = &table_children[0] else {
        panic!("expected global StringPool");
    };
    assert!(
        global_strings.iter().any(|s| s == "Hello %1$s world"),
        "expected flattened XLIFF + HTML string in global pool: {global_strings:?}"
    );

    let AndroidChunk::TablePackage(_, pkg_children) = &table_children[1] else {
        panic!("expected TablePackage");
    };
    let AndroidChunk::StringPool(type_strings, _) = &pkg_children[0] else {
        panic!("expected type StringPool");
    };
    let AndroidChunk::StringPool(key_strings, _) = &pkg_children[1] else {
        panic!("expected key StringPool");
    };
    assert!(
        key_strings.iter().any(|k| k == "Theme.Material3.DayNight"),
        "ARSC key_strings must preserve literal dotted style name"
    );

    let color_tid = (type_strings.iter().position(|t| t == "color").unwrap() + 1) as u8;
    let style_tid = (type_strings.iter().position(|t| t == "style").unwrap() + 1) as u8;
    let array_tid = (type_strings.iter().position(|t| t == "array").unwrap() + 1) as u8;
    let plurals_tid = (type_strings.iter().position(|t| t == "plurals").unwrap() + 1) as u8;
    let dimen_tid = (type_strings.iter().position(|t| t == "dimen").unwrap() + 1) as u8;
    let string_tid = (type_strings.iter().position(|t| t == "string").unwrap() + 1) as u8;

    let mut color_configs = 0usize;
    let mut saw_color_ui_mode_spec = false;
    let mut saw_float_dimen = false;
    let mut saw_attr_ref_string = false;
    let mut saw_array_make_key = false;
    let mut saw_plural_keys = false;
    let mut saw_style_parent_and_dedup = false;

    for child in &pkg_children[2..] {
        match child {
            AndroidChunk::TableTypeSpec(hdr, specs) if hdr.type_id_number == color_tid => {
                if specs.iter().any(|&s| (s & CONFIG_UI_MODE) != 0) {
                    saw_color_ui_mode_spec = true;
                }
            }
            AndroidChunk::TableType(hdr, _, entries) if hdr.type_id_number == color_tid => {
                assert_eq!(
                    hdr.config_payload.len(),
                    64,
                    "ResTable_config must be 64 bytes"
                );
                color_configs += 1;
                if hdr.config_payload[29] == 0 && hdr.config_payload[24] == 0 {
                    // Default config color must be appcompat's macro-expanded #FF6750A4 (not core's #FF0000FF)
                    let entry = entries.iter().flatten().next().unwrap();
                    if let ResourceTableValue::Simple(tv) = &entry.table_value {
                        assert_eq!(tv.data_payload, 0xFF67_50A4);
                    }
                }
            }
            AndroidChunk::TableType(hdr, _, entries) if hdr.type_id_number == dimen_tid => {
                for e in entries.iter().flatten() {
                    if let ResourceTableValue::Simple(tv) = &e.table_value {
                        if tv.data_type_tag == ResourceValueType::Float as u8 {
                            assert!((f32::from_bits(tv.data_payload) - 0.38).abs() < 1e-6);
                            saw_float_dimen = true;
                        }
                    }
                }
            }
            AndroidChunk::TableType(hdr, _, entries) if hdr.type_id_number == string_tid => {
                for e in entries.iter().flatten() {
                    if let ResourceTableValue::Simple(tv) = &e.table_value {
                        if tv.data_type_tag == ResourceValueType::Attribute as u8 {
                            saw_attr_ref_string = true;
                        }
                    }
                }
            }
            AndroidChunk::TableType(hdr, _, entries) if hdr.type_id_number == array_tid => {
                for e in entries.iter().flatten() {
                    if let ResourceTableValue::Complex(_, bag) = &e.table_value {
                        assert_eq!(bag.len(), 2);
                        assert_eq!(bag[0].map_key_id, res_make_array(0));
                        assert_eq!(bag[1].map_key_id, res_make_array(1));
                        assert_eq!(
                            bag[0].entry_value.data_type_tag,
                            ResourceValueType::Reference as u8
                        );
                        saw_array_make_key = true;
                    }
                }
            }
            AndroidChunk::TableType(hdr, _, entries) if hdr.type_id_number == plurals_tid => {
                for e in entries.iter().flatten() {
                    if let ResourceTableValue::Complex(_, bag) = &e.table_value {
                        let keys: Vec<u32> = bag.iter().map(|m| m.map_key_id).collect();
                        assert!(keys.contains(&PLURAL_ONE));
                        assert!(keys.contains(&PLURAL_OTHER));
                        saw_plural_keys = true;
                    }
                }
            }
            AndroidChunk::TableType(hdr, _, entries) if hdr.type_id_number == style_tid => {
                for e in entries.iter().flatten() {
                    let key_name = &key_strings[e.key_string_index as usize];
                    if key_name == "Theme.Material3.DayNight" {
                        if let ResourceTableValue::Complex(parent_id, bag) = &e.table_value {
                            assert_eq!(*parent_id, 0, "parent=\"\" must clear parent");
                            // Verify ascending sorted unique keys (duplicate colorPrimary deduplicated)
                            assert!(bag.windows(2).all(|w| w[0].map_key_id < w[1].map_key_id));
                            // android:background="@null" -> TYPE_NULL (0)
                            assert!(bag.iter().any(|m| {
                                m.entry_value.data_type_tag == ResourceValueType::Null as u8
                                    && m.entry_value.data_payload == 0
                            }));
                            // customMode="dark" -> IntDec(2)
                            assert!(bag.iter().any(|m| {
                                m.entry_value.data_type_tag == ResourceValueType::IntDec as u8
                                    && m.entry_value.data_payload == 2
                            }));
                        }
                    } else if key_name == "Theme.Material3.DayNight.NoActionBar" {
                        if let ResourceTableValue::Complex(parent_id, _) = &e.table_value {
                            let expected_parent = symbols
                                .get_resource_id("style", "Theme.Material3.DayNight")
                                .unwrap();
                            assert_eq!(
                                *parent_id, expected_parent,
                                "implicit dotted style parent must resolve to Theme.Material3.DayNight"
                            );
                            saw_style_parent_and_dedup = true;
                        }
                    }
                }
            }
            _ => {}
        }
    }

    assert_eq!(
        color_configs, 3,
        "expected default + night + v31 color TableType chunks"
    );
    assert!(saw_color_ui_mode_spec);
    assert!(saw_float_dimen);
    assert!(saw_attr_ref_string);
    assert!(saw_array_make_key);
    assert!(saw_plural_keys);
    assert!(saw_style_parent_and_dedup);

    // Also verify AAB Protobuf `resources.pb` encodes multi-config entries cleanly
    let manifest = AndroidXmlManifestDescriptor {
        package: Some("com.example.app".to_string()),
        ..Default::default()
    };
    let pb_bytes =
        crorust_android::aab::proto::encode_resource_table(&manifest, true, Some(&symbols))
            .unwrap();
    let pb_lossy = String::from_utf8_lossy(&pb_bytes);
    assert!(pb_lossy.contains("Theme.Material3.DayNight"));
    assert!(pb_lossy.contains("Hello %1$s world"));
    assert!(pb_lossy.contains("res/mipmap-xxxhdpi/icon.png"));
}

#[test]
fn test_macro_recursion_cycle_guard() {
    use crorust_android::resources::{ResourceConfig, ResourceTableIr};

    let mut ir = ResourceTableIr::default();
    let xml = r#"<resources>
        <macro name="a">@macro/b</macro>
        <macro name="b">@macro/a</macro>
        <string name="boom">@macro/a</string>
    </resources>"#;
    let err = ir
        .parse_values_xml_batch(&[(
            "com.example".to_string(),
            ResourceConfig::default(),
            xml.to_string(),
        )])
        .expect_err("cyclic macros must fail with recursion depth guard");
    assert!(format!("{err:#}").contains("recursion depth"));
}

#[test]
fn test_aapt_attr_inline_splitting_and_layout_axml_proto_compilation() {
    use crorust_android::manifest::typed_values::Strictness;
    use crorust_android::resources::{
        compile_xml_resource_for_aab, compile_xml_resource_for_apk, is_binary_axml,
        split_aapt_inline_attrs, ResourceCatalogTable, ResourceSymbols,
    };

    let avd_xml = r##"<animated-vector xmlns:android="http://schemas.android.com/apk/res/android"
        xmlns:aapt="http://schemas.android.com/aapt">
        <aapt:attr name="android:drawable">
            <vector android:width="24dp" android:height="24dp" android:viewportWidth="24" android:viewportHeight="24">
                <path android:fillColor="#FF000000" android:pathData="M0,0 L24,24"/>
            </vector>
        </aapt:attr>
    </animated-vector>"##;

    let split = split_aapt_inline_attrs(avd_xml, "drawable", "avd_hide_password").unwrap();
    assert_eq!(split.synthetic_siblings.len(), 1);
    assert_eq!(split.synthetic_siblings[0].0, "$avd_hide_password__0");
    assert!(split
        .primary_xml
        .contains("android:drawable=\"@drawable/$avd_hide_password__0\""));

    let mut symbols = ResourceSymbols::default();
    symbols.add_symbol("drawable", "$avd_hide_password__0", 0x7f02_0000);
    symbols.add_symbol("style", "MyButtonStyle", 0x7f03_0000);
    symbols.add_symbol("id", "btn_ok", 0x7f04_0000);

    let table = ResourceCatalogTable::default();
    let axml_primary = compile_xml_resource_for_apk(
        split.primary_xml.as_bytes(),
        &table,
        Some(&symbols),
        Strictness::Strict,
    )
    .unwrap();
    assert!(is_binary_axml(&axml_primary));
    // Pre-compiled AXML pass-through is idempotent for APK and converts to ProtoXML for AAB
    assert_eq!(
        compile_xml_resource_for_apk(&axml_primary, &table, Some(&symbols), Strictness::Strict)
            .unwrap(),
        axml_primary
    );
    let proto_from_axml =
        compile_xml_resource_for_aab(&axml_primary, &table, Some(&symbols)).unwrap();
    assert!(!proto_from_axml.is_empty());

    // Layout with un-namespaced `style="@style/MyButtonStyle"` alongside `android:id`
    let layout_xml = r#"<LinearLayout xmlns:android="http://schemas.android.com/apk/res/android"
        android:id="@+id/btn_ok"
        style="@style/MyButtonStyle"
        android:orientation="vertical"/>"#;
    let layout_axml = compile_xml_resource_for_apk(
        layout_xml.as_bytes(),
        &table,
        Some(&symbols),
        Strictness::Strict,
    )
    .unwrap();
    let parsed = AndroidChunk::parse(&mut Cursor::new(&layout_axml)).unwrap();
    let AndroidChunk::Xml(chunks) = parsed else {
        panic!("expected Xml chunk");
    };
    let AndroidChunk::StringPool(pool, _) = &chunks[0] else {
        panic!("expected StringPool");
    };
    let AndroidChunk::XmlResourceMap(res_map) = &chunks[1] else {
        panic!("expected XmlResourceMap");
    };
    // Invariant 16: non-resource `style` must be at index >= res_map.len()
    let style_pos = pool.iter().rposition(|s| s == "style").unwrap();
    assert!(style_pos >= res_map.len());

    let layout_proto =
        compile_xml_resource_for_aab(layout_xml.as_bytes(), &table, Some(&symbols)).unwrap();
    assert!(String::from_utf8_lossy(&layout_proto).contains("LinearLayout"));
}

#[test]
fn test_parse_budget_scales_for_large_framework_arsc_and_bounds_small_inputs() {
    assert_eq!(AndroidChunk::parse_budget_bytes_for_len(1024), 64 * 1024);
    assert_eq!(
        AndroidChunk::parse_budget_bytes_for_len(1024 * 1024),
        16 * 1024 * 1024
    );
    assert_eq!(
        AndroidChunk::parse_budget_bytes_for_len(17_156_616),
        256 * 1024 * 1024
    );
    assert_eq!(
        AndroidChunk::parse_budget_bytes_for_len(64 * 1024 * 1024),
        256 * 1024 * 1024
    );
    assert_eq!(
        AndroidChunk::parse_budget_bytes_for_len(u64::MAX),
        256 * 1024 * 1024
    );
}

#[test]
fn test_sparse_table_type_cumulative_budget_still_blocks_small_amplification_bomb() {
    // Build a minimal TableType chunk with FLAG_SPARSE, entry_count=1, idx=4000.
    // It stays below the per-chunk max_allowed_slots (4096) guard, yet expands to
    // 4001 * size_of::<Option<ResourceTableEntry>>() (> 64 KiB budget for this tiny stream).
    let mut table_type = Vec::with_capacity(24);
    table_type.extend_from_slice(&0x0201u16.to_le_bytes()); // TableType
    table_type.extend_from_slice(&20u16.to_le_bytes()); // header_size
    table_type.extend_from_slice(&24u32.to_le_bytes()); // chunk_size
    table_type.push(1); // id
    table_type.push(0x01); // flags = FLAG_SPARSE
    table_type.extend_from_slice(&0u16.to_le_bytes()); // reserved
    table_type.extend_from_slice(&1u32.to_le_bytes()); // entry_count = 1
    table_type.extend_from_slice(&24u32.to_le_bytes()); // entries_start
    table_type.extend_from_slice(&4000u16.to_le_bytes()); // sparse idx
    table_type.extend_from_slice(&0u16.to_le_bytes()); // sparse off_word

    let err = AndroidChunk::parse(&mut Cursor::new(&table_type)).unwrap_err();
    assert!(
        err.to_string().contains("parse memory budget"),
        "expected parse memory budget error, got: {err}"
    );
}
