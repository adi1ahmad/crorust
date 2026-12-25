use crorust_apple::bundle::director::AppBundleDirector;
use crorust_apple::plist::DarwinPropertyList;
use tempfile::tempdir;

#[test]
fn test_darwin_property_list_macos_serialization() {
    let plist = DarwinPropertyList::new_macos_app("com.example.demo", "Demo", "demo", "2.0.0");

    let xml = plist.to_xml_bytes().expect("serialize plist to xml");
    let xml_str = std::str::from_utf8(&xml).expect("valid utf-8");

    assert!(xml_str.contains("<key>CFBundleIdentifier</key>"));
    assert!(xml_str.contains("<string>com.example.demo</string>"));
    assert!(xml_str.contains("<key>CFBundleName</key>"));
    assert!(xml_str.contains("<string>Demo</string>"));
    assert!(xml_str.contains("<key>CFBundleExecutable</key>"));
    assert!(xml_str.contains("<string>demo</string>"));
    assert!(xml_str.contains("<key>LSMinimumSystemVersion</key>"));
    assert!(xml_str.contains("<string>11.0</string>"));
    assert!(!plist.is_ios());
}

#[test]
fn test_darwin_property_list_ios_serialization() {
    let plist = DarwinPropertyList::new_ios_app(
        "com.example.demo.ios",
        "DemoMobile",
        "demo_mobile",
        "1.5.0",
    );

    assert!(plist.is_ios());
    let xml = plist.to_xml_bytes().expect("serialize ios plist");
    let xml_str = std::str::from_utf8(&xml).expect("valid utf-8");

    assert!(xml_str.contains("<key>LSRequiresIPhoneOS</key>"));
    assert!(xml_str.contains("<true/>"));
    assert!(xml_str.contains("<key>MinimumOSVersion</key>"));
    assert!(xml_str.contains("<string>14.0</string>"));
}

fn minimal_macho64() -> Vec<u8> {
    let mut buf = vec![0u8; 4096];
    buf[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    buf[4..8].copy_from_slice(&0x0100_0007u32.to_le_bytes());
    buf[8..12].copy_from_slice(&3u32.to_le_bytes());
    buf[12..16].copy_from_slice(&2u32.to_le_bytes());
    buf[16..20].copy_from_slice(&2u32.to_le_bytes());
    buf[20..24].copy_from_slice(&144u32.to_le_bytes());
    buf[32..36].copy_from_slice(&0x19u32.to_le_bytes());
    buf[36..40].copy_from_slice(&72u32.to_le_bytes());
    buf[40..46].copy_from_slice(b"__TEXT");
    buf[56..64].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
    buf[64..72].copy_from_slice(&4096u64.to_le_bytes());
    buf[80..88].copy_from_slice(&4096u64.to_le_bytes());
    buf[88..92].copy_from_slice(&5u32.to_le_bytes());
    buf[92..96].copy_from_slice(&5u32.to_le_bytes());
    buf[104..108].copy_from_slice(&0x19u32.to_le_bytes());
    buf[108..112].copy_from_slice(&72u32.to_le_bytes());
    buf[112..122].copy_from_slice(b"__LINKEDIT");
    buf[128..136].copy_from_slice(&0x1_0000_1000u64.to_le_bytes());
    buf[136..144].copy_from_slice(&4096u64.to_le_bytes());
    buf[144..152].copy_from_slice(&4096u64.to_le_bytes());
    buf[160..164].copy_from_slice(&1u32.to_le_bytes());
    buf[164..168].copy_from_slice(&1u32.to_le_bytes());
    buf
}

#[test]
fn test_app_bundle_director_macos_structure() {
    let tmp = tempdir().expect("tempdir");
    let plist = DarwinPropertyList::new_macos_app(
        "com.example.director",
        "DirectorTest",
        "director_exe",
        "1.0.0",
    );

    let mut director = AppBundleDirector::new(tmp.path(), plist).expect("create director");
    let dummy_exe = tmp.path().join("director_exe");
    std::fs::write(&dummy_exe, minimal_macho64()).expect("write exe");

    director
        .stage_bundle_executable(&dummy_exe)
        .expect("add executable");
    director.seal_and_sign(None).expect("seal bundle");

    let bundle_root = tmp.path().join("DirectorTest.app");
    assert!(bundle_root.is_dir());
    assert!(bundle_root.join("Contents/MacOS/director_exe").is_file());
    assert!(bundle_root.join("Contents/Info.plist").is_file());
    assert!(bundle_root.join("Contents/PkgInfo").is_file());
    let report = crorust_apple::verify_bundle(
        &bundle_root,
        &crorust_common::crypto::trust::TrustPolicy::IntegrityOnly,
    )
    .expect("verify macOS bundle");
    assert!(report.verified_integrity);
}

#[test]
fn test_app_bundle_director_ios_structure() {
    let tmp = tempdir().expect("tempdir");
    let plist = DarwinPropertyList::new_ios_app(
        "com.example.iosdirector",
        "IosDirectorTest",
        "ios_exe",
        "1.0.0",
    );

    let mut director = AppBundleDirector::new(tmp.path(), plist).expect("create ios director");
    let dummy_exe = tmp.path().join("ios_exe");
    std::fs::write(&dummy_exe, minimal_macho64()).expect("write exe");

    director
        .stage_bundle_executable(&dummy_exe)
        .expect("add executable");
    director.seal_and_sign(None).expect("seal ios bundle");

    let bundle_root = tmp.path().join("IosDirectorTest.app");
    assert!(bundle_root.is_dir());
    assert!(bundle_root.join("ios_exe").is_file());
    assert!(bundle_root.join("Info.plist").is_file());
    assert!(
        !bundle_root.join("Contents").exists(),
        "iOS bundles must have flat structure"
    );
    let report = crorust_apple::verify_bundle(
        &bundle_root,
        &crorust_common::crypto::trust::TrustPolicy::IntegrityOnly,
    )
    .expect("verify iOS bundle");
    assert!(report.verified_integrity);
}
