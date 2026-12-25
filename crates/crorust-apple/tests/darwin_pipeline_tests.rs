use crorust_apple::bundle::pipeline::{assemble_darwin_package, DarwinPackageSpec};
use crorust_apple::DarwinPropertyList;
use image::{ImageBuffer, Rgba};
use tempfile::tempdir;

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
fn test_assemble_darwin_package_macos_end_to_end() {
    let tmp = tempdir().expect("tempdir");
    let dummy_exe = tmp.path().join("my_app_bin");
    std::fs::write(&dummy_exe, minimal_macho64()).expect("write exe");

    let icon_path = tmp.path().join("app_icon.png");
    let img: ImageBuffer<Rgba<u8>, Vec<u8>> =
        ImageBuffer::from_pixel(512, 512, Rgba([100, 150, 200, 255]));
    img.save(&icon_path).expect("save icon");

    let info = DarwinPropertyList {
        bundle_name: Some("PureDarwinApp".to_string()),
        bundle_identifier: Some("com.example.puredarwin".to_string()),
        bundle_version: Some("1.0.0".to_string()),
        ..Default::default()
    };

    let spec = DarwinPackageSpec {
        bundle_name: "PureDarwinApp",
        executable_binary: &dummy_exe,
        metadata: info,
        icon_path: Some(&icon_path),
        frameworks: &[],
        provisioning_profile: None,
        output_dir: tmp.path(),
        signing_identity: None,
    };

    let descriptor = assemble_darwin_package(&spec).expect("assemble darwin package");
    assert_eq!(descriptor.path, tmp.path().join("PureDarwinApp.app"));
    assert!(descriptor.file_size_bytes > 0);
    assert!(!descriptor.sha256.is_empty());

    assert!(descriptor.path.join("Contents/MacOS/my_app_bin").is_file());
    assert!(descriptor.path.join("Contents/Info.plist").is_file());
    assert!(descriptor
        .path
        .join("Contents/Resources/AppIcon.icns")
        .is_file());
    let report = crorust_apple::verify_bundle(
        &descriptor.path,
        &crorust_common::crypto::trust::TrustPolicy::IntegrityOnly,
    )
    .expect("verify assembled macOS bundle");
    assert!(report.verified_integrity);
}
