use anyhow::Result;
use crorust_apple::{create_disk_image, create_ipa, AppleBundleContainer, DarwinPropertyList};
use image::{ImageBuffer, Rgba};
use std::fs::File;
use zip::ZipArchive;

#[test]
fn test_macos_icns_contains_1024_ic10_retina_icon() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let icon_path = dir.path().join("icon.png");
    let img: ImageBuffer<Rgba<u8>, Vec<u8>> =
        ImageBuffer::from_pixel(1024, 1024, Rgba([40, 140, 220, 255]));
    img.save(&icon_path)?;

    let plist = DarwinPropertyList {
        bundle_name: Some("RetinaApp".to_string()),
        bundle_identifier: Some("com.example.retina".to_string()),
        ..Default::default()
    };
    let mut bundle = AppleBundleContainer::new(dir.path(), plist)?;
    bundle.attach_application_icon(&icon_path)?;

    let icns_path = bundle
        .bundle_appdir()
        .join("Contents/Resources/AppIcon.icns");
    let raw = std::fs::read(&icns_path)?;
    assert_eq!(
        &raw[0..4],
        b"icns",
        "AppIcon.icns must start with 'icns' magic"
    );
    let total_len = u32::from_be_bytes(raw[4..8].try_into().unwrap()) as usize;
    assert_eq!(total_len, raw.len());

    let mut found_ic10_png = false;
    let mut cursor = 8usize;
    while cursor + 8 <= raw.len() {
        let ostype = &raw[cursor..cursor + 4];
        let chunk_len =
            u32::from_be_bytes(raw[cursor + 4..cursor + 8].try_into().unwrap()) as usize;
        assert!(chunk_len >= 8 && cursor + chunk_len <= raw.len());
        if ostype == b"ic10" {
            let payload = &raw[cursor + 8..cursor + chunk_len];
            assert_eq!(&payload[0..8], b"\x89PNG\r\n\x1a\n");
            let decoded = image::load_from_memory(payload)?;
            assert_eq!((decoded.width(), decoded.height()), (1024, 1024));
            found_ic10_png = true;
        }
        cursor += chunk_len;
    }
    assert_eq!(cursor, raw.len());
    assert!(
        found_ic10_png,
        "AppIcon.icns must include 1024x1024 (ic10) Retina PNG icon"
    );
    Ok(())
}

#[test]
fn test_ipa_preserves_executable_mode_and_framework_symlinks() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let app_dir = dir.path().join("MyApp.app");
    std::fs::create_dir_all(app_dir.join("Frameworks/Foo.framework/Versions/A"))?;

    // Write a fake Mach-O header so even non-Unix hosts detect 0o755
    let exe_path = app_dir.join("MyApp");
    std::fs::write(&exe_path, [0xcf, 0xfa, 0xed, 0xfe, 0x00, 0x00, 0x00, 0x00])?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&exe_path, std::fs::Permissions::from_mode(0o755))?;
    }

    std::fs::write(
        app_dir.join("Frameworks/Foo.framework/Versions/A/Foo"),
        b"framework-payload",
    )?;
    #[cfg(unix)]
    std::os::unix::fs::symlink(
        "A",
        app_dir.join("Frameworks/Foo.framework/Versions/Current"),
    )?;

    let ipa_path = dir.path().join("MyApp.ipa");
    create_ipa(&app_dir, &ipa_path, "MyApp")?;

    let mut zip = ZipArchive::new(File::open(&ipa_path)?)?;
    let exe_entry = zip.by_name("Payload/MyApp.app/MyApp")?;
    assert_eq!(
        exe_entry.system(),
        zip::System::Unix,
        "IPA entries must use System::Unix so Windows hosts preserve Unix mode bits"
    );
    assert_eq!(
        exe_entry.unix_mode().unwrap_or(0) & 0o777,
        0o755,
        "Main executable inside IPA must preserve 0o755 permissions"
    );
    drop(exe_entry);

    #[cfg(unix)]
    {
        use std::io::Read;
        let mut sym_entry =
            zip.by_name("Payload/MyApp.app/Frameworks/Foo.framework/Versions/Current")?;
        let mode = sym_entry.unix_mode().unwrap_or(0);
        assert_eq!(
            mode & 0o170000,
            0o120000,
            "Framework symlink must be preserved as a ZIP symlink (0o120000), not flattened"
        );
        let mut target = String::new();
        sym_entry.read_to_string(&mut target)?;
        assert_eq!(target, "A");
    }

    Ok(())
}

#[test]
fn test_create_disk_image_produces_non_empty_udif_dmg() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let app_dir = dir.path().join("SampleApp.app");
    std::fs::create_dir_all(app_dir.join("Contents/MacOS"))?;
    std::fs::write(app_dir.join("Contents/MacOS/SampleApp"), b"stub-binary")?;
    std::fs::write(
        app_dir.join("Contents/Info.plist"),
        b"<?xml version=\"1.0\"?><plist version=\"1.0\"><dict/></plist>",
    )?;

    let dmg_path = dir.path().join("SampleApp.dmg");
    create_disk_image(&app_dir, &dmg_path, "SampleApp")?;
    let dmg_bytes = std::fs::read(&dmg_path)?;
    assert!(
        dmg_bytes.len() > 512,
        "DMG image should be larger than the 512-byte koly trailer"
    );
    assert_eq!(
        &dmg_bytes[dmg_bytes.len() - 512..dmg_bytes.len() - 508],
        b"koly",
        "DMG image must end with a valid Apple UDIF 'koly' trailer"
    );
    Ok(())
}

#[test]
fn test_iphonesimulator_is_ios_and_ipa_avoids_app_doubling() -> Result<()> {
    let plist = DarwinPropertyList {
        bundle_name: Some("SimApp".to_string()),
        supported_platforms: vec!["iPhoneSimulator".to_string()],
        ..Default::default()
    };
    assert!(
        plist.is_ios(),
        "iPhoneSimulator must be recognized as an iOS bundle"
    );

    let dir = tempfile::tempdir()?;
    let app_dir = dir.path().join("CustomBin.app");
    std::fs::create_dir_all(&app_dir)?;
    let exe_plist = DarwinPropertyList {
        bundle_name: Some("CustomBin".to_string()),
        executable_name: Some("real_binary".to_string()),
        ..Default::default()
    };
    exe_plist.write_to_file(&app_dir.join("Info.plist"))?;
    std::fs::write(
        app_dir.join("real_binary"),
        [0xca, 0xfe, 0xba, 0xbf, 0x00, 0x00, 0x00, 0x00], // FAT_MAGIC_64
    )?;

    let ipa_path = dir.path().join("CustomBin.ipa");
    // Passing "CustomBin.app" must NOT produce "Payload/CustomBin.app.app/..."
    create_ipa(&app_dir, &ipa_path, "CustomBin.app")?;

    let mut zip = ZipArchive::new(File::open(&ipa_path)?)?;
    let exe_entry = zip.by_name("Payload/CustomBin.app/real_binary")?;
    assert_eq!(exe_entry.system(), zip::System::Unix);
    assert_eq!(exe_entry.unix_mode().unwrap_or(0) & 0o777, 0o755);
    Ok(())
}

#[test]
fn test_provisioning_profile_adhoc_vs_dev_and_macos_placement() -> Result<()> {
    use crorust_common::crypto::cms::{CmsContentMode, CmsSignedDataBuilder, RsaCmsSigOidMode};
    use crorust_common::{IdentityKeypair, SigningKeyAlgorithm};

    fn wrap_cms_plist(xml: &str) -> Vec<u8> {
        CmsSignedDataBuilder {
            signer: IdentityKeypair::debug_identity(),
            algorithm: SigningKeyAlgorithm::RsaPkcs1v15Sha256,
            content_type_oid: &[1, 2, 840, 113549, 1, 7, 1],
            content_mode: CmsContentMode::AttachedRfc5652OctetString {
                data: xml.as_bytes(),
            },
            rsa_oid_mode: RsaCmsSigOidMode::Sha256WithRsa,
            extra_signed_attrs: Vec::new(),
            timestamp_attr_oid: None,
        }
        .build_der(None)
        .expect("build mock provisioning profile CMS envelope")
    }

    // Ad-Hoc profile: has ProvisionedDevices, but get-task-allow is false -> Distribution!
    let adhoc_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
    <key>ProvisionedDevices</key><array><string>UDID-1</string></array>
    <key>Entitlements</key><dict>
        <key>get-task-allow</key><false/>
    </dict>
</dict></plist>"#;
    let adhoc_cms = wrap_cms_plist(adhoc_xml);

    let dir = tempfile::tempdir()?;
    let ios_plist = DarwinPropertyList {
        bundle_name: Some("AdHocApp".to_string()),
        bundle_identifier: Some("com.example.adhoc".to_string()),
        requires_ios: Some(true),
        ..Default::default()
    };
    let mut ios_bundle = AppleBundleContainer::new(dir.path(), ios_plist)?;
    ios_bundle.install_provisioning_profile(&adhoc_cms)?;
    assert!(
        !ios_bundle.is_development(),
        "Ad-Hoc profile with ProvisionedDevices but get-task-allow=false must NOT be classified as development"
    );
    assert!(ios_bundle
        .bundle_appdir()
        .join("embedded.mobileprovision")
        .is_file());

    // macOS dev profile: com.apple.security.get-task-allow = true -> placed in Contents/embedded.provisionprofile
    let macos_dev_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
    <key>Entitlements</key><dict>
        <key>com.apple.security.get-task-allow</key><true/>
    </dict>
</dict></plist>"#;
    let macos_cms = wrap_cms_plist(macos_dev_xml);
    let macos_plist = DarwinPropertyList {
        bundle_name: Some("MacDevApp".to_string()),
        bundle_identifier: Some("com.example.macdev".to_string()),
        ..Default::default()
    };
    let mut macos_bundle = AppleBundleContainer::new(dir.path(), macos_plist)?;
    macos_bundle.install_provisioning_profile(&macos_cms)?;
    assert!(macos_bundle.is_development());
    assert!(macos_bundle
        .bundle_appdir()
        .join("Contents/embedded.provisionprofile")
        .is_file());
    Ok(())
}
