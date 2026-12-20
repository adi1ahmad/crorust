use anyhow::Result;
use crorust_apple::{create_disk_image, create_ipa, AppleBundleContainer, DarwinPropertyList};
use icns::{IconFamily, IconType};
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
    let family = IconFamily::read(File::open(&icns_path)?)?;
    assert!(
        family.has_icon_with_type(IconType::RGBA32_512x512_2x),
        "AppIcon.icns must include 1024x1024 (ic10) Retina icon"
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
