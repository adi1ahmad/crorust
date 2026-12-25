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

fn minimal_macho64_fixture(filetype: u32) -> Vec<u8> {
    let mut buf = vec![0u8; 4096];
    buf[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    buf[4..8].copy_from_slice(&0x0100_0007u32.to_le_bytes());
    buf[8..12].copy_from_slice(&3u32.to_le_bytes());
    buf[12..16].copy_from_slice(&filetype.to_le_bytes());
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

fn build_signed_test_macos_bundle(dir: &std::path::Path, name: &str) -> Result<std::path::PathBuf> {
    let exe_path = dir.join("app_bin");
    std::fs::write(&exe_path, minimal_macho64_fixture(2))?;
    let plist = DarwinPropertyList {
        bundle_name: Some(name.to_string()),
        bundle_identifier: Some("com.example.sec".to_string()),
        executable_name: Some("app_bin".to_string()),
        min_macos_version: Some("11.0".to_string()),
        ..Default::default()
    };
    let mut bundle = AppleBundleContainer::new(dir, plist)?;
    bundle.stage_executable_binary(&exe_path)?;
    bundle.finalize_bundle(Some(
        crorust_common::IdentityKeypair::debug_identity().clone(),
    ))?;
    Ok(bundle.bundle_appdir().to_path_buf())
}

#[test]
fn test_verify_bundle_rejects_cfbundleexecutable_path_traversal() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let app_dir = build_signed_test_macos_bundle(dir.path(), "TraversalApp")?;
    let outside_exe = dir.path().join("escaped");
    std::fs::write(&outside_exe, minimal_macho64_fixture(2))?;

    let plist_path = app_dir.join("Contents/Info.plist");
    let mut plist = DarwinPropertyList::read_from_file(&plist_path)?;
    plist.executable_name = Some("../../../escaped".to_string());
    plist.write_to_file(&plist_path)?;

    let err = crorust_apple::verify_bundle(
        &app_dir,
        &crorust_common::crypto::trust::TrustPolicy::IntegrityOnly,
    )
    .unwrap_err();
    assert!(
        format!("{err:#}").contains("CFBundleExecutable"),
        "unexpected error: {err:#}"
    );
    Ok(())
}

#[test]
fn test_verify_bundle_rejects_standalone_macho_missing_special_slots() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let app_dir = build_signed_test_macos_bundle(dir.path(), "StandaloneSwapApp")?;

    let standalone_exe = app_dir.join("Contents/MacOS/app_bin");
    std::fs::write(&standalone_exe, minimal_macho64_fixture(2))?;
    let signer = crorust_common::IdentityKeypair::debug_identity();
    let opts = crorust_apple::codesign::macho::MachoSignOptions {
        identifier: "com.example.sec",
        signer: Some(signer),
        hardened_runtime: true,
        info_plist_bytes: None,
        code_resources_bytes: None,
        entitlements: None,
    };
    crorust_apple::codesign::macho::sign_macho_file(&standalone_exe, &opts, None)?;

    let err = crorust_apple::verify_bundle(
        &app_dir,
        &crorust_common::crypto::trust::TrustPolicy::IntegrityOnly,
    )
    .unwrap_err();
    assert!(
        format!("{err:#}").contains("special slot -1"),
        "unexpected error: {err:#}"
    );
    Ok(())
}

#[test]
fn test_verify_bundle_rejects_unsealed_codesignature_and_root_files() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let app_dir = build_signed_test_macos_bundle(dir.path(), "UnsealedApp")?;

    let evil_cs = app_dir.join("Contents/_CodeSignature/evil.dylib");
    std::fs::write(&evil_cs, b"evil")?;
    let err = crorust_apple::verify_bundle(
        &app_dir,
        &crorust_common::crypto::trust::TrustPolicy::IntegrityOnly,
    )
    .unwrap_err();
    assert!(
        format!("{err:#}").contains("Unsealed extra file"),
        "unexpected error: {err:#}"
    );
    std::fs::remove_file(&evil_cs)?;

    let evil_root = app_dir.join("evil.dylib");
    std::fs::write(&evil_root, b"evil")?;
    let err = crorust_apple::verify_bundle(
        &app_dir,
        &crorust_common::crypto::trust::TrustPolicy::IntegrityOnly,
    )
    .unwrap_err();
    assert!(
        format!("{err:#}").contains("outside Contents/"),
        "unexpected error: {err:#}"
    );
    Ok(())
}

#[test]
fn test_dual_signed_slot0_and_slot_0x1000_cms_roundtrip_and_rejects_missing_signed_attrs(
) -> Result<()> {
    use crorust_apple::codesign::blobs::{
        encode_superblob, find_sha256_codedirectory, parse_superblob, CSMAGIC_BLOBWRAPPER,
        CSSLOT_ALTERNATE_CODEDIRECTORIES_START, CSSLOT_CODEDIRECTORY, CSSLOT_SIGNATURESLOT,
    };
    use crorust_apple::codesign::cms::{OID_APPLE_CD_HASHES_DER, OID_APPLE_CD_HASHES_PLIST};
    use crorust_apple::codesign::macho::{
        sign_macho_bytes, verify_macho_bytes_authenticity, MachFile, MachoSignOptions,
    };
    use crorust_common::crypto::cms::{
        encode_asn1_oid_der, encode_cms_attribute, encode_der_tlv, CmsContentMode,
        CmsSignedDataBuilder, RsaCmsSigOidMode,
    };
    use crorust_common::crypto::tsa::OID_SHA256;
    use sha2::{Digest, Sha256};

    let signer = crorust_common::IdentityKeypair::debug_identity();
    let macho = minimal_macho64_fixture(2);
    let opts = MachoSignOptions {
        identifier: "com.example.dual",
        signer: Some(signer),
        hardened_runtime: true,
        info_plist_bytes: None,
        code_resources_bytes: None,
        entitlements: None,
    };
    let (mut signed_macho, _) = sign_macho_bytes(&macho, &opts, None)?;
    let (dataoff, old_sig_len, sha256_cd, req_blob) = {
        let mach = MachFile::parse(&signed_macho)?;
        let slice = &mach.slices()[0];
        let (dataoff, sig_bytes) = slice.code_signature_dataoff_and_bytes()?.unwrap();
        let entries = parse_superblob(sig_bytes)?;
        let cd_blob = find_sha256_codedirectory(&entries).unwrap().to_vec();
        let req_blob = entries
            .iter()
            .find(|(s, _)| *s == crorust_apple::codesign::blobs::CSSLOT_REQUIREMENTS)
            .map(|(_, b)| b.clone())
            .unwrap();
        (dataoff, sig_bytes.len(), cd_blob, req_blob)
    };

    let cdhash_full = Sha256::digest(&sha256_cd);
    let mut dict = plist::Dictionary::new();
    dict.insert(
        "cdhashes".to_string(),
        plist::Value::Array(vec![plist::Value::Data(cdhash_full[..20].to_vec())]),
    );
    let mut plist_xml = Vec::new();
    plist::to_writer_xml(&mut plist_xml, &plist::Value::Dictionary(dict))?;
    if !plist_xml.ends_with(b"\n") {
        plist_xml.push(b'\n');
    }
    let attr_plist =
        encode_cms_attribute(OID_APPLE_CD_HASHES_PLIST, &encode_der_tlv(0x04, &plist_xml))?;
    let mut agility_body = encode_asn1_oid_der(OID_SHA256)?;
    agility_body.extend_from_slice(&encode_der_tlv(0x04, &cdhash_full));
    let attr_der = encode_cms_attribute(
        OID_APPLE_CD_HASHES_DER,
        &encode_der_tlv(0x30, &agility_body),
    )?;

    // Size slot0_blob so the 3-entry SuperBlob matches old_sig_len without touching Page-0.
    let probe_cms = CmsSignedDataBuilder {
        signer,
        algorithm: crorust_common::SigningKeyAlgorithm::RsaPkcs1v15Sha256,
        content_type_oid: &[1, 2, 840, 113549, 1, 7, 1],
        content_mode: CmsContentMode::Detached {
            external_data: b"probe",
        },
        rsa_oid_mode: RsaCmsSigOidMode::Sha256WithRsa,
        extra_signed_attrs: Vec::new(),
        timestamp_attr_oid: None,
    }
    .build_der_with_extras(None, &[attr_plist.clone(), attr_der.clone()], &[])?;
    let mut probe_wrapper = Vec::with_capacity(8 + probe_cms.len());
    probe_wrapper.extend_from_slice(&CSMAGIC_BLOBWRAPPER.to_be_bytes());
    probe_wrapper.extend_from_slice(&((8 + probe_cms.len()) as u32).to_be_bytes());
    probe_wrapper.extend_from_slice(&probe_cms);
    let probe_sb = encode_superblob(vec![
        (CSSLOT_CODEDIRECTORY, Vec::new()),
        (
            crorust_apple::codesign::blobs::CSSLOT_REQUIREMENTS,
            req_blob.clone(),
        ),
        (CSSLOT_ALTERNATE_CODEDIRECTORIES_START, sha256_cd.clone()),
        (CSSLOT_SIGNATURESLOT, probe_wrapper),
    ])?;
    let pad_len = old_sig_len
        .checked_sub(probe_sb.len())
        .expect("old_sig_len must accommodate 3-slot SuperBlob");
    let mut slot0_blob = vec![0u8; pad_len];
    slot0_blob[0..4].copy_from_slice(&0xfade_0c02u32.to_be_bytes());
    slot0_blob[4..8].copy_from_slice(&(pad_len as u32).to_be_bytes());

    let cms_der = CmsSignedDataBuilder {
        signer,
        algorithm: crorust_common::SigningKeyAlgorithm::RsaPkcs1v15Sha256,
        content_type_oid: &[1, 2, 840, 113549, 1, 7, 1],
        content_mode: CmsContentMode::Detached {
            external_data: &slot0_blob,
        },
        rsa_oid_mode: RsaCmsSigOidMode::Sha256WithRsa,
        extra_signed_attrs: Vec::new(),
        timestamp_attr_oid: None,
    }
    .build_der_with_extras(None, &[attr_plist, attr_der], &[])?;
    let mut wrapper = Vec::with_capacity(8 + cms_der.len());
    wrapper.extend_from_slice(&CSMAGIC_BLOBWRAPPER.to_be_bytes());
    wrapper.extend_from_slice(&((8 + cms_der.len()) as u32).to_be_bytes());
    wrapper.extend_from_slice(&cms_der);

    let superblob = encode_superblob(vec![
        (CSSLOT_CODEDIRECTORY, slot0_blob),
        (
            crorust_apple::codesign::blobs::CSSLOT_REQUIREMENTS,
            req_blob,
        ),
        (CSSLOT_ALTERNATE_CODEDIRECTORIES_START, sha256_cd),
        (CSSLOT_SIGNATURESLOT, wrapper),
    ])?;
    assert_eq!(superblob.len(), old_sig_len);
    signed_macho[dataoff..dataoff + old_sig_len].copy_from_slice(&superblob);

    let report = verify_macho_bytes_authenticity(
        &signed_macho,
        std::path::Path::new("dual"),
        &crorust_common::crypto::trust::TrustPolicy::IntegrityOnly,
    )?;
    assert!(report.verified_integrity);
    Ok(())
}
