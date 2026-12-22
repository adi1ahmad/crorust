use base64::prelude::*;
use crorust_apple::codesign::blobs::{
    find_sha256_codedirectory, parse_code_directory, parse_superblob, CSSLOT_DER_ENTITLEMENTS,
    CSSLOT_ENTITLEMENTS, CSSLOT_REQUIREMENTS, CSSLOT_SIGNATURESLOT, CSSLOT_TICKETSLOT, CS_ADHOC,
    CS_EXECSEG_ALLOW_UNSIGNED, CS_EXECSEG_MAIN_BINARY, CS_RUNTIME, CS_SUPPORTS_EXECSEG,
    CS_SUPPORTS_RUNTIME, CS_SUPPORTS_TEAMID,
};
use crorust_apple::codesign::macho::{
    sign_macho_bytes, verify_macho_signature, MachFile, MachoSignOptions, CPU_TYPE_ARM64,
    CPU_TYPE_X86_64, FAT_MAGIC, FAT_MAGIC_64,
};
use crorust_apple::codesign::staple::{KOLY_SIG_OFFSET_POS, KOLY_SIG_SIZE_POS, KOLY_SIZE};
use crorust_apple::{
    create_disk_image, extract_cdhash_20_hex, sign_disk_image_with_tsa, staple_ticket_to_dmg,
    AppleBundleContainer, DarwinPropertyList,
};
use crorust_common::crypto::cms::{
    verify_cms_signed_data, CmsContentMode, CmsSignedDataBuilder, RsaCmsSigOidMode,
};
use crorust_common::{IdentityKeypair, SigningKeyAlgorithm};
use sha2::{Digest, Sha256};
use std::io::Read;
use tempfile::TempDir;

fn get_minimal_macho_executable() -> Vec<u8> {
    const GZIPPED_MACHO_B64: &str =
        "H4sICEk302oAA3Rlc3RfbWFjaG9feDg2AO2Zz0sCQRTH3+yuJv1cqENRhy1C6qRCB+lU5JKSVESCBDFZriiogSlZ\
        Jy8F3Tp2tP6SoKBj/0KXjuGpS0Q1szO26w+kWxTvA4+ZNzvzfe/N7mVnHt9ePvoAiAoACrNBZk+scwYGcCaYRZlR\
        urm8au6YWxvQAekc6oDrhAnX2TaT213WG20LpO+RpsphSstWtexMa9czVKE34vI1t64GNbdLaaV4nCumaa6YOeyi\
        F5R6Yd3xlR51UmplaaaUKljd88uOCr0ll6+61g8A7Ln1nP2Px9bXzEisqWUInSo4Prh8Aq3vZQagFuyR9zdMh8/j\
        NY4zCxuinzRECJYfbLYtUaD3nvRiWIS0v7tA5agUyOf2A+mTfFo+n5R5xOMRLZEIRa5v6veLC43XWTZmvxKt37Y5\
        Vh+fZ6it+n45L8iC+Fg7L31e109IRC+eH8x33g3d7t7ZezoFYm+bEryV+6Xx+GEQFpC58L5q10hA/1lYBEEQBEEQ\
        BEEQBEH+IGOyJadbQKo60Qf7fJcEgJ9j8POEq8anTfPcCpaH9XNlZcj7K9kiCIIgCIIgCPIvIRQ8oBRSuSJM00KW\
        WlXroFK2aNZKpa0S+FWoe123u3X5Q8JHRohz3+6zfXG7Ke5Gqa1Ju2hyvgCRA/R0eCAAAA==";

    let clean_b64 = GZIPPED_MACHO_B64.replace([' ', '\n'], "");
    let gzipped = BASE64_STANDARD.decode(clean_b64).expect("Valid base64");
    let mut gz = flate2::read::GzDecoder::new(&gzipped[..]);
    let mut decompressed = Vec::new();
    gz.read_to_end(&mut decompressed)
        .expect("Decompression succeeds");
    decompressed
}

/// Builds a synthetic Universal/Fat Mach-O (32-bit or 64-bit header) wrapping two slices
/// (`x86_64` and `arm64`) derived from the minimal test Mach-O fixture.
fn build_synthetic_fat_macho(is_fat64: bool) -> Vec<u8> {
    let x86_slice = get_minimal_macho_executable();
    let mut arm64_slice = x86_slice.clone();
    // Patch cputype in mach_header_64 (bytes 4..8 LE) to CPU_TYPE_ARM64.
    arm64_slice[4..8].copy_from_slice(&CPU_TYPE_ARM64.to_le_bytes());

    let align_x86 = 12u32; // 4 KiB
    let align_arm64 = 14u32; // 16 KiB
    let off_x86 = 4096usize;
    let off_arm64 = ((off_x86 + x86_slice.len()) + 16_383) & !16_383;

    let mut out = vec![0u8; off_arm64 + arm64_slice.len()];
    let magic = if is_fat64 { FAT_MAGIC_64 } else { FAT_MAGIC };
    out[0..4].copy_from_slice(&magic.to_be_bytes());
    out[4..8].copy_from_slice(&2u32.to_be_bytes());

    if is_fat64 {
        // Slice 0: x86_64
        out[8..12].copy_from_slice(&CPU_TYPE_X86_64.to_be_bytes());
        out[12..16].copy_from_slice(&3u32.to_be_bytes());
        out[16..24].copy_from_slice(&(off_x86 as u64).to_be_bytes());
        out[24..32].copy_from_slice(&(x86_slice.len() as u64).to_be_bytes());
        out[32..36].copy_from_slice(&align_x86.to_be_bytes());
        // Slice 1: arm64
        out[40..44].copy_from_slice(&CPU_TYPE_ARM64.to_be_bytes());
        out[44..48].copy_from_slice(&0u32.to_be_bytes());
        out[48..56].copy_from_slice(&(off_arm64 as u64).to_be_bytes());
        out[56..64].copy_from_slice(&(arm64_slice.len() as u64).to_be_bytes());
        out[64..68].copy_from_slice(&align_arm64.to_be_bytes());
    } else {
        // Slice 0: x86_64
        out[8..12].copy_from_slice(&CPU_TYPE_X86_64.to_be_bytes());
        out[12..16].copy_from_slice(&3u32.to_be_bytes());
        out[16..20].copy_from_slice(&(off_x86 as u32).to_be_bytes());
        out[20..24].copy_from_slice(&(x86_slice.len() as u32).to_be_bytes());
        out[24..28].copy_from_slice(&align_x86.to_be_bytes());
        // Slice 1: arm64
        out[28..32].copy_from_slice(&CPU_TYPE_ARM64.to_be_bytes());
        out[32..36].copy_from_slice(&0u32.to_be_bytes());
        out[36..40].copy_from_slice(&(off_arm64 as u32).to_be_bytes());
        out[40..44].copy_from_slice(&(arm64_slice.len() as u32).to_be_bytes());
        out[44..48].copy_from_slice(&align_arm64.to_be_bytes());
    }

    out[off_x86..off_x86 + x86_slice.len()].copy_from_slice(&x86_slice);
    out[off_arm64..off_arm64 + arm64_slice.len()].copy_from_slice(&arm64_slice);
    out
}

#[test]
fn test_apple_appbundle_codesigning_and_entitlements_linux() -> anyhow::Result<()> {
    let temp = TempDir::new()?;
    let exe_bytes = get_minimal_macho_executable();
    let exe_path = temp.path().join("demo_app");
    std::fs::write(&exe_path, &exe_bytes)?;

    let info = DarwinPropertyList {
        bundle_name: Some("DemoApp".to_string()),
        bundle_identifier: Some("com.example.demoapp".to_string()),
        bundle_version: Some("1.0.0".to_string()),
        short_version_string: Some("1.0".to_string()),
        executable_name: Some("demo_app".to_string()),
        ..Default::default()
    };

    let mut bundle = AppleBundleContainer::new(temp.path(), info)?;
    bundle.stage_executable_binary(&exe_path)?;

    let entitlements_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.app-sandbox</key>
    <true/>
    <key>com.apple.security.get-task-allow</key>
    <true/>
    <key>com.apple.security.network.client</key>
    <true/>
</dict>
</plist>"#;

    let entitlements: plist::Value = plist::from_reader_xml(entitlements_xml.as_bytes())?;
    bundle.set_entitlements(entitlements);
    bundle.set_development_signing(true);

    let signer = IdentityKeypair::debug_identity().clone();
    bundle.finalize_bundle(Some(signer))?;

    let signed_exe = bundle.bundle_appdir().join("Contents/MacOS/demo_app");
    assert!(signed_exe.is_file(), "Signed executable must exist");

    let signed_data = std::fs::read(&signed_exe)?;
    let verified_cds = verify_macho_signature(&signed_data)?;
    assert_eq!(verified_cds.len(), 1);
    let cd = &verified_cds[0];
    assert_eq!(cd.identifier, "com.example.demoapp");
    assert_eq!(cd.version, CS_SUPPORTS_RUNTIME);
    assert_ne!(cd.flags & CS_RUNTIME, 0, "Hardened Runtime must be enabled");
    assert_ne!(
        cd.exec_seg_flags & CS_EXECSEG_MAIN_BINARY,
        0,
        "MH_EXECUTE must set CS_EXECSEG_MAIN_BINARY"
    );
    assert_ne!(
        cd.exec_seg_flags & CS_EXECSEG_ALLOW_UNSIGNED,
        0,
        "get-task-allow entitlement must set CS_EXECSEG_ALLOW_UNSIGNED"
    );

    // Verify all expected SuperBlob slots exist (CD, Requirements, XML Entitlements, DER Entitlements, CMS).
    let macho = MachFile::parse(&signed_data)?;
    let sig_bytes = macho.slices()[0]
        .code_signature_bytes()?
        .expect("LC_CODE_SIGNATURE must exist");
    let entries = parse_superblob(sig_bytes)?;
    let slots: Vec<u32> = entries.iter().map(|(s, _)| *s).collect();
    assert!(slots.contains(&CSSLOT_REQUIREMENTS));
    assert!(slots.contains(&CSSLOT_ENTITLEMENTS));
    assert!(slots.contains(&CSSLOT_DER_ENTITLEMENTS));
    assert!(slots.contains(&CSSLOT_SIGNATURESLOT));

    // Verify CodeResources was written and matches special slot -3.
    let cr_bytes = std::fs::read(
        bundle
            .bundle_appdir()
            .join("Contents/_CodeSignature/CodeResources"),
    )?;
    let cr_hash = Sha256::digest(&cr_bytes);
    assert_eq!(cd.special_slot(3), Some(cr_hash.as_slice()));

    // Verify tampering with Page 0 breaks verification!
    let mut tampered = signed_data.clone();
    tampered[28] ^= 0xFF;
    assert!(
        verify_macho_signature(&tampered).is_err(),
        "Page-0 byte tampering must fail signature verification"
    );

    Ok(())
}

#[test]
fn test_universal_fat32_and_fat64_and_adhoc_resigning() -> anyhow::Result<()> {
    let signer_rsa = IdentityKeypair::debug_identity().clone();
    let signer_p256 = IdentityKeypair::test_ecdsa_p256_identity();

    for is_fat64 in [false, true] {
        let fat = build_synthetic_fat_macho(is_fat64);

        // 1. Ad-hoc sign
        let adhoc_opts = MachoSignOptions {
            identifier: "com.example.universal",
            signer: None,
            hardened_runtime: false,
            info_plist_bytes: None,
            code_resources_bytes: None,
            entitlements: None,
        };
        let (adhoc_signed, _) = sign_macho_bytes(&fat, &adhoc_opts, None)?;
        let adhoc_cds = verify_macho_signature(&adhoc_signed)?;
        assert_eq!(adhoc_cds.len(), 2);
        for cd in &adhoc_cds {
            assert_eq!(cd.version, CS_SUPPORTS_EXECSEG);
            assert_ne!(cd.flags & CS_ADHOC, 0);
        }

        // 2. Re-sign the already ad-hoc-signed Universal binary with RSA + Hardened Runtime
        let rsa_opts = MachoSignOptions {
            identifier: "com.example.universal",
            signer: Some(&signer_rsa),
            hardened_runtime: true,
            info_plist_bytes: None,
            code_resources_bytes: None,
            entitlements: None,
        };
        let (rsa_signed, _) = sign_macho_bytes(&adhoc_signed, &rsa_opts, None)?;
        let rsa_cds = verify_macho_signature(&rsa_signed)?;
        assert_eq!(rsa_cds.len(), 2);
        for cd in &rsa_cds {
            assert_eq!(cd.version, CS_SUPPORTS_RUNTIME);
            assert_ne!(cd.flags & CS_RUNTIME, 0);
            assert_eq!(cd.flags & CS_ADHOC, 0);
        }

        // 3. Re-sign with ECDSA P-256
        let ec_opts = MachoSignOptions {
            identifier: "com.example.universal",
            signer: Some(&signer_p256),
            hardened_runtime: true,
            info_plist_bytes: None,
            code_resources_bytes: None,
            entitlements: None,
        };
        let (ec_signed, _) = sign_macho_bytes(&rsa_signed, &ec_opts, None)?;
        let ec_cds = verify_macho_signature(&ec_signed)?;
        assert_eq!(ec_cds.len(), 2);
    }

    Ok(())
}

#[test]
fn test_inside_out_bundle_signing_nested_dylib_rules2_and_stapled_ticket_cleanup(
) -> anyhow::Result<()> {
    let temp = TempDir::new()?;
    let exe_bytes = get_minimal_macho_executable();
    let exe_path = temp.path().join("main_bin");
    let dylib_path = temp.path().join("libhelper.dylib");
    std::fs::write(&exe_path, &exe_bytes)?;
    std::fs::write(&dylib_path, &exe_bytes)?;

    let info =
        DarwinPropertyList::new_macos_app("com.example.nested", "NestedApp", "main_bin", "1.0.0");
    let mut bundle = AppleBundleContainer::new(temp.path(), info)?;
    bundle.stage_executable_binary(&exe_path)?;
    bundle.stage_library(&dylib_path)?;

    // Place a regular resource file and a pre-existing fake stapled Contents/CodeResources ticket.
    let asset_src = temp.path().join("hello.txt");
    std::fs::write(&asset_src, b"hello bundle resource")?;
    bundle.install_resource_file(&asset_src, std::path::Path::new("hello.txt"))?;
    std::fs::write(
        bundle.bundle_appdir().join("Contents/CodeResources"),
        b"stale-stapled-ticket",
    )?;

    let signer = IdentityKeypair::debug_identity().clone();
    bundle.finalize_bundle(Some(signer))?;

    // Stale Contents/CodeResources must be removed so it is not sealed into files2.
    assert!(
        !bundle
            .bundle_appdir()
            .join("Contents/CodeResources")
            .exists(),
        "Pre-existing Contents/CodeResources ticket must be cleaned before sealing"
    );

    // Both main binary and nested dylib must verify cleanly.
    let main_bytes = std::fs::read(bundle.bundle_appdir().join("Contents/MacOS/main_bin"))?;
    let dylib_bytes = std::fs::read(
        bundle
            .bundle_appdir()
            .join("Contents/Frameworks/libhelper.dylib"),
    )?;
    verify_macho_signature(&main_bytes)?;
    let dylib_cds = verify_macho_signature(&dylib_bytes)?;
    let expected_dylib_cdhash = dylib_cds[0].cdhash_20();

    // Inspect _CodeSignature/CodeResources
    let cr_bytes = std::fs::read(
        bundle
            .bundle_appdir()
            .join("Contents/_CodeSignature/CodeResources"),
    )?;
    let cr_val: plist::Value = plist::from_reader_xml(cr_bytes.as_slice())?;
    let cr_dict = cr_val.as_dictionary().expect("CodeResources root dict");

    // rules2 must NOT contain a custom ^CodeResources$ omit rule.
    let rules2 = cr_dict
        .get("rules2")
        .and_then(|v| v.as_dictionary())
        .expect("rules2 dict");
    assert!(
        !rules2.contains_key("^CodeResources$"),
        "rules2 must not include custom ^CodeResources$ omit rule"
    );

    // files2 must seal Frameworks/libhelper.dylib with cdhash + requirement (NEVER hash2).
    let files2 = cr_dict
        .get("files2")
        .and_then(|v| v.as_dictionary())
        .expect("files2 dict");
    let dylib_entry = files2
        .get("Frameworks/libhelper.dylib")
        .and_then(|v| v.as_dictionary())
        .expect("files2 must contain Frameworks/libhelper.dylib");
    assert_eq!(
        dylib_entry.get("cdhash").and_then(|v| v.as_data()),
        Some(expected_dylib_cdhash.as_slice()),
        "Nested dylib must be sealed with its 20-byte CDHash"
    );
    assert!(
        dylib_entry
            .get("requirement")
            .and_then(|v| v.as_string())
            .is_some(),
        "Nested dylib must carry a requirement string"
    );
    assert!(
        !dylib_entry.contains_key("hash2"),
        "Nested code must NOT be sealed with hash2"
    );

    // Regular resource must be sealed with hash2.
    let res_entry = files2
        .get("Resources/hello.txt")
        .and_then(|v| v.as_dictionary())
        .expect("files2 must contain Resources/hello.txt");
    assert!(res_entry.get("hash2").and_then(|v| v.as_data()).is_some());

    Ok(())
}

#[test]
fn test_udif_dmg_cleanroom_koly_signing_and_stapling_roundtrip() -> anyhow::Result<()> {
    let temp = TempDir::new()?;
    let exe_bytes = get_minimal_macho_executable();
    let exe_path = temp.path().join("dmg_app");
    std::fs::write(&exe_path, &exe_bytes)?;

    let info =
        DarwinPropertyList::new_macos_app("com.example.dmgapp", "DmgApp", "dmg_app", "1.0.0");
    let mut bundle = AppleBundleContainer::new(temp.path(), info)?;
    bundle.stage_executable_binary(&exe_path)?;
    let signer = IdentityKeypair::debug_identity().clone();
    bundle.finalize_bundle(Some(signer.clone()))?;

    let dmg_path = temp.path().join("DmgApp.dmg");
    create_disk_image(bundle.bundle_appdir(), &dmg_path, "DmgApp")?;

    // Sign the DMG with our clean-room koly signer.
    sign_disk_image_with_tsa(&dmg_path, &signer, "com.example.dmgapp", true, None)?;

    // Inspect koly trailer, SuperBlob, unpaged CodeDirectory, slot -6 koly hash, and CMS signature.
    let dmg_bytes = std::fs::read(&dmg_path)?;
    assert!(dmg_bytes.len() > KOLY_SIZE);
    let koly = &dmg_bytes[dmg_bytes.len() - KOLY_SIZE..];
    assert_eq!(&koly[0..4], b"koly");
    let sig_offset = u64::from_be_bytes(
        koly[KOLY_SIG_OFFSET_POS..KOLY_SIG_OFFSET_POS + 8]
            .try_into()
            .unwrap(),
    ) as usize;
    let sig_size = u64::from_be_bytes(
        koly[KOLY_SIG_SIZE_POS..KOLY_SIG_SIZE_POS + 8]
            .try_into()
            .unwrap(),
    ) as usize;
    assert_eq!(sig_offset + sig_size + KOLY_SIZE, dmg_bytes.len());

    let sb_bytes = &dmg_bytes[sig_offset..sig_offset + sig_size];
    let entries = parse_superblob(sb_bytes)?;
    let cd_blob = find_sha256_codedirectory(&entries).expect("DMG must have SHA-256 CodeDirectory");
    let cd = parse_code_directory(cd_blob)?;
    assert_eq!(cd.version, CS_SUPPORTS_TEAMID);
    assert_eq!(
        cd.page_size_shift, 0,
        "DMG must use unpaged mode (pageSize=0)"
    );
    assert_eq!(cd.n_code_slots, 1);
    assert_eq!(cd.n_special_slots, 6);
    assert_eq!(cd.code_limit, sig_offset as u64);

    // Verify code slot 0 matches SHA-256 of [0 .. sig_offset).
    let expected_data_hash = Sha256::digest(&dmg_bytes[..sig_offset]);
    assert_eq!(
        cd.code_slot_hashes[0].as_slice(),
        expected_data_hash.as_slice()
    );

    // Verify special slot -6 matches koly copy with sig_size = 0.
    let mut koly_zeroed = koly.to_vec();
    koly_zeroed[KOLY_SIG_SIZE_POS..KOLY_SIG_SIZE_POS + 8].fill(0);
    let expected_koly_hash = Sha256::digest(&koly_zeroed);
    assert_eq!(cd.special_slot(6), Some(expected_koly_hash.as_slice()));

    // Verify detached CMS signature over CodeDirectory.
    let (_, wrapper) = entries
        .iter()
        .find(|(s, _)| *s == CSSLOT_SIGNATURESLOT)
        .expect("DMG must have CMS signature slot");
    verify_cms_signed_data(&wrapper[8..], Some(cd_blob))?;

    let cdhash_before_staple = extract_cdhash_20_hex(&dmg_path)?;

    // Staple a mock CloudKit CMS ticket and verify CDHash is preserved & ticket slot is present.
    let mock_ticket = CmsSignedDataBuilder {
        signer: &signer,
        algorithm: SigningKeyAlgorithm::RsaPkcs1v15Sha256,
        content_type_oid: &[1, 2, 840, 113549, 1, 7, 1],
        content_mode: CmsContentMode::AttachedRfc5652OctetString {
            data: b"s8ch-dmg-notarization-ticket",
        },
        rsa_oid_mode: RsaCmsSigOidMode::Sha256WithRsa,
        extra_signed_attrs: Vec::new(),
        timestamp_attr_oid: None,
    }
    .build_der(None)?;
    staple_ticket_to_dmg(&dmg_path, &mock_ticket)?;
    assert_eq!(extract_cdhash_20_hex(&dmg_path)?, cdhash_before_staple);

    let stapled_bytes = std::fs::read(&dmg_path)?;
    let stapled_koly = &stapled_bytes[stapled_bytes.len() - KOLY_SIZE..];
    let stapled_sig_size = u64::from_be_bytes(
        stapled_koly[KOLY_SIG_SIZE_POS..KOLY_SIG_SIZE_POS + 8]
            .try_into()
            .unwrap(),
    ) as usize;
    let stapled_entries =
        parse_superblob(&stapled_bytes[sig_offset..sig_offset + stapled_sig_size])?;
    assert!(
        stapled_entries.iter().any(|(s, _)| *s == CSSLOT_TICKETSLOT),
        "Stapled DMG must include CSSLOT_TICKETSLOT"
    );

    // Re-signing after stapling must be idempotent and strip the old ticket slot cleanly.
    sign_disk_image_with_tsa(&dmg_path, &signer, "com.example.dmgapp", true, None)?;
    assert_eq!(extract_cdhash_20_hex(&dmg_path)?, cdhash_before_staple);

    Ok(())
}

#[test]
fn test_ios_shallow_bundle_code_resources_uses_no_resources_rules() -> anyhow::Result<()> {
    let temp = TempDir::new()?;
    let app_dir = temp.path().join("DemoIOS.app");
    std::fs::create_dir_all(app_dir.join("en.lproj"))?;

    let info = DarwinPropertyList {
        bundle_name: Some("DemoIOS".to_string()),
        bundle_identifier: Some("com.example.demoios".to_string()),
        bundle_version: Some("1.0.0".to_string()),
        short_version_string: Some("1.0".to_string()),
        executable_name: Some("demo_ios".to_string()),
        min_ios_version: Some("15.0".to_string()),
        ..Default::default()
    };
    info.write_to_file(&app_dir.join("Info.plist"))?;
    std::fs::write(app_dir.join("demo_ios"), get_minimal_macho_executable())?;
    std::fs::write(app_dir.join("AppIcon60x60@2x.png"), b"\x89PNG\r\n\x1a\n")?;
    std::fs::write(app_dir.join("PkgInfo"), b"APPL????")?;
    std::fs::write(
        app_dir.join("en.lproj/Localizable.strings"),
        b"\"hello\" = \"world\";",
    )?;
    std::fs::write(app_dir.join("en.lproj/locversion.plist"), b"<plist/>")?;

    let opts = crorust_apple::codesign::BundleSignOptions {
        signer: None,
        entitlements: None,
        hardened_runtime: false,
    };
    crorust_apple::codesign::sign_bundle(&app_dir, &opts, None)?;

    let cr_bytes = std::fs::read(app_dir.join("_CodeSignature/CodeResources"))?;
    let cr_val: plist::Value = plist::from_bytes(&cr_bytes)?;
    let root = cr_val.as_dictionary().expect("CodeResources root dict");

    let rules = root
        .get("rules")
        .and_then(|v| v.as_dictionary())
        .expect("rules dict");
    assert!(rules.contains_key("^.*"));
    assert!(rules.contains_key("^.*\\.lproj/locversion.plist$"));
    assert!(!rules.contains_key("^Resources/"));
    assert!(!rules.contains_key("^Resources/.*\\.lproj/locversion.plist$"));

    let rules2 = root
        .get("rules2")
        .and_then(|v| v.as_dictionary())
        .expect("rules2 dict");
    assert!(rules2.contains_key("^.*\\.lproj/locversion.plist$"));
    assert!(
        !rules2.contains_key("^Resources/.*\\.lproj/locversion.plist$"),
        "Shallow iOS bundle must NOT emit macOS ^Resources/ omit rules"
    );
    assert!(
        !rules2.contains_key("^[^/]+$"),
        "Shallow iOS bundle must NOT emit macOS ^[^/]+$ nested rule"
    );

    let files2 = root
        .get("files2")
        .and_then(|v| v.as_dictionary())
        .expect("files2 dict");
    assert!(files2.contains_key("AppIcon60x60@2x.png"));
    assert!(files2.contains_key("en.lproj/Localizable.strings"));
    assert!(!files2.contains_key("Info.plist"));
    assert!(!files2.contains_key("PkgInfo"));
    assert!(!files2.contains_key("en.lproj/locversion.plist"));

    Ok(())
}
