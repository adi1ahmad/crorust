use anyhow::Result;
use crorust_common::identity_keypair::IdentityKeypair;
use crorust_windows::mrm::{MrmPriPackage, MrmPriPackageBuilder};
use crorust_windows::package::block_map::{
    deflate_blocks_sync_flush, MsixBlockMapDescriptor, APPX_BLOCKMAP_XMLNS,
};
use crorust_windows::package::opc::{OpcContentTypesManifest, OPC_CONTENT_TYPES_XMLNS};
use crorust_windows::security::authenticode::strip_der_tlv_header;
use crorust_windows::security::{
    compute_authenticode_envelope, parse_authenticode_signature, AuthenticodeDigests,
};
use crorust_windows::{
    assemble_windows_package, WindowsPackageContainer, WindowsPackageManifestDocument,
    WindowsPackageSpec, WindowsPayloadEntry,
};
use std::io::{Cursor, Read};
use zip::ZipArchive;

#[test]
fn test_msix_xml_root_tags_namespaces_and_blockmap_rules() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let payload_file = dir.path().join("big.bin");
    // 180 KiB compressible payload -> 3 blocks (64K, 64K, 52K), compressed sizes strictly < 65536
    let repetitive: Vec<u8> = b"CRORUST_MSIX_BLOCK_TEST_0123456789ABCDEF"
        .iter()
        .copied()
        .cycle()
        .take(180 * 1024)
        .collect();
    std::fs::write(&payload_file, &repetitive)?;

    let out_msix = dir.path().join("app.msix");
    let manifest = WindowsPackageManifestDocument::default();
    let spec = WindowsPackageSpec {
        manifest: &manifest,
        payload_files: &[WindowsPayloadEntry {
            relative_path: "big.bin".to_string(),
            data: repetitive.clone(),
        }],
        resource_index: None,
        signing_identity: IdentityKeypair::debug_identity(),
        output_path: &out_msix,
    };
    assemble_windows_package(&spec)?;

    let mut zip = ZipArchive::new(std::fs::File::open(&out_msix)?)?;

    // 1. Validate [Content_Types].xml root element & xmlns
    let mut ct_xml = String::new();
    zip.by_name("[Content_Types].xml")?
        .read_to_string(&mut ct_xml)?;
    assert!(ct_xml.starts_with("<?xml "));
    assert!(
        ct_xml.contains(&format!("<Types xmlns=\"{OPC_CONTENT_TYPES_XMLNS}\"")),
        "Invalid [Content_Types].xml root tag: {ct_xml}"
    );
    let parsed_ct: OpcContentTypesManifest = quick_xml::de::from_str(&ct_xml)?;
    assert_eq!(parsed_ct.xmlns, OPC_CONTENT_TYPES_XMLNS);

    // 2. Validate AppxBlockMap.xml root element, xmlns, @LfhSize, exclusion of [Content_Types].xml, and compressed @Size
    let mut bm_xml = String::new();
    zip.by_name("AppxBlockMap.xml")?
        .read_to_string(&mut bm_xml)?;
    assert!(bm_xml.starts_with("<?xml "));
    assert!(
        bm_xml.contains(&format!("<BlockMap xmlns=\"{APPX_BLOCKMAP_XMLNS}\"")),
        "Invalid AppxBlockMap.xml root tag: {bm_xml}"
    );
    assert!(
        !bm_xml.contains("[Content_Types].xml"),
        "[Content_Types].xml MUST NOT appear in AppxBlockMap.xml"
    );

    let parsed_bm: MsixBlockMapDescriptor = quick_xml::de::from_str(&bm_xml)?;
    let big_entry = parsed_bm
        .files
        .iter()
        .find(|f| f.name == "big.bin")
        .expect("big.bin must be in AppxBlockMap.xml");
    assert_eq!(big_entry.size, repetitive.len() as u64);
    assert_eq!(big_entry.lfh_size, 30 + "big.bin".len() as u32);
    assert_eq!(big_entry.blocks.len(), 3);
    for blk in &big_entry.blocks {
        let comp_sz = blk.size.expect("Compressed block must record @Size");
        assert!(
            comp_sz > 0 && comp_sz < 65536,
            "Compressed block @Size ({comp_sz}) must be compressed length, not uncompressed 65536"
        );
    }

    // 3. Verify Z_SYNC_FLUSH stream inflates cleanly back to exact input bytes
    let mut extracted = Vec::new();
    zip.by_name("big.bin")?.read_to_end(&mut extracted)?;
    assert_eq!(extracted, repetitive);

    // 4. Verify deflate_blocks_sync_flush directly
    let (deflated, _, blocks) = deflate_blocks_sync_flush(&repetitive)?;
    let total_block_sum: u64 = blocks.iter().map(|b| b.size.unwrap()).sum();
    assert_eq!(total_block_sum, deflated.len() as u64);

    // 5. Verify Authenticode P7X signature parses, passes MessageDigest check, and
    //    that AXCD hashes strictly the pre-signature Central Directory bytes (excluding EOCD).
    let mut p7x = Vec::new();
    zip.by_name("AppxSignature.p7x")?.read_to_end(&mut p7x)?;
    let digests = parse_authenticode_signature(&p7x)?;
    assert_ne!(digests.axbm, [0u8; 32]);
    assert_ne!(digests.axct, [0u8; 32]);

    {
        use sha2::{Digest, Sha256};
        let raw_msix = std::fs::read(&out_msix)?;
        let mut cur = Cursor::new(raw_msix.as_slice());
        let loc = crorust_common::CentralDirectoryLocator::new(&mut cur)?;
        let cd_slice = &raw_msix[loc.cd_start as usize..loc.cde_start as usize];
        // The final CD record is AppxSignature.p7x; its CD header starts with PK\x01\x02
        // and ends at loc.cde_start (46 bytes fixed header + "AppxSignature.p7x".len()).
        let sig_cd_len = 46 + "AppxSignature.p7x".len();
        let pre_sig_cd = &cd_slice[..cd_slice.len() - sig_cd_len];
        let expected_axcd: [u8; 32] = Sha256::digest(pre_sig_cd).into();
        assert_eq!(
            digests.axcd, expected_axcd,
            "AXCD must hash strictly pre-signature Central Directory bytes (excluding EOCD)"
        );
    }

    Ok(())
}

#[test]
fn test_authenticode_detects_tampered_spc_indirect_data() -> Result<()> {
    let signer = IdentityKeypair::debug_identity();
    let digests = AuthenticodeDigests {
        axpc: [0x11; 32],
        axcd: [0x22; 32],
        axct: [0x33; 32],
        axbm: [0x44; 32],
        axci: None,
    };
    assert_eq!(
        digests.encode_spc_payload().len(),
        148,
        "APPX SPC payload must be 148 bytes (omitting AXCI) when CodeIntegrity.cat is absent"
    );
    let p7x = compute_authenticode_envelope(signer, &digests)?;
    let parsed = parse_authenticode_signature(&p7x)?;
    assert_eq!(parsed, digests);

    // Flip a byte inside the AXPC digest embedded in SpcIndirectDataContent
    // without touching signed_attrs or the RSA signature!
    let mut tampered = p7x.clone();
    let needle = [0x11u8; 32];
    let pos = tampered
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("AXPC digest bytes should be present in P7X");
    tampered[pos] ^= 0xff;

    let err = parse_authenticode_signature(&tampered).unwrap_err();
    assert!(
        err.to_string().contains("MessageDigest"),
        "Expected MessageDigest mismatch error, got: {err}"
    );
    Ok(())
}

#[test]
fn test_mrm_pri_v2_binary_header_sections_and_trailer() -> Result<()> {
    let mut builder = MrmPriPackageBuilder::new("MyApp");
    // Passing "Files/Assets" should normalize cleanly to "Files/Assets/Logo.png" (not "Files/Files/Assets/...")
    builder.add_asset_scale_variants(
        "Files/Assets",
        "Logo.png",
        &[
            (100, "Assets\\Logo.scale-100.png".to_string()),
            (200, "Assets\\Logo.scale-200.png".to_string()),
        ],
    );
    let pri = builder.finish()?;
    assert!(pri.resources.contains_key("Files/Assets/Logo.png"));
    assert!(!pri.resources.contains_key("Files/Files/Assets/Logo.png"));

    let mut bytes = Vec::new();
    pri.write(&mut bytes)?;

    assert_eq!(&bytes[0..8], b"mrm_pri2");
    assert_eq!(u16::from_le_bytes([bytes[24], bytes[25]]), 5);
    for section_tag in [
        b"[mrm_pridescex] ",
        b"[mrm_hschemaex] ",
        b"[mrm_decn_info] ",
        b"[mrm_res_map2_] ",
        b"[mrm_dataitem]  ",
    ] {
        assert!(
            bytes.windows(16).any(|w| w == section_tag),
            "Missing MRM PRI v2 section {:?}",
            std::str::from_utf8(section_tag)
        );
    }
    let trailer_magic = u32::from_le_bytes(bytes[bytes.len() - 16..bytes.len() - 12].try_into()?);
    assert_eq!(trailer_magic, 0xDEFF_FADE);
    assert_eq!(&bytes[bytes.len() - 8..], b"mrm_pri2");

    let roundtrip = MrmPriPackage::read(&mut Cursor::new(&bytes))?;
    assert_eq!(roundtrip, pri);
    Ok(())
}

#[test]
fn test_default_msix_omits_experimental_resources_pri() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let assets_dir = dir.path().join("assets");
    std::fs::create_dir_all(&assets_dir)?;
    std::fs::write(assets_dir.join("logo.png"), b"PNGDATA")?;

    let out_msix = dir.path().join("no_pri.msix");
    let mut container = WindowsPackageContainer::new(
        out_msix.clone(),
        WindowsPackageManifestDocument::default(),
        true,
    )?;
    container.add_assets_dir(&assets_dir, std::path::Path::new("Assets"))?;
    container.finalize_package(None)?;

    let mut zip = ZipArchive::new(std::fs::File::open(&out_msix)?)?;
    assert!(
        zip.by_name("resources.pri").is_err(),
        "Default MSIX must omit non-spec resources.pri unless explicitly added or opted-in"
    );
    assert!(zip.by_name("Assets/logo.png").is_ok());
    Ok(())
}

#[test]
fn test_mrm_pri_read_rejects_malformed_and_truncated_inputs() -> Result<()> {
    // 1. Truncated buffer
    assert!(MrmPriPackage::read(&mut Cursor::new(b"mrm_pri2")).is_err());

    // 2. Valid PRI with corrupted out-of-bounds dataitem offset
    let mut builder = MrmPriPackageBuilder::new("BoundsApp");
    builder.add_asset_scale_variants(
        "Assets",
        "Icon.png",
        &[(100, "Assets\\Icon.scale-100.png".to_string())],
    );
    let pri = builder.finish()?;
    let mut bytes = Vec::new();
    pri.write(&mut bytes)?;

    // Locate [mrm_dataitem] section header (after TOC) and corrupt its first span offset
    let tag = b"[mrm_dataitem]  ";
    let first_pos = bytes.windows(16).position(|w| w == tag).expect("TOC tag");
    let data_pos = bytes[first_pos + 16..]
        .windows(16)
        .position(|w| w == tag)
        .map(|p| p + first_pos + 16)
        .expect("Section header tag");
    // Payload starts 32 bytes after section header tag; num_items is 4 bytes, then off (u32), len (u32)
    let off_pos = data_pos + 32 + 4;
    bytes[off_pos..off_pos + 4].copy_from_slice(&0xFFFF_0000u32.to_le_bytes());

    assert!(
        MrmPriPackage::read(&mut Cursor::new(&bytes)).is_err(),
        "Corrupted dataitem offset must return Err rather than panicking"
    );
    Ok(())
}

#[test]
fn test_strip_der_tlv_header_matrix() -> Result<()> {
    // Short form (< 128)
    let short = vec![0x30, 0x03, 0x01, 0x02, 0x03];
    assert_eq!(strip_der_tlv_header(&short)?, &[0x01, 0x02, 0x03]);

    // 1-byte long form (128..=255)
    let mut long1 = vec![0x30, 0x81, 0x80];
    long1.extend(std::iter::repeat_n(0xAA, 128));
    assert_eq!(strip_der_tlv_header(&long1)?.len(), 128);

    // 2-byte long form (>= 256)
    let mut long2 = vec![0x30, 0x82, 0x01, 0x04];
    long2.extend(std::iter::repeat_n(0xBB, 260));
    assert_eq!(strip_der_tlv_header(&long2)?.len(), 260);

    // Wrong tag (0x31 SET instead of 0x30 SEQUENCE)
    assert!(strip_der_tlv_header(&[0x31, 0x01, 0x00]).is_err());

    // Non-minimal length: 0x81 0x05 fits in short form
    assert!(strip_der_tlv_header(&[0x30, 0x81, 0x05, 1, 2, 3, 4, 5]).is_err());

    // Non-minimal length: leading 0x00 byte in 0x82 0x00 0x80
    let mut leading_zero = vec![0x30, 0x82, 0x00, 0x80];
    leading_zero.extend(std::iter::repeat_n(0xCC, 128));
    assert!(strip_der_tlv_header(&leading_zero).is_err());

    Ok(())
}

#[test]
fn test_deflate_blocks_sync_flush_edge_cases() -> Result<()> {
    // 0-byte empty payload
    let (empty_deflated, empty_crc, empty_blocks) = deflate_blocks_sync_flush(&[])?;
    assert!(!empty_deflated.is_empty());
    assert_eq!(empty_crc, 0);
    assert!(empty_blocks.is_empty());

    // Exact 65536-byte (1-block) payload
    let exact_block = vec![0x5Au8; 65536];
    let (deflated, _, blocks) = deflate_blocks_sync_flush(&exact_block)?;
    assert_eq!(blocks.len(), 1);
    assert_eq!(blocks[0].size, Some(deflated.len() as u64));

    let mut inflated = Vec::new();
    flate2::read::DeflateDecoder::new(deflated.as_slice()).read_to_end(&mut inflated)?;
    assert_eq!(inflated, exact_block);
    Ok(())
}

#[test]
fn test_windows_manifest_denies_unknown_fields() {
    let valid_toml = r#"
        [identity]
        name = "com.example.app"
    "#;
    let ok: Result<WindowsPackageManifestDocument, _> = toml::from_str(valid_toml);
    assert!(
        ok.is_ok(),
        "valid baseline Windows manifest must parse: {ok:?}"
    );

    let invalid_toml = r#"
        unknown_field = "bad"
    "#;
    let err = toml::from_str::<WindowsPackageManifestDocument>(invalid_toml)
        .expect_err("WindowsPackageManifestDocument must reject unknown fields");
    assert!(
        err.to_string().contains("unknown_field"),
        "expected error to name `unknown_field`, got: {err}"
    );
}

#[test]
fn test_repackage_binaries_and_resign_preserves_msix_conformance() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let msix_path = dir.path().join("repack.msix");

    let initial_payload = vec![0x41u8; 70 * 1024];
    let spec = WindowsPackageSpec {
        manifest: &WindowsPackageManifestDocument::default(),
        payload_files: &[WindowsPayloadEntry {
            relative_path: "app.exe".to_string(),
            data: initial_payload,
        }],
        resource_index: None,
        signing_identity: IdentityKeypair::debug_identity(),
        output_path: &msix_path,
    };
    assemble_windows_package(&spec)?;

    let updated_exe = dir.path().join("updated_app.exe");
    let updated_payload: Vec<u8> = b"UPDATED_APP_BINARY_CONTENT_123456"
        .iter()
        .copied()
        .cycle()
        .take(140 * 1024)
        .collect();
    std::fs::write(&updated_exe, &updated_payload)?;

    WindowsPackageContainer::repackage_binaries(
        &msix_path,
        &[(&updated_exe, "app.exe".to_string())],
        None,
        true,
    )?;

    let mut zip = ZipArchive::new(std::fs::File::open(&msix_path)?)?;
    let mut bm_xml = String::new();
    zip.by_name("AppxBlockMap.xml")?
        .read_to_string(&mut bm_xml)?;
    assert!(
        !bm_xml.contains("[Content_Types].xml"),
        "[Content_Types].xml must remain excluded after repackage"
    );
    let parsed_bm: MsixBlockMapDescriptor = quick_xml::de::from_str(&bm_xml)?;
    let app_entry = parsed_bm
        .files
        .iter()
        .find(|f| f.name == "app.exe")
        .expect("app.exe must be in repacked AppxBlockMap.xml");
    assert_eq!(app_entry.size, updated_payload.len() as u64);
    assert_eq!(app_entry.lfh_size, 30 + "app.exe".len() as u32);
    assert_eq!(app_entry.blocks.len(), 3);
    for blk in &app_entry.blocks {
        let comp = blk.size.expect("repacked compressed block must have @Size");
        assert!(comp > 0 && comp < 65536);
    }

    let mut extracted = Vec::new();
    zip.by_name("app.exe")?.read_to_end(&mut extracted)?;
    assert_eq!(extracted, updated_payload);

    let mut p7x = Vec::new();
    zip.by_name("AppxSignature.p7x")?.read_to_end(&mut p7x)?;
    parse_authenticode_signature(&p7x)?;

    Ok(())
}

#[test]
fn test_msix_add_data_and_repackage_normalize_relative_and_backslash_paths() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let msix_path = dir.path().join("norm_test.msix");
    let mut pkg = WindowsPackageContainer::new(
        msix_path.clone(),
        WindowsPackageManifestDocument::default(),
        true,
    )?;
    pkg.add_data(
        std::path::Path::new("./Assets/icon.png"),
        b"PNG_DATA",
        crorust_common::ArchiveEntryOptions::Compressed,
    )?;
    pkg.add_data(
        std::path::Path::new("Assets/app.dll"),
        b"OLD_DLL",
        crorust_common::ArchiveEntryOptions::Compressed,
    )?;
    pkg.finalize_package(None)?;

    let mut zip = ZipArchive::new(std::fs::File::open(&msix_path)?)?;
    let mut bm_xml = String::new();
    zip.by_name("AppxBlockMap.xml")?
        .read_to_string(&mut bm_xml)?;
    let parsed_bm: MsixBlockMapDescriptor = quick_xml::de::from_str(&bm_xml)?;
    assert!(
        parsed_bm.files.iter().any(|f| f.name == r"Assets\icon.png"),
        "BlockMap must record normalized Assets\\icon.png, got: {:?}",
        parsed_bm.files.iter().map(|f| &f.name).collect::<Vec<_>>()
    );
    drop(zip);

    let new_dll = dir.path().join("new_app.dll");
    std::fs::write(&new_dll, b"NEW_DLL")?;
    WindowsPackageContainer::repackage_binaries(
        &msix_path,
        &[(&new_dll, r"Assets\app.dll".to_string())],
        None,
        true,
    )?;

    let mut zip2 = ZipArchive::new(std::fs::File::open(&msix_path)?)?;
    let dll_count = (0..zip2.len())
        .filter(|&i| zip2.by_index_raw(i).unwrap().name() == "Assets/app.dll")
        .count();
    assert_eq!(
        dll_count, 1,
        "repackage_binaries must not duplicate backslash-named entries"
    );
    let mut extracted = Vec::new();
    zip2.by_name("Assets/app.dll")?
        .read_to_end(&mut extracted)?;
    assert_eq!(extracted, b"NEW_DLL");
    Ok(())
}

#[test]
fn test_authenticode_uses_rsa_encryption_oid_and_rejects_parent_pkcs1_arc() -> Result<()> {
    let digests = AuthenticodeDigests {
        axpc: [0x11; 32],
        axcd: [0x22; 32],
        axct: [0x33; 32],
        axbm: [0x44; 32],
        axci: Some([0x55; 32]),
    };
    assert_eq!(digests.encode_spc_payload().len(), 184);
    let p7x = crorust_windows::security::authenticode::compute_authenticode_envelope(
        crorust_common::identity_keypair::IdentityKeypair::debug_identity(),
        &digests,
    )?;

    // Valid signature passes and uses 1.2.840.113549.1.1.1 (rsaEncryption)
    parse_authenticode_signature(&p7x)?;

    let info: rasn_cms::ContentInfo = rasn::der::decode(&p7x[4..]).unwrap();
    let mut signed_data: rasn_cms::pkcs7_compat::SignedData =
        rasn::der::decode(info.content.as_bytes()).unwrap();
    let mut signer = signed_data.signer_infos.iter().next().unwrap().clone();
    assert_eq!(
        signer.signature_algorithm.algorithm,
        rasn::types::ObjectIdentifier::from(rasn::types::Oid::ISO_MEMBER_BODY_US_RSADSI_PKCS1_RSA),
        "AppxSignature.p7x must use rsaEncryption OID (1.2.840.113549.1.1.1)"
    );

    // Mutating to parent PKCS#1 arc (1.2.840.113549.1.1) must be rejected
    signer.signature_algorithm.algorithm =
        rasn::types::ObjectIdentifier::from(rasn::types::Oid::ISO_MEMBER_BODY_US_RSADSI_PKCS1);
    let mut bad_signers = rasn::types::SetOf::default();
    bad_signers.insert(signer);
    signed_data.signer_infos = bad_signers;
    let bad_sd_der = rasn::der::encode(&signed_data).unwrap();
    let bad_ci = rasn_cms::ContentInfo {
        content_type: info.content_type,
        content: rasn::types::Any::new(bad_sd_der),
    };
    let mut bad_p7x = p7x[..4].to_vec();
    bad_p7x.extend_from_slice(&rasn::der::encode(&bad_ci).unwrap());
    assert!(
        parse_authenticode_signature(&bad_p7x).is_err(),
        "parse_authenticode_signature must reject parent PKCS#1 arc OID"
    );
    Ok(())
}

#[test]
fn test_opc_registers_override_for_extensionless_files() {
    let mut builder = crorust_windows::package::opc::OpcContentTypesBuilder::new();
    builder.register_path(std::path::Path::new("Assets/LICENSE"));
    builder.register_path(std::path::Path::new("Assets\\README"));
    let manifest = builder.finish();
    let xml = quick_xml::se::to_string(&manifest).expect("serialize OPC content types");
    assert!(
        xml.contains(r#"PartName="/Assets/LICENSE""#),
        "Extensionless file must be registered as an OPC <Override>, got: {xml}"
    );
    assert!(
        xml.contains(r#"PartName="/Assets/README""#),
        "Windows-separator extensionless file must normalize to forward slashes, got: {xml}"
    );
}

#[test]
fn test_embed_application_icon_writes_unqualified_assets_for_pri_free_msix() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let icon_path = dir.path().join("icon.png");
    let img = image::RgbaImage::from_pixel(512, 512, image::Rgba([0x22, 0x88, 0xcc, 0xff]));
    img.save(&icon_path)?;

    let msix_path = dir.path().join("icons.msix");
    let mut pkg = WindowsPackageContainer::new(
        msix_path.clone(),
        WindowsPackageManifestDocument::default(),
        true,
    )?;
    pkg.embed_application_icon(&icon_path)?;
    pkg.finalize_package(None)?;

    let mut zip = ZipArchive::new(std::fs::File::open(&msix_path)?)?;
    assert!(
        zip.by_name("resources.pri").is_err(),
        "default MSIX must omit experimental resources.pri"
    );
    for slot in ["StoreLogo", "Square150x150Logo", "Square44x44Logo"] {
        assert!(
            zip.by_name(&format!("Assets/{slot}.png")).is_ok(),
            "PRI-free MSIX must include unqualified Assets/{slot}.png"
        );
        assert!(
            zip.by_name(&format!("Assets/{slot}.scale-100.png")).is_ok(),
            "MSIX must also include Assets/{slot}.scale-100.png"
        );
    }
    Ok(())
}

#[test]
fn test_finalize_package_sets_publisher_dn_matching_signer_and_embeds_fallback_logos() -> Result<()>
{
    let dir = tempfile::tempdir()?;
    let msix_path = dir.path().join("auto_publisher_and_logos.msix");

    let mut manifest = WindowsPackageManifestDocument::default();
    manifest.identity.name = Some("com.crorust.test".to_string());
    manifest.identity.version = Some("0.1.0.0".to_string());
    manifest.identity.processor_architecture = Some("x64".to_string());
    manifest.properties.display_name = Some("TestApp".to_string());
    manifest.properties.publisher_display_name = Some("CroRust".to_string());
    manifest.properties.logo = Some(r"Assets\StoreLogo.png".to_string());
    manifest
        .applications
        .application
        .push(crorust_windows::ManifestApplicationEntry {
            id: Some("App".to_string()),
            executable: Some("test-app.exe".to_string()),
            entry_point: Some("Windows.FullTrustApplication".to_string()),
            visual_elements: Some(crorust_windows::ManifestVisualElements {
                display_name: Some("TestApp".to_string()),
                description: Some("TestApp".to_string()),
                background_color: Some("transparent".to_string()),
                square_150x150_logo: Some(r"Assets\Square150x150Logo.png".to_string()),
                square_44x44_logo: Some(r"Assets\Square44x44Logo.png".to_string()),
            }),
        });

    let mut pkg = WindowsPackageContainer::new(msix_path.clone(), manifest, true)?;
    pkg.add_data(
        std::path::Path::new("test-app.exe"),
        b"MZ-fake-pe",
        crorust_common::ArchiveEntryOptions::Compressed,
    )?;
    pkg.finalize_package(None)?;

    let mut zip = ZipArchive::new(std::fs::File::open(&msix_path)?)?;
    let mut manifest_xml = String::new();
    zip.by_name("AppxManifest.xml")?
        .read_to_string(&mut manifest_xml)?;
    assert!(
        manifest_xml.contains(r#"IgnorableNamespaces="uap rescap""#),
        "AppxManifest.xml missing IgnorableNamespaces: {manifest_xml}"
    );
    assert!(
        manifest_xml
            .contains(r#"Publisher="CN=CroRust Debug Certificate, O=CroRust Development, C=US""#),
        "AppxManifest.xml Identity/@Publisher must match built-in debug cert Subject DN: {manifest_xml}"
    );

    for rel in [
        "Assets/StoreLogo.png",
        "Assets/Square150x150Logo.png",
        "Assets/Square44x44Logo.png",
    ] {
        let mut bytes = Vec::new();
        zip.by_name(rel)?.read_to_end(&mut bytes)?;
        assert!(
            bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]),
            "Fallback logo `{rel}` must be a valid PNG"
        );
    }

    let mut p7x = Vec::new();
    zip.by_name("AppxSignature.p7x")?.read_to_end(&mut p7x)?;
    assert_eq!(&p7x[..4], b"PKCX");
    Ok(())
}
