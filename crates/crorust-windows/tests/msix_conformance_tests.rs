use anyhow::Result;
use crorust_common::identity_keypair::IdentityKeypair;
#[cfg(feature = "experimental-mrm")]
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
    //    that the archive emits the 98-byte ZIP64 EOCD tail + version_made_by=0x002d
    //    and hashes pre-signature CD + pre-signature ZIP64 EOCD tail into AXCD
    //    (matching Windows AppxSip.dll).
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
        assert!(
            loc.is_zip64,
            "MSIX archive must emit ZIP64 EOCD tail required by Windows AppxSip.dll"
        );
        let z64_start = loc
            .zip64_eocd_start
            .expect("ZIP64 EOCD offset must be present") as usize;
        let cd_start = loc.cd_start as usize;
        let cd_end = cd_start + loc.cd_size as usize;
        assert_eq!(
            cd_end, z64_start,
            "No gap allowed between CD and ZIP64 EOCD"
        );

        let cd_slice = &raw_msix[cd_start..cd_end];
        // Every CDH must carry version_made_by = 0x002d (ZIP 4.5).
        let mut pos = 0usize;
        while pos < cd_slice.len() {
            assert_eq!(&cd_slice[pos..pos + 4], b"PK\x01\x02");
            let vmade = u16::from_le_bytes(cd_slice[pos + 4..pos + 6].try_into()?);
            assert_eq!(
                vmade, 0x002d,
                "MSIX CDH version_made_by must be 0x002d for Windows AppxSip.dll"
            );
            let nlen = u16::from_le_bytes(cd_slice[pos + 28..pos + 30].try_into()?) as usize;
            let elen = u16::from_le_bytes(cd_slice[pos + 30..pos + 32].try_into()?) as usize;
            let clen = u16::from_le_bytes(cd_slice[pos + 32..pos + 34].try_into()?) as usize;
            pos += 46 + nlen + elen + clen;
        }

        // The final CD record is AppxSignature.p7x; its CD header starts with PK\x01\x02
        // and ends at cd_end (46 bytes fixed header + "AppxSignature.p7x".len()).
        let sig_cd_len = 46 + "AppxSignature.p7x".len();
        let pre_sig_cd = &cd_slice[..cd_slice.len() - sig_cd_len];
        let sig_cd_header = &cd_slice[cd_slice.len() - sig_cd_len..];
        let pre_sig_cd_start = u64::from(u32::from_le_bytes(sig_cd_header[42..46].try_into()?));

        let locator_start = loc.cde_start as usize - 20;
        let z64_eocd = &raw_msix[z64_start..locator_start];
        assert_eq!(z64_eocd.len(), 56);
        assert_eq!(u16::from_le_bytes(z64_eocd[12..14].try_into()?), 0x002d);
        assert_eq!(u16::from_le_bytes(z64_eocd[14..16].try_into()?), 0x002d);
        let total_entries = u64::from_le_bytes(z64_eocd[32..40].try_into()?);
        let pre_sig_entries = total_entries - 1;

        let eocd = &raw_msix[loc.cde_start as usize..];
        assert_eq!(eocd.len(), 22);
        assert_eq!(u16::from_le_bytes(eocd[8..10].try_into()?), u16::MAX);
        assert_eq!(u16::from_le_bytes(eocd[10..12].try_into()?), u16::MAX);
        assert_eq!(u32::from_le_bytes(eocd[12..16].try_into()?), u32::MAX);
        assert_eq!(u32::from_le_bytes(eocd[16..20].try_into()?), u32::MAX);

        let mut pre_z64_eocd = z64_eocd.to_vec();
        pre_z64_eocd[24..32].copy_from_slice(&pre_sig_entries.to_le_bytes());
        pre_z64_eocd[32..40].copy_from_slice(&pre_sig_entries.to_le_bytes());
        pre_z64_eocd[40..48].copy_from_slice(&(pre_sig_cd.len() as u64).to_le_bytes());
        pre_z64_eocd[48..56].copy_from_slice(&pre_sig_cd_start.to_le_bytes());

        let mut pre_z64_locator = raw_msix[locator_start..loc.cde_start as usize].to_vec();
        let pre_z64_off = pre_sig_cd_start + pre_sig_cd.len() as u64;
        pre_z64_locator[8..16].copy_from_slice(&pre_z64_off.to_le_bytes());

        let mut hasher = Sha256::new();
        hasher.update(pre_sig_cd);
        hasher.update(&pre_z64_eocd);
        hasher.update(&pre_z64_locator);
        hasher.update(eocd);
        let expected_axcd: [u8; 32] = hasher.finalize().into();
        assert_eq!(
            digests.axcd, expected_axcd,
            "AXCD must hash pre-signature Central Directory bytes + 98-byte pre-signature ZIP64 EOCD tail"
        );
    }

    Ok(())
}

#[test]
fn test_authenticode_detects_tampered_spc_indirect_data() -> Result<()> {
    let signer = IdentityKeypair::debug_identity();
    let digests = AuthenticodeDigests {
        algorithm: crorust_windows::MsixDigestAlgorithm::Sha256,
        axpc: [0x11; 32].to_vec(),
        axcd: [0x22; 32].to_vec(),
        axct: [0x33; 32].to_vec(),
        axbm: [0x44; 32].to_vec(),
        axci: None,
    };
    assert_eq!(
        digests.encode_spc_payload()?.len(),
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
        format!("{err:#}")
            .to_ascii_lowercase()
            .contains("messagedigest"),
        "Expected MessageDigest mismatch error, got: {err}"
    );
    Ok(())
}

#[cfg(feature = "experimental-mrm")]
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

#[cfg(feature = "experimental-mrm")]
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
        .filter(|&i| zip2.by_index_raw(i).unwrap().name().unwrap() == "Assets/app.dll")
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
        algorithm: crorust_windows::MsixDigestAlgorithm::Sha256,
        axpc: [0x11; 32].to_vec(),
        axcd: [0x22; 32].to_vec(),
        axct: [0x33; 32].to_vec(),
        axbm: [0x44; 32].to_vec(),
        axci: Some([0x55; 32].to_vec()),
    };
    assert_eq!(digests.encode_spc_payload()?.len(), 184);
    let p7x = crorust_windows::security::authenticode::compute_authenticode_envelope(
        crorust_common::identity_keypair::IdentityKeypair::debug_identity(),
        &digests,
    )?;

    // Valid signature passes and uses 1.2.840.113549.1.1.1 (rsaEncryption)
    parse_authenticode_signature(&p7x)?;

    let info: rasn_cms::ContentInfo = rasn::der::decode(&p7x[4..]).unwrap();
    let mut signed_data: rasn_cms::pkcs7_compat::SignedData =
        rasn::der::decode(info.content.as_bytes()).unwrap();
    assert_eq!(
        signed_data.version,
        rasn::types::Integer::from(1),
        "AppxSignature.p7x PKCS#7 SignedData.version must be 1 for Windows AppxSip.dll / MakeAppx"
    );
    let mut signer = signed_data
        .signer_infos
        .to_vec()
        .into_iter()
        .next()
        .unwrap()
        .clone();
    assert_eq!(
        signer.signature_algorithm.algorithm,
        rasn::types::ObjectIdentifier::from(rasn::types::Oid::ISO_MEMBER_BODY_US_RSADSI_PKCS1_RSA),
        "AppxSignature.p7x must use rsaEncryption OID (1.2.840.113549.1.1.1)"
    );

    // Mutating to parent PKCS#1 arc (1.2.840.113549.1.1) must be rejected
    signer.signature_algorithm.algorithm =
        rasn::types::ObjectIdentifier::from(rasn::types::Oid::ISO_MEMBER_BODY_US_RSADSI_PKCS1);
    signed_data.signer_infos = rasn::types::SetOf::from_vec(vec![signer]);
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

#[test]
fn test_format_windows_x500_rdn_value_quotes_commas_and_spaces() {
    use crorust_windows::format_windows_x500_rdn_value;
    assert_eq!(format_windows_x500_rdn_value("Acme Corp"), "Acme Corp");
    assert_eq!(
        format_windows_x500_rdn_value("Acme, Inc."),
        "\"Acme, Inc.\""
    );
    assert_eq!(format_windows_x500_rdn_value(" Leading"), "\" Leading\"");
    assert_eq!(
        format_windows_x500_rdn_value("Say \"Hi\""),
        "\"Say \"\"Hi\"\"\""
    );
}

#[test]
fn test_publisher_mismatch_rejected_before_signing() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let msix_path = dir.path().join("bad_pub.msix");
    let mut manifest = WindowsPackageManifestDocument::default();
    manifest.identity.name = Some("BadPub.App".into());
    manifest.identity.publisher = Some("CN=Wrong Publisher, O=Evil Corp, C=US".into());
    manifest.identity.version = Some("1.0.0.0".into());

    let mut pkg = WindowsPackageContainer::new(msix_path, manifest, true)?;
    pkg.add_data(
        std::path::Path::new("app.exe"),
        b"MZ-test",
        crorust_common::ArchiveEntryOptions::Compressed,
    )?;
    let err = pkg
        .finalize_package(None)
        .expect_err("Mismatched Identity/@Publisher must fail before signing");
    assert!(
        err.to_string().contains("0x80073CF0"),
        "unexpected error: {err}"
    );
    Ok(())
}

#[test]
fn test_ecdsa_p384_msix_end_to_end_sha384_and_mismatch_fail_fast() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let p384_signer = IdentityKeypair::test_ecdsa_p384_identity();

    // 1. Passing P-384 signer to a SHA-256 container must fail fast
    let bad_path = dir.path().join("mismatch.msix");
    let mut manifest = WindowsPackageManifestDocument::default();
    manifest.identity.name = Some("P384.App".into());
    manifest.identity.version = Some("1.0.0.0".into());
    let mut bad_pkg = WindowsPackageContainer::new(bad_path, manifest.clone(), true)?;
    bad_pkg.add_data(
        std::path::Path::new("app.exe"),
        b"MZ-p384",
        crorust_common::ArchiveEntryOptions::Compressed,
    )?;
    let err = bad_pkg
        .finalize_package(Some(p384_signer.clone()))
        .expect_err("P-384 signer on SHA-256 container must fail fast");
    assert!(
        err.to_string().contains("HashMethod mismatch"),
        "unexpected error: {err}"
    );

    // 2. Building with MsixDigestAlgorithm::Sha384 succeeds end-to-end with xmldsig-more#sha384 & 48B digests
    let good_path = dir.path().join("p384_ok.msix");
    let mut pkg = WindowsPackageContainer::new_with_algorithm(
        good_path.clone(),
        manifest,
        true,
        crorust_windows::MsixDigestAlgorithm::Sha384,
    )?;
    pkg.add_data(
        std::path::Path::new("app.exe"),
        b"MZ-p384-valid",
        crorust_common::ArchiveEntryOptions::Compressed,
    )?;
    pkg.finalize_package(Some(p384_signer))?;

    let mut zip = ZipArchive::new(std::fs::File::open(&good_path)?)?;
    let mut bm_xml = String::new();
    zip.by_name("AppxBlockMap.xml")?
        .read_to_string(&mut bm_xml)?;
    assert!(
        bm_xml.contains(crorust_windows::SHA384_HASH_METHOD),
        "AppxBlockMap.xml must declare xmldsig-more#sha384: {bm_xml}"
    );

    let digests = crorust_windows::read_p7x_from_archive(&good_path)?;
    assert_eq!(
        digests.algorithm,
        crorust_windows::MsixDigestAlgorithm::Sha384
    );
    assert_eq!(digests.axpc.len(), 48);
    assert_eq!(digests.axcd.len(), 48);
    assert_eq!(digests.axct.len(), 48);
    assert_eq!(digests.axbm.len(), 48);
    Ok(())
}

#[test]
fn test_authenticode_mock_rfc3161_timestamp_attaches_ms_countersign_oid() -> Result<()> {
    let signer = IdentityKeypair::debug_identity();
    let digests = AuthenticodeDigests {
        algorithm: crorust_windows::MsixDigestAlgorithm::Sha256,
        axpc: [0x11; 32].to_vec(),
        axcd: [0x22; 32].to_vec(),
        axct: [0x33; 32].to_vec(),
        axbm: [0x44; 32].to_vec(),
        axci: None,
    };

    // Offline mock TSA: parses incoming TimeStampReq (version, messageImprint, nonce, certReq)
    // and returns a real DER TimeStampResp containing a signed TSTInfo with matching imprint & nonce.
    let tsa_signer = IdentityKeypair::debug_identity();
    let mut mock_tsa = |req_der: &[u8]| -> Result<Vec<u8>> {
        fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            if body.len() < 128 {
                out.push(body.len() as u8);
            } else if body.len() < 256 {
                out.push(0x81);
                out.push(body.len() as u8);
            } else {
                out.push(0x82);
                out.extend_from_slice(&(body.len() as u16).to_be_bytes());
            }
            out.extend_from_slice(body);
            out
        }
        fn split_tlv(input: &[u8]) -> (&[u8], &[u8]) {
            let lb = input[1];
            let (h, v) = if lb & 0x80 == 0 {
                (2, lb as usize)
            } else {
                let n = (lb & 0x7f) as usize;
                let mut l = 0usize;
                for &b in &input[2..2 + n] {
                    l = (l << 8) | (b as usize);
                }
                (2 + n, l)
            };
            (&input[..h + v], &input[h + v..])
        }

        let req_body = crorust_common::crypto::cms::strip_der_tlv_header(req_der)?;
        let (_ver, rest) = split_tlv(req_body);
        let (msg_imprint_tlv, rest) = split_tlv(rest);
        let (nonce_tlv, _rest) = split_tlv(rest);

        // TSTInfo ::= SEQUENCE { version(1), policy OID(1.2.3.4), messageImprint, serialNumber(1), genTime, nonce }
        let mut tst_info_body = Vec::new();
        tst_info_body.extend_from_slice(&[0x02, 0x01, 0x01]); // version = 1
        tst_info_body.extend_from_slice(&[0x06, 0x03, 0x2a, 0x03, 0x04]); // policy OID 1.2.3.4
        tst_info_body.extend_from_slice(msg_imprint_tlv);
        tst_info_body.extend_from_slice(&[0x02, 0x01, 0x01]); // serialNumber = 1
        tst_info_body.extend_from_slice(&der_tlv(0x18, b"20260101000000Z")); // GeneralizedTime
        tst_info_body.extend_from_slice(nonce_tlv);
        let tst_info_der = der_tlv(0x30, &tst_info_body);

        // Wrap TSTInfo in CMS SignedData (id-ct-TSTInfo = 1.2.840.113549.1.9.16.1.4)
        let tst_cms = crorust_common::crypto::cms::CmsSignedDataBuilder {
            signer: tsa_signer,
            algorithm:
                crorust_common::crypto::identity_keypair::SigningKeyAlgorithm::RsaPkcs1v15Sha256,
            content_type_oid: &[1, 2, 840, 113549, 1, 9, 16, 1, 4],
            content_mode: crorust_common::crypto::cms::CmsContentMode::AttachedRfc5652OctetString {
                data: &tst_info_der,
            },
            rsa_oid_mode: crorust_common::crypto::cms::RsaCmsSigOidMode::Sha256WithRsa,
            extra_signed_attrs: Vec::new(),
            timestamp_attr_oid: None,
        }
        .build_der(None)?;

        // TimeStampResp ::= SEQUENCE { status PKIStatusInfo(0), timeStampToken ContentInfo }
        let mut resp_body = vec![0x30, 0x03, 0x02, 0x01, 0x00];
        resp_body.extend_from_slice(&tst_cms);
        Ok(der_tlv(0x30, &resp_body))
    };

    let p7x = crorust_windows::compute_authenticode_envelope_with_tsa(
        signer,
        &digests,
        Some(&mut mock_tsa),
    )?;
    let parsed = parse_authenticode_signature(&p7x)?;
    assert_eq!(parsed, digests);

    // Verify Microsoft szOID_RFC3161_counterSign (1.3.6.1.4.1.311.3.3.1) DER bytes are present
    let ms_rfc3161_oid_der = [
        0x06u8, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x03, 0x03, 0x01,
    ];
    assert!(
        p7x.windows(ms_rfc3161_oid_der.len())
            .any(|w| w == ms_rfc3161_oid_der),
        "AppxSignature.p7x must embed Microsoft szOID_RFC3161_counterSign (1.3.6.1.4.1.311.3.3.1)"
    );
    Ok(())
}

#[test]
fn test_msix_empty_file_is_stored_and_signature_entry_is_stored() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let out_msix = dir.path().join("empty_and_sig.msix");
    let manifest = WindowsPackageManifestDocument::default();
    let spec = WindowsPackageSpec {
        manifest: &manifest,
        payload_files: &[
            WindowsPayloadEntry {
                relative_path: "hello.txt".to_string(),
                data: b"hello msix world".to_vec(),
            },
            WindowsPayloadEntry {
                relative_path: "assets/.gitkeep".to_string(),
                data: Vec::new(),
            },
        ],
        resource_index: None,
        signing_identity: IdentityKeypair::debug_identity(),
        output_path: &out_msix,
    };
    assemble_windows_package(&spec)?;

    let mut zip = ZipArchive::new(std::fs::File::open(&out_msix)?)?;

    // 1. 0-byte file must be STORED with compressed_size == 0 (matching 0-block AppxBlockMap.xml)
    {
        let empty_entry = zip.by_name("assets/.gitkeep")?;
        assert_eq!(
            empty_entry.compression(),
            zip::CompressionMethod::Stored,
            "0-byte MSIX entry must use ZIP_METHOD_STORED"
        );
        assert_eq!(empty_entry.size(), 0);
        assert_eq!(empty_entry.compressed_size(), 0);
    }

    // 2. AppxBlockMap.xml must list assets\.gitkeep with Size=0 and 0 <Block> elements
    {
        let mut bm_xml = String::new();
        zip.by_name("AppxBlockMap.xml")?
            .read_to_string(&mut bm_xml)?;
        let parsed_bm: MsixBlockMapDescriptor = quick_xml::de::from_str(&bm_xml)?;
        let empty_bm = parsed_bm
            .files
            .iter()
            .find(|f| f.name == "assets\\.gitkeep")
            .expect("assets\\.gitkeep must be in AppxBlockMap.xml");
        assert_eq!(empty_bm.size, 0);
        assert!(empty_bm.blocks.is_empty());
    }

    // 3. AppxSignature.p7x must be STORED and embed SPC_STATEMENT_TYPE_OID (1.3.6.1.4.1.311.2.1.11)
    let mut p7x = Vec::new();
    {
        let mut sig_entry = zip.by_name("AppxSignature.p7x")?;
        assert_eq!(
            sig_entry.compression(),
            zip::CompressionMethod::Stored,
            "AppxSignature.p7x must be written with ZIP_METHOD_STORED"
        );
        sig_entry.read_to_end(&mut p7x)?;
    }
    let _digests = parse_authenticode_signature(&p7x)?;

    let spc_stmt_type_oid_der = [
        0x06u8, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x0b,
    ];
    assert!(
        p7x.windows(spc_stmt_type_oid_der.len())
            .any(|w| w == spc_stmt_type_oid_der),
        "AppxSignature.p7x must embed SPC_STATEMENT_TYPE_OID (1.3.6.1.4.1.311.2.1.11)"
    );

    Ok(())
}

#[test]
fn test_embed_file_streams_multiblock_and_zero_byte_files() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let big_path = dir.path().join("streamed.bin");
    let empty_path = dir.path().join("empty.dat");

    // 150 KiB -> 3 blocks (64K, 64K, 22K)
    let payload: Vec<u8> = b"STREAMED_MSIX_BLOCK_DATA_9876543210"
        .iter()
        .copied()
        .cycle()
        .take(150 * 1024)
        .collect();
    std::fs::write(&big_path, &payload)?;
    std::fs::write(&empty_path, b"")?;

    let msix_path = dir.path().join("streamed.msix");
    let mut pkg = WindowsPackageContainer::new(
        msix_path.clone(),
        WindowsPackageManifestDocument::default(),
        true,
    )?;
    pkg.embed_file(
        &big_path,
        std::path::Path::new("Assets/streamed.bin"),
        crorust_common::ArchiveEntryOptions::Compressed,
    )?;
    pkg.embed_file(
        &empty_path,
        std::path::Path::new("Assets/empty.dat"),
        crorust_common::ArchiveEntryOptions::Compressed,
    )?;
    pkg.finalize_package(None)?;

    // Full Authenticode cross-check against ZIP (AXPC, AXCD, AXCT, AXBM) must pass.
    let digests = crorust_windows::read_p7x_from_archive(&msix_path)?;
    assert_eq!(digests.axpc.len(), 32);

    let mut zip = ZipArchive::new(std::fs::File::open(&msix_path)?)?;
    let mut extracted = Vec::new();
    zip.by_name("Assets/streamed.bin")?
        .read_to_end(&mut extracted)?;
    assert_eq!(extracted, payload);
    assert_eq!(
        zip.by_name("Assets/empty.dat")?.compression(),
        zip::CompressionMethod::Stored,
        "0-byte streamed file must be stored uncompressed"
    );

    let mut bm_xml = String::new();
    zip.by_name("AppxBlockMap.xml")?
        .read_to_string(&mut bm_xml)?;
    let parsed_bm: MsixBlockMapDescriptor = quick_xml::de::from_str(&bm_xml)?;
    let big_bm = parsed_bm
        .files
        .iter()
        .find(|f| f.name == r"Assets\streamed.bin")
        .expect("streamed.bin in block map");
    assert_eq!(big_bm.size, payload.len() as u64);
    assert_eq!(big_bm.blocks.len(), 3);
    assert!(big_bm
        .blocks
        .iter()
        .all(|b| b.size.is_some_and(|s| s > 0 && s < 65536)));
    Ok(())
}

#[test]
fn test_manifest_skips_empty_xml_sections() -> Result<()> {
    let manifest = WindowsPackageManifestDocument::default();
    let xml = manifest.to_xml_string()?;
    assert!(
        !xml.contains("<Properties"),
        "empty Properties must be omitted: {xml}"
    );
    assert!(
        !xml.contains("<Dependencies"),
        "empty Dependencies must be omitted: {xml}"
    );
    assert!(
        !xml.contains("<Resources"),
        "empty Resources must be omitted: {xml}"
    );
    assert!(
        !xml.contains("<Applications"),
        "empty Applications must be omitted: {xml}"
    );
    assert!(
        !xml.contains("<Capabilities"),
        "empty Capabilities must be omitted: {xml}"
    );
    Ok(())
}

#[test]
fn test_opc_trailing_dot_backslash_and_percent_encoding() {
    let mut builder = crorust_windows::package::opc::OpcContentTypesBuilder::new();
    builder.register_extension("", "application/octet-stream");
    builder.register_extension(".", "application/octet-stream");
    builder.register_path(std::path::Path::new("Assets/foo."));
    builder.register_path(std::path::Path::new(r"dir.v1\README"));
    builder.register_path(std::path::Path::new("Assets/my file#1 100% café"));
    let manifest = builder.finish();
    let xml = quick_xml::se::to_string(&manifest).expect("serialize OPC content types");

    assert!(
        !xml.contains(r#"Extension="""#),
        "Empty Extension must never be emitted: {xml}"
    );
    assert!(
        xml.contains(r#"PartName="/Assets/foo.""#),
        "Trailing-dot filename must emit <Override>: {xml}"
    );
    assert!(
        xml.contains(r#"PartName="/dir.v1/README""#),
        "Backslash path with dot in dir name must normalize before extension check: {xml}"
    );
    assert!(
        xml.contains(r#"PartName="/Assets/my%20file%231%20100%25%20caf%C3%A9""#),
        "OPC PartName must percent-encode spaces, #, %, and UTF-8 bytes: {xml}"
    );
}

#[test]
fn test_format_windows_x500_rdn_value_quotes_leading_hash() {
    use crorust_windows::format_windows_x500_rdn_value;
    assert_eq!(format_windows_x500_rdn_value("#1234"), "\"#1234\"");
    assert_eq!(format_windows_x500_rdn_value("Dev#1"), "Dev#1");
}

#[test]
fn test_msix_container_atomic_staging_preserves_existing_file_on_error() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let msix_path = dir.path().join("existing.msix");
    std::fs::write(&msix_path, b"PREVIOUS_VALID_MSIX_BYTES")?;

    let mut manifest = WindowsPackageManifestDocument::default();
    manifest.identity.name = Some("Atomic.App".into());
    manifest.identity.publisher = Some("CN=Mismatched Publisher".into());
    manifest.identity.version = Some("1.0.0.0".into());

    let mut pkg = WindowsPackageContainer::new(msix_path.clone(), manifest, true)?;
    pkg.add_data(
        std::path::Path::new("app.exe"),
        b"MZ-new",
        crorust_common::ArchiveEntryOptions::Compressed,
    )?;
    let err = pkg
        .finalize_package(None)
        .expect_err("publisher mismatch must fail");
    assert!(err.to_string().contains("0x80073CF0"));

    // Pre-existing file must be completely intact and no staging leftovers remain.
    assert_eq!(std::fs::read(&msix_path)?, b"PREVIOUS_VALID_MSIX_BYTES");
    let leftovers: Vec<_> = std::fs::read_dir(dir.path())?
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".msix-stage"))
        .collect();
    assert!(
        leftovers.is_empty(),
        "staging temp file must be cleaned up on failure: {leftovers:?}"
    );
    Ok(())
}

#[test]
fn test_msix_directory_embedding_is_sorted_and_deterministic() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let tree = dir.path().join("tree");
    std::fs::create_dir_all(tree.join("sub"))?;
    for name in ["zeta.txt", "alpha.txt", "middle.txt"] {
        std::fs::write(tree.join(name), name.as_bytes())?;
    }
    std::fs::write(tree.join("sub").join("b.txt"), b"b")?;
    std::fs::write(tree.join("sub").join("a.txt"), b"a")?;

    let msix_path = dir.path().join("det.msix");
    let mut pkg = WindowsPackageContainer::new(
        msix_path.clone(),
        WindowsPackageManifestDocument::default(),
        true,
    )?;
    pkg.embed_directory(
        &tree,
        std::path::Path::new("Data"),
        crorust_common::ArchiveEntryOptions::Compressed,
    )?;
    pkg.finalize_package(None)?;

    let mut zip = ZipArchive::new(std::fs::File::open(&msix_path)?)?;
    let data_entries: Vec<String> = (0..zip.len())
        .filter_map(|i| {
            let name = zip.by_index_raw(i).ok()?.name().ok()?.into_owned();
            name.starts_with("Data/").then_some(name)
        })
        .collect();
    assert_eq!(
        data_entries,
        vec![
            "Data/alpha.txt",
            "Data/middle.txt",
            "Data/sub/a.txt",
            "Data/sub/b.txt",
            "Data/zeta.txt",
        ]
    );
    Ok(())
}

#[test]
fn test_repackage_rejects_duplicate_and_special_targets_and_case_folds_sources() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let msix_path = dir.path().join("case_fold.msix");

    let mut pkg = WindowsPackageContainer::new(
        msix_path.clone(),
        WindowsPackageManifestDocument::default(),
        true,
    )?;
    pkg.add_data(
        std::path::Path::new("Assets/App.dll"),
        b"OLD_DLL",
        crorust_common::ArchiveEntryOptions::Compressed,
    )?;
    pkg.finalize_package(None)?;

    let repl = dir.path().join("repl.dll");
    std::fs::write(&repl, b"NEW_DLL")?;

    // 1. Duplicate target paths differing only by slash/case must be rejected.
    let dup_err = WindowsPackageContainer::repackage_binaries(
        &msix_path,
        &[
            (&repl, "Assets/App.dll".to_string()),
            (&repl, r"assets\app.dll".to_string()),
        ],
        None,
        true,
    )
    .expect_err("duplicate case-folded replacement target must fail");
    assert!(dup_err.to_string().contains("Duplicate replacement target"));

    // 2. Replacing synthesized metadata part must be rejected.
    let meta_err = WindowsPackageContainer::repackage_binaries(
        &msix_path,
        &[(&repl, "appxblockmap.xml".to_string())],
        None,
        true,
    )
    .expect_err("replacing AppxBlockMap.xml must fail");
    assert!(meta_err.to_string().contains("synthesized MSIX metadata"));

    // 3. Replacing `Assets/App.dll` with `assets/app.dll` must replace in place (1 entry total).
    WindowsPackageContainer::repackage_binaries(
        &msix_path,
        &[(&repl, "assets/app.dll".to_string())],
        None,
        true,
    )?;

    let mut zip = ZipArchive::new(std::fs::File::open(&msix_path)?)?;
    let dll_entries: Vec<String> = (0..zip.len())
        .filter_map(|i| {
            let name = zip.by_index_raw(i).ok()?.name().ok()?.into_owned();
            name.eq_ignore_ascii_case("assets/app.dll").then_some(name)
        })
        .collect();
    assert_eq!(dll_entries, vec!["assets/app.dll"]);
    // Also verify Authenticode ZIP cross-check succeeds after repackage.
    crorust_windows::read_p7x_from_archive(&msix_path)?;
    Ok(())
}

#[test]
fn test_authenticode_spc_parsing_and_archive_cross_check_reject_tampering() -> Result<()> {
    // 1. Reject duplicate tags and trailing bytes in SpcIndirectData payload.
    let valid = AuthenticodeDigests {
        algorithm: crorust_windows::MsixDigestAlgorithm::Sha256,
        axpc: [0x11; 32].to_vec(),
        axcd: [0x22; 32].to_vec(),
        axct: [0x33; 32].to_vec(),
        axbm: [0x44; 32].to_vec(),
        axci: None,
    };
    let mut with_trailing = valid.encode_spc_payload()?;
    with_trailing.push(0x99);
    assert!(
        AuthenticodeDigests::read_from_spc(&mut with_trailing.as_slice()).is_err(),
        "trailing garbage byte in SPC payload must be rejected"
    );

    let mut dup_tag = b"APPX".to_vec();
    dup_tag.extend_from_slice(b"AXPC");
    dup_tag.extend_from_slice(&[0x11; 32]);
    dup_tag.extend_from_slice(b"AXPC");
    dup_tag.extend_from_slice(&[0x11; 32]);
    assert!(
        AuthenticodeDigests::read_from_spc(&mut dup_tag.as_slice()).is_err(),
        "duplicate AXPC tag must be rejected"
    );

    // 2. Archive cross-check catches tampered payload bytes even when AppxSignature.p7x is untouched.
    let dir = tempfile::tempdir()?;
    let msix_path = dir.path().join("tamper_check.msix");
    let mut pkg = WindowsPackageContainer::new(
        msix_path.clone(),
        WindowsPackageManifestDocument::default(),
        false, // uncompressed so we can flip a byte in app.exe cleanly
    )?;
    pkg.add_data(
        std::path::Path::new("app.exe"),
        b"UNMODIFIED_PAYLOAD_BYTES_1234",
        crorust_common::ArchiveEntryOptions::Compressed,
    )?;
    pkg.finalize_package(None)?;

    // Untampered archive passes full cross-check.
    crorust_windows::read_p7x_from_archive(&msix_path)?;

    // Flip a byte inside `app.exe` payload without touching AppxSignature.p7x.
    let mut raw = std::fs::read(&msix_path)?;
    let needle = b"UNMODIFIED_PAYLOAD_BYTES_1234";
    let pos = raw
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("payload bytes in uncompressed msix");
    raw[pos] ^= 0xff;
    std::fs::write(&msix_path, &raw)?;

    let err = crorust_windows::read_p7x_from_archive(&msix_path)
        .expect_err("tampered payload must fail AXPC digest cross-check");
    assert!(
        err.to_string().contains("AXPC digest mismatch"),
        "expected AXPC digest mismatch, got: {err}"
    );
    Ok(())
}

#[test]
fn test_msix_zip64_eocd_tamper_detection_and_repackage_invariants() -> Result<()> {
    let dir = tempfile::tempdir()?;

    for compress in [true, false] {
        let msix_path = dir.path().join(format!("z64_comp_{compress}.msix"));
        let mut pkg = WindowsPackageContainer::new(
            msix_path.clone(),
            WindowsPackageManifestDocument::default(),
            compress,
        )?;
        pkg.add_data(
            std::path::Path::new("app.exe"),
            b"MZ\x90\x00PAYLOAD",
            crorust_common::ArchiveEntryOptions::Compressed,
        )?;
        pkg.add_data(
            std::path::Path::new("empty.dat"),
            b"",
            crorust_common::ArchiveEntryOptions::Compressed,
        )?;
        pkg.finalize_package(None)?;

        // Must pass full self-verification and emit ZIP64 EOCD + version_made_by=0x002d.
        crorust_windows::read_p7x_from_archive(&msix_path)?;
        let raw = std::fs::read(&msix_path)?;
        let loc = crorust_common::CentralDirectoryLocator::new(&mut Cursor::new(raw.as_slice()))?;
        assert!(loc.is_zip64);
        let z64_start = loc.zip64_eocd_start.expect("zip64_eocd_start") as usize;
        assert_eq!(
            u16::from_le_bytes(raw[z64_start + 12..z64_start + 14].try_into()?),
            0x002d
        );
        assert_eq!(
            u16::from_le_bytes(raw[z64_start + 14..z64_start + 16].try_into()?),
            0x002d
        );

        // Tampering with version_made_by in the ZIP64 EOCD record must be caught by AXCD.
        let mut tampered_z64 = raw.clone();
        tampered_z64[z64_start + 12..z64_start + 14].copy_from_slice(&0x0014u16.to_le_bytes());
        let tampered_path = dir.path().join(format!("tampered_z64_{compress}.msix"));
        std::fs::write(&tampered_path, &tampered_z64)?;
        let err = crorust_windows::read_p7x_from_archive(&tampered_path)
            .expect_err("tampered ZIP64 EOCD must fail AXCD verification");
        assert!(
            err.to_string().contains("AXCD digest mismatch"),
            "expected AXCD digest mismatch, got: {err}"
        );

        // Repackaging must preserve ZIP64 EOCD + version_made_by=0x002d and pass verification.
        let repl = dir.path().join(format!("repl_{compress}.exe"));
        std::fs::write(&repl, b"MZ\x90\x00UPDATED")?;
        WindowsPackageContainer::repackage_binaries(
            &msix_path,
            &[(&repl, "app.exe".to_string())],
            None,
            compress,
        )?;
        crorust_windows::read_p7x_from_archive(&msix_path)?;
        let repack_raw = std::fs::read(&msix_path)?;
        let repack_loc =
            crorust_common::CentralDirectoryLocator::new(&mut Cursor::new(repack_raw.as_slice()))?;
        assert!(repack_loc.is_zip64);
    }

    Ok(())
}

#[test]
fn test_msix_non_empty_assets_dir_still_synthesizes_default_logos() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let assets_dir = dir.path().join("assets");
    std::fs::create_dir_all(&assets_dir)?;
    std::fs::write(assets_dir.join("config.json"), br#"{"mode":"test"}"#)?;

    let exe_path = dir.path().join("app.exe");
    std::fs::write(&exe_path, b"MZ\x90\x00")?;

    let mut manifest = WindowsPackageManifestDocument::default();
    manifest.identity.name = Some("Contoso.AssetsLogoTest".into());
    manifest.identity.version = Some("1.0.0.0".into());
    manifest.properties.display_name = Some("AssetsLogoTest".into());
    manifest.properties.publisher_display_name = Some("Contoso".into());
    manifest.properties.logo = Some("Assets\\StoreLogo.png".into());
    manifest
        .applications
        .application
        .push(crorust_windows::ManifestApplicationEntry {
            id: Some("App".into()),
            executable: Some("app.exe".into()),
            entry_point: Some("Windows.FullTrustApplication".into()),
            visual_elements: Some(crorust_windows::ManifestVisualElements {
                display_name: Some("AssetsLogoTest".into()),
                square_150x150_logo: Some("Assets\\Square150x150Logo.png".into()),
                square_44x44_logo: Some("Assets\\Square44x44Logo.png".into()),
                ..Default::default()
            }),
        });

    let out_msix = dir.path().join("assets_non_empty.msix");
    let spec = crorust_windows::UnifiedWindowsPackageSpec {
        manifest: &manifest,
        payload_files: &[],
        streaming_files: &[(&exe_path, "app.exe".to_string())],
        assets_dirs: &[assets_dir.as_path()],
        icon_path: None,
        icon_cache_dir: None,
        resource_index: None,
        target_arch: Some("x86_64"),
        default_executable: Some("app.exe"),
        release_mode: true,
        signing_identity: None,
        output_path: &out_msix,
    };
    let report = crorust_windows::assemble_windows_package_unified(&spec, None)?;
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.code == "WINDOWS_DEBUG_KEY_FALLBACK"),
        "expected WINDOWS_DEBUG_KEY_FALLBACK warning"
    );

    let mut zip = zip::ZipArchive::new(std::fs::File::open(&out_msix)?)?;
    assert!(zip.by_name("assets/config.json").is_ok());
    assert!(zip.by_name("Assets/StoreLogo.png").is_ok());
    assert!(zip.by_name("Assets/Square150x150Logo.png").is_ok());
    assert!(zip.by_name("Assets/Square44x44Logo.png").is_ok());
    Ok(())
}

#[test]
fn test_repackage_updating_code_integrity_cat_preserves_axci() -> Result<()> {
    use sha2::{Digest, Sha256};
    let dir = tempfile::tempdir()?;
    let msix_path = dir.path().join("ci_update.msix");

    let mut manifest = WindowsPackageManifestDocument::default();
    manifest.identity.name = Some("Contoso.CiUpdate".into());
    manifest.identity.version = Some("1.0.0.0".into());

    let signer = IdentityKeypair::debug_identity();
    let spec = WindowsPackageSpec {
        manifest: &manifest,
        payload_files: &[crorust_windows::WindowsPayloadEntry {
            relative_path: "app.exe".into(),
            data: b"MZ\x90\x00".to_vec(),
        }],
        resource_index: None,
        signing_identity: signer,
        output_path: &msix_path,
    };
    assemble_windows_package(&spec)?;

    let new_ci_cat = dir.path().join("CodeIntegrity.cat");
    let new_ci_bytes = b"MOCK-CODE-INTEGRITY-CATALOG-V2";
    std::fs::write(&new_ci_cat, new_ci_bytes)?;

    let repack_spec = crorust_windows::WindowsRepackageSpec {
        msix_path: &msix_path,
        updated_binaries: &[(&new_ci_cat, "AppxMetadata/CodeIntegrity.cat".to_string())],
        signing_identity: Some(signer),
        compress: true,
    };
    let desc = crorust_windows::repackage_windows_binaries(&repack_spec, None)?;
    assert!(!desc.sha256.is_empty());
    assert!(desc.file_size_bytes > 0);

    let digests = crorust_windows::verify_msix_integrity(&msix_path)?;
    assert_eq!(
        digests.axci.as_deref(),
        Some(Sha256::digest(new_ci_bytes).as_slice())
    );

    let mut zip = zip::ZipArchive::new(std::fs::File::open(&msix_path)?)?;
    let mut bm_xml = String::new();
    std::io::Read::read_to_string(&mut zip.by_name("AppxBlockMap.xml")?, &mut bm_xml)?;
    assert!(
        !bm_xml.to_ascii_lowercase().contains("codeintegrity.cat"),
        "CodeIntegrity.cat must NOT appear in AppxBlockMap.xml: {bm_xml}"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn test_msix_directory_and_assets_walk_handles_dag_symlinks_and_rejects_escape() -> Result<()> {
    let dir = tempfile::tempdir()?;

    // Valid tree with internal file symlink + DAG directory symlinks (two aliases to `shared`).
    let valid_root = dir.path().join("valid_tree");
    std::fs::create_dir_all(valid_root.join("shared"))?;
    std::fs::write(valid_root.join("shared/data.txt"), b"shared-payload")?;
    std::fs::write(valid_root.join("real.txt"), b"real-payload")?;
    std::os::unix::fs::symlink(
        std::path::Path::new("real.txt"),
        valid_root.join("link_real.txt"),
    )?;
    std::os::unix::fs::symlink(std::path::Path::new("shared"), valid_root.join("alias_1"))?;
    std::os::unix::fs::symlink(std::path::Path::new("shared"), valid_root.join("alias_2"))?;

    // 1. embed_directory accepts internal file + DAG directory symlinks.
    let embed_msix = dir.path().join("embed_ok.msix");
    let mut pkg = WindowsPackageContainer::new(
        embed_msix.clone(),
        WindowsPackageManifestDocument::default(),
        true,
    )?;
    pkg.embed_directory(
        &valid_root,
        std::path::Path::new("Data"),
        crorust_common::ArchiveEntryOptions::Compressed,
    )?;
    pkg.finalize_package(None)?;
    crorust_windows::verify_msix_integrity(&embed_msix)?;

    let mut zip = ZipArchive::new(std::fs::File::open(&embed_msix)?)?;
    for expected in [
        "Data/alias_1/data.txt",
        "Data/alias_2/data.txt",
        "Data/link_real.txt",
        "Data/real.txt",
        "Data/shared/data.txt",
    ] {
        assert!(
            zip.by_name(expected).is_ok(),
            "expected entry `{expected}` in embed_directory MSIX"
        );
    }

    // 2. add_assets_dir accepts internal file + DAG directory symlinks.
    let assets_msix = dir.path().join("assets_ok.msix");
    let mut pkg2 = WindowsPackageContainer::new(
        assets_msix.clone(),
        WindowsPackageManifestDocument::default(),
        true,
    )?;
    pkg2.add_assets_dir(&valid_root, std::path::Path::new("Assets"))?;
    pkg2.finalize_package(None)?;
    crorust_windows::verify_msix_integrity(&assets_msix)?;

    let mut zip2 = ZipArchive::new(std::fs::File::open(&assets_msix)?)?;
    for expected in [
        "Assets/alias_1/data.txt",
        "Assets/alias_2/data.txt",
        "Assets/link_real.txt",
        "Assets/real.txt",
        "Assets/shared/data.txt",
    ] {
        assert!(
            zip2.by_name(expected).is_ok(),
            "expected entry `{expected}` in add_assets_dir MSIX"
        );
    }

    // 3. Escaping `..` symlink outside root must fail closed in both embed_directory & add_assets_dir.
    let outside_secret = dir.path().join("secret.txt");
    std::fs::write(&outside_secret, b"top-secret")?;
    let esc_root = dir.path().join("esc_tree");
    std::fs::create_dir_all(&esc_root)?;
    std::os::unix::fs::symlink(
        std::path::Path::new("../secret.txt"),
        esc_root.join("escape.txt"),
    )?;

    let mut esc_pkg1 = WindowsPackageContainer::new(
        dir.path().join("esc_embed.msix"),
        WindowsPackageManifestDocument::default(),
        true,
    )?;
    let err1 = esc_pkg1
        .embed_directory(
            &esc_root,
            std::path::Path::new("Data"),
            crorust_common::ArchiveEntryOptions::Compressed,
        )
        .expect_err("embed_directory must reject escaping symlink");
    assert!(
        format!("{err1:#}").contains("outside root"),
        "expected 'outside root' error, got: {err1:#}"
    );

    let mut esc_pkg2 = WindowsPackageContainer::new(
        dir.path().join("esc_assets.msix"),
        WindowsPackageManifestDocument::default(),
        true,
    )?;
    let err2 = esc_pkg2
        .add_assets_dir(&esc_root, std::path::Path::new("Assets"))
        .expect_err("add_assets_dir must reject escaping symlink");
    assert!(
        format!("{err2:#}").contains("outside root"),
        "expected 'outside root' error, got: {err2:#}"
    );
    Ok(())
}

#[test]
fn test_windows_dn_serialnumber_and_build_time_rdn_matching() -> Result<()> {
    use rasn::prelude::*;
    use rasn_pkix::{AttributeTypeAndValue, Name, RelativeDistinguishedName};

    // 1. format_windows_x500_dn maps OID 2.5.4.5 -> SERIALNUMBER.
    let make_rdn = |oid: &[u32], val: &str| -> RelativeDistinguishedName {
        let oid_obj = ObjectIdentifier::from(Oid::new(oid).expect("valid OID"));
        let val_der = rasn::der::encode(&rasn::types::Utf8String::from(val)).expect("encode utf8");
        let atv = AttributeTypeAndValue {
            r#type: oid_obj,
            value: Any::new(val_der),
        };
        let mut set = rasn::types::SetOf::new();
        set.insert(atv);
        RelativeDistinguishedName::from(set)
    };
    let name = Name::RdnSequence(vec![
        make_rdn(&[2, 5, 4, 6], "US"),
        make_rdn(&[2, 5, 4, 5], "12345678"),
        make_rdn(&[2, 5, 4, 3], "Contoso EV"),
    ]);
    assert_eq!(
        crorust_windows::format_windows_x500_dn(&name),
        "CN=Contoso EV, SERIALNUMBER=12345678, C=US"
    );

    // 2. Build-time publisher validation accepts semantically equivalent formatting (e.g. tight commas)
    //    and rejects reversed RDN order.
    let dir = tempfile::tempdir()?;
    let mut ok_manifest = WindowsPackageManifestDocument::default();
    ok_manifest.identity.name = Some("Contoso.RdnOk".into());
    ok_manifest.identity.version = Some("1.0.0.0".into());
    ok_manifest.identity.publisher =
        Some("CN=CroRust Debug Certificate,O=CroRust Development,C=US".into());
    let ok_path = dir.path().join("rdn_ok.msix");
    let mut ok_pkg = WindowsPackageContainer::new(ok_path.clone(), ok_manifest, true)?;
    ok_pkg.add_data(
        std::path::Path::new("app.exe"),
        b"MZ",
        crorust_common::ArchiveEntryOptions::Compressed,
    )?;
    ok_pkg.finalize_package(None)?;
    crorust_windows::verify_msix_integrity(&ok_path)?;

    let mut rev_manifest = WindowsPackageManifestDocument::default();
    rev_manifest.identity.name = Some("Contoso.RdnRev".into());
    rev_manifest.identity.version = Some("1.0.0.0".into());
    rev_manifest.identity.publisher =
        Some("C=US, O=CroRust Development, CN=CroRust Debug Certificate".into());
    let mut rev_pkg =
        WindowsPackageContainer::new(dir.path().join("rdn_rev.msix"), rev_manifest, true)?;
    rev_pkg.add_data(
        std::path::Path::new("app.exe"),
        b"MZ",
        crorust_common::ArchiveEntryOptions::Compressed,
    )?;
    let err = rev_pkg
        .finalize_package(None)
        .expect_err("reversed RDN publisher must be rejected at build time");
    assert!(err.to_string().contains("0x80073CF0"), "got: {err}");
    Ok(())
}

#[test]
fn test_manifest_arch_aliases_and_opc_extensionless_override_preservation() -> Result<()> {
    // 1. normalize_for_target normalizes x86_64 -> x64 and aarch64 -> arm64 even when already Some.
    let mut doc = WindowsPackageManifestDocument::default();
    doc.identity.processor_architecture = Some("x86_64".into());
    doc.normalize_for_target("x64", "app.exe")?;
    assert_eq!(doc.identity.processor_architecture.as_deref(), Some("x64"));

    doc.identity.processor_architecture = Some("aarch64".into());
    doc.normalize_for_target("arm64", "app.exe")?;
    assert_eq!(
        doc.identity.processor_architecture.as_deref(),
        Some("arm64")
    );

    // 2. Custom <Override> MIME type on an extensionless file survives register_path and repackage_binaries.
    let mut builder = crorust_windows::OpcContentTypesBuilder::new();
    builder.register_override("/Assets/LICENSE", "text/plain");
    builder.register_path(std::path::Path::new("Assets/LICENSE"));
    let ct_manifest = builder.finish();
    assert!(
        ct_manifest
            .overrides
            .iter()
            .any(|o| o.part_name == "/Assets/LICENSE" && o.content_type == "text/plain"),
        "register_path must preserve existing custom <Override> on extensionless files: {:?}",
        ct_manifest.overrides
    );
    Ok(())
}
