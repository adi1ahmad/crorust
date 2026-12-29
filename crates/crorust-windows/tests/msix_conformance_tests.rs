use anyhow::Result;
use crorust_common::identity_keypair::IdentityKeypair;
#[cfg(feature = "experimental-mrm")]
use crorust_windows::mrm::{MrmPriPackage, MrmPriPackageBuilder};
use crorust_windows::package::block_map::{
    deflate_blocks_full_flush, MsixBlockMapDescriptor, APPX_BLOCKMAP_XMLNS,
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

    // 3. Verify Z_FULL_FLUSH stream inflates cleanly back to exact input bytes
    let mut extracted = Vec::new();
    zip.by_name("big.bin")?.read_to_end(&mut extracted)?;
    assert_eq!(extracted, repetitive);

    // 4. Verify deflate_blocks_full_flush directly
    let (deflated, _, blocks) = deflate_blocks_full_flush(&repetitive)?;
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
fn test_deflate_blocks_full_flush_edge_cases() -> Result<()> {
    // 0-byte empty payload
    let (empty_deflated, empty_crc, empty_blocks) = deflate_blocks_full_flush(&[])?;
    assert!(!empty_deflated.is_empty());
    assert_eq!(empty_crc, 0);
    assert!(empty_blocks.is_empty());

    // Exact 65536-byte (1-block) payload
    let exact_block = vec![0x5Au8; 65536];
    let (deflated, _, blocks) = deflate_blocks_full_flush(&exact_block)?;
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

    // Verify SignedData.version == 1 and SignerInfo.signatureAlgorithm == rsaEncryption
    // using pure DER TLV parsing (no rasn-cms dependency).
    use crorust_common::crypto::cms::{
        encode_asn1_oid_der, encode_der_tlv, split_der_tlv, strip_der_tlv_header as cms_strip,
    };
    let cms = &p7x[4..];
    let ci_body = cms_strip(cms)?;
    let (ci_oid, ci_rest) = split_der_tlv(ci_body)?;
    let (exp0, _) = split_der_tlv(ci_rest)?;
    let sd_tlv = cms_strip(exp0)?;
    let sd_body = cms_strip(sd_tlv)?;
    let (sd_ver, rest) = split_der_tlv(sd_body)?;
    assert_eq!(
        sd_ver,
        &[0x02, 0x01, 0x01],
        "AppxSignature.p7x PKCS#7 SignedData.version must be 1 for Windows AppxSip.dll / MakeAppx"
    );
    let (digest_algs, rest) = split_der_tlv(rest)?;
    let (encap_ci, rest) = split_der_tlv(rest)?;
    let mut certs_and_crls = Vec::new();
    let mut cur = rest;
    let signer_infos_tlv = loop {
        let (tlv, next) = split_der_tlv(cur)?;
        if next.is_empty() {
            break tlv;
        }
        certs_and_crls.extend_from_slice(tlv);
        cur = next;
    };
    let si_set_body = cms_strip(signer_infos_tlv)?;
    let (si_tlv, _) = split_der_tlv(si_set_body)?;
    let si_body = cms_strip(si_tlv)?;
    let (si_ver, rest) = split_der_tlv(si_body)?;
    let (si_sid, rest) = split_der_tlv(rest)?;
    let (si_dig_alg, rest) = split_der_tlv(rest)?;
    let (si_signed_attrs, rest) = split_der_tlv(rest)?;
    let (si_sig_alg, si_after_sig_alg) = split_der_tlv(rest)?;
    let expected_rsa_oid = encode_asn1_oid_der(&[1, 2, 840, 113549, 1, 1, 1])?;
    let sig_alg_body = cms_strip(si_sig_alg)?;
    let (sig_alg_oid, sig_alg_rest) = split_der_tlv(sig_alg_body)?;
    assert_eq!(
        sig_alg_oid,
        expected_rsa_oid.as_slice(),
        "AppxSignature.p7x must use rsaEncryption OID (1.2.840.113549.1.1.1)"
    );

    // Mutating to parent PKCS#1 arc (1.2.840.113549.1.1) must be rejected
    let bad_oid = encode_asn1_oid_der(&[1, 2, 840, 113549, 1, 1])?;
    let bad_sig_alg = encode_der_tlv(0x30, &[bad_oid.as_slice(), sig_alg_rest].concat());
    let bad_si_body = [
        si_ver,
        si_sid,
        si_dig_alg,
        si_signed_attrs,
        &bad_sig_alg,
        si_after_sig_alg,
    ]
    .concat();
    let bad_si_set = encode_der_tlv(0x31, &encode_der_tlv(0x30, &bad_si_body));
    let bad_sd_body = [
        sd_ver,
        digest_algs,
        encap_ci,
        certs_and_crls.as_slice(),
        &bad_si_set,
    ]
    .concat();
    let bad_sd = encode_der_tlv(0x30, &bad_sd_body);
    let bad_exp0 = encode_der_tlv(0xA0, &bad_sd);
    let bad_ci = encode_der_tlv(0x30, &[ci_oid, &bad_exp0].concat());
    let mut bad_p7x = p7x[..4].to_vec();
    bad_p7x.extend_from_slice(&bad_ci);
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

    let digests = crorust_windows::verify_msix_integrity(&good_path)?;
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
        use crorust_common::crypto::cms::{
            encode_der_tlv as der_tlv, split_der_tlv, strip_der_tlv_header as cms_strip,
        };
        let req_body = cms_strip(req_der)?;
        let (_ver, rest) = split_der_tlv(req_body)?;
        let (msg_imprint_tlv, rest) = split_der_tlv(rest)?;
        let (nonce_tlv, _rest) = split_der_tlv(rest)?;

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
    let digests = crorust_windows::verify_msix_integrity(&msix_path)?;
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
    crorust_windows::verify_msix_integrity(&msix_path)?;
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
    crorust_windows::verify_msix_integrity(&msix_path)?;

    // Flip a byte inside `app.exe` payload without touching AppxSignature.p7x.
    let mut raw = std::fs::read(&msix_path)?;
    let needle = b"UNMODIFIED_PAYLOAD_BYTES_1234";
    let pos = raw
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("payload bytes in uncompressed msix");
    raw[pos] ^= 0xff;
    std::fs::write(&msix_path, &raw)?;

    let err = crorust_windows::verify_msix_integrity(&msix_path)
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
        crorust_windows::verify_msix_integrity(&msix_path)?;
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
        let err = crorust_windows::verify_msix_integrity(&tampered_path)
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
        crorust_windows::verify_msix_integrity(&msix_path)?;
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
    let streaming_files = [(exe_path.as_path(), "app.exe".to_string())];
    let assets_dirs = [assets_dir.as_path()];
    let mut spec = crorust_windows::UnifiedWindowsPackageSpec::new(&manifest, &out_msix);
    spec.streaming_files = &streaming_files;
    spec.assets_dirs = &assets_dirs;
    spec.target_arch = Some("x86_64");
    spec.default_executable = Some("app.exe");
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

    let updated = [(
        new_ci_cat.as_path(),
        "AppxMetadata/CodeIntegrity.cat".to_string(),
    )];
    let mut repack_spec = crorust_windows::WindowsRepackageSpec::new(&msix_path, &updated);
    repack_spec.signing_identity = Some(signer);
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

    // 1. format_windows_x500_dn_from_cert_der maps OID 2.5.4.5 -> SERIALNUMBER.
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
    let base_kp = IdentityKeypair::debug_identity();
    let mut cert = base_kp.x509_certificate().clone();
    cert.tbs_certificate.subject = name;
    let cert_der = rasn::der::encode(&cert).expect("encode cert");
    assert_eq!(
        crorust_windows::format_windows_x500_dn_from_cert_der(&cert_der)?,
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

/// Helper to build a minimal, validly-signed MSIX from raw `(name, method, uncompressed_size, crc32, payload)`
/// entries, allowing negative tests to exercise tampered block sizes, `[Content_Types].xml`, or `/` dir entries.
fn build_signed_raw_msix(
    out_path: &std::path::Path,
    entries: &[(&str, u16, u32, u32, Vec<u8>)],
    block_map_xml: &[u8],
    content_types_xml: &[u8],
) -> Result<()> {
    use byteorder::{LittleEndian, WriteBytesExt};
    use sha2::{Digest, Sha256};
    use std::io::Write;

    const ZIP_METHOD_STORED: u16 = 0;

    let mut axpc_hasher = Sha256::new();
    let mut zip_bytes: Vec<u8> = Vec::new();
    let mut cd_records: Vec<(String, u16, u32, u32, u32, u32)> = Vec::new();

    let mut push_entry = |name: &str, method: u16, crc: u32, uncomp_sz: u32, data: &[u8]| {
        let lfh_offset = zip_bytes.len() as u32;
        let name_bytes = name.as_bytes();
        let comp_sz = data.len() as u32;
        let mut lfh = Vec::with_capacity(30);
        lfh.write_u32::<LittleEndian>(0x0403_4b50).unwrap();
        lfh.write_u16::<LittleEndian>(20).unwrap();
        lfh.write_u16::<LittleEndian>(0).unwrap();
        lfh.write_u16::<LittleEndian>(method).unwrap();
        lfh.write_u16::<LittleEndian>(0).unwrap();
        lfh.write_u16::<LittleEndian>(0x5421).unwrap();
        lfh.write_u32::<LittleEndian>(crc).unwrap();
        lfh.write_u32::<LittleEndian>(comp_sz).unwrap();
        lfh.write_u32::<LittleEndian>(uncomp_sz).unwrap();
        lfh.write_u16::<LittleEndian>(name_bytes.len() as u16)
            .unwrap();
        lfh.write_u16::<LittleEndian>(0).unwrap();

        axpc_hasher.update(&lfh);
        axpc_hasher.update(name_bytes);
        axpc_hasher.update(data);

        zip_bytes.extend_from_slice(&lfh);
        zip_bytes.extend_from_slice(name_bytes);
        zip_bytes.extend_from_slice(data);
        cd_records.push((
            name.to_string(),
            method,
            crc,
            comp_sz,
            uncomp_sz,
            lfh_offset,
        ));
    };

    for (name, method, uncomp_sz, crc, data) in entries {
        push_entry(name, *method, *crc, *uncomp_sz, data);
    }

    let mut bm_crc = flate2::Crc::new();
    bm_crc.update(block_map_xml);
    push_entry(
        "AppxBlockMap.xml",
        ZIP_METHOD_STORED,
        bm_crc.sum(),
        block_map_xml.len() as u32,
        block_map_xml,
    );

    let mut ct_crc = flate2::Crc::new();
    ct_crc.update(content_types_xml);
    push_entry(
        "[Content_Types].xml",
        ZIP_METHOD_STORED,
        ct_crc.sum(),
        content_types_xml.len() as u32,
        content_types_xml,
    );

    let axpc = axpc_hasher.finalize().to_vec();
    let axbm = Sha256::digest(block_map_xml).to_vec();
    let axct = Sha256::digest(content_types_xml).to_vec();

    let sig_lfh_offset = zip_bytes.len() as u32;
    let sig_name = "AppxSignature.p7x";
    let signer = IdentityKeypair::new(crorust_common::identity_keypair::DEFAULT_DEBUG_PEM)?;

    let encode_cd_records = |records: &[(String, u16, u32, u32, u32, u32)]| -> Vec<u8> {
        let mut cd = Vec::new();
        for (name, method, crc, comp_sz, uncomp_sz, lfh_off) in records {
            let nb = name.as_bytes();
            cd.write_u32::<LittleEndian>(0x0201_4b50).unwrap();
            cd.write_u16::<LittleEndian>(20).unwrap();
            cd.write_u16::<LittleEndian>(20).unwrap();
            cd.write_u16::<LittleEndian>(0).unwrap();
            cd.write_u16::<LittleEndian>(*method).unwrap();
            cd.write_u16::<LittleEndian>(0).unwrap();
            cd.write_u16::<LittleEndian>(0x5421).unwrap();
            cd.write_u32::<LittleEndian>(*crc).unwrap();
            cd.write_u32::<LittleEndian>(*comp_sz).unwrap();
            cd.write_u32::<LittleEndian>(*uncomp_sz).unwrap();
            cd.write_u16::<LittleEndian>(nb.len() as u16).unwrap();
            cd.write_u16::<LittleEndian>(0).unwrap();
            cd.write_u16::<LittleEndian>(0).unwrap();
            cd.write_u16::<LittleEndian>(0).unwrap();
            cd.write_u16::<LittleEndian>(0).unwrap();
            cd.write_u32::<LittleEndian>(0).unwrap();
            cd.write_u32::<LittleEndian>(*lfh_off).unwrap();
            cd.extend_from_slice(nb);
        }
        cd
    };

    let pre_sig_cd = encode_cd_records(&cd_records);
    let pre_sig_count = cd_records.len() as u16;
    let mut pre_sig_eocd = Vec::with_capacity(22);
    pre_sig_eocd.write_u32::<LittleEndian>(0x0605_4b50).unwrap();
    pre_sig_eocd.write_u16::<LittleEndian>(0).unwrap();
    pre_sig_eocd.write_u16::<LittleEndian>(0).unwrap();
    pre_sig_eocd
        .write_u16::<LittleEndian>(pre_sig_count)
        .unwrap();
    pre_sig_eocd
        .write_u16::<LittleEndian>(pre_sig_count)
        .unwrap();
    pre_sig_eocd
        .write_u32::<LittleEndian>(pre_sig_cd.len() as u32)
        .unwrap();
    pre_sig_eocd
        .write_u32::<LittleEndian>(sig_lfh_offset)
        .unwrap();
    pre_sig_eocd.write_u16::<LittleEndian>(0).unwrap();

    let mut axcd_hasher = Sha256::new();
    axcd_hasher.update(&pre_sig_cd);
    axcd_hasher.update(&pre_sig_eocd);
    let axcd = axcd_hasher.finalize().to_vec();

    let real_digests = AuthenticodeDigests {
        algorithm: crorust_windows::package::MsixDigestAlgorithm::Sha256,
        axci: None,
        axbm,
        axct,
        axcd,
        axpc,
    };
    let mut real_p7x = compute_authenticode_envelope(&signer, &real_digests)?;
    let mut p7x_crc = flate2::Crc::new();
    p7x_crc.update(&real_p7x);
    let p7x_crc_val = p7x_crc.sum();
    let p7x_len = real_p7x.len() as u32;

    let sig_nb = sig_name.as_bytes();
    let mut sig_lfh = Vec::with_capacity(30);
    sig_lfh.write_u32::<LittleEndian>(0x0403_4b50).unwrap();
    sig_lfh.write_u16::<LittleEndian>(20).unwrap();
    sig_lfh.write_u16::<LittleEndian>(0).unwrap();
    sig_lfh
        .write_u16::<LittleEndian>(ZIP_METHOD_STORED)
        .unwrap();
    sig_lfh.write_u16::<LittleEndian>(0).unwrap();
    sig_lfh.write_u16::<LittleEndian>(0x5421).unwrap();
    sig_lfh.write_u32::<LittleEndian>(p7x_crc_val).unwrap();
    sig_lfh.write_u32::<LittleEndian>(p7x_len).unwrap();
    sig_lfh.write_u32::<LittleEndian>(p7x_len).unwrap();
    sig_lfh
        .write_u16::<LittleEndian>(sig_nb.len() as u16)
        .unwrap();
    sig_lfh.write_u16::<LittleEndian>(0).unwrap();

    zip_bytes.extend_from_slice(&sig_lfh);
    zip_bytes.extend_from_slice(sig_nb);
    zip_bytes.append(&mut real_p7x);

    cd_records.push((
        sig_name.to_string(),
        ZIP_METHOD_STORED,
        p7x_crc_val,
        p7x_len,
        p7x_len,
        sig_lfh_offset,
    ));
    let cd_offset = zip_bytes.len() as u32;
    let cd = encode_cd_records(&cd_records);
    let cd_size = cd.len() as u32;
    let total_entries = cd_records.len() as u16;
    zip_bytes.extend_from_slice(&cd);

    // EOCD
    zip_bytes.write_u32::<LittleEndian>(0x0605_4b50).unwrap();
    zip_bytes.write_u16::<LittleEndian>(0).unwrap();
    zip_bytes.write_u16::<LittleEndian>(0).unwrap();
    zip_bytes.write_u16::<LittleEndian>(total_entries).unwrap();
    zip_bytes.write_u16::<LittleEndian>(total_entries).unwrap();
    zip_bytes.write_u32::<LittleEndian>(cd_size).unwrap();
    zip_bytes.write_u32::<LittleEndian>(cd_offset).unwrap();
    zip_bytes.write_u16::<LittleEndian>(0).unwrap();

    let mut f = std::fs::File::create(out_path)?;
    f.write_all(&zip_bytes)?;
    Ok(())
}

#[test]
fn test_msix_verify_exact_64k_full_flush_block_and_reject_65537() -> Result<()> {
    use base64::prelude::*;
    use crorust_common::crypto::trust::{TrustPolicy, TrustStatus};
    use flate2::write::DeflateEncoder;
    use flate2::Compression;
    use sha2::{Digest, Sha256};
    use std::io::Write;

    let dir = tempfile::tempdir()?;
    let ok_path = dir.path().join("exact_64k_128k.msix");

    let mut manifest = WindowsPackageManifestDocument::default();
    manifest.identity.name = Some("Contoso.Exact64k".into());
    manifest.identity.version = Some("1.0.0.0".into());

    let payload_64k = vec![b'A'; 65_536];
    let payload_128k: Vec<u8> = (0..131_072).map(|i| (i % 13) as u8).collect();

    let mut pkg = WindowsPackageContainer::new(ok_path.clone(), manifest, true)?;
    pkg.add_data(
        std::path::Path::new("exact64k.bin"),
        &payload_64k,
        crorust_common::ArchiveEntryOptions::Compressed,
    )?;
    pkg.add_data(
        std::path::Path::new("exact128k.bin"),
        &payload_128k,
        crorust_common::ArchiveEntryOptions::Compressed,
    )?;
    pkg.finalize_package(None)?;

    crorust_windows::verify_msix_integrity(&ok_path)?;
    let report = crorust_windows::verify_msix_authenticity(&ok_path, &TrustPolicy::IntegrityOnly)?;
    assert!(report.verified_integrity);
    assert_eq!(report.trust_status, TrustStatus::DebugKey);

    // Negative: craft a single deflated <Block> that expands to 65,537 bytes.
    let bad_path = dir.path().join("bad_65537.msix");
    let oversized = vec![b'B'; 65_537];
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&oversized)?;
    let comp = enc.finish()?;
    let mut crc = flate2::Crc::new();
    crc.update(&oversized);

    let manifest_bytes = br#"<?xml version="1.0" encoding="UTF-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10">
  <Identity Name="Contoso.Bad65537" Publisher="CN=CroRust Debug Certificate, O=CroRust Development, C=US" Version="1.0.0.0" />
</Package>"#;
    let mut man_crc = flate2::Crc::new();
    man_crc.update(manifest_bytes);

    let over_hash = BASE64_STANDARD.encode(Sha256::digest(&oversized));
    let man_hash = BASE64_STANDARD.encode(Sha256::digest(manifest_bytes));
    let bm_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<BlockMap xmlns=\"http://schemas.microsoft.com/appx/2010/blockmap\" HashMethod=\"http://www.w3.org/2001/04/xmlenc#sha256\">\
<File Name=\"AppxManifest.xml\" Size=\"{}\" LfhSize=\"46\"><Block Hash=\"{man_hash}\"/></File>\
<File Name=\"oversized.bin\" Size=\"65537\" LfhSize=\"43\"><Block Hash=\"{over_hash}\" Size=\"{}\"/></File>\
</BlockMap>",
        manifest_bytes.len(),
        comp.len()
    );
    let ct_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="xml" ContentType="application/xml"/>
  <Default Extension="bin" ContentType="application/octet-stream"/>
  <Override PartName="/AppxManifest.xml" ContentType="application/vnd.ms-appx.manifest+xml"/>
  <Override PartName="/AppxBlockMap.xml" ContentType="application/vnd.ms-appx.blockmap+xml"/>
  <Override PartName="/AppxSignature.p7x" ContentType="application/vnd.ms-appx.signature"/>
</Types>"#;

    build_signed_raw_msix(
        &bad_path,
        &[
            (
                "AppxManifest.xml",
                0u16,
                manifest_bytes.len() as u32,
                man_crc.sum(),
                manifest_bytes.to_vec(),
            ),
            ("oversized.bin", 8u16, 65_537, crc.sum(), comp),
        ],
        bm_xml.as_bytes(),
        ct_xml,
    )?;

    let err = crorust_windows::verify_msix_integrity(&bad_path)
        .expect_err("65,537-byte deflated block must be rejected");
    assert!(
        format!("{err:#}").contains("64 KiB uncompressed limit"),
        "unexpected error: {err:#}"
    );
    Ok(())
}

#[test]
fn test_msix_custom_store_logo_overrides_generated_icon() -> Result<()> {
    use crorust_windows::package::{
        assemble_windows_package_unified, UnifiedWindowsPackageSpec, WindowsPayloadEntry,
    };
    use std::io::Read;

    let dir = tempfile::tempdir()?;
    let icon_path = dir.path().join("app_icon.png");
    let img = image::RgbaImage::from_pixel(64, 64, image::Rgba([255, 0, 0, 255]));
    img.save(&icon_path)?;

    let assets_dir = dir.path().join("assets");
    std::fs::create_dir_all(&assets_dir)?;
    let custom_logo_bytes = b"CUSTOM_STORE_LOGO_OVERRIDE_BYTES_12345";
    std::fs::write(assets_dir.join("StoreLogo.png"), custom_logo_bytes)?;

    let out_msix = dir.path().join("custom_logo.msix");
    let mut manifest = WindowsPackageManifestDocument::default();
    manifest.identity.name = Some("Contoso.CustomLogo".into());
    manifest.identity.version = Some("1.0.0.0".into());

    let payload = [WindowsPayloadEntry {
        relative_path: "app.exe".into(),
        data: b"MZ\x90\x00".to_vec(),
    }];

    let assets_dirs = [assets_dir.as_path()];
    let mut spec = UnifiedWindowsPackageSpec::new(&manifest, &out_msix);
    spec.payload_files = &payload;
    spec.assets_dirs = &assets_dirs;
    spec.icon_path = Some(&icon_path);
    spec.target_arch = Some("x64");
    spec.default_executable = Some("app.exe");
    spec.release_mode = false;
    assemble_windows_package_unified(&spec, None)?;

    let f = std::fs::File::open(&out_msix)?;
    let mut zip = zip::ZipArchive::new(f)?;
    let mut found = None;
    for i in 0..zip.len() {
        let mut entry = zip.by_index(i)?;
        if entry.name()?.eq_ignore_ascii_case("assets/storelogo.png") {
            let mut buf = Vec::new();
            entry.read_to_end(&mut buf)?;
            found = Some(buf);
            break;
        }
    }
    assert_eq!(
        found.as_deref(),
        Some(custom_logo_bytes.as_slice()),
        "custom assets/StoreLogo.png must override auto-generated StoreLogo.png"
    );
    Ok(())
}

#[test]
fn test_msix_rejects_nonempty_dir_entry_and_malformed_content_types() -> Result<()> {
    use base64::prelude::*;
    use sha2::{Digest, Sha256};

    let dir = tempfile::tempdir()?;
    let manifest_bytes = br#"<?xml version="1.0" encoding="UTF-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10">
  <Identity Name="Contoso.Sec07" Publisher="CN=CroRust Debug Certificate, O=CroRust Development, C=US" Version="1.0.0.0" />
</Package>"#;
    let mut man_crc = flate2::Crc::new();
    man_crc.update(manifest_bytes);
    let man_hash = BASE64_STANDARD.encode(Sha256::digest(manifest_bytes));

    let valid_ct = br#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/AppxManifest.xml" ContentType="application/vnd.ms-appx.manifest+xml"/>
  <Override PartName="/AppxBlockMap.xml" ContentType="application/vnd.ms-appx.blockmap+xml"/>
  <Override PartName="/AppxSignature.p7x" ContentType="application/vnd.ms-appx.signature"/>
</Types>"#;

    let bm_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<BlockMap xmlns=\"http://schemas.microsoft.com/appx/2010/blockmap\" HashMethod=\"http://www.w3.org/2001/04/xmlenc#sha256\">\
<File Name=\"AppxManifest.xml\" Size=\"{}\" LfhSize=\"46\"><Block Hash=\"{man_hash}\"/></File>\
</BlockMap>",
        manifest_bytes.len()
    );

    // 1. Non-empty directory entry ending in `/` must be rejected.
    let dir_msix = dir.path().join("nonempty_dir.msix");
    let hidden = b"hidden-unsealed-payload".to_vec();
    let mut hidden_crc = flate2::Crc::new();
    hidden_crc.update(&hidden);
    build_signed_raw_msix(
        &dir_msix,
        &[
            (
                "AppxManifest.xml",
                0u16,
                manifest_bytes.len() as u32,
                man_crc.sum(),
                manifest_bytes.to_vec(),
            ),
            (
                "subdir/",
                0u16,
                hidden.len() as u32,
                hidden_crc.sum(),
                hidden,
            ),
        ],
        bm_xml.as_bytes(),
        valid_ct,
    )?;
    let err_dir = crorust_windows::verify_msix_integrity(&dir_msix)
        .expect_err("non-empty '/' directory entry must be rejected");
    assert!(
        format!("{err_dir:#}").contains("must be empty"),
        "unexpected error: {err_dir:#}"
    );

    // 2. Valid-hash [Content_Types].xml missing mandatory /AppxManifest.xml <Override> must be rejected.
    let ct_msix = dir.path().join("malformed_ct.msix");
    let bad_ct = br#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/AppxBlockMap.xml" ContentType="application/vnd.ms-appx.blockmap+xml"/>
  <Override PartName="/AppxSignature.p7x" ContentType="application/vnd.ms-appx.signature"/>
</Types>"#;
    build_signed_raw_msix(
        &ct_msix,
        &[(
            "AppxManifest.xml",
            0u16,
            manifest_bytes.len() as u32,
            man_crc.sum(),
            manifest_bytes.to_vec(),
        )],
        bm_xml.as_bytes(),
        bad_ct,
    )?;
    let err_ct = crorust_windows::verify_msix_integrity(&ct_msix)
        .expect_err("[Content_Types].xml missing /AppxManifest.xml override must be rejected");
    assert!(
        format!("{err_ct:#}").contains("missing mandatory <Override>"),
        "unexpected error: {err_ct:#}"
    );
    Ok(())
}

#[test]
fn test_msix_authenticode_colon_pinned_fingerprint_and_debug_diagnostic() -> Result<()> {
    use crorust_common::crypto::trust::{TrustPolicy, TrustStatus};

    let dir = tempfile::tempdir()?;
    let msix_path = dir.path().join("trust_colon.msix");
    let mut manifest = WindowsPackageManifestDocument::default();
    manifest.identity.name = Some("Contoso.TrustColon".into());
    manifest.identity.version = Some("1.0.0.0".into());

    let mut pkg = WindowsPackageContainer::new(msix_path.clone(), manifest, true)?;
    pkg.add_data(
        std::path::Path::new("app.exe"),
        b"MZ",
        crorust_common::ArchiveEntryOptions::Compressed,
    )?;
    pkg.finalize_package(None)?;

    let debug_report =
        crorust_windows::verify_msix_authenticity(&msix_path, &TrustPolicy::IntegrityOnly)?;
    assert!(debug_report.verified_integrity);
    assert_eq!(debug_report.trust_status, TrustStatus::DebugKey);
    assert!(
        debug_report
            .diagnostics
            .iter()
            .any(|d| d.contains("DEFAULT_DEBUG_PEM")),
        "expected DEFAULT_DEBUG_PEM diagnostic under IntegrityOnly, got: {:?}",
        debug_report.diagnostics
    );

    let fp_hex = debug_report
        .signer
        .as_ref()
        .expect("signer")
        .fingerprint_sha256
        .to_ascii_uppercase();
    let colon_fp = fp_hex
        .as_bytes()
        .chunks(2)
        .map(|pair| std::str::from_utf8(pair).unwrap())
        .collect::<Vec<_>>()
        .join(":");

    let pinned_report = crorust_windows::verify_msix_authenticity(
        &msix_path,
        &TrustPolicy::PinnedFingerprints(vec![colon_fp]),
    )?;
    assert!(pinned_report.verified_integrity);
    assert_eq!(pinned_report.trust_status, TrustStatus::Trusted);
    Ok(())
}

#[test]
fn test_msix_64k_boundary_matrix_stored_and_deflated() -> Result<()> {
    let dir = tempfile::tempdir()?;
    for compress in [false, true] {
        for size in [65_535usize, 65_537usize] {
            let label = if compress { "deflated" } else { "stored" };
            let msix_path = dir.path().join(format!("bound_{label}_{size}.msix"));
            let payload: Vec<u8> = (0..size).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
            let mut manifest = WindowsPackageManifestDocument::default();
            manifest.identity.name = Some("Contoso.Boundary".into());
            manifest.identity.version = Some("1.0.0.0".into());
            let mut pkg = WindowsPackageContainer::new(msix_path.clone(), manifest, compress)?;
            pkg.add_data(
                std::path::Path::new("payload.bin"),
                &payload,
                crorust_common::ArchiveEntryOptions::Compressed,
            )?;
            pkg.finalize_package(None)?;
            crorust_windows::verify_msix_integrity(&msix_path)?;
        }
    }
    Ok(())
}

#[test]
fn test_msix_xml_escaping_multi_app_bom_and_dup_identity() -> Result<()> {
    // 1. XML special chars roundtrip cleanly in DisplayName, Description, and Publisher.
    let mut manifest = WindowsPackageManifestDocument::default();
    manifest.identity.name = Some("Contoso.XmlChars".into());
    manifest.identity.version = Some("1.0.0.0".into());
    manifest.identity.publisher = Some(r##"CN="A & B <C>", O=D"##.into());
    manifest.properties.display_name = Some("App & \"Quotes\" <1> '2'".into());
    manifest.properties.description = Some("Desc <tag> & 'amp' \"q\"".into());
    manifest
        .applications
        .application
        .push(crorust_windows::ManifestApplicationEntry {
            id: Some("App1".into()),
            executable: None,
            entry_point: Some("Windows.FullTrustApplication".into()),
            visual_elements: None,
        });
    manifest
        .applications
        .application
        .push(crorust_windows::ManifestApplicationEntry {
            id: Some("App2".into()),
            executable: Some("".into()),
            entry_point: Some("Windows.FullTrustApplication".into()),
            visual_elements: None,
        });
    manifest.normalize_for_target("x86_64", "main.exe")?;
    assert_eq!(
        manifest.applications.application[0].executable.as_deref(),
        Some("main.exe")
    );
    assert_eq!(
        manifest.applications.application[1].executable.as_deref(),
        Some("main.exe"),
        "normalize_for_target must backfill all empty <Application> executables"
    );
    let xml = manifest.to_xml_string()?;
    assert!(
        crorust_windows::extract_appx_manifest_publisher(xml.as_bytes())?.contains("A & B <C>"),
        "Publisher XML roundtrip failed: {xml}"
    );

    // 2. Duplicate <Package>/<Identity> rejected; UTF-8 BOM accepted; whitespace Publisher rejected.
    let dup_xml = br#"<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10">
  <Identity Name="A" Publisher="CN=One" Version="1.0.0.0" />
  <Identity Name="B" Publisher="CN=Two" Version="1.0.0.0" />
</Package>"#;
    assert!(
        crorust_windows::extract_appx_manifest_publisher(dup_xml).is_err(),
        "duplicate <Identity> must be rejected"
    );

    let ws_xml = br#"<Package><Identity Name="A" Publisher="   " Version="1.0.0.0"/></Package>"#;
    assert!(
        crorust_windows::extract_appx_manifest_publisher(ws_xml).is_err(),
        "whitespace-only Publisher must be rejected"
    );

    let bom_manifest = b"\xEF\xBB\xBF<?xml version=\"1.0\"?><Package><Identity Name=\"A\" Publisher=\"CN=Bom\" Version=\"1.0.0.0\"/></Package>";
    assert_eq!(
        crorust_windows::extract_appx_manifest_publisher(bom_manifest)?,
        "CN=Bom"
    );

    // 3. [Content_Types].xml with UTF-8 BOM parses cleanly and .cat MIME is mapped.
    let bom_ct = b"\xEF\xBB\xBF<?xml version=\"1.0\" encoding=\"UTF-8\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"cat\" ContentType=\"application/vnd.ms-pkiseccat\"/></Types>";
    let ct = OpcContentTypesManifest::from_xml(bom_ct)?;
    assert_eq!(ct.defaults[0].content_type, "application/vnd.ms-pkiseccat");
    assert_eq!(
        crorust_windows::package::opc::guess_opc_content_type("cat"),
        "application/vnd.ms-pkiseccat"
    );

    // 4. Raw filesystem path with literal `%20` gets `%` percent-encoded by register_path.
    let mut ct_builder = crorust_windows::OpcContentTypesBuilder::new();
    ct_builder.register_path(std::path::Path::new("Assets/foo%20bar"));
    let finished = ct_builder.finish();
    assert!(
        finished
            .overrides
            .iter()
            .any(|o| o.part_name == "/Assets/foo%2520bar"),
        "raw path %20 must be encoded as %2520: {:?}",
        finished.overrides
    );
    Ok(())
}

#[test]
fn test_phase1_regressions_code_integrity_and_bare_filename() -> Result<()> {
    let dir = tempfile::tempdir()?;

    // 1. ARCH-06: CodeIntegrity.cat via WindowsPackageContainer::add_data & embed_file
    //    must set AXCI, exclude from AppxBlockMap.xml, canonicalize entry casing, and verify.
    let ci_msix = dir.path().join("container_ci.msix");
    let mut manifest = WindowsPackageManifestDocument::default();
    manifest.identity.name = Some("Contoso.ContainerCi".into());
    manifest.identity.version = Some("1.0.0.0".into());
    let mut pkg = WindowsPackageContainer::new(ci_msix.clone(), manifest, true)?;
    pkg.add_data(
        std::path::Path::new("appxmetadata/codeintegrity.cat"),
        b"CI-VIA-CONTAINER",
        crorust_common::ArchiveEntryOptions::Compressed,
    )?;
    pkg.finalize_package(None)?;

    let digests = crorust_windows::verify_msix_integrity(&ci_msix)?;
    assert!(digests.axci.is_some(), "AXCI digest must be populated");
    let mut zip = ZipArchive::new(std::fs::File::open(&ci_msix)?)?;
    assert!(
        zip.by_name("AppxMetadata/CodeIntegrity.cat").is_ok(),
        "CodeIntegrity.cat entry name must be canonicalized"
    );
    let mut bm_xml = String::new();
    zip.by_name("AppxBlockMap.xml")?
        .read_to_string(&mut bm_xml)?;
    assert!(!bm_xml.to_ascii_lowercase().contains("codeintegrity.cat"));

    // 2. QUAL-01: Bare filename `"out.msix"` (empty parent) succeeds via assemble_windows_package_unified.
    let bare_name = format!(".crorust_bare_msix_test_{}.msix", std::process::id());
    let bare_path = std::path::PathBuf::from(&bare_name);
    let _cleanup = crorust_common::TempPathGuard::new(bare_path.clone());
    let mut manifest2 = WindowsPackageManifestDocument::default();
    manifest2.identity.name = Some("Contoso.BareOut".into());
    manifest2.identity.version = Some("1.0.0.0".into());
    let spec = crorust_windows::UnifiedWindowsPackageSpec::new(&manifest2, &bare_path);
    crorust_windows::assemble_windows_package_unified(&spec, None)?;
    assert!(bare_path.exists());
    crorust_windows::verify_msix_integrity(&bare_path)?;
    Ok(())
}
