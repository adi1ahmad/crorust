use anyhow::Result;
use crorust_common::identity_keypair::{IdentityKeypair, DEFAULT_DEBUG_PEM};
use crorust_common::ArchiveEntryOptions;
use crorust_windows::mrm::{MrmPriPackage, MrmPriPackageBuilder};
use crorust_windows::package::{
    ManifestApplicationEntry, PackageIdentityDescriptor, WindowsPackageContainer,
    WindowsPackageManifestDocument,
};
use crorust_windows::security::parse_authenticode_signature;
use image::{ImageBuffer, Rgba};
use std::fs::File;
use std::io::{Cursor, Read};
use std::path::Path;
use tempfile::tempdir;
use zip::ZipArchive;

#[test]
fn test_mrm_pri_archive_roundtrip_serialization() -> Result<()> {
    let mut builder = MrmPriPackageBuilder::new("TestCompany.UniqueApp");
    builder.add_asset_scale_variants(
        "Assets",
        "logo.png",
        &[
            (100, "Assets\\logo.scale-100.png".to_string()),
            (200, "Assets\\logo.scale-200.png".to_string()),
            (400, "Assets\\logo.scale-400.png".to_string()),
        ],
    );
    builder.add_asset_scale_variants(
        "Images",
        "splash.png",
        &[(100, "Images\\splash.scale-100.png".to_string())],
    );

    let pri = builder.finish()?;
    assert_eq!(pri.package_identity, "TestCompany.UniqueApp");
    assert_eq!(pri.resources.len(), 2);

    let mut binary_data = Vec::new();
    pri.write(&mut binary_data)?;
    assert!(binary_data.len() > 32);
    assert_eq!(&binary_data[..8], b"mrm_pri2");
    assert_eq!(&binary_data[binary_data.len() - 8..], b"mrm_pri2");

    let mut cursor = Cursor::new(&binary_data);
    let parsed = MrmPriPackage::read(&mut cursor)?;
    assert_eq!(parsed.package_identity, "TestCompany.UniqueApp");
    assert_eq!(parsed.resources.len(), 2);

    let logo_entry = parsed
        .resources
        .get("Files/Assets/logo.png")
        .expect("Assets/logo.png resource entry");
    assert_eq!(logo_entry.len(), 3);
    assert_eq!(logo_entry[0].qualifier_scale, 100);
    assert_eq!(
        logo_entry[0].target_relative_path,
        "Assets\\logo.scale-100.png"
    );
    assert_eq!(logo_entry[1].qualifier_scale, 200);
    assert_eq!(logo_entry[2].qualifier_scale, 400);

    Ok(())
}

#[test]
fn test_msix_container_with_mrm_and_authenticode() -> Result<()> {
    let dir = tempdir()?;
    let msix_path = dir.path().join("cleanroom_app.msix");
    let icon_path = dir.path().join("icon.png");
    let exe_path = dir.path().join("payload.exe");

    let img: ImageBuffer<Rgba<u8>, Vec<u8>> =
        ImageBuffer::from_pixel(512, 512, Rgba([30, 144, 255, 255]));
    img.save(&icon_path)?;
    std::fs::write(&exe_path, b"MZ\x90\x00_FRESH_CLEANROOM_PE_PAYLOAD_")?;

    let mut manifest = WindowsPackageManifestDocument {
        identity: PackageIdentityDescriptor {
            name: Some("CleanRoom.WindowsApp".into()),
            publisher: None,
            version: Some("2.0.0.0".into()),
            processor_architecture: Some("x64".into()),
        },
        ..Default::default()
    };
    manifest.properties.display_name = Some("CleanRoomApp".into());
    manifest.properties.publisher_display_name = Some("CroRust Team".into());
    manifest
        .applications
        .application
        .push(ManifestApplicationEntry {
            id: Some("AppMain".into()),
            executable: Some("payload.exe".into()),
            ..Default::default()
        });

    let mut msix = WindowsPackageContainer::new(msix_path.clone(), manifest, true)?;
    msix.set_emit_experimental_pri(true);
    msix.embed_application_icon(&icon_path)?;
    msix.embed_file(
        &exe_path,
        Path::new("payload.exe"),
        ArchiveEntryOptions::Compressed,
    )?;

    let signer = IdentityKeypair::new(DEFAULT_DEBUG_PEM)?;
    msix.finalize_package(Some(signer))?;

    let file = File::open(&msix_path)?;
    let mut zip = ZipArchive::new(file)?;

    assert!(zip.by_name("[Content_Types].xml").is_ok());
    assert!(zip.by_name("AppxManifest.xml").is_ok());
    assert!(zip.by_name("AppxBlockMap.xml").is_ok());
    assert!(zip.by_name("resources.pri").is_ok());
    assert!(zip.by_name("payload.exe").is_ok());

    let mut sig_entry = zip.by_name("AppxSignature.p7x")?;
    let mut p7x_bytes = Vec::new();
    sig_entry.read_to_end(&mut p7x_bytes)?;

    let digests = parse_authenticode_signature(&p7x_bytes)?;
    assert_ne!(digests.axpc, [0u8; 32]);
    assert_ne!(digests.axbm, [0u8; 32]);
    assert_ne!(digests.axct, [0u8; 32]);
    assert_ne!(digests.axcd, [0u8; 32]);

    Ok(())
}

#[test]
fn test_mrm_pri_read_rejects_oversized_input() {
    use std::io::{self, Seek, SeekFrom};

    struct SyntheticZeroStream {
        pos: u64,
        len: u64,
    }

    impl Read for SyntheticZeroStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let remaining = self.len.saturating_sub(self.pos);
            let n = (buf.len() as u64).min(remaining) as usize;
            buf[..n].fill(0);
            self.pos += n as u64;
            Ok(n)
        }
    }

    impl Seek for SyntheticZeroStream {
        fn seek(&mut self, style: SeekFrom) -> io::Result<u64> {
            let next = match style {
                SeekFrom::Start(p) => p as i64,
                SeekFrom::End(d) => self.len as i64 + d,
                SeekFrom::Current(d) => self.pos as i64 + d,
            };
            if next < 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "negative seek position",
                ));
            }
            self.pos = next as u64;
            Ok(self.pos)
        }
    }

    // 64 MiB + 1 KiB exceeds MrmPriPackage::read's 64 MiB cap and must fail cleanly.
    let mut oversized = SyntheticZeroStream {
        pos: 0,
        len: 64 * 1024 * 1024 + 1024,
    };
    let err = MrmPriPackage::read(&mut oversized).expect_err("oversized PRI must be rejected");
    assert!(
        err.to_string().contains("maximum allowed size"),
        "unexpected error: {err}"
    );
}

#[test]
fn test_mrm_pri_read_rejects_odd_utf16_and_header_mismatch() -> Result<()> {
    let mut builder = MrmPriPackageBuilder::new("IntegrityApp");
    builder.add_asset_scale_variants(
        "Assets",
        "logo.png",
        &[(100, "Assets\\logo.scale-100.png".to_string())],
    );
    let pri = builder.finish()?;
    let mut valid = Vec::new();
    pri.write(&mut valid)?;

    // 1. Odd UTF-16LE byte length in [mrm_dataitem] must be rejected.
    {
        let mut odd_bytes = valid.clone();
        let tag = b"[mrm_dataitem]  ";
        let toc_pos = odd_bytes
            .windows(16)
            .position(|w| w == tag)
            .expect("TOC tag");
        let sec_pos = odd_bytes[toc_pos + 16..]
            .windows(16)
            .position(|w| w == tag)
            .map(|p| p + toc_pos + 16)
            .expect("section header tag");
        // Payload starts at sec_pos + 32: num_items(u32), off(u32), len(u32)
        let len_pos = sec_pos + 32 + 8;
        let orig_len = u32::from_le_bytes(odd_bytes[len_pos..len_pos + 4].try_into()?);
        odd_bytes[len_pos..len_pos + 4].copy_from_slice(&(orig_len - 1).to_le_bytes());

        let err = MrmPriPackage::read(&mut Cursor::new(&odd_bytes))
            .expect_err("odd-length UTF-16LE dataitem must be rejected");
        assert!(
            err.to_string().contains("odd byte length"),
            "unexpected error: {err}"
        );
    }

    // 2. Corrupted section header ID (mismatching TOC) must be rejected.
    {
        let mut bad_sec_id = valid.clone();
        let tag = b"[mrm_dataitem]  ";
        let toc_pos = bad_sec_id
            .windows(16)
            .position(|w| w == tag)
            .expect("TOC tag");
        let sec_pos = bad_sec_id[toc_pos + 16..]
            .windows(16)
            .position(|w| w == tag)
            .map(|p| p + toc_pos + 16)
            .expect("section header tag");
        bad_sec_id[sec_pos] = b'X';

        let err = MrmPriPackage::read(&mut Cursor::new(&bad_sec_id))
            .expect_err("TOC vs section header ID mismatch must be rejected");
        assert!(
            err.to_string().contains("does not match TOC entry"),
            "unexpected error: {err}"
        );
    }

    // 3. Invalid toc_offset overlapping DEFFILE_HEADER must be rejected.
    {
        let mut bad_toc = valid.clone();
        bad_toc[16..20].copy_from_slice(&16u32.to_le_bytes());
        let err = MrmPriPackage::read(&mut Cursor::new(&bad_toc))
            .expect_err("toc_offset overlapping header must be rejected");
        assert!(
            err.to_string().contains("overlaps DEFFILE_HEADER"),
            "unexpected error: {err}"
        );
    }

    Ok(())
}

#[test]
fn test_mrm_pri_aliasing_and_candidate_bomb_rejected() -> anyhow::Result<()> {
    use byteorder::{LittleEndian, WriteBytesExt};

    fn pad8(buf: &mut Vec<u8>) {
        let rem = buf.len() % 8;
        if rem != 0 {
            buf.extend(std::iter::repeat_n(0u8, 8 - rem));
        }
    }

    fn frame_section(id: &[u8; 16], payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(id);
        out.write_u32::<LittleEndian>(0).unwrap();
        out.write_u32::<LittleEndian>(0).unwrap();
        let total_len = 32 + payload.len() + 8;
        let pad_len = (8 - (total_len % 8)) % 8;
        let full_len = (total_len + pad_len) as u32;
        out.write_u32::<LittleEndian>(full_len).unwrap();
        out.write_u32::<LittleEndian>(0).unwrap();
        out.extend_from_slice(payload);
        out.extend(std::iter::repeat_n(0u8, pad_len + 4));
        out.write_u32::<LittleEndian>(0xDEF5_FADE).unwrap();
        out
    }

    // Section 0: [mrm_pridescex]
    let mut pridesc = Vec::new();
    for val in [0u16, 1, 1, 1, 1, 1, 1, 2, 3, 4] {
        pridesc.write_u16::<LittleEndian>(val)?;
    }

    // Section 1: [mrm_hschemaex]
    let mut hschema = Vec::new();
    hschema.write_u16::<LittleEndian>(1)?;
    hschema.write_u16::<LittleEndian>(0)?;
    hschema.write_u32::<LittleEndian>(3)?; // pkg len "App"
    hschema.write_u32::<LittleEndian>(1)?; // 1 res name
    for cu in "App".encode_utf16().chain(std::iter::once(0)) {
        hschema.write_u16::<LittleEndian>(cu)?;
    }
    hschema.write_u16::<LittleEndian>(4)?; // "Logo"
    for cu in "Logo".encode_utf16().chain(std::iter::once(0)) {
        hschema.write_u16::<LittleEndian>(cu)?;
    }

    // Section 2: [mrm_decn_info]
    let mut decn = Vec::new();
    decn.write_u16::<LittleEndian>(1)?; // 1 qualifier
    decn.write_u16::<LittleEndian>(1)?;
    decn.write_u16::<LittleEndian>(1)?;
    decn.write_u16::<LittleEndian>(0)?;
    decn.write_u16::<LittleEndian>(0)?;
    decn.write_u16::<LittleEndian>(1000)?;
    decn.write_u32::<LittleEndian>(100)?;

    // Section 4: [mrm_dataitem] with 1 large (~4 KiB) UTF-16LE string
    let big_str: String = "a".repeat(2000);
    let mut utf16 = Vec::new();
    for cu in big_str.encode_utf16().chain(std::iter::once(0)) {
        utf16.write_u16::<LittleEndian>(cu)?;
    }
    let mut di = Vec::new();
    di.write_u32::<LittleEndian>(1)?; // num_items = 1
    di.write_u32::<LittleEndian>(0)?; // off = 0
    di.write_u32::<LittleEndian>(utf16.len() as u32)?;
    di.extend_from_slice(&utf16);

    // Section 3: [mrm_res_map2_] with 10,000 candidates all aliasing data_idx = 0
    let mut rm = Vec::new();
    rm.write_u16::<LittleEndian>(1)?;
    rm.write_u16::<LittleEndian>(2)?;
    rm.write_u32::<LittleEndian>(1)?; // map_count = 1
    rm.write_u16::<LittleEndian>(0)?; // item_idx = 0
    rm.write_u16::<LittleEndian>(10_000)?; // cand_count = 10,000
    for _ in 0..10_000 {
        rm.write_u16::<LittleEndian>(0)?; // scale_idx = 0
        rm.write_u16::<LittleEndian>(0)?; // data_idx = 0
    }

    let sec_ids: [&[u8; 16]; 5] = [
        b"[mrm_pridescex] ",
        b"[mrm_hschemaex] ",
        b"[mrm_decn_info] ",
        b"[mrm_res_map2_] ",
        b"[mrm_dataitem]  ",
    ];
    let payloads: [&[u8]; 5] = [&pridesc, &hschema, &decn, &rm, &di];
    let framed: Vec<Vec<u8>> = sec_ids
        .iter()
        .zip(payloads.iter())
        .map(|(id, p)| frame_section(id, p))
        .collect();

    let toc_offset = 48u32;
    let section_data_offset = toc_offset + (5 * 32);
    let mut rel_off = 0u32;
    let mut toc = Vec::new();
    let mut sec_blob = Vec::new();
    for (id, sec) in sec_ids.iter().zip(framed.iter()) {
        toc.extend_from_slice(*id);
        toc.write_u16::<LittleEndian>(0)?;
        toc.write_u16::<LittleEndian>(0)?;
        toc.write_u32::<LittleEndian>(0)?;
        toc.write_u32::<LittleEndian>(rel_off)?;
        toc.write_u32::<LittleEndian>(sec.len() as u32)?;
        sec_blob.extend_from_slice(sec);
        pad8(&mut sec_blob);
        rel_off = sec_blob.len() as u32;
    }

    let total_file_size = section_data_offset + sec_blob.len() as u32 + 16;
    let mut pri = Vec::new();
    pri.extend_from_slice(b"mrm_pri2");
    pri.write_u16::<LittleEndian>(0)?;
    pri.write_u16::<LittleEndian>(1)?;
    pri.write_u32::<LittleEndian>(total_file_size)?;
    pri.write_u32::<LittleEndian>(toc_offset)?;
    pri.write_u32::<LittleEndian>(section_data_offset)?;
    pri.write_u16::<LittleEndian>(5)?;
    pri.write_u16::<LittleEndian>(0)?;
    pri.resize(48, 0);
    pri.extend_from_slice(&toc);
    pri.extend_from_slice(&sec_blob);
    pri.write_u32::<LittleEndian>(0xDEFF_FADE)?;
    pri.write_u32::<LittleEndian>(total_file_size)?;
    pri.extend_from_slice(b"mrm_pri2");

    let err = MrmPriPackage::read(&mut Cursor::new(&pri))
        .expect_err("candidate-aliasing OOM bomb must be rejected");
    assert!(
        format!("{err:#}").contains("amplification cap"),
        "unexpected error: {err:#}"
    );
    Ok(())
}

#[test]
fn test_mrm_pri_nul_prefixed_zero_byte_aliasing_and_oversized_schema_names_rejected(
) -> anyhow::Result<()> {
    use byteorder::{LittleEndian, WriteBytesExt};

    fn pad8(buf: &mut Vec<u8>) {
        let rem = buf.len() % 8;
        if rem != 0 {
            buf.extend(std::iter::repeat_n(0u8, 8 - rem));
        }
    }

    fn frame_section(id: &[u8; 16], payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(id);
        out.write_u32::<LittleEndian>(0).unwrap();
        out.write_u32::<LittleEndian>(0).unwrap();
        let total_len = 32 + payload.len() + 8;
        let pad_len = (8 - (total_len % 8)) % 8;
        let full_len = (total_len + pad_len) as u32;
        out.write_u32::<LittleEndian>(full_len).unwrap();
        out.write_u32::<LittleEndian>(0).unwrap();
        out.extend_from_slice(payload);
        out.extend(std::iter::repeat_n(0u8, pad_len + 4));
        out.write_u32::<LittleEndian>(0xDEF5_FADE).unwrap();
        out
    }

    let build_pri = |hschema: &[u8], rm: &[u8], di: &[u8]| -> Result<Vec<u8>> {
        let mut pridesc = Vec::new();
        for val in [0u16, 1, 1, 1, 1, 1, 1, 2, 3, 4] {
            pridesc.write_u16::<LittleEndian>(val)?;
        }
        let mut decn = Vec::new();
        decn.write_u16::<LittleEndian>(1)?;
        decn.write_u16::<LittleEndian>(1)?;
        decn.write_u16::<LittleEndian>(1)?;
        decn.write_u16::<LittleEndian>(0)?;
        decn.write_u16::<LittleEndian>(0)?;
        decn.write_u16::<LittleEndian>(1000)?;
        decn.write_u32::<LittleEndian>(100)?;

        let sec_ids: [&[u8; 16]; 5] = [
            b"[mrm_pridescex] ",
            b"[mrm_hschemaex] ",
            b"[mrm_decn_info] ",
            b"[mrm_res_map2_] ",
            b"[mrm_dataitem]  ",
        ];
        let payloads: [&[u8]; 5] = [&pridesc, hschema, &decn, rm, di];
        let framed: Vec<Vec<u8>> = sec_ids
            .iter()
            .zip(payloads.iter())
            .map(|(id, p)| frame_section(id, p))
            .collect();

        let toc_offset = 48u32;
        let section_data_offset = toc_offset + (5 * 32);
        let mut rel_off = 0u32;
        let mut toc = Vec::new();
        let mut sec_blob = Vec::new();
        for (id, sec) in sec_ids.iter().zip(framed.iter()) {
            toc.extend_from_slice(*id);
            toc.write_u16::<LittleEndian>(0)?;
            toc.write_u16::<LittleEndian>(0)?;
            toc.write_u32::<LittleEndian>(0)?;
            toc.write_u32::<LittleEndian>(rel_off)?;
            toc.write_u32::<LittleEndian>(sec.len() as u32)?;
            sec_blob.extend_from_slice(sec);
            pad8(&mut sec_blob);
            rel_off = sec_blob.len() as u32;
        }

        let total_file_size = section_data_offset + sec_blob.len() as u32 + 16;
        let mut pri = Vec::new();
        pri.extend_from_slice(b"mrm_pri2");
        pri.write_u16::<LittleEndian>(0)?;
        pri.write_u16::<LittleEndian>(1)?;
        pri.write_u32::<LittleEndian>(total_file_size)?;
        pri.write_u32::<LittleEndian>(toc_offset)?;
        pri.write_u32::<LittleEndian>(section_data_offset)?;
        pri.write_u16::<LittleEndian>(5)?;
        pri.write_u16::<LittleEndian>(0)?;
        pri.resize(48, 0);
        pri.extend_from_slice(&toc);
        pri.extend_from_slice(&sec_blob);
        pri.write_u32::<LittleEndian>(0xDEFF_FADE)?;
        pri.write_u32::<LittleEndian>(total_file_size)?;
        pri.extend_from_slice(b"mrm_pri2");
        Ok(pri)
    };

    // 1. NUL-prefixed 0-byte [mrm_dataitem] aliased across 5,000 candidates must exceed ParseBudget.
    let mut hschema = Vec::new();
    hschema.write_u16::<LittleEndian>(1)?;
    hschema.write_u16::<LittleEndian>(0)?;
    hschema.write_u32::<LittleEndian>(3)?;
    hschema.write_u32::<LittleEndian>(1)?;
    for cu in "App".encode_utf16().chain(std::iter::once(0)) {
        hschema.write_u16::<LittleEndian>(cu)?;
    }
    hschema.write_u16::<LittleEndian>(4)?;
    for cu in "Logo".encode_utf16().chain(std::iter::once(0)) {
        hschema.write_u16::<LittleEndian>(cu)?;
    }

    let mut di = Vec::new();
    di.write_u32::<LittleEndian>(1)?; // 1 data item
    di.write_u32::<LittleEndian>(0)?; // off = 0
    di.write_u32::<LittleEndian>(2)?; // len = 2 bytes ([0x00, 0x00] -> decoded len 0!)
    di.write_u16::<LittleEndian>(0)?; // immediate UTF-16LE NUL

    let mut rm = Vec::new();
    rm.write_u16::<LittleEndian>(1)?;
    rm.write_u16::<LittleEndian>(2)?;
    rm.write_u32::<LittleEndian>(1)?; // 1 resource map entry
    rm.write_u16::<LittleEndian>(0)?; // item_idx = 0
    rm.write_u16::<LittleEndian>(5_000)?; // 5,000 candidates aliasing the 0-byte item
    for _ in 0..5_000 {
        rm.write_u16::<LittleEndian>(0)?;
        rm.write_u16::<LittleEndian>(0)?;
    }

    let nul_bomb = build_pri(&hschema, &rm, &di)?;
    let err = MrmPriPackage::read(&mut Cursor::new(&nul_bomb))
        .expect_err("NUL-prefixed 0-byte candidate aliasing bomb must be rejected by ParseBudget");
    assert!(
        format!("{err:#}").contains("parse memory budget"),
        "expected ParseBudget error, got: {err:#}"
    );

    // 2. Oversized pkg_len (> 4096 UTF-16 units) must be rejected before allocation.
    let mut big_pkg_hs = Vec::new();
    big_pkg_hs.write_u16::<LittleEndian>(1)?;
    big_pkg_hs.write_u16::<LittleEndian>(0)?;
    big_pkg_hs.write_u32::<LittleEndian>(4097)?;
    big_pkg_hs.write_u32::<LittleEndian>(0)?;
    for _ in 0..4097 {
        big_pkg_hs.write_u16::<LittleEndian>(b'A' as u16)?;
    }
    big_pkg_hs.write_u16::<LittleEndian>(0)?;
    let mut empty_rm = Vec::new();
    empty_rm.write_u16::<LittleEndian>(1)?;
    empty_rm.write_u16::<LittleEndian>(2)?;
    empty_rm.write_u32::<LittleEndian>(0)?;
    let mut empty_di = Vec::new();
    empty_di.write_u32::<LittleEndian>(0)?;
    let big_pkg_pri = build_pri(&big_pkg_hs, &empty_rm, &empty_di)?;
    let err_pkg = MrmPriPackage::read(&mut Cursor::new(&big_pkg_pri))
        .expect_err("pkg_len > 4096 must be rejected");
    assert!(
        format!("{err_pkg:#}").contains("exceeds maximum"),
        "unexpected error: {err_pkg:#}"
    );

    // 3. Oversized resource name nlen (> 4096 UTF-16 units) must be rejected before allocation.
    let mut big_name_hs = Vec::new();
    big_name_hs.write_u16::<LittleEndian>(1)?;
    big_name_hs.write_u16::<LittleEndian>(0)?;
    big_name_hs.write_u32::<LittleEndian>(3)?;
    big_name_hs.write_u32::<LittleEndian>(1)?;
    for cu in "App".encode_utf16().chain(std::iter::once(0)) {
        big_name_hs.write_u16::<LittleEndian>(cu)?;
    }
    big_name_hs.write_u16::<LittleEndian>(4097)?;
    for _ in 0..4097 {
        big_name_hs.write_u16::<LittleEndian>(b'N' as u16)?;
    }
    big_name_hs.write_u16::<LittleEndian>(0)?;
    let big_name_pri = build_pri(&big_name_hs, &empty_rm, &empty_di)?;
    let err_name = MrmPriPackage::read(&mut Cursor::new(&big_name_pri))
        .expect_err("nlen > 4096 must be rejected");
    assert!(
        format!("{err_name:#}").contains("exceeds maximum"),
        "unexpected error: {err_name:#}"
    );

    Ok(())
}

#[test]
fn test_mrm_pri_rejects_swapped_section_refs_and_unaligned_data_offset() -> Result<()> {
    use std::io::Cursor;

    let mut builder = MrmPriPackageBuilder::new("Contoso.MrmRefs");
    builder.add_asset_scale_variants(
        "Assets",
        "Logo.png",
        &[(100, "Assets\\Logo.png".to_string())],
    );
    let pri = builder.finish()?;
    let mut pri_bytes = Vec::new();
    pri.write(&mut pri_bytes)?;

    // Verify baseline parses cleanly.
    let _ = MrmPriPackage::read(&mut Cursor::new(&pri_bytes))?;

    // 1. Mutate pridescex.schema_idx (at TOC entry 0's section data + 12) to point to [mrm_dataitem] (index 4).
    let section_data_offset = u32::from_le_bytes(pri_bytes[20..24].try_into()?) as usize;
    let mut swapped = pri_bytes.clone();
    // First section is [mrm_pridescex] at section_data_offset; section header is 32 bytes, schema_idx is at payload + 12.
    let schema_idx_off = section_data_offset + 32 + 12;
    swapped[schema_idx_off..schema_idx_off + 2].copy_from_slice(&4u16.to_le_bytes());
    let err_swapped = MrmPriPackage::read(&mut Cursor::new(&swapped))
        .expect_err("swapped pridescex.schema_idx must be rejected");
    assert!(
        format!("{err_swapped:#}").contains("points to wrong section type"),
        "unexpected error: {err_swapped:#}"
    );

    // 2. Misalign section_data_offset by inserting 4 padding bytes between TOC and section_data_offset
    //    and updating total_file_size + trailer size accordingly.
    let mut unaligned = Vec::with_capacity(pri_bytes.len() + 4);
    unaligned.extend_from_slice(&pri_bytes[..section_data_offset]);
    unaligned.extend_from_slice(&[0u8; 4]);
    unaligned.extend_from_slice(&pri_bytes[section_data_offset..]);
    let new_total = (unaligned.len() as u32).to_le_bytes();
    let new_sdo = ((section_data_offset + 4) as u32).to_le_bytes();
    unaligned[12..16].copy_from_slice(&new_total);
    unaligned[20..24].copy_from_slice(&new_sdo);
    let trailer_size_off = unaligned.len() - 12;
    unaligned[trailer_size_off..trailer_size_off + 4].copy_from_slice(&new_total);

    let err_align = MrmPriPackage::read(&mut Cursor::new(&unaligned))
        .expect_err("unaligned section_data_offset must be rejected");
    assert!(
        format!("{err_align:#}").contains("not 8-byte aligned"),
        "unexpected error: {err_align:#}"
    );

    Ok(())
}

#[test]
fn test_mrm_pri_parse_budget_charges_hschemaex() -> Result<()> {
    use byteorder::{LittleEndian, WriteBytesExt};
    use std::io::Cursor;

    let pad8 = |buf: &mut Vec<u8>| {
        while !buf.len().is_multiple_of(8) {
            buf.push(0);
        }
    };
    let frame_section = |id: &[u8; 16], payload: &[u8]| -> Result<Vec<u8>> {
        let mut s = Vec::new();
        let mut plen = 32 + payload.len() + 8;
        let pad = (8 - (plen % 8)) % 8;
        plen += pad;
        s.extend_from_slice(id);
        s.write_u32::<LittleEndian>(0)?;
        s.write_u32::<LittleEndian>(0)?;
        s.write_u32::<LittleEndian>(plen as u32)?;
        s.write_u32::<LittleEndian>(0)?;
        s.extend_from_slice(payload);
        s.resize(32 + payload.len() + pad + 4, 0);
        s.write_u32::<LittleEndian>(0xDEF5_FADE)?;
        Ok(s)
    };

    // Build a PRI with 5,000 1-char resource names in [mrm_hschemaex]:
    // 6 bytes per entry on disk vs 25 bytes charged by ParseBudget (1 + 24), exceeding 4x raw.len().
    let mut hschema = Vec::new();
    hschema.write_u16::<LittleEndian>(1)?;
    hschema.write_u16::<LittleEndian>(0)?;
    hschema.write_u32::<LittleEndian>(3)?;
    hschema.write_u32::<LittleEndian>(5_000)?;
    for cu in "App".encode_utf16().chain(std::iter::once(0)) {
        hschema.write_u16::<LittleEndian>(cu)?;
    }
    for _ in 0..5_000 {
        hschema.write_u16::<LittleEndian>(1)?;
        hschema.write_u16::<LittleEndian>(b'A' as u16)?;
        hschema.write_u16::<LittleEndian>(0)?;
    }

    let mut decn = Vec::new();
    decn.write_u16::<LittleEndian>(0)?;
    decn.write_u16::<LittleEndian>(0)?;
    decn.write_u16::<LittleEndian>(0)?;
    decn.write_u16::<LittleEndian>(0)?;

    let mut rm = Vec::new();
    rm.write_u16::<LittleEndian>(1)?;
    rm.write_u16::<LittleEndian>(2)?;
    rm.write_u32::<LittleEndian>(0)?;

    let mut di = Vec::new();
    di.write_u32::<LittleEndian>(0)?;

    let mut desc = Vec::new();
    desc.write_u16::<LittleEndian>(0)?;
    desc.write_u16::<LittleEndian>(0)?;
    desc.write_u16::<LittleEndian>(1)?;
    desc.write_u16::<LittleEndian>(1)?;
    desc.write_u16::<LittleEndian>(1)?;
    desc.write_u16::<LittleEndian>(0)?;
    desc.write_u16::<LittleEndian>(1)?;
    desc.write_u16::<LittleEndian>(2)?;
    desc.write_u16::<LittleEndian>(3)?;
    desc.write_u16::<LittleEndian>(4)?;

    let secs: [(&[u8; 16], Vec<u8>); 5] = [
        (
            b"[mrm_pridescex] ",
            frame_section(b"[mrm_pridescex] ", &desc)?,
        ),
        (
            b"[mrm_hschemaex] ",
            frame_section(b"[mrm_hschemaex] ", &hschema)?,
        ),
        (
            b"[mrm_decn_info] ",
            frame_section(b"[mrm_decn_info] ", &decn)?,
        ),
        (
            b"[mrm_res_map2_] ",
            frame_section(b"[mrm_res_map2_] ", &rm)?,
        ),
        (
            b"[mrm_dataitem]  ",
            frame_section(b"[mrm_dataitem]  ", &di)?,
        ),
    ];

    let mut toc = Vec::new();
    let mut sec_blob = Vec::new();
    for (id, bytes) in &secs {
        pad8(&mut sec_blob);
        let rel_off = sec_blob.len() as u32;
        toc.extend_from_slice(*id);
        toc.write_u16::<LittleEndian>(0)?;
        toc.write_u16::<LittleEndian>(0)?;
        toc.write_u32::<LittleEndian>(0)?;
        toc.write_u32::<LittleEndian>(rel_off)?;
        toc.write_u32::<LittleEndian>(bytes.len() as u32)?;
        sec_blob.extend_from_slice(bytes);
    }

    let toc_offset = 48u32;
    let section_data_offset = (toc_offset as usize + toc.len()).div_ceil(8) as u32 * 8;
    let total_file_size = section_data_offset + sec_blob.len() as u32 + 16;

    let mut pri = Vec::with_capacity(total_file_size as usize);
    pri.extend_from_slice(b"mrm_pri2");
    pri.write_u16::<LittleEndian>(0)?;
    pri.write_u16::<LittleEndian>(1)?;
    pri.write_u32::<LittleEndian>(total_file_size)?;
    pri.write_u32::<LittleEndian>(toc_offset)?;
    pri.write_u32::<LittleEndian>(section_data_offset)?;
    pri.write_u16::<LittleEndian>(5)?;
    pri.write_u16::<LittleEndian>(0)?;
    pri.resize(48, 0);
    pri.extend_from_slice(&toc);
    pri.resize(section_data_offset as usize, 0);
    pri.extend_from_slice(&sec_blob);
    pri.write_u32::<LittleEndian>(0xDEFF_FADE)?;
    pri.write_u32::<LittleEndian>(total_file_size)?;
    pri.extend_from_slice(b"mrm_pri2");

    let err = MrmPriPackage::read(&mut Cursor::new(&pri))
        .expect_err("many [mrm_hschemaex] resource names must hit ParseBudget");
    assert!(
        format!("{err:#}").contains("amplification cap"),
        "expected ParseBudget error, got: {err:#}"
    );
    Ok(())
}

#[test]
fn test_mrm_add_asset_scale_variants_handles_non_ascii_scope() {
    let mut builder = MrmPriPackageBuilder::new("Contoso.Utf8");
    // Multi-byte UTF-8 character straddling byte index 6 must never panic.
    builder.add_asset_scale_variants("café/α", "logo.png", &[(100, "logo.png".into())]);
    // ASCII prefix stripping stays case-insensitive.
    builder.add_asset_scale_variants("fIlEs/Sub", "icon.png", &[(200, "icon.png".into())]);
    let pri = builder.finish().expect("finish pri");
    assert!(pri.resources.contains_key("Files/café/α/logo.png"));
    assert!(pri.resources.contains_key("Files/Sub/icon.png"));
}
