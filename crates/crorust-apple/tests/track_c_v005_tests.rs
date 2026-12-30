mod common;

use anyhow::Result;
use crorust_apple::codesign::blobs::{
    encode_blob_wrapper, encode_code_directory, encode_superblob, parse_superblob,
    CodeDirectoryParams, SpecialSlotDigests, CSSLOT_CODEDIRECTORY, CSSLOT_SIGNATURESLOT,
    CS_SUPPORTS_EXECSEG,
};
use crorust_apple::codesign::cms::sign_code_directory_cms;
use crorust_apple::codesign::macho::{CPU_TYPE_ARM64, CPU_TYPE_X86_64, MH_EXECUTE, MH_MAGIC_64};
use crorust_apple::codesign::{
    create_universal_macho_file, extract_all_cdhashes_20, sign_bundle, sign_macho_bytes,
    staple_ticket_to_app, verify_macho_bytes_authenticity, BundleSignOptions, MachoSignOptions,
};
use crorust_apple::{
    create_disk_image, create_ipa, sign_disk_image, verify_bundle, verify_dmg_archive,
    verify_dmg_authenticity, verify_ipa_authenticity, AppBundleDirector, DarwinPropertyList,
};
use crorust_common::crypto::cms::{CmsContentMode, CmsSignedDataBuilder, RsaCmsSigOidMode};
use crorust_common::crypto::trust::{TrustPolicy, TrustStatus};
use crorust_common::{IdentityKeypair, SigningKeyAlgorithm};
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;

const OID_DATA: &[u32] = &[1, 2, 840, 113549, 1, 7, 1];
const KOLY_SIZE: usize = 512;
const KOLY_SIG_OFFSET_POS: usize = 296;
const KOLY_SIG_SIZE_POS: usize = 304;

fn make_s8ch_payload(cdhashes: &[[u8; 20]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + cdhashes.len() * 20);
    out.extend_from_slice(b"s8ch");
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(cdhashes.len() as u32).to_le_bytes());
    for h in cdhashes {
        out.extend_from_slice(h);
    }
    out
}

fn make_cms_attached(payload: &[u8], signer: &IdentityKeypair) -> Vec<u8> {
    CmsSignedDataBuilder {
        signer,
        algorithm: SigningKeyAlgorithm::RsaPkcs1v15Sha256,
        content_type_oid: OID_DATA,
        content_mode: CmsContentMode::AttachedRfc5652OctetString { data: payload },
        rsa_oid_mode: RsaCmsSigOidMode::Sha256WithRsa,
        timestamp_attr_oid: None,
    }
    .build_der(None)
    .expect("build attached CMS")
}

fn make_thin_macho64(cputype: u32, cpusubtype: u32) -> Vec<u8> {
    let mut buf = common::build_minimal_macho64_binary(MH_EXECUTE);
    buf[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
    buf[4..8].copy_from_slice(&cputype.to_le_bytes());
    buf[8..12].copy_from_slice(&cpusubtype.to_le_bytes());
    buf
}

fn make_unauth_alt_cd(code_limit: u64, page_size_shift: u8) -> Result<Vec<u8>> {
    let n_slots = if code_limit == 0 {
        0
    } else if page_size_shift == 0 {
        1
    } else {
        code_limit.div_ceil(1u64 << page_size_shift) as usize
    };
    let slots = vec![[0x11u8; 32]; n_slots];
    let params = CodeDirectoryParams::new(CS_SUPPORTS_EXECSEG, 0, "com.evil.smuggled", code_limit)
        .with_page_size_shift(page_size_shift);
    encode_code_directory(&params, &slots)
}

#[test]
fn test_sec01_superblob_smuggling_and_duplicate_slots_rejected() -> Result<()> {
    let signer = IdentityKeypair::debug_identity();

    // 1. Signed Mach-O with unauthenticated alternate CodeDirectory slot 0x1000.
    let raw = common::build_minimal_macho64_binary(MH_EXECUTE);
    let opts = MachoSignOptions::new("com.example.sec01").with_signer(Some(signer));
    let (signed, _) = sign_macho_bytes(&raw, &opts, None)?;
    let ok_report = verify_macho_bytes_authenticity(
        &signed,
        std::path::Path::new("ok"),
        &TrustPolicy::IntegrityOnly,
    )?;
    assert!(ok_report.verified_integrity);

    let mach = crorust_apple::codesign::macho::MachFile::parse(&signed)?;
    let (dataoff, sb_bytes) = mach.slices()[0]
        .code_signature_dataoff_and_bytes()?
        .unwrap();
    let entries = parse_superblob(sb_bytes)?;

    let mut smuggled_entries = entries.clone();
    let alt_cd = make_unauth_alt_cd(dataoff as u64, 12)?;
    smuggled_entries.push((0x1000, alt_cd));
    let smuggled_sb = encode_superblob(smuggled_entries)?;
    let mut smuggled_macho = signed[..dataoff].to_vec();
    smuggled_macho.extend_from_slice(&smuggled_sb);
    // Patch LC_CODE_SIGNATURE datasize (offset 168 + 12 = 180? Find dynamically).
    patch_lc_codesig_size(&mut smuggled_macho, smuggled_sb.len() as u32);
    assert!(
        verify_macho_bytes_authenticity(
            &smuggled_macho,
            std::path::Path::new("smuggled"),
            &TrustPolicy::IntegrityOnly
        )
        .is_err(),
        "Unauthenticated alternate CD slot 0x1000 in signed Mach-O must be rejected"
    );

    // 2. Duplicate slot IDs in Mach-O SuperBlob.
    let mut dup_entries = entries;
    let dup_cd = dup_entries
        .iter()
        .find(|(s, _)| *s == CSSLOT_CODEDIRECTORY)
        .unwrap()
        .clone();
    dup_entries.push(dup_cd);
    let dup_sb = encode_superblob(dup_entries)?;
    let mut dup_macho = signed[..dataoff].to_vec();
    dup_macho.extend_from_slice(&dup_sb);
    patch_lc_codesig_size(&mut dup_macho, dup_sb.len() as u32);
    let err = verify_macho_bytes_authenticity(
        &dup_macho,
        std::path::Path::new("dup"),
        &TrustPolicy::IntegrityOnly,
    )
    .expect_err("Duplicate CS_SuperBlob slot must be rejected");
    assert!(err.to_string().contains("duplicate slot"), "err={err}");

    // 3. Ad-hoc Mach-O with non-empty CSSLOT_SIGNATURESLOT (recompute page 0 so the
    //    test specifically exercises the ad-hoc CSSLOT_SIGNATURESLOT rejection guard).
    let adhoc_opts = MachoSignOptions::new("com.example.adhoc");
    let (adhoc_signed, _) = sign_macho_bytes(&raw, &adhoc_opts, None)?;
    let adhoc_mach = crorust_apple::codesign::macho::MachFile::parse(&adhoc_signed)?;
    let (adhoc_off, adhoc_sb) = adhoc_mach.slices()[0]
        .code_signature_dataoff_and_bytes()?
        .unwrap();
    let mut adhoc_entries = parse_superblob(adhoc_sb)?;
    adhoc_entries.retain(|(s, _)| *s != CSSLOT_SIGNATURESLOT);
    adhoc_entries.push((CSSLOT_SIGNATURESLOT, encode_blob_wrapper(b"smuggled-cms")?));
    let mut bad_adhoc_sb = encode_superblob(adhoc_entries.clone())?;
    let mut bad_adhoc = adhoc_signed[..adhoc_off].to_vec();
    bad_adhoc.extend_from_slice(&bad_adhoc_sb);
    patch_lc_codesig_size(&mut bad_adhoc, bad_adhoc_sb.len() as u32);
    // Recompute page 0 hash in the ad-hoc CodeDirectory so header change passes hashing.
    let new_page0: [u8; 32] = Sha256::digest(&bad_adhoc[..adhoc_off.min(4096)]).into();
    if let Some((_, cd_bytes)) = adhoc_entries
        .iter_mut()
        .find(|(s, _)| *s == CSSLOT_CODEDIRECTORY)
    {
        let hash_offset = u32::from_be_bytes(cd_bytes[16..20].try_into().unwrap()) as usize;
        cd_bytes[hash_offset..hash_offset + 32].copy_from_slice(&new_page0);
    }
    bad_adhoc_sb = encode_superblob(adhoc_entries)?;
    bad_adhoc.truncate(adhoc_off);
    bad_adhoc.extend_from_slice(&bad_adhoc_sb);
    let err = verify_macho_bytes_authenticity(
        &bad_adhoc,
        std::path::Path::new("bad_adhoc"),
        &TrustPolicy::IntegrityOnly,
    )
    .expect_err("Ad-hoc Mach-O with non-empty CSSLOT_SIGNATURESLOT must be rejected");
    assert!(
        err.to_string()
            .contains("must not contain non-empty CSSLOT_SIGNATURESLOT"),
        "err={err}"
    );

    // 4. Signed DMG with unauthenticated alternate slot 0x1000 and duplicate slot.
    let tmp = tempfile::tempdir()?;
    let app_dir = tmp.path().join("Demo.app");
    std::fs::create_dir_all(app_dir.join("Contents"))?;
    std::fs::write(app_dir.join("Contents/hello.txt"), b"hello")?;
    let dmg_path = tmp.path().join("Demo.dmg");
    create_disk_image(&app_dir, &dmg_path, "Demo")?;
    sign_disk_image(&dmg_path, signer, "com.example.demo")?;

    let dmg_bytes = std::fs::read(&dmg_path)?;
    let koly_start = dmg_bytes.len() - KOLY_SIZE;
    let sig_offset = u64::from_be_bytes(
        dmg_bytes[koly_start + KOLY_SIG_OFFSET_POS..koly_start + KOLY_SIG_OFFSET_POS + 8]
            .try_into()
            .unwrap(),
    );
    let sig_size = u64::from_be_bytes(
        dmg_bytes[koly_start + KOLY_SIG_SIZE_POS..koly_start + KOLY_SIG_SIZE_POS + 8]
            .try_into()
            .unwrap(),
    );
    let dmg_entries =
        parse_superblob(&dmg_bytes[sig_offset as usize..(sig_offset + sig_size) as usize])?;

    let mut dmg_smug = dmg_entries.clone();
    dmg_smug.push((0x1000, make_unauth_alt_cd(sig_offset, 0)?));
    let dmg_smug_sb = encode_superblob(dmg_smug)?;
    let dmg_smug_path = tmp.path().join("Smuggled.dmg");
    write_dmg_with_superblob(
        &dmg_smug_path,
        &dmg_bytes[..sig_offset as usize],
        &dmg_bytes[koly_start..],
        &dmg_smug_sb,
        sig_offset,
    )?;
    assert!(
        verify_dmg_authenticity(&dmg_smug_path, &TrustPolicy::IntegrityOnly).is_err(),
        "Unauthenticated 0x1000 slot in signed DMG must be rejected"
    );

    let mut dmg_dup = dmg_entries;
    let first_cd = dmg_dup
        .iter()
        .find(|(s, _)| *s == CSSLOT_CODEDIRECTORY)
        .unwrap()
        .clone();
    dmg_dup.push(first_cd);
    let dmg_dup_sb = encode_superblob(dmg_dup)?;
    let dmg_dup_path = tmp.path().join("Dup.dmg");
    write_dmg_with_superblob(
        &dmg_dup_path,
        &dmg_bytes[..sig_offset as usize],
        &dmg_bytes[koly_start..],
        &dmg_dup_sb,
        sig_offset,
    )?;
    let err = verify_dmg_authenticity(&dmg_dup_path, &TrustPolicy::IntegrityOnly)
        .expect_err("Duplicate slot in DMG CS_SuperBlob must be rejected");
    let err_chain = format!("{err:#}").to_ascii_lowercase();
    assert!(
        err_chain.contains("duplicate") || err_chain.contains("superblob framing"),
        "err={err_chain}"
    );

    Ok(())
}

fn patch_lc_codesig_size(macho: &mut [u8], new_datasize: u32) {
    let ncmds = u32::from_le_bytes(macho[16..20].try_into().unwrap());
    let mut off = 32usize;
    for _ in 0..ncmds {
        let cmd = u32::from_le_bytes(macho[off..off + 4].try_into().unwrap());
        let cmdsize = u32::from_le_bytes(macho[off + 4..off + 8].try_into().unwrap()) as usize;
        if cmd == 0x1d {
            macho[off + 12..off + 16].copy_from_slice(&new_datasize.to_le_bytes());
        } else if cmd == 0x19 && &macho[off + 8..off + 18] == b"__LINKEDIT" {
            let dataoff = macho_code_sig_dataoff(macho) as u64;
            let fileoff = u64::from_le_bytes(macho[off + 40..off + 48].try_into().unwrap());
            let new_fs = dataoff + u64::from(new_datasize) - fileoff;
            macho[off + 48..off + 56].copy_from_slice(&new_fs.to_le_bytes());
        }
        off += cmdsize;
    }
}

fn macho_code_sig_dataoff(macho: &[u8]) -> u32 {
    let ncmds = u32::from_le_bytes(macho[16..20].try_into().unwrap());
    let mut off = 32usize;
    for _ in 0..ncmds {
        let cmd = u32::from_le_bytes(macho[off..off + 4].try_into().unwrap());
        let cmdsize = u32::from_le_bytes(macho[off + 4..off + 8].try_into().unwrap()) as usize;
        if cmd == 0x1d {
            return u32::from_le_bytes(macho[off + 8..off + 12].try_into().unwrap());
        }
        off += cmdsize;
    }
    0
}

fn write_dmg_with_superblob(
    path: &std::path::Path,
    prefix: &[u8],
    koly_orig: &[u8],
    superblob: &[u8],
    sig_offset: u64,
) -> Result<()> {
    let mut out = Vec::with_capacity(prefix.len() + superblob.len() + KOLY_SIZE);
    out.extend_from_slice(prefix);
    out.extend_from_slice(superblob);
    let mut koly = [0u8; KOLY_SIZE];
    koly.copy_from_slice(koly_orig);
    koly[KOLY_SIG_OFFSET_POS..KOLY_SIG_OFFSET_POS + 8].copy_from_slice(&sig_offset.to_be_bytes());
    koly[KOLY_SIG_SIZE_POS..KOLY_SIG_SIZE_POS + 8]
        .copy_from_slice(&(superblob.len() as u64).to_be_bytes());
    out.extend_from_slice(&koly);
    std::fs::write(path, out)?;
    Ok(())
}

#[test]
fn test_dmg_page_size_shift_bounds_and_unsigned_stub_rejected() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let signer = IdentityKeypair::debug_identity();

    // 1. Bare 512-byte zeroed koly stub must be rejected by verify_dmg_archive.
    let stub_path = tmp.path().join("stub.dmg");
    let mut koly = [0u8; KOLY_SIZE];
    koly[0..4].copy_from_slice(b"koly");
    koly[4..8].copy_from_slice(&4u32.to_be_bytes());
    koly[8..12].copy_from_slice(&(KOLY_SIZE as u32).to_be_bytes());
    std::fs::write(&stub_path, koly)?;
    assert!(
        verify_dmg_archive(&stub_path).is_err(),
        "Bare 512-byte unsigned koly stub must be rejected"
    );

    // 2. Paged DMG with page_size_shift = 1..=9 must be rejected; shift = 12 (4 KiB) accepted.
    let payload = vec![0xABu8; 5000];
    let build_paged_dmg = |shift: u8| -> Result<std::path::PathBuf> {
        let p = tmp.path().join(format!("shift_{shift}.dmg"));
        let page_size = 1usize << shift;
        let slots: Vec<[u8; 32]> = payload
            .chunks(page_size)
            .map(|c| Sha256::digest(c).into())
            .collect();
        let mut koly_stub = [0u8; KOLY_SIZE];
        koly_stub[0..4].copy_from_slice(b"koly");
        koly_stub[4..8].copy_from_slice(&4u32.to_be_bytes());
        koly_stub[8..12].copy_from_slice(&(KOLY_SIZE as u32).to_be_bytes());
        koly_stub[KOLY_SIG_OFFSET_POS..KOLY_SIG_OFFSET_POS + 8]
            .copy_from_slice(&(payload.len() as u64).to_be_bytes());
        let slot6: [u8; 32] = Sha256::digest(koly_stub).into();
        let cd = encode_code_directory(
            &CodeDirectoryParams::new(
                CS_SUPPORTS_EXECSEG,
                0,
                "com.example.paged",
                payload.len() as u64,
            )
            .with_page_size_shift(shift)
            .with_special_slots(SpecialSlotDigests::new().with_rep_specific(Some(slot6))),
            &slots,
        )?;
        let cms = sign_code_directory_cms(&cd, signer, None)?;
        let sb = encode_superblob(vec![
            (CSSLOT_CODEDIRECTORY, cd),
            (CSSLOT_SIGNATURESLOT, encode_blob_wrapper(&cms)?),
        ])?;
        write_dmg_with_superblob(&p, &payload, &koly_stub, &sb, payload.len() as u64)?;
        Ok(p)
    };

    for bad_shift in 1u8..=9 {
        let bad = build_paged_dmg(bad_shift)?;
        assert!(
            verify_dmg_authenticity(&bad, &TrustPolicy::IntegrityOnly).is_err(),
            "DMG page_size_shift={bad_shift} must be rejected"
        );
    }
    let valid_4k = build_paged_dmg(12)?;
    let report = verify_dmg_authenticity(&valid_4k, &TrustPolicy::IntegrityOnly)?;
    assert!(report.verified_integrity);

    Ok(())
}

#[test]
fn test_provisioning_profile_expired_and_wrong_team_rejected() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let signer = IdentityKeypair::debug_identity();
    let exe_path = tmp.path().join("IosApp");
    std::fs::write(&exe_path, common::build_minimal_macho64_binary(MH_EXECUTE))?;

    let make_ios_app = |subdir: &str, profile_xml: &str| -> Result<std::path::PathBuf> {
        let out_dir = tmp.path().join(subdir);
        std::fs::create_dir_all(&out_dir)?;
        let plist =
            DarwinPropertyList::new_ios_app("com.example.provtest", "ProvApp", "IosApp", "1.0.0");
        let mut bundle = AppBundleDirector::new(&out_dir, plist)?;
        bundle.stage_bundle_executable(&exe_path)?;
        bundle.seal_and_sign(Some(signer.clone()))?;
        let appdir = bundle.bundle_appdir().to_path_buf();
        let profile_cms = make_cms_attached(profile_xml.as_bytes(), signer);
        std::fs::write(appdir.join("embedded.mobileprovision"), profile_cms)?;
        // Note: re-sign so embedded.mobileprovision is sealed in CodeResources.
        sign_bundle(
            &appdir,
            &BundleSignOptions::new().with_signer(Some(signer)),
            None,
        )?;
        Ok(appdir)
    };

    // 1. Expired profile -> verified_integrity == false & Untrusted.
    let expired_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
    <key>ExpirationDate</key><date>2000-01-01T00:00:00Z</date>
    <key>Entitlements</key><dict><key>get-task-allow</key><true/></dict>
</dict></plist>"#;
    let expired_app = make_ios_app("expired", expired_xml)?;
    let expired_report = verify_bundle(&expired_app, &TrustPolicy::IntegrityOnly)?;
    assert!(!expired_report.verified_integrity);
    assert_eq!(expired_report.trust_status, TrustStatus::Untrusted);

    let expired_ipa = tmp.path().join("expired.ipa");
    create_ipa(&expired_app, &expired_ipa, "ProvApp")?;
    let expired_ipa_report = verify_ipa_authenticity(&expired_ipa, &TrustPolicy::IntegrityOnly)?;
    assert!(!expired_ipa_report.verified_integrity);
    assert_eq!(expired_ipa_report.trust_status, TrustStatus::Untrusted);

    // 2. Wrong team ID profile -> Err.
    let mut team_app_dir = tmp.path().join("wrong_team_src");
    std::fs::create_dir_all(&team_app_dir)?;
    let mut plist =
        DarwinPropertyList::new_ios_app("com.example.provteam", "TeamApp", "IosApp", "1.0.0");
    plist.bundle_name = Some("TeamApp".to_string());
    let mut bundle = AppBundleDirector::new(&team_app_dir, plist)?;
    bundle.stage_bundle_executable(&exe_path)?;
    // Sign with a profile whose DeveloperCertificates doesn't include signer cert.
    let wrong_cert_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
    <key>ExpirationDate</key><date>2099-01-01T00:00:00Z</date>
    <key>DeveloperCertificates</key><array><data>AAECAw==</data></array>
    <key>Entitlements</key><dict><key>get-task-allow</key><true/></dict>
</dict></plist>"#;
    let wrong_cms = make_cms_attached(wrong_cert_xml.as_bytes(), signer);
    let appdir = bundle.bundle_appdir().to_path_buf();
    std::fs::write(appdir.join("embedded.mobileprovision"), wrong_cms)?;
    bundle.seal_and_sign(Some(signer.clone()))?;
    assert!(
        verify_bundle(&appdir, &TrustPolicy::IntegrityOnly).is_err(),
        "Provisioning profile with non-matching DeveloperCertificates must fail"
    );
    team_app_dir.push("wrong_team.ipa");
    create_ipa(&appdir, &team_app_dir, "TeamApp")?;
    assert!(
        verify_ipa_authenticity(&team_app_dir, &TrustPolicy::IntegrityOnly).is_err(),
        "IPA verification must reject non-matching provisioning profile"
    );

    Ok(())
}

#[test]
fn test_non_ascii_coderesources_nfc_nfd_and_collision_rejected() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let signer = IdentityKeypair::debug_identity();
    let exe_path = tmp.path().join("unicode_bin");
    std::fs::write(&exe_path, common::build_minimal_macho64_binary(MH_EXECUTE))?;

    let nfc_name = "Caf\u{00E9}.png"; // NFC
    let nfd_name: String = nfc_name.nfd().collect(); // NFD
    assert_ne!(nfc_name, nfd_name);

    // 1. Sign with NFC filename, rename on disk to NFD, verify passes.
    let asset_src = tmp.path().join("cafe.png");
    std::fs::write(&asset_src, b"png-bytes")?;
    let plist = DarwinPropertyList::new_macos_app(
        "com.example.unicode",
        "UnicodeApp",
        "unicode_bin",
        "1.0.0",
    );
    let mut bundle = AppBundleDirector::new(&tmp.path().join("ok"), plist.clone())?;
    bundle.stage_bundle_executable(&exe_path)?;
    bundle.add_resource_file(&asset_src, std::path::Path::new(nfc_name))?;
    bundle.seal_and_sign(Some(signer.clone()))?;

    let appdir = bundle.bundle_appdir().to_path_buf();
    let nfc_path = appdir.join("Contents/Resources").join(nfc_name);
    let nfd_path = appdir.join("Contents/Resources").join(&nfd_name);
    std::fs::rename(&nfc_path, &nfd_path)?;
    if !nfc_path.exists() {
        let report = verify_bundle(&appdir, &TrustPolicy::IntegrityOnly)?;
        assert!(report.verified_integrity);
    }

    // 2. NFD-colliding siblings must fail signing.
    let mut col_bundle = AppBundleDirector::new(&tmp.path().join("collide"), plist)?;
    col_bundle.stage_bundle_executable(&exe_path)?;
    col_bundle.add_resource_file(&asset_src, std::path::Path::new(nfc_name))?;
    let col_nfd = col_bundle
        .bundle_appdir()
        .join("Contents/Resources")
        .join(&nfd_name);
    if !col_nfd.exists() {
        std::fs::write(&col_nfd, b"collision")?;
        let err = col_bundle
            .seal_and_sign(Some(signer.clone()))
            .expect_err("NFD-colliding sibling filenames must fail CodeResources generation");
        assert!(
            err.to_string().contains("NFD-colliding"),
            "unexpected error: {err}"
        );
    }

    Ok(())
}

#[test]
fn test_universal_app_staple_rejects_partial_ticket() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let signer = IdentityKeypair::debug_identity();

    let arm_path = tmp.path().join("bin_arm64");
    let x86_path = tmp.path().join("bin_x86_64");
    std::fs::write(&arm_path, make_thin_macho64(CPU_TYPE_ARM64, 0))?;
    std::fs::write(&x86_path, make_thin_macho64(CPU_TYPE_X86_64, 3))?;
    let uni_path = tmp.path().join("uni_app");
    create_universal_macho_file(&[arm_path.as_path(), x86_path.as_path()], &uni_path)?;

    let plist =
        DarwinPropertyList::new_macos_app("com.example.unistaple", "UniStaple", "uni_app", "1.0.0");
    let mut bundle = AppBundleDirector::new(tmp.path(), plist)?;
    bundle.stage_bundle_executable(&uni_path)?;
    bundle.seal_and_sign(Some(signer.clone()))?;
    let appdir = bundle.bundle_appdir().to_path_buf();

    let cdhashes = extract_all_cdhashes_20(&appdir)?;
    assert_eq!(cdhashes.len(), 2);

    // Partial ticket containing only arm64 CDHash must be rejected by staple_ticket_to_app.
    let partial_ticket = make_cms_attached(&make_s8ch_payload(&[cdhashes[0]]), signer);
    let err = staple_ticket_to_app(&appdir, &partial_ticket)
        .expect_err("staple_ticket_to_app must reject partial ticket on Universal .app");
    assert!(
        err.to_string()
            .contains("does not contain slice 20-byte CDHash"),
        "unexpected error: {err}"
    );

    // Full ticket containing both CDHashes must succeed and pass verify_bundle.
    let full_ticket = make_cms_attached(&make_s8ch_payload(&cdhashes), signer);
    staple_ticket_to_app(&appdir, &full_ticket)?;
    let report = verify_bundle(&appdir, &TrustPolicy::IntegrityOnly)?;
    assert!(report.verified_integrity);
    Ok(())
}

#[cfg(unix)]
#[test]
fn test_sec06_symlinked_macos_dir_rejected_by_staple_and_cdhash() -> Result<()> {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir()?;
    let signer = IdentityKeypair::debug_identity();
    let app_dir = tmp.path().join("SymMacOS.app");
    let contents = app_dir.join("Contents");
    let external_macos = tmp.path().join("external_macos");
    std::fs::create_dir_all(&contents)?;
    std::fs::create_dir_all(&external_macos)?;

    let plist =
        DarwinPropertyList::new_macos_app("com.example.symmacos", "SymMacOS", "sym_bin", "1.0.0");
    plist.write_to_file(&contents.join("Info.plist"))?;

    let raw = common::build_minimal_macho64_binary(MH_EXECUTE);
    let (signed, info) = sign_macho_bytes(
        &raw,
        &MachoSignOptions::new("com.example.symmacos").with_signer(Some(signer)),
        None,
    )?;
    std::fs::write(external_macos.join("sym_bin"), &signed)?;
    symlink(&external_macos, contents.join("MacOS"))?;

    assert!(
        extract_all_cdhashes_20(&app_dir).is_err(),
        "extract_all_cdhashes_20 must reject symlinked Contents/MacOS"
    );
    let ticket = make_cms_attached(&make_s8ch_payload(&[info.cdhash_20]), signer);
    assert!(
        staple_ticket_to_app(&app_dir, &ticket).is_err(),
        "staple_ticket_to_app must reject symlinked Contents/MacOS"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn test_sec06_symlinked_framework_resources_rejected_by_sign_and_verify() -> Result<()> {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir()?;
    let signer = IdentityKeypair::debug_identity();
    let fw_dir = tmp.path().join("Demo.framework");
    let ver_a = fw_dir.join("Versions/A");
    let ext_resources = tmp.path().join("ext_resources");
    std::fs::create_dir_all(&ver_a)?;
    std::fs::create_dir_all(&ext_resources)?;

    let mut plist = DarwinPropertyList::new_macos_app("com.example.demofw", "Demo", "Demo", "1.0");
    plist.package_type = Some("FMWK".to_string());
    plist.write_to_file(&ext_resources.join("Info.plist"))?;

    let raw = common::build_minimal_macho64_binary(MH_EXECUTE);
    std::fs::write(ver_a.join("Demo"), &raw)?;
    symlink(&ext_resources, ver_a.join("Resources"))?;
    symlink("A", fw_dir.join("Versions/Current"))?;

    let opts = BundleSignOptions::new().with_signer(Some(signer));
    assert!(
        sign_bundle(&fw_dir, &opts, None).is_err(),
        "sign_bundle must reject symlinked Versions/A/Resources"
    );
    assert!(
        verify_bundle(&fw_dir, &TrustPolicy::IntegrityOnly).is_err(),
        "verify_bundle must reject symlinked Versions/A/Resources"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn test_sec11_ipa_verify_rejects_symlinked_payload_and_app() -> Result<()> {
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    let tmp = tempfile::tempdir()?;

    // Case 1: Payload/ is a symlink entry inside the IPA ZIP.
    let ipa_payload_sym = tmp.path().join("payload_sym.ipa");
    {
        let f = std::fs::File::create(&ipa_payload_sym)?;
        let mut zw = zip::ZipWriter::new(f);
        let sym_opts = SimpleFileOptions::default().unix_permissions(0o120777);
        zw.start_file("Payload", sym_opts)?;
        zw.write_all(b"RealPayload")?;
        zw.start_file(
            "RealPayload/Demo.app/Info.plist",
            SimpleFileOptions::default(),
        )?;
        zw.write_all(b"<plist version=\"1.0\"><dict/></plist>")?;
        zw.finish()?;
    }
    assert!(
        verify_ipa_authenticity(&ipa_payload_sym, &TrustPolicy::IntegrityOnly).is_err(),
        "verify_ipa_authenticity must reject symlinked Payload/"
    );

    // Case 2: Payload/Demo.app is a symlink entry inside the IPA ZIP.
    let ipa_app_sym = tmp.path().join("app_sym.ipa");
    {
        let f = std::fs::File::create(&ipa_app_sym)?;
        let mut zw = zip::ZipWriter::new(f);
        let sym_opts = SimpleFileOptions::default().unix_permissions(0o120777);
        zw.start_file("Payload/Demo.app", sym_opts)?;
        zw.write_all(b"../RealApp")?;
        zw.start_file("RealApp/Info.plist", SimpleFileOptions::default())?;
        zw.write_all(b"<plist version=\"1.0\"><dict/></plist>")?;
        zw.finish()?;
    }
    assert!(
        verify_ipa_authenticity(&ipa_app_sym, &TrustPolicy::IntegrityOnly).is_err(),
        "verify_ipa_authenticity must reject symlinked Payload/*.app"
    );

    Ok(())
}

#[test]
fn test_sec13_adhoc_alt_codedirectory_parity_enforced() -> Result<()> {
    use crorust_apple::codesign::blobs::{CS_ADHOC, CS_SUPPORTS_TEAMID};

    let raw = common::build_minimal_macho64_binary(MH_EXECUTE);
    let (adhoc_signed, _) =
        sign_macho_bytes(&raw, &MachoSignOptions::new("com.example.adhoc"), None)?;
    let mach = crorust_apple::codesign::macho::MachFile::parse(&adhoc_signed)?;
    let (dataoff, sb_bytes) = mach.slices()[0]
        .code_signature_dataoff_and_bytes()?
        .unwrap();
    let base_entries = parse_superblob(sb_bytes)?;
    let page_slots: Vec<[u8; 32]> = adhoc_signed[..dataoff]
        .chunks(4096)
        .map(|chunk| Sha256::digest(chunk).into())
        .collect();

    let test_cases = [
        (
            "mismatched identifier",
            "com.evil.other",
            None,
            CS_ADHOC,
            "identifier",
        ),
        (
            "mismatched team_id",
            "com.example.adhoc",
            Some("TEAM123456"),
            CS_ADHOC,
            "team_id",
        ),
        (
            "cleared CS_ADHOC",
            "com.example.adhoc",
            None,
            0,
            "CS_ADHOC parity",
        ),
    ];

    for (label, ident, team_id, flags, expected_err) in test_cases {
        let mut entries = base_entries.clone();
        let alt_cd = encode_code_directory(
            &CodeDirectoryParams::new(CS_SUPPORTS_TEAMID, flags, ident, dataoff as u64)
                .with_team_id(team_id)
                .with_page_size_shift(12),
            &page_slots,
        )?;
        entries.push((0x1000, alt_cd));
        let mut patched_sb = encode_superblob(entries.clone())?;
        let mut tampered = adhoc_signed[..dataoff].to_vec();
        tampered.extend_from_slice(&patched_sb);
        patch_lc_codesig_size(&mut tampered, patched_sb.len() as u32);

        // Recompute code page hashes for both primary and alternate CDs after header datasize edit.
        let new_slots: Vec<[u8; 32]> = tampered[..dataoff]
            .chunks(4096)
            .map(|chunk| Sha256::digest(chunk).into())
            .collect();
        for (slot, cd_bytes) in entries.iter_mut() {
            if *slot == CSSLOT_CODEDIRECTORY || *slot == 0x1000 {
                let hash_offset = u32::from_be_bytes(cd_bytes[16..20].try_into().unwrap()) as usize;
                for (i, h) in new_slots.iter().enumerate() {
                    let pos = hash_offset + i * 32;
                    cd_bytes[pos..pos + 32].copy_from_slice(h);
                }
            }
        }
        patched_sb = encode_superblob(entries)?;
        tampered.truncate(dataoff);
        tampered.extend_from_slice(&patched_sb);

        let Err(err) = verify_macho_bytes_authenticity(
            &tampered,
            std::path::Path::new("adhoc_alt"),
            &TrustPolicy::IntegrityOnly,
        ) else {
            panic!("ad-hoc alt CD with {label} must be rejected");
        };
        assert!(
            err.to_string().contains(expected_err),
            "{label}: unexpected error: {err}"
        );
    }
    Ok(())
}

#[test]
fn test_qual03_plist_write_to_bare_filename() -> Result<()> {
    struct CwdGuard(std::path::PathBuf);
    impl Drop for CwdGuard {
        fn drop(&mut self) {
            let _ = std::env::set_current_dir(&self.0);
        }
    }

    let tmp = tempfile::tempdir()?;
    let orig_cwd = std::env::current_dir()?;
    std::env::set_current_dir(tmp.path())?;
    let _guard = CwdGuard(orig_cwd);

    let plist = DarwinPropertyList::new_macos_app("com.example.bare", "BareApp", "bare", "1.0.0");
    plist.write_to_file(std::path::Path::new("Info.plist"))?;
    let roundtrip = DarwinPropertyList::read_from_file(std::path::Path::new("Info.plist"))?;
    assert_eq!(
        roundtrip.bundle_identifier.as_deref(),
        Some("com.example.bare")
    );
    Ok(())
}

#[test]
fn test_sec12_provisioning_profile_over_4mib_rejected() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let plist = DarwinPropertyList::new_ios_app("com.example.bigprof", "BigProf", "bin", "1.0.0");
    let mut bundle = AppBundleDirector::new(tmp.path(), plist)?;

    let oversized = vec![0x30u8; 4 * 1024 * 1024 + 1];
    let err = bundle
        .write_embedded_provisioning_profile(&oversized)
        .expect_err("provisioning profile > 4 MiB must be rejected");
    assert!(
        err.to_string().contains("maximum allowed size"),
        "unexpected error: {err}"
    );
    Ok(())
}
