mod common;

use anyhow::Result;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use common::build_minimal_macho64_binary;
use crorust_apple::codesign::blobs::{
    encode_blob_wrapper, encode_superblob, parse_code_directory, parse_superblob,
    CSMAGIC_CODEDIRECTORY, CSSLOT_APPLICATION, CSSLOT_TICKETSLOT, CS_HASHTYPE_SHA256,
};
use crorust_apple::codesign::bundle::{sign_bundle, BundleSignOptions};
#[cfg(unix)]
use crorust_apple::codesign::macho::sign_macho_file;
use crorust_apple::codesign::macho::{
    sign_macho_bytes, verify_macho_bytes_authenticity, MachoSignOptions,
};
use crorust_apple::codesign::staple::{KOLY_SIG_OFFSET_POS, KOLY_SIG_SIZE_POS, KOLY_SIZE};
use crorust_apple::{
    assemble_darwin_package_with_options, create_disk_image, create_disk_image_with_options,
    extract_cdhash_20_hex, sign_disk_image_with_tsa, staple_ticket_to_app, staple_ticket_to_dmg,
    verify_bundle, verify_dmg_authenticity, DarwinPackageOptions, DarwinPackageSpec,
    DarwinPropertyList, DmgOptions,
};
use crorust_common::crypto::cms::{CmsContentMode, CmsSignedDataBuilder, RsaCmsSigOidMode};
use crorust_common::crypto::trust::{TrustPolicy, TrustStatus};
use crorust_common::IdentityKeypair;
use std::path::Path;
use std::time::{Duration, UNIX_EPOCH};
use tempfile::TempDir;

const OID_DATA: &[u32] = &[1, 2, 840, 113549, 1, 7, 1];
/// Fixed verification time (`2030-01-01T00:00:00Z`) inside test certificate validity windows.
const FIXED_CHECK_TIME_UNIX: u64 = 1_893_456_000;

/// Self-signed P-256 test root certificate with `CA:TRUE`, `digitalSignature`, `keyCertSign`,
/// and `extendedKeyUsage = codeSigning` (`1.3.6.1.5.5.7.3.3`), valid 2026..2056.
const TEST_CODESIGN_ROOT_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgpHm5m2A7jgSsfMnV
zO3InT8VzFEaoyCah5zV/J6rjfihRANCAATMnipg8WQBOL/eMiADQl6u0S1o5TOW
ezlxAlgxZ16kz7QqMnRQ6ECYRJVZsJNgcCPJQpNv53CSGRWP/9+aq7MJ
-----END PRIVATE KEY-----
-----BEGIN CERTIFICATE-----
MIICOTCCAd6gAwIBAgIUK9VS2YOJkarB8dDW4z4ZH9cKkkAwCgYIKoZIzj0EAwIw
XjELMAkGA1UEBhMCVVMxFTATBgNVBAoMDENyb1J1c3QgVGVzdDETMBEGA1UECwwK
VEVTVFRFQU0wMTEjMCEGA1UEAwwaQ3JvUnVzdCBUZXN0IENvZGVTaWduIFJvb3Qw
IBcNMjYxMjI2MTM0MzU4WhgPMjA1NjEyMTgxMzQzNThaMF4xCzAJBgNVBAYTAlVT
MRUwEwYDVQQKDAxDcm9SdXN0IFRlc3QxEzARBgNVBAsMClRFU1RURUFNMDExIzAh
BgNVBAMMGkNyb1J1c3QgVGVzdCBDb2RlU2lnbiBSb290MFkwEwYHKoZIzj0CAQYI
KoZIzj0DAQcDQgAEzJ4qYPFkATi/3jIgA0JertEtaOUzlns5cQJYMWdepM+0KjJ0
UOhAmESVWbCTYHAjyUKTb+dwkhkVj//fmquzCaN4MHYwHQYDVR0OBBYEFPIvdExs
hs+a8YiPH408yD2ieLCJMB8GA1UdIwQYMBaAFPIvdExshs+a8YiPH408yD2ieLCJ
MA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgKEMBMGA1UdJQQMMAoGCCsG
AQUFBwMDMAoGCCqGSM49BAMCA0kAMEYCIQC2m2MCWI8Rj0dQ1Wk1i6EEZBCTRoPl
lnY+TwO/dYhkoQIhAOh/q4qbUhohzsW3nyalp3HcgjmgQrRjC03Cdbn8xZaa
-----END CERTIFICATE-----";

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

fn make_cloudkit_cms_ticket(signer: &IdentityKeypair, cdhash_20: [u8; 20]) -> Result<Vec<u8>> {
    let payload = make_s8ch_payload(&[cdhash_20]);
    CmsSignedDataBuilder {
        signer,
        algorithm: signer.algorithm(),
        content_type_oid: OID_DATA,
        content_mode: CmsContentMode::AttachedRfc5652OctetString { data: &payload },
        rsa_oid_mode: RsaCmsSigOidMode::Sha256WithRsa,
        extra_signed_attrs: Vec::new(),
        timestamp_attr_oid: None,
    }
    .build_der(None)
}

fn cert_pem_from_identity(id: &IdentityKeypair) -> Vec<u8> {
    let b64 = BASE64_STANDARD.encode(id.leaf_certificate_der());
    format!("-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----\n").into_bytes()
}

fn rewrite_thin_macho_superblob(macho: &[u8], new_superblob: &[u8]) -> Result<Vec<u8>> {
    let ncmds = u32::from_le_bytes(macho[16..20].try_into().unwrap());
    let mut offset = 32usize;
    let mut lc_cs_offset = None;
    let mut linkedit_offset = None;
    for _ in 0..ncmds {
        let cmd = u32::from_le_bytes(macho[offset..offset + 4].try_into().unwrap());
        let cmdsize =
            u32::from_le_bytes(macho[offset + 4..offset + 8].try_into().unwrap()) as usize;
        if cmd == 0x1d {
            lc_cs_offset = Some(offset);
        } else if cmd == 0x19 && &macho[offset + 8..offset + 18] == b"__LINKEDIT" {
            linkedit_offset = Some(offset);
        }
        offset += cmdsize;
    }
    let cs_off = lc_cs_offset.expect("signed Mach-O must have LC_CODE_SIGNATURE");
    let dataoff = u32::from_le_bytes(macho[cs_off + 8..cs_off + 12].try_into().unwrap()) as usize;
    let old_datasize =
        u32::from_le_bytes(macho[cs_off + 12..cs_off + 16].try_into().unwrap()) as usize;

    // Fit inside existing reserved datasize headroom so Page-0 code hashes remain intact!
    anyhow::ensure!(
        new_superblob.len() <= old_datasize,
        "new superblob ({}) exceeds reserved LC_CODE_SIGNATURE headroom ({old_datasize})",
        new_superblob.len()
    );
    let _ = linkedit_offset;
    let mut out = macho.to_vec();
    out[dataoff..dataoff + old_datasize].fill(0);
    out[dataoff..dataoff + new_superblob.len()].copy_from_slice(new_superblob);
    Ok(out)
}

#[test]
fn test_apple_02_untrusted_cloudkit_ticket_degrades_app_and_dmg_trust_and_bad_wrapper_rejected(
) -> Result<()> {
    let temp = TempDir::new()?;
    let trusted_signer = IdentityKeypair::new(TEST_CODESIGN_ROOT_PEM)?;
    let untrusted_ticket_signer = IdentityKeypair::test_ecdsa_p384_identity();

    let trust_store_policy = TrustPolicy::X509TrustStore {
        roots_pem: vec![cert_pem_from_identity(&trusted_signer)],
        check_time: Some(UNIX_EPOCH + Duration::from_secs(FIXED_CHECK_TIME_UNIX)),
        clock_skew: Duration::ZERO,
        require_publisher_match: false,
    };

    // Build and sign a valid macOS .app with the trusted root key.
    let app_dir = temp.path().join("NotaryTrust.app");
    std::fs::create_dir_all(app_dir.join("Contents/MacOS"))?;
    std::fs::create_dir_all(app_dir.join("Contents/Resources"))?;
    let plist = DarwinPropertyList::new_macos_app(
        "com.example.notarytrust",
        "NotaryTrust",
        "notary_trust",
        "1.0.0",
    );
    plist.write_to_file(&app_dir.join("Contents/Info.plist"))?;
    std::fs::write(
        app_dir.join("Contents/MacOS/notary_trust"),
        build_minimal_macho64_binary(2),
    )?;
    std::fs::write(app_dir.join("Contents/Resources/readme.txt"), b"hello")?;

    sign_bundle(
        &app_dir,
        &BundleSignOptions {
            signer: Some(&trusted_signer),
            entitlements: None,
            hardened_runtime: true,
        },
        None,
    )?;

    let before_app = verify_bundle(&app_dir, &trust_store_policy)?;
    assert!(before_app.verified_integrity);
    assert_eq!(
        before_app.trust_status,
        TrustStatus::Trusted,
        "diagnostics: {:?}",
        before_app.diagnostics
    );

    // Staple an UNTRUSTED self-signed CloudKit ticket into the .app -> must degrade to Untrusted!
    let app_cdhash_vec = hex::decode(extract_cdhash_20_hex(&app_dir)?)?;
    let app_cdhash: [u8; 20] = app_cdhash_vec.try_into().unwrap();
    let untrusted_app_ticket = make_cloudkit_cms_ticket(&untrusted_ticket_signer, app_cdhash)?;
    staple_ticket_to_app(&app_dir, &untrusted_app_ticket)?;

    let after_app = verify_bundle(&app_dir, &trust_store_policy)?;
    assert!(after_app.verified_integrity);
    assert_eq!(
        after_app.trust_status,
        TrustStatus::Untrusted,
        "untrusted CloudKit ticket must degrade .app X509TrustStore trust status"
    );
    assert!(
        after_app
            .diagnostics
            .iter()
            .any(|d| d.starts_with("[cloudkit-ticket]")),
        "expected [cloudkit-ticket] diagnostic, got {:?}",
        after_app.diagnostics
    );

    // Create and sign a DMG, verify Trusted before stapling.
    let dmg_path = temp.path().join("NotaryTrust.dmg");
    create_disk_image(&app_dir, &dmg_path, "NotaryTrust")?;
    sign_disk_image_with_tsa(
        &dmg_path,
        &trusted_signer,
        "com.example.notarytrust",
        false,
        None,
    )?;
    let before_dmg = verify_dmg_authenticity(&dmg_path, &trust_store_policy)?;
    assert!(before_dmg.verified_integrity);
    assert_eq!(before_dmg.trust_status, TrustStatus::Trusted);

    // Staple an UNTRUSTED self-signed CloudKit ticket into the .dmg -> must degrade to Untrusted!
    let dmg_cdhash_vec = hex::decode(extract_cdhash_20_hex(&dmg_path)?)?;
    let dmg_cdhash: [u8; 20] = dmg_cdhash_vec.try_into().unwrap();
    let untrusted_dmg_ticket = make_cloudkit_cms_ticket(&untrusted_ticket_signer, dmg_cdhash)?;
    staple_ticket_to_dmg(&dmg_path, &untrusted_dmg_ticket)?;

    let after_dmg = verify_dmg_authenticity(&dmg_path, &trust_store_policy)?;
    assert!(after_dmg.verified_integrity);
    assert_eq!(
        after_dmg.trust_status,
        TrustStatus::Untrusted,
        "untrusted CloudKit ticket must degrade .dmg X509TrustStore trust status"
    );
    assert!(
        after_dmg
            .diagnostics
            .iter()
            .any(|d| d.starts_with("[cloudkit-ticket]")),
        "expected [cloudkit-ticket] diagnostic, got {:?}",
        after_dmg.diagnostics
    );

    // Corrupt CSMAGIC_BLOBWRAPPER magic inside DMG CSSLOT_TICKETSLOT (0x10002) -> must return Err!
    let orig_dmg_bytes = std::fs::read(&dmg_path)?;
    let koly_start = orig_dmg_bytes.len() - KOLY_SIZE;
    let sig_offset = u64::from_be_bytes(
        orig_dmg_bytes[koly_start + KOLY_SIG_OFFSET_POS..koly_start + KOLY_SIG_OFFSET_POS + 8]
            .try_into()
            .unwrap(),
    ) as usize;
    let sig_size = u64::from_be_bytes(
        orig_dmg_bytes[koly_start + KOLY_SIG_SIZE_POS..koly_start + KOLY_SIG_SIZE_POS + 8]
            .try_into()
            .unwrap(),
    ) as usize;
    let mut entries = parse_superblob(&orig_dmg_bytes[sig_offset..sig_offset + sig_size])?;
    for (slot, blob) in &mut entries {
        if *slot == CSSLOT_TICKETSLOT {
            blob[0..4].copy_from_slice(&0xdead_beefu32.to_be_bytes());
        }
    }
    let bad_magic_sb = encode_superblob(entries)?;
    let mut bad_dmg = orig_dmg_bytes[..sig_offset].to_vec();
    bad_dmg.extend_from_slice(&bad_magic_sb);
    let mut bad_koly = [0u8; KOLY_SIZE];
    bad_koly.copy_from_slice(&orig_dmg_bytes[koly_start..]);
    bad_koly[KOLY_SIG_SIZE_POS..KOLY_SIG_SIZE_POS + 8]
        .copy_from_slice(&(bad_magic_sb.len() as u64).to_be_bytes());
    bad_dmg.extend_from_slice(&bad_koly);

    let bad_dmg_path = temp.path().join("BadTicketMagic.dmg");
    std::fs::write(&bad_dmg_path, &bad_dmg)?;
    let err = verify_dmg_authenticity(&bad_dmg_path, &TrustPolicy::IntegrityOnly)
        .expect_err("corrupted CSMAGIC_BLOBWRAPPER header in DMG slot 0x10002 must fail");
    assert!(
        err.to_string().contains("CS_BlobWrapper"),
        "unexpected error: {err:#}"
    );

    Ok(())
}

#[cfg(unix)]
#[test]
fn test_apple_03_escaping_files2_symlink_and_symlink_ancestor_rejected() -> Result<()> {
    let temp = TempDir::new()?;
    let outside_secret = temp.path().join("outside_secret.txt");
    std::fs::write(&outside_secret, b"top-secret")?;

    let app_dir = temp.path().join("EscapeApp.app");
    let contents = app_dir.join("Contents");
    std::fs::create_dir_all(contents.join("MacOS"))?;
    std::fs::create_dir_all(contents.join("Resources/sub"))?;
    let plist =
        DarwinPropertyList::new_macos_app("com.example.escape", "EscapeApp", "escape_app", "1.0.0");
    plist.write_to_file(&contents.join("Info.plist"))?;
    std::fs::write(
        contents.join("MacOS/escape_app"),
        build_minimal_macho64_binary(2),
    )?;
    std::fs::write(contents.join("Resources/sub/data.txt"), b"ok")?;

    // 1. Escaping symlink inside Contents/Resources -> rejected by sealer!
    let escape_link = contents.join("Resources/leak.txt");
    std::os::unix::fs::symlink("../../../outside_secret.txt", &escape_link)?;
    let signer = IdentityKeypair::debug_identity().clone();
    let sign_err = sign_bundle(
        &app_dir,
        &BundleSignOptions {
            signer: Some(&signer),
            entitlements: None,
            hardened_runtime: true,
        },
        None,
    )
    .expect_err("sealer must reject escaping symlink inside bundle");
    assert!(
        sign_err.to_string().contains("escapes bundle root"),
        "unexpected sealer error: {sign_err:#}"
    );
    std::fs::remove_file(&escape_link)?;

    // Sign clean bundle first.
    sign_bundle(
        &app_dir,
        &BundleSignOptions {
            signer: Some(&signer),
            entitlements: None,
            hardened_runtime: true,
        },
        None,
    )?;
    assert!(verify_bundle(&app_dir, &TrustPolicy::IntegrityOnly)?.verified_integrity);

    // 2. Plant escaping symlink into CodeResources + disk and re-sign main exe -> rejected by verifier!
    std::os::unix::fs::symlink("../../../outside_secret.txt", &escape_link)?;
    let cr_path = contents.join("_CodeSignature/CodeResources");
    let mut cr_val: plist::Value = plist::from_bytes(&std::fs::read(&cr_path)?)?;
    let mut sym_dict = plist::Dictionary::new();
    sym_dict.insert(
        "symlink".to_string(),
        plist::Value::String("../../../outside_secret.txt".to_string()),
    );
    cr_val
        .as_dictionary_mut()
        .unwrap()
        .get_mut("files2")
        .unwrap()
        .as_dictionary_mut()
        .unwrap()
        .insert(
            "Resources/leak.txt".to_string(),
            plist::Value::Dictionary(sym_dict),
        );
    let mut patched_cr = Vec::new();
    plist::to_writer_xml(&mut patched_cr, &cr_val)?;
    std::fs::write(&cr_path, &patched_cr)?;
    let plist_bytes = std::fs::read(contents.join("Info.plist"))?;
    sign_macho_file(
        &contents.join("MacOS/escape_app"),
        &MachoSignOptions {
            identifier: "com.example.escape",
            signer: Some(&signer),
            hardened_runtime: true,
            info_plist_bytes: Some(&plist_bytes),
            code_resources_bytes: Some(&patched_cr),
            entitlements: None,
        },
        None,
    )?;

    let verify_err = verify_bundle(&app_dir, &TrustPolicy::IntegrityOnly)
        .expect_err("verifier must reject escaping files2 symlink");
    assert!(
        verify_err.to_string().contains("escapes bundle"),
        "unexpected verifier error: {verify_err:#}"
    );

    // 3. Restore clean bundle, then swap Contents/Resources/sub with a symlink ancestor -> rejected!
    std::fs::remove_file(&escape_link)?;
    sign_bundle(
        &app_dir,
        &BundleSignOptions {
            signer: Some(&signer),
            entitlements: None,
            hardened_runtime: true,
        },
        None,
    )?;
    let outside_dir = temp.path().join("outside_sub");
    std::fs::create_dir_all(&outside_dir)?;
    std::fs::write(outside_dir.join("data.txt"), b"ok")?;
    std::fs::remove_dir_all(contents.join("Resources/sub"))?;
    std::os::unix::fs::symlink(&outside_dir, contents.join("Resources/sub"))?;

    let anc_err = verify_bundle(&app_dir, &TrustPolicy::IntegrityOnly)
        .expect_err("verifier must reject symlink ancestor directory");
    assert!(
        anc_err.to_string().contains("symlink ancestor"),
        "unexpected ancestor error: {anc_err:#}"
    );

    Ok(())
}

#[test]
fn test_apple_03_versioned_framework_real_current_dir_rejects_injected_and_tampered_files(
) -> Result<()> {
    let temp = TempDir::new()?;
    let fw_dir = temp.path().join("InjectTest.framework");
    let ver_a = fw_dir.join("Versions/A");
    let ver_cur = fw_dir.join("Versions/Current");
    std::fs::create_dir_all(ver_a.join("Resources"))?;
    std::fs::create_dir_all(ver_cur.join("Resources"))?;

    let plist_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleName</key><string>InjectTest</string>
<key>CFBundleIdentifier</key><string>com.example.injecttest</string>
<key>CFBundleExecutable</key><string>InjectTest</string>
<key>CFBundlePackageType</key><string>FMWK</string>
</dict></plist>"#;
    std::fs::write(ver_a.join("Resources/Info.plist"), plist_xml)?;
    std::fs::write(ver_cur.join("Resources/Info.plist"), plist_xml)?;
    std::fs::write(ver_a.join("Resources/payload.txt"), b"sealed-content")?;
    std::fs::write(ver_cur.join("Resources/payload.txt"), b"sealed-content")?;
    let dylib = build_minimal_macho64_binary(6);
    std::fs::write(ver_a.join("InjectTest"), &dylib)?;
    std::fs::write(ver_cur.join("InjectTest"), &dylib)?;

    let signer = IdentityKeypair::debug_identity().clone();
    sign_bundle(
        &fw_dir,
        &BundleSignOptions {
            signer: Some(&signer),
            entitlements: None,
            hardened_runtime: false,
        },
        None,
    )?;

    assert!(verify_bundle(&fw_dir, &TrustPolicy::IntegrityOnly)?.verified_integrity);

    // 1. Inject an unsealed extra file into real Versions/Current -> must be rejected!
    let injected = ver_cur.join("Resources/injected.bin");
    std::fs::write(&injected, b"evil-payload")?;
    let err_inject = verify_bundle(&fw_dir, &TrustPolicy::IntegrityOnly)
        .expect_err("extra injected file in Versions/Current must be rejected");
    assert!(
        err_inject
            .to_string()
            .contains("Unsealed extra file in framework Versions/Current"),
        "unexpected error: {err_inject:#}"
    );
    std::fs::remove_file(&injected)?;

    // 2. Tamper an existing file inside real Versions/Current -> must be rejected!
    std::fs::write(ver_cur.join("Resources/payload.txt"), b"tampered-content")?;
    let err_tamper = verify_bundle(&fw_dir, &TrustPolicy::IntegrityOnly)
        .expect_err("tampered file in Versions/Current must be rejected");
    assert!(
        err_tamper
            .to_string()
            .contains("SHA-256 differs from sealed version tree"),
        "unexpected error: {err_tamper:#}"
    );

    Ok(())
}

#[test]
fn test_apple_04_macho_superblob_allowlist_special_slots_and_ticket_slot() -> Result<()> {
    let trusted_signer = IdentityKeypair::new(TEST_CODESIGN_ROOT_PEM)?;
    let untrusted_ticket_signer = IdentityKeypair::test_ecdsa_p384_identity();
    let macho = build_minimal_macho64_binary(2);

    let (signed, info) = sign_macho_bytes(
        &macho,
        &MachoSignOptions {
            identifier: "com.example.macho04",
            signer: Some(&trusted_signer),
            hardened_runtime: true,
            info_plist_bytes: None,
            code_resources_bytes: None,
            entitlements: None,
        },
        None,
    )?;

    // Locate LC_CODE_SIGNATURE and extract its SuperBlob entries.
    let ncmds = u32::from_le_bytes(signed[16..20].try_into().unwrap());
    let mut off = 32usize;
    let mut cs_range = None;
    for _ in 0..ncmds {
        let cmd = u32::from_le_bytes(signed[off..off + 4].try_into().unwrap());
        let cmdsize = u32::from_le_bytes(signed[off + 4..off + 8].try_into().unwrap()) as usize;
        if cmd == 0x1d {
            let dataoff =
                u32::from_le_bytes(signed[off + 8..off + 12].try_into().unwrap()) as usize;
            let datasize =
                u32::from_le_bytes(signed[off + 12..off + 16].try_into().unwrap()) as usize;
            cs_range = Some((dataoff, datasize));
        }
        off += cmdsize;
    }
    let (dataoff, datasize) = cs_range.expect("LC_CODE_SIGNATURE present");
    let orig_entries = parse_superblob(&signed[dataoff..dataoff + datasize])?;

    // 1. Unknown CS_SuperBlob slot 0x9999 -> rejected!
    let mut entries_unknown = orig_entries.clone();
    entries_unknown.push((0x9999, encode_blob_wrapper(b"sneaky-payload")?));
    let sb_unknown = encode_superblob(entries_unknown)?;
    let macho_unknown = rewrite_thin_macho_superblob(&signed, &sb_unknown)?;
    let err_unknown = verify_macho_bytes_authenticity(
        &macho_unknown,
        Path::new("unknown_slot"),
        &TrustPolicy::IntegrityOnly,
    )
    .expect_err("unknown CS_SuperBlob slot 0x9999 must be rejected");
    assert!(
        err_unknown.to_string().contains("0x00009999"),
        "unexpected error: {err_unknown:#}"
    );

    // 2. Embedded CSSLOT_APPLICATION (slot 4) without matching special slot -4 -> rejected!
    let mut entries_app = orig_entries.clone();
    entries_app.push((
        CSSLOT_APPLICATION,
        encode_blob_wrapper(b"unsealed-app-slot")?,
    ));
    let sb_app = encode_superblob(entries_app)?;
    let macho_app = rewrite_thin_macho_superblob(&signed, &sb_app)?;
    let err_app = verify_macho_bytes_authenticity(
        &macho_app,
        Path::new("unbound_slot4"),
        &TrustPolicy::IntegrityOnly,
    )
    .expect_err("unbound embedded CSSLOT_APPLICATION must be rejected");
    assert!(
        err_app.to_string().contains("special slot -4")
            || err_app.to_string().contains("Special slot -4"),
        "unexpected error: {err_app:#}"
    );

    // 3. CSSLOT_TICKETSLOT (0x10002) with untrusted CloudKit ticket degrades X509TrustStore trust!
    let ticket_der = make_cloudkit_cms_ticket(&untrusted_ticket_signer, info.cdhash_20)?;
    let mut entries_ticket = orig_entries.clone();
    entries_ticket.push((CSSLOT_TICKETSLOT, encode_blob_wrapper(&ticket_der)?));
    let sb_ticket = encode_superblob(entries_ticket)?;
    let macho_ticket = rewrite_thin_macho_superblob(&signed, &sb_ticket)?;

    let trust_store_policy = TrustPolicy::X509TrustStore {
        roots_pem: vec![cert_pem_from_identity(&trusted_signer)],
        check_time: Some(UNIX_EPOCH + Duration::from_secs(FIXED_CHECK_TIME_UNIX)),
        clock_skew: Duration::ZERO,
        require_publisher_match: false,
    };
    let clean_report =
        verify_macho_bytes_authenticity(&signed, Path::new("clean"), &trust_store_policy)?;
    assert_eq!(clean_report.trust_status, TrustStatus::Trusted);

    let ticket_report = verify_macho_bytes_authenticity(
        &macho_ticket,
        Path::new("untrusted_ticket"),
        &trust_store_policy,
    )?;
    assert_eq!(
        ticket_report.trust_status,
        TrustStatus::Untrusted,
        "untrusted Mach-O CSSLOT_TICKETSLOT must degrade trust status"
    );

    // 4. CSSLOT_TICKETSLOT with corrupted CSMAGIC_BLOBWRAPPER header -> rejected!
    let mut entries_bad_ticket = orig_entries;
    let mut bad_wrapper = encode_blob_wrapper(&ticket_der)?;
    bad_wrapper[0..4].copy_from_slice(&0x1234_5678u32.to_be_bytes());
    entries_bad_ticket.push((CSSLOT_TICKETSLOT, bad_wrapper));
    let sb_bad_ticket = encode_superblob(entries_bad_ticket)?;
    let macho_bad_ticket = rewrite_thin_macho_superblob(&signed, &sb_bad_ticket)?;
    assert!(
        verify_macho_bytes_authenticity(
            &macho_bad_ticket,
            Path::new("bad_ticket_hdr"),
            &TrustPolicy::IntegrityOnly
        )
        .is_err(),
        "corrupted Mach-O CSSLOT_TICKETSLOT wrapper must fail"
    );

    Ok(())
}

#[test]
fn test_apple_05_code_directory_hash_pair_special_start_and_macho_trailing_cmds() -> Result<()> {
    // 1. CS_CodeDirectory with mismatched (hashType=2 SHA-256, hashSize=1) -> rejected before allocation!
    let mut bad_hash_cd = vec![0u8; 64];
    bad_hash_cd[0..4].copy_from_slice(&CSMAGIC_CODEDIRECTORY.to_be_bytes());
    bad_hash_cd[4..8].copy_from_slice(&64u32.to_be_bytes());
    bad_hash_cd[8..12].copy_from_slice(&0x0002_0400u32.to_be_bytes());
    bad_hash_cd[16..20].copy_from_slice(&50u32.to_be_bytes()); // hashOffset
    bad_hash_cd[20..24].copy_from_slice(&44u32.to_be_bytes()); // identOffset ("a\0")
    bad_hash_cd[36] = 1; // hashSize = 1 (invalid for SHA-256!)
    bad_hash_cd[37] = CS_HASHTYPE_SHA256; // hashType = 2
    bad_hash_cd[44] = b'a';
    let err_pair =
        parse_code_directory(&bad_hash_cd).expect_err("(hashType=2, hashSize=1) must be rejected");
    assert!(
        err_pair.to_string().contains("hashType=2, hashSize=1"),
        "unexpected error: {err_pair:#}"
    );

    // 2. CS_CodeDirectory where special_start < 44 (overlapping 44-byte fixed header) -> rejected!
    let mut overlap_cd = vec![0u8; 96];
    overlap_cd[0..4].copy_from_slice(&CSMAGIC_CODEDIRECTORY.to_be_bytes());
    overlap_cd[4..8].copy_from_slice(&96u32.to_be_bytes());
    overlap_cd[8..12].copy_from_slice(&0x0002_0001u32.to_be_bytes());
    overlap_cd[16..20].copy_from_slice(&60u32.to_be_bytes()); // hashOffset = 60
    overlap_cd[20..24].copy_from_slice(&44u32.to_be_bytes()); // identOffset = 44
    overlap_cd[24..28].copy_from_slice(&1u32.to_be_bytes()); // nSpecialSlots = 1 -> special_start = 60 - 32 = 28 < 44!
    overlap_cd[36] = 32; // hashSize = 32
    overlap_cd[37] = CS_HASHTYPE_SHA256;
    overlap_cd[44] = b'a';
    let err_overlap = parse_code_directory(&overlap_cd)
        .expect_err("special_start < 44 overlapping fixed header must be rejected");
    assert!(
        err_overlap.to_string().contains("44-byte fixed header"),
        "unexpected error: {err_overlap:#}"
    );

    // 3. Mach-O with trailing unparsed bytes inside sizeofcmds (offset != cmds_end) -> rejected!
    let mut trailing_macho = build_minimal_macho64_binary(2);
    // build_minimal_macho64_binary has ncmds=2, sizeofcmds=144 (2 * 72). Inflate sizeofcmds to 160!
    trailing_macho[20..24].copy_from_slice(&160u32.to_le_bytes());
    let err_cmds = sign_macho_bytes(
        &trailing_macho,
        &MachoSignOptions {
            identifier: "com.example.trailing",
            signer: None,
            hardened_runtime: false,
            info_plist_bytes: None,
            code_resources_bytes: None,
            entitlements: None,
        },
        None,
    )
    .expect_err("Mach-O with trailing unparsed load command bytes must be rejected");
    assert!(
        err_cmds.to_string().contains("expected sizeofcmds end"),
        "unexpected error: {err_cmds:#}"
    );

    Ok(())
}

#[test]
fn test_apple_07_dmg_options_explicit_hfs_timestamp_is_deterministic() -> Result<()> {
    let temp = TempDir::new()?;
    let app_dir = temp.path().join("Timestamped.app");
    std::fs::create_dir_all(app_dir.join("Contents/MacOS"))?;
    std::fs::write(app_dir.join("Contents/MacOS/app"), b"binary-payload")?;
    std::fs::write(app_dir.join("Contents/Info.plist"), b"<plist/>")?;

    let dmg_default = temp.path().join("default.dmg");
    let dmg_custom_a = temp.path().join("custom_a.dmg");
    let dmg_custom_b = temp.path().join("custom_b.dmg");

    create_disk_image(&app_dir, &dmg_default, "Timestamped")?;
    let opts = DmgOptions {
        hfs_timestamp: Some(1_700_000_000),
        ..Default::default()
    };
    create_disk_image_with_options(&app_dir, &dmg_custom_a, "Timestamped", &opts)?;
    create_disk_image_with_options(&app_dir, &dmg_custom_b, "Timestamped", &opts)?;

    let bytes_default = std::fs::read(&dmg_default)?;
    let bytes_a = std::fs::read(&dmg_custom_a)?;
    let bytes_b = std::fs::read(&dmg_custom_b)?;
    assert_eq!(
        bytes_a, bytes_b,
        "identical DmgOptions must be byte-identical"
    );
    assert_ne!(
        bytes_default, bytes_a,
        "explicit hfs_timestamp must produce distinct HFSX catalog timestamps"
    );
    Ok(())
}

#[test]
fn test_apple_09_rebuild_removes_stale_stapled_ticket_and_passes_verify() -> Result<()> {
    let temp = TempDir::new()?;
    let exe_path = temp.path().join("rebuild_app");
    std::fs::write(&exe_path, build_minimal_macho64_binary(2))?;
    let signer = IdentityKeypair::debug_identity().clone();

    let spec = DarwinPackageSpec {
        bundle_name: "RebuildApp",
        executable_binary: &exe_path,
        metadata: DarwinPropertyList::new_macos_app(
            "com.example.rebuildapp",
            "RebuildApp",
            "rebuild_app",
            "1.0.0",
        ),
        icon_path: None,
        frameworks: &[],
        provisioning_profile: None,
        output_dir: temp.path(),
        signing_identity: Some(&signer),
    };

    // Initial full build.
    let desc = assemble_darwin_package_with_options(
        &spec,
        &DarwinPackageOptions {
            development_signing: Some(false),
            incremental_reuse: false,
            ..Default::default()
        },
        None,
    )?;
    let app_dir = desc.path;

    // Plant a dummy/stale Contents/CodeResources stapled ticket and confirm verify fails.
    let stale_ticket = app_dir.join("Contents/CodeResources");
    std::fs::write(&stale_ticket, b"stale-dummy-ticket-from-previous-build")?;
    assert!(
        verify_bundle(&app_dir, &TrustPolicy::IntegrityOnly).is_err(),
        "stale dummy ticket must fail verify_bundle before rebuild"
    );

    // 1. Incremental rebuild without notarization must remove stale ticket and pass verify_bundle!
    assemble_darwin_package_with_options(
        &spec,
        &DarwinPackageOptions {
            development_signing: Some(false),
            incremental_reuse: true,
            ..Default::default()
        },
        None,
    )?;
    assert!(
        !stale_ticket.exists(),
        "stale Contents/CodeResources must be removed on incremental rebuild"
    );
    assert!(verify_bundle(&app_dir, &TrustPolicy::IntegrityOnly)?.verified_integrity);

    // 2. Full rebuild without notarization also removes stale ticket and passes verify_bundle!
    std::fs::write(&stale_ticket, b"another-stale-dummy-ticket")?;
    assemble_darwin_package_with_options(
        &spec,
        &DarwinPackageOptions {
            development_signing: Some(false),
            incremental_reuse: false,
            ..Default::default()
        },
        None,
    )?;
    assert!(
        !stale_ticket.exists(),
        "stale Contents/CodeResources must be removed on full rebuild"
    );
    assert!(verify_bundle(&app_dir, &TrustPolicy::IntegrityOnly)?.verified_integrity);

    Ok(())
}
