mod common;

use base64::prelude::*;
use crorust_apple::bundle::director::AppBundleDirector;
use crorust_apple::codesign::macho::{sign_macho_bytes, verify_macho_signature, MachoSignOptions};
use crorust_apple::codesign::{
    extract_bundle_identifier_from_package, sign_bundle, BundleSignOptions,
};
use crorust_apple::{create_disk_image, create_ipa, sign_disk_image_with_tsa, DarwinPropertyList};
use crorust_common::crypto::cms::{CmsContentMode, CmsSignedDataBuilder, RsaCmsSigOidMode};
use crorust_common::{IdentityKeypair, SigningKeyAlgorithm};
use tempfile::TempDir;

fn get_minimal_macho_executable() -> Vec<u8> {
    common::build_minimal_macho64_binary(2)
}

fn build_provisioning_profile_cms(app_id_key: &str, app_id_value: &str) -> anyhow::Result<Vec<u8>> {
    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Entitlements</key>
    <dict>
        <key>{app_id_key}</key>
        <string>{app_id_value}</string>
        <key>get-task-allow</key>
        <true/>
    </dict>
</dict>
</plist>"#
    );
    let signer = IdentityKeypair::debug_identity();
    CmsSignedDataBuilder {
        signer,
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
}

#[test]
fn test_wildcard_provisioning_profile_substitutes_bundle_id() -> anyhow::Result<()> {
    let temp = TempDir::new()?;

    // 1. Full wildcard `TEAMID.*` -> `TEAMID.com.example.demo`
    let plist_ios = DarwinPropertyList {
        bundle_name: Some("Demo".to_string()),
        bundle_identifier: Some("com.example.demo".to_string()),
        requires_ios: Some(true),
        ..Default::default()
    };
    let mut dir = AppBundleDirector::new(temp.path(), plist_ios.clone())?;
    let cms_star = build_provisioning_profile_cms("application-identifier", "ABCDE12345.*")?;
    dir.write_embedded_provisioning_profile(&cms_star)?;
    let resolved = dir
        .entitlements()
        .and_then(|v| v.as_dictionary())
        .and_then(|d| d.get("application-identifier"))
        .and_then(|v| v.as_string());
    assert_eq!(resolved, Some("ABCDE12345.com.example.demo"));

    // 2. Prefix wildcard `TEAMID.com.example.*` -> `TEAMID.com.example.demo`
    let cms_prefix =
        build_provisioning_profile_cms("application-identifier", "ABCDE12345.com.example.*")?;
    dir.write_embedded_provisioning_profile(&cms_prefix)?;
    let resolved_prefix = dir
        .entitlements()
        .and_then(|v| v.as_dictionary())
        .and_then(|d| d.get("application-identifier"))
        .and_then(|v| v.as_string());
    assert_eq!(resolved_prefix, Some("ABCDE12345.com.example.demo"));

    // 3. macOS key `com.apple.application-identifier` prefix wildcard
    let cms_macos = build_provisioning_profile_cms(
        "com.apple.application-identifier",
        "ABCDE12345.com.example.*",
    )?;
    dir.write_embedded_provisioning_profile(&cms_macos)?;
    let resolved_macos = dir
        .entitlements()
        .and_then(|v| v.as_dictionary())
        .and_then(|d| d.get("com.apple.application-identifier"))
        .and_then(|v| v.as_string());
    assert_eq!(resolved_macos, Some("ABCDE12345.com.example.demo"));

    // 4. Prefix wildcard must NOT match the bare prefix without a trailing dot + component
    let plist_bare = DarwinPropertyList {
        bundle_name: Some("Bare".to_string()),
        bundle_identifier: Some("com.example".to_string()),
        requires_ios: Some(true),
        ..Default::default()
    };
    let mut dir_bare = AppBundleDirector::new(temp.path(), plist_bare)?;
    assert!(
        dir_bare
            .write_embedded_provisioning_profile(&cms_prefix)
            .is_err(),
        "`TEAMID.com.example.*` must not match bare `com.example`"
    );

    // 5. Mismatched explicit bundle ID must return Err
    let cms_mismatch =
        build_provisioning_profile_cms("application-identifier", "ABCDE12345.com.other.app")?;
    assert!(
        dir.write_embedded_provisioning_profile(&cms_mismatch)
            .is_err(),
        "Mismatched explicit application-identifier must fail"
    );

    Ok(())
}

#[test]
fn test_versioned_framework_signs_and_excludes_resources_info_plist() -> anyhow::Result<()> {
    let temp = TempDir::new()?;
    let fw_dir = temp.path().join("Foo.framework");
    let ver_a = fw_dir.join("Versions").join("A");
    let res_dir = ver_a.join("Resources");
    std::fs::create_dir_all(&res_dir)?;

    let plist = DarwinPropertyList {
        bundle_name: Some("Foo".to_string()),
        bundle_identifier: Some("com.example.foo".to_string()),
        executable_name: Some("Foo".to_string()),
        min_macos_version: Some("11.0".to_string()),
        ..Default::default()
    };
    plist.write_to_file(&res_dir.join("Info.plist"))?;
    std::fs::write(res_dir.join("data.txt"), b"framework resource payload")?;
    std::fs::write(ver_a.join("Foo"), get_minimal_macho_executable())?;

    let current_link = fw_dir.join("Versions").join("Current");
    #[cfg(unix)]
    std::os::unix::fs::symlink("A", &current_link)?;
    #[cfg(not(unix))]
    crorust_common::copy_dir_all(&ver_a, &current_link)?;

    assert_eq!(
        extract_bundle_identifier_from_package(&fw_dir)?,
        "com.example.foo"
    );

    let signer = IdentityKeypair::debug_identity();
    let opts = BundleSignOptions {
        signer: Some(signer),
        entitlements: None,
        hardened_runtime: true,
    };
    sign_bundle(&fw_dir, &opts, None)?;

    let code_resources_path = current_link.join("_CodeSignature").join("CodeResources");
    let code_resources_bytes = std::fs::read(&code_resources_path)?;
    let parsed: plist::Value = plist::from_reader_xml(code_resources_bytes.as_slice())?;
    let root = parsed.as_dictionary().expect("CodeResources root dict");
    let files_v1 = root
        .get("files")
        .and_then(|v| v.as_dictionary())
        .expect("files dict");
    let files_v2 = root
        .get("files2")
        .and_then(|v| v.as_dictionary())
        .expect("files2 dict");

    assert!(
        files_v2.contains_key("Resources/data.txt"),
        "WalkDir must traverse resolved Versions/A and seal Resources/data.txt"
    );
    assert!(
        !files_v2.contains_key("Resources/Info.plist"),
        "Resources/Info.plist is bound in slot -1 and must be excluded from CodeResources"
    );
    assert!(
        files_v1.contains_key("data.txt"),
        "v1 files must strip Resources/ prefix to match canonical_rules_v1_for_bundle(true)"
    );
    assert!(
        !files_v1.contains_key("Info.plist"),
        "v1 files must also exclude Resources/Info.plist"
    );

    Ok(())
}

#[test]
fn test_dmg_remains_intact_when_tsa_callback_fails() -> anyhow::Result<()> {
    let temp = TempDir::new()?;
    let app_dir = temp.path().join("Sample.app");
    std::fs::create_dir_all(app_dir.join("Contents/MacOS"))?;
    std::fs::write(app_dir.join("Contents/MacOS/sample"), b"hello")?;

    let dmg_path = temp.path().join("Sample.dmg");
    create_disk_image(&app_dir, &dmg_path, "Sample")?;
    let original_bytes = std::fs::read(&dmg_path)?;

    let signer = IdentityKeypair::debug_identity();
    let mut failing_tsa = |_req: &[u8]| -> anyhow::Result<Vec<u8>> {
        anyhow::bail!("simulated TSA outage");
    };
    let err = sign_disk_image_with_tsa(
        &dmg_path,
        signer,
        "com.example.sample",
        false,
        Some(&mut failing_tsa),
    )
    .expect_err("DMG signing must fail when TSA callback returns Err");
    assert!(err.to_string().contains("simulated TSA outage"));

    let after_bytes = std::fs::read(&dmg_path)?;
    assert_eq!(
        after_bytes, original_bytes,
        "DMG file on disk must remain byte-for-byte intact when CMS/TSA signing fails"
    );

    Ok(())
}

#[test]
fn test_malformed_macho_dataoff_beyond_eof_returns_err_not_panic() -> anyhow::Result<()> {
    let raw = get_minimal_macho_executable();
    let (signed, _info) = sign_macho_bytes(
        &raw,
        &MachoSignOptions {
            identifier: "com.example.bounds",
            signer: None,
            hardened_runtime: false,
            info_plist_bytes: None,
            code_resources_bytes: None,
            entitlements: None,
        },
        None,
    )?;

    // Locate LC_CODE_SIGNATURE (0x1D) in load commands (mach_header_64 is 32 bytes).
    let ncmds = u32::from_le_bytes(signed[16..20].try_into().unwrap()) as usize;
    let mut off = 32usize;
    let mut lc_sig_off = None;
    for _ in 0..ncmds {
        let cmd = u32::from_le_bytes(signed[off..off + 4].try_into().unwrap());
        let cmdsize = u32::from_le_bytes(signed[off + 4..off + 8].try_into().unwrap()) as usize;
        if cmd == 0x1D {
            lc_sig_off = Some(off);
            break;
        }
        off += cmdsize;
    }
    let lc_sig_off = lc_sig_off.expect("signed Mach-O must contain LC_CODE_SIGNATURE");

    // Case 1: dataoff beyond EOF
    let mut beyond_eof = signed.clone();
    beyond_eof[lc_sig_off + 8..lc_sig_off + 12].copy_from_slice(&0x7FFF_0000u32.to_le_bytes());
    assert!(verify_macho_signature(&beyond_eof).is_err());
    assert!(sign_macho_bytes(
        &beyond_eof,
        &MachoSignOptions {
            identifier: "com.example.bounds",
            signer: None,
            hardened_runtime: false,
            info_plist_bytes: None,
            code_resources_bytes: None,
            entitlements: None,
        },
        None,
    )
    .is_err());

    // Case 2: dataoff + datasize exceeds EOF (and u32 wraparound check on 32-bit)
    let mut end_beyond = signed.clone();
    end_beyond[lc_sig_off + 12..lc_sig_off + 16].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    assert!(verify_macho_signature(&end_beyond).is_err());
    assert!(sign_macho_bytes(
        &end_beyond,
        &MachoSignOptions {
            identifier: "com.example.bounds",
            signer: None,
            hardened_runtime: false,
            info_plist_bytes: None,
            code_resources_bytes: None,
            entitlements: None,
        },
        None,
    )
    .is_err());

    Ok(())
}

#[test]
fn test_bundle_director_and_ipa_reject_path_traversal_names() -> anyhow::Result<()> {
    let temp = TempDir::new()?;
    let out_dir = temp.path().join("out");
    std::fs::create_dir_all(&out_dir)?;

    // Plant a sibling directory that a traversal like `../victim` would otherwise wipe via remove_dir_all.
    let victim = temp.path().join("victim.app");
    std::fs::create_dir_all(&victim)?;
    std::fs::write(victim.join("keep.txt"), b"do not delete")?;

    let bad_names = [
        "../victim",
        "../victim.app",
        "../../etc",
        "nested/name",
        r"nested\name",
        ".app",
        ".",
        "..",
        "..app",
        "",
    ];

    for bad in bad_names {
        let plist = DarwinPropertyList {
            bundle_name: Some(bad.to_string()),
            bundle_identifier: Some("com.example.bad".to_string()),
            ..Default::default()
        };
        assert!(
            AppBundleDirector::new(&out_dir, plist).is_err(),
            "AppBundleDirector::new must reject `{bad}`"
        );
    }
    assert!(
        victim.join("keep.txt").is_file(),
        "Sibling victim.app must remain untouched"
    );

    let dummy_app = temp.path().join("Valid.app");
    std::fs::create_dir_all(&dummy_app)?;
    let out_ipa = temp.path().join("out.ipa");
    for bad in bad_names {
        assert!(
            create_ipa(&dummy_app, &out_ipa, bad).is_err(),
            "create_ipa must reject `{bad}`"
        );
    }

    Ok(())
}

#[test]
fn test_macho_fat32_oob_slice_returns_err_not_panic() {
    // 28-byte 0xCAFEBABE header with nfat=1, offset=0x1000, size=0x1000 -> Err, not slice panic.
    let mut bytes = vec![0u8; 28];
    bytes[0..4].copy_from_slice(&0xcafe_babeu32.to_be_bytes());
    bytes[4..8].copy_from_slice(&1u32.to_be_bytes());
    bytes[8..12].copy_from_slice(&0x0100_0007u32.to_be_bytes()); // x86_64
    bytes[12..16].copy_from_slice(&3u32.to_be_bytes());
    bytes[16..20].copy_from_slice(&0x1000u32.to_be_bytes());
    bytes[20..24].copy_from_slice(&0x1000u32.to_be_bytes());
    bytes[24..28].copy_from_slice(&12u32.to_be_bytes());

    let err = crorust_apple::codesign::macho::MachFile::parse(&bytes)
        .expect_err("32-bit fat Mach-O with out-of-bounds slice must return Err");
    assert!(
        err.to_string().contains("exceeds file length")
            || err.to_string().contains("out of bounds"),
        "unexpected error: {err:#}"
    );
}

#[test]
fn test_superblob_overlapping_subblobs_rejected() -> anyhow::Result<()> {
    use crorust_apple::codesign::blobs::{
        encode_blob_wrapper, parse_superblob, CSMAGIC_EMBEDDED_SIGNATURE, CSSLOT_CODEDIRECTORY,
        CSSLOT_REQUIREMENTS,
    };

    let blob_a = encode_blob_wrapper(&[1, 2, 3, 4, 5, 6, 7, 8])?;
    let blob_b = encode_blob_wrapper(&[])?;
    let index_end = 12 + 2 * 8;
    let total_len = index_end + blob_a.len();
    let mut sb = Vec::with_capacity(total_len);
    sb.extend_from_slice(&CSMAGIC_EMBEDDED_SIGNATURE.to_be_bytes());
    sb.extend_from_slice(&(total_len as u32).to_be_bytes());
    sb.extend_from_slice(&2u32.to_be_bytes());
    // Slot 0 at index_end..index_end+16
    sb.extend_from_slice(&CSSLOT_CODEDIRECTORY.to_be_bytes());
    sb.extend_from_slice(&(index_end as u32).to_be_bytes());
    // Slot 2 overlapping inside slot 0's payload at index_end+8..index_end+16
    sb.extend_from_slice(&CSSLOT_REQUIREMENTS.to_be_bytes());
    sb.extend_from_slice(&((index_end + 8) as u32).to_be_bytes());
    sb.extend_from_slice(&blob_a);
    sb[index_end + 8..index_end + 16].copy_from_slice(&blob_b);

    let err = parse_superblob(&sb).expect_err("overlapping sub-blobs must be rejected");
    assert!(
        err.to_string().contains("overlapping"),
        "unexpected error: {err:#}"
    );
    Ok(())
}

#[test]
fn test_dmg_trailing_slack_and_unknown_slot_rejected() -> anyhow::Result<()> {
    use crorust_apple::codesign::blobs::{encode_blob_wrapper, encode_superblob, parse_superblob};
    use crorust_apple::codesign::staple::{KOLY_SIG_OFFSET_POS, KOLY_SIG_SIZE_POS, KOLY_SIZE};
    use crorust_apple::verify_dmg_authenticity_reader;
    use crorust_common::TrustPolicy;

    let temp = TempDir::new()?;
    let app_dir = temp.path().join("SlackDmg.app");
    std::fs::create_dir_all(app_dir.join("Contents/MacOS"))?;
    std::fs::write(
        app_dir.join("Contents/MacOS/SlackDmg"),
        get_minimal_macho_executable(),
    )?;
    std::fs::write(
        app_dir.join("Contents/Info.plist"),
        br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleName</key><string>SlackDmg</string>
<key>CFBundleIdentifier</key><string>com.example.slackdmg</string>
<key>CFBundleExecutable</key><string>SlackDmg</string>
</dict></plist>"#,
    )?;
    let signer = IdentityKeypair::debug_identity().clone();
    sign_bundle(
        &app_dir,
        &BundleSignOptions {
            signer: Some(&signer),
            entitlements: None,
            hardened_runtime: true,
        },
        None,
    )?;

    let dmg_path = temp.path().join("SlackDmg.dmg");
    create_disk_image(&app_dir, &dmg_path, "SlackDmg")?;
    sign_disk_image_with_tsa(&dmg_path, &signer, "com.example.slackdmg", false, None)?;
    let orig = std::fs::read(&dmg_path)?;
    let orig_len = orig.len();
    let koly: [u8; KOLY_SIZE] = orig[orig_len - KOLY_SIZE..].try_into().unwrap();
    let sig_off = u64::from_be_bytes(
        koly[KOLY_SIG_OFFSET_POS..KOLY_SIG_OFFSET_POS + 8]
            .try_into()
            .unwrap(),
    ) as usize;
    let sig_size = u64::from_be_bytes(
        koly[KOLY_SIG_SIZE_POS..KOLY_SIG_SIZE_POS + 8]
            .try_into()
            .unwrap(),
    ) as usize;

    // 1. Append 16 trailing slack bytes to CS_SuperBlob and update koly.sig_size.
    let mut slack_dmg = Vec::new();
    slack_dmg.extend_from_slice(&orig[..orig_len - KOLY_SIZE]);
    slack_dmg.extend_from_slice(&[0xAAu8; 16]);
    let mut slack_koly = koly;
    slack_koly[KOLY_SIG_SIZE_POS..KOLY_SIG_SIZE_POS + 8]
        .copy_from_slice(&((sig_size + 16) as u64).to_be_bytes());
    slack_dmg.extend_from_slice(&slack_koly);
    let slack_len = slack_dmg.len() as u64;
    let err_slack = verify_dmg_authenticity_reader(
        std::io::Cursor::new(slack_dmg),
        slack_len,
        &TrustPolicy::IntegrityOnly,
    )
    .expect_err("trailing slack in DMG CS_SuperBlob must be rejected");
    assert!(
        err_slack.to_string().contains("trailing")
            || err_slack.to_string().contains("Invalid DMG CS_SuperBlob"),
        "unexpected error: {err_slack:#}"
    );

    // 2. Add unexpected slot 0x9999 to DMG CS_SuperBlob.
    let mut entries = parse_superblob(&orig[sig_off..sig_off + sig_size])?;
    entries.push((0x9999, encode_blob_wrapper(b"evil")?));
    let bad_sb = encode_superblob(entries)?;
    let mut slot_dmg = Vec::new();
    slot_dmg.extend_from_slice(&orig[..sig_off]);
    slot_dmg.extend_from_slice(&bad_sb);
    let mut slot_koly = koly;
    slot_koly[KOLY_SIG_SIZE_POS..KOLY_SIG_SIZE_POS + 8]
        .copy_from_slice(&(bad_sb.len() as u64).to_be_bytes());
    slot_dmg.extend_from_slice(&slot_koly);
    let slot_len = slot_dmg.len() as u64;
    let err_slot = verify_dmg_authenticity_reader(
        std::io::Cursor::new(slot_dmg),
        slot_len,
        &TrustPolicy::IntegrityOnly,
    )
    .expect_err("unknown DMG CS_SuperBlob slot must be rejected");
    assert!(
        err_slot
            .to_string()
            .contains("unexpected unauthenticated slot"),
        "unexpected error: {err_slot:#}"
    );
    Ok(())
}

#[test]
fn test_expired_cert_with_untrusted_tsa_is_untrusted() -> anyhow::Result<()> {
    use crorust_apple::codesign::macho::verify_macho_bytes_authenticity;
    use crorust_common::crypto::cms::encode_der_tlv;
    use crorust_common::{TrustPolicy, TrustStatus};
    use std::path::Path;
    use std::time::{Duration, UNIX_EPOCH};

    let signer = IdentityKeypair::debug_identity().clone();
    let tsa_base = IdentityKeypair::test_ecdsa_p256_identity();
    let tsa_signer = {
        use crorust_common::crypto::cms::encode_der_tlv;
        let sig_alg = [
            0x30u8, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02,
        ]; // ecdsa-with-SHA256
        let dn = [
            0x30u8, 0x12, 0x31, 0x10, 0x30, 0x0E, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x07, b'T',
            b'e', b's', b't', b'T', b'S', b'A',
        ];
        let validity = [
            0x30u8, 0x22, 0x18, 0x0F, b'2', b'0', b'2', b'0', b'0', b'1', b'0', b'1', b'0', b'0',
            b'0', b'0', b'0', b'0', b'Z', 0x18, 0x0F, b'2', b'0', b'3', b'5', b'0', b'1', b'0',
            b'1', b'0', b'0', b'0', b'0', b'0', b'0', b'Z',
        ];
        // Critical ExtendedKeyUsage = { id-kp-timeStamping (1.3.6.1.5.5.7.3.8) }
        let eku_seq = encode_der_tlv(
            0x30,
            &[0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08],
        );
        let mut eku_ext = vec![0x06, 0x03, 0x55, 0x1D, 0x25, 0x01, 0x01, 0xFF];
        eku_ext.extend_from_slice(&encode_der_tlv(0x04, &eku_seq));
        let exts = encode_der_tlv(0xA3, &encode_der_tlv(0x30, &encode_der_tlv(0x30, &eku_ext)));

        let mut tbs_body = Vec::new();
        tbs_body.extend_from_slice(&[0xA0, 0x03, 0x02, 0x01, 0x02]); // v3
        tbs_body.extend_from_slice(&[0x02, 0x01, 0x01]); // serial 1
        tbs_body.extend_from_slice(&sig_alg);
        tbs_body.extend_from_slice(&dn);
        tbs_body.extend_from_slice(&validity);
        tbs_body.extend_from_slice(&dn);
        tbs_body.extend_from_slice(tsa_base.spki_der());
        tbs_body.extend_from_slice(&exts);
        let tbs = encode_der_tlv(0x30, &tbs_body);
        let sig = tsa_base.sign_with_algorithm(SigningKeyAlgorithm::EcdsaP256Sha256, &tbs)?;
        let mut bit_str = Vec::with_capacity(1 + sig.len());
        bit_str.push(0x00);
        bit_str.extend_from_slice(&sig);
        let mut cert_body = Vec::new();
        cert_body.extend_from_slice(&tbs);
        cert_body.extend_from_slice(&sig_alg);
        cert_body.extend_from_slice(&encode_der_tlv(0x03, &bit_str));
        let cert_der = encode_der_tlv(0x30, &cert_body);
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            BASE64_STANDARD.encode(&cert_der),
            BASE64_STANDARD.encode(tsa_base.private_key_pkcs8_der()),
        );
        IdentityKeypair::new(&pem)?
    };

    // Build a minimal RFC 3161 TimeStampResp signed by an untrusted self-signed TSA.
    let mut tsa_cb = |req_der: &[u8]| -> anyhow::Result<Vec<u8>> {
        // TimeStampReq = SEQUENCE { version INTEGER, messageImprint SEQUENCE, ... }
        // Parse outer SEQUENCE and skip version INTEGER to get messageImprint + optional nonce.
        fn read_tlv(data: &[u8], pos: usize) -> (u8, usize, usize, usize) {
            let tag = data[pos];
            let first = data[pos + 1];
            let (len, hdr) = if first < 0x80 {
                (first as usize, 2)
            } else {
                let n = (first & 0x7f) as usize;
                let mut l = 0usize;
                for i in 0..n {
                    l = (l << 8) | data[pos + 2 + i] as usize;
                }
                (l, 2 + n)
            };
            (tag, pos + hdr, len, pos + hdr + len)
        }
        let (_, body_start, _, body_end) = read_tlv(req_der, 0);
        let (_, _, _, after_ver) = read_tlv(req_der, body_start);
        let (_, _, _, after_imprint) = read_tlv(req_der, after_ver);
        let message_imprint = &req_der[after_ver..after_imprint];
        let mut nonce_tlv = None;
        let mut cur = after_imprint;
        while cur < body_end {
            let (tag, _, _, next) = read_tlv(req_der, cur);
            if tag == 0x02 {
                nonce_tlv = Some(&req_der[cur..next]);
            }
            cur = next;
        }
        let mut tst_body = Vec::new();
        tst_body.extend_from_slice(&[0x02, 0x01, 0x01]); // version = 1
        tst_body.extend_from_slice(&[0x06, 0x03, 0x2A, 0x03, 0x04]); // policy 1.2.3.4
        tst_body.extend_from_slice(message_imprint);
        tst_body.extend_from_slice(&[0x02, 0x01, 0x01]); // serialNumber = 1
                                                         // genTime inside debug cert validity window (2026-01-01)
        tst_body.extend_from_slice(&encode_der_tlv(0x18, b"20260101000000Z"));
        if let Some(nonce) = nonce_tlv {
            tst_body.extend_from_slice(nonce);
        }
        use sha2::Digest;
        let tst_info = encode_der_tlv(0x30, &tst_body);
        let tsa_cert_hash = sha2::Sha256::digest(tsa_signer.leaf_certificate_der());
        let ess_cert_id_v2 = encode_der_tlv(0x30, &encode_der_tlv(0x04, &tsa_cert_hash));
        let signing_cert_v2 = encode_der_tlv(0x30, &encode_der_tlv(0x30, &ess_cert_id_v2));
        // OID 1.2.840.113549.1.9.16.2.47 (id-aa-signingCertificateV2)
        let mut attr_body = vec![
            0x06, 0x0B, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x02, 0x2F,
        ];
        attr_body.extend_from_slice(&encode_der_tlv(0x31, &signing_cert_v2));
        let attr_der = encode_der_tlv(0x30, &attr_body);
        let token = CmsSignedDataBuilder {
            signer: &tsa_signer,
            algorithm: SigningKeyAlgorithm::EcdsaP256Sha256,
            content_type_oid: &[1, 2, 840, 113549, 1, 9, 16, 1, 4],
            content_mode: CmsContentMode::AttachedRfc5652OctetString { data: &tst_info },
            rsa_oid_mode: RsaCmsSigOidMode::Sha256WithRsa,
            extra_signed_attrs: Vec::new(),
            timestamp_attr_oid: None,
        }
        .build_der_with_extras(None, &[attr_der], &[])?;
        let status = encode_der_tlv(0x30, &[0x02, 0x01, 0x00]);
        let mut resp = Vec::new();
        resp.extend_from_slice(&status);
        resp.extend_from_slice(&token);
        Ok(encode_der_tlv(0x30, &resp))
    };

    let macho = get_minimal_macho_executable();
    let (signed, _) = sign_macho_bytes(
        &macho,
        &MachoSignOptions {
            identifier: "com.example.tsa",
            signer: Some(&signer),
            hardened_runtime: true,
            info_plist_bytes: None,
            code_resources_bytes: None,
            entitlements: None,
        },
        Some(&mut tsa_cb),
    )?;

    // Evaluate at year 2096 (cert is expired!) with X509TrustStore trusting the signer cert
    // (as root) but NOT trusting the self-signed TSA.
    let signer_pem = {
        let b64 = BASE64_STANDARD.encode(signer.leaf_certificate_der());
        format!("-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----\n")
    };
    let policy = TrustPolicy::X509TrustStore {
        roots_pem: vec![signer_pem.into_bytes()],
        check_time: Some(UNIX_EPOCH + Duration::from_secs(4_000_000_000)),
        clock_skew: Duration::ZERO,
        require_publisher_match: false,
    };
    let report = verify_macho_bytes_authenticity(&signed, Path::new("tsa_test"), &policy)?;
    assert_ne!(
        report.trust_status,
        TrustStatus::Trusted,
        "untrusted TSA must never excuse an expired signing certificate"
    );
    Ok(())
}

#[test]
fn test_integrity_only_reports_debug_key_and_signer() -> anyhow::Result<()> {
    use crorust_apple::codesign::macho::verify_macho_bytes_authenticity;
    use crorust_apple::verify_dmg_authenticity;
    use crorust_common::{TrustPolicy, TrustStatus};
    use std::path::Path;

    let signer = IdentityKeypair::debug_identity().clone();
    let macho = get_minimal_macho_executable();
    let (signed_macho, _) = sign_macho_bytes(
        &macho,
        &MachoSignOptions {
            identifier: "com.example.debug",
            signer: Some(&signer),
            hardened_runtime: true,
            info_plist_bytes: None,
            code_resources_bytes: None,
            entitlements: None,
        },
        None,
    )?;

    let macho_report = verify_macho_bytes_authenticity(
        &signed_macho,
        Path::new("debug_bin"),
        &TrustPolicy::IntegrityOnly,
    )?;
    assert_eq!(macho_report.trust_status, TrustStatus::DebugKey);
    assert!(macho_report.signer.is_some());

    let temp = TempDir::new()?;
    let app_dir = temp.path().join("DebugDmg.app");
    std::fs::create_dir_all(app_dir.join("Contents/MacOS"))?;
    std::fs::write(app_dir.join("Contents/MacOS/DebugDmg"), &macho)?;
    std::fs::write(
        app_dir.join("Contents/Info.plist"),
        br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleName</key><string>DebugDmg</string>
<key>CFBundleIdentifier</key><string>com.example.debugdmg</string>
<key>CFBundleExecutable</key><string>DebugDmg</string>
</dict></plist>"#,
    )?;
    sign_bundle(
        &app_dir,
        &BundleSignOptions {
            signer: Some(&signer),
            entitlements: None,
            hardened_runtime: true,
        },
        None,
    )?;
    let dmg_path = temp.path().join("DebugDmg.dmg");
    create_disk_image(&app_dir, &dmg_path, "DebugDmg")?;
    sign_disk_image_with_tsa(&dmg_path, &signer, "com.example.debugdmg", true, None)?;

    let dmg_report = verify_dmg_authenticity(&dmg_path, &TrustPolicy::IntegrityOnly)?;
    assert_eq!(dmg_report.trust_status, TrustStatus::DebugKey);
    assert!(dmg_report.signer.is_some());
    Ok(())
}

#[test]
fn test_bundle_rejects_symlinked_info_plist_and_tampered_ticket() -> anyhow::Result<()> {
    use crorust_apple::codesign::verify_bundle;
    use crorust_common::TrustPolicy;

    let temp = TempDir::new()?;
    let app_dir = temp.path().join("SymTest.app");
    std::fs::create_dir_all(app_dir.join("Contents/MacOS"))?;
    std::fs::write(
        app_dir.join("Contents/MacOS/SymTest"),
        get_minimal_macho_executable(),
    )?;
    std::fs::write(
        app_dir.join("Contents/Info.plist"),
        br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleName</key><string>SymTest</string>
<key>CFBundleIdentifier</key><string>com.example.symtest</string>
<key>CFBundleExecutable</key><string>SymTest</string>
</dict></plist>"#,
    )?;
    let signer = IdentityKeypair::debug_identity().clone();
    sign_bundle(
        &app_dir,
        &BundleSignOptions {
            signer: Some(&signer),
            entitlements: None,
            hardened_runtime: true,
        },
        None,
    )?;

    // 1. Tampered Contents/CodeResources ticket -> rejected.
    let ticket_path = app_dir.join("Contents/CodeResources");
    std::fs::write(&ticket_path, b"not-a-valid-cms-ticket")?;
    let err_ticket = verify_bundle(&app_dir, &TrustPolicy::IntegrityOnly)
        .expect_err("tampered Contents/CodeResources ticket must be rejected");
    assert!(
        err_ticket.to_string().contains("Stapled CloudKit ticket"),
        "unexpected error: {err_ticket:#}"
    );
    std::fs::remove_file(&ticket_path)?;

    // 2. Symlinked Info.plist -> rejected.
    #[cfg(unix)]
    {
        let real_plist = temp.path().join("real_Info.plist");
        std::fs::rename(app_dir.join("Contents/Info.plist"), &real_plist)?;
        std::os::unix::fs::symlink(&real_plist, app_dir.join("Contents/Info.plist"))?;
        let err_sym = verify_bundle(&app_dir, &TrustPolicy::IntegrityOnly)
            .expect_err("symlinked Info.plist must be rejected");
        assert!(
            err_sym.to_string().contains("must not be a symlink"),
            "unexpected error: {err_sym:#}"
        );
    }

    Ok(())
}

#[test]
fn test_windows_copied_framework_signs_and_verifies() -> anyhow::Result<()> {
    use crorust_apple::codesign::verify_bundle;
    use crorust_common::TrustPolicy;

    let temp = TempDir::new()?;
    let fw_dir = temp.path().join("WinCopy.framework");
    let ver_a = fw_dir.join("Versions/A");
    let ver_cur = fw_dir.join("Versions/Current");
    std::fs::create_dir_all(ver_a.join("Resources"))?;
    std::fs::create_dir_all(ver_cur.join("Resources"))?;

    let plist_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleName</key><string>WinCopy</string>
<key>CFBundleIdentifier</key><string>com.example.wincopy</string>
<key>CFBundleExecutable</key><string>WinCopy</string>
<key>CFBundlePackageType</key><string>FMWK</string>
</dict></plist>"#;
    std::fs::write(ver_a.join("Resources/Info.plist"), plist_xml)?;
    std::fs::write(ver_cur.join("Resources/Info.plist"), plist_xml)?;
    let dylib = get_minimal_macho_executable();
    std::fs::write(ver_a.join("WinCopy"), &dylib)?;
    std::fs::write(ver_cur.join("WinCopy"), &dylib)?;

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

    assert!(
        ver_cur.join("_CodeSignature/CodeResources").is_file(),
        "Versions/Current/_CodeSignature/CodeResources must be mirrored for Windows copies"
    );
    let report = verify_bundle(&fw_dir, &TrustPolicy::IntegrityOnly)?;
    assert!(report.verified_integrity);
    Ok(())
}

#[test]
fn test_provisioning_profile_preserves_caller_entitlements_and_dev_flag() -> anyhow::Result<()> {
    use crorust_apple::bundle::pipeline::{
        assemble_darwin_package_with_options, DarwinPackageOptions, DarwinPackageSpec,
    };
    use crorust_apple::codesign::blobs::{parse_superblob, CSSLOT_ENTITLEMENTS};
    use crorust_apple::codesign::macho::extract_superblob_from_macho_file;

    let temp = TempDir::new()?;
    let exe_path = temp.path().join("prof_app");
    std::fs::write(&exe_path, get_minimal_macho_executable())?;
    let profile_cms =
        build_provisioning_profile_cms("com.apple.application-identifier", "TEAM123.*")?;

    let mut caller_dict = plist::Dictionary::new();
    caller_dict.insert(
        "com.apple.security.app-sandbox".to_string(),
        plist::Value::Boolean(true),
    );

    let spec = DarwinPackageSpec {
        bundle_name: "ProfApp",
        executable_binary: &exe_path,
        metadata: DarwinPropertyList::new_macos_app(
            "com.example.profapp",
            "ProfApp",
            "prof_app",
            "1.0.0",
        ),
        icon_path: None,
        frameworks: &[],
        provisioning_profile: None,
        output_dir: temp.path(),
        signing_identity: Some(IdentityKeypair::debug_identity()),
    };
    let opts = DarwinPackageOptions {
        // Explicitly set false even though profile has get-task-allow=true
        development_signing: Some(false),
        entitlements: Some(plist::Value::Dictionary(caller_dict)),
        provisioning_profile_bytes: Some(&profile_cms),
        ..Default::default()
    };

    let desc = assemble_darwin_package_with_options(&spec, &opts, None)?;
    let sb = extract_superblob_from_macho_file(&desc.path.join("Contents/MacOS/prof_app"))?;
    let entries = parse_superblob(&sb)?;
    let (_, ent_blob) = entries
        .iter()
        .find(|(slot, _)| *slot == CSSLOT_ENTITLEMENTS)
        .expect("signed Mach-O must contain XML entitlements slot");
    let ent_xml = std::str::from_utf8(&ent_blob[8..])?;
    assert!(
        ent_xml.contains("TEAM123.com.example.profapp"),
        "profile resolved application-identifier must be preserved: {ent_xml}"
    );
    assert!(
        ent_xml.contains("com.apple.security.app-sandbox"),
        "caller entitlement must be overlaid: {ent_xml}"
    );
    Ok(())
}

#[test]
fn test_verify_ipa_authenticity_roundtrip() -> anyhow::Result<()> {
    use crorust_apple::verify_ipa_authenticity;
    use crorust_common::{TrustPolicy, TrustStatus};

    let temp = TempDir::new()?;
    let app_dir = temp.path().join("IpaApp.app");
    std::fs::create_dir_all(&app_dir)?;
    std::fs::write(app_dir.join("IpaApp"), get_minimal_macho_executable())?;
    std::fs::write(
        app_dir.join("Info.plist"),
        br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleName</key><string>IpaApp</string>
<key>CFBundleIdentifier</key><string>com.example.ipaapp</string>
<key>CFBundleExecutable</key><string>IpaApp</string>
<key>LSRequiresIPhoneOS</key><true/>
</dict></plist>"#,
    )?;
    let signer = IdentityKeypair::debug_identity().clone();
    sign_bundle(
        &app_dir,
        &BundleSignOptions {
            signer: Some(&signer),
            entitlements: None,
            hardened_runtime: false,
        },
        None,
    )?;

    let ipa_path = temp.path().join("IpaApp.ipa");
    create_ipa(&app_dir, &ipa_path, "IpaApp")?;
    let report = verify_ipa_authenticity(&ipa_path, &TrustPolicy::IntegrityOnly)?;
    assert!(report.verified_integrity);
    assert_eq!(report.trust_status, TrustStatus::DebugKey);
    assert_eq!(report.artifact_path, ipa_path);
    Ok(())
}
