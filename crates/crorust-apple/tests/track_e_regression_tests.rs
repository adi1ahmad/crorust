use base64::prelude::*;
use crorust_apple::bundle::director::AppBundleDirector;
use crorust_apple::codesign::macho::{sign_macho_bytes, verify_macho_signature, MachoSignOptions};
use crorust_apple::codesign::{
    extract_bundle_identifier_from_package, sign_bundle, BundleSignOptions,
};
use crorust_apple::{create_disk_image, create_ipa, sign_disk_image_with_tsa, DarwinPropertyList};
use crorust_common::crypto::cms::{CmsContentMode, CmsSignedDataBuilder, RsaCmsSigOidMode};
use crorust_common::{IdentityKeypair, SigningKeyAlgorithm};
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
