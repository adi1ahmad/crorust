mod common;

use anyhow::Result;
use base64::Engine;
use crorust_apple::codesign::blobs::{
    encode_code_directory, find_sha256_codedirectory, parse_code_directory, parse_superblob,
    CodeDirectoryParams, SpecialSlotDigests, CSMAGIC_CODEDIRECTORY, CS_HASHTYPE_SHA256, CS_RUNTIME,
    CS_SUPPORTS_RUNTIME,
};
use crorust_apple::codesign::macho::{
    sign_macho_bytes, verify_macho_bytes_authenticity, MachFile, MachoSignOptions, CPU_TYPE_ARM64,
    CPU_TYPE_X86_64, FAT_MAGIC,
};
use crorust_apple::codesign::staple::validate_cloudkit_cms_ticket_with_policy;
use crorust_apple::codesign::{sign_bundle, verify_bundle, BundleSignOptions};
use crorust_apple::{AppBundleDirector, DarwinPropertyList, IOS_ICON_SIZES};
use crorust_common::crypto::cms::{CmsContentMode, CmsSignedDataBuilder, RsaCmsSigOidMode};
use crorust_common::crypto::trust::{TrustPolicy, TrustStatus};
use crorust_common::{IdentityKeypair, SigningKeyAlgorithm};
use sha2::{Digest, Sha256};
use std::path::Path;
use tempfile::TempDir;

const OID_DATA: &[u32] = &[1, 2, 840, 113549, 1, 7, 1];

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

fn der_to_pem(der: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 is ascii"));
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

fn build_synthetic_fat_macho() -> Vec<u8> {
    let x86_slice = common::build_minimal_macho64_binary(2);
    let mut arm64_slice = x86_slice.clone();
    arm64_slice[4..8].copy_from_slice(&CPU_TYPE_ARM64.to_le_bytes());

    let off_x86 = 4096usize;
    let off_arm64 = ((off_x86 + x86_slice.len()) + 16_383) & !16_383;

    let mut out = vec![0u8; off_arm64 + arm64_slice.len()];
    out[0..4].copy_from_slice(&FAT_MAGIC.to_be_bytes());
    out[4..8].copy_from_slice(&2u32.to_be_bytes());

    // Slice 0: x86_64
    out[8..12].copy_from_slice(&CPU_TYPE_X86_64.to_be_bytes());
    out[12..16].copy_from_slice(&3u32.to_be_bytes());
    out[16..20].copy_from_slice(&(off_x86 as u32).to_be_bytes());
    out[20..24].copy_from_slice(&(x86_slice.len() as u32).to_be_bytes());
    out[24..28].copy_from_slice(&12u32.to_be_bytes());
    // Slice 1: arm64
    out[28..32].copy_from_slice(&CPU_TYPE_ARM64.to_be_bytes());
    out[32..36].copy_from_slice(&0u32.to_be_bytes());
    out[36..40].copy_from_slice(&(off_arm64 as u32).to_be_bytes());
    out[40..44].copy_from_slice(&(arm64_slice.len() as u32).to_be_bytes());
    out[44..48].copy_from_slice(&14u32.to_be_bytes());

    out[off_x86..off_x86 + x86_slice.len()].copy_from_slice(&x86_slice);
    out[off_arm64..off_arm64 + arm64_slice.len()].copy_from_slice(&arm64_slice);
    out
}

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

fn make_mock_cloudkit_cms_ticket(payload: &[u8], signer: &IdentityKeypair) -> Vec<u8> {
    CmsSignedDataBuilder {
        signer,
        algorithm: SigningKeyAlgorithm::RsaPkcs1v15Sha256,
        content_type_oid: OID_DATA,
        content_mode: CmsContentMode::AttachedRfc5652OctetString { data: payload },
        rsa_oid_mode: RsaCmsSigOidMode::Sha256WithRsa,
        extra_signed_attrs: Vec::new(),
        timestamp_attr_oid: None,
    }
    .build_der(None)
    .expect("mock CloudKit ticket CMS build")
}

fn format_colon_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

#[test]
fn test_apple_cms_non_leaf_first_chain() -> Result<()> {
    let leaf_signer = IdentityKeypair::new(TEST_CODESIGN_ROOT_PEM)?;
    let extra_cert = IdentityKeypair::debug_identity()
        .leaf_certificate_der()
        .to_vec();

    let macho = common::build_minimal_macho64_binary(2);
    let opts = MachoSignOptions {
        identifier: "com.example.chain-test",
        signer: Some(&leaf_signer),
        hardened_runtime: false,
        info_plist_bytes: None,
        code_resources_bytes: None,
        entitlements: None,
    };
    let (signed_macho, _) = sign_macho_bytes(&macho, &opts, None)?;

    let parsed = MachFile::parse(&signed_macho)?;
    let slice = &parsed.slices()[0];
    let sb = slice.code_signature_bytes()?.expect("LC_CODE_SIGNATURE");
    let entries = parse_superblob(sb)?;
    let cd_blob = find_sha256_codedirectory(&entries)
        .expect("SHA-256 CS_CodeDirectory")
        .to_vec();

    let fp_colon = format_colon_hex(&Sha256::digest(leaf_signer.leaf_certificate_der()));
    let pinned_policy = TrustPolicy::PinnedFingerprints(vec![fp_colon]);
    let report =
        verify_macho_bytes_authenticity(&signed_macho, Path::new("test.macho"), &pinned_policy)?;
    assert_eq!(report.trust_status, TrustStatus::Trusted);

    let x509_policy = TrustPolicy::X509TrustStore {
        roots_pem: vec![der_to_pem(leaf_signer.leaf_certificate_der()).into_bytes()],
        check_time: Some(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_893_456_000)),
        clock_skew: std::time::Duration::from_secs(60),
        require_publisher_match: false,
    };
    let report_x509 =
        verify_macho_bytes_authenticity(&signed_macho, Path::new("test.macho"), &x509_policy)?;
    assert_eq!(report_x509.trust_status, TrustStatus::Trusted);

    // Verify CmsSignedDataBuilder with extra_cert (non-leaf-first) validates under CloudKit ticket policy.
    let cd = parse_code_directory(&cd_blob)?;
    let s8ch = make_s8ch_payload(&[cd.cdhash_20()]);
    let ticket_der = CmsSignedDataBuilder {
        signer: &leaf_signer,
        algorithm: SigningKeyAlgorithm::EcdsaP256Sha256,
        content_type_oid: OID_DATA,
        content_mode: CmsContentMode::AttachedRfc5652OctetString { data: &s8ch },
        rsa_oid_mode: RsaCmsSigOidMode::Sha256WithRsa,
        extra_signed_attrs: Vec::new(),
        timestamp_attr_oid: None,
    }
    .build_der_with_extras(None, &[], &[extra_cert.as_slice()])?;
    let ticket_report =
        validate_cloudkit_cms_ticket_with_policy(&ticket_der, Some(&cd.cdhash_20()), &x509_policy)?;
    assert_eq!(ticket_report.trust_status, TrustStatus::Trusted);
    Ok(())
}

#[test]
fn test_cloudkit_ticket_debug_key_status_under_integrity_only() -> Result<()> {
    let debug_signer = IdentityKeypair::debug_identity();
    let cdhash = [0x42u8; 20];
    let payload = make_s8ch_payload(&[cdhash]);
    let ticket = make_mock_cloudkit_cms_ticket(&payload, debug_signer);

    let report = validate_cloudkit_cms_ticket_with_policy(
        &ticket,
        Some(&cdhash),
        &TrustPolicy::IntegrityOnly,
    )?;
    assert!(report.verified_integrity);
    assert_eq!(report.trust_status, TrustStatus::DebugKey);
    Ok(())
}

#[test]
fn test_universal_app_rejects_partial_s8ch_ticket() -> Result<()> {
    let tmp = TempDir::new()?;
    let app_dir = tmp.path().join("UniversalApp.app");
    let contents = app_dir.join("Contents");
    let macos = contents.join("MacOS");
    std::fs::create_dir_all(&macos)?;

    let plist = DarwinPropertyList {
        bundle_name: Some("UniversalApp".to_string()),
        bundle_identifier: Some("com.example.universal".to_string()),
        executable_name: Some("UniversalApp".to_string()),
        min_macos_version: Some("11.0".to_string()),
        ..Default::default()
    };
    plist.write_to_file(&contents.join("Info.plist"))?;

    let fat_bytes = build_synthetic_fat_macho();
    let exe_path = macos.join("UniversalApp");
    std::fs::write(&exe_path, &fat_bytes)?;

    let signer = IdentityKeypair::debug_identity();
    sign_bundle(
        &app_dir,
        &BundleSignOptions {
            signer: Some(signer),
            entitlements: None,
            hardened_runtime: true,
        },
        None,
    )?;

    // Extract both slices' CDHashes from the signed Universal executable.
    let signed_fat = std::fs::read(&exe_path)?;
    let parsed = MachFile::parse(&signed_fat)?;
    assert_eq!(parsed.slices().len(), 2);
    let mut cdhashes = Vec::new();
    for slice in parsed.slices() {
        let sb = slice.code_signature_bytes()?.expect("LC_CODE_SIGNATURE");
        let entries = parse_superblob(sb)?;
        let cd_blob = find_sha256_codedirectory(&entries).expect("SHA-256 CD");
        let cd = parse_code_directory(cd_blob)?;
        cdhashes.push(cd.cdhash_20());
    }

    // Ticket with ONLY slice 0's CDHash must be rejected!
    let partial_payload = make_s8ch_payload(&[cdhashes[0]]);
    let partial_ticket = make_mock_cloudkit_cms_ticket(&partial_payload, signer);
    std::fs::write(contents.join("CodeResources"), &partial_ticket)?;

    let err = verify_bundle(&app_dir, &TrustPolicy::IntegrityOnly)
        .expect_err("partial s8ch ticket covering only 1 of 2 slices must fail");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("does not cover Mach-O slice CDHash"),
        "unexpected error: {msg}"
    );

    // Ticket covering BOTH slices must pass and prefix diagnostics with [cloudkit-ticket] .
    let full_payload = make_s8ch_payload(&cdhashes);
    let full_ticket = make_mock_cloudkit_cms_ticket(&full_payload, signer);
    std::fs::write(contents.join("CodeResources"), &full_ticket)?;

    let report = verify_bundle(&app_dir, &TrustPolicy::IntegrityOnly)?;
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.starts_with("[cloudkit-ticket] ")),
        "expected [cloudkit-ticket] diagnostic prefix, got: {:?}",
        report.diagnostics
    );
    Ok(())
}

#[test]
fn test_code_directory_v20500_rejects_truncated_and_overlapping_offsets() -> Result<()> {
    // 1. Truncated v0x20500 blob (length 88 < 96)
    let mut truncated = vec![0u8; 88];
    truncated[0..4].copy_from_slice(&CSMAGIC_CODEDIRECTORY.to_be_bytes());
    truncated[4..8].copy_from_slice(&88u32.to_be_bytes());
    truncated[8..12].copy_from_slice(&CS_SUPPORTS_RUNTIME.to_be_bytes());
    truncated[16..20].copy_from_slice(&88u32.to_be_bytes()); // hash_offset
    truncated[20..24].copy_from_slice(&88u32.to_be_bytes()); // ident_offset
    truncated[36] = 32;
    truncated[37] = CS_HASHTYPE_SHA256;
    truncated[39] = 12;
    assert!(
        parse_code_directory(&truncated).is_err(),
        "truncated 88-byte v0x20500 CS_CodeDirectory must be rejected"
    );

    // 2. Valid-length v0x20500 blob with ident_offset = 64 (< 96)
    let mut valid = encode_code_directory(
        &CodeDirectoryParams {
            identifier: "com.example.overlap",
            team_id: None,
            flags: CS_RUNTIME,
            version: CS_SUPPORTS_RUNTIME,
            code_limit: 4096,
            page_size_shift: 12,
            exec_seg_base: 0,
            exec_seg_limit: 4096,
            exec_seg_flags: 0,
            runtime_version: 0x000f_0000,
            special_slots: SpecialSlotDigests::default(),
        },
        &[[0u8; 32]],
    )?;
    valid[20..24].copy_from_slice(&64u32.to_be_bytes());
    assert!(
        parse_code_directory(&valid).is_err(),
        "v0x20500 CS_CodeDirectory with ident_offset=64 (< 96) must be rejected"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn test_sign_bundle_rejects_symlinked_frameworks_dir() -> Result<()> {
    let tmp = TempDir::new()?;
    let outside = tmp.path().join("outside_frameworks");
    std::fs::create_dir_all(&outside)?;

    let app_dir = tmp.path().join("SymlinkFw.app");
    let contents = app_dir.join("Contents");
    let macos = contents.join("MacOS");
    std::fs::create_dir_all(&macos)?;

    let plist = DarwinPropertyList {
        bundle_name: Some("SymlinkFw".to_string()),
        bundle_identifier: Some("com.example.symlinkfw".to_string()),
        executable_name: Some("SymlinkFw".to_string()),
        min_macos_version: Some("11.0".to_string()),
        ..Default::default()
    };
    plist.write_to_file(&contents.join("Info.plist"))?;
    std::fs::write(
        macos.join("SymlinkFw"),
        common::build_minimal_macho64_binary(2),
    )?;

    std::os::unix::fs::symlink(&outside, contents.join("Frameworks"))?;

    let err = sign_bundle(
        &app_dir,
        &BundleSignOptions {
            signer: Some(IdentityKeypair::debug_identity()),
            entitlements: None,
            hardened_runtime: false,
        },
        None,
    )
    .expect_err("sign_bundle must reject symlinked Contents/Frameworks");
    assert!(
        format!("{err:#}").contains("symlink"),
        "unexpected error: {err:#}"
    );
    Ok(())
}

#[test]
fn test_versioned_framework_copy_fallback_roundtrip() -> Result<()> {
    let tmp = TempDir::new()?;
    let fw_dir = tmp.path().join("Foo.framework");
    let ver_a = fw_dir.join("Versions").join("A");
    let res_a = ver_a.join("Resources");
    std::fs::create_dir_all(&res_a)?;

    let plist = DarwinPropertyList {
        bundle_name: Some("Foo".to_string()),
        bundle_identifier: Some("com.example.Foo".to_string()),
        executable_name: Some("Foo".to_string()),
        min_macos_version: Some("11.0".to_string()),
        ..Default::default()
    };
    plist.write_to_file(&res_a.join("Info.plist"))?;

    let dylib_bytes = common::build_minimal_macho64_binary(6);
    std::fs::write(ver_a.join("Foo"), &dylib_bytes)?;

    // Simulate Windows copy-fallback: regular directory Versions/Current and regular file Foo.framework/Foo.
    let current_dir = fw_dir.join("Versions").join("Current");
    crorust_common::copy_dir_all(&ver_a, &current_dir)?;
    std::fs::copy(ver_a.join("Foo"), fw_dir.join("Foo"))?;

    let signer = IdentityKeypair::debug_identity();
    sign_bundle(
        &fw_dir,
        &BundleSignOptions {
            signer: Some(signer),
            entitlements: None,
            hardened_runtime: false,
        },
        None,
    )?;

    let _report = verify_bundle(&fw_dir, &TrustPolicy::IntegrityOnly)?;

    // Tamper with the root convenience copy and ensure verification fails.
    std::fs::write(fw_dir.join("Foo"), b"tampered-convenience-binary")?;
    assert!(
        verify_bundle(&fw_dir, &TrustPolicy::IntegrityOnly).is_err(),
        "tampered copy-fallback root convenience binary must fail verification"
    );
    Ok(())
}

#[test]
fn test_ios_icon_sizes_includes_180_and_has_existing_icon_checks_all() -> Result<()> {
    assert!(IOS_ICON_SIZES.contains(&180));

    let tmp = TempDir::new()?;
    let plist = DarwinPropertyList {
        bundle_name: Some("IosIcons".to_string()),
        bundle_identifier: Some("com.example.iosicons".to_string()),
        executable_name: Some("IosIcons".to_string()),
        requires_ios: Some(true),
        ..Default::default()
    };
    let director = AppBundleDirector::new(tmp.path(), plist)?;

    for &size in &IOS_ICON_SIZES {
        if size == 180 {
            continue;
        }
        std::fs::write(
            director
                .bundle_appdir()
                .join(format!("icon_{size}x{size}.png")),
            b"png",
        )?;
    }
    assert!(
        !director.has_existing_icon(),
        "has_existing_icon must return false when icon_180x180.png is missing"
    );

    std::fs::write(director.bundle_appdir().join("icon_180x180.png"), b"png")?;
    assert!(director.has_existing_icon());
    Ok(())
}

#[test]
fn test_overlay_entitlements_updates_is_development() -> Result<()> {
    let tmp = TempDir::new()?;
    let plist = DarwinPropertyList {
        bundle_name: Some("EntApp".to_string()),
        bundle_identifier: Some("com.example.entapp".to_string()),
        executable_name: Some("EntApp".to_string()),
        ..Default::default()
    };
    let mut director = AppBundleDirector::new(tmp.path(), plist)?.with_development_signing(true);
    assert!(director.is_development());

    let mut dict = plist::Dictionary::new();
    dict.insert("get-task-allow".to_string(), plist::Value::Boolean(false));
    director.overlay_entitlements(plist::Value::Dictionary(dict));
    assert!(!director.is_development());
    Ok(())
}

#[test]
fn test_validate_relative_resource_path_rejects_windows_traversal() -> Result<()> {
    let tmp = TempDir::new()?;
    let src = tmp.path().join("asset.txt");
    std::fs::write(&src, b"hello")?;

    let plist = DarwinPropertyList {
        bundle_name: Some("PathApp".to_string()),
        bundle_identifier: Some("com.example.pathapp".to_string()),
        executable_name: Some("PathApp".to_string()),
        ..Default::default()
    };
    let director = AppBundleDirector::new(tmp.path(), plist)?;

    assert!(
        director
            .add_resource_file(&src, Path::new(r"sub\..\..\evil"))
            .is_err(),
        "Windows backslash traversal must be rejected"
    );
    assert!(
        director
            .add_resource_file(&src, Path::new("C:evil"))
            .is_err(),
        "Windows drive-relative prefix must be rejected"
    );
    Ok(())
}
