use anyhow::Result;
use crorust_android::manifest::{
    merge_manifest_xml_str, AndroidApplicationDescriptor, AndroidXmlManifestDescriptor,
};
use crorust_android::package::authenticity::{
    sign_apk_with_options, verify_apk_authenticity, verify_apk_signature,
};
use crorust_android::package::lineage::{SigningCertificateLineage, CAPABILITY_ROLLBACK};
use crorust_android::protocol::{
    AndroidChunk, ResourcePackageHeader, ResourceTableEntry, ResourceTableValue,
    ResourceTypeHeader, ResourceValueType, TypedResourceValue,
};
use crorust_android::resources::ResourceCatalogTable;
#[cfg(unix)]
use crorust_android::resources::ResourceTreeIr;
use crorust_android::{
    Aab, AndroidSigningScheme, ApkSigningOptions, ArchiveEntryOptions, IdentityKeypair,
};
use crorust_common::crypto::TrustPolicy;
use crorust_common::BoundaryZipArchive;
use std::io::{Cursor, Read};
use std::path::Path;
use tempfile::tempdir;
use zip::ZipArchive;

/// Regression test for ARCH-05: `add_resources_with_framework` must preserve `framework_table`
/// when re-encoding `base/manifest/AndroidManifest.xml` after mutating `icon` / `theme`.
#[test]
fn test_aab_preserves_framework_table_on_manifest_reencode() -> Result<()> {
    let tmp = tempdir()?;
    let icon_path = tmp.path().join("icon.png");
    let png = crorust_common::synthesize_transparent_png(64, 64)?;
    std::fs::write(&icon_path, png)?;

    let mut framework = ResourceCatalogTable::new();
    let mut type_pool = Vec::new();
    let mut type_pool_bytes = Vec::new();
    type_pool.push("attr".to_string());
    AndroidChunk::StringPool(type_pool.clone(), Vec::new()).write(&mut type_pool_bytes)?;
    let key_pool = vec!["customFrameworkAttr".to_string()];
    let mut config_bytes = vec![0u8; 64];
    config_bytes[0..4].copy_from_slice(&64u32.to_le_bytes());
    let custom_attr_id = 0x0101_0000u32;
    let entry = ResourceTableEntry {
        entry_byte_size: 8,
        entry_flags: 0,
        key_string_index: 0,
        table_value: ResourceTableValue::Simple(TypedResourceValue::new(
            ResourceValueType::IntDec,
            0,
        )),
    };
    let table_type = AndroidChunk::TableType(
        ResourceTypeHeader {
            type_id_number: 1,
            configuration_flags: 0,
            reserved_word: 0,
            total_entry_count: 1,
            entries_byte_offset: (20 + config_bytes.len() + 4) as u32,
            config_payload: config_bytes,
        },
        vec![0],
        vec![Some(entry)],
    );
    let pkg_chunk = AndroidChunk::TablePackage(
        ResourcePackageHeader {
            package_id: 0x01,
            package_name: "android".to_string(),
            type_strings_offset: 288,
            last_public_type_id: 1,
            key_strings_offset: 288 + type_pool_bytes.len() as u32,
            last_public_key_id: 1,
            type_id_offset_val: 0,
        },
        vec![
            AndroidChunk::StringPool(type_pool, Vec::new()),
            AndroidChunk::StringPool(key_pool, Vec::new()),
            table_type,
        ],
    );
    framework.import_chunk(&AndroidChunk::Table(1, vec![pkg_chunk]));

    let mut manifest = AndroidXmlManifestDescriptor {
        package: Some("com.example.framework".into()),
        application: AndroidApplicationDescriptor {
            label: Some("FrameworkTest".into()),
            ..Default::default()
        },
        ..Default::default()
    };
    manifest
        .application
        .extra_attrs
        .push(("android:customFrameworkAttr".to_string(), "1".to_string()));

    let aab_path = tmp.path().join("nested/out/test.aab");
    let mut aab = Aab::new(aab_path.clone(), manifest)?;
    aab.add_bundle_config()?;
    aab.add_manifest_with_symbols_and_framework(None, Some(&framework))?;
    aab.add_resources_with_framework(Some(&icon_path), None, Some(&framework), Some("AppTheme"))?;
    aab.finish(None)?;

    assert!(
        aab_path.is_file(),
        "Aab::finish must create missing parent dirs"
    );

    let file = std::fs::File::open(&aab_path)?;
    let mut archive = ZipArchive::new(file)?;
    let mut manifest_pb = Vec::new();
    archive
        .by_name("base/manifest/AndroidManifest.xml")?
        .read_to_end(&mut manifest_pb)?;

    // The re-encoded manifest proto must still carry resolved @android attribute ID 0x01010001
    // encoded as a varint inside `XmlAttribute.resource_id` (field 4 = 0x01010001).
    let mut expected_varint = Vec::new();
    let mut v = custom_attr_id as u64;
    while v >= 0x80 {
        expected_varint.push(((v as u8) & 0x7f) | 0x80);
        v >>= 7;
    }
    expected_varint.push(v as u8);
    assert!(
        manifest_pb
            .windows(expected_varint.len())
            .any(|w| w == expected_varint.as_slice()),
        "re-encoded AAB manifest lost resolved framework attribute resource ID 0x{custom_attr_id:08x}"
    );
    Ok(())
}

/// Regression test for SEC-05: symlinks inside `res/` pointing outside the `res/` root must fail.
#[cfg(unix)]
#[test]
fn test_resource_tree_ir_rejects_symlink_escape() -> Result<()> {
    let tmp = tempdir()?;
    let secret = tmp.path().join("secret.txt");
    std::fs::write(&secret, b"TOP-SECRET")?;

    let res_dir = tmp.path().join("res");
    let raw_dir = res_dir.join("raw");
    std::fs::create_dir_all(&raw_dir)?;
    std::os::unix::fs::symlink(&secret, raw_dir.join("leak"))?;

    let err = ResourceTreeIr::collect_res_dirs(&[&res_dir])
        .expect_err("symlink escaping res/ must be rejected");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("escape") || msg.contains("symlink"),
        "unexpected error message: {msg}"
    );
    Ok(())
}

/// Regression test for SEC-06: deeply nested manifest XML must return an error without overflowing.
#[test]
fn test_merge_manifest_xml_depth_cap() {
    let mut xml = String::from(
        r#"<?xml version="1.0" encoding="utf-8"?><manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.evil.deep"><application>"#,
    );
    for _ in 0..200 {
        xml.push_str("<unknown>");
    }
    for _ in 0..200 {
        xml.push_str("</unknown>");
    }
    xml.push_str("</application></manifest>");

    let mut base = AndroidXmlManifestDescriptor {
        package: Some("com.example.app".into()),
        ..Default::default()
    };
    let err = merge_manifest_xml_str(&mut base, &xml)
        .expect_err("200-deep manifest XML must exceed MAX_XML_ELEMENT_DEPTH");
    assert!(
        err.to_string().contains("depth"),
        "unexpected depth-cap error: {err:#}"
    );
}

/// Regression test for SEC-13: Janus prepended bytes and `META-INF/SIG-*` must fail verification.
#[test]
fn test_v1_aab_rejects_janus_prefix_and_sig_dash_entries() -> Result<()> {
    let tmp = tempdir()?;
    let aab_path = tmp.path().join("signed.aab");
    let manifest = AndroidXmlManifestDescriptor {
        package: Some("com.example.v1sec".into()),
        ..Default::default()
    };
    let mut aab = Aab::new(aab_path.clone(), manifest)?;
    aab.add_bundle_config()?;
    aab.add_manifest()?;
    aab.finish(None)?;

    let aab_bytes = std::fs::read(&aab_path)?;
    assert!(
        crorust_android::verify_jar_authenticity_reader(
            Cursor::new(&aab_bytes),
            &TrustPolicy::IntegrityOnly,
        )
        .is_ok(),
        "baseline valid AAB must pass"
    );

    // 1. Prepend Janus-style garbage before PK\x03\x04
    let mut janus = b"DEX_JANUS_GARBAGE_PREFIX".to_vec();
    janus.extend_from_slice(&aab_bytes);
    let janus_err = crorust_android::verify_jar_authenticity_reader(
        Cursor::new(&janus),
        &TrustPolicy::IntegrityOnly,
    )
    .expect_err("Janus prefix must be rejected");
    assert!(
        janus_err.to_string().to_lowercase().contains("janus")
            || janus_err.to_string().to_lowercase().contains("zip header"),
        "unexpected Janus error: {janus_err:#}"
    );

    // 2. Inject META-INF/SIG-FAKE into a copy of the archive
    let sig_aab_path = tmp.path().join("sig_fake.aab");
    {
        let src = std::fs::File::open(&aab_path)?;
        let mut reader = ZipArchive::new(src)?;
        let mut out = BoundaryZipArchive::new(&sig_aab_path)?;
        for i in 0..reader.len() {
            let mut entry = reader.by_index(i)?;
            let name = entry.name()?.into_owned();
            let mut buf = Vec::new();
            entry.read_to_end(&mut buf)?;
            out.create_file(Path::new(&name), ArchiveEntryOptions::Compressed, &buf)?;
        }
        out.create_file(
            Path::new("META-INF/SIG-FAKE"),
            ArchiveEntryOptions::Compressed,
            b"unverified-sig-payload",
        )?;
        out.finalize_archive()?;
    }
    let sig_bytes = std::fs::read(&sig_aab_path)?;
    let sig_err = crorust_android::verify_jar_authenticity_reader(
        Cursor::new(&sig_bytes),
        &TrustPolicy::IntegrityOnly,
    )
    .expect_err("META-INF/SIG-FAKE must be rejected");
    assert!(
        sig_err.to_string().contains("SIG-"),
        "unexpected SIG-* error: {sig_err:#}"
    );
    Ok(())
}

/// Regression test for APK v3/v3.1 rollback capability and multi-signer disjoint SDK ranges
/// evaluated under both `TrustPolicy::PinnedFingerprints` and `TrustPolicy::X509TrustStore`.
#[test]
fn test_apk_v3_rollback_and_disjoint_sdk_ranges() -> Result<()> {
    use sha2::{Digest, Sha256};

    let tmp = tempdir()?;
    let apk_path = tmp.path().join("rotated.apk");
    {
        let mut zip = BoundaryZipArchive::new(&apk_path)?;
        zip.create_file(
            Path::new("AndroidManifest.xml"),
            ArchiveEntryOptions::Compressed,
            b"<manifest/>",
        )?;
        zip.finalize_archive()?;
    }

    let root_key = IdentityKeypair::debug_identity().clone();
    let rotated_key = IdentityKeypair::test_ecdsa_p256_identity();
    let lineage = SigningCertificateLineage::create_rotation(
        &root_key,
        &rotated_key,
        Some(CAPABILITY_ROLLBACK),
    )?;
    assert_eq!(lineage.nodes[1].flags, CAPABILITY_ROLLBACK);
    lineage.verify_chain()?;

    // Sign with v3.0 + v3.1 rotation (CAPABILITY_ROLLBACK lineage)
    let opts = ApkSigningOptions::new()
        .with_primary_signer(Some(rotated_key.clone()))
        .with_legacy_v2_signer(Some(root_key.clone()))
        .with_lineage(Some(lineage))
        .with_min_sdk(28)
        .with_scheme(AndroidSigningScheme::Auto)
        .with_rotation_min_sdk(Some(33));
    sign_apk_with_options(&apk_path, &opts)?;

    let certs = verify_apk_signature(&apk_path)?;
    assert!(!certs.is_empty());

    let rotated_fp = hex::encode(Sha256::digest(rotated_key.leaf_certificate_der()));
    let pinned_report = verify_apk_authenticity(
        &apk_path,
        &TrustPolicy::PinnedFingerprints(vec![rotated_fp]),
    )?;
    assert!(pinned_report.verified_integrity);

    let rotated_pem = {
        use base64::Engine as _;
        let b64 =
            base64::engine::general_purpose::STANDARD.encode(rotated_key.leaf_certificate_der());
        let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(chunk)?);
            pem.push('\n');
        }
        pem.push_str("-----END CERTIFICATE-----\n");
        pem
    };
    let store_report = verify_apk_authenticity(
        &apk_path,
        &TrustPolicy::X509TrustStore {
            roots_pem: vec![rotated_pem.into_bytes()],
            check_time: None,
            clock_skew: std::time::Duration::from_secs(60),
            require_publisher_match: false,
        },
    )?;
    assert!(store_report.verified_integrity);
    Ok(())
}

/// Regression test for SEC-02: APK Signing Block with > 256 ID-value pairs must be rejected.
#[test]
fn test_inspect_signing_block_rejects_excessive_pair_count() -> Result<()> {
    use crorust_android::package::authenticity::{
        inspect_signing_block_envelope, APK_SIGNING_BLOCK_MAGIC,
    };
    use std::io::Cursor;

    const PAIR_COUNT: usize = 257;
    let mut pairs_bytes = Vec::with_capacity(PAIR_COUNT * 12);
    for i in 0..PAIR_COUNT {
        // Each minimal pair: uint64 entry_length = 4, uint32 id = 0x5000_0000 + i
        pairs_bytes.extend_from_slice(&4u64.to_le_bytes());
        pairs_bytes.extend_from_slice(&(0x5000_0000u32 + i as u32).to_le_bytes());
    }
    let block_size = (pairs_bytes.len() + 24) as u64;

    let mut apk_buf = Vec::new();
    // Leading uint64 size_of_block
    apk_buf.extend_from_slice(&block_size.to_le_bytes());
    apk_buf.extend_from_slice(&pairs_bytes);
    // Trailing uint64 size_of_block + 16-byte magic
    apk_buf.extend_from_slice(&block_size.to_le_bytes());
    apk_buf.extend_from_slice(APK_SIGNING_BLOCK_MAGIC);

    let cd_start = apk_buf.len() as u32;
    // Minimal valid ZIP EOCD record (cd_size = 0, cd_offset = cd_start)
    apk_buf.extend_from_slice(b"PK\x05\x06");
    apk_buf.extend_from_slice(&0u16.to_le_bytes()); // disk number
    apk_buf.extend_from_slice(&0u16.to_le_bytes()); // cd disk
    apk_buf.extend_from_slice(&0u16.to_le_bytes()); // entries on disk
    apk_buf.extend_from_slice(&0u16.to_le_bytes()); // total entries
    apk_buf.extend_from_slice(&0u32.to_le_bytes()); // cd size
    apk_buf.extend_from_slice(&cd_start.to_le_bytes()); // cd offset
    apk_buf.extend_from_slice(&0u16.to_le_bytes()); // comment len

    let err = inspect_signing_block_envelope(&mut Cursor::new(&apk_buf))
        .expect_err("APK Signing Block with > 256 pairs must be rejected");
    assert!(
        err.to_string().contains("pair count exceeds limit"),
        "unexpected error: {err:#}"
    );
    Ok(())
}

/// Regression test for ARCH-05: ProtoManifestVisitor must resolve `@android:*` references via
/// `framework_table` even when `compile_attr_value` falls back to `CompiledAttrValue::String`.
#[test]
fn test_proto_manifest_resolves_framework_table_on_string_fallback() -> Result<()> {
    use crorust_android::aab::proto::encode_manifest_xml_with_symbols_and_framework;
    use crorust_android::manifest::{
        ActivityComponentDescriptor, AndroidApplicationDescriptor, AndroidXmlManifestDescriptor,
    };
    use crorust_android::protocol::chunks::{
        AndroidChunk, ResourcePackageHeader, ResourceTableEntry, ResourceTableValue,
        ResourceTypeHeader, TypedResourceValue,
    };
    use crorust_android::protocol::ResourceValueType;
    use crorust_android::resources::ResourceCatalogTable;

    let fw_pkg = AndroidChunk::TablePackage(
        ResourcePackageHeader {
            package_id: 0x01,
            package_name: "android".to_string(),
            type_strings_offset: 0,
            last_public_type_id: 0,
            key_strings_offset: 0,
            last_public_key_id: 0,
            type_id_offset_val: 0,
        },
        vec![
            AndroidChunk::StringPool(vec!["string".to_string()], Vec::new()),
            AndroidChunk::StringPool(vec!["custom_fw_fallback".to_string()], Vec::new()),
            AndroidChunk::TableType(
                ResourceTypeHeader {
                    type_id_number: 1,
                    configuration_flags: 0,
                    reserved_word: 0,
                    total_entry_count: 1,
                    entries_byte_offset: 0,
                    config_payload: Vec::new(),
                },
                vec![0],
                vec![Some(ResourceTableEntry {
                    entry_byte_size: 8,
                    entry_flags: 0,
                    key_string_index: 0,
                    table_value: ResourceTableValue::Simple(TypedResourceValue {
                        struct_byte_size: 8,
                        padding_zero: 0,
                        data_type_tag: ResourceValueType::IntDec as u8,
                        data_payload: 1,
                    }),
                })],
            ),
        ],
    );
    let mut fw_table = ResourceCatalogTable::default();
    fw_table.import_chunk(&AndroidChunk::Table(1, vec![fw_pkg]));
    let expected_id = 0x0101_0000u32;

    // `android:parentActivityName` is `AttributeValueFormat::StringOnly`, forcing
    // `compile_attr_value` to return `CompiledAttrValue::String(...)`.
    let extra_attrs = vec![(
        "android:parentActivityName".to_string(),
        "@android:string/custom_fw_fallback".to_string(),
    )];
    let manifest = AndroidXmlManifestDescriptor {
        package: Some("com.example.fwfallback".to_string()),
        application: AndroidApplicationDescriptor {
            activities: vec![ActivityComponentDescriptor {
                name: Some(".ChildActivity".to_string()),
                extra_attrs,
                ..Default::default()
            }],
            ..Default::default()
        },
        ..Default::default()
    };

    let with_fw = encode_manifest_xml_with_symbols_and_framework(&manifest, None, Some(&fw_table))?;
    let without_fw = encode_manifest_xml_with_symbols_and_framework(&manifest, None, None)?;
    assert_ne!(
        with_fw, without_fw,
        "ProtoManifestVisitor must thread framework_table into CompiledAttrValue::String fallback"
    );

    // Encode expected_id as protobuf field 2 varint (tag 0x10).
    let mut varint = vec![0x10];
    let mut v = expected_id;
    while v >= 0x80 {
        varint.push((v as u8 & 0x7f) | 0x80);
        v >>= 7;
    }
    varint.push(v as u8);
    assert!(
        with_fw.windows(varint.len()).any(|w| w == varint),
        "expected framework resource id 0x{expected_id:08x} in compiled manifest proto"
    );
    Ok(())
}
