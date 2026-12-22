use anyhow::Result;
use crorust_android::manifest::AndroidXmlManifestDescriptor;
use crorust_android::package::jar_sign::verify_jar_signature_archive;
use crorust_android::package::{
    sign_apk_file, verify_apk_boundary_alignments, verify_apk_signature, verify_apk_v1_and_v2,
    AndroidPackageContainer, ANDROID_ARSC_ALIGNMENT, ANDROID_DEX_ALIGNMENT, ANDROID_SO_ALIGNMENT,
};
use crorust_android::resources::compile_resources;
use crorust_android::utils::AndroidAbi;
use crorust_common::{ArchiveEntryOptions, BoundaryZipArchive};
use std::io::Read;
use std::path::Path;
use tempfile::tempdir;

fn build_sample_apk(apk_path: &Path, min_sdk: u32, lib_bytes: &[u8]) -> Result<()> {
    let dir = apk_path.parent().unwrap();
    let dex_path = dir.join(format!("classes_{min_sdk}.dex"));
    std::fs::write(&dex_path, b"dex\n035\0fake-dex-payload-for-dual-signing")?;

    let so_path = dir.join(format!("libapp_{min_sdk}.so"));
    std::fs::write(&so_path, lib_bytes)?;

    let mut manifest = AndroidXmlManifestDescriptor {
        package: Some(format!("com.crorust.test.api{min_sdk}")),
        version_code: Some(1),
        version_name: Some("0.1.0".to_string()),
        ..Default::default()
    };
    manifest.sdk.min_sdk_version = Some(min_sdk);
    manifest.sdk.target_sdk_version = Some(35);
    manifest.application.label = Some("TestApp".to_string());

    let mut apk = AndroidPackageContainer::new(apk_path.to_path_buf(), manifest.clone(), true)?;

    // Compile and write uncompressed 4-byte aligned resources.arsc
    let arsc = compile_resources(manifest.package.as_deref().unwrap(), None, None, None)?;
    let mut arsc_bytes = Vec::new();
    arsc.write(&mut arsc_bytes)?;
    apk.add_raw_file(
        Path::new("resources.arsc"),
        ArchiveEntryOptions::Aligned(ANDROID_ARSC_ALIGNMENT as u16),
        &arsc_bytes,
    )?;

    // Write AndroidManifest.xml (placeholder compressed payload for container/signing tests)
    let xml = quick_xml::se::to_string(&manifest)?;
    apk.add_raw_file(
        Path::new("AndroidManifest.xml"),
        ArchiveEntryOptions::Compressed,
        xml.as_bytes(),
    )?;

    // Write 4-byte aligned DEX and 16 KiB aligned native library
    apk.bundle_dex(&dex_path)?;
    apk.bundle_shared_library(AndroidAbi::Arm64V8a, &so_path)?;

    // Include a non-signature META-INF file (common in AndroidX/Kotlin AARs)
    apk.add_raw_file(
        Path::new("META-INF/androidx.core_core.version"),
        ArchiveEntryOptions::Compressed,
        b"1.13.1\n",
    )?;

    apk.finalize_apk(None)?;
    Ok(())
}

#[test]
fn test_finalize_apk_produces_valid_v1_and_v2_dual_signature() -> Result<()> {
    let tmp = tempdir()?;
    let apk_path = tmp.path().join("dual_signed.apk");
    build_sample_apk(&apk_path, 23, b"\x7fELF-initial-so-payload")?;

    // Verify both v1 and v2 signatures and certificate match
    let certs = verify_apk_v1_and_v2(&apk_path)?;
    assert_eq!(certs.len(), 1);

    // Verify v1 JAR contents directly
    let v1 = verify_jar_signature_archive(&apk_path)?;
    assert!(
        v1.x_android_apk_signed.contains(&2) && v1.x_android_apk_signed.contains(&3),
        "CERT.SF must declare X-Android-APK-Signed: 2, 3"
    );

    let file = std::fs::File::open(&apk_path)?;
    let mut zip = zip::ZipArchive::new(file)?;
    let mut mf = String::new();
    zip.by_name("META-INF/MANIFEST.MF")?
        .read_to_string(&mut mf)?;
    let mut sf = String::new();
    zip.by_name("META-INF/CERT.SF")?.read_to_string(&mut sf)?;

    assert!(
        mf.contains("Name: META-INF/androidx.core_core.version\r\n"),
        "Non-signature META-INF files must be digested in MANIFEST.MF"
    );
    assert!(
        !mf.contains("Name: META-INF/MANIFEST.MF"),
        "JAR signature files must not be self-digested in MANIFEST.MF"
    );
    assert!(sf.contains("X-Android-APK-Signed: 2, 3\r\n"));
    assert!(sf.contains("SHA-256-Digest-Manifest-Main-Attributes: "));

    verify_apk_boundary_alignments(&apk_path)?;
    Ok(())
}

#[test]
fn test_repackage_libs_refreshes_v1_and_v2_signatures_and_preserves_alignment() -> Result<()> {
    let tmp = tempdir()?;
    let apk_path = tmp.path().join("repack.apk");
    build_sample_apk(&apk_path, 23, b"\x7fELF-old-native-lib")?;

    let updated_so = tmp.path().join("libapp_23.so");
    std::fs::write(
        &updated_so,
        b"\x7fELF-brand-new-native-lib-payload-1234567890",
    )?;

    AndroidPackageContainer::repackage_libs(
        &apk_path,
        &[(AndroidAbi::Arm64V8a, updated_so)],
        None,
        ANDROID_SO_ALIGNMENT,
        true,
    )?;

    verify_apk_v1_and_v2(&apk_path)?;
    verify_apk_boundary_alignments(&apk_path)?;
    Ok(())
}

#[test]
fn test_standalone_sign_apk_file_adds_v1_and_v2_and_preserves_alignment() -> Result<()> {
    let tmp = tempdir()?;
    let apk_path = tmp.path().join("unsigned.apk");
    {
        let mut zip = BoundaryZipArchive::new(&apk_path)?;
        zip.create_file(
            Path::new("resources.arsc"),
            ArchiveEntryOptions::Aligned(ANDROID_ARSC_ALIGNMENT as u16),
            b"ARSC-uncompressed-payload",
        )?;
        zip.create_file(
            Path::new("classes.dex"),
            ArchiveEntryOptions::Aligned(ANDROID_DEX_ALIGNMENT as u16),
            b"dex\n035\0sample-dex",
        )?;
        zip.create_file(
            Path::new("lib/arm64-v8a/libdemo.so"),
            ArchiveEntryOptions::Aligned(ANDROID_SO_ALIGNMENT as u16),
            b"\x7fELF-sample-so",
        )?;
        zip.finalize_archive()?;
    }

    sign_apk_file(&apk_path, None)?;

    verify_apk_v1_and_v2(&apk_path)?;
    verify_apk_boundary_alignments(&apk_path)?;
    Ok(())
}

#[test]
fn test_multi_version_android_api_21_to_35_dual_signing_and_alignment_matrix() -> Result<()> {
    let tmp = tempdir()?;
    for min_sdk in [21u32, 23, 24, 30, 35] {
        let apk_path = tmp.path().join(format!("app_api{min_sdk}.apk"));
        build_sample_apk(&apk_path, min_sdk, b"\x7fELF-matrix-so-payload")?;

        if min_sdk < 24 {
            verify_apk_v1_and_v2(&apk_path)?;
        } else {
            verify_apk_signature(&apk_path)?;
            let f = std::fs::File::open(&apk_path)?;
            let mut z = zip::ZipArchive::new(f)?;
            assert!(
                z.by_name("META-INF/MANIFEST.MF").is_err(),
                "API {min_sdk} (>= 24) under Auto must skip redundant v1 JAR signing"
            );
        }
        verify_apk_boundary_alignments(&apk_path)?;

        // Confirm resources.arsc is Stored (uncompressed) for Android 11+ (API 30+) compatibility
        let file = std::fs::File::open(&apk_path)?;
        let mut zip = zip::ZipArchive::new(file)?;
        let arsc_entry = zip.by_name("resources.arsc")?;
        assert_eq!(
            arsc_entry.compression(),
            zip::CompressionMethod::Stored,
            "resources.arsc must be Stored for API {min_sdk}"
        );
    }
    Ok(())
}

#[test]
fn test_aab_multi_algorithm_jar_signing_rsa_and_ecdsa() -> Result<()> {
    let tmp = tempdir()?;
    for (label, key, expected_sig_entry) in [
        (
            "rsa",
            crorust_common::IdentityKeypair::debug_identity().clone(),
            "META-INF/CERT.RSA",
        ),
        (
            "ecdsa_p256",
            crorust_common::IdentityKeypair::test_ecdsa_p256_identity(),
            "META-INF/CERT.EC",
        ),
        (
            "ecdsa_p384",
            crorust_common::IdentityKeypair::test_ecdsa_p384_identity(),
            "META-INF/CERT.EC",
        ),
    ] {
        let aab_path = tmp.path().join(format!("app_{label}.aab"));
        let mut manifest = AndroidXmlManifestDescriptor {
            package: Some(format!("com.crorust.aab.{label}")),
            version_code: Some(1),
            version_name: Some("1.0.0".to_string()),
            ..Default::default()
        };
        manifest.sdk.min_sdk_version = Some(24);
        manifest.sdk.target_sdk_version = Some(35);
        manifest.application.label = Some("AabTest".to_string());

        let mut aab = crorust_android::Aab::new(aab_path.clone(), manifest)?;
        aab.add_bundle_config()?;
        aab.add_manifest()?;
        aab.add_resources(None, None)?;
        aab.finish(Some(key.clone()))?;

        let v1 = verify_jar_signature_archive(&aab_path)?;
        assert_eq!(v1.certificate_der, key.leaf_certificate_der());
        assert!(v1.x_android_apk_signed.is_empty());

        let mut z = zip::ZipArchive::new(std::fs::File::open(&aab_path)?)?;
        assert!(
            z.by_name(expected_sig_entry).is_ok(),
            "AAB signed with {label} must contain {expected_sig_entry}"
        );
    }
    Ok(())
}

#[test]
fn test_zip64_apk_rejected_with_aab_guidance() -> Result<()> {
    let tmp = tempdir()?;
    let zip64_apk = tmp.path().join("zip64.apk");
    let mut bytes = Vec::new();
    // 1. Minimal valid ZIP64 End of Central Directory Record (56 bytes) at offset 0
    let zip64_eocd_offset = bytes.len() as u64;
    bytes.extend_from_slice(&0x0606_4b50u32.to_le_bytes()); // signature
    bytes.extend_from_slice(&44u64.to_le_bytes()); // size of remaining record
    bytes.extend_from_slice(&45u16.to_le_bytes()); // version made by
    bytes.extend_from_slice(&45u16.to_le_bytes()); // version needed
    bytes.extend_from_slice(&0u32.to_le_bytes()); // disk number
    bytes.extend_from_slice(&0u32.to_le_bytes()); // cd start disk
    bytes.extend_from_slice(&70_000u64.to_le_bytes()); // entries on disk (>= 65,535)
    bytes.extend_from_slice(&70_000u64.to_le_bytes()); // total entries
    bytes.extend_from_slice(&0u64.to_le_bytes()); // cd size
    bytes.extend_from_slice(&0u64.to_le_bytes()); // cd offset

    // 2. ZIP64 End of Central Directory Locator (20 bytes)
    bytes.extend_from_slice(&0x0706_4b50u32.to_le_bytes()); // signature
    bytes.extend_from_slice(&0u32.to_le_bytes()); // disk with zip64 eocd
    bytes.extend_from_slice(&zip64_eocd_offset.to_le_bytes()); // relative offset of zip64 eocd
    bytes.extend_from_slice(&1u32.to_le_bytes()); // total disks

    // 3. Standard EOCD (22 bytes) with ZIP64 entry-count sentinel (0xFFFF)
    bytes.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes()); // disk
    bytes.extend_from_slice(&0u16.to_le_bytes()); // cd disk
    bytes.extend_from_slice(&0xFFFFu16.to_le_bytes()); // entries on disk (ZIP64 sentinel)
    bytes.extend_from_slice(&0xFFFFu16.to_le_bytes()); // total entries (ZIP64 sentinel)
    bytes.extend_from_slice(&0u32.to_le_bytes()); // cd size
    bytes.extend_from_slice(&0u32.to_le_bytes()); // cd offset
    bytes.extend_from_slice(&0u16.to_le_bytes()); // comment len
    std::fs::write(&zip64_apk, &bytes)?;

    let err =
        sign_apk_file(&zip64_apk, None).expect_err("ZIP64 APK must be rejected before signing");
    assert!(
        err.to_string().contains("--format aab"),
        "expected actionable --format aab guidance, got: {err}"
    );
    Ok(())
}

#[test]
fn test_apksigner_lineage_exact_wire_format_conformance() -> Result<()> {
    use crorust_android::package::authenticity::{ECDSA_SHA2_256, RSA_PKCS1V15_SHA2_256};
    use crorust_android::package::lineage::{
        SigningCertificateLineage, DEFAULT_CAPABILITIES, LINEAGE_MAGIC, POR_ATTR_VERSION,
    };

    let key_a = crorust_common::IdentityKeypair::debug_identity().clone();
    let key_b = crorust_common::IdentityKeypair::test_ecdsa_p256_identity();
    let lineage = SigningCertificateLineage::create_rotation(&key_a, &key_b, None)?;

    // Verify exact AOSP V3SigningCertificateLineage wire structure:
    // Disk file: MAGIC(4) || VERSION(4) || payload_len(4) || [VERSION(4) || len(node_0) || node_0 || ...]
    // The length-prefixed payload is byte-identical to the embedded POR attribute.
    let disk = lineage.to_disk_bytes()?;
    assert_eq!(
        u32::from_le_bytes(disk[0..4].try_into().unwrap()),
        LINEAGE_MAGIC
    );
    assert_eq!(
        u32::from_le_bytes(disk[4..8].try_into().unwrap()),
        POR_ATTR_VERSION
    );
    let payload_len = u32::from_le_bytes(disk[8..12].try_into().unwrap()) as usize;
    assert_eq!(12 + payload_len, disk.len());

    // Embedded POR attribute: VERSION(4) || len(node_0) || node_0 || len(node_1) || node_1 (NO list_len!)
    let por = lineage.to_por_attr_bytes()?;
    assert_eq!(
        u32::from_le_bytes(por[0..4].try_into().unwrap()),
        POR_ATTR_VERSION
    );
    assert_eq!(payload_len, por.len());
    assert_eq!(
        u32::from_le_bytes(disk[12..16].try_into().unwrap()),
        POR_ATTR_VERSION,
        "disk file payload must carry its own inner version word"
    );
    assert_eq!(&disk[12..], &por[..]);

    // Verify parent/child algorithm invariant & terminal flags preservation
    assert_eq!(lineage.nodes[0].parent_sig_algorithm_id, 0);
    assert_eq!(lineage.nodes[0].sig_algorithm_id, RSA_PKCS1V15_SHA2_256);
    assert_eq!(lineage.nodes[0].flags, DEFAULT_CAPABILITIES);
    assert!(lineage.nodes[0].signature.is_empty());

    assert_eq!(
        lineage.nodes[1].parent_sig_algorithm_id,
        RSA_PKCS1V15_SHA2_256
    );
    assert_eq!(lineage.nodes[1].sig_algorithm_id, 0);
    assert_eq!(lineage.nodes[1].flags, DEFAULT_CAPABILITIES);
    assert!(!lineage.nodes[1].signature.is_empty());

    // Extend to a 3rd key (ECDSA P-384) and confirm node[1].sig_algorithm_id updates to ECDSA_SHA2_256
    let key_c = crorust_common::IdentityKeypair::test_ecdsa_p384_identity();
    let mut extended = lineage;
    extended.extend_rotation(&key_b, &key_c, None)?;
    assert_eq!(extended.nodes[1].sig_algorithm_id, ECDSA_SHA2_256);
    assert_eq!(extended.nodes[2].parent_sig_algorithm_id, ECDSA_SHA2_256);
    assert_eq!(extended.nodes[2].sig_algorithm_id, 0);
    extended.verify_chain()?;
    Ok(())
}
