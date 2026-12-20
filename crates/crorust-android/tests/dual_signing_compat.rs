use anyhow::Result;
use crorust_android::manifest::AndroidXmlManifestDescriptor;
use crorust_android::package::jar_sign::verify_jar_signature_archive;
use crorust_android::package::{
    sign_apk_file, verify_apk_boundary_alignments, verify_apk_v1_and_v2, AndroidPackageContainer,
    ANDROID_ARSC_ALIGNMENT, ANDROID_DEX_ALIGNMENT, ANDROID_SO_ALIGNMENT,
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
        v1.x_android_apk_signed.contains(&2),
        "CERT.SF must declare X-Android-APK-Signed: 2"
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
    assert!(sf.contains("X-Android-APK-Signed: 2\r\n"));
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
        let mut zip = BoundaryZipArchive::new(&apk_path, true)?;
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

        verify_apk_v1_and_v2(&apk_path)?;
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
