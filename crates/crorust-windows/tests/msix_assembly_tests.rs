use crorust_common::identity_keypair::IdentityKeypair;
use crorust_windows::package::{
    assemble_windows_package, PackageIdentityDescriptor, WindowsPackageManifestDocument,
    WindowsPackageSpec, WindowsPayloadEntry,
};
use std::fs::File;
use tempfile::tempdir;
use zip::ZipArchive;

use crorust_common::identity_keypair::DEFAULT_DEBUG_PEM as DEBUG_PEM;

#[test]
fn test_assemble_windows_package_end_to_end() {
    let tmp = tempdir().expect("tempdir");
    let output_msix = tmp.path().join("test_app.msix");

    let manifest = WindowsPackageManifestDocument {
        identity: PackageIdentityDescriptor {
            name: Some("TestCompany.TestApp".into()),
            publisher: None,
            version: Some("1.0.0.0".into()),
            processor_architecture: Some("x64".into()),
        },
        ..Default::default()
    };

    let dummy_exe = vec![0x4du8, 0x5a, 0x90, 0x00];
    let dummy_dll = vec![0x4du8, 0x5a, 0x00, 0x00];

    let payload_files = vec![
        WindowsPayloadEntry {
            relative_path: "app.exe".to_string(),
            data: dummy_exe,
        },
        WindowsPayloadEntry {
            relative_path: "support.dll".to_string(),
            data: dummy_dll,
        },
    ];

    let signer = IdentityKeypair::new(DEBUG_PEM).expect("load debug pem");

    let spec = WindowsPackageSpec {
        manifest: &manifest,
        payload_files: &payload_files,
        resource_index: None,
        signing_identity: &signer,
        output_path: &output_msix,
    };

    let descriptor = assemble_windows_package(&spec).expect("assemble windows package");
    assert_eq!(descriptor.path, output_msix);
    assert!(descriptor.file_size_bytes > 0);
    assert!(!descriptor.sha256.is_empty());

    let file = File::open(&output_msix).expect("open msix");
    let mut zip = ZipArchive::new(file).expect("valid zip");

    assert!(
        zip.by_name("[Content_Types].xml").is_ok(),
        "[Content_Types].xml must exist"
    );
    assert!(
        zip.by_name("AppxManifest.xml").is_ok(),
        "AppxManifest.xml must exist"
    );
    assert!(
        zip.by_name("AppxBlockMap.xml").is_ok(),
        "AppxBlockMap.xml must exist"
    );
    assert!(
        zip.by_name("AppxSignature.p7x").is_ok(),
        "AppxSignature.p7x must exist"
    );
    assert!(zip.by_name("app.exe").is_ok(), "app.exe must exist");
    assert!(zip.by_name("support.dll").is_ok(), "support.dll must exist");
}

#[test]
fn test_appx_manifest_emits_applications_before_capabilities() {
    use crorust_windows::package::{
        ManifestApplicationEntry, ManifestCapability, ManifestResourceLanguage,
        TargetPlatformFamilyConstraint,
    };

    let mut manifest = WindowsPackageManifestDocument {
        identity: PackageIdentityDescriptor {
            name: Some("Contoso.OrderCheck".into()),
            publisher: Some("CN=Contoso".into()),
            version: Some("1.0.0.0".into()),
            processor_architecture: Some("x64".into()),
        },
        ..Default::default()
    };
    manifest.properties.display_name = Some("OrderCheck".into());
    manifest
        .dependencies
        .target_device_family
        .push(TargetPlatformFamilyConstraint::default());
    manifest.resources.resource.push(ManifestResourceLanguage {
        language: "en-US".into(),
    });
    manifest
        .applications
        .application
        .push(ManifestApplicationEntry {
            id: Some("App".into()),
            executable: Some("app.exe".into()),
            ..Default::default()
        });
    manifest.capabilities.push(ManifestCapability::Restricted {
        name: "runFullTrust".into(),
    });

    let xml = manifest
        .to_xml_string()
        .expect("serialize AppxManifest.xml");
    let pos_identity = xml.find("<Identity").expect("<Identity");
    let pos_properties = xml.find("<Properties>").expect("<Properties>");
    let pos_dependencies = xml.find("<Dependencies>").expect("<Dependencies>");
    let pos_resources = xml.find("<Resources>").expect("<Resources>");
    let pos_applications = xml.find("<Applications>").expect("<Applications>");
    let pos_capabilities = xml.find("<Capabilities>").expect("<Capabilities>");

    assert!(pos_identity < pos_properties);
    assert!(pos_properties < pos_dependencies);
    assert!(pos_dependencies < pos_resources);
    assert!(pos_resources < pos_applications);
    assert!(
        pos_applications < pos_capabilities,
        "AppxManifestSchema.xsd requires <Applications> before <Capabilities>, got: {xml}"
    );
}

#[test]
fn test_sign_package_file_rejects_missing_manifest_and_publisher_mismatch() {
    use crorust_windows::package::WindowsPackageContainer;
    use std::io::Write;
    use zip::write::SimpleFileOptions;
    use zip::ZipWriter;

    let tmp = tempdir().expect("tempdir");

    // 1. Archive missing AppxManifest.xml must be rejected.
    let no_manifest_path = tmp.path().join("no_manifest.msix");
    {
        let f = File::create(&no_manifest_path).expect("create zip");
        let mut zw = ZipWriter::new(f);
        zw.start_file("app.exe", SimpleFileOptions::default())
            .expect("start app.exe");
        zw.write_all(b"MZ\x90\x00").expect("write app.exe");
        zw.finish().expect("finish zip");
    }
    let debug_signer = IdentityKeypair::new(DEBUG_PEM).expect("debug signer");
    let err =
        WindowsPackageContainer::sign_package_file(&no_manifest_path, Some(debug_signer), true)
            .expect_err("resigning MSIX without AppxManifest.xml must fail");
    assert!(
        err.to_string().contains("missing AppxManifest.xml"),
        "unexpected error: {err}"
    );

    // 2. Archive with AppxManifest.xml whose Identity/@Publisher does not match the signer must fail.
    let mismatch_path = tmp.path().join("mismatch_publisher.msix");
    {
        let f = File::create(&mismatch_path).expect("create zip");
        let mut zw = ZipWriter::new(f);
        zw.start_file("AppxManifest.xml", SimpleFileOptions::default())
            .expect("start AppxManifest.xml");
        zw.write_all(
            br#"<?xml version="1.0" encoding="UTF-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10">
  <Identity Name="Contoso.Test" Publisher="CN=Wrong Publisher" Version="1.0.0.0" />
</Package>"#,
        )
        .expect("write manifest");
        zw.start_file("app.exe", SimpleFileOptions::default())
            .expect("start app.exe");
        zw.write_all(b"MZ\x90\x00").expect("write app.exe");
        zw.finish().expect("finish zip");
    }
    let debug_signer = IdentityKeypair::new(DEBUG_PEM).expect("debug signer");
    let err = WindowsPackageContainer::sign_package_file(&mismatch_path, Some(debug_signer), true)
        .expect_err("resigning MSIX with mismatched Publisher must fail");
    assert!(
        err.to_string().contains("Publisher mismatch"),
        "unexpected error: {err}"
    );
}
