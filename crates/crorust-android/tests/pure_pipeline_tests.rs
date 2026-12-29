use crorust_android::manifest::manifest_dom::{
    ActivityComponentDescriptor, AndroidApplicationDescriptor, AndroidXmlManifestDescriptor,
};
use crorust_android::package::authenticity::{sign_apk_file, verify_apk_signature};
use crorust_android::package::boundary_align::verify_apk_boundary_alignments;
use crorust_android::package::container::{
    assemble_android_package, AndroidPackageSpec, NativeLibraryArtifact,
};
use crorust_common::identity_keypair::IdentityKeypair;
use tempfile::tempdir;

use crorust_common::identity_keypair::DEFAULT_DEBUG_PEM as DEBUG_PEM;

#[test]
fn test_pure_function_assemble_android_package_end_to_end() {
    let tmp = tempdir().expect("tempdir");
    let output_apk = tmp.path().join("assembled_app.apk");

    let manifest = AndroidXmlManifestDescriptor {
        package: Some("com.example.puretest".into()),
        application: AndroidApplicationDescriptor {
            label: Some("PureTestApp".into()),
            activities: vec![ActivityComponentDescriptor {
                name: Some(".MainActivity".into()),
                ..Default::default()
            }],
            ..Default::default()
        },
        ..Default::default()
    };

    let bytecode_dex = b"dex\n035\0dummy_bytecode_payload_for_testing";
    let native_so = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0];

    let native_libs = vec![NativeLibraryArtifact {
        abi: "arm64-v8a".to_string(),
        filename: "libtest.so".to_string(),
        data: native_so,
    }];

    let signer = IdentityKeypair::new(DEBUG_PEM).expect("load debug pem");

    let spec = AndroidPackageSpec {
        manifest: &manifest,
        bytecode_dex,
        native_libraries: &native_libs,
        assets_directory: None,
        resource_catalog: None,
        signing_identity: &signer,
        output_path: &output_apk,
    };

    let descriptor = assemble_android_package(&spec).expect("assemble android package");
    assert_eq!(descriptor.path, output_apk);
    assert!(descriptor.file_size_bytes > 0);
    assert!(!descriptor.sha256.is_empty());

    let aligned = verify_apk_boundary_alignments(&output_apk).expect("verify boundary alignments");
    assert!(
        aligned,
        "APK must satisfy 16KB and 4-byte alignment boundaries"
    );

    let certs = verify_apk_signature(&output_apk).expect("verify apk signature");
    assert!(
        !certs.is_empty(),
        "APK must have at least one valid signing certificate"
    );
}

#[test]
fn test_rayon_parallel_merkle_hashing_consistency() {
    let tmp = tempdir().expect("tempdir");
    let test_apk = tmp.path().join("merkle_test.apk");

    let mut zip = crorust_common::BoundaryZipArchive::new(&test_apk).expect("create zip");
    zip.create_file(
        std::path::Path::new("dummy.txt"),
        crorust_common::ArchiveEntryOptions::Compressed,
        b"Merkle tree parallel hashing consistency payload",
    )
    .expect("create file");
    zip.finalize_archive().expect("finish zip");

    let signer = IdentityKeypair::new(DEBUG_PEM).expect("load debug pem");
    sign_apk_file(&test_apk, Some(&signer)).expect("sign with parallel hasher");

    let certs = verify_apk_signature(&test_apk).expect("verify signature");
    assert_eq!(certs.len(), 1);
}

#[test]
fn test_apk_container_and_assemble_preserve_extra_dom_nodes_and_attrs() {
    use crorust_android::manifest::merge_manifests;
    use crorust_android::package::apk_container::AndroidPackageContainer;
    use crorust_android::protocol::AndroidChunk;
    use std::io::Read;

    let tmp = tempdir().expect("tempdir");
    let aar_manifest_path = tmp.path().join("aar_AndroidManifest.xml");
    std::fs::write(
        &aar_manifest_path,
        r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.vendor.extra">
    <application android:enableOnBackInvokedCallback="true">
        <property android:name="foo" android:value="bar" />
    </application>
</manifest>"#,
    )
    .expect("write aar manifest");

    let mut manifest = AndroidXmlManifestDescriptor {
        package: Some("com.example.extradom".into()),
        application: AndroidApplicationDescriptor {
            label: Some("ExtraDomApp".into()),
            activities: vec![ActivityComponentDescriptor {
                name: Some(".MainActivity".into()),
                ..Default::default()
            }],
            ..Default::default()
        },
        ..Default::default()
    };
    merge_manifests(&mut manifest, &[&aar_manifest_path]).expect("merge aar manifest");

    let signer = IdentityKeypair::new(DEBUG_PEM).expect("load debug pem");

    // 1. Package via assemble_android_package
    let assembled_apk = tmp.path().join("assembled_extra.apk");
    let spec = AndroidPackageSpec {
        manifest: &manifest,
        bytecode_dex: b"dex\n035\0dummy",
        native_libraries: &[],
        assets_directory: None,
        resource_catalog: None,
        signing_identity: &signer,
        output_path: &assembled_apk,
    };
    assemble_android_package(&spec).expect("assemble android package");

    // 2. Package via AndroidPackageContainer
    let android_jar = tmp.path().join("empty_android.jar");
    {
        let arsc_chunk = crorust_android::resources::compile_resources("android", None, None, None)
            .expect("compile minimal android.jar resources.arsc");
        let mut arsc_bytes = Vec::new();
        arsc_chunk
            .write(&mut std::io::Cursor::new(&mut arsc_bytes))
            .expect("serialize resources.arsc");
        let mut zip =
            crorust_common::BoundaryZipArchive::new(&android_jar).expect("create android.jar");
        zip.create_file(
            std::path::Path::new("resources.arsc"),
            crorust_common::ArchiveEntryOptions::Unaligned,
            &arsc_bytes,
        )
        .expect("write resources.arsc");
        zip.finalize_archive().expect("finish android.jar");
    }
    let container_apk = tmp.path().join("container_extra.apk");
    let mut container =
        AndroidPackageContainer::new(container_apk.clone(), manifest.clone(), false)
            .expect("create apk container");
    container
        .bundle_resources_with_symbols(None, &android_jar, None, None)
        .expect("bundle resources");
    container
        .finalize_apk(Some(signer))
        .expect("finalize container");

    for apk_path in [&assembled_apk, &container_apk] {
        let f = std::fs::File::open(apk_path).expect("open apk");
        let mut zip = zip::ZipArchive::new(f).expect("open zip");
        let mut mf_entry = zip.by_name("AndroidManifest.xml").expect("manifest entry");
        let mut axml_bytes = Vec::new();
        mf_entry.read_to_end(&mut axml_bytes).expect("read axml");

        let chunk =
            AndroidChunk::parse(&mut std::io::Cursor::new(&axml_bytes)).expect("parse axml");
        let AndroidChunk::Xml(xml_nodes) = chunk else {
            panic!("expected Xml chunk in {}", apk_path.display());
        };
        let pool = xml_nodes
            .iter()
            .find_map(|c| match c {
                AndroidChunk::StringPool(sp, _) => Some(sp),
                _ => None,
            })
            .expect("AXML must contain StringPool");

        let mut saw_back_invoked = false;
        let mut saw_property = false;
        for node in &xml_nodes {
            if let AndroidChunk::XmlStartElement(_, el, attrs) = node {
                let tag = pool
                    .get(el.element_name_index as usize)
                    .map(String::as_str)
                    .unwrap_or("");
                if tag == "application"
                    && attrs.iter().any(|a| {
                        pool.get(a.attribute_name_index as usize)
                            .map(String::as_str)
                            == Some("enableOnBackInvokedCallback")
                    })
                {
                    saw_back_invoked = true;
                }
                if tag == "property" {
                    saw_property = true;
                }
            }
        }
        assert!(
            saw_back_invoked,
            "enableOnBackInvokedCallback missing from AXML in {}",
            apk_path.display()
        );
        assert!(
            saw_property,
            "<property> extra_children node missing from AXML in {}",
            apk_path.display()
        );
    }
}

#[test]
fn test_assemble_android_package_rejects_traversal_abi() {
    let tmp = tempdir().expect("tempdir");
    let output_apk = tmp.path().join("bad_abi.apk");
    let manifest = AndroidXmlManifestDescriptor {
        package: Some("com.example.badabi".into()),
        ..Default::default()
    };
    let native_libs = vec![NativeLibraryArtifact {
        abi: "../evil".to_string(),
        filename: "libtest.so".to_string(),
        data: vec![0x7f, b'E', b'L', b'F'],
    }];
    let signer = IdentityKeypair::new(DEBUG_PEM).expect("load debug pem");
    let spec = AndroidPackageSpec {
        manifest: &manifest,
        bytecode_dex: b"dex\n035\0dummy",
        native_libraries: &native_libs,
        assets_directory: None,
        resource_catalog: None,
        signing_identity: &signer,
        output_path: &output_apk,
    };
    let err = assemble_android_package(&spec).expect_err("traversal abi must be rejected");
    assert!(
        err.to_string().contains("Invalid native library ABI"),
        "unexpected error: {err}"
    );
}
