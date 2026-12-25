use crorust_android::{
    assemble_android_package, AndroidApplicationDescriptor, AndroidPackageSpec,
    AndroidXmlManifestDescriptor,
};
use crorust_apple::codesign::resources::{build_code_resources_xml, NestedCodeSeal};
use crorust_apple::create_disk_image;
use crorust_common::identity_keypair::IdentityKeypair;
use crorust_linux::{
    AppImageContainerBuilder, AppImageOptions, SquashfsBackend, SquashfsCompression,
};
use crorust_windows::{
    assemble_windows_package, PackageIdentityDescriptor, WindowsPackageManifestDocument,
    WindowsPackageSpec, WindowsPayloadEntry,
};
use proptest::prelude::*;
use std::path::Path;
use std::str::FromStr;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4))]

    #[test]
    fn prop_apk_reproducible_across_directories(
        app_suffix in "[a-z0-9]{3,10}",
        payload in proptest::collection::vec(any::<u8>(), 64..512),
    ) {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let apk_a = dir_a.path().join("app.apk");
        let apk_b = dir_b.path().join("app.apk");

        let manifest = AndroidXmlManifestDescriptor {
            package: Some(format!("com.example.{app_suffix}")),
            application: AndroidApplicationDescriptor {
                label: Some(format!("App{app_suffix}")),
                ..Default::default()
            },
            ..Default::default()
        };

        let mut dex = b"dex\n035\0".to_vec();
        dex.extend_from_slice(&payload);

        let spec_a = AndroidPackageSpec {
            manifest: &manifest,
            bytecode_dex: &dex,
            native_libraries: &[],
            assets_directory: None,
            resource_catalog: None,
            signing_identity: IdentityKeypair::debug_identity(),
            output_path: &apk_a,
        };
        let spec_b = AndroidPackageSpec {
            output_path: &apk_b,
            ..spec_a
        };

        assemble_android_package(&spec_a).unwrap();
        assemble_android_package(&spec_b).unwrap();

        prop_assert_eq!(std::fs::read(&apk_a).unwrap(), std::fs::read(&apk_b).unwrap());
    }

    #[test]
    fn prop_msix_reproducible_across_directories(
        app_suffix in "[a-z0-9]{3,10}",
        payload in proptest::collection::vec(any::<u8>(), 64..512),
    ) {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let msix_a = dir_a.path().join("app.msix");
        let msix_b = dir_b.path().join("app.msix");

        let manifest = WindowsPackageManifestDocument {
            identity: PackageIdentityDescriptor {
                name: Some(format!("com.example.{app_suffix}")),
                publisher: None,
                version: Some("1.0.0.0".into()),
                processor_architecture: Some("x64".into()),
            },
            ..Default::default()
        };

        let mut exe_data = b"MZ\x90\x00".to_vec();
        exe_data.extend_from_slice(&payload);
        let files = [WindowsPayloadEntry {
            relative_path: "app.exe".into(),
            data: exe_data,
        }];

        let spec_a = WindowsPackageSpec {
            manifest: &manifest,
            payload_files: &files,
            resource_index: None,
            signing_identity: IdentityKeypair::debug_identity(),
            output_path: &msix_a,
        };
        let spec_b = WindowsPackageSpec {
            output_path: &msix_b,
            ..spec_a
        };

        assemble_windows_package(&spec_a).unwrap();
        assemble_windows_package(&spec_b).unwrap();

        prop_assert_eq!(std::fs::read(&msix_a).unwrap(), std::fs::read(&msix_b).unwrap());
    }

    #[test]
    fn prop_dmg_reproducible_across_directories(
        app_suffix in "[a-z0-9]{3,10}",
        payload in proptest::collection::vec(any::<u8>(), 64..512),
    ) {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let app_a = dir_a.path().join("Test.app");
        let app_b = dir_b.path().join("Test.app");
        std::fs::create_dir_all(app_a.join("Contents/MacOS")).unwrap();
        std::fs::create_dir_all(app_b.join("Contents/MacOS")).unwrap();
        std::fs::write(app_a.join("Contents/MacOS/app"), &payload).unwrap();
        std::fs::write(app_b.join("Contents/MacOS/app"), &payload).unwrap();

        let dmg_a = dir_a.path().join("out.dmg");
        let dmg_b = dir_b.path().join("out.dmg");
        let vol = format!("Vol{app_suffix}");
        create_disk_image(&app_a, &dmg_a, &vol).unwrap();
        create_disk_image(&app_b, &dmg_b, &vol).unwrap();

        prop_assert_eq!(std::fs::read(&dmg_a).unwrap(), std::fs::read(&dmg_b).unwrap());
    }

    #[test]
    fn prop_appimage_reproducible_across_directories(
        app_suffix in "[a-z0-9]{3,10}",
        payload in proptest::collection::vec(any::<u8>(), 64..512),
    ) {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let name = format!("App{app_suffix}");

        let options = AppImageOptions {
            backend: SquashfsBackend::from_str("pure-rust").unwrap(),
            compression: SquashfsCompression::from_str("gzip").unwrap(),
            ..Default::default()
        };

        let out_a = dir_a.path().join(format!("{name}.AppImage"));
        let out_b = dir_b.path().join(format!("{name}.AppImage"));

        for (dir, out) in [(&dir_a, &out_a), (&dir_b, &out_b)] {
            let builder = AppImageContainerBuilder::new(
                dir.path(),
                name.clone(),
                "x86_64".to_string(),
            ).unwrap();
            builder.configure_apprun_entrypoint().unwrap();
            builder.generate_desktop_file().unwrap();
            let bin_path = dir.path().join("bin_src");
            std::fs::write(&bin_path, &payload).unwrap();
            builder.install_file(&bin_path, Path::new(&name)).unwrap();
            builder.build_with_options(out, None, &options).unwrap();
        }

        prop_assert_eq!(std::fs::read(&out_a).unwrap(), std::fs::read(&out_b).unwrap());
    }

    #[test]
    fn prop_code_resources_xml_reproducible_across_directories(
        res_name in "[a-z]{3,8}",
        payload in proptest::collection::vec(any::<u8>(), 16..256),
    ) {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();

        for dir in [&dir_a, &dir_b] {
            let contents = dir.path().join("Contents");
            std::fs::create_dir_all(contents.join("MacOS")).unwrap();
            std::fs::create_dir_all(contents.join("Resources")).unwrap();
            std::fs::write(contents.join("Info.plist"), b"<plist/>").unwrap();
            std::fs::write(contents.join("MacOS/app"), b"bin").unwrap();
            std::fs::write(contents.join(format!("Resources/{res_name}.dat")), &payload).unwrap();
        }

        let seals: Vec<NestedCodeSeal> = Vec::new();
        let xml_a = build_code_resources_xml(
            &dir_a.path().join("Contents"),
            true,
            "MacOS/app",
            "Info.plist",
            &seals,
        ).unwrap();
        let xml_b = build_code_resources_xml(
            &dir_b.path().join("Contents"),
            true,
            "MacOS/app",
            "Info.plist",
            &seals,
        ).unwrap();

        prop_assert_eq!(xml_a, xml_b);
    }
}
