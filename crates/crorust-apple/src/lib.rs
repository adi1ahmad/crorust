#![doc(
    html_logo_url = "https://raw.githubusercontent.com/adi1ahmad/crorust/main/crorust.png",
    html_favicon_url = "https://raw.githubusercontent.com/adi1ahmad/crorust/main/templates/crorust.ruxt/assets/icon_192.png"
)]

//! # crorust-apple: Pure-Rust macOS & iOS Packaging and Codesigning Engine
//!
//! Part of [crorust](https://crorust.com) · [crates.io](https://crates.io/crates/crorust-apple) · [GitHub](https://github.com/adi1ahmad/crorust)
//!
//! Assembles application bundles (`.app`), converts ICNS icons, signs Mach-O binaries,
//! performs offline CloudKit ticket stapling (network Notary v2 submission lives in `crorust`),
//! and builds DMGs/IPAs without Xcode.
//!
//! ```mermaid
//! flowchart LR
//!     subgraph Assembly["Bundle Assembly"]
//!         Exe[Mach-O 64-bit Binary] --> Dir[AppBundleDirector]
//!         Icon[PNG Icon] --> ICNS[ICNS Converter]
//!         Plist[DarwinPropertyList] --> XML[Info.plist]
//!         ICNS & XML --> Dir
//!     end
//!
//!     subgraph Signing["Cryptographic Signing"]
//!         Dir --> CS[Clean-Room Codesign]
//!         Key[Private Key & Cert] --> CS
//!     end
//!
//!     subgraph Distribution["Distribution Artifacts"]
//!         CS --> DMG[HFSX UDZO .dmg]
//!         CS --> IPA[create_ipa: .ipa]
//!         DMG --> Staple[Offline CloudKit Stapler]
//!     end
//! ```
//!
//! ## Core Modules
//! - [`bundle`]: Application directory tree construction and icon generation.
//! - [`codesign`]: 100% network-free pure-Rust Mach-O / bundle codesigner and offline ticket stapler.
//! - [`dmg`]: Streaming read-only HFSX + GPT + UDIF (`UDZO`) disk image builder and `koly` signer.
//! - [`ipa`]: iOS application package ZIP container generator.
//! - [`plist`]: XML property list (`Info.plist`) serializer.
//! - [`manual`]: In-depth architectural guide for pure-Rust macOS & iOS packaging.
//!
//! Official Website: [crorust.com](https://crorust.com)

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(not(test), deny(clippy::print_stdout, clippy::print_stderr))]

/// Apple `.app` bundle directory assembly, ICNS conversion, and packaging pipeline.
pub mod bundle;
/// Pure-Rust Mach-O / bundle codesigning, verification, and offline CloudKit ticket stapling.
pub mod codesign;
/// Streaming read-only HFSX + GPT + UDIF (`UDZO`) disk image creation, signing, and verification.
pub mod dmg;
/// iOS application package (`.ipa`) ZIP container creation and verification.
pub mod ipa;
pub mod manual {
    #![doc = include_str!("../docs/apple.md")]
}
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
mod readme_doctests {}
/// XML and binary Apple `Info.plist` property list representation and serialization.
pub mod plist;

pub use bundle::{
    assemble_darwin_package, assemble_darwin_package_with_options, AppBundleDirector,
    DarwinPackageOptions, DarwinPackageSpec, DarwinPlatform, PackageOutputDescriptor,
    IOS_ICON_SIZES, MACOS_ICON_SIZES,
};
pub use codesign::{
    create_universal_macho_file, extract_all_cdhashes_20, extract_bundle_identifier_from_package,
    extract_cdhash_20_hex, staple_ticket_to_app, staple_ticket_to_dmg,
    validate_cloudkit_cms_ticket, validate_cloudkit_cms_ticket_for_cdhash, verify_bundle,
    verify_macho_authenticity,
};
pub use dmg::{
    create_disk_image, create_disk_image_with_options, sign_disk_image, sign_disk_image_with_tsa,
    verify_dmg_archive, verify_dmg_authenticity, verify_dmg_authenticity_reader, DmgOptions,
};
pub use ipa::{create_ipa, verify_ipa_authenticity};
pub use plist::DarwinPropertyList;

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;
    use image::{ImageBuffer, Rgba};
    use std::path::Path;

    #[test]
    fn test_stage_empty_executable_path_rejected() {
        let temp = tempfile::tempdir().unwrap();
        let info = DarwinPropertyList {
            bundle_name: Some("TestApp".to_string()),
            ..Default::default()
        };
        let mut bundle = AppBundleDirector::new(temp.path(), info).unwrap();
        assert!(bundle.stage_bundle_executable(Path::new("")).is_err());
    }

    fn minimal_macho64(filetype: u32) -> Vec<u8> {
        let mut buf = vec![0u8; 4096];
        buf[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes()); // MH_MAGIC_64
        buf[4..8].copy_from_slice(&0x0100_0007u32.to_le_bytes()); // CPU_TYPE_X86_64
        buf[8..12].copy_from_slice(&3u32.to_le_bytes()); // CPU_SUBTYPE_X86_64_ALL
        buf[12..16].copy_from_slice(&filetype.to_le_bytes());
        buf[16..20].copy_from_slice(&2u32.to_le_bytes()); // ncmds
        buf[20..24].copy_from_slice(&144u32.to_le_bytes()); // sizeofcmds
                                                            // LC_SEGMENT_64 __TEXT
        buf[32..36].copy_from_slice(&0x19u32.to_le_bytes());
        buf[36..40].copy_from_slice(&72u32.to_le_bytes());
        buf[40..46].copy_from_slice(b"__TEXT");
        buf[56..64].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
        buf[64..72].copy_from_slice(&4096u64.to_le_bytes());
        buf[72..80].copy_from_slice(&0u64.to_le_bytes());
        buf[80..88].copy_from_slice(&4096u64.to_le_bytes());
        buf[88..92].copy_from_slice(&5u32.to_le_bytes());
        buf[92..96].copy_from_slice(&5u32.to_le_bytes());
        // LC_SEGMENT_64 __LINKEDIT
        buf[104..108].copy_from_slice(&0x19u32.to_le_bytes());
        buf[108..112].copy_from_slice(&72u32.to_le_bytes());
        buf[112..122].copy_from_slice(b"__LINKEDIT");
        buf[128..136].copy_from_slice(&0x1_0000_1000u64.to_le_bytes());
        buf[136..144].copy_from_slice(&4096u64.to_le_bytes());
        buf[144..152].copy_from_slice(&4096u64.to_le_bytes());
        buf[152..160].copy_from_slice(&0u64.to_le_bytes());
        buf[160..164].copy_from_slice(&1u32.to_le_bytes());
        buf[164..168].copy_from_slice(&1u32.to_le_bytes());
        buf
    }

    #[test]
    fn test_macos_and_ios_appbundle_icons_plist_roundtrip_and_bundle_id() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let dummy_exe = temp.path().join("my_app");
        std::fs::write(&dummy_exe, minimal_macho64(2))?;

        let dummy_dylib = temp.path().join("libhelper.dylib");
        std::fs::write(&dummy_dylib, minimal_macho64(6))?;

        let icon_path = temp.path().join("icon.png");
        let img: ImageBuffer<Rgba<u8>, Vec<u8>> =
            ImageBuffer::from_pixel(512, 512, Rgba([255, 100, 50, 255]));
        img.save(&icon_path)?;

        let mac_info = DarwinPropertyList {
            bundle_name: Some("MyApp".to_string()),
            bundle_identifier: Some("com.example.myapp".to_string()),
            bundle_version: Some("1.2.3".to_string()),
            ..Default::default()
        };

        let mut mac_bundle = AppBundleDirector::new(temp.path(), mac_info)?;
        mac_bundle.stage_bundle_executable(&dummy_exe)?;
        mac_bundle.rasterize_and_attach_icon(&icon_path)?;
        mac_bundle.add_framework_or_dylib(&dummy_dylib)?;
        mac_bundle.seal_and_sign(None)?;

        let mac_appdir = mac_bundle.bundle_appdir();
        assert!(mac_appdir.join("Contents/MacOS/my_app").is_file());
        assert!(mac_appdir.join("Contents/Resources/AppIcon.icns").is_file());
        assert!(mac_appdir
            .join("Contents/Frameworks/libhelper.dylib")
            .is_file());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(mac_appdir.join("Contents/MacOS/my_app"))?
                .permissions()
                .mode();
            assert_ne!(mode & 0o111, 0, "macOS executable must have +x permission");
        }

        let plist_path = mac_appdir.join("Contents/Info.plist");
        let roundtrip_info = DarwinPropertyList::read_from_file(&plist_path)?;
        assert_eq!(roundtrip_info.bundle_name.as_deref(), Some("MyApp"));
        assert_eq!(
            roundtrip_info.bundle_identifier.as_deref(),
            Some("com.example.myapp")
        );
        assert_eq!(roundtrip_info.executable_name.as_deref(), Some("my_app"));
        assert_eq!(roundtrip_info.icon_file.as_deref(), Some("AppIcon"));
        assert_eq!(
            extract_bundle_identifier_from_package(mac_appdir)?,
            "com.example.myapp"
        );
        let report = verify_bundle(
            mac_appdir,
            &crorust_common::crypto::trust::TrustPolicy::IntegrityOnly,
        )?;
        assert!(report.verified_integrity);

        let ios_info = DarwinPropertyList {
            bundle_name: Some("MyIosApp".to_string()),
            bundle_identifier: Some("com.example.myiosapp".to_string()),
            requires_ios: Some(true),
            ..Default::default()
        };

        let mut ios_bundle = AppBundleDirector::open_or_new(temp.path(), ios_info)?;
        ios_bundle.stage_bundle_executable(&dummy_exe)?;
        ios_bundle.register_existing_icons();
        ios_bundle.seal_and_sign(None)?;

        let ios_appdir = ios_bundle.bundle_appdir();
        assert!(ios_appdir.join("Info.plist").is_file());
        assert!(ios_appdir.join("my_app").is_file());
        assert_eq!(
            extract_bundle_identifier_from_package(ios_appdir)?,
            "com.example.myiosapp"
        );

        let ios_roundtrip = DarwinPropertyList::read_from_file(&ios_appdir.join("Info.plist"))?;
        assert_eq!(ios_roundtrip.icon_files.len(), IOS_ICON_SIZES.len());

        let ipa_path = temp.path().join("test.ipa");
        create_ipa(ios_appdir, &ipa_path, "MyIosApp")?;
        assert!(ipa_path.is_file());

        Ok(())
    }
}
