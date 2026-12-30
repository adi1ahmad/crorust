pub mod apple_certs;
pub mod blobs;
pub mod bundle;
pub mod cms;
pub mod macho;
pub mod requirements;
pub mod resources;
/// Offline CloudKit notarization ticket validation and stapling for `.app` bundles and `.dmg` images.
pub mod staple;

use anyhow::{Context, Result};
use std::path::Path;

pub use blobs::{
    encode_blob_wrapper, encode_code_directory, encode_der_entitlements_blob,
    encode_plist_der_entitlements_blob, encode_superblob, encode_xml_entitlements_blob,
    ensure_sha256_deployment_floor, entitlement_exec_seg_flags, find_sha256_codedirectory,
    hash_code_pages_sha256, parse_code_directory, parse_superblob, CodeDirectoryParams,
    DerEntitlementValue, ParsedCodeDirectory, SpecialSlotDigests, CSMAGIC_BLOBWRAPPER,
    CSMAGIC_CODEDIRECTORY, CSMAGIC_DER_ENTITLEMENTS, CSMAGIC_EMBEDDED_SIGNATURE,
    CSMAGIC_ENTITLEMENTS, CSMAGIC_REQUIREMENT, CSMAGIC_REQUIREMENTS, CSSLOT_CODEDIRECTORY,
    CSSLOT_DER_ENTITLEMENTS, CSSLOT_ENTITLEMENTS, CSSLOT_INFOSLOT, CSSLOT_REPSPECIFIC,
    CSSLOT_REQUIREMENTS, CSSLOT_RESOURCEDIR, CSSLOT_SIGNATURESLOT, CSSLOT_TICKETSLOT, CS_ADHOC,
    CS_EXECSEG_ALLOW_UNSIGNED, CS_EXECSEG_DEBUGGER, CS_EXECSEG_JIT, CS_EXECSEG_MAIN_BINARY,
    CS_EXECSEG_SKIP_LV, CS_HASHTYPE_SHA256, CS_LINKER_SIGNED, CS_RUNTIME, CS_SUPPORTS_CODELIMIT64,
    CS_SUPPORTS_EXECSEG, CS_SUPPORTS_LINKAGE, CS_SUPPORTS_RUNTIME, CS_SUPPORTS_TEAMID,
};
pub use bundle::{sign_bundle, verify_bundle, BundleSignOptions};
pub use cms::sign_code_directory_cms;
pub use macho::{
    create_universal_macho_file, extract_superblob_from_macho_file, is_macho_bytes, is_macho_file,
    sign_macho_bytes, sign_macho_file, verify_macho_authenticity, verify_macho_bytes_authenticity,
    verify_macho_file, verify_macho_signature, MachFile, MachSlice, MachoSignOptions,
    SignedMachoInfo,
};
pub use requirements::{
    build_designated_requirement, encode_empty_requirements_set, extract_team_id_from_signer,
    parse_x509_cert_info, push_req_data, CertSigningInfo,
};
pub use resources::{
    build_code_resources_xml, canonical_rules_v1, canonical_rules_v1_for_bundle,
    canonical_rules_v2, canonical_rules_v2_for_bundle, NestedCodeSeal,
};
pub use staple::{
    extract_all_cdhashes_20, extract_cdhash_20_hex, staple_ticket_to_app, staple_ticket_to_dmg,
    validate_cloudkit_cms_ticket, validate_cloudkit_cms_ticket_for_cdhash, KOLY_SIG_OFFSET_POS,
    KOLY_SIG_SIZE_POS, KOLY_SIZE,
};

/// Extracts `CFBundleIdentifier` from a macOS `.app`, iOS `.app`, or versioned `.framework` bundle.
pub fn extract_bundle_identifier_from_package(bundle: &Path) -> Result<String> {
    let (resource_root, plist_path, is_macos, is_versioned_framework) =
        crate::codesign::bundle::resolve_bundle_root(bundle)?;
    let canonical_bundle = crorust_common::ContainedRoot::from_canonical_path(
        dunce::canonicalize(bundle)
            .with_context(|| format!("Failed canonicalizing bundle root {}", bundle.display()))?,
    );
    if is_macos {
        crate::codesign::bundle::ensure_not_symlink(&resource_root, "Contents directory")?;
    }
    if is_versioned_framework {
        let canonical_plist = dunce::canonicalize(&plist_path).with_context(|| {
            format!(
                "Failed canonicalizing framework Info.plist {}",
                plist_path.display()
            )
        })?;
        anyhow::ensure!(
            canonical_bundle.contains(&canonical_plist),
            "Framework Versions/Current symlink escapes bundle root: {}",
            canonical_plist.display()
        );
    }
    crate::codesign::bundle::ensure_not_symlink(&plist_path, "Info.plist")?;
    let resolved_plist = dunce::canonicalize(&plist_path)
        .with_context(|| format!("Failed canonicalizing Info.plist {}", plist_path.display()))?;
    anyhow::ensure!(
        canonical_bundle.contains(&resolved_plist),
        "Bundle Info.plist `{}` escapes bundle root `{}`",
        resolved_plist.display(),
        canonical_bundle.as_path().display()
    );
    let bytes = crate::codesign::bundle::read_file_bounded(
        &resolved_plist,
        crate::plist::property_list::MAX_PLIST_BYTES,
    )
    .with_context(|| format!("Failed to read property list at {}", plist_path.display()))?;
    let parsed = crate::plist::DarwinPropertyList::from_bytes(&bytes)
        .with_context(|| format!("Failed parsing Info.plist at {}", plist_path.display()))?;
    parsed
        .bundle_identifier
        .context("CFBundleIdentifier not found in Info.plist")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_binary_info_plist_parses_in_bundle_id_and_property_list() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let app = dir.path().join("BinaryPlist.app");
        let contents = app.join("Contents");
        std::fs::create_dir_all(&contents)?;
        let plist_path = contents.join("Info.plist");

        let mut dict = plist::Dictionary::new();
        dict.insert(
            "CFBundleIdentifier".to_string(),
            plist::Value::String("com.example.binaryplist".to_string()),
        );
        dict.insert(
            "CFBundleExecutable".to_string(),
            plist::Value::String("BinaryPlist".to_string()),
        );
        let mut buf = Vec::new();
        plist::to_writer_binary(&mut buf, &plist::Value::Dictionary(dict))?;
        assert!(buf.starts_with(b"bplist00"));
        std::fs::write(&plist_path, &buf)?;

        assert_eq!(
            extract_bundle_identifier_from_package(&app)?,
            "com.example.binaryplist"
        );
        let parsed = crate::plist::DarwinPropertyList::read_from_file(&plist_path)?;
        assert_eq!(
            parsed.cf_bundle_identifier(),
            Some("com.example.binaryplist")
        );
        assert_eq!(parsed.cf_bundle_executable(), Some("BinaryPlist"));
        Ok(())
    }
}
