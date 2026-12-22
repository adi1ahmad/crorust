//! CI-only (`#[ignore]`) harness that re-signs an existing, real APK with an
//! `apksigner rotate`-generated Proof-of-Rotation lineage.
//!
//! Tier 4.5 drives this test to prove that `crorust-android`'s v3.1 key-rotation
//! signing path produces an APK that the official Android `apksigner` accepts:
//! the legacy signer remains active on Android <= 12 (API <= 32) and the rotated
//! signer takes over on Android 13+ (API >= 33).
//!
//! Required environment variables:
//! - `CRORUST_V31_INPUT_APK`: real APK to copy and re-sign
//! - `CRORUST_V31_OUTPUT_APK`: path to write the rotated APK
//! - `CRORUST_V31_NEW_PEM`: primary (new) signer certificate + PKCS#8 key PEM
//! - `CRORUST_V31_OLD_PEM`: legacy ancestor signer certificate + PKCS#8 key PEM
//! - `CRORUST_V31_LINEAGE`: lineage file produced by `apksigner rotate --out`

use anyhow::{Context, Result};
use crorust_android::{
    sign_apk_with_options, AndroidSigningScheme, ApkSigningOptions, IdentityKeypair,
    SigningCertificateLineage,
};
use std::path::PathBuf;

fn required_env_path(name: &str) -> Result<PathBuf> {
    let value = std::env::var(name).with_context(|| {
        format!("{name} must be set to run the ignored v3.1 rotation signing harness")
    })?;
    anyhow::ensure!(!value.trim().is_empty(), "{name} must not be empty");
    Ok(PathBuf::from(value))
}

#[test]
#[ignore = "requires CRORUST_V31_* env vars and an apksigner-generated lineage; invoked by Tier 4.5 CI"]
fn resign_apk_with_v31_rotation_lineage() -> Result<()> {
    let input_apk = required_env_path("CRORUST_V31_INPUT_APK")?;
    let output_apk = required_env_path("CRORUST_V31_OUTPUT_APK")?;
    let new_pem = required_env_path("CRORUST_V31_NEW_PEM")?;
    let old_pem = required_env_path("CRORUST_V31_OLD_PEM")?;
    let lineage_path = required_env_path("CRORUST_V31_LINEAGE")?;

    anyhow::ensure!(
        input_apk.is_file(),
        "Input APK does not exist: {}",
        input_apk.display()
    );
    if let Some(parent) = output_apk.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("Failed creating output directory {}", parent.display()))?;
    }
    std::fs::copy(&input_apk, &output_apk).with_context(|| {
        format!(
            "Failed copying input APK {} -> {}",
            input_apk.display(),
            output_apk.display()
        )
    })?;

    let primary = IdentityKeypair::load_from_pem_file(&new_pem)
        .with_context(|| format!("Failed loading new signer PEM {}", new_pem.display()))?;
    let legacy = IdentityKeypair::load_from_pem_file(&old_pem)
        .with_context(|| format!("Failed loading legacy signer PEM {}", old_pem.display()))?;
    let lineage = SigningCertificateLineage::load_from_file(&lineage_path)
        .with_context(|| format!("Failed loading lineage {}", lineage_path.display()))?;

    // Re-sign with V1V2V3 so any pre-existing `META-INF/*` v1 signature (from the
    // source APK's original debug key) is replaced by the legacy ancestor signer
    // instead of remaining stale and failing `apksigner verify`.
    let opts = ApkSigningOptions {
        primary_signer: Some(primary),
        legacy_v2_signer: Some(legacy),
        lineage: Some(lineage),
        min_sdk: 23,
        scheme: AndroidSigningScheme::V1V2V3,
        rsa_pss: false,
        rotation_min_sdk: Some(33),
        explicit_algorithm_override: None,
    };
    sign_apk_with_options(&output_apk, &opts)
        .with_context(|| format!("Failed signing rotated APK {}", output_apk.display()))?;

    eprintln!(
        "Re-signed {} with an apksigner Proof-of-Rotation lineage -> {}",
        input_apk.display(),
        output_apk.display()
    );
    Ok(())
}
