pub mod cloudkit;
pub mod jwt;
pub mod notary;
pub mod retry;
pub mod s3_sigv4;

#[cfg(test)]
mod mock_http_tests;

pub use jwt::AppleApiKeyConfig;
pub use notary::NOTARIZE_TIMEOUT;

use anyhow::{Context, Result};
use std::path::Path;

/// Submits `outer_artifact` (`.dmg` or `.app`) to Apple Notary v2 once, then fetches
/// and staples the CloudKit notarization ticket onto `outer_artifact` and (when
/// notarizing a `.dmg`) also onto `nested_app` (`.app`) without a second upload.
pub fn notarize_and_staple_macos_artifacts(
    api_key_path: &Path,
    outer_artifact: &Path,
    nested_app: Option<&Path>,
    offline: bool,
) -> Result<()> {
    anyhow::ensure!(
        !offline,
        "Cannot notarize Apple artifacts while offline mode is enabled (--offline / toolchain.offline)."
    );

    let api_key = AppleApiKeyConfig::from_json_path(api_key_path)?;
    // Use hardened client (no short total-request cap) so large S3 uploads do not time out.
    let client = crate::download::http::create_hardened_http_client()?;

    let submission_id =
        notary::submit_and_wait(&client, &api_key, outer_artifact, NOTARIZE_TIMEOUT)?;
    tracing::info!(
        submission_id = %submission_id,
        artifact = %outer_artifact.display(),
        "Apple notarization accepted; fetching CloudKit tickets for stapling"
    );

    staple_artifact_from_cloudkit(&client, outer_artifact)?;
    if let Some(app_dir) = nested_app {
        staple_artifact_from_cloudkit(&client, app_dir)?;
    }

    Ok(())
}

fn staple_artifact_from_cloudkit(
    client: &reqwest::blocking::Client,
    artifact: &Path,
) -> Result<()> {
    let ext = artifact
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());

    if !artifact.is_dir() && ext.as_deref() == Some("zip") {
        tracing::info!(
            path = %artifact.display(),
            "Skipping stapling for .zip archive (Apple does not support stapling .zip files)"
        );
        return Ok(());
    }

    let cdhash = crorust_apple::extract_cdhash_20_hex(artifact).with_context(|| {
        format!(
            "Failed extracting SHA-256 CDHash for CloudKit stapling from {}",
            artifact.display()
        )
    })?;
    let ticket = cloudkit::fetch_cloudkit_ticket(client, &cdhash)?;

    if artifact.is_dir() {
        crorust_apple::staple_ticket_to_app(artifact, &ticket)?;
    } else if ext.as_deref() == Some("dmg") {
        crorust_apple::staple_ticket_to_dmg(artifact, &ticket)?;
    } else {
        tracing::info!(
            path = %artifact.display(),
            "Skipping stapling for unsupported artifact type"
        );
    }
    Ok(())
}
