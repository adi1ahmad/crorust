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
use std::time::{Duration, Instant};

pub(crate) const MAX_NOTARY_API_BODY_BYTES: usize = 4 * 1024 * 1024; // 4 MiB
pub(crate) const MAX_SINGLE_API_CALL_TIMEOUT: Duration = Duration::from_secs(60);
pub(crate) const MAX_S3_PART_TIMEOUT: Duration = Duration::from_secs(300);

pub(crate) fn remaining_timeout(deadline: Instant, cap: Duration, phase: &str) -> Result<Duration> {
    let rem = deadline.saturating_duration_since(Instant::now());
    anyhow::ensure!(
        !rem.is_zero(),
        "Apple notarization timed out before {phase}"
    );
    Ok(rem.min(cap))
}

pub(crate) fn read_response_text_limited(
    resp: reqwest::blocking::Response,
    max_bytes: usize,
    context: &str,
) -> Result<String> {
    use std::io::Read;
    let mut buf = Vec::new();
    resp.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .with_context(|| format!("Failed reading HTTP response body for {context}"))?;
    anyhow::ensure!(
        buf.len() <= max_bytes,
        "HTTP response body for {context} exceeded {max_bytes} byte limit"
    );
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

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
    // Use shared hardened client (no short total-request cap) so large S3 uploads do not time out.
    let client = crate::core::services::BuildServices::shared_http_client()?;

    let overall_deadline = Instant::now() + NOTARIZE_TIMEOUT;
    let submission_id =
        notary::submit_and_wait(&client, &api_key, outer_artifact, NOTARIZE_TIMEOUT)?;
    tracing::info!(
        submission_id = %submission_id,
        artifact = %outer_artifact.display(),
        "Apple notarization accepted; fetching CloudKit tickets for stapling"
    );

    staple_artifact_from_cloudkit(&client, outer_artifact, overall_deadline)?;
    if let Some(app_dir) = nested_app {
        staple_artifact_from_cloudkit(&client, app_dir, overall_deadline)?;
    }

    Ok(())
}

fn staple_artifact_from_cloudkit(
    client: &reqwest::blocking::Client,
    artifact: &Path,
    deadline: Instant,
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
    let ticket = cloudkit::fetch_cloudkit_ticket_until(client, &cdhash, deadline)?;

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
