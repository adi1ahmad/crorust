use crate::apple_notary::retry::{send_with_retry_until, RetryPolicy};
use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use reqwest::blocking::Client;
use serde::Deserialize;
use std::time::{Duration, Instant};

const CLOUDKIT_LOOKUP_URL: &str = "https://api.apple-cloudkit.com/database/1/com.apple.gk.ticket-delivery/production/public/records/lookup";
const CLOUDKIT_BACKOFF_DELAYS: &[Duration] = &[
    Duration::from_secs(2),
    Duration::from_secs(4),
    Duration::from_secs(8),
    Duration::from_secs(16),
    Duration::from_secs(30),
];

#[derive(Debug, Deserialize)]
struct CloudKitLookupResponse {
    records: Vec<CloudKitRecord>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CloudKitRecord {
    server_error_code: Option<String>,
    reason: Option<String>,
    fields: Option<CloudKitRecordFields>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CloudKitRecordFields {
    signed_ticket: Option<CloudKitStringField>,
}

#[derive(Debug, Deserialize)]
struct CloudKitStringField {
    value: String,
}

/// Formats the Apple CloudKit ticket recordName (`2/2/<40-char lowercase hex CDHash>`).
pub fn cloudkit_record_name(cdhash_20_hex: &str) -> String {
    format!("2/2/{}", cdhash_20_hex.to_ascii_lowercase())
}

/// Fetches and base64-decodes the CMS notarization ticket from Apple CloudKit for
/// `cdhash_20_hex`, retrying with exponential backoff on transient HTTP/network errors
/// and `NOT_FOUND` propagation lag.
#[cfg(any(test, feature = "unstable-internals"))]
pub fn fetch_cloudkit_ticket(client: &Client, cdhash_20_hex: &str) -> Result<Vec<u8>> {
    fetch_cloudkit_ticket_at_until(
        client,
        CLOUDKIT_LOOKUP_URL,
        cdhash_20_hex,
        CLOUDKIT_BACKOFF_DELAYS,
        RetryPolicy::default(),
        None,
    )
}

/// Fetches and base64-decodes the CMS notarization ticket from Apple CloudKit for
/// `cdhash_20_hex`, bounding all HTTP requests and `NOT_FOUND` retries by `deadline`.
pub fn fetch_cloudkit_ticket_until(
    client: &Client,
    cdhash_20_hex: &str,
    deadline: Instant,
) -> Result<Vec<u8>> {
    fetch_cloudkit_ticket_at_until(
        client,
        CLOUDKIT_LOOKUP_URL,
        cdhash_20_hex,
        CLOUDKIT_BACKOFF_DELAYS,
        RetryPolicy::default(),
        Some(deadline),
    )
}

#[cfg(test)]
pub(crate) fn fetch_cloudkit_ticket_at(
    client: &Client,
    lookup_url: &str,
    cdhash_20_hex: &str,
    not_found_delays: &[Duration],
    retry_policy: RetryPolicy,
) -> Result<Vec<u8>> {
    fetch_cloudkit_ticket_at_until(
        client,
        lookup_url,
        cdhash_20_hex,
        not_found_delays,
        retry_policy,
        None,
    )
}

pub(crate) fn fetch_cloudkit_ticket_at_until(
    client: &Client,
    lookup_url: &str,
    cdhash_20_hex: &str,
    not_found_delays: &[Duration],
    retry_policy: RetryPolicy,
    deadline: Option<Instant>,
) -> Result<Vec<u8>> {
    anyhow::ensure!(
        cdhash_20_hex.len() == 40 && cdhash_20_hex.chars().all(|c| c.is_ascii_hexdigit()),
        "Expected 40-character hex 20-byte CDHash, got '{cdhash_20_hex}'"
    );

    let record_name = cloudkit_record_name(cdhash_20_hex);
    let body = serde_json::json!({
        "records": [{ "recordName": record_name }],
    });
    let payload = serde_json::to_vec(&body)?;

    for (attempt, next_delay) in not_found_delays
        .iter()
        .copied()
        .map(Some)
        .chain(std::iter::once(None))
        .enumerate()
    {
        let call_timeout = match deadline {
            Some(dl) => crate::apple_notary::remaining_timeout(
                dl,
                crate::apple_notary::MAX_SINGLE_API_CALL_TIMEOUT,
                "CloudKit ticket lookup",
            )?,
            None => crate::apple_notary::MAX_SINGLE_API_CALL_TIMEOUT,
        };
        let resp = send_with_retry_until(retry_policy, deadline, "CloudKit ticket lookup", || {
            let per_attempt_timeout = deadline
                .map(|dl| {
                    dl.saturating_duration_since(Instant::now())
                        .min(call_timeout)
                        .max(Duration::from_millis(1))
                })
                .unwrap_or(call_timeout);
            client
                .post(lookup_url)
                .timeout(per_attempt_timeout)
                .header("content-type", "application/json")
                .body(payload.clone())
                .send()
        })
        .with_context(|| format!("CloudKit ticket lookup failed for {record_name}"))?;
        let status = resp.status();
        let text = crate::apple_notary::read_response_text_limited(
            resp,
            crate::apple_notary::MAX_NOTARY_API_BODY_BYTES,
            "CloudKit ticket lookup",
        )?;
        anyhow::ensure!(
            status.is_success(),
            "CloudKit ticket lookup returned HTTP {status} for {record_name}:\n{text}"
        );

        let parsed: CloudKitLookupResponse =
            serde_json::from_str(&text).context("Failed parsing CloudKit lookup response JSON")?;
        let record = parsed
            .records
            .into_iter()
            .next()
            .context("CloudKit lookup response contained zero records")?;

        if let Some(code) = record.server_error_code.as_deref() {
            if code == "NOT_FOUND" {
                if let Some(delay) = next_delay {
                    let sleep_dur = if let Some(dl) = deadline {
                        let rem = dl.saturating_duration_since(Instant::now());
                        if rem.is_zero() {
                            bail!(
                                "Apple notarization timed out waiting for CloudKit ticket propagation for {record_name}"
                            );
                        }
                        delay.min(rem)
                    } else {
                        delay
                    };
                    tracing::debug!(
                        record_name = %record_name,
                        attempt = attempt + 1,
                        delay_ms = sleep_dur.as_millis() as u64,
                        "CloudKit ticket not yet propagated (NOT_FOUND); retrying"
                    );
                    std::thread::sleep(sleep_dur);
                    if let Some(dl) = deadline {
                        if Instant::now() >= dl {
                            bail!(
                                "Apple notarization timed out waiting for CloudKit ticket propagation for {record_name}"
                            );
                        }
                    }
                    continue;
                }
            }
            let reason = record.reason.unwrap_or_default();
            bail!("CloudKit ticket lookup error for {record_name}: {code} ({reason})");
        }

        let b64_ticket = record
            .fields
            .and_then(|f| f.signed_ticket)
            .map(|f| f.value)
            .with_context(|| {
                format!("CloudKit record {record_name} missing fields.signedTicket.value")
            })?;

        let raw_ticket = STANDARD
            .decode(b64_ticket.trim())
            .context("Failed base64-decoding CloudKit signedTicket")?;
        return Ok(raw_ticket);
    }

    bail!("Exhausted CloudKit lookup retries for {record_name}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cloudkit_record_name_uses_v2_sha256_prefix() {
        let cdhash = "0123456789ABCDEF0123456789ABCDEF01234567";
        assert_eq!(
            cloudkit_record_name(cdhash),
            "2/2/0123456789abcdef0123456789abcdef01234567"
        );
    }
}
