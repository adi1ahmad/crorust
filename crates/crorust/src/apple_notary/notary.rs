use crate::apple_notary::jwt::{current_unix_secs, mint_es256_jwt_at, AppleApiKeyConfig};
use crate::apple_notary::retry::{send_with_retry_until, RetryPolicy};
use crate::apple_notary::s3_sigv4::{
    create_s3_no_redirect_http_client, upload_file_to_s3_with_deadline, S3UploadCredentials,
    S3UploadOptions,
};
use crate::apple_notary::{
    read_response_text_limited, remaining_timeout, MAX_NOTARY_API_BODY_BYTES,
    MAX_SINGLE_API_CALL_TIMEOUT,
};
use anyhow::{bail, Context, Result};
use crorust_common::{ArchiveEntryOptions, BoundaryZipArchive, TempPathGuard};
use reqwest::blocking::Client;
use serde::Deserialize;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub const NOTARIZE_TIMEOUT: Duration = Duration::from_secs(900);
const NOTARY_SUBMISSIONS_URL: &str = "https://appstoreconnect.apple.com/notary/v2/submissions";
const POLL_INTERVAL: Duration = Duration::from_secs(5);
const JWT_REFRESH_THRESHOLD_SECS: u64 = 120;

pub(crate) struct NotarySubmitOptions<'a> {
    pub submissions_url: &'a str,
    pub s3_options: S3UploadOptions<'a>,
    pub poll_interval: Duration,
    pub jwt_refresh_threshold_secs: u64,
    pub retry_policy: RetryPolicy,
}

impl Default for NotarySubmitOptions<'_> {
    fn default() -> Self {
        Self {
            submissions_url: NOTARY_SUBMISSIONS_URL,
            s3_options: S3UploadOptions::default(),
            poll_interval: POLL_INTERVAL,
            jwt_refresh_threshold_secs: JWT_REFRESH_THRESHOLD_SECS,
            retry_policy: RetryPolicy::default(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct SubmissionCreateResponse {
    data: SubmissionCreateData,
}

#[derive(Debug, Deserialize)]
struct SubmissionCreateData {
    id: String,
    attributes: SubmissionCreateAttributes,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SubmissionCreateAttributes {
    aws_access_key_id: Zeroizing<String>,
    aws_secret_access_key: Zeroizing<String>,
    aws_session_token: Zeroizing<String>,
    bucket: String,
    object: String,
}

impl fmt::Debug for SubmissionCreateAttributes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SubmissionCreateAttributes")
            .field("aws_access_key_id", &"<redacted>")
            .field("aws_secret_access_key", &"<redacted>")
            .field("aws_session_token", &"<redacted>")
            .field("bucket", &self.bucket)
            .field("object", &self.object)
            .finish()
    }
}

#[derive(Debug, Deserialize)]
struct SubmissionStatusResponse {
    data: SubmissionStatusData,
}

#[derive(Debug, Deserialize)]
struct SubmissionStatusData {
    attributes: SubmissionStatusAttributes,
}

#[derive(Debug, Deserialize)]
struct SubmissionStatusAttributes {
    status: String,
}

#[derive(Debug, Deserialize)]
struct SubmissionLogsResponse {
    data: SubmissionLogsData,
}

#[derive(Debug, Deserialize)]
struct SubmissionLogsData {
    attributes: SubmissionLogsAttributes,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SubmissionLogsAttributes {
    developer_log_url: String,
}

/// Submits `artifact_path` (`.dmg`, `.zip`, or `.app` directory — zipped automatically)
/// to Apple's Notary v2 API, uploads to temporary S3 via SigV4 (using a dedicated
/// no-redirect HTTP client so 301 region redirects are re-signed cleanly), polls until
/// terminal status (refreshing ES256 JWTs before expiry), and returns the submission ID
/// on `"Accepted"`.
pub fn submit_and_wait(
    client: &Client,
    api_key: &AppleApiKeyConfig,
    artifact_path: &Path,
    timeout: Duration,
) -> Result<String> {
    let s3_client = create_s3_no_redirect_http_client()?;
    submit_and_wait_with_options(
        client,
        &s3_client,
        api_key,
        artifact_path,
        timeout,
        NotarySubmitOptions::default(),
        current_unix_secs,
    )
}

pub(crate) fn submit_and_wait_with_options<F>(
    client: &Client,
    s3_client: &Client,
    api_key: &AppleApiKeyConfig,
    artifact_path: &Path,
    timeout: Duration,
    opts: NotarySubmitOptions<'_>,
    mut clock: F,
) -> Result<String>
where
    F: FnMut() -> Result<u64>,
{
    let (_temp_zip_guard, upload_path, submission_name) = prepare_upload_artifact(artifact_path)?;
    let (sha256_hex, file_size) = crorust_common::hash_file_streaming(&upload_path)?;

    tracing::info!(
        path = %artifact_path.display(),
        submission_name = %submission_name,
        size_bytes = file_size,
        sha256 = %sha256_hex,
        "Submitting artifact to Apple Notary v2"
    );

    let deadline = Instant::now() + timeout;
    let mut jwt = mint_es256_jwt_at(api_key, clock()?)?;

    // 1. POST /notary/v2/submissions
    remaining_timeout(deadline, MAX_SINGLE_API_CALL_TIMEOUT, "POST /submissions")?;
    let create_body = serde_json::to_vec(&serde_json::json!({
        "submissionName": submission_name,
        "sha256": sha256_hex,
    }))?;
    let create_resp = send_with_retry_until(
        opts.retry_policy,
        Some(deadline),
        "Apple Notary v2 POST /submissions",
        || {
            let call_timeout = deadline
                .saturating_duration_since(Instant::now())
                .max(Duration::from_millis(1))
                .min(MAX_SINGLE_API_CALL_TIMEOUT);
            client
                .post(opts.submissions_url)
                .timeout(call_timeout)
                .bearer_auth(jwt.token.as_str())
                .header("content-type", "application/json")
                .body(create_body.clone())
                .send()
        },
    )
    .context("Failed calling Apple Notary v2 POST /submissions")?;
    let create_status = create_resp.status();
    let create_text = Zeroizing::new(read_response_text_limited(
        create_resp,
        MAX_NOTARY_API_BODY_BYTES,
        "Apple Notary v2 POST /submissions",
    )?);
    anyhow::ensure!(
        create_status.is_success(),
        "Apple Notary v2 submission creation failed with HTTP {create_status}:\n{}",
        create_text.as_str()
    );
    let created: SubmissionCreateResponse = serde_json::from_str(&create_text)
        .context("Failed parsing Apple Notary v2 submission creation response")?;

    let submission_id = created.data.id;
    let creds = S3UploadCredentials {
        access_key_id: created.data.attributes.aws_access_key_id,
        secret_access_key: created.data.attributes.aws_secret_access_key,
        session_token: created.data.attributes.aws_session_token,
        bucket: created.data.attributes.bucket,
        object: created.data.attributes.object,
    };

    // 2. Upload artifact to Apple's temporary S3 bucket (using no-redirect S3 client)
    upload_file_to_s3_with_deadline(
        s3_client,
        &creds,
        &upload_path,
        opts.s3_options,
        Some(deadline),
    )
    .with_context(|| format!("Failed uploading artifact to S3 for submission {submission_id}"))?;
    tracing::info!(
        submission_id = %submission_id,
        "Artifact uploaded to Apple Notary S3; polling status"
    );

    // 3. Poll GET /notary/v2/submissions/{id} until terminal status
    let start = Instant::now();
    let base_trimmed = opts.submissions_url.trim_end_matches('/');
    let status_url = format!("{base_trimmed}/{submission_id}");
    loop {
        remaining_timeout(deadline, MAX_SINGLE_API_CALL_TIMEOUT, "status poll")?;
        let now_unix = clock()?;
        if jwt.remaining_secs(now_unix) < opts.jwt_refresh_threshold_secs {
            jwt = mint_es256_jwt_at(api_key, now_unix)?;
        }

        let poll_resp = send_with_retry_until(
            opts.retry_policy,
            Some(deadline),
            "Apple Notary v2 status poll",
            || {
                let call_timeout = deadline
                    .saturating_duration_since(Instant::now())
                    .max(Duration::from_millis(1))
                    .min(MAX_SINGLE_API_CALL_TIMEOUT);
                client
                    .get(&status_url)
                    .timeout(call_timeout)
                    .bearer_auth(jwt.token.as_str())
                    .send()
            },
        )
        .with_context(|| format!("Failed polling Notary v2 status for {submission_id}"))?;
        let poll_status = poll_resp.status();
        let poll_text = read_response_text_limited(
            poll_resp,
            MAX_NOTARY_API_BODY_BYTES,
            "Apple Notary v2 status poll",
        )?;
        anyhow::ensure!(
            poll_status.is_success(),
            "Apple Notary v2 status poll failed with HTTP {poll_status}:\n{poll_text}"
        );
        let status_body: SubmissionStatusResponse = serde_json::from_str(&poll_text)
            .context("Failed parsing Apple Notary v2 status response")?;
        let status = status_body.data.attributes.status;
        let elapsed = start.elapsed();

        tracing::debug!(
            submission_id = %submission_id,
            elapsed_secs = elapsed.as_secs(),
            status = %status,
            "Polled Apple Notary v2 status"
        );

        if status != "In Progress" {
            let log_text = fetch_submission_logs(
                client,
                base_trimmed,
                jwt.token.as_str(),
                &submission_id,
                opts.retry_policy,
                deadline,
            )
            .unwrap_or_else(|e| format!("<failed to fetch developer logs: {e}>"));
            tracing::info!(
                target: "crorust::apple_notary::log",
                submission_id = %submission_id,
                status = %status,
                "Apple notarization log:\n{log_text}"
            );

            if status == "Accepted" {
                return Ok(submission_id);
            }
            bail!(
                "Apple notarization failed with status '{status}' (submission_id: {submission_id}).\nDeveloper log:\n{log_text}"
            );
        }

        let rem = deadline.saturating_duration_since(Instant::now());
        anyhow::ensure!(
            !rem.is_zero(),
            "Apple notarization timed out after {} seconds (submission_id: {submission_id})",
            elapsed.as_secs()
        );
        std::thread::sleep(opts.poll_interval.min(rem));
    }
}

fn fetch_submission_logs(
    client: &Client,
    submissions_base_url: &str,
    jwt_token: &str,
    submission_id: &str,
    retry_policy: RetryPolicy,
    deadline: Instant,
) -> Result<String> {
    remaining_timeout(deadline, MAX_SINGLE_API_CALL_TIMEOUT, "submission logs")?;
    let logs_url = format!("{submissions_base_url}/{submission_id}/logs");
    let resp = send_with_retry_until(retry_policy, Some(deadline), "Notary v2 /logs", || {
        let call_timeout = deadline
            .saturating_duration_since(Instant::now())
            .max(Duration::from_millis(1))
            .min(MAX_SINGLE_API_CALL_TIMEOUT);
        client
            .get(&logs_url)
            .timeout(call_timeout)
            .bearer_auth(jwt_token)
            .send()
    })
    .context("Failed fetching Notary v2 submission logs endpoint")?;
    let status = resp.status();
    let text = read_response_text_limited(resp, MAX_NOTARY_API_BODY_BYTES, "Notary v2 /logs")?;
    anyhow::ensure!(
        status.is_success(),
        "Notary v2 /logs returned HTTP {status}: {text}"
    );
    let parsed: SubmissionLogsResponse =
        serde_json::from_str(&text).context("Failed parsing Notary v2 /logs JSON")?;
    let log_url = parsed.data.attributes.developer_log_url.trim();
    let parsed_log_url = reqwest::Url::parse(log_url)
        .with_context(|| format!("Invalid developerLogUrl `{log_url}`"))?;
    let allowed = match parsed_log_url.scheme() {
        "https" => true,
        #[cfg(test)]
        "http" => matches!(
            parsed_log_url.host_str(),
            Some("127.0.0.1" | "localhost" | "::1" | "[::1]")
        ),
        _ => false,
    };
    anyhow::ensure!(
        allowed,
        "Refusing non-HTTPS Notary v2 developerLogUrl `{log_url}`"
    );
    remaining_timeout(deadline, MAX_SINGLE_API_CALL_TIMEOUT, "developerLogUrl")?;
    let no_redirect_client = create_s3_no_redirect_http_client()?;
    let log_resp = send_with_retry_until(
        retry_policy,
        Some(deadline),
        "Notary v2 developerLogUrl",
        || {
            let call_timeout = deadline
                .saturating_duration_since(Instant::now())
                .max(Duration::from_millis(1))
                .min(MAX_SINGLE_API_CALL_TIMEOUT);
            no_redirect_client
                .get(log_url)
                .timeout(call_timeout)
                .send()
        },
    )
    .context("Failed downloading Notary v2 developerLogUrl")?;
    let log_status = log_resp.status();
    let log_body = read_response_text_limited(
        log_resp,
        MAX_NOTARY_API_BODY_BYTES,
        "Notary v2 developerLogUrl",
    )?;
    anyhow::ensure!(
        log_status.is_success(),
        "Notary v2 developerLogUrl returned HTTP {log_status}"
    );
    Ok(log_body)
}

fn prepare_upload_artifact(
    artifact_path: &Path,
) -> Result<(Option<TempPathGuard>, PathBuf, String)> {
    let base_name = artifact_path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .context("Artifact path has no valid filename")?;

    if artifact_path.is_dir() {
        let parent_dir = artifact_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let (tmp_file, tmp_zip) =
            crorust_common::fs::create_temp_file_nofollow(parent_dir, "crorust-notary")?;
        let guard = TempPathGuard::new(tmp_zip.clone());

        let mut zip = BoundaryZipArchive::from_file(tmp_file);
        let exe_names = read_macos_executable_name(artifact_path);
        let exe_refs: Vec<&str> = exe_names.iter().map(String::as_str).collect();
        zip.add_directory_preserving_unix_metadata(
            artifact_path,
            Path::new(base_name),
            ArchiveEntryOptions::Compressed,
            &exe_refs,
        )
        .with_context(|| {
            format!(
                "Failed zipping .app bundle for Notary v2 submission: {}",
                artifact_path.display()
            )
        })?;
        zip.finalize_archive()?;

        let submission_name = format!("{base_name}.zip");
        Ok((Some(guard), tmp_zip, submission_name))
    } else {
        Ok((None, artifact_path.to_path_buf(), base_name.to_string()))
    }
}

fn read_macos_executable_name(app_dir: &Path) -> Vec<String> {
    let plist_path = app_dir.join("Contents").join("Info.plist");
    let Ok(val) = plist::Value::from_file(plist_path) else {
        return Vec::new();
    };
    val.as_dictionary()
        .and_then(|d| d.get("CFBundleExecutable"))
        .and_then(|v| v.as_string())
        .filter(|s| !s.is_empty())
        .map(|s| vec![s.to_string()])
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_submission_create_attributes_debug_redacts_aws_secrets() {
        let attrs = SubmissionCreateAttributes {
            aws_access_key_id: Zeroizing::new("ASIASECRETKEYID".to_string()),
            aws_secret_access_key: Zeroizing::new("wJalrXUtnFEMI/SECRET".to_string()),
            aws_session_token: Zeroizing::new("FwoGZXIvSESSIONTOKEN".to_string()),
            bucket: "notary-bucket".to_string(),
            object: "uploads/app.dmg".to_string(),
        };
        let dbg = format!("{attrs:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(dbg.contains("notary-bucket"));
        assert!(!dbg.contains("ASIASECRETKEYID"));
        assert!(!dbg.contains("wJalrXUtnFEMI/SECRET"));
        assert!(!dbg.contains("FwoGZXIvSESSIONTOKEN"));
    }

    #[test]
    fn test_notary_stalled_socket_respects_deadline() -> Result<()> {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let (hold_tx, hold_rx) = std::sync::mpsc::channel::<()>();
        let server_handle = std::thread::spawn(move || {
            if let Ok((_stream, _)) = listener.accept() {
                let _ = hold_rx.recv_timeout(Duration::from_secs(10));
            }
        });

        let dir = tempfile::tempdir()?;
        let artifact = dir.path().join("app.dmg");
        std::fs::write(&artifact, b"dummy-dmg-bytes")?;

        let kp = crorust_common::IdentityKeypair::test_ecdsa_p256_identity();
        let b64 = STANDARD.encode(kp.private_key_pkcs8_der());
        let mut pem = String::from("-----BEGIN PRIVATE KEY-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(chunk).unwrap());
            pem.push('\n');
        }
        pem.push_str("-----END PRIVATE KEY-----\n");
        let api_key = AppleApiKeyConfig {
            issuer_id: "11111111-2222-3333-4444-555555555555".to_string(),
            key_id: "MOCKKEY123".to_string(),
            private_key: Zeroizing::new(pem),
        };

        let client = crate::download::http::create_hardened_http_client()?;
        let s3_client = create_s3_no_redirect_http_client()?;
        let submissions_url = format!("http://{addr}/notary/v2/submissions");
        let opts = NotarySubmitOptions {
            submissions_url: &submissions_url,
            retry_policy: RetryPolicy {
                max_attempts: 1,
                ..RetryPolicy::default()
            },
            ..NotarySubmitOptions::default()
        };

        let started = Instant::now();
        let res = submit_and_wait_with_options(
            &client,
            &s3_client,
            &api_key,
            &artifact,
            Duration::from_secs(2),
            opts,
            current_unix_secs,
        );
        let elapsed = started.elapsed();
        let _ = hold_tx.send(());
        let _ = server_handle.join();

        assert!(res.is_err(), "stalled socket must fail on deadline");
        assert!(
            elapsed < Duration::from_secs(5),
            "stalled socket took too long: {elapsed:?}"
        );
        Ok(())
    }

    #[test]
    fn test_notary_developer_log_url_rejects_http_prefix_spoof() -> Result<()> {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let client = crate::download::http::create_hardened_http_client()?;
        let retry_policy = RetryPolicy {
            max_attempts: 1,
            ..RetryPolicy::default()
        };

        for spoofed_url in [
            "http://127.0.0.1.attacker.com/log.json",
            "http://localhost.evil.com/log.json",
        ] {
            let listener = TcpListener::bind("127.0.0.1:0")?;
            let addr = listener.local_addr()?;

            let server_handle = std::thread::spawn(move || {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf);
                    let body = format!(
                        r#"{{"data":{{"id":"sub-1","type":"submissionLogs","attributes":{{"developerLogUrl":"{spoofed_url}"}}}}}}"#
                    );
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
            });

            let submissions_base = format!("http://{addr}/notary/v2/submissions");
            let res = fetch_submission_logs(
                &client,
                &submissions_base,
                "mock-jwt",
                "sub-1",
                retry_policy,
                Instant::now() + Duration::from_secs(5),
            );
            let _ = server_handle.join();

            let err = res.expect_err("spoofed HTTP developerLogUrl must be rejected");
            let msg = format!("{err:#}");
            assert!(
                msg.contains("Refusing non-HTTPS Notary v2 developerLogUrl"),
                "expected non-HTTPS rejection for `{spoofed_url}`, got: {msg}"
            );
        }

        Ok(())
    }
}
