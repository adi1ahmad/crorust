use crate::apple_notary::retry::RetryPolicy;
use anyhow::{bail, Context, Result};
use crorust_common::crypto::pki::hmac_sha256;
use reqwest::blocking::Client;
use reqwest::Method;
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs::File;
use std::io::{Cursor, Read};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

pub const DEFAULT_S3_REGION: &str = "us-west-2";
const SINGLE_PUT_MAX_BYTES: u64 = 64 * 1024 * 1024;
const MULTIPART_CHUNK_SIZE: usize = 16 * 1024 * 1024;
const EMPTY_SHA256_HEX: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Returns the shared hardened HTTP client with redirects disabled (`Policy::none()`),
/// scoped strictly to S3 SigV4 uploads.
pub fn create_s3_no_redirect_http_client() -> Result<Client> {
    crate::core::services::BuildServices::shared_s3_http_client()
}

/// Builds a hardened HTTP client with redirects disabled (`Policy::none()`),
/// scoped strictly to S3 SigV4 uploads.
///
/// If S3 returns `301 Moved Permanently` with `x-amz-bucket-region`, reqwest's
/// default redirect policy would convert `PUT`/`POST` to `GET` and strip the
/// `Authorization` header before `send_s3_signed_with_region_retry` can re-sign
/// for the redirected region.
pub(crate) fn build_s3_no_redirect_http_client() -> Result<Client> {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    Client::builder()
        .connect_timeout(crate::download::http::DEFAULT_CONNECT_TIMEOUT)
        .tcp_keepalive(Some(Duration::from_secs(30)))
        .pool_idle_timeout(Some(Duration::from_secs(90)))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("Failed building no-redirect S3 HTTP client")
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct S3UploadOptions<'a> {
    /// Optional `http://host:port` override for in-process mock-HTTP testing.
    pub endpoint_override: Option<&'a str>,
    pub single_put_max_bytes: u64,
    pub multipart_chunk_size: usize,
    pub retry_policy: RetryPolicy,
}

impl Default for S3UploadOptions<'_> {
    fn default() -> Self {
        Self {
            endpoint_override: None,
            single_put_max_bytes: SINGLE_PUT_MAX_BYTES,
            multipart_chunk_size: MULTIPART_CHUNK_SIZE,
            retry_policy: RetryPolicy::default(),
        }
    }
}

#[derive(Clone)]
pub struct S3UploadCredentials {
    pub access_key_id: Zeroizing<String>,
    pub secret_access_key: Zeroizing<String>,
    pub session_token: Zeroizing<String>,
    pub bucket: String,
    pub object: String,
}

impl fmt::Debug for S3UploadCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3UploadCredentials")
            .field("access_key_id", &"<redacted>")
            .field("secret_access_key", &"<redacted>")
            .field("session_token", &"<redacted>")
            .field("bucket", &self.bucket)
            .field("object", &self.object)
            .finish()
    }
}

pub(crate) struct SigV4Request<'a> {
    pub method: &'a str,
    pub host: &'a str,
    pub canonical_uri: &'a str,
    pub canonical_query: &'a str,
    pub payload_sha256_hex: &'a str,
    pub amz_date: &'a str,
    pub date_stamp: &'a str,
    pub region: &'a str,
    pub access_key_id: &'a str,
    pub secret_access_key: &'a str,
    pub session_token: Option<&'a str>,
}

/// Converts Unix epoch seconds into `(amz_date, date_stamp)` formatted as
/// `YYYYMMDDTHHMMSSZ` and `YYYYMMDD` in UTC without external date crates.
pub(crate) fn format_amz_timestamps(unix_secs: u64) -> (String, String) {
    let (year, month, day, hour, minute, second) = unix_secs_to_utc_ymd_hms(unix_secs);
    let date_stamp = format!("{year:04}{month:02}{day:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{minute:02}{second:02}Z");
    (amz_date, date_stamp)
}

/// Howard Hinnant's civil-from-days algorithm for UTC timestamp breakdown.
pub(crate) fn unix_secs_to_utc_ymd_hms(unix_secs: u64) -> (i64, u32, u32, u32, u32, u32) {
    let secs_of_day = (unix_secs % 86_400) as u32;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let z = (unix_secs / 86_400) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);

    (year, m as u32, d as u32, hour, minute, second)
}

pub(crate) fn aws_uri_encode(input: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        let is_unreserved = byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'_' | b'.' | b'~')
            || (!encode_slash && byte == b'/');
        if is_unreserved {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

pub(crate) fn derive_signing_key(
    secret_key: &str,
    date_stamp: &str,
    region: &str,
    service: &str,
) -> Zeroizing<[u8; 32]> {
    let k_secret = Zeroizing::new(format!("AWS4{secret_key}"));
    let k_date = Zeroizing::new(hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes()));
    let k_region = Zeroizing::new(hmac_sha256(k_date.as_slice(), region.as_bytes()));
    let k_service = Zeroizing::new(hmac_sha256(k_region.as_slice(), service.as_bytes()));
    Zeroizing::new(hmac_sha256(k_service.as_slice(), b"aws4_request"))
}

pub(crate) fn build_sigv4_authorization(req: &SigV4Request<'_>) -> String {
    let (canonical_headers, signed_headers) = match req.session_token.filter(|t| !t.is_empty()) {
        Some(token) => (
            format!(
                "host:{}\nx-amz-content-sha256:{}\nx-amz-date:{}\nx-amz-security-token:{}\n",
                req.host, req.payload_sha256_hex, req.amz_date, token
            ),
            "host;x-amz-content-sha256;x-amz-date;x-amz-security-token",
        ),
        None => (
            format!(
                "host:{}\nx-amz-content-sha256:{}\nx-amz-date:{}\n",
                req.host, req.payload_sha256_hex, req.amz_date
            ),
            "host;x-amz-content-sha256;x-amz-date",
        ),
    };

    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        req.method,
        req.canonical_uri,
        req.canonical_query,
        canonical_headers,
        signed_headers,
        req.payload_sha256_hex
    );
    let canonical_request_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));
    let credential_scope = format!("{}/{}/s3/aws4_request", req.date_stamp, req.region);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{}\n{}",
        req.amz_date, credential_scope, canonical_request_hash
    );

    let signing_key = derive_signing_key(req.secret_access_key, req.date_stamp, req.region, "s3");
    let signature = hex::encode(hmac_sha256(
        signing_key.as_slice(),
        string_to_sign.as_bytes(),
    ));

    format!(
        "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
        req.access_key_id, credential_scope, signed_headers, signature
    )
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn upload_file_to_s3_with_options(
    client: &Client,
    creds: &S3UploadCredentials,
    file_path: &Path,
    opts: S3UploadOptions<'_>,
) -> Result<()> {
    upload_file_to_s3_with_deadline(client, creds, file_path, opts, None)
}

pub(crate) fn upload_file_to_s3_with_deadline(
    client: &Client,
    creds: &S3UploadCredentials,
    file_path: &Path,
    opts: S3UploadOptions<'_>,
    deadline: Option<std::time::Instant>,
) -> Result<()> {
    let file_size = std::fs::metadata(file_path)
        .with_context(|| format!("Failed reading file metadata for {}", file_path.display()))?
        .len();
    let mut region = DEFAULT_S3_REGION.to_string();

    if file_size <= opts.single_put_max_bytes {
        let (payload_sha256_hex, _) = crorust_common::hash_file_streaming(file_path)
            .with_context(|| format!("Failed hashing upload payload {}", file_path.display()))?;
        let file = File::open(file_path)
            .with_context(|| format!("Failed opening upload payload {}", file_path.display()))?;
        let resp = send_s3_signed_payload_with_region_retry(
            client,
            Method::PUT,
            creds,
            &mut region,
            "",
            &payload_sha256_hex,
            S3Payload::File {
                file: &file,
                size: file_size,
            },
            Some("application/octet-stream"),
            opts,
            deadline,
        )?;
        ensure_s3_success("S3 PutObject", resp)?;
        return Ok(());
    }

    upload_file_multipart(
        client,
        creds,
        &mut region,
        file_path,
        file_size,
        opts,
        deadline,
    )
}

fn upload_file_multipart(
    client: &Client,
    creds: &S3UploadCredentials,
    region: &mut String,
    file_path: &Path,
    file_size: u64,
    opts: S3UploadOptions<'_>,
    deadline: Option<std::time::Instant>,
) -> Result<()> {
    tracing::info!(
        path = %file_path.display(),
        size_bytes = file_size,
        chunk_bytes = opts.multipart_chunk_size,
        "Starting S3 multipart upload"
    );

    // 1. CreateMultipartUpload: POST /{object}?uploads=
    let create_resp = send_s3_signed_with_region_retry(
        client,
        Method::POST,
        creds,
        region,
        "uploads=",
        Arc::<[u8]>::default(),
        None,
        opts,
        deadline,
    )?;
    let create_xml = ensure_s3_success("S3 CreateMultipartUpload", create_resp)?;
    let upload_id = extract_xml_tag_value(&create_xml, "UploadId")
        .context("S3 CreateMultipartUpload response missing <UploadId>")?;
    let encoded_upload_id = aws_uri_encode(&upload_id, true);

    // 2. UploadPart loop (streamed chunks)
    let upload_result: Result<Vec<(usize, String)>> = (|| {
        let mut file = File::open(file_path).with_context(|| {
            format!(
                "Failed opening {} for multipart upload",
                file_path.display()
            )
        })?;
        let mut part_number = 1usize;
        let mut etags = Vec::new();

        loop {
            let mut buf = vec![0u8; opts.multipart_chunk_size];
            let n = read_full_chunk(&mut file, &mut buf)?;
            if n == 0 {
                break;
            }
            buf.truncate(n);
            let query = format!("partNumber={part_number}&uploadId={encoded_upload_id}");
            let resp = send_s3_signed_with_region_retry(
                client,
                Method::PUT,
                creds,
                region,
                &query,
                Arc::<[u8]>::from(buf),
                Some("application/octet-stream"),
                opts,
                deadline,
            )?;
            let etag = resp
                .headers()
                .get("etag")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            ensure_s3_success(&format!("S3 UploadPart #{part_number}"), resp)?;
            let etag = etag.with_context(|| {
                format!("S3 UploadPart #{part_number} succeeded without ETag header")
            })?;
            etags.push((part_number, etag));
            part_number += 1;
        }
        Ok(etags)
    })();

    let abort_upload = |region: &mut String| {
        // Best-effort AbortMultipartUpload with an independent 10s cleanup budget so
        // an already-expired upload deadline does not leak partial S3 multipart uploads.
        let abort_query = format!("uploadId={encoded_upload_id}");
        let abort_deadline = Some(std::time::Instant::now() + std::time::Duration::from_secs(10));
        let _ = send_s3_signed_with_region_retry(
            client,
            Method::DELETE,
            creds,
            region,
            &abort_query,
            Arc::<[u8]>::default(),
            None,
            opts,
            abort_deadline,
        );
    };

    let etags = match upload_result {
        Ok(parts) => parts,
        Err(err) => {
            abort_upload(region);
            return Err(err);
        }
    };

    // 3. CompleteMultipartUpload: POST /{object}?uploadId=...
    let complete_result: Result<()> = (|| {
        let mut xml = String::from("<CompleteMultipartUpload>");
        for (part_num, etag) in &etags {
            xml.push_str(&format!(
                "<Part><PartNumber>{part_num}</PartNumber><ETag>{etag}</ETag></Part>"
            ));
        }
        xml.push_str("</CompleteMultipartUpload>");

        let complete_query = format!("uploadId={encoded_upload_id}");
        let complete_resp = send_s3_signed_with_region_retry(
            client,
            Method::POST,
            creds,
            region,
            &complete_query,
            Arc::<[u8]>::from(xml.into_bytes()),
            Some("application/xml"),
            opts,
            deadline,
        )?;
        let complete_body = ensure_s3_success("S3 CompleteMultipartUpload", complete_resp)?;
        if complete_body.contains("<Error>") {
            bail!("S3 CompleteMultipartUpload returned an XML error:\n{complete_body}");
        }
        Ok(())
    })();

    if let Err(err) = complete_result {
        abort_upload(region);
        return Err(err);
    }
    Ok(())
}

fn read_full_chunk(file: &mut File, buf: &mut [u8]) -> Result<usize> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let n = file.read(&mut buf[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

#[derive(Clone, Copy)]
enum S3Payload<'a> {
    Bytes(&'a Arc<[u8]>),
    File { file: &'a File, size: u64 },
}

#[allow(clippy::too_many_arguments)]
fn send_s3_signed_with_region_retry(
    client: &Client,
    method: Method,
    creds: &S3UploadCredentials,
    region: &mut String,
    canonical_query: &str,
    body: Arc<[u8]>,
    content_type: Option<&str>,
    opts: S3UploadOptions<'_>,
    deadline: Option<std::time::Instant>,
) -> Result<reqwest::blocking::Response> {
    let payload_sha256_hex = if body.is_empty() {
        EMPTY_SHA256_HEX.to_string()
    } else {
        hex::encode(Sha256::digest(&body[..]))
    };
    send_s3_signed_payload_with_region_retry(
        client,
        method,
        creds,
        region,
        canonical_query,
        &payload_sha256_hex,
        S3Payload::Bytes(&body),
        content_type,
        opts,
        deadline,
    )
}

#[allow(clippy::too_many_arguments)]
fn send_s3_signed_payload_with_region_retry(
    client: &Client,
    method: Method,
    creds: &S3UploadCredentials,
    region: &mut String,
    canonical_query: &str,
    payload_sha256_hex: &str,
    payload: S3Payload<'_>,
    content_type: Option<&str>,
    opts: S3UploadOptions<'_>,
    deadline: Option<std::time::Instant>,
) -> Result<reqwest::blocking::Response> {
    let resp = send_s3_signed_once(
        client,
        method.clone(),
        creds,
        region,
        canonical_query,
        payload_sha256_hex,
        payload,
        content_type,
        opts,
        deadline,
    )?;

    if resp.status().as_u16() == 301 {
        if let Some(redirect_region) = resp
            .headers()
            .get("x-amz-bucket-region")
            .and_then(|v| v.to_str().ok())
            .filter(|r| !r.is_empty() && *r != region.as_str())
        {
            anyhow::ensure!(
                is_valid_s3_dns_label(redirect_region),
                "Refusing S3 region redirect with invalid DNS label `{redirect_region}`"
            );
            tracing::debug!(
                from = %region,
                to = %redirect_region,
                "Retrying S3 request against redirected bucket region"
            );
            *region = redirect_region.to_string();
            return send_s3_signed_once(
                client,
                method,
                creds,
                region,
                canonical_query,
                payload_sha256_hex,
                payload,
                content_type,
                opts,
                deadline,
            );
        }
    }

    Ok(resp)
}

fn is_valid_s3_dns_label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && !s.starts_with('-')
        && !s.ends_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

#[allow(clippy::too_many_arguments)]
fn send_s3_signed_once(
    client: &Client,
    method: Method,
    creds: &S3UploadCredentials,
    region: &str,
    canonical_query: &str,
    payload_sha256_hex: &str,
    payload: S3Payload<'_>,
    content_type: Option<&str>,
    opts: S3UploadOptions<'_>,
    deadline: Option<std::time::Instant>,
) -> Result<reqwest::blocking::Response> {
    let trimmed_object = creds.object.trim_start_matches('/');
    let canonical_uri = format!("/{}", aws_uri_encode(trimmed_object, false));
    let (host, url) = if let Some(base) = opts.endpoint_override {
        let base_trimmed = base.trim_end_matches('/');
        let host_part = base_trimmed
            .strip_prefix("https://")
            .or_else(|| base_trimmed.strip_prefix("http://"))
            .unwrap_or(base_trimmed)
            .to_string();
        let full_url = if canonical_query.is_empty() {
            format!("{base_trimmed}{canonical_uri}")
        } else {
            format!("{base_trimmed}{canonical_uri}?{canonical_query}")
        };
        (host_part, full_url)
    } else {
        anyhow::ensure!(
            is_valid_s3_dns_label(&creds.bucket),
            "Refusing S3 request with invalid bucket DNS label `{}`",
            creds.bucket
        );
        anyhow::ensure!(
            is_valid_s3_dns_label(region),
            "Refusing S3 request with invalid region DNS label `{region}`"
        );
        let host = format!("{}.s3.{}.amazonaws.com", creds.bucket, region);
        let full_url = if canonical_query.is_empty() {
            format!("https://{host}{canonical_uri}")
        } else {
            format!("https://{host}{canonical_uri}?{canonical_query}")
        };
        (host, full_url)
    };

    if let Some(dl) = deadline {
        crate::apple_notary::remaining_timeout(
            dl,
            crate::apple_notary::MAX_S3_PART_TIMEOUT,
            "S3 upload",
        )?;
    }

    crate::apple_notary::retry::send_with_retry_until_fallible(
        opts.retry_policy,
        deadline,
        "S3 SigV4 request",
        || {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let (amz_date, date_stamp) = format_amz_timestamps(now);
            let session_token = Some(creds.session_token.as_str()).filter(|t| !t.is_empty());
            let auth = build_sigv4_authorization(&SigV4Request {
                method: method.as_str(),
                host: &host,
                canonical_uri: &canonical_uri,
                canonical_query,
                payload_sha256_hex,
                amz_date: &amz_date,
                date_stamp: &date_stamp,
                region,
                access_key_id: creds.access_key_id.as_str(),
                secret_access_key: creds.secret_access_key.as_str(),
                session_token,
            });

            let req_timeout = if let Some(dl) = deadline {
                dl.saturating_duration_since(std::time::Instant::now())
                    .max(Duration::from_millis(1))
                    .min(crate::apple_notary::MAX_S3_PART_TIMEOUT)
            } else {
                crate::apple_notary::MAX_S3_PART_TIMEOUT
            };

            let mut req = client
                .request(method.clone(), &url)
                .timeout(req_timeout)
                .header("host", &host)
                .header("x-amz-content-sha256", payload_sha256_hex)
                .header("x-amz-date", &amz_date)
                .header("authorization", auth);
            if let Some(token) = session_token {
                req = req.header("x-amz-security-token", token);
            }
            if let Some(ct) = content_type {
                req = req.header("content-type", ct);
            }
            match payload {
                S3Payload::Bytes(body) if !body.is_empty() => {
                    let body_len = body.len() as u64;
                    req = req.body(reqwest::blocking::Body::sized(
                        Cursor::new(Arc::clone(body)),
                        body_len,
                    ));
                }
                S3Payload::File { file, size } if size > 0 => {
                    use std::io::{Seek, SeekFrom};
                    let mut attempt_file = file
                        .try_clone()
                        .context("Failed cloning S3 upload file handle")?;
                    attempt_file
                        .seek(SeekFrom::Start(0))
                        .context("Failed rewinding S3 upload file handle")?;
                    req = req.body(reqwest::blocking::Body::sized(attempt_file, size));
                }
                _ => {}
            }
            Ok(req.send())
        },
    )
    .with_context(|| format!("S3 HTTP request failed for {url}"))
}

fn ensure_s3_success(op: &str, resp: reqwest::blocking::Response) -> Result<String> {
    let status = resp.status();
    let body = crate::apple_notary::read_response_text_limited(
        resp,
        crate::apple_notary::MAX_NOTARY_API_BODY_BYTES,
        op,
    )?;
    anyhow::ensure!(
        status.is_success(),
        "{op} failed with HTTP {status}:\n{body}"
    );
    Ok(body)
}

pub(crate) fn extract_xml_tag_value(xml: &str, tag: &str) -> Option<String> {
    let mut reader = quick_xml::Reader::from_str(xml);
    reader.config_mut().trim_text(true);
    let mut inside_target = false;
    let mut text = String::new();
    loop {
        match reader.read_event() {
            Ok(quick_xml::events::Event::Start(ref e)) => {
                if e.local_name().as_ref() == tag {
                    inside_target = true;
                    text.clear();
                }
            }
            Ok(quick_xml::events::Event::Text(e)) if inside_target => {
                if let Ok(decoded) = quick_xml::escape::unescape(e.as_ref()) {
                    text.push_str(&decoded);
                }
            }
            Ok(quick_xml::events::Event::CData(e)) if inside_target => {
                text.push_str(e.as_ref());
            }
            Ok(quick_xml::events::Event::End(ref e)) => {
                if inside_target && e.local_name().as_ref() == tag {
                    return Some(text.trim().to_string());
                }
            }
            Ok(quick_xml::events::Event::Eof) | Err(_) => break,
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_amz_timestamps_known_dates() {
        // 2013-05-24T00:00:00Z = 1369353600
        let (amz, stamp) = format_amz_timestamps(1_369_353_600);
        assert_eq!(stamp, "20130524");
        assert_eq!(amz, "20130524T000000Z");

        // 2024-02-29T23:59:59Z (leap day) = 1709251199
        let (amz_leap, stamp_leap) = format_amz_timestamps(1_709_251_199);
        assert_eq!(stamp_leap, "20240229");
        assert_eq!(amz_leap, "20240229T235959Z");
    }

    #[test]
    fn test_sigv4_signing_key_and_authorization_aws_vector() {
        // Official AWS S3 SigV4 Example (GET Object, 20130524, us-east-1, s3):
        // https://docs.aws.amazon.com/AmazonS3/latest/API/sig-v4-header-based-auth.html
        let signing_key = derive_signing_key(
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "20130524",
            "us-east-1",
            "s3",
        );
        assert_eq!(
            hex::encode(signing_key.as_slice()),
            "dbb893acc010964918f1fd433add87c70e8b0db6be30c1fbeafefa5ec6ba8378"
        );

        let auth = build_sigv4_authorization(&SigV4Request {
            method: "GET",
            host: "examplebucket.s3.amazonaws.com",
            canonical_uri: "/test.txt",
            canonical_query: "",
            payload_sha256_hex: EMPTY_SHA256_HEX,
            amz_date: "20130524T000000Z",
            date_stamp: "20130524",
            region: "us-east-1",
            access_key_id: "AKIAIOSFODNN7EXAMPLE",
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            session_token: None,
        });
        assert!(auth.contains("SignedHeaders=host;x-amz-content-sha256;x-amz-date,"));
        assert!(auth.starts_with(
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,"
        ));

        // With temporary STS session token (Apple Notary v2 path), x-amz-security-token MUST be signed.
        let sts_auth = build_sigv4_authorization(&SigV4Request {
            method: "PUT",
            host: "notary-bucket.s3.us-west-2.amazonaws.com",
            canonical_uri: "/path/to/My%20App.dmg",
            canonical_query: "partNumber=1&uploadId=abc123",
            payload_sha256_hex: EMPTY_SHA256_HEX,
            amz_date: "20260401T120000Z",
            date_stamp: "20260401",
            region: "us-west-2",
            access_key_id: "ASIAEXAMPLE",
            secret_access_key: "secret",
            session_token: Some("FwoGZXIvYXdzE..."),
        });
        assert!(sts_auth
            .contains("SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token,"));
    }

    #[test]
    fn test_aws_uri_encode_and_xml_upload_id_extraction() {
        assert_eq!(
            aws_uri_encode("dir/My App+1.dmg", false),
            "dir/My%20App%2B1.dmg"
        );
        assert_eq!(aws_uri_encode("a/b=c", true), "a%2Fb%3Dc");

        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<InitiateMultipartUploadResult><Bucket>b</Bucket><Key>k</Key><UploadId>VXBsb2FkSWQ=</UploadId></InitiateMultipartUploadResult>"#;
        assert_eq!(
            extract_xml_tag_value(xml, "UploadId").as_deref(),
            Some("VXBsb2FkSWQ=")
        );
    }

    #[test]
    fn test_s3_credentials_debug_redacts_secrets() {
        let creds = S3UploadCredentials {
            access_key_id: Zeroizing::new("ASIAEXAMPLEKEYID".to_string()),
            secret_access_key: Zeroizing::new("super-secret-aws-key".to_string()),
            session_token: Zeroizing::new("FwoGZXIvYXdzESESSION".to_string()),
            bucket: "notary-bucket".to_string(),
            object: "uploads/demo.dmg".to_string(),
        };
        let dbg = format!("{creds:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(dbg.contains("notary-bucket"));
        assert!(!dbg.contains("ASIAEXAMPLEKEYID"));
        assert!(!dbg.contains("super-secret-aws-key"));
        assert!(!dbg.contains("FwoGZXIvYXdzESESSION"));
    }
}
