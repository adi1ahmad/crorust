use crate::apple_notary::cloudkit::{fetch_cloudkit_ticket_at, fetch_cloudkit_ticket_at_until};
use crate::apple_notary::jwt::AppleApiKeyConfig;
use crate::apple_notary::notary::{submit_and_wait_with_options, NotarySubmitOptions};
use crate::apple_notary::retry::RetryPolicy;
use crate::apple_notary::s3_sigv4::{
    create_s3_no_redirect_http_client, upload_file_to_s3_with_options, S3UploadCredentials,
    S3UploadOptions,
};
use anyhow::Result;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use zeroize::Zeroizing;

#[derive(Clone, Debug)]
struct RecordedRequest {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

struct MockResponse {
    status: u16,
    reason: &'static str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl MockResponse {
    fn ok_json(body: impl Into<Vec<u8>>) -> Self {
        Self {
            status: 200,
            reason: "OK",
            headers: vec![("Content-Type".to_string(), "application/json".to_string())],
            body: body.into(),
        }
    }

    fn ok_xml(body: impl Into<Vec<u8>>) -> Self {
        Self {
            status: 200,
            reason: "OK",
            headers: vec![("Content-Type".to_string(), "application/xml".to_string())],
            body: body.into(),
        }
    }

    fn status(status: u16, reason: &'static str, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            reason,
            headers: Vec::new(),
            body: body.into(),
        }
    }

    fn with_header(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        self.headers.push((k.into(), v.into()));
        self
    }
}

fn spawn_mock_http_server<F>(
    expected_requests: usize,
    handler: F,
) -> (
    String,
    Arc<Mutex<Vec<RecordedRequest>>>,
    thread::JoinHandle<()>,
)
where
    F: Fn(usize, &RecordedRequest) -> MockResponse + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback mock server");
    let addr = listener.local_addr().expect("mock server local_addr");
    let base_url = format!("http://{addr}");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let recorded_clone = Arc::clone(&recorded);

    let handle = thread::spawn(move || {
        for idx in 0..expected_requests {
            let (mut stream, _) = listener.accept().expect("accept mock HTTP connection");
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let req = read_http_request(&mut stream);
            let resp = handler(idx, &req);
            recorded_clone.lock().unwrap().push(req);
            write_http_response(&mut stream, &resp);
        }
    });

    (base_url, recorded, handle)
}

fn read_http_request(stream: &mut std::net::TcpStream) -> RecordedRequest {
    let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
    let mut request_line = String::new();
    reader
        .read_line(&mut request_line)
        .expect("read HTTP request line");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let target = parts.next().unwrap_or_default().to_string();

    let mut headers = HashMap::new();
    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).expect("read HTTP header line");
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key == "content-length" {
                content_length = val.parse().unwrap_or(0);
            }
            headers.insert(key, val);
        }
    }

    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader
            .read_exact(&mut body)
            .expect("read HTTP request body");
    }

    RecordedRequest {
        method,
        target,
        headers,
        body,
    }
}

fn write_http_response(stream: &mut std::net::TcpStream, resp: &MockResponse) {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        resp.status,
        resp.reason,
        resp.body.len()
    );
    for (k, v) in &resp.headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    stream
        .write_all(head.as_bytes())
        .expect("write HTTP response headers");
    stream
        .write_all(&resp.body)
        .expect("write HTTP response body");
    let _ = stream.flush();
}

fn test_api_key() -> AppleApiKeyConfig {
    let kp = crorust_common::IdentityKeypair::test_ecdsa_p256_identity();
    let b64 = STANDARD.encode(kp.private_key_pkcs8_der());
    let mut pem = String::from("-----BEGIN PRIVATE KEY-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).unwrap());
        pem.push('\n');
    }
    pem.push_str("-----END PRIVATE KEY-----\n");
    AppleApiKeyConfig {
        issuer_id: "11111111-2222-3333-4444-555555555555".to_string(),
        key_id: "MOCKKEY123".to_string(),
        private_key: Zeroizing::new(pem),
    }
}

fn decode_bearer_jwt_claims(req: &RecordedRequest) -> serde_json::Value {
    let auth = req
        .headers
        .get("authorization")
        .expect("missing Authorization header");
    let token = auth
        .strip_prefix("Bearer ")
        .expect("expected Bearer JWT token");
    let parts: Vec<&str> = token.split('.').collect();
    assert_eq!(parts.len(), 3, "JWT must have 3 segments");
    let claims_bytes = URL_SAFE_NO_PAD
        .decode(parts[1])
        .expect("base64url decode JWT claims");
    serde_json::from_slice(&claims_bytes).expect("parse JWT claims JSON")
}

#[test]
fn test_mock_notary_polling_backoff_jwt_refresh_and_30s_iat_backdate() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let dmg_path = tmp.path().join("Demo.dmg");
    std::fs::write(&dmg_path, b"mock-dmg-payload")?;

    let base_url_slot: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let base_url_for_handler = Arc::clone(&base_url_slot);

    // 7 requests total:
    // 0: POST /notary/v2/submissions -> 503 (triggers backoff)
    // 1: POST /notary/v2/submissions -> 200 OK
    // 2: PUT /uploads/Demo.dmg -> 200 OK (S3 upload)
    // 3: GET /notary/v2/submissions/sub-123 -> 429 (triggers backoff)
    // 4: GET /notary/v2/submissions/sub-123 -> 200 In Progress
    // 5: GET /notary/v2/submissions/sub-123 -> 200 Accepted (with refreshed JWT!)
    // 6: GET /notary/v2/submissions/sub-123/logs -> 200 OK
    // 7: GET /dev-logs/sub-123.json -> 200 OK
    let (base_url, recorded, handle) = spawn_mock_http_server(8, move |idx, req| match idx {
        0 => {
            assert_eq!(req.method, "POST");
            assert_eq!(req.target, "/notary/v2/submissions");
            MockResponse::status(503, "Service Unavailable", b"try again")
        }
        1 => {
            assert_eq!(req.method, "POST");
            assert_eq!(req.target, "/notary/v2/submissions");
            MockResponse::ok_json(
                serde_json::json!({
                    "data": {
                        "id": "sub-123",
                        "attributes": {
                            "awsAccessKeyId": "ASIAEXAMPLE",
                            "awsSecretAccessKey": "secret",
                            "awsSessionToken": "tok",
                            "bucket": "notary-bucket",
                            "object": "uploads/Demo.dmg"
                        }
                    }
                })
                .to_string(),
            )
        }
        2 => {
            assert_eq!(req.method, "PUT");
            assert_eq!(req.target, "/uploads/Demo.dmg");
            assert_eq!(req.body, b"mock-dmg-payload");
            MockResponse::status(200, "OK", b"")
        }
        3 => {
            assert_eq!(req.method, "GET");
            assert_eq!(req.target, "/notary/v2/submissions/sub-123");
            MockResponse::status(429, "Too Many Requests", b"slow down")
        }
        4 => {
            assert_eq!(req.method, "GET");
            assert_eq!(req.target, "/notary/v2/submissions/sub-123");
            MockResponse::ok_json(
                serde_json::json!({
                    "data": { "attributes": { "status": "In Progress" } }
                })
                .to_string(),
            )
        }
        5 => {
            assert_eq!(req.method, "GET");
            assert_eq!(req.target, "/notary/v2/submissions/sub-123");
            MockResponse::ok_json(
                serde_json::json!({
                    "data": { "attributes": { "status": "Accepted" } }
                })
                .to_string(),
            )
        }
        6 => {
            assert_eq!(req.method, "GET");
            assert_eq!(req.target, "/notary/v2/submissions/sub-123/logs");
            let url = format!(
                "{}/dev-logs/sub-123.json",
                base_url_for_handler.lock().unwrap()
            );
            MockResponse::ok_json(
                serde_json::json!({
                    "data": { "attributes": { "developerLogUrl": url } }
                })
                .to_string(),
            )
        }
        7 => {
            assert_eq!(req.method, "GET");
            assert_eq!(req.target, "/dev-logs/sub-123.json");
            MockResponse::ok_json(b"{\"status\":\"Accepted\"}".to_vec())
        }
        other => panic!("Unexpected request #{other}: {req:?}"),
    });
    *base_url_slot.lock().unwrap() = base_url.clone();

    let client = crate::download::http::create_hardened_http_client()?;
    let s3_client = create_s3_no_redirect_http_client()?;
    let api_key = test_api_key();

    // Synthetic clock:
    // call 0 (initial mint):      1_700_000_000 -> iat=1_699_999_970, exp=1_700_000_900
    // call 1 (1st poll loop):     1_700_000_010 -> remaining=890s (>= 120s, keep JWT)
    // call 2 (2nd poll loop):     1_700_000_820 -> remaining=80s (< 120s, refresh JWT!)
    let clock_step = AtomicU64::new(0);
    let clock_times = [1_700_000_000u64, 1_700_000_010, 1_700_000_820];

    let submissions_url = format!("{base_url}/notary/v2/submissions");
    let sub_id = submit_and_wait_with_options(
        &client,
        &s3_client,
        &api_key,
        &dmg_path,
        Duration::from_secs(30),
        NotarySubmitOptions {
            submissions_url: &submissions_url,
            s3_options: S3UploadOptions {
                endpoint_override: Some(&base_url),
                retry_policy: RetryPolicy::fast_for_tests(),
                ..S3UploadOptions::default()
            },
            poll_interval: Duration::from_millis(2),
            jwt_refresh_threshold_secs: 120,
            retry_policy: RetryPolicy::fast_for_tests(),
        },
        || {
            let idx = clock_step.fetch_add(1, Ordering::Relaxed) as usize;
            Ok(clock_times[idx.min(clock_times.len() - 1)])
        },
    )?;

    handle.join().expect("mock server thread panicked");
    assert_eq!(sub_id, "sub-123");

    let reqs = recorded.lock().unwrap();
    assert_eq!(reqs.len(), 8);

    // Verify 30s iat backdating on initial JWT.
    let initial_claims = decode_bearer_jwt_claims(&reqs[1]);
    assert_eq!(initial_claims["iat"], 1_700_000_000 - 30);
    assert_eq!(initial_claims["exp"], 1_700_000_900);

    // Verify poll #1 reused initial JWT and poll #2 refreshed JWT when remaining < 120s.
    let poll1_claims = decode_bearer_jwt_claims(&reqs[4]);
    assert_eq!(poll1_claims["iat"], 1_700_000_000 - 30);
    let poll2_claims = decode_bearer_jwt_claims(&reqs[5]);
    assert_eq!(poll2_claims["iat"], 1_700_000_820 - 30);
    assert_eq!(poll2_claims["exp"], 1_700_000_820 + 900);
    assert_ne!(
        reqs[4].headers.get("authorization"),
        reqs[5].headers.get("authorization"),
        "JWT must be refreshed before expiry during long polling"
    );

    Ok(())
}

#[test]
fn test_mock_s3_301_region_redirect_resigns_without_auto_following() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let payload_path = tmp.path().join("App.dmg");
    std::fs::write(&payload_path, b"signed-dmg-bytes-12345")?;

    let (base_url, recorded, handle) = spawn_mock_http_server(2, |idx, req| match idx {
        0 => {
            assert_eq!(req.method, "PUT");
            assert_eq!(req.target, "/uploads/App.dmg");
            let auth = req.headers.get("authorization").expect("SigV4 auth");
            assert!(
                auth.contains("/us-west-2/s3/aws4_request"),
                "First attempt must sign for default us-west-2: {auth}"
            );
            // Return 301 with BOTH Location and x-amz-bucket-region; Policy::none() must prevent
            // reqwest from turning PUT into GET against Location.
            MockResponse::status(301, "Moved Permanently", b"")
                .with_header("Location", "http://127.0.0.1:9/must-not-follow")
                .with_header("x-amz-bucket-region", "us-east-1")
        }
        1 => {
            assert_eq!(req.method, "PUT");
            assert_eq!(req.target, "/uploads/App.dmg");
            assert_eq!(req.body, b"signed-dmg-bytes-12345");
            let auth = req.headers.get("authorization").expect("SigV4 auth");
            assert!(
                auth.contains("/us-east-1/s3/aws4_request"),
                "Retry must re-sign SigV4 for redirected us-east-1: {auth}"
            );
            MockResponse::status(200, "OK", b"")
        }
        other => panic!("Unexpected S3 request #{other}: {req:?}"),
    });

    let s3_client = create_s3_no_redirect_http_client()?;
    let creds = S3UploadCredentials {
        access_key_id: Zeroizing::new("ASIAEXAMPLE".to_string()),
        secret_access_key: Zeroizing::new("secret".to_string()),
        session_token: Zeroizing::new("session-tok".to_string()),
        bucket: "notary-bucket".to_string(),
        object: "uploads/App.dmg".to_string(),
    };

    upload_file_to_s3_with_options(
        &s3_client,
        &creds,
        &payload_path,
        S3UploadOptions {
            endpoint_override: Some(&base_url),
            retry_policy: RetryPolicy::fast_for_tests(),
            ..S3UploadOptions::default()
        },
    )?;

    handle.join().expect("mock S3 server panicked");
    assert_eq!(recorded.lock().unwrap().len(), 2);
    Ok(())
}

#[test]
fn test_mock_s3_multipart_aborts_on_part_failure() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let payload_path = tmp.path().join("Big.dmg");
    std::fs::write(&payload_path, vec![0x42u8; 40])?;

    // 4 requests:
    // 0: POST ?uploads= -> 200 <UploadId>up-42</UploadId>
    // 1: PUT ?partNumber=1&uploadId=up-42 -> 200 ETag: "etag-1"
    // 2: PUT ?partNumber=2&uploadId=up-42 -> 403 Forbidden (non-transient)
    // 3: DELETE ?uploadId=up-42 -> 204 No Content (AbortMultipartUpload!)
    let (base_url, recorded, handle) = spawn_mock_http_server(4, |idx, req| match idx {
        0 => {
            assert_eq!(req.method, "POST");
            assert_eq!(req.target, "/uploads/Big.dmg?uploads=");
            MockResponse::ok_xml(
                b"<InitiateMultipartUploadResult><UploadId>up-42</UploadId></InitiateMultipartUploadResult>"
                    .to_vec(),
            )
        }
        1 => {
            assert_eq!(req.method, "PUT");
            assert_eq!(req.target, "/uploads/Big.dmg?partNumber=1&uploadId=up-42");
            assert_eq!(req.body.len(), 16);
            MockResponse::status(200, "OK", b"").with_header("ETag", "\"etag-1\"")
        }
        2 => {
            assert_eq!(req.method, "PUT");
            assert_eq!(req.target, "/uploads/Big.dmg?partNumber=2&uploadId=up-42");
            assert_eq!(req.body.len(), 16);
            MockResponse::status(
                403,
                "Forbidden",
                b"<Error><Code>AccessDenied</Code></Error>",
            )
        }
        3 => {
            assert_eq!(req.method, "DELETE");
            assert_eq!(req.target, "/uploads/Big.dmg?uploadId=up-42");
            MockResponse::status(204, "No Content", b"")
        }
        other => panic!("Unexpected multipart request #{other}: {req:?}"),
    });

    let s3_client = create_s3_no_redirect_http_client()?;
    let creds = S3UploadCredentials {
        access_key_id: Zeroizing::new("ASIAEXAMPLE".to_string()),
        secret_access_key: Zeroizing::new("secret".to_string()),
        session_token: Zeroizing::new("session-tok".to_string()),
        bucket: "notary-bucket".to_string(),
        object: "uploads/Big.dmg".to_string(),
    };

    let err = upload_file_to_s3_with_options(
        &s3_client,
        &creds,
        &payload_path,
        S3UploadOptions {
            endpoint_override: Some(&base_url),
            single_put_max_bytes: 16,
            multipart_chunk_size: 16,
            retry_policy: RetryPolicy::fast_for_tests(),
        },
    )
    .expect_err("UploadPart 403 must return an error");
    assert!(
        err.to_string().contains("403"),
        "Unexpected multipart error: {err}"
    );

    handle.join().expect("mock multipart server panicked");
    let reqs = recorded.lock().unwrap();
    assert_eq!(reqs.len(), 4);
    assert_eq!(reqs[3].method, "DELETE");
    assert_eq!(reqs[3].target, "/uploads/Big.dmg?uploadId=up-42");
    Ok(())
}

#[test]
fn test_mock_cloudkit_retries_transient_503_and_not_found_backoff() -> Result<()> {
    let expected_ticket = b"cms-notarization-ticket-bytes";
    let expected_b64 = STANDARD.encode(expected_ticket);

    let (base_url, recorded, handle) = spawn_mock_http_server(3, move |idx, req| {
        assert_eq!(req.method, "POST");
        assert_eq!(req.target, "/records/lookup");
        match idx {
            0 => MockResponse::status(503, "Service Unavailable", b"edge hiccup"),
            1 => MockResponse::ok_json(
                serde_json::json!({
                    "records": [{
                        "serverErrorCode": "NOT_FOUND",
                        "reason": "Record not found yet"
                    }]
                })
                .to_string(),
            ),
            2 => MockResponse::ok_json(
                serde_json::json!({
                    "records": [{
                        "fields": {
                            "signedTicket": { "value": expected_b64 }
                        }
                    }]
                })
                .to_string(),
            ),
            other => panic!("Unexpected CloudKit request #{other}: {req:?}"),
        }
    });

    let client = crate::download::http::create_hardened_http_client()?;
    let url = format!("{base_url}/records/lookup");
    let cdhash = "0123456789abcdef0123456789abcdef01234567";
    let ticket = fetch_cloudkit_ticket_at(
        &client,
        &url,
        cdhash,
        &[Duration::from_millis(2), Duration::from_millis(4)],
        RetryPolicy::fast_for_tests(),
    )?;

    handle.join().expect("mock CloudKit server panicked");
    assert_eq!(ticket, expected_ticket);
    assert_eq!(recorded.lock().unwrap().len(), 3);
    Ok(())
}

#[test]
fn test_mock_s3_multipart_aborts_on_complete_failure() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let payload_path = tmp.path().join("BigCompleteFail.dmg");
    std::fs::write(&payload_path, vec![0x55u8; 32])?;

    // 5 requests:
    // 0: POST ?uploads= -> 200 <UploadId>up-99</UploadId>
    // 1: PUT ?partNumber=1&uploadId=up-99 -> 200 ETag: "etag-1"
    // 2: PUT ?partNumber=2&uploadId=up-99 -> 200 ETag: "etag-2"
    // 3: POST ?uploadId=up-99 -> 200 <Error><Code>InternalError</Code></Error> (CompleteMultipartUpload XML error)
    // 4: DELETE ?uploadId=up-99 -> 204 No Content (AbortMultipartUpload!)
    let (base_url, recorded, handle) = spawn_mock_http_server(5, |idx, req| match idx {
        0 => {
            assert_eq!(req.method, "POST");
            assert_eq!(req.target, "/uploads/BigCompleteFail.dmg?uploads=");
            MockResponse::ok_xml(
                b"<InitiateMultipartUploadResult><UploadId>up-99</UploadId></InitiateMultipartUploadResult>"
                    .to_vec(),
            )
        }
        1 => {
            assert_eq!(req.method, "PUT");
            assert_eq!(
                req.target,
                "/uploads/BigCompleteFail.dmg?partNumber=1&uploadId=up-99"
            );
            MockResponse::status(200, "OK", b"").with_header("ETag", "\"etag-1\"")
        }
        2 => {
            assert_eq!(req.method, "PUT");
            assert_eq!(
                req.target,
                "/uploads/BigCompleteFail.dmg?partNumber=2&uploadId=up-99"
            );
            MockResponse::status(200, "OK", b"").with_header("ETag", "\"etag-2\"")
        }
        3 => {
            assert_eq!(req.method, "POST");
            assert_eq!(req.target, "/uploads/BigCompleteFail.dmg?uploadId=up-99");
            MockResponse::ok_xml(b"<Error><Code>InternalError</Code></Error>".to_vec())
        }
        4 => {
            assert_eq!(req.method, "DELETE");
            assert_eq!(req.target, "/uploads/BigCompleteFail.dmg?uploadId=up-99");
            MockResponse::status(204, "No Content", b"")
        }
        other => panic!("Unexpected multipart request #{other}: {req:?}"),
    });

    let s3_client = create_s3_no_redirect_http_client()?;
    let creds = S3UploadCredentials {
        access_key_id: Zeroizing::new("ASIAEXAMPLE".to_string()),
        secret_access_key: Zeroizing::new("secret".to_string()),
        session_token: Zeroizing::new("session-tok".to_string()),
        bucket: "notary-bucket".to_string(),
        object: "uploads/BigCompleteFail.dmg".to_string(),
    };

    let err = upload_file_to_s3_with_options(
        &s3_client,
        &creds,
        &payload_path,
        S3UploadOptions {
            endpoint_override: Some(&base_url),
            single_put_max_bytes: 16,
            multipart_chunk_size: 16,
            retry_policy: RetryPolicy::fast_for_tests(),
        },
    )
    .expect_err("CompleteMultipartUpload XML error must fail");
    assert!(
        err.to_string().contains("InternalError"),
        "Unexpected CompleteMultipartUpload error: {err}"
    );

    handle.join().expect("mock multipart server panicked");
    let reqs = recorded.lock().unwrap();
    assert_eq!(reqs.len(), 5);
    assert_eq!(reqs[4].method, "DELETE");
    assert_eq!(
        reqs[4].target,
        "/uploads/BigCompleteFail.dmg?uploadId=up-99"
    );
    Ok(())
}

#[test]
fn test_mock_s3_omits_empty_security_token_header() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let payload_path = tmp.path().join("NoToken.dmg");
    std::fs::write(&payload_path, b"payload-without-sts")?;

    let (base_url, recorded, handle) = spawn_mock_http_server(1, |_idx, req| {
        assert_eq!(req.method, "PUT");
        assert!(
            !req.headers.contains_key("x-amz-security-token"),
            "Empty session_token must not emit x-amz-security-token header"
        );
        let auth = req.headers.get("authorization").expect("SigV4 auth");
        assert!(
            auth.contains("SignedHeaders=host;x-amz-content-sha256;x-amz-date,"),
            "SignedHeaders must omit x-amz-security-token when session_token is empty: {auth}"
        );
        MockResponse::status(200, "OK", b"")
    });

    let s3_client = create_s3_no_redirect_http_client()?;
    let creds = S3UploadCredentials {
        access_key_id: Zeroizing::new("AKIAEXAMPLE".to_string()),
        secret_access_key: Zeroizing::new("secret".to_string()),
        session_token: Zeroizing::new(String::new()),
        bucket: "notary-bucket".to_string(),
        object: "uploads/NoToken.dmg".to_string(),
    };

    upload_file_to_s3_with_options(
        &s3_client,
        &creds,
        &payload_path,
        S3UploadOptions {
            endpoint_override: Some(&base_url),
            retry_policy: RetryPolicy::fast_for_tests(),
            ..S3UploadOptions::default()
        },
    )?;

    handle.join().expect("mock S3 server panicked");
    assert_eq!(recorded.lock().unwrap().len(), 1);
    Ok(())
}

#[test]
fn test_apple09_mock_cloudkit_enforces_overall_deadline_during_not_found_backoff() -> Result<()> {
    let (base_url, recorded, handle) = spawn_mock_http_server(1, |_idx, req| {
        assert_eq!(req.method, "POST");
        assert_eq!(req.target, "/records/lookup");
        MockResponse::ok_json(
            serde_json::json!({
                "records": [{
                    "serverErrorCode": "NOT_FOUND",
                    "reason": "Record not yet propagated"
                }]
            })
            .to_string(),
        )
    });

    let client = crate::download::http::create_hardened_http_client()?;
    let url = format!("{base_url}/records/lookup");
    let cdhash = "0123456789abcdef0123456789abcdef01234567";
    let start = std::time::Instant::now();
    let deadline = start + Duration::from_millis(80);
    let err = fetch_cloudkit_ticket_at_until(
        &client,
        &url,
        cdhash,
        &[Duration::from_secs(30)],
        RetryPolicy::fast_for_tests(),
        Some(deadline),
    )
    .expect_err("CloudKit lookup must abort once the shared deadline expires");

    handle.join().expect("mock CloudKit server panicked");
    assert!(
        err.to_string().contains("timed out"),
        "expected timeout error, got: {err:#}"
    );
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "CloudKit lookup should not sleep past deadline (elapsed {:?})",
        start.elapsed()
    );
    assert_eq!(recorded.lock().unwrap().len(), 1);
    Ok(())
}
