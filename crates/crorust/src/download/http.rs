use anyhow::{Context, Result};
use indicatif::{ProgressBar, ProgressDrawTarget, ProgressStyle};
use reqwest::blocking::Client;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{BufWriter, IsTerminal, Read, Write};
use std::path::Path;
#[cfg(any(test, feature = "unstable-internals"))]
use std::path::PathBuf;
use std::time::Duration;

/// Typed download errors so callers (e.g. pinned Android platform fallback) can distinguish
/// an upstream HTTP 404 from a SHA-256/SHA-1 checksum mismatch without substring matching.
#[derive(Debug)]
pub(crate) enum DownloadError {
    HttpStatus {
        url: String,
        status: reqwest::StatusCode,
    },
    ChecksumMismatch {
        algorithm: &'static str,
        url: String,
        expected: String,
        actual: String,
    },
}

impl std::fmt::Display for DownloadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HttpStatus { url, status } => {
                write!(f, "HTTP request to {url} failed with status code {status}")
            }
            Self::ChecksumMismatch {
                algorithm,
                url,
                expected,
                actual,
            } => {
                write!(
                    f,
                    "{algorithm} checksum mismatch for {url}\nExpected: {expected}\nActual:   {actual}"
                )
            }
        }
    }
}

impl std::error::Error for DownloadError {}

pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

#[cfg(any(test, feature = "unstable-internals"))]
/// Generates a process-unique, thread-unique temporary part file path.
pub fn generate_unique_part_path(dest_file: &Path) -> PathBuf {
    let ext = dest_file
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("bin");
    let dir = dest_file.parent().unwrap_or_else(|| Path::new("."));
    let stem = dest_file
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("download");
    crorust_common::unique_temp_path(dir, &format!("{stem}.{ext}.part"))
}

/// Installs the `ring` crypto provider for `rustls` once per process.
/// Idempotent: returns `Err` harmlessly if a caller already installed another provider.
fn ensure_rustls_crypto_provider() {
    #[allow(deprecated)] // rustls 0.23.48 deprecated ring provider; revisit for rustls 0.24
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Builds an HTTP client safe for multi-hundred-megabyte SDK/NDK artifact downloads.
/// `reqwest::blocking::ClientBuilder` in 0.13 does not expose `read_timeout` (only the
/// async `ClientBuilder` does), and `.timeout()` caps total end-to-end duration, so we
/// omit `.timeout()` here and rely on connect timeout + TCP keepalive.
pub fn create_hardened_http_client() -> Result<Client> {
    ensure_rustls_crypto_provider();
    Client::builder()
        .connect_timeout(DEFAULT_CONNECT_TIMEOUT)
        .tcp_keepalive(Some(Duration::from_secs(30)))
        .pool_idle_timeout(Some(Duration::from_secs(90)))
        .build()
        .context("Failed building hardened HTTP client")
}

/// Verifies `path` against a 40-char SHA-1 or 64-char SHA-256 hex digest using streaming I/O.
pub fn verify_file_digest_streaming(path: &Path, expected_hex: &str) -> Result<()> {
    let expected = expected_hex.trim();
    if expected.len() == 40 {
        use sha1::{Digest as _, Sha1};
        let mut file = File::open(path)?;
        let mut hasher = Sha1::new();
        let mut buf = [0u8; 128 * 1024];
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        let actual = hex::encode(hasher.finalize());
        anyhow::ensure!(
            actual.eq_ignore_ascii_case(expected),
            "SHA-1 mismatch for {}: expected {expected}, got {actual}",
            path.display()
        );
        Ok(())
    } else {
        let (actual, _) = crorust_common::hash_file_streaming(path)?;
        anyhow::ensure!(
            actual.eq_ignore_ascii_case(expected),
            "SHA-256 mismatch for {}: expected {expected}, got {actual}",
            path.display()
        );
        Ok(())
    }
}

/// Reads an HTTP response body up to `max_bytes`, failing if the response exceeds the cap.
pub(crate) fn read_response_bytes_limited(
    resp: reqwest::blocking::Response,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>> {
    if let Some(len) = resp.content_length() {
        anyhow::ensure!(
            len <= max_bytes as u64,
            "{label} response size ({len} bytes) exceeds maximum allowed ({max_bytes} bytes)"
        );
    }
    let mut buf = Vec::new();
    resp.take(max_bytes as u64 + 1)
        .read_to_end(&mut buf)
        .with_context(|| format!("Failed reading {label} response body"))?;
    anyhow::ensure!(
        buf.len() <= max_bytes,
        "{label} response exceeded maximum allowed size ({max_bytes} bytes)"
    );
    Ok(buf)
}

pub struct VerifiableDownload<'a> {
    pub url: &'a str,
    pub expected_sha256: Option<&'a str>,
    pub quiet: bool,
    pub on_chunk_read: Option<&'a (dyn Fn(usize) + Send + Sync)>,
}

impl<'a> VerifiableDownload<'a> {
    pub fn new(url: &'a str, expected_sha256: Option<&'a str>) -> Self {
        Self {
            url,
            expected_sha256,
            quiet: false,
            on_chunk_read: None,
        }
    }

    pub fn new_quiet(url: &'a str, expected_sha256: Option<&'a str>) -> Self {
        Self {
            url,
            expected_sha256,
            quiet: true,
            on_chunk_read: None,
        }
    }

    pub fn with_chunk_callback(mut self, callback: &'a (dyn Fn(usize) + Send + Sync)) -> Self {
        self.on_chunk_read = Some(callback);
        self
    }

    pub fn download(&self, client: &reqwest::blocking::Client, dest_file: &Path) -> Result<()> {
        self.download_with_auth(client, dest_file, None)
    }

    pub fn download_with_auth(
        &self,
        client: &reqwest::blocking::Client,
        dest_file: &Path,
        auth: Option<&crorust_mvn::RepositoryHttpCredentials>,
    ) -> Result<()> {
        let parent = dest_file.parent().context("dest_file has no parent dir")?;
        std::fs::create_dir_all(parent)?;

        let is_interactive = !self.quiet
            && std::io::stdout().is_terminal()
            && std::env::var("CI").is_err()
            && std::env::var("GITHUB_ACTIONS").is_err();

        let draw_target = if is_interactive {
            ProgressDrawTarget::stdout()
        } else {
            ProgressDrawTarget::hidden()
        };

        let pb = ProgressBar::with_draw_target(Some(0), draw_target)
            .with_style(
                ProgressStyle::default_bar()
                    .template("{spinner:.cyan} {prefix:.bold} [{elapsed_precise}] [{bar:30.cyan/blue}] {bytes}/{total_bytes} {msg}")?
                    .progress_chars("━╾─"),
            );
        let file_name = dest_file
            .file_name()
            .and_then(|f| f.to_str())
            .unwrap_or("asset")
            .to_string();
        pb.set_prefix(file_name);
        pb.set_message("fetching asset");

        const RETRY_DELAYS_MS: [u64; 2] = [250, 750];
        let mut attempt = 0usize;
        let mut resp = loop {
            let mut req = client.get(self.url);
            if let Some(auth) = auth {
                match auth {
                    crorust_mvn::RepositoryHttpCredentials::Basic { username, password } => {
                        req = req.basic_auth(username, Some(password.as_str()));
                    }
                    crorust_mvn::RepositoryHttpCredentials::Bearer { token } => {
                        req = req.bearer_auth(token.as_str());
                    }
                }
            }

            match req.send() {
                Ok(r) if r.status().is_success() => break r,
                Ok(r) => {
                    let status = r.status();
                    let retryable = matches!(status.as_u16(), 429 | 502 | 503 | 504);
                    if retryable && attempt < RETRY_DELAYS_MS.len() {
                        let delay = std::time::Duration::from_millis(RETRY_DELAYS_MS[attempt]);
                        attempt += 1;
                        tracing::warn!(
                            url = %self.url,
                            status = %status,
                            attempt,
                            "Transient HTTP status; retrying after {}ms",
                            delay.as_millis()
                        );
                        std::thread::sleep(delay);
                        continue;
                    }
                    return Err(anyhow::Error::new(DownloadError::HttpStatus {
                        url: self.url.to_string(),
                        status,
                    }));
                }
                Err(err) => {
                    if attempt < RETRY_DELAYS_MS.len() {
                        let delay = std::time::Duration::from_millis(RETRY_DELAYS_MS[attempt]);
                        attempt += 1;
                        tracing::warn!(
                            url = %self.url,
                            error = %err,
                            attempt,
                            "HTTP transport error; retrying after {}ms",
                            delay.as_millis()
                        );
                        std::thread::sleep(delay);
                        continue;
                    }
                    return Err(err.into());
                }
            }
        };

        if let Some(len) = resp.content_length() {
            pb.set_length(len);
        }

        let stem = dest_file
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("download");
        let (part_handle, part_file) =
            crorust_common::fs::create_temp_file_nofollow(parent, &format!(".{stem}.part-"))?;

        let mut writer = BufWriter::new(part_handle);
        let mut sha256_hasher = Sha256::new();
        let mut sha1_hasher = sha1::Sha1::new();
        let mut buffer = [0u8; 64 * 1024];

        let stream_result: Result<()> = (|| {
            loop {
                let bytes_read = resp.read(&mut buffer)?;
                if bytes_read == 0 {
                    break;
                }
                writer.write_all(&buffer[..bytes_read])?;
                sha256_hasher.update(&buffer[..bytes_read]);
                sha1_hasher.update(&buffer[..bytes_read]);
                pb.inc(bytes_read as u64);
                if let Some(cb) = self.on_chunk_read {
                    cb(bytes_read);
                }
            }
            writer.flush()?;
            Ok(())
        })();

        if let Err(err) = stream_result {
            let _ = std::fs::remove_file(&part_file);
            return Err(err).context(format!("Failed while downloading from {}", self.url));
        }

        drop(writer);

        if let Some(expected) = self.expected_sha256 {
            let expected = expected.trim();
            let (is_match, actual_hash, algo_name) = if expected.len() == 40 {
                let actual = hex::encode(sha1_hasher.finalize());
                let m = actual.eq_ignore_ascii_case(expected);
                (m, actual, "SHA-1")
            } else {
                let actual = hex::encode(sha256_hasher.finalize());
                let m = actual.eq_ignore_ascii_case(expected);
                (m, actual, "SHA-256")
            };

            if !is_match {
                let _ = std::fs::remove_file(&part_file);
                return Err(anyhow::Error::new(DownloadError::ChecksumMismatch {
                    algorithm: algo_name,
                    url: self.url.to_string(),
                    expected: expected.to_string(),
                    actual: actual_hash,
                }));
            }
        }

        if let Err(err) = crorust_common::fs::atomic_replace_file(&part_file, dest_file) {
            let _ = std::fs::remove_file(&part_file);
            return Err(err);
        }

        if !self.quiet {
            pb.finish_with_message("📥 downloaded & verified");
        } else {
            pb.finish_and_clear();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_verify_file_digest_streaming_supports_sha1_and_sha256() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("payload.bin");
        std::fs::write(&path, b"hello crorust")?;

        // Known SHA-1 and SHA-256 of "hello crorust"
        let sha1_hex = {
            use sha1::{Digest as _, Sha1};
            hex::encode(Sha1::digest(b"hello crorust"))
        };
        let sha256_hex = hex::encode(Sha256::digest(b"hello crorust"));
        assert_eq!(sha1_hex.len(), 40);
        assert_eq!(sha256_hex.len(), 64);

        verify_file_digest_streaming(&path, &sha1_hex)?;
        verify_file_digest_streaming(&path, &sha256_hex)?;
        assert!(verify_file_digest_streaming(&path, &"0".repeat(40)).is_err());
        assert!(verify_file_digest_streaming(&path, &"0".repeat(64)).is_err());
        Ok(())
    }
}
