use super::{Download, DownloadError, RepositoryClient, RepositoryHttpCredentials};
use anyhow::Result;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

static SIDECAR_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Typed cryptographic checksum expectation for Maven artifacts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExpectedChecksum {
    Sha256(String),
    Sha1(String),
}

impl ExpectedChecksum {
    pub fn as_hex(&self) -> &str {
        match self {
            Self::Sha256(h) | Self::Sha1(h) => h.as_str(),
        }
    }
}

/// Parses a Maven `.sha256` or `.sha1` sidecar file (e.g. `<hex>  <filename>` or bare `<hex>`).
pub fn parse_maven_checksum_file(content: &str) -> Option<String> {
    let token = content.split_whitespace().next()?.trim();
    if (token.len() == 64 || token.len() == 40) && token.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(token.to_ascii_lowercase())
    } else {
        None
    }
}

/// Verifies a file on disk against a typed [`ExpectedChecksum`] (SHA-256 or SHA-1).
pub fn verify_file_digest(path: &Path, expected: &ExpectedChecksum) -> Result<()> {
    match expected {
        ExpectedChecksum::Sha256(expected_hex) => {
            let expected_norm = expected_hex.trim().to_ascii_lowercase();
            let (actual, _) = crorust_common::hash_file_streaming(path)?;
            if !actual.eq_ignore_ascii_case(&expected_norm) {
                return Err(DownloadError::ChecksumMismatch {
                    url: path.display().to_string(),
                    expected: expected_norm,
                    actual,
                }
                .into());
            }
            Ok(())
        }
        ExpectedChecksum::Sha1(expected_hex) => {
            let expected_norm = expected_hex.trim().to_ascii_lowercase();
            use sha1::{Digest, Sha1};
            use std::io::Read;
            let mut file = std::fs::File::open(path)?;
            let mut hasher = Sha1::new();
            let mut buf = [0u8; 65536];
            loop {
                let n = file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            let actual = hex::encode(hasher.finalize());
            if !actual.eq_ignore_ascii_case(&expected_norm) {
                return Err(DownloadError::ChecksumMismatch {
                    url: path.display().to_string(),
                    expected: expected_norm,
                    actual,
                }
                .into());
            }
            Ok(())
        }
    }
}

impl<D: Download> RepositoryClient<D> {
    pub(super) fn fetch_sidecar_checksum(
        &self,
        artifact_url: &str,
        auth: Option<&RepositoryHttpCredentials>,
    ) -> Option<ExpectedChecksum> {
        if self.offline {
            return None;
        }
        let pid = std::process::id();
        for (ext, is_sha256) in [(".sha256", true), (".sha1", false)] {
            let sidecar_url = format!("{artifact_url}{ext}");
            let seq = SIDECAR_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let tmp_path = self.cache_directory.join(format!(
                ".checksum-{pid}-{seq}-{}.tmp",
                ext.trim_start_matches('.')
            ));
            let ok = self
                .fetcher
                .download_quiet(&sidecar_url, &tmp_path, auth)
                .is_ok();
            if ok {
                let parsed = std::fs::read_to_string(&tmp_path)
                    .ok()
                    .and_then(|s| parse_maven_checksum_file(&s));
                let _ = std::fs::remove_file(&tmp_path);
                if let Some(hex_digest) = parsed {
                    if is_sha256 && hex_digest.len() == 64 {
                        return Some(ExpectedChecksum::Sha256(hex_digest));
                    } else if !is_sha256 && hex_digest.len() == 40 {
                        return Some(ExpectedChecksum::Sha1(hex_digest));
                    }
                }
            } else {
                let _ = std::fs::remove_file(&tmp_path);
            }
        }
        None
    }
}
