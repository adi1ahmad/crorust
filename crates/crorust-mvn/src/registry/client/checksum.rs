use super::{Download, DownloadError, RepositoryClient, RepositoryHttpCredentials};
use anyhow::Result;
use std::path::Path;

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

/// Computes SHA-256 (and SHA-1 when `expected` is [`ExpectedChecksum::Sha1`]) in a single
/// streaming pass, verifying `expected` if provided and returning the lowercase SHA-256 hex digest.
pub(super) fn hash_and_verify_file_single_pass(
    path: &Path,
    expected: Option<&ExpectedChecksum>,
) -> Result<String> {
    use sha1::Sha1;
    use sha2::{Digest as _, Sha256};
    use std::io::Read;

    let need_sha1 = matches!(expected, Some(ExpectedChecksum::Sha1(_)));
    let mut file = std::fs::File::open(path)?;
    let mut sha256 = Sha256::new();
    let mut sha1 = need_sha1.then(Sha1::new);
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        sha256.update(&buf[..n]);
        if let Some(ref mut s1) = sha1 {
            s1.update(&buf[..n]);
        }
    }
    let sha256_hex = hex::encode(sha256.finalize());
    match expected {
        Some(ExpectedChecksum::Sha256(expected_hex)) => {
            let expected_norm = expected_hex.trim().to_ascii_lowercase();
            if !sha256_hex.eq_ignore_ascii_case(&expected_norm) {
                return Err(DownloadError::ChecksumMismatch {
                    url: path.display().to_string(),
                    expected: expected_norm,
                    actual: sha256_hex,
                }
                .into());
            }
        }
        Some(ExpectedChecksum::Sha1(expected_hex)) => {
            let expected_norm = expected_hex.trim().to_ascii_lowercase();
            let actual = hex::encode(sha1.expect("sha1 initialized").finalize());
            if !actual.eq_ignore_ascii_case(&expected_norm) {
                return Err(DownloadError::ChecksumMismatch {
                    url: path.display().to_string(),
                    expected: expected_norm,
                    actual,
                }
                .into());
            }
        }
        None => {}
    }
    Ok(sha256_hex)
}

/// Verifies a file on disk against a typed [`ExpectedChecksum`] (SHA-256 or SHA-1).
pub fn verify_file_digest(path: &Path, expected: &ExpectedChecksum) -> Result<()> {
    hash_and_verify_file_single_pass(path, Some(expected))?;
    Ok(())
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
        for (ext, is_sha256) in [(".sha256", true), (".sha1", false)] {
            let sidecar_url = format!("{artifact_url}{ext}");
            let tmp_guard = crorust_common::TempPathGuard::new(crorust_common::unique_temp_path(
                &self.cache_directory,
                &format!(".checksum-{}", ext.trim_start_matches('.')),
            ));
            let tmp_path = tmp_guard.path();
            let ok = self
                .fetcher
                .download_quiet(&sidecar_url, tmp_path, auth)
                .is_ok();
            if ok {
                let parsed =
                    super::read_to_string_bounded(tmp_path, super::MAX_CHECKSUM_SIDECAR_BYTES)
                        .ok()
                        .and_then(|s| parse_maven_checksum_file(&s));
                if let Some(hex_digest) = parsed {
                    if is_sha256 && hex_digest.len() == 64 {
                        return Some(ExpectedChecksum::Sha256(hex_digest));
                    } else if !is_sha256 && hex_digest.len() == 40 {
                        return Some(ExpectedChecksum::Sha1(hex_digest));
                    }
                }
            }
        }
        None
    }
}
