use anyhow::{Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

/// App Store Connect API key JSON structure, schema-compatible with
/// `crorust cert apple-api-key` and legacy `app-store-connect` files.
#[derive(Clone, Deserialize, Serialize)]
pub struct AppleApiKeyConfig {
    pub issuer_id: String,
    pub key_id: String,
    pub private_key: Zeroizing<String>,
}

impl fmt::Debug for AppleApiKeyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppleApiKeyConfig")
            .field("issuer_id", &self.issuer_id)
            .field("key_id", &self.key_id)
            .field("private_key", &"<redacted>")
            .finish()
    }
}

impl AppleApiKeyConfig {
    pub fn from_json_path(path: &Path) -> Result<Self> {
        let text = Zeroizing::new(std::fs::read_to_string(path).with_context(|| {
            format!(
                "Failed reading Apple App Store Connect API key JSON at {}",
                path.display()
            )
        })?);
        let cfg: Self = serde_json::from_str(&text).with_context(|| {
            format!(
                "Failed parsing Apple App Store Connect API key JSON at {}",
                path.display()
            )
        })?;
        anyhow::ensure!(
            !cfg.issuer_id.trim().is_empty(),
            "Apple API key JSON has an empty issuer_id"
        );
        anyhow::ensure!(
            !cfg.key_id.trim().is_empty(),
            "Apple API key JSON has an empty key_id"
        );
        crorust_common::crypto::pki::validate_p256_pkcs8_pem(&cfg.private_key).with_context(
            || {
                format!(
                    "Invalid ECDSA P-256 private_key inside Apple API key JSON at {}",
                    path.display()
                )
            },
        )?;
        Ok(cfg)
    }

    pub fn write_json_file(&self, path: &Path) -> Result<()> {
        let json = Zeroizing::new(
            serde_json::to_string_pretty(self)
                .context("Failed serializing Apple API key config to JSON")?,
        );
        crorust_common::fs::write_secret_file(path, json.as_bytes())
            .with_context(|| format!("Failed writing Apple API key JSON to {}", path.display()))?;
        Ok(())
    }
}

/// A minted ES256 JWT along with its Unix expiration timestamp so callers can
/// proactively refresh tokens before expiry during long notarization polls.
#[derive(Clone)]
pub struct MintedJwt {
    pub token: Zeroizing<String>,
    pub expires_at_unix: u64,
}

impl fmt::Debug for MintedJwt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MintedJwt")
            .field("token", &"<redacted>")
            .field("expires_at_unix", &self.expires_at_unix)
            .finish()
    }
}

impl MintedJwt {
    pub fn remaining_secs(&self, now_unix: u64) -> u64 {
        self.expires_at_unix.saturating_sub(now_unix)
    }
}

pub fn current_unix_secs() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("System clock is before Unix epoch")?
        .as_secs())
}

/// Mints a 15-minute App Store Connect ES256 JWT (`aud = "appstoreconnect-v1"`).
pub fn mint_es256_jwt(key: &AppleApiKeyConfig) -> Result<MintedJwt> {
    mint_es256_jwt_at(key, current_unix_secs()?)
}

/// Mints an App Store Connect ES256 JWT at an explicit Unix timestamp (900s lifetime).
///
/// Backdates `iat` by 30 seconds so slight forward NTP clock skew on CI runners does
/// not trigger an immediate `401 NOT_AUTHORIZED` rejection from App Store Connect.
pub fn mint_es256_jwt_at(key: &AppleApiKeyConfig, now_unix: u64) -> Result<MintedJwt> {
    let iat = now_unix.saturating_sub(30);
    let exp = now_unix.saturating_add(900);

    let header = serde_json::json!({
        "alg": "ES256",
        "kid": key.key_id,
        "typ": "JWT",
    });
    let claims = serde_json::json!({
        "iss": key.issuer_id,
        "iat": iat,
        "exp": exp,
        "aud": "appstoreconnect-v1",
    });

    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header)?);
    let claims_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims)?);
    let signing_input = format!("{header_b64}.{claims_b64}");

    let sig =
        crorust_common::crypto::pki::sign_es256_fixed(&key.private_key, signing_input.as_bytes())
            .context("Failed signing App Store Connect ES256 JWT")?;
    anyhow::ensure!(
        sig.len() == 64,
        "Expected 64-byte IEEE P1363 ES256 signature, got {} bytes",
        sig.len()
    );

    let sig_b64 = URL_SAFE_NO_PAD.encode(&sig);
    Ok(MintedJwt {
        token: Zeroizing::new(format!("{signing_input}.{sig_b64}")),
        expires_at_unix: exp,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;

    fn test_p256_pkcs8_pem() -> String {
        let kp = crorust_common::IdentityKeypair::test_ecdsa_p256_identity();
        let b64 = STANDARD.encode(kp.private_key_pkcs8_der());
        let mut pem = String::from("-----BEGIN PRIVATE KEY-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(chunk).unwrap());
            pem.push('\n');
        }
        pem.push_str("-----END PRIVATE KEY-----\n");
        pem
    }

    #[test]
    fn test_mint_es256_jwt_structure_and_refresh_window() -> Result<()> {
        let cfg = AppleApiKeyConfig {
            issuer_id: "11111111-2222-3333-4444-555555555555".to_string(),
            key_id: "ABC123DEF4".to_string(),
            private_key: Zeroizing::new(test_p256_pkcs8_pem()),
        };

        let minted = mint_es256_jwt_at(&cfg, 1_700_000_000)?;
        assert_eq!(minted.expires_at_unix, 1_700_000_900);
        assert_eq!(minted.remaining_secs(1_700_000_800), 100);

        let parts: Vec<&str> = minted.token.split('.').collect();
        assert_eq!(parts.len(), 3, "JWT must have 3 dot-separated segments");

        let header: serde_json::Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0])?)?;
        assert_eq!(header["alg"], "ES256");
        assert_eq!(header["kid"], "ABC123DEF4");
        assert_eq!(header["typ"], "JWT");

        let claims: serde_json::Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1])?)?;
        assert_eq!(claims["iss"], "11111111-2222-3333-4444-555555555555");
        assert_eq!(claims["iat"], 1_700_000_000 - 30);
        assert_eq!(claims["exp"], 1_700_000_900);
        assert_eq!(claims["aud"], "appstoreconnect-v1");

        let sig_bytes = URL_SAFE_NO_PAD.decode(parts[2])?;
        assert_eq!(
            sig_bytes.len(),
            64,
            "ES256 JWT signature must be 64-byte raw r||s"
        );

        // Round-trip JSON file persistence.
        let tmp = tempfile::tempdir()?;
        let json_path = tmp.path().join("api_key.json");
        cfg.write_json_file(&json_path)?;
        let loaded = AppleApiKeyConfig::from_json_path(&json_path)?;
        assert_eq!(loaded.issuer_id, cfg.issuer_id);
        assert_eq!(loaded.key_id, cfg.key_id);
        Ok(())
    }

    #[test]
    fn test_apple_api_key_debug_redacts_private_key() -> Result<()> {
        let pem = test_p256_pkcs8_pem();
        let cfg = AppleApiKeyConfig {
            issuer_id: "11111111-2222-3333-4444-555555555555".to_string(),
            key_id: "ABC123DEF4".to_string(),
            private_key: Zeroizing::new(pem.clone()),
        };

        let cfg_debug = format!("{cfg:?}");
        assert!(cfg_debug.contains("<redacted>"));
        assert!(!cfg_debug.contains("BEGIN PRIVATE KEY"));
        assert!(!cfg_debug.contains(&pem));

        let minted = mint_es256_jwt_at(&cfg, 1_700_000_000)?;
        let jwt_debug = format!("{minted:?}");
        assert!(jwt_debug.contains("<redacted>"));
        assert!(!jwt_debug.contains(minted.token.as_str()));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn test_write_json_file_creates_0600_mode() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let cfg = AppleApiKeyConfig {
            issuer_id: "11111111-2222-3333-4444-555555555555".to_string(),
            key_id: "ABC123DEF4".to_string(),
            private_key: Zeroizing::new(test_p256_pkcs8_pem()),
        };
        let tmp = tempfile::tempdir()?;
        let json_path = tmp.path().join("api_key.json");
        cfg.write_json_file(&json_path)?;

        let mode = std::fs::metadata(&json_path)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        Ok(())
    }
}
