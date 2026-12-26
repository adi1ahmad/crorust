use crate::apple_notary::jwt::{mint_es256_jwt, AppleApiKeyConfig};
use crate::apple_notary::s3_sigv4::unix_secs_to_utc_ymd_hms;
use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use clap::{Subcommand, ValueEnum};
use serde::Deserialize;
use std::path::{Path, PathBuf};
use std::time::Duration;
use zeroize::Zeroizing;

const APP_STORE_CONNECT_CERTS_URL: &str = "https://api.appstoreconnect.apple.com/v1/certificates";

/// Apple App Store Connect certificate types matching the exact CLI names
/// previously exposed by `app-store-connect`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum CertificateType {
    #[value(name = "development")]
    Development,
    #[value(name = "distribution")]
    Distribution,
    #[value(name = "ios-development")]
    IosDevelopment,
    #[value(name = "ios-distribution")]
    IosDistribution,
    #[value(name = "mac-app-distribution")]
    MacAppDistribution,
    #[value(name = "mac-installer-distribution")]
    MacInstallerDistribution,
    #[value(name = "mac-app-development")]
    MacAppDevelopment,
    #[value(name = "developer-id-k-ext")]
    DeveloperIdKext,
    #[value(name = "developer-id-application")]
    DeveloperIdApplication,
    #[value(name = "developer-id-installer")]
    DeveloperIdInstaller,
}

impl CertificateType {
    pub fn as_api_str(self) -> &'static str {
        match self {
            Self::Development => "DEVELOPMENT",
            Self::Distribution => "DISTRIBUTION",
            Self::IosDevelopment => "IOS_DEVELOPMENT",
            Self::IosDistribution => "IOS_DISTRIBUTION",
            Self::MacAppDistribution => "MAC_APP_DISTRIBUTION",
            Self::MacInstallerDistribution => "MAC_INSTALLER_DISTRIBUTION",
            Self::MacAppDevelopment => "MAC_APP_DEVELOPMENT",
            Self::DeveloperIdKext => "DEVELOPER_ID_KEXT",
            Self::DeveloperIdApplication => "DEVELOPER_ID_APPLICATION",
            Self::DeveloperIdInstaller => "DEVELOPER_ID_INSTALLER",
        }
    }
}

#[derive(Subcommand, Debug, Clone)]
pub enum CertSubcommand {
    /// Generate an Apple App Store Connect unified API key JSON from a private key (.p8)
    #[clap(name = "apple-api-key")]
    CreateAppleApiKey {
        /// App Store Connect Issuer ID (UUID)
        #[clap(long)]
        issuer_id: String,

        /// App Store Connect Key ID (10-character alphanumeric ID)
        #[clap(long)]
        key_id: String,

        /// Path to the downloaded AuthKey private key (.p8)
        #[clap(long)]
        private_key: PathBuf,

        /// Destination path to write the unified API key JSON
        #[clap(long)]
        api_key: PathBuf,
    },

    /// Fetch and generate an Apple code-signing certificate using an App Store Connect API key
    #[clap(name = "apple-cert")]
    GenerateAppleCert {
        /// Path to the App Store Connect API key JSON
        #[clap(long)]
        api_key: PathBuf,

        /// Certificate type to generate
        #[clap(long)]
        r#type: CertificateType,

        /// Optional path to an existing PKCS#8 RSA-2048 private key PEM (if omitted, generates a fresh key via host `openssl`)
        #[clap(long)]
        private_key: Option<PathBuf>,

        /// Destination path to write the generated PEM certificate bundle
        #[clap(long)]
        pem: PathBuf,
    },

    /// Inspect an X.509 certificate file (.pem, .cer, .der) and display metadata
    #[clap(name = "inspect")]
    Inspect {
        /// Path to the certificate file to inspect
        file: PathBuf,
    },

    /// Export the built-in development RSA2048 signing certificate to a PEM file
    #[clap(name = "export-debug")]
    ExportDebug {
        /// Platform debug certificate to export: 'android' or 'windows'
        #[clap(long, default_value = "android")]
        platform: String,

        /// Output path for the exported PEM certificate
        #[clap(long)]
        out: PathBuf,
    },
}

pub fn run(action: CertSubcommand) -> Result<()> {
    match action {
        CertSubcommand::CreateAppleApiKey {
            issuer_id,
            key_id,
            private_key,
            api_key,
        } => {
            create_apple_api_key(&issuer_id, &key_id, &private_key, &api_key)?;
            println!(
                "Successfully generated Apple API key at: {}",
                api_key.display()
            );
        }

        CertSubcommand::GenerateAppleCert {
            api_key,
            r#type,
            private_key,
            pem,
        } => {
            generate_signing_certificate(&api_key, r#type, private_key.as_deref(), &pem)?;
            println!(
                "Successfully generated Apple signing certificate at: {}",
                pem.display()
            );
        }

        CertSubcommand::Inspect { file } => {
            inspect_certificate(&file)?;
        }

        CertSubcommand::ExportDebug { platform, out } => {
            export_debug_certificate(&platform, &out)?;
        }
    }
    Ok(())
}

pub fn create_apple_api_key(
    issuer_id: &str,
    key_id: &str,
    private_key: &Path,
    api_key: &Path,
) -> Result<()> {
    let pem_text = Zeroizing::new(std::fs::read_to_string(private_key).with_context(|| {
        format!(
            "Failed reading App Store Connect .p8 private key at {}",
            private_key.display()
        )
    })?);
    crorust_common::crypto::pki::validate_p256_pkcs8_pem(&pem_text).with_context(|| {
        format!(
            "Invalid ECDSA P-256 PKCS#8 private key in {}",
            private_key.display()
        )
    })?;

    let cfg = AppleApiKeyConfig {
        issuer_id: issuer_id.to_string(),
        key_id: key_id.to_string(),
        private_key: pem_text,
    };
    cfg.write_json_file(api_key)?;
    Ok(())
}

#[derive(Debug, Deserialize)]
struct CreateCertificateResponse {
    data: CreateCertificateData,
}

#[derive(Debug, Deserialize)]
struct CreateCertificateData {
    attributes: CreateCertificateAttributes,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateCertificateAttributes {
    certificate_content: String,
}

pub fn generate_signing_certificate(
    api_key_path: &Path,
    cert_type: CertificateType,
    private_key_path: Option<&Path>,
    out_pem: &Path,
) -> Result<()> {
    let api_key = AppleApiKeyConfig::from_json_path(api_key_path)?;

    let private_key_pem = Zeroizing::new(match private_key_path {
        Some(path) => std::fs::read_to_string(path)
            .with_context(|| format!("Failed reading private key PEM from {}", path.display()))?,
        None => generate_rsa2048_pkcs8_via_openssl()?,
    });
    let private_key_der = decode_first_pem_block(&private_key_pem, "PRIVATE KEY")
        .context("Failed decoding PKCS#8 PRIVATE KEY PEM block")?;

    let csr_der =
        crorust_common::crypto::pki::build_pkcs10_csr_der(&private_key_der, "CroRust Code Signing")
            .context("Failed building PKCS#10 CSR from private key")?;
    let csr_pem = encode_pem_block("CERTIFICATE REQUEST", &csr_der);

    let jwt = mint_es256_jwt(&api_key)?;
    let client = crate::core::services::BuildServices::shared_http_client()?;
    let payload = serde_json::json!({
        "data": {
            "type": "certificates",
            "attributes": {
                "certificateType": cert_type.as_api_str(),
                "csrContent": csr_pem,
            }
        }
    });

    let resp = client
        .post(APP_STORE_CONNECT_CERTS_URL)
        .timeout(Duration::from_secs(60))
        .bearer_auth(jwt.token.as_str())
        .header("content-type", "application/json")
        .body(serde_json::to_vec(&payload)?)
        .send()
        .context("Failed sending certificate signing request to App Store Connect")?;
    let status = resp.status();
    let mut body_bytes = Vec::new();
    std::io::Read::read_to_end(&mut std::io::Read::take(resp, 1024 * 1024 + 1), &mut body_bytes)
        .context("Failed reading App Store Connect response body")?;
    anyhow::ensure!(
        body_bytes.len() <= 1024 * 1024,
        "App Store Connect POST /v1/certificates response exceeded 1 MiB limit"
    );
    let body = String::from_utf8_lossy(&body_bytes);
    anyhow::ensure!(
        status.is_success(),
        "App Store Connect POST /v1/certificates failed with HTTP {status}:\n{body}"
    );

    let parsed: CreateCertificateResponse = serde_json::from_str(&body)
        .context("Failed parsing App Store Connect certificate response JSON")?;
    let cert_der = STANDARD
        .decode(parsed.data.attributes.certificate_content.trim())
        .context("Failed base64-decoding returned certificateContent DER")?;
    let cert_pem = encode_pem_block("CERTIFICATE", &cert_der);

    write_signing_pem_bundle(out_pem, &private_key_pem, &cert_pem)
}

fn write_signing_pem_bundle(out_pem: &Path, private_key_pem: &str, cert_pem: &str) -> Result<()> {
    let combined = Zeroizing::new(format!("{}\n{}", private_key_pem.trim_end(), cert_pem));
    crorust_common::fs::write_secret_file(out_pem, combined.as_bytes()).with_context(|| {
        format!(
            "Failed writing signing key + certificate PEM to {}",
            out_pem.display()
        )
    })?;
    Ok(())
}

fn generate_rsa2048_pkcs8_via_openssl() -> Result<String> {
    let openssl = which::which("openssl").context(
        "Host `openssl` binary not found in PATH. Install OpenSSL or pass an existing RSA-2048 PKCS#8 private key via `--private-key <PATH>`.",
    )?;
    let output = crorust_common::create_platform_command(&openssl)
        .args([
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
        ])
        .output()
        .context("Failed invoking `openssl genpkey` to generate RSA-2048 private key")?;
    anyhow::ensure!(
        output.status.success(),
        "`openssl genpkey` failed (exit {:?}): {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).context("`openssl genpkey` emitted non-UTF-8 output")
}

fn encode_pem_block(label: &str, der: &[u8]) -> String {
    let b64 = STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 is valid ASCII"));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn decode_first_pem_block(
    pem_text: &str,
    required_label: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut in_block = false;
    let mut b64 = Zeroizing::new(String::new());
    let expected_begin = format!("-----BEGIN {required_label}-----");
    let expected_end = format!("-----END {required_label}-----");
    for line in pem_text.lines() {
        let trimmed = line.trim();
        if !in_block {
            if trimmed == expected_begin {
                in_block = true;
            }
        } else if trimmed == expected_end {
            let decoded = STANDARD
                .decode(b64.as_bytes())
                .context("Invalid base64 inside PEM block")?;
            return Ok(Zeroizing::new(decoded));
        } else {
            b64.push_str(trimmed);
        }
    }
    bail!("No PEM block matching '{required_label}' found")
}

fn format_unix_utc_iso8601(unix_secs: i64) -> String {
    if unix_secs < 0 {
        return format!("{unix_secs} (unix)");
    }
    let (y, m, d, h, min, s) = unix_secs_to_utc_ymd_hms(unix_secs as u64);
    format!("{y:04}-{m:02}-{d:02}T{h:02}:{min:02}:{s:02}Z")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateSummary {
    pub encoding: &'static str,
    pub subject: String,
    pub issuer: String,
    pub serial: String,
    pub not_before: String,
    pub not_after: String,
    pub key_algorithm: Option<String>,
    pub sha256_fingerprint: String,
    pub sha1_fingerprint: String,
}

pub fn parse_certificate_summaries(bytes: &[u8]) -> Result<Vec<CertificateSummary>> {
    let encoding = match std::str::from_utf8(bytes) {
        Ok(text) if text.contains("-----BEGIN CERTIFICATE-----") => "PEM",
        _ => "DER",
    };

    let parsed = crorust_common::crypto::pki::parse_x509_certificate_summaries(bytes)?;
    Ok(parsed
        .into_iter()
        .map(|s| CertificateSummary {
            encoding,
            subject: s.subject,
            issuer: s.issuer,
            serial: s.serial_hex,
            not_before: format_unix_utc_iso8601(s.not_before_utc),
            not_after: format_unix_utc_iso8601(s.not_after_utc),
            key_algorithm: Some(s.key_algorithm),
            sha256_fingerprint: s.sha256_fingerprint,
            sha1_fingerprint: s.sha1_fingerprint,
        })
        .collect())
}

#[cfg(test)]
pub fn parse_certificate_summary(bytes: &[u8]) -> Result<CertificateSummary> {
    parse_certificate_summaries(bytes)?
        .into_iter()
        .next()
        .context("No certificate found in input")
}

pub fn inspect_certificate(cert_path: &Path) -> Result<()> {
    if !cert_path.exists() {
        bail!("Certificate file not found: {}", cert_path.display());
    }

    let bytes = std::fs::read(cert_path)
        .with_context(|| format!("Failed to read certificate at {}", cert_path.display()))?;

    let summaries = parse_certificate_summaries(&bytes)
        .with_context(|| format!("Failed to inspect certificate `{}`", cert_path.display()))?;
    let encoding = summaries.first().map(|s| s.encoding).unwrap_or("DER");

    println!("Certificate Inspection: {}", cert_path.display());
    println!("  File Size:     {} bytes", bytes.len());
    println!(
        "  Encoding:      {} ({} certificate(s))",
        encoding,
        summaries.len()
    );

    for (idx, summary) in summaries.iter().enumerate() {
        if summaries.len() > 1 {
            println!("\n  --- Certificate #{} ---", idx + 1);
        }
        println!("  Subject:       {}", summary.subject);
        println!("  Issuer:        {}", summary.issuer);
        println!("  Serial:        {}", summary.serial);
        println!("  Not Before:    {}", summary.not_before);
        println!("  Not After:     {}", summary.not_after);
        if let Some(alg) = &summary.key_algorithm {
            println!("  Key Algorithm: {}", alg);
        }
        println!("  SHA-256 (DER): {}", summary.sha256_fingerprint);
        println!("  SHA-1   (DER): {}", summary.sha1_fingerprint);
    }

    Ok(())
}

pub fn export_debug_certificate(platform: &str, out: &Path) -> Result<()> {
    match platform.to_ascii_lowercase().as_str() {
        "android" | "windows" => {}
        other => {
            bail!(
                "Unknown platform '{}'. Supported platforms: android, windows",
                other
            );
        }
    };

    if let Some(parent) = out.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }

    crorust_common::write_secret_file(
        out,
        crorust_common::identity_keypair::DEFAULT_DEBUG_PEM.as_bytes(),
    )
    .with_context(|| format!("Failed to write debug certificate to {}", out.display()))?;

    println!(
        "Exported built-in {} debug certificate to: {}",
        platform,
        out.display()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_certificate_type_cli_names_and_api_strings() {
        let cases = [
            ("development", CertificateType::Development, "DEVELOPMENT"),
            (
                "distribution",
                CertificateType::Distribution,
                "DISTRIBUTION",
            ),
            (
                "ios-development",
                CertificateType::IosDevelopment,
                "IOS_DEVELOPMENT",
            ),
            (
                "ios-distribution",
                CertificateType::IosDistribution,
                "IOS_DISTRIBUTION",
            ),
            (
                "mac-app-distribution",
                CertificateType::MacAppDistribution,
                "MAC_APP_DISTRIBUTION",
            ),
            (
                "mac-installer-distribution",
                CertificateType::MacInstallerDistribution,
                "MAC_INSTALLER_DISTRIBUTION",
            ),
            (
                "mac-app-development",
                CertificateType::MacAppDevelopment,
                "MAC_APP_DEVELOPMENT",
            ),
            (
                "developer-id-k-ext",
                CertificateType::DeveloperIdKext,
                "DEVELOPER_ID_KEXT",
            ),
            (
                "developer-id-application",
                CertificateType::DeveloperIdApplication,
                "DEVELOPER_ID_APPLICATION",
            ),
            (
                "developer-id-installer",
                CertificateType::DeveloperIdInstaller,
                "DEVELOPER_ID_INSTALLER",
            ),
        ];

        for (cli_name, expected_variant, expected_api) in cases {
            let parsed = CertificateType::from_str(cli_name, true)
                .unwrap_or_else(|e| panic!("failed parsing CLI name `{cli_name}`: {e}"));
            assert_eq!(parsed, expected_variant);
            assert_eq!(parsed.as_api_str(), expected_api);
        }
    }

    #[test]
    fn test_create_apple_api_key_validates_p256_and_writes_json() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let p256 = crorust_common::IdentityKeypair::test_ecdsa_p256_identity();
        let p8_path = tmp.path().join("AuthKey.p8");
        let p8_pem = encode_pem_block("PRIVATE KEY", p256.private_key_pkcs8_der());
        std::fs::write(&p8_path, &p8_pem)?;

        let out_json = tmp.path().join("api_key.json");
        create_apple_api_key(
            "11111111-2222-3333-4444-555555555555",
            "KEY1234567",
            &p8_path,
            &out_json,
        )?;

        let loaded = AppleApiKeyConfig::from_json_path(&out_json)?;
        assert_eq!(loaded.issuer_id, "11111111-2222-3333-4444-555555555555");
        assert_eq!(loaded.key_id, "KEY1234567");
        assert_eq!(loaded.private_key.as_str(), p8_pem);

        // Non-P-256 key (e.g., RSA) must be rejected.
        let rsa = crorust_common::IdentityKeypair::debug_identity();
        let bad_p8 = tmp.path().join("rsa.p8");
        std::fs::write(
            &bad_p8,
            encode_pem_block("PRIVATE KEY", rsa.private_key_pkcs8_der()),
        )?;
        assert!(create_apple_api_key("iss", "kid", &bad_p8, &out_json).is_err());

        Ok(())
    }

    #[test]
    fn test_cert_inspect_parses_builtin_debug_pem_and_der() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let pem_path = tmp.path().join("debug.pem");
        export_debug_certificate("android", &pem_path)?;
        inspect_certificate(&pem_path)?;

        let pem_bytes = std::fs::read(&pem_path)?;
        let pem_summary = parse_certificate_summary(&pem_bytes)?;
        assert_eq!(pem_summary.encoding, "PEM");
        assert!(
            !pem_summary.subject.is_empty(),
            "subject should be populated"
        );
        assert_eq!(
            pem_summary.subject, pem_summary.issuer,
            "built-in debug certificate should be self-signed"
        );
        assert!(!pem_summary.serial.is_empty());
        assert!(!pem_summary.not_after.is_empty());
        assert_eq!(pem_summary.sha256_fingerprint.len(), 64);
        assert!(pem_summary
            .sha256_fingerprint
            .chars()
            .all(|c| c.is_ascii_hexdigit()));

        let pem_text = std::str::from_utf8(&pem_bytes)?;
        let cert_der = decode_first_pem_block(pem_text, "CERTIFICATE")?;
        let der_path = tmp.path().join("debug.der");
        std::fs::write(&der_path, &cert_der)?;
        inspect_certificate(&der_path)?;

        let der_summary = parse_certificate_summary(&cert_der)?;
        assert_eq!(der_summary.encoding, "DER");
        assert_eq!(der_summary.subject, pem_summary.subject);
        assert_eq!(der_summary.issuer, pem_summary.issuer);
        assert_eq!(der_summary.serial, pem_summary.serial);
        assert_eq!(der_summary.not_after, pem_summary.not_after);
        assert_eq!(
            der_summary.sha256_fingerprint,
            pem_summary.sha256_fingerprint
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn test_write_signing_pem_bundle_creates_0600_mode() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir()?;
        let out_pem = tmp.path().join("nested").join("signing.pem");
        write_signing_pem_bundle(
            &out_pem,
            "-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----\n",
            "-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----\n",
        )?;

        let mode = std::fs::metadata(&out_pem)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        Ok(())
    }
}
