use anyhow::{bail, Context, Result};
use clap::Subcommand;
use std::path::{Path, PathBuf};

#[cfg(feature = "platform-apple")]
use app_store_connect::certs_api::CertificateType;

#[derive(Subcommand, Debug, Clone)]
pub enum CertSubcommand {
    /// Generate an Apple App Store Connect unified API key JSON from a private key (.p8)
    #[cfg(feature = "platform-apple")]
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
    #[cfg(feature = "platform-apple")]
    #[clap(name = "apple-cert")]
    GenerateAppleCert {
        /// Path to the App Store Connect API key JSON
        #[clap(long)]
        api_key: PathBuf,

        /// Certificate type to generate
        #[clap(long)]
        r#type: CertificateType,

        /// Destination path to write the generated PEM certificate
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
        #[cfg(feature = "platform-apple")]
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

        #[cfg(feature = "platform-apple")]
        CertSubcommand::GenerateAppleCert {
            api_key,
            r#type,
            pem,
        } => {
            app_store_connect::certs_api::generate_signing_certificate(&api_key, r#type, &pem)?;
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
    #[cfg(feature = "platform-apple")]
    {
        app_store_connect::UnifiedApiKey::from_ecdsa_pem_path(issuer_id, key_id, private_key)?
            .write_json_file(api_key)?;
        Ok(())
    }
    #[cfg(not(feature = "platform-apple"))]
    {
        let _ = (issuer_id, key_id, private_key, api_key);
        bail!("Apple platform features are disabled in this build");
    }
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
    use sha1::Sha1;
    use sha2::{Digest, Sha256};
    use x509_certificate::X509Certificate;

    let (encoding, certs): (&'static str, Vec<(Vec<u8>, X509Certificate)>) =
        if let Ok(pem_str) = std::str::from_utf8(bytes) {
            if pem_str.contains("-----BEGIN") {
                let parsed_pems = pem::parse_many(pem_str)
                    .context("Failed to parse PEM blocks from certificate file")?;
                let mut out = Vec::new();
                for block in parsed_pems {
                    if block.tag.contains("CERTIFICATE") {
                        let cert = X509Certificate::from_der(&block.contents)
                            .context("Failed to decode X.509 DER inside PEM block")?;
                        out.push((block.contents, cert));
                    }
                }
                anyhow::ensure!(!out.is_empty(), "PEM input contains no CERTIFICATE blocks");
                ("PEM", out)
            } else {
                let cert = X509Certificate::from_der(bytes)
                    .context("Failed to decode X.509 DER certificate")?;
                ("DER", vec![(bytes.to_vec(), cert)])
            }
        } else {
            let cert = X509Certificate::from_der(bytes)
                .context("Failed to decode X.509 DER certificate")?;
            ("DER", vec![(bytes.to_vec(), cert)])
        };

    let summaries = certs
        .into_iter()
        .map(|(der_bytes, cert)| {
            let sha256_fingerprint = hex::encode(Sha256::digest(&der_bytes));
            let sha1_fingerprint = hex::encode(Sha1::digest(&der_bytes));
            let validity = &cert.as_ref().tbs_certificate.validity;
            CertificateSummary {
                encoding,
                subject: cert.subject_name().user_friendly_str().unwrap_or_default(),
                issuer: cert.issuer_name().user_friendly_str().unwrap_or_default(),
                serial: hex::encode(cert.serial_number_asn1().as_slice()),
                not_before: format!("{:?}", validity.not_before),
                not_after: format!("{:?}", validity.not_after),
                key_algorithm: cert.key_algorithm().map(|alg| alg.to_string()),
                sha256_fingerprint,
                sha1_fingerprint,
            }
        })
        .collect();

    Ok(summaries)
}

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

    std::fs::write(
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
        let cert_block = pem::parse_many(pem_text)?
            .into_iter()
            .find(|b| b.tag.contains("CERTIFICATE"))
            .expect("debug.pem should contain CERTIFICATE");
        let der_path = tmp.path().join("debug.der");
        std::fs::write(&der_path, &cert_block.contents)?;
        inspect_certificate(&der_path)?;

        let der_summary = parse_certificate_summary(&cert_block.contents)?;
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
}
