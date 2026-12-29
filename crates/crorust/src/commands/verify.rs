use anyhow::{Context, Result};
use clap::Args;
use crorust_common::{TrustPolicy, TrustStatus, VerificationReport};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

#[derive(Args, Debug, Clone)]
pub struct VerifyArgs {
    /// Path to the packaged artifact (.apk, .aab, .msix, .AppImage, .app, .dmg, .ipa)
    pub artifact: PathBuf,

    /// PEM file containing trusted root CA certificate(s) for X.509 chain verification
    #[clap(long, value_name = "PEM", conflicts_with_all = ["pin_sha256", "pgp_key"])]
    pub trust_roots: Option<PathBuf>,

    /// Expected signer certificate SHA-256 or OpenPGP v4 fingerprint (repeatable)
    #[clap(long, value_name = "HEX", conflicts_with = "trust_roots")]
    pub pin_sha256: Vec<String>,

    /// Armored OpenPGP public key file for AppImage signature verification
    #[clap(long, value_name = "ASC", conflicts_with = "trust_roots")]
    pub pgp_key: Option<PathBuf>,

    /// Emit machine-readable JSON VerificationReport
    #[clap(long)]
    pub json: bool,
}

pub fn build_trust_policy(args: &VerifyArgs) -> Result<TrustPolicy> {
    anyhow::ensure!(
        args.trust_roots.is_none() || (args.pin_sha256.is_empty() && args.pgp_key.is_none()),
        "`--trust-roots` cannot be combined with `--pin-sha256` or `--pgp-key`"
    );
    if !args.pin_sha256.is_empty() && args.pgp_key.is_none() {
        return Ok(TrustPolicy::PinnedFingerprints(args.pin_sha256.clone()));
    }
    if let Some(pgp_path) = &args.pgp_key {
        let armored = std::fs::read_to_string(pgp_path)
            .with_context(|| format!("Failed to read OpenPGP key {}", pgp_path.display()))?;
        return Ok(TrustPolicy::PinnedOpenPgpKeys {
            armored_pubkeys: vec![armored],
            allowed_fingerprints: args.pin_sha256.clone(),
        });
    }
    if let Some(roots_path) = &args.trust_roots {
        let pem_bytes = std::fs::read(roots_path)
            .with_context(|| format!("Failed to read trust roots {}", roots_path.display()))?;
        return Ok(TrustPolicy::X509TrustStore {
            roots_pem: vec![pem_bytes],
            check_time: Some(SystemTime::now()),
            clock_skew: Duration::from_secs(300),
            require_publisher_match: true,
        });
    }
    Ok(TrustPolicy::IntegrityOnly)
}

pub fn verify_artifact(path: &Path, policy: &TrustPolicy) -> Result<VerificationReport> {
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    match ext.as_str() {
        "apk" => crorust_android::verify_apk_authenticity(path, policy),
        "aab" => crorust_android::verify_jar_authenticity(path, policy),
        "msix" => crorust_windows::verify_msix_authenticity(path, policy),
        "appimage" => crorust_linux::verify_appimage_authenticity(path, policy),
        "app" => crorust_apple::verify_bundle(path, policy),
        "dmg" => crorust_apple::verify_dmg_authenticity(path, policy),
        "ipa" => crorust_apple::ipa::verify_ipa_authenticity(path, policy),
        other => anyhow::bail!(
            "Unsupported artifact extension '.{other}' for `{}` (expected .apk, .aab, .msix, .AppImage, .app, .dmg, or .ipa)",
            path.display()
        ),
    }
}

pub fn run_verify(args: &VerifyArgs) -> Result<()> {
    let policy = build_trust_policy(args)?;
    let report = verify_artifact(&args.artifact, &policy)?;

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "Artifact: {}\nIntegrity: {}\nTrust: {:?}",
            report.artifact_path.display(),
            if report.verified_integrity {
                "OK"
            } else {
                "FAILED"
            },
            report.trust_status
        );
        if let Some(signer) = &report.signer {
            println!(
                "Signer: {} (sha256={}, alg={})",
                signer.subject_dn, signer.fingerprint_sha256, signer.key_algorithm
            );
        }
        if let Some(ts) = &report.timestamp {
            println!(
                "Timestamp: unix={} policy={} tsa={} trusted={}",
                ts.gen_time_unix, ts.policy_oid, ts.tsa_subject, ts.tsa_trusted
            );
        }
        for diag in &report.diagnostics {
            println!("Diagnostic: {diag}");
        }
    }

    if !report.verified_integrity {
        anyhow::bail!(
            "Artifact integrity verification failed for {}",
            args.artifact.display()
        );
    }
    let policy_requires_trust = !matches!(policy, TrustPolicy::IntegrityOnly);
    if policy_requires_trust && report.trust_status != TrustStatus::Trusted {
        anyhow::bail!(
            "Artifact trust verification failed for {} (status={:?})",
            args.artifact.display(),
            report.trust_status
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_verify_artifact_rejects_unsupported_extension() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("unknown.bin");
        std::fs::write(&path, b"data").unwrap();
        let err = verify_artifact(&path, &TrustPolicy::IntegrityOnly).unwrap_err();
        assert!(err.to_string().contains("Unsupported artifact extension"));
    }

    #[test]
    fn test_build_trust_policy_selects_expected_variant() {
        let args = VerifyArgs {
            artifact: PathBuf::from("app.apk"),
            trust_roots: None,
            pin_sha256: vec!["deadbeef".to_string()],
            pgp_key: None,
            json: true,
        };
        assert!(matches!(
            build_trust_policy(&args).unwrap(),
            TrustPolicy::PinnedFingerprints(_)
        ));

        let conflicting = VerifyArgs {
            artifact: PathBuf::from("app.apk"),
            trust_roots: Some(PathBuf::from("roots.pem")),
            pin_sha256: vec!["deadbeef".to_string()],
            pgp_key: None,
            json: false,
        };
        assert!(build_trust_policy(&conflicting).is_err());

        assert!(<crate::cli::CliArguments as clap::Parser>::try_parse_from([
            "crorust",
            "verify",
            "app.apk",
            "--trust-roots",
            "roots.pem",
            "--pin-sha256",
            "deadbeef",
        ])
        .is_err());
    }

    #[test]
    fn test_verification_report_json_schema_fields() {
        let report = VerificationReport {
            artifact_path: PathBuf::from("demo.apk"),
            verified_integrity: true,
            trust_status: TrustStatus::DebugKey,
            signer: None,
            timestamp: None,
            diagnostics: vec!["debug key".into()],
        };
        let val: serde_json::Value = serde_json::to_value(&report).unwrap();
        assert_eq!(val["artifact_path"], "demo.apk");
        assert_eq!(val["verified_integrity"], true);
        assert_eq!(val["trust_status"], "debug_key");
        assert_eq!(val["diagnostics"][0], "debug key");
    }
}
