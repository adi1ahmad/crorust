pub mod android;
pub mod apple;
pub mod deliverable;
pub mod linux;
pub mod web;
pub mod windows;

pub use deliverable::{
    plan_deliverables, BuildWarning, CompiledArtifacts, Deliverable, DeliverableKind,
    PackagingReport, PackagingRequest, PlannedDeliverable,
};

use crate::core::env::SessionExecutionContext;
use crate::core::target::{PackageFormat, SessionBuildTarget, TargetOpt, TargetPlatform};
use crate::packaging_cache::{IncrementalDecision, PackagingStamp};
use anyhow::Result;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

pub(crate) type BoxedTsaTransport = Box<dyn FnMut(&[u8]) -> Result<Vec<u8>>>;

/// Builds an HTTP transport closure for RFC 3161 timestamping authorities (shared by Apple and Windows).
pub(crate) fn build_rfc3161_tsa_transport(
    url: &str,
    label: &str,
    offline: bool,
) -> Result<BoxedTsaTransport> {
    anyhow::ensure!(
        !offline,
        "Offline mode enabled: cannot contact RFC 3161 timestamp authority `{url}`"
    );
    let url = url.to_string();
    let label = label.to_string();
    let client = crate::core::services::BuildServices::shared_http_client()?;
    Ok(Box::new(move |req_der: &[u8]| -> Result<Vec<u8>> {
        let resp = crate::apple_notary::retry::send_with_retry(
            crate::apple_notary::retry::RetryPolicy::default(),
            &format!("{label} request to {url}"),
            || {
                client
                    .post(&url)
                    .timeout(std::time::Duration::from_secs(30))
                    .header("Content-Type", "application/timestamp-query")
                    .body(req_der.to_vec())
                    .send()
            },
        )?;
        anyhow::ensure!(
            resp.status().is_success(),
            "TSA `{url}` returned HTTP {}",
            resp.status()
        );
        crate::download::http::read_response_bytes_limited(resp, 1024 * 1024, &label)
    }))
}

/// Enforces `AGENTS.md` Invariant 14: `--release` distribution artifacts that require
/// cryptographic signing (`Apk`, `Aab`, `Msix`, `Ipa`, `Dmg`) must not
/// silently fall back to the publicly committed `debug.pem`, unsigned DMGs, or ad-hoc
/// bundles unless the user explicitly opts in via the CLI-only `--allow-debug-signing` flag.
pub fn enforce_release_signing_policy(target: &SessionBuildTarget) -> Result<()> {
    if target.optimization_profile() != TargetOpt::Release || target.allow_debug_signing() {
        return Ok(());
    }

    let format = target.package_format();
    let has_signer = target.target_signer().is_some();

    if let Some(signer) = target.target_signer() {
        anyhow::ensure!(
            !crorust_common::is_default_debug_cert_der(signer.leaf_certificate_der()),
            "Refusing to sign a `--release` {format} with the publicly committed built-in debug certificate.\n\
             Provide a production signing key via `--pem <PATH>` or `CRORUST_PEM`.\n\
             For local testing or unsigned CI smoke builds, pass `--allow-debug-signing`."
        );
    }

    match format {
        PackageFormat::Apk | PackageFormat::Aab => {
            anyhow::ensure!(
                has_signer,
                "Refusing to sign a `--release` Android {format} with the publicly committed built-in debug key.\n\
                 Provide a production signing key via `--pem <PATH>` or `CRORUST_PEM`.\n\
                 For local testing or unsigned CI smoke builds, pass `--allow-debug-signing`."
            );
        }
        PackageFormat::Msix => {
            anyhow::ensure!(
                has_signer,
                "Refusing to sign a `--release` Windows MSIX with the publicly committed built-in debug certificate.\n\
                 Provide a production Authenticode certificate/key via `--pem <PATH>` or `CRORUST_PEM`.\n\
                 For local testing or unsigned CI smoke builds, pass `--allow-debug-signing`."
            );
        }
        PackageFormat::Dmg => {
            anyhow::ensure!(
                has_signer,
                "Refusing to package an unsigned `--release` macOS DMG.\n\
                 Provide a Developer ID signing certificate/key via `--pem <PATH>` or `CRORUST_PEM`.\n\
                 For local testing or unsigned CI smoke builds, pass `--allow-debug-signing`."
            );
        }
        PackageFormat::Ipa => {
            anyhow::ensure!(
                has_signer,
                "Refusing to package an ad-hoc `--release` iOS IPA.\n\
                 Provide an Apple Distribution certificate/key via `--pem <PATH>` or `CRORUST_PEM` \
                 and a provisioning profile via `--provisioning-profile <PATH>` or `CRORUST_PROVISIONING_PROFILE`.\n\
                 For local testing or unsigned CI smoke builds, pass `--allow-debug-signing`."
            );
            anyhow::ensure!(
                target.apple_provisioning_profile().is_some(),
                "Refusing to package a `--release` iOS IPA without a mobileprovision profile.\n\
                 Provide `--provisioning-profile <PATH>` or `CRORUST_PROVISIONING_PROFILE`.\n\
                 For local testing or unsigned CI smoke builds, pass `--allow-debug-signing`."
            );
        }
        PackageFormat::Appdir
        | PackageFormat::Appimage
        | PackageFormat::Appbundle
        | PackageFormat::Exe
        | PackageFormat::Web => {}
    }

    Ok(())
}

/// Builds a canonical byte payload covering the merged `ManifestConfig` plus all
/// packaging-relevant CLI target options so `PackagingStamp` invalidates whenever
/// workspace-level config or CLI flags change.
#[cfg(test)]
pub(crate) fn compute_packaging_config_bytes(
    config: &crate::config::ManifestConfig,
    target: &SessionBuildTarget,
) -> Vec<u8> {
    compute_packaging_config_bytes_with_root(config, target, None, None, None)
}

pub(crate) fn compute_packaging_config_bytes_with_root(
    config: &crate::config::ManifestConfig,
    target: &SessionBuildTarget,
    project_root: Option<&Path>,
    app_name: Option<&str>,
    cargo_session: Option<&crate::cargo::CargoWorkspaceSession>,
) -> Vec<u8> {
    let mut hasher = Sha256::new();

    let manifest_bytes =
        serde_json::to_vec(config).unwrap_or_else(|_| format!("{config:?}").into_bytes());
    hasher.update((manifest_bytes.len() as u64).to_le_bytes());
    hasher.update(&manifest_bytes);

    let mut feed_str = |label: &str, val: &str| {
        hasher.update(label.as_bytes());
        hasher.update([0u8]);
        hasher.update((val.len() as u64).to_le_bytes());
        hasher.update(val.as_bytes());
    };

    feed_str("opt", &target.optimization_profile().to_string());
    feed_str("platform", &target.target_platform().to_string());
    feed_str("format", &target.package_format().to_string());
    for arch in target.target_architectures() {
        feed_str("arch", &arch.to_string());
    }
    if let Some(apple_env) = target.target_apple_env() {
        feed_str("apple_env", &apple_env.to_string());
    }
    if let Some(libc) = target.target_linux_libc() {
        feed_str("linux_libc", &libc.to_string());
    }
    if let Some(sq) = target.target_squashfs_backend() {
        feed_str("squashfs_backend", &format!("{sq:?}"));
    }
    if let Some(store) = target.target_store() {
        feed_str("store", &store.to_string());
    }
    feed_str(
        "allow_debug_signing",
        if target.allow_debug_signing() {
            "1"
        } else {
            "0"
        },
    );

    feed_str("crorust_pkg_version", env!("CARGO_PKG_VERSION"));
    if let Some(name) = app_name {
        feed_str("app_name", name);
    }
    if let Ok(sde) = std::env::var("SOURCE_DATE_EPOCH") {
        feed_str("source_date_epoch", &sde);
    }

    if let Some(signer) = target.target_signer() {
        let mut chain_hasher = Sha256::new();
        for der in signer.certificate_chain_der() {
            chain_hasher.update((der.len() as u64).to_le_bytes());
            chain_hasher.update(der);
        }
        let cert_digest = hex::encode(chain_hasher.finalize());
        feed_str("signer_cert_chain_sha256", &cert_digest);
    }
    if let Some(profile) = target.apple_provisioning_profile() {
        let profile_digest = hex::encode(Sha256::digest(profile));
        feed_str("provisioning_profile_sha256", &profile_digest);
    }
    let resolve_rel = |p: &Path| -> PathBuf {
        if p.is_absolute() {
            p.to_path_buf()
        } else if let Some(root) = project_root {
            root.join(p)
        } else {
            p.to_path_buf()
        }
    };
    if let Some(api_key) = target.apple_api_key() {
        let resolved = resolve_rel(api_key);
        let digest = crorust_common::hash_file_streaming(&resolved)
            .map(|(h, _)| h)
            .unwrap_or_else(|_| api_key.to_string_lossy().into_owned());
        feed_str("api_key", &digest);
    }
    if let Some(tsa) = target.windows_timestamp_url() {
        feed_str("timestamp_url", tsa);
    }
    feed_str(
        "android_gradle",
        if target.is_android_gradle_enabled() {
            "1"
        } else {
            "0"
        },
    );
    if let Some(lineage) = target.android_lineage_path() {
        let resolved = resolve_rel(lineage);
        let digest = crorust_common::hash_file_streaming(&resolved)
            .map(|(h, _)| h)
            .unwrap_or_else(|_| lineage.to_string_lossy().into_owned());
        feed_str("android_lineage", &digest);
    }
    if let Some(legacy) = target.android_legacy_v2_signer_path() {
        let resolved = resolve_rel(legacy);
        let digest = crorust_common::hash_file_streaming(&resolved)
            .map(|(h, _)| h)
            .unwrap_or_else(|_| legacy.to_string_lossy().into_owned());
        feed_str("android_legacy_v2_signer", &digest);
    }
    if let Some(scheme) = target.android_signing_scheme() {
        feed_str("android_signing_scheme", &format!("{scheme:?}"));
    }
    feed_str(
        "android_rsa_pss",
        if target.android_rsa_pss() { "1" } else { "0" },
    );
    if let Some(min_sdk) = target.android_rotation_min_sdk() {
        feed_str("android_rotation_min_sdk", &min_sdk.to_string());
    }
    if target.target_platform() == TargetPlatform::Linux {
        feed_str(
            "linux_preserve_squashfs",
            if std::env::var_os("CRORUST_PRESERVE_SQUASHFS").is_some() {
                "1"
            } else {
                "0"
            },
        );
    }

    if let Some(cargo) = cargo_session {
        feed_str(
            "cargo_no_default_features",
            if cargo.disable_default_features() {
                "1"
            } else {
                "0"
            },
        );
        let mut features = cargo.active_cargo_features().to_vec();
        features.sort();
        for feat in &features {
            feed_str("cargo_feature", feat);
        }
        feed_str("cargo_bin", cargo.selected_bin().unwrap_or(""));
    }

    hasher.finalize().to_vec()
}

#[cfg_attr(not(feature = "unstable-internals"), allow(dead_code))]
#[derive(Debug, Clone)]
pub struct PackagingContext {
    pub project_name: String,
    pub root_dir: PathBuf,
    pub platform_dir: PathBuf,
    pub cargo_dir: PathBuf,
    pub has_lib: bool,
    pub has_cdylib: bool,
    pub compiled_binaries: Vec<PathBuf>,
    pub compiled_cdylibs: Vec<PathBuf>,
    pub icon_path: Option<PathBuf>,
    pub is_release: bool,
    pub verbose: bool,
    pub offline: bool,
    pub config_bytes: Vec<u8>,
}

impl PackagingContext {
    pub fn from_env(
        env: &SessionExecutionContext,
        compiled_binaries: Vec<PathBuf>,
        compiled_cdylibs: Vec<PathBuf>,
    ) -> Self {
        let has_lib = env.has_lib();
        let has_cdylib = env.has_cdylib();

        let config_bytes = compute_packaging_config_bytes_with_root(
            env.manifest_config(),
            env.build_target(),
            Some(env.project_root_dir()),
            Some(env.app_name()),
            Some(env.cargo_session()),
        );

        Self {
            project_name: env.app_name().to_string(),
            root_dir: env.project_root_dir().to_path_buf(),
            platform_dir: env.target_platform_dir(),
            cargo_dir: env.build_directory().join("cargo"),
            has_lib,
            has_cdylib,
            compiled_binaries,
            compiled_cdylibs,
            icon_path: env.app_icon_path().map(Path::to_path_buf),
            is_release: env.build_target().optimization_profile() == TargetOpt::Release,
            verbose: env.is_verbose(),
            offline: env.is_offline(),
            config_bytes,
        }
    }
}

#[cfg_attr(not(feature = "unstable-internals"), allow(dead_code))]
#[derive(Debug, Clone)]
pub struct PendingStamp {
    pub path: PathBuf,
    pub stamp: PackagingStamp,
}

#[cfg_attr(not(feature = "unstable-internals"), allow(dead_code))]
#[derive(Debug, Clone)]
pub struct PackagingOutput {
    pub primary_artifact: PathBuf,

    pub auxiliary_artifacts: Vec<PathBuf>,

    pub verified: bool,

    pub report: PackagingReport,

    pub pending_stamps: Vec<PendingStamp>,
}

impl PackagingOutput {
    pub fn single(primary_artifact: PathBuf) -> Self {
        Self {
            primary_artifact,
            auxiliary_artifacts: Vec::new(),
            verified: false,
            report: PackagingReport::new(),
            pending_stamps: Vec::new(),
        }
    }

    pub fn with_pending_stamp(mut self, path: PathBuf, stamp: PackagingStamp) -> Self {
        self.pending_stamps.push(PendingStamp { path, stamp });
        self
    }

    pub fn with_auxiliary(mut self, aux: PathBuf) -> Self {
        self.auxiliary_artifacts.push(aux);
        self
    }

    pub fn with_report(mut self, report: PackagingReport) -> Self {
        self.report = report;
        self
    }

    pub fn with_deliverable(mut self, deliverable: Deliverable) -> Self {
        self.report.push_deliverable(deliverable);
        self
    }

    #[cfg_attr(not(feature = "unstable-internals"), allow(dead_code))]
    pub fn set_verified(mut self, verified: bool) -> Self {
        self.verified = verified;
        self
    }
}

pub trait PlatformPackager: Send + Sync {
    #[cfg_attr(not(feature = "unstable-internals"), allow(dead_code))]
    fn name(&self) -> &'static str;

    fn target_platform(&self) -> TargetPlatform;

    fn check_incremental(
        &self,
        env: &SessionExecutionContext,
        ctx: &PackagingContext,
    ) -> Result<(IncrementalDecision, PackagingStamp)>;

    fn package(
        &self,
        env: &SessionExecutionContext,
        ctx: &PackagingContext,
        decision: IncrementalDecision,
        stamp: PackagingStamp,
    ) -> Result<PackagingOutput>;

    fn package_with_request(
        &self,
        env: &SessionExecutionContext,
        ctx: &PackagingContext,
        decision: IncrementalDecision,
        stamp: PackagingStamp,
        _request: Option<&PackagingRequest<'_>>,
    ) -> Result<PackagingOutput> {
        self.package(env, ctx, decision, stamp)
    }

    /// Verifies every deliverable produced by [`PlatformPackager::package`]: the primary
    /// artifact and each auxiliary artifact (for example a `.dmg`/`.ipa` accompanying an
    /// `.app`). Packagers may override this when auxiliary verification needs more context,
    /// but the default checks all of them.
    fn verify_output(&self, output: &PackagingOutput) -> Result<()> {
        self.verify(&output.primary_artifact)?;
        for aux in &output.auxiliary_artifacts {
            self.verify(aux)?;
        }
        Ok(())
    }

    /// Re-verifies the previously packaged deliverable(s) when an incremental build decides to
    /// skip packaging (`IncrementalDecision::SkipAll`). Each packager derives its own primary
    /// (and auxiliary) artifact paths from `env`/`ctx` and runs the same structural verification
    /// as a fresh build so corrupted or truncated cached artifacts cannot silently pass.
    fn verify_cached_outputs(
        &self,
        env: &SessionExecutionContext,
        ctx: &PackagingContext,
    ) -> Result<()>;

    fn verify(&self, artifact: &Path) -> Result<()>;
}

pub struct PackagerRegistry {
    packagers: HashMap<TargetPlatform, Box<dyn PlatformPackager>>,
}

impl Default for PackagerRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl PackagerRegistry {
    pub fn new() -> Self {
        Self {
            packagers: HashMap::new(),
        }
    }

    pub fn register<P: PlatformPackager + 'static>(&mut self, packager: P) {
        self.packagers
            .insert(packager.target_platform(), Box::new(packager));
    }

    pub fn get(&self, platform: TargetPlatform) -> Result<&dyn PlatformPackager> {
        self.packagers
            .get(&platform)
            .map(|b| b.as_ref())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "No packager registered for platform '{platform}'. \
                     Ensure required platform feature is enabled in crorust."
                )
            })
    }

    pub fn standard() -> Self {
        let mut registry = Self::new();
        registry.register(linux::LinuxPackager::new());
        registry.register(android::AndroidPackager::new());
        registry.register(apple::MacosPackager::new());
        registry.register(apple::IosPackager::new());
        registry.register(windows::WindowsPackager::new());
        registry.register(web::WebPackager::new());
        registry
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::target::{AppleTargetEnv, TargetArch};

    /// Builds a minimal [`SessionExecutionContext`] backed by a disposable Cargo project so
    /// packager-level verification tests do not depend on the host workspace.
    pub(crate) fn test_session_env(
        project_root: &Path,
        platform: TargetPlatform,
        format: PackageFormat,
        app_name: &str,
        skip_artifact_verification: bool,
    ) -> SessionExecutionContext {
        let cargo_toml = project_root.join("Cargo.toml");
        if !cargo_toml.is_file() {
            std::fs::write(
                &cargo_toml,
                format!(
                    "[package]\nname = \"{app_name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"
                ),
            )
            .expect("write test Cargo.toml");
            std::fs::create_dir_all(project_root.join("src")).expect("create test src dir");
            std::fs::write(project_root.join("src").join("main.rs"), "fn main() {}\n")
                .expect("write test main.rs");
        }
        let cargo = crate::cargo::CargoWorkspaceSession::new(
            None,
            None,
            Vec::new(),
            false,
            Some(cargo_toml),
            Some(project_root.join("target")),
            true,
        )
        .expect("construct test Cargo workspace session");
        let build_target = SessionBuildTarget {
            opt: TargetOpt::Debug,
            platform,
            archs: vec![TargetArch::Arm64],
            format,
            apple_env: None,
            linux_libc: None,
            squashfs_backend: None,
            device: None,
            store: None,
            signer: None,
            provisioning_profile: None,
            api_key: None,
            timestamp_url: None,
            android_gradle: false,
            android_lineage_path: None,
            android_legacy_v2_signer_path: None,
            android_signing_scheme: None,
            android_rsa_pss: false,
            android_rotation_min_sdk: None,
            allow_debug_signing: false,
        };
        let cache_dir = project_root.join(".cache").join("crorust");
        let build_dir = project_root.join("target").join("crorust");
        let project = crate::core::plan::ResolvedProject {
            cargo,
            config: crate::config::ManifestConfig::default(),
            package_name: app_name.to_string(),
            app_name: app_name.to_string(),
            workspace_root: Some(project_root.to_path_buf()),
            package_root: project_root.to_path_buf(),
            target_dir: project_root.join("target"),
            has_bin: true,
            has_lib: false,
            has_cdylib: false,
            icon: None,
        };
        let plan = crate::core::plan::BuildPlan::from_resolved(
            &project,
            &build_target,
            cache_dir.clone(),
            true,
        );
        SessionExecutionContext {
            project,
            plan,
            build_target,
            build_dir,
            cache_dir,
            verbose: false,
            offline: true,
            skip_artifact_verification,
            #[cfg(test)]
            disable_host_sdk_discovery: true,
        }
    }

    struct VerificationRecordingPackager {
        verified: std::sync::Mutex<Vec<PathBuf>>,
        fail_on: Option<PathBuf>,
    }

    impl PlatformPackager for VerificationRecordingPackager {
        fn name(&self) -> &'static str {
            "verification-recording-test-packager"
        }

        fn target_platform(&self) -> TargetPlatform {
            TargetPlatform::Linux
        }

        fn check_incremental(
            &self,
            _env: &SessionExecutionContext,
            _ctx: &PackagingContext,
        ) -> Result<(IncrementalDecision, PackagingStamp)> {
            Ok((IncrementalDecision::FullRebuild, PackagingStamp::default()))
        }

        fn package(
            &self,
            _env: &SessionExecutionContext,
            _ctx: &PackagingContext,
            _decision: IncrementalDecision,
            _stamp: PackagingStamp,
        ) -> Result<PackagingOutput> {
            unreachable!("verify_output tests never package")
        }

        fn verify(&self, artifact: &Path) -> Result<()> {
            self.verified
                .lock()
                .expect("verification recorder lock")
                .push(artifact.to_path_buf());
            if self.fail_on.as_deref() == Some(artifact) {
                anyhow::bail!("simulated verification failure for {}", artifact.display());
            }
            Ok(())
        }

        fn verify_cached_outputs(
            &self,
            _env: &SessionExecutionContext,
            _ctx: &PackagingContext,
        ) -> Result<()> {
            unreachable!("verify_output tests never verify cached outputs")
        }
    }

    fn make_test_target(
        platform: TargetPlatform,
        format: PackageFormat,
        opt: TargetOpt,
    ) -> SessionBuildTarget {
        SessionBuildTarget {
            opt,
            platform,
            archs: vec![TargetArch::Arm64],
            format,
            apple_env: None,
            linux_libc: None,
            squashfs_backend: None,
            device: None,
            store: None,
            signer: None,
            provisioning_profile: None,
            api_key: None,
            timestamp_url: None,
            android_gradle: false,
            android_lineage_path: None,
            android_legacy_v2_signer_path: None,
            android_signing_scheme: None,
            android_rsa_pss: false,
            android_rotation_min_sdk: None,
            allow_debug_signing: false,
        }
    }

    #[test]
    fn test_release_signing_guard_blocks_unsigned_signed_formats() {
        for (platform, format) in [
            (TargetPlatform::Android, PackageFormat::Apk),
            (TargetPlatform::Android, PackageFormat::Aab),
            (TargetPlatform::Windows, PackageFormat::Msix),
            (TargetPlatform::Macos, PackageFormat::Dmg),
            (TargetPlatform::Ios, PackageFormat::Ipa),
        ] {
            let mut target = make_test_target(platform, format, TargetOpt::Release);
            assert!(
                enforce_release_signing_policy(&target).is_err(),
                "expected unsigned --release {format} to be rejected"
            );

            // Debug builds are always allowed without external signing keys.
            target.opt = TargetOpt::Debug;
            assert!(
                enforce_release_signing_policy(&target).is_ok(),
                "expected --debug {format} to be allowed"
            );

            // Explicit CLI-only --allow-debug-signing bypasses the guard.
            target.opt = TargetOpt::Release;
            target.allow_debug_signing = true;
            assert!(
                enforce_release_signing_policy(&target).is_ok(),
                "expected --release --allow-debug-signing {format} to be allowed"
            );
        }

        // IPA also requires a provisioning profile even when a non-debug signer is provided.
        let mut ipa_target =
            make_test_target(TargetPlatform::Ios, PackageFormat::Ipa, TargetOpt::Release);
        ipa_target.signer = Some(crorust_common::IdentityKeypair::test_ecdsa_p256_identity());
        assert!(
            enforce_release_signing_policy(&ipa_target).is_err(),
            "release IPA without provisioning profile must fail"
        );
        ipa_target.provisioning_profile = Some(b"dummy-profile".to_vec());
        assert!(enforce_release_signing_policy(&ipa_target).is_ok());

        // Unsigned formats on Release (Appdir, Appimage, Appbundle, Exe, Web) remain allowed.
        for (platform, format) in [
            (TargetPlatform::Linux, PackageFormat::Appdir),
            (TargetPlatform::Linux, PackageFormat::Appimage),
            (TargetPlatform::Macos, PackageFormat::Appbundle),
            (TargetPlatform::Ios, PackageFormat::Appbundle),
            (TargetPlatform::Windows, PackageFormat::Exe),
            (TargetPlatform::Web, PackageFormat::Web),
        ] {
            let target = make_test_target(platform, format, TargetOpt::Release);
            assert!(
                enforce_release_signing_policy(&target).is_ok(),
                "expected --release {format} to be allowed without signer"
            );
        }
    }

    #[test]
    fn test_verify_output_verifies_primary_and_every_auxiliary_artifact() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let primary = temp.path().join("demo.apk");
        let aux_one = temp.path().join("demo.aab");
        let aux_two = temp.path().join("demo.dmg");
        let output = PackagingOutput::single(primary.clone())
            .with_auxiliary(aux_one.clone())
            .with_auxiliary(aux_two.clone());

        let packager = VerificationRecordingPackager {
            verified: Default::default(),
            fail_on: None,
        };
        packager.verify_output(&output)?;
        assert_eq!(
            *packager.verified.lock().unwrap(),
            vec![primary.clone(), aux_one.clone(), aux_two.clone()],
            "verify_output must verify the primary artifact and every auxiliary artifact"
        );

        let failing = VerificationRecordingPackager {
            verified: Default::default(),
            fail_on: Some(aux_one.clone()),
        };
        let err = failing
            .verify_output(&output)
            .expect_err("an auxiliary verification failure must fail verify_output");
        assert!(
            err.to_string().contains("simulated verification failure"),
            "unexpected error: {err:#}"
        );
        assert_eq!(
            *failing.verified.lock().unwrap(),
            vec![primary, aux_one],
            "verification must stop at the failing auxiliary artifact"
        );
        Ok(())
    }

    #[test]
    fn test_compute_packaging_config_bytes_invalidates_on_manifest_and_cli_changes() {
        let mut cfg1 = crate::config::ManifestConfig::default();
        let mut target1 = make_test_target(
            TargetPlatform::Ios,
            PackageFormat::Appbundle,
            TargetOpt::Debug,
        );
        target1.apple_env = Some(AppleTargetEnv::Device);

        let base = compute_packaging_config_bytes(&cfg1, &target1);

        // Changing merged ManifestConfig invalidates stamp.
        cfg1.name = Some("RenamedApp".to_string());
        let after_manifest = compute_packaging_config_bytes(&cfg1, &target1);
        assert_ne!(base, after_manifest);

        // Changing AppleTargetEnv (Device -> Simulator) invalidates stamp.
        let mut target_sim = target1.clone();
        target_sim.apple_env = Some(AppleTargetEnv::Simulator);
        assert_ne!(
            after_manifest,
            compute_packaging_config_bytes(&cfg1, &target_sim)
        );

        // Adding a signer invalidates stamp.
        let mut target_signed = target1.clone();
        target_signed.signer = Some(crorust_common::IdentityKeypair::debug_identity().clone());
        assert_ne!(
            after_manifest,
            compute_packaging_config_bytes(&cfg1, &target_signed)
        );

        // Changing optimization profile invalidates stamp.
        let mut target_rel = target1.clone();
        target_rel.opt = TargetOpt::Release;
        assert_ne!(
            after_manifest,
            compute_packaging_config_bytes(&cfg1, &target_rel)
        );
    }

    #[test]
    fn test_enforce_release_signing_policy_rejects_debug_cert_and_allows_unsigned_appbundle_appimage() {
        let appbundle = make_test_target(
            TargetPlatform::Macos,
            PackageFormat::Appbundle,
            TargetOpt::Release,
        );
        assert!(enforce_release_signing_policy(&appbundle).is_ok());

        let ios_sim_appbundle = make_test_target(
            TargetPlatform::Ios,
            PackageFormat::Appbundle,
            TargetOpt::Release,
        );
        assert!(enforce_release_signing_policy(&ios_sim_appbundle).is_ok());

        let appimage = make_test_target(
            TargetPlatform::Linux,
            PackageFormat::Appimage,
            TargetOpt::Release,
        );
        assert!(enforce_release_signing_policy(&appimage).is_ok());

        // Passing DEFAULT_DEBUG_PEM explicitly via --pem must still be rejected in --release.
        let mut apk_with_debug =
            make_test_target(TargetPlatform::Android, PackageFormat::Apk, TargetOpt::Release);
        apk_with_debug.signer = Some(crorust_common::IdentityKeypair::debug_identity().clone());
        let err = enforce_release_signing_policy(&apk_with_debug)
            .expect_err("DEFAULT_DEBUG_PEM must be rejected in --release");
        assert!(err.to_string().contains("built-in debug certificate"));

        // Passing DEFAULT_DEBUG_PEM explicitly on Appimage in --release is also rejected unless opted in.
        let mut appimage_with_debug = make_test_target(
            TargetPlatform::Linux,
            PackageFormat::Appimage,
            TargetOpt::Release,
        );
        appimage_with_debug.signer = Some(crorust_common::IdentityKeypair::debug_identity().clone());
        assert!(enforce_release_signing_policy(&appimage_with_debug).is_err());

        // Explicit --allow-debug-signing permits it.
        apk_with_debug.allow_debug_signing = true;
        assert!(enforce_release_signing_policy(&apk_with_debug).is_ok());
        appimage_with_debug.allow_debug_signing = true;
        assert!(enforce_release_signing_policy(&appimage_with_debug).is_ok());
    }

    #[test]
    fn test_compute_packaging_config_bytes_invalidates_on_android_signing_flags_and_lineage() {
        let temp = tempfile::tempdir().unwrap();
        let lineage_path = temp.path().join("signing.lineage");
        std::fs::write(&lineage_path, b"lineage-v1").unwrap();

        let cfg = crate::config::ManifestConfig::default();
        let mut target = make_test_target(
            TargetPlatform::Android,
            PackageFormat::Apk,
            TargetOpt::Release,
        );
        target.android_lineage_path = Some(lineage_path.clone());

        let base = compute_packaging_config_bytes_with_root(&cfg, &target, Some(temp.path()), None, None);

        // Mutating --android-signing-scheme invalidates the stamp.
        let mut scheme_target = target.clone();
        scheme_target.android_signing_scheme =
            Some(crate::config::AndroidSigningSchemeConfig::V3Only);
        assert_ne!(
            base,
            compute_packaging_config_bytes_with_root(
                &cfg,
                &scheme_target,
                Some(temp.path()),
                None,
                None
            )
        );

        // Mutating --android-rsa-pss invalidates the stamp.
        let mut pss_target = target.clone();
        pss_target.android_rsa_pss = true;
        assert_ne!(
            base,
            compute_packaging_config_bytes_with_root(
                &cfg,
                &pss_target,
                Some(temp.path()),
                None,
                None
            )
        );

        // Mutating --android-rotation-min-sdk invalidates the stamp.
        let mut rot_target = target.clone();
        rot_target.android_rotation_min_sdk = Some(33);
        assert_ne!(
            base,
            compute_packaging_config_bytes_with_root(
                &cfg,
                &rot_target,
                Some(temp.path()),
                None,
                None
            )
        );

        // Mutating lineage file contents on disk invalidates the stamp.
        std::fs::write(&lineage_path, b"lineage-v2").unwrap();
        let after_lineage = compute_packaging_config_bytes_with_root(
            &cfg,
            &target,
            Some(temp.path()),
            None,
            None,
        );
        assert_ne!(base, after_lineage);
    }
}
