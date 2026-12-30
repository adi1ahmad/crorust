use super::args::{BuildMode, ProjectBuildArguments, ResolveMode};
use super::env::SessionExecutionContext;
use super::target::{
    AppStore, PackageFormat, SessionBuildTarget, TargetCompilationUnit, TargetOpt, TargetPlatform,
};
use crate::cargo::CargoWorkspaceSession;
use crate::config::ManifestConfig;
use anyhow::{Context, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// Non-secret summary of the resolved signing policy included in [`BuildPlan`].
#[non_exhaustive]
#[derive(Debug, Clone, Serialize)]
pub struct SigningPolicy {
    /// Signing mode label (e.g. `"release"`, `"debug-builtin"`, `"adhoc"`, `"unsigned"`).
    pub mode: String,
    /// Optional Android signature scheme override.
    pub scheme: Option<String>,
    /// Public SHA-256 fingerprint of the signing certificate (never private key material).
    pub cert_sha256: Option<String>,
    /// Whether `--allow-debug-signing` was explicitly enabled.
    pub allow_debug_signing: bool,
    /// Whether an Apple provisioning profile was supplied.
    pub has_provisioning_profile: bool,
}

impl SigningPolicy {
    /// Derives a non-secret [`SigningPolicy`] summary from `target`.
    pub fn from_build_target(target: &SessionBuildTarget) -> Self {
        let cert_sha256 = target
            .target_signer()
            .map(|s| hex::encode(Sha256::digest(s.leaf_certificate_der())));
        let has_provisioning_profile = target.apple_provisioning_profile().is_some();
        let allow_debug_signing = target.allow_debug_signing();
        let scheme = target.android_signing_scheme().map(|s| format!("{s:?}"));

        let mode = if target.target_signer().is_some() {
            if target.optimization_profile() == TargetOpt::Release {
                "release"
            } else {
                "debug-custom"
            }
        } else if matches!(
            target.target_platform(),
            TargetPlatform::Android | TargetPlatform::Windows
        ) && target.package_format() != PackageFormat::Exe
            && (target.optimization_profile() == TargetOpt::Debug || allow_debug_signing)
        {
            "debug-builtin"
        } else if matches!(
            target.target_platform(),
            TargetPlatform::Ios | TargetPlatform::Macos
        ) {
            "adhoc"
        } else {
            "unsigned"
        }
        .to_string();

        Self {
            mode,
            scheme,
            cert_sha256,
            allow_debug_signing,
            has_provisioning_profile,
        }
    }
}

/// Immutable, serializable description of a resolved build and packaging plan (ADR-0001).
#[non_exhaustive]
#[derive(Debug, Clone, Serialize)]
pub struct BuildPlan {
    /// Cargo package identifier.
    pub package_name: String,
    /// Target platform to compile and package for.
    pub platform: TargetPlatform,
    /// Output distribution package format.
    pub format: PackageFormat,
    /// Cargo optimization profile (`debug` or `release`).
    pub opt: TargetOpt,
    /// Distribution store profile (`sideload`, `play`, `apple`, `microsoft`).
    pub store: AppStore,
    /// Ordered list of compilation units (one per target architecture).
    pub compilation_units: Vec<TargetCompilationUnit>,
    /// Non-secret summary of the signing configuration.
    pub signing: SigningPolicy,
    /// Resolved toolchain cache directory path.
    pub cache_dir: PathBuf,
    /// Whether network access is disabled for this build.
    pub offline: bool,
    /// Names of SDK/tool bundles required by this build.
    pub required_sdks: Vec<String>,
    /// Planned output deliverable paths.
    pub planned_outputs: Vec<PathBuf>,
}

fn required_sdks_for_target(build_target: &SessionBuildTarget) -> Vec<String> {
    match build_target.target_platform() {
        TargetPlatform::Android => {
            let mut sdks = vec![
                "android-sdk".to_string(),
                "android-ndk".to_string(),
                "jdk-17".to_string(),
            ];
            if !build_target.is_android_gradle_enabled() {
                sdks.push("kotlinc".to_string());
                sdks.push("r8".to_string());
            }
            sdks
        }
        TargetPlatform::Windows => vec!["windows-sdk".to_string()],
        TargetPlatform::Macos => vec!["macos-sdk".to_string()],
        TargetPlatform::Ios => {
            let has_sim = build_target
                .iter_compile_targets()
                .any(|u| u.target_apple_env() == Some(crate::core::target::AppleTargetEnv::Simulator));
            let has_dev = build_target
                .iter_compile_targets()
                .any(|u| u.target_apple_env() != Some(crate::core::target::AppleTargetEnv::Simulator));
            let mut sdks = Vec::new();
            if has_dev {
                sdks.push("ios-sdk".to_string());
            }
            if has_sim {
                sdks.push("ios-simulator-sdk".to_string());
            }
            sdks
        }
        TargetPlatform::Linux => {
            let needs_musl = build_target
                .iter_compile_targets()
                .any(|u| u.rust_target_triple().is_ok_and(|t| t.contains("musl")));
            if needs_musl {
                vec!["linux-musl-sysroot".to_string()]
            } else {
                vec!["linux-sysroot".to_string()]
            }
        }
        TargetPlatform::Web => Vec::new(),
    }
}

impl BuildPlan {
    /// Constructs a [`BuildPlan`] from individual target parameters without planned outputs.
    pub fn from_parts(
        package_name: String,
        build_target: &SessionBuildTarget,
        cache_dir: PathBuf,
        offline: bool,
    ) -> Self {
        let platform = build_target.target_platform();
        Self {
            package_name,
            platform,
            format: build_target.package_format(),
            opt: build_target.optimization_profile(),
            store: build_target.target_store().unwrap_or(AppStore::Sideload),
            compilation_units: build_target.iter_compile_targets().collect(),
            signing: SigningPolicy::from_build_target(build_target),
            cache_dir,
            offline,
            required_sdks: required_sdks_for_target(build_target),
            planned_outputs: Vec::new(),
        }
    }

    /// Constructs a [`BuildPlan`] including computed deliverable output paths.
    pub fn from_resolved(
        project: &ResolvedProject,
        build_target: &SessionBuildTarget,
        cache_dir: PathBuf,
        offline: bool,
    ) -> Self {
        let mut plan = Self::from_parts(
            project.package_name.clone(),
            build_target,
            cache_dir,
            offline,
        );
        plan.planned_outputs =
            crate::packaging::deliverable::plan_deliverables(project, build_target)
                .into_iter()
                .map(|d| d.path)
                .collect();
        plan
    }

    /// Constructs a [`BuildPlan`] snapshot from an existing [`SessionExecutionContext`].
    pub fn from_env(env: &SessionExecutionContext) -> Self {
        Self::from_resolved(
            &env.project,
            env.build_target(),
            env.cache_directory().to_path_buf(),
            env.is_offline(),
        )
    }
}

/// Holds live secrets — NEVER derives Serialize or prints in logs.
#[derive(Default)]
pub struct SigningMaterial {
    pub identity: Option<crorust_common::IdentityKeypair>,
    pub provisioning_profile: Option<Vec<u8>>,
    pub apple_api_key_path: Option<PathBuf>,
}

impl SigningMaterial {
    pub fn from_build_target(target: &SessionBuildTarget) -> Self {
        Self {
            identity: target.target_signer().cloned(),
            provisioning_profile: target.apple_provisioning_profile().map(|b| b.to_vec()),
            apple_api_key_path: target.apple_api_key().map(Path::to_path_buf),
        }
    }
}

/// Resolved project metadata, single-pass harmonized `ManifestConfig`, and target
/// capability flags (`has_bin`, `has_lib`, `has_cdylib`).
#[non_exhaustive]
pub struct ResolvedProject {
    /// Resolved Cargo workspace session.
    pub(crate) cargo: CargoWorkspaceSession,
    /// Harmonized `manifest.toml` configuration.
    pub config: ManifestConfig,
    /// Cargo package identifier.
    pub package_name: String,
    /// Resolved application display name.
    pub app_name: String,
    /// Workspace root directory if part of a Cargo workspace.
    pub workspace_root: Option<PathBuf>,
    /// Package directory containing `Cargo.toml`.
    pub package_root: PathBuf,
    /// Cargo target directory path.
    pub target_dir: PathBuf,
    /// Whether the package defines a binary target.
    pub has_bin: bool,
    /// Whether the package defines a library target.
    pub has_lib: bool,
    /// Whether the package defines a `cdylib` target.
    pub has_cdylib: bool,
    /// Resolved application icon path, if available.
    pub icon: Option<PathBuf>,
}

impl ResolvedProject {
    /// Resolves the Cargo workspace, cache directory path (without creating directories on disk),
    /// target build configuration (in live mode), and harmonized `ManifestConfig`.
    pub fn from_args(
        args: &ProjectBuildArguments,
        mode: BuildMode,
    ) -> Result<(ResolvedProject, SessionBuildTarget, PathBuf, bool)> {
        Self::from_args_with_mode(args, mode, ResolveMode::Live)
    }

    /// Pure zero-side-effect resolution for `--dry-run`: skips USB/simulator device probing,
    /// never provisions `platform-tools`, and never creates cache directories on disk.
    pub fn from_args_pure(
        args: &ProjectBuildArguments,
        mode: BuildMode,
    ) -> Result<(ResolvedProject, SessionBuildTarget, PathBuf, bool)> {
        Self::from_args_with_mode(args, mode, ResolveMode::Pure)
    }

    /// Resolves project metadata and build target using an explicit [`ResolveMode`].
    pub fn from_args_with_mode(
        args: &ProjectBuildArguments,
        mode: BuildMode,
        resolve_mode: ResolveMode,
    ) -> Result<(ResolvedProject, SessionBuildTarget, PathBuf, bool)> {
        let cli_offline = args.cargo.offline;
        let mut cargo = args.cargo.clone().cargo()?;

        let raw_config = cargo.merged_manifest_config().clone();
        let offline = cli_offline || raw_config.toolchain.is_offline_enforced();

        let project_root = cargo
            .workspace_root_path()
            .unwrap_or_else(|| cargo.package_root_path());

        let cache_dir =
            SessionExecutionContext::resolve_cache_dir(project_root, &raw_config, &args.cargo);

        let build_target = args
            .build_target
            .clone()
            .build_target_with_options(
                &raw_config,
                mode,
                Some(&cache_dir),
                Some(project_root),
                offline,
                resolve_mode,
            )?;

        cargo.set_offline(offline);
        let resolved = Self::resolve_with_cargo(cargo, &build_target)?;
        Ok((resolved, build_target, cache_dir, offline))
    }

    /// Harmonizes `cargo`'s manifest config against `build_target` in a single pass.
    pub fn resolve_with_cargo(
        cargo: CargoWorkspaceSession,
        build_target: &SessionBuildTarget,
    ) -> Result<Self> {
        let package = cargo
            .package_manifest_data()
            .package
            .as_ref()
            .context("Cargo.toml is missing a [package] section")?;

        let mut config = cargo.merged_manifest_config().clone();
        let custom_lib_name = cargo
            .package_manifest_data()
            .lib
            .as_ref()
            .and_then(|l| l.name.as_deref());

        config.harmonize_with_cargo_package_for_target(
            package,
            custom_lib_name,
            cargo.workspace_manifest_data(),
            build_target.optimization_profile(),
            build_target.target_apple_env(),
            cargo.package_root_path(),
            cargo.workspace_root_path(),
        )?;

        let package_root = cargo.package_root_path().to_path_buf();
        let workspace_root = cargo.workspace_root_path().map(Path::to_path_buf);
        let target_dir = cargo.target_directory().to_path_buf();
        let package_name = package.name.clone();

        let app_name = if build_target.target_platform() == TargetPlatform::Android {
            package_name.clone()
        } else {
            cargo.selected_bin().unwrap_or(&package_name).to_string()
        };

        let bin_platform = build_target.target_platform() != TargetPlatform::Android;
        let has_bin = bin_platform
            && !crate::cargo::utils::discover_available_binaries(
                &package_root,
                cargo.package_manifest_data(),
            )?
            .is_empty();
        let has_lib = package_root.join("src").join("lib.rs").exists()
            || cargo.package_manifest_data().lib.is_some();
        let has_cdylib = cargo.package_manifest_data().has_cdylib();

        let icon = config
            .app_icon(build_target.target_platform())
            .map(|icon| package_root.join(icon));

        Ok(Self {
            cargo,
            config,
            package_name,
            app_name,
            workspace_root,
            package_root,
            target_dir,
            has_bin,
            has_lib,
            has_cdylib,
            icon,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cargo::CargoWorkspaceSession;
    use crate::core::target::TargetArch;
    use crorust_common::identity_keypair::DEFAULT_DEBUG_PEM;
    use crorust_common::IdentityKeypair;
    use tempfile::tempdir;

    #[test]
    fn test_build_plan_dry_run_json_contains_no_secrets() {
        let signer = IdentityKeypair::new(DEFAULT_DEBUG_PEM).expect("load debug pem");
        let build_target = SessionBuildTarget {
            opt: TargetOpt::Release,
            platform: TargetPlatform::Ios,
            archs: vec![TargetArch::Arm64],
            format: PackageFormat::Ipa,
            apple_env: Some(crate::core::target::AppleTargetEnv::Device),
            linux_libc: None,
            squashfs_backend: None,
            device: None,
            store: Some(AppStore::Apple),
            signer: Some(signer),
            provisioning_profile: Some(b"SECRET_PROVISIONING_PROFILE_BYTES".to_vec()),
            api_key: Some(PathBuf::from("/tmp/AuthKey_SECRET.p8")),
            timestamp_url: None,
            android_gradle: false,
            android_lineage_path: None,
            android_legacy_v2_signer_path: None,
            android_signing_scheme: None,
            android_rsa_pss: false,
            android_rotation_min_sdk: None,
            allow_debug_signing: false,
        };

        let _material = SigningMaterial::from_build_target(&build_target);
        let plan = BuildPlan::from_parts(
            "secret_test_app".to_string(),
            &build_target,
            PathBuf::from("/tmp/cache"),
            false,
        );

        let json = serde_json::to_string_pretty(&plan).expect("serialize BuildPlan to JSON");
        assert!(
            json.contains("\"cert_sha256\""),
            "BuildPlan JSON should expose public cert_sha256 fingerprint"
        );
        assert!(
            !json.contains("BEGIN PRIVATE KEY"),
            "BuildPlan JSON must NEVER contain private key PEM material"
        );
        assert!(
            !json.contains("SECRET_PROVISIONING_PROFILE_BYTES"),
            "BuildPlan JSON must NEVER contain provisioning profile bytes"
        );
        assert!(
            !json.contains("AuthKey_SECRET.p8"),
            "BuildPlan JSON must NEVER contain API key path"
        );
    }

    #[test]
    fn test_resolved_project_detects_custom_lib_path() {
        let tmp = tempdir().expect("tempdir");
        let root = tmp.path();
        std::fs::create_dir_all(root.join("src")).expect("create src");
        std::fs::write(
            root.join("Cargo.toml"),
            r#"[package]
name = "custom_lib_demo"
version = "0.1.0"
edition = "2021"

[lib]
path = "src/custom_lib.rs"
crate-type = ["cdylib", "rlib"]
"#,
        )
        .expect("write Cargo.toml");
        std::fs::write(root.join("src/custom_lib.rs"), "pub fn hello() {}\n")
            .expect("write custom_lib.rs");

        let cargo = CargoWorkspaceSession::new(
            None,
            None,
            Vec::new(),
            false,
            Some(root.join("Cargo.toml")),
            None,
            true,
        )
        .expect("load CargoWorkspaceSession");

        let build_target = SessionBuildTarget {
            opt: TargetOpt::Debug,
            platform: TargetPlatform::Android,
            archs: vec![TargetArch::Arm64],
            format: PackageFormat::Apk,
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

        let resolved =
            ResolvedProject::resolve_with_cargo(cargo, &build_target).expect("resolve project");
        assert!(
            resolved.has_lib,
            "ResolvedProject must detect [lib] path = \"src/custom_lib.rs\" even without src/lib.rs"
        );
        assert!(resolved.has_cdylib);
    }

    #[test]
    fn test_arch03_windows_exe_signing_policy_is_unsigned() {
        let target = SessionBuildTarget {
            platform: TargetPlatform::Windows,
            format: PackageFormat::Exe,
            opt: TargetOpt::Debug,
            archs: vec![TargetArch::X64],
            device: None,
            apple_env: None,
            linux_libc: None,
            squashfs_backend: None,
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
        let plan = BuildPlan::from_parts(
            "demo".to_string(),
            &target,
            PathBuf::from("/tmp/cache"),
            false,
        );
        assert_eq!(plan.signing.mode, "unsigned");
    }
}
