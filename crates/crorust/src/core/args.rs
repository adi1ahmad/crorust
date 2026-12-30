use super::target::{
    AppStore, AppleTargetEnv, LinuxLibcVariant, PackageFormat, SessionBuildTarget, TargetArch,
    TargetOpt, TargetPlatform,
};
use crate::cargo::CargoWorkspaceSession;
use crate::config::ManifestConfig;
use crate::devices::TargetDevice;
use anyhow::Result;
use clap::Parser;
use crorust_common::IdentityKeypair;
use std::path::{Path, PathBuf};

/// Top-level CLI arguments shared across `build`, `run`, `deploy`, and `debug` commands.
#[derive(Parser, Debug, Clone)]
pub struct ProjectBuildArguments {
    /// Cargo workspace, package, cache, and offline options.
    #[clap(flatten)]
    pub cargo: CargoPipelineArguments,
    /// Target platform, architecture, packaging format, and signing options.
    #[clap(flatten)]
    pub build_target: PlatformTargetArguments,

    /// Emit verbose diagnostic output and tool command lines.
    #[clap(long, short)]
    pub verbose: bool,
}

impl ProjectBuildArguments {
    /// Returns the target platform and signing arguments.
    pub fn build_target_args(&self) -> &PlatformTargetArguments {
        &self.build_target
    }

    /// Returns the Cargo workspace and cache arguments.
    pub fn cargo_args(&self) -> &CargoPipelineArguments {
        &self.cargo
    }
}

/// Cargo workspace selection, feature flags, cache scope, and offline options.
#[derive(Parser, Debug, Clone, Default)]
pub struct CargoPipelineArguments {
    /// Target specific package in a workspace
    #[clap(long, short = 'P', help_heading = "Cargo Compilation")]
    pub package: Option<String>,

    /// Target specific binary executable to compile
    #[clap(long, help_heading = "Cargo Compilation")]
    pub bin: Option<String>,

    /// Path to project directory or Cargo.toml
    #[clap(
        long,
        conflicts_with = "manifest_path",
        help_heading = "Cargo Compilation"
    )]
    pub project: Option<PathBuf>,

    /// Explicit path to Cargo.toml
    #[clap(long, conflicts_with = "project", help_heading = "Cargo Compilation")]
    pub manifest_path: Option<PathBuf>,

    /// Directory for all generated Cargo artifacts
    #[clap(long, help_heading = "Cargo Compilation")]
    pub target_dir: Option<PathBuf>,

    /// Run without accessing the network
    #[clap(long, help_heading = "Cargo Compilation")]
    pub offline: bool,

    /// Space or comma separated list of Cargo features to activate
    #[clap(long, short = 'F', help_heading = "Cargo Compilation")]
    pub features: Vec<String>,

    /// Do not activate the `default` feature of the package
    #[clap(long, help_heading = "Cargo Compilation")]
    pub no_default_features: bool,

    /// Force using project-local cache (`<project>`/.cache/crorust/)
    #[clap(
        long,
        conflicts_with = "global_cache",
        help_heading = "Toolchain Cache"
    )]
    pub project_cache: bool,

    /// Force using machine-wide global cache (~/.cache/crorust/)
    #[clap(
        long,
        conflicts_with = "project_cache",
        help_heading = "Toolchain Cache"
    )]
    pub global_cache: bool,

    /// Explicitly override toolchain cache directory destination
    #[clap(long, value_name = "PATH", help_heading = "Toolchain Cache")]
    pub cache_dir: Option<PathBuf>,

    /// Skip cryptographic hash verification when downloading precompiled platform SDKs
    #[clap(long, help_heading = "Toolchain Cache")]
    pub skip_artifact_verification: bool,
}

impl CargoPipelineArguments {
    /// Returns whether `--project-cache` was explicitly passed.
    pub fn project_cache(&self) -> bool {
        self.project_cache
    }

    /// Returns whether `--global-cache` was explicitly passed.
    pub fn global_cache(&self) -> bool {
        self.global_cache
    }

    /// Returns the explicit `--cache-dir` override, if any.
    pub fn cache_dir(&self) -> Option<&Path> {
        self.cache_dir.as_deref()
    }

    /// Returns whether SDK archive hash verification is skipped.
    pub fn skip_artifact_verification(&self) -> bool {
        self.skip_artifact_verification
    }

    /// Sets the target project path or `Cargo.toml`.
    pub fn set_project(&mut self, path: PathBuf) {
        self.project = Some(path);
    }

    /// Resolves these CLI arguments into a `CargoWorkspaceSession`.
    pub fn cargo(self) -> Result<CargoWorkspaceSession> {
        let effective_manifest_path = if let Some(proj) = self.project {
            if !proj.exists() {
                anyhow::bail!(
                    "specified --project path does not exist: {}",
                    proj.display()
                );
            }
            if proj.is_dir() {
                let candidate = proj.join("Cargo.toml");
                if !candidate.is_file() {
                    anyhow::bail!(
                        "specified project directory does not contain a Cargo.toml: {}",
                        proj.display()
                    );
                }
                Some(candidate)
            } else if proj.file_name() == Some(std::ffi::OsStr::new("Cargo.toml")) {
                Some(proj)
            } else {
                anyhow::bail!(
                    "--project file must be a Cargo.toml or directory, got: {}",
                    proj.display()
                );
            }
        } else {
            self.manifest_path
        };

        CargoWorkspaceSession::new(
            self.package.as_deref(),
            self.bin.as_deref(),
            self.features,
            self.no_default_features,
            effective_manifest_path,
            self.target_dir,
            self.offline,
        )
    }
}

/// Target platform, architecture, format, optimization, device, and signing CLI options.
#[derive(Parser, Debug, Clone, Default)]
pub struct PlatformTargetArguments {
    /// Build with debug profile (default)
    #[clap(
        long,
        conflicts_with = "release",
        help_heading = "Optimization & Build Mode"
    )]
    pub debug: bool,

    /// Build with release optimizations
    #[clap(
        long,
        short,
        conflicts_with = "debug",
        help_heading = "Optimization & Build Mode"
    )]
    pub release: bool,

    /// Target operating system: android, ios, linux, macos, windows, web
    #[clap(long, short = 'p', help_heading = "Target Platform & Architecture")]
    pub platform: Option<TargetPlatform>,

    /// Target architecture(s): arm64, x64 (repeatable for multi-arch builds)
    #[clap(
        long,
        short = 'a',
        requires = "platform",
        help_heading = "Target Platform & Architecture"
    )]
    pub arch: Vec<TargetArch>,

    /// Target Apple iOS Simulator runtime instead of physical device
    #[clap(long, help_heading = "Target Platform & Architecture")]
    pub simulator: bool,

    /// Target static Musl libc on Linux for fully self-contained portable binaries
    #[clap(long, help_heading = "Target Platform & Architecture")]
    pub musl: bool,

    /// Compression backend for Linux AppImage SquashFS generation (auto, system, pure-rust)
    #[clap(
        long,
        value_name = "BACKEND",
        help_heading = "Target Platform & Architecture"
    )]
    pub squashfs_backend: Option<crorust_linux::SquashfsBackend>,

    /// Automatically target the first detected connected physical or virtual device
    #[clap(
        long,
        short = '1',
        conflicts_with = "device",
        help_heading = "Target Device & Execution"
    )]
    pub first_device: bool,

    /// Target device identifier: adb:`<id>`, imd:`<udid>`, sim:`<udid>`, or host
    #[clap(
        long,
        conflicts_with = "store",
        help_heading = "Target Device & Execution"
    )]
    pub device: Option<String>,

    /// Package format override (apk, aab, appbundle, appdir, appimage, dmg, exe, ipa, msix, web)
    #[clap(
        long,
        conflicts_with = "store",
        help_heading = "Packaging & Code Signing"
    )]
    pub format: Option<PackageFormat>,

    /// Target store distribution pipeline
    #[clap(
        long,
        conflicts_with = "device",
        conflicts_with = "format",
        help_heading = "Packaging & Code Signing"
    )]
    pub store: Option<AppStore>,

    /// Path to cryptographic PEM certificate/key for signing packages
    #[clap(long, help_heading = "Packaging & Code Signing")]
    pub pem: Option<PathBuf>,

    /// Path to Apple mobileprovision provisioning profile for iOS signing
    #[clap(long, help_heading = "Packaging & Code Signing")]
    pub provisioning_profile: Option<PathBuf>,

    /// Path to Apple App Store Connect unified API key JSON for code-signing & notarization
    #[clap(long, help_heading = "Packaging & Code Signing")]
    pub api_key: Option<PathBuf>,

    /// RFC 3161 Time-Stamp Authority (TSA) URL for Windows Authenticode countersigning
    #[clap(long, value_name = "URL", help_heading = "Packaging & Code Signing")]
    pub timestamp_url: Option<String>,

    /// Path to an apksigner-compatible Proof-of-Rotation lineage file for Android APK Sig v3/v3.1 key rotation
    #[clap(long, value_name = "PATH", help_heading = "Packaging & Code Signing")]
    pub lineage: Option<PathBuf>,

    /// Path to original pre-rotation PEM signer for Android v2/v3.0 blocks during key rotation
    #[clap(long, value_name = "PATH", help_heading = "Packaging & Code Signing")]
    pub legacy_v2_signer: Option<PathBuf>,

    /// Android APK Signature Scheme selection (auto, v2-v3, v1-v2-v3, v3-only, v2-only)
    #[clap(long, value_name = "SCHEME", help_heading = "Packaging & Code Signing")]
    pub signing_scheme: Option<crate::config::AndroidSigningSchemeConfig>,

    /// Minimum Android API level for applying rotated signer via v3.1 (28 or >= 33; default: 33)
    #[clap(long, value_name = "API", help_heading = "Packaging & Code Signing")]
    pub rotation_min_sdk: Option<u32>,

    /// Prefer RSA-PSS (0x0101 / 0x0102) over RSA-PKCS#1 v1.5 (0x0103) for Android APK v2/v3 blocks
    #[clap(
        long,
        default_value = "false",
        help_heading = "Packaging & Code Signing"
    )]
    pub rsa_pss: bool,

    /// Opt-in to legacy Gradle project generation for Android builds (default: standalone)
    #[clap(
        long,
        default_value = "false",
        help_heading = "Packaging & Code Signing"
    )]
    pub gradle: bool,

    /// Allow packaging `--release` artifacts without a production signing identity (CLI-only; uses debug/ad-hoc signing)
    #[clap(
        long,
        default_value = "false",
        help_heading = "Packaging & Code Signing"
    )]
    pub allow_debug_signing: bool,
}

/// High-level CLI execution mode used to derive default profile and device behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuildMode {
    /// Compile and package artifacts only (`crorust build`).
    Build,
    /// Build and launch on a target device or host (`crorust run`).
    Run,
    /// Build in release mode and install onto a target device (`crorust deploy`).
    Deploy,
    /// Build with debug symbols and attach a debugger (`crorust debug`).
    Debug,
}

/// Controls whether argument/project resolution may perform side effects such as probing
/// connected USB/simulator devices or auto-provisioning `platform-tools`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolveMode {
    /// Zero-side-effect resolution (used by `--dry-run`): never invokes `adb`, `idevice_id`,
    /// or `simctl`, never downloads tools, and never creates cache directories.
    Pure,
    /// Live execution resolution: may probe connected devices and provision `platform-tools`.
    Live,
}

fn infer_platform_from_device_spec(spec: &str) -> Result<Option<TargetPlatform>> {
    let trimmed = spec.trim();
    match trimmed {
        "host" => Ok(Some(TargetPlatform::detect_host()?)),
        "android" => Ok(Some(TargetPlatform::Android)),
        "ios" => Ok(Some(TargetPlatform::Ios)),
        _ => {
            if let Some((prefix, _)) = trimmed.split_once(':') {
                match prefix {
                    "adb" | "android" => Ok(Some(TargetPlatform::Android)),
                    "imd" | "ios" | "apple" | "sim" | "simulator" => Ok(Some(TargetPlatform::Ios)),
                    "host" => Ok(Some(TargetPlatform::detect_host()?)),
                    other => anyhow::bail!("Unknown device backend protocol '{other}'"),
                }
            } else {
                Ok(None)
            }
        }
    }
}

impl PlatformTargetArguments {
    /// Returns the effective optimization profile for [`BuildMode::Build`].
    pub fn opt(&self) -> TargetOpt {
        self.opt_for_mode(BuildMode::Build)
    }

    /// Returns the effective optimization profile for `mode` and `--store`.
    pub fn opt_for_mode(&self, mode: BuildMode) -> TargetOpt {
        if self.debug {
            TargetOpt::Debug
        } else if self.release || mode == BuildMode::Deploy || self.store.is_some() {
            TargetOpt::Release
        } else {
            TargetOpt::Debug
        }
    }

    /// Returns the effective optimization profile for deploy vs. run context.
    pub fn opt_for_context(&self, is_deploy: bool) -> TargetOpt {
        let mode = if is_deploy {
            BuildMode::Deploy
        } else {
            BuildMode::Run
        };
        self.opt_for_mode(mode)
    }

    /// Resolves these flags against `config` using [`BuildMode::Build`].
    pub fn compile_build_target(self, config: &ManifestConfig) -> Result<SessionBuildTarget> {
        self.build_target_with_mode(config, BuildMode::Build)
    }

    /// Resolves these flags against `config` for deploy or run context.
    pub fn build_target_with_context(
        self,
        config: &ManifestConfig,
        is_deploy: bool,
    ) -> Result<SessionBuildTarget> {
        let mode = if is_deploy {
            BuildMode::Deploy
        } else {
            BuildMode::Run
        };
        self.build_target_with_mode(config, mode)
    }

    fn resolve_signing_key(&self) -> Result<Option<IdentityKeypair>> {
        if let Some(pem_path) = self.pem.as_ref() {
            anyhow::ensure!(
                pem_path.is_file(),
                "Specified cryptographic PEM file does not exist: {}",
                pem_path.display()
            );
            return Ok(Some(IdentityKeypair::load_from_pem_file(pem_path)?));
        }
        if let Ok(pem_env_content) = std::env::var("CRORUST_PEM") {
            let secret = zeroize::Zeroizing::new(pem_env_content);
            return Ok(Some(IdentityKeypair::new(&secret)?));
        }
        Ok(None)
    }

    fn resolve_target_device(
        &self,
        mode: BuildMode,
        store: Option<AppStore>,
        cache_dir: Option<&Path>,
        project_root: Option<&Path>,
        offline: bool,
        resolve_mode: ResolveMode,
    ) -> Result<Option<TargetDevice>> {
        if resolve_mode == ResolveMode::Pure {
            if let Some(dev_spec) = self.device.as_deref() {
                if let (Some(expected_platform), Some(inferred_platform)) =
                    (self.platform, infer_platform_from_device_spec(dev_spec)?)
                {
                    anyhow::ensure!(
                        inferred_platform == expected_platform,
                        "Specified device `{dev_spec}` targets {inferred_platform}, which conflicts with `--platform {expected_platform}`"
                    );
                }
                let trimmed = dev_spec.trim();
                if trimmed == "host" || trimmed.starts_with("host:") {
                    return Ok(Some(TargetDevice::local_host_device()));
                }
                return Ok(None);
            }
            if self.first_device {
                return Ok(None);
            }
            return match mode {
                BuildMode::Build if self.platform.is_none() && store.is_none() => {
                    Ok(Some(TargetDevice::local_host_device()))
                }
                _ => Ok(None),
            };
        }

        let detected_root;
        let effective_project_root = match project_root {
            Some(root) => Some(root),
            None => {
                detected_root = crate::commands::cache::detect_project_root(None);
                detected_root.as_deref()
            }
        };
        let cache_roots = crate::toolchain::host_discovery::ordered_cache_roots(
            cache_dir,
            effective_project_root,
            None,
        );
        let provision_root = match mode {
            BuildMode::Run | BuildMode::Deploy | BuildMode::Debug => cache_dir,
            BuildMode::Build => None,
        };

        if let Some(dev_spec) = self.device.as_deref() {
            let device = TargetDevice::parse_target_device_in(
                dev_spec,
                &cache_roots,
                provision_root,
                offline,
            )?;
            if let Some(expected_platform) = self.platform {
                let device_platform = device.platform()?;
                anyhow::ensure!(
                    device_platform == expected_platform,
                    "Specified device `{dev_spec}` targets {device_platform}, which conflicts with `--platform {expected_platform}`"
                );
            }
            return Ok(Some(device));
        }
        if self.first_device {
            return Ok(Some(TargetDevice::first_connected_in(
                self.platform,
                &cache_roots,
                provision_root,
                offline,
            )?));
        }
        match mode {
            BuildMode::Run | BuildMode::Deploy | BuildMode::Debug => {
                if self.platform == Some(TargetPlatform::Web) {
                    Ok(None)
                } else {
                    Ok(Some(TargetDevice::auto_select_in(
                        self.platform,
                        &cache_roots,
                        provision_root,
                        offline,
                    )?))
                }
            }
            BuildMode::Build => {
                if self.platform.is_none() && store.is_none() {
                    Ok(Some(TargetDevice::local_host_device()))
                } else {
                    Ok(None)
                }
            }
        }
    }

    fn resolve_deployment_platform(
        &self,
        store: Option<AppStore>,
        device: Option<&TargetDevice>,
    ) -> Result<TargetPlatform> {
        if let Some(target_os) = self.platform {
            return Ok(target_os);
        }
        if let Some(target_store) = store {
            return match target_store {
                AppStore::Apple => anyhow::bail!(
                    "Targeting Apple App Store requires explicit platform flag (-p/--platform)"
                ),
                AppStore::Microsoft => Ok(TargetPlatform::Windows),
                AppStore::Play => Ok(TargetPlatform::Android),
                AppStore::Sideload => anyhow::bail!(
                    "Direct Sideload distribution requires explicit platform flag (-p/--platform)"
                ),
            };
        }
        if let Some(connected_dev) = device {
            return connected_dev.platform();
        }
        if let Some(dev_spec) = self.device.as_deref() {
            if let Some(inferred) = infer_platform_from_device_spec(dev_spec)? {
                return Ok(inferred);
            }
        }
        TargetPlatform::detect_host()
    }

    fn resolve_target_architectures(
        &self,
        platform: TargetPlatform,
        store: Option<AppStore>,
        device: Option<&TargetDevice>,
    ) -> Result<Vec<TargetArch>> {
        if !self.arch.is_empty() {
            let mut deduped = Vec::new();
            for &arch in &self.arch {
                if !deduped.contains(&arch) {
                    deduped.push(arch);
                }
            }
            return Ok(deduped);
        }
        if platform == TargetPlatform::Web {
            return Ok(vec![TargetArch::X64]);
        }
        if let Some(target_store) = store {
            return match target_store {
                AppStore::Apple => match platform {
                    TargetPlatform::Ios | TargetPlatform::Macos => Ok(vec![TargetArch::Arm64]),
                    _ => Ok(vec![TargetArch::Arm64]),
                },
                AppStore::Microsoft => Ok(vec![TargetArch::X64]),
                AppStore::Play => Ok(vec![TargetArch::Arm64]),
                AppStore::Sideload => anyhow::bail!(
                    "Sideload packaging requires explicit target architecture (-a/--arch)"
                ),
            };
        }
        if let Some(connected_dev) = device {
            return Ok(vec![connected_dev.arch()?]);
        }
        if platform == TargetPlatform::Ios && !self.simulator {
            return Ok(vec![TargetArch::Arm64]);
        }
        Ok(vec![TargetArch::detect_host()?])
    }

    fn resolve_packaging_container(
        &self,
        config: &ManifestConfig,
        platform: TargetPlatform,
        opt: TargetOpt,
        store: Option<AppStore>,
        apple_env: Option<AppleTargetEnv>,
    ) -> PackageFormat {
        if let Some(explicit_format) = self.format {
            return explicit_format;
        }
        if let Some(target_store) = store {
            match target_store {
                AppStore::Play => return PackageFormat::Aab,
                AppStore::Microsoft => return PackageFormat::Msix,
                _ => {}
            }
        }
        // `xcrun simctl install` installs `.app` bundles, never `.ipa` archives,
        // even when running `crorust deploy` in release mode.
        if platform == TargetPlatform::Ios && apple_env == Some(AppleTargetEnv::Simulator) {
            return PackageFormat::Appbundle;
        }
        let user_wants_gradle = self.gradle || config.android_platform_config().use_gradle();
        PackageFormat::default_for_platform(platform, opt, user_wants_gradle)
    }

    fn resolve_apple_profile(&self) -> Result<Option<Vec<u8>>> {
        if let Some(profile_path) = self.provisioning_profile.as_ref() {
            anyhow::ensure!(
                profile_path.is_file(),
                "Provisioning profile does not exist on disk: {}",
                profile_path.display()
            );
            return Ok(Some(std::fs::read(profile_path)?));
        }
        if let Ok(mut encoded) = std::env::var("CRORUST_PROVISIONING_PROFILE") {
            use base64::prelude::*;
            encoded.retain(|ch| !ch.is_whitespace());
            return Ok(Some(BASE64_STANDARD.decode(&encoded)?));
        }
        Ok(None)
    }

    fn resolve_apple_environment(
        &self,
        platform: TargetPlatform,
        device: Option<&TargetDevice>,
        config: &ManifestConfig,
        resolved_archs: &[TargetArch],
    ) -> Option<AppleTargetEnv> {
        let is_sim_device = matches!(
            device,
            Some(d) if matches!(d.backend, crate::devices::DeviceBackend::Simulator(_))
        ) || self.device.as_deref().is_some_and(|s| {
            let trimmed = s.trim();
            trimmed.starts_with("sim:") || trimmed.starts_with("simulator:")
        });
        let manifest_sim = config.ios_platform_config().simulator.unwrap_or(false);
        let explicit_x64 = !self.arch.is_empty() && resolved_archs.contains(&TargetArch::X64);
        if self.simulator
            || (platform == TargetPlatform::Ios && manifest_sim)
            || is_sim_device
            || (platform == TargetPlatform::Ios && explicit_x64)
        {
            Some(AppleTargetEnv::Simulator)
        } else if platform == TargetPlatform::Ios {
            Some(AppleTargetEnv::Device)
        } else {
            None
        }
    }

    fn resolve_linux_standard_library(
        &self,
        platform: TargetPlatform,
        config: &ManifestConfig,
    ) -> Option<LinuxLibcVariant> {
        if self.musl {
            Some(LinuxLibcVariant::Musl)
        } else if platform == TargetPlatform::Linux {
            Some(
                config
                    .linux_platform_config()
                    .libc
                    .unwrap_or(LinuxLibcVariant::Gnu),
            )
        } else {
            None
        }
    }

    /// Resolves these flags against `config` and `mode` using live device discovery.
    pub fn build_target_with_mode(
        self,
        config: &ManifestConfig,
        mode: BuildMode,
    ) -> Result<SessionBuildTarget> {
        self.build_target_with_mode_and_cache(config, mode, None, false)
    }

    /// Resolves these flags with an explicit cache directory and offline flag.
    pub fn build_target_with_mode_and_cache(
        self,
        config: &ManifestConfig,
        mode: BuildMode,
        cache_dir: Option<&Path>,
        offline: bool,
    ) -> Result<SessionBuildTarget> {
        self.build_target_with_options(config, mode, cache_dir, None, offline, ResolveMode::Live)
    }

    /// Resolves these flags with full control over cache path, project root, offline mode, and side effects.
    pub fn build_target_with_options(
        self,
        config: &ManifestConfig,
        mode: BuildMode,
        cache_dir: Option<&Path>,
        project_root: Option<&Path>,
        offline: bool,
        resolve_mode: ResolveMode,
    ) -> Result<SessionBuildTarget> {
        let opt = self.opt_for_mode(mode);
        let store = self.store;
        let signer = self.resolve_signing_key()?;
        let device = self.resolve_target_device(
            mode,
            store,
            cache_dir,
            project_root,
            offline,
            resolve_mode,
        )?;
        let platform = self.resolve_deployment_platform(store, device.as_ref())?;
        let archs = self.resolve_target_architectures(platform, store, device.as_ref())?;
        anyhow::ensure!(
            archs.len() <= 1 || mode == BuildMode::Build,
            "Multiple target architectures ({}) are only supported with `crorust build`.",
            archs.iter()
                .map(|a| a.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        );
        let apple_env =
            self.resolve_apple_environment(platform, device.as_ref(), config, &archs);
        let format = self.resolve_packaging_container(config, platform, opt, store, apple_env);
        validate_target_plan(platform, format, store, apple_env, &archs)?;
        if platform == TargetPlatform::Linux
            && format == PackageFormat::Appimage
            && config.linux_platform_config().compression
                == Some(crorust_linux::SquashfsCompression::Xz)
        {
            anyhow::bail!(
                "SquashFS XZ compression (`[linux] compression = \"xz\"`) is not supported by the pure-Rust FUSE-free AppImage runtime; use `\"gzip\"` (the default)."
            );
        }
        let android_gradle = self.gradle || config.android_platform_config().use_gradle();
        let provisioning_profile = self.resolve_apple_profile()?;
        let linux_libc = self.resolve_linux_standard_library(platform, config);
        let squashfs_backend = self
            .squashfs_backend
            .or(config.linux_platform_config().squashfs_backend);
        let api_key = self.api_key;
        let timestamp_url = self
            .timestamp_url
            .or_else(|| config.windows_platform_config().timestamp_url.clone());
        let android_signing_cfg = config.android_platform_config().signing.as_ref();
        let android_lineage_path = self
            .lineage
            .or_else(|| android_signing_cfg.and_then(|s| s.lineage_path.clone()));
        let android_legacy_v2_signer_path = self
            .legacy_v2_signer
            .or_else(|| android_signing_cfg.and_then(|s| s.legacy_v2_key_path.clone()));
        let android_signing_scheme = self
            .signing_scheme
            .or_else(|| android_signing_cfg.and_then(|s| s.signing_scheme));
        let android_rsa_pss =
            self.rsa_pss || android_signing_cfg.and_then(|s| s.rsa_pss).unwrap_or(false);
        let android_rotation_min_sdk = self
            .rotation_min_sdk
            .or_else(|| android_signing_cfg.and_then(|s| s.rotation_min_sdk));
        let allow_debug_signing = self.allow_debug_signing;

        Ok(SessionBuildTarget {
            opt,
            platform,
            archs,
            format,
            apple_env,
            linux_libc,
            squashfs_backend,
            device,
            store,
            signer,
            provisioning_profile,
            api_key,
            timestamp_url,
            android_gradle,
            android_lineage_path,
            android_legacy_v2_signer_path,
            android_signing_scheme,
            android_rsa_pss,
            android_rotation_min_sdk,
            allow_debug_signing,
        })
    }
}

fn validate_target_plan(
    platform: TargetPlatform,
    format: PackageFormat,
    store: Option<AppStore>,
    apple_env: Option<AppleTargetEnv>,
    archs: &[TargetArch],
) -> Result<()> {
    // 1. Validate store <-> platform compatibility. `Sideload` is a direct
    // distribution mode rather than a store, so it is valid on every platform.
    if let Some(s) = store {
        let valid_store = match s {
            AppStore::Play => platform == TargetPlatform::Android,
            AppStore::Apple => matches!(platform, TargetPlatform::Ios | TargetPlatform::Macos),
            AppStore::Microsoft => platform == TargetPlatform::Windows,
            AppStore::Sideload => true,
        };
        anyhow::ensure!(
            valid_store,
            "Store `{s}` is not compatible with target platform `{platform}`"
        );
    }

    // 2. Validate format <-> platform (+ iOS simulator) compatibility.
    let valid_format = match platform {
        TargetPlatform::Android => matches!(format, PackageFormat::Apk | PackageFormat::Aab),
        TargetPlatform::Ios => {
            if apple_env == Some(AppleTargetEnv::Simulator) {
                format == PackageFormat::Appbundle
            } else {
                matches!(format, PackageFormat::Appbundle | PackageFormat::Ipa)
            }
        }
        TargetPlatform::Macos => matches!(format, PackageFormat::Appbundle | PackageFormat::Dmg),
        TargetPlatform::Windows => matches!(format, PackageFormat::Exe | PackageFormat::Msix),
        TargetPlatform::Linux => matches!(format, PackageFormat::Appdir | PackageFormat::Appimage),
        TargetPlatform::Web => format == PackageFormat::Web,
    };
    anyhow::ensure!(
        valid_format,
        "Package format `{format}` is not supported for target platform `{platform}`{}",
        if apple_env == Some(AppleTargetEnv::Simulator) {
            " (iOS Simulator only supports `appbundle`)"
        } else {
            ""
        }
    );

    // 3. Reject multi-arch iOS builds (macOS supports pure-Rust Universal Mach-O assembly via lipo).
    if platform == TargetPlatform::Ios && archs.len() > 1 {
        anyhow::bail!(
            "Multiple {platform} architectures ({archs:?}) were requested, but universal iOS builds are not supported. \
             Pass `-a arm64` or `-a x64` to select a single architecture explicitly."
        );
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_debug_mode_resolves_device_and_debug_opt() -> Result<()> {
        let host_platform = TargetPlatform::detect_host()
            .expect("host platform must be detectable on supported CI/dev hosts");
        let args = PlatformTargetArguments {
            platform: Some(host_platform),
            device: Some("host".to_string()),
            ..Default::default()
        };
        assert_eq!(args.opt_for_mode(BuildMode::Debug), TargetOpt::Debug);
        let config = ManifestConfig::default();
        let target = args.build_target_with_mode(&config, BuildMode::Debug)?;
        assert_eq!(target.optimization_profile(), TargetOpt::Debug);
        assert_eq!(target.target_platform(), host_platform);
        assert!(
            target.device.is_some(),
            "BuildMode::Debug should resolve the specified target device"
        );
        Ok(())
    }

    #[test]
    fn test_debug_mode_rejects_mismatched_host_device_platform() {
        let args = PlatformTargetArguments {
            platform: Some(TargetPlatform::Android),
            device: Some("host".to_string()),
            ..Default::default()
        };
        let config = ManifestConfig::default();
        let err = args
            .build_target_with_mode(&config, BuildMode::Debug)
            .expect_err("host device must conflict with --platform android");
        let msg = err.to_string();
        assert!(
            msg.contains("conflicts with `--platform android`"),
            "unexpected error message: {msg}"
        );
    }

    #[test]
    fn test_sim_device_spec_selects_ios_simulator_env() -> Result<()> {
        let sim_device = crate::devices::TargetDevice {
            id: "11111111-2222-3333-4444-555555555555".to_string(),
            backend: crate::devices::DeviceBackend::Simulator(crate::devices::AppleSimulator {
                udid: "11111111-2222-3333-4444-555555555555".to_string(),
                name: "iPhone 16 Pro".to_string(),
                state: "Booted".to_string(),
            }),
        };
        let args = PlatformTargetArguments::default();
        let config = ManifestConfig::default();
        let platform = args.resolve_deployment_platform(None, Some(&sim_device))?;
        assert_eq!(platform, TargetPlatform::Ios);
        assert_eq!(
            args.resolve_apple_environment(platform, Some(&sim_device), &config, &[]),
            Some(AppleTargetEnv::Simulator)
        );
        Ok(())
    }

    #[test]
    fn test_store_microsoft_maps_to_msix_and_apple_ios_store_arm64_only() -> Result<()> {
        let config = ManifestConfig::default();

        let ms_args = PlatformTargetArguments {
            store: Some(AppStore::Microsoft),
            ..Default::default()
        };
        let ms_target = ms_args.build_target_with_mode(&config, BuildMode::Build)?;
        assert_eq!(ms_target.target_platform(), TargetPlatform::Windows);
        assert_eq!(ms_target.package_format(), PackageFormat::Msix);

        let ios_store_args = PlatformTargetArguments {
            platform: Some(TargetPlatform::Ios),
            store: Some(AppStore::Apple),
            ..Default::default()
        };
        let ios_target = ios_store_args.build_target_with_mode(&config, BuildMode::Build)?;
        assert_eq!(ios_target.target_architectures(), &[TargetArch::Arm64]);
        assert_eq!(ios_target.package_format(), PackageFormat::Ipa);

        let macos_multiarch_store_args = PlatformTargetArguments {
            platform: Some(TargetPlatform::Macos),
            store: Some(AppStore::Apple),
            arch: vec![TargetArch::X64, TargetArch::Arm64],
            ..Default::default()
        };
        let macos_multiarch_target = macos_multiarch_store_args
            .build_target_with_mode(&config, BuildMode::Build)
            .expect("macOS multi-arch Apple store builds now support universal fat Mach-O");
        assert_eq!(
            macos_multiarch_target.target_architectures(),
            &[TargetArch::X64, TargetArch::Arm64]
        );

        let macos_store_args = PlatformTargetArguments {
            platform: Some(TargetPlatform::Macos),
            store: Some(AppStore::Apple),
            arch: vec![TargetArch::Arm64],
            ..Default::default()
        };
        let macos_target = macos_store_args.build_target_with_mode(&config, BuildMode::Build)?;
        assert_eq!(macos_target.target_architectures(), &[TargetArch::Arm64]);
        assert_eq!(macos_target.package_format(), PackageFormat::Dmg);
        Ok(())
    }

    #[test]
    fn test_ios_simulator_deploy_resolves_appbundle_not_ipa() {
        let config = ManifestConfig::default();
        let args = PlatformTargetArguments::default();

        assert_eq!(
            args.resolve_packaging_container(
                &config,
                TargetPlatform::Ios,
                TargetOpt::Release,
                None,
                Some(AppleTargetEnv::Simulator),
            ),
            PackageFormat::Appbundle
        );
        assert_eq!(
            args.resolve_packaging_container(
                &config,
                TargetPlatform::Ios,
                TargetOpt::Release,
                None,
                Some(AppleTargetEnv::Device),
            ),
            PackageFormat::Ipa
        );
    }

    #[test]
    fn test_validate_target_plan_accepts_supported_platform_format_pairs() {
        let valid_cases = [
            (TargetPlatform::Android, PackageFormat::Apk, None, None),
            (TargetPlatform::Android, PackageFormat::Aab, None, None),
            (
                TargetPlatform::Ios,
                PackageFormat::Ipa,
                None,
                Some(AppleTargetEnv::Device),
            ),
            (
                TargetPlatform::Ios,
                PackageFormat::Appbundle,
                None,
                Some(AppleTargetEnv::Simulator),
            ),
            (TargetPlatform::Macos, PackageFormat::Dmg, None, None),
            (TargetPlatform::Windows, PackageFormat::Exe, None, None),
            (TargetPlatform::Windows, PackageFormat::Msix, None, None),
            (TargetPlatform::Linux, PackageFormat::Appdir, None, None),
            (TargetPlatform::Linux, PackageFormat::Appimage, None, None),
            (TargetPlatform::Web, PackageFormat::Web, None, None),
            (
                TargetPlatform::Android,
                PackageFormat::Apk,
                Some(AppStore::Play),
                None,
            ),
            (
                TargetPlatform::Ios,
                PackageFormat::Ipa,
                Some(AppStore::Apple),
                Some(AppleTargetEnv::Device),
            ),
            (
                TargetPlatform::Windows,
                PackageFormat::Msix,
                Some(AppStore::Microsoft),
                None,
            ),
            // Sideload is a direct distribution mode, not a platform-specific store.
            (
                TargetPlatform::Macos,
                PackageFormat::Dmg,
                Some(AppStore::Sideload),
                None,
            ),
        ];

        for (platform, format, store, apple_env) in valid_cases {
            validate_target_plan(platform, format, store, apple_env, &[TargetArch::X64])
                .unwrap_or_else(|err| {
                    panic!(
                        "expected {platform}/{format}/store={store:?}/apple_env={apple_env:?} to be valid, got: {err}"
                    )
                });
        }
    }

    #[test]
    fn test_validate_target_plan_rejects_unsupported_combinations() {
        let invalid_cases = [
            (
                TargetPlatform::Android,
                PackageFormat::Msix,
                None,
                None,
                vec![TargetArch::Arm64],
                "not supported for target platform",
            ),
            (
                TargetPlatform::Linux,
                PackageFormat::Aab,
                None,
                None,
                vec![TargetArch::X64],
                "not supported for target platform",
            ),
            (
                TargetPlatform::Ios,
                PackageFormat::Ipa,
                None,
                Some(AppleTargetEnv::Simulator),
                vec![TargetArch::Arm64],
                "iOS Simulator only supports `appbundle`",
            ),
            (
                TargetPlatform::Windows,
                PackageFormat::Dmg,
                None,
                None,
                vec![TargetArch::X64],
                "not supported for target platform",
            ),
            (
                TargetPlatform::Linux,
                PackageFormat::Appimage,
                Some(AppStore::Play),
                None,
                vec![TargetArch::X64],
                "is not compatible with target platform",
            ),
            (
                TargetPlatform::Ios,
                PackageFormat::Appbundle,
                None,
                None,
                vec![TargetArch::Arm64, TargetArch::X64],
                "universal iOS builds are not supported",
            ),
        ];

        for (platform, format, store, apple_env, archs, expected_fragment) in invalid_cases {
            let err = validate_target_plan(platform, format, store, apple_env, &archs)
                .expect_err("expected combination to be rejected");
            let msg = err.to_string();
            assert!(
                msg.contains(expected_fragment),
                "error for {platform}/{format}/store={store:?} should mention `{expected_fragment}`: {msg}"
            );
        }

        // macOS multi-arch is supported via pure-Rust Universal Mach-O (`lipo`).
        validate_target_plan(
            TargetPlatform::Macos,
            PackageFormat::Dmg,
            None,
            None,
            &[TargetArch::Arm64, TargetArch::X64],
        )
        .expect("macOS multi-arch DMG should be allowed");
    }

    #[test]
    fn test_cli_parses_multi_arch_linux_flags_and_rejects_xz() {
        let cli = <crate::cli::CliArguments as clap::Parser>::try_parse_from([
            "crorust", "build", "-p", "linux", "--format", "appimage", "-a", "x64", "-a", "arm64",
        ])
        .expect("multi-arch -a x64 -a arm64 must parse");
        let crate::cli::CliSubcommand::Build { args, .. } = cli.selected_command else {
            panic!("expected Build");
        };
        assert_eq!(args.build_target.arch, vec![TargetArch::X64, TargetArch::Arm64]);

        let cfg = ManifestConfig {
            linux: crate::config::LinuxPlatformConfig {
                compression: Some(crorust_linux::SquashfsCompression::Xz),
                ..Default::default()
            },
            ..Default::default()
        };
        let err = args
            .build_target
            .build_target_with_mode_and_cache(&cfg, BuildMode::Build, None, true)
            .expect_err("SquashfsCompression::Xz must be rejected pre-build");
        assert!(err.to_string().contains("XZ compression"));
    }

    #[test]
    fn test_arch05_apple_macos_store_defaults_to_arm64() {
        let args = PlatformTargetArguments {
            platform: Some(TargetPlatform::Macos),
            store: Some(AppStore::Apple),
            ..Default::default()
        };
        let arches = args
            .resolve_target_architectures(TargetPlatform::Macos, Some(AppStore::Apple), None)
            .expect("resolve target architectures");
        assert_eq!(arches, vec![TargetArch::Arm64]);
    }

    #[test]
    fn test_arch02_ios_omitted_arch_defaults_to_arm64_device() {
        let args = PlatformTargetArguments {
            platform: Some(TargetPlatform::Ios),
            ..Default::default()
        };
        let cfg = ManifestConfig::default();
        let target = args
            .clone()
            .build_target_with_mode(&cfg, BuildMode::Build)
            .expect("ios build target should resolve");
        assert_eq!(target.target_architectures(), &[TargetArch::Arm64]);
        assert_eq!(target.target_apple_env(), Some(AppleTargetEnv::Device));
        let sim_target = args
            .build_target_with_mode(
                &ManifestConfig {
                    ios: crate::config::IosPlatformConfig {
                        simulator: Some(true),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                BuildMode::Build,
            )
            .unwrap();
        let sim_plan = crate::core::plan::BuildPlan::from_parts(
            "demo".into(),
            &sim_target,
            PathBuf::from("/tmp/cache"),
            false,
        );
        assert_eq!(sim_plan.required_sdks, vec!["ios-simulator-sdk".to_string()]);
    }
}
