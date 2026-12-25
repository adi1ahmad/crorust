//! Unified toolchain facade for `crorust`.
//!
//! Consolidates tool catalog definitions, cache/host discovery, locked atomic
//! provisioning, and LLVM/sysroot environment wiring behind a single boundary.

pub mod catalog;
pub mod host_discovery;
pub mod linux_sys_deps;
pub mod locator;
pub mod provision;
pub mod wiring;

#[cfg_attr(not(feature = "unstable-internals"), allow(unused_imports))]
pub use crate::download::apple_catalog;
#[cfg_attr(not(feature = "unstable-internals"), allow(unused_imports))]
pub use crate::download::apple_discovery;
#[cfg_attr(not(feature = "unstable-internals"), allow(unused_imports))]
pub use crate::download::apple_pkg::{self, ApplePkgExtractor, CpioExtractor, YaaExtractor};
#[cfg_attr(not(feature = "unstable-internals"), allow(unused_imports))]
pub use crate::download::atomic::{atomic_rename_with_backoff, extract_atomic};
#[cfg_attr(not(feature = "unstable-internals"), allow(unused_imports))]
pub use crate::download::dynamic_platform;
#[cfg_attr(not(feature = "unstable-internals"), allow(unused_imports))]
pub use crate::download::env::{self, EnvSynthesizer};
pub use crate::download::fetcher::SdkToolchainFetcher;
#[cfg_attr(not(feature = "unstable-internals"), allow(unused_imports))]
pub use crate::download::http::{
    create_hardened_http_client, create_http_client_with_timeout, generate_unique_part_path,
    VerifiableDownload, DEFAULT_CONNECT_TIMEOUT, DEFAULT_READ_TIMEOUT,
};
#[cfg_attr(not(feature = "unstable-internals"), allow(unused_imports))]
pub use crate::download::manager::{self, unpack_tar_archive_with_strip, ToolManager};
pub use crate::download::xwin;
#[cfg_attr(not(feature = "unstable-internals"), allow(unused_imports))]
pub use catalog::{
    is_ndk_version_compatible, read_jdk_version, read_ndk_version, read_platform_tools_version,
    ArchiveKind, ExtractionPolicy, ToolArtifact, ToolCatalog, ToolCategory,
};
pub use locator::{ResolvedToolchainSdkPaths, ToolchainLocator};
pub use provision::ToolchainProvisioner;
pub use wiring::ToolchainWiring;

use crate::config::ToolchainConfig;
use crate::core::env::SessionExecutionContext;
use crate::core::services::BuildServices;
use crate::core::target::{TargetArch, TargetPlatform};
use anyhow::Result;
use reqwest::blocking::Client;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Unified, owned entry point for locating, verifying, provisioning, and wiring
/// cross-compilation toolchains and platform SDKs.
#[derive(Clone, Debug)]
pub struct ToolchainManager {
    cache_dir: PathBuf,
    host_triple: String,
    offline: bool,
    skip_artifact_verification: bool,
    toolchain_config: ToolchainConfig,
    http: Client,
    sdk_paths: Arc<Mutex<Option<ResolvedToolchainSdkPaths>>>,
}

impl ToolchainManager {
    /// Constructs an owned [`ToolchainManager`] from `env` using the shared HTTP client.
    pub fn new(env: &SessionExecutionContext) -> Result<Self> {
        let http = BuildServices::shared_http_client()?;
        Self::new_with_client(env, http)
    }

    /// Constructs an owned [`ToolchainManager`] from `env` and an existing [`Client`] without
    /// eagerly resolving SDKs for unrelated platforms.
    pub fn new_with_client(env: &SessionExecutionContext, http: Client) -> Result<Self> {
        let toolchain_config = env.manifest_config().toolchain().clone();
        let offline = env.is_offline() || toolchain_config.is_offline_enforced();
        Ok(Self {
            cache_dir: env.cache_directory().to_path_buf(),
            host_triple: env.cargo_session().host_triple().to_string(),
            offline,
            skip_artifact_verification: env.skip_artifact_verification(),
            toolchain_config,
            http,
            sdk_paths: Arc::new(Mutex::new(None)),
        })
    }

    fn resolve_sdk_paths_for(&self, env: &SessionExecutionContext) -> ResolvedToolchainSdkPaths {
        let mut guard = self.sdk_paths.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref cached) = *guard {
            return cached.clone();
        }
        let platform = env.build_target().target_platform();
        let mut paths = ResolvedToolchainSdkPaths {
            android_sdk: PathBuf::new(),
            android_ndk: PathBuf::new(),
            windows_sdk: PathBuf::new(),
            macos_sdk: PathBuf::new(),
            ios_device_sdk: PathBuf::new(),
            ios_simulator_sdk: PathBuf::new(),
            linux_sysroot_x64: PathBuf::new(),
            linux_sysroot_arm64: PathBuf::new(),
        };
        match platform {
            TargetPlatform::Android => {
                paths.android_sdk = env.resolve_android_sdk();
                paths.android_ndk = env.resolve_android_ndk();
            }
            TargetPlatform::Windows => {
                paths.windows_sdk = env.resolve_windows_sdk();
            }
            TargetPlatform::Macos => {
                paths.macos_sdk = env.resolve_macos_sdk();
            }
            TargetPlatform::Ios => {
                paths.ios_device_sdk = env.resolve_ios_sdk();
                paths.ios_simulator_sdk = env.resolve_ios_simulator_sdk();
            }
            TargetPlatform::Linux => {
                paths.linux_sysroot_x64 = env.linux_sysroot_for(TargetArch::X64);
                paths.linux_sysroot_arm64 = env.linux_sysroot_for(TargetArch::Arm64);
            }
            TargetPlatform::Web => {}
        }
        *guard = Some(paths.clone());
        paths
    }

    pub fn invalidate_sdk_cache(&self) {
        if let Ok(mut guard) = self.sdk_paths.lock() {
            *guard = None;
        }
    }

    pub fn cache_dir(&self) -> &Path {
        &self.cache_dir
    }

    pub fn host_triple(&self) -> &str {
        &self.host_triple
    }

    pub fn is_offline(&self) -> bool {
        self.offline
    }

    pub fn toolchain_config(&self) -> &ToolchainConfig {
        &self.toolchain_config
    }

    pub fn http_client(&self) -> &Client {
        &self.http
    }

    pub fn locator(&self) -> ToolchainLocator {
        let paths = self
            .sdk_paths
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .unwrap_or_else(|| ResolvedToolchainSdkPaths {
                android_sdk: self.cache_dir.join("Android.sdk"),
                android_ndk: self.cache_dir.join("tools").join(&self.host_triple).join("ndk"),
                windows_sdk: self.cache_dir.join("Windows.sdk"),
                macos_sdk: self.cache_dir.join("sysroots").join("MacOSX.sdk"),
                ios_device_sdk: self.cache_dir.join("sysroots").join("iPhoneOS.sdk"),
                ios_simulator_sdk: self.cache_dir.join("sysroots").join("iPhoneSimulator.sdk"),
                linux_sysroot_x64: self.cache_dir.join("sysroots").join("Linux.sysroot-x86_64"),
                linux_sysroot_arm64: self.cache_dir.join("sysroots").join("Linux.sysroot-aarch64"),
            });
        ToolchainLocator::new(
            self.cache_dir.clone(),
            self.host_triple.clone(),
            paths,
        )
    }

    pub fn provisioner(&self) -> ToolchainProvisioner {
        ToolchainProvisioner::new(
            self.cache_dir.clone(),
            self.host_triple.clone(),
            self.offline,
            self.skip_artifact_verification,
            self.toolchain_config.clone(),
            self.http.clone(),
        )
    }

    pub fn wiring(&self) -> ToolchainWiring {
        ToolchainWiring::new(self.locator().sdk_paths().clone())
    }

    /// Ensures a single catalog tool artifact is installed and returns its directory.
    pub fn ensure_tool(&self, artifact: &ToolArtifact) -> Result<PathBuf> {
        self.provisioner().ensure_tool(artifact)
    }

    /// Ensures all platform SDKs, rustup targets, and standalone compilers required for
    /// `env.build_target()` are provisioned, then invalidates cached SDK paths.
    pub fn ensure_platform_ready(&self, env: &SessionExecutionContext) -> Result<()> {
        let fetcher = SdkToolchainFetcher::new_with_client(env, self.http.clone())?;
        fetcher.prefetch_target_toolchains()?;
        self.invalidate_sdk_cache();
        let _ = self.resolve_sdk_paths_for(env);
        Ok(())
    }

    /// Synthesizes the Cargo compilation environment for `unit`.
    pub fn cargo_env_for(
        &self,
        env: &SessionExecutionContext,
        unit: crate::core::target::TargetCompilationUnit,
        cargo_dir: &Path,
    ) -> Result<crate::cargo::CargoCompilationEnvironment> {
        let _ = self.resolve_sdk_paths_for(env);
        env.prepare_cargo_compilation(unit, cargo_dir)
    }

    /// Ensures all platform SDKs/sysroots required for `platform` are provisioned.
    pub fn ensure_platform_sdk(
        &self,
        env: &SessionExecutionContext,
        _platform: TargetPlatform,
    ) -> Result<()> {
        self.ensure_platform_ready(env)
    }
}
