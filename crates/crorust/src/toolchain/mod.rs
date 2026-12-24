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

pub use crate::download::apple_catalog;
pub use crate::download::apple_discovery;
pub use crate::download::apple_pkg::{self, ApplePkgExtractor, CpioExtractor};
pub use crate::download::atomic::{atomic_rename_with_backoff, extract_atomic};
pub use crate::download::dynamic_platform;
pub use crate::download::env::{self, EnvSynthesizer};
pub use crate::download::fetcher::SdkToolchainFetcher;
pub use crate::download::http::{
    create_hardened_http_client, create_http_client_with_timeout, generate_unique_part_path,
    VerifiableDownload, DEFAULT_CONNECT_TIMEOUT, DEFAULT_READ_TIMEOUT,
};
pub use crate::download::manager::{self, unpack_tar_archive_with_strip, ToolManager};
pub use crate::download::xwin;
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
    sdk_paths: ResolvedToolchainSdkPaths,
}

impl ToolchainManager {
    /// Constructs an owned [`ToolchainManager`] from `env` using the shared HTTP client.
    pub fn new(env: &SessionExecutionContext) -> Result<Self> {
        let http = BuildServices::shared_http_client()?;
        Self::new_with_client(env, http)
    }

    /// Constructs an owned [`ToolchainManager`] from `env` and an existing [`Client`].
    pub fn new_with_client(env: &SessionExecutionContext, http: Client) -> Result<Self> {
        let toolchain_config = env.manifest_config().toolchain().clone();
        let offline = env.is_offline() || toolchain_config.is_offline_enforced();
        let sdk_paths = ResolvedToolchainSdkPaths {
            android_sdk: env.resolve_android_sdk(),
            android_ndk: env.resolve_android_ndk(),
            windows_sdk: env.resolve_windows_sdk(),
            macos_sdk: env.resolve_macos_sdk(),
            ios_device_sdk: env.resolve_ios_sdk(),
            ios_simulator_sdk: env.resolve_ios_simulator_sdk(),
            linux_sysroot_x64: env.linux_sysroot_for(TargetArch::X64),
            linux_sysroot_arm64: env.linux_sysroot_for(TargetArch::Arm64),
        };
        Ok(Self {
            cache_dir: env.cache_directory().to_path_buf(),
            host_triple: env.cargo_session().host_triple().to_string(),
            offline,
            skip_artifact_verification: env.skip_artifact_verification(),
            toolchain_config,
            http,
            sdk_paths,
        })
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
        ToolchainLocator::new(
            self.cache_dir.clone(),
            self.host_triple.clone(),
            self.sdk_paths.clone(),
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
        ToolchainWiring::new(self.sdk_paths.clone())
    }

    /// Ensures a single catalog tool artifact is installed and returns its directory.
    pub fn ensure_tool(&self, artifact: &ToolArtifact) -> Result<PathBuf> {
        self.provisioner().ensure_tool(artifact)
    }

    /// Ensures all platform SDKs/sysroots required for `platform` are provisioned.
    pub fn ensure_platform_sdk(
        &self,
        env: &SessionExecutionContext,
        platform: TargetPlatform,
    ) -> Result<()> {
        self.provisioner().ensure_platform_sdk(env, platform)
    }
}
