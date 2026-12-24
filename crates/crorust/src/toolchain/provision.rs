//! Locked, atomic toolchain and SDK provisioning pipeline.
//!
//! Delegates archive-specific extraction and HTTP verification to the internal
//! `download` subsystem while preserving `fd-lock` serialization, `.complete`
//! marker publication, and strict offline enforcement.

use super::catalog::ToolArtifact;
use crate::config::ToolchainConfig;
use crate::core::env::SessionExecutionContext;
use crate::core::target::TargetPlatform;
use crate::download::fetcher::SdkToolchainFetcher;
use crate::download::manager::ToolManager;
use anyhow::Result;
use reqwest::blocking::Client;
use std::path::PathBuf;

/// Provisions pinned tools and cross-compilation SDKs into the active cache.
#[derive(Clone, Debug)]
pub struct ToolchainProvisioner {
    cache_dir: PathBuf,
    host_triple: String,
    offline: bool,
    skip_artifact_verification: bool,
    toolchain_config: ToolchainConfig,
    http: Client,
}

impl ToolchainProvisioner {
    pub fn new(
        cache_dir: PathBuf,
        host_triple: String,
        offline: bool,
        skip_artifact_verification: bool,
        toolchain_config: ToolchainConfig,
        http: Client,
    ) -> Self {
        Self {
            cache_dir,
            host_triple,
            offline,
            skip_artifact_verification,
            toolchain_config,
            http,
        }
    }

    /// Constructs the underlying `ToolManager` bound to this toolchain configuration.
    pub fn tool_manager(&self) -> Result<ToolManager> {
        let mut mgr = ToolManager::with_cache_dir_and_client(
            self.cache_dir.clone(),
            &self.host_triple,
            self.toolchain_config.mirror_url.clone(),
            self.offline,
            self.http.clone(),
        )?;
        mgr.set_skip_artifact_verification(self.skip_artifact_verification);
        Ok(mgr)
    }

    /// Constructs the underlying `SdkToolchainFetcher` bound to `env` and sharing `self.http`.
    pub fn sdk_fetcher<'a>(
        &self,
        env: &'a SessionExecutionContext,
    ) -> Result<SdkToolchainFetcher<'a>> {
        SdkToolchainFetcher::new_with_client(env, self.http.clone())
    }

    /// Ensures a single pinned catalog artifact is downloaded, verified, and extracted.
    pub fn ensure_tool(&self, artifact: &ToolArtifact) -> Result<PathBuf> {
        let manager = self.tool_manager()?;
        manager.ensure_tool(artifact)
    }

    /// Ensures a batch of catalog artifacts is provisioned.
    pub fn ensure_tools(&self, artifacts: &[&ToolArtifact]) -> Result<Vec<PathBuf>> {
        let manager = self.tool_manager()?;
        artifacts
            .iter()
            .map(|artifact| manager.ensure_tool(artifact))
            .collect()
    }

    /// Ensures the platform SDK/sysroot required for `platform` is installed.
    pub fn ensure_platform_sdk(
        &self,
        env: &SessionExecutionContext,
        platform: TargetPlatform,
    ) -> Result<()> {
        let fetcher = self.sdk_fetcher(env)?;
        match platform {
            TargetPlatform::Android => {
                fetcher.fetch_android_ndk()?;
                fetcher.fetch_android_jar()?;
                Ok(())
            }
            TargetPlatform::Windows => fetcher.fetch_windows_sdk(),
            TargetPlatform::Macos => fetcher.fetch_macos_sdk(),
            TargetPlatform::Ios => fetcher.fetch_ios_sdk(),
            TargetPlatform::Linux => fetcher.fetch_linux_sysroot(),
            TargetPlatform::Web => Ok(()),
        }
    }
}
