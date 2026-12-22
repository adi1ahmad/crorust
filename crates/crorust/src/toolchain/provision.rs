//! Locked, atomic toolchain and SDK provisioning pipeline.
//!
//! Delegates archive-specific extraction and HTTP verification to the internal
//! `download` subsystem while preserving `fd-lock` serialization, `.complete`
//! marker publication, and strict offline enforcement.

use super::catalog::ToolArtifact;
use crate::core::env::SessionExecutionContext;
use crate::core::target::TargetPlatform;
use crate::download::fetcher::SdkToolchainFetcher;
use crate::download::manager::ToolManager;
use anyhow::Result;
use std::path::PathBuf;

/// Provisions pinned tools and cross-compilation SDKs into the active cache.
pub struct ToolchainProvisioner<'a> {
    env: &'a SessionExecutionContext,
}

impl<'a> ToolchainProvisioner<'a> {
    pub fn new(env: &'a SessionExecutionContext) -> Self {
        Self { env }
    }

    /// Constructs the underlying `ToolManager` bound to this session.
    pub fn tool_manager(&self) -> Result<ToolManager> {
        ToolManager::new(self.env)
    }

    /// Constructs the underlying `SdkToolchainFetcher` bound to this session.
    pub fn sdk_fetcher(&self) -> Result<SdkToolchainFetcher<'a>> {
        SdkToolchainFetcher::new(self.env)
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
    pub fn ensure_platform_sdk(&self, platform: TargetPlatform) -> Result<()> {
        let fetcher = self.sdk_fetcher()?;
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
