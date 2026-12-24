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
pub use locator::ToolchainLocator;
pub use provision::ToolchainProvisioner;
pub use wiring::ToolchainWiring;

use crate::core::env::SessionExecutionContext;
use crate::core::target::TargetPlatform;
use anyhow::Result;
use std::path::PathBuf;

/// Unified entry point for locating, verifying, provisioning, and wiring
/// cross-compilation toolchains and platform SDKs.
pub struct ToolchainManager<'a> {
    env: &'a SessionExecutionContext,
}

impl<'a> ToolchainManager<'a> {
    pub fn new(env: &'a SessionExecutionContext) -> Self {
        Self { env }
    }

    pub fn locator(&self) -> ToolchainLocator<'a> {
        ToolchainLocator::new(self.env)
    }

    pub fn provisioner(&self) -> ToolchainProvisioner<'a> {
        ToolchainProvisioner::new(self.env)
    }

    pub fn wiring(&self) -> ToolchainWiring<'a> {
        ToolchainWiring::new(self.env)
    }

    /// Ensures a single catalog tool artifact is installed and returns its directory.
    pub fn ensure_tool(&self, artifact: &ToolArtifact) -> Result<PathBuf> {
        self.provisioner().ensure_tool(artifact)
    }

    /// Ensures all platform SDKs/sysroots required for `platform` are provisioned.
    pub fn ensure_platform_sdk(&self, platform: TargetPlatform) -> Result<()> {
        self.provisioner().ensure_platform_sdk(platform)
    }
}
