//! Unified cache and host SDK/tool discovery.
//!
//! Respects `toolchain.cache_dir` override -> `toolchain.cache_scope`
//! (`project` vs `global`) -> `.complete` marker verification.

use super::catalog::ToolArtifact;
use crate::core::target::TargetArch;
use crate::download::manager::ToolManager;
use std::path::{Path, PathBuf};

/// Pre-resolved platform SDK and sysroot paths captured at `ToolchainManager` construction.
#[derive(Clone, Debug)]
pub struct ResolvedToolchainSdkPaths {
    pub android_sdk: PathBuf,
    pub android_ndk: PathBuf,
    pub windows_sdk: PathBuf,
    pub macos_sdk: PathBuf,
    pub ios_device_sdk: PathBuf,
    pub ios_simulator_sdk: PathBuf,
    pub linux_sysroot_x64: PathBuf,
    pub linux_sysroot_arm64: PathBuf,
}

/// Resolves installed tools, SDKs, and sysroots across configured cache roots
/// and host system paths.
#[derive(Clone, Debug)]
pub struct ToolchainLocator {
    cache_dir: PathBuf,
    host_triple: String,
    sdk_paths: ResolvedToolchainSdkPaths,
}

impl ToolchainLocator {
    pub fn new(
        cache_dir: PathBuf,
        host_triple: String,
        sdk_paths: ResolvedToolchainSdkPaths,
    ) -> Self {
        Self {
            cache_dir,
            host_triple,
            sdk_paths,
        }
    }

    /// Returns the active cache root directory for this session.
    pub fn cache_root(&self) -> &Path {
        &self.cache_dir
    }

    pub fn sdk_paths(&self) -> &ResolvedToolchainSdkPaths {
        &self.sdk_paths
    }

    /// Computes the canonical install directory for `artifact` under a cache root.
    pub fn canonical_install_dir_for_root(
        cache_root: &Path,
        host_triple: &str,
        artifact: &ToolArtifact,
    ) -> PathBuf {
        ToolManager::canonical_install_dir_for_root(cache_root, host_triple, artifact)
    }

    /// Returns the installed directory for `artifact` if its `.complete` marker exists.
    /// Performs a pure disk lookup without constructing an HTTP client or creating directories.
    pub fn find_installed(&self, artifact: &ToolArtifact) -> Option<PathBuf> {
        ToolManager::find_installed_in(&self.cache_dir, &self.host_triple, artifact)
    }

    pub fn android_sdk(&self) -> PathBuf {
        self.sdk_paths.android_sdk.clone()
    }

    pub fn android_ndk(&self) -> PathBuf {
        self.sdk_paths.android_ndk.clone()
    }

    pub fn windows_sdk(&self) -> PathBuf {
        self.sdk_paths.windows_sdk.clone()
    }

    pub fn macos_sdk(&self) -> PathBuf {
        self.sdk_paths.macos_sdk.clone()
    }

    pub fn ios_device_sdk(&self) -> PathBuf {
        self.sdk_paths.ios_device_sdk.clone()
    }

    pub fn ios_simulator_sdk(&self) -> PathBuf {
        self.sdk_paths.ios_simulator_sdk.clone()
    }

    pub fn linux_sysroot(&self, arch: TargetArch) -> PathBuf {
        match arch {
            TargetArch::X64 => self.sdk_paths.linux_sysroot_x64.clone(),
            TargetArch::Arm64 => self.sdk_paths.linux_sysroot_arm64.clone(),
        }
    }
}
