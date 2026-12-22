//! Unified cache and host SDK/tool discovery.
//!
//! Respects `toolchain.cache_dir` override -> `toolchain.cache_scope`
//! (`project` vs `global`) -> `.complete` marker verification.

use super::catalog::ToolArtifact;
use crate::core::env::SessionExecutionContext;
use crate::core::target::TargetArch;
use crate::download::manager::ToolManager;
use std::path::{Path, PathBuf};

/// Resolves installed tools, SDKs, and sysroots across configured cache roots
/// and host system paths.
pub struct ToolchainLocator<'a> {
    env: &'a SessionExecutionContext,
}

impl<'a> ToolchainLocator<'a> {
    pub fn new(env: &'a SessionExecutionContext) -> Self {
        Self { env }
    }

    /// Returns the active cache root directory for this session.
    pub fn cache_root(&self) -> &Path {
        self.env.cache_directory()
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
    pub fn find_installed(&self, artifact: &ToolArtifact) -> Option<PathBuf> {
        let mgr = ToolManager::new(self.env).ok()?;
        mgr.find_installed(artifact)
    }

    pub fn android_sdk(&self) -> PathBuf {
        self.env.resolve_android_sdk()
    }

    pub fn android_ndk(&self) -> PathBuf {
        self.env.resolve_android_ndk()
    }

    pub fn windows_sdk(&self) -> PathBuf {
        self.env.resolve_windows_sdk()
    }

    pub fn macos_sdk(&self) -> PathBuf {
        self.env.resolve_macos_sdk()
    }

    pub fn ios_device_sdk(&self) -> PathBuf {
        self.env.resolve_ios_sdk()
    }

    pub fn ios_simulator_sdk(&self) -> PathBuf {
        self.env.resolve_ios_simulator_sdk()
    }

    pub fn linux_sysroot(&self, arch: TargetArch) -> PathBuf {
        self.env.linux_sysroot_for(arch)
    }
}
