//! LLVM tool resolution and sysroot environment wiring.
//!
//! Wraps `cargo::CargoCompilationEnvironment` sysroot attachment (including
//! Apple Mach-O `-Wl,-headerpad,0x1000` load-command padding) and
//! `EnvSynthesizer` PATH/JAVA_HOME synthesis.

use super::locator::ResolvedToolchainSdkPaths;
use crate::cargo::CargoCompilationEnvironment;
use crate::core::target::{TargetArch, TargetCompilationUnit};
use crate::download::env::EnvSynthesizer;
use anyhow::Result;
use std::path::Path;

/// Wires located SDKs, sysroots, and host LLVM tools into Cargo build
/// environments and subprocess tool invocations.
#[derive(Clone, Debug)]
pub struct ToolchainWiring {
    sdk_paths: ResolvedToolchainSdkPaths,
}

impl ToolchainWiring {
    pub fn new(sdk_paths: ResolvedToolchainSdkPaths) -> Self {
        Self { sdk_paths }
    }

    /// Creates a fresh `EnvSynthesizer` for preparing subprocess environments.
    pub fn env_synthesizer(&self) -> EnvSynthesizer {
        EnvSynthesizer::new()
    }

    /// Attaches the macOS SDK sysroot (including `-Wl,-headerpad,0x1000`) to `cargo_env`.
    pub fn attach_macos_sysroot(
        &self,
        cargo_env: &mut CargoCompilationEnvironment,
        sdk_root: &Path,
        target: TargetCompilationUnit,
        min_os_release: &str,
    ) -> Result<()> {
        cargo_env.attach_macos_sdk_sysroot(sdk_root, target, min_os_release)
    }

    /// Attaches the iOS SDK sysroot (including `-Wl,-headerpad,0x1000`) to `cargo_env`.
    pub fn attach_ios_sysroot(
        &self,
        cargo_env: &mut CargoCompilationEnvironment,
        sdk_root: &Path,
        target: TargetCompilationUnit,
        min_os_release: &str,
    ) -> Result<()> {
        cargo_env.attach_ios_sdk_sysroot(sdk_root, target, min_os_release)
    }

    /// Returns the resolved Linux sysroot path for `arch`.
    pub fn linux_sysroot_path(&self, arch: TargetArch) -> std::path::PathBuf {
        match arch {
            TargetArch::X64 => self.sdk_paths.linux_sysroot_x64.clone(),
            TargetArch::Arm64 => self.sdk_paths.linux_sysroot_arm64.clone(),
        }
    }
}
