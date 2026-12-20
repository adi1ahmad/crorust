//! Automatic acquisition of Microsoft Windows SDK & MSVC CRT via xwin.
//!
//! Downloads official Microsoft packages directly from Microsoft CDN,
//! resolves case-sensitivity for Linux/macOS filesystems, and organizes
//! the sysroot layout required by Clang and LLD.

use crate::core::BuildEnv;
use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Semver requirement for automatic `cargo install xwin` provisioning.
/// Uses a caret requirement (`^0.10.0` => `>=0.10.0, <0.11.0`) with `--locked`
/// so patch releases remain eligible if an individual version is later yanked.
pub const XWIN_VERSION_REQ: &str = "^0.10.0";

pub struct XWinManager {
    target_dir: PathBuf,
    cache_download_dir: PathBuf,
    version: String,
    is_offline: bool,
}

impl XWinManager {
    pub fn new(env: &BuildEnv) -> Self {
        let windows_cfg = env.manifest_config().windows_platform_config();
        let version = windows_cfg.sdk_version().to_string();
        let is_offline = env.is_offline();
        Self::with_cache_dir(env.cache_directory(), &version, is_offline)
    }

    pub fn with_cache_dir(cache_dir: &Path, version: &str, is_offline: bool) -> Self {
        let target_dir = cache_dir.join("sysroots").join("Windows.sdk").join(version);
        let cache_download_dir = cache_dir.join("download").join("xwin");
        Self {
            target_dir,
            cache_download_dir,
            version: version.to_string(),
            is_offline,
        }
    }

    pub fn target_directory(&self) -> &Path {
        &self.target_dir
    }

    pub fn version(&self) -> &str {
        &self.version
    }

    pub fn is_installed(&self) -> bool {
        self.target_dir.join(".complete").exists()
            && self.target_dir.join("crt").join("include").exists()
            && self.target_dir.join("sdk").join("include").exists()
    }

    /// Ensures the Windows SDK sysroot is acquired and extracted.
    pub fn ensure_sysroot(&self) -> Result<PathBuf> {
        if self.is_installed() {
            return Ok(self.target_dir.clone());
        }

        if self.is_offline {
            bail!(
                "Windows SDK sysroot is missing at `{}` and offline mode is enabled. \
                 Run without offline mode or install via xwin.",
                self.target_dir.display()
            );
        }

        println!("==> Acquiring Windows SDK & MSVC CRT via xwin (official Microsoft CDN)...");
        let xwin_bin = self.ensure_xwin_binary()?;

        let parent = self
            .target_dir
            .parent()
            .context("xwin target_dir has no parent directory")?;
        std::fs::create_dir_all(parent)?;
        let lock_path = parent.join(".xwin.lock");
        let lock_file = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .with_context(|| format!("Failed to open xwin lock file: {}", lock_path.display()))?;
        let mut lock = fd_lock::RwLock::new(lock_file);
        let _guard = lock
            .write()
            .context("Failed to acquire xwin staging lock")?;

        // Re-check after acquiring lock in case a concurrent build completed it
        if self.is_installed() {
            return Ok(self.target_dir.clone());
        }

        let staging = parent.join(format!(".xwin-staging-{}", std::process::id()));
        if staging.exists() {
            let _ = std::fs::remove_dir_all(&staging);
        }
        std::fs::create_dir_all(&staging).with_context(|| {
            format!("Failed to create staging directory: {}", staging.display())
        })?;

        std::fs::create_dir_all(&self.cache_download_dir)?;

        let mut cmd = Command::new(&xwin_bin);
        cmd.arg("--accept-license")
            .arg("--arch")
            .arg("x86_64,aarch64")
            .arg("--cache-dir")
            .arg(&self.cache_download_dir)
            .arg("splat")
            .arg("--output")
            .arg(&staging);

        let status = cmd.status().with_context(|| {
            format!(
                "Failed to execute `{} --accept-license splat`",
                xwin_bin.display()
            )
        })?;

        if !status.success() {
            bail!("`xwin splat` failed with status code: {}", status);
        }

        // Verify required layout was produced
        let crt_include = staging.join("crt").join("include");
        let sdk_include = staging.join("sdk").join("include");
        if !crt_include.exists() || !sdk_include.exists() {
            bail!(
                "`xwin splat` completed but required directories (crt/include, sdk/include) were not found in `{}`",
                staging.display()
            );
        }

        if self.target_dir.exists() {
            let _ = std::fs::remove_dir_all(&self.target_dir);
        }
        if let Some(parent) = self.target_dir.parent() {
            std::fs::create_dir_all(parent)?;
        }
        crate::download::atomic_rename_with_backoff(&staging, &self.target_dir).with_context(
            || {
                format!(
                    "Failed to move staged Windows SDK from `{}` to `{}`",
                    staging.display(),
                    self.target_dir.display()
                )
            },
        )?;

        // Write completion marker only after the target directory is fully in place
        // (guards against interrupted copy fallbacks on Windows / cross-device moves).
        std::fs::write(self.target_dir.join(".complete"), b"ok\n")?;

        println!(
            "==> Windows SDK sysroot ready at `{}`",
            self.target_dir.display()
        );
        Ok(self.target_dir.clone())
    }

    fn ensure_xwin_binary(&self) -> Result<PathBuf> {
        if let Ok(bin) = which::which("xwin") {
            return Ok(bin);
        }

        let xwin_exe = crorust_common::host_executable_name("xwin");
        if let Some(home) = dirs::home_dir() {
            let cargo_xwin = home.join(".cargo").join("bin").join(&xwin_exe);
            if cargo_xwin.exists() {
                return Ok(cargo_xwin);
            }
        }

        if self.is_offline {
            bail!(
                "Offline mode enabled: `xwin` binary is not installed on PATH or in `~/.cargo/bin`. \
                 Install `xwin` while online before running offline Windows cross-builds."
            );
        }

        println!(
            "==> `xwin` not found on PATH. Automatically installing xwin ({}) via cargo...",
            XWIN_VERSION_REQ
        );
        let status = Command::new("cargo")
            .args(["install", "xwin", "--locked", "--version", XWIN_VERSION_REQ])
            .status()
            .context("Failed to invoke `cargo install xwin`")?;

        if !status.success() {
            bail!(
                "Failed to automatically install `xwin` ({}) via cargo. \
                 Verify network access to crates.io or install `xwin` manually on PATH.",
                XWIN_VERSION_REQ
            );
        }

        if let Ok(bin) = which::which("xwin") {
            return Ok(bin);
        }

        if let Some(home) = dirs::home_dir() {
            let cargo_xwin = home.join(".cargo").join("bin").join(&xwin_exe);
            if cargo_xwin.exists() {
                return Ok(cargo_xwin);
            }
        }

        bail!("`cargo install xwin` finished but `xwin` executable could not be located.");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_xwin_version_req_is_not_yanked_0_6_series() {
        assert!(
            !XWIN_VERSION_REQ.contains("0.6.6") && !XWIN_VERSION_REQ.contains("0.6.7"),
            "XWIN_VERSION_REQ must not reference yanked 0.6.6/0.6.7 releases"
        );
        assert!(
            XWIN_VERSION_REQ.starts_with('^'),
            "XWIN_VERSION_REQ should use a caret semver range so patch updates survive a yank"
        );
    }
}
