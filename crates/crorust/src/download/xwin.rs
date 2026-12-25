//! Automatic acquisition of Microsoft Windows SDK & MSVC CRT via xwin.
//!
//! Downloads official Microsoft packages directly from Microsoft CDN,
//! resolves case-sensitivity for Linux/macOS filesystems, and organizes
//! the sysroot layout required by Clang and LLD.

use crate::core::BuildEnv;
use anyhow::{bail, Context, Result};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Semver requirement for automatic `cargo install xwin` provisioning.
/// Uses a caret requirement (`^0.10.0` => `>=0.10.0, <0.11.0`) with `--locked`
/// so patch releases remain eligible if an individual version is later yanked.
pub const XWIN_VERSION_REQ: &str = "^0.10.0";

/// Normalizes a 4-part Windows SDK version (e.g. `10.0.22621.0`) to the 3-part format
/// `xwin --sdk-version` expects (e.g. `10.0.22621`).
fn normalize_xwin_sdk_version(version: &str) -> &str {
    version.strip_suffix(".0").unwrap_or(version)
}

/// Maps a `TargetArch` to the architecture string expected by `xwin --arch` and MSVC sysroot layouts.
pub(crate) fn xwin_arch_str(arch: crate::core::target::TargetArch) -> &'static str {
    match arch {
        crate::core::target::TargetArch::X64 => "x86_64",
        crate::core::target::TargetArch::Arm64 => "aarch64",
    }
}

/// Default `xwin` architecture derived from the host CPU when no target arch is specified.
pub(crate) fn default_host_xwin_arch() -> &'static str {
    if cfg!(target_arch = "aarch64") {
        "aarch64"
    } else {
        "x86_64"
    }
}

/// Builds the `xwin` invocation arguments used to splat the Windows SDK sysroot.
///
/// Kept as a pure helper so unit tests can verify `--sdk-version`, `--arch`, path wiring,
/// and Windows `--disable-symlinks` behavior without executing `xwin` or touching the network.
pub(crate) fn build_xwin_splat_args(
    cache_download_dir: &Path,
    staging: &Path,
    sdk_version: &str,
    arch: &str,
) -> Vec<OsString> {
    build_xwin_splat_args_for_os(
        cache_download_dir,
        staging,
        sdk_version,
        arch,
        cfg!(target_os = "windows"),
    )
}

pub(crate) fn build_xwin_splat_args_for_os(
    cache_download_dir: &Path,
    staging: &Path,
    sdk_version: &str,
    arch: &str,
    is_windows_host: bool,
) -> Vec<OsString> {
    let mut args: Vec<OsString> = vec![
        "--accept-license".into(),
        "--arch".into(),
        arch.into(),
        "--sdk-version".into(),
        normalize_xwin_sdk_version(sdk_version).into(),
        "--cache-dir".into(),
        cache_download_dir.as_os_str().to_os_string(),
        "splat".into(),
    ];
    // On Windows NTFS (case-insensitive), convenience casing symlinks are unnecessary
    // and fail with ERROR_PRIVILEGE_NOT_HELD (os error 1314) in non-elevated terminals
    // without Developer Mode.
    if is_windows_host {
        args.push("--disable-symlinks".into());
    }
    args.push("--output".into());
    args.push(staging.as_os_str().to_os_string());
    args
}

pub struct XWinManager {
    target_dir: PathBuf,
    cache_download_dir: PathBuf,
    version: String,
    arch: String,
    is_offline: bool,
}

impl XWinManager {
    pub fn new(env: &BuildEnv) -> Self {
        let windows_cfg = env.manifest_config().windows_platform_config();
        let version = windows_cfg.sdk_version().to_string();
        let is_offline = env.is_offline();
        let arch = env
            .build_target()
            .target_architectures()
            .first()
            .copied()
            .map(xwin_arch_str)
            .unwrap_or_else(default_host_xwin_arch);
        Self::with_cache_dir_and_arch(env.cache_directory(), &version, arch, is_offline)
    }

    pub fn with_cache_dir(cache_dir: &Path, version: &str, is_offline: bool) -> Self {
        Self::with_cache_dir_and_arch(cache_dir, version, default_host_xwin_arch(), is_offline)
    }

    pub fn with_cache_dir_and_arch(
        cache_dir: &Path,
        version: &str,
        arch: &str,
        is_offline: bool,
    ) -> Self {
        let target_dir = cache_dir.join("sysroots").join("Windows.sdk").join(version);
        let cache_download_dir = cache_dir.join("download").join("xwin");
        Self {
            target_dir,
            cache_download_dir,
            version: version.to_string(),
            arch: arch.to_string(),
            is_offline,
        }
    }

    pub fn target_directory(&self) -> &Path {
        &self.target_dir
    }

    pub fn version(&self) -> &str {
        &self.version
    }

    pub fn arch(&self) -> &str {
        &self.arch
    }

    pub fn is_installed(&self) -> bool {
        let has_marker = self
            .target_dir
            .join(format!(".complete.{}", self.arch))
            .exists()
            || self.target_dir.join(".complete").exists();
        let fallback_arch = match self.arch.as_str() {
            "x86_64" => Some("x64"),
            "aarch64" => Some("arm64"),
            _ => None,
        };
        let crt_lib = self.target_dir.join("crt").join("lib");
        let has_arch_libs = crt_lib.join(&self.arch).is_dir()
            || fallback_arch.is_some_and(|fb| crt_lib.join(fb).is_dir());
        has_marker
            && self.target_dir.join("crt").join("include").exists()
            && self.target_dir.join("sdk").join("include").exists()
            && has_arch_libs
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

        crorust_common::with_file_lock(parent, ".xwin", || {
            // Re-check after acquiring lock in case a concurrent build completed it
            if self.is_installed() {
                return Ok(self.target_dir.clone());
            }

            let staging = crorust_common::unique_temp_path(parent, ".xwin-staging");
            if staging.exists() {
                let _ = std::fs::remove_dir_all(&staging);
            }
            std::fs::create_dir_all(&staging).with_context(|| {
                format!("Failed to create staging directory: {}", staging.display())
            })?;
            let mut staging_guard = crorust_common::TempPathGuard::new(staging.clone());

            std::fs::create_dir_all(&self.cache_download_dir)?;

            let mut cmd = Command::new(&xwin_bin);
            cmd.args(build_xwin_splat_args(
                &self.cache_download_dir,
                &staging,
                &self.version,
                &self.arch,
            ));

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

            let has_existing_headers = self.target_dir.exists()
                && self.target_dir.join("crt").join("include").exists()
                && self.target_dir.join("sdk").join("include").exists();

            if has_existing_headers {
                // Non-destructively merge only arch-specific library subdirectories into the existing sysroot.
                for rel_parts in [
                    ["crt", "lib", self.arch.as_str()].as_slice(),
                    ["sdk", "lib", "um", self.arch.as_str()].as_slice(),
                    ["sdk", "lib", "ucrt", self.arch.as_str()].as_slice(),
                ] {
                    let mut src = staging.clone();
                    let mut dst = self.target_dir.clone();
                    for part in rel_parts {
                        src.push(part);
                        dst.push(part);
                    }
                    if src.exists() {
                        if let Some(dst_parent) = dst.parent() {
                            std::fs::create_dir_all(dst_parent)?;
                        }
                        if dst.exists() {
                            std::fs::remove_dir_all(&dst)?;
                        }
                        super::atomic::atomic_rename_with_backoff(&src, &dst).with_context(
                            || {
                                format!(
                                    "Failed merging Windows SDK arch directory `{}` into `{}`",
                                    src.display(),
                                    dst.display()
                                )
                            },
                        )?;
                    }
                }
            } else {
                if self.target_dir.exists() {
                    let _ = std::fs::remove_dir_all(&self.target_dir);
                }
                if let Some(parent) = self.target_dir.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                super::atomic::atomic_rename_with_backoff(&staging, &self.target_dir)
                    .with_context(|| {
                        format!(
                            "Failed to move staged Windows SDK from `{}` to `{}`",
                            staging.display(),
                            self.target_dir.display()
                        )
                    })?;
                staging_guard.disarm();
            }

            // Write `.complete.<arch>` only after `target_dir` is fully populated.
            let complete_marker = format!("sdk_version={}\narch={}\n", self.version, self.arch);
            let marker_path = self.target_dir.join(format!(".complete.{}", self.arch));
            if let Err(err) = std::fs::write(&marker_path, complete_marker) {
                if !has_existing_headers {
                    let _ = std::fs::remove_dir_all(&self.target_dir);
                }
                return Err(err).context("Failed writing Windows SDK .complete marker");
            }

            println!(
                "==> Windows SDK sysroot ready at `{}`",
                self.target_dir.display()
            );
            Ok(self.target_dir.clone())
        })
    }

    fn find_existing_xwin_binary() -> Option<PathBuf> {
        if let Ok(bin) = which::which("xwin") {
            return Some(bin);
        }
        let xwin_exe = crorust_common::host_executable_name("xwin");
        if let Some(cargo_bin) = crate::toolchain::host_discovery::cargo_home_bin_dir() {
            let cargo_xwin = cargo_bin.join(&xwin_exe);
            if cargo_xwin.is_file() {
                return Some(cargo_xwin);
            }
        }
        if let Some(home) = dirs::home_dir() {
            let cargo_xwin = home.join(".cargo").join("bin").join(&xwin_exe);
            if cargo_xwin.is_file() {
                return Some(cargo_xwin);
            }
        }
        None
    }

    fn ensure_xwin_binary(&self) -> Result<PathBuf> {
        if let Some(bin) = Self::find_existing_xwin_binary() {
            return Ok(bin);
        }

        if self.is_offline {
            bail!(
                "Offline mode enabled: `xwin` binary is not installed on PATH or in `~/.cargo/bin`. \
                 Install `xwin` while online before running offline Windows cross-builds."
            );
        }

        let lock_dir = self.target_dir.parent().unwrap_or_else(|| Path::new("."));
        super::atomic::with_tool_lock(lock_dir, ".xwin-bin", || {
            if let Some(bin) = Self::find_existing_xwin_binary() {
                return Ok(bin);
            }

            std::fs::create_dir_all(&self.cache_download_dir)?;

            println!(
                "==> `xwin` not found on PATH. Automatically installing xwin ({}) via cargo...",
                XWIN_VERSION_REQ
            );
            // Run `cargo install` outside any project directory and clear toolchain overrides
            // so a local `rust-toolchain.toml` (e.g. nightly in showcase templates) does not
            // interfere with installing `xwin`.
            let status = Command::new("cargo")
                .current_dir(&self.cache_download_dir)
                .env_remove("RUSTUP_TOOLCHAIN")
                .env_remove("CARGO_TARGET_DIR")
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

            if let Some(bin) = Self::find_existing_xwin_binary() {
                return Ok(bin);
            }

            bail!("`cargo install xwin` finished but `xwin` executable could not be located.");
        })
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

    #[test]
    fn test_normalize_xwin_sdk_version() {
        assert_eq!(normalize_xwin_sdk_version("10.0.22621.0"), "10.0.22621");
        assert_eq!(normalize_xwin_sdk_version("10.0.22621"), "10.0.22621");
        assert_eq!(normalize_xwin_sdk_version("10.0.19041.1"), "10.0.19041.1");
    }

    #[test]
    fn test_build_xwin_splat_args_pins_sdk_version_and_paths() {
        let cache = Path::new("/tmp/xwin-cache");
        let staging = Path::new("/tmp/windows-sdk-staging");
        let args = build_xwin_splat_args_for_os(cache, staging, "10.0.22621.0", "x86_64", false);
        let args: Vec<String> = args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();

        let sdk_idx = args
            .iter()
            .position(|a| a == "--sdk-version")
            .expect("--sdk-version must be passed to xwin");
        assert_eq!(args[sdk_idx + 1], "10.0.22621");

        let cache_idx = args
            .iter()
            .position(|a| a == "--cache-dir")
            .expect("--cache-dir must be passed to xwin");
        assert_eq!(args[cache_idx + 1], cache.to_string_lossy().into_owned());

        let splat_idx = args
            .iter()
            .position(|a| a == "splat")
            .expect("splat subcommand must be present");
        assert!(sdk_idx < splat_idx, "--sdk-version must precede subcommand");
        assert!(
            !args.iter().any(|a| a == "--disable-symlinks"),
            "non-Windows hosts should preserve case-folding symlinks"
        );
        assert_eq!(
            args.get(splat_idx + 1).map(String::as_str),
            Some("--output")
        );
        assert_eq!(args[splat_idx + 2], staging.to_string_lossy().into_owned());
    }

    #[test]
    fn test_build_xwin_splat_args_windows_disables_symlinks() {
        let cache = Path::new(r"C:\cache\xwin");
        let staging = Path::new(r"C:\cache\windows-sdk");
        let args = build_xwin_splat_args_for_os(cache, staging, "10.0.22621.0", "x86_64", true);
        let args: Vec<String> = args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();

        let splat_idx = args
            .iter()
            .position(|a| a == "splat")
            .expect("splat subcommand must be present");
        assert_eq!(
            args.get(splat_idx + 1).map(String::as_str),
            Some("--disable-symlinks"),
            "Windows hosts must pass --disable-symlinks immediately after splat: {args:?}"
        );
        assert_eq!(
            args.get(splat_idx + 2).map(String::as_str),
            Some("--output")
        );
        assert_eq!(args[splat_idx + 3], staging.to_string_lossy().into_owned());
    }
}
