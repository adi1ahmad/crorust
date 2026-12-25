use super::{resolve_ndk_sysroot, SessionExecutionContext};
use crate::core::target::{TargetArch, TargetCompilationUnit, TargetPlatform};
use anyhow::Result;
use std::path::{Path, PathBuf};

impl SessionExecutionContext {
    fn resolve_configured_path(&self, path: Option<&Path>) -> Option<PathBuf> {
        path.map(|p| {
            // Re-collect components so forward slashes from manifest.toml normalize
            // to native separators on Windows (avoiding mixed `C:/...\...` paths).
            let normalized: PathBuf = dunce::simplified(p).components().collect();
            if normalized.is_absolute() {
                normalized
            } else {
                self.cargo.package_root_path().join(normalized)
            }
        })
    }

    pub fn locate_android_sdk(&self) -> PathBuf {
        if let Some(sdk) = self.resolve_configured_path(
            self.manifest_config()
                .android_platform_config()
                .sdk
                .as_deref(),
        ) {
            if sdk.exists() {
                return dunce::simplified(&sdk).to_path_buf();
            }
        }
        if self.host_sdk_discovery_enabled() {
            if let Ok(path) = std::env::var("ANDROID_HOME").map(PathBuf::from) {
                if path.exists() {
                    return dunce::simplified(&path).to_path_buf();
                }
            }
            if let Ok(path) = std::env::var("ANDROID_SDK_ROOT").map(PathBuf::from) {
                if path.exists() {
                    return dunce::simplified(&path).to_path_buf();
                }
            }
            let candidates: Vec<Option<PathBuf>> = if cfg!(target_os = "macos") {
                vec![
                    dirs::home_dir().map(|h| h.join("Library").join("Android").join("sdk")),
                    Some(PathBuf::from("/opt/homebrew/share/android-sdk")),
                    Some(PathBuf::from("/usr/local/share/android-sdk")),
                ]
            } else if cfg!(target_os = "windows") {
                vec![
                    dirs::data_local_dir().map(|d| d.join("Android").join("Sdk")),
                    dirs::home_dir()
                        .map(|h| h.join("AppData").join("Local").join("Android").join("Sdk")),
                    std::env::var("ProgramFiles")
                        .ok()
                        .map(|p| PathBuf::from(p).join("Android").join("android-sdk")),
                    std::env::var("ProgramFiles(x86)")
                        .ok()
                        .map(|p| PathBuf::from(p).join("Android").join("android-sdk")),
                ]
            } else {
                vec![
                    dirs::home_dir().map(|h| h.join("Android").join("Sdk")),
                    Some(PathBuf::from("/opt/android-sdk")),
                    Some(PathBuf::from("/usr/lib/android-sdk")),
                    Some(PathBuf::from("/opt/android-sdk-linux")),
                ]
            };

            for candidate in candidates.into_iter().flatten() {
                if candidate.exists() {
                    return dunce::simplified(&candidate).to_path_buf();
                }
            }
        }
        self.resolve_android_sdk()
    }

    pub fn resolve_android_jar(&self) -> PathBuf {
        let sdk_version = self.android_compile_sdk_version();
        let target_relative = Path::new("platforms")
            .join(format!("android-{sdk_version}"))
            .join("android.jar");

        if self
            .manifest_config()
            .toolchain()
            .get_platform_override(sdk_version)
            .is_some()
        {
            return self.resolve_android_sdk().join(target_relative);
        }

        let discovered_sdk = self.locate_android_sdk();
        let system_jar = discovered_sdk.join(&target_relative);
        if system_jar.exists() {
            return dunce::simplified(&system_jar).to_path_buf();
        }
        self.resolve_android_sdk().join(target_relative)
    }

    pub fn resolve_windows_sdk(&self) -> PathBuf {
        let windows_cfg = self.manifest_config().windows_platform_config();

        if let Some(sdk) = self.resolve_configured_path(windows_cfg.sdk.as_deref()) {
            if sdk.exists() {
                return dunce::simplified(&sdk).to_path_buf();
            }
        }
        if let Some(artifact) = crate::toolchain::catalog::ToolCatalog::get_sysroot("Windows.sdk") {
            let catalog_path = self
                .cache_directory()
                .join("sysroots")
                .join(artifact.name.as_ref())
                .join(artifact.version.as_ref());
            if catalog_path.exists() {
                return dunce::simplified(&catalog_path).to_path_buf();
            }
        }
        let versioned_win_sdk = self
            .cache_directory()
            .join("sysroots")
            .join("Windows.sdk")
            .join(windows_cfg.sdk_version());
        if versioned_win_sdk.exists() {
            return dunce::simplified(&versioned_win_sdk).to_path_buf();
        }

        let structured = self.cache_directory().join("sysroots").join("Windows.sdk");
        if structured.join("crt").exists() {
            return dunce::simplified(&structured).to_path_buf();
        }

        // If structured has versioned subdirectories, locate an installed SDK subfolder,
        // skipping hidden staging directories (e.g. `.xwin-staging-<pid>`).
        if let Ok(entries) = std::fs::read_dir(&structured) {
            let mut candidates: Vec<PathBuf> = entries
                .flatten()
                .filter_map(|entry| {
                    let name = entry.file_name();
                    if name.to_string_lossy().starts_with('.') {
                        return None;
                    }
                    let p = entry.path();
                    let is_valid = p.is_dir()
                        && (p.join(".complete").is_file()
                            || (p.join("crt").join("include").is_dir()
                                && p.join("sdk").join("include").is_dir()));
                    is_valid.then_some(p)
                })
                .collect();
            candidates.sort();
            if let Some(best) = candidates.pop() {
                return dunce::simplified(&best).to_path_buf();
            }
        }

        dunce::simplified(&versioned_win_sdk).to_path_buf()
    }

    pub const DEFAULT_MACOS_SDK_VERSION: &'static str = "14.0";

    pub fn resolve_macos_sdk(&self) -> PathBuf {
        if let Some(sdk) = self.resolve_configured_path(
            self.manifest_config()
                .macos_platform_config()
                .sdk
                .as_deref(),
        ) {
            if sdk.exists() {
                return dunce::simplified(&sdk).to_path_buf();
            }
        }
        if let Some(env_sdk) = env_override_apple_sdk("CRORUST_MACOS_SDK", "MACOSX_SDK_PATH") {
            return env_sdk;
        }
        let requested_ver = self
            .manifest_config()
            .macos_platform_config()
            .sdk_version
            .as_deref();
        let cached = self.resolve_cached_apple_sysroot(
            "MacOSX.sdk",
            requested_ver,
            Self::DEFAULT_MACOS_SDK_VERSION,
        );
        if cached.join(".complete").is_file() || cached.join("SDKSettings.json").is_file() {
            return cached;
        }
        let has_custom_override = self
            .manifest_config()
            .toolchain()
            .get_macos_sdk_override()
            .is_some();
        if !has_custom_override && self.host_sdk_discovery_enabled() {
            if let Some(host_sdk) =
                crate::toolchain::apple_discovery::AppleSdkDiscovery::locate_macos_sdk()
            {
                return dunce::simplified(&host_sdk).to_path_buf();
            }
        }
        cached
    }

    fn resolve_cached_apple_sysroot(
        &self,
        sdk_name: &str,
        requested_ver: Option<&str>,
        default_ver: &str,
    ) -> PathBuf {
        resolve_cached_apple_sysroot_in(
            self.cache_directory(),
            sdk_name,
            requested_ver,
            default_ver,
        )
    }

    pub fn resolve_android_sdk(&self) -> PathBuf {
        self.cache_directory().join("Android.sdk")
    }

    pub fn resolve_ndk_sysroot(path: &Path) -> PathBuf {
        resolve_ndk_sysroot(path)
    }

    pub fn resolve_android_ndk(&self) -> PathBuf {
        let host_triple = self.cargo_session().host_triple();
        let android_cfg = self.manifest_config().android_platform_config();
        let expected_version = android_cfg.ndk_version.as_deref();

        if let Some(ndk) = self.resolve_configured_path(android_cfg.ndk.as_deref()) {
            if ndk.exists()
                && crate::toolchain::catalog::is_ndk_version_compatible(&ndk, expected_version)
            {
                return resolve_ndk_sysroot(&ndk);
            }
        }

        let has_custom_override = self
            .manifest_config()
            .toolchain()
            .get_android_ndk_override()
            .is_some();

        if let Some(ndk_version) = expected_version {
            if !has_custom_override && self.host_sdk_discovery_enabled() {
                let local_sdk_ndk = self.locate_android_sdk().join("ndk").join(ndk_version);
                if local_sdk_ndk.exists() {
                    return resolve_ndk_sysroot(&local_sdk_ndk);
                }
            }

            let namespaced_ndk = self
                .cache_directory()
                .join("tools")
                .join(host_triple)
                .join("ndk")
                .join(ndk_version);
            if namespaced_ndk.exists() {
                return resolve_ndk_sysroot(&namespaced_ndk);
            }
        }

        if !has_custom_override && self.host_sdk_discovery_enabled() {
            if let Ok(ndk) = std::env::var("ANDROID_NDK_HOME")
                .or_else(|_| std::env::var("NDK_HOME"))
                .map(PathBuf::from)
            {
                if ndk.exists()
                    && crate::toolchain::catalog::is_ndk_version_compatible(&ndk, expected_version)
                {
                    return resolve_ndk_sysroot(&ndk);
                }
            }
        }

        let catalog_ndk = crate::toolchain::catalog::ToolCatalog::get_ndk();
        let catalog_namespaced = self
            .cache_directory()
            .join("tools")
            .join(host_triple)
            .join("ndk")
            .join(catalog_ndk.version.as_ref());
        if catalog_namespaced.exists() {
            return resolve_ndk_sysroot(&catalog_namespaced);
        }

        let default_namespaced = self
            .cache_directory()
            .join("tools")
            .join(host_triple)
            .join("ndk")
            .join("default");
        if default_namespaced.exists() {
            return resolve_ndk_sysroot(&default_namespaced);
        }

        if let Some(ndk_version) = expected_version {
            self.cache_directory()
                .join("tools")
                .join(host_triple)
                .join("ndk")
                .join(ndk_version)
        } else {
            catalog_namespaced
        }
    }

    pub fn locate_java_jdk(&self) -> Option<PathBuf> {
        let roots = vec![
            self.cache_directory().to_path_buf(),
            Self::global_cache_dir(),
        ];
        if self.host_sdk_discovery_enabled() {
            crate::toolchain::host_discovery::locate_java_jdk_in_roots(&roots, 17).map(|t| t.path)
        } else {
            let (dir, _, _) =
                crate::toolchain::host_discovery::locate_managed_tool_dir(&roots, &["jdk"])?;
            for candidate in [dir.clone(), dir.join("Contents").join("Home")] {
                if crate::toolchain::host_discovery::is_valid_jdk_home(&candidate, 17) {
                    return Some(candidate);
                }
            }
            None
        }
    }

    pub fn locate_d8(&self) -> Result<PathBuf> {
        let sdk_root = self.locate_android_sdk();
        let build_tools = sdk_root.join("build-tools");

        if build_tools.exists() {
            if let Ok(read_dir) = std::fs::read_dir(&build_tools) {
                let mut entries: Vec<_> = read_dir
                    .filter_map(|e| e.ok())
                    .filter(|e| e.path().is_dir())
                    .collect();
                entries.sort_by_key(|e| e.file_name());

                // Check newest versions first for d8 executable / batch script
                for entry in entries.iter().rev() {
                    let d8_candidates = if cfg!(target_os = "windows") {
                        vec!["d8.bat", "d8.cmd", "d8.exe", "d8"]
                    } else {
                        vec!["d8"]
                    };

                    for candidate in d8_candidates {
                        let bin = entry.path().join(candidate);
                        if bin.is_file() {
                            return Ok(dunce::simplified(&bin).to_path_buf());
                        }
                    }
                }
            }
        }

        // Fallback: check PATH
        if self.host_sdk_discovery_enabled() {
            let candidates = if cfg!(target_os = "windows") {
                vec!["d8.bat", "d8.cmd", "d8.exe", "d8"]
            } else {
                vec!["d8"]
            };

            for candidate in candidates {
                if let Ok(p) = which::which(candidate) {
                    return Ok(dunce::simplified(&p).to_path_buf());
                }
            }
        }

        anyhow::bail!(
            "Failed to locate Android `d8` compiler. Please install Android SDK build-tools."
        )
    }

    pub fn resolve_ios_sdk(&self) -> PathBuf {
        if let Some(sdk) = self
            .resolve_configured_path(self.manifest_config().ios_platform_config().sdk.as_deref())
        {
            if sdk.exists() && !looks_like_iphonesimulator_sdk(&sdk) {
                return dunce::simplified(&sdk).to_path_buf();
            }
        }
        if let Some(env_sdk) = env_override_apple_sdk("CRORUST_IOS_SDK", "IPHONEOS_SDK_PATH") {
            return env_sdk;
        }
        let requested_ver = self
            .manifest_config()
            .ios_platform_config()
            .sdk_version
            .as_deref();
        let default_ver = crate::toolchain::catalog::ToolCatalog::get_sysroot("iPhoneOS.sdk")
            .map(|a| a.version)
            .unwrap_or(std::borrow::Cow::Borrowed("16.5"));
        let cached =
            self.resolve_cached_apple_sysroot("iPhoneOS.sdk", requested_ver, default_ver.as_ref());
        if cached.join(".complete").is_file() || cached.join("SDKSettings.json").is_file() {
            return cached;
        }
        let has_custom_override = self
            .manifest_config()
            .toolchain()
            .get_ios_sdk_override()
            .is_some();
        if !has_custom_override && self.host_sdk_discovery_enabled() {
            if let Some(host_sdk) =
                crate::toolchain::apple_discovery::AppleSdkDiscovery::locate_ios_device_sdk()
            {
                return dunce::simplified(&host_sdk).to_path_buf();
            }
        }
        cached
    }

    pub fn resolve_ios_simulator_sdk(&self) -> PathBuf {
        if let Some(env_sdk) =
            env_override_apple_sdk("CRORUST_IOS_SIMULATOR_SDK", "IPHONESIMULATOR_SDK_PATH")
        {
            return env_sdk;
        }
        if let Some(sdk) = self
            .resolve_configured_path(self.manifest_config().ios_platform_config().sdk.as_deref())
        {
            if sdk.exists() && !looks_like_iphoneos_device_sdk(&sdk) {
                return dunce::simplified(&sdk).to_path_buf();
            }
        }
        let requested_ver = self
            .manifest_config()
            .ios_platform_config()
            .sdk_version
            .as_deref();
        let default_ver =
            crate::toolchain::catalog::ToolCatalog::get_sysroot("iPhoneSimulator.sdk")
                .map(|a| a.version)
                .unwrap_or(std::borrow::Cow::Borrowed("16.5"));
        let cached = self.resolve_cached_apple_sysroot(
            "iPhoneSimulator.sdk",
            requested_ver,
            default_ver.as_ref(),
        );
        if cached.join(".complete").is_file() || cached.join("SDKSettings.json").is_file() {
            return cached;
        }
        let has_custom_override = self
            .manifest_config()
            .toolchain()
            .get_ios_simulator_sdk_override()
            .is_some();
        if !has_custom_override && self.host_sdk_discovery_enabled() {
            if let Some(host_sdk) =
                crate::toolchain::apple_discovery::AppleSdkDiscovery::locate_ios_simulator_sdk()
            {
                return dunce::simplified(&host_sdk).to_path_buf();
            }
        }
        cached
    }

    pub fn resolve_developer_disk_image(&self, major: u32, minor: u32) -> PathBuf {
        self.cache_directory()
            .join("iPhoneOS.platform")
            .join("DeviceSupport")
            .join(format!("{major}.{minor}"))
            .join("DeveloperDiskImage.dmg")
    }

    pub fn resolve_lldb_server(&self, target: TargetCompilationUnit) -> Result<PathBuf> {
        match target.target_platform() {
            TargetPlatform::Android => {
                let ndk = self.resolve_android_ndk();
                let lib_dir = ndk
                    .join("usr")
                    .join("lib")
                    .join(target.android_ndk_triple());
                Ok(lib_dir.join("lldb-server"))
            }
            TargetPlatform::Ios => {
                anyhow::bail!(
                    "Direct lldb-server path resolution for iOS devices is not supported; iOS debugserver is mounted via DeveloperDiskImage"
                );
            }
            _ => Ok(which::which("lldb-server")?),
        }
    }

    pub fn linux_sysroot(&self) -> PathBuf {
        let arch = self
            .build_target()
            .target_architectures()
            .first()
            .copied()
            .unwrap_or(TargetArch::X64);
        self.linux_sysroot_for(arch)
    }

    pub fn linux_sysroot_for(&self, arch: TargetArch) -> PathBuf {
        let arch_name = match arch {
            TargetArch::X64 => "Linux.sysroot-x86_64",
            TargetArch::Arm64 => "Linux.sysroot-aarch64",
        };
        if let Some(artifact) = crate::toolchain::catalog::ToolCatalog::get_sysroot(arch_name) {
            let catalog_path = self
                .cache_directory()
                .join("sysroots")
                .join(artifact.name.as_ref())
                .join(artifact.version.as_ref());
            if catalog_path.exists() {
                return catalog_path;
            }
        }
        let structured = self
            .cache_directory()
            .join("sysroots")
            .join("Linux.sysroot");
        if structured.exists() {
            return structured;
        }
        if let Some(artifact) = crate::toolchain::catalog::ToolCatalog::get_sysroot(arch_name) {
            self.cache_directory()
                .join("sysroots")
                .join(artifact.name.as_ref())
                .join(artifact.version.as_ref())
        } else {
            structured
        }
    }

    pub fn linux_musl_sysroot_for(&self, arch: TargetArch) -> Option<PathBuf> {
        let arch_name = match arch {
            TargetArch::X64 => "Linux.musl-sysroot-x86_64",
            TargetArch::Arm64 => "Linux.musl-sysroot-aarch64",
        };
        let artifact = crate::toolchain::catalog::ToolCatalog::get_sysroot(arch_name)?;
        let catalog_path = self
            .cache_directory()
            .join("sysroots")
            .join(artifact.name.as_ref())
            .join(artifact.version.as_ref());
        if catalog_path.join(".complete").exists() {
            Some(catalog_path)
        } else {
            None
        }
    }
}

fn resolve_cached_apple_sysroot_in(
    cache_dir: &Path,
    sdk_name: &str,
    requested_ver: Option<&str>,
    default_ver: &str,
) -> PathBuf {
    let sdk_root = cache_dir.join("sysroots").join(sdk_name);
    let ver = requested_ver.unwrap_or(default_ver);
    let default_versioned = sdk_root.join(ver);
    if default_versioned.join(".complete").exists()
        || default_versioned.join("SDKSettings.json").exists()
    {
        return dunce::simplified(&default_versioned).to_path_buf();
    }
    if let Some(artifact) = crate::toolchain::catalog::ToolCatalog::get_sysroot(sdk_name) {
        let catalog_path = cache_dir
            .join("sysroots")
            .join(artifact.name.as_ref())
            .join(artifact.version.as_ref());
        if catalog_path.join(".complete").exists() || catalog_path.join("SDKSettings.json").exists()
        {
            return dunce::simplified(&catalog_path).to_path_buf();
        }
    }
    // Scan for any complete versioned subdirectory (e.g. 14.0, 17.4, or imported 18.x)
    if let Ok(entries) = std::fs::read_dir(&sdk_root) {
        let mut candidates: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.is_dir() && (p.join(".complete").exists() || p.join("SDKSettings.json").exists())
            })
            .collect();
        candidates.sort();
        if let Some(latest) = candidates.pop() {
            return dunce::simplified(&latest).to_path_buf();
        }
    }
    // Support legacy flat layout only when it actually contains SDK files
    if sdk_root.join("SDKSettings.json").exists() || sdk_root.join("usr").join("lib").exists() {
        return dunce::simplified(&sdk_root).to_path_buf();
    }
    dunce::simplified(&default_versioned).to_path_buf()
}

fn env_override_apple_sdk(primary_var: &str, legacy_var: &str) -> Option<PathBuf> {
    let raw = std::env::var(primary_var)
        .or_else(|_| std::env::var(legacy_var))
        .ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let path = PathBuf::from(trimmed);
    if crate::toolchain::apple_discovery::AppleSdkDiscovery::is_valid_apple_sdk(&path) {
        Some(dunce::simplified(&path).to_path_buf())
    } else {
        None
    }
}

fn looks_like_iphoneos_device_sdk(path: &Path) -> bool {
    if let Ok(settings) = std::fs::read_to_string(path.join("SDKSettings.json")) {
        let lower = settings.to_ascii_lowercase();
        if lower.contains("\"iphonesimulator\"") {
            return false;
        }
        if lower.contains("\"iphoneos\"") {
            return true;
        }
    }
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.to_ascii_lowercase().contains("iphoneos"))
}

fn looks_like_iphonesimulator_sdk(path: &Path) -> bool {
    if let Ok(settings) = std::fs::read_to_string(path.join("SDKSettings.json")) {
        let lower = settings.to_ascii_lowercase();
        if lower.contains("\"iphonesimulator\"") {
            return true;
        }
        if lower.contains("\"iphoneos\"") {
            return false;
        }
    }
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.to_ascii_lowercase().contains("iphonesimulator"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_cached_apple_sysroot_prefers_versioned_over_parent_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let versioned = tmp.path().join("sysroots/iPhoneOS.sdk/17.4");
        std::fs::create_dir_all(&versioned).unwrap();
        std::fs::write(versioned.join(".complete"), b"").unwrap();

        let resolved =
            resolve_cached_apple_sysroot_in(tmp.path(), "iPhoneOS.sdk", Some("17.4"), "16.5");
        assert_eq!(resolved, dunce::simplified(&versioned).to_path_buf());
    }
}
