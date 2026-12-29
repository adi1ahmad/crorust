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
                self.cargo_session().package_root_path().join(normalized)
            }
        })
    }

    /// Locates the Android SDK root using manifest overrides, environment, cache, and host discovery.
    pub fn locate_android_sdk(&self) -> PathBuf {
        let android_cfg = self.manifest_config().android_platform_config();
        let has_custom_override = android_cfg.sdk.is_some();
        let tier1 = self
            .resolve_configured_path(android_cfg.sdk.as_deref())
            .filter(|sdk| sdk.exists())
            .map(|sdk| dunce::simplified(&sdk).to_path_buf());

        let compile_sdk = self.android_compile_sdk_version();
        let cached_root = self.resolve_android_sdk();
        let tier3 = has_complete_android_platform(&cached_root, compile_sdk)
            .then(|| dunce::simplified(&cached_root).to_path_buf());

        resolve_four_tier(
            tier1,
            &["CRORUST_ANDROID_SDK"],
            tier3,
            || {
                if let Ok(path) = std::env::var("ANDROID_HOME").map(PathBuf::from) {
                    if path.exists() {
                        return Some(dunce::simplified(&path).to_path_buf());
                    }
                }
                if let Ok(path) = std::env::var("ANDROID_SDK_ROOT").map(PathBuf::from) {
                    if path.exists() {
                        return Some(dunce::simplified(&path).to_path_buf());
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

                candidates
                    .into_iter()
                    .flatten()
                    .find(|c| c.exists())
                    .map(|c| dunce::simplified(&c).to_path_buf())
            },
            cached_root,
            !has_custom_override && self.host_sdk_discovery_enabled(),
        )
    }

    /// Resolves the path to `platforms/android-<compileSdk>/android.jar`.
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

    /// Resolves the Windows SDK root directory.
    pub fn resolve_windows_sdk(&self) -> PathBuf {
        let windows_cfg = self.manifest_config().windows_platform_config();
        let tier1 = self
            .resolve_configured_path(windows_cfg.sdk.as_deref())
            .filter(|sdk| sdk.exists())
            .map(|sdk| dunce::simplified(&sdk).to_path_buf());

        let versioned_win_sdk = self
            .cache_directory()
            .join("sysroots")
            .join("Windows.sdk")
            .join(windows_cfg.sdk_version());

        let tier3 = {
            let mut found = None;
            if has_complete_marker(&versioned_win_sdk) {
                found = Some(dunce::simplified(&versioned_win_sdk).to_path_buf());
            } else if let Some(artifact) =
                crate::toolchain::catalog::ToolCatalog::get_sysroot("Windows.sdk")
            {
                let catalog_path = self
                    .cache_directory()
                    .join("sysroots")
                    .join(artifact.name.as_ref())
                    .join(artifact.version.as_ref());
                if has_complete_marker(&catalog_path) {
                    found = Some(dunce::simplified(&catalog_path).to_path_buf());
                }
            }
            if found.is_none() {
                let structured = self.cache_directory().join("sysroots").join("Windows.sdk");
                if has_complete_marker(&structured) {
                    found = Some(dunce::simplified(&structured).to_path_buf());
                } else if let Ok(entries) = std::fs::read_dir(&structured) {
                    let mut candidates: Vec<PathBuf> = entries
                        .flatten()
                        .filter_map(|entry| {
                            let name = entry.file_name();
                            if name.to_string_lossy().starts_with('.') {
                                return None;
                            }
                            let p = entry.path();
                            (p.is_dir() && has_complete_marker(&p)).then_some(p)
                        })
                        .collect();
                    candidates.sort();
                    if let Some(best) = candidates.pop() {
                        found = Some(dunce::simplified(&best).to_path_buf());
                    }
                }
            }
            found
        };

        resolve_four_tier(
            tier1,
            &["CRORUST_WINDOWS_SDK"],
            tier3,
            || None,
            dunce::simplified(&versioned_win_sdk).to_path_buf(),
            self.host_sdk_discovery_enabled(),
        )
    }

    /// Default macOS SDK version used when none is specified in `manifest.toml`.
    pub const DEFAULT_MACOS_SDK_VERSION: &'static str = "14.0";

    /// Resolves the macOS SDK (`MacOSX.sdk`) root directory.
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

    /// Returns the managed `Android.sdk` directory path inside the cache.
    pub fn resolve_android_sdk(&self) -> PathBuf {
        self.cache_directory().join("Android.sdk")
    }

    /// Resolves the root Android NDK directory containing `toolchains/` from a candidate path.
    pub fn resolve_ndk_sysroot(path: &Path) -> PathBuf {
        resolve_ndk_sysroot(path)
    }

    /// Resolves the Android NDK root using manifest overrides, cache, environment, and host discovery.
    pub fn resolve_android_ndk(&self) -> PathBuf {
        let host_triple = self.cargo_session().host_triple();
        let android_cfg = self.manifest_config().android_platform_config();
        let expected_version = android_cfg.ndk_version.as_deref();
        let has_custom_override = android_cfg.ndk.is_some()
            || self
                .manifest_config()
                .toolchain()
                .get_android_ndk_override()
                .is_some();

        let tier1 = self
            .resolve_configured_path(android_cfg.ndk.as_deref())
            .filter(|ndk| {
                ndk.exists()
                    && crate::toolchain::catalog::is_ndk_version_compatible(ndk, expected_version)
                    && (!ndk.join("toolchains").join("llvm").join("prebuilt").exists()
                        || is_healthy_android_ndk(ndk))
            })
            .map(|ndk| resolve_ndk_sysroot(&ndk));

        let catalog_ndk = crate::toolchain::catalog::ToolCatalog::get_ndk();
        let ndk_cache_dir = |ver: &str| {
            self.cache_directory()
                .join("tools")
                .join(host_triple)
                .join("ndk")
                .join(ver)
        };

        let is_tier3_ndk_usable = |candidate: &Path| {
            candidate.join(".complete").is_file()
                && (!candidate.join("toolchains").join("llvm").join("prebuilt").exists()
                    || is_healthy_android_ndk(candidate))
        };

        let tier3 = {
            let mut found = None;
            if let Some(ver) = expected_version {
                let candidate = ndk_cache_dir(ver);
                if is_tier3_ndk_usable(&candidate) {
                    found = Some(resolve_ndk_sysroot(&candidate));
                }
            }
            if found.is_none() {
                let catalog_namespaced = ndk_cache_dir(catalog_ndk.version.as_ref());
                if is_tier3_ndk_usable(&catalog_namespaced)
                    && crate::toolchain::catalog::is_ndk_version_compatible(
                        &catalog_namespaced,
                        expected_version,
                    )
                {
                    found = Some(resolve_ndk_sysroot(&catalog_namespaced));
                }
            }
            if found.is_none() {
                let default_namespaced = ndk_cache_dir("default");
                if is_tier3_ndk_usable(&default_namespaced)
                    && crate::toolchain::catalog::is_ndk_version_compatible(
                        &default_namespaced,
                        expected_version,
                    )
                {
                    found = Some(resolve_ndk_sysroot(&default_namespaced));
                }
            }
            found
        };

        let fallback = if let Some(ndk_version) = expected_version {
            ndk_cache_dir(ndk_version)
        } else {
            ndk_cache_dir(catalog_ndk.version.as_ref())
        };

        let resolved = resolve_four_tier(
            tier1,
            &["CRORUST_ANDROID_NDK"],
            tier3,
            || {
                let env_ndk = || {
                    for var in ["ANDROID_NDK_ROOT", "ANDROID_NDK_HOME", "NDK_HOME"] {
                        if let Ok(val) = std::env::var(var) {
                            let trimmed = val.trim();
                            if !trimmed.is_empty() {
                                let candidate = PathBuf::from(trimmed);
                                if candidate.exists()
                                    && crate::toolchain::catalog::is_ndk_version_compatible(
                                        &candidate,
                                        expected_version,
                                    )
                                {
                                    if is_healthy_android_ndk(&candidate) {
                                        return Some(resolve_ndk_sysroot(&candidate));
                                    }
                                    tracing::warn!(
                                        "Skipping corrupted or incomplete Android NDK at `{}` (missing or 0-byte clang/llvm-ar)",
                                        candidate.display()
                                    );
                                }
                            }
                        }
                    }
                    None
                };

                if let Some(ndk_version) = expected_version {
                    let local_sdk_ndk = self.locate_android_sdk().join("ndk").join(ndk_version);
                    if local_sdk_ndk.exists()
                        && crate::toolchain::catalog::is_ndk_version_compatible(
                            &local_sdk_ndk,
                            expected_version,
                        )
                    {
                        if is_healthy_android_ndk(&local_sdk_ndk) {
                            return Some(resolve_ndk_sysroot(&local_sdk_ndk));
                        }
                        tracing::warn!(
                            "Skipping corrupted or incomplete Android NDK at `{}` (missing or 0-byte clang/llvm-ar)",
                            local_sdk_ndk.display()
                        );
                    }
                    if let Some(ndk) = env_ndk() {
                        return Some(ndk);
                    }
                } else {
                    if let Some(ndk) = env_ndk() {
                        return Some(ndk);
                    }
                    let ndk_parent = self.locate_android_sdk().join("ndk");
                    if let Ok(entries) = std::fs::read_dir(&ndk_parent) {
                        let mut dirs: Vec<PathBuf> = entries
                            .flatten()
                            .map(|e| e.path())
                            .filter(|p| {
                                p.is_dir()
                                    && crate::toolchain::catalog::is_ndk_version_compatible(
                                        p,
                                        expected_version,
                                    )
                                    && is_healthy_android_ndk(p)
                            })
                            .collect();
                        dirs.sort();
                        if let Some(best) = dirs.pop() {
                            return Some(resolve_ndk_sysroot(&best));
                        }
                    }
                }
                None
            },
            fallback,
            !has_custom_override && self.host_sdk_discovery_enabled(),
        );
        resolve_ndk_sysroot(&resolved)
    }

    /// Locates a valid JDK 17 installation in managed caches or host discovery roots.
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

    /// Locates the Android `d8` compiler binary in SDK `build-tools` or `PATH`.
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

    /// Resolves the iOS device SDK (`iPhoneOS.sdk`) root directory.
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

    /// Resolves the iOS Simulator SDK (`iPhoneSimulator.sdk`) root directory.
    pub fn resolve_ios_simulator_sdk(&self) -> PathBuf {
        let ios_cfg = self.manifest_config().ios_platform_config();
        let has_custom_override = ios_cfg.sdk.is_some()
            || self
                .manifest_config()
                .toolchain()
                .get_ios_simulator_sdk_override()
                .is_some();
        let tier1 = self
            .resolve_configured_path(ios_cfg.sdk.as_deref())
            .filter(|sdk| sdk.exists() && !looks_like_iphoneos_device_sdk(sdk))
            .map(|sdk| dunce::simplified(&sdk).to_path_buf());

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
        let tier3 = (cached.join(".complete").is_file() || cached.join("SDKSettings.json").is_file())
            .then(|| cached.clone());

        if let Some(sdk) = tier1 {
            return sdk;
        }
        if let Some(env_sdk) =
            env_override_apple_sdk("CRORUST_IOS_SIMULATOR_SDK", "IPHONESIMULATOR_SDK_PATH")
        {
            return env_sdk;
        }
        resolve_four_tier(
            None,
            &[],
            tier3,
            || {
                crate::toolchain::apple_discovery::AppleSdkDiscovery::locate_ios_simulator_sdk()
                    .map(|p| dunce::simplified(&p).to_path_buf())
            },
            cached,
            !has_custom_override && self.host_sdk_discovery_enabled(),
        )
    }

    /// Returns the cached `DeveloperDiskImage.dmg` path for iOS version `major.minor`.
    pub fn resolve_developer_disk_image(&self, major: u32, minor: u32) -> PathBuf {
        self.cache_directory()
            .join("iPhoneOS.platform")
            .join("DeviceSupport")
            .join(format!("{major}.{minor}"))
            .join("DeveloperDiskImage.dmg")
    }

    /// Resolves the `lldb-server` binary path for `target`.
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

    /// Resolves the Linux GNU sysroot path for the primary target architecture.
    pub fn linux_sysroot(&self) -> PathBuf {
        let arch = self
            .build_target()
            .target_architectures()
            .first()
            .copied()
            .unwrap_or(TargetArch::X64);
        self.linux_sysroot_for(arch)
    }

    /// Resolves the Linux GNU sysroot path for `arch`.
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
            if catalog_path.join(".complete").is_file() {
                return catalog_path;
            }
        }
        let structured = self
            .cache_directory()
            .join("sysroots")
            .join("Linux.sysroot");
        if structured.join(".complete").is_file() {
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

    /// Resolves the cached static `musl` sysroot path for `arch`, if staged.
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

fn resolve_four_tier(
    tier1_manifest: Option<PathBuf>,
    tier2_env_vars: &[&str],
    tier3_cache_candidate: Option<PathBuf>,
    tier4_host_discovery: impl FnOnce() -> Option<PathBuf>,
    fallback: PathBuf,
    host_discovery_enabled: bool,
) -> PathBuf {
    // Tier 1: Explicit manifest.toml path
    if let Some(p) = tier1_manifest {
        return p;
    }
    // Tier 2: Explicit environment variable override
    for var in tier2_env_vars {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed);
            }
        }
    }
    // Tier 3: Hermetic crorust cache (caller validates `.complete` / `.complete.<arch>`)
    if let Some(cached) = tier3_cache_candidate {
        return cached;
    }
    // Tier 4: Host OS discovery (only when CRORUST_DISABLE_HOST_SDK_DISCOVERY is unset)
    if host_discovery_enabled {
        if let Some(host) = tier4_host_discovery() {
            return host;
        }
    }
    fallback
}

pub(crate) fn has_complete_marker(dir: &Path) -> bool {
    if dir.join(".complete").is_file() {
        return true;
    }
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            if entry
                .file_name()
                .to_str()
                .is_some_and(|n| n.starts_with(".complete."))
                && entry.path().is_file()
            {
                return true;
            }
        }
    }
    false
}

fn has_complete_android_platform(sdk_root: &Path, compile_sdk: u32) -> bool {
    let platform_dir = sdk_root
        .join("platforms")
        .join(format!("android-{compile_sdk}"));
    platform_dir.is_dir() && platform_dir.join(".complete").is_file()
}

fn host_ndk_prebuilt_tags() -> &'static [&'static str] {
    if cfg!(target_os = "windows") {
        &["windows-x86_64", "windows-arm64"]
    } else if cfg!(target_os = "macos") {
        if cfg!(target_arch = "aarch64") {
            &["darwin-arm64", "darwin-x86_64"]
        } else {
            &["darwin-x86_64", "darwin-arm64"]
        }
    } else if cfg!(target_arch = "aarch64") {
        &["linux-aarch64", "linux-x86_64"]
    } else {
        &["linux-x86_64", "linux-aarch64"]
    }
}

fn prebuilt_bin_has_usable_ndk_tools(bin_dir: &Path) -> bool {
    let clang = bin_dir.join(crorust_common::host_executable_name("clang"));
    let llvm_ar = bin_dir.join(crorust_common::host_executable_name("llvm-ar"));
    crate::cargo::tool_resolver::is_usable_executable(&clang)
        && crate::cargo::tool_resolver::is_usable_executable(&llvm_ar)
}

/// Verifies that an Android NDK directory has usable (non-empty, executable) `clang` and
/// `llvm-ar` host toolchain binaries. Rejects corrupted runner NDKs (such as 0-byte `llvm-ar`
/// observed in CI Run 51939767630) while still accepting legacy standalone sysroots (`usr/lib`).
pub(crate) fn is_healthy_android_ndk(ndk_root: &Path) -> bool {
    let prebuilt = ndk_root.join("toolchains").join("llvm").join("prebuilt");
    if prebuilt.is_dir() {
        let mut saw_host_tag = false;
        for tag in host_ndk_prebuilt_tags() {
            let bin_dir = prebuilt.join(tag).join("bin");
            if bin_dir.is_dir() {
                saw_host_tag = true;
                if prebuilt_bin_has_usable_ndk_tools(&bin_dir) {
                    return true;
                }
            }
        }
        if saw_host_tag {
            return false;
        }
        if let Ok(entries) = std::fs::read_dir(&prebuilt) {
            for entry in entries.flatten() {
                let bin_dir = entry.path().join("bin");
                if bin_dir.is_dir() && prebuilt_bin_has_usable_ndk_tools(&bin_dir) {
                    return true;
                }
            }
        }
        return false;
    }

    // Legacy standalone sysroot layout (`<ndk>/usr/lib` without `toolchains/llvm/prebuilt`):
    // if `ndk_root` is itself `<prebuilt>/<host>/sysroot`, verify its sibling `bin/` too.
    if ndk_root.join("usr").join("lib").is_dir() {
        if let Some(sibling_bin) = ndk_root.parent().map(|p| p.join("bin")) {
            if sibling_bin.is_dir() {
                return prebuilt_bin_has_usable_ndk_tools(&sibling_bin);
            }
        }
        return true;
    }

    false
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

    #[test]
    fn test_ndk01_skips_corrupted_zero_byte_env_ndk_in_favor_of_healthy_sibling() -> Result<()> {
        let _guard = crate::core::env::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        struct EnvRestore(Vec<(&'static str, Option<std::ffi::OsString>)>);
        impl EnvRestore {
            fn clear(keys: &[&'static str]) -> Self {
                let saved = keys
                    .iter()
                    .map(|&k| {
                        let prev = std::env::var_os(k);
                        std::env::remove_var(k);
                        (k, prev)
                    })
                    .collect();
                Self(saved)
            }
        }
        impl Drop for EnvRestore {
            fn drop(&mut self) {
                for (k, prev) in &self.0 {
                    match prev {
                        Some(v) => std::env::set_var(k, v),
                        None => std::env::remove_var(k),
                    }
                }
            }
        }

        let _restore = EnvRestore::clear(&[
            "CRORUST_DISABLE_HOST_SDK_DISCOVERY",
            "CRORUST_ANDROID_SDK",
            "CRORUST_ANDROID_NDK",
            "ANDROID_HOME",
            "ANDROID_SDK_ROOT",
            "ANDROID_NDK_ROOT",
            "ANDROID_NDK_HOME",
            "NDK_HOME",
        ]);

        let tmp = tempfile::tempdir()?;
        let root = tmp.path();
        let host_tag = host_ndk_prebuilt_tags()[0];

        let create_ndk = |ndk_dir: &Path, rev: &str, llvm_ar_bytes: &[u8]| -> Result<()> {
            let prebuilt = ndk_dir.join("toolchains/llvm/prebuilt").join(host_tag);
            let bin = prebuilt.join("bin");
            let sysroot = prebuilt.join("sysroot/usr/lib");
            std::fs::create_dir_all(&bin)?;
            std::fs::create_dir_all(&sysroot)?;
            std::fs::write(
                ndk_dir.join("source.properties"),
                format!("Pkg.Desc = Android NDK\nPkg.Revision = {rev}\n"),
            )?;
            let clang = bin.join(crorust_common::host_executable_name("clang"));
            let llvm_ar = bin.join(crorust_common::host_executable_name("llvm-ar"));
            std::fs::write(&clang, b"#!/bin/sh\n")?;
            std::fs::write(&llvm_ar, llvm_ar_bytes)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&clang, std::fs::Permissions::from_mode(0o755))?;
                std::fs::set_permissions(&llvm_ar, std::fs::Permissions::from_mode(0o755))?;
            }
            Ok(())
        };

        let sdk = root.join("android_sdk");
        let corrupted_ndk = sdk.join("ndk").join("27.3.13750724");
        let healthy_ndk = sdk.join("ndk").join("28.2.13676358");
        create_ndk(&corrupted_ndk, "27.3.13750724", b"")?; // 0-byte llvm-ar!
        create_ndk(&healthy_ndk, "28.2.13676358", b"#!/bin/sh\n")?;

        assert!(!is_healthy_android_ndk(&corrupted_ndk));
        assert!(is_healthy_android_ndk(&healthy_ndk));

        std::env::set_var("ANDROID_HOME", &sdk);
        std::env::set_var("ANDROID_NDK_ROOT", &corrupted_ndk);

        let proj = root.join("app");
        std::fs::create_dir_all(proj.join("src"))?;
        std::fs::write(
            proj.join("Cargo.toml"),
            "[package]\nname = \"ndk01-test\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )?;
        std::fs::write(proj.join("src/main.rs"), "fn main() {}\n")?;
        let args = crate::core::args::ProjectBuildArguments {
            cargo: crate::core::args::CargoPipelineArguments {
                project: Some(proj),
                cache_dir: Some(root.join("cache")),
                offline: true,
                ..Default::default()
            },
            build_target: <crate::PlatformTargetArguments as clap::Parser>::parse_from([
                "crorust",
                "--platform",
                "android",
                "--arch",
                "arm64",
            ]),
            verbose: false,
        };
        let ctx = SessionExecutionContext::new(args)?;
        let resolved = ctx.resolve_android_ndk();
        let expected = healthy_ndk
            .join("toolchains/llvm/prebuilt")
            .join(host_tag)
            .join("sysroot");
        assert_eq!(
            resolved,
            dunce::simplified(&expected).to_path_buf(),
            "corrupted 0-byte ANDROID_NDK_ROOT must fall through to healthy sibling NDK"
        );
        Ok(())
    }
}
