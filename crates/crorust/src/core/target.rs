use anyhow::Result;
use clap::ValueEnum;
use crorust_common::IdentityKeypair;
use std::fmt;
use std::path::{Path, PathBuf};

/// Cargo optimization profile selected for compilation and packaging.
#[derive(Clone, Copy, Debug, Eq, PartialEq, PartialOrd, Ord, serde::Serialize)]
pub enum TargetOpt {
    /// Unoptimized debug build.
    Debug,
    /// Optimized release build.
    Release,
}

impl fmt::Display for TargetOpt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Debug => "debug",
            Self::Release => "release",
        };
        f.write_str(label)
    }
}

/// Supported deployment target operating system or runtime.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq, PartialOrd, Ord, Hash, ValueEnum, serde::Serialize)]
pub enum TargetPlatform {
    /// Android (`.apk` / `.aab`).
    Android,
    /// iOS (`.app` / `.ipa`).
    Ios,
    /// Linux (`.AppDir` / `.AppImage`).
    Linux,
    /// macOS (`.app` / `.dmg`).
    Macos,
    /// Windows (`.exe` / `.msix`).
    Windows,
    /// WebAssembly (`dist/`).
    Web,
}

impl TargetPlatform {
    /// Detects the host workstation OS as a [`TargetPlatform`].
    pub fn detect_host() -> Result<Self> {
        if cfg!(target_os = "linux") {
            Ok(Self::Linux)
        } else if cfg!(target_os = "macos") {
            Ok(Self::Macos)
        } else if cfg!(target_os = "windows") {
            Ok(Self::Windows)
        } else {
            anyhow::bail!("Unsupported host workstation operating system environment")
        }
    }
}

impl fmt::Display for TargetPlatform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let tag = match self {
            Self::Android => "android",
            Self::Ios => "ios",
            Self::Linux => "linux",
            Self::Macos => "macos",
            Self::Windows => "windows",
            Self::Web => "web",
        };
        f.write_str(tag)
    }
}

/// Supported target CPU instruction set architecture.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq, PartialOrd, Ord, ValueEnum, serde::Serialize)]
pub enum TargetArch {
    /// 64-bit ARM (`aarch64` / `arm64-v8a`).
    Arm64,
    /// 64-bit x86 (`x86_64`).
    X64,
}

impl TargetArch {
    /// Detects the host workstation CPU architecture as a [`TargetArch`].
    pub fn detect_host() -> Result<Self> {
        if cfg!(target_arch = "x86_64") {
            Ok(Self::X64)
        } else if cfg!(target_arch = "aarch64") {
            Ok(Self::Arm64)
        } else {
            anyhow::bail!("Unsupported host CPU instruction set for native build orchestration")
        }
    }
}

impl fmt::Display for TargetArch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let arch_tag = match self {
            Self::Arm64 => "arm64",
            Self::X64 => "x64",
        };
        f.write_str(arch_tag)
    }
}

/// Output packaging format emitted for a target platform.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq, PartialOrd, Ord, ValueEnum, serde::Serialize)]
pub enum PackageFormat {
    /// Android App Bundle (`.aab`).
    Aab,
    /// Android Application Package (`.apk`).
    Apk,
    /// Apple `.app` bundle directory.
    Appbundle,
    /// Linux `AppDir` directory tree.
    Appdir,
    /// Linux Type-2 `.AppImage` executable.
    Appimage,
    /// macOS `.dmg` disk image.
    Dmg,
    /// Standalone Windows `.exe` executable.
    Exe,
    /// iOS `.ipa` archive.
    Ipa,
    /// Windows `.msix` OPC package.
    Msix,
    /// Web static `dist/` bundle.
    Web,
}

impl fmt::Display for PackageFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let repr = match self {
            Self::Aab => "aab",
            Self::Apk => "apk",
            Self::Appbundle => "appbundle",
            Self::Appdir => "appdir",
            Self::Appimage => "appimage",
            Self::Dmg => "dmg",
            Self::Exe => "exe",
            Self::Ipa => "ipa",
            Self::Msix => "msix",
            Self::Web => "web",
        };
        f.write_str(repr)
    }
}

impl PackageFormat {
    /// Returns the default package format for `os`, `profile`, and Android Gradle mode.
    pub fn default_for_platform(
        os: TargetPlatform,
        profile: TargetOpt,
        use_gradle_flow: bool,
    ) -> Self {
        match os {
            TargetPlatform::Android => {
                if profile == TargetOpt::Release && use_gradle_flow {
                    Self::Aab
                } else {
                    Self::Apk
                }
            }
            TargetPlatform::Ios => {
                if profile == TargetOpt::Release {
                    Self::Ipa
                } else {
                    Self::Appbundle
                }
            }
            TargetPlatform::Linux => {
                if profile == TargetOpt::Release {
                    Self::Appimage
                } else {
                    Self::Appdir
                }
            }
            TargetPlatform::Macos => {
                if profile == TargetOpt::Release {
                    Self::Dmg
                } else {
                    Self::Appbundle
                }
            }
            TargetPlatform::Windows => Self::Exe,
            TargetPlatform::Web => Self::Web,
        }
    }

    /// Returns the file extension (without leading dot) for this package format.
    pub fn file_extension(self) -> &'static str {
        match self {
            Self::Aab => "aab",
            Self::Apk => "apk",
            Self::Appbundle => "app",
            Self::Appdir => "AppDir",
            Self::Appimage => "AppImage",
            Self::Dmg => "dmg",
            Self::Exe => "exe",
            Self::Ipa => "ipa",
            Self::Msix => "msix",
            Self::Web => "web",
        }
    }

    /// Returns `true` when this package format bundles multiple CPU architectures into one file.
    pub fn allows_multiarch_payload(self) -> bool {
        self == Self::Aab || self == Self::Apk
    }
}

/// Target distribution storefront policy.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq, PartialOrd, Ord, ValueEnum, serde::Serialize)]
pub enum AppStore {
    /// Apple App Store / TestFlight distribution.
    Apple,
    /// Microsoft Store distribution.
    Microsoft,
    /// Google Play Store distribution.
    Play,
    /// Direct sideload / out-of-store distribution.
    Sideload,
}

impl fmt::Display for AppStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let store_tag = match self {
            Self::Apple => "apple",
            Self::Microsoft => "microsoft",
            Self::Play => "play",
            Self::Sideload => "sideload",
        };
        f.write_str(store_tag)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, PartialOrd, Ord, serde::Serialize)]
pub enum AppleTargetEnv {
    Device,
    Simulator,
}

impl fmt::Display for AppleTargetEnv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let env_label = match self {
            Self::Device => "device",
            Self::Simulator => "sim",
        };
        f.write_str(env_label)
    }
}

#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    Eq,
    PartialEq,
    PartialOrd,
    Ord,
    Hash,
    serde::Serialize,
    serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum LinuxLibcVariant {
    #[default]
    Gnu,
    Musl,
}

impl fmt::Display for LinuxLibcVariant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let libc_label = match self {
            Self::Gnu => "gnu",
            Self::Musl => "musl",
        };
        f.write_str(libc_label)
    }
}

/// Single `(platform, arch, opt)` compilation unit passed to Cargo and platform packagers.
#[derive(Clone, Copy, Debug, Eq, PartialEq, PartialOrd, Ord, serde::Serialize)]
pub struct TargetCompilationUnit {
    platform: TargetPlatform,
    arch: TargetArch,
    opt: TargetOpt,
    apple_env: Option<AppleTargetEnv>,
    linux_libc: Option<LinuxLibcVariant>,
}

impl TargetCompilationUnit {
    /// Creates a new compilation unit for `target_os`, `instruction_set`, and `build_opt`.
    pub fn new(
        target_os: TargetPlatform,
        instruction_set: TargetArch,
        build_opt: TargetOpt,
    ) -> Self {
        Self {
            platform: target_os,
            arch: instruction_set,
            opt: build_opt,
            apple_env: None,
            linux_libc: None,
        }
    }

    /// Attaches an Apple device vs. simulator environment qualifier.
    pub fn with_apple_env(mut self, environment_kind: AppleTargetEnv) -> Self {
        self.apple_env = Some(environment_kind);
        self
    }

    /// Attaches a Linux libc variant (`gnu` or `musl`).
    pub fn with_linux_libc(mut self, c_library: LinuxLibcVariant) -> Self {
        self.linux_libc = Some(c_library);
        self
    }

    /// Returns the target operating system or runtime.
    #[inline]
    pub fn target_platform(self) -> TargetPlatform {
        self.platform
    }

    /// Returns the target CPU architecture.
    #[inline]
    pub fn target_arch(self) -> TargetArch {
        self.arch
    }

    /// Returns the Cargo optimization profile.
    #[inline]
    pub fn optimization_profile(self) -> TargetOpt {
        self.opt
    }

    /// Returns the Apple environment qualifier, if applicable.
    #[inline]
    pub fn target_apple_env(self) -> Option<AppleTargetEnv> {
        self.apple_env
    }

    /// Returns the Linux libc variant, if applicable.
    #[inline]
    pub fn target_linux_libc(self) -> Option<LinuxLibcVariant> {
        self.linux_libc
    }

    /// Formats the Clang `-m*-version-min=` flag for Apple targets.
    pub fn apple_version_min_flag(&self, minimum_release: &str) -> Option<String> {
        if self.platform == TargetPlatform::Ios {
            let flag = if self.apple_env == Some(AppleTargetEnv::Simulator) {
                format!("-mios-simulator-version-min={minimum_release}")
            } else {
                format!("-miphoneos-version-min={minimum_release}")
            };
            Some(flag)
        } else if self.platform == TargetPlatform::Macos {
            Some(format!("-mmacosx-version-min={minimum_release}"))
        } else {
            None
        }
    }

    /// Returns the Android NDK ABI enum corresponding to this Android unit.
    pub fn android_target_abi(self) -> crorust_android::AndroidAbi {
        assert_eq!(
            self.target_platform(),
            TargetPlatform::Android,
            "ABI lookup requires Android platform"
        );
        if self.target_arch() == TargetArch::Arm64 {
            crorust_android::AndroidAbi::Arm64V8a
        } else {
            crorust_android::AndroidAbi::X86_64
        }
    }

    /// Returns the Android NDK target triple string corresponding to this Android unit.
    pub fn android_ndk_triple(self) -> &'static str {
        assert_eq!(
            self.target_platform(),
            TargetPlatform::Android,
            "NDK triple requires Android platform"
        );
        if self.target_arch() == TargetArch::Arm64 {
            "aarch64-linux-android"
        } else {
            "x86_64-linux-android"
        }
    }

    /// Returns the Rust target triple used with `cargo --target`.
    pub fn rust_target_triple(self) -> Result<&'static str> {
        let triple = match self.platform {
            TargetPlatform::Android => match self.arch {
                TargetArch::Arm64 => "aarch64-linux-android",
                TargetArch::X64 => "x86_64-linux-android",
            },
            TargetPlatform::Ios => match self.arch {
                TargetArch::Arm64 if self.apple_env == Some(AppleTargetEnv::Simulator) => {
                    "aarch64-apple-ios-sim"
                }
                TargetArch::Arm64 => "aarch64-apple-ios",
                TargetArch::X64 => "x86_64-apple-ios",
            },
            TargetPlatform::Macos => match self.arch {
                TargetArch::Arm64 => "aarch64-apple-darwin",
                TargetArch::X64 => "x86_64-apple-darwin",
            },
            TargetPlatform::Windows => match self.arch {
                TargetArch::Arm64 => "aarch64-pc-windows-msvc",
                TargetArch::X64 => "x86_64-pc-windows-msvc",
            },
            TargetPlatform::Linux => match (self.arch, self.linux_libc) {
                (TargetArch::Arm64, Some(LinuxLibcVariant::Musl)) => "aarch64-unknown-linux-musl",
                (TargetArch::Arm64, _) => "aarch64-unknown-linux-gnu",
                (TargetArch::X64, Some(LinuxLibcVariant::Musl)) => "x86_64-unknown-linux-musl",
                (TargetArch::X64, _) => "x86_64-unknown-linux-gnu",
            },
            TargetPlatform::Web => "wasm32-unknown-unknown",
        };
        Ok(triple)
    }

    /// Returns the Clang `--target=<triple>` value corresponding to this compilation unit.
    ///
    /// Rust uses `aarch64-apple-ios-sim` for arm64 iOS Simulator builds, whereas Clang expects
    /// `arm64-apple-ios-simulator` (and `x86_64-apple-ios-simulator` for x86_64 simulator).
    /// Environment variable keys (`CFLAGS_<triple>`, `BINDGEN_EXTRA_CLANG_ARGS_<triple>`) must
    /// continue using [`Self::rust_target_triple`].
    pub fn clang_target_triple(self) -> Result<&'static str> {
        match (self.platform, self.arch, self.apple_env) {
            (TargetPlatform::Ios, TargetArch::Arm64, Some(AppleTargetEnv::Simulator)) => {
                Ok("arm64-apple-ios-simulator")
            }
            (TargetPlatform::Ios, TargetArch::X64, Some(AppleTargetEnv::Simulator)) => {
                Ok("x86_64-apple-ios-simulator")
            }
            _ => self.rust_target_triple(),
        }
    }

    /// Returns `true` if this unit matches the current host OS, CPU, and standard runtime.
    pub fn targets_current_host(self) -> Result<bool> {
        let match_os = self.target_platform() == TargetPlatform::detect_host()?;
        let match_cpu = self.target_arch() == TargetArch::detect_host()?;
        let standard_runtime = self.apple_env.is_none()
            && self.linux_libc.unwrap_or(LinuxLibcVariant::Gnu) == LinuxLibcVariant::Gnu;
        Ok(match_os && match_cpu && standard_runtime)
    }

    /// Returns `true` if this target produces `cdylib` artifacts under default linking.
    ///
    /// Static Linux musl targets (`*-unknown-linux-musl`) enable `+crt-static` by default,
    /// so `rustc` drops the `cdylib` crate type instead of emitting a `.so` file.
    pub fn supports_cdylib(self) -> bool {
        self.target_linux_libc() != Some(LinuxLibcVariant::Musl)
    }
}

impl fmt::Display for TargetCompilationUnit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-{}", self.platform, self.arch)?;
        if let Some(env_marker) = self.apple_env {
            write!(f, "-{env_marker}")?;
        }
        if let Some(libc_kind) = self.linux_libc {
            if libc_kind == LinuxLibcVariant::Musl {
                write!(f, "-{libc_kind}")?;
            }
        }
        write!(f, "-{}", self.opt)
    }
}

/// Resolved build target, architectures, package format, device, and signing configuration.
#[derive(Clone, Debug)]
pub struct SessionBuildTarget {
    pub(crate) opt: TargetOpt,
    pub(crate) platform: TargetPlatform,
    pub(crate) archs: Vec<TargetArch>,
    pub(crate) format: PackageFormat,
    pub(crate) apple_env: Option<AppleTargetEnv>,
    pub(crate) linux_libc: Option<LinuxLibcVariant>,
    pub(crate) squashfs_backend: Option<crorust_linux::SquashfsBackend>,
    pub(crate) device: Option<crate::devices::TargetDevice>,
    pub(crate) store: Option<AppStore>,
    pub(crate) signer: Option<IdentityKeypair>,
    pub(crate) provisioning_profile: Option<Vec<u8>>,
    pub(crate) api_key: Option<PathBuf>,
    pub(crate) timestamp_url: Option<String>,
    pub(crate) android_gradle: bool,
    pub(crate) android_lineage_path: Option<PathBuf>,
    pub(crate) android_legacy_v2_signer_path: Option<PathBuf>,
    pub(crate) android_signing_scheme: Option<crate::config::AndroidSigningSchemeConfig>,
    pub(crate) android_rsa_pss: bool,
    pub(crate) android_rotation_min_sdk: Option<u32>,
    pub(crate) allow_debug_signing: bool,
}

impl SessionBuildTarget {
    /// Returns the active optimization profile.
    #[inline]
    pub fn optimization_profile(&self) -> TargetOpt {
        self.opt
    }

    /// Returns the target platform.
    #[inline]
    pub fn target_platform(&self) -> TargetPlatform {
        self.platform
    }

    /// Returns the ordered slice of target CPU architectures.
    #[inline]
    pub fn target_architectures(&self) -> &[TargetArch] {
        &self.archs
    }

    /// Returns the selected output package format.
    #[inline]
    pub fn package_format(&self) -> PackageFormat {
        self.format
    }

    /// Returns the Apple target environment qualifier, if any.
    #[inline]
    pub fn target_apple_env(&self) -> Option<AppleTargetEnv> {
        self.apple_env
    }

    /// Returns the Linux libc variant, if any.
    #[inline]
    pub fn target_linux_libc(&self) -> Option<LinuxLibcVariant> {
        self.linux_libc
    }

    /// Returns the selected SquashFS backend override for Linux AppImages.
    #[inline]
    pub fn target_squashfs_backend(&self) -> Option<crorust_linux::SquashfsBackend> {
        self.squashfs_backend
    }

    /// Returns the resolved target device for run/deploy/debug, if any.
    #[inline]
    pub fn target_device(&self) -> Option<&crate::devices::TargetDevice> {
        self.device.as_ref()
    }

    /// Returns the target distribution store profile, if set.
    #[inline]
    pub fn target_store(&self) -> Option<AppStore> {
        self.store
    }

    /// Iterates over each [`TargetCompilationUnit`] implied by this target configuration.
    pub fn iter_compile_targets(&self) -> impl Iterator<Item = TargetCompilationUnit> + '_ {
        self.archs.iter().map(move |&instruction_set| {
            let mut unit = TargetCompilationUnit::new(self.platform, instruction_set, self.opt);
            if let Some(target_env) = self.apple_env {
                unit = unit.with_apple_env(target_env);
            }
            if let Some(target_libc) = self.linux_libc {
                unit = unit.with_linux_libc(target_libc);
            }
            unit
        })
    }

    /// Returns `true` if the selected target device represents the current host workstation.
    pub fn targets_current_host(&self) -> bool {
        self.device
            .as_ref()
            .map(|d| d.targets_current_host())
            .unwrap_or(false)
    }

    /// Returns the loaded signing identity keypair, if provided.
    #[inline]
    pub fn target_signer(&self) -> Option<&IdentityKeypair> {
        self.signer.as_ref()
    }

    /// Returns raw Apple `.mobileprovision` bytes, if provided.
    #[inline]
    pub fn apple_provisioning_profile(&self) -> Option<&[u8]> {
        self.provisioning_profile.as_deref()
    }

    /// Returns the path to the App Store Connect `.p8` API key, if configured.
    #[inline]
    pub fn apple_api_key(&self) -> Option<&Path> {
        self.api_key.as_deref()
    }

    /// Returns the RFC 3161 timestamp authority URL for Windows signing, if configured.
    #[inline]
    pub fn windows_timestamp_url(&self) -> Option<&str> {
        self.timestamp_url.as_deref()
    }

    /// Returns `true` when Android packaging uses the opt-in Gradle fallback.
    #[inline]
    pub fn is_android_gradle_enabled(&self) -> bool {
        self.android_gradle
    }

    /// Returns the Android APK v3 signing key-rotation lineage file path, if configured.
    #[inline]
    pub fn android_lineage_path(&self) -> Option<&Path> {
        self.android_lineage_path.as_deref()
    }

    /// Returns the legacy APK v2 signer PEM path used during key rotation, if configured.
    #[inline]
    pub fn android_legacy_v2_signer_path(&self) -> Option<&Path> {
        self.android_legacy_v2_signer_path.as_deref()
    }

    /// Returns the configured Android APK signature scheme override.
    #[inline]
    pub fn android_signing_scheme(&self) -> Option<crate::config::AndroidSigningSchemeConfig> {
        self.android_signing_scheme
    }

    /// Returns `true` when RSA-PSS is preferred for Android APK signing.
    #[inline]
    pub fn android_rsa_pss(&self) -> bool {
        self.android_rsa_pss
    }

    /// Returns the minimum SDK level at which Android key rotation applies, if configured.
    #[inline]
    pub fn android_rotation_min_sdk(&self) -> Option<u32> {
        self.android_rotation_min_sdk
    }

    /// Returns `true` when debug-key release signing is explicitly permitted.
    #[inline]
    pub fn allow_debug_signing(&self) -> bool {
        self.allow_debug_signing
    }
}
