mod android;
mod harmonize;
mod merge;
mod platforms;
mod toolchain;

#[cfg_attr(not(feature = "unstable-internals"), allow(unused_imports))]
pub use android::{
    AndroidActivityConfig, AndroidDebugIdentityConfig, AndroidGameActivityConfig,
    AndroidPlatformConfig, AndroidSdkLevels, AndroidSigningConfig, AndroidSigningSchemeConfig,
    GradleConfig, RepositoryEntry, DEFAULT_ANDROID_COMPILE_SDK, DEFAULT_ANDROID_MIN_SDK,
    DEFAULT_ANDROID_TARGET_SDK,
};
#[cfg_attr(not(feature = "unstable-internals"), allow(unused_imports))]
pub use platforms::{
    ContainerEntryAlignment, IosPlatformConfig, LinuxLibcVariant, LinuxPlatformConfig,
    MacosEntitlementsConfig, MacosPlatformConfig, PackagingAssetMapping, SquashfsBackend,
    SquashfsCompression,
    StorageCompressionMode, WebPlatformConfig, WindowsPlatformConfig,
};
pub use toolchain::{
    CacheScope, CustomPlatformArtifactConfig, ToolchainAndroidConfig, ToolchainAppleConfig,
    ToolchainConfig, ToolchainWindowsConfig,
};

use crate::core::target::TargetPlatform;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const DEFAULT_GRADLE_VERSION: &str = "8.7";
pub const DEFAULT_JVM_ARGS: &str = "-Xmx2048m -Dfile.encoding=UTF-8";
pub const DEFAULT_AGP_VERSION: &str = "8.7.3";
pub const DEFAULT_KOTLIN_VERSION: &str = "2.1.0";
pub const DEFAULT_JVM_TARGET: &str = "17";
pub const DEFAULT_MACOS_MIN: &str = "11.0";
pub const DEFAULT_IOS_MIN: &str = "15.0";
pub const DEFAULT_WIN_SDK: &str = "10.0.22621.0";

pub const DEFAULT_ANDROID_CONFIG_CHANGES: &[&str] = &[
    "density",
    "fontScale",
    "keyboard",
    "keyboardHidden",
    "layoutDirection",
    "locale",
    "orientation",
    "screenLayout",
    "screenSize",
    "smallestScreenSize",
    "uiMode",
];

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestConfig {
    pub package: Option<String>,
    pub name: Option<String>,
    pub bin: Option<String>,
    pub version: Option<String>,
    pub version_code: Option<u32>,
    pub icon: Option<PathBuf>,

    #[serde(default)]
    pub toolchain: ToolchainConfig,

    #[serde(default)]
    pub android: AndroidPlatformConfig,

    #[serde(default)]
    pub ios: IosPlatformConfig,

    #[serde(default)]
    pub macos: MacosPlatformConfig,

    #[serde(default)]
    pub linux: LinuxPlatformConfig,

    #[serde(default)]
    pub windows: WindowsPlatformConfig,

    #[serde(default)]
    pub web: WebPlatformConfig,

    #[serde(default)]
    pub webview: WebviewConfig,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebviewConfig {
    pub local_networking: Option<bool>,
}

impl ManifestConfig {
    pub fn parse_project(project_root: &Path, cargo_manifest_path: &Path) -> Result<Self> {
        let manifest_path = project_root.join("manifest.toml");
        if manifest_path.is_file() {
            return Self::parse_file(&manifest_path);
        }

        if cargo_manifest_path.is_file() {
            if let Some(config) = Self::parse_cargo_metadata(cargo_manifest_path)? {
                return Ok(config);
            }
        }

        Ok(Default::default())
    }

    pub fn parse_file<P: AsRef<Path>>(path: P) -> Result<Self> {
        let p = path.as_ref();
        if !p.exists() {
            return Ok(Default::default());
        }
        let raw = std::fs::read_to_string(p)
            .with_context(|| format!("Failed to read manifest file: {}", p.display()))?;
        let config: ManifestConfig = toml::from_str(&raw)
            .with_context(|| format!("Failed to parse TOML manifest schema: {}", p.display()))?;
        Ok(config)
    }

    pub fn parse_cargo_metadata(cargo_toml_path: &Path) -> Result<Option<Self>> {
        let text = std::fs::read_to_string(cargo_toml_path).with_context(|| {
            format!(
                "Failed to read Cargo.toml at `{}`",
                cargo_toml_path.display()
            )
        })?;
        let val: toml::Value = toml::from_str(&text).with_context(|| {
            format!(
                "Failed to parse Cargo.toml at `{}`",
                cargo_toml_path.display()
            )
        })?;

        if let Some(meta) = val
            .get("package")
            .and_then(|p| p.get("metadata"))
            .and_then(|m| m.get("crorust"))
        {
            let config: ManifestConfig = meta.clone().try_into().with_context(|| {
                format!(
                    "Failed to deserialize [package.metadata.crorust] in `{}`",
                    cargo_toml_path.display()
                )
            })?;
            return Ok(Some(config));
        }

        Ok(None)
    }

    pub fn package_id(&self) -> Option<&str> {
        self.package.as_deref()
    }

    pub fn app_name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    pub fn bin(&self) -> Option<&str> {
        self.bin.as_deref()
    }

    pub fn app_version(&self) -> Option<&str> {
        self.version.as_deref()
    }

    pub fn app_version_code(&self) -> Option<u32> {
        self.version_code
    }

    pub fn app_icon(&self, _platform: TargetPlatform) -> Option<&Path> {
        self.icon.as_deref()
    }

    pub fn toolchain(&self) -> &ToolchainConfig {
        &self.toolchain
    }

    pub fn android(&self) -> &AndroidPlatformConfig {
        &self.android
    }

    pub fn android_platform_config(&self) -> &AndroidPlatformConfig {
        &self.android
    }

    pub fn android_platform_config_mut(&mut self) -> &mut AndroidPlatformConfig {
        &mut self.android
    }

    pub fn ios(&self) -> &IosPlatformConfig {
        &self.ios
    }

    pub fn ios_platform_config(&self) -> &IosPlatformConfig {
        &self.ios
    }

    pub fn macos(&self) -> &MacosPlatformConfig {
        &self.macos
    }

    pub fn macos_platform_config(&self) -> &MacosPlatformConfig {
        &self.macos
    }

    pub fn linux(&self) -> &LinuxPlatformConfig {
        &self.linux
    }

    pub fn linux_platform_config(&self) -> &LinuxPlatformConfig {
        &self.linux
    }

    pub fn windows(&self) -> &WindowsPlatformConfig {
        &self.windows
    }

    pub fn windows_platform_config(&self) -> &WindowsPlatformConfig {
        &self.windows
    }

    pub fn web(&self) -> &WebPlatformConfig {
        &self.web
    }

    pub fn web_platform_config(&self) -> &WebPlatformConfig {
        &self.web
    }

    pub fn webview(&self) -> &WebviewConfig {
        &self.webview
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_web_config_parsing() {
        let toml_str = r#"
package = "test-app"

[web]
port = 3000
open = false
address = "127.0.0.1"
watch = ["src", "assets"]
watch_ignore = [".cache", "custom_dir"]
"#;
        let config: ManifestConfig = toml::from_str(toml_str).unwrap();
        assert_eq!(config.web.port, Some(3000));
        assert_eq!(config.web.open, Some(false));
        assert_eq!(config.web.address.as_deref(), Some("127.0.0.1"));
        assert_eq!(
            config.web.watch,
            Some(vec![PathBuf::from("src"), PathBuf::from("assets")])
        );
        assert_eq!(
            config.web.watch_ignore,
            Some(vec![PathBuf::from(".cache"), PathBuf::from("custom_dir")])
        );
    }

    #[test]
    fn test_web_config_deny_unknown_fields() {
        let toml_str = r#"
package = "test-app"

[web]
port = 3000
unknown_option = true
"#;
        let result: Result<ManifestConfig, _> = toml::from_str(toml_str);
        assert!(result.is_err());
    }

    #[test]
    fn test_toolchain_cache_serde_and_merge() {
        let toml_proj = "[toolchain]\ncache_scope = \"project\"\n";
        let cfg_proj: ManifestConfig = toml::from_str(toml_proj).unwrap();
        assert_eq!(cfg_proj.toolchain.cache_scope(), CacheScope::Project);

        let toml_glob = "[toolchain]\ncache_scope = \"global\"\n";
        let cfg_glob: ManifestConfig = toml::from_str(toml_glob).unwrap();
        assert_eq!(cfg_glob.toolchain.cache_scope(), CacheScope::Global);

        let toml_bad = "[toolchain]\ncache_scope = \"unknown_scope\"\n";
        assert!(toml::from_str::<ManifestConfig>(toml_bad).is_err());

        let mut parent: ManifestConfig = toml::from_str(
            r#"
[toolchain]
offline = true
cache_scope = "global"
cache_dir = "/shared/cache"
"#,
        )
        .unwrap();

        let child: ManifestConfig = toml::from_str(
            r#"
[toolchain]
cache_dir = "/project/local/cache"
"#,
        )
        .unwrap();

        parent.merge(child);
        assert!(parent.toolchain.is_offline_enforced());
        assert_eq!(parent.toolchain.cache_scope(), CacheScope::Global);
        assert_eq!(
            parent.toolchain.explicit_cache_dir(),
            Some(Path::new("/project/local/cache"))
        );
    }

    #[test]
    fn test_toolchain_android_platform_overrides() {
        let toml_str = r#"
[toolchain.android.platform.35]
url = "https://dl.google.com/android/repository/platform-35_r02.zip"
sha256 = "0988cacad01b38a18a47bac14a0695f246bc76c1b06c0eeb8eb0dc825ab0c8e0"

[toolchain.android.platform.36]
url = "https://dl.google.com/android/repository/platform-36_r01.zip"
"#;
        let cfg: ManifestConfig = toml::from_str(toml_str).unwrap();
        let p35 = cfg
            .toolchain
            .get_platform_override(35)
            .expect("Override 35 must exist");
        assert_eq!(
            p35.url,
            "https://dl.google.com/android/repository/platform-35_r02.zip"
        );
        assert_eq!(
            p35.sha256.as_deref(),
            Some("0988cacad01b38a18a47bac14a0695f246bc76c1b06c0eeb8eb0dc825ab0c8e0")
        );

        let p36 = cfg
            .toolchain
            .get_platform_override(36)
            .expect("Override 36 must exist");
        assert_eq!(
            p36.url,
            "https://dl.google.com/android/repository/platform-36_r01.zip"
        );
        assert_eq!(p36.sha256, None);

        assert!(cfg.toolchain.get_platform_override(34).is_none());

        // Test merge
        let mut parent = ManifestConfig::default();
        parent.merge(cfg);
        assert!(parent.toolchain.get_platform_override(35).is_some());

        // Test deny_unknown_fields rejects invalid keys
        let bad_toml = r#"
[toolchain.android.platform.35]
url = "https://example.com/test.zip"
unknown_field = "invalid"
"#;
        assert!(toml::from_str::<ManifestConfig>(bad_toml).is_err());
    }
}
