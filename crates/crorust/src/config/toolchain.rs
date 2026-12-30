use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CacheScope {
    Project,
    #[default]
    Global,
}

impl std::str::FromStr for CacheScope {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "project" | "local" => Ok(Self::Project),
            "global" | "shared" => Ok(Self::Global),
            unknown => anyhow::bail!(
                "Invalid cache scope `{unknown}`. Supported values: `global` (default), `project`."
            ),
        }
    }
}

impl std::fmt::Display for CacheScope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Project => write!(f, "project"),
            Self::Global => write!(f, "global"),
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ToolchainConfig {
    pub offline: Option<bool>,
    pub mirror_url: Option<String>,
    pub allow_mirror_fallback: Option<bool>,
    pub nix: Option<bool>,
    pub cache_scope: Option<CacheScope>,
    pub cache_dir: Option<PathBuf>,
    #[serde(default)]
    pub android: Option<ToolchainAndroidConfig>,
    #[serde(default)]
    pub windows: Option<ToolchainWindowsConfig>,
    #[serde(default)]
    pub apple: Option<ToolchainAppleConfig>,
}

impl ToolchainConfig {
    pub fn allow_mirror_fallback(&self) -> bool {
        self.allow_mirror_fallback.unwrap_or(false)
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ToolchainAndroidConfig {
    #[serde(default)]
    pub platform: std::collections::BTreeMap<String, CustomPlatformArtifactConfig>,
    pub ndk: Option<CustomPlatformArtifactConfig>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ToolchainWindowsConfig {
    pub sdk: Option<CustomPlatformArtifactConfig>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ToolchainAppleConfig {
    pub macos_sdk: Option<CustomPlatformArtifactConfig>,
    pub ios_sdk: Option<CustomPlatformArtifactConfig>,
    pub ios_simulator_sdk: Option<CustomPlatformArtifactConfig>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CustomPlatformArtifactConfig {
    pub url: String,
    pub sha256: Option<String>,
}

impl ToolchainConfig {
    pub fn is_offline_enforced(&self) -> bool {
        self.offline.unwrap_or(false)
    }

    pub fn offline(&self) -> bool {
        self.is_offline_enforced()
    }

    pub fn cache_scope(&self) -> CacheScope {
        self.cache_scope.unwrap_or_default()
    }

    pub fn explicit_cache_dir(&self) -> Option<&Path> {
        self.cache_dir.as_deref()
    }

    pub fn cache_dir(&self) -> Option<&Path> {
        self.explicit_cache_dir()
    }

    pub fn get_platform_override(&self, api_level: u32) -> Option<&CustomPlatformArtifactConfig> {
        self.android
            .as_ref()
            .and_then(|a| a.platform.get(&api_level.to_string()))
    }

    pub fn get_android_ndk_override(&self) -> Option<&CustomPlatformArtifactConfig> {
        self.android.as_ref().and_then(|a| a.ndk.as_ref())
    }

    pub fn get_windows_sdk_override(&self) -> Option<&CustomPlatformArtifactConfig> {
        self.windows.as_ref().and_then(|w| w.sdk.as_ref())
    }

    pub fn get_macos_sdk_override(&self) -> Option<&CustomPlatformArtifactConfig> {
        self.apple.as_ref().and_then(|a| a.macos_sdk.as_ref())
    }

    pub fn get_ios_sdk_override(&self) -> Option<&CustomPlatformArtifactConfig> {
        self.apple.as_ref().and_then(|a| a.ios_sdk.as_ref())
    }

    pub fn get_ios_simulator_sdk_override(&self) -> Option<&CustomPlatformArtifactConfig> {
        self.apple
            .as_ref()
            .and_then(|a| a.ios_simulator_sdk.as_ref())
    }
}
