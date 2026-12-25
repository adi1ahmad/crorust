use super::{
    PackagingAssetMapping, DEFAULT_AGP_VERSION, DEFAULT_GRADLE_VERSION, DEFAULT_JVM_ARGS,
    DEFAULT_JVM_TARGET, DEFAULT_KOTLIN_VERSION,
};
use crorust_android::manifest::AndroidXmlManifestDescriptor;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

pub const DEFAULT_ANDROID_MIN_SDK: u32 = 21;
pub const DEFAULT_ANDROID_TARGET_SDK: u32 = 34;
pub const DEFAULT_ANDROID_COMPILE_SDK: u32 = 35;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AndroidSdkLevels {
    pub min_sdk: u32,
    pub target_sdk: u32,
    pub compile_sdk: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum AndroidSigningSchemeConfig {
    #[default]
    Auto,
    #[value(name = "v2-v3")]
    V2V3,
    #[value(name = "v1-v2-v3")]
    V1V2V3,
    #[value(name = "v3-only")]
    V3Only,
    #[value(name = "v2-only")]
    V2Only,
}

impl From<AndroidSigningSchemeConfig> for crorust_android::AndroidSigningScheme {
    fn from(cfg: AndroidSigningSchemeConfig) -> Self {
        match cfg {
            AndroidSigningSchemeConfig::Auto => Self::Auto,
            AndroidSigningSchemeConfig::V2V3 => Self::V2V3,
            AndroidSigningSchemeConfig::V1V2V3 => Self::V1V2V3,
            AndroidSigningSchemeConfig::V3Only => Self::V3Only,
            AndroidSigningSchemeConfig::V2Only => Self::V2Only,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AndroidSigningConfig {
    #[serde(default)]
    pub lineage_path: Option<PathBuf>,
    #[serde(default)]
    pub legacy_v2_key_path: Option<PathBuf>,
    #[serde(default)]
    pub signing_scheme: Option<AndroidSigningSchemeConfig>,
    #[serde(default)]
    pub rsa_pss: Option<bool>,
    #[serde(default)]
    pub rotation_min_sdk: Option<u32>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GradleConfig {
    #[serde(default)]
    pub enabled: Option<bool>,
    pub version: Option<String>,
    pub distribution_url: Option<String>,
    pub distribution_sha256: Option<String>,
    pub jvm_args: Option<String>,
}

impl GradleConfig {
    pub fn resolved_version(&self) -> &str {
        self.version.as_deref().unwrap_or(DEFAULT_GRADLE_VERSION)
    }

    pub fn resolved_jvm_args(&self) -> &str {
        self.jvm_args.as_deref().unwrap_or(DEFAULT_JVM_ARGS)
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AndroidDebugIdentityConfig {
    #[serde(default)]
    pub reverse: BTreeMap<String, String>,
    #[serde(default)]
    pub forward: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AndroidPlatformConfig {
    pub min_sdk: Option<u32>,
    pub target_sdk: Option<u32>,
    pub compile_sdk: Option<u32>,
    pub ndk_version: Option<String>,
    pub sdk: Option<PathBuf>,
    pub ndk: Option<PathBuf>,

    #[serde(default)]
    pub use_gradle: Option<bool>,

    #[serde(default)]
    pub gradle: Option<GradleConfig>,

    #[serde(default)]
    pub signing: Option<AndroidSigningConfig>,

    pub agp_version: Option<String>,
    pub kotlin_version: Option<String>,
    pub jvm_target: Option<String>,

    #[serde(default)]
    pub repositories: Vec<RepositoryEntry>,

    #[serde(default)]
    pub dependencies: Vec<String>,

    #[serde(default)]
    pub game_activity: Option<AndroidGameActivityConfig>,

    #[serde(default)]
    pub activity: Option<AndroidActivityConfig>,

    #[serde(default)]
    pub assets: Vec<PackagingAssetMapping>,

    #[serde(default)]
    pub debug: AndroidDebugIdentityConfig,

    #[serde(default)]
    pub manifest: AndroidXmlManifestDescriptor,
}

impl AndroidPlatformConfig {
    pub fn use_gradle(&self) -> bool {
        if let Some(explicit) = self.use_gradle {
            return explicit;
        }
        if let Some(g_cfg) = &self.gradle {
            if let Some(en) = g_cfg.enabled {
                return en;
            }
        }
        false
    }

    pub fn agp_version(&self) -> &str {
        self.agp_version.as_deref().unwrap_or(DEFAULT_AGP_VERSION)
    }

    pub fn kotlin_version(&self) -> &str {
        self.kotlin_version
            .as_deref()
            .unwrap_or(DEFAULT_KOTLIN_VERSION)
    }

    pub fn jvm_target(&self) -> &str {
        self.jvm_target.as_deref().unwrap_or(DEFAULT_JVM_TARGET)
    }

    pub fn game_activity(&self) -> bool {
        if let Some(act) = &self.activity {
            if let Some(t) = &act.activity_type {
                return t.eq_ignore_ascii_case("game") || t.eq_ignore_ascii_case("gameactivity");
            }
        }
        if let Some(ga) = &self.game_activity {
            return ga.is_enabled();
        }
        false
    }

    pub fn is_wry_activity(&self) -> bool {
        self.activity
            .as_ref()
            .and_then(|a| a.activity_type.as_deref())
            .is_some_and(|t| t.eq_ignore_ascii_case("wry"))
    }

    pub fn is_tauri_activity(&self) -> bool {
        self.activity
            .as_ref()
            .and_then(|a| a.activity_type.as_deref())
            .is_some_and(|t| t.eq_ignore_ascii_case("tauri"))
    }

    pub fn is_webview_activity(&self) -> bool {
        self.is_wry_activity() || self.is_tauri_activity()
    }

    pub fn explicit_game_activity_version(&self) -> Option<&str> {
        if let Some(act) = &self.activity {
            if let Some(v) = &act.version {
                return Some(v.as_str());
            }
        }
        self.game_activity
            .as_ref()
            .and_then(|g| g.explicit_version())
    }

    /// Resolves the effective Android SDK levels with a single precedence chain:
    /// top-level fields override legacy `manifest.sdk.*` / `manifest.compile_sdk_version`
    /// fields, which in turn override the shared defaults.
    pub fn resolved_sdk_levels(&self) -> AndroidSdkLevels {
        let min_sdk = self
            .min_sdk
            .or(self.manifest.sdk.min_sdk_version)
            .unwrap_or(DEFAULT_ANDROID_MIN_SDK);
        let target_sdk = self
            .target_sdk
            .or(self.manifest.sdk.target_sdk_version)
            .unwrap_or(DEFAULT_ANDROID_TARGET_SDK);
        let compile_sdk = self
            .compile_sdk
            .or(self.manifest.compile_sdk_version)
            .unwrap_or(DEFAULT_ANDROID_COMPILE_SDK.max(target_sdk));
        AndroidSdkLevels {
            min_sdk,
            target_sdk,
            compile_sdk,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum AndroidGameActivityConfig {
    Boolean(bool),
    Version(String),
    Detailed {
        #[serde(default = "default_game_activity_enabled")]
        enabled: bool,
        version: Option<String>,
    },
}

fn default_game_activity_enabled() -> bool {
    true
}

impl AndroidGameActivityConfig {
    pub fn is_enabled(&self) -> bool {
        match self {
            Self::Boolean(b) => *b,
            Self::Version(_) => true,
            Self::Detailed { enabled, .. } => *enabled,
        }
    }

    pub fn explicit_version(&self) -> Option<&str> {
        match self {
            Self::Boolean(_) => None,
            Self::Version(v) => Some(v.as_str()),
            Self::Detailed { version, .. } => version.as_deref(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AndroidActivityConfig {
    #[serde(rename = "type")]
    pub activity_type: Option<String>,
    pub version: Option<String>,
    pub name: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum RepositoryEntry {
    Standard {
        standard: String,
    },
    Maven {
        maven: String,
        username_env: Option<String>,
        password_env: Option<String>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolved_sdk_levels_defaults() {
        let cfg = AndroidPlatformConfig::default();
        assert_eq!(
            cfg.resolved_sdk_levels(),
            AndroidSdkLevels {
                min_sdk: 21,
                target_sdk: 34,
                compile_sdk: 35,
            }
        );
    }

    #[test]
    fn test_resolved_sdk_levels_top_level_overrides_legacy_manifest() {
        let cfg = AndroidPlatformConfig {
            min_sdk: Some(26),
            target_sdk: Some(33),
            compile_sdk: Some(36),
            manifest: AndroidXmlManifestDescriptor {
                compile_sdk_version: Some(35),
                sdk: crorust_android::manifest::AndroidSdkDescriptor {
                    min_sdk_version: Some(23),
                    target_sdk_version: Some(34),
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        };
        assert_eq!(
            cfg.resolved_sdk_levels(),
            AndroidSdkLevels {
                min_sdk: 26,
                target_sdk: 33,
                compile_sdk: 36,
            }
        );
    }

    #[test]
    fn test_resolved_sdk_levels_legacy_manifest_fallback() {
        let cfg = AndroidPlatformConfig {
            manifest: AndroidXmlManifestDescriptor {
                compile_sdk_version: Some(35),
                sdk: crorust_android::manifest::AndroidSdkDescriptor {
                    min_sdk_version: Some(24),
                    target_sdk_version: Some(33),
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        };
        assert_eq!(
            cfg.resolved_sdk_levels(),
            AndroidSdkLevels {
                min_sdk: 24,
                target_sdk: 33,
                compile_sdk: 35,
            }
        );
    }
}
