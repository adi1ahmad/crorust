use super::{
    PackagingAssetMapping, DEFAULT_AGP_VERSION, DEFAULT_GRADLE_VERSION, DEFAULT_JVM_ARGS,
    DEFAULT_JVM_TARGET, DEFAULT_KOTLIN_VERSION,
};
use crorust_android::manifest::AndroidXmlManifestDescriptor;
use serde::Deserialize;
use std::collections::HashMap;
use std::path::PathBuf;

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GradleConfig {
    #[serde(default)]
    pub enabled: Option<bool>,
    pub version: Option<String>,
    pub distribution_url: Option<String>,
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

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AndroidDebugIdentityConfig {
    #[serde(default)]
    pub reverse: HashMap<String, String>,
    #[serde(default)]
    pub forward: HashMap<String, String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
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
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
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

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AndroidActivityConfig {
    #[serde(rename = "type")]
    pub activity_type: Option<String>,
    pub version: Option<String>,
    pub name: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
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
