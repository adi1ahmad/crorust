use super::{DEFAULT_IOS_MIN, DEFAULT_MACOS_MIN, DEFAULT_WIN_SDK};
use crorust_apple::DarwinPropertyList;
use crorust_common::ArchiveEntryOptions;
use crorust_windows::WindowsPackageManifestDocument;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub use crate::core::target::LinuxLibcVariant;
pub use crorust_linux::{SquashfsBackend, SquashfsCompression};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxPlatformConfig {
    pub libc: Option<LinuxLibcVariant>,
    pub squashfs_backend: Option<SquashfsBackend>,
    pub compression: Option<SquashfsCompression>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MacosEntitlementsConfig {
    pub app_sandbox: Option<bool>,
    pub network_client: Option<bool>,
    pub network_server: Option<bool>,
    pub allow_jit: Option<bool>,
    pub allow_unsigned_executable_memory: Option<bool>,
    pub disable_library_validation: Option<bool>,
    pub files_user_selected_read_only: Option<bool>,
    pub files_user_selected_read_write: Option<bool>,
    #[serde(default)]
    pub custom: std::collections::BTreeMap<String, toml::Value>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MacosPlatformConfig {
    pub sdk: Option<PathBuf>,
    pub sdk_version: Option<String>,
    pub minimum_system_version: Option<String>,
    pub bundle_identifier: Option<String>,
    #[serde(default)]
    pub info: DarwinPropertyList,
    #[serde(default)]
    pub entitlements: Option<MacosEntitlementsConfig>,
}

impl MacosPlatformConfig {
    pub fn minimum_system_version(&self) -> &str {
        self.minimum_system_version
            .as_deref()
            .unwrap_or(DEFAULT_MACOS_MIN)
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IosPlatformConfig {
    pub sdk: Option<PathBuf>,
    pub sdk_version: Option<String>,
    pub minimum_os_version: Option<String>,
    pub bundle_identifier: Option<String>,
    pub simulator: Option<bool>,
    #[serde(default)]
    pub assets_car: Option<PathBuf>,
    #[serde(default)]
    pub info: DarwinPropertyList,
}

impl IosPlatformConfig {
    pub fn minimum_os_version(&self) -> &str {
        self.minimum_os_version
            .as_deref()
            .unwrap_or(DEFAULT_IOS_MIN)
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowsPlatformConfig {
    pub sdk_version: Option<String>,
    pub publisher: Option<String>,
    pub sdk: Option<PathBuf>,
    pub timestamp_url: Option<String>,
    #[serde(default)]
    pub manifest: WindowsPackageManifestDocument,
}

impl WindowsPlatformConfig {
    pub fn sdk_version(&self) -> &str {
        self.sdk_version.as_deref().unwrap_or(DEFAULT_WIN_SDK)
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StorageCompressionMode {
    Unaligned,
    #[default]
    Compressed,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum ContainerEntryAlignment {
    Aligned(u16),
    Storage(StorageCompressionMode),
}

impl Default for ContainerEntryAlignment {
    fn default() -> Self {
        Self::Storage(StorageCompressionMode::Compressed)
    }
}

impl ContainerEntryAlignment {
    pub fn into_archive_entry_options(self) -> ArchiveEntryOptions {
        match self {
            Self::Aligned(b) => ArchiveEntryOptions::Aligned(b),
            Self::Storage(StorageCompressionMode::Unaligned) => ArchiveEntryOptions::Unaligned,
            Self::Storage(StorageCompressionMode::Compressed) => ArchiveEntryOptions::Compressed,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged, deny_unknown_fields)]
pub enum PackagingAssetMapping {
    Direct(PathBuf),
    Configured {
        path: PathBuf,
        #[serde(default)]
        dest: Option<PathBuf>,
        #[serde(default)]
        optional: bool,
        #[serde(default)]
        alignment: ContainerEntryAlignment,
    },
}

impl PackagingAssetMapping {
    pub fn source_path(&self) -> &Path {
        match self {
            Self::Direct(p) => p,
            Self::Configured { path, .. } => path,
        }
    }

    pub fn destination_target(&self) -> Option<&Path> {
        match self {
            Self::Direct(_) => None,
            Self::Configured { dest, .. } => dest.as_deref(),
        }
    }

    pub fn is_optional_asset(&self) -> bool {
        match self {
            Self::Direct(_) => false,
            Self::Configured { optional, .. } => *optional,
        }
    }

    pub fn entry_alignment(&self) -> ContainerEntryAlignment {
        match self {
            Self::Direct(_) => Default::default(),
            Self::Configured { alignment, .. } => *alignment,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct WebPlatformConfig {
    pub port: Option<u16>,
    pub open: Option<bool>,
    pub dist: Option<PathBuf>,
    pub address: Option<String>,
    pub watch: Option<Vec<PathBuf>>,
    pub watch_ignore: Option<Vec<PathBuf>>,
}
