use anyhow::{Context, Result};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::BTreeMap;
use std::path::Path;

pub(crate) const MAX_PLIST_BYTES: u64 = 16 * 1024 * 1024;

/// Structured representation of an Apple `Info.plist` dictionary.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DarwinPropertyList {
    /// Reverse-DNS bundle identifier (`CFBundleIdentifier`).
    pub bundle_identifier: Option<String>,

    /// Short bundle name (`CFBundleName`).
    pub bundle_name: Option<String>,

    /// User-visible display name (`CFBundleDisplayName`).
    pub display_name: Option<String>,

    /// Name of the main executable binary (`CFBundleExecutable`).
    pub executable_name: Option<String>,

    /// Four-character bundle package type code, typically `"APPL"` (`CFBundlePackageType`).
    pub package_type: Option<String>,

    /// Marketing version string (`CFBundleShortVersionString`).
    pub short_version_string: Option<String>,

    /// Build version string (`CFBundleVersion`).
    pub bundle_version: Option<String>,

    /// macOS icon file stem (`CFBundleIconFile`).
    pub icon_file: Option<String>,

    /// iOS icon filenames (`CFBundleIconFiles`).
    pub icon_files: Vec<String>,

    /// Supported platform names (`CFBundleSupportedPlatforms`).
    pub supported_platforms: Vec<String>,

    /// Default localization region (`CFBundleDevelopmentRegion`).
    pub development_region: Option<String>,

    /// Minimum supported macOS version (`LSMinimumSystemVersion`).
    pub min_macos_version: Option<String>,

    /// Minimum supported iOS version (`MinimumOSVersion`).
    pub min_ios_version: Option<String>,

    /// Whether the bundle targets iOS (`LSRequiresIPhoneOS`).
    pub requires_ios: Option<bool>,

    /// Whether Retina/HiDPI rendering is enabled (`NSHighResolutionCapable`).
    pub high_resolution_capable: Option<bool>,

    /// Additional arbitrary keys preserved verbatim when serializing to `Info.plist`.
    pub custom_keys: BTreeMap<String, plist::Value>,
}

impl DarwinPropertyList {
    /// Constructs default metadata for a macOS application bundle.
    pub fn new_macos_app(
        bundle_id: impl Into<String>,
        name: impl Into<String>,
        executable: impl Into<String>,
        version: impl Into<String>,
    ) -> Self {
        let v = version.into();
        Self {
            bundle_identifier: Some(bundle_id.into()),
            bundle_name: Some(name.into()),
            display_name: None,
            executable_name: Some(executable.into()),
            package_type: Some("APPL".to_string()),
            short_version_string: Some(v.clone()),
            bundle_version: Some(v),
            icon_file: Some("AppIcon".to_string()),
            icon_files: Vec::new(),
            supported_platforms: vec!["MacOSX".to_string()],
            development_region: Some("en".to_string()),
            min_macos_version: Some("11.0".to_string()),
            min_ios_version: None,
            requires_ios: None,
            high_resolution_capable: Some(true),
            custom_keys: BTreeMap::new(),
        }
    }

    /// Constructs default metadata for an iOS application bundle.
    pub fn new_ios_app(
        bundle_id: impl Into<String>,
        name: impl Into<String>,
        executable: impl Into<String>,
        version: impl Into<String>,
    ) -> Self {
        let v = version.into();
        let mut custom = BTreeMap::new();
        custom.insert(
            "UIDeviceFamily".to_string(),
            plist::Value::Array(vec![
                plist::Value::Integer(1.into()),
                plist::Value::Integer(2.into()),
            ]),
        );
        custom.insert(
            "UILaunchStoryboardName".to_string(),
            plist::Value::String(String::new()),
        );
        custom.insert(
            "UIRequiredDeviceCapabilities".to_string(),
            plist::Value::Array(vec![plist::Value::String("arm64".to_string())]),
        );

        Self {
            bundle_identifier: Some(bundle_id.into()),
            bundle_name: Some(name.into()),
            display_name: None,
            executable_name: Some(executable.into()),
            package_type: Some("APPL".to_string()),
            short_version_string: Some(v.clone()),
            bundle_version: Some(v),
            icon_file: None,
            icon_files: Vec::new(),
            supported_platforms: vec!["iPhoneOS".to_string()],
            development_region: Some("en".to_string()),
            min_macos_version: None,
            min_ios_version: Some("14.0".to_string()),
            requires_ios: Some(true),
            high_resolution_capable: None,
            custom_keys: custom,
        }
    }

    /// Serializes known fields and `custom_keys` into a `plist::Dictionary`.
    pub fn to_dictionary(&self) -> plist::Dictionary {
        let mut dict = plist::Dictionary::new();

        if let Some(val) = &self.bundle_identifier {
            dict.insert(
                "CFBundleIdentifier".into(),
                plist::Value::String(val.clone()),
            );
        }
        if let Some(val) = &self.bundle_name {
            dict.insert("CFBundleName".into(), plist::Value::String(val.clone()));
        }
        if let Some(val) = &self.display_name {
            dict.insert(
                "CFBundleDisplayName".into(),
                plist::Value::String(val.clone()),
            );
        }
        if let Some(val) = &self.executable_name {
            dict.insert(
                "CFBundleExecutable".into(),
                plist::Value::String(val.clone()),
            );
        }
        if let Some(val) = &self.package_type {
            dict.insert(
                "CFBundlePackageType".into(),
                plist::Value::String(val.clone()),
            );
        }
        if let Some(val) = &self.short_version_string {
            dict.insert(
                "CFBundleShortVersionString".into(),
                plist::Value::String(val.clone()),
            );
        }
        if let Some(val) = &self.bundle_version {
            dict.insert("CFBundleVersion".into(), plist::Value::String(val.clone()));
        }
        if let Some(val) = &self.icon_file {
            dict.insert("CFBundleIconFile".into(), plist::Value::String(val.clone()));
        }
        if !self.icon_files.is_empty() {
            let files = self
                .icon_files
                .iter()
                .map(|s| plist::Value::String(s.clone()))
                .collect();
            dict.insert("CFBundleIconFiles".into(), plist::Value::Array(files));
        }
        if !self.supported_platforms.is_empty() {
            let platforms = self
                .supported_platforms
                .iter()
                .map(|s| plist::Value::String(s.clone()))
                .collect();
            dict.insert(
                "CFBundleSupportedPlatforms".into(),
                plist::Value::Array(platforms),
            );
        }
        if let Some(val) = &self.development_region {
            dict.insert(
                "CFBundleDevelopmentRegion".into(),
                plist::Value::String(val.clone()),
            );
        }
        if let Some(val) = &self.min_macos_version {
            dict.insert(
                "LSMinimumSystemVersion".into(),
                plist::Value::String(val.clone()),
            );
        }
        if let Some(val) = &self.min_ios_version {
            dict.insert("MinimumOSVersion".into(), plist::Value::String(val.clone()));
        }
        if let Some(val) = self.requires_ios {
            dict.insert("LSRequiresIPhoneOS".into(), plist::Value::Boolean(val));
        }
        if let Some(val) = self.high_resolution_capable {
            dict.insert("NSHighResolutionCapable".into(), plist::Value::Boolean(val));
        }

        for (k, v) in &self.custom_keys {
            dict.insert(k.clone(), v.clone());
        }

        dict
    }

    /// Populates a `DarwinPropertyList` from an existing `plist::Dictionary`.
    pub fn from_dictionary(dict: &plist::Dictionary) -> Self {
        let mut props = Self::default();
        for (k, v) in dict {
            match k.as_str() {
                "CFBundleIdentifier" => {
                    props.bundle_identifier = v.as_string().map(|s| s.to_string())
                }
                "CFBundleName" => props.bundle_name = v.as_string().map(|s| s.to_string()),
                "CFBundleDisplayName" => props.display_name = v.as_string().map(|s| s.to_string()),
                "CFBundleExecutable" => {
                    props.executable_name = v.as_string().map(|s| s.to_string())
                }
                "CFBundlePackageType" => props.package_type = v.as_string().map(|s| s.to_string()),
                "CFBundleShortVersionString" => {
                    props.short_version_string = v.as_string().map(|s| s.to_string())
                }
                "CFBundleVersion" => props.bundle_version = v.as_string().map(|s| s.to_string()),
                "CFBundleIconFile" => props.icon_file = v.as_string().map(|s| s.to_string()),
                "CFBundleIconFiles" => {
                    if let Some(arr) = v.as_array() {
                        props.icon_files = arr
                            .iter()
                            .filter_map(|x| x.as_string().map(|s| s.to_string()))
                            .collect();
                    }
                }
                "CFBundleSupportedPlatforms" => {
                    if let Some(arr) = v.as_array() {
                        props.supported_platforms = arr
                            .iter()
                            .filter_map(|x| x.as_string().map(|s| s.to_string()))
                            .collect();
                    }
                }
                "CFBundleDevelopmentRegion" => {
                    props.development_region = v.as_string().map(|s| s.to_string())
                }
                "LSMinimumSystemVersion" => {
                    props.min_macos_version = v.as_string().map(|s| s.to_string())
                }
                "MinimumOSVersion" => props.min_ios_version = v.as_string().map(|s| s.to_string()),
                "LSRequiresIPhoneOS" => props.requires_ios = v.as_boolean(),
                "NSHighResolutionCapable" => props.high_resolution_capable = v.as_boolean(),
                _ => {
                    props.custom_keys.insert(k.clone(), v.clone());
                }
            }
        }
        props
    }

    /// Returns `true` if this metadata targets iOS or the iOS Simulator.
    pub fn is_ios(&self) -> bool {
        self.requires_ios.unwrap_or(false)
            || self.supported_platforms.iter().any(|p| {
                p.eq_ignore_ascii_case("iphoneos") || p.eq_ignore_ascii_case("iphonesimulator")
            })
    }

    /// Inserts `key` into `custom_keys` only if it is not already set.
    pub fn set_default(&mut self, key: impl Into<String>, value: impl Into<plist::Value>) {
        let k = key.into();
        self.custom_keys.entry(k).or_insert_with(|| value.into());
    }

    /// Sets or overwrites an arbitrary entry in `custom_keys`.
    pub fn set_custom_property(&mut self, key: impl Into<String>, value: impl Into<plist::Value>) {
        self.custom_keys.insert(key.into(), value.into());
    }

    /// Serializes the property list to UTF-8 XML plist bytes.
    pub fn to_xml_bytes(&self) -> Result<Vec<u8>> {
        let dict = self.to_dictionary();
        let mut out = Vec::new();
        plist::to_writer_xml(&mut out, &dict)
            .context("Failed to serialize Darwin property list to XML format")?;
        Ok(out)
    }

    /// Serializes the property list as XML and writes it to `path`, creating parent directories when present.
    pub fn write_to_file(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).with_context(|| {
                format!("Failed to create parent directory for {}", path.display())
            })?;
        }
        let bytes = self.to_xml_bytes()?;
        std::fs::write(path, bytes)
            .with_context(|| format!("Failed to write Info.plist to {}", path.display()))?;
        Ok(())
    }

    /// Parses an XML or binary `Info.plist` from bytes within `MAX_PLIST_BYTES`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        anyhow::ensure!(
            (bytes.len() as u64) <= MAX_PLIST_BYTES,
            "Info.plist exceeds maximum allowed size ({MAX_PLIST_BYTES} bytes)"
        );
        let dict: plist::Dictionary =
            plist::from_bytes(bytes).context("Failed to parse Info.plist")?;
        Ok(Self::from_dictionary(&dict))
    }

    /// Reads and parses an XML or binary `Info.plist` from disk within `MAX_PLIST_BYTES`.
    pub fn read_from_file(path: &Path) -> Result<Self> {
        let bytes = crate::codesign::bundle::read_file_bounded(path, MAX_PLIST_BYTES)
            .with_context(|| format!("Failed to read Info.plist at {}", path.display()))?;
        Self::from_bytes(&bytes)
            .with_context(|| format!("Failed to parse Info.plist at {}", path.display()))
    }

    /// Returns `CFBundleIdentifier` if set.
    pub fn cf_bundle_identifier(&self) -> Option<&str> {
        self.bundle_identifier.as_deref()
    }

    /// Returns `CFBundleName` if set.
    pub fn cf_bundle_name(&self) -> Option<&str> {
        self.bundle_name.as_deref()
    }

    /// Returns `CFBundleExecutable` if set.
    pub fn cf_bundle_executable(&self) -> Option<&str> {
        self.executable_name.as_deref()
    }

    /// Overlays `other` on top of `self` using exhaustive struct destructuring so any
    /// newly added field triggers a compile-time error until its merge semantics are defined.
    pub fn merge(&mut self, other: Self) {
        let Self {
            bundle_identifier,
            bundle_name,
            display_name,
            executable_name,
            package_type,
            short_version_string,
            bundle_version,
            icon_file,
            icon_files,
            supported_platforms,
            development_region,
            min_macos_version,
            min_ios_version,
            requires_ios,
            high_resolution_capable,
            custom_keys,
        } = other;

        if bundle_identifier.is_some() {
            self.bundle_identifier = bundle_identifier;
        }
        if bundle_name.is_some() {
            self.bundle_name = bundle_name;
        }
        if display_name.is_some() {
            self.display_name = display_name;
        }
        if executable_name.is_some() {
            self.executable_name = executable_name;
        }
        if package_type.is_some() {
            self.package_type = package_type;
        }
        if short_version_string.is_some() {
            self.short_version_string = short_version_string;
        }
        if bundle_version.is_some() {
            self.bundle_version = bundle_version;
        }
        if icon_file.is_some() {
            self.icon_file = icon_file;
        }
        if !icon_files.is_empty() {
            self.icon_files = icon_files;
        }
        if !supported_platforms.is_empty() {
            self.supported_platforms = supported_platforms;
        }
        if development_region.is_some() {
            self.development_region = development_region;
        }
        if min_macos_version.is_some() {
            self.min_macos_version = min_macos_version;
        }
        if min_ios_version.is_some() {
            self.min_ios_version = min_ios_version;
        }
        if requires_ios.is_some() {
            self.requires_ios = requires_ios;
        }
        if high_resolution_capable.is_some() {
            self.high_resolution_capable = high_resolution_capable;
        }
        self.custom_keys.extend(custom_keys);
    }

    /// Ensures `NSAppTransportSecurity` allows local/loopback networking (`127.0.0.1` / `.local`)
    /// without disabling HTTPS enforcement for external hosts, unless already configured.
    pub fn ensure_local_networking_ats(&mut self) {
        if self.custom_keys.contains_key("NSAppTransportSecurity") {
            return;
        }
        let mut ats = plist::Dictionary::new();
        ats.insert(
            "NSAllowsLocalNetworking".to_string(),
            plist::Value::Boolean(true),
        );
        self.custom_keys.insert(
            "NSAppTransportSecurity".to_string(),
            plist::Value::Dictionary(ats),
        );
    }
}

impl Serialize for DarwinPropertyList {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let dict = self.to_dictionary();
        dict.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for DarwinPropertyList {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let dict = plist::Dictionary::deserialize(deserializer)?;
        Ok(Self::from_dictionary(&dict))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ensure_local_networking_ats_sets_default_and_preserves_custom() {
        let mut plist = DarwinPropertyList::new_ios_app("com.example.app", "App", "app", "1.0.0");
        plist.ensure_local_networking_ats();
        let dict = plist
            .custom_keys
            .get("NSAppTransportSecurity")
            .and_then(|v| v.as_dictionary())
            .expect("NSAppTransportSecurity dictionary must be set");
        assert_eq!(
            dict.get("NSAllowsLocalNetworking")
                .and_then(|v| v.as_boolean()),
            Some(true)
        );

        // User-defined NSAppTransportSecurity must not be overwritten.
        let mut custom = plist::Dictionary::new();
        custom.insert(
            "NSAllowsArbitraryLoads".to_string(),
            plist::Value::Boolean(false),
        );
        plist.custom_keys.insert(
            "NSAppTransportSecurity".to_string(),
            plist::Value::Dictionary(custom),
        );
        plist.ensure_local_networking_ats();
        let dict2 = plist
            .custom_keys
            .get("NSAppTransportSecurity")
            .and_then(|v| v.as_dictionary())
            .unwrap();
        assert_eq!(
            dict2
                .get("NSAllowsArbitraryLoads")
                .and_then(|v| v.as_boolean()),
            Some(false)
        );
        assert!(dict2.get("NSAllowsLocalNetworking").is_none());
    }
}
