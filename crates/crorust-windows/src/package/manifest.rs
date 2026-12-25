use anyhow::Result;
use serde::ser::Serializer;
use serde::{Deserialize, Serialize};

fn windows_appx_default_namespace() -> String {
    String::from("http://schemas.microsoft.com/appx/manifest/foundation/windows10")
}

fn windows_appx_uap_namespace() -> String {
    String::from("http://schemas.microsoft.com/appx/manifest/uap/windows10")
}

fn windows_appx_rescap_namespace() -> String {
    String::from(
        "http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities",
    )
}

fn windows_appx_ignorable_namespaces() -> String {
    String::from("uap rescap")
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename = "Package", deny_unknown_fields)]
pub struct WindowsPackageManifestDocument {
    #[serde(
        rename(serialize = "@xmlns"),
        default = "windows_appx_default_namespace"
    )]
    pub ns: String,
    #[serde(
        rename(serialize = "@xmlns:uap"),
        default = "windows_appx_uap_namespace"
    )]
    pub ns_uap: String,
    #[serde(
        rename(serialize = "@xmlns:rescap"),
        default = "windows_appx_rescap_namespace"
    )]
    pub ns_rescap: String,
    #[serde(
        rename(serialize = "@IgnorableNamespaces"),
        default = "windows_appx_ignorable_namespaces",
        skip_serializing_if = "String::is_empty"
    )]
    pub ignorable_namespaces: String,
    #[serde(rename(serialize = "Identity"), default)]
    pub identity: PackageIdentityDescriptor,
    #[serde(
        rename(serialize = "Properties"),
        default,
        skip_serializing_if = "PackageDisplayProperties::is_empty"
    )]
    pub properties: PackageDisplayProperties,
    #[serde(
        rename(serialize = "Dependencies"),
        default,
        skip_serializing_if = "ManifestDependencyCollection::is_empty"
    )]
    pub dependencies: ManifestDependencyCollection,
    #[serde(
        rename(serialize = "Resources"),
        default,
        skip_serializing_if = "ManifestResourceCollection::is_empty"
    )]
    pub resources: ManifestResourceCollection,
    #[serde(
        rename(serialize = "Applications"),
        default,
        skip_serializing_if = "ManifestApplicationCollection::is_empty"
    )]
    pub applications: ManifestApplicationCollection,
    #[serde(
        rename(serialize = "Capabilities"),
        default,
        skip_serializing_if = "Vec::is_empty",
        serialize_with = "serialize_manifest_capabilities"
    )]
    pub capabilities: Vec<ManifestCapability>,
}

impl Default for WindowsPackageManifestDocument {
    fn default() -> Self {
        Self {
            ns: windows_appx_default_namespace(),
            ns_uap: windows_appx_uap_namespace(),
            ns_rescap: windows_appx_rescap_namespace(),
            ignorable_namespaces: windows_appx_ignorable_namespaces(),
            identity: PackageIdentityDescriptor::default(),
            properties: PackageDisplayProperties::default(),
            dependencies: ManifestDependencyCollection::default(),
            resources: ManifestResourceCollection::default(),
            applications: ManifestApplicationCollection::default(),
            capabilities: Vec::new(),
        }
    }
}

impl WindowsPackageManifestDocument {
    /// Overlays `other` on top of `self` using exhaustive struct destructuring so any
    /// newly added field triggers a compile-time error until its merge semantics are defined.
    pub fn merge(&mut self, other: Self) {
        let Self {
            ns,
            ns_uap,
            ns_rescap,
            ignorable_namespaces,
            identity,
            properties,
            dependencies,
            resources,
            applications,
            capabilities,
        } = other;

        if !ns.is_empty() && ns != windows_appx_default_namespace() {
            self.ns = ns;
        }
        if !ns_uap.is_empty() && ns_uap != windows_appx_uap_namespace() {
            self.ns_uap = ns_uap;
        }
        if !ns_rescap.is_empty() && ns_rescap != windows_appx_rescap_namespace() {
            self.ns_rescap = ns_rescap;
        }
        if !ignorable_namespaces.is_empty()
            && ignorable_namespaces != windows_appx_ignorable_namespaces()
        {
            self.ignorable_namespaces = ignorable_namespaces;
        }

        self.identity.merge(identity);
        self.properties.merge(properties);

        for r in resources.resource {
            if let Some(existing) = self
                .resources
                .resource
                .iter_mut()
                .find(|e| e.language.eq_ignore_ascii_case(&r.language))
            {
                *existing = r;
            } else {
                self.resources.resource.push(r);
            }
        }
        for tdf in dependencies.target_device_family {
            if let Some(existing) = self
                .dependencies
                .target_device_family
                .iter_mut()
                .find(|e| e.name.eq_ignore_ascii_case(&tdf.name))
            {
                *existing = tdf;
            } else {
                self.dependencies.target_device_family.push(tdf);
            }
        }
        for cap in capabilities {
            if !self.capabilities.contains(&cap) {
                self.capabilities.push(cap);
            }
        }
        if !applications.is_empty() {
            self.applications = applications;
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PackageIdentityDescriptor {
    #[serde(rename(serialize = "@Name"), skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(
        rename(serialize = "@Version"),
        skip_serializing_if = "Option::is_none"
    )]
    pub version: Option<String>,
    #[serde(
        rename(serialize = "@Publisher"),
        skip_serializing_if = "Option::is_none"
    )]
    pub publisher: Option<String>,
    #[serde(
        rename(serialize = "@ProcessorArchitecture"),
        skip_serializing_if = "Option::is_none"
    )]
    pub processor_architecture: Option<String>,
}

impl PackageIdentityDescriptor {
    pub fn merge(&mut self, other: Self) {
        let Self {
            name,
            version,
            publisher,
            processor_architecture,
        } = other;

        if name.is_some() {
            self.name = name;
        }
        if version.is_some() {
            self.version = version;
        }
        if publisher.is_some() {
            self.publisher = publisher;
        }
        if processor_architecture.is_some() {
            self.processor_architecture = processor_architecture;
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PackageDisplayProperties {
    #[serde(
        rename(serialize = "DisplayName"),
        skip_serializing_if = "Option::is_none"
    )]
    pub display_name: Option<String>,
    #[serde(
        rename(serialize = "PublisherDisplayName"),
        skip_serializing_if = "Option::is_none"
    )]
    pub publisher_display_name: Option<String>,
    #[serde(rename(serialize = "Logo"), skip_serializing_if = "Option::is_none")]
    pub logo: Option<String>,
    #[serde(
        rename(serialize = "Description"),
        skip_serializing_if = "Option::is_none"
    )]
    pub description: Option<String>,
}

impl PackageDisplayProperties {
    pub fn is_empty(&self) -> bool {
        self.display_name.is_none()
            && self.publisher_display_name.is_none()
            && self.logo.is_none()
            && self.description.is_none()
    }

    pub fn merge(&mut self, other: Self) {
        let Self {
            display_name,
            publisher_display_name,
            logo,
            description,
        } = other;

        if display_name.is_some() {
            self.display_name = display_name;
        }
        if publisher_display_name.is_some() {
            self.publisher_display_name = publisher_display_name;
        }
        if logo.is_some() {
            self.logo = logo;
        }
        if description.is_some() {
            self.description = description;
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ManifestResourceCollection {
    #[serde(
        rename(serialize = "Resource"),
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub resource: Vec<ManifestResourceLanguage>,
}

impl ManifestResourceCollection {
    pub fn is_empty(&self) -> bool {
        self.resource.is_empty()
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ManifestResourceLanguage {
    #[serde(rename(serialize = "@Language"), alias = "@Language")]
    pub language: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ManifestDependencyCollection {
    #[serde(
        rename(serialize = "TargetDeviceFamily"),
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub target_device_family: Vec<TargetPlatformFamilyConstraint>,
}

impl ManifestDependencyCollection {
    pub fn is_empty(&self) -> bool {
        self.target_device_family.is_empty()
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TargetPlatformFamilyConstraint {
    #[serde(rename(serialize = "@Name"))]
    pub name: String,
    #[serde(rename(serialize = "@MinVersion"))]
    pub min_version: String,
    #[serde(rename(serialize = "@MaxVersionTested"))]
    pub max_version: String,
}

impl Default for TargetPlatformFamilyConstraint {
    fn default() -> Self {
        Self {
            name: "Windows.Desktop".to_string(),
            min_version: "10.0.17763.0".to_string(),
            max_version: "10.0.22621.0".to_string(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub enum ManifestCapability {
    #[serde(rename(deserialize = "capability"))]
    Capability { name: String },
    #[serde(rename(deserialize = "restricted"))]
    Restricted { name: String },
    #[serde(rename(deserialize = "device"))]
    Device { name: String },
}

fn serialize_manifest_capabilities<S>(
    caps: &[ManifestCapability],
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    #[derive(Serialize)]
    struct CapItem<'a> {
        #[serde(rename = "@Name")]
        name: &'a str,
    }

    #[derive(Serialize)]
    struct CapGroup<'a> {
        #[serde(rename = "Capability", default, skip_serializing_if = "Vec::is_empty")]
        standard: Vec<CapItem<'a>>,
        #[serde(
            rename = "rescap:Capability",
            default,
            skip_serializing_if = "Vec::is_empty"
        )]
        restricted: Vec<CapItem<'a>>,
        #[serde(
            rename = "DeviceCapability",
            default,
            skip_serializing_if = "Vec::is_empty"
        )]
        device: Vec<CapItem<'a>>,
    }

    let mut standard = Vec::new();
    let mut restricted = Vec::new();
    let mut device = Vec::new();

    for cap in caps {
        match cap {
            ManifestCapability::Capability { name } => standard.push(CapItem { name }),
            ManifestCapability::Restricted { name } => restricted.push(CapItem { name }),
            ManifestCapability::Device { name } => device.push(CapItem { name }),
        }
    }

    CapGroup {
        standard,
        restricted,
        device,
    }
    .serialize(serializer)
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ManifestApplicationCollection {
    #[serde(
        rename(serialize = "Application"),
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub application: Vec<ManifestApplicationEntry>,
}

impl ManifestApplicationCollection {
    pub fn is_empty(&self) -> bool {
        self.application.is_empty()
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ManifestApplicationEntry {
    #[serde(rename(serialize = "@Id"), skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(
        rename(serialize = "@Executable"),
        skip_serializing_if = "Option::is_none"
    )]
    pub executable: Option<String>,
    #[serde(
        rename(serialize = "@EntryPoint"),
        skip_serializing_if = "Option::is_none"
    )]
    pub entry_point: Option<String>,
    #[serde(
        rename(serialize = "uap:VisualElements"),
        skip_serializing_if = "Option::is_none"
    )]
    pub visual_elements: Option<ManifestVisualElements>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ManifestVisualElements {
    #[serde(
        rename(serialize = "@DisplayName"),
        skip_serializing_if = "Option::is_none"
    )]
    pub display_name: Option<String>,
    #[serde(
        rename(serialize = "@Description"),
        skip_serializing_if = "Option::is_none"
    )]
    pub description: Option<String>,
    #[serde(
        rename(serialize = "@BackgroundColor"),
        skip_serializing_if = "Option::is_none"
    )]
    pub background_color: Option<String>,
    #[serde(
        rename(serialize = "@Square150x150Logo"),
        skip_serializing_if = "Option::is_none"
    )]
    pub square_150x150_logo: Option<String>,
    #[serde(
        rename(serialize = "@Square44x44Logo"),
        skip_serializing_if = "Option::is_none"
    )]
    pub square_44x44_logo: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_windows_manifest_merge_keyed_dedup_and_capability_preservation() {
        let mut base = WindowsPackageManifestDocument {
            capabilities: vec![ManifestCapability::Capability {
                name: "internetClient".to_string(),
            }],
            dependencies: ManifestDependencyCollection {
                target_device_family: vec![TargetPlatformFamilyConstraint {
                    name: "Windows.Desktop".to_string(),
                    min_version: "10.0.17763.0".to_string(),
                    max_version: "10.0.22621.0".to_string(),
                }],
            },
            ..Default::default()
        };

        let overlay = WindowsPackageManifestDocument {
            capabilities: vec![ManifestCapability::Restricted {
                name: "runFullTrust".to_string(),
            }],
            dependencies: ManifestDependencyCollection {
                target_device_family: vec![
                    TargetPlatformFamilyConstraint {
                        name: "windows.desktop".to_string(),
                        min_version: "10.0.19041.0".to_string(),
                        max_version: "10.0.26100.0".to_string(),
                    },
                    TargetPlatformFamilyConstraint {
                        name: "Windows.Universal".to_string(),
                        min_version: "10.0.17763.0".to_string(),
                        max_version: "10.0.22621.0".to_string(),
                    },
                ],
            },
            ..Default::default()
        };

        base.merge(overlay);
        assert_eq!(base.capabilities.len(), 2);
        assert_eq!(base.dependencies.target_device_family.len(), 2);
        assert_eq!(
            base.dependencies.target_device_family[0].min_version,
            "10.0.19041.0"
        );
    }
}
