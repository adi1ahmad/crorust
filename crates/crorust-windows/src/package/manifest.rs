use anyhow::{Context, Result};
use serde::Deserialize;
use serde::Serialize;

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
#[serde(deny_unknown_fields)]
pub struct WindowsPackageManifestDocument {
    #[serde(default = "windows_appx_default_namespace")]
    pub ns: String,
    #[serde(default = "windows_appx_uap_namespace")]
    pub ns_uap: String,
    #[serde(default = "windows_appx_rescap_namespace")]
    pub ns_rescap: String,
    #[serde(default = "windows_appx_ignorable_namespaces")]
    pub ignorable_namespaces: String,
    #[serde(default)]
    pub identity: PackageIdentityDescriptor,
    #[serde(default)]
    pub properties: PackageDisplayProperties,
    #[serde(default)]
    pub dependencies: ManifestDependencyCollection,
    #[serde(default)]
    pub resources: ManifestResourceCollection,
    #[serde(default)]
    pub applications: ManifestApplicationCollection,
    #[serde(default)]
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
    /// Emits spec-compliant `AppxManifest.xml` via dedicated XML serialization DTOs.
    pub fn to_xml_string(&self) -> Result<String> {
        let xml_doc = AppxManifestXml::from(self);
        let body = quick_xml::se::to_string(&xml_doc)
            .context("Failed serializing AppxManifestXml to XML")?;
        Ok(format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n{body}"
        ))
    }

    /// Validates and defaults `Identity/@ProcessorArchitecture` and `Application/@Executable`.
    pub fn normalize_for_target(
        &mut self,
        target_arch: &str,
        default_executable: &str,
    ) -> Result<()> {
        let normalize_arch = |raw: &str| -> Result<&'static str> {
            match raw.to_ascii_lowercase().as_str() {
                "x64" | "x86_64" => Ok("x64"),
                "arm64" | "aarch64" => Ok("arm64"),
                "x86" | "i686" => Ok("x86"),
                "neutral" => Ok("neutral"),
                other => anyhow::bail!("Unsupported MSIX ProcessorArchitecture `{other}`"),
            }
        };
        let normalized_target = normalize_arch(target_arch)?;
        match self.identity.processor_architecture.as_deref() {
            None | Some("") => {
                self.identity.processor_architecture = Some(normalized_target.to_string());
            }
            Some(existing) => {
                let normalized_existing = normalize_arch(existing)?;
                self.identity.processor_architecture = Some(normalized_existing.to_string());
            }
        }
        for app in &mut self.applications.application {
            if app.executable.as_deref().unwrap_or("").is_empty() {
                app.executable = Some(default_executable.to_string());
            }
        }
        Ok(())
    }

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
        for app in applications.application {
            if let Some(app_id) = app.id.as_deref() {
                if let Some(existing) = self
                    .applications
                    .application
                    .iter_mut()
                    .find(|e| e.id.as_deref() == Some(app_id))
                {
                    existing.merge(app);
                    continue;
                }
            }
            self.applications.application.push(app);
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PackageIdentityDescriptor {
    pub name: Option<String>,
    pub version: Option<String>,
    pub publisher: Option<String>,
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
    pub display_name: Option<String>,
    pub publisher_display_name: Option<String>,
    pub logo: Option<String>,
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
    #[serde(default)]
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
    pub language: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ManifestDependencyCollection {
    #[serde(default)]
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
    pub name: String,
    pub min_version: String,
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

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ManifestCapability {
    Capability { name: String },
    Restricted { name: String },
    Device { name: String },
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ManifestApplicationCollection {
    #[serde(default)]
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
    pub id: Option<String>,
    pub executable: Option<String>,
    pub entry_point: Option<String>,
    pub visual_elements: Option<ManifestVisualElements>,
}

impl ManifestApplicationEntry {
    pub fn merge(&mut self, other: Self) {
        let Self {
            id,
            executable,
            entry_point,
            visual_elements,
        } = other;
        if id.is_some() {
            self.id = id;
        }
        if executable.is_some() {
            self.executable = executable;
        }
        if entry_point.is_some() {
            self.entry_point = entry_point;
        }
        match (&mut self.visual_elements, visual_elements) {
            (Some(existing), Some(overlay)) => existing.merge(overlay),
            (None, Some(overlay)) => self.visual_elements = Some(overlay),
            (_, None) => {}
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ManifestVisualElements {
    pub display_name: Option<String>,
    pub description: Option<String>,
    pub background_color: Option<String>,
    pub square_150x150_logo: Option<String>,
    pub square_44x44_logo: Option<String>,
}

impl ManifestVisualElements {
    pub fn merge(&mut self, other: Self) {
        let Self {
            display_name,
            description,
            background_color,
            square_150x150_logo,
            square_44x44_logo,
        } = other;
        if display_name.is_some() {
            self.display_name = display_name;
        }
        if description.is_some() {
            self.description = description;
        }
        if background_color.is_some() {
            self.background_color = background_color;
        }
        if square_150x150_logo.is_some() {
            self.square_150x150_logo = square_150x150_logo;
        }
        if square_44x44_logo.is_some() {
            self.square_44x44_logo = square_44x44_logo;
        }
    }
}

/// Depth-aware canonical `<Package><Identity Publisher="..."/></Package>` parser.
pub fn extract_appx_manifest_publisher(xml_bytes: &[u8]) -> Result<String> {
    let xml_bytes = xml_bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(xml_bytes);
    let mut reader = quick_xml::Reader::from_reader(xml_bytes);
    reader.config_mut().trim_text(true);
    let mut buf = Vec::new();
    let mut depth: usize = 0;
    let mut in_package = false;
    let mut saw_identity = false;
    let mut found_publisher: Option<String> = None;
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(quick_xml::events::Event::Start(ref e)) => {
                let name = e.local_name();
                if depth == 0 && name.as_ref() == "Package" {
                    in_package = true;
                } else if depth == 1 && in_package && name.as_ref() == "Identity" {
                    anyhow::ensure!(
                        !saw_identity,
                        "AppxManifest.xml contains duplicate <Package>/<Identity> elements"
                    );
                    saw_identity = true;
                    found_publisher = read_publisher_attr(e)?;
                }
                depth += 1;
            }
            Ok(quick_xml::events::Event::Empty(ref e)) => {
                if depth == 1 && in_package && e.local_name().as_ref() == "Identity" {
                    anyhow::ensure!(
                        !saw_identity,
                        "AppxManifest.xml contains duplicate <Package>/<Identity> elements"
                    );
                    saw_identity = true;
                    found_publisher = read_publisher_attr(e)?;
                }
            }
            Ok(quick_xml::events::Event::End(_)) => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    in_package = false;
                }
            }
            Ok(quick_xml::events::Event::Eof) => break,
            Err(e) => anyhow::bail!("Malformed AppxManifest.xml: {e}"),
            _ => {}
        }
        buf.clear();
    }
    let publisher = found_publisher
        .context("AppxManifest.xml is missing <Package>/<Identity Publisher=\"...\"/>")?;
    anyhow::ensure!(
        !publisher.trim().is_empty(),
        "AppxManifest.xml <Package>/<Identity Publisher=\"...\"/> must not be empty"
    );
    Ok(publisher)
}

fn read_publisher_attr(e: &quick_xml::events::BytesStart<'_>) -> Result<Option<String>> {
    for attr in e.attributes() {
        let attr = attr.context("Malformed attribute in AppxManifest.xml Identity")?;
        if attr.key.local_name().as_ref() == "Publisher" {
            let publisher = attr
                .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                .context("Failed decoding Identity/@Publisher in AppxManifest.xml")?;
            return Ok(Some(publisher.into_owned()));
        }
    }
    Ok(None)
}

// --- Private XML Serialization DTOs ---

#[derive(Serialize)]
#[serde(rename = "Package")]
struct AppxManifestXml<'a> {
    #[serde(rename = "@xmlns")]
    xmlns: &'a str,
    #[serde(rename = "@xmlns:uap")]
    xmlns_uap: &'a str,
    #[serde(rename = "@xmlns:rescap")]
    xmlns_rescap: &'a str,
    #[serde(rename = "@IgnorableNamespaces", skip_serializing_if = "str::is_empty")]
    ignorable_namespaces: &'a str,
    #[serde(rename = "Identity")]
    identity: AppxIdentityXml<'a>,
    #[serde(rename = "Properties", skip_serializing_if = "Option::is_none")]
    properties: Option<AppxPropertiesXml<'a>>,
    #[serde(rename = "Dependencies", skip_serializing_if = "Option::is_none")]
    dependencies: Option<AppxDependenciesXml<'a>>,
    #[serde(rename = "Resources", skip_serializing_if = "Option::is_none")]
    resources: Option<AppxResourcesXml<'a>>,
    #[serde(rename = "Applications", skip_serializing_if = "Option::is_none")]
    applications: Option<AppxApplicationsXml<'a>>,
    #[serde(rename = "Capabilities", skip_serializing_if = "Option::is_none")]
    capabilities: Option<AppxCapabilitiesXml<'a>>,
}

#[derive(Serialize)]
struct AppxIdentityXml<'a> {
    #[serde(rename = "@Name", skip_serializing_if = "Option::is_none")]
    name: Option<&'a str>,
    #[serde(rename = "@Version", skip_serializing_if = "Option::is_none")]
    version: Option<&'a str>,
    #[serde(rename = "@Publisher", skip_serializing_if = "Option::is_none")]
    publisher: Option<&'a str>,
    #[serde(
        rename = "@ProcessorArchitecture",
        skip_serializing_if = "Option::is_none"
    )]
    processor_architecture: Option<&'a str>,
}

#[derive(Serialize)]
struct AppxPropertiesXml<'a> {
    #[serde(rename = "DisplayName", skip_serializing_if = "Option::is_none")]
    display_name: Option<&'a str>,
    #[serde(
        rename = "PublisherDisplayName",
        skip_serializing_if = "Option::is_none"
    )]
    publisher_display_name: Option<&'a str>,
    #[serde(rename = "Logo", skip_serializing_if = "Option::is_none")]
    logo: Option<&'a str>,
    #[serde(rename = "Description", skip_serializing_if = "Option::is_none")]
    description: Option<&'a str>,
}

#[derive(Serialize)]
struct AppxDependenciesXml<'a> {
    #[serde(rename = "TargetDeviceFamily")]
    target_device_family: Vec<AppxTargetDeviceFamilyXml<'a>>,
}

#[derive(Serialize)]
struct AppxTargetDeviceFamilyXml<'a> {
    #[serde(rename = "@Name")]
    name: &'a str,
    #[serde(rename = "@MinVersion")]
    min_version: &'a str,
    #[serde(rename = "@MaxVersionTested")]
    max_version: &'a str,
}

#[derive(Serialize)]
struct AppxResourcesXml<'a> {
    #[serde(rename = "Resource")]
    resource: Vec<AppxResourceXml<'a>>,
}

#[derive(Serialize)]
struct AppxResourceXml<'a> {
    #[serde(rename = "@Language")]
    language: &'a str,
}

#[derive(Serialize)]
struct AppxApplicationsXml<'a> {
    #[serde(rename = "Application")]
    application: Vec<AppxApplicationXml<'a>>,
}

#[derive(Serialize)]
struct AppxApplicationXml<'a> {
    #[serde(rename = "@Id", skip_serializing_if = "Option::is_none")]
    id: Option<&'a str>,
    #[serde(rename = "@Executable", skip_serializing_if = "Option::is_none")]
    executable: Option<&'a str>,
    #[serde(rename = "@EntryPoint", skip_serializing_if = "Option::is_none")]
    entry_point: Option<&'a str>,
    #[serde(rename = "uap:VisualElements", skip_serializing_if = "Option::is_none")]
    visual_elements: Option<AppxVisualElementsXml<'a>>,
}

#[derive(Serialize)]
struct AppxVisualElementsXml<'a> {
    #[serde(rename = "@DisplayName", skip_serializing_if = "Option::is_none")]
    display_name: Option<&'a str>,
    #[serde(rename = "@Description", skip_serializing_if = "Option::is_none")]
    description: Option<&'a str>,
    #[serde(rename = "@BackgroundColor", skip_serializing_if = "Option::is_none")]
    background_color: Option<&'a str>,
    #[serde(rename = "@Square150x150Logo", skip_serializing_if = "Option::is_none")]
    square_150x150_logo: Option<&'a str>,
    #[serde(rename = "@Square44x44Logo", skip_serializing_if = "Option::is_none")]
    square_44x44_logo: Option<&'a str>,
}

#[derive(Serialize)]
struct AppxCapabilitiesXml<'a> {
    #[serde(rename = "Capability", skip_serializing_if = "Vec::is_empty")]
    standard: Vec<AppxCapabilityItemXml<'a>>,
    #[serde(rename = "rescap:Capability", skip_serializing_if = "Vec::is_empty")]
    restricted: Vec<AppxCapabilityItemXml<'a>>,
    #[serde(rename = "DeviceCapability", skip_serializing_if = "Vec::is_empty")]
    device: Vec<AppxCapabilityItemXml<'a>>,
}

#[derive(Serialize)]
struct AppxCapabilityItemXml<'a> {
    #[serde(rename = "@Name")]
    name: &'a str,
}

impl<'a> From<&'a WindowsPackageManifestDocument> for AppxManifestXml<'a> {
    fn from(doc: &'a WindowsPackageManifestDocument) -> Self {
        let properties = if doc.properties.is_empty() {
            None
        } else {
            Some(AppxPropertiesXml {
                display_name: doc.properties.display_name.as_deref(),
                publisher_display_name: doc.properties.publisher_display_name.as_deref(),
                logo: doc.properties.logo.as_deref(),
                description: doc.properties.description.as_deref(),
            })
        };

        let dependencies = if doc.dependencies.is_empty() {
            None
        } else {
            Some(AppxDependenciesXml {
                target_device_family: doc
                    .dependencies
                    .target_device_family
                    .iter()
                    .map(|t| AppxTargetDeviceFamilyXml {
                        name: &t.name,
                        min_version: &t.min_version,
                        max_version: &t.max_version,
                    })
                    .collect(),
            })
        };

        let resources = if doc.resources.is_empty() {
            None
        } else {
            Some(AppxResourcesXml {
                resource: doc
                    .resources
                    .resource
                    .iter()
                    .map(|r| AppxResourceXml {
                        language: &r.language,
                    })
                    .collect(),
            })
        };

        let applications = if doc.applications.is_empty() {
            None
        } else {
            Some(AppxApplicationsXml {
                application: doc
                    .applications
                    .application
                    .iter()
                    .map(|a| AppxApplicationXml {
                        id: a.id.as_deref(),
                        executable: a.executable.as_deref(),
                        entry_point: a.entry_point.as_deref(),
                        visual_elements: a.visual_elements.as_ref().map(|ve| {
                            AppxVisualElementsXml {
                                display_name: ve.display_name.as_deref(),
                                description: ve.description.as_deref(),
                                background_color: ve.background_color.as_deref(),
                                square_150x150_logo: ve.square_150x150_logo.as_deref(),
                                square_44x44_logo: ve.square_44x44_logo.as_deref(),
                            }
                        }),
                    })
                    .collect(),
            })
        };

        let capabilities = if doc.capabilities.is_empty() {
            None
        } else {
            let mut standard = Vec::new();
            let mut restricted = Vec::new();
            let mut device = Vec::new();
            for cap in &doc.capabilities {
                match cap {
                    ManifestCapability::Capability { name } => {
                        standard.push(AppxCapabilityItemXml { name });
                    }
                    ManifestCapability::Restricted { name } => {
                        restricted.push(AppxCapabilityItemXml { name });
                    }
                    ManifestCapability::Device { name } => {
                        device.push(AppxCapabilityItemXml { name });
                    }
                }
            }
            Some(AppxCapabilitiesXml {
                standard,
                restricted,
                device,
            })
        };

        Self {
            xmlns: &doc.ns,
            xmlns_uap: &doc.ns_uap,
            xmlns_rescap: &doc.ns_rescap,
            ignorable_namespaces: &doc.ignorable_namespaces,
            identity: AppxIdentityXml {
                name: doc.identity.name.as_deref(),
                version: doc.identity.version.as_deref(),
                publisher: doc.identity.publisher.as_deref(),
                processor_architecture: doc.identity.processor_architecture.as_deref(),
            },
            properties,
            dependencies,
            resources,
            applications,
            capabilities,
        }
    }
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
            applications: ManifestApplicationCollection {
                application: vec![ManifestApplicationEntry {
                    id: Some("App".to_string()),
                    executable: Some("base.exe".to_string()),
                    entry_point: Some("Windows.FullTrustApplication".to_string()),
                    visual_elements: Some(ManifestVisualElements {
                        display_name: Some("Base App".to_string()),
                        background_color: Some("transparent".to_string()),
                        ..Default::default()
                    }),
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
            applications: ManifestApplicationCollection {
                application: vec![ManifestApplicationEntry {
                    id: Some("App".to_string()),
                    executable: Some("overlay.exe".to_string()),
                    entry_point: None,
                    visual_elements: Some(ManifestVisualElements {
                        display_name: Some("Overlay App".to_string()),
                        description: Some("Overlay Desc".to_string()),
                        ..Default::default()
                    }),
                }],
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
        assert_eq!(base.applications.application.len(), 1);
        let merged_app = &base.applications.application[0];
        assert_eq!(merged_app.executable.as_deref(), Some("overlay.exe"));
        assert_eq!(
            merged_app.entry_point.as_deref(),
            Some("Windows.FullTrustApplication")
        );
        let merged_ve = merged_app.visual_elements.as_ref().unwrap();
        assert_eq!(merged_ve.display_name.as_deref(), Some("Overlay App"));
        assert_eq!(merged_ve.description.as_deref(), Some("Overlay Desc"));
        assert_eq!(merged_ve.background_color.as_deref(), Some("transparent"));
    }

    #[test]
    fn test_manifest_toml_roundtrip_and_xml_emission() -> Result<()> {
        let mut doc = WindowsPackageManifestDocument {
            identity: PackageIdentityDescriptor {
                name: Some("Contoso.App".to_string()),
                version: Some("1.2.3.0".to_string()),
                publisher: Some("CN=Contoso, O=Contoso Ltd, C=US".to_string()),
                processor_architecture: None,
            },
            properties: PackageDisplayProperties {
                display_name: Some("Contoso App".to_string()),
                publisher_display_name: Some("Contoso".to_string()),
                logo: Some("Assets\\StoreLogo.png".to_string()),
                description: None,
            },
            capabilities: vec![
                ManifestCapability::Capability {
                    name: "internetClient".to_string(),
                },
                ManifestCapability::Restricted {
                    name: "runFullTrust".to_string(),
                },
            ],
            applications: ManifestApplicationCollection {
                application: vec![ManifestApplicationEntry {
                    id: Some("App".to_string()),
                    executable: None,
                    entry_point: Some("Windows.FullTrustApplication".to_string()),
                    visual_elements: None,
                }],
            },
            ..Default::default()
        };
        doc.normalize_for_target("x86_64", "contoso.exe")?;
        assert_eq!(doc.identity.processor_architecture.as_deref(), Some("x64"));
        assert_eq!(
            doc.applications.application[0].executable.as_deref(),
            Some("contoso.exe")
        );

        let toml_str = toml::to_string(&doc)?;
        let roundtripped: WindowsPackageManifestDocument = toml::from_str(&toml_str)?;
        assert_eq!(doc, roundtripped);

        let xml = doc.to_xml_string()?;
        let pub_dn = extract_appx_manifest_publisher(xml.as_bytes())?;
        assert_eq!(pub_dn, "CN=Contoso, O=Contoso Ltd, C=US");
        Ok(())
    }
}
