pub use crate::utils::AndroidVersionCode;
use anyhow::Result;
use serde::ser::{SerializeSeq, Serializer};
use serde::{Deserialize, Serialize};

fn android_manifest_default_namespace() -> String {
    String::from("http://schemas.android.com/apk/res/android")
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename = "manifest", deny_unknown_fields)]
pub struct AndroidXmlManifestDescriptor {
    #[serde(
        rename(serialize = "@xmlns:android"),
        default = "android_manifest_default_namespace"
    )]
    pub ns_android: String,
    #[serde(
        rename(serialize = "@package"),
        skip_serializing_if = "Option::is_none"
    )]
    pub package: Option<String>,
    #[serde(
        rename(serialize = "@android:versionCode"),
        skip_serializing_if = "Option::is_none"
    )]
    pub version_code: Option<u32>,
    #[serde(
        rename(serialize = "@android:versionName"),
        skip_serializing_if = "Option::is_none"
    )]
    pub version_name: Option<String>,
    #[serde(
        rename(serialize = "@android:compileSdkVersion"),
        skip_serializing_if = "Option::is_none"
    )]
    pub compile_sdk_version: Option<u32>,
    #[serde(
        rename(serialize = "@android:compileSdkVersionCodename"),
        skip_serializing_if = "Option::is_none"
    )]
    pub compile_sdk_version_codename: Option<String>,
    #[serde(
        rename(serialize = "@platformBuildVersionCode"),
        skip_serializing_if = "Option::is_none"
    )]
    pub platform_build_version_code: Option<u32>,
    #[serde(
        rename(serialize = "@platformBuildVersionName"),
        skip_serializing_if = "Option::is_none"
    )]
    pub platform_build_version_name: Option<String>,
    #[serde(rename(serialize = "uses-sdk"), default)]
    pub sdk: AndroidSdkDescriptor,
    #[serde(
        rename(serialize = "permission"),
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub permission: Vec<AndroidCustomPermissionDescriptor>,
    #[serde(
        rename(serialize = "uses-feature"),
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub uses_feature: Vec<AndroidFeatureDescriptor>,
    #[serde(
        rename(serialize = "uses-permission"),
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub uses_permission: Vec<AndroidPermissionDescriptor>,
    #[serde(
        rename(serialize = "queries"),
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub queries: Vec<AndroidQueriesDescriptor>,
    #[serde(rename(serialize = "application"), default)]
    pub application: AndroidApplicationDescriptor,
}

impl Default for AndroidXmlManifestDescriptor {
    fn default() -> Self {
        Self {
            ns_android: android_manifest_default_namespace(),
            package: None,
            version_code: None,
            version_name: None,
            compile_sdk_version: None,
            compile_sdk_version_codename: None,
            platform_build_version_code: None,
            platform_build_version_name: None,
            sdk: AndroidSdkDescriptor::default(),
            permission: Vec::new(),
            uses_feature: Vec::new(),
            uses_permission: Vec::new(),
            queries: Vec::new(),
            application: AndroidApplicationDescriptor::default(),
        }
    }
}

impl std::fmt::Display for AndroidXmlManifestDescriptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let xml = quick_xml::se::to_string(self).map_err(|_| std::fmt::Error)?;
        write!(f, "{}", xml)
    }
}

impl AndroidXmlManifestDescriptor {
    /// Overlays `other` on top of `self` using exhaustive struct destructuring so any
    /// newly added field triggers a compile-time error until its merge semantics are defined.
    pub fn merge(&mut self, other: Self) {
        let Self {
            ns_android,
            package,
            version_code,
            version_name,
            compile_sdk_version,
            compile_sdk_version_codename,
            platform_build_version_code,
            platform_build_version_name,
            sdk,
            permission,
            uses_feature,
            uses_permission,
            queries,
            application,
        } = other;

        if !ns_android.is_empty() && ns_android != android_manifest_default_namespace() {
            self.ns_android = ns_android;
        }
        if package.is_some() {
            self.package = package;
        }
        if version_code.is_some() {
            self.version_code = version_code;
        }
        if version_name.is_some() {
            self.version_name = version_name;
        }
        if compile_sdk_version.is_some() {
            self.compile_sdk_version = compile_sdk_version;
        }
        if compile_sdk_version_codename.is_some() {
            self.compile_sdk_version_codename = compile_sdk_version_codename;
        }
        if platform_build_version_code.is_some() {
            self.platform_build_version_code = platform_build_version_code;
        }
        if platform_build_version_name.is_some() {
            self.platform_build_version_name = platform_build_version_name;
        }

        self.sdk.merge(sdk);

        for perm in permission {
            if perm.name.is_none() || !self.permission.iter().any(|p| p.name == perm.name) {
                self.permission.push(perm);
            }
        }
        for feat in uses_feature {
            if feat.name.is_none() || !self.uses_feature.iter().any(|f| f.name == feat.name) {
                self.uses_feature.push(feat);
            }
        }
        for perm in uses_permission {
            if !self.uses_permission.iter().any(|p| p.name == perm.name) {
                self.uses_permission.push(perm);
            }
        }
        for q in queries {
            if !self.queries.contains(&q) {
                self.queries.push(q);
            }
        }

        self.application.merge(application);
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AndroidSdkDescriptor {
    #[serde(
        rename(serialize = "@android:minSdkVersion"),
        skip_serializing_if = "Option::is_none"
    )]
    pub min_sdk_version: Option<u32>,
    #[serde(
        rename(serialize = "@android:targetSdkVersion"),
        skip_serializing_if = "Option::is_none"
    )]
    pub target_sdk_version: Option<u32>,
    #[serde(
        rename(serialize = "@android:maxSdkVersion"),
        skip_serializing_if = "Option::is_none"
    )]
    pub max_sdk_version: Option<u32>,
}

impl AndroidSdkDescriptor {
    pub fn merge(&mut self, other: Self) {
        let Self {
            min_sdk_version,
            target_sdk_version,
            max_sdk_version,
        } = other;

        if min_sdk_version.is_some() {
            self.min_sdk_version = min_sdk_version;
        }
        if target_sdk_version.is_some() {
            self.target_sdk_version = target_sdk_version;
        }
        if max_sdk_version.is_some() {
            self.max_sdk_version = max_sdk_version;
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AndroidFeatureDescriptor {
    #[serde(
        rename(serialize = "@android:name"),
        skip_serializing_if = "Option::is_none"
    )]
    pub name: Option<String>,
    #[serde(
        rename(serialize = "@android:required"),
        skip_serializing_if = "Option::is_none"
    )]
    pub required: Option<bool>,
    #[serde(
        rename(serialize = "@android:version"),
        skip_serializing_if = "Option::is_none"
    )]
    pub version: Option<u32>,
    #[serde(
        rename(serialize = "@android:glEsVersion"),
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_opengles_version"
    )]
    pub opengles_version: Option<(u16, u16)>,
}

fn serialize_opengles_version<S>(
    version: &Option<(u16, u16)>,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    match version {
        Some((maj, min)) => {
            let formatted = format!("0x{:04x}{:04x}", maj, min);
            serializer.serialize_str(&formatted)
        }
        None => serializer.serialize_none(),
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AndroidCustomPermissionDescriptor {
    #[serde(
        rename(serialize = "@android:name"),
        skip_serializing_if = "Option::is_none"
    )]
    pub name: Option<String>,
    #[serde(
        rename(serialize = "@android:protectionLevel"),
        skip_serializing_if = "Option::is_none"
    )]
    pub protection_level: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AndroidPermissionDescriptor {
    #[serde(
        rename(serialize = "@android:name"),
        skip_serializing_if = "Option::is_none"
    )]
    pub name: Option<String>,
    #[serde(
        rename(serialize = "@android:maxSdkVersion"),
        skip_serializing_if = "Option::is_none"
    )]
    pub max_sdk_version: Option<u32>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AndroidUsesLibraryDescriptor {
    #[serde(
        rename(serialize = "@android:name"),
        skip_serializing_if = "Option::is_none"
    )]
    pub name: Option<String>,
    #[serde(
        rename(serialize = "@android:required"),
        skip_serializing_if = "Option::is_none"
    )]
    pub required: Option<bool>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AndroidApplicationDescriptor {
    #[serde(
        rename(serialize = "@android:debuggable"),
        skip_serializing_if = "Option::is_none"
    )]
    pub debuggable: Option<bool>,
    #[serde(
        rename(serialize = "@android:theme"),
        skip_serializing_if = "Option::is_none"
    )]
    pub theme: Option<String>,
    #[serde(
        rename(serialize = "@android:hasCode"),
        skip_serializing_if = "Option::is_none"
    )]
    pub has_code: Option<bool>,
    #[serde(
        rename(serialize = "@android:icon"),
        skip_serializing_if = "Option::is_none"
    )]
    pub icon: Option<String>,
    #[serde(
        rename(serialize = "@android:label"),
        skip_serializing_if = "Option::is_none"
    )]
    pub label: Option<String>,
    #[serde(
        rename(serialize = "@android:appComponentFactory"),
        skip_serializing_if = "Option::is_none"
    )]
    pub app_component_factory: Option<String>,
    #[serde(
        rename(serialize = "@android:extractNativeLibs"),
        skip_serializing_if = "Option::is_none"
    )]
    pub extract_native_libs: Option<bool>,
    #[serde(
        rename(serialize = "@android:usesCleartextTraffic"),
        skip_serializing_if = "Option::is_none"
    )]
    pub uses_cleartext_traffic: Option<bool>,
    #[serde(
        rename(serialize = "uses-library"),
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub uses_library: Vec<AndroidUsesLibraryDescriptor>,
    #[serde(
        rename(serialize = "meta-data"),
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub meta_data: Vec<AndroidMetaDataDescriptor>,
    #[serde(
        rename(serialize = "provider"),
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub providers: Vec<AndroidProviderDescriptor>,
    #[serde(
        rename(serialize = "activity"),
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub activities: Vec<ActivityComponentDescriptor>,
    #[serde(
        rename(serialize = "service"),
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub services: Vec<AndroidServiceDescriptor>,
    #[serde(
        rename(serialize = "receiver"),
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub receivers: Vec<AndroidReceiverDescriptor>,
}

impl AndroidApplicationDescriptor {
    pub fn merge(&mut self, other: Self) {
        let Self {
            debuggable,
            theme,
            has_code,
            icon,
            label,
            app_component_factory,
            extract_native_libs,
            uses_cleartext_traffic,
            uses_library,
            meta_data,
            providers,
            activities,
            services,
            receivers,
        } = other;

        if debuggable.is_some() {
            self.debuggable = debuggable;
        }
        if theme.is_some() {
            self.theme = theme;
        }
        if has_code.is_some() {
            self.has_code = has_code;
        }
        if icon.is_some() {
            self.icon = icon;
        }
        if label.is_some() {
            self.label = label;
        }
        if app_component_factory.is_some() {
            self.app_component_factory = app_component_factory;
        }
        if extract_native_libs.is_some() {
            self.extract_native_libs = extract_native_libs;
        }
        if uses_cleartext_traffic.is_some() {
            self.uses_cleartext_traffic = uses_cleartext_traffic;
        }

        for lib in uses_library {
            if let Some(existing) = lib.name.as_ref().and_then(|name| {
                self.uses_library
                    .iter_mut()
                    .find(|l| l.name.as_deref() == Some(name.as_str()))
            }) {
                *existing = lib;
            } else {
                self.uses_library.push(lib);
            }
        }
        for act in activities {
            if let Some(existing) = act.name.as_ref().and_then(|name| {
                self.activities
                    .iter_mut()
                    .find(|a| a.name.as_deref() == Some(name.as_str()))
            }) {
                *existing = act;
            } else {
                self.activities.push(act);
            }
        }
        for prov in providers {
            if let Some(existing) = prov.name.as_ref().and_then(|name| {
                self.providers
                    .iter_mut()
                    .find(|p| p.name.as_deref() == Some(name.as_str()))
            }) {
                *existing = prov;
            } else {
                self.providers.push(prov);
            }
        }
        for meta in meta_data {
            if let Some(existing) = meta.name.as_ref().and_then(|name| {
                self.meta_data
                    .iter_mut()
                    .find(|m| m.name.as_deref() == Some(name.as_str()))
            }) {
                *existing = meta;
            } else {
                self.meta_data.push(meta);
            }
        }
        for svc in services {
            if let Some(existing) = self.services.iter_mut().find(|s| s.name == svc.name) {
                *existing = svc;
            } else {
                self.services.push(svc);
            }
        }
        for rcv in receivers {
            if let Some(existing) = self.receivers.iter_mut().find(|r| r.name == rcv.name) {
                *existing = rcv;
            } else {
                self.receivers.push(rcv);
            }
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ActivityComponentDescriptor {
    #[serde(
        rename(serialize = "@android:name"),
        skip_serializing_if = "Option::is_none"
    )]
    pub name: Option<String>,
    #[serde(
        rename(serialize = "@android:label"),
        skip_serializing_if = "Option::is_none"
    )]
    pub label: Option<String>,
    #[serde(
        rename(serialize = "@android:theme"),
        skip_serializing_if = "Option::is_none"
    )]
    pub theme: Option<String>,
    #[serde(
        rename(serialize = "@android:configChanges"),
        skip_serializing_if = "Option::is_none"
    )]
    pub config_changes: Option<String>,
    #[serde(
        rename(serialize = "@android:launchMode"),
        skip_serializing_if = "Option::is_none"
    )]
    pub launch_mode: Option<String>,
    #[serde(
        rename(serialize = "@android:screenOrientation"),
        skip_serializing_if = "Option::is_none"
    )]
    pub orientation: Option<String>,
    #[serde(
        rename(serialize = "@android:windowSoftInputMode"),
        skip_serializing_if = "Option::is_none"
    )]
    pub window_soft_input_mode: Option<String>,
    #[serde(
        rename(serialize = "@android:exported"),
        skip_serializing_if = "Option::is_none"
    )]
    pub exported: Option<bool>,
    #[serde(
        rename(serialize = "@android:hardwareAccelerated"),
        skip_serializing_if = "Option::is_none"
    )]
    pub hardware_accelerated: Option<bool>,
    #[serde(
        rename(serialize = "@android:colorMode"),
        skip_serializing_if = "Option::is_none"
    )]
    pub color_mode: Option<String>,
    #[serde(
        rename(serialize = "meta-data"),
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub meta_data: Vec<AndroidMetaDataDescriptor>,
    #[serde(
        rename(serialize = "intent-filter"),
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub intent_filters: Vec<AndroidIntentFilterDescriptor>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AndroidIntentFilterDescriptor {
    #[serde(
        rename(serialize = "action"),
        default,
        skip_serializing_if = "Vec::is_empty",
        serialize_with = "serialize_manifest_action_list"
    )]
    pub actions: Vec<String>,
    #[serde(
        rename(serialize = "category"),
        default,
        skip_serializing_if = "Vec::is_empty",
        serialize_with = "serialize_manifest_category_list"
    )]
    pub categories: Vec<String>,
    #[serde(
        rename(serialize = "data"),
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub data: Vec<AndroidIntentFilterDataDescriptor>,
}

impl AndroidIntentFilterDescriptor {
    pub fn launcher() -> Self {
        Self {
            actions: vec![String::from("android.intent.action.MAIN")],
            categories: vec![String::from("android.intent.category.LAUNCHER")],
            data: Vec::new(),
        }
    }
}

fn serialize_manifest_action_list<S>(action_tags: &[String], ser: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    #[derive(Serialize)]
    struct ActionElementItem<'a> {
        #[serde(rename = "@android:name")]
        action_name: &'a str,
    }
    let mut seq_ser = ser.serialize_seq(Some(action_tags.len()))?;
    for item in action_tags {
        seq_ser.serialize_element(&ActionElementItem { action_name: item })?;
    }
    seq_ser.end()
}

fn serialize_manifest_category_list<S>(category_tags: &[String], ser: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    #[derive(Serialize)]
    struct CategoryElementItem<'a> {
        #[serde(rename = "@android:name")]
        category_name: &'a str,
    }
    let mut seq_ser = ser.serialize_seq(Some(category_tags.len()))?;
    for item in category_tags {
        seq_ser.serialize_element(&CategoryElementItem {
            category_name: item,
        })?;
    }
    seq_ser.end()
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AndroidIntentFilterDataDescriptor {
    #[serde(
        rename(serialize = "@android:scheme"),
        skip_serializing_if = "Option::is_none"
    )]
    pub scheme: Option<String>,
    #[serde(
        rename(serialize = "@android:host"),
        skip_serializing_if = "Option::is_none"
    )]
    pub host: Option<String>,
    #[serde(
        rename(serialize = "@android:port"),
        skip_serializing_if = "Option::is_none"
    )]
    pub port: Option<String>,
    #[serde(
        rename(serialize = "@android:path"),
        skip_serializing_if = "Option::is_none"
    )]
    pub path: Option<String>,
    #[serde(
        rename(serialize = "@android:pathPrefix"),
        skip_serializing_if = "Option::is_none"
    )]
    pub path_prefix: Option<String>,
    #[serde(
        rename(serialize = "@android:pathPattern"),
        skip_serializing_if = "Option::is_none"
    )]
    pub path_pattern: Option<String>,
    #[serde(
        rename(serialize = "@android:mimeType"),
        skip_serializing_if = "Option::is_none"
    )]
    pub mime_type: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AndroidMetaDataDescriptor {
    #[serde(
        rename(serialize = "@android:name"),
        skip_serializing_if = "Option::is_none"
    )]
    pub name: Option<String>,
    #[serde(
        rename(serialize = "@android:value"),
        skip_serializing_if = "Option::is_none"
    )]
    pub value: Option<String>,
    #[serde(
        rename(serialize = "@android:resource"),
        skip_serializing_if = "Option::is_none"
    )]
    pub resource: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AndroidProviderDescriptor {
    #[serde(
        rename(serialize = "@android:name"),
        skip_serializing_if = "Option::is_none"
    )]
    pub name: Option<String>,
    #[serde(
        rename(serialize = "@android:authorities"),
        skip_serializing_if = "Option::is_none"
    )]
    pub authorities: Option<String>,
    #[serde(
        rename(serialize = "@android:exported"),
        skip_serializing_if = "Option::is_none"
    )]
    pub exported: Option<bool>,
    #[serde(
        rename(serialize = "@android:grantUriPermissions"),
        skip_serializing_if = "Option::is_none"
    )]
    pub grant_uri_permissions: Option<bool>,
    #[serde(
        rename(serialize = "meta-data"),
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub meta_data: Vec<AndroidMetaDataDescriptor>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AndroidServiceDescriptor {
    #[serde(rename(serialize = "@android:name"))]
    pub name: String,
    #[serde(
        rename(serialize = "@android:exported"),
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub exported: Option<bool>,
    #[serde(
        rename(serialize = "@android:permission"),
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub permission: Option<String>,
    #[serde(
        rename(serialize = "@android:foregroundServiceType"),
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub foreground_service_type: Option<String>,
    #[serde(
        rename(serialize = "@android:enabled"),
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub enabled: Option<bool>,
    #[serde(
        rename(serialize = "@android:directBootAware"),
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub direct_boot_aware: Option<bool>,
    #[serde(
        rename(serialize = "intent-filter"),
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub intent_filters: Vec<AndroidIntentFilterDescriptor>,
    #[serde(
        rename(serialize = "meta-data"),
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub meta_data: Vec<AndroidMetaDataDescriptor>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AndroidReceiverDescriptor {
    #[serde(rename(serialize = "@android:name"))]
    pub name: String,
    #[serde(
        rename(serialize = "@android:exported"),
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub exported: Option<bool>,
    #[serde(
        rename(serialize = "@android:permission"),
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub permission: Option<String>,
    #[serde(
        rename(serialize = "@android:enabled"),
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub enabled: Option<bool>,
    #[serde(
        rename(serialize = "@android:directBootAware"),
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub direct_boot_aware: Option<bool>,
    #[serde(
        rename(serialize = "intent-filter"),
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub intent_filters: Vec<AndroidIntentFilterDescriptor>,
    #[serde(
        rename(serialize = "meta-data"),
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub meta_data: Vec<AndroidMetaDataDescriptor>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AndroidQueriesDescriptor {
    #[serde(
        rename(serialize = "package"),
        default,
        skip_serializing_if = "Vec::is_empty",
        serialize_with = "serialize_query_package_list"
    )]
    pub packages: Vec<String>,
    #[serde(
        rename(serialize = "intent"),
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub intents: Vec<AndroidIntentFilterDescriptor>,
    #[serde(
        rename(serialize = "provider"),
        default,
        skip_serializing_if = "Vec::is_empty",
        serialize_with = "serialize_query_provider_list"
    )]
    pub providers: Vec<String>,
}

fn serialize_query_package_list<S>(packages: &[String], ser: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    #[derive(Serialize)]
    struct QueryPackageItem<'a> {
        #[serde(rename = "@android:name")]
        name: &'a str,
    }
    let mut seq_ser = ser.serialize_seq(Some(packages.len()))?;
    for item in packages {
        seq_ser.serialize_element(&QueryPackageItem { name: item })?;
    }
    seq_ser.end()
}

fn serialize_query_provider_list<S>(providers: &[String], ser: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    #[derive(Serialize)]
    struct QueryProviderItem<'a> {
        #[serde(rename = "@android:authorities")]
        authorities: &'a str,
    }
    let mut seq_ser = ser.serialize_seq(Some(providers.len()))?;
    for item in providers {
        seq_ser.serialize_element(&QueryProviderItem { authorities: item })?;
    }
    seq_ser.end()
}
