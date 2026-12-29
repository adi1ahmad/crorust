pub use crate::resources::attribute_index::{
    lookup_framework_attribute, ATTR_APP_COMPONENT_FACTORY, ATTR_AUTHORITIES, ATTR_COLOR_MODE,
    ATTR_COMPILE_SDK_VERSION, ATTR_COMPILE_SDK_VERSION_CODENAME, ATTR_CONFIG_CHANGES,
    ATTR_DEBUGGABLE, ATTR_DIRECT_BOOT_AWARE, ATTR_ENABLED, ATTR_EXPORTED, ATTR_EXTRACT_NATIVE_LIBS,
    ATTR_FOREGROUND_SERVICE_TYPE, ATTR_GLES_VERSION, ATTR_GRANT_URI_PERMISSIONS,
    ATTR_HARDWARE_ACCELERATED, ATTR_HAS_CODE, ATTR_HOST, ATTR_ICON, ATTR_LABEL, ATTR_LAUNCH_MODE,
    ATTR_MAX_SDK_VERSION, ATTR_MIME_TYPE, ATTR_MIN_SDK_VERSION, ATTR_NAME,
    ATTR_NETWORK_SECURITY_CONFIG, ATTR_PATH, ATTR_PATH_PATTERN, ATTR_PATH_PREFIX, ATTR_PERMISSION,
    ATTR_PORT, ATTR_PROCESS, ATTR_PROTECTION_LEVEL, ATTR_REQUIRED, ATTR_RESOURCE, ATTR_SCHEME,
    ATTR_SCREEN_ORIENTATION, ATTR_TARGET_SDK_VERSION, ATTR_TASK_AFFINITY, ATTR_THEME,
    ATTR_USES_CLEARTEXT_TRAFFIC, ATTR_VALUE, ATTR_VERSION, ATTR_VERSION_CODE, ATTR_VERSION_NAME,
    ATTR_WINDOW_SOFT_INPUT_MODE,
};
pub use crate::utils::AndroidVersionCode;
use anyhow::Result;
use serde::ser::{SerializeSeq, Serializer};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;

const ATTR_TARGET_ACTIVITY: u32 = 0x0101_0202;

/// Canonical attribute representation yielded by [`AndroidXmlManifestDescriptor::visit_dom`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestDomAttr<'a> {
    pub namespace: Option<&'a str>,
    pub name: &'a str,
    pub raw_key: Cow<'a, str>,
    pub value: Cow<'a, str>,
    pub resource_id: Option<u32>,
}

impl<'a> ManifestDomAttr<'a> {
    pub fn android(
        ns_uri: &'a str,
        name: &'a str,
        raw_key: &'a str,
        value: impl Into<Cow<'a, str>>,
        resource_id: u32,
    ) -> Self {
        Self {
            namespace: Some(ns_uri),
            name,
            raw_key: Cow::Borrowed(raw_key),
            value: value.into(),
            resource_id: Some(resource_id),
        }
    }

    pub fn plain(name: &'a str, value: impl Into<Cow<'a, str>>) -> Self {
        Self {
            namespace: None,
            name,
            raw_key: Cow::Borrowed(name),
            value: value.into(),
            resource_id: None,
        }
    }

    pub fn from_raw(ns_uri: &'a str, key: &'a str, value: &'a str) -> Self {
        Self::from_raw_with_ns(ns_uri, &[], key, value)
    }

    pub fn from_raw_with_ns(
        ns_uri: &'a str,
        extra_ns: &'a [(String, String)],
        key: &'a str,
        value: &'a str,
    ) -> Self {
        if let Some(local) = key.strip_prefix("android:") {
            Self {
                namespace: Some(ns_uri),
                name: local,
                raw_key: Cow::Borrowed(key),
                value: Cow::Borrowed(value),
                resource_id: lookup_framework_attribute(local),
            }
        } else if let Some((prefix, local)) = key.split_once(':') {
            if let Some((_, uri)) = extra_ns.iter().rev().find(|(p, _)| p == prefix) {
                Self {
                    namespace: Some(uri.as_str()),
                    name: local,
                    raw_key: Cow::Borrowed(key),
                    value: Cow::Borrowed(value),
                    resource_id: None,
                }
            } else {
                Self::plain(key, value)
            }
        } else {
            Self::plain(key, value)
        }
    }
}

/// Controls target-specific defaults during canonical manifest DOM traversal.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ManifestDomOptions {
    /// Emit `android:hasCode` (default `true`) and `android:extractNativeLibs` (default `false`)
    /// on `<application>` even when `None` in the descriptor.
    pub default_app_flags: bool,
    /// Synthesize a default `MainActivity` (or fallback activity name) with a `MAIN`/`LAUNCHER`
    /// `<intent-filter>` when `application.activities` is empty (used by AAB proto encoding).
    pub synthesize_default_activity: bool,
}

impl ManifestDomOptions {
    pub const fn xml() -> Self {
        Self {
            default_app_flags: false,
            synthesize_default_activity: false,
        }
    }

    pub const fn aab_proto() -> Self {
        Self {
            default_app_flags: true,
            synthesize_default_activity: true,
        }
    }
}

/// Visitor fed by [`AndroidXmlManifestDescriptor::visit_dom`] for AXML, XML, and AAB proto backends.
pub trait ManifestDomVisitor {
    type Error;

    fn start_element(
        &mut self,
        tag: &str,
        namespaces: &[(&str, &str)],
        attrs: &[ManifestDomAttr<'_>],
        has_children: bool,
    ) -> std::result::Result<(), Self::Error>;

    fn end_element(
        &mut self,
        tag: &str,
        has_children: bool,
    ) -> std::result::Result<(), Self::Error>;

    fn max_depth_exceeded(&mut self, _max_depth: usize) -> std::result::Result<(), Self::Error> {
        Ok(())
    }
}

pub struct NetworkSecurityConfig;

impl NetworkSecurityConfig {
    pub fn loopback_only() -> &'static str {
        r#"<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <base-config cleartextTrafficPermitted="false" />
    <domain-config cleartextTrafficPermitted="true">
        <domain includeSubdomains="false">localhost</domain>
        <domain includeSubdomains="false">127.0.0.1</domain>
        <domain includeSubdomains="true">wry.localhost</domain>
    </domain-config>
</network-security-config>
"#
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RawXmlNode {
    pub tag: String,
    /// Non-`android:` XML namespace declarations (`(prefix, uri)`, empty prefix for default `xmlns`).
    pub namespaces: Vec<(String, String)>,
    /// Preserves original attribute keys (e.g. `"android:name"`, `"custom:foo"`).
    pub attrs: Vec<(String, String)>,
    pub children: Vec<RawXmlNode>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UsesPermissionSdk23Descriptor {
    #[serde(rename(serialize = "@android:name"))]
    pub name: String,
    #[serde(
        rename(serialize = "@android:maxSdkVersion"),
        skip_serializing_if = "Option::is_none"
    )]
    pub max_sdk_version: Option<u32>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ActivityAliasDescriptor {
    #[serde(rename(serialize = "@android:name"))]
    pub name: String,
    #[serde(rename(serialize = "@android:targetActivity"))]
    pub target_activity: String,
    #[serde(
        rename(serialize = "@android:enabled"),
        skip_serializing_if = "Option::is_none"
    )]
    pub enabled: Option<bool>,
    #[serde(
        rename(serialize = "@android:exported"),
        skip_serializing_if = "Option::is_none"
    )]
    pub exported: Option<bool>,
    #[serde(
        rename(serialize = "@android:label"),
        skip_serializing_if = "Option::is_none"
    )]
    pub label: Option<String>,
    #[serde(
        rename(serialize = "@android:icon"),
        skip_serializing_if = "Option::is_none"
    )]
    pub icon: Option<String>,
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
    #[serde(skip)]
    pub extra_attrs: Vec<(String, String)>,
    #[serde(skip)]
    pub extra_children: Vec<RawXmlNode>,
}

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
        rename(serialize = "uses-permission-sdk-23"),
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub uses_permission_sdk_23: Vec<UsesPermissionSdk23Descriptor>,
    #[serde(
        rename(serialize = "queries"),
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub queries: Vec<AndroidQueriesDescriptor>,
    #[serde(rename(serialize = "application"), default)]
    pub application: AndroidApplicationDescriptor,
    #[serde(skip)]
    pub extra_children: Vec<RawXmlNode>,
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
            uses_permission_sdk_23: Vec::new(),
            queries: Vec::new(),
            application: AndroidApplicationDescriptor::default(),
            extra_children: Vec::new(),
        }
    }
}

impl std::fmt::Display for AndroidXmlManifestDescriptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let xml = self.to_xml_string().map_err(|_| std::fmt::Error)?;
        write!(f, "{}", xml)
    }
}

struct XmlWriterVisitor {
    writer: quick_xml::Writer<Vec<u8>>,
}

impl XmlWriterVisitor {
    fn new() -> Self {
        Self {
            writer: quick_xml::Writer::new(Vec::new()),
        }
    }

    fn into_string(self) -> Result<String> {
        Ok(String::from_utf8(self.writer.into_inner())?)
    }
}

impl ManifestDomVisitor for XmlWriterVisitor {
    type Error = anyhow::Error;

    fn max_depth_exceeded(&mut self, max_depth: usize) -> Result<()> {
        anyhow::bail!("Manifest XML nesting depth exceeds maximum ({max_depth})")
    }

    fn start_element(
        &mut self,
        tag: &str,
        namespaces: &[(&str, &str)],
        attrs: &[ManifestDomAttr<'_>],
        has_children: bool,
    ) -> Result<()> {
        let mut elem = quick_xml::events::BytesStart::new(tag);
        for &(prefix, uri) in namespaces {
            if prefix.is_empty() {
                elem.push_attribute(("xmlns", uri));
            } else {
                let ns_key = format!("xmlns:{prefix}");
                elem.push_attribute((ns_key.as_str(), uri));
            }
        }
        for attr in attrs {
            elem.push_attribute((attr.raw_key.as_ref(), attr.value.as_ref()));
        }
        if has_children {
            self.writer
                .write_event(quick_xml::events::Event::Start(elem))?;
        } else {
            self.writer
                .write_event(quick_xml::events::Event::Empty(elem))?;
        }
        Ok(())
    }

    fn end_element(&mut self, tag: &str, has_children: bool) -> Result<()> {
        if has_children {
            self.writer.write_event(quick_xml::events::Event::End(
                quick_xml::events::BytesEnd::new(tag),
            ))?;
        }
        Ok(())
    }
}

fn push_opt_str_attr<'a>(
    attrs: &mut Vec<ManifestDomAttr<'a>>,
    ns_uri: &'a str,
    name: &'a str,
    raw_key: &'a str,
    val: &'a Option<String>,
    res_id: u32,
) {
    if let Some(ref v) = val {
        attrs.push(ManifestDomAttr::android(
            ns_uri,
            name,
            raw_key,
            v.as_str(),
            res_id,
        ));
    }
}

fn push_opt_bool_attr<'a>(
    attrs: &mut Vec<ManifestDomAttr<'a>>,
    ns_uri: &'a str,
    name: &'a str,
    raw_key: &'a str,
    val: Option<bool>,
    res_id: u32,
) {
    if let Some(v) = val {
        attrs.push(ManifestDomAttr::android(
            ns_uri,
            name,
            raw_key,
            if v { "true" } else { "false" },
            res_id,
        ));
    }
}

fn push_opt_u32_attr<'a>(
    attrs: &mut Vec<ManifestDomAttr<'a>>,
    ns_uri: &'a str,
    name: &'a str,
    raw_key: &'a str,
    val: Option<u32>,
    res_id: u32,
) {
    if let Some(v) = val {
        attrs.push(ManifestDomAttr::android(
            ns_uri,
            name,
            raw_key,
            v.to_string(),
            res_id,
        ));
    }
}

fn visit_meta_data_node<V: ManifestDomVisitor>(
    ns_uri: &str,
    md: &AndroidMetaDataDescriptor,
    visitor: &mut V,
) -> std::result::Result<(), V::Error> {
    let mut attrs = Vec::with_capacity(3);
    push_opt_str_attr(
        &mut attrs,
        ns_uri,
        "name",
        "android:name",
        &md.name,
        ATTR_NAME,
    );
    push_opt_str_attr(
        &mut attrs,
        ns_uri,
        "value",
        "android:value",
        &md.value,
        ATTR_VALUE,
    );
    push_opt_str_attr(
        &mut attrs,
        ns_uri,
        "resource",
        "android:resource",
        &md.resource,
        ATTR_RESOURCE,
    );
    visitor.start_element("meta-data", &[], &attrs, false)?;
    visitor.end_element("meta-data", false)
}

fn visit_intent_filter_node<V: ManifestDomVisitor>(
    ns_uri: &str,
    tag: &str,
    filter: &AndroidIntentFilterDescriptor,
    visitor: &mut V,
) -> std::result::Result<(), V::Error> {
    let has_children =
        !filter.actions.is_empty() || !filter.categories.is_empty() || !filter.data.is_empty();
    visitor.start_element(tag, &[], &[], has_children)?;
    for action in &filter.actions {
        let attrs = [ManifestDomAttr::android(
            ns_uri,
            "name",
            "android:name",
            action.as_str(),
            ATTR_NAME,
        )];
        visitor.start_element("action", &[], &attrs, false)?;
        visitor.end_element("action", false)?;
    }
    for category in &filter.categories {
        let attrs = [ManifestDomAttr::android(
            ns_uri,
            "name",
            "android:name",
            category.as_str(),
            ATTR_NAME,
        )];
        visitor.start_element("category", &[], &attrs, false)?;
        visitor.end_element("category", false)?;
    }
    for data in &filter.data {
        let mut attrs = Vec::with_capacity(7);
        push_opt_str_attr(
            &mut attrs,
            ns_uri,
            "scheme",
            "android:scheme",
            &data.scheme,
            ATTR_SCHEME,
        );
        push_opt_str_attr(
            &mut attrs,
            ns_uri,
            "host",
            "android:host",
            &data.host,
            ATTR_HOST,
        );
        push_opt_str_attr(
            &mut attrs,
            ns_uri,
            "port",
            "android:port",
            &data.port,
            ATTR_PORT,
        );
        push_opt_str_attr(
            &mut attrs,
            ns_uri,
            "path",
            "android:path",
            &data.path,
            ATTR_PATH,
        );
        push_opt_str_attr(
            &mut attrs,
            ns_uri,
            "pathPrefix",
            "android:pathPrefix",
            &data.path_prefix,
            ATTR_PATH_PREFIX,
        );
        push_opt_str_attr(
            &mut attrs,
            ns_uri,
            "pathPattern",
            "android:pathPattern",
            &data.path_pattern,
            ATTR_PATH_PATTERN,
        );
        push_opt_str_attr(
            &mut attrs,
            ns_uri,
            "mimeType",
            "android:mimeType",
            &data.mime_type,
            ATTR_MIME_TYPE,
        );
        visitor.start_element("data", &[], &attrs, false)?;
        visitor.end_element("data", false)?;
    }
    visitor.end_element(tag, has_children)
}

fn visit_provider_node<V: ManifestDomVisitor>(
    ns_uri: &str,
    prov: &AndroidProviderDescriptor,
    visitor: &mut V,
) -> std::result::Result<(), V::Error> {
    let mut attrs = Vec::with_capacity(6);
    push_opt_str_attr(
        &mut attrs,
        ns_uri,
        "name",
        "android:name",
        &prov.name,
        ATTR_NAME,
    );
    push_opt_str_attr(
        &mut attrs,
        ns_uri,
        "authorities",
        "android:authorities",
        &prov.authorities,
        ATTR_AUTHORITIES,
    );
    push_opt_bool_attr(
        &mut attrs,
        ns_uri,
        "exported",
        "android:exported",
        prov.exported,
        ATTR_EXPORTED,
    );
    push_opt_bool_attr(
        &mut attrs,
        ns_uri,
        "grantUriPermissions",
        "android:grantUriPermissions",
        prov.grant_uri_permissions,
        ATTR_GRANT_URI_PERMISSIONS,
    );
    push_opt_bool_attr(
        &mut attrs,
        ns_uri,
        "enabled",
        "android:enabled",
        prov.enabled,
        ATTR_ENABLED,
    );
    push_opt_str_attr(
        &mut attrs,
        ns_uri,
        "permission",
        "android:permission",
        &prov.permission,
        ATTR_PERMISSION,
    );
    for (k, v) in &prov.extra_attrs {
        attrs.push(ManifestDomAttr::from_raw(ns_uri, k, v));
    }
    let has_children = !prov.meta_data.is_empty() || !prov.extra_children.is_empty();
    visitor.start_element("provider", &[], &attrs, has_children)?;
    for md in &prov.meta_data {
        visit_meta_data_node(ns_uri, md, visitor)?;
    }
    for child in &prov.extra_children {
        visit_raw_xml_node(ns_uri, child, visitor)?;
    }
    visitor.end_element("provider", has_children)
}

fn visit_activity_node<V: ManifestDomVisitor>(
    ns_uri: &str,
    act: &ActivityComponentDescriptor,
    fallback_act_name: Option<&str>,
    synthesize_default_launcher: bool,
    visitor: &mut V,
) -> std::result::Result<(), V::Error> {
    let mut attrs = Vec::with_capacity(12);
    if let Some(name) = act.name.as_deref().or(fallback_act_name) {
        attrs.push(ManifestDomAttr::android(
            ns_uri,
            "name",
            "android:name",
            name,
            ATTR_NAME,
        ));
    }
    push_opt_str_attr(
        &mut attrs,
        ns_uri,
        "label",
        "android:label",
        &act.label,
        ATTR_LABEL,
    );
    push_opt_str_attr(
        &mut attrs,
        ns_uri,
        "configChanges",
        "android:configChanges",
        &act.config_changes,
        ATTR_CONFIG_CHANGES,
    );
    push_opt_str_attr(
        &mut attrs,
        ns_uri,
        "launchMode",
        "android:launchMode",
        &act.launch_mode,
        ATTR_LAUNCH_MODE,
    );
    push_opt_str_attr(
        &mut attrs,
        ns_uri,
        "screenOrientation",
        "android:screenOrientation",
        &act.orientation,
        ATTR_SCREEN_ORIENTATION,
    );
    push_opt_str_attr(
        &mut attrs,
        ns_uri,
        "windowSoftInputMode",
        "android:windowSoftInputMode",
        &act.window_soft_input_mode,
        ATTR_WINDOW_SOFT_INPUT_MODE,
    );
    push_opt_bool_attr(
        &mut attrs,
        ns_uri,
        "exported",
        "android:exported",
        act.exported,
        ATTR_EXPORTED,
    );
    push_opt_bool_attr(
        &mut attrs,
        ns_uri,
        "hardwareAccelerated",
        "android:hardwareAccelerated",
        act.hardware_accelerated,
        ATTR_HARDWARE_ACCELERATED,
    );
    push_opt_str_attr(
        &mut attrs,
        ns_uri,
        "colorMode",
        "android:colorMode",
        &act.color_mode,
        ATTR_COLOR_MODE,
    );
    push_opt_str_attr(
        &mut attrs,
        ns_uri,
        "theme",
        "android:theme",
        &act.theme,
        ATTR_THEME,
    );
    push_opt_str_attr(
        &mut attrs,
        ns_uri,
        "process",
        "android:process",
        &act.process,
        ATTR_PROCESS,
    );
    push_opt_str_attr(
        &mut attrs,
        ns_uri,
        "taskAffinity",
        "android:taskAffinity",
        &act.task_affinity,
        ATTR_TASK_AFFINITY,
    );

    for (k, v) in &act.extra_attrs {
        attrs.push(ManifestDomAttr::from_raw(ns_uri, k, v));
    }

    let emit_launcher = act.intent_filters.is_empty() && synthesize_default_launcher;
    let has_children = !act.meta_data.is_empty()
        || !act.intent_filters.is_empty()
        || !act.extra_children.is_empty()
        || emit_launcher;
    visitor.start_element("activity", &[], &attrs, has_children)?;
    for md in &act.meta_data {
        visit_meta_data_node(ns_uri, md, visitor)?;
    }
    if emit_launcher {
        let default_filter = AndroidIntentFilterDescriptor::launcher();
        visit_intent_filter_node(ns_uri, "intent-filter", &default_filter, visitor)?;
    } else {
        for filter in &act.intent_filters {
            visit_intent_filter_node(ns_uri, "intent-filter", filter, visitor)?;
        }
    }
    for child in &act.extra_children {
        visit_raw_xml_node(ns_uri, child, visitor)?;
    }
    visitor.end_element("activity", has_children)
}

fn visit_activity_alias_node<V: ManifestDomVisitor>(
    ns_uri: &str,
    alias: &ActivityAliasDescriptor,
    visitor: &mut V,
) -> std::result::Result<(), V::Error> {
    let mut attrs = Vec::with_capacity(6);
    attrs.push(ManifestDomAttr::android(
        ns_uri,
        "name",
        "android:name",
        alias.name.as_str(),
        ATTR_NAME,
    ));
    attrs.push(ManifestDomAttr::android(
        ns_uri,
        "targetActivity",
        "android:targetActivity",
        alias.target_activity.as_str(),
        ATTR_TARGET_ACTIVITY,
    ));
    push_opt_bool_attr(
        &mut attrs,
        ns_uri,
        "enabled",
        "android:enabled",
        alias.enabled,
        ATTR_ENABLED,
    );
    push_opt_bool_attr(
        &mut attrs,
        ns_uri,
        "exported",
        "android:exported",
        alias.exported,
        ATTR_EXPORTED,
    );
    push_opt_str_attr(
        &mut attrs,
        ns_uri,
        "label",
        "android:label",
        &alias.label,
        ATTR_LABEL,
    );
    push_opt_str_attr(
        &mut attrs,
        ns_uri,
        "icon",
        "android:icon",
        &alias.icon,
        ATTR_ICON,
    );
    for (k, v) in &alias.extra_attrs {
        attrs.push(ManifestDomAttr::from_raw(ns_uri, k, v));
    }
    let has_children = !alias.meta_data.is_empty()
        || !alias.intent_filters.is_empty()
        || !alias.extra_children.is_empty();
    visitor.start_element("activity-alias", &[], &attrs, has_children)?;
    for md in &alias.meta_data {
        visit_meta_data_node(ns_uri, md, visitor)?;
    }
    for filter in &alias.intent_filters {
        visit_intent_filter_node(ns_uri, "intent-filter", filter, visitor)?;
    }
    for child in &alias.extra_children {
        visit_raw_xml_node(ns_uri, child, visitor)?;
    }
    visitor.end_element("activity-alias", has_children)
}

#[allow(clippy::too_many_arguments)]
fn visit_service_or_receiver_node<V: ManifestDomVisitor>(
    ns_uri: &str,
    tag: &str,
    name: &str,
    exported: Option<bool>,
    permission: &Option<String>,
    foreground_service_type: &Option<String>,
    enabled: Option<bool>,
    direct_boot_aware: Option<bool>,
    extra_attrs: &[(String, String)],
    meta_data: &[AndroidMetaDataDescriptor],
    intent_filters: &[AndroidIntentFilterDescriptor],
    extra_children: &[RawXmlNode],
    visitor: &mut V,
) -> std::result::Result<(), V::Error> {
    let mut attrs = Vec::with_capacity(6);
    attrs.push(ManifestDomAttr::android(
        ns_uri,
        "name",
        "android:name",
        name,
        ATTR_NAME,
    ));
    push_opt_bool_attr(
        &mut attrs,
        ns_uri,
        "exported",
        "android:exported",
        exported,
        ATTR_EXPORTED,
    );
    push_opt_str_attr(
        &mut attrs,
        ns_uri,
        "permission",
        "android:permission",
        permission,
        ATTR_PERMISSION,
    );
    push_opt_str_attr(
        &mut attrs,
        ns_uri,
        "foregroundServiceType",
        "android:foregroundServiceType",
        foreground_service_type,
        ATTR_FOREGROUND_SERVICE_TYPE,
    );
    push_opt_bool_attr(
        &mut attrs,
        ns_uri,
        "enabled",
        "android:enabled",
        enabled,
        ATTR_ENABLED,
    );
    push_opt_bool_attr(
        &mut attrs,
        ns_uri,
        "directBootAware",
        "android:directBootAware",
        direct_boot_aware,
        ATTR_DIRECT_BOOT_AWARE,
    );
    for (k, v) in extra_attrs {
        attrs.push(ManifestDomAttr::from_raw(ns_uri, k, v));
    }
    let has_children =
        !meta_data.is_empty() || !intent_filters.is_empty() || !extra_children.is_empty();
    visitor.start_element(tag, &[], &attrs, has_children)?;
    for md in meta_data {
        visit_meta_data_node(ns_uri, md, visitor)?;
    }
    for filter in intent_filters {
        visit_intent_filter_node(ns_uri, "intent-filter", filter, visitor)?;
    }
    for child in extra_children {
        visit_raw_xml_node(ns_uri, child, visitor)?;
    }
    visitor.end_element(tag, has_children)
}

fn visit_queries_node<V: ManifestDomVisitor>(
    ns_uri: &str,
    q: &AndroidQueriesDescriptor,
    visitor: &mut V,
) -> std::result::Result<(), V::Error> {
    let has_children = !q.packages.is_empty() || !q.intents.is_empty() || !q.providers.is_empty();
    visitor.start_element("queries", &[], &[], has_children)?;
    for pkg in &q.packages {
        let attrs = [ManifestDomAttr::android(
            ns_uri,
            "name",
            "android:name",
            pkg.as_str(),
            ATTR_NAME,
        )];
        visitor.start_element("package", &[], &attrs, false)?;
        visitor.end_element("package", false)?;
    }
    for intent in &q.intents {
        visit_intent_filter_node(ns_uri, "intent", intent, visitor)?;
    }
    for auth in &q.providers {
        let attrs = [ManifestDomAttr::android(
            ns_uri,
            "authorities",
            "android:authorities",
            auth.as_str(),
            ATTR_AUTHORITIES,
        )];
        visitor.start_element("provider", &[], &attrs, false)?;
        visitor.end_element("provider", false)?;
    }
    visitor.end_element("queries", has_children)
}

fn visit_raw_xml_node<V: ManifestDomVisitor>(
    ns_uri: &str,
    node: &RawXmlNode,
    visitor: &mut V,
) -> std::result::Result<(), V::Error> {
    visit_raw_xml_node_with_ns(ns_uri, &[], node, visitor, 0)
}

fn visit_raw_xml_node_with_ns<V: ManifestDomVisitor>(
    ns_uri: &str,
    inherited_ns: &[(String, String)],
    node: &RawXmlNode,
    visitor: &mut V,
    depth: usize,
) -> std::result::Result<(), V::Error> {
    if depth > super::axml_encoder::MAX_XML_ELEMENT_DEPTH {
        return visitor.max_depth_exceeded(super::axml_encoder::MAX_XML_ELEMENT_DEPTH);
    }
    let mut scoped_ns: Vec<(String, String)> =
        Vec::with_capacity(inherited_ns.len() + node.namespaces.len());
    scoped_ns.extend_from_slice(inherited_ns);
    scoped_ns.extend_from_slice(&node.namespaces);
    let ns_refs: Vec<(&str, &str)> = node
        .namespaces
        .iter()
        .map(|(p, u)| (p.as_str(), u.as_str()))
        .collect();
    let attrs: Vec<ManifestDomAttr<'_>> = node
        .attrs
        .iter()
        .map(|(k, v)| ManifestDomAttr::from_raw_with_ns(ns_uri, &scoped_ns, k, v))
        .collect();
    let has_children = !node.children.is_empty();
    visitor.start_element(&node.tag, &ns_refs, &attrs, has_children)?;
    for child in &node.children {
        visit_raw_xml_node_with_ns(ns_uri, &scoped_ns, child, visitor, depth + 1)?;
    }
    visitor.end_element(&node.tag, has_children)
}

impl AndroidXmlManifestDescriptor {
    /// Traverses the canonical manifest DOM, feeding any [`ManifestDomVisitor`] backend
    /// (XML writer, AXML compiler, or AAB proto encoder).
    pub fn visit_dom<V: ManifestDomVisitor>(
        &self,
        options: ManifestDomOptions,
        visitor: &mut V,
    ) -> std::result::Result<(), V::Error> {
        let ns_uri = self.ns_android.as_str();
        let pkg_name = self.package.as_deref().unwrap_or("app");

        let mut root_attrs = Vec::with_capacity(7);
        if let Some(ref pkg) = self.package {
            root_attrs.push(ManifestDomAttr::plain("package", pkg.as_str()));
        }
        push_opt_u32_attr(
            &mut root_attrs,
            ns_uri,
            "versionCode",
            "android:versionCode",
            self.version_code,
            ATTR_VERSION_CODE,
        );
        push_opt_str_attr(
            &mut root_attrs,
            ns_uri,
            "versionName",
            "android:versionName",
            &self.version_name,
            ATTR_VERSION_NAME,
        );
        push_opt_u32_attr(
            &mut root_attrs,
            ns_uri,
            "compileSdkVersion",
            "android:compileSdkVersion",
            self.compile_sdk_version,
            ATTR_COMPILE_SDK_VERSION,
        );
        push_opt_str_attr(
            &mut root_attrs,
            ns_uri,
            "compileSdkVersionCodename",
            "android:compileSdkVersionCodename",
            &self.compile_sdk_version_codename,
            ATTR_COMPILE_SDK_VERSION_CODENAME,
        );
        if let Some(pb_code) = self.platform_build_version_code {
            root_attrs.push(ManifestDomAttr::plain(
                "platformBuildVersionCode",
                pb_code.to_string(),
            ));
        }
        if let Some(ref pb_name) = self.platform_build_version_name {
            root_attrs.push(ManifestDomAttr::plain(
                "platformBuildVersionName",
                pb_name.as_str(),
            ));
        }

        let namespaces = [("android", ns_uri)];
        visitor.start_element("manifest", &namespaces, &root_attrs, true)?;

        // <uses-sdk>
        let mut sdk_attrs = Vec::with_capacity(3);
        push_opt_u32_attr(
            &mut sdk_attrs,
            ns_uri,
            "minSdkVersion",
            "android:minSdkVersion",
            self.sdk.min_sdk_version,
            ATTR_MIN_SDK_VERSION,
        );
        push_opt_u32_attr(
            &mut sdk_attrs,
            ns_uri,
            "targetSdkVersion",
            "android:targetSdkVersion",
            self.sdk.target_sdk_version,
            ATTR_TARGET_SDK_VERSION,
        );
        push_opt_u32_attr(
            &mut sdk_attrs,
            ns_uri,
            "maxSdkVersion",
            "android:maxSdkVersion",
            self.sdk.max_sdk_version,
            ATTR_MAX_SDK_VERSION,
        );
        visitor.start_element("uses-sdk", &[], &sdk_attrs, false)?;
        visitor.end_element("uses-sdk", false)?;

        // <uses-feature>
        for feat in &self.uses_feature {
            let mut attrs = Vec::with_capacity(4);
            push_opt_str_attr(
                &mut attrs,
                ns_uri,
                "name",
                "android:name",
                &feat.name,
                ATTR_NAME,
            );
            push_opt_bool_attr(
                &mut attrs,
                ns_uri,
                "required",
                "android:required",
                feat.required,
                ATTR_REQUIRED,
            );
            push_opt_u32_attr(
                &mut attrs,
                ns_uri,
                "version",
                "android:version",
                feat.version,
                ATTR_VERSION,
            );
            if let Some((maj, min)) = feat.opengles_version {
                attrs.push(ManifestDomAttr::android(
                    ns_uri,
                    "glEsVersion",
                    "android:glEsVersion",
                    format!("0x{:04x}{:04x}", maj, min),
                    ATTR_GLES_VERSION,
                ));
            }
            visitor.start_element("uses-feature", &[], &attrs, false)?;
            visitor.end_element("uses-feature", false)?;
        }

        // <permission>
        for perm in &self.permission {
            let mut attrs = Vec::with_capacity(2);
            push_opt_str_attr(
                &mut attrs,
                ns_uri,
                "name",
                "android:name",
                &perm.name,
                ATTR_NAME,
            );
            push_opt_str_attr(
                &mut attrs,
                ns_uri,
                "protectionLevel",
                "android:protectionLevel",
                &perm.protection_level,
                ATTR_PROTECTION_LEVEL,
            );
            visitor.start_element("permission", &[], &attrs, false)?;
            visitor.end_element("permission", false)?;
        }

        // <uses-permission>
        for perm in &self.uses_permission {
            let mut attrs = Vec::with_capacity(2);
            push_opt_str_attr(
                &mut attrs,
                ns_uri,
                "name",
                "android:name",
                &perm.name,
                ATTR_NAME,
            );
            push_opt_u32_attr(
                &mut attrs,
                ns_uri,
                "maxSdkVersion",
                "android:maxSdkVersion",
                perm.max_sdk_version,
                ATTR_MAX_SDK_VERSION,
            );
            visitor.start_element("uses-permission", &[], &attrs, false)?;
            visitor.end_element("uses-permission", false)?;
        }

        // <uses-permission-sdk-23>
        for perm in &self.uses_permission_sdk_23 {
            let mut attrs = Vec::with_capacity(2);
            attrs.push(ManifestDomAttr::android(
                ns_uri,
                "name",
                "android:name",
                perm.name.as_str(),
                ATTR_NAME,
            ));
            push_opt_u32_attr(
                &mut attrs,
                ns_uri,
                "maxSdkVersion",
                "android:maxSdkVersion",
                perm.max_sdk_version,
                ATTR_MAX_SDK_VERSION,
            );
            visitor.start_element("uses-permission-sdk-23", &[], &attrs, false)?;
            visitor.end_element("uses-permission-sdk-23", false)?;
        }

        // <queries>
        for q in &self.queries {
            visit_queries_node(ns_uri, q, visitor)?;
        }

        // <application>
        let app = &self.application;
        let mut app_attrs = Vec::with_capacity(9 + app.extra_attrs.len());
        push_opt_str_attr(
            &mut app_attrs,
            ns_uri,
            "label",
            "android:label",
            &app.label,
            ATTR_LABEL,
        );
        push_opt_str_attr(
            &mut app_attrs,
            ns_uri,
            "icon",
            "android:icon",
            &app.icon,
            ATTR_ICON,
        );
        push_opt_str_attr(
            &mut app_attrs,
            ns_uri,
            "theme",
            "android:theme",
            &app.theme,
            ATTR_THEME,
        );
        push_opt_bool_attr(
            &mut app_attrs,
            ns_uri,
            "debuggable",
            "android:debuggable",
            app.debuggable,
            ATTR_DEBUGGABLE,
        );
        push_opt_str_attr(
            &mut app_attrs,
            ns_uri,
            "appComponentFactory",
            "android:appComponentFactory",
            &app.app_component_factory,
            ATTR_APP_COMPONENT_FACTORY,
        );
        let has_code = if options.default_app_flags {
            Some(app.has_code.unwrap_or(true))
        } else {
            app.has_code
        };
        push_opt_bool_attr(
            &mut app_attrs,
            ns_uri,
            "hasCode",
            "android:hasCode",
            has_code,
            ATTR_HAS_CODE,
        );
        let extract_native_libs = if options.default_app_flags {
            Some(app.extract_native_libs.unwrap_or(false))
        } else {
            app.extract_native_libs
        };
        push_opt_bool_attr(
            &mut app_attrs,
            ns_uri,
            "extractNativeLibs",
            "android:extractNativeLibs",
            extract_native_libs,
            ATTR_EXTRACT_NATIVE_LIBS,
        );
        push_opt_bool_attr(
            &mut app_attrs,
            ns_uri,
            "usesCleartextTraffic",
            "android:usesCleartextTraffic",
            app.uses_cleartext_traffic,
            ATTR_USES_CLEARTEXT_TRAFFIC,
        );
        push_opt_str_attr(
            &mut app_attrs,
            ns_uri,
            "networkSecurityConfig",
            "android:networkSecurityConfig",
            &app.network_security_config,
            ATTR_NETWORK_SECURITY_CONFIG,
        );
        for (k, v) in &app.extra_attrs {
            app_attrs.push(ManifestDomAttr::from_raw(ns_uri, k, v));
        }

        let app_has_children = !app.uses_library.is_empty()
            || !app.meta_data.is_empty()
            || !app.providers.is_empty()
            || !app.activities.is_empty()
            || options.synthesize_default_activity
            || !app.activity_aliases.is_empty()
            || !app.services.is_empty()
            || !app.receivers.is_empty()
            || !app.extra_children.is_empty();

        visitor.start_element("application", &[], &app_attrs, app_has_children)?;

        for lib in &app.uses_library {
            let mut attrs = Vec::with_capacity(2);
            push_opt_str_attr(
                &mut attrs,
                ns_uri,
                "name",
                "android:name",
                &lib.name,
                ATTR_NAME,
            );
            push_opt_bool_attr(
                &mut attrs,
                ns_uri,
                "required",
                "android:required",
                lib.required,
                ATTR_REQUIRED,
            );
            visitor.start_element("uses-library", &[], &attrs, false)?;
            visitor.end_element("uses-library", false)?;
        }

        for md in &app.meta_data {
            visit_meta_data_node(ns_uri, md, visitor)?;
        }

        for prov in &app.providers {
            visit_provider_node(ns_uri, prov, visitor)?;
        }

        let fallback_act_name = format!("{pkg_name}.MainActivity");
        if app.activities.is_empty() && options.synthesize_default_activity {
            let default_act = ActivityComponentDescriptor {
                name: Some(fallback_act_name.clone()),
                exported: Some(true),
                ..Default::default()
            };
            visit_activity_node(
                ns_uri,
                &default_act,
                Some(&fallback_act_name),
                true,
                visitor,
            )?;
        } else {
            let fallback = options
                .synthesize_default_activity
                .then_some(fallback_act_name.as_str());
            for act in &app.activities {
                visit_activity_node(ns_uri, act, fallback, false, visitor)?;
            }
        }

        for svc in &app.services {
            visit_service_or_receiver_node(
                ns_uri,
                "service",
                &svc.name,
                svc.exported,
                &svc.permission,
                &svc.foreground_service_type,
                svc.enabled,
                svc.direct_boot_aware,
                &svc.extra_attrs,
                &svc.meta_data,
                &svc.intent_filters,
                &svc.extra_children,
                visitor,
            )?;
        }

        for rcv in &app.receivers {
            visit_service_or_receiver_node(
                ns_uri,
                "receiver",
                &rcv.name,
                rcv.exported,
                &rcv.permission,
                &None,
                rcv.enabled,
                rcv.direct_boot_aware,
                &rcv.extra_attrs,
                &rcv.meta_data,
                &rcv.intent_filters,
                &rcv.extra_children,
                visitor,
            )?;
        }

        for alias in &app.activity_aliases {
            visit_activity_alias_node(ns_uri, alias, visitor)?;
        }

        for node in &app.extra_children {
            visit_raw_xml_node(ns_uri, node, visitor)?;
        }

        visitor.end_element("application", app_has_children)?;

        for node in &self.extra_children {
            visit_raw_xml_node(ns_uri, node, visitor)?;
        }

        visitor.end_element("manifest", true)
    }

    /// Serializes the manifest to XML via the canonical DOM visitor.
    pub fn to_xml_string(&self) -> Result<String> {
        let mut visitor = XmlWriterVisitor::new();
        self.visit_dom(ManifestDomOptions::xml(), &mut visitor)?;
        let xml = visitor.into_string()?;
        if xml.contains("${applicationId}") {
            let pkg = self.package.as_deref().unwrap_or("app");
            Ok(xml.replace("${applicationId}", pkg))
        } else {
            Ok(xml)
        }
    }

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
            uses_permission_sdk_23,
            queries,
            application,
            extra_children,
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
        for perm in uses_permission_sdk_23 {
            if !self
                .uses_permission_sdk_23
                .iter()
                .any(|p| p.name == perm.name)
            {
                self.uses_permission_sdk_23.push(perm);
            }
        }
        for q in queries {
            if !self.queries.contains(&q) {
                self.queries.push(q);
            }
        }
        for node in extra_children {
            if !self.extra_children.contains(&node) {
                self.extra_children.push(node);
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
        rename(serialize = "@android:networkSecurityConfig"),
        skip_serializing_if = "Option::is_none"
    )]
    pub network_security_config: Option<String>,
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
        rename(serialize = "activity-alias"),
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub activity_aliases: Vec<ActivityAliasDescriptor>,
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
    #[serde(skip)]
    pub extra_children: Vec<RawXmlNode>,
    #[serde(skip)]
    pub extra_attrs: Vec<(String, String)>,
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
            network_security_config,
            uses_library,
            meta_data,
            providers,
            activities,
            activity_aliases,
            services,
            receivers,
            extra_children,
            extra_attrs,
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
        if network_security_config.is_some() {
            self.network_security_config = network_security_config;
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
                existing.merge(act);
            } else {
                self.activities.push(act);
            }
        }
        for alias in activity_aliases {
            if let Some(existing) = self
                .activity_aliases
                .iter_mut()
                .find(|a| a.name == alias.name)
            {
                *existing = alias;
            } else {
                self.activity_aliases.push(alias);
            }
        }
        for prov in providers {
            if let Some(existing) = prov.name.as_ref().and_then(|name| {
                self.providers
                    .iter_mut()
                    .find(|p| p.name.as_deref() == Some(name.as_str()))
            }) {
                existing.merge(prov);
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
                existing.merge(svc);
            } else {
                self.services.push(svc);
            }
        }
        for rcv in receivers {
            if let Some(existing) = self.receivers.iter_mut().find(|r| r.name == rcv.name) {
                existing.merge(rcv);
            } else {
                self.receivers.push(rcv);
            }
        }
        merge_extra_children(&mut self.extra_children, extra_children);
        merge_extra_attrs(&mut self.extra_attrs, extra_attrs);
    }
}

fn merge_meta_data_vec(
    dst: &mut Vec<AndroidMetaDataDescriptor>,
    src: Vec<AndroidMetaDataDescriptor>,
) {
    for meta in src {
        if let Some(existing) = meta.name.as_ref().and_then(|name| {
            dst.iter_mut()
                .find(|m| m.name.as_deref() == Some(name.as_str()))
        }) {
            *existing = meta;
        } else {
            dst.push(meta);
        }
    }
}

fn merge_intent_filter_vec(
    dst: &mut Vec<AndroidIntentFilterDescriptor>,
    src: Vec<AndroidIntentFilterDescriptor>,
) {
    for filter in src {
        if !dst.contains(&filter) {
            dst.push(filter);
        }
    }
}

fn merge_extra_attrs(dst: &mut Vec<(String, String)>, src: Vec<(String, String)>) {
    for (k, v) in src {
        if let Some(existing) = dst.iter_mut().find(|(ek, _)| ek == &k) {
            existing.1 = v;
        } else {
            dst.push((k, v));
        }
    }
}

fn merge_extra_children(dst: &mut Vec<RawXmlNode>, src: Vec<RawXmlNode>) {
    for node in src {
        if !dst.contains(&node) {
            dst.push(node);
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
        rename(serialize = "@android:process"),
        skip_serializing_if = "Option::is_none"
    )]
    pub process: Option<String>,
    #[serde(
        rename(serialize = "@android:taskAffinity"),
        skip_serializing_if = "Option::is_none"
    )]
    pub task_affinity: Option<String>,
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
    #[serde(skip)]
    pub extra_attrs: Vec<(String, String)>,
    #[serde(skip)]
    pub extra_children: Vec<RawXmlNode>,
}

impl ActivityComponentDescriptor {
    pub fn merge(&mut self, other: Self) {
        let Self {
            name,
            label,
            theme,
            config_changes,
            launch_mode,
            orientation,
            window_soft_input_mode,
            exported,
            hardware_accelerated,
            color_mode,
            process,
            task_affinity,
            meta_data,
            intent_filters,
            extra_attrs,
            extra_children,
        } = other;

        if name.is_some() {
            self.name = name;
        }
        if label.is_some() {
            self.label = label;
        }
        if theme.is_some() {
            self.theme = theme;
        }
        if config_changes.is_some() {
            self.config_changes = config_changes;
        }
        if launch_mode.is_some() {
            self.launch_mode = launch_mode;
        }
        if orientation.is_some() {
            self.orientation = orientation;
        }
        if window_soft_input_mode.is_some() {
            self.window_soft_input_mode = window_soft_input_mode;
        }
        if exported.is_some() {
            self.exported = exported;
        }
        if hardware_accelerated.is_some() {
            self.hardware_accelerated = hardware_accelerated;
        }
        if color_mode.is_some() {
            self.color_mode = color_mode;
        }
        if process.is_some() {
            self.process = process;
        }
        if task_affinity.is_some() {
            self.task_affinity = task_affinity;
        }
        merge_meta_data_vec(&mut self.meta_data, meta_data);
        merge_intent_filter_vec(&mut self.intent_filters, intent_filters);
        merge_extra_attrs(&mut self.extra_attrs, extra_attrs);
        merge_extra_children(&mut self.extra_children, extra_children);
    }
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
        rename(serialize = "@android:enabled"),
        skip_serializing_if = "Option::is_none"
    )]
    pub enabled: Option<bool>,
    #[serde(
        rename(serialize = "@android:permission"),
        skip_serializing_if = "Option::is_none"
    )]
    pub permission: Option<String>,
    #[serde(
        rename(serialize = "meta-data"),
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub meta_data: Vec<AndroidMetaDataDescriptor>,
    #[serde(skip)]
    pub extra_attrs: Vec<(String, String)>,
    #[serde(skip)]
    pub extra_children: Vec<RawXmlNode>,
}

impl AndroidProviderDescriptor {
    pub fn merge(&mut self, other: Self) {
        let Self {
            name,
            authorities,
            exported,
            grant_uri_permissions,
            enabled,
            permission,
            meta_data,
            extra_attrs,
            extra_children,
        } = other;

        if name.is_some() {
            self.name = name;
        }
        if authorities.is_some() {
            self.authorities = authorities;
        }
        if exported.is_some() {
            self.exported = exported;
        }
        if grant_uri_permissions.is_some() {
            self.grant_uri_permissions = grant_uri_permissions;
        }
        if enabled.is_some() {
            self.enabled = enabled;
        }
        if permission.is_some() {
            self.permission = permission;
        }
        merge_meta_data_vec(&mut self.meta_data, meta_data);
        merge_extra_attrs(&mut self.extra_attrs, extra_attrs);
        merge_extra_children(&mut self.extra_children, extra_children);
    }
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
    #[serde(skip)]
    pub extra_attrs: Vec<(String, String)>,
    #[serde(skip)]
    pub extra_children: Vec<RawXmlNode>,
}

impl AndroidServiceDescriptor {
    pub fn merge(&mut self, other: Self) {
        let Self {
            name,
            exported,
            permission,
            foreground_service_type,
            enabled,
            direct_boot_aware,
            intent_filters,
            meta_data,
            extra_attrs,
            extra_children,
        } = other;

        if !name.is_empty() {
            self.name = name;
        }
        if exported.is_some() {
            self.exported = exported;
        }
        if permission.is_some() {
            self.permission = permission;
        }
        if foreground_service_type.is_some() {
            self.foreground_service_type = foreground_service_type;
        }
        if enabled.is_some() {
            self.enabled = enabled;
        }
        if direct_boot_aware.is_some() {
            self.direct_boot_aware = direct_boot_aware;
        }
        merge_intent_filter_vec(&mut self.intent_filters, intent_filters);
        merge_meta_data_vec(&mut self.meta_data, meta_data);
        merge_extra_attrs(&mut self.extra_attrs, extra_attrs);
        merge_extra_children(&mut self.extra_children, extra_children);
    }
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
    #[serde(skip)]
    pub extra_attrs: Vec<(String, String)>,
    #[serde(skip)]
    pub extra_children: Vec<RawXmlNode>,
}

impl AndroidReceiverDescriptor {
    pub fn merge(&mut self, other: Self) {
        let Self {
            name,
            exported,
            permission,
            enabled,
            direct_boot_aware,
            intent_filters,
            meta_data,
            extra_attrs,
            extra_children,
        } = other;

        if !name.is_empty() {
            self.name = name;
        }
        if exported.is_some() {
            self.exported = exported;
        }
        if permission.is_some() {
            self.permission = permission;
        }
        if enabled.is_some() {
            self.enabled = enabled;
        }
        if direct_boot_aware.is_some() {
            self.direct_boot_aware = direct_boot_aware;
        }
        merge_intent_filter_vec(&mut self.intent_filters, intent_filters);
        merge_meta_data_vec(&mut self.meta_data, meta_data);
        merge_extra_attrs(&mut self.extra_attrs, extra_attrs);
        merge_extra_children(&mut self.extra_children, extra_children);
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_visit_dom_feeds_axml_and_aab_proto_consistently() {
        let mut manifest = AndroidXmlManifestDescriptor {
            package: Some("com.example.shared_dom".to_string()),
            version_code: Some(7),
            version_name: Some("1.0.7".to_string()),
            sdk: AndroidSdkDescriptor {
                min_sdk_version: Some(24),
                target_sdk_version: Some(35),
                max_sdk_version: None,
            },
            uses_permission_sdk_23: vec![UsesPermissionSdk23Descriptor {
                name: "android.permission.CAMERA".to_string(),
                max_sdk_version: Some(34),
            }],
            queries: vec![AndroidQueriesDescriptor {
                packages: vec!["com.example.helper".to_string()],
                intents: vec![AndroidIntentFilterDescriptor::launcher()],
                providers: vec!["com.example.helper.provider".to_string()],
            }],
            extra_children: vec![RawXmlNode {
                tag: "supports-screens".to_string(),
                namespaces: Vec::new(),
                attrs: vec![("android:anyDensity".to_string(), "true".to_string())],
                children: Vec::new(),
            }],
            ..Default::default()
        };
        manifest.application.label = Some("SharedDom".to_string());
        manifest
            .application
            .extra_attrs
            .push(("android:allowBackup".to_string(), "false".to_string()));
        manifest
            .application
            .activities
            .push(ActivityComponentDescriptor {
                name: Some(".MainActivity".to_string()),
                exported: Some(true),
                intent_filters: vec![AndroidIntentFilterDescriptor::launcher()],
                ..Default::default()
            });
        manifest
            .application
            .activity_aliases
            .push(ActivityAliasDescriptor {
                name: ".AliasActivity".to_string(),
                target_activity: ".MainActivity".to_string(),
                exported: Some(false),
                ..Default::default()
            });
        manifest
            .application
            .services
            .push(AndroidServiceDescriptor {
                name: ".BgService".to_string(),
                exported: Some(false),
                foreground_service_type: Some("dataSync".to_string()),
                ..Default::default()
            });
        manifest
            .application
            .receivers
            .push(AndroidReceiverDescriptor {
                name: ".BootReceiver".to_string(),
                exported: Some(false),
                ..Default::default()
            });

        // Verify balanced DOM traversal
        struct TagRecorder(Vec<String>);
        impl ManifestDomVisitor for TagRecorder {
            type Error = std::convert::Infallible;
            fn start_element(
                &mut self,
                tag: &str,
                _namespaces: &[(&str, &str)],
                _attrs: &[ManifestDomAttr<'_>],
                _has_children: bool,
            ) -> std::result::Result<(), Self::Error> {
                self.0.push(format!("+{tag}"));
                Ok(())
            }
            fn end_element(
                &mut self,
                tag: &str,
                _has_children: bool,
            ) -> std::result::Result<(), Self::Error> {
                self.0.push(format!("-{tag}"));
                Ok(())
            }
        }
        let mut recorder = TagRecorder(Vec::new());
        manifest
            .visit_dom(ManifestDomOptions::xml(), &mut recorder)
            .expect("visit_dom succeeds");
        assert!(recorder.0.contains(&"+uses-permission-sdk-23".to_string()));
        assert!(recorder.0.contains(&"+activity-alias".to_string()));
        assert!(recorder.0.contains(&"+supports-screens".to_string()));
        assert_eq!(recorder.0.first().map(String::as_str), Some("+manifest"));
        assert_eq!(recorder.0.last().map(String::as_str), Some("-manifest"));

        let axml = crate::manifest::synthesize_binary_manifest(&manifest)
            .expect("synthesize_binary_manifest succeeds");
        assert_eq!(&axml[0..2], &[0x03, 0x00]);

        let proto = crate::aab::proto::encode_manifest_xml_with_symbols(&manifest, None)
            .expect("encode_manifest_xml_with_symbols succeeds");
        let proto_text = String::from_utf8_lossy(&proto);
        assert!(proto_text.contains("com.example.shared_dom"));
        assert!(proto_text.contains("uses-permission-sdk-23"));
        assert!(proto_text.contains("activity-alias"));
        assert!(proto_text.contains("supports-screens"));
        assert!(proto_text.contains("allowBackup"));
    }
}
