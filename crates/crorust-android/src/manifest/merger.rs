use super::axml_encoder::MAX_XML_ELEMENT_DEPTH;
use super::manifest_dom::{
    ActivityAliasDescriptor, ActivityComponentDescriptor, AndroidCustomPermissionDescriptor,
    AndroidFeatureDescriptor, AndroidIntentFilterDataDescriptor, AndroidIntentFilterDescriptor,
    AndroidMetaDataDescriptor, AndroidPermissionDescriptor, AndroidProviderDescriptor,
    AndroidQueriesDescriptor, AndroidReceiverDescriptor, AndroidServiceDescriptor,
    AndroidUsesLibraryDescriptor, AndroidXmlManifestDescriptor, RawXmlNode,
    UsesPermissionSdk23Descriptor,
};
use anyhow::{Context, Result};
use quick_xml::events::{BytesStart, Event};
use quick_xml::Reader;
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

/// Merges a single in-memory AAR `AndroidManifest.xml` string into `base`.
pub fn merge_manifest_xml_str(base: &mut AndroidXmlManifestDescriptor, xml: &str) -> Result<()> {
    let package_name = resolve_base_placeholders(base)?;
    let mut existing_permissions: HashSet<String> = base
        .uses_permission
        .iter()
        .filter_map(|p| p.name.clone())
        .collect();
    let mut existing_custom_permissions: HashSet<String> = base
        .permission
        .iter()
        .filter_map(|p| p.name.clone())
        .collect();
    parse_and_merge_aar_manifest(
        base,
        xml,
        &package_name,
        &mut existing_permissions,
        &mut existing_custom_permissions,
    )
}

pub(crate) fn resolve_base_placeholders(base: &mut AndroidXmlManifestDescriptor) -> Result<String> {
    let package_name = base.package.clone().unwrap_or_else(|| "app".to_string());

    // Resolve any `${applicationId}` placeholders across the entire base manifest
    let sub_app_id = |s: &mut String| {
        if s.contains("${applicationId}") {
            *s = s.replace("${applicationId}", &package_name);
        }
    };
    let sub_opt = |opt: &mut Option<String>| {
        if let Some(ref mut s) = opt {
            sub_app_id(s);
        }
    };
    let sub_meta = |meta_data: &mut [AndroidMetaDataDescriptor]| {
        for md in meta_data {
            sub_opt(&mut md.name);
            sub_opt(&mut md.value);
            sub_opt(&mut md.resource);
        }
    };
    let sub_intent_filters = |filters: &mut [AndroidIntentFilterDescriptor]| {
        for f in filters {
            for a in &mut f.actions {
                sub_app_id(a);
            }
            for c in &mut f.categories {
                sub_app_id(c);
            }
            for d in &mut f.data {
                sub_opt(&mut d.scheme);
                sub_opt(&mut d.host);
                sub_opt(&mut d.port);
                sub_opt(&mut d.path);
                sub_opt(&mut d.path_prefix);
                sub_opt(&mut d.path_pattern);
                sub_opt(&mut d.mime_type);
            }
        }
    };
    fn sub_raw_node(node: &mut RawXmlNode, pkg: &str, depth: usize) -> Result<()> {
        anyhow::ensure!(
            depth <= MAX_XML_ELEMENT_DEPTH,
            "Manifest XML nesting depth exceeds maximum ({MAX_XML_ELEMENT_DEPTH})"
        );
        for (_, v) in &mut node.attrs {
            if v.contains("${applicationId}") {
                *v = v.replace("${applicationId}", pkg);
            }
        }
        for child in &mut node.children {
            sub_raw_node(child, pkg, depth + 1)?;
        }
        Ok(())
    }
    for perm in &mut base.uses_permission {
        sub_opt(&mut perm.name);
    }
    for perm in &mut base.uses_permission_sdk_23 {
        sub_app_id(&mut perm.name);
    }
    for perm in &mut base.permission {
        sub_opt(&mut perm.name);
    }
    for query in &mut base.queries {
        for pkg in &mut query.packages {
            sub_app_id(pkg);
        }
        for prov in &mut query.providers {
            sub_app_id(prov);
        }
        sub_intent_filters(&mut query.intents);
    }
    for act in &mut base.application.activities {
        sub_opt(&mut act.name);
        sub_opt(&mut act.label);
        sub_opt(&mut act.theme);
        sub_opt(&mut act.process);
        sub_opt(&mut act.task_affinity);
        sub_intent_filters(&mut act.intent_filters);
        sub_meta(&mut act.meta_data);
        for (_, v) in &mut act.extra_attrs {
            sub_app_id(v);
        }
        for child in &mut act.extra_children {
            sub_raw_node(child, &package_name, 0)?;
        }
    }
    for alias in &mut base.application.activity_aliases {
        sub_app_id(&mut alias.name);
        sub_app_id(&mut alias.target_activity);
        sub_opt(&mut alias.label);
        sub_opt(&mut alias.icon);
        sub_intent_filters(&mut alias.intent_filters);
        sub_meta(&mut alias.meta_data);
        for (_, v) in &mut alias.extra_attrs {
            sub_app_id(v);
        }
        for child in &mut alias.extra_children {
            sub_raw_node(child, &package_name, 0)?;
        }
    }
    for svc in &mut base.application.services {
        sub_app_id(&mut svc.name);
        sub_opt(&mut svc.permission);
        sub_opt(&mut svc.foreground_service_type);
        sub_intent_filters(&mut svc.intent_filters);
        sub_meta(&mut svc.meta_data);
        for (_, v) in &mut svc.extra_attrs {
            sub_app_id(v);
        }
        for child in &mut svc.extra_children {
            sub_raw_node(child, &package_name, 0)?;
        }
    }
    for rcv in &mut base.application.receivers {
        sub_app_id(&mut rcv.name);
        sub_opt(&mut rcv.permission);
        sub_intent_filters(&mut rcv.intent_filters);
        sub_meta(&mut rcv.meta_data);
        for (_, v) in &mut rcv.extra_attrs {
            sub_app_id(v);
        }
        for child in &mut rcv.extra_children {
            sub_raw_node(child, &package_name, 0)?;
        }
    }
    for prov in &mut base.application.providers {
        sub_opt(&mut prov.name);
        sub_opt(&mut prov.authorities);
        sub_opt(&mut prov.permission);
        sub_meta(&mut prov.meta_data);
        for (_, v) in &mut prov.extra_attrs {
            sub_app_id(v);
        }
        for child in &mut prov.extra_children {
            sub_raw_node(child, &package_name, 0)?;
        }
    }
    sub_opt(&mut base.application.app_component_factory);
    sub_opt(&mut base.application.label);
    sub_opt(&mut base.application.theme);
    sub_opt(&mut base.application.icon);
    sub_opt(&mut base.application.network_security_config);
    sub_meta(&mut base.application.meta_data);
    for (_, v) in &mut base.application.extra_attrs {
        sub_app_id(v);
    }
    for child in &mut base.application.extra_children {
        sub_raw_node(child, &package_name, 0)?;
    }
    for child in &mut base.extra_children {
        sub_raw_node(child, &package_name, 0)?;
    }
    Ok(package_name)
}

pub fn merge_manifests(
    base: &mut AndroidXmlManifestDescriptor,
    manifest_paths: &[impl AsRef<Path>],
) -> Result<()> {
    let package_name = resolve_base_placeholders(base)?;

    let mut existing_permissions: HashSet<String> = base
        .uses_permission
        .iter()
        .filter_map(|p| p.name.clone())
        .collect();

    let mut existing_custom_permissions: HashSet<String> = base
        .permission
        .iter()
        .filter_map(|p| p.name.clone())
        .collect();

    for path in manifest_paths {
        let path = path.as_ref();
        if !path.exists() {
            continue;
        }

        let content = std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read AAR manifest at `{}`", path.display()))?;

        parse_and_merge_aar_manifest(
            base,
            &content,
            &package_name,
            &mut existing_permissions,
            &mut existing_custom_permissions,
        )?;
    }

    Ok(())
}

type ExtractedAttrsWithTools = (Vec<(String, String)>, bool, HashSet<String>);

/// Extracts non-`tools:*` attributes as `(local_name, value)`, returns whether
/// `tools:node="remove"` was specified on the element, and returns any attribute local names
/// listed in `tools:replace`.
fn extract_attrs_with_tools(
    e: &BytesStart<'_>,
    package_name: &str,
) -> Result<ExtractedAttrsWithTools> {
    let mut out = Vec::new();
    let mut is_remove = false;
    let mut replace_attrs = HashSet::new();
    for attr_res in e.attributes() {
        let attr = attr_res.context("Malformed XML attribute in AndroidManifest.xml")?;
        let key = attr.key.as_ref().to_string();
        let val = attr
            .normalized_value(quick_xml::XmlVersion::Implicit1_0)?
            .to_string()
            .replace("${applicationId}", package_name);

        if let Some(tools_attr) = key.strip_prefix("tools:") {
            if tools_attr == "node" {
                if val == "remove" {
                    is_remove = true;
                } else if val != "merge" {
                    let qname = e.name();
                    let tag_name = qname.as_ref();
                    tracing::warn!(
                        "Unsupported tools:node='{}' on <{}> — falling back to default merge",
                        val,
                        tag_name
                    );
                }
            } else if tools_attr == "replace" {
                for item in val.split(',') {
                    let trimmed = item.trim();
                    if !trimmed.is_empty() {
                        let local = trimmed.rsplit_once(':').map(|(_, l)| l).unwrap_or(trimmed);
                        replace_attrs.insert(local.to_string());
                    }
                }
            }
            // Strip all `tools:*` attributes so they never leak into AXML.
            continue;
        }
        let local = key.rsplit_once(':').map(|(_, l)| l).unwrap_or(&key);
        out.push((local.to_string(), val));
    }
    Ok((out, is_remove, replace_attrs))
}

/// Extracts non-`tools:*` attributes as `(local_name, value)` and returns whether
/// `tools:node="remove"` was specified on the element.
fn extract_attrs(e: &BytesStart<'_>, package_name: &str) -> Result<(Vec<(String, String)>, bool)> {
    let (out, is_remove, _) = extract_attrs_with_tools(e, package_name)?;
    Ok((out, is_remove))
}

fn parse_gles_version(val: &str) -> Option<(u16, u16)> {
    let trimmed = val.trim();
    let parsed = if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16).ok()?
    } else {
        trimmed.parse::<u32>().ok()?
    };
    Some(((parsed >> 16) as u16, (parsed & 0xFFFF) as u16))
}

fn merge_application_attributes(
    e: &BytesStart<'_>,
    base: &mut AndroidXmlManifestDescriptor,
    package_name: &str,
    aar_package: Option<&str>,
) -> Result<()> {
    let (attrs, _, replace_attrs) = extract_attrs_with_tools(e, package_name)?;
    if let Some(factory) = find_attr(&attrs, "appComponentFactory").filter(|s| !s.is_empty()) {
        if base.application.app_component_factory.is_none()
            || replace_attrs.contains("appComponentFactory")
        {
            base.application.app_component_factory =
                Some(qualify_aar_class_name(factory, aar_package));
        }
    }
    merge_app_bool_attr(
        &attrs,
        &replace_attrs,
        "extractNativeLibs",
        &mut base.application.extract_native_libs,
        &mut base.application.extra_attrs,
    );
    merge_app_bool_attr(
        &attrs,
        &replace_attrs,
        "usesCleartextTraffic",
        &mut base.application.uses_cleartext_traffic,
        &mut base.application.extra_attrs,
    );
    if let Some(theme) = find_attr(&attrs, "theme").filter(|s| !s.is_empty()) {
        if base.application.theme.is_none() || replace_attrs.contains("theme") {
            base.application.theme = Some(theme.to_string());
        }
    }
    if let Some(icon) = find_attr(&attrs, "icon").filter(|s| !s.is_empty()) {
        if base.application.icon.is_none() || replace_attrs.contains("icon") {
            base.application.icon = Some(icon.to_string());
        }
    }
    if let Some(label) = find_attr(&attrs, "label").filter(|s| !s.is_empty()) {
        if base.application.label.is_none() || replace_attrs.contains("label") {
            base.application.label = Some(label.to_string());
        }
    }
    merge_app_bool_attr(
        &attrs,
        &replace_attrs,
        "debuggable",
        &mut base.application.debuggable,
        &mut base.application.extra_attrs,
    );
    merge_app_bool_attr(
        &attrs,
        &replace_attrs,
        "hasCode",
        &mut base.application.has_code,
        &mut base.application.extra_attrs,
    );
    if let Some(nsc) = find_attr(&attrs, "networkSecurityConfig").filter(|s| !s.is_empty()) {
        if base.application.network_security_config.is_none()
            || replace_attrs.contains("networkSecurityConfig")
        {
            base.application.network_security_config = Some(nsc.to_string());
        }
    }
    // Preserve any unrecognized non-tools attributes on <application> losslessly.
    for attr_res in e.attributes() {
        let attr = attr_res.context("Malformed XML attribute in AndroidManifest.xml")?;
        let key = attr.key.as_ref().to_string();
        if key.starts_with("tools:") || key.starts_with("xmlns:") || key == "xmlns" {
            continue;
        }
        let local = key.rsplit_once(':').map(|(_, l)| l).unwrap_or(&key);
        let is_known = matches!(
            local,
            "appComponentFactory"
                | "extractNativeLibs"
                | "usesCleartextTraffic"
                | "theme"
                | "icon"
                | "label"
                | "debuggable"
                | "hasCode"
                | "networkSecurityConfig"
        );
        if !is_known {
            let mut val = attr
                .normalized_value(quick_xml::XmlVersion::Implicit1_0)?
                .to_string()
                .replace("${applicationId}", package_name);
            if matches!(local, "name" | "backupAgent") {
                val = qualify_aar_class_name(&val, aar_package);
            }
            if let Some((_, existing_val)) = base
                .application
                .extra_attrs
                .iter_mut()
                .find(|(ek, _)| ek == &key)
            {
                if replace_attrs.contains(local) {
                    *existing_val = val;
                }
            } else {
                base.application.extra_attrs.push((key, val));
            }
        }
    }
    Ok(())
}

fn merge_uses_feature_element(
    e: &BytesStart<'_>,
    base: &mut AndroidXmlManifestDescriptor,
    package_name: &str,
) -> Result<()> {
    let (attrs, is_remove) = extract_attrs(e, package_name)?;
    let name = find_attr(&attrs, "name")
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let opengles_version = find_attr(&attrs, "glEsVersion").and_then(parse_gles_version);
    if is_remove {
        if let Some(ref n) = name {
            base.uses_feature
                .retain(|f| f.name.as_deref() != Some(n.as_str()));
        } else if opengles_version.is_some() {
            base.uses_feature
                .retain(|f| f.opengles_version != opengles_version);
        }
        return Ok(());
    }
    if name.is_none() && opengles_version.is_none() {
        return Ok(());
    }
    let required = find_bool_attr(&attrs, "required");
    let version = find_attr(&attrs, "version").and_then(|v| v.parse::<u32>().ok());

    if let Some(existing) = base.uses_feature.iter_mut().find(|f| {
        (name.is_some() && f.name == name)
            || (name.is_none() && f.name.is_none() && f.opengles_version == opengles_version)
    }) {
        // In Android manifests, omitted `required` defaults to true; true overrides false.
        let incoming_req = required.unwrap_or(true);
        if existing.required == Some(false) && incoming_req {
            existing.required = Some(true);
        }
        if existing.version.is_none() {
            existing.version = version;
        }
    } else {
        base.uses_feature.push(AndroidFeatureDescriptor {
            name,
            required,
            version,
            opengles_version,
        });
    }
    Ok(())
}

fn merge_uses_library_element(
    e: &BytesStart<'_>,
    base: &mut AndroidXmlManifestDescriptor,
    package_name: &str,
) -> Result<()> {
    let (attrs, is_remove) = extract_attrs(e, package_name)?;
    let Some(name) = find_attr(&attrs, "name")
        .filter(|s| !s.is_empty())
        .map(str::to_string)
    else {
        return Ok(());
    };
    if is_remove {
        base.application
            .uses_library
            .retain(|l| l.name.as_deref() != Some(name.as_str()));
        return Ok(());
    }
    let required = find_bool_attr(&attrs, "required");
    if let Some(existing) = base
        .application
        .uses_library
        .iter_mut()
        .find(|l| l.name.as_deref() == Some(name.as_str()))
    {
        let incoming_req = required.unwrap_or(true);
        if existing.required == Some(false) && incoming_req {
            existing.required = Some(true);
        }
    } else {
        base.application
            .uses_library
            .push(AndroidUsesLibraryDescriptor {
                name: Some(name),
                required,
            });
    }
    Ok(())
}

fn find_attr<'a>(attrs: &'a [(String, String)], local_name: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|(k, _)| k == local_name)
        .map(|(_, v)| v.as_str())
}

/// Parses literal XML booleans strictly (`"true"` / `"false"`).
/// Resource references such as `"@bool/enable_system_job_service_default"` return `None`
/// so callers preserve them verbatim in `extra_attrs` instead of coercing them to `false`.
fn find_bool_attr(attrs: &[(String, String)], local_name: &str) -> Option<bool> {
    match find_attr(attrs, local_name) {
        Some("true") => Some(true),
        Some("false") => Some(false),
        _ => None,
    }
}

/// Captures non-literal boolean attribute values (e.g. `@bool/...`, `?attr/...`) into `extra_attrs`.
fn push_non_literal_bool_attr(
    attrs: &[(String, String)],
    local_name: &str,
    extra_attrs: &mut Vec<(String, String)>,
) {
    if let Some(raw) = find_attr(attrs, local_name) {
        if raw != "true" && raw != "false" && !raw.is_empty() {
            let key = format!("android:{local_name}");
            if !extra_attrs.iter().any(|(k, _)| k == &key) {
                extra_attrs.push((key, raw.to_string()));
            }
        }
    }
}

fn has_extra_attr(extra_attrs: &[(String, String)], local_name: &str) -> bool {
    let qualified = format!("android:{local_name}");
    extra_attrs
        .iter()
        .any(|(k, _)| k == &qualified || k == local_name)
}

fn remove_extra_attr(extra_attrs: &mut Vec<(String, String)>, local_name: &str) {
    let qualified = format!("android:{local_name}");
    extra_attrs.retain(|(k, _)| k != &qualified && k != local_name);
}

fn merge_app_bool_attr(
    attrs: &[(String, String)],
    replace_attrs: &HashSet<String>,
    local_name: &str,
    target_val: &mut Option<bool>,
    target_extra: &mut Vec<(String, String)>,
) {
    let replace = replace_attrs.contains(local_name);
    if let Some(b) = find_bool_attr(attrs, local_name) {
        if replace || (target_val.is_none() && !has_extra_attr(target_extra, local_name)) {
            *target_val = Some(b);
            remove_extra_attr(target_extra, local_name);
        }
    } else if let Some(raw) = find_attr(attrs, local_name) {
        if raw != "true" && raw != "false" && !raw.is_empty() {
            if replace {
                *target_val = None;
                remove_extra_attr(target_extra, local_name);
                target_extra.push((format!("android:{local_name}"), raw.to_string()));
            } else if target_val.is_none() && !has_extra_attr(target_extra, local_name) {
                target_extra.push((format!("android:{local_name}"), raw.to_string()));
            }
        }
    }
}

/// Merges a typed `Option<bool>` attribute from a lower-priority component into a higher-priority
/// component, preventing duplicate emission alongside `extra_attrs` (e.g. `@bool/...` refs).
fn merge_typed_bool_attr(
    existing_val: &mut Option<bool>,
    incoming_val: Option<bool>,
    existing_extra: &mut Vec<(String, String)>,
    incoming_extra: &mut Vec<(String, String)>,
    local_name: &str,
) {
    if existing_val.is_some() {
        remove_extra_attr(existing_extra, local_name);
        remove_extra_attr(incoming_extra, local_name);
    } else if has_extra_attr(existing_extra, local_name) {
        remove_extra_attr(incoming_extra, local_name);
    } else if let Some(b) = incoming_val {
        *existing_val = Some(b);
        remove_extra_attr(existing_extra, local_name);
        remove_extra_attr(incoming_extra, local_name);
    }
}

/// Expands AAR-relative component class names (`".BgActivity"` or `"BgActivity"`) against
/// the AAR manifest's own `package` attribute before merging into the host application manifest.
fn qualify_aar_class_name(raw: &str, aar_package: Option<&str>) -> String {
    if raw.is_empty() || raw.starts_with("${") {
        return raw.to_string();
    }
    if let Some(pkg) = aar_package.filter(|p| !p.is_empty()) {
        if raw.starts_with('.') {
            return format!("{pkg}{raw}");
        }
        if !raw.contains('.') {
            return format!("{pkg}.{raw}");
        }
    }
    raw.to_string()
}

fn collect_unrecognized_component_attrs(
    e: &BytesStart<'_>,
    package_name: &str,
    known_locals: &[&str],
    extra_attrs: &mut Vec<(String, String)>,
) -> Result<()> {
    for attr_res in e.attributes() {
        let attr = attr_res.context("Malformed XML attribute in AndroidManifest.xml")?;
        let key = attr.key.as_ref().to_string();
        if key.starts_with("tools:") || key.starts_with("xmlns:") || key == "xmlns" {
            continue;
        }
        let local = key.rsplit_once(':').map(|(_, l)| l).unwrap_or(&key);
        if known_locals.contains(&local) {
            continue;
        }
        if !extra_attrs.iter().any(|(ek, _)| ek == &key) {
            let val = attr
                .normalized_value(quick_xml::XmlVersion::Implicit1_0)?
                .to_string()
                .replace("${applicationId}", package_name);
            extra_attrs.push((key, val));
        }
    }
    Ok(())
}

fn merge_extra_attrs_and_children(
    existing_attrs: &mut Vec<(String, String)>,
    new_attrs: Vec<(String, String)>,
    existing_children: &mut Vec<RawXmlNode>,
    new_children: Vec<RawXmlNode>,
) {
    for (k, v) in new_attrs {
        if !existing_attrs.iter().any(|(ek, _)| ek == &k) {
            existing_attrs.push((k, v));
        }
    }
    for child in new_children {
        if !existing_children.contains(&child) {
            existing_children.push(child);
        }
    }
}

fn merge_permission_element(
    e: &BytesStart<'_>,
    base: &mut AndroidXmlManifestDescriptor,
    package_name: &str,
    existing_permissions: &mut HashSet<String>,
) -> Result<()> {
    let (attrs, is_remove) = extract_attrs(e, package_name)?;
    let Some(name) = find_attr(&attrs, "name").map(str::to_string) else {
        return Ok(());
    };
    if is_remove {
        base.uses_permission
            .retain(|p| p.name.as_deref() != Some(name.as_str()));
        existing_permissions.remove(&name);
        return Ok(());
    }
    let max_sdk_version = find_attr(&attrs, "maxSdkVersion").and_then(|v| v.parse::<u32>().ok());
    if !existing_permissions.contains(&name) {
        existing_permissions.insert(name.clone());
        base.uses_permission.push(AndroidPermissionDescriptor {
            name: Some(name),
            max_sdk_version,
        });
    } else if max_sdk_version.is_some() {
        if let Some(existing) = base
            .uses_permission
            .iter_mut()
            .find(|p| p.name.as_deref() == Some(name.as_str()))
        {
            if existing.max_sdk_version.is_none() {
                existing.max_sdk_version = max_sdk_version;
            }
        }
    }
    Ok(())
}

fn merge_custom_permission_element(
    e: &BytesStart<'_>,
    base: &mut AndroidXmlManifestDescriptor,
    package_name: &str,
    existing_custom_permissions: &mut HashSet<String>,
) -> Result<()> {
    let (attrs, is_remove) = extract_attrs(e, package_name)?;
    let Some(name) = find_attr(&attrs, "name").map(str::to_string) else {
        return Ok(());
    };
    if is_remove {
        base.permission
            .retain(|p| p.name.as_deref() != Some(name.as_str()));
        existing_custom_permissions.remove(&name);
        return Ok(());
    }
    let protection_level = find_attr(&attrs, "protectionLevel").map(str::to_string);
    if !existing_custom_permissions.contains(&name) {
        existing_custom_permissions.insert(name.clone());
        base.permission.push(AndroidCustomPermissionDescriptor {
            name: Some(name),
            protection_level,
        });
    }
    Ok(())
}

fn parse_provider(
    e: &BytesStart<'_>,
    package_name: &str,
    aar_package: Option<&str>,
) -> Result<(Option<AndroidProviderDescriptor>, bool, Option<String>)> {
    let (attrs, is_remove) = extract_attrs(e, package_name)?;
    let name = find_attr(&attrs, "name").map(|raw| qualify_aar_class_name(raw, aar_package));
    if is_remove {
        return Ok((None, true, name));
    }
    let Some(name_str) = name.filter(|s| !s.is_empty()) else {
        return Ok((None, false, None));
    };
    let authorities = find_attr(&attrs, "authorities")
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let exported = find_bool_attr(&attrs, "exported");
    let grant_uri_permissions = find_bool_attr(&attrs, "grantUriPermissions");
    let enabled = find_bool_attr(&attrs, "enabled");
    let permission = find_attr(&attrs, "permission")
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let mut extra_attrs = Vec::new();
    push_non_literal_bool_attr(&attrs, "exported", &mut extra_attrs);
    push_non_literal_bool_attr(&attrs, "grantUriPermissions", &mut extra_attrs);
    push_non_literal_bool_attr(&attrs, "enabled", &mut extra_attrs);
    collect_unrecognized_component_attrs(
        e,
        package_name,
        &[
            "name",
            "authorities",
            "exported",
            "grantUriPermissions",
            "enabled",
            "permission",
        ],
        &mut extra_attrs,
    )?;
    Ok((
        Some(AndroidProviderDescriptor {
            name: Some(name_str),
            authorities,
            exported,
            grant_uri_permissions,
            enabled,
            permission,
            meta_data: Vec::new(),
            extra_attrs,
            extra_children: Vec::new(),
        }),
        false,
        None,
    ))
}

fn parse_service(
    e: &BytesStart<'_>,
    package_name: &str,
    aar_package: Option<&str>,
) -> Result<(Option<AndroidServiceDescriptor>, bool, Option<String>)> {
    let (attrs, is_remove) = extract_attrs(e, package_name)?;
    let name = find_attr(&attrs, "name").map(|raw| qualify_aar_class_name(raw, aar_package));
    if is_remove {
        return Ok((None, true, name));
    }
    let Some(name_str) = name.filter(|s| !s.is_empty()) else {
        return Ok((None, false, None));
    };
    let exported = find_bool_attr(&attrs, "exported");
    let enabled = find_bool_attr(&attrs, "enabled");
    let direct_boot_aware = find_bool_attr(&attrs, "directBootAware");
    let mut extra_attrs = Vec::new();
    push_non_literal_bool_attr(&attrs, "exported", &mut extra_attrs);
    push_non_literal_bool_attr(&attrs, "enabled", &mut extra_attrs);
    push_non_literal_bool_attr(&attrs, "directBootAware", &mut extra_attrs);
    collect_unrecognized_component_attrs(
        e,
        package_name,
        &[
            "name",
            "exported",
            "permission",
            "foregroundServiceType",
            "enabled",
            "directBootAware",
        ],
        &mut extra_attrs,
    )?;
    Ok((
        Some(AndroidServiceDescriptor {
            name: name_str,
            exported,
            permission: find_attr(&attrs, "permission").map(str::to_string),
            foreground_service_type: find_attr(&attrs, "foregroundServiceType").map(str::to_string),
            enabled,
            direct_boot_aware,
            intent_filters: Vec::new(),
            meta_data: Vec::new(),
            extra_attrs,
            extra_children: Vec::new(),
        }),
        false,
        None,
    ))
}

fn parse_receiver(
    e: &BytesStart<'_>,
    package_name: &str,
    aar_package: Option<&str>,
) -> Result<(Option<AndroidReceiverDescriptor>, bool, Option<String>)> {
    let (attrs, is_remove) = extract_attrs(e, package_name)?;
    let name = find_attr(&attrs, "name").map(|raw| qualify_aar_class_name(raw, aar_package));
    if is_remove {
        return Ok((None, true, name));
    }
    let Some(name_str) = name.filter(|s| !s.is_empty()) else {
        return Ok((None, false, None));
    };
    let exported = find_bool_attr(&attrs, "exported");
    let enabled = find_bool_attr(&attrs, "enabled");
    let direct_boot_aware = find_bool_attr(&attrs, "directBootAware");
    let mut extra_attrs = Vec::new();
    push_non_literal_bool_attr(&attrs, "exported", &mut extra_attrs);
    push_non_literal_bool_attr(&attrs, "enabled", &mut extra_attrs);
    push_non_literal_bool_attr(&attrs, "directBootAware", &mut extra_attrs);
    collect_unrecognized_component_attrs(
        e,
        package_name,
        &[
            "name",
            "exported",
            "permission",
            "enabled",
            "directBootAware",
        ],
        &mut extra_attrs,
    )?;
    Ok((
        Some(AndroidReceiverDescriptor {
            name: name_str,
            exported,
            permission: find_attr(&attrs, "permission").map(str::to_string),
            enabled,
            direct_boot_aware,
            intent_filters: Vec::new(),
            meta_data: Vec::new(),
            extra_attrs,
            extra_children: Vec::new(),
        }),
        false,
        None,
    ))
}

fn parse_activity(
    e: &BytesStart<'_>,
    package_name: &str,
    aar_package: Option<&str>,
) -> Result<(Option<ActivityComponentDescriptor>, bool, Option<String>)> {
    let (attrs, is_remove) = extract_attrs(e, package_name)?;
    let name = find_attr(&attrs, "name").map(|raw| qualify_aar_class_name(raw, aar_package));
    if is_remove {
        return Ok((None, true, name));
    }
    let Some(name_str) = name.filter(|s| !s.is_empty()) else {
        return Ok((None, false, None));
    };
    let exported = find_bool_attr(&attrs, "exported");
    let hardware_accelerated = find_bool_attr(&attrs, "hardwareAccelerated");
    let mut extra_attrs = Vec::new();
    push_non_literal_bool_attr(&attrs, "exported", &mut extra_attrs);
    push_non_literal_bool_attr(&attrs, "hardwareAccelerated", &mut extra_attrs);
    collect_unrecognized_component_attrs(
        e,
        package_name,
        &[
            "name",
            "label",
            "theme",
            "configChanges",
            "launchMode",
            "screenOrientation",
            "windowSoftInputMode",
            "exported",
            "hardwareAccelerated",
            "colorMode",
            "process",
            "taskAffinity",
        ],
        &mut extra_attrs,
    )?;
    Ok((
        Some(ActivityComponentDescriptor {
            name: Some(name_str),
            label: find_attr(&attrs, "label").map(str::to_string),
            theme: find_attr(&attrs, "theme").map(str::to_string),
            config_changes: find_attr(&attrs, "configChanges").map(str::to_string),
            launch_mode: find_attr(&attrs, "launchMode").map(str::to_string),
            orientation: find_attr(&attrs, "screenOrientation").map(str::to_string),
            window_soft_input_mode: find_attr(&attrs, "windowSoftInputMode").map(str::to_string),
            exported,
            hardware_accelerated,
            color_mode: find_attr(&attrs, "colorMode").map(str::to_string),
            process: find_attr(&attrs, "process").map(str::to_string),
            task_affinity: find_attr(&attrs, "taskAffinity").map(str::to_string),
            meta_data: Vec::new(),
            intent_filters: Vec::new(),
            extra_attrs,
            extra_children: Vec::new(),
        }),
        false,
        None,
    ))
}

fn parse_activity_alias(
    e: &BytesStart<'_>,
    package_name: &str,
    aar_package: Option<&str>,
) -> Result<(Option<ActivityAliasDescriptor>, bool, Option<String>)> {
    let (attrs, is_remove) = extract_attrs(e, package_name)?;
    let name = find_attr(&attrs, "name").map(|raw| qualify_aar_class_name(raw, aar_package));
    if is_remove {
        return Ok((None, true, name));
    }
    let Some(name_str) = name.filter(|s| !s.is_empty()) else {
        return Ok((None, false, None));
    };
    let target_activity = find_attr(&attrs, "targetActivity")
        .filter(|s| !s.is_empty())
        .map(|raw| qualify_aar_class_name(raw, aar_package))
        .unwrap_or_default();
    let enabled = find_bool_attr(&attrs, "enabled");
    let exported = find_bool_attr(&attrs, "exported");
    let mut extra_attrs = Vec::new();
    push_non_literal_bool_attr(&attrs, "enabled", &mut extra_attrs);
    push_non_literal_bool_attr(&attrs, "exported", &mut extra_attrs);
    collect_unrecognized_component_attrs(
        e,
        package_name,
        &[
            "name",
            "targetActivity",
            "enabled",
            "exported",
            "label",
            "icon",
        ],
        &mut extra_attrs,
    )?;
    Ok((
        Some(ActivityAliasDescriptor {
            name: name_str,
            target_activity,
            enabled,
            exported,
            label: find_attr(&attrs, "label").map(str::to_string),
            icon: find_attr(&attrs, "icon").map(str::to_string),
            intent_filters: Vec::new(),
            meta_data: Vec::new(),
            extra_attrs,
            extra_children: Vec::new(),
        }),
        false,
        None,
    ))
}

fn parse_raw_xml_node(e: &BytesStart<'_>, package_name: &str) -> Result<RawXmlNode> {
    let tag = e.name().as_ref().to_string();
    let mut namespaces = Vec::new();
    let mut attrs = Vec::new();
    for attr_res in e.attributes() {
        let attr = attr_res.context("Malformed XML attribute in AndroidManifest.xml")?;
        let key = attr.key.as_ref().to_string();
        if key.starts_with("tools:") || key == "xmlns:tools" || key == "xmlns:android" {
            continue;
        }
        let val = attr
            .normalized_value(quick_xml::XmlVersion::Implicit1_0)?
            .to_string()
            .replace("${applicationId}", package_name);
        if let Some(prefix) = key.strip_prefix("xmlns:") {
            namespaces.push((prefix.to_string(), val));
        } else if key == "xmlns" {
            namespaces.push((String::new(), val));
        } else {
            attrs.push((key, val));
        }
    }
    Ok(RawXmlNode {
        tag,
        namespaces,
        attrs,
        children: Vec::new(),
    })
}

fn parse_meta_data(
    e: &BytesStart<'_>,
    package_name: &str,
) -> Result<(Option<AndroidMetaDataDescriptor>, bool, Option<String>)> {
    let (attrs, is_remove) = extract_attrs(e, package_name)?;
    let name = find_attr(&attrs, "name").map(str::to_string);
    if is_remove {
        return Ok((None, true, name));
    }
    let Some(name_str) = name.filter(|s| !s.is_empty()) else {
        return Ok((None, false, None));
    };
    let value = find_attr(&attrs, "value")
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let resource = find_attr(&attrs, "resource")
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    Ok((
        Some(AndroidMetaDataDescriptor {
            name: Some(name_str),
            value,
            resource,
        }),
        false,
        None,
    ))
}

fn parse_intent_data(
    e: &BytesStart<'_>,
    package_name: &str,
) -> Result<AndroidIntentFilterDataDescriptor> {
    let (attrs, _) = extract_attrs(e, package_name)?;
    Ok(AndroidIntentFilterDataDescriptor {
        scheme: find_attr(&attrs, "scheme").map(str::to_string),
        host: find_attr(&attrs, "host").map(str::to_string),
        port: find_attr(&attrs, "port").map(str::to_string),
        path: find_attr(&attrs, "path").map(str::to_string),
        path_prefix: find_attr(&attrs, "pathPrefix").map(str::to_string),
        path_pattern: find_attr(&attrs, "pathPattern").map(str::to_string),
        mime_type: find_attr(&attrs, "mimeType").map(str::to_string),
    })
}

enum ActiveComponent {
    Provider(AndroidProviderDescriptor),
    Service(AndroidServiceDescriptor),
    Receiver(AndroidReceiverDescriptor),
    Activity(ActivityComponentDescriptor),
    ActivityAlias(ActivityAliasDescriptor),
}

struct ManifestMergeState<'a> {
    base: &'a mut AndroidXmlManifestDescriptor,
    package_name: &'a str,
    aar_package: Option<String>,
    existing_permissions: &'a mut HashSet<String>,
    existing_custom_permissions: &'a mut HashSet<String>,
    in_application: bool,
    active_component: Option<ActiveComponent>,
    active_intent_filter: Option<AndroidIntentFilterDescriptor>,
    active_queries: Option<AndroidQueriesDescriptor>,
    active_query_intent: Option<AndroidIntentFilterDescriptor>,
    skip_depth: usize,
    raw_node_stack: Vec<RawXmlNode>,
}

impl<'a> ManifestMergeState<'a> {
    fn push_unknown_node(&mut self, node: RawXmlNode) {
        let target = match &mut self.active_component {
            Some(ActiveComponent::Provider(p)) => &mut p.extra_children,
            Some(ActiveComponent::Service(s)) => &mut s.extra_children,
            Some(ActiveComponent::Receiver(r)) => &mut r.extra_children,
            Some(ActiveComponent::Activity(a)) => &mut a.extra_children,
            Some(ActiveComponent::ActivityAlias(a)) => &mut a.extra_children,
            None if self.in_application => &mut self.base.application.extra_children,
            None => &mut self.base.extra_children,
        };
        if !target.contains(&node) {
            target.push(node);
        }
    }

    fn handle_element(&mut self, e: &BytesStart<'_>, is_empty: bool) -> Result<()> {
        if self.skip_depth > 0 {
            if !is_empty {
                self.skip_depth += 1;
            }
            return Ok(());
        }

        if !self.raw_node_stack.is_empty() {
            anyhow::ensure!(
                self.raw_node_stack.len() < MAX_XML_ELEMENT_DEPTH,
                "Manifest XML nesting depth exceeds maximum ({MAX_XML_ELEMENT_DEPTH})"
            );
            let node = parse_raw_xml_node(e, self.package_name)?;
            if is_empty {
                if let Some(parent) = self.raw_node_stack.last_mut() {
                    parent.children.push(node);
                }
            } else {
                self.raw_node_stack.push(node);
            }
            return Ok(());
        }

        match e.name().as_ref().as_bytes() {
            b"manifest" => {
                let (attrs, _) = extract_attrs(e, self.package_name)?;
                self.aar_package = find_attr(&attrs, "package")
                    .map(str::trim)
                    .filter(|p| !p.is_empty())
                    .map(str::to_string);
            }
            b"uses-sdk" => {
                let (attrs, _) = extract_attrs(e, self.package_name)?;
                if let Some(aar_min) =
                    find_attr(&attrs, "minSdkVersion").and_then(|s| s.parse::<u32>().ok())
                {
                    if let Some(base_min) = self.base.sdk.min_sdk_version {
                        if aar_min > base_min {
                            tracing::warn!(
                                aar_package = self.aar_package.as_deref().unwrap_or("<unknown>"),
                                aar_min_sdk = aar_min,
                                app_min_sdk = base_min,
                                "AAR declares minSdkVersion ({aar_min}) higher than app minSdkVersion ({base_min})"
                            );
                        }
                    } else {
                        self.base.sdk.min_sdk_version = Some(aar_min);
                    }
                }
                // Never copy an AAR's targetSdkVersion or maxSdkVersion onto the host app.
            }
            b"uses-permission-sdk-23" => {
                let (attrs, is_remove) = extract_attrs(e, self.package_name)?;
                if let Some(name) = find_attr(&attrs, "name").filter(|s| !s.is_empty()) {
                    if is_remove {
                        self.base.uses_permission_sdk_23.retain(|p| p.name != name);
                    } else if !self
                        .base
                        .uses_permission_sdk_23
                        .iter()
                        .any(|p| p.name == name)
                    {
                        let max_sdk_version =
                            find_attr(&attrs, "maxSdkVersion").and_then(|s| s.parse::<u32>().ok());
                        self.base
                            .uses_permission_sdk_23
                            .push(UsesPermissionSdk23Descriptor {
                                name: name.to_string(),
                                max_sdk_version,
                            });
                    }
                }
            }
            b"uses-permission" => {
                merge_permission_element(
                    e,
                    self.base,
                    self.package_name,
                    self.existing_permissions,
                )?;
            }
            b"uses-feature" => {
                merge_uses_feature_element(e, self.base, self.package_name)?;
            }
            b"permission" => {
                merge_custom_permission_element(
                    e,
                    self.base,
                    self.package_name,
                    self.existing_custom_permissions,
                )?;
            }
            b"application" => {
                merge_application_attributes(
                    e,
                    self.base,
                    self.package_name,
                    self.aar_package.as_deref(),
                )?;
                if !is_empty {
                    self.in_application = true;
                }
            }
            b"uses-library" if self.in_application => {
                merge_uses_library_element(e, self.base, self.package_name)?;
            }
            b"queries" if !is_empty => {
                self.active_queries = Some(AndroidQueriesDescriptor::default());
            }
            b"intent" if !is_empty && self.active_queries.is_some() => {
                self.active_query_intent = Some(AndroidIntentFilterDescriptor::default());
            }
            b"provider" if self.active_queries.is_some() => {
                let (attrs, _) = extract_attrs(e, self.package_name)?;
                if let Some(auth) = find_attr(&attrs, "authorities") {
                    if let Some(ref mut q) = self.active_queries {
                        if !q.providers.iter().any(|p| p == auth) {
                            q.providers.push(auth.to_string());
                        }
                    }
                }
            }
            b"package" if self.active_queries.is_some() => {
                let (attrs, _) = extract_attrs(e, self.package_name)?;
                if let Some(name) = find_attr(&attrs, "name") {
                    if let Some(ref mut q) = self.active_queries {
                        if !q.packages.iter().any(|p| p == name) {
                            q.packages.push(name.to_string());
                        }
                    }
                }
            }
            b"provider" if self.in_application => {
                let (prov, is_remove, remove_name) =
                    parse_provider(e, self.package_name, self.aar_package.as_deref())?;
                if is_remove {
                    if let Some(n) = remove_name {
                        self.base
                            .application
                            .providers
                            .retain(|p| p.name.as_deref() != Some(n.as_str()));
                    }
                    if !is_empty {
                        self.skip_depth = 1;
                    }
                } else if let Some(p) = prov {
                    if is_empty {
                        add_or_merge_provider(&mut self.base.application.providers, p);
                    } else {
                        self.active_component = Some(ActiveComponent::Provider(p));
                    }
                }
            }
            b"service" if self.in_application => {
                let (svc, is_remove, remove_name) =
                    parse_service(e, self.package_name, self.aar_package.as_deref())?;
                if is_remove {
                    if let Some(n) = remove_name {
                        self.base.application.services.retain(|s| s.name != n);
                    }
                    if !is_empty {
                        self.skip_depth = 1;
                    }
                } else if let Some(s) = svc {
                    if is_empty {
                        add_or_merge_service(&mut self.base.application.services, s);
                    } else {
                        self.active_component = Some(ActiveComponent::Service(s));
                    }
                }
            }
            b"receiver" if self.in_application => {
                let (rcv, is_remove, remove_name) =
                    parse_receiver(e, self.package_name, self.aar_package.as_deref())?;
                if is_remove {
                    if let Some(n) = remove_name {
                        self.base.application.receivers.retain(|r| r.name != n);
                    }
                    if !is_empty {
                        self.skip_depth = 1;
                    }
                } else if let Some(r) = rcv {
                    if is_empty {
                        add_or_merge_receiver(&mut self.base.application.receivers, r);
                    } else {
                        self.active_component = Some(ActiveComponent::Receiver(r));
                    }
                }
            }
            b"activity" if self.in_application => {
                let (act, is_remove, remove_name) =
                    parse_activity(e, self.package_name, self.aar_package.as_deref())?;
                if is_remove {
                    if let Some(n) = remove_name {
                        self.base
                            .application
                            .activities
                            .retain(|a| a.name.as_deref() != Some(n.as_str()));
                    }
                    if !is_empty {
                        self.skip_depth = 1;
                    }
                } else if let Some(a) = act {
                    if is_empty {
                        add_or_merge_activity(&mut self.base.application.activities, a);
                    } else {
                        self.active_component = Some(ActiveComponent::Activity(a));
                    }
                }
            }
            b"activity-alias" if self.in_application => {
                let (alias, is_remove, remove_name) =
                    parse_activity_alias(e, self.package_name, self.aar_package.as_deref())?;
                if is_remove {
                    if let Some(n) = remove_name {
                        self.base
                            .application
                            .activity_aliases
                            .retain(|a| a.name != n);
                    }
                    if !is_empty {
                        self.skip_depth = 1;
                    }
                } else if let Some(a) = alias {
                    if is_empty {
                        add_or_merge_activity_alias(&mut self.base.application.activity_aliases, a);
                    } else {
                        self.active_component = Some(ActiveComponent::ActivityAlias(a));
                    }
                }
            }
            b"intent-filter" if !is_empty && self.active_component.is_some() => {
                self.active_intent_filter = Some(AndroidIntentFilterDescriptor::default());
            }
            b"action" => {
                let (attrs, _) = extract_attrs(e, self.package_name)?;
                if let Some(name) = find_attr(&attrs, "name") {
                    if let Some(ref mut f) = self.active_intent_filter {
                        f.actions.push(name.to_string());
                    } else if let Some(ref mut f) = self.active_query_intent {
                        f.actions.push(name.to_string());
                    }
                }
            }
            b"category" => {
                let (attrs, _) = extract_attrs(e, self.package_name)?;
                if let Some(name) = find_attr(&attrs, "name") {
                    if let Some(ref mut f) = self.active_intent_filter {
                        f.categories.push(name.to_string());
                    } else if let Some(ref mut f) = self.active_query_intent {
                        f.categories.push(name.to_string());
                    }
                }
            }
            b"data" => {
                let data = parse_intent_data(e, self.package_name)?;
                if let Some(ref mut f) = self.active_intent_filter {
                    f.data.push(data);
                } else if let Some(ref mut f) = self.active_query_intent {
                    f.data.push(data);
                }
            }
            b"meta-data" if self.in_application => {
                let (md, is_remove, remove_name) = parse_meta_data(e, self.package_name)?;
                if is_remove {
                    if let Some(n) = remove_name {
                        remove_meta_data(
                            &mut self.active_component,
                            &mut self.base.application.meta_data,
                            &n,
                        );
                    }
                    if !is_empty {
                        self.skip_depth = 1;
                    }
                } else if let Some(m) = md {
                    push_meta_data(
                        &mut self.active_component,
                        &mut self.base.application.meta_data,
                        m,
                    );
                }
            }
            _ => {
                anyhow::ensure!(
                    self.raw_node_stack.len() < MAX_XML_ELEMENT_DEPTH,
                    "Manifest XML nesting depth exceeds maximum ({MAX_XML_ELEMENT_DEPTH})"
                );
                let node = parse_raw_xml_node(e, self.package_name)?;
                if is_empty {
                    self.push_unknown_node(node);
                } else {
                    self.raw_node_stack.push(node);
                }
            }
        }
        Ok(())
    }

    fn handle_end(&mut self, tag: &[u8]) {
        if self.skip_depth > 0 {
            self.skip_depth -= 1;
            return;
        }
        if let Some(node) = self.raw_node_stack.pop() {
            if let Some(parent) = self.raw_node_stack.last_mut() {
                parent.children.push(node);
            } else {
                self.push_unknown_node(node);
            }
            return;
        }
        match tag {
            b"application" => {
                self.in_application = false;
            }
            b"intent-filter" => {
                if let Some(filter) = self.active_intent_filter.take() {
                    match self.active_component {
                        Some(ActiveComponent::Service(ref mut s)) => {
                            s.intent_filters.push(filter);
                        }
                        Some(ActiveComponent::Receiver(ref mut r)) => {
                            r.intent_filters.push(filter);
                        }
                        Some(ActiveComponent::Activity(ref mut a)) => {
                            a.intent_filters.push(filter);
                        }
                        Some(ActiveComponent::ActivityAlias(ref mut a)) => {
                            a.intent_filters.push(filter);
                        }
                        _ => {}
                    }
                }
            }
            b"intent" if self.active_queries.is_some() => {
                if let Some(intent) = self.active_query_intent.take() {
                    if let Some(ref mut q) = self.active_queries {
                        if !q.intents.contains(&intent) {
                            q.intents.push(intent);
                        }
                    }
                }
            }
            b"queries" => {
                if let Some(q) = self.active_queries.take() {
                    merge_queries(&mut self.base.queries, q);
                }
            }
            b"provider" if self.active_queries.is_none() => {
                if let Some(ActiveComponent::Provider(provider)) = self.active_component.take() {
                    add_or_merge_provider(&mut self.base.application.providers, provider);
                }
            }
            b"service" => {
                if let Some(ActiveComponent::Service(service)) = self.active_component.take() {
                    add_or_merge_service(&mut self.base.application.services, service);
                }
            }
            b"receiver" => {
                if let Some(ActiveComponent::Receiver(receiver)) = self.active_component.take() {
                    add_or_merge_receiver(&mut self.base.application.receivers, receiver);
                }
            }
            b"activity" => {
                if let Some(ActiveComponent::Activity(activity)) = self.active_component.take() {
                    add_or_merge_activity(&mut self.base.application.activities, activity);
                }
            }
            b"activity-alias" => {
                if let Some(ActiveComponent::ActivityAlias(alias)) = self.active_component.take() {
                    add_or_merge_activity_alias(&mut self.base.application.activity_aliases, alias);
                }
            }
            _ => {}
        }
    }
}

fn parse_and_merge_aar_manifest(
    base: &mut AndroidXmlManifestDescriptor,
    content: &str,
    package_name: &str,
    existing_permissions: &mut HashSet<String>,
    existing_custom_permissions: &mut HashSet<String>,
) -> Result<()> {
    let sanitized_content = content.replace("${applicationId}", package_name);
    let mut reader = Reader::from_str(&sanitized_content);
    let mut state = ManifestMergeState {
        base,
        package_name,
        aar_package: None,
        existing_permissions,
        existing_custom_permissions,
        in_application: false,
        active_component: None,
        active_intent_filter: None,
        active_queries: None,
        active_query_intent: None,
        skip_depth: 0,
        raw_node_stack: Vec::new(),
    };
    let mut buf = Vec::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => state.handle_element(e, false)?,
            Ok(Event::Empty(ref e)) => state.handle_element(e, true)?,
            Ok(Event::End(ref e)) => state.handle_end(e.name().as_ref().as_bytes()),
            Ok(Event::Eof) => break,
            Err(e) => anyhow::bail!("Error parsing AAR manifest: {}", e),
            _ => {}
        }
        buf.clear();
    }

    Ok(())
}

fn push_meta_data(
    active: &mut Option<ActiveComponent>,
    app_meta: &mut Vec<AndroidMetaDataDescriptor>,
    md: AndroidMetaDataDescriptor,
) {
    let target = match active {
        Some(ActiveComponent::Provider(p)) => &mut p.meta_data,
        Some(ActiveComponent::Service(s)) => &mut s.meta_data,
        Some(ActiveComponent::Receiver(r)) => &mut r.meta_data,
        Some(ActiveComponent::Activity(a)) => &mut a.meta_data,
        Some(ActiveComponent::ActivityAlias(a)) => &mut a.meta_data,
        None => app_meta,
    };
    if !target.iter().any(|m| m.name == md.name) {
        target.push(md);
    }
}

fn remove_meta_data(
    active: &mut Option<ActiveComponent>,
    app_meta: &mut Vec<AndroidMetaDataDescriptor>,
    name: &str,
) {
    let target = match active {
        Some(ActiveComponent::Provider(p)) => &mut p.meta_data,
        Some(ActiveComponent::Service(s)) => &mut s.meta_data,
        Some(ActiveComponent::Receiver(r)) => &mut r.meta_data,
        Some(ActiveComponent::Activity(a)) => &mut a.meta_data,
        Some(ActiveComponent::ActivityAlias(a)) => &mut a.meta_data,
        None => app_meta,
    };
    target.retain(|m| m.name.as_deref() != Some(name));
}

fn add_or_merge_provider(
    providers: &mut Vec<AndroidProviderDescriptor>,
    mut new_prov: AndroidProviderDescriptor,
) {
    if let Some(existing) = providers.iter_mut().find(|p| p.name == new_prov.name) {
        if existing.authorities.as_ref().is_none_or(|a| a.is_empty()) {
            existing.authorities = new_prov.authorities;
        }
        merge_typed_bool_attr(
            &mut existing.exported,
            new_prov.exported,
            &mut existing.extra_attrs,
            &mut new_prov.extra_attrs,
            "exported",
        );
        merge_typed_bool_attr(
            &mut existing.grant_uri_permissions,
            new_prov.grant_uri_permissions,
            &mut existing.extra_attrs,
            &mut new_prov.extra_attrs,
            "grantUriPermissions",
        );
        merge_typed_bool_attr(
            &mut existing.enabled,
            new_prov.enabled,
            &mut existing.extra_attrs,
            &mut new_prov.extra_attrs,
            "enabled",
        );
        if existing.permission.is_none() {
            existing.permission = new_prov.permission;
        }
        for md in new_prov.meta_data {
            if !existing.meta_data.iter().any(|m| m.name == md.name) {
                existing.meta_data.push(md);
            }
        }
        merge_extra_attrs_and_children(
            &mut existing.extra_attrs,
            new_prov.extra_attrs,
            &mut existing.extra_children,
            new_prov.extra_children,
        );
    } else {
        providers.push(new_prov);
    }
}

fn add_or_merge_service(
    services: &mut Vec<AndroidServiceDescriptor>,
    mut new_svc: AndroidServiceDescriptor,
) {
    if let Some(existing) = services.iter_mut().find(|s| s.name == new_svc.name) {
        merge_typed_bool_attr(
            &mut existing.exported,
            new_svc.exported,
            &mut existing.extra_attrs,
            &mut new_svc.extra_attrs,
            "exported",
        );
        if existing.permission.is_none() {
            existing.permission = new_svc.permission;
        }
        if existing.foreground_service_type.is_none() {
            existing.foreground_service_type = new_svc.foreground_service_type;
        }
        merge_typed_bool_attr(
            &mut existing.enabled,
            new_svc.enabled,
            &mut existing.extra_attrs,
            &mut new_svc.extra_attrs,
            "enabled",
        );
        merge_typed_bool_attr(
            &mut existing.direct_boot_aware,
            new_svc.direct_boot_aware,
            &mut existing.extra_attrs,
            &mut new_svc.extra_attrs,
            "directBootAware",
        );
        for f in new_svc.intent_filters {
            if !existing.intent_filters.contains(&f) {
                existing.intent_filters.push(f);
            }
        }
        for md in new_svc.meta_data {
            if !existing.meta_data.iter().any(|m| m.name == md.name) {
                existing.meta_data.push(md);
            }
        }
        merge_extra_attrs_and_children(
            &mut existing.extra_attrs,
            new_svc.extra_attrs,
            &mut existing.extra_children,
            new_svc.extra_children,
        );
    } else {
        services.push(new_svc);
    }
}

fn add_or_merge_receiver(
    receivers: &mut Vec<AndroidReceiverDescriptor>,
    mut new_rcv: AndroidReceiverDescriptor,
) {
    if let Some(existing) = receivers.iter_mut().find(|r| r.name == new_rcv.name) {
        merge_typed_bool_attr(
            &mut existing.exported,
            new_rcv.exported,
            &mut existing.extra_attrs,
            &mut new_rcv.extra_attrs,
            "exported",
        );
        if existing.permission.is_none() {
            existing.permission = new_rcv.permission;
        }
        merge_typed_bool_attr(
            &mut existing.enabled,
            new_rcv.enabled,
            &mut existing.extra_attrs,
            &mut new_rcv.extra_attrs,
            "enabled",
        );
        merge_typed_bool_attr(
            &mut existing.direct_boot_aware,
            new_rcv.direct_boot_aware,
            &mut existing.extra_attrs,
            &mut new_rcv.extra_attrs,
            "directBootAware",
        );
        for f in new_rcv.intent_filters {
            if !existing.intent_filters.contains(&f) {
                existing.intent_filters.push(f);
            }
        }
        for md in new_rcv.meta_data {
            if !existing.meta_data.iter().any(|m| m.name == md.name) {
                existing.meta_data.push(md);
            }
        }
        merge_extra_attrs_and_children(
            &mut existing.extra_attrs,
            new_rcv.extra_attrs,
            &mut existing.extra_children,
            new_rcv.extra_children,
        );
    } else {
        receivers.push(new_rcv);
    }
}

fn add_or_merge_activity(
    activities: &mut Vec<ActivityComponentDescriptor>,
    mut new_act: ActivityComponentDescriptor,
) {
    if let Some(existing) = activities.iter_mut().find(|a| a.name == new_act.name) {
        if existing.label.is_none() {
            existing.label = new_act.label;
        }
        if existing.theme.is_none() {
            existing.theme = new_act.theme;
        }
        if existing.config_changes.is_none() {
            existing.config_changes = new_act.config_changes;
        }
        if existing.launch_mode.is_none() {
            existing.launch_mode = new_act.launch_mode;
        }
        if existing.orientation.is_none() {
            existing.orientation = new_act.orientation;
        }
        if existing.window_soft_input_mode.is_none() {
            existing.window_soft_input_mode = new_act.window_soft_input_mode;
        }
        merge_typed_bool_attr(
            &mut existing.exported,
            new_act.exported,
            &mut existing.extra_attrs,
            &mut new_act.extra_attrs,
            "exported",
        );
        merge_typed_bool_attr(
            &mut existing.hardware_accelerated,
            new_act.hardware_accelerated,
            &mut existing.extra_attrs,
            &mut new_act.extra_attrs,
            "hardwareAccelerated",
        );
        if existing.color_mode.is_none() {
            existing.color_mode = new_act.color_mode;
        }
        if existing.process.is_none() {
            existing.process = new_act.process;
        }
        if existing.task_affinity.is_none() {
            existing.task_affinity = new_act.task_affinity;
        }
        for f in new_act.intent_filters {
            if !existing.intent_filters.contains(&f) {
                existing.intent_filters.push(f);
            }
        }
        for md in new_act.meta_data {
            if !existing.meta_data.iter().any(|m| m.name == md.name) {
                existing.meta_data.push(md);
            }
        }
        merge_extra_attrs_and_children(
            &mut existing.extra_attrs,
            new_act.extra_attrs,
            &mut existing.extra_children,
            new_act.extra_children,
        );
    } else {
        activities.push(new_act);
    }
}

fn add_or_merge_activity_alias(
    aliases: &mut Vec<ActivityAliasDescriptor>,
    mut new_alias: ActivityAliasDescriptor,
) {
    if let Some(existing) = aliases.iter_mut().find(|a| a.name == new_alias.name) {
        if existing.target_activity.is_empty() {
            existing.target_activity = new_alias.target_activity;
        }
        merge_typed_bool_attr(
            &mut existing.enabled,
            new_alias.enabled,
            &mut existing.extra_attrs,
            &mut new_alias.extra_attrs,
            "enabled",
        );
        merge_typed_bool_attr(
            &mut existing.exported,
            new_alias.exported,
            &mut existing.extra_attrs,
            &mut new_alias.extra_attrs,
            "exported",
        );
        if existing.label.is_none() {
            existing.label = new_alias.label;
        }
        if existing.icon.is_none() {
            existing.icon = new_alias.icon;
        }
        for f in new_alias.intent_filters {
            if !existing.intent_filters.contains(&f) {
                existing.intent_filters.push(f);
            }
        }
        for md in new_alias.meta_data {
            if !existing.meta_data.iter().any(|m| m.name == md.name) {
                existing.meta_data.push(md);
            }
        }
        merge_extra_attrs_and_children(
            &mut existing.extra_attrs,
            new_alias.extra_attrs,
            &mut existing.extra_children,
            new_alias.extra_children,
        );
    } else {
        aliases.push(new_alias);
    }
}

fn merge_queries(target: &mut Vec<AndroidQueriesDescriptor>, incoming: AndroidQueriesDescriptor) {
    if incoming.packages.is_empty() && incoming.intents.is_empty() && incoming.providers.is_empty()
    {
        return;
    }
    if let Some(first) = target.first_mut() {
        for p in incoming.packages {
            if !first.packages.contains(&p) {
                first.packages.push(p);
            }
        }
        for i in incoming.intents {
            if !first.intents.contains(&i) {
                first.intents.push(i);
            }
        }
        for prov in incoming.providers {
            if !first.providers.contains(&prov) {
                first.providers.push(prov);
            }
        }
    } else {
        target.push(incoming);
    }
}

pub(crate) fn extract_strings_from_xml(
    content: &str,
    strings: &mut BTreeMap<String, String>,
) -> Result<()> {
    let mut reader = Reader::from_str(content);
    let mut current_name: Option<String> = None;
    let mut current_text = String::new();
    let mut buf = Vec::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) if e.name().as_ref() == "string" => {
                current_text.clear();
                for attr_res in e.attributes() {
                    let attr =
                        attr_res.context("Malformed XML attribute in values string table")?;
                    if attr.key.as_ref() == "name" {
                        let val = attr
                            .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                            .context("Malformed XML attribute value in values string table")?;
                        current_name = Some(val.into_owned());
                    }
                }
            }
            Ok(Event::Text(ref e)) => {
                if current_name.is_some() {
                    current_text.push_str(&e.xml10_content());
                }
            }
            Ok(Event::GeneralRef(ref r)) => {
                if current_name.is_some() {
                    if let Some(ch) = r
                        .resolve_char_ref()
                        .context("Invalid XML character reference in values string table")?
                    {
                        current_text.push(ch);
                    } else if let Some(ent) = quick_xml::escape::resolve_predefined_entity(r) {
                        current_text.push_str(ent);
                    }
                }
            }
            Ok(Event::CData(ref e)) => {
                if current_name.is_some() {
                    current_text.push_str(e.as_ref());
                }
            }
            Ok(Event::End(ref e)) if e.name().as_ref() == "string" => {
                if let Some(name) = current_name.take() {
                    let text_clean = crate::resources::clean_android_string(&current_text);
                    strings.insert(name, text_clean);
                }
                current_text.clear();
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(anyhow::anyhow!("Malformed XML in values string table: {e}")),
            Ok(_) => {}
        }
        buf.clear();
    }
    Ok(())
}

pub fn collect_aar_strings<P: AsRef<Path> + Sync>(
    res_dirs: &[P],
) -> Result<BTreeMap<String, String>> {
    Ok(crate::resources::ResourceTreeIr::collect_res_dirs(res_dirs)?.string_values)
}

pub type AarFileResourceMap = BTreeMap<(String, String, String), (PathBuf, String)>;

/// Collects file resources from AAR `res/` directories keyed by `(res_type, qualifier, base_name)`
/// so density/qualifier variants (e.g. `drawable-hdpi/ic.png` vs `drawable-xhdpi/ic.png`) never
/// overwrite each other. `qualifier` is `""` for unqualified folders such as `drawable/`.
pub fn collect_aar_file_resources(res_dirs: &[impl AsRef<Path>]) -> Result<AarFileResourceMap> {
    Ok(crate::resources::ResourceTreeIr::collect_res_dirs(res_dirs)?.file_resources)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_merge_providers_and_permissions() -> Result<()> {
        let mut manifest = AndroidXmlManifestDescriptor {
            package: Some("com.example.game".into()),
            ..Default::default()
        };

        let aar_manifest = r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="androidx.emoji2" >
    <uses-permission android:name="android.permission.INTERNET" android:maxSdkVersion="32" />
    <application>
        <provider
            android:name="androidx.startup.InitializationProvider"
            android:authorities="${applicationId}.androidx-startup"
            android:exported="false"
            android:grantUriPermissions="true">
            <meta-data
                android:name="androidx.emoji2.text.EmojiCompatInitializer"
                android:value="androidx.startup"
                android:resource="@xml/file_paths" />
        </provider>
    </application>
</manifest>"#;

        let tmp = tempfile::tempdir()?;
        let p = tmp.path().join("AndroidManifest.xml");
        std::fs::write(&p, aar_manifest)?;

        merge_manifests(&mut manifest, &[&p])?;

        assert_eq!(manifest.uses_permission.len(), 1);
        assert_eq!(
            manifest.uses_permission[0].name.as_deref(),
            Some("android.permission.INTERNET")
        );
        assert_eq!(manifest.uses_permission[0].max_sdk_version, Some(32));

        assert_eq!(manifest.application.providers.len(), 1);
        let prov = &manifest.application.providers[0];
        assert_eq!(
            prov.name.as_deref(),
            Some("androidx.startup.InitializationProvider")
        );
        assert_eq!(
            prov.authorities.as_deref(),
            Some("com.example.game.androidx-startup")
        );
        assert_eq!(prov.exported, Some(false));
        assert_eq!(prov.grant_uri_permissions, Some(true));
        assert_eq!(prov.meta_data.len(), 1);
        assert_eq!(
            prov.meta_data[0].name.as_deref(),
            Some("androidx.emoji2.text.EmojiCompatInitializer")
        );
        assert_eq!(
            prov.meta_data[0].resource.as_deref(),
            Some("@xml/file_paths")
        );

        Ok(())
    }

    #[test]
    fn test_merge_uses_permission_start_tag_and_nine_patch_stripping() -> Result<()> {
        let mut manifest = AndroidXmlManifestDescriptor {
            package: Some("com.example.app".into()),
            ..Default::default()
        };

        let aar_manifest = r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.lib">
    <uses-permission android:name="android.permission.ACCESS_NETWORK_STATE"></uses-permission>
    <uses-permission android:name="android.permission.CAMERA" />
</manifest>"#;

        let tmp = tempfile::tempdir()?;
        let p = tmp.path().join("AndroidManifest.xml");
        std::fs::write(&p, aar_manifest)?;

        merge_manifests(&mut manifest, &[&p])?;
        assert_eq!(manifest.uses_permission.len(), 2);

        let res_dir = tmp.path().join("res");
        let hdpi_dir = res_dir.join("drawable-hdpi");
        let xhdpi_dir = res_dir.join("drawable-xhdpi");
        std::fs::create_dir_all(&hdpi_dir)?;
        std::fs::create_dir_all(&xhdpi_dir)?;
        std::fs::write(hdpi_dir.join("btn_bg.9.png"), b"fake_png")?;
        std::fs::write(hdpi_dir.join("icon.png"), b"hdpi_png")?;
        std::fs::write(xhdpi_dir.join("icon.png"), b"xhdpi_png")?;

        let file_resources = collect_aar_file_resources(&[res_dir])?;
        assert!(file_resources.contains_key(&(
            "drawable".to_string(),
            "hdpi".to_string(),
            "btn_bg".to_string()
        )));
        assert!(!file_resources.contains_key(&(
            "drawable".to_string(),
            "hdpi".to_string(),
            "btn_bg.9".to_string()
        )));
        assert!(file_resources.contains_key(&(
            "drawable".to_string(),
            "hdpi".to_string(),
            "icon".to_string()
        )));
        assert!(file_resources.contains_key(&(
            "drawable".to_string(),
            "xhdpi".to_string(),
            "icon".to_string()
        )));

        Ok(())
    }

    #[test]
    fn test_collect_aar_strings_accumulates_entities() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let res_dir = tmp.path().join("res");
        let values_dir = res_dir.join("values");
        std::fs::create_dir_all(&values_dir)?;

        let xml_content = r#"<?xml version="1.0" encoding="utf-8"?>
<resources>
    <string name="androidx_startup" translatable="false">androidx.startup</string>
    <string name="app_name">Rock &amp; Roll</string>
</resources>"#;
        std::fs::write(values_dir.join("strings.xml"), xml_content)?;

        let strings = collect_aar_strings(&[res_dir])?;
        assert_eq!(
            strings.get("androidx_startup"),
            Some(&"androidx.startup".to_string())
        );
        assert_eq!(strings.get("app_name"), Some(&"Rock & Roll".to_string()));

        Ok(())
    }

    #[test]
    fn test_merge_services_receivers_queries_and_tools_remove() -> Result<()> {
        let mut manifest = AndroidXmlManifestDescriptor {
            package: Some("com.example.app".into()),
            ..Default::default()
        };

        let aar_manifest = r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    xmlns:tools="http://schemas.android.com/tools"
    package="androidx.work">
    <queries>
        <package android:name="com.example.other" />
        <intent>
            <action android:name="android.intent.action.VIEW" />
            <data android:scheme="https" />
        </intent>
    </queries>
    <application>
        <meta-data android:name="com.google.firebase.analytics" android:value="true" />
        <service
            android:name="androidx.work.impl.foreground.SystemForegroundService"
            android:exported="false"
            android:foregroundServiceType="dataSync|location"
            tools:node="merge">
            <meta-data android:name="svc_key" android:value="svc_val" />
        </service>
        <receiver
            android:name="androidx.work.impl.background.systemalarm.ConstraintProxyUpdateReceiver"
            android:exported="false"
            android:enabled="true">
            <intent-filter>
                <action android:name="androidx.work.impl.background.systemalarm.UpdateProxies" />
            </intent-filter>
        </receiver>
        <service
            android:name="androidx.work.impl.RemovedService"
            tools:node="remove" />
    </application>
</manifest>"#;

        let tmp = tempfile::tempdir()?;
        let p = tmp.path().join("AndroidManifest.xml");
        std::fs::write(&p, aar_manifest)?;

        merge_manifests(&mut manifest, &[&p])?;

        assert_eq!(manifest.queries.len(), 1);
        assert_eq!(manifest.queries[0].packages, vec!["com.example.other"]);
        assert_eq!(manifest.queries[0].intents.len(), 1);
        assert_eq!(
            manifest.queries[0].intents[0].actions,
            vec!["android.intent.action.VIEW"]
        );

        assert_eq!(manifest.application.meta_data.len(), 1);
        assert_eq!(manifest.application.services.len(), 1);
        assert_eq!(
            manifest.application.services[0].name,
            "androidx.work.impl.foreground.SystemForegroundService"
        );
        assert_eq!(
            manifest.application.services[0]
                .foreground_service_type
                .as_deref(),
            Some("dataSync|location")
        );
        assert_eq!(manifest.application.services[0].meta_data.len(), 1);

        assert_eq!(manifest.application.receivers.len(), 1);
        assert_eq!(manifest.application.receivers[0].intent_filters.len(), 1);

        Ok(())
    }

    #[test]
    fn test_merge_application_id_placeholder_in_permissions_and_custom_permissions() -> Result<()> {
        let mut manifest = AndroidXmlManifestDescriptor {
            package: Some("com.example.app".into()),
            ..Default::default()
        };

        let aar_manifest = r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="androidx.core">
    <permission
        android:name="${applicationId}.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION"
        android:protectionLevel="signature" />
    <uses-permission android:name="${applicationId}.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION" />
</manifest>"#;

        let tmp = tempfile::tempdir()?;
        let p = tmp.path().join("AndroidManifest.xml");
        std::fs::write(&p, aar_manifest)?;

        merge_manifests(&mut manifest, &[&p])?;

        assert_eq!(manifest.permission.len(), 1);
        assert_eq!(
            manifest.permission[0].name.as_deref(),
            Some("com.example.app.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION")
        );
        assert_eq!(
            manifest.permission[0].protection_level.as_deref(),
            Some("signature")
        );

        assert_eq!(manifest.uses_permission.len(), 1);
        assert_eq!(
            manifest.uses_permission[0].name.as_deref(),
            Some("com.example.app.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION")
        );
        assert!(!manifest.uses_permission[0]
            .name
            .as_ref()
            .unwrap()
            .contains('$'));

        Ok(())
    }

    #[test]
    fn test_merge_preserves_activity_alias_sdk23_and_unknown_nodes() -> Result<()> {
        let mut manifest = AndroidXmlManifestDescriptor {
            package: Some("com.example.app".to_string()),
            ..Default::default()
        };

        let aar_manifest = r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.vendor.lib">
    <uses-permission-sdk-23 android:name="android.permission.CAMERA" />
    <application android:allowBackup="true">
        <activity
            android:name=".BgActivity"
            android:process=":bg"
            android:taskAffinity="" />
        <activity-alias
            android:name=".Alias"
            android:targetActivity=".MainActivity"
            android:exported="true" />
        <provider
            android:name=".CustomProvider"
            android:authorities="${applicationId}.provider"
            android:enabled="false"
            android:permission="com.example.PERM" />
        <property android:name="custom.key" android:value="1" />
    </application>
</manifest>"#;

        let tmp = tempfile::tempdir()?;
        let p = tmp.path().join("AndroidManifest.xml");
        std::fs::write(&p, aar_manifest)?;

        merge_manifests(&mut manifest, &[&p])?;

        assert_eq!(manifest.uses_permission_sdk_23.len(), 1);
        assert_eq!(
            manifest.uses_permission_sdk_23[0].name,
            "android.permission.CAMERA"
        );
        assert_eq!(manifest.application.activity_aliases.len(), 1);
        assert_eq!(
            manifest.application.activity_aliases[0].name,
            "com.vendor.lib.Alias"
        );
        assert_eq!(
            manifest.application.activity_aliases[0].target_activity,
            "com.vendor.lib.MainActivity"
        );
        assert_eq!(manifest.application.providers.len(), 1);
        assert_eq!(
            manifest.application.providers[0].name.as_deref(),
            Some("com.vendor.lib.CustomProvider")
        );
        assert_eq!(manifest.application.providers[0].enabled, Some(false));
        assert_eq!(
            manifest.application.providers[0].permission.as_deref(),
            Some("com.example.PERM")
        );
        assert_eq!(manifest.application.activities.len(), 1);
        assert_eq!(
            manifest.application.activities[0].name.as_deref(),
            Some("com.vendor.lib.BgActivity")
        );
        assert_eq!(
            manifest.application.activities[0].process.as_deref(),
            Some(":bg")
        );
        assert_eq!(
            manifest.application.activities[0].task_affinity.as_deref(),
            Some("")
        );
        assert_eq!(manifest.application.extra_children.len(), 1);
        assert_eq!(manifest.application.extra_children[0].tag, "property");

        // Compile to AXML and verify tags/attributes survive.
        let axml_bytes = crate::manifest::compile_manifest(&manifest)?;
        let chunk = crate::protocol::AndroidChunk::parse(&mut std::io::Cursor::new(&axml_bytes))?;
        let crate::protocol::AndroidChunk::Xml(xml_nodes) = chunk else {
            panic!("expected Xml chunk");
        };
        let pool = xml_nodes
            .iter()
            .find_map(|c| match c {
                crate::protocol::AndroidChunk::StringPool(sp, _) => Some(sp),
                _ => None,
            })
            .expect("AXML must contain StringPool");
        let mut saw_sdk23 = false;
        let mut saw_alias = false;
        let mut saw_property = false;
        for node in &xml_nodes {
            if let crate::protocol::AndroidChunk::XmlStartElement(_, el, attrs) = node {
                let tag = pool
                    .get(el.element_name_index as usize)
                    .map(String::as_str)
                    .unwrap_or("");
                match tag {
                    "uses-permission-sdk-23" => saw_sdk23 = true,
                    "activity-alias" => saw_alias = true,
                    "property" => {
                        saw_property = true;
                        assert!(attrs.iter().any(|a| {
                            pool.get(a.attribute_name_index as usize)
                                .map(String::as_str)
                                == Some("name")
                        }));
                    }
                    _ => {}
                }
            }
        }
        assert!(saw_sdk23, "AXML missing uses-permission-sdk-23");
        assert!(saw_alias, "AXML missing activity-alias");
        assert!(saw_property, "AXML missing unknown property node");

        // Compile to AAB ProtoXML and verify tags/attributes survive.
        let proto_bytes = crate::aab::proto::encode_manifest_xml(&manifest)?;
        let proto_str = String::from_utf8_lossy(&proto_bytes);
        assert!(proto_str.contains("uses-permission-sdk-23"));
        assert!(proto_str.contains("activity-alias"));
        assert!(proto_str.contains("custom.key"));
        assert!(proto_str.contains("com.example.PERM"));
        assert!(proto_str.contains(":bg"));

        Ok(())
    }

    #[test]
    fn test_merge_qualifies_unqualified_service_and_application_name() -> Result<()> {
        let mut manifest = AndroidXmlManifestDescriptor {
            package: Some("com.example.app".to_string()),
            ..Default::default()
        };
        let aar_manifest = r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.vendor.lib">
    <application android:name=".LibApp">
        <service android:name="UnqualifiedService" android:exported="false" />
        <receiver android:name="com.other.FullReceiver" android:exported="true" />
    </application>
</manifest>"#;
        let tmp = tempfile::tempdir()?;
        let p = tmp.path().join("AndroidManifest.xml");
        std::fs::write(&p, aar_manifest)?;
        merge_manifests(&mut manifest, &[&p])?;

        assert!(manifest
            .application
            .extra_attrs
            .iter()
            .any(|(k, v)| k == "android:name" && v == "com.vendor.lib.LibApp"));
        assert_eq!(manifest.application.services.len(), 1);
        assert_eq!(
            manifest.application.services[0].name,
            "com.vendor.lib.UnqualifiedService"
        );
        assert_eq!(manifest.application.receivers.len(), 1);
        assert_eq!(
            manifest.application.receivers[0].name,
            "com.other.FullReceiver"
        );
        Ok(())
    }

    #[test]
    fn test_merge_tools_node_remove_matches_qualified_aar_activity() -> Result<()> {
        let mut manifest = AndroidXmlManifestDescriptor {
            package: Some("com.example.app".to_string()),
            ..Default::default()
        };
        manifest
            .application
            .activities
            .push(ActivityComponentDescriptor {
                name: Some("com.vendor.lib.BgActivity".to_string()),
                ..Default::default()
            });
        let aar_manifest = r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    xmlns:tools="http://schemas.android.com/tools"
    package="com.vendor.lib">
    <application>
        <activity android:name=".BgActivity" tools:node="remove" />
    </application>
</manifest>"#;
        let tmp = tempfile::tempdir()?;
        let p = tmp.path().join("AndroidManifest.xml");
        std::fs::write(&p, aar_manifest)?;
        merge_manifests(&mut manifest, &[&p])?;

        assert!(manifest.application.activities.is_empty());
        Ok(())
    }

    #[test]
    fn test_merge_preserves_bool_resource_ref_on_enabled_attr() -> Result<()> {
        let mut manifest = AndroidXmlManifestDescriptor {
            package: Some("com.example.app".to_string()),
            ..Default::default()
        };
        let aar_manifest = r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="androidx.work">
    <application>
        <service
            android:name="androidx.work.impl.background.systemjob.SystemJobService"
            android:enabled="@bool/enable_system_job_service_default"
            android:exported="true" />
    </application>
</manifest>"#;
        let tmp = tempfile::tempdir()?;
        let p = tmp.path().join("AndroidManifest.xml");
        std::fs::write(&p, aar_manifest)?;
        merge_manifests(&mut manifest, &[&p])?;

        let svc = &manifest.application.services[0];
        assert_eq!(svc.enabled, None);
        assert!(
            svc.extra_attrs
                .iter()
                .any(|(k, v)| k == "android:enabled"
                    && v == "@bool/enable_system_job_service_default")
        );

        let xml = manifest.to_xml_string()?;
        assert!(xml.contains("@bool/enable_system_job_service_default"));
        Ok(())
    }

    #[test]
    fn test_merge_does_not_leak_aar_uses_sdk_max_sdk_version() -> Result<()> {
        let mut manifest = AndroidXmlManifestDescriptor {
            package: Some("com.example.app".to_string()),
            sdk: crate::manifest::manifest_dom::AndroidSdkDescriptor {
                min_sdk_version: Some(24),
                target_sdk_version: Some(35),
                max_sdk_version: None,
            },
            ..Default::default()
        };
        let aar_manifest = r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.vendor.lib">
    <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="30" android:maxSdkVersion="30" />
</manifest>"#;
        let tmp = tempfile::tempdir()?;
        let p = tmp.path().join("AndroidManifest.xml");
        std::fs::write(&p, aar_manifest)?;
        merge_manifests(&mut manifest, &[&p])?;

        assert_eq!(manifest.sdk.min_sdk_version, Some(24));
        assert_eq!(manifest.sdk.target_sdk_version, Some(35));
        assert_eq!(manifest.sdk.max_sdk_version, None);
        Ok(())
    }

    #[test]
    fn test_merge_keeps_grant_uri_permission_nested_under_provider() -> Result<()> {
        let mut manifest = AndroidXmlManifestDescriptor {
            package: Some("com.example.app".to_string()),
            ..Default::default()
        };
        let aar_manifest = r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.vendor.lib">
    <application>
        <provider
            android:name=".FileProvider"
            android:authorities="${applicationId}.fileprovider"
            android:exported="false"
            android:grantUriPermissions="true">
            <grant-uri-permission android:pathPrefix="/shared/" />
        </provider>
    </application>
</manifest>"#;
        let tmp = tempfile::tempdir()?;
        let p = tmp.path().join("AndroidManifest.xml");
        std::fs::write(&p, aar_manifest)?;
        merge_manifests(&mut manifest, &[&p])?;

        assert!(manifest.application.extra_children.is_empty());
        assert_eq!(manifest.application.providers.len(), 1);
        assert_eq!(manifest.application.providers[0].extra_children.len(), 1);
        assert_eq!(
            manifest.application.providers[0].extra_children[0].tag,
            "grant-uri-permission"
        );
        Ok(())
    }

    #[test]
    fn test_merge_deduplicates_typed_bool_and_extra_attrs_resource_ref() -> Result<()> {
        // Case 1: Higher-priority manifest sets typed `enabled: Some(true)` on a service;
        // lower-priority AAR sets `android:enabled="@bool/enable_service"`. Result must have
        // `enabled: Some(true)` and ZERO `android:enabled` in `extra_attrs`.
        let mut base1 = AndroidXmlManifestDescriptor {
            package: Some("com.example.dedup".to_string()),
            application: super::super::manifest_dom::AndroidApplicationDescriptor {
                services: vec![AndroidServiceDescriptor {
                    name: "com.vendor.MyService".to_string(),
                    enabled: Some(true),
                    ..Default::default()
                }],
                ..Default::default()
            },
            ..Default::default()
        };
        let aar1 = r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.vendor">
    <application android:debuggable="@bool/is_debug">
        <service android:name=".MyService" android:enabled="@bool/enable_service" />
    </application>
</manifest>"#;
        base1.application.debuggable = Some(false);
        merge_manifest_xml_str(&mut base1, aar1)?;
        assert_eq!(base1.application.debuggable, Some(false));
        assert!(
            !base1
                .application
                .extra_attrs
                .iter()
                .any(|(k, _)| k == "android:debuggable"),
            "application.extra_attrs must not duplicate typed android:debuggable"
        );
        assert_eq!(base1.application.services[0].enabled, Some(true));
        assert!(
            !base1.application.services[0]
                .extra_attrs
                .iter()
                .any(|(k, _)| k == "android:enabled"),
            "service.extra_attrs must not duplicate typed android:enabled"
        );

        // Case 2: Higher-priority manifest sets `@bool/custom_enabled` in `extra_attrs` (`enabled: None`);
        // lower-priority AAR sets literal `android:enabled="false"`. Higher-priority `@bool/...` must win
        // without setting `enabled: Some(false)`.
        let mut base2 = AndroidXmlManifestDescriptor {
            package: Some("com.example.dedup".to_string()),
            application: super::super::manifest_dom::AndroidApplicationDescriptor {
                services: vec![AndroidServiceDescriptor {
                    name: "com.vendor.MyService".to_string(),
                    enabled: None,
                    extra_attrs: vec![(
                        "android:enabled".to_string(),
                        "@bool/custom_enabled".to_string(),
                    )],
                    ..Default::default()
                }],
                ..Default::default()
            },
            ..Default::default()
        };
        let aar2 = r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.vendor">
    <application>
        <service android:name=".MyService" android:enabled="false" />
    </application>
</manifest>"#;
        merge_manifest_xml_str(&mut base2, aar2)?;
        assert_eq!(base2.application.services[0].enabled, None);
        assert_eq!(
            base2.application.services[0]
                .extra_attrs
                .iter()
                .filter(|(k, _)| k == "android:enabled")
                .count(),
            1
        );
        Ok(())
    }
}
