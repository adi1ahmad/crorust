use crate::manifest::typed_values::{compile_attr_value, CompiledAttrValue, Strictness};
use crate::manifest::{
    ActivityComponentDescriptor, AndroidIntentFilterDescriptor, AndroidMetaDataDescriptor,
    AndroidProviderDescriptor, AndroidQueriesDescriptor, AndroidReceiverDescriptor,
    AndroidServiceDescriptor, AndroidXmlManifestDescriptor,
};
use crate::resources::attribute_index::{
    ATTR_APP_COMPONENT_FACTORY, ATTR_AUTHORITIES, ATTR_COLOR_MODE, ATTR_COMPILE_SDK_VERSION,
    ATTR_COMPILE_SDK_VERSION_CODENAME, ATTR_CONFIG_CHANGES, ATTR_DEBUGGABLE,
    ATTR_DIRECT_BOOT_AWARE, ATTR_ENABLED, ATTR_EXPORTED, ATTR_EXTRACT_NATIVE_LIBS,
    ATTR_FOREGROUND_SERVICE_TYPE, ATTR_GLES_VERSION, ATTR_GRANT_URI_PERMISSIONS,
    ATTR_HARDWARE_ACCELERATED, ATTR_HAS_CODE, ATTR_HOST, ATTR_ICON, ATTR_LABEL, ATTR_LAUNCH_MODE,
    ATTR_MAX_SDK_VERSION, ATTR_MIME_TYPE, ATTR_MIN_SDK_VERSION, ATTR_NAME, ATTR_PATH,
    ATTR_PATH_PATTERN, ATTR_PATH_PREFIX, ATTR_PERMISSION, ATTR_PORT, ATTR_PROTECTION_LEVEL,
    ATTR_REQUIRED, ATTR_RESOURCE, ATTR_SCHEME, ATTR_SCREEN_ORIENTATION, ATTR_TARGET_SDK_VERSION,
    ATTR_THEME, ATTR_USES_CLEARTEXT_TRAFFIC, ATTR_VALUE, ATTR_VERSION, ATTR_VERSION_CODE,
    ATTR_VERSION_NAME, ATTR_WINDOW_ACTION_BAR, ATTR_WINDOW_ACTION_BAR_OVERLAY,
    ATTR_WINDOW_NO_TITLE, ATTR_WINDOW_SOFT_INPUT_MODE,
};
use crate::resources::config_qualifier::ResourceConfig;
use crate::resources::table_compiler::{
    resolve_style_attr_id, resolve_style_parent_id, ResourceCatalogTable, ICON_DENSITIES,
};
use crate::resources::values_parser::{
    ResourceValueIr, PLURAL_FEW, PLURAL_MANY, PLURAL_ONE, PLURAL_OTHER, PLURAL_TWO, PLURAL_ZERO,
};
use crate::resources::ResourceSymbols;
use anyhow::Result;
use std::collections::BTreeMap;

const ANDROID_NS_URI: &str = "http://schemas.android.com/apk/res/android";

#[derive(Default, Debug, Clone)]
pub struct ProtoWriter {
    buf: Vec<u8>,
}

impl ProtoWriter {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    pub fn write_varint(&mut self, mut val: u64) {
        while val >= 0x80 {
            self.buf.push(((val as u8) & 0x7f) | 0x80);
            val >>= 7;
        }
        self.buf.push(val as u8);
    }

    pub fn write_tag(&mut self, field_number: u32, wire_type: u8) {
        self.write_varint(((field_number as u64) << 3) | (wire_type as u64));
    }

    pub fn write_uint32(&mut self, field_number: u32, val: u32) {
        self.write_tag(field_number, 0);
        self.write_varint(val as u64);
    }

    pub fn write_int32(&mut self, field_number: u32, val: i32) {
        self.write_tag(field_number, 0);
        // Protobuf int32 wire type 0 sign-extends negative values to 64-bit (10-byte varint).
        self.write_varint(val as i64 as u64);
    }

    pub fn write_bool(&mut self, field_number: u32, val: bool) {
        self.write_tag(field_number, 0);
        self.write_varint(if val { 1 } else { 0 });
    }

    pub fn write_float(&mut self, field_number: u32, val: f32) {
        self.write_tag(field_number, 5);
        self.buf.extend_from_slice(&val.to_le_bytes());
    }

    pub fn write_string(&mut self, field_number: u32, val: &str) {
        self.write_tag(field_number, 2);
        self.write_varint(val.len() as u64);
        self.buf.extend_from_slice(val.as_bytes());
    }

    pub fn write_bytes(&mut self, field_number: u32, bytes: &[u8]) {
        self.write_tag(field_number, 2);
        self.write_varint(bytes.len() as u64);
        self.buf.extend_from_slice(bytes);
    }

    pub fn write_message(&mut self, field_number: u32, submsg: &ProtoWriter) {
        self.write_bytes(field_number, submsg.as_bytes());
    }
}

// AOSP tools/aapt2/Resources.proto — message XmlElement field numbers:
// 1 = namespace_declaration, 2 = namespace_uri, 3 = name, 4 = attribute, 5 = child
const XML_ELEMENT_NAMESPACE_DECLARATION: u32 = 1;
const XML_ELEMENT_NAME: u32 = 3;
const XML_ELEMENT_ATTRIBUTE: u32 = 4;
const XML_ELEMENT_CHILD: u32 = 5;

fn write_plain_attr(elem: &mut ProtoWriter, name: &str, value: &str) {
    let mut attr = ProtoWriter::new();
    attr.write_string(2, name);
    attr.write_string(3, value);
    elem.write_message(XML_ELEMENT_ATTRIBUTE, &attr);
}

fn compiled_attr_to_proto_item(
    value_str: &str,
    compiled: CompiledAttrValue,
    symbols: Option<&ResourceSymbols>,
) -> Option<ProtoWriter> {
    let mut item = ProtoWriter::new();
    match compiled {
        CompiledAttrValue::String(_) => {
            // If it's a `@...` or `?attr/...` string that couldn't resolve in permissive mode,
            // still emit `aapt.pb.Reference` with `name` (and fallback ID if any) for bundletool.
            if let Some(stripped) = value_str.strip_prefix('@') {
                let normalized = stripped.strip_prefix('+').unwrap_or(stripped);
                let mut ref_msg = ProtoWriter::new();
                if let Some(id_val) = resolve_proto_ref_id(value_str, symbols) {
                    ref_msg.write_uint32(2, id_val);
                }
                ref_msg.write_string(3, normalized);
                item.write_message(1, &ref_msg);
                return Some(item);
            }
            if let Some(stripped) = value_str.strip_prefix('?') {
                let mut ref_msg = ProtoWriter::new();
                // aapt.pb.Reference.Type.ATTRIBUTE = 1
                ref_msg.write_uint32(1, 1);
                if let Some(id_val) = resolve_proto_ref_id(value_str, symbols) {
                    ref_msg.write_uint32(2, id_val);
                }
                ref_msg.write_string(3, stripped);
                item.write_message(1, &ref_msg);
                return Some(item);
            }
            return None;
        }
        CompiledAttrValue::Reference(id) => {
            let stripped = value_str.strip_prefix('@').unwrap_or(value_str);
            let normalized = stripped.strip_prefix('+').unwrap_or(stripped);
            let mut ref_msg = ProtoWriter::new();
            ref_msg.write_uint32(2, id);
            ref_msg.write_string(3, normalized);
            item.write_message(1, &ref_msg);
        }
        CompiledAttrValue::Attribute(id) => {
            let stripped = value_str.strip_prefix('?').unwrap_or(value_str);
            let mut ref_msg = ProtoWriter::new();
            // aapt.pb.Reference.Type.ATTRIBUTE = 1
            ref_msg.write_uint32(1, 1);
            ref_msg.write_uint32(2, id);
            ref_msg.write_string(3, stripped);
            item.write_message(1, &ref_msg);
        }
        CompiledAttrValue::NullUndefined => {
            let mut prim = ProtoWriter::new();
            prim.write_message(1, &ProtoWriter::new());
            item.write_message(7, &prim);
        }
        CompiledAttrValue::NullEmpty => {
            let mut prim = ProtoWriter::new();
            prim.write_message(2, &ProtoWriter::new());
            item.write_message(7, &prim);
        }
        CompiledAttrValue::Float(f) => {
            let mut prim = ProtoWriter::new();
            prim.write_float(3, f);
            item.write_message(7, &prim);
        }
        CompiledAttrValue::Dimension(d) => {
            let mut prim = ProtoWriter::new();
            // aapt.pb.Primitive.dimension_value = 13 (uint32 varint; field 4 is deprecated float)
            prim.write_uint32(13, d);
            item.write_message(7, &prim);
        }
        CompiledAttrValue::Fraction(f) => {
            let mut prim = ProtoWriter::new();
            // aapt.pb.Primitive.fraction_value = 14 (uint32 varint; field 5 is deprecated float)
            prim.write_uint32(14, f);
            item.write_message(7, &prim);
        }
        CompiledAttrValue::IntDec(v) => {
            let mut prim = ProtoWriter::new();
            prim.write_int32(6, v);
            item.write_message(7, &prim);
        }
        CompiledAttrValue::IntHex(v) => {
            let mut prim = ProtoWriter::new();
            prim.write_uint32(7, v);
            item.write_message(7, &prim);
        }
        CompiledAttrValue::IntBoolean(b) => {
            let mut prim = ProtoWriter::new();
            prim.write_bool(8, b);
            item.write_message(7, &prim);
        }
        CompiledAttrValue::ColorArgb8(c) => {
            let mut prim = ProtoWriter::new();
            prim.write_uint32(9, c);
            item.write_message(7, &prim);
        }
        CompiledAttrValue::ColorRgb8(c) => {
            let mut prim = ProtoWriter::new();
            prim.write_uint32(10, c);
            item.write_message(7, &prim);
        }
        CompiledAttrValue::ColorArgb4(c) => {
            let mut prim = ProtoWriter::new();
            prim.write_uint32(11, c);
            item.write_message(7, &prim);
        }
        CompiledAttrValue::ColorRgb4(c) => {
            let mut prim = ProtoWriter::new();
            prim.write_uint32(12, c);
            item.write_message(7, &prim);
        }
    }
    Some(item)
}

fn build_compiled_item_for_attr(
    name: &str,
    value: &str,
    symbols: Option<&ResourceSymbols>,
) -> Option<ProtoWriter> {
    let table = ResourceCatalogTable::default();
    let compiled = compile_attr_value(name, value, &table, symbols, Strictness::Permissive).ok()?;
    compiled_attr_to_proto_item(value, compiled, symbols)
}

fn write_android_attr(
    elem: &mut ProtoWriter,
    name: &str,
    value: &str,
    resource_id: u32,
    symbols: Option<&ResourceSymbols>,
) {
    let mut attr = ProtoWriter::new();
    attr.write_string(1, ANDROID_NS_URI);
    attr.write_string(2, name);
    attr.write_string(3, value);
    attr.write_uint32(5, resource_id);
    if let Some(compiled) = build_compiled_item_for_attr(name, value, symbols) {
        // aapt.pb.XmlAttribute.compiled_item = 6
        attr.write_message(6, &compiled);
    }
    elem.write_message(XML_ELEMENT_ATTRIBUTE, &attr);
}

fn wrap_element_as_child(parent_elem: &mut ProtoWriter, child_elem: &ProtoWriter) {
    let mut child_node = ProtoWriter::new();
    child_node.write_message(1, child_elem);
    parent_elem.write_message(XML_ELEMENT_CHILD, &child_node);
}

fn encode_meta_data_node(
    parent_elem: &mut ProtoWriter,
    md: &AndroidMetaDataDescriptor,
    symbols: Option<&ResourceSymbols>,
) {
    let mut md_elem = ProtoWriter::new();
    md_elem.write_string(XML_ELEMENT_NAME, "meta-data");
    if let Some(ref name) = md.name {
        write_android_attr(&mut md_elem, "name", name, ATTR_NAME, symbols);
    }
    if let Some(ref value) = md.value {
        write_android_attr(&mut md_elem, "value", value, ATTR_VALUE, symbols);
    }
    if let Some(ref resource) = md.resource {
        write_android_attr(&mut md_elem, "resource", resource, ATTR_RESOURCE, symbols);
    }
    wrap_element_as_child(parent_elem, &md_elem);
}

fn encode_provider_node(
    parent_elem: &mut ProtoWriter,
    prov: &AndroidProviderDescriptor,
    symbols: Option<&ResourceSymbols>,
) {
    let mut prov_elem = ProtoWriter::new();
    prov_elem.write_string(XML_ELEMENT_NAME, "provider");
    if let Some(ref name) = prov.name {
        write_android_attr(&mut prov_elem, "name", name, ATTR_NAME, symbols);
    }
    if let Some(ref auth) = prov.authorities {
        write_android_attr(
            &mut prov_elem,
            "authorities",
            auth,
            ATTR_AUTHORITIES,
            symbols,
        );
    }
    if let Some(exported) = prov.exported {
        write_android_attr(
            &mut prov_elem,
            "exported",
            if exported { "true" } else { "false" },
            ATTR_EXPORTED,
            symbols,
        );
    }
    if let Some(grant) = prov.grant_uri_permissions {
        write_android_attr(
            &mut prov_elem,
            "grantUriPermissions",
            if grant { "true" } else { "false" },
            ATTR_GRANT_URI_PERMISSIONS,
            symbols,
        );
    }
    for md in &prov.meta_data {
        encode_meta_data_node(&mut prov_elem, md, symbols);
    }
    wrap_element_as_child(parent_elem, &prov_elem);
}

fn encode_intent_filter_node(
    parent_elem: &mut ProtoWriter,
    filter: &AndroidIntentFilterDescriptor,
    symbols: Option<&ResourceSymbols>,
) {
    let mut filter_elem = ProtoWriter::new();
    filter_elem.write_string(XML_ELEMENT_NAME, "intent-filter");

    for action in &filter.actions {
        let mut action_elem = ProtoWriter::new();
        action_elem.write_string(XML_ELEMENT_NAME, "action");
        write_android_attr(&mut action_elem, "name", action, ATTR_NAME, symbols);
        wrap_element_as_child(&mut filter_elem, &action_elem);
    }

    for category in &filter.categories {
        let mut cat_elem = ProtoWriter::new();
        cat_elem.write_string(XML_ELEMENT_NAME, "category");
        write_android_attr(&mut cat_elem, "name", category, ATTR_NAME, symbols);
        wrap_element_as_child(&mut filter_elem, &cat_elem);
    }

    for data in &filter.data {
        let mut data_elem = ProtoWriter::new();
        data_elem.write_string(XML_ELEMENT_NAME, "data");
        if let Some(ref scheme) = data.scheme {
            write_android_attr(&mut data_elem, "scheme", scheme, ATTR_SCHEME, symbols);
        }
        if let Some(ref host) = data.host {
            write_android_attr(&mut data_elem, "host", host, ATTR_HOST, symbols);
        }
        if let Some(ref port) = data.port {
            write_android_attr(&mut data_elem, "port", port, ATTR_PORT, symbols);
        }
        if let Some(ref path) = data.path {
            write_android_attr(&mut data_elem, "path", path, ATTR_PATH, symbols);
        }
        if let Some(ref prefix) = data.path_prefix {
            write_android_attr(
                &mut data_elem,
                "pathPrefix",
                prefix,
                ATTR_PATH_PREFIX,
                symbols,
            );
        }
        if let Some(ref pattern) = data.path_pattern {
            write_android_attr(
                &mut data_elem,
                "pathPattern",
                pattern,
                ATTR_PATH_PATTERN,
                symbols,
            );
        }
        if let Some(ref mime) = data.mime_type {
            write_android_attr(&mut data_elem, "mimeType", mime, ATTR_MIME_TYPE, symbols);
        }
        wrap_element_as_child(&mut filter_elem, &data_elem);
    }

    wrap_element_as_child(parent_elem, &filter_elem);
}

fn encode_activity_node(
    parent_elem: &mut ProtoWriter,
    act: &ActivityComponentDescriptor,
    default_act_name: &str,
    synthesize_default_launcher: bool,
    symbols: Option<&ResourceSymbols>,
) {
    let mut act_elem = ProtoWriter::new();
    act_elem.write_string(XML_ELEMENT_NAME, "activity");

    let act_name = act.name.as_deref().unwrap_or(default_act_name);
    write_android_attr(&mut act_elem, "name", act_name, ATTR_NAME, symbols);

    if let Some(ref label) = act.label {
        write_android_attr(&mut act_elem, "label", label, ATTR_LABEL, symbols);
    }
    if let Some(ref config_changes) = act.config_changes {
        write_android_attr(
            &mut act_elem,
            "configChanges",
            config_changes,
            ATTR_CONFIG_CHANGES,
            symbols,
        );
    }
    if let Some(ref launch_mode) = act.launch_mode {
        write_android_attr(
            &mut act_elem,
            "launchMode",
            launch_mode,
            ATTR_LAUNCH_MODE,
            symbols,
        );
    }
    if let Some(ref orientation) = act.orientation {
        write_android_attr(
            &mut act_elem,
            "screenOrientation",
            orientation,
            ATTR_SCREEN_ORIENTATION,
            symbols,
        );
    }
    if let Some(ref soft_input) = act.window_soft_input_mode {
        write_android_attr(
            &mut act_elem,
            "windowSoftInputMode",
            soft_input,
            ATTR_WINDOW_SOFT_INPUT_MODE,
            symbols,
        );
    }
    if let Some(exported) = act.exported {
        write_android_attr(
            &mut act_elem,
            "exported",
            if exported { "true" } else { "false" },
            ATTR_EXPORTED,
            symbols,
        );
    }
    if let Some(hw_accel) = act.hardware_accelerated {
        write_android_attr(
            &mut act_elem,
            "hardwareAccelerated",
            if hw_accel { "true" } else { "false" },
            ATTR_HARDWARE_ACCELERATED,
            symbols,
        );
    }
    if let Some(ref color_mode) = act.color_mode {
        write_android_attr(
            &mut act_elem,
            "colorMode",
            color_mode,
            ATTR_COLOR_MODE,
            symbols,
        );
    }
    if let Some(ref theme) = act.theme {
        write_android_attr(&mut act_elem, "theme", theme, ATTR_THEME, symbols);
    }

    for md in &act.meta_data {
        encode_meta_data_node(&mut act_elem, md, symbols);
    }

    if act.intent_filters.is_empty() && synthesize_default_launcher {
        let default_filter = AndroidIntentFilterDescriptor {
            actions: vec!["android.intent.action.MAIN".to_string()],
            categories: vec!["android.intent.category.LAUNCHER".to_string()],
            data: Vec::new(),
        };
        encode_intent_filter_node(&mut act_elem, &default_filter, symbols);
    } else {
        for filter in &act.intent_filters {
            encode_intent_filter_node(&mut act_elem, filter, symbols);
        }
    }

    wrap_element_as_child(parent_elem, &act_elem);
}

pub fn encode_bundle_config() -> Result<Vec<u8>> {
    let mut config = ProtoWriter::new();

    let mut btool = ProtoWriter::new();
    // android.bundle.Bundletool: field 1 is reserved; `string version = 2`
    btool.write_string(2, "1.15.6");
    config.write_message(1, &btool);

    let mut optimizations = ProtoWriter::new();
    let mut splits_config = ProtoWriter::new();

    for dim in [1u32, 2, 3] {
        let mut split_dim = ProtoWriter::new();
        split_dim.write_uint32(1, dim);
        split_dim.write_bool(2, false);
        splits_config.write_message(1, &split_dim);
    }
    optimizations.write_message(1, &splits_config);
    config.write_message(2, &optimizations);

    let mut compression = ProtoWriter::new();
    compression.write_string(1, "lib/**");
    compression.write_string(1, "**/*.so");
    config.write_message(3, &compression);

    Ok(config.into_bytes())
}

pub fn encode_manifest_xml(manifest: &AndroidXmlManifestDescriptor) -> Result<Vec<u8>> {
    encode_manifest_xml_with_symbols(manifest, None)
}

pub fn encode_manifest_xml_with_symbols(
    manifest: &AndroidXmlManifestDescriptor,
    symbols: Option<&ResourceSymbols>,
) -> Result<Vec<u8>> {
    let mut root_node = ProtoWriter::new();
    let mut root_elem = ProtoWriter::new();

    root_elem.write_string(XML_ELEMENT_NAME, "manifest");

    let mut ns = ProtoWriter::new();
    ns.write_string(1, "android");
    ns.write_string(2, ANDROID_NS_URI);
    root_elem.write_message(XML_ELEMENT_NAMESPACE_DECLARATION, &ns);

    let pkg_name = manifest.package.as_deref().unwrap_or("app");
    if let Some(ref pkg) = manifest.package {
        write_plain_attr(&mut root_elem, "package", pkg);
    }

    if let Some(vc) = manifest.version_code {
        write_android_attr(
            &mut root_elem,
            "versionCode",
            &vc.to_string(),
            ATTR_VERSION_CODE,
            symbols,
        );
    }

    if let Some(ref vn) = manifest.version_name {
        write_android_attr(
            &mut root_elem,
            "versionName",
            vn,
            ATTR_VERSION_NAME,
            symbols,
        );
    }

    if let Some(compile_sdk) = manifest.compile_sdk_version {
        write_android_attr(
            &mut root_elem,
            "compileSdkVersion",
            &compile_sdk.to_string(),
            ATTR_COMPILE_SDK_VERSION,
            symbols,
        );
    }
    if let Some(ref codename) = manifest.compile_sdk_version_codename {
        write_android_attr(
            &mut root_elem,
            "compileSdkVersionCodename",
            codename,
            ATTR_COMPILE_SDK_VERSION_CODENAME,
            symbols,
        );
    }
    if let Some(pb_code) = manifest.platform_build_version_code {
        write_plain_attr(
            &mut root_elem,
            "platformBuildVersionCode",
            &pb_code.to_string(),
        );
    }
    if let Some(ref pb_name) = manifest.platform_build_version_name {
        write_plain_attr(&mut root_elem, "platformBuildVersionName", pb_name);
    }

    let mut uses_sdk_elem = ProtoWriter::new();
    uses_sdk_elem.write_string(XML_ELEMENT_NAME, "uses-sdk");

    if let Some(min_sdk) = manifest.sdk.min_sdk_version {
        write_android_attr(
            &mut uses_sdk_elem,
            "minSdkVersion",
            &min_sdk.to_string(),
            ATTR_MIN_SDK_VERSION,
            symbols,
        );
    }
    if let Some(target_sdk) = manifest.sdk.target_sdk_version {
        write_android_attr(
            &mut uses_sdk_elem,
            "targetSdkVersion",
            &target_sdk.to_string(),
            ATTR_TARGET_SDK_VERSION,
            symbols,
        );
    }
    if let Some(max_sdk) = manifest.sdk.max_sdk_version {
        write_android_attr(
            &mut uses_sdk_elem,
            "maxSdkVersion",
            &max_sdk.to_string(),
            ATTR_MAX_SDK_VERSION,
            symbols,
        );
    }
    wrap_element_as_child(&mut root_elem, &uses_sdk_elem);

    for feat in &manifest.uses_feature {
        let mut feat_elem = ProtoWriter::new();
        feat_elem.write_string(XML_ELEMENT_NAME, "uses-feature");
        if let Some(ref name) = feat.name {
            write_android_attr(&mut feat_elem, "name", name, ATTR_NAME, symbols);
        }
        if let Some(req) = feat.required {
            write_android_attr(
                &mut feat_elem,
                "required",
                if req { "true" } else { "false" },
                ATTR_REQUIRED,
                symbols,
            );
        }
        if let Some(ver) = feat.version {
            write_android_attr(
                &mut feat_elem,
                "version",
                &ver.to_string(),
                ATTR_VERSION,
                symbols,
            );
        }
        if let Some((maj, min)) = feat.opengles_version {
            let gles = format!("0x{:04x}{:04x}", maj, min);
            write_android_attr(
                &mut feat_elem,
                "glEsVersion",
                &gles,
                ATTR_GLES_VERSION,
                symbols,
            );
        }
        wrap_element_as_child(&mut root_elem, &feat_elem);
    }

    for perm in &manifest.permission {
        let mut perm_elem = ProtoWriter::new();
        perm_elem.write_string(XML_ELEMENT_NAME, "permission");
        if let Some(ref name) = perm.name {
            write_android_attr(&mut perm_elem, "name", name, ATTR_NAME, symbols);
        }
        if let Some(ref level) = perm.protection_level {
            write_android_attr(
                &mut perm_elem,
                "protectionLevel",
                level,
                ATTR_PROTECTION_LEVEL,
                symbols,
            );
        }
        wrap_element_as_child(&mut root_elem, &perm_elem);
    }

    for perm in &manifest.uses_permission {
        let mut perm_elem = ProtoWriter::new();
        perm_elem.write_string(XML_ELEMENT_NAME, "uses-permission");
        if let Some(ref name) = perm.name {
            write_android_attr(&mut perm_elem, "name", name, ATTR_NAME, symbols);
        }
        if let Some(max_sdk) = perm.max_sdk_version {
            write_android_attr(
                &mut perm_elem,
                "maxSdkVersion",
                &max_sdk.to_string(),
                ATTR_MAX_SDK_VERSION,
                symbols,
            );
        }
        wrap_element_as_child(&mut root_elem, &perm_elem);
    }

    for q in &manifest.queries {
        encode_queries_node(&mut root_elem, q, symbols);
    }

    let mut app_elem = ProtoWriter::new();
    app_elem.write_string(XML_ELEMENT_NAME, "application");

    if let Some(ref label) = manifest.application.label {
        write_android_attr(&mut app_elem, "label", label, ATTR_LABEL, symbols);
    }
    if let Some(ref icon) = manifest.application.icon {
        write_android_attr(&mut app_elem, "icon", icon, ATTR_ICON, symbols);
    }
    if let Some(ref theme) = manifest.application.theme {
        write_android_attr(&mut app_elem, "theme", theme, ATTR_THEME, symbols);
    }
    if let Some(debuggable) = manifest.application.debuggable {
        write_android_attr(
            &mut app_elem,
            "debuggable",
            if debuggable { "true" } else { "false" },
            ATTR_DEBUGGABLE,
            symbols,
        );
    }
    if let Some(ref factory) = manifest.application.app_component_factory {
        write_android_attr(
            &mut app_elem,
            "appComponentFactory",
            factory,
            ATTR_APP_COMPONENT_FACTORY,
            symbols,
        );
    }

    let has_code = manifest.application.has_code.unwrap_or(true);
    write_android_attr(
        &mut app_elem,
        "hasCode",
        if has_code { "true" } else { "false" },
        ATTR_HAS_CODE,
        symbols,
    );

    let extract_native_libs = manifest.application.extract_native_libs.unwrap_or(false);
    write_android_attr(
        &mut app_elem,
        "extractNativeLibs",
        if extract_native_libs { "true" } else { "false" },
        ATTR_EXTRACT_NATIVE_LIBS,
        symbols,
    );

    if let Some(cleartext) = manifest.application.uses_cleartext_traffic {
        write_android_attr(
            &mut app_elem,
            "usesCleartextTraffic",
            if cleartext { "true" } else { "false" },
            ATTR_USES_CLEARTEXT_TRAFFIC,
            symbols,
        );
    }

    for lib in &manifest.application.uses_library {
        let mut lib_elem = ProtoWriter::new();
        lib_elem.write_string(XML_ELEMENT_NAME, "uses-library");
        if let Some(ref name) = lib.name {
            write_android_attr(&mut lib_elem, "name", name, ATTR_NAME, symbols);
        }
        if let Some(req) = lib.required {
            write_android_attr(
                &mut lib_elem,
                "required",
                if req { "true" } else { "false" },
                ATTR_REQUIRED,
                symbols,
            );
        }
        wrap_element_as_child(&mut app_elem, &lib_elem);
    }

    for md in &manifest.application.meta_data {
        encode_meta_data_node(&mut app_elem, md, symbols);
    }

    for prov in &manifest.application.providers {
        encode_provider_node(&mut app_elem, prov, symbols);
    }

    let fallback_act_name = format!("{}.MainActivity", pkg_name);
    if manifest.application.activities.is_empty() {
        let default_act = ActivityComponentDescriptor {
            name: Some(fallback_act_name.clone()),
            exported: Some(true),
            ..Default::default()
        };
        encode_activity_node(
            &mut app_elem,
            &default_act,
            &fallback_act_name,
            true,
            symbols,
        );
    } else {
        for act in &manifest.application.activities {
            encode_activity_node(&mut app_elem, act, &fallback_act_name, false, symbols);
        }
    }

    for svc in &manifest.application.services {
        encode_service_node(&mut app_elem, svc, symbols);
    }

    for rcv in &manifest.application.receivers {
        encode_receiver_node(&mut app_elem, rcv, symbols);
    }

    wrap_element_as_child(&mut root_elem, &app_elem);
    root_node.write_message(1, &root_elem);

    Ok(root_node.into_bytes())
}

fn write_string_entry(type_msg: &mut ProtoWriter, entry_idx: u32, name: &str, value: &str) {
    let mut entry = ProtoWriter::new();
    let mut entry_id = ProtoWriter::new();
    entry_id.write_uint32(1, entry_idx);
    entry.write_message(1, &entry_id);
    entry.write_string(2, name);

    let mut config_value = ProtoWriter::new();
    let mut val = ProtoWriter::new();
    let mut item = ProtoWriter::new();
    let mut str_val = ProtoWriter::new();
    str_val.write_string(1, value);
    // aapt.pb.Item.str = 2
    item.write_message(2, &str_val);
    // aapt.pb.Value.item = 4 (source=1, comment=2, weak=3, item=4, compound_value=5)
    val.write_message(4, &item);
    config_value.write_message(2, &val);
    // aapt.pb.Entry.config_value = 6 (overlayable_item=5, repeated ConfigValue config_value=6)
    entry.write_message(6, &config_value);

    type_msg.write_message(3, &entry);
}

fn write_file_ref_entry(
    type_msg: &mut ProtoWriter,
    entry_idx: u32,
    name: &str,
    res_path: &str,
    file_type: u32,
) {
    let mut entry = ProtoWriter::new();
    let mut entry_id = ProtoWriter::new();
    entry_id.write_uint32(1, entry_idx);
    entry.write_message(1, &entry_id);
    entry.write_string(2, name);

    let mut config_val = ProtoWriter::new();
    let mut v = ProtoWriter::new();
    let mut it = ProtoWriter::new();
    let mut file_ref = ProtoWriter::new();
    file_ref.write_string(1, res_path);
    file_ref.write_uint32(2, file_type);
    // aapt.pb.Item.file = 5
    it.write_message(5, &file_ref);
    // aapt.pb.Value.item = 4
    v.write_message(4, &it);
    config_val.write_message(2, &v);
    // aapt.pb.Entry.config_value = 6
    entry.write_message(6, &config_val);

    type_msg.write_message(3, &entry);
}

fn write_icon_mipmap_entry(type_msg: &mut ProtoWriter, entry_idx: u32, name: &str) {
    let mut entry = ProtoWriter::new();
    let mut entry_id = ProtoWriter::new();
    entry_id.write_uint32(1, entry_idx);
    entry.write_message(1, &entry_id);
    entry.write_string(2, name);

    for &(dpi, _size, qual) in &ICON_DENSITIES {
        let mut config_val = ProtoWriter::new();
        let proto_cfg = ResourceConfig::from_density(dpi).to_proto_config();
        let mut cfg = ProtoWriter::new();
        proto_cfg.write_to(&mut cfg);
        config_val.write_message(1, &cfg);

        let mut v = ProtoWriter::new();
        let mut it = ProtoWriter::new();
        let mut file_ref = ProtoWriter::new();
        file_ref.write_string(1, &format!("res/mipmap-{qual}/{name}.png"));
        file_ref.write_uint32(2, 1); // aapt.pb.FileReference.Type.PNG
        it.write_message(5, &file_ref);
        v.write_message(4, &it);
        config_val.write_message(2, &v);
        entry.write_message(6, &config_val);
    }

    type_msg.write_message(3, &entry);
}

fn compiled_value_to_proto_item_for_table(
    cv: &CompiledAttrValue,
    symbols: Option<&ResourceSymbols>,
) -> ProtoWriter {
    let mut item = ProtoWriter::new();
    match cv {
        CompiledAttrValue::String(s) => {
            if let Some(stripped) = s.strip_prefix('@') {
                let normalized = stripped.strip_prefix('+').unwrap_or(stripped);
                let mut ref_msg = ProtoWriter::new();
                if let Some(id_val) = resolve_proto_ref_id(s, symbols) {
                    ref_msg.write_uint32(2, id_val);
                }
                ref_msg.write_string(3, normalized);
                item.write_message(1, &ref_msg);
            } else if let Some(stripped) = s.strip_prefix('?') {
                let mut ref_msg = ProtoWriter::new();
                ref_msg.write_uint32(1, 1); // ATTRIBUTE
                if let Some(id_val) = resolve_proto_ref_id(s, symbols) {
                    ref_msg.write_uint32(2, id_val);
                }
                ref_msg.write_string(3, stripped);
                item.write_message(1, &ref_msg);
            } else {
                let mut sv = ProtoWriter::new();
                sv.write_string(1, s);
                item.write_message(2, &sv);
            }
        }
        other => {
            if let Some(w) = compiled_attr_to_proto_item("", other.clone(), symbols) {
                return w;
            }
        }
    }
    item
}

fn write_ir_entry(
    type_msg: &mut ProtoWriter,
    entry_idx: u32,
    name: &str,
    cfg_values: &BTreeMap<ResourceConfig, ResourceValueIr>,
    symbols: Option<&ResourceSymbols>,
) {
    let empty_catalog = ResourceCatalogTable::default();
    let mut entry = ProtoWriter::new();
    let mut entry_id = ProtoWriter::new();
    entry_id.write_uint32(1, entry_idx);
    entry.write_message(1, &entry_id);
    entry.write_string(2, name);

    for (cfg, val_ir) in cfg_values {
        let mut config_val = ProtoWriter::new();
        let proto_cfg = cfg.to_proto_config();
        if !proto_cfg.is_empty() {
            let mut cfg_w = ProtoWriter::new();
            proto_cfg.write_to(&mut cfg_w);
            config_val.write_message(1, &cfg_w);
        }

        let mut v = ProtoWriter::new();
        match val_ir {
            ResourceValueIr::Scalar(cv) => {
                let item = compiled_value_to_proto_item_for_table(cv, symbols);
                v.write_message(4, &item);
            }
            ResourceValueIr::DeferredRef { raw, is_attr } => {
                let mut item = ProtoWriter::new();
                let mut ref_msg = ProtoWriter::new();
                if *is_attr {
                    ref_msg.write_uint32(1, 1); // ATTRIBUTE
                }
                if let Some(id_val) = resolve_proto_ref_id(raw, symbols) {
                    ref_msg.write_uint32(2, id_val);
                }
                let stripped = raw
                    .strip_prefix('@')
                    .or_else(|| raw.strip_prefix('?'))
                    .unwrap_or(raw);
                let normalized = stripped.strip_prefix('+').unwrap_or(stripped);
                ref_msg.write_string(3, normalized);
                item.write_message(1, &ref_msg);
                v.write_message(4, &item);
            }
            ResourceValueIr::FileRef { relative_path, .. } => {
                let mut item = ProtoWriter::new();
                let mut file_ref = ProtoWriter::new();
                file_ref.write_string(1, relative_path);
                file_ref.write_uint32(2, file_reference_type_for_path(relative_path));
                item.write_message(5, &file_ref);
                v.write_message(4, &item);
            }
            ResourceValueIr::Style { parent, items } => {
                let mut compound = ProtoWriter::new();
                let mut style_msg = ProtoWriter::new();
                let parent_id = resolve_style_parent_id(name, parent.as_deref(), symbols);
                if parent_id != 0 {
                    let mut parent_ref = ProtoWriter::new();
                    parent_ref.write_uint32(2, parent_id);
                    style_msg.write_message(1, &parent_ref);
                }
                let mut bag_map: BTreeMap<u32, ProtoWriter> = BTreeMap::new();
                for (attr_key, raw_val) in items {
                    let Some(attr_id) = resolve_style_attr_id(attr_key, symbols) else {
                        continue;
                    };
                    let local_attr = attr_key.strip_prefix("android:").unwrap_or(attr_key);
                    let compiled = compile_attr_value(
                        local_attr,
                        raw_val,
                        &empty_catalog,
                        symbols,
                        Strictness::Permissive,
                    )
                    .unwrap_or_else(|_| CompiledAttrValue::String(raw_val.clone()));
                    let item = compiled_value_to_proto_item_for_table(&compiled, symbols);
                    bag_map.insert(attr_id, item);
                }
                for (attr_id, item) in bag_map {
                    let mut style_entry = ProtoWriter::new();
                    let mut key_ref = ProtoWriter::new();
                    key_ref.write_uint32(2, attr_id);
                    // aapt.pb.Style.Entry: source = 1, comment = 2, key = 3, item = 4
                    style_entry.write_message(3, &key_ref);
                    style_entry.write_message(4, &item);
                    style_msg.write_message(3, &style_entry);
                }
                compound.write_message(2, &style_msg);
                v.write_message(5, &compound);
            }
            ResourceValueIr::Plurals { items } => {
                let mut compound = ProtoWriter::new();
                let mut plural_msg = ProtoWriter::new();
                for (&qty_id, text) in items {
                    let arity = match qty_id {
                        PLURAL_ZERO => 0u32,
                        PLURAL_ONE => 1u32,
                        PLURAL_TWO => 2u32,
                        PLURAL_FEW => 3u32,
                        PLURAL_MANY => 4u32,
                        PLURAL_OTHER => 5u32,
                        _ => 5u32,
                    };
                    let mut pe = ProtoWriter::new();
                    pe.write_uint32(3, arity);
                    let mut item = ProtoWriter::new();
                    let mut sv = ProtoWriter::new();
                    sv.write_string(1, text);
                    item.write_message(2, &sv);
                    pe.write_message(4, &item);
                    plural_msg.write_message(1, &pe);
                }
                // aapt.pb.CompoundValue.plural = 5
                compound.write_message(5, &plural_msg);
                v.write_message(5, &compound);
            }
            ResourceValueIr::Array { items } => {
                let mut compound = ProtoWriter::new();
                let mut arr_msg = ProtoWriter::new();
                for cv in items {
                    let mut elem = ProtoWriter::new();
                    let item = compiled_value_to_proto_item_for_table(cv, symbols);
                    elem.write_message(3, &item);
                    arr_msg.write_message(1, &elem);
                }
                // aapt.pb.CompoundValue.array = 4
                compound.write_message(4, &arr_msg);
                v.write_message(5, &compound);
            }
            ResourceValueIr::Attr(def) => {
                let mut compound = ProtoWriter::new();
                let mut attr_msg = ProtoWriter::new();
                if def.formats != 0 {
                    attr_msg.write_uint32(1, def.formats);
                }
                for (sym_name, &sym_val) in &def.symbols {
                    let mut sym_msg = ProtoWriter::new();
                    let mut name_ref = ProtoWriter::new();
                    if let Some(id_val) = symbols.and_then(|s| s.get_resource_id("id", sym_name)) {
                        name_ref.write_uint32(2, id_val);
                    }
                    name_ref.write_string(3, &format!("id/{sym_name}"));
                    // aapt.pb.Attribute.Symbol: name = 3, value = 4, type = 5 (Res_value::TYPE_INT_DEC = 0x10)
                    sym_msg.write_message(3, &name_ref);
                    sym_msg.write_uint32(4, sym_val as u32);
                    sym_msg.write_uint32(5, 0x10);
                    // aapt.pb.Attribute: format_flags = 1, min_int = 2, max_int = 3, repeated Symbol symbol = 4
                    attr_msg.write_message(4, &sym_msg);
                }
                compound.write_message(1, &attr_msg);
                v.write_message(5, &compound);
            }
        }
        config_val.write_message(2, &v);
        entry.write_message(6, &config_val);
    }

    type_msg.write_message(3, &entry);
}

fn write_typed_placeholder_entry(
    type_msg: &mut ProtoWriter,
    entry_idx: u32,
    res_type: &str,
    name: &str,
) {
    let mut entry = ProtoWriter::new();
    let mut entry_id = ProtoWriter::new();
    entry_id.write_uint32(1, entry_idx);
    entry.write_message(1, &entry_id);
    entry.write_string(2, name);

    let mut config_val = ProtoWriter::new();
    let mut v = ProtoWriter::new();
    match res_type {
        "id" => {
            let mut it = ProtoWriter::new();
            let id_msg = ProtoWriter::new();
            // aapt.pb.Item.id = 6
            it.write_message(6, &id_msg);
            // aapt.pb.Value.item = 4
            v.write_message(4, &it);
        }
        "style" => {
            let mut compound = ProtoWriter::new();
            let style_msg = ProtoWriter::new();
            // aapt.pb.CompoundValue.style = 2
            compound.write_message(2, &style_msg);
            // aapt.pb.Value.compound_value = 5
            v.write_message(5, &compound);
        }
        "attr" => {
            let mut compound = ProtoWriter::new();
            let attr_msg = ProtoWriter::new();
            // aapt.pb.CompoundValue.attr = 1
            compound.write_message(1, &attr_msg);
            // aapt.pb.Value.compound_value = 5
            v.write_message(5, &compound);
        }
        _ => {
            let mut it = ProtoWriter::new();
            let mut prim = ProtoWriter::new();
            // aapt.pb.Primitive.boolean_value = 8
            prim.write_bool(8, false);
            it.write_message(7, &prim);
            // aapt.pb.Value.item = 4
            v.write_message(4, &it);
        }
    }
    config_val.write_message(2, &v);
    // aapt.pb.Entry.config_value = 6
    entry.write_message(6, &config_val);
    type_msg.write_message(3, &entry);
}

pub fn encode_resource_table(
    manifest: &AndroidXmlManifestDescriptor,
    has_icon: bool,
    symbols: Option<&ResourceSymbols>,
) -> Result<Vec<u8>> {
    let mut table = ProtoWriter::new();
    let mut pkg = ProtoWriter::new();

    let mut pkg_id = ProtoWriter::new();
    pkg_id.write_uint32(1, 0x7f);
    pkg.write_message(1, &pkg_id);

    let pkg_name = manifest.package.as_deref().unwrap_or("app");
    pkg.write_string(2, pkg_name);

    let app_name = manifest.application.label.as_deref().unwrap_or("App");

    let default_theme = "Theme.AppCompat.NoActionBar";
    let active_theme_raw = manifest
        .application
        .theme
        .as_deref()
        .and_then(|t| t.strip_prefix("@style/"))
        .unwrap_or(default_theme);
    let active_theme_norm = active_theme_raw.replace('.', "_");

    if let Some(sym) = symbols {
        let mut grouped: BTreeMap<(u32, String), BTreeMap<u32, String>> = BTreeMap::new();
        for ((res_type, res_name), &full_id) in &sym.id_map {
            let type_id = (full_id >> 16) & 0xff;
            let entry_idx = full_id & 0xffff;
            if type_id > 0 {
                grouped
                    .entry((type_id, res_type.clone()))
                    .or_default()
                    .insert(entry_idx, res_name.clone());
            }
        }

        let has_string_type = grouped.keys().any(|(_, t)| t == "string");
        if !has_string_type {
            let next_type_id = grouped.keys().map(|(id, _)| *id).max().unwrap_or(0) + 1;
            grouped
                .entry((next_type_id, "string".to_string()))
                .or_default()
                .insert(0, "app_name".to_string());
        }

        if has_icon && !grouped.keys().any(|(_, t)| t == "mipmap") {
            let next_type_id = grouped.keys().map(|(id, _)| *id).max().unwrap_or(0) + 1;
            grouped
                .entry((next_type_id, "mipmap".to_string()))
                .or_default()
                .insert(0, "icon".to_string());
        }

        let attr_type_id = if let Some((id, _)) = grouped.keys().find(|(_, t)| t == "attr") {
            *id
        } else {
            let next_type_id = grouped.keys().map(|(id, _)| *id).max().unwrap_or(0) + 1;
            grouped
                .entry((next_type_id, "attr".to_string()))
                .or_default();
            next_type_id
        };
        let win_action_bar_id = sym
            .get_attribute_id("windowActionBar")
            .unwrap_or(0x7f00_0000 | (attr_type_id << 16) | 1);
        let win_no_title_id = sym
            .get_attribute_id("windowNoTitle")
            .unwrap_or(0x7f00_0000 | (attr_type_id << 16) | 2);
        let win_action_bar_overlay_id = sym
            .get_attribute_id("windowActionBarOverlay")
            .unwrap_or(0x7f00_0000 | (attr_type_id << 16) | 3);
        {
            let attr_entries = grouped
                .entry((attr_type_id, "attr".to_string()))
                .or_default();
            for (id, attr_name) in [
                (win_action_bar_id, "windowActionBar"),
                (win_no_title_id, "windowNoTitle"),
                (win_action_bar_overlay_id, "windowActionBarOverlay"),
            ] {
                if ((id >> 16) & 0xff) == attr_type_id {
                    attr_entries
                        .entry(id & 0xffff)
                        .or_insert_with(|| attr_name.to_string());
                }
            }
        }

        let style_type_id = if let Some((id, _)) = grouped.keys().find(|(_, t)| t == "style") {
            *id
        } else {
            let next_type_id = grouped.keys().map(|(id, _)| *id).max().unwrap_or(0) + 1;
            grouped
                .entry((next_type_id, "style".to_string()))
                .or_default();
            next_type_id
        };
        let theme_entry_idx = sym
            .id_map
            .get(&("style".to_string(), active_theme_norm.clone()))
            .or_else(|| {
                sym.id_map
                    .get(&("style".to_string(), active_theme_raw.to_string()))
            })
            .map(|id| *id & 0xffff)
            .unwrap_or_else(|| {
                let entries = grouped
                    .entry((style_type_id, "style".to_string()))
                    .or_default();
                if entries.contains_key(&0) {
                    entries.keys().copied().max().unwrap_or(0) + 1
                } else {
                    0
                }
            });
        grouped
            .entry((style_type_id, "style".to_string()))
            .or_default()
            .entry(theme_entry_idx)
            .or_insert_with(|| active_theme_raw.to_string());

        // Also register any extra entries present only in `sym.table_ir` (e.g. dotted styles or synthetic `$...` drawables)
        if let Some(ref ir) = sym.table_ir {
            for (ir_type, ir_entries) in &ir.entries {
                let type_id = if let Some((id, _)) = grouped.keys().find(|(_, t)| t == ir_type) {
                    *id
                } else {
                    let next_id = grouped.keys().map(|(id, _)| *id).max().unwrap_or(0) + 1;
                    grouped.entry((next_id, ir_type.clone())).or_default();
                    next_id
                };
                let map = grouped.entry((type_id, ir_type.clone())).or_default();
                for entry_name in ir_entries.keys() {
                    let norm = entry_name.replace('.', "_");
                    if let Some((&existing_idx, _)) =
                        map.iter().find(|(_, n)| *n == entry_name || *n == &norm)
                    {
                        // Preserve literal dotted/`$` name in resources.pb
                        map.insert(existing_idx, entry_name.clone());
                    } else {
                        let next_entry = map.keys().copied().max().map_or(0, |m| m + 1);
                        map.insert(next_entry, entry_name.clone());
                    }
                }
            }
        }

        let theme_entries: &[(u32, bool)] = &[
            (ATTR_WINDOW_NO_TITLE, true),
            (ATTR_WINDOW_ACTION_BAR, false),
            (ATTR_WINDOW_ACTION_BAR_OVERLAY, false),
            (win_action_bar_id, false),
            (win_no_title_id, true),
            (win_action_bar_overlay_id, false),
        ];

        for ((type_id, res_type), entries) in grouped {
            let mut type_msg = ProtoWriter::new();
            let mut type_id_msg = ProtoWriter::new();
            type_id_msg.write_uint32(1, type_id);
            type_msg.write_message(1, &type_id_msg);
            type_msg.write_string(2, &res_type);

            for (entry_idx, res_name) in entries {
                if has_icon && res_type == "mipmap" && res_name == "icon" {
                    write_icon_mipmap_entry(&mut type_msg, entry_idx, &res_name);
                } else if let Some(cfg_map) = sym
                    .table_ir
                    .as_ref()
                    .and_then(|ir| ir.entries.get(&res_type))
                    .and_then(|m| {
                        m.get(&res_name)
                            .or_else(|| m.get(&res_name.replace('_', ".")))
                    })
                {
                    if !cfg_map.is_empty() {
                        write_ir_entry(&mut type_msg, entry_idx, &res_name, cfg_map, Some(sym));
                        continue;
                    }
                    write_typed_placeholder_entry(&mut type_msg, entry_idx, &res_type, &res_name);
                } else if res_type == "string" {
                    let val = sym
                        .string_values
                        .get(&res_name)
                        .map(|s| s.as_str())
                        .unwrap_or(if res_name == "app_name" {
                            app_name
                        } else {
                            &res_name
                        });
                    write_string_entry(&mut type_msg, entry_idx, &res_name, val);
                } else if res_type == "style" && entry_idx == theme_entry_idx {
                    write_theme_style_entry(&mut type_msg, entry_idx, &res_name, theme_entries);
                } else if let Some(rel_path) = sym.get_file_resource(&res_type, &res_name) {
                    let file_type = file_reference_type_for_path(rel_path);
                    write_file_ref_entry(&mut type_msg, entry_idx, &res_name, rel_path, file_type);
                } else {
                    write_typed_placeholder_entry(&mut type_msg, entry_idx, &res_type, &res_name);
                }
            }

            pkg.write_message(3, &type_msg);
        }
    } else {
        // Match `table_compiler.rs` fallback layout: attr (2), mipmap (3), style (4), string (5)
        let mut attr_type = ProtoWriter::new();
        let mut attr_type_id = ProtoWriter::new();
        attr_type_id.write_uint32(1, 2);
        attr_type.write_message(1, &attr_type_id);
        attr_type.write_string(2, "attr");
        write_typed_placeholder_entry(&mut attr_type, 1, "attr", "windowActionBar");
        write_typed_placeholder_entry(&mut attr_type, 2, "attr", "windowNoTitle");
        write_typed_placeholder_entry(&mut attr_type, 3, "attr", "windowActionBarOverlay");
        pkg.write_message(3, &attr_type);

        if has_icon {
            let mut mipmap_type = ProtoWriter::new();
            let mut mipmap_type_id = ProtoWriter::new();
            mipmap_type_id.write_uint32(1, 3);
            mipmap_type.write_message(1, &mipmap_type_id);
            mipmap_type.write_string(2, "mipmap");
            write_icon_mipmap_entry(&mut mipmap_type, 0, "icon");
            pkg.write_message(3, &mipmap_type);
        }

        let mut style_type = ProtoWriter::new();
        let mut style_type_id = ProtoWriter::new();
        style_type_id.write_uint32(1, 4);
        style_type.write_message(1, &style_type_id);
        style_type.write_string(2, "style");
        write_theme_style_entry(
            &mut style_type,
            0,
            active_theme_raw,
            &[
                (ATTR_WINDOW_NO_TITLE, true),
                (ATTR_WINDOW_ACTION_BAR, false),
                (ATTR_WINDOW_ACTION_BAR_OVERLAY, false),
                (0x7f02_0001, false),
                (0x7f02_0002, true),
                (0x7f02_0003, false),
            ],
        );
        pkg.write_message(3, &style_type);

        let mut string_type = ProtoWriter::new();
        let mut string_type_id = ProtoWriter::new();
        string_type_id.write_uint32(1, 5);
        string_type.write_message(1, &string_type_id);
        string_type.write_string(2, "string");
        write_string_entry(&mut string_type, 0, "app_name", app_name);
        pkg.write_message(3, &string_type);
    }

    // aapt.pb.ResourceTable.package = 2 (field 1 is StringPool source_pool)
    table.write_message(2, &pkg);
    Ok(table.into_bytes())
}

// Per AOSP `frameworks/base/tools/aapt2/Resources.proto`:
// enum Type { UNKNOWN = 0; PNG = 1; BINARY_XML = 2; PROTO_XML = 3; }
fn file_reference_type_for_path(rel_path: &str) -> u32 {
    if rel_path.starts_with("res/raw/") || rel_path.starts_with("res/raw-") {
        return 0; // raw resources are stored verbatim, never compiled to proto-XML
    }
    if rel_path.ends_with(".xml") {
        3 // aapt.pb.FileReference.Type.PROTO_XML
    } else if rel_path.ends_with(".png") {
        1 // aapt.pb.FileReference.Type.PNG
    } else {
        0 // aapt.pb.FileReference.Type.UNKNOWN
    }
}

/// Encodes an arbitrary Android XML resource file (e.g. from an unpacked AAR's `res/` tree)
/// into `aapt.pb.XmlNode` protobuf wire format for AAB `base/res/.../*.xml` entries.
pub fn encode_xml_resource_proto(
    xml_content: &str,
    res_table: &crate::resources::ResourceCatalogTable,
    symbols: Option<&ResourceSymbols>,
) -> Result<Vec<u8>> {
    use quick_xml::events::Event;
    use quick_xml::Reader;

    struct Frame {
        tag_name: String,
        ns_uri: String,
        ns_decls: Vec<(String, String)>,
        attrs: Vec<(String, String, u32, String)>,
        children: Vec<Vec<u8>>,
        pending_text: String,
    }

    let flush_text = |frame: &mut Frame| {
        if !frame.pending_text.trim().is_empty() {
            let mut text_node = ProtoWriter::new();
            // aapt.pb.XmlNode.text = 2
            text_node.write_string(2, &frame.pending_text);
            frame.children.push(text_node.into_bytes());
        }
        frame.pending_text.clear();
    };

    let mut reader = Reader::from_str(xml_content);
    reader.config_mut().trim_text(false);

    let mut stack: Vec<Frame> = Vec::new();
    let mut ns_scopes: Vec<Vec<(String, String)>> = Vec::new();
    let mut root_node_bytes: Option<Vec<u8>> = None;

    let resolve_ns = |prefix: &str, scopes: &[Vec<(String, String)>]| -> String {
        for scope in scopes.iter().rev() {
            for (p, u) in scope {
                if p == prefix {
                    return u.clone();
                }
            }
        }
        if prefix == "android" {
            ANDROID_NS_URI.to_string()
        } else {
            String::new()
        }
    };

    let serialize_frame = |frame: Frame| -> Vec<u8> {
        let mut elem = ProtoWriter::new();
        for (prefix, uri) in &frame.ns_decls {
            let mut decl = ProtoWriter::new();
            decl.write_string(1, prefix);
            decl.write_string(2, uri);
            elem.write_message(XML_ELEMENT_NAMESPACE_DECLARATION, &decl);
        }
        if !frame.ns_uri.is_empty() {
            elem.write_string(2, &frame.ns_uri);
        }
        elem.write_string(XML_ELEMENT_NAME, &frame.tag_name);
        for (ns_uri, local_name, res_id, val) in &frame.attrs {
            let mut attr = ProtoWriter::new();
            if !ns_uri.is_empty() {
                attr.write_string(1, ns_uri);
            }
            attr.write_string(2, local_name);
            attr.write_string(3, val);
            if *res_id != 0 {
                attr.write_uint32(5, *res_id);
            }
            if let Some(compiled) =
                build_compiled_item_for_resource_xml_attr(ns_uri, local_name, val, symbols)
            {
                attr.write_message(6, &compiled);
            }
            elem.write_message(XML_ELEMENT_ATTRIBUTE, &attr);
        }
        for child_bytes in &frame.children {
            elem.write_bytes(XML_ELEMENT_CHILD, child_bytes);
        }
        let mut node = ProtoWriter::new();
        // aapt.pb.XmlNode.element = 1
        node.write_message(1, &elem);
        node.into_bytes()
    };

    let parse_open = |e: &quick_xml::events::BytesStart<'_>,
                      ns_scopes: &mut Vec<Vec<(String, String)>>|
     -> Result<Frame> {
        let mut ns_decls = Vec::new();
        let mut raw_attrs = Vec::new();
        for attr_res in e.attributes() {
            let attr = attr_res?;
            let key = attr.key.as_ref();
            let val = attr
                .normalized_value(quick_xml::XmlVersion::Implicit1_0)?
                .into_owned();
            if let Some(prefix) = key.strip_prefix("xmlns:") {
                ns_decls.push((prefix.to_string(), val));
            } else if key == "xmlns" {
                ns_decls.push((String::new(), val));
            } else {
                raw_attrs.push((key.to_string(), val));
            }
        }
        ns_scopes.push(ns_decls.clone());

        let qname = e.name().into_inner();
        let (tag_ns_uri, tag_local) = if let Some((p, local)) = qname.split_once(':') {
            (resolve_ns(p, ns_scopes), local.to_string())
        } else {
            (String::new(), qname.to_string())
        };

        let mut attrs = Vec::with_capacity(raw_attrs.len());
        for (key, val) in raw_attrs {
            let (attr_ns, local) = if let Some((p, local)) = key.split_once(':') {
                (resolve_ns(p, ns_scopes), local.to_string())
            } else {
                (String::new(), key)
            };
            let is_app_res_ns = attr_ns == "http://schemas.android.com/apk/res-auto"
                || attr_ns.starts_with("http://schemas.android.com/apk/res/");
            let res_id = if attr_ns == ANDROID_NS_URI {
                res_table.lookup_attribute_id(&local).unwrap_or(0)
            } else if is_app_res_ns {
                symbols
                    .and_then(|s| s.id_map.get(&("attr".to_string(), local.clone())).copied())
                    .unwrap_or(0)
            } else {
                0
            };
            attrs.push((attr_ns, local, res_id, val));
        }

        Ok(Frame {
            tag_name: tag_local,
            ns_uri: tag_ns_uri,
            ns_decls,
            attrs,
            children: Vec::new(),
            pending_text: String::new(),
        })
    };

    loop {
        match reader.read_event()? {
            Event::Start(e) => {
                if let Some(parent) = stack.last_mut() {
                    flush_text(parent);
                }
                let frame = parse_open(&e, &mut ns_scopes)?;
                stack.push(frame);
            }
            Event::Empty(e) => {
                if let Some(parent) = stack.last_mut() {
                    flush_text(parent);
                }
                let frame = parse_open(&e, &mut ns_scopes)?;
                ns_scopes.pop();
                let node_bytes = serialize_frame(frame);
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(node_bytes);
                } else {
                    root_node_bytes = Some(node_bytes);
                }
            }
            Event::End(_) => {
                ns_scopes.pop();
                if let Some(mut frame) = stack.pop() {
                    flush_text(&mut frame);
                    let node_bytes = serialize_frame(frame);
                    if let Some(parent) = stack.last_mut() {
                        parent.children.push(node_bytes);
                    } else {
                        root_node_bytes = Some(node_bytes);
                    }
                }
            }
            Event::Text(t) => {
                if let Some(parent) = stack.last_mut() {
                    parent.pending_text.push_str(&t.xml10_content());
                }
            }
            Event::GeneralRef(r) => {
                if let Some(parent) = stack.last_mut() {
                    if let Some(ch) = r.resolve_char_ref()? {
                        parent.pending_text.push(ch);
                    } else if let Some(ent) = quick_xml::escape::resolve_predefined_entity(&r) {
                        parent.pending_text.push_str(ent);
                    }
                }
            }
            Event::Eof => break,
            _ => {}
        }
    }

    root_node_bytes.ok_or_else(|| anyhow::anyhow!("XML resource contained no root element"))
}

fn build_compiled_item_for_resource_xml_attr(
    ns_uri: &str,
    local_name: &str,
    val: &str,
    symbols: Option<&ResourceSymbols>,
) -> Option<ProtoWriter> {
    // Only Android framework, res-auto/res/<pkg>, and unnamespaced attributes (e.g. style/layout)
    // carry typed resource values; tools:* and other foreign namespaces stay raw strings.
    let is_android_or_app_ns = ns_uri == ANDROID_NS_URI
        || ns_uri == "http://schemas.android.com/apk/res-auto"
        || ns_uri.starts_with("http://schemas.android.com/apk/res/");
    if !ns_uri.is_empty() && !is_android_or_app_ns {
        return None;
    }
    build_compiled_item_for_attr(local_name, val, symbols)
}

fn resolve_proto_ref_id(val: &str, symbols: Option<&ResourceSymbols>) -> Option<u32> {
    let stripped = val.strip_prefix('@').or_else(|| val.strip_prefix('?'))?;
    let stripped = stripped.strip_prefix('+').unwrap_or(stripped);
    if let Some(android_ref) = stripped.strip_prefix("android:") {
        let (res_type, res_name) = android_ref.split_once('/').unwrap_or(("attr", android_ref));
        return crate::resources::attribute_index::lookup_framework_resource(res_type, res_name);
    }
    let without_pkg = stripped
        .split_once(':')
        .map(|(_, rest)| rest)
        .unwrap_or(stripped);
    let (res_type, res_name) = without_pkg.split_once('/').unwrap_or(("attr", without_pkg));
    if let Some(sym) = symbols {
        if let Some(&id) = sym
            .id_map
            .get(&(res_type.to_string(), res_name.to_string()))
        {
            return Some(id);
        }
        // Mirror `encode_resource_table` fallback synthesis when `string` or `mipmap`
        // were not present in `sym.id_map`.
        let max_type_id = sym
            .id_map
            .values()
            .map(|&id| (id >> 16) & 0xff)
            .max()
            .unwrap_or(0);
        let has_string = sym.id_map.keys().any(|(t, _)| t == "string");
        let has_mipmap = sym.id_map.keys().any(|(t, _)| t == "mipmap");
        if res_type == "string" && res_name == "app_name" && !has_string {
            let type_id = max_type_id + 1;
            return Some(0x7f00_0000 | (type_id << 16));
        }
        if res_type == "mipmap" && res_name == "icon" && !has_mipmap {
            let type_id = max_type_id + if has_string { 1 } else { 2 };
            return Some(0x7f00_0000 | (type_id << 16));
        }
        None
    } else {
        // Matches the `symbols == None` fallback type IDs in `encode_resource_table`.
        match (res_type, res_name) {
            ("string", "app_name") => Some(0x7f05_0000),
            ("mipmap", "icon") => Some(0x7f03_0000),
            ("style", _) => Some(0x7f04_0000),
            ("attr", "windowActionBar") => Some(0x7f02_0001),
            ("attr", "windowNoTitle") => Some(0x7f02_0002),
            ("attr", "windowActionBarOverlay") => Some(0x7f02_0003),
            _ => None,
        }
    }
}

fn write_theme_style_entry(
    type_msg: &mut ProtoWriter,
    entry_idx: u32,
    name: &str,
    items: &[(u32, bool)],
) {
    let mut entry = ProtoWriter::new();
    let mut entry_id = ProtoWriter::new();
    entry_id.write_uint32(1, entry_idx);
    entry.write_message(1, &entry_id);
    entry.write_string(2, name);

    let mut config_val = ProtoWriter::new();
    let mut v = ProtoWriter::new();
    let mut compound = ProtoWriter::new();
    let mut style_msg = ProtoWriter::new();

    for &(attr_id, bool_val) in items {
        let mut style_entry = ProtoWriter::new();
        let mut key_ref = ProtoWriter::new();
        key_ref.write_uint32(2, attr_id);
        // aapt.pb.Style.Entry: source = 1, comment = 2, key = 3, item = 4
        style_entry.write_message(3, &key_ref);

        let mut item = ProtoWriter::new();
        let mut prim = ProtoWriter::new();
        prim.write_bool(8, bool_val);
        item.write_message(7, &prim);
        style_entry.write_message(4, &item);

        // aapt.pb.Style.entry = 3
        style_msg.write_message(3, &style_entry);
    }

    // aapt.pb.CompoundValue.style = 2
    compound.write_message(2, &style_msg);
    // aapt.pb.Value.compound_value = 5
    v.write_message(5, &compound);
    config_val.write_message(2, &v);
    // aapt.pb.Entry.config_value = 6
    entry.write_message(6, &config_val);
    type_msg.write_message(3, &entry);
}

fn encode_service_node(
    parent_elem: &mut ProtoWriter,
    svc: &AndroidServiceDescriptor,
    symbols: Option<&ResourceSymbols>,
) {
    let mut elem = ProtoWriter::new();
    elem.write_string(XML_ELEMENT_NAME, "service");
    write_android_attr(&mut elem, "name", &svc.name, ATTR_NAME, symbols);
    if let Some(exported) = svc.exported {
        write_android_attr(
            &mut elem,
            "exported",
            if exported { "true" } else { "false" },
            ATTR_EXPORTED,
            symbols,
        );
    }
    if let Some(ref perm) = svc.permission {
        write_android_attr(&mut elem, "permission", perm, ATTR_PERMISSION, symbols);
    }
    if let Some(ref fst) = svc.foreground_service_type {
        write_android_attr(
            &mut elem,
            "foregroundServiceType",
            fst,
            ATTR_FOREGROUND_SERVICE_TYPE,
            symbols,
        );
    }
    if let Some(enabled) = svc.enabled {
        write_android_attr(
            &mut elem,
            "enabled",
            if enabled { "true" } else { "false" },
            ATTR_ENABLED,
            symbols,
        );
    }
    if let Some(dba) = svc.direct_boot_aware {
        write_android_attr(
            &mut elem,
            "directBootAware",
            if dba { "true" } else { "false" },
            ATTR_DIRECT_BOOT_AWARE,
            symbols,
        );
    }
    for md in &svc.meta_data {
        encode_meta_data_node(&mut elem, md, symbols);
    }
    for filter in &svc.intent_filters {
        encode_intent_filter_node(&mut elem, filter, symbols);
    }
    wrap_element_as_child(parent_elem, &elem);
}

fn encode_receiver_node(
    parent_elem: &mut ProtoWriter,
    rcv: &AndroidReceiverDescriptor,
    symbols: Option<&ResourceSymbols>,
) {
    let mut elem = ProtoWriter::new();
    elem.write_string(XML_ELEMENT_NAME, "receiver");
    write_android_attr(&mut elem, "name", &rcv.name, ATTR_NAME, symbols);
    if let Some(exported) = rcv.exported {
        write_android_attr(
            &mut elem,
            "exported",
            if exported { "true" } else { "false" },
            ATTR_EXPORTED,
            symbols,
        );
    }
    if let Some(ref perm) = rcv.permission {
        write_android_attr(&mut elem, "permission", perm, ATTR_PERMISSION, symbols);
    }
    if let Some(enabled) = rcv.enabled {
        write_android_attr(
            &mut elem,
            "enabled",
            if enabled { "true" } else { "false" },
            ATTR_ENABLED,
            symbols,
        );
    }
    if let Some(dba) = rcv.direct_boot_aware {
        write_android_attr(
            &mut elem,
            "directBootAware",
            if dba { "true" } else { "false" },
            ATTR_DIRECT_BOOT_AWARE,
            symbols,
        );
    }
    for md in &rcv.meta_data {
        encode_meta_data_node(&mut elem, md, symbols);
    }
    for filter in &rcv.intent_filters {
        encode_intent_filter_node(&mut elem, filter, symbols);
    }
    wrap_element_as_child(parent_elem, &elem);
}

fn encode_queries_node(
    parent_elem: &mut ProtoWriter,
    q: &AndroidQueriesDescriptor,
    symbols: Option<&ResourceSymbols>,
) {
    let mut elem = ProtoWriter::new();
    elem.write_string(XML_ELEMENT_NAME, "queries");
    for pkg in &q.packages {
        let mut p = ProtoWriter::new();
        p.write_string(XML_ELEMENT_NAME, "package");
        write_android_attr(&mut p, "name", pkg, ATTR_NAME, symbols);
        wrap_element_as_child(&mut elem, &p);
    }
    for intent in &q.intents {
        let mut intent_elem = ProtoWriter::new();
        intent_elem.write_string(XML_ELEMENT_NAME, "intent");
        for action in &intent.actions {
            let mut act_elem = ProtoWriter::new();
            act_elem.write_string(XML_ELEMENT_NAME, "action");
            write_android_attr(&mut act_elem, "name", action, ATTR_NAME, symbols);
            wrap_element_as_child(&mut intent_elem, &act_elem);
        }
        for category in &intent.categories {
            let mut cat_elem = ProtoWriter::new();
            cat_elem.write_string(XML_ELEMENT_NAME, "category");
            write_android_attr(&mut cat_elem, "name", category, ATTR_NAME, symbols);
            wrap_element_as_child(&mut intent_elem, &cat_elem);
        }
        for data in &intent.data {
            let mut data_elem = ProtoWriter::new();
            data_elem.write_string(XML_ELEMENT_NAME, "data");
            if let Some(ref scheme) = data.scheme {
                write_android_attr(&mut data_elem, "scheme", scheme, ATTR_SCHEME, symbols);
            }
            if let Some(ref host) = data.host {
                write_android_attr(&mut data_elem, "host", host, ATTR_HOST, symbols);
            }
            if let Some(ref port) = data.port {
                write_android_attr(&mut data_elem, "port", port, ATTR_PORT, symbols);
            }
            if let Some(ref path) = data.path {
                write_android_attr(&mut data_elem, "path", path, ATTR_PATH, symbols);
            }
            if let Some(ref path_prefix) = data.path_prefix {
                write_android_attr(
                    &mut data_elem,
                    "pathPrefix",
                    path_prefix,
                    ATTR_PATH_PREFIX,
                    symbols,
                );
            }
            if let Some(ref path_pattern) = data.path_pattern {
                write_android_attr(
                    &mut data_elem,
                    "pathPattern",
                    path_pattern,
                    ATTR_PATH_PATTERN,
                    symbols,
                );
            }
            if let Some(ref mime_type) = data.mime_type {
                write_android_attr(
                    &mut data_elem,
                    "mimeType",
                    mime_type,
                    ATTR_MIME_TYPE,
                    symbols,
                );
            }
            wrap_element_as_child(&mut intent_elem, &data_elem);
        }
        wrap_element_as_child(&mut elem, &intent_elem);
    }
    for auth in &q.providers {
        let mut prov = ProtoWriter::new();
        prov.write_string(XML_ELEMENT_NAME, "provider");
        write_android_attr(&mut prov, "authorities", auth, ATTR_AUTHORITIES, symbols);
        wrap_element_as_child(&mut elem, &prov);
    }
    wrap_element_as_child(parent_elem, &elem);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resources::values_parser::AttrDefIr;

    #[derive(Debug, Clone, PartialEq)]
    enum ProtoVal {
        Varint(u64),
        Bytes(Vec<u8>),
        Fixed32([u8; 4]),
        Fixed64([u8; 8]),
    }

    fn read_varint(data: &[u8], pos: &mut usize) -> u64 {
        let mut val = 0u64;
        let mut shift = 0u32;
        loop {
            let b = data[*pos];
            *pos += 1;
            val |= u64::from(b & 0x7f) << shift;
            if (b & 0x80) == 0 {
                return val;
            }
            shift += 7;
        }
    }

    fn decode_fields(data: &[u8]) -> Vec<(u32, u8, ProtoVal)> {
        let mut pos = 0;
        let mut out = Vec::new();
        while pos < data.len() {
            let key = read_varint(data, &mut pos);
            let field_num = (key >> 3) as u32;
            let wire_type = (key & 0x07) as u8;
            let val = match wire_type {
                0 => ProtoVal::Varint(read_varint(data, &mut pos)),
                1 => {
                    let mut b = [0u8; 8];
                    b.copy_from_slice(&data[pos..pos + 8]);
                    pos += 8;
                    ProtoVal::Fixed64(b)
                }
                2 => {
                    let len = read_varint(data, &mut pos) as usize;
                    let slice = data[pos..pos + len].to_vec();
                    pos += len;
                    ProtoVal::Bytes(slice)
                }
                5 => {
                    let mut b = [0u8; 4];
                    b.copy_from_slice(&data[pos..pos + 4]);
                    pos += 4;
                    ProtoVal::Fixed32(b)
                }
                other => panic!("Unexpected protobuf wire type {other}"),
            };
            out.push((field_num, wire_type, val));
        }
        out
    }

    fn get_bytes(fields: &[(u32, u8, ProtoVal)], num: u32) -> &[u8] {
        fields
            .iter()
            .find_map(|(n, wt, v)| match (n, wt, v) {
                (f, 2, ProtoVal::Bytes(b)) if *f == num => Some(b.as_slice()),
                _ => None,
            })
            .unwrap_or_else(|| panic!("Missing length-delimited field {num} in {fields:?}"))
    }

    #[test]
    fn test_style_entry_and_attr_symbol_wire_tags() {
        // 1. Style.Entry from write_ir_entry
        let mut style_type = ProtoWriter::new();
        let mut style_cfg = BTreeMap::new();
        let mut items = BTreeMap::new();
        items.insert("android:windowNoTitle".to_string(), "true".to_string());
        style_cfg.insert(
            ResourceConfig::default(),
            ResourceValueIr::Style {
                parent: None,
                items,
            },
        );
        write_ir_entry(&mut style_type, 0, "MyTheme", &style_cfg, None);
        let type_fields = decode_fields(&style_type.into_bytes());
        let entry_fields = decode_fields(get_bytes(&type_fields, 3));
        let cfg_val_fields = decode_fields(get_bytes(&entry_fields, 6));
        let val_fields = decode_fields(get_bytes(&cfg_val_fields, 2));
        let compound_fields = decode_fields(get_bytes(&val_fields, 5));
        let style_fields = decode_fields(get_bytes(&compound_fields, 2));
        let style_entry_bytes = get_bytes(&style_fields, 3);
        let style_entry_fields = decode_fields(style_entry_bytes);
        assert!(
            style_entry_fields
                .iter()
                .any(|(n, wt, _)| *n == 3 && *wt == 2),
            "Style.Entry must emit key on field 3 WT 2"
        );
        assert!(
            style_entry_fields
                .iter()
                .any(|(n, wt, _)| *n == 4 && *wt == 2),
            "Style.Entry must emit item on field 4 WT 2"
        );
        assert!(
            !style_entry_fields.iter().any(|(n, _, _)| *n == 2),
            "Style.Entry must not emit key on comment field 2"
        );

        // 2. Style.Entry from write_theme_style_entry
        let mut theme_type = ProtoWriter::new();
        write_theme_style_entry(
            &mut theme_type,
            0,
            "FallbackTheme",
            &[(ATTR_WINDOW_NO_TITLE, true)],
        );
        let tf = decode_fields(&theme_type.into_bytes());
        let ef = decode_fields(get_bytes(&tf, 3));
        let cf = decode_fields(get_bytes(&ef, 6));
        let vf = decode_fields(get_bytes(&cf, 2));
        let compf = decode_fields(get_bytes(&vf, 5));
        let sf = decode_fields(get_bytes(&compf, 2));
        let sef = decode_fields(get_bytes(&sf, 3));
        assert!(sef.iter().any(|(n, wt, _)| *n == 3 && *wt == 2));
        assert!(sef.iter().any(|(n, wt, _)| *n == 4 && *wt == 2));
        assert!(!sef.iter().any(|(n, _, _)| *n == 2));

        // 3. Attribute.symbol = 4 (wire tag (4<<3)|2 = 0x22) and Symbol.type = 5 (0x10)
        let mut attr_type = ProtoWriter::new();
        let mut attr_cfg = BTreeMap::new();
        let mut sym_map = BTreeMap::new();
        sym_map.insert("horizontal".to_string(), 0i32);
        attr_cfg.insert(
            ResourceConfig::default(),
            ResourceValueIr::Attr(AttrDefIr {
                formats: 0x10000,
                symbols: sym_map,
            }),
        );
        write_ir_entry(&mut attr_type, 0, "orientationMode", &attr_cfg, None);
        let atf = decode_fields(&attr_type.into_bytes());
        let aef = decode_fields(get_bytes(&atf, 3));
        let acf = decode_fields(get_bytes(&aef, 6));
        let avf = decode_fields(get_bytes(&acf, 2));
        let acompf = decode_fields(get_bytes(&avf, 5));
        let attr_bytes = get_bytes(&acompf, 1);
        assert!(
            attr_bytes.contains(&0x22),
            "Attribute message must contain symbol wire tag 0x22 ((4<<3)|2)"
        );
        let attr_fields = decode_fields(attr_bytes);
        let sym_bytes = get_bytes(&attr_fields, 4);
        assert!(
            !attr_fields.iter().any(|(n, wt, _)| *n == 2 && *wt == 2),
            "Attribute must not emit Symbol on min_int field 2"
        );
        let sym_fields = decode_fields(sym_bytes);
        assert!(sym_fields.iter().any(|(n, wt, _)| *n == 3 && *wt == 2));
        assert!(sym_fields
            .iter()
            .any(|(n, wt, v)| *n == 4 && *wt == 0 && *v == ProtoVal::Varint(0)));
        assert!(sym_fields
            .iter()
            .any(|(n, wt, v)| *n == 5 && *wt == 0 && *v == ProtoVal::Varint(0x10)));
    }

    #[test]
    fn test_primitive_dimension_fraction_and_compound_array_plural_tags() {
        // Dimension -> Primitive.dimension_value = 13 (WT 0)
        let dim_item =
            compiled_attr_to_proto_item("padding", CompiledAttrValue::Dimension(0x1001), None)
                .expect("Dimension item");
        let dim_fields = decode_fields(&dim_item.into_bytes());
        let dim_prim = decode_fields(get_bytes(&dim_fields, 7));
        assert_eq!(dim_prim, vec![(13, 0, ProtoVal::Varint(0x1001))]);

        // Fraction -> Primitive.fraction_value = 14 (WT 0)
        let frac_item =
            compiled_attr_to_proto_item("pivotX", CompiledAttrValue::Fraction(0x2000), None)
                .expect("Fraction item");
        let frac_fields = decode_fields(&frac_item.into_bytes());
        let frac_prim = decode_fields(get_bytes(&frac_fields, 7));
        assert_eq!(frac_prim, vec![(14, 0, ProtoVal::Varint(0x2000))]);

        // Array -> CompoundValue.array = 4 (WT 2)
        let mut arr_type = ProtoWriter::new();
        let mut arr_cfg = BTreeMap::new();
        arr_cfg.insert(
            ResourceConfig::default(),
            ResourceValueIr::Array {
                items: vec![CompiledAttrValue::String("one".to_string())],
            },
        );
        write_ir_entry(&mut arr_type, 0, "my_array", &arr_cfg, None);
        let tf = decode_fields(&arr_type.into_bytes());
        let ef = decode_fields(get_bytes(&tf, 3));
        let cf = decode_fields(get_bytes(&ef, 6));
        let vf = decode_fields(get_bytes(&cf, 2));
        let comp = decode_fields(get_bytes(&vf, 5));
        assert!(comp.iter().any(|(n, wt, _)| *n == 4 && *wt == 2));
        assert!(!comp.iter().any(|(n, _, _)| *n == 5));

        // Plural -> CompoundValue.plural = 5 (WT 2)
        let mut pl_type = ProtoWriter::new();
        let mut pl_cfg = BTreeMap::new();
        let mut pl_items = BTreeMap::new();
        pl_items.insert(PLURAL_ONE, "1 item".to_string());
        pl_items.insert(PLURAL_OTHER, "%d items".to_string());
        pl_cfg.insert(
            ResourceConfig::default(),
            ResourceValueIr::Plurals { items: pl_items },
        );
        write_ir_entry(&mut pl_type, 0, "my_plurals", &pl_cfg, None);
        let ptf = decode_fields(&pl_type.into_bytes());
        let pef = decode_fields(get_bytes(&ptf, 3));
        let pcf = decode_fields(get_bytes(&pef, 6));
        let pvf = decode_fields(get_bytes(&pcf, 2));
        let pcomp = decode_fields(get_bytes(&pvf, 5));
        assert!(pcomp.iter().any(|(n, wt, _)| *n == 5 && *wt == 2));
        assert!(!pcomp.iter().any(|(n, _, _)| *n == 4));
    }

    #[test]
    fn test_tools_namespace_attr_gets_zero_res_id() {
        let mut symbols = ResourceSymbols::default();
        // Deliberately register an app attr with the same local name as tools:context / tools:ignore
        symbols
            .id_map
            .insert(("attr".to_string(), "context".to_string()), 0x7f01_0001);
        symbols
            .id_map
            .insert(("attr".to_string(), "customFlag".to_string()), 0x7f01_0002);

        let xml = r#"<LinearLayout
            xmlns:android="http://schemas.android.com/apk/res/android"
            xmlns:app="http://schemas.android.com/apk/res-auto"
            xmlns:tools="http://schemas.android.com/tools"
            tools:context=".MainActivity"
            app:customFlag="true" />"#;

        let catalog = ResourceCatalogTable::default();
        let proto_bytes =
            encode_xml_resource_proto(xml, &catalog, Some(&symbols)).expect("encode xml");
        let node_fields = decode_fields(&proto_bytes);
        let elem_fields = decode_fields(get_bytes(&node_fields, 1));

        let mut saw_tools = false;
        let mut saw_app = false;
        for (n, wt, v) in &elem_fields {
            if *n == XML_ELEMENT_ATTRIBUTE && *wt == 2 {
                let ProtoVal::Bytes(b) = v else { continue };
                let af = decode_fields(b);
                let ns = std::str::from_utf8(get_bytes(&af, 1)).unwrap();
                let name = std::str::from_utf8(get_bytes(&af, 2)).unwrap();
                if ns == "http://schemas.android.com/tools" && name == "context" {
                    saw_tools = true;
                    assert!(
                        !af.iter().any(|(fn_, _, _)| *fn_ == 5),
                        "tools:context must not receive a resource_id (field 5)"
                    );
                    assert!(
                        !af.iter().any(|(fn_, _, _)| *fn_ == 6),
                        "tools:context must not emit a compiled_item (field 6)"
                    );
                } else if ns == "http://schemas.android.com/apk/res-auto" && name == "customFlag" {
                    saw_app = true;
                    assert!(
                        af.iter().any(|(fn_, wt_, val)| *fn_ == 5
                            && *wt_ == 0
                            && *val == ProtoVal::Varint(0x7f01_0002)),
                        "app:customFlag must resolve its 0x7f attr ID"
                    );
                }
            }
        }
        assert!(saw_tools, "Expected tools:context attribute");
        assert!(saw_app, "Expected app:customFlag attribute");
    }
}
