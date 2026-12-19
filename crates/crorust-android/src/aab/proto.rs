use crate::manifest::{
    ActivityComponentDescriptor, AndroidIntentFilterDescriptor, AndroidMetaDataDescriptor,
    AndroidProviderDescriptor, AndroidXmlManifestDescriptor,
};
use crate::resources::attribute_index::{
    framework_attribute_format, AttributeValueFormat, ATTR_APP_COMPONENT_FACTORY, ATTR_AUTHORITIES,
    ATTR_COLOR_MODE, ATTR_CONFIG_CHANGES, ATTR_DEBUGGABLE, ATTR_EXPORTED, ATTR_EXTRACT_NATIVE_LIBS,
    ATTR_GLES_VERSION, ATTR_GRANT_URI_PERMISSIONS, ATTR_HARDWARE_ACCELERATED, ATTR_HAS_CODE,
    ATTR_HOST, ATTR_ICON, ATTR_LABEL, ATTR_LAUNCH_MODE, ATTR_MAX_SDK_VERSION, ATTR_MIME_TYPE,
    ATTR_MIN_SDK_VERSION, ATTR_NAME, ATTR_PATH, ATTR_PATH_PATTERN, ATTR_PATH_PREFIX, ATTR_PORT,
    ATTR_PROTECTION_LEVEL, ATTR_REQUIRED, ATTR_RESOURCE, ATTR_SCHEME, ATTR_SCREEN_ORIENTATION,
    ATTR_TARGET_SDK_VERSION, ATTR_THEME, ATTR_VALUE, ATTR_VERSION, ATTR_VERSION_CODE,
    ATTR_VERSION_NAME, ATTR_WINDOW_SOFT_INPUT_MODE,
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

fn build_compiled_item_for_attr(
    name: &str,
    value: &str,
    symbols: Option<&ResourceSymbols>,
) -> Option<ProtoWriter> {
    let format = framework_attribute_format(name);
    match format {
        AttributeValueFormat::Boolean => {
            let b = match value {
                "true" => true,
                "false" => false,
                _ => return None,
            };
            let mut prim = ProtoWriter::new();
            // aapt.pb.Primitive.boolean_value = 8
            prim.write_bool(8, b);
            let mut item = ProtoWriter::new();
            // aapt.pb.Item.prim = 7
            item.write_message(7, &prim);
            Some(item)
        }
        AttributeValueFormat::Integer => {
            let mut prim = ProtoWriter::new();
            if let Some(hex_str) = value.strip_prefix("0x") {
                if let Ok(v) = u32::from_str_radix(hex_str, 16) {
                    // aapt.pb.Primitive.int_hexadecimal_value = 7
                    prim.write_uint32(7, v);
                    let mut item = ProtoWriter::new();
                    item.write_message(7, &prim);
                    return Some(item);
                }
            }
            if let Ok(v) = value.parse::<i32>() {
                // aapt.pb.Primitive.int_decimal_value = 6
                prim.write_int32(6, v);
                let mut item = ProtoWriter::new();
                item.write_message(7, &prim);
                return Some(item);
            }
            None
        }
        AttributeValueFormat::Reference | AttributeValueFormat::StringOrReference => {
            if let Some(stripped) = value.strip_prefix('@') {
                if stripped == "null" {
                    let mut prim = ProtoWriter::new();
                    // aapt.pb.Primitive.null_value = 1 (empty message)
                    prim.write_message(1, &ProtoWriter::new());
                    let mut item = ProtoWriter::new();
                    item.write_message(7, &prim);
                    return Some(item);
                }
                if stripped == "empty" {
                    let mut prim = ProtoWriter::new();
                    // aapt.pb.Primitive.empty_value = 2 (empty message)
                    prim.write_message(2, &ProtoWriter::new());
                    let mut item = ProtoWriter::new();
                    item.write_message(7, &prim);
                    return Some(item);
                }
                let normalized = stripped.strip_prefix('+').unwrap_or(stripped);
                let mut ref_msg = ProtoWriter::new();
                if let Some(id_val) = resolve_proto_ref_id(value, symbols) {
                    // aapt.pb.Reference.id = 2
                    ref_msg.write_uint32(2, id_val);
                }
                // aapt.pb.Reference.name = 3
                ref_msg.write_string(3, normalized);
                let mut item = ProtoWriter::new();
                // aapt.pb.Item.ref = 1
                item.write_message(1, &ref_msg);
                return Some(item);
            }
            None
        }
        AttributeValueFormat::FlagsOrEnum => {
            if let Some((is_hex, val)) =
                crate::manifest::axml_encoder::resolve_manifest_flag_or_enum(name, value)
            {
                let mut prim = ProtoWriter::new();
                if is_hex {
                    // aapt.pb.Primitive.int_hexadecimal_value = 7
                    prim.write_uint32(7, val);
                } else {
                    // aapt.pb.Primitive.int_decimal_value = 6
                    prim.write_int32(6, val as i32);
                }
                let mut item = ProtoWriter::new();
                item.write_message(7, &prim);
                return Some(item);
            }
            None
        }
        _ => None,
    }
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
    let exported = act.exported.unwrap_or(true);
    write_android_attr(
        &mut act_elem,
        "exported",
        if exported { "true" } else { "false" },
        ATTR_EXPORTED,
        symbols,
    );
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
    const ICON_DENSITIES: &[(u32, u32)] = &[
        (160, 48),  // mdpi
        (240, 72),  // hdpi
        (320, 96),  // xhdpi
        (480, 144), // xxhdpi
        (640, 192), // xxxhdpi
    ];
    let mut entry = ProtoWriter::new();
    let mut entry_id = ProtoWriter::new();
    entry_id.write_uint32(1, entry_idx);
    entry.write_message(1, &entry_id);
    entry.write_string(2, name);

    for &(dpi, size) in ICON_DENSITIES {
        let mut config_val = ProtoWriter::new();
        // aapt.pb.Configuration.density = 18
        let mut cfg = ProtoWriter::new();
        cfg.write_uint32(18, dpi);
        config_val.write_message(1, &cfg);

        let mut v = ProtoWriter::new();
        let mut it = ProtoWriter::new();
        let mut file_ref = ProtoWriter::new();
        file_ref.write_string(1, &format!("res/icon/icon{size}.png"));
        file_ref.write_uint32(2, 1); // aapt.pb.FileReference.Type.PNG (UNKNOWN=0, PNG=1, BINARY_XML=2, PROTO_XML=3)
        it.write_message(5, &file_ref);
        // aapt.pb.Value.item = 4
        v.write_message(4, &it);
        config_val.write_message(2, &v);
        // aapt.pb.Entry.config_value = 6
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

        for ((type_id, res_type), entries) in grouped {
            let mut type_msg = ProtoWriter::new();
            let mut type_id_msg = ProtoWriter::new();
            type_id_msg.write_uint32(1, type_id);
            type_msg.write_message(1, &type_id_msg);
            type_msg.write_string(2, &res_type);

            for (entry_idx, res_name) in entries {
                if res_type == "string" {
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
                } else if has_icon && res_type == "mipmap" && res_name == "icon" {
                    write_icon_mipmap_entry(&mut type_msg, entry_idx, &res_name);
                } else if let Some(rel_path) = sym
                    .file_resources
                    .get(&(res_type.clone(), res_name.clone()))
                {
                    let file_type = file_reference_type_for_path(rel_path);
                    write_file_ref_entry(&mut type_msg, entry_idx, &res_name, rel_path, file_type);
                } else {
                    write_typed_placeholder_entry(&mut type_msg, entry_idx, &res_type, &res_name);
                }
            }

            pkg.write_message(3, &type_msg);
        }
    } else {
        let mut string_type = ProtoWriter::new();
        let mut string_type_id = ProtoWriter::new();
        string_type_id.write_uint32(1, 5);
        string_type.write_message(1, &string_type_id);
        string_type.write_string(2, "string");
        write_string_entry(&mut string_type, 0, "app_name", app_name);
        pkg.write_message(3, &string_type);

        if has_icon {
            let mut mipmap_type = ProtoWriter::new();
            let mut mipmap_type_id = ProtoWriter::new();
            mipmap_type_id.write_uint32(1, 3);
            mipmap_type.write_message(1, &mipmap_type_id);
            mipmap_type.write_string(2, "mipmap");
            write_icon_mipmap_entry(&mut mipmap_type, 0, "icon");
            pkg.write_message(3, &mipmap_type);
        }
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
    }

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
            let key = String::from_utf8_lossy(attr.key.as_ref()).into_owned();
            let val = attr.unescape_value()?.into_owned();
            if let Some(prefix) = key.strip_prefix("xmlns:") {
                ns_decls.push((prefix.to_string(), val));
            } else if key == "xmlns" {
                ns_decls.push((String::new(), val));
            } else {
                raw_attrs.push((key, val));
            }
        }
        ns_scopes.push(ns_decls.clone());

        let qname = String::from_utf8_lossy(e.name().as_ref()).into_owned();
        let (tag_ns_uri, tag_local) = if let Some((p, local)) = qname.split_once(':') {
            (resolve_ns(p, ns_scopes), local.to_string())
        } else {
            (String::new(), qname)
        };

        let mut attrs = Vec::with_capacity(raw_attrs.len());
        for (key, val) in raw_attrs {
            let (attr_ns, local) = if let Some((p, local)) = key.split_once(':') {
                (resolve_ns(p, ns_scopes), local.to_string())
            } else {
                (String::new(), key)
            };
            let res_id = if attr_ns == ANDROID_NS_URI {
                res_table.lookup_attribute_id(&local).unwrap_or(0)
            } else if !attr_ns.is_empty() {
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
        })
    };

    loop {
        match reader.read_event()? {
            Event::Start(e) => {
                let frame = parse_open(&e, &mut ns_scopes)?;
                stack.push(frame);
            }
            Event::Empty(e) => {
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
                if let Some(frame) = stack.pop() {
                    let node_bytes = serialize_frame(frame);
                    if let Some(parent) = stack.last_mut() {
                        parent.children.push(node_bytes);
                    } else {
                        root_node_bytes = Some(node_bytes);
                    }
                }
            }
            Event::Text(t) => {
                let text = t.unescape()?.into_owned();
                if !text.trim().is_empty() {
                    if let Some(parent) = stack.last_mut() {
                        let mut text_node = ProtoWriter::new();
                        // aapt.pb.XmlNode.text = 2
                        text_node.write_string(2, &text);
                        parent.children.push(text_node.into_bytes());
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
    // Handle `@...` resource references for both `android:*` and custom namespace attributes,
    // populating `Reference.id` (field 2) whenever resolvable alongside `Reference.name` (field 3).
    if let Some(stripped) = val.strip_prefix('@') {
        if stripped == "null" {
            let mut prim = ProtoWriter::new();
            prim.write_message(1, &ProtoWriter::new()); // Primitive.null_value = 1
            let mut item = ProtoWriter::new();
            item.write_message(7, &prim);
            return Some(item);
        }
        if stripped == "empty" {
            let mut prim = ProtoWriter::new();
            prim.write_message(2, &ProtoWriter::new()); // Primitive.empty_value = 2
            let mut item = ProtoWriter::new();
            item.write_message(7, &prim);
            return Some(item);
        }
        let ref_name = stripped.strip_prefix('+').unwrap_or(stripped);
        let mut ref_msg = ProtoWriter::new();
        if let Some(id_val) = resolve_proto_ref_id(val, symbols) {
            ref_msg.write_uint32(2, id_val);
        }
        ref_msg.write_string(3, ref_name);
        let mut item = ProtoWriter::new();
        // aapt.pb.Item.ref = 1
        item.write_message(1, &ref_msg);
        return Some(item);
    }

    if ns_uri == ANDROID_NS_URI {
        if let Some(compiled) = build_compiled_item_for_attr(local_name, val, symbols) {
            return Some(compiled);
        }
    }

    // Fallback primitive compilation for common boolean values in layout/selector XMLs.
    match val {
        "true" | "false" => {
            let mut prim = ProtoWriter::new();
            prim.write_bool(8, val == "true");
            let mut item = ProtoWriter::new();
            item.write_message(7, &prim);
            Some(item)
        }
        _ => None,
    }
}

fn resolve_proto_ref_id(val: &str, symbols: Option<&ResourceSymbols>) -> Option<u32> {
    let stripped = val.strip_prefix('@')?;
    let stripped = stripped.strip_prefix('+').unwrap_or(stripped);
    if let Some(android_ref) = stripped.strip_prefix("android:") {
        let (res_type, res_name) = android_ref.split_once('/')?;
        return crate::resources::attribute_index::lookup_framework_resource(res_type, res_name);
    }
    let without_pkg = stripped
        .split_once(':')
        .map(|(_, rest)| rest)
        .unwrap_or(stripped);
    let (res_type, res_name) = without_pkg.split_once('/')?;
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
            _ => None,
        }
    }
}
