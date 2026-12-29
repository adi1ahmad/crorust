use crate::manifest::axml_encoder::MAX_XML_ELEMENT_DEPTH;
use crate::manifest::typed_values::{compile_attr_value, CompiledAttrValue, Strictness};
use crate::manifest::{
    AndroidXmlManifestDescriptor, ManifestDomAttr, ManifestDomOptions, ManifestDomVisitor,
};
use crate::resources::table_compiler::ResourceCatalogTable;
use crate::resources::ResourceSymbols;
use anyhow::Result;

const ANDROID_NS_URI: &str = "http://schemas.android.com/apk/res/android";

use super::table_proto::resolve_proto_ref_id_with_icon;
use super::wire::{
    ProtoWriter, XML_ELEMENT_ATTRIBUTE, XML_ELEMENT_CHILD, XML_ELEMENT_NAME,
    XML_ELEMENT_NAMESPACE_DECLARATION,
};

fn write_plain_attr(elem: &mut ProtoWriter, name: &str, value: &str) {
    let mut attr = ProtoWriter::new();
    attr.write_string(2, name);
    attr.write_string(3, value);
    elem.write_message(XML_ELEMENT_ATTRIBUTE, &attr);
}

pub(super) fn compiled_attr_to_proto_item(
    value_str: &str,
    compiled: CompiledAttrValue,
    symbols: Option<&ResourceSymbols>,
) -> Option<ProtoWriter> {
    compiled_attr_to_proto_item_with_icon(value_str, compiled, symbols, true)
}

fn compiled_attr_to_proto_item_with_icon(
    value_str: &str,
    compiled: CompiledAttrValue,
    symbols: Option<&ResourceSymbols>,
    has_icon: bool,
) -> Option<ProtoWriter> {
    let mut item = ProtoWriter::new();
    match compiled {
        CompiledAttrValue::EscapedString(_) => return None,
        CompiledAttrValue::String(_) => {
            // If it's a `@...` or `?attr/...` string that couldn't resolve in permissive mode,
            // still emit `aapt.pb.Reference` with `name` (and fallback ID if any) for bundletool.
            if let Some(stripped) = value_str.strip_prefix('@') {
                let normalized = stripped.strip_prefix('+').unwrap_or(stripped);
                let mut ref_msg = ProtoWriter::new();
                if let Some(id_val) =
                    resolve_proto_ref_id_with_icon(value_str, symbols, None, has_icon)
                {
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
                if let Some(id_val) =
                    resolve_proto_ref_id_with_icon(value_str, symbols, None, has_icon)
                {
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
    res_table: &ResourceCatalogTable,
    symbols: Option<&ResourceSymbols>,
    has_icon: bool,
) -> Option<ProtoWriter> {
    let compiled =
        compile_attr_value(name, value, res_table, symbols, Strictness::Permissive).ok()?;
    compiled_attr_to_proto_item_with_icon(value, compiled, symbols, has_icon)
}

fn wrap_element_as_child(parent_elem: &mut ProtoWriter, child_elem: &ProtoWriter) {
    let mut child_node = ProtoWriter::new();
    child_node.write_message(1, child_elem);
    parent_elem.write_message(XML_ELEMENT_CHILD, &child_node);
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

struct ProtoManifestVisitor<'a> {
    symbols: Option<&'a ResourceSymbols>,
    framework_table: Option<&'a ResourceCatalogTable>,
    fallback_empty_table: ResourceCatalogTable,
    has_icon: bool,
    stack: Vec<ProtoWriter>,
    root: Option<ProtoWriter>,
}

impl<'a> ProtoManifestVisitor<'a> {
    fn new(
        symbols: Option<&'a ResourceSymbols>,
        framework_table: Option<&'a ResourceCatalogTable>,
        has_icon: bool,
    ) -> Self {
        Self {
            symbols,
            framework_table,
            fallback_empty_table: ResourceCatalogTable::default(),
            has_icon,
            stack: Vec::new(),
            root: None,
        }
    }
}

impl ManifestDomVisitor for ProtoManifestVisitor<'_> {
    type Error = anyhow::Error;

    fn start_element(
        &mut self,
        tag: &str,
        namespaces: &[(&str, &str)],
        attrs: &[ManifestDomAttr<'_>],
        _has_children: bool,
    ) -> Result<()> {
        anyhow::ensure!(
            self.stack.len() < MAX_XML_ELEMENT_DEPTH,
            "Manifest DOM element nesting depth exceeded limit ({MAX_XML_ELEMENT_DEPTH})"
        );
        let mut elem = ProtoWriter::new();
        elem.write_string(XML_ELEMENT_NAME, tag);

        for &(prefix, uri) in namespaces {
            let mut ns = ProtoWriter::new();
            ns.write_string(1, prefix);
            ns.write_string(2, uri);
            elem.write_message(XML_ELEMENT_NAMESPACE_DECLARATION, &ns);
        }

        for attr in attrs {
            if let Some(ns_uri) = attr.namespace {
                let mut proto_attr = ProtoWriter::new();
                proto_attr.write_string(1, ns_uri);
                proto_attr.write_string(2, attr.name);
                proto_attr.write_string(3, attr.value.as_ref());
                if let Some(res_id) = attr.resource_id {
                    proto_attr.write_uint32(5, res_id);
                }
                let active_framework = self.framework_table.unwrap_or(&self.fallback_empty_table);
                if let Some(compiled) = build_compiled_item_for_attr(
                    attr.name,
                    attr.value.as_ref(),
                    active_framework,
                    self.symbols,
                    self.has_icon,
                ) {
                    // aapt.pb.XmlAttribute.compiled_item = 6
                    proto_attr.write_message(6, &compiled);
                }
                elem.write_message(XML_ELEMENT_ATTRIBUTE, &proto_attr);
            } else {
                write_plain_attr(&mut elem, attr.name, attr.value.as_ref());
            }
        }

        self.stack.push(elem);
        Ok(())
    }

    fn end_element(&mut self, _tag: &str, _has_children: bool) -> Result<()> {
        let elem = self
            .stack
            .pop()
            .ok_or_else(|| anyhow::anyhow!("unbalanced manifest DOM element stack"))?;
        if let Some(parent) = self.stack.last_mut() {
            wrap_element_as_child(parent, &elem);
        } else {
            self.root = Some(elem);
        }
        Ok(())
    }
}

pub fn encode_manifest_xml_with_symbols(
    manifest: &AndroidXmlManifestDescriptor,
    symbols: Option<&ResourceSymbols>,
) -> Result<Vec<u8>> {
    encode_manifest_xml_with_symbols_and_framework(manifest, symbols, None)
}

pub fn encode_manifest_xml_with_symbols_and_framework(
    manifest: &AndroidXmlManifestDescriptor,
    symbols: Option<&ResourceSymbols>,
    framework_table: Option<&ResourceCatalogTable>,
) -> Result<Vec<u8>> {
    let mut resolved = manifest.clone();
    crate::manifest::merger::resolve_base_placeholders(&mut resolved);
    let has_icon = resolved.application.icon.is_some();
    let mut visitor = ProtoManifestVisitor::new(symbols, framework_table, has_icon);
    resolved.visit_dom(ManifestDomOptions::aab_proto(), &mut visitor)?;
    let root_elem = visitor
        .root
        .ok_or_else(|| anyhow::anyhow!("manifest DOM visitor produced no root element"))?;
    let mut root_node = ProtoWriter::new();
    root_node.write_message(1, &root_elem);
    Ok(root_node.into_bytes())
}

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
            if let Some(compiled) = build_compiled_item_for_resource_xml_attr(
                ns_uri, local_name, val, res_table, symbols,
            ) {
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
        let (raw_ns_decls, raw_attrs) = crate::manifest::axml_encoder::extract_xml_attr_events(e)?;
        let ns_decls: Vec<(String, String)> = raw_ns_decls
            .into_iter()
            .map(|(p, u)| (p.unwrap_or_default(), u))
            .collect();
        ns_scopes.push(ns_decls.clone());

        let qname = e.name().into_inner();
        let (tag_ns_uri, tag_local) = if let Some((p, local)) = qname.split_once(':') {
            (resolve_ns(p, ns_scopes), local.to_string())
        } else {
            (String::new(), qname.to_string())
        };

        let mut attrs = Vec::with_capacity(raw_attrs.len());
        for (prefix, local, val) in raw_attrs {
            let attr_ns = match prefix.as_deref() {
                Some(p) => resolve_ns(p, ns_scopes),
                None => String::new(),
            };
            let is_app_res_ns = attr_ns == "http://schemas.android.com/apk/res-auto"
                || attr_ns.starts_with("http://schemas.android.com/apk/res/");
            let res_id = if attr_ns == ANDROID_NS_URI {
                res_table.lookup_attribute_id(&local).unwrap_or(0)
            } else if is_app_res_ns {
                symbols
                    .and_then(|s| s.get_attribute_id(&local))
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
                anyhow::ensure!(
                    stack.len() < MAX_XML_ELEMENT_DEPTH,
                    "XML resource nesting depth exceeded limit ({MAX_XML_ELEMENT_DEPTH})"
                );
                if let Some(parent) = stack.last_mut() {
                    flush_text(parent);
                }
                let frame = parse_open(&e, &mut ns_scopes)?;
                stack.push(frame);
            }
            Event::Empty(e) => {
                anyhow::ensure!(
                    stack.len() < MAX_XML_ELEMENT_DEPTH,
                    "XML resource nesting depth exceeded limit ({MAX_XML_ELEMENT_DEPTH})"
                );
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
            Event::CData(t) => {
                if let Some(parent) = stack.last_mut() {
                    parent.pending_text.push_str(t.as_ref());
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
    res_table: &ResourceCatalogTable,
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
    build_compiled_item_for_attr(local_name, val, res_table, symbols, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{AndroidApplicationDescriptor, AndroidXmlManifestDescriptor};

    #[test]
    fn test_encode_xml_resource_proto_uses_get_attribute_id() -> Result<()> {
        let mut symbols = ResourceSymbols::default();
        symbols
            .id_map
            .insert(("attr".to_string(), "foo_bar".to_string()), 0x7f04_0123);
        let xml =
            r#"<View xmlns:app="http://schemas.android.com/apk/res-auto" app:foo.bar="hello"/>"#;
        let table = ResourceCatalogTable::default();
        let proto_bytes = encode_xml_resource_proto(xml, &table, Some(&symbols))?;

        // XmlAttribute.resource_id = field 5 (tag 0x28), varint(0x7f04_0123)
        let expected_tag_and_id = [0x28, 0xa3, 0x82, 0x90, 0xf8, 0x07];
        assert!(
            proto_bytes
                .windows(expected_tag_and_id.len())
                .any(|w| w == expected_tag_and_id),
            "expected encoded proto to contain attr resource_id 0x7f040123 via get_attribute_id"
        );
        Ok(())
    }

    #[test]
    fn test_encode_manifest_xml_threads_framework_table() -> Result<()> {
        use crate::protocol::chunks::{
            AndroidChunk, ResourcePackageHeader, ResourceTableEntry, ResourceTableValue,
            ResourceTypeHeader,
        };
        let fw_pkg = AndroidChunk::TablePackage(
            ResourcePackageHeader {
                package_id: 0x01,
                package_name: "android".to_string(),
                type_strings_offset: 0,
                last_public_type_id: 0,
                key_strings_offset: 0,
                last_public_key_id: 0,
                type_id_offset_val: 0,
            },
            vec![
                AndroidChunk::StringPool(vec!["string".to_string()], Vec::new()),
                AndroidChunk::StringPool(vec!["custom_fw_label".to_string()], Vec::new()),
                AndroidChunk::TableType(
                    ResourceTypeHeader {
                        type_id_number: 1,
                        configuration_flags: 0,
                        reserved_word: 0,
                        total_entry_count: 1,
                        entries_byte_offset: 0,
                        config_payload: Vec::new(),
                    },
                    vec![0],
                    vec![Some(ResourceTableEntry {
                        entry_byte_size: 8,
                        entry_flags: 0,
                        key_string_index: 0,
                        table_value: ResourceTableValue::Simple(
                            crate::protocol::chunks::TypedResourceValue {
                                struct_byte_size: 8,
                                padding_zero: 0,
                                data_type_tag:
                                    crate::protocol::chunk_stream::ResourceValueType::IntDec as u8,
                                data_payload: 1,
                            },
                        ),
                    })],
                ),
            ],
        );
        let mut fw_table = ResourceCatalogTable::default();
        fw_table.import_chunk(&AndroidChunk::Table(1, vec![fw_pkg]));
        let expected_id = 0x0101_0000u32;

        let manifest = AndroidXmlManifestDescriptor {
            package: Some("com.example.fw".to_string()),
            application: AndroidApplicationDescriptor {
                label: Some("@android:string/custom_fw_label".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };

        let with_fw =
            encode_manifest_xml_with_symbols_and_framework(&manifest, None, Some(&fw_table))?;
        let without_fw = encode_manifest_xml_with_symbols_and_framework(&manifest, None, None)?;
        assert_ne!(
            with_fw, without_fw,
            "threading framework_table must compile @android:string/* references into compiled_item"
        );

        let expected_le = expected_id.to_le_bytes();
        let mut varint = vec![0x10];
        let mut v = expected_id;
        while v >= 0x80 {
            varint.push((v as u8 & 0x7f) | 0x80);
            v >>= 7;
        }
        varint.push(v as u8);
        assert!(
            with_fw.windows(varint.len()).any(|w| w == varint)
                || with_fw.windows(4).any(|w| w == expected_le),
            "expected framework resource id 0x{expected_id:08x} in compiled manifest proto"
        );
        Ok(())
    }
}
