use crate::aab::proto::{encode_xml_resource_proto, ProtoWriter};
use crate::manifest::axml_encoder::{
    compile_xml_with_options, is_app_res_namespace, XmlAttribute, XmlChild, XmlElement,
    XmlNamespace, ANDROID_RES_NAMESPACE, AUTO_RES_NAMESPACE, MAX_XML_ELEMENT_DEPTH,
};
use crate::manifest::typed_values::Strictness;
use crate::protocol::chunk_stream::ResourceValueType;
use crate::protocol::chunks::AndroidChunk;
use crate::resources::symbol_catalog::ResourceSymbols;
use crate::resources::table_compiler::ResourceCatalogTable;
use anyhow::{bail, Context, Result};
use std::io::Cursor;

pub const AAPT_RES_NAMESPACE: &str = "http://schemas.android.com/aapt";

/// Result of splitting inline `<aapt:attr name="...">` elements out of an XML resource.
#[derive(Clone, Debug)]
pub struct SplitXmlResources {
    pub primary_xml: String,
    /// Synthetic sibling resources as `(synthetic_base_name, xml_content)`,
    /// e.g. `("$avd_hide_password__0", "<vector .../>")`.
    pub synthetic_siblings: Vec<(String, String)>,
}

/// Returns true if `bytes` begins with the Android Binary XML chunk type (`RES_XML_TYPE = 0x0003`).
#[inline]
pub fn is_binary_axml(bytes: &[u8]) -> bool {
    bytes.len() >= 2 && bytes[0] == 0x03 && bytes[1] == 0x00
}

/// Extracts any `<aapt:attr name="...">` inline child elements from a plain-text Android XML
/// resource into synthetic sibling resources (`$<base_name>__<idx>`), replacing each `<aapt:attr>`
/// child with the corresponding attribute referencing `@<res_type>/$<base_name>__<idx>`.
pub fn split_aapt_inline_attrs(
    xml: &str,
    res_type: &str,
    base_name: &str,
) -> Result<SplitXmlResources> {
    if !xml.contains("aapt:attr") && !xml.contains(AAPT_RES_NAMESPACE) {
        return Ok(SplitXmlResources {
            primary_xml: xml.to_string(),
            synthetic_siblings: Vec::new(),
        });
    }

    let mut root = XmlElement::parse(xml)?;
    let mut siblings: Vec<(String, String)> = Vec::new();
    let mut active_ns: Vec<XmlNamespace> = Vec::new();

    rewrite_aapt_attrs(
        &mut root,
        res_type,
        base_name,
        &mut active_ns,
        &mut siblings,
        0,
    )?;

    if siblings.is_empty() {
        return Ok(SplitXmlResources {
            primary_xml: xml.to_string(),
            synthetic_siblings: Vec::new(),
        });
    }

    let primary_xml = serialize_xml_element(&root);
    Ok(SplitXmlResources {
        primary_xml,
        synthetic_siblings: siblings,
    })
}

fn rewrite_aapt_attrs(
    elem: &mut XmlElement,
    res_type: &str,
    base_name: &str,
    ns_stack: &mut Vec<XmlNamespace>,
    siblings: &mut Vec<(String, String)>,
    depth: usize,
) -> Result<()> {
    anyhow::ensure!(
        depth < MAX_XML_ELEMENT_DEPTH,
        "XML `<aapt:attr>` nesting depth exceeded limit ({MAX_XML_ELEMENT_DEPTH})"
    );
    let prev_len = ns_stack.len();
    ns_stack.extend(elem.namespaces.iter().cloned());

    let mut new_children = Vec::with_capacity(elem.children.len());
    for child in std::mem::take(&mut elem.children) {
        match child {
            XmlChild::Element(child_el)
                if child_el.tag_name.name == "attr"
                    && child_el.tag_name.namespace.as_deref() == Some(AAPT_RES_NAMESPACE) =>
            {
                let child_ns_len = ns_stack.len();
                ns_stack.extend(child_el.namespaces.iter().cloned());

                let attr_name_raw = child_el
                    .attributes
                    .iter()
                    .find(|a| a.name == "name")
                    .map(|a| a.value.clone());

                // Find the first element child inside `<aapt:attr>`
                let inline_elem = child_el.children.into_iter().find_map(|c| match c {
                    XmlChild::Element(e) => Some(e),
                    XmlChild::Text(_) => None,
                });

                if let (Some(raw_attr_name), Some(mut inline_el)) = (attr_name_raw, inline_elem) {
                    // Recursively split nested `<aapt:attr>` inside the extracted sibling first
                    rewrite_aapt_attrs(
                        &mut inline_el,
                        res_type,
                        base_name,
                        ns_stack,
                        siblings,
                        depth + 1,
                    )?;

                    let idx = siblings.len();
                    let synthetic_name = format!("${base_name}__{idx}");

                    // Ensure the extracted root element declares any inherited namespaces it needs
                    for ns in ns_stack.iter() {
                        if ns.uri == AAPT_RES_NAMESPACE {
                            continue;
                        }
                        if !inline_el
                            .namespaces
                            .iter()
                            .any(|existing| existing.prefix == ns.prefix && existing.uri == ns.uri)
                        {
                            inline_el.namespaces.push(ns.clone());
                        }
                    }

                    let sibling_xml = serialize_xml_element(&inline_el);
                    siblings.push((synthetic_name.clone(), sibling_xml));

                    let (attr_ns, local_name) = match raw_attr_name.split_once(':') {
                        Some((prefix, local)) => {
                            let uri = ns_stack
                                .iter()
                                .rev()
                                .find(|ns| ns.prefix.as_deref() == Some(prefix))
                                .map(|ns| ns.uri.clone())
                                .or_else(|| {
                                    if prefix == "android" {
                                        Some(ANDROID_RES_NAMESPACE.to_string())
                                    } else if prefix == "app" {
                                        Some(AUTO_RES_NAMESPACE.to_string())
                                    } else {
                                        None
                                    }
                                });
                            (uri, local.to_string())
                        }
                        None => (None, raw_attr_name),
                    };

                    elem.attributes.push(XmlAttribute {
                        name: local_name,
                        value: format!("@{res_type}/{synthetic_name}"),
                        namespace: attr_ns,
                    });
                }

                ns_stack.truncate(child_ns_len);
            }
            XmlChild::Element(mut other_el) => {
                rewrite_aapt_attrs(
                    &mut other_el,
                    res_type,
                    base_name,
                    ns_stack,
                    siblings,
                    depth + 1,
                )?;
                new_children.push(XmlChild::Element(other_el));
            }
            XmlChild::Text(t) => new_children.push(XmlChild::Text(t)),
        }
    }

    elem.children = new_children;
    ns_stack.truncate(prev_len);
    Ok(())
}

fn serialize_xml_element(elem: &XmlElement) -> String {
    let mut out = String::new();
    let mut ns_scopes: Vec<Vec<(Option<String>, String)>> = Vec::new();
    write_xml_element(elem, &mut ns_scopes, &mut out);
    out
}

fn write_xml_element(
    elem: &XmlElement,
    ns_scopes: &mut Vec<Vec<(Option<String>, String)>>,
    out: &mut String,
) {
    let scope: Vec<(Option<String>, String)> = elem
        .namespaces
        .iter()
        .map(|ns| (ns.prefix.clone(), ns.uri.clone()))
        .collect();
    ns_scopes.push(scope);

    let find_prefix = |uri: &str, scopes: &[Vec<(Option<String>, String)>]| -> Option<String> {
        for s in scopes.iter().rev() {
            for (p, u) in s {
                if u == uri {
                    return p.clone();
                }
            }
        }
        if uri == ANDROID_RES_NAMESPACE {
            Some("android".to_string())
        } else if is_app_res_namespace(uri) {
            Some("app".to_string())
        } else {
            None
        }
    };

    out.push('<');
    if let Some(ref uri) = elem.tag_name.namespace {
        if let Some(prefix) = find_prefix(uri, ns_scopes) {
            out.push_str(&prefix);
            out.push(':');
        }
    }
    out.push_str(&elem.tag_name.name);

    for ns in &elem.namespaces {
        if let Some(ref prefix) = ns.prefix {
            out.push_str(" xmlns:");
            out.push_str(prefix);
        } else {
            out.push_str(" xmlns");
        }
        out.push_str("=\"");
        push_xml_escaped(out, &ns.uri);
        out.push('"');
    }

    for attr in &elem.attributes {
        out.push(' ');
        if let Some(ref uri) = attr.namespace {
            if let Some(prefix) = find_prefix(uri, ns_scopes) {
                out.push_str(&prefix);
                out.push(':');
            }
        }
        out.push_str(&attr.name);
        out.push_str("=\"");
        push_xml_escaped(out, &attr.value);
        out.push('"');
    }

    if elem.children.is_empty() {
        out.push_str("/>");
    } else {
        out.push('>');
        for child in &elem.children {
            match child {
                XmlChild::Element(e) => write_xml_element(e, ns_scopes, out),
                XmlChild::Text(t) => push_xml_escaped(out, t),
            }
        }
        out.push_str("</");
        if let Some(ref uri) = elem.tag_name.namespace {
            if let Some(prefix) = find_prefix(uri, ns_scopes) {
                out.push_str(&prefix);
                out.push(':');
            }
        }
        out.push_str(&elem.tag_name.name);
        out.push('>');
    }

    ns_scopes.pop();
}

fn push_xml_escaped(out: &mut String, s: &str) {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
}

/// Compiles a non-`values*`, non-`raw*` Android XML resource file into Binary AXML for APK.
/// If `raw_bytes` is already Binary AXML (`0x0003` magic), returns it verbatim.
pub fn compile_xml_resource_for_apk(
    raw_bytes: &[u8],
    table: &ResourceCatalogTable,
    symbols: Option<&ResourceSymbols>,
    strictness: Strictness,
) -> Result<Vec<u8>> {
    if is_binary_axml(raw_bytes) {
        return Ok(raw_bytes.to_vec());
    }
    let xml = std::str::from_utf8(raw_bytes).context("Non-UTF8 plain-text XML resource")?;
    let chunk = compile_xml_with_options(xml, table, symbols, strictness)?;
    let mut out = Vec::new();
    chunk.write(&mut out)?;
    Ok(out)
}

/// Compiles a non-`values*`, non-`raw*` Android XML resource file into `aapt.pb.XmlNode` ProtoXML for AAB.
/// If `raw_bytes` is already Binary AXML (`0x0003` magic), decodes the AXML chunk stream into ProtoXML.
pub fn compile_xml_resource_for_aab(
    raw_bytes: &[u8],
    table: &ResourceCatalogTable,
    symbols: Option<&ResourceSymbols>,
) -> Result<Vec<u8>> {
    if is_binary_axml(raw_bytes) {
        let chunk = AndroidChunk::parse(&mut Cursor::new(raw_bytes))
            .context("Failed parsing pre-compiled binary AXML for AAB conversion")?;
        return axml_chunk_to_proto_xml(&chunk);
    }
    let xml = std::str::from_utf8(raw_bytes).context("Non-UTF8 plain-text XML resource")?;
    encode_xml_resource_proto(xml, table, symbols)
}

/// Converts a parsed Binary AXML (`AndroidChunk::Xml`) into `aapt.pb.XmlNode` protobuf wire bytes.
pub fn axml_chunk_to_proto_xml(chunk: &AndroidChunk) -> Result<Vec<u8>> {
    let AndroidChunk::Xml(chunks) = chunk else {
        bail!("Expected AndroidChunk::Xml when converting AXML to ProtoXML");
    };

    let mut strings: &[String] = &[];
    let mut res_map: &[u32] = &[];
    for c in chunks {
        match c {
            AndroidChunk::StringPool(s, _) if strings.is_empty() => strings = s.as_slice(),
            AndroidChunk::XmlResourceMap(m) => res_map = m.as_slice(),
            _ => {}
        }
    }

    let get_str = |idx: i32| -> Option<&str> {
        if idx >= 0 && (idx as usize) < strings.len() {
            Some(strings[idx as usize].as_str())
        } else {
            None
        }
    };

    struct Frame {
        ns_uri: String,
        name: String,
        ns_decls: Vec<(String, String)>,
        attrs: Vec<ProtoWriter>,
        children: Vec<Vec<u8>>,
    }

    let mut pending_ns: Vec<(String, String)> = Vec::new();
    let mut stack: Vec<Frame> = Vec::new();
    let mut root_bytes: Option<Vec<u8>> = None;

    for c in chunks {
        match c {
            AndroidChunk::XmlStartNamespace(_, ns) => {
                let prefix = get_str(ns.prefix_string_index).unwrap_or("").to_string();
                let uri = get_str(ns.uri_string_index).unwrap_or("").to_string();
                pending_ns.push((prefix, uri));
            }
            AndroidChunk::XmlStartElement(_, el, attrs) => {
                anyhow::ensure!(
                    stack.len() < MAX_XML_ELEMENT_DEPTH,
                    "Binary AXML element nesting depth exceeded limit ({MAX_XML_ELEMENT_DEPTH})"
                );
                let ns_uri = get_str(el.namespace_uri_index).unwrap_or("").to_string();
                let name = get_str(el.element_name_index).unwrap_or("").to_string();
                let ns_decls = std::mem::take(&mut pending_ns);
                let mut proto_attrs = Vec::with_capacity(attrs.len());

                for a in attrs {
                    let mut pa = ProtoWriter::new();
                    if let Some(uri) = get_str(a.namespace_uri_index) {
                        if !uri.is_empty() {
                            pa.write_string(1, uri);
                        }
                    }
                    let attr_name = get_str(a.attribute_name_index).unwrap_or("");
                    pa.write_string(2, attr_name);

                    let raw_val = get_str(a.raw_string_index).or_else(|| {
                        if a.typed_value_entry.data_type_tag == ResourceValueType::String as u8 {
                            get_str(a.typed_value_entry.data_payload as i32)
                        } else {
                            None
                        }
                    });
                    if let Some(v) = raw_val {
                        pa.write_string(3, v);
                    }

                    if a.attribute_name_index >= 0
                        && (a.attribute_name_index as usize) < res_map.len()
                    {
                        let rid = res_map[a.attribute_name_index as usize];
                        if rid != 0 {
                            pa.write_uint32(5, rid);
                        }
                    }

                    if let Some(compiled) = typed_value_to_proto_item(a.typed_value_entry, strings)
                    {
                        pa.write_message(6, &compiled);
                    }
                    proto_attrs.push(pa);
                }

                stack.push(Frame {
                    ns_uri,
                    name,
                    ns_decls,
                    attrs: proto_attrs,
                    children: Vec::new(),
                });
            }
            AndroidChunk::XmlCdata(_, cdata) => {
                if let Some(text) = get_str(cdata.data_string_index) {
                    if let Some(parent) = stack.last_mut() {
                        let mut text_node = ProtoWriter::new();
                        text_node.write_string(2, text);
                        parent.children.push(text_node.into_bytes());
                    }
                }
            }
            AndroidChunk::XmlEndElement(_, _) => {
                if let Some(frame) = stack.pop() {
                    let mut elem = ProtoWriter::new();
                    for (p, u) in &frame.ns_decls {
                        let mut decl = ProtoWriter::new();
                        decl.write_string(1, p);
                        decl.write_string(2, u);
                        elem.write_message(1, &decl);
                    }
                    if !frame.ns_uri.is_empty() {
                        elem.write_string(2, &frame.ns_uri);
                    }
                    elem.write_string(3, &frame.name);
                    for a in &frame.attrs {
                        elem.write_message(4, a);
                    }
                    for child_bytes in &frame.children {
                        elem.write_bytes(5, child_bytes);
                    }
                    let mut node = ProtoWriter::new();
                    node.write_message(1, &elem);
                    let bytes = node.into_bytes();
                    if let Some(parent) = stack.last_mut() {
                        parent.children.push(bytes);
                    } else {
                        root_bytes = Some(bytes);
                    }
                }
            }
            _ => {}
        }
    }

    root_bytes.ok_or_else(|| anyhow::anyhow!("Binary AXML contained no root element"))
}

fn typed_value_to_proto_item(
    tv: crate::protocol::chunks::TypedResourceValue,
    strings: &[String],
) -> Option<ProtoWriter> {
    let mut item = ProtoWriter::new();
    match tv.data_type_tag {
        t if t == ResourceValueType::Null as u8 => {
            let mut prim = ProtoWriter::new();
            if tv.data_payload == 1 {
                prim.write_message(2, &ProtoWriter::new());
            } else {
                prim.write_message(1, &ProtoWriter::new());
            }
            item.write_message(7, &prim);
        }
        t if t == ResourceValueType::Reference as u8 => {
            let mut r = ProtoWriter::new();
            r.write_uint32(2, tv.data_payload);
            item.write_message(1, &r);
        }
        t if t == ResourceValueType::Attribute as u8 => {
            let mut r = ProtoWriter::new();
            r.write_uint32(1, 1); // ATTRIBUTE
            r.write_uint32(2, tv.data_payload);
            item.write_message(1, &r);
        }
        t if t == ResourceValueType::String as u8 => {
            let s = strings.get(tv.data_payload as usize)?;
            let mut sv = ProtoWriter::new();
            sv.write_string(1, s);
            item.write_message(2, &sv);
        }
        t if t == ResourceValueType::Float as u8 => {
            let mut prim = ProtoWriter::new();
            prim.write_float(3, f32::from_bits(tv.data_payload));
            item.write_message(7, &prim);
        }
        t if t == ResourceValueType::Dimension as u8 => {
            let mut prim = ProtoWriter::new();
            // aapt.pb.Primitive.dimension_value = 13 (uint32 varint; field 4 is deprecated float)
            prim.write_uint32(13, tv.data_payload);
            item.write_message(7, &prim);
        }
        t if t == ResourceValueType::Fraction as u8 => {
            let mut prim = ProtoWriter::new();
            // aapt.pb.Primitive.fraction_value = 14 (uint32 varint; field 5 is deprecated float)
            prim.write_uint32(14, tv.data_payload);
            item.write_message(7, &prim);
        }
        t if t == ResourceValueType::IntDec as u8 => {
            let mut prim = ProtoWriter::new();
            prim.write_int32(6, tv.data_payload as i32);
            item.write_message(7, &prim);
        }
        t if t == ResourceValueType::IntHex as u8 => {
            let mut prim = ProtoWriter::new();
            prim.write_uint32(7, tv.data_payload);
            item.write_message(7, &prim);
        }
        t if t == ResourceValueType::IntBoolean as u8 => {
            let mut prim = ProtoWriter::new();
            prim.write_bool(8, tv.data_payload != 0);
            item.write_message(7, &prim);
        }
        t if t == ResourceValueType::IntColorArgb8 as u8 => {
            let mut prim = ProtoWriter::new();
            prim.write_uint32(9, tv.data_payload);
            item.write_message(7, &prim);
        }
        t if t == ResourceValueType::IntColorRgb8 as u8 => {
            let mut prim = ProtoWriter::new();
            prim.write_uint32(10, tv.data_payload);
            item.write_message(7, &prim);
        }
        t if t == ResourceValueType::IntColorArgb4 as u8 => {
            let mut prim = ProtoWriter::new();
            prim.write_uint32(11, tv.data_payload);
            item.write_message(7, &prim);
        }
        t if t == ResourceValueType::IntColorRgb4 as u8 => {
            let mut prim = ProtoWriter::new();
            prim.write_uint32(12, tv.data_payload);
            item.write_message(7, &prim);
        }
        _ => return None,
    }
    Some(item)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::chunks::TypedResourceValue;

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

    #[test]
    fn test_xml_resource_compiler_dimension_and_fraction_primitive_tags() {
        let dim = TypedResourceValue::new(ResourceValueType::Dimension, 0x1001);
        let dim_bytes = typed_value_to_proto_item(dim, &[])
            .expect("Dimension item")
            .into_bytes();
        // Item.prim = field 7 WT 2 -> tag 0x3a
        assert_eq!(dim_bytes[0], (7 << 3) | 2);
        let mut pos = 1;
        let len = read_varint(&dim_bytes, &mut pos) as usize;
        let prim = &dim_bytes[pos..pos + len];
        let mut ppos = 0;
        let key = read_varint(prim, &mut ppos);
        assert_eq!(
            key >> 3,
            13,
            "Dimension must use Primitive.dimension_value = 13"
        );
        assert_eq!(key & 0x7, 0, "Dimension must use varint wire type 0");
        assert_eq!(read_varint(prim, &mut ppos), 0x1001);

        let frac = TypedResourceValue::new(ResourceValueType::Fraction, 0x2000);
        let frac_bytes = typed_value_to_proto_item(frac, &[])
            .expect("Fraction item")
            .into_bytes();
        assert_eq!(frac_bytes[0], (7 << 3) | 2);
        let mut pos = 1;
        let len = read_varint(&frac_bytes, &mut pos) as usize;
        let prim = &frac_bytes[pos..pos + len];
        let mut ppos = 0;
        let key = read_varint(prim, &mut ppos);
        assert_eq!(
            key >> 3,
            14,
            "Fraction must use Primitive.fraction_value = 14"
        );
        assert_eq!(key & 0x7, 0, "Fraction must use varint wire type 0");
        assert_eq!(read_varint(prim, &mut ppos), 0x2000);
    }
}
