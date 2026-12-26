use super::super::protocol::chunk_stream::ResourceValueType;
use super::super::protocol::chunks::{
    AndroidChunk, TypedResourceValue, XmlAttributeRecord, XmlCdataRecord, XmlEndElementHeader,
    XmlNamespaceRecord, XmlNodeHeader, XmlStartElementHeader,
};
use super::super::protocol::string_pool::StringPoolBuilder;
use super::super::resources::symbol_catalog::{ResourceIdentifierReference, ResourceSymbols};
use super::super::resources::table_compiler::{compile_resources, ResourceCatalogTable};
use super::typed_values::{compile_attr_value, Strictness};
use anyhow::{bail, Result};
use std::collections::{BTreeMap, HashMap};

pub const ANDROID_RES_NAMESPACE: &str = "http://schemas.android.com/apk/res/android";
pub const AUTO_RES_NAMESPACE: &str = "http://schemas.android.com/apk/res-auto";
pub const LEGACY_RES_NAMESPACE_PREFIX: &str = "http://schemas.android.com/apk/res/";
pub(crate) const MAX_XML_ELEMENT_DEPTH: usize = 128;

/// Returns `true` for app/library custom attribute namespaces: `res-auto` or legacy `apk/res/<pkg>`.
pub fn is_app_res_namespace(uri: &str) -> bool {
    uri == AUTO_RES_NAMESPACE
        || (uri != ANDROID_RES_NAMESPACE && uri.starts_with(LEGACY_RES_NAMESPACE_PREFIX))
}

#[derive(Clone, Debug, Default)]
pub struct TagName {
    pub name: String,
    pub namespace: Option<String>,
}

impl TagName {
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn namespace(&self) -> Option<&str> {
        self.namespace.as_deref()
    }
}

#[derive(Clone, Debug)]
pub struct XmlNamespace {
    pub prefix: Option<String>,
    pub uri: String,
}

impl XmlNamespace {
    pub fn name(&self) -> Option<&str> {
        self.prefix.as_deref()
    }
    pub fn uri(&self) -> &str {
        &self.uri
    }
}

/// Extracts `(ns_decls, raw_attrs)` from a `quick_xml` start element.
/// `ns_decls` holds `(Some(prefix) | None, uri)`; `raw_attrs` holds `(Some(prefix) | None, local, value)`.
#[allow(clippy::type_complexity)]
pub(crate) fn extract_xml_attr_events(
    e: &quick_xml::events::BytesStart<'_>,
) -> Result<(
    Vec<(Option<String>, String)>,
    Vec<(Option<String>, String, String)>,
)> {
    let mut ns_decls = Vec::new();
    let mut raw_attrs = Vec::new();
    for attr in e.attributes() {
        let attr = attr?;
        let key = attr.key.into_inner();
        let val = attr
            .normalized_value(quick_xml::XmlVersion::Implicit1_0)?
            .into_owned();
        if let Some(prefix) = key.strip_prefix("xmlns:") {
            ns_decls.push((Some(prefix.to_string()), val));
        } else if key == "xmlns" {
            ns_decls.push((None, val));
        } else {
            let (prefix, local) = match key.split_once(':') {
                Some((p, l)) => (Some(p.to_string()), l.to_string()),
                None => (None, key.to_string()),
            };
            raw_attrs.push((prefix, local, val));
        }
    }
    Ok((ns_decls, raw_attrs))
}

#[derive(Clone, Debug)]
pub struct XmlAttribute {
    pub name: String,
    pub value: String,
    pub namespace: Option<String>,
}

impl XmlAttribute {
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn value(&self) -> &str {
        &self.value
    }
    pub fn namespace(&self) -> Option<&str> {
        self.namespace.as_deref()
    }
}

#[derive(Clone, Debug)]
pub enum XmlChild {
    Element(XmlElement),
    Text(String),
}

#[derive(Clone, Debug, Default)]
pub struct XmlElement {
    pub tag_name: TagName,
    pub namespaces: Vec<XmlNamespace>,
    pub attributes: Vec<XmlAttribute>,
    pub children: Vec<XmlChild>,
}

impl XmlElement {
    pub fn tag_name(&self) -> &TagName {
        &self.tag_name
    }
    pub fn namespaces(&self) -> &[XmlNamespace] {
        &self.namespaces
    }
    pub fn attributes(&self) -> &[XmlAttribute] {
        &self.attributes
    }
    pub fn children(&self) -> &[XmlChild] {
        &self.children
    }

    pub fn parse(xml: &str) -> Result<Self> {
        use quick_xml::events::Event;
        use quick_xml::reader::Reader;

        let mut reader = Reader::from_str(xml);
        reader.config_mut().trim_text(true);

        let mut stack: Vec<XmlElement> = Vec::new();
        let mut ns_stack: Vec<Vec<XmlNamespace>> = Vec::new();
        let mut root: Option<XmlElement> = None;
        let mut buf = Vec::new();

        let resolve_ns = |prefix: Option<&str>, ns_stack: &[Vec<XmlNamespace>]| -> Option<String> {
            for frame in ns_stack.iter().rev() {
                for ns in frame.iter().rev() {
                    if ns.prefix.as_deref() == prefix {
                        return Some(ns.uri.clone());
                    }
                }
            }
            None
        };

        loop {
            match reader.read_event_into(&mut buf)? {
                Event::Start(ref e) => {
                    anyhow::ensure!(
                        stack.len() < MAX_XML_ELEMENT_DEPTH,
                        "XML element nesting depth exceeded limit ({MAX_XML_ELEMENT_DEPTH})"
                    );
                    let (elem, ns_frame) = Self::parse_start_event(e, &ns_stack, &resolve_ns)?;
                    ns_stack.push(ns_frame);
                    stack.push(elem);
                }
                Event::Empty(ref e) => {
                    anyhow::ensure!(
                        stack.len() < MAX_XML_ELEMENT_DEPTH,
                        "XML element nesting depth exceeded limit ({MAX_XML_ELEMENT_DEPTH})"
                    );
                    let (elem, _) = Self::parse_start_event(e, &ns_stack, &resolve_ns)?;
                    if let Some(parent) = stack.last_mut() {
                        parent.children.push(XmlChild::Element(elem));
                    } else {
                        root = Some(elem);
                    }
                }
                Event::Text(ref t) => {
                    let text = t.xml10_content().into_owned();
                    if !text.is_empty() {
                        if let Some(parent) = stack.last_mut() {
                            if let Some(XmlChild::Text(prev)) = parent.children.last_mut() {
                                prev.push_str(&text);
                            } else {
                                parent.children.push(XmlChild::Text(text));
                            }
                        }
                    }
                }
                Event::GeneralRef(ref r) => {
                    let resolved = if let Some(ch) = r.resolve_char_ref()? {
                        Some(ch.to_string())
                    } else {
                        quick_xml::escape::resolve_predefined_entity(r).map(str::to_string)
                    };
                    if let Some(text) = resolved {
                        if let Some(parent) = stack.last_mut() {
                            if let Some(XmlChild::Text(prev)) = parent.children.last_mut() {
                                prev.push_str(&text);
                            } else {
                                parent.children.push(XmlChild::Text(text));
                            }
                        }
                    }
                }
                Event::CData(ref c) => {
                    let text = c.as_ref().to_string();
                    if !text.is_empty() {
                        if let Some(parent) = stack.last_mut() {
                            parent.children.push(XmlChild::Text(text));
                        }
                    }
                }
                Event::End(_) => {
                    ns_stack.pop();
                    if let Some(elem) = stack.pop() {
                        if let Some(parent) = stack.last_mut() {
                            parent.children.push(XmlChild::Element(elem));
                        } else {
                            root = Some(elem);
                        }
                    }
                }
                Event::Eof => break,
                _ => {}
            }
            buf.clear();
        }

        root.ok_or_else(|| anyhow::anyhow!("Empty or invalid XML document"))
    }

    fn parse_start_event<F>(
        e: &quick_xml::events::BytesStart<'_>,
        ns_stack: &[Vec<XmlNamespace>],
        resolve_ns: &F,
    ) -> Result<(XmlElement, Vec<XmlNamespace>)>
    where
        F: Fn(Option<&str>, &[Vec<XmlNamespace>]) -> Option<String>,
    {
        let (ns_decls, raw_attrs) = extract_xml_attr_events(e)?;
        let namespaces: Vec<XmlNamespace> = ns_decls
            .into_iter()
            .map(|(prefix, uri)| XmlNamespace { prefix, uri })
            .collect();

        let resolve_with_current = |prefix: Option<&str>| -> Option<String> {
            for ns in namespaces.iter().rev() {
                if ns.prefix.as_deref() == prefix {
                    return Some(ns.uri.clone());
                }
            }
            resolve_ns(prefix, ns_stack)
        };

        let raw_tag = e.name().into_inner();
        let (tag_prefix, tag_local) = match raw_tag.split_once(':') {
            Some((p, l)) => (Some(p), l),
            None => (None, raw_tag),
        };
        let tag_namespace = resolve_with_current(tag_prefix);

        let mut attributes = Vec::with_capacity(raw_attrs.len());
        for (attr_prefix, name, value) in raw_attrs {
            let namespace = match attr_prefix.as_deref() {
                Some(p) => resolve_with_current(Some(p)),
                None => None,
            };
            attributes.push(XmlAttribute {
                name,
                value,
                namespace,
            });
        }

        let elem = XmlElement {
            tag_name: TagName {
                name: tag_local.to_string(),
                namespace: tag_namespace,
            },
            namespaces: namespaces.clone(),
            attributes,
            children: Vec::new(),
        };

        Ok((elem, namespaces))
    }
}

pub fn compile_manifest(
    manifest: &super::manifest_dom::AndroidXmlManifestDescriptor,
) -> Result<Vec<u8>> {
    let xml = manifest.to_xml_string()?;
    let mut table = ResourceCatalogTable::default();
    let pkg = manifest.package.as_deref().unwrap_or("app");
    let icon_name = manifest
        .application
        .icon
        .as_deref()
        .and_then(|s| s.strip_prefix("@mipmap/"));
    let theme_name = manifest
        .application
        .theme
        .as_deref()
        .and_then(|s| s.strip_prefix("@style/"));
    if icon_name.is_some() || theme_name.is_some() {
        let arsc = compile_resources(pkg, icon_name, theme_name, None)?;
        table.import_chunk(&arsc);
    }
    let chunk = compile_xml_with_options(&xml, &table, None, Strictness::Permissive)?;
    let mut out = Vec::new();
    chunk.write(&mut out)?;
    Ok(out)
}

pub fn compile_xml(xml: &str, table: &ResourceCatalogTable) -> Result<AndroidChunk> {
    compile_xml_with_options(xml, table, None, Strictness::Permissive)
}

pub fn compile_xml_with_symbols(
    xml: &str,
    table: &ResourceCatalogTable,
    symbols: Option<&ResourceSymbols>,
) -> Result<AndroidChunk> {
    compile_xml_with_options(xml, table, symbols, Strictness::Strict)
}

pub fn compile_xml_with_options(
    xml: &str,
    table: &ResourceCatalogTable,
    symbols: Option<&ResourceSymbols>,
    strictness: Strictness,
) -> Result<AndroidChunk> {
    let root = XmlElement::parse(xml)?;

    // Pass 1: Collect unique (namespace_uri, local_name) -> res_id for all resource-backed
    // attributes in ascending `res_id` order.
    // In AXML, Android's ResXMLTree indexes `mResMap[name_string_index]`, so resource-backed
    // attributes MUST live at indices `0..N-1` (via `intern_resource_attr`), keeping a 1-to-1
    // binding even when two distinct resource IDs share the same local name (`android:name`
    // and `app:name`).
    let mut resolved_attr_ids: HashMap<(String, String), u32> = HashMap::new();
    let mut by_res_id: BTreeMap<u32, String> = BTreeMap::new();
    collect_resource_attributes(
        &root,
        table,
        symbols,
        strictness,
        &mut resolved_attr_ids,
        &mut by_res_id,
    )?;

    let mut pool = StringPoolBuilder::new_utf8();
    let mut attr_res_map = Vec::with_capacity(by_res_id.len());
    for (&res_id, local_name) in &by_res_id {
        let idx = pool.intern_resource_attr(res_id, local_name);
        debug_assert_eq!(idx as usize, attr_res_map.len());
        attr_res_map.push(res_id);
    }

    // Pass 2: Intern all non-resource strings into indices >= N via `intern_general`.
    index_non_resource_strings(&root, &resolved_attr_ids, &mut pool);

    let mut body_chunks = Vec::new();
    compile_node(
        &root,
        &mut pool,
        &attr_res_map,
        &resolved_attr_ids,
        &mut body_chunks,
        table,
        symbols,
        strictness,
    )?;

    let mut chunks = Vec::with_capacity(2 + body_chunks.len());
    chunks.push(AndroidChunk::StringPool(
        pool.strings().to_vec(),
        Vec::new(),
    ));
    chunks.push(AndroidChunk::XmlResourceMap(attr_res_map));
    chunks.extend(body_chunks);

    Ok(AndroidChunk::Xml(chunks))
}

fn collect_resource_attributes(
    node: &XmlElement,
    table: &ResourceCatalogTable,
    symbols: Option<&ResourceSymbols>,
    strictness: Strictness,
    resolved: &mut HashMap<(String, String), u32>,
    by_res_id: &mut BTreeMap<u32, String>,
) -> Result<()> {
    for attr in node.attributes() {
        let Some(ns_uri) = attr.namespace() else {
            continue;
        };
        let name = attr.name();
        let is_android = ns_uri == ANDROID_RES_NAMESPACE;
        let is_auto = is_app_res_namespace(ns_uri);
        if !is_android && !is_auto {
            continue;
        }

        let key = (ns_uri.to_string(), name.to_string());
        if resolved.contains_key(&key) {
            continue;
        }

        let res_id = if is_android {
            if let Ok(id) = table.lookup_attribute_id(name) {
                Some(id)
            } else {
                bail!(
                    "Unknown Android framework attribute `android:{name}`; \
                     regenerate framework_ids_gen.rs from a newer android.jar or provide android.jar"
                );
            }
        } else {
            let found = symbols.and_then(|s| s.get_attribute_id(name)).or_else(|| {
                table
                    .entry_by_ref(ResourceIdentifierReference {
                        package: None,
                        ty: "attr",
                        name,
                    })
                    .ok()
                    .map(|e| u32::from(e.id()))
            });
            match (found, strictness) {
                (Some(id), _) => Some(id),
                (None, Strictness::Strict) => {
                    bail!(
                        "Unresolved custom attribute `app:{name}` in `{AUTO_RES_NAMESPACE}`: \
                         attribute ID was not found in ResourceSymbols or ResourceCatalogTable"
                    );
                }
                (None, Strictness::Permissive) => None,
            }
        };

        if let Some(id) = res_id {
            resolved.insert(key, id);
            by_res_id.entry(id).or_insert_with(|| name.to_string());
        }
    }

    for child in node.children() {
        if let XmlChild::Element(elem) = child {
            collect_resource_attributes(elem, table, symbols, strictness, resolved, by_res_id)?;
        }
    }
    Ok(())
}

fn index_non_resource_strings(
    node: &XmlElement,
    resolved_attr_ids: &HashMap<(String, String), u32>,
    pool: &mut StringPoolBuilder,
) {
    if let Some(ns) = node.tag_name().namespace() {
        pool.intern_general(ns);
    }
    pool.intern_general(node.tag_name().name());

    for ns in node.namespaces() {
        if let Some(prefix) = ns.name() {
            pool.intern_general(prefix);
        }
        pool.intern_general(ns.uri());
    }

    for attr in node.attributes() {
        if let Some(ns) = attr.namespace() {
            pool.intern_general(ns);
        }
        let is_resource_attr = attr.namespace().is_some_and(|ns| {
            resolved_attr_ids.contains_key(&(ns.to_string(), attr.name().to_string()))
        });
        if !is_resource_attr {
            pool.intern_general(attr.name());
        }
        // Do not pre-intern `attr.value()` here: typed non-string attributes emit
        // `raw_string_index = -1` (Invariant 16), while string-typed attributes intern
        // their value on demand in `CompiledAttrValue::to_typed_resource_value`.
    }

    for child in node.children() {
        match child {
            XmlChild::Element(elem) => index_non_resource_strings(elem, resolved_attr_ids, pool),
            XmlChild::Text(text) => {
                pool.intern_general(text);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn compile_node(
    node: &XmlElement,
    pool: &mut StringPoolBuilder,
    res_map: &[u32],
    resolved_attr_ids: &HashMap<(String, String), u32>,
    chunks: &mut Vec<AndroidChunk>,
    table: &ResourceCatalogTable,
    symbols: Option<&ResourceSymbols>,
    strictness: Strictness,
) -> Result<()> {
    for ns in node.namespaces() {
        let prefix_id = ns
            .name()
            .map(|p| pool.intern_general(p) as i32)
            .unwrap_or(-1);
        let uri_id = pool.intern_general(ns.uri()) as i32;
        chunks.push(AndroidChunk::XmlStartNamespace(
            XmlNodeHeader::default(),
            XmlNamespaceRecord {
                prefix_string_index: prefix_id,
                uri_string_index: uri_id,
            },
        ));
    }

    let ns_id = node
        .tag_name()
        .namespace()
        .map(|ns| pool.intern_general(ns) as i32)
        .unwrap_or(-1);
    let name_id = pool.intern_general(node.tag_name().name()) as i32;

    let mut compiled_attrs = Vec::with_capacity(node.attributes().len());
    for attr in node.attributes() {
        let attr_ns = attr
            .namespace()
            .map(|ns| pool.intern_general(ns) as i32)
            .unwrap_or(-1);

        let attr_name = if let Some(res_id) = attr.namespace().and_then(|ns| {
            resolved_attr_ids
                .get(&(ns.to_string(), attr.name().to_string()))
                .copied()
        }) {
            pool.intern_resource_attr(res_id, attr.name()) as i32
        } else {
            pool.intern_general(attr.name()) as i32
        };

        let compiled_val =
            compile_attr_value(attr.name(), attr.value(), table, symbols, strictness)?;
        let typed_val = compiled_val.to_typed_resource_value(pool);

        let raw_val = if typed_val.data_type_tag == ResourceValueType::String as u8 {
            typed_val.data_payload as i32
        } else {
            -1
        };

        compiled_attrs.push(XmlAttributeRecord {
            namespace_uri_index: attr_ns,
            attribute_name_index: attr_name,
            raw_string_index: raw_val,
            typed_value_entry: typed_val,
        });
    }

    // Android runtime (libs/androidfw BackTrackingAttributeFinder) requires attributes
    // within each element to be sorted by resource ID (ascending). Non-resource attributes
    // follow at the end sorted by attribute name string index.
    compiled_attrs.sort_by_key(|attr| {
        let idx = attr.attribute_name_index as usize;
        if idx < res_map.len() {
            (0u8, res_map[idx])
        } else {
            (1u8, attr.attribute_name_index as u32)
        }
    });

    let mut id_index = 0u16;
    let mut class_index = 0u16;
    let mut style_index = 0u16;
    for (i, attr) in compiled_attrs.iter().enumerate() {
        if attr.namespace_uri_index != -1 {
            continue;
        }
        let name = &pool.strings()[attr.attribute_name_index as usize];
        if name == "id" {
            id_index = i as u16 + 1;
        } else if name == "class" {
            class_index = i as u16 + 1;
        } else if name == "style" {
            style_index = i as u16 + 1;
        }
    }

    let start_elem = XmlStartElementHeader {
        namespace_uri_index: ns_id,
        element_name_index: name_id,
        attr_byte_offset: 20,
        attr_record_size: 20,
        attr_record_count: compiled_attrs.len() as u16,
        id_attribute_index: id_index,
        class_attribute_index: class_index,
        style_attribute_index: style_index,
    };

    chunks.push(AndroidChunk::XmlStartElement(
        XmlNodeHeader::default(),
        start_elem,
        compiled_attrs,
    ));

    for child in node.children() {
        match child {
            XmlChild::Element(elem) => compile_node(
                elem,
                pool,
                res_map,
                resolved_attr_ids,
                chunks,
                table,
                symbols,
                strictness,
            )?,
            XmlChild::Text(text) => {
                let data_idx = pool.intern_general(text) as i32;
                chunks.push(AndroidChunk::XmlCdata(
                    XmlNodeHeader::default(),
                    XmlCdataRecord {
                        data_string_index: data_idx,
                        typed_data: TypedResourceValue::new(ResourceValueType::Null, 0),
                    },
                ));
            }
        }
    }

    let end_elem = XmlEndElementHeader {
        namespace_uri_index: ns_id,
        element_name_index: name_id,
    };

    chunks.push(AndroidChunk::XmlEndElement(
        XmlNodeHeader::default(),
        end_elem,
    ));

    // Close namespace scopes in strict LIFO reverse order.
    for ns in node.namespaces().iter().rev() {
        let prefix_id = ns
            .name()
            .map(|p| pool.intern_general(p) as i32)
            .unwrap_or(-1);
        let uri_id = pool.intern_general(ns.uri()) as i32;
        chunks.push(AndroidChunk::XmlEndNamespace(
            XmlNodeHeader::default(),
            XmlNamespaceRecord {
                prefix_string_index: prefix_id,
                uri_string_index: uri_id,
            },
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_typed_non_string_attributes_not_interned_in_string_pool() -> Result<()> {
        let xml = r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android"
            package="com.example.l11"
            android:versionCode="42"
            android:versionName="1.0.0">
            <application android:label="UniqueLabelL11" android:debuggable="true" />
        </manifest>"#;

        let table = ResourceCatalogTable::default();
        let chunk = compile_xml(xml, &table)?;
        let AndroidChunk::Xml(chunks) = chunk else {
            anyhow::bail!("expected Xml root chunk");
        };
        let AndroidChunk::StringPool(strings, _) = &chunks[0] else {
            anyhow::bail!("expected StringPool as first Xml child");
        };

        assert!(strings.iter().any(|s| s == "UniqueLabelL11"));
        assert!(strings.iter().any(|s| s == "1.0.0"));
        assert!(
            !strings.iter().any(|s| s == "42"),
            "typed integer attribute value '42' must not be interned in AXML string pool"
        );
        assert!(
            !strings.iter().any(|s| s == "true"),
            "typed boolean attribute value 'true' must not be interned in AXML string pool"
        );

        for c in &chunks {
            if let AndroidChunk::XmlStartElement(_, _, attrs) = c {
                for attr in attrs {
                    if attr.typed_value_entry.data_type_tag == ResourceValueType::String as u8 {
                        assert!(attr.raw_string_index >= 0);
                    } else {
                        assert_eq!(attr.raw_string_index, -1);
                    }
                }
            }
        }
        Ok(())
    }

    #[test]
    fn test_xml_element_parse_rejects_excessive_nesting_depth() {
        let mut xml = String::new();
        for _ in 0..200 {
            xml.push_str("<a xmlns:x=\"http://example.com/x\">");
        }
        for _ in 0..200 {
            xml.push_str("</a>");
        }
        let err = XmlElement::parse(&xml)
            .expect_err("200-level deeply nested XML must be rejected without stack overflow");
        assert!(
            err.to_string().contains("nesting depth"),
            "unexpected error: {err}"
        );
    }
}
