use crate::manifest::axml_encoder::MAX_XML_ELEMENT_DEPTH;
use crate::manifest::typed_values::CompiledAttrValue;
use crate::resources::config_qualifier::ResourceConfig;
use anyhow::{Context, Result};
use quick_xml::events::{BytesStart, Event};
use quick_xml::Reader;
use std::collections::BTreeMap;
use std::path::Path;

/// AOSP `ResTable_map` attribute format bitmask constants (`ATTR_TYPE = 0x01000000`).
pub use super::aapt_attr::*;
pub use super::ir::*;

impl ResourceTableIr {
    /// Parses all `res/values*/**/*.xml` and file resources across a list of `(package_name, res_dir)`
    /// roots in strict overlay precedence order (topological AAR leaves first, direct AARs next,
    /// application `res/` last so later entries win on identical `(type, name, ResourceConfig)`).
    pub fn parse_res_dirs<P: AsRef<Path>>(pkg_res_dirs: &[(String, P)]) -> Result<Self> {
        crate::resources::tree_ir::ResourceTreeIr::collect_pkg_res_dirs(pkg_res_dirs)?
            .to_resource_table_ir()
    }

    /// Two-pass parser for a batch of `(package_name, ResourceConfig, xml_content)` inputs.
    pub fn parse_values_xml_batch(
        &mut self,
        inputs: &[(String, ResourceConfig, String)],
    ) -> Result<()> {
        let mut macros: BTreeMap<String, String> = BTreeMap::new();

        // Pass 1: Discover `<macro>`, `<attr>`, `<declare-styleable>`, and `<public>` across all inputs.
        for (pkg_name, _config, xml) in inputs {
            self.pass1_discover(pkg_name, xml, &mut macros)?;
        }

        // Register all discovered non-framework attrs into `entries["attr"]`
        let default_cfg = ResourceConfig::default();
        for (attr_name, attr_def) in self.attrs.clone() {
            self.insert_entry(
                "attr",
                attr_name,
                default_cfg.clone(),
                ResourceValueIr::Attr(attr_def),
            );
        }

        // Pass 2: Expand macros and compile all resource values into `self.entries`.
        for (_pkg_name, config, xml) in inputs {
            self.pass2_compile(config, xml, &macros)?;
        }

        Ok(())
    }

    fn pass1_discover(
        &mut self,
        pkg_name: &str,
        xml: &str,
        macros: &mut BTreeMap<String, String>,
    ) -> Result<()> {
        let mut reader = Reader::from_str(xml);
        reader.config_mut().trim_text(false);
        let mut buf = Vec::new();

        let mut in_macro: Option<(String, String)> = None;
        let mut in_styleable: Option<(String, Vec<String>)> = None;
        let mut active_attr: Option<(String, AttrDefIr)> = None;
        let mut elem_depth: usize = 0;

        loop {
            match reader.read_event_into(&mut buf)? {
                Event::Start(ref e) => {
                    anyhow::ensure!(
                        elem_depth < MAX_XML_ELEMENT_DEPTH,
                        "Values XML element nesting depth exceeded limit ({MAX_XML_ELEMENT_DEPTH})"
                    );
                    elem_depth += 1;
                    let raw_name = e.name();
                    let tag = local_tag_name(raw_name.as_ref());
                    match tag {
                        "macro" => {
                            if let Some(name) = get_attr(e, "name")? {
                                in_macro = Some((name, String::new()));
                            }
                        }
                        "declare-styleable" => {
                            if let Some(name) = get_attr(e, "name")? {
                                in_styleable = Some((name, Vec::new()));
                            }
                        }
                        "attr" => {
                            if let Some(name) = get_attr(e, "name")? {
                                if let Some((_, ref mut members)) = in_styleable {
                                    members.push(name.clone());
                                }
                                if !name.starts_with("android:") {
                                    let fmt = parse_attr_format(get_attr(e, "format")?.as_deref());
                                    active_attr = Some((
                                        name,
                                        AttrDefIr {
                                            formats: fmt,
                                            symbols: BTreeMap::new(),
                                        },
                                    ));
                                }
                            }
                        }
                        "enum" | "flag" => {
                            if let Some((_, ref mut def)) = active_attr {
                                if tag == "enum" {
                                    def.formats |= ATTR_FORMAT_ENUM;
                                } else {
                                    def.formats |= ATTR_FORMAT_FLAG;
                                }
                                if let (Some(sym_name), Some(val_str)) =
                                    (get_attr(e, "name")?, get_attr(e, "value")?)
                                {
                                    if let Some(v) = parse_int_or_hex(&val_str) {
                                        def.symbols.insert(sym_name.clone(), v);
                                        self.insert_entry(
                                            "id",
                                            sym_name,
                                            ResourceConfig::default(),
                                            ResourceValueIr::Scalar(CompiledAttrValue::IntBoolean(
                                                false,
                                            )),
                                        );
                                    }
                                }
                            }
                        }
                        "public" => {
                            self.record_public_pin(e)?;
                        }
                        _ => {}
                    }
                }
                Event::Empty(ref e) => {
                    anyhow::ensure!(
                        elem_depth < MAX_XML_ELEMENT_DEPTH,
                        "Values XML element nesting depth exceeded limit ({MAX_XML_ELEMENT_DEPTH})"
                    );
                    let raw_name = e.name();
                    let tag = local_tag_name(raw_name.as_ref());
                    match tag {
                        "macro" => {
                            if let Some(name) = get_attr(e, "name")? {
                                macros.insert(name, String::new());
                            }
                        }
                        "attr" => {
                            if let Some(name) = get_attr(e, "name")? {
                                if let Some((_, ref mut members)) = in_styleable {
                                    members.push(name.clone());
                                }
                                if !name.starts_with("android:") {
                                    let fmt = parse_attr_format(get_attr(e, "format")?.as_deref());
                                    self.merge_attr_def(
                                        name,
                                        AttrDefIr {
                                            formats: fmt,
                                            symbols: BTreeMap::new(),
                                        },
                                    );
                                }
                            }
                        }
                        "enum" | "flag" => {
                            if let Some((_, ref mut def)) = active_attr {
                                if tag == "enum" {
                                    def.formats |= ATTR_FORMAT_ENUM;
                                } else {
                                    def.formats |= ATTR_FORMAT_FLAG;
                                }
                                if let (Some(sym_name), Some(val_str)) =
                                    (get_attr(e, "name")?, get_attr(e, "value")?)
                                {
                                    if let Some(v) = parse_int_or_hex(&val_str) {
                                        def.symbols.insert(sym_name.clone(), v);
                                        self.insert_entry(
                                            "id",
                                            sym_name,
                                            ResourceConfig::default(),
                                            ResourceValueIr::Scalar(CompiledAttrValue::IntBoolean(
                                                false,
                                            )),
                                        );
                                    }
                                }
                            }
                        }
                        "declare-styleable" => {
                            if let Some(name) = get_attr(e, "name")? {
                                self.styleables
                                    .entry((pkg_name.to_string(), name))
                                    .or_default();
                            }
                        }
                        "public" => {
                            self.record_public_pin(e)?;
                        }
                        "eat-comment" | "skip" => {}
                        _ => {}
                    }
                }
                Event::Text(ref t) => {
                    if let Some((_, ref mut body)) = in_macro {
                        body.push_str(&t.xml10_content());
                    }
                }
                Event::GeneralRef(ref r) => {
                    if let Some((_, ref mut body)) = in_macro {
                        if let Some(ch) = r.resolve_char_ref()? {
                            body.push(ch);
                        } else if let Some(ent) = quick_xml::escape::resolve_predefined_entity(r) {
                            body.push_str(ent);
                        }
                    }
                }
                Event::CData(ref c) => {
                    if let Some((_, ref mut body)) = in_macro {
                        body.push_str(c.as_ref());
                    }
                }
                Event::End(ref e) => {
                    elem_depth = elem_depth.saturating_sub(1);
                    let raw_name = e.name();
                    let tag = local_tag_name(raw_name.as_ref());
                    match tag {
                        "macro" => {
                            if let Some((name, body)) = in_macro.take() {
                                macros.insert(name, body.trim().to_string());
                            }
                        }
                        "attr" => {
                            if let Some((name, def)) = active_attr.take() {
                                self.merge_attr_def(name, def);
                            }
                        }
                        "declare-styleable" => {
                            if let Some((name, members)) = in_styleable.take() {
                                let entry = self
                                    .styleables
                                    .entry((pkg_name.to_string(), name))
                                    .or_default();
                                for m in members {
                                    if !entry.contains(&m) {
                                        entry.push(m);
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
                Event::Eof => break,
                _ => {}
            }
            buf.clear();
        }
        Ok(())
    }

    fn merge_attr_def(&mut self, name: String, incoming: AttrDefIr) {
        let entry = self.attrs.entry(name).or_insert_with(|| AttrDefIr {
            formats: ATTR_FORMAT_ANY,
            symbols: BTreeMap::new(),
        });
        if incoming.formats != 0 && incoming.formats != ATTR_FORMAT_ANY {
            if entry.formats == ATTR_FORMAT_ANY || entry.formats == 0 {
                entry.formats = incoming.formats;
            } else {
                entry.formats |= incoming.formats;
            }
        }
        for (k, v) in incoming.symbols {
            entry.symbols.insert(k, v);
        }
    }

    fn record_public_pin(&mut self, e: &BytesStart<'_>) -> Result<()> {
        if let (Some(ty), Some(name), Some(id_str)) = (
            get_attr(e, "type")?,
            get_attr(e, "name")?,
            get_attr(e, "id")?,
        ) {
            if let Some(hex) = id_str
                .strip_prefix("0x")
                .or_else(|| id_str.strip_prefix("0X"))
            {
                if let Ok(id) = u32::from_str_radix(hex, 16) {
                    if (id >> 24) == 0x7f {
                        self.public_pins.insert((ty, name), id);
                    }
                }
            }
        }
        Ok(())
    }

    fn pass2_compile(
        &mut self,
        config: &ResourceConfig,
        xml: &str,
        macros: &BTreeMap<String, String>,
    ) -> Result<()> {
        let mut reader = Reader::from_str(xml);
        reader.config_mut().trim_text(false);
        let mut buf = Vec::new();

        enum ActiveElem {
            Scalar {
                res_type: String,
                name: String,
                format: Option<String>,
                text: String,
                depth: usize,
            },
            Style {
                name: String,
                parent: Option<String>,
                items: BTreeMap<String, String>,
                current_item: Option<(String, String)>,
            },
            Plurals {
                name: String,
                items: BTreeMap<u32, String>,
                current_item: Option<(u32, String)>,
                item_depth: usize,
            },
            Array {
                res_type: String,
                name: String,
                is_integer: bool,
                is_string: bool,
                items: Vec<CompiledAttrValue>,
                current_item: Option<String>,
                item_depth: usize,
            },
            Skip {
                depth: usize,
            },
        }

        let mut active: Option<ActiveElem> = None;
        let mut elem_depth: usize = 0;

        loop {
            match reader.read_event_into(&mut buf)? {
                Event::Start(ref e) => {
                    anyhow::ensure!(
                        elem_depth < MAX_XML_ELEMENT_DEPTH,
                        "Values XML element nesting depth exceeded limit ({MAX_XML_ELEMENT_DEPTH})"
                    );
                    elem_depth += 1;
                    let raw_name = e.name();
                    let tag = local_tag_name(raw_name.as_ref());
                    match &mut active {
                        None => match tag {
                            "resources" => {}
                            "macro" | "declare-styleable" | "attr" | "eat-comment" | "skip"
                            | "public" => {
                                active = Some(ActiveElem::Skip { depth: 1 });
                            }
                            "string" | "color" | "dimen" | "bool" | "integer" | "fraction" => {
                                if let Some(name) = get_attr(e, "name")? {
                                    active = Some(ActiveElem::Scalar {
                                        res_type: tag.to_string(),
                                        name,
                                        format: get_attr(e, "format")?,
                                        text: String::new(),
                                        depth: 1,
                                    });
                                } else {
                                    active = Some(ActiveElem::Skip { depth: 1 });
                                }
                            }
                            "item" => {
                                if let Some(name) = get_attr(e, "name")? {
                                    let explicit_format = get_attr(e, "format")?;
                                    let res_type = match get_attr(e, "type")? {
                                        Some(t) => t,
                                        None => match explicit_format.as_deref() {
                                            Some("float") | Some("dimension") => "dimen".into(),
                                            Some("color") => "color".into(),
                                            Some("boolean") => "bool".into(),
                                            Some("integer") => "integer".into(),
                                            Some("fraction") => "fraction".into(),
                                            Some("string") => "string".into(),
                                            _ => "id".into(),
                                        },
                                    };
                                    active = Some(ActiveElem::Scalar {
                                        res_type,
                                        name,
                                        format: explicit_format,
                                        text: String::new(),
                                        depth: 1,
                                    });
                                } else {
                                    active = Some(ActiveElem::Skip { depth: 1 });
                                }
                            }
                            "style" => {
                                if let Some(name) = get_attr(e, "name")? {
                                    let parent = get_attr(e, "parent")?;
                                    active = Some(ActiveElem::Style {
                                        name,
                                        parent,
                                        items: BTreeMap::new(),
                                        current_item: None,
                                    });
                                } else {
                                    active = Some(ActiveElem::Skip { depth: 1 });
                                }
                            }
                            "plurals" => {
                                if let Some(name) = get_attr(e, "name")? {
                                    active = Some(ActiveElem::Plurals {
                                        name,
                                        items: BTreeMap::new(),
                                        current_item: None,
                                        item_depth: 0,
                                    });
                                } else {
                                    active = Some(ActiveElem::Skip { depth: 1 });
                                }
                            }
                            "string-array" | "integer-array" | "array" => {
                                if let Some(name) = get_attr(e, "name")? {
                                    active = Some(ActiveElem::Array {
                                        res_type: "array".to_string(),
                                        name,
                                        is_integer: tag == "integer-array",
                                        is_string: tag == "string-array",
                                        items: Vec::new(),
                                        current_item: None,
                                        item_depth: 0,
                                    });
                                } else {
                                    active = Some(ActiveElem::Skip { depth: 1 });
                                }
                            }
                            _ => {
                                active = Some(ActiveElem::Skip { depth: 1 });
                            }
                        },
                        Some(ActiveElem::Skip { depth }) => {
                            *depth += 1;
                        }
                        Some(ActiveElem::Scalar { depth, .. }) => {
                            // Nested spans such as `<xliff:g>`, `<b>`, `<i>`, `<u>` are flattened.
                            *depth += 1;
                        }
                        Some(ActiveElem::Style { current_item, .. }) => {
                            if tag == "item" {
                                if let Some(attr_name) = get_attr(e, "name")? {
                                    *current_item = Some((attr_name, String::new()));
                                }
                            }
                        }
                        Some(ActiveElem::Plurals {
                            current_item,
                            item_depth,
                            ..
                        }) => {
                            if *item_depth == 0 && tag == "item" {
                                if let Some(q) =
                                    get_attr(e, "quantity")?.and_then(|s| plural_quantity_id(&s))
                                {
                                    *current_item = Some((q, String::new()));
                                    *item_depth = 1;
                                }
                            } else if *item_depth > 0 {
                                *item_depth += 1;
                            }
                        }
                        Some(ActiveElem::Array {
                            current_item,
                            item_depth,
                            ..
                        }) => {
                            if *item_depth == 0 && tag == "item" {
                                *current_item = Some(String::new());
                                *item_depth = 1;
                            } else if *item_depth > 0 {
                                *item_depth += 1;
                            }
                        }
                    }
                }
                Event::Empty(ref e) => {
                    anyhow::ensure!(
                        elem_depth < MAX_XML_ELEMENT_DEPTH,
                        "Values XML element nesting depth exceeded limit ({MAX_XML_ELEMENT_DEPTH})"
                    );
                    let raw_name = e.name();
                    let tag = local_tag_name(raw_name.as_ref());
                    if active.is_none() {
                        match tag {
                            "item" => {
                                if let Some(name) = get_attr(e, "name")? {
                                    let res_type =
                                        get_attr(e, "type")?.unwrap_or_else(|| "id".to_string());
                                    if res_type == "id" {
                                        self.insert_entry(
                                            "id",
                                            name,
                                            config.clone(),
                                            ResourceValueIr::Scalar(CompiledAttrValue::IntBoolean(
                                                false,
                                            )),
                                        );
                                    }
                                }
                            }
                            "style" => {
                                if let Some(name) = get_attr(e, "name")? {
                                    let parent = get_attr(e, "parent")?;
                                    self.insert_entry(
                                        "style",
                                        name,
                                        config.clone(),
                                        ResourceValueIr::Style {
                                            parent,
                                            items: BTreeMap::new(),
                                        },
                                    );
                                }
                            }
                            "string" => {
                                if let Some(name) = get_attr(e, "name")? {
                                    self.insert_entry(
                                        "string",
                                        name,
                                        config.clone(),
                                        ResourceValueIr::Scalar(CompiledAttrValue::String(
                                            String::new(),
                                        )),
                                    );
                                }
                            }
                            _ => {}
                        }
                    } else if tag == "item" {
                        match &mut active {
                            Some(ActiveElem::Style { items, .. }) => {
                                if let Some(attr_name) = get_attr(e, "name")? {
                                    items.insert(attr_name, String::new());
                                }
                            }
                            Some(ActiveElem::Plurals { items, .. }) => {
                                if let Some(q_str) = get_attr(e, "quantity")? {
                                    if let Some(q_code) = plural_quantity_id(&q_str) {
                                        items.insert(q_code, String::new());
                                    }
                                }
                            }
                            Some(ActiveElem::Array {
                                is_integer,
                                is_string,
                                items,
                                ..
                            }) => {
                                items.push(compile_array_item("", *is_integer, *is_string));
                            }
                            _ => {}
                        }
                    }
                }
                Event::Text(ref t) => {
                    let text = t.xml10_content();
                    match &mut active {
                        Some(ActiveElem::Scalar { text: buf_t, .. }) => buf_t.push_str(&text),
                        Some(ActiveElem::Style {
                            current_item: Some((_, buf_t)),
                            ..
                        }) => buf_t.push_str(&text),
                        Some(ActiveElem::Plurals {
                            current_item: Some((_, buf_t)),
                            ..
                        }) => buf_t.push_str(&text),
                        Some(ActiveElem::Array {
                            current_item: Some(buf_t),
                            ..
                        }) => buf_t.push_str(&text),
                        _ => {}
                    }
                }
                Event::GeneralRef(ref r) => {
                    let resolved = if let Some(ch) = r.resolve_char_ref()? {
                        Some(ch.to_string())
                    } else {
                        quick_xml::escape::resolve_predefined_entity(r).map(str::to_string)
                    };
                    if let Some(text) = resolved {
                        match &mut active {
                            Some(ActiveElem::Scalar { text: buf_t, .. }) => buf_t.push_str(&text),
                            Some(ActiveElem::Style {
                                current_item: Some((_, buf_t)),
                                ..
                            }) => buf_t.push_str(&text),
                            Some(ActiveElem::Plurals {
                                current_item: Some((_, buf_t)),
                                ..
                            }) => buf_t.push_str(&text),
                            Some(ActiveElem::Array {
                                current_item: Some(buf_t),
                                ..
                            }) => buf_t.push_str(&text),
                            _ => {}
                        }
                    }
                }
                Event::CData(ref c) => {
                    let text = c.as_ref();
                    match &mut active {
                        Some(ActiveElem::Scalar { text: buf_t, .. }) => buf_t.push_str(text),
                        Some(ActiveElem::Style {
                            current_item: Some((_, buf_t)),
                            ..
                        }) => buf_t.push_str(text),
                        Some(ActiveElem::Plurals {
                            current_item: Some((_, buf_t)),
                            ..
                        }) => buf_t.push_str(text),
                        Some(ActiveElem::Array {
                            current_item: Some(buf_t),
                            ..
                        }) => buf_t.push_str(text),
                        _ => {}
                    }
                }
                Event::End(ref e) => {
                    elem_depth = elem_depth.saturating_sub(1);
                    let raw_name = e.name();
                    let tag = local_tag_name(raw_name.as_ref());
                    let mut finished = false;
                    match &mut active {
                        Some(ActiveElem::Skip { depth }) => {
                            *depth -= 1;
                            if *depth == 0 {
                                finished = true;
                            }
                        }
                        Some(ActiveElem::Scalar { depth, .. }) => {
                            *depth -= 1;
                            if *depth == 0 {
                                finished = true;
                            }
                        }
                        Some(ActiveElem::Style {
                            items,
                            current_item,
                            ..
                        }) => {
                            if tag == "item" {
                                if let Some((k, v)) = current_item.take() {
                                    let expanded = expand_macros(v.trim(), macros, 0)?;
                                    items.insert(k, expanded);
                                }
                            } else if tag == "style" {
                                finished = true;
                            }
                        }
                        Some(ActiveElem::Plurals {
                            items,
                            current_item,
                            item_depth,
                            ..
                        }) => {
                            if *item_depth > 0 {
                                *item_depth -= 1;
                                if *item_depth == 0 {
                                    if let Some((q, v)) = current_item.take() {
                                        let expanded = expand_macros(&v, macros, 0)?;
                                        let cleaned = clean_android_string(&expanded);
                                        items.insert(q, cleaned);
                                    }
                                }
                            } else if tag == "plurals" {
                                finished = true;
                            }
                        }
                        Some(ActiveElem::Array {
                            is_integer,
                            is_string,
                            items,
                            current_item,
                            item_depth,
                            ..
                        }) => {
                            if *item_depth > 0 {
                                *item_depth -= 1;
                                if *item_depth == 0 {
                                    if let Some(raw_item) = current_item.take() {
                                        let expanded = expand_macros(&raw_item, macros, 0)?;
                                        let val =
                                            compile_array_item(&expanded, *is_integer, *is_string);
                                        items.push(val);
                                    }
                                }
                            } else if tag == "string-array"
                                || tag == "integer-array"
                                || tag == "array"
                            {
                                finished = true;
                            }
                        }
                        None => {}
                    }

                    if finished {
                        match active.take() {
                            Some(ActiveElem::Scalar {
                                res_type,
                                name,
                                format,
                                text,
                                ..
                            }) => {
                                let expanded = expand_macros(&text, macros, 0)?;
                                let val_ir =
                                    compile_scalar_ir(&res_type, format.as_deref(), &expanded)?;
                                self.insert_entry(res_type, name, config.clone(), val_ir);
                            }
                            Some(ActiveElem::Style {
                                name,
                                parent,
                                items,
                                ..
                            }) => {
                                self.insert_entry(
                                    "style",
                                    name,
                                    config.clone(),
                                    ResourceValueIr::Style { parent, items },
                                );
                            }
                            Some(ActiveElem::Plurals { name, items, .. }) => {
                                self.insert_entry(
                                    "plurals",
                                    name,
                                    config.clone(),
                                    ResourceValueIr::Plurals { items },
                                );
                            }
                            Some(ActiveElem::Array {
                                res_type,
                                name,
                                items,
                                ..
                            }) => {
                                self.insert_entry(
                                    res_type,
                                    name,
                                    config.clone(),
                                    ResourceValueIr::Array { items },
                                );
                            }
                            _ => {}
                        }
                    }
                }
                Event::Eof => break,
                _ => {}
            }
            buf.clear();
        }
        Ok(())
    }
}

fn local_tag_name(raw: &str) -> &str {
    raw.rsplit_once(':').map(|(_, l)| l).unwrap_or(raw)
}

fn get_attr(e: &BytesStart<'_>, name: &str) -> Result<Option<String>> {
    for attr_res in e.attributes() {
        let attr = attr_res.context("Malformed XML attribute in values XML")?;
        if attr.key.as_ref() == name {
            let val = attr
                .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                .context("Malformed XML attribute value in values XML")?;
            return Ok(Some(val.into_owned()));
        }
    }
    Ok(None)
}
