use crate::manifest::typed_values::{
    parse_color_typed, parse_dimension, parse_fraction, CompiledAttrValue,
};
use crate::resources::config_qualifier::ResourceConfig;
use anyhow::{bail, Context, Result};
use quick_xml::events::{BytesStart, Event};
use quick_xml::Reader;
use std::collections::BTreeMap;
use std::path::Path;

/// AOSP `ResTable_map` attribute format bitmask constants (`ATTR_TYPE = 0x01000000`).
pub const ATTR_TYPE_MAP_KEY: u32 = 0x0100_0000;
pub const ATTR_FORMAT_REFERENCE: u32 = 1 << 0;
pub const ATTR_FORMAT_STRING: u32 = 1 << 1;
pub const ATTR_FORMAT_INTEGER: u32 = 1 << 2;
pub const ATTR_FORMAT_BOOLEAN: u32 = 1 << 3;
pub const ATTR_FORMAT_COLOR: u32 = 1 << 4;
pub const ATTR_FORMAT_FLOAT: u32 = 1 << 5;
pub const ATTR_FORMAT_DIMENSION: u32 = 1 << 6;
pub const ATTR_FORMAT_FRACTION: u32 = 1 << 7;
pub const ATTR_FORMAT_ENUM: u32 = 1 << 16;
pub const ATTR_FORMAT_FLAG: u32 = 1 << 17;
pub const ATTR_FORMAT_ANY: u32 = 0x0000_FFFF;

/// AOSP `ResTable_map` plural quantity IDs.
pub const PLURAL_OTHER: u32 = 0x0100_0004;
pub const PLURAL_ZERO: u32 = 0x0100_0005;
pub const PLURAL_ONE: u32 = 0x0100_0006;
pub const PLURAL_TWO: u32 = 0x0100_0007;
pub const PLURAL_FEW: u32 = 0x0100_0008;
pub const PLURAL_MANY: u32 = 0x0100_0009;

/// AOSP `Res_MAKEARRAY(idx) = 0x02000000 | (idx & 0xFFFF)`.
#[inline]
pub const fn res_make_array(idx: usize) -> u32 {
    0x0200_0000 | ((idx as u32) & 0xFFFF)
}

const MAX_MACRO_RECURSION_DEPTH: usize = 16;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ResourceTableIr {
    /// `res_type` (e.g. "string", "color", "style", "drawable", "attr") ->
    /// `entry_name` (exact literal, preserving `$` and `.`) ->
    /// `ResourceConfig` -> value.
    pub entries: BTreeMap<String, BTreeMap<String, BTreeMap<ResourceConfig, ResourceValueIr>>>,
    /// Global `<attr>` format & `<enum>`/`<flag>` integer definitions from Pass 1.
    pub attrs: BTreeMap<String, AttrDefIr>,
    /// `<declare-styleable>` definitions keyed by `(package_name, styleable_name)`.
    pub styleables: BTreeMap<(String, String), Vec<String>>,
    /// Optional `<public type="..." name="..." id="0x7f..."/>` pins.
    pub public_pins: BTreeMap<(String, String), u32>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AttrDefIr {
    pub formats: u32,
    pub symbols: BTreeMap<String, i32>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum ResourceValueIr {
    Scalar(CompiledAttrValue),
    /// Deferred `@...` or `?attr/...` reference resolved once `0x7fTTNNNN` IDs are finalized.
    DeferredRef {
        raw: String,
        is_attr: bool,
    },
    FileRef {
        relative_path: String,
        is_proto_xml: bool,
    },
    /// Complex style bag. `parent == Some("")` explicitly clears implicit dotted inheritance.
    Style {
        parent: Option<String>,
        items: BTreeMap<String, String>,
    },
    /// Complex plurals bag keyed by `PLURAL_OTHER..=PLURAL_MANY`.
    Plurals {
        items: BTreeMap<u32, String>,
    },
    /// Complex array bag emitted with `res_make_array(idx)`.
    Array {
        items: Vec<CompiledAttrValue>,
    },
    Attr(AttrDefIr),
}

impl ResourceTableIr {
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.attrs.is_empty() && self.styleables.is_empty()
    }

    pub fn insert_entry(
        &mut self,
        res_type: impl Into<String>,
        entry_name: impl Into<String>,
        config: ResourceConfig,
        value: ResourceValueIr,
    ) {
        self.entries
            .entry(res_type.into())
            .or_default()
            .entry(entry_name.into())
            .or_default()
            .insert(config, value);
    }

    /// Parses all `res/values*/**/*.xml` and file resources across a list of `(package_name, res_dir)`
    /// roots in strict overlay precedence order (topological AAR leaves first, direct AARs next,
    /// application `res/` last so later entries win on identical `(type, name, ResourceConfig)`).
    pub fn parse_res_dirs<P: AsRef<Path>>(pkg_res_dirs: &[(String, P)]) -> Result<Self> {
        let mut xml_inputs: Vec<(String, ResourceConfig, String)> = Vec::new();
        let mut ir = Self::default();

        for (pkg_name, res_dir_ref) in pkg_res_dirs {
            let res_dir = res_dir_ref.as_ref();
            if !res_dir.is_dir() {
                continue;
            }
            let mut subdirs: Vec<_> = std::fs::read_dir(res_dir)
                .with_context(|| format!("Failed reading res dir `{}`", res_dir.display()))?
                .filter_map(|e| e.ok())
                .filter(|e| e.path().is_dir())
                .collect();
            subdirs.sort_by_key(|e| e.file_name());

            for subdir_entry in subdirs {
                let subdir_path = subdir_entry.path();
                let folder_name = subdir_entry.file_name().to_string_lossy().into_owned();
                let (res_type, qualifier) = match folder_name.split_once('-') {
                    Some((t, q)) => (t.to_string(), q.to_string()),
                    None => (folder_name.clone(), String::new()),
                };

                let config = match ResourceConfig::parse_qualifier(&qualifier) {
                    Ok(c) => c,
                    Err(e) => {
                        tracing::debug!(
                            "Skipping unsupported qualifier `{qualifier}` in `{}`: {e}",
                            subdir_path.display()
                        );
                        continue;
                    }
                };

                let mut files: Vec<_> = std::fs::read_dir(&subdir_path)
                    .ok()
                    .into_iter()
                    .flatten()
                    .filter_map(|e| e.ok())
                    .filter(|e| e.path().is_file())
                    .collect();
                files.sort_by_key(|e| e.file_name());

                if res_type == "values" {
                    for file_entry in files {
                        let path = file_entry.path();
                        if path.extension().is_some_and(|ext| ext == "xml") {
                            let content = std::fs::read_to_string(&path).with_context(|| {
                                format!("Failed reading values XML `{}`", path.display())
                            })?;
                            xml_inputs.push((pkg_name.clone(), config.clone(), content));
                        }
                    }
                } else {
                    for file_entry in files {
                        let file_name = file_entry.file_name().to_string_lossy().into_owned();
                        let base_name = strip_android_resource_extension(&file_name);
                        let rel_path = format!("res/{folder_name}/{file_name}");
                        let is_proto_xml = res_type != "raw" && file_name.ends_with(".xml");
                        ir.insert_entry(
                            res_type.clone(),
                            base_name,
                            config.clone(),
                            ResourceValueIr::FileRef {
                                relative_path: rel_path,
                                is_proto_xml,
                            },
                        );
                    }
                }
            }
        }

        ir.parse_values_xml_batch(&xml_inputs)?;
        Ok(ir)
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

        loop {
            match reader.read_event_into(&mut buf)? {
                Event::Start(ref e) => {
                    let raw_name = e.name();
                    let tag = local_tag_name(raw_name.as_ref());
                    match tag {
                        "macro" => {
                            if let Some(name) = get_attr(e, "name") {
                                in_macro = Some((name, String::new()));
                            }
                        }
                        "declare-styleable" => {
                            if let Some(name) = get_attr(e, "name") {
                                in_styleable = Some((name, Vec::new()));
                            }
                        }
                        "attr" => {
                            if let Some(name) = get_attr(e, "name") {
                                if let Some((_, ref mut members)) = in_styleable {
                                    members.push(name.clone());
                                }
                                if !name.starts_with("android:") {
                                    let fmt = parse_attr_format(get_attr(e, "format").as_deref());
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
                                    (get_attr(e, "name"), get_attr(e, "value"))
                                {
                                    if let Some(v) = parse_int_or_hex(&val_str) {
                                        def.symbols.insert(sym_name, v);
                                    }
                                }
                            }
                        }
                        "public" => {
                            self.record_public_pin(e);
                        }
                        _ => {}
                    }
                }
                Event::Empty(ref e) => {
                    let raw_name = e.name();
                    let tag = local_tag_name(raw_name.as_ref());
                    match tag {
                        "macro" => {
                            if let Some(name) = get_attr(e, "name") {
                                macros.insert(name, String::new());
                            }
                        }
                        "attr" => {
                            if let Some(name) = get_attr(e, "name") {
                                if let Some((_, ref mut members)) = in_styleable {
                                    members.push(name.clone());
                                }
                                if !name.starts_with("android:") {
                                    let fmt = parse_attr_format(get_attr(e, "format").as_deref());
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
                                    (get_attr(e, "name"), get_attr(e, "value"))
                                {
                                    if let Some(v) = parse_int_or_hex(&val_str) {
                                        def.symbols.insert(sym_name, v);
                                    }
                                }
                            }
                        }
                        "declare-styleable" => {
                            if let Some(name) = get_attr(e, "name") {
                                self.styleables
                                    .entry((pkg_name.to_string(), name))
                                    .or_default();
                            }
                        }
                        "public" => {
                            self.record_public_pin(e);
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

    fn record_public_pin(&mut self, e: &BytesStart<'_>) {
        if let (Some(ty), Some(name), Some(id_str)) =
            (get_attr(e, "type"), get_attr(e, "name"), get_attr(e, "id"))
        {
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

        loop {
            match reader.read_event_into(&mut buf)? {
                Event::Start(ref e) => {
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
                                if let Some(name) = get_attr(e, "name") {
                                    active = Some(ActiveElem::Scalar {
                                        res_type: tag.to_string(),
                                        name,
                                        format: get_attr(e, "format"),
                                        text: String::new(),
                                        depth: 1,
                                    });
                                } else {
                                    active = Some(ActiveElem::Skip { depth: 1 });
                                }
                            }
                            "item" => {
                                if let Some(name) = get_attr(e, "name") {
                                    let res_type = get_attr(e, "type").unwrap_or_else(|| {
                                        match get_attr(e, "format").as_deref() {
                                            Some("float") | Some("dimension") => "dimen".into(),
                                            Some("color") => "color".into(),
                                            Some("boolean") => "bool".into(),
                                            Some("integer") => "integer".into(),
                                            Some("fraction") => "fraction".into(),
                                            Some("string") => "string".into(),
                                            _ => "id".into(),
                                        }
                                    });
                                    active = Some(ActiveElem::Scalar {
                                        res_type,
                                        name,
                                        format: get_attr(e, "format"),
                                        text: String::new(),
                                        depth: 1,
                                    });
                                } else {
                                    active = Some(ActiveElem::Skip { depth: 1 });
                                }
                            }
                            "style" => {
                                if let Some(name) = get_attr(e, "name") {
                                    let parent = get_attr(e, "parent");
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
                                if let Some(name) = get_attr(e, "name") {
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
                                if let Some(name) = get_attr(e, "name") {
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
                                if let Some(attr_name) = get_attr(e, "name") {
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
                                    get_attr(e, "quantity").and_then(|s| plural_quantity_id(&s))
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
                    let raw_name = e.name();
                    let tag = local_tag_name(raw_name.as_ref());
                    if active.is_none() {
                        match tag {
                            "item" => {
                                if let Some(name) = get_attr(e, "name") {
                                    let res_type =
                                        get_attr(e, "type").unwrap_or_else(|| "id".to_string());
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
                                if let Some(name) = get_attr(e, "name") {
                                    let parent = get_attr(e, "parent");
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
                                if let Some(name) = get_attr(e, "name") {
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

fn get_attr(e: &BytesStart<'_>, name: &str) -> Option<String> {
    for attr in e.attributes().filter_map(|a| a.ok()) {
        if attr.key.as_ref() == name {
            if let Ok(val) = attr.normalized_value(quick_xml::XmlVersion::Implicit1_0) {
                return Some(val.into_owned());
            }
        }
    }
    None
}

pub(crate) fn strip_android_resource_extension(file_name: &str) -> String {
    for ext in &[".9.png", ".xml", ".png", ".webp", ".jpg", ".jpeg", ".gif"] {
        if let Some(stem) = file_name.strip_suffix(ext) {
            return stem.to_string();
        }
    }
    if let Some((stem, _)) = file_name.rsplit_once('.') {
        stem.to_string()
    } else {
        file_name.to_string()
    }
}

fn parse_attr_format(fmt: Option<&str>) -> u32 {
    let Some(fmt) = fmt else {
        return ATTR_FORMAT_ANY;
    };
    let mut mask = 0u32;
    for part in fmt.split('|') {
        match part.trim() {
            "reference" => mask |= ATTR_FORMAT_REFERENCE,
            "string" => mask |= ATTR_FORMAT_STRING,
            "integer" => mask |= ATTR_FORMAT_INTEGER,
            "boolean" => mask |= ATTR_FORMAT_BOOLEAN,
            "color" => mask |= ATTR_FORMAT_COLOR,
            "float" => mask |= ATTR_FORMAT_FLOAT,
            "dimension" => mask |= ATTR_FORMAT_DIMENSION,
            "fraction" => mask |= ATTR_FORMAT_FRACTION,
            "enum" => mask |= ATTR_FORMAT_ENUM,
            "flag" => mask |= ATTR_FORMAT_FLAG,
            _ => {}
        }
    }
    if mask == 0 {
        ATTR_FORMAT_ANY
    } else {
        mask
    }
}

fn parse_int_or_hex(s: &str) -> Option<i32> {
    let trimmed = s.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16).ok().map(|v| v as i32)
    } else {
        trimmed.parse::<i32>().ok()
    }
}

fn plural_quantity_id(q: &str) -> Option<u32> {
    match q.trim() {
        "other" => Some(PLURAL_OTHER),
        "zero" => Some(PLURAL_ZERO),
        "one" => Some(PLURAL_ONE),
        "two" => Some(PLURAL_TWO),
        "few" => Some(PLURAL_FEW),
        "many" => Some(PLURAL_MANY),
        _ => None,
    }
}

/// Expands `@macro/<name>` references up to `MAX_MACRO_RECURSION_DEPTH` levels.
pub fn expand_macros(
    input: &str,
    macros: &BTreeMap<String, String>,
    depth: usize,
) -> Result<String> {
    let trimmed = input.trim();
    let Some(macro_name) = trimmed.strip_prefix("@macro/") else {
        return Ok(input.to_string());
    };
    if depth >= MAX_MACRO_RECURSION_DEPTH {
        bail!(
            "Macro recursion depth limit ({MAX_MACRO_RECURSION_DEPTH}) exceeded while expanding `@macro/{macro_name}`"
        );
    }
    if let Some(body) = macros.get(macro_name) {
        expand_macros(body, macros, depth + 1)
    } else {
        Ok(input.to_string())
    }
}

/// Cleans an Android XML string value: strips whitespace-preserving double quotes,
/// collapses unquoted whitespace, and unescapes `\n`, `\t`, `\'`, `\"`, `\\`, `\@`, `\?`, `\uXXXX`.
pub fn clean_android_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    let mut in_quotes = false;
    let mut pending_space = false;

    while let Some(c) = chars.next() {
        if c == '\\' {
            if pending_space && !out.is_empty() {
                out.push(' ');
                pending_space = false;
            }
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('\'') => out.push('\''),
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('@') => out.push('@'),
                Some('?') => out.push('?'),
                Some('u') => {
                    let mut hex = String::with_capacity(4);
                    for _ in 0..4 {
                        if let Some(h) = chars.next() {
                            hex.push(h);
                        }
                    }
                    if let Ok(code) = u32::from_str_radix(&hex, 16) {
                        if let Some(ch) = char::from_u32(code) {
                            out.push(ch);
                        }
                    }
                }
                Some(other) => out.push(other),
                None => {}
            }
        } else if c == '"' {
            if !in_quotes && pending_space && !out.is_empty() {
                out.push(' ');
            }
            pending_space = false;
            in_quotes = !in_quotes;
        } else if !in_quotes && c.is_ascii_whitespace() {
            pending_space = true;
        } else {
            if pending_space && !out.is_empty() {
                out.push(' ');
                pending_space = false;
            }
            out.push(c);
        }
    }

    out
}

fn compile_scalar_ir(
    res_type: &str,
    explicit_format: Option<&str>,
    raw: &str,
) -> Result<ResourceValueIr> {
    let trimmed = raw.trim();

    if res_type == "id" {
        return Ok(ResourceValueIr::Scalar(CompiledAttrValue::IntBoolean(
            false,
        )));
    }

    if trimmed == "@null" {
        return Ok(ResourceValueIr::Scalar(CompiledAttrValue::NullUndefined));
    }
    if trimmed == "@empty" {
        return Ok(ResourceValueIr::Scalar(CompiledAttrValue::NullEmpty));
    }

    // Check unescaped `@...` or `?attr/...` references
    if trimmed.starts_with('@') && !raw.trim_start().starts_with("\\@") {
        return Ok(ResourceValueIr::DeferredRef {
            raw: trimmed.to_string(),
            is_attr: false,
        });
    }
    if trimmed.starts_with('?') && !raw.trim_start().starts_with("\\?") {
        return Ok(ResourceValueIr::DeferredRef {
            raw: trimmed.to_string(),
            is_attr: true,
        });
    }

    if explicit_format == Some("float") {
        if let Ok(f) = trimmed.parse::<f32>() {
            return Ok(ResourceValueIr::Scalar(CompiledAttrValue::Float(f)));
        }
    }

    match res_type {
        "string" => Ok(ResourceValueIr::Scalar(CompiledAttrValue::String(
            clean_android_string(raw),
        ))),
        "color" => {
            if let Some(c) = parse_color_typed(trimmed) {
                Ok(ResourceValueIr::Scalar(c))
            } else {
                Ok(ResourceValueIr::Scalar(CompiledAttrValue::String(
                    trimmed.to_string(),
                )))
            }
        }
        "dimen" => {
            if let Some(d) = parse_dimension(trimmed) {
                Ok(ResourceValueIr::Scalar(CompiledAttrValue::Dimension(d)))
            } else if let Some(f) = parse_fraction(trimmed) {
                Ok(ResourceValueIr::Scalar(CompiledAttrValue::Fraction(f)))
            } else if let Ok(f) = trimmed.parse::<f32>() {
                Ok(ResourceValueIr::Scalar(CompiledAttrValue::Float(f)))
            } else {
                Ok(ResourceValueIr::Scalar(CompiledAttrValue::String(
                    trimmed.to_string(),
                )))
            }
        }
        "bool" => Ok(ResourceValueIr::Scalar(CompiledAttrValue::IntBoolean(
            trimmed.eq_ignore_ascii_case("true"),
        ))),
        "integer" => {
            if let Some(hex) = trimmed
                .strip_prefix("0x")
                .or_else(|| trimmed.strip_prefix("0X"))
                .and_then(|h| u32::from_str_radix(h, 16).ok())
            {
                Ok(ResourceValueIr::Scalar(CompiledAttrValue::IntHex(hex)))
            } else if let Ok(n) = trimmed.parse::<i32>() {
                Ok(ResourceValueIr::Scalar(CompiledAttrValue::IntDec(n)))
            } else {
                Ok(ResourceValueIr::Scalar(CompiledAttrValue::IntDec(0)))
            }
        }
        "fraction" => {
            if let Some(f) = parse_fraction(trimmed) {
                Ok(ResourceValueIr::Scalar(CompiledAttrValue::Fraction(f)))
            } else {
                Ok(ResourceValueIr::Scalar(CompiledAttrValue::String(
                    trimmed.to_string(),
                )))
            }
        }
        _ => {
            if let Some(c) = parse_color_typed(trimmed) {
                Ok(ResourceValueIr::Scalar(c))
            } else if let Some(d) = parse_dimension(trimmed) {
                Ok(ResourceValueIr::Scalar(CompiledAttrValue::Dimension(d)))
            } else if let Some(f) = parse_fraction(trimmed) {
                Ok(ResourceValueIr::Scalar(CompiledAttrValue::Fraction(f)))
            } else if trimmed == "true" {
                Ok(ResourceValueIr::Scalar(CompiledAttrValue::IntBoolean(true)))
            } else if trimmed == "false" {
                Ok(ResourceValueIr::Scalar(CompiledAttrValue::IntBoolean(
                    false,
                )))
            } else if let Ok(n) = trimmed.parse::<i32>() {
                Ok(ResourceValueIr::Scalar(CompiledAttrValue::IntDec(n)))
            } else if trimmed.contains('.') {
                if let Ok(f) = trimmed.parse::<f32>() {
                    return Ok(ResourceValueIr::Scalar(CompiledAttrValue::Float(f)));
                }
                Ok(ResourceValueIr::Scalar(CompiledAttrValue::String(
                    clean_android_string(raw),
                )))
            } else {
                Ok(ResourceValueIr::Scalar(CompiledAttrValue::String(
                    clean_android_string(raw),
                )))
            }
        }
    }
}

fn compile_array_item(raw: &str, is_integer: bool, is_string: bool) -> CompiledAttrValue {
    let trimmed = raw.trim();
    if trimmed == "@null" {
        return CompiledAttrValue::NullUndefined;
    }
    if trimmed == "@empty" {
        return CompiledAttrValue::NullEmpty;
    }
    if is_integer {
        if let Some(v) = parse_int_or_hex(trimmed) {
            return CompiledAttrValue::IntDec(v);
        }
    }
    if is_string {
        if (trimmed.starts_with('@') || trimmed.starts_with('?'))
            && !raw.trim_start().starts_with('\\')
        {
            return CompiledAttrValue::String(trimmed.to_string());
        }
        return CompiledAttrValue::String(clean_android_string(raw));
    }
    // Generic `<array>`: compile colors, dimensions, fractions, booleans, ints, floats;
    // keep `@...` / `?attr/...` as String so ARSC/AAB compilers resolve them to Reference/Attribute!
    if (trimmed.starts_with('@') || trimmed.starts_with('?')) && !raw.trim_start().starts_with('\\')
    {
        return CompiledAttrValue::String(trimmed.to_string());
    }
    if let Some(c) = parse_color_typed(trimmed) {
        return c;
    }
    if let Some(d) = parse_dimension(trimmed) {
        return CompiledAttrValue::Dimension(d);
    }
    if let Some(f) = parse_fraction(trimmed) {
        return CompiledAttrValue::Fraction(f);
    }
    if trimmed == "true" {
        return CompiledAttrValue::IntBoolean(true);
    }
    if trimmed == "false" {
        return CompiledAttrValue::IntBoolean(false);
    }
    if let Some(v) = parse_int_or_hex(trimmed) {
        return CompiledAttrValue::IntDec(v);
    }
    if trimmed.contains('.') {
        if let Ok(f) = trimmed.parse::<f32>() {
            return CompiledAttrValue::Float(f);
        }
    }
    CompiledAttrValue::String(clean_android_string(raw))
}

/// Resolves a style parent name (explicit `parent="..."` or implicit dotted prefix `Foo.Bar` -> `Foo`).
/// Returns `None` when `parent` is explicitly `""` or when no parent applies.
pub fn effective_style_parent(style_name: &str, explicit_parent: Option<&str>) -> Option<String> {
    match explicit_parent {
        Some("") => None,
        Some(p) => Some(p.to_string()),
        None => style_name
            .rsplit_once('.')
            .map(|(prefix, _)| prefix.to_string()),
    }
}
