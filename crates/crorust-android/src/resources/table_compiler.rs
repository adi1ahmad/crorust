use super::attribute_index::{
    lookup_framework_attribute, lookup_framework_resource, ATTR_WINDOW_ACTION_BAR,
    ATTR_WINDOW_ACTION_BAR_OVERLAY, ATTR_WINDOW_NO_TITLE,
};
use super::config_qualifier::ResourceConfig;
use super::symbol_catalog::{ResourceIdentifierReference, ResourceSymbols};
use super::values_parser::{
    effective_style_parent, res_make_array, AttrDefIr, ResourceValueIr, ATTR_TYPE_MAP_KEY,
};
use crate::manifest::typed_values::{
    compile_attr_value, resolve_reference_id, CompiledAttrValue, Strictness,
};
use crate::protocol::chunk_stream::ResourceValueType;
use crate::protocol::chunks::{
    AndroidChunk, ResourceIdentifier, ResourcePackageHeader, ResourceTableEntry,
    ResourceTableMapEntry, ResourceTableValue, ResourceTypeHeader, ResourceTypeSpecHeader,
    TypedResourceValue,
};
use anyhow::{bail, Context, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Cursor;
use std::path::Path;

pub(crate) const ICON_DENSITIES: [(u16, u32, &str); 5] = [
    (160, 48, "mdpi"),
    (240, 72, "hdpi"),
    (320, 96, "xhdpi"),
    (480, 144, "xxhdpi"),
    (640, 192, "xxxhdpi"),
];

#[derive(Clone, Debug)]
pub struct MipmapResourceRecord {
    pub package_name: String,
    pub icon_name: String,
}

impl MipmapResourceRecord {
    pub fn variants(&self) -> impl Iterator<Item = (String, u32)> + '_ {
        let icon = &self.icon_name;
        ICON_DENSITIES
            .iter()
            .map(move |&(_dpi, size, qual)| (format!("res/mipmap-{qual}/{icon}.png"), size))
    }
}

pub fn compile_mipmap_resources(
    package_name: &str,
    icon_name: &str,
) -> Result<MipmapResourceRecord> {
    Ok(MipmapResourceRecord {
        package_name: package_name.to_string(),
        icon_name: icon_name.to_string(),
    })
}

pub(crate) fn resolve_style_parent_id(
    style_name: &str,
    explicit_parent: Option<&str>,
    symbols: Option<&ResourceSymbols>,
) -> u32 {
    let Some(parent_raw) = effective_style_parent(style_name, explicit_parent) else {
        return 0;
    };
    let parent_trimmed = parent_raw.trim();
    if parent_trimmed.is_empty() {
        return 0;
    }

    if let Some(android_style) = parent_trimmed
        .strip_prefix("@android:style/")
        .or_else(|| parent_trimmed.strip_prefix("android:style/"))
        .or_else(|| parent_trimmed.strip_prefix("android:"))
    {
        return lookup_framework_resource("style", android_style)
            .or_else(|| lookup_framework_resource("style", &android_style.replace('.', "_")))
            .unwrap_or(0);
    }

    let stripped = parent_trimmed
        .strip_prefix("@style/")
        .unwrap_or(parent_trimmed);

    if let Some(sym) = symbols {
        if let Some(id) = sym
            .get_resource_id("style", stripped)
            .or_else(|| sym.get_resource_id("style", &stripped.replace('.', "_")))
        {
            return id;
        }
    }

    lookup_framework_resource("style", stripped)
        .or_else(|| lookup_framework_resource("style", &stripped.replace('.', "_")))
        .unwrap_or(0)
}

pub(crate) fn resolve_style_attr_id(
    attr_key: &str,
    symbols: Option<&ResourceSymbols>,
) -> Option<u32> {
    if let Some(android_attr) = attr_key.strip_prefix("android:") {
        lookup_framework_attribute(android_attr)
    } else {
        symbols
            .and_then(|s| s.get_attribute_id(attr_key))
            .or_else(|| lookup_framework_attribute(attr_key))
    }
}

fn compute_spec_mask(cfgs: &[&ResourceConfig]) -> u32 {
    let mut mask = 0u32;
    let default_cfg = ResourceConfig::default();
    if cfgs.len() == 1 {
        return cfgs[0].diff(&default_cfg);
    }
    for i in 0..cfgs.len() {
        for j in (i + 1)..cfgs.len() {
            mask |= cfgs[i].diff(cfgs[j]);
        }
    }
    mask
}

fn allocate_entry_slot(
    name: &str,
    entry_map: &mut BTreeMap<usize, (String, BTreeMap<ResourceConfig, ResourceValueIr>)>,
    name_to_entry_idx: &mut BTreeMap<String, usize>,
    max_entry_idx: &mut Option<usize>,
) -> usize {
    if let Some(&idx) = name_to_entry_idx.get(name) {
        return idx;
    }
    if name.contains('.') {
        let norm = name.replace('.', "_");
        if let Some(&idx) = name_to_entry_idx.get(&norm) {
            name_to_entry_idx.insert(name.to_string(), idx);
            if let Some((slot_name, _)) = entry_map.get_mut(&idx) {
                *slot_name = name.to_string();
            }
            return idx;
        }
    }
    let mut idx = max_entry_idx.map_or(0, |m| m + 1);
    while entry_map.contains_key(&idx) {
        idx += 1;
    }
    *max_entry_idx = Some(idx);
    name_to_entry_idx.insert(name.to_string(), idx);
    entry_map.insert(idx, (name.to_string(), BTreeMap::new()));
    idx
}

pub fn compile_resources(
    package_name: &str,
    icon_name: Option<&str>,
    theme_name: Option<&str>,
    symbols: Option<&ResourceSymbols>,
) -> Result<AndroidChunk> {
    compile_resources_with_framework(package_name, icon_name, theme_name, symbols, None)
}

/// Assigns stable 1-based ARSC type IDs (`0x7fTTNNNN`), preserving pinned IDs from
/// `symbols.id_map` and `<public>` declarations and failing cleanly on collisions or >255 overflow.
fn allocate_type_ids(
    symbols: Option<&ResourceSymbols>,
    icon_name: Option<&str>,
) -> Result<Vec<String>> {
    let mut type_id_to_name: BTreeMap<u8, String> = BTreeMap::new();
    let mut name_to_type_id: BTreeMap<String, u8> = BTreeMap::new();

    if let Some(sym) = symbols {
        for ((res_type, _), &id) in &sym.id_map {
            let tid = ((id >> 16) & 0xff) as u8;
            if tid > 0 && !name_to_type_id.contains_key(res_type) {
                if let Some(existing_type) = type_id_to_name.get(&tid) {
                    anyhow::ensure!(
                        existing_type == res_type,
                        "Conflicting symbol type ID 0x{tid:02x}: `{existing_type}` vs `{res_type}`"
                    );
                } else {
                    type_id_to_name.insert(tid, res_type.clone());
                    name_to_type_id.insert(res_type.clone(), tid);
                }
            }
        }
        for res_type in &sym.types {
            if !name_to_type_id.contains_key(res_type) {
                let next_tid = type_id_to_name
                    .keys()
                    .copied()
                    .max()
                    .unwrap_or(0)
                    .checked_add(1)
                    .context("ARSC resource type ID exceeded 255")?;
                type_id_to_name.insert(next_tid, res_type.clone());
                name_to_type_id.insert(res_type.clone(), next_tid);
            }
        }
        if let Some(ref ir) = sym.table_ir {
            for ((res_type, _), &pin_id) in &ir.public_pins {
                let tid = ((pin_id >> 16) & 0xff) as u8;
                if tid > 0 && !name_to_type_id.contains_key(res_type) {
                    if let Some(existing_type) = type_id_to_name.get(&tid) {
                        anyhow::ensure!(
                            existing_type == res_type,
                            "Conflicting <public> type ID 0x{tid:02x}: `{existing_type}` vs `{res_type}`"
                        );
                    } else {
                        type_id_to_name.insert(tid, res_type.clone());
                        name_to_type_id.insert(res_type.clone(), tid);
                    }
                }
            }
            for res_type in ir.entries.keys() {
                if !name_to_type_id.contains_key(res_type) {
                    let next_tid = type_id_to_name
                        .keys()
                        .copied()
                        .max()
                        .unwrap_or(0)
                        .checked_add(1)
                        .context("ARSC resource type ID exceeded 255")?;
                    type_id_to_name.insert(next_tid, res_type.clone());
                    name_to_type_id.insert(res_type.clone(), next_tid);
                }
            }
        }
    }

    let mut ensure_type = |tname: &str| -> Result<()> {
        if !name_to_type_id.contains_key(tname) {
            let next_tid = type_id_to_name
                .keys()
                .copied()
                .max()
                .unwrap_or(0)
                .checked_add(1)
                .context("ARSC resource type ID exceeded 255")?;
            type_id_to_name.insert(next_tid, tname.to_string());
            name_to_type_id.insert(tname.to_string(), next_tid);
        }
        Ok(())
    };

    if symbols.is_none() || icon_name.is_some() {
        ensure_type("mipmap")?;
    }
    ensure_type("attr")?;
    ensure_type("style")?;
    if symbols.is_none() || symbols.is_some_and(|s| !s.string_values.is_empty()) {
        ensure_type("string")?;
    }

    let max_type_id = type_id_to_name.keys().copied().max().unwrap_or(0);
    Ok((1..=max_type_id)
        .map(|tid| {
            type_id_to_name
                .get(&tid)
                .cloned()
                .unwrap_or_else(|| format!("_reserved_{tid}"))
        })
        .collect())
}

fn emit_type_chunk(
    type_id: u8,
    cfg: &ResourceConfig,
    entry_count: u32,
    index: Vec<u32>,
    entries: Vec<Option<ResourceTableEntry>>,
) -> AndroidChunk {
    let config_bytes = cfg.to_arsc_bytes().to_vec();
    AndroidChunk::TableType(
        ResourceTypeHeader {
            type_id_number: type_id,
            configuration_flags: 0,
            reserved_word: 0,
            total_entry_count: entry_count,
            entries_byte_offset: 20 + config_bytes.len() as u32 + (index.len() * 4) as u32,
            config_payload: config_bytes,
        },
        index,
        entries,
    )
}

pub fn compile_resources_with_framework(
    package_name: &str,
    icon_name: Option<&str>,
    theme_name: Option<&str>,
    symbols: Option<&ResourceSymbols>,
    framework_table: Option<&ResourceCatalogTable>,
) -> Result<AndroidChunk> {
    let mut global_strings: Vec<String> = Vec::new();
    let mut global_string_map: BTreeMap<String, u32> = BTreeMap::new();

    let mut get_or_add_global_string = |val: &str| -> u32 {
        if let Some(&idx) = global_string_map.get(val) {
            idx
        } else {
            let idx = global_strings.len() as u32;
            global_strings.push(val.to_string());
            global_string_map.insert(val.to_string(), idx);
            idx
        }
    };

    if let Some(icon) = icon_name {
        for &(_dpi, _size, qual) in &ICON_DENSITIES {
            get_or_add_global_string(&format!("res/mipmap-{qual}/{icon}.png"));
        }
    }

    let types = allocate_type_ids(symbols, icon_name)?;

    let mut key_strings = Vec::new();
    let mut key_map: BTreeMap<String, u32> = BTreeMap::new();

    let mut get_or_add_key = |name: &str| -> u32 {
        if let Some(&idx) = key_map.get(name) {
            idx
        } else {
            let idx = key_strings.len() as u32;
            key_strings.push(name.to_string());
            key_map.insert(name.to_string(), idx);
            idx
        }
    };

    if icon_name.is_some() {
        get_or_add_key("icon");
    }

    get_or_add_key("windowActionBar");
    get_or_add_key("windowNoTitle");
    get_or_add_key("windowActionBarOverlay");

    let default_theme = "Theme.AppCompat.NoActionBar";
    let active_theme = theme_name.unwrap_or(default_theme);
    let theme_norm = active_theme.replace('.', "_");
    // Preserve exact literal theme name (including `.`) in ARSC key_strings.
    let theme_key = get_or_add_key(active_theme);

    if let Some(sym) = symbols {
        for (_, name) in sym.id_map.keys() {
            get_or_add_key(name);
        }
        for name in sym.string_values.keys() {
            get_or_add_key(name);
        }
        for (_, _, name) in sym.file_resources.keys() {
            get_or_add_key(name);
        }
        if let Some(ref ir) = sym.table_ir {
            for type_entries in ir.entries.values() {
                for entry_name in type_entries.keys() {
                    get_or_add_key(entry_name);
                }
            }
        }
    }

    let resolve_app_attr = |attr_name: &str, fallback_entry: u32| -> u32 {
        symbols
            .and_then(|s| s.get_attribute_id(attr_name))
            .unwrap_or_else(|| {
                let attr_idx = types
                    .iter()
                    .position(|t| t == "attr")
                    .map(|i| (i + 1) as u32)
                    .unwrap_or(2);
                (0x7f << 24) | (attr_idx << 16) | fallback_entry
            })
    };

    let win_action_bar_id = resolve_app_attr("windowActionBar", 1);
    let win_no_title_id = resolve_app_attr("windowNoTitle", 2);
    let win_action_bar_overlay_id = resolve_app_attr("windowActionBarOverlay", 3);

    let mut default_theme_bag = vec![
        ResourceTableMapEntry {
            map_key_id: ATTR_WINDOW_NO_TITLE,
            entry_value: TypedResourceValue::new(ResourceValueType::IntBoolean, 0xffff_ffff),
        },
        ResourceTableMapEntry {
            map_key_id: ATTR_WINDOW_ACTION_BAR,
            entry_value: TypedResourceValue::new(ResourceValueType::IntBoolean, 0),
        },
        ResourceTableMapEntry {
            map_key_id: ATTR_WINDOW_ACTION_BAR_OVERLAY,
            entry_value: TypedResourceValue::new(ResourceValueType::IntBoolean, 0),
        },
        ResourceTableMapEntry {
            map_key_id: win_action_bar_id,
            entry_value: TypedResourceValue::new(ResourceValueType::IntBoolean, 0),
        },
        ResourceTableMapEntry {
            map_key_id: win_no_title_id,
            entry_value: TypedResourceValue::new(ResourceValueType::IntBoolean, 0xffff_ffff),
        },
        ResourceTableMapEntry {
            map_key_id: win_action_bar_overlay_id,
            entry_value: TypedResourceValue::new(ResourceValueType::IntBoolean, 0),
        },
    ];
    default_theme_bag.sort_by_key(|entry| entry.map_key_id);
    default_theme_bag.dedup_by_key(|entry| entry.map_key_id);

    let fallback_catalog = ResourceCatalogTable::default();
    let catalog = framework_table.unwrap_or(&fallback_catalog);
    let mut type_chunks = Vec::new();

    for (type_idx, type_name) in types.iter().enumerate() {
        let type_id = (type_idx + 1) as u8;

        // Maps `entry_idx` -> `(literal_entry_name, BTreeMap<ResourceConfig, ResourceValueIr>)`
        let mut entry_map: BTreeMap<usize, (String, BTreeMap<ResourceConfig, ResourceValueIr>)> =
            BTreeMap::new();
        let mut name_to_entry_idx: BTreeMap<String, usize> = BTreeMap::new();
        let mut max_entry_idx: Option<usize> = None;

        // 1. Seed exact entry indices from `symbols.id_map` and `ir.public_pins` first so
        //    pinned/R.class IDs never collide with sequential allocation.
        if let Some(sym) = symbols {
            for ((res_type, name), &id) in &sym.id_map {
                if res_type == type_name {
                    let entry_idx = (id & 0xffff) as usize;
                    max_entry_idx = Some(max_entry_idx.map_or(entry_idx, |m| m.max(entry_idx)));
                    name_to_entry_idx.insert(name.clone(), entry_idx);
                    entry_map
                        .entry(entry_idx)
                        .or_insert_with(|| (name.clone(), BTreeMap::new()));
                }
            }
            if let Some(ref ir) = sym.table_ir {
                for ((res_type, name), &pin_id) in &ir.public_pins {
                    if res_type == type_name && ((pin_id >> 16) & 0xff) as u8 == type_id {
                        let entry_idx = (pin_id & 0xffff) as usize;
                        if let Some((existing_name, _)) = entry_map.get(&entry_idx) {
                            anyhow::ensure!(
                                existing_name == name || existing_name == &name.replace('.', "_"),
                                "Conflicting <public> ID 0x{pin_id:08x} in `{type_name}`: `{existing_name}` vs `{name}`"
                            );
                        }
                        max_entry_idx = Some(max_entry_idx.map_or(entry_idx, |m| m.max(entry_idx)));
                        name_to_entry_idx.entry(name.clone()).or_insert(entry_idx);
                        entry_map
                            .entry(entry_idx)
                            .or_insert_with(|| (name.clone(), BTreeMap::new()));
                    }
                }
            }
        }

        // 2. Populate rich multi-config values from `symbols.table_ir`.
        if let Some(ir) = symbols.and_then(|s| s.table_ir.as_ref()) {
            if let Some(ir_entries) = ir.entries.get(type_name) {
                for (entry_name, cfg_values) in ir_entries {
                    let idx = allocate_entry_slot(
                        entry_name,
                        &mut entry_map,
                        &mut name_to_entry_idx,
                        &mut max_entry_idx,
                    );
                    let (_, slot_cfgs) = entry_map.get_mut(&idx).unwrap();
                    for (cfg, val) in cfg_values {
                        slot_cfgs.insert(cfg.clone(), val.clone());
                    }
                }
            }
        }

        // 3. Populate legacy `string_values` and `file_resources` (filling only missing configs).
        if let Some(sym) = symbols {
            if type_name == "string" {
                for (name, val) in &sym.string_values {
                    let idx = allocate_entry_slot(
                        name,
                        &mut entry_map,
                        &mut name_to_entry_idx,
                        &mut max_entry_idx,
                    );
                    let (_, slot_cfgs) = entry_map.get_mut(&idx).unwrap();
                    slot_cfgs
                        .entry(ResourceConfig::default())
                        .or_insert_with(|| {
                            ResourceValueIr::Scalar(CompiledAttrValue::String(val.clone()))
                        });
                }
            }

            for ((res_type, qual, name), rel_path) in &sym.file_resources {
                if res_type == type_name {
                    let cfg = ResourceConfig::parse_qualifier(qual).unwrap_or_default();
                    let idx = allocate_entry_slot(
                        name,
                        &mut entry_map,
                        &mut name_to_entry_idx,
                        &mut max_entry_idx,
                    );
                    let (_, slot_cfgs) = entry_map.get_mut(&idx).unwrap();
                    slot_cfgs
                        .entry(cfg)
                        .or_insert_with(|| ResourceValueIr::FileRef {
                            relative_path: rel_path.clone(),
                            is_proto_xml: res_type != "raw" && rel_path.ends_with(".xml"),
                        });
                }
            }
        }

        // 4. Synthesize built-in entries (`mipmap/icon`, `attr/window*`, active `style` theme).
        let mut active_theme_entry_idx: Option<usize> = None;
        if type_name == "mipmap" {
            if let Some(icon) = icon_name {
                let idx = allocate_entry_slot(
                    "icon",
                    &mut entry_map,
                    &mut name_to_entry_idx,
                    &mut max_entry_idx,
                );
                let (_, slot_cfgs) = entry_map.get_mut(&idx).unwrap();
                for &(dpi, _size, qual) in &ICON_DENSITIES {
                    slot_cfgs.insert(
                        ResourceConfig::from_density(dpi),
                        ResourceValueIr::FileRef {
                            relative_path: format!("res/mipmap-{qual}/{icon}.png"),
                            is_proto_xml: false,
                        },
                    );
                }
            }
        } else if type_name == "attr" {
            for (attr_id, attr_name) in [
                (win_action_bar_id, "windowActionBar"),
                (win_no_title_id, "windowNoTitle"),
                (win_action_bar_overlay_id, "windowActionBarOverlay"),
            ] {
                if ((attr_id >> 16) & 0xff) as u8 == type_id {
                    let entry_idx = (attr_id & 0xffff) as usize;
                    max_entry_idx = Some(max_entry_idx.map_or(entry_idx, |m| m.max(entry_idx)));
                    name_to_entry_idx
                        .entry(attr_name.to_string())
                        .or_insert(entry_idx);
                    let (_, slot_cfgs) = entry_map
                        .entry(entry_idx)
                        .or_insert_with(|| (attr_name.to_string(), BTreeMap::new()));
                    slot_cfgs
                        .entry(ResourceConfig::default())
                        .or_insert_with(|| ResourceValueIr::Attr(AttrDefIr::default()));
                }
            }
        } else if type_name == "style" {
            let idx = name_to_entry_idx
                .get(active_theme)
                .or_else(|| name_to_entry_idx.get(&theme_norm))
                .copied()
                .unwrap_or_else(|| {
                    allocate_entry_slot(
                        active_theme,
                        &mut entry_map,
                        &mut name_to_entry_idx,
                        &mut max_entry_idx,
                    )
                });
            active_theme_entry_idx = Some(idx);
            let (_, slot_cfgs) = entry_map.get_mut(&idx).unwrap();
            if slot_cfgs.is_empty() {
                slot_cfgs.insert(
                    ResourceConfig::default(),
                    ResourceValueIr::Style {
                        parent: None,
                        items: BTreeMap::new(),
                    },
                );
            }
        }

        // 5. Fill any `id_map`-only entries that have no values yet with typed placeholders.
        for (entry_idx, (name, slot_cfgs)) in &mut entry_map {
            if !slot_cfgs.is_empty() {
                continue;
            }
            let placeholder = match type_name.as_str() {
                "string" => ResourceValueIr::Scalar(CompiledAttrValue::String(name.clone())),
                "style" => ResourceValueIr::Style {
                    parent: None,
                    items: BTreeMap::new(),
                },
                "attr" => ResourceValueIr::Attr(AttrDefIr::default()),
                "layout" => ResourceValueIr::FileRef {
                    relative_path: format!("res/layout/{name}.xml"),
                    is_proto_xml: true,
                },
                "mipmap" => ResourceValueIr::FileRef {
                    relative_path: format!("res/mipmap/{name}.png"),
                    is_proto_xml: false,
                },
                "color" => ResourceValueIr::Scalar(CompiledAttrValue::ColorArgb8(0)),
                "integer" => ResourceValueIr::Scalar(CompiledAttrValue::IntDec(0)),
                "dimen" => ResourceValueIr::Scalar(CompiledAttrValue::Dimension(0)),
                _ => {
                    let _ = entry_idx;
                    ResourceValueIr::Scalar(CompiledAttrValue::IntBoolean(false))
                }
            };
            slot_cfgs.insert(ResourceConfig::default(), placeholder);
        }

        let Some(max_idx) = max_entry_idx else {
            continue;
        };
        let entry_count = (max_idx + 1) as u32;

        // 6. Emit `TableTypeSpec` with exact AOSP `ResourceConfig::diff` bitmasks.
        let mut specs = vec![0u32; entry_count as usize];
        let mut distinct_configs: BTreeSet<ResourceConfig> = BTreeSet::new();
        for (&entry_idx, (_, cfg_map)) in &entry_map {
            let cfgs: Vec<&ResourceConfig> = cfg_map.keys().collect();
            specs[entry_idx] = compute_spec_mask(&cfgs);
            for cfg in cfgs {
                distinct_configs.insert(cfg.clone());
            }
        }

        type_chunks.push(AndroidChunk::TableTypeSpec(
            ResourceTypeSpecHeader {
                type_id_number: type_id,
                reserved_zero_byte: 0,
                reserved_zero_short: 0,
                total_entry_count: entry_count,
            },
            specs,
        ));

        // 7. Emit one dense `TableType` chunk per distinct `ResourceConfig` (64-byte config).
        for cfg in distinct_configs {
            let mut index = vec![0xffff_ffffu32; entry_count as usize];
            let mut entries = vec![None; entry_count as usize];
            let mut current_offset = 0u32;

            for (&entry_idx, (name, cfg_map)) in &entry_map {
                let Some(val_ir) = cfg_map.get(&cfg) else {
                    continue;
                };
                let key_idx = if let Some(&idx) = key_map.get(name) {
                    idx
                } else if type_name == "style" && Some(entry_idx) == active_theme_entry_idx {
                    theme_key
                } else {
                    let idx = key_strings.len() as u32;
                    key_strings.push(name.clone());
                    key_map.insert(name.clone(), idx);
                    idx
                };

                let entry = match val_ir {
                    ResourceValueIr::Scalar(cv) => {
                        let tv =
                            cv.to_typed_resource_value_with_interner(&mut get_or_add_global_string);
                        ResourceTableEntry {
                            entry_byte_size: 8,
                            entry_flags: 0,
                            key_string_index: key_idx,
                            table_value: ResourceTableValue::Simple(tv),
                        }
                    }
                    ResourceValueIr::DeferredRef { raw, is_attr } => {
                        let tv = if let Some(id) = resolve_reference_id(raw, catalog, symbols) {
                            TypedResourceValue::new(
                                if *is_attr {
                                    ResourceValueType::Attribute
                                } else {
                                    ResourceValueType::Reference
                                },
                                id,
                            )
                        } else {
                            let idx = get_or_add_global_string(raw);
                            TypedResourceValue::new(ResourceValueType::String, idx)
                        };
                        ResourceTableEntry {
                            entry_byte_size: 8,
                            entry_flags: 0,
                            key_string_index: key_idx,
                            table_value: ResourceTableValue::Simple(tv),
                        }
                    }
                    ResourceValueIr::FileRef { relative_path, .. } => {
                        let global_str_idx = get_or_add_global_string(relative_path);
                        ResourceTableEntry {
                            entry_byte_size: 8,
                            entry_flags: 0,
                            key_string_index: key_idx,
                            table_value: ResourceTableValue::Simple(TypedResourceValue::new(
                                ResourceValueType::String,
                                global_str_idx,
                            )),
                        }
                    }
                    ResourceValueIr::Style { parent, items } => {
                        let use_default_theme_bag = type_name == "style"
                            && Some(entry_idx) == active_theme_entry_idx
                            && items.is_empty()
                            && parent.is_none()
                            && cfg.is_default();

                        if use_default_theme_bag {
                            ResourceTableEntry {
                                entry_byte_size: 16,
                                entry_flags: 0x0001,
                                key_string_index: key_idx,
                                table_value: ResourceTableValue::Complex(
                                    0,
                                    default_theme_bag.clone(),
                                ),
                            }
                        } else {
                            let parent_id =
                                resolve_style_parent_id(name, parent.as_deref(), symbols);
                            // BTreeMap deduplicates identical u32 attr IDs (last wins) and sorts ascending!
                            let mut bag_map: BTreeMap<u32, TypedResourceValue> = BTreeMap::new();
                            for (attr_key, raw_val) in items {
                                let Some(attr_id) = resolve_style_attr_id(attr_key, symbols) else {
                                    continue;
                                };
                                let local_attr =
                                    attr_key.strip_prefix("android:").unwrap_or(attr_key);
                                let compiled = compile_attr_value(
                                    local_attr,
                                    raw_val,
                                    catalog,
                                    symbols,
                                    Strictness::Permissive,
                                )
                                .unwrap_or_else(|_| CompiledAttrValue::String(raw_val.clone()));
                                let tv = compiled.to_typed_resource_value_with_interner(
                                    &mut get_or_add_global_string,
                                );
                                bag_map.insert(attr_id, tv);
                            }
                            let bag: Vec<ResourceTableMapEntry> = bag_map
                                .into_iter()
                                .map(|(map_key_id, entry_value)| ResourceTableMapEntry {
                                    map_key_id,
                                    entry_value,
                                })
                                .collect();
                            ResourceTableEntry {
                                entry_byte_size: 16,
                                entry_flags: 0x0001,
                                key_string_index: key_idx,
                                table_value: ResourceTableValue::Complex(parent_id, bag),
                            }
                        }
                    }
                    ResourceValueIr::Plurals { items } => {
                        let bag: Vec<ResourceTableMapEntry> = items
                            .iter()
                            .map(|(&qty_id, text)| {
                                let str_idx = get_or_add_global_string(text);
                                ResourceTableMapEntry {
                                    map_key_id: qty_id,
                                    entry_value: TypedResourceValue::new(
                                        ResourceValueType::String,
                                        str_idx,
                                    ),
                                }
                            })
                            .collect();
                        ResourceTableEntry {
                            entry_byte_size: 16,
                            entry_flags: 0x0001,
                            key_string_index: key_idx,
                            table_value: ResourceTableValue::Complex(0, bag),
                        }
                    }
                    ResourceValueIr::Array { items } => {
                        let bag: Vec<ResourceTableMapEntry> = items
                            .iter()
                            .enumerate()
                            .map(|(idx, cv)| {
                                let tv = if let CompiledAttrValue::String(raw) = cv {
                                    if raw.starts_with('@') || raw.starts_with('?') {
                                        if let Some(id) =
                                            resolve_reference_id(raw, catalog, symbols)
                                        {
                                            TypedResourceValue::new(
                                                if raw.starts_with('?') {
                                                    ResourceValueType::Attribute
                                                } else {
                                                    ResourceValueType::Reference
                                                },
                                                id,
                                            )
                                        } else {
                                            cv.to_typed_resource_value_with_interner(
                                                &mut get_or_add_global_string,
                                            )
                                        }
                                    } else {
                                        cv.to_typed_resource_value_with_interner(
                                            &mut get_or_add_global_string,
                                        )
                                    }
                                } else {
                                    cv.to_typed_resource_value_with_interner(
                                        &mut get_or_add_global_string,
                                    )
                                };
                                ResourceTableMapEntry {
                                    map_key_id: res_make_array(idx),
                                    entry_value: tv,
                                }
                            })
                            .collect();
                        ResourceTableEntry {
                            entry_byte_size: 16,
                            entry_flags: 0x0001,
                            key_string_index: key_idx,
                            table_value: ResourceTableValue::Complex(0, bag),
                        }
                    }
                    ResourceValueIr::Attr(def) => {
                        let mut bag_map: BTreeMap<u32, TypedResourceValue> = BTreeMap::new();
                        if def.formats != 0 {
                            bag_map.insert(
                                ATTR_TYPE_MAP_KEY,
                                TypedResourceValue::new(ResourceValueType::IntDec, def.formats),
                            );
                        }
                        for (sym_name, &sym_val) in &def.symbols {
                            if let Some(sym_id) =
                                symbols.and_then(|s| s.get_resource_id("id", sym_name))
                            {
                                bag_map.insert(
                                    sym_id,
                                    TypedResourceValue::new(
                                        ResourceValueType::IntDec,
                                        sym_val as u32,
                                    ),
                                );
                            }
                        }
                        let bag: Vec<ResourceTableMapEntry> = bag_map
                            .into_iter()
                            .map(|(map_key_id, entry_value)| ResourceTableMapEntry {
                                map_key_id,
                                entry_value,
                            })
                            .collect();
                        ResourceTableEntry {
                            entry_byte_size: 16,
                            entry_flags: 0x0001,
                            key_string_index: key_idx,
                            table_value: ResourceTableValue::Complex(0, bag),
                        }
                    }
                };

                index[entry_idx] = current_offset;
                current_offset += entry.encoded_byte_len() as u32;
                entries[entry_idx] = Some(entry);
            }

            type_chunks.push(emit_type_chunk(type_id, &cfg, entry_count, index, entries));
        }
    }

    let type_pool_chunk = AndroidChunk::StringPool(types.clone(), Vec::new());
    let mut type_pool_bytes = Vec::new();
    type_pool_chunk.write(&mut type_pool_bytes)?;

    let type_strings_offset = 288u32;
    let key_strings_offset = 288u32 + type_pool_bytes.len() as u32;
    let last_public_type_id = types.len() as u32;
    let last_public_key_id = key_strings.len() as u32;

    let mut pkg_children = vec![
        AndroidChunk::StringPool(types, Vec::new()),
        AndroidChunk::StringPool(key_strings, Vec::new()),
    ];
    pkg_children.extend(type_chunks);

    let pkg_header = ResourcePackageHeader {
        package_id: 0x7f,
        package_name: package_name.to_string(),
        type_strings_offset,
        last_public_type_id,
        key_strings_offset,
        last_public_key_id,
        type_id_offset_val: 0,
    };

    let table_package = AndroidChunk::TablePackage(pkg_header, pkg_children);
    let table = AndroidChunk::Table(
        1,
        vec![
            AndroidChunk::StringPool(global_strings, Vec::new()),
            table_package,
        ],
    );

    Ok(table)
}

#[derive(Clone, Copy, Debug)]
pub struct ResourceCatalogEntry<'a> {
    entry: &'a ResourceTableEntry,
    id: ResourceIdentifier,
}

impl<'a> ResourceCatalogEntry<'a> {
    pub fn id(self) -> ResourceIdentifier {
        self.id
    }

    pub fn attribute_type_raw(self) -> u32 {
        if let ResourceTableValue::Complex(_, entries) = &self.entry.table_value {
            if !entries.is_empty() {
                return entries[0].entry_value.data_payload;
            }
        }
        0
    }

    pub fn lookup_value(&self, id: ResourceIdentifier) -> Option<TypedResourceValue> {
        if let ResourceTableValue::Complex(_, entries) = &self.entry.table_value {
            for entry in entries {
                if entry.map_key_id == u32::from(id) {
                    return Some(entry.entry_value);
                }
            }
        }
        None
    }
}

#[derive(Debug, Default)]
pub struct ResourceCatalogTable {
    package_chunks: Vec<AndroidChunk>,
}

impl ResourceCatalogTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn import_apk(&mut self, apk: &Path) -> Result<()> {
        let resources = crorust_common::unpack_single_entry_secure(apk, "resources.arsc")
            .with_context(|| format!("failed to extract resources.arsc from {}", apk.display()))?;
        let chunk = AndroidChunk::parse(&mut Cursor::new(resources))
            .with_context(|| "failed to parse resources.arsc chunk")?;
        self.import_chunk(&chunk);
        Ok(())
    }

    pub fn import_chunk(&mut self, chunk: &AndroidChunk) {
        if let AndroidChunk::Table(_, packages) = chunk {
            self.package_chunks.extend_from_slice(packages);
        }
    }

    pub fn merge_from(&mut self, other: &ResourceCatalogTable) {
        self.package_chunks.extend_from_slice(&other.package_chunks);
    }

    pub fn lookup_attribute_id(&self, name: &str) -> Result<u32> {
        if let Ok(entry) = self.entry_by_ref(ResourceIdentifierReference::attr(name)) {
            return Ok(u32::from(entry.id()));
        }
        lookup_framework_attribute(name)
            .with_context(|| format!("Framework attribute 'android:{name}' not found"))
    }

    pub fn entry_by_ref(&self, r: ResourceIdentifierReference) -> Result<ResourceCatalogEntry<'_>> {
        let pkg_id = if let Some(pkg) = r.package {
            if pkg == "android" {
                1
            } else {
                0x7f
            }
        } else {
            0x7f
        };

        let mut last_err = None;
        for chunk in &self.package_chunks {
            if let AndroidChunk::TablePackage(header, children) = chunk {
                if header.package_id == pkg_id as u32
                    || (pkg_id == 1 && header.package_name == "android")
                {
                    match self.find_entry_in_package(children, pkg_id, r.ty, r.name) {
                        Ok(entry) => return Ok(entry),
                        Err(e) => last_err = Some(e),
                    }
                }
            }
        }

        if let Some(err) = last_err {
            return Err(err);
        }
        bail!("Resource '{}' not found in table", r.name)
    }

    /// Enumerates every `(name, resource_id)` entry of `ty_name` (e.g. `"attr"`, `"color"`,
    /// `"id"`, `"style"`) in all loaded packages matching `pkg_id` (1 for framework `android`).
    ///
    /// Deduplicates entries that appear across multiple configuration `TableType` chunks and
    /// returns them sorted lexicographically by name.
    pub fn collect_entries_by_type(
        &self,
        pkg_id: u8,
        ty_name: &str,
    ) -> Result<BTreeMap<String, u32>> {
        let mut found_package = false;
        let mut found_type = false;
        let mut result = BTreeMap::new();

        for chunk in &self.package_chunks {
            if let AndroidChunk::TablePackage(header, children) = chunk {
                if header.package_id != pkg_id as u32
                    && !(pkg_id == 1 && header.package_name == "android")
                {
                    continue;
                }
                found_package = true;

                let types = if let Some(AndroidChunk::StringPool(strings, _)) = children.first() {
                    strings
                } else {
                    bail!("missing type strings pool");
                };

                let keys = if let Some(AndroidChunk::StringPool(strings, _)) = children.get(1) {
                    strings
                } else {
                    bail!("missing key strings pool");
                };

                let Some(ty_idx) = types
                    .iter()
                    .position(|t| t == ty_name)
                    .map(|i| (i + 1) as u8)
                else {
                    continue;
                };
                found_type = true;

                for child in &children[2..] {
                    if let AndroidChunk::TableType(type_header, _offsets, entries) = child {
                        if type_header.type_id_number != ty_idx {
                            continue;
                        }
                        for (entry_idx, entry_opt) in entries.iter().enumerate() {
                            if let Some(entry) = entry_opt {
                                if let Some(name) = keys.get(entry.key_string_index as usize) {
                                    let res_id = u32::from(ResourceIdentifier::new(
                                        pkg_id,
                                        ty_idx,
                                        entry_idx as u16,
                                    ));
                                    result.entry(name.clone()).or_insert(res_id);
                                }
                            }
                        }
                    }
                }
            }
        }

        if !found_package {
            bail!("package id 0x{pkg_id:02x} not found in resource table");
        }
        if !found_type {
            bail!("type '{ty_name}' not found in package");
        }
        Ok(result)
    }

    fn find_entry_in_package<'a>(
        &'a self,
        children: &'a [AndroidChunk],
        pkg_id: u8,
        ty_name: &str,
        entry_name: &str,
    ) -> Result<ResourceCatalogEntry<'a>> {
        let types = if let Some(AndroidChunk::StringPool(strings, _)) = children.first() {
            strings
        } else {
            bail!("missing type strings pool");
        };

        let keys = if let Some(AndroidChunk::StringPool(strings, _)) = children.get(1) {
            strings
        } else {
            bail!("missing key strings pool");
        };

        let ty_idx = types
            .iter()
            .position(|t| t == ty_name)
            .map(|i| (i + 1) as u8)
            .with_context(|| format!("type '{ty_name}' not found in package"))?;

        let norm_name = entry_name.replace('.', "_");
        let key_matches = |idx: u32| -> bool {
            keys.get(idx as usize)
                .is_some_and(|k| k == entry_name || k == &norm_name)
        };
        anyhow::ensure!(
            keys.iter().any(|k| k == entry_name || k == &norm_name),
            "key '{entry_name}' not found in package"
        );

        for chunk in &children[2..] {
            if let AndroidChunk::TableType(header, _offsets, entries) = chunk {
                if header.type_id_number == ty_idx {
                    for (entry_idx, entry_opt) in entries.iter().enumerate() {
                        if let Some(entry) = entry_opt {
                            if !key_matches(entry.key_string_index) {
                                continue;
                            }
                            let res_ref = ResourceIdentifier::new(pkg_id, ty_idx, entry_idx as u16);
                            return Ok(ResourceCatalogEntry { entry, id: res_ref });
                        }
                    }
                }
            }
        }

        bail!("Entry '{entry_name}' not found in type '{ty_name}'")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::chunk_stream::ResourceValueType;
    use crate::protocol::chunks::{
        ResourcePackageHeader, ResourceTableEntry, ResourceTableValue, ResourceTypeHeader,
    };

    #[test]
    fn test_find_entry_in_package_scans_past_colliding_key_pool_index() -> Result<()> {
        let children = vec![
            AndroidChunk::StringPool(vec!["style".to_string()], Vec::new()),
            AndroidChunk::StringPool(
                vec!["Foo_Bar".to_string(), "Foo.Bar".to_string()],
                Vec::new(),
            ),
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
                    key_string_index: 1,
                    table_value: ResourceTableValue::Simple(TypedResourceValue {
                        struct_byte_size: 8,
                        padding_zero: 0,
                        data_type_tag: ResourceValueType::IntDec as u8,
                        data_payload: 42,
                    }),
                })],
            ),
        ];
        let pkg = AndroidChunk::TablePackage(
            ResourcePackageHeader {
                package_id: 0x7f,
                package_name: "com.example".to_string(),
                type_strings_offset: 0,
                last_public_type_id: 0,
                key_strings_offset: 0,
                last_public_key_id: 0,
                type_id_offset_val: 0,
            },
            children.clone(),
        );

        let mut table = ResourceCatalogTable::default();
        table.import_chunk(&AndroidChunk::Table(1, vec![pkg]));

        let found = table.find_entry_in_package(&children, 0x7f, "style", "Foo.Bar")?;
        assert_eq!(found.id.0, 0x7f01_0000);
        assert_eq!(found.entry.key_string_index, 1);
        Ok(())
    }
}
