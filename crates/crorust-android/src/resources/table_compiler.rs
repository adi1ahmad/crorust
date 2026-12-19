use super::attribute_index::{
    lookup_framework_attribute, ATTR_WINDOW_ACTION_BAR, ATTR_WINDOW_ACTION_BAR_OVERLAY,
    ATTR_WINDOW_NO_TITLE,
};
use super::symbol_catalog::{ResourceIdentifierReference, ResourceSymbols};
use crate::protocol::chunk_stream::ResourceValueType;
use crate::protocol::chunks::{
    AndroidChunk, ResourceIdentifier, ResourcePackageHeader, ResourceTableEntry,
    ResourceTableMapEntry, ResourceTableValue, ResourceTypeHeader, ResourceTypeSpecHeader,
    TypedResourceValue,
};
use anyhow::{bail, Context, Result};
use std::collections::BTreeMap;
use std::io::Cursor;
use std::path::Path;

const ICON_DENSITIES: [(u16, u32); 5] = [(160, 48), (240, 72), (320, 96), (480, 144), (640, 192)];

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
            .map(move |&(_dpi, size)| (format!("res/{icon}/{icon}{size}.png"), size))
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

pub fn compile_resources(
    package_name: &str,
    icon_name: Option<&str>,
    theme_name: Option<&str>,
    symbols: Option<&ResourceSymbols>,
) -> Result<AndroidChunk> {
    let mut global_strings: Vec<String> = if let Some(icon) = icon_name {
        ICON_DENSITIES
            .iter()
            .map(|&(_dpi, size)| format!("res/{icon}/{icon}{size}.png"))
            .collect()
    } else {
        Vec::new()
    };
    let mut global_string_map: BTreeMap<String, u32> = global_strings
        .iter()
        .enumerate()
        .map(|(i, s)| (s.clone(), i as u32))
        .collect();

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

    // Preserve exact 1-based type IDs from `symbols.id_map` (`0x7fTTNNNN`) so compiled
    // ARSC chunks always match the constants emitted into `R.class`.
    let mut type_id_to_name: BTreeMap<u8, String> = BTreeMap::new();
    let mut name_to_type_id: BTreeMap<String, u8> = BTreeMap::new();

    if let Some(sym) = symbols {
        for ((res_type, _), &id) in &sym.id_map {
            let tid = ((id >> 16) & 0xff) as u8;
            if tid > 0 && !name_to_type_id.contains_key(res_type) {
                type_id_to_name
                    .entry(tid)
                    .or_insert_with(|| res_type.clone());
                name_to_type_id.insert(res_type.clone(), tid);
            }
        }
        for res_type in &sym.types {
            if !name_to_type_id.contains_key(res_type) {
                let next_tid = type_id_to_name.keys().copied().max().unwrap_or(0) + 1;
                type_id_to_name.insert(next_tid, res_type.clone());
                name_to_type_id.insert(res_type.clone(), next_tid);
            }
        }
    }

    let mut ensure_type = |tname: &str| {
        if !name_to_type_id.contains_key(tname) {
            let next_tid = type_id_to_name.keys().copied().max().unwrap_or(0) + 1;
            type_id_to_name.insert(next_tid, tname.to_string());
            name_to_type_id.insert(tname.to_string(), next_tid);
        }
    };

    if symbols.is_none() || icon_name.is_some() {
        ensure_type("mipmap");
    }
    ensure_type("attr");
    ensure_type("style");
    if symbols.is_none() || symbols.is_some_and(|s| !s.string_values.is_empty()) {
        ensure_type("string");
    }

    let max_type_id = type_id_to_name.keys().copied().max().unwrap_or(0);
    let types: Vec<String> = (1..=max_type_id)
        .map(|tid| {
            type_id_to_name
                .get(&tid)
                .cloned()
                .unwrap_or_else(|| format!("_reserved_{tid}"))
        })
        .collect();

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

    let default_theme = "Theme_AppCompat_NoActionBar";
    let active_theme = theme_name.unwrap_or(default_theme);
    let theme_norm = active_theme.replace('.', "_");
    let theme_key = get_or_add_key(&theme_norm);
    if active_theme.contains('.') {
        get_or_add_key(active_theme);
    }

    if let Some(sym) = symbols {
        for (_, name) in sym.id_map.keys() {
            get_or_add_key(name);
        }
        for name in sym.string_values.keys() {
            get_or_add_key(name);
        }
        for (_, name) in sym.file_resources.keys() {
            get_or_add_key(name);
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

    let mut theme_bag = vec![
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
    // AOSP ResTable::lockBag binary-searches ResTable_map entries by ascending `name.ident`.
    theme_bag.sort_by_key(|entry| entry.map_key_id);
    theme_bag.dedup_by_key(|entry| entry.map_key_id);

    let mut type_chunks = Vec::new();

    for (type_idx, type_name) in types.iter().enumerate() {
        let type_id = (type_idx + 1) as u8;

        if type_name == "mipmap" {
            let mut other_mipmaps: BTreeMap<usize, String> = BTreeMap::new();
            let mut max_entry_idx: Option<usize> = None;

            if let Some(sym) = symbols {
                for ((res_type, name), &id) in &sym.id_map {
                    if res_type == "mipmap" {
                        let entry_idx = (id & 0xffff) as usize;
                        max_entry_idx = Some(max_entry_idx.map_or(entry_idx, |m| m.max(entry_idx)));
                        if name != "icon" || icon_name.is_none() {
                            other_mipmaps.insert(entry_idx, name.clone());
                        }
                    }
                }
                for (res_type, name) in sym.file_resources.keys() {
                    if res_type == "mipmap"
                        && (name != "icon" || icon_name.is_none())
                        && !other_mipmaps.values().any(|n| n == name)
                    {
                        let idx = max_entry_idx.map_or(0, |m| m + 1);
                        max_entry_idx = Some(idx);
                        other_mipmaps.insert(idx, name.clone());
                    }
                }
            }

            let icon_entry_idx = if icon_name.is_some() {
                let idx = symbols
                    .and_then(|s| {
                        s.id_map
                            .get(&("mipmap".to_string(), "icon".to_string()))
                            .map(|id| (*id & 0xffff) as usize)
                    })
                    .unwrap_or_else(|| {
                        if other_mipmaps.contains_key(&0) {
                            max_entry_idx.map_or(0, |m| m + 1)
                        } else {
                            0
                        }
                    });
                max_entry_idx = Some(max_entry_idx.map_or(idx, |m| m.max(idx)));
                Some(idx)
            } else {
                None
            };

            if let Some(max_idx) = max_entry_idx {
                let entry_count = (max_idx + 1) as u32;
                let mut specs = vec![0u32; entry_count as usize];
                if let Some(icon_idx) = icon_entry_idx {
                    specs[icon_idx] = 256;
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

                if let Some(icon_idx) = icon_entry_idx {
                    let icon_key = key_map.get("icon").copied().unwrap_or(0);
                    for (string_id, &(density, _size)) in ICON_DENSITIES.iter().enumerate() {
                        let mut index = vec![0xffff_ffff; entry_count as usize];
                        let mut entries = vec![None; entry_count as usize];
                        index[icon_idx] = 0;
                        entries[icon_idx] = Some(ResourceTableEntry {
                            entry_byte_size: 8,
                            entry_flags: 0,
                            key_string_index: icon_key,
                            table_value: ResourceTableValue::Simple(TypedResourceValue::new(
                                ResourceValueType::String,
                                string_id as u32,
                            )),
                        });

                        let mut config = vec![0u8; 48];
                        config[0] = 48;
                        // ResTable_config::density lives at bytes 14..16 inside screenType
                        // (size[0..4], imsi[4..8], locale[8..12], orientation[12], touchscreen[13], density[14..16]).
                        config[14] = (density & 0xff) as u8;
                        config[15] = (density >> 8) as u8;

                        type_chunks.push(AndroidChunk::TableType(
                            ResourceTypeHeader {
                                type_id_number: type_id,
                                configuration_flags: 0,
                                reserved_word: 0,
                                total_entry_count: entry_count,
                                entries_byte_offset: 20
                                    + config.len() as u32
                                    + (index.len() * 4) as u32,
                                config_payload: config,
                            },
                            index,
                            entries,
                        ));
                    }
                }

                if !other_mipmaps.is_empty() {
                    let mut index = vec![0xffff_ffff; entry_count as usize];
                    let mut entries = vec![None; entry_count as usize];
                    let mut current_offset = 0u32;

                    for (&entry_idx, name) in &other_mipmaps {
                        let key_idx = key_map.get(name).copied().unwrap_or(0);
                        let rel_path = symbols
                            .and_then(|s| {
                                s.file_resources.get(&("mipmap".to_string(), name.clone()))
                            })
                            .cloned()
                            .unwrap_or_else(|| format!("res/mipmap/{name}.png"));
                        let global_str_idx = get_or_add_global_string(&rel_path);
                        let entry = ResourceTableEntry {
                            entry_byte_size: 8,
                            entry_flags: 0,
                            key_string_index: key_idx,
                            table_value: ResourceTableValue::Simple(TypedResourceValue::new(
                                ResourceValueType::String,
                                global_str_idx,
                            )),
                        };
                        let mut entry_bytes = Vec::new();
                        entry.write(&mut entry_bytes)?;
                        index[entry_idx] = current_offset;
                        current_offset += entry_bytes.len() as u32;
                        entries[entry_idx] = Some(entry);
                    }

                    let mut config = vec![0u8; 48];
                    config[0] = 48;
                    type_chunks.push(AndroidChunk::TableType(
                        ResourceTypeHeader {
                            type_id_number: type_id,
                            configuration_flags: 0,
                            reserved_word: 0,
                            total_entry_count: entry_count,
                            entries_byte_offset: 20
                                + config.len() as u32
                                + (index.len() * 4) as u32,
                            config_payload: config,
                        },
                        index,
                        entries,
                    ));
                }
            }
        } else if type_name == "style" {
            let mut style_entries: BTreeMap<usize, String> = BTreeMap::new();
            let mut max_entry_idx: Option<usize> = None;

            if let Some(sym) = symbols {
                for ((res_type, name), &id) in &sym.id_map {
                    if res_type == "style" {
                        let entry_idx = (id & 0xffff) as usize;
                        max_entry_idx = Some(max_entry_idx.map_or(entry_idx, |m| m.max(entry_idx)));
                        style_entries.insert(entry_idx, name.clone());
                    }
                }
            }

            let theme_entry_idx = symbols
                .and_then(|s| {
                    s.id_map
                        .get(&("style".to_string(), theme_norm.clone()))
                        .or_else(|| {
                            s.id_map
                                .get(&("style".to_string(), active_theme.to_string()))
                        })
                        .map(|id| (*id & 0xffff) as usize)
                })
                .unwrap_or_else(|| {
                    if style_entries.contains_key(&0) {
                        max_entry_idx.map_or(0, |m| m + 1)
                    } else {
                        0
                    }
                });
            max_entry_idx = Some(max_entry_idx.map_or(theme_entry_idx, |m| m.max(theme_entry_idx)));
            style_entries
                .entry(theme_entry_idx)
                .or_insert_with(|| theme_norm.clone());

            let entry_count = (max_entry_idx.unwrap_or(0) + 1) as u32;
            let specs = vec![0u32; entry_count as usize];
            type_chunks.push(AndroidChunk::TableTypeSpec(
                ResourceTypeSpecHeader {
                    type_id_number: type_id,
                    reserved_zero_byte: 0,
                    reserved_zero_short: 0,
                    total_entry_count: entry_count,
                },
                specs,
            ));

            let mut index = vec![0xffff_ffff; entry_count as usize];
            let mut entries = vec![None; entry_count as usize];
            let mut current_offset = 0u32;

            for (&entry_idx, name) in &style_entries {
                let key_idx = if entry_idx == theme_entry_idx {
                    key_map.get(name).copied().unwrap_or(theme_key)
                } else {
                    key_map.get(name).copied().unwrap_or(0)
                };
                let bag = if entry_idx == theme_entry_idx {
                    theme_bag.clone()
                } else {
                    Vec::new()
                };
                let entry = ResourceTableEntry {
                    entry_byte_size: 16,
                    entry_flags: 0x0001,
                    key_string_index: key_idx,
                    table_value: ResourceTableValue::Complex(0, bag),
                };
                let mut entry_bytes = Vec::new();
                entry.write(&mut entry_bytes)?;
                index[entry_idx] = current_offset;
                current_offset += entry_bytes.len() as u32;
                entries[entry_idx] = Some(entry);
            }

            let mut config = vec![0u8; 48];
            config[0] = 48;

            type_chunks.push(AndroidChunk::TableType(
                ResourceTypeHeader {
                    type_id_number: type_id,
                    configuration_flags: 0,
                    reserved_word: 0,
                    total_entry_count: entry_count,
                    entries_byte_offset: 20 + config.len() as u32 + (index.len() * 4) as u32,
                    config_payload: config,
                },
                index,
                entries,
            ));
        } else if type_name == "string" {
            if let Some(sym) = symbols {
                let mut string_entries: BTreeMap<usize, (String, String)> = BTreeMap::new();
                let mut next_entry_idx: Option<usize> = None;

                for ((res_type, name), &id) in &sym.id_map {
                    if res_type == "string" {
                        let entry_idx = (id & 0xffff) as usize;
                        next_entry_idx =
                            Some(next_entry_idx.map_or(entry_idx, |m| m.max(entry_idx)));
                        let val = sym
                            .string_values
                            .get(name)
                            .cloned()
                            .unwrap_or_else(|| name.clone());
                        string_entries.insert(entry_idx, (name.clone(), val));
                    }
                }

                for (name, val) in &sym.string_values {
                    let already_mapped = string_entries.values().any(|(n, _)| n == name);
                    if !already_mapped {
                        let idx = next_entry_idx.map_or(0, |m| m + 1);
                        next_entry_idx = Some(idx);
                        string_entries.insert(idx, (name.clone(), val.clone()));
                    }
                }

                if let Some(max_idx) = next_entry_idx {
                    let entry_count = (max_idx + 1) as u32;

                    let specs = vec![0u32; entry_count as usize];
                    type_chunks.push(AndroidChunk::TableTypeSpec(
                        ResourceTypeSpecHeader {
                            type_id_number: type_id,
                            reserved_zero_byte: 0,
                            reserved_zero_short: 0,
                            total_entry_count: entry_count,
                        },
                        specs,
                    ));

                    let mut index = vec![0xffff_ffff; entry_count as usize];
                    let mut entries = vec![None; entry_count as usize];
                    let mut current_offset = 0u32;

                    for (&entry_idx, (name, val)) in &string_entries {
                        let key_idx = key_map.get(name).copied().unwrap_or(0);
                        let global_str_idx = get_or_add_global_string(val);

                        let entry = ResourceTableEntry {
                            entry_byte_size: 8,
                            entry_flags: 0,
                            key_string_index: key_idx,
                            table_value: ResourceTableValue::Simple(TypedResourceValue::new(
                                ResourceValueType::String,
                                global_str_idx,
                            )),
                        };

                        let mut entry_bytes = Vec::new();
                        entry.write(&mut entry_bytes)?;

                        index[entry_idx] = current_offset;
                        current_offset += entry_bytes.len() as u32;
                        entries[entry_idx] = Some(entry);
                    }

                    let mut config = vec![0u8; 48];
                    config[0] = 48;

                    type_chunks.push(AndroidChunk::TableType(
                        ResourceTypeHeader {
                            type_id_number: type_id,
                            configuration_flags: 0,
                            reserved_word: 0,
                            total_entry_count: entry_count,
                            entries_byte_offset: 20
                                + config.len() as u32
                                + (index.len() * 4) as u32,
                            config_payload: config,
                        },
                        index,
                        entries,
                    ));
                }
            }
        } else if let Some(sym) = symbols {
            // Reserve explicit indices from sym.id_map first so unmapped file resources
            // never collide with or overwrite R.class constant IDs.
            let mut combined_entries: BTreeMap<usize, (String, Option<String>)> = BTreeMap::new();
            let mut next_entry_idx: Option<usize> = None;

            for ((t, name), &id) in &sym.id_map {
                if t == type_name {
                    let entry_idx = (id & 0xffff) as usize;
                    next_entry_idx = Some(next_entry_idx.map_or(entry_idx, |m| m.max(entry_idx)));
                    let rel_path = sym.file_resources.get(&(t.clone(), name.clone())).cloned();
                    combined_entries.insert(entry_idx, (name.clone(), rel_path));
                }
            }

            for ((t, name), rel_path) in &sym.file_resources {
                if t == type_name && !sym.id_map.contains_key(&(t.clone(), name.clone())) {
                    let idx = next_entry_idx.map_or(0, |m| m + 1);
                    next_entry_idx = Some(idx);
                    combined_entries.insert(idx, (name.clone(), Some(rel_path.clone())));
                }
            }

            if let Some(max_idx) = next_entry_idx {
                let entry_count = (max_idx + 1) as u32;
                type_chunks.push(AndroidChunk::TableTypeSpec(
                    ResourceTypeSpecHeader {
                        type_id_number: type_id,
                        reserved_zero_byte: 0,
                        reserved_zero_short: 0,
                        total_entry_count: entry_count,
                    },
                    vec![0u32; entry_count as usize],
                ));

                let mut index = vec![0xffff_ffff; entry_count as usize];
                let mut entries = vec![None; entry_count as usize];
                let mut current_offset = 0u32;

                for (&entry_idx, (name, file_path)) in &combined_entries {
                    let key_idx = key_map.get(name).copied().unwrap_or(0);
                    let entry = if let Some(rel_path) = file_path {
                        let global_str_idx = get_or_add_global_string(rel_path);
                        ResourceTableEntry {
                            entry_byte_size: 8,
                            entry_flags: 0,
                            key_string_index: key_idx,
                            table_value: ResourceTableValue::Simple(TypedResourceValue::new(
                                ResourceValueType::String,
                                global_str_idx,
                            )),
                        }
                    } else if type_name == "attr" {
                        ResourceTableEntry {
                            entry_byte_size: 16,
                            entry_flags: 0x0001,
                            key_string_index: key_idx,
                            table_value: ResourceTableValue::Complex(0, Vec::new()),
                        }
                    } else if type_name == "layout" {
                        let fallback_path = format!("res/layout/{name}.xml");
                        let global_str_idx = get_or_add_global_string(&fallback_path);
                        ResourceTableEntry {
                            entry_byte_size: 8,
                            entry_flags: 0,
                            key_string_index: key_idx,
                            table_value: ResourceTableValue::Simple(TypedResourceValue::new(
                                ResourceValueType::String,
                                global_str_idx,
                            )),
                        }
                    } else {
                        let val_type = match type_name.as_str() {
                            "color" => ResourceValueType::IntColorArgb8,
                            "integer" => ResourceValueType::IntDec,
                            "dimen" => ResourceValueType::Dimension,
                            _ => ResourceValueType::IntBoolean,
                        };
                        ResourceTableEntry {
                            entry_byte_size: 8,
                            entry_flags: 0,
                            key_string_index: key_idx,
                            table_value: ResourceTableValue::Simple(TypedResourceValue::new(
                                val_type, 0,
                            )),
                        }
                    };
                    let mut entry_bytes = Vec::new();
                    entry.write(&mut entry_bytes)?;
                    index[entry_idx] = current_offset;
                    current_offset += entry_bytes.len() as u32;
                    entries[entry_idx] = Some(entry);
                }

                let mut config = vec![0u8; 48];
                config[0] = 48;
                type_chunks.push(AndroidChunk::TableType(
                    ResourceTypeHeader {
                        type_id_number: type_id,
                        configuration_flags: 0,
                        reserved_word: 0,
                        total_entry_count: entry_count,
                        entries_byte_offset: 20 + config.len() as u32 + (index.len() * 4) as u32,
                        config_payload: config,
                    },
                    index,
                    entries,
                ));
            }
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

        for chunk in &self.package_chunks {
            if let AndroidChunk::TablePackage(header, children) = chunk {
                if header.package_id == pkg_id as u32
                    || (pkg_id == 1 && header.package_name == "android")
                {
                    return self.find_entry_in_package(children, pkg_id, r.ty, r.name);
                }
            }
        }

        bail!("Resource '{}' not found in table", r.name)
    }

    /// Enumerates every `(name, resource_id)` entry of `ty_name` (e.g. `"attr"`, `"color"`,
    /// `"id"`, `"style"`) in the loaded package matching `pkg_id` (1 for framework `android`).
    ///
    /// Deduplicates entries that appear across multiple configuration `TableType` chunks and
    /// returns them sorted lexicographically by name.
    pub fn collect_entries_by_type(
        &self,
        pkg_id: u8,
        ty_name: &str,
    ) -> Result<BTreeMap<String, u32>> {
        for chunk in &self.package_chunks {
            if let AndroidChunk::TablePackage(header, children) = chunk {
                if header.package_id != pkg_id as u32
                    && !(pkg_id == 1 && header.package_name == "android")
                {
                    continue;
                }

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

                let mut result = BTreeMap::new();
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
                return Ok(result);
            }
        }

        bail!("package id 0x{pkg_id:02x} not found in resource table")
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
        let key_idx = keys
            .iter()
            .position(|k| k == entry_name || k == &norm_name)
            .with_context(|| format!("key '{entry_name}' not found in package"))?
            as u32;

        for chunk in &children[2..] {
            if let AndroidChunk::TableType(header, _offsets, entries) = chunk {
                if header.type_id_number == ty_idx {
                    for (entry_idx, entry_opt) in entries.iter().enumerate() {
                        if let Some(entry) = entry_opt {
                            if entry.key_string_index == key_idx {
                                let res_ref =
                                    ResourceIdentifier::new(pkg_id, ty_idx, entry_idx as u16);
                                return Ok(ResourceCatalogEntry { entry, id: res_ref });
                            }
                        }
                    }
                }
            }
        }

        bail!("Entry '{entry_name}' not found in type '{ty_name}'")
    }
}
