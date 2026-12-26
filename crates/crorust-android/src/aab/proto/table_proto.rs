use crate::manifest::typed_values::{compile_attr_value, CompiledAttrValue, Strictness};
use crate::manifest::AndroidXmlManifestDescriptor;
use crate::resources::attribute_index::{
    ATTR_WINDOW_ACTION_BAR, ATTR_WINDOW_ACTION_BAR_OVERLAY, ATTR_WINDOW_NO_TITLE,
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

use super::wire::ProtoWriter;
use super::xml_proto::compiled_attr_to_proto_item;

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
    raw_str: &str,
    symbols: Option<&ResourceSymbols>,
    framework_table: Option<&ResourceCatalogTable>,
) -> ProtoWriter {
    let mut item = ProtoWriter::new();
    match cv {
        CompiledAttrValue::EscapedString(s) => {
            let mut sv = ProtoWriter::new();
            sv.write_string(1, s);
            item.write_message(2, &sv);
        }
        CompiledAttrValue::String(s) => {
            if let Some(stripped) = s.strip_prefix('@') {
                let normalized = stripped.strip_prefix('+').unwrap_or(stripped);
                let mut ref_msg = ProtoWriter::new();
                if let Some(id_val) = resolve_proto_ref_id(s, symbols, framework_table) {
                    ref_msg.write_uint32(2, id_val);
                }
                ref_msg.write_string(3, normalized);
                item.write_message(1, &ref_msg);
            } else if let Some(stripped) = s.strip_prefix('?') {
                let normalized = stripped.strip_prefix('+').unwrap_or(stripped);
                let mut ref_msg = ProtoWriter::new();
                ref_msg.write_uint32(1, 1); // ATTRIBUTE
                if let Some(id_val) = resolve_proto_ref_id(s, symbols, framework_table) {
                    ref_msg.write_uint32(2, id_val);
                }
                ref_msg.write_string(3, normalized);
                item.write_message(1, &ref_msg);
            } else {
                let mut sv = ProtoWriter::new();
                sv.write_string(1, s);
                item.write_message(2, &sv);
            }
        }
        other => {
            if let Some(w) = compiled_attr_to_proto_item(raw_str, other.clone(), symbols) {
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
    framework_table: Option<&ResourceCatalogTable>,
) {
    let fallback_catalog = ResourceCatalogTable::default();
    let catalog = framework_table.unwrap_or(&fallback_catalog);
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
                let item = compiled_value_to_proto_item_for_table(cv, "", symbols, framework_table);
                v.write_message(4, &item);
            }
            ResourceValueIr::DeferredRef { raw, is_attr } => {
                let mut item = ProtoWriter::new();
                let mut ref_msg = ProtoWriter::new();
                if *is_attr {
                    ref_msg.write_uint32(1, 1); // ATTRIBUTE
                }
                if let Some(id_val) = resolve_proto_ref_id(raw, symbols, framework_table) {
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
                        catalog,
                        symbols,
                        Strictness::Permissive,
                    )
                    .unwrap_or_else(|_| CompiledAttrValue::String(raw_val.clone()));
                    let item = compiled_value_to_proto_item_for_table(
                        &compiled,
                        raw_val,
                        symbols,
                        framework_table,
                    );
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
                    let raw_s = match cv {
                        CompiledAttrValue::String(s) => s.as_str(),
                        _ => "",
                    };
                    let item =
                        compiled_value_to_proto_item_for_table(cv, raw_s, symbols, framework_table);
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
    encode_resource_table_with_framework(manifest, has_icon, symbols, None)
}

pub fn encode_resource_table_with_framework(
    manifest: &AndroidXmlManifestDescriptor,
    has_icon: bool,
    symbols: Option<&ResourceSymbols>,
    framework_table: Option<&ResourceCatalogTable>,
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
        if let Some(ref ir) = sym.table_ir {
            for ((res_type, res_name), &pin_id) in &ir.public_pins {
                let type_id = (pin_id >> 16) & 0xff;
                let entry_idx = pin_id & 0xffff;
                if type_id > 0 {
                    grouped
                        .entry((type_id, res_type.clone()))
                        .or_default()
                        .entry(entry_idx)
                        .or_insert_with(|| res_name.clone());
                }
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
                    .filter(|m| !m.is_empty())
                {
                    write_ir_entry(
                        &mut type_msg,
                        entry_idx,
                        &res_name,
                        cfg_map,
                        Some(sym),
                        framework_table,
                    );
                    continue;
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
        // Contiguous 1-based fallback layout: attr (1), optional mipmap (2), style (next), string (next)
        let mut next_type_id = 1u32;

        let mut attr_type = ProtoWriter::new();
        let mut attr_type_id = ProtoWriter::new();
        attr_type_id.write_uint32(1, next_type_id);
        next_type_id += 1;
        attr_type.write_message(1, &attr_type_id);
        attr_type.write_string(2, "attr");
        write_typed_placeholder_entry(&mut attr_type, 1, "attr", "windowActionBar");
        write_typed_placeholder_entry(&mut attr_type, 2, "attr", "windowNoTitle");
        write_typed_placeholder_entry(&mut attr_type, 3, "attr", "windowActionBarOverlay");
        pkg.write_message(3, &attr_type);

        if has_icon {
            let mut mipmap_type = ProtoWriter::new();
            let mut mipmap_type_id = ProtoWriter::new();
            mipmap_type_id.write_uint32(1, next_type_id);
            next_type_id += 1;
            mipmap_type.write_message(1, &mipmap_type_id);
            mipmap_type.write_string(2, "mipmap");
            write_icon_mipmap_entry(&mut mipmap_type, 0, "icon");
            pkg.write_message(3, &mipmap_type);
        }

        let mut style_type = ProtoWriter::new();
        let mut style_type_id = ProtoWriter::new();
        style_type_id.write_uint32(1, next_type_id);
        next_type_id += 1;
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
                (0x7f01_0001, false),
                (0x7f01_0002, true),
                (0x7f01_0003, false),
            ],
        );
        pkg.write_message(3, &style_type);

        let mut string_type = ProtoWriter::new();
        let mut string_type_id = ProtoWriter::new();
        string_type_id.write_uint32(1, next_type_id);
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

pub(super) fn resolve_proto_ref_id(
    val: &str,
    symbols: Option<&ResourceSymbols>,
    framework_table: Option<&ResourceCatalogTable>,
) -> Option<u32> {
    resolve_proto_ref_id_with_icon(val, symbols, framework_table, true)
}

pub(super) fn resolve_proto_ref_id_with_icon(
    val: &str,
    symbols: Option<&ResourceSymbols>,
    framework_table: Option<&ResourceCatalogTable>,
    has_icon: bool,
) -> Option<u32> {
    let stripped = val.strip_prefix('@').or_else(|| val.strip_prefix('?'))?;
    let stripped = stripped.strip_prefix('+').unwrap_or(stripped);
    if let Some(android_ref) = stripped.strip_prefix("android:") {
        let (res_type, res_name) = android_ref.split_once('/').unwrap_or(("attr", android_ref));
        return crate::resources::attribute_index::lookup_framework_resource(res_type, res_name)
            .or_else(|| {
                framework_table.and_then(|t| {
                    let ref_str = format!("android:{res_type}/{res_name}");
                    let r = crate::resources::ResourceIdentifierReference::parse(&ref_str).ok()?;
                    t.entry_by_ref(r).ok().map(|e| u32::from(e.id()))
                })
            });
    }
    let without_pkg = stripped
        .split_once(':')
        .map(|(_, rest)| rest)
        .unwrap_or(stripped);
    let (res_type, res_name) = without_pkg.split_once('/').unwrap_or(("attr", without_pkg));
    if let Some(sym) = symbols {
        if let Some(id) = sym.get_resource_id(res_type, res_name) {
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
        // Matches the contiguous `symbols == None` fallback type IDs in
        // `encode_resource_table_with_framework`: attr=1, optional mipmap=2, style=next, string=next.
        let style_tid = if has_icon { 3u32 } else { 2u32 };
        let string_tid = if has_icon { 4u32 } else { 3u32 };
        match (res_type, res_name) {
            ("string", "app_name") => Some(0x7f00_0000 | (string_tid << 16)),
            ("mipmap", "icon") if has_icon => Some(0x7f02_0000),
            ("style", _) => Some(0x7f00_0000 | (style_tid << 16)),
            ("attr", "windowActionBar") => Some(0x7f01_0001),
            ("attr", "windowNoTitle") => Some(0x7f01_0002),
            ("attr", "windowActionBarOverlay") => Some(0x7f01_0003),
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

#[cfg(test)]
mod tests {
    use super::super::wire::XML_ELEMENT_ATTRIBUTE;
    use super::super::xml_proto::encode_xml_resource_proto;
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
        write_ir_entry(&mut style_type, 0, "MyTheme", &style_cfg, None, None);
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
        write_ir_entry(&mut attr_type, 0, "orientationMode", &attr_cfg, None, None);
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
        write_ir_entry(&mut arr_type, 0, "my_array", &arr_cfg, None, None);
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
        write_ir_entry(&mut pl_type, 0, "my_plurals", &pl_cfg, None, None);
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

    #[test]
    fn test_aab_fallback_contiguous_type_ids_dotted_style_and_app_id_expansion() {
        use crate::manifest::{
            ActivityComponentDescriptor, AndroidApplicationDescriptor, AndroidQueriesDescriptor,
            AndroidReceiverDescriptor, AndroidServiceDescriptor, AndroidXmlManifestDescriptor,
        };

        // 1. Contiguous fallback type IDs when symbols == None && has_icon == false:
        //    attr = 1, style = 2, string = 3 (no skipped ID 2).
        let manifest = AndroidXmlManifestDescriptor {
            package: Some("com.example.aab".to_string()),
            queries: vec![AndroidQueriesDescriptor {
                packages: vec!["${applicationId}.helper".to_string()],
                providers: vec!["${applicationId}.qprov".to_string()],
                intents: Vec::new(),
            }],
            application: AndroidApplicationDescriptor {
                label: Some("AabTest".to_string()),
                activities: vec![ActivityComponentDescriptor {
                    name: Some("${applicationId}.MainActivity".to_string()),
                    ..Default::default()
                }],
                services: vec![AndroidServiceDescriptor {
                    name: "${applicationId}.SyncService".to_string(),
                    ..Default::default()
                }],
                receivers: vec![AndroidReceiverDescriptor {
                    name: "${applicationId}.BootReceiver".to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            ..Default::default()
        };

        let pb_table = encode_resource_table_with_framework(&manifest, false, None, None).unwrap();
        let table_fields = decode_fields(&pb_table);
        let pkg_fields = decode_fields(get_bytes(&table_fields, 2));
        let mut type_ids_and_names = Vec::new();
        for (n, wt, v) in &pkg_fields {
            if *n == 3 && *wt == 2 {
                let ProtoVal::Bytes(b) = v else { continue };
                let tf = decode_fields(b);
                let tid_fields = decode_fields(get_bytes(&tf, 1));
                let tid = match tid_fields[0].2 {
                    ProtoVal::Varint(id) => id,
                    _ => panic!("expected varint type_id"),
                };
                let tname = std::str::from_utf8(get_bytes(&tf, 2)).unwrap().to_string();
                type_ids_and_names.push((tid, tname));
            }
        }
        assert_eq!(
            type_ids_and_names,
            vec![
                (1, "attr".to_string()),
                (2, "style".to_string()),
                (3, "string".to_string()),
            ]
        );
        assert_eq!(
            resolve_proto_ref_id_with_icon("@style/MyTheme", None, None, false),
            Some(0x7f02_0000)
        );
        assert_eq!(
            resolve_proto_ref_id_with_icon("@string/app_name", None, None, false),
            Some(0x7f03_0000)
        );

        // 2. Dotted style reference lookup resolves underscore-normalized ID in ResourceSymbols.
        let mut sym = ResourceSymbols::default();
        sym.add_symbol("style", "Theme_AppCompat_NoActionBar", 0x7f03_0005);
        assert_eq!(
            resolve_proto_ref_id("@style/Theme.AppCompat.NoActionBar", Some(&sym), None),
            Some(0x7f03_0005)
        );

        // 3. AAB manifest proto expands `${applicationId}` across activities, services, receivers, queries.
        let pb_manifest =
            super::super::xml_proto::encode_manifest_xml_with_symbols(&manifest, None).unwrap();
        let pb_str = String::from_utf8_lossy(&pb_manifest);
        assert!(
            !pb_str.contains("${applicationId}"),
            "AAB manifest proto must expand all ${{applicationId}} placeholders"
        );
        assert!(pb_str.contains("com.example.aab.MainActivity"));
        assert!(pb_str.contains("com.example.aab.SyncService"));
        assert!(pb_str.contains("com.example.aab.BootReceiver"));
        assert!(pb_str.contains("com.example.aab.helper"));
        assert!(pb_str.contains("com.example.aab.qprov"));

        // 4. Deep XML resource (>128 nesting) fails cleanly in `encode_xml_resource_proto`.
        let mut deep_xml = String::new();
        for _ in 0..200 {
            deep_xml.push_str("<LinearLayout>");
        }
        for _ in 0..200 {
            deep_xml.push_str("</LinearLayout>");
        }
        let err = encode_xml_resource_proto(&deep_xml, &ResourceCatalogTable::default(), None)
            .expect_err("200-level XML resource must fail nesting depth limit");
        assert!(err.to_string().contains("nesting depth"), "got: {err}");
    }
}
