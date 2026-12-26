use crate::manifest::typed_values::CompiledAttrValue;
use crate::resources::config_qualifier::ResourceConfig;
use std::collections::BTreeMap;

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
}
