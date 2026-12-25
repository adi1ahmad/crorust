use crate::protocol::chunk_stream::ResourceValueType;
use crate::protocol::chunks::TypedResourceValue;
use crate::protocol::string_pool::StringPoolBuilder;
use crate::resources::attribute_index::{
    framework_attribute_format, lookup_framework_resource, AttributeValueFormat,
};
use crate::resources::symbol_catalog::{ResourceIdentifierReference, ResourceSymbols};
use crate::resources::table_compiler::ResourceCatalogTable;
use anyhow::{bail, Result};

/// Controls how unresolved `@...` / `?attr/...` / `app:...` references are handled.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Strictness {
    /// Fail with an explicit diagnostic whenever a resource or attribute reference cannot be resolved.
    #[default]
    Strict,
    /// Legacy fallback for standalone XML compilation without a full resource table;
    /// emits a `String` value (or `Reference(0)` for `@null`) instead of fabricating a synthetic hash ID.
    Permissive,
}

/// Normalized typed attribute value produced by the shared compiler and consumed
/// by both the binary AXML backend (APK) and the protobuf XML backend (AAB).
#[derive(Debug, Clone, PartialEq)]
pub enum CompiledAttrValue {
    Reference(u32),        // TYPE_REFERENCE (0x01)
    Attribute(u32),        // TYPE_ATTRIBUTE (0x02)
    String(String),        // TYPE_STRING (0x03)
    EscapedString(String), // TYPE_STRING (0x03), explicitly escaped (e.g. `\@foo`, `\?bar`)
    Float(f32),            // TYPE_FLOAT (0x04)
    Dimension(u32),        // TYPE_DIMENSION (0x05)
    Fraction(u32),         // TYPE_FRACTION (0x06)
    IntDec(i32),           // TYPE_INT_DEC (0x10)
    IntHex(u32),           // TYPE_INT_HEX (0x11)
    IntBoolean(bool),      // TYPE_INT_BOOLEAN (0x12)
    ColorArgb8(u32),       // TYPE_INT_COLOR_ARGB8 (0x1c)
    ColorRgb8(u32),        // TYPE_INT_COLOR_RGB8 (0x1d)
    ColorArgb4(u32),       // TYPE_INT_COLOR_ARGB4 (0x1e)
    ColorRgb4(u32),        // TYPE_INT_COLOR_RGB4 (0x1f)
    NullUndefined,         // TYPE_NULL (0x00, data=0, @null)
    NullEmpty,             // TYPE_NULL (0x00, data=1, @empty)
}

impl CompiledAttrValue {
    /// Converts this IR value into a `TypedResourceValue`, interning strings via `intern`.
    pub fn to_typed_resource_value_with_interner(
        &self,
        intern: &mut impl FnMut(&str) -> u32,
    ) -> TypedResourceValue {
        match self {
            Self::Reference(id) => TypedResourceValue::new(ResourceValueType::Reference, *id),
            Self::Attribute(id) => TypedResourceValue::new(ResourceValueType::Attribute, *id),
            Self::String(s) | Self::EscapedString(s) => {
                let idx = intern(s);
                TypedResourceValue::new(ResourceValueType::String, idx)
            }
            Self::Float(f) => TypedResourceValue::new(ResourceValueType::Float, f.to_bits()),
            Self::Dimension(d) => TypedResourceValue::new(ResourceValueType::Dimension, *d),
            Self::Fraction(f) => TypedResourceValue::new(ResourceValueType::Fraction, *f),
            Self::IntDec(n) => TypedResourceValue::new(ResourceValueType::IntDec, *n as u32),
            Self::IntHex(n) => TypedResourceValue::new(ResourceValueType::IntHex, *n),
            Self::IntBoolean(b) => TypedResourceValue::new(
                ResourceValueType::IntBoolean,
                if *b { 0xffff_ffff } else { 0 },
            ),
            Self::ColorArgb8(c) => TypedResourceValue::new(ResourceValueType::IntColorArgb8, *c),
            Self::ColorRgb8(c) => TypedResourceValue::new(ResourceValueType::IntColorRgb8, *c),
            Self::ColorArgb4(c) => TypedResourceValue::new(ResourceValueType::IntColorArgb4, *c),
            Self::ColorRgb4(c) => TypedResourceValue::new(ResourceValueType::IntColorRgb4, *c),
            Self::NullUndefined => TypedResourceValue::new(ResourceValueType::Null, 0),
            Self::NullEmpty => TypedResourceValue::new(ResourceValueType::Null, 1),
        }
    }

    /// Converts this IR value into an AXML `TypedResourceValue`, interning strings into `pool`
    /// via `intern_general` so they never collide with resource-mapped attribute slots.
    pub fn to_typed_resource_value(&self, pool: &mut StringPoolBuilder) -> TypedResourceValue {
        self.to_typed_resource_value_with_interner(&mut |s| pool.intern_general(s))
    }
}

/// Resolves a `@type/name` or `?attr/name` reference against `symbols`, `table`, and built-in
/// framework tables. Returns `None` if the symbol is not found (never fabricates a hash ID).
pub fn resolve_reference_id(
    value: &str,
    table: &ResourceCatalogTable,
    symbols: Option<&ResourceSymbols>,
) -> Option<u32> {
    let parsed_ref = ResourceIdentifierReference::parse(value).ok()?;
    if parsed_ref.package == Some("android") {
        table
            .entry_by_ref(parsed_ref)
            .ok()
            .map(|e| u32::from(e.id()))
            .or_else(|| lookup_framework_resource(parsed_ref.ty, parsed_ref.name))
    } else if let Some(sym) = symbols {
        sym.get_resource_id(parsed_ref.ty, parsed_ref.name)
            .or_else(|| {
                // Handle dot-vs-underscore normalized style names (e.g. Theme.AppCompat.NoActionBar)
                if parsed_ref.ty == "style" && parsed_ref.name.contains('.') {
                    let norm = parsed_ref.name.replace('.', "_");
                    sym.get_resource_id("style", &norm)
                } else {
                    None
                }
            })
            .or_else(|| {
                table
                    .entry_by_ref(parsed_ref)
                    .ok()
                    .map(|e| u32::from(e.id()))
            })
    } else {
        table
            .entry_by_ref(parsed_ref)
            .ok()
            .map(|e| u32::from(e.id()))
            .or_else(|| {
                if parsed_ref.ty == "style" && parsed_ref.name.contains('.') {
                    let norm = parsed_ref.name.replace('.', "_");
                    table
                        .entry_by_ref(ResourceIdentifierReference {
                            package: parsed_ref.package,
                            ty: "style",
                            name: &norm,
                        })
                        .ok()
                        .map(|e| u32::from(e.id()))
                } else {
                    None
                }
            })
    }
}

/// Compiles an XML attribute value into the shared `CompiledAttrValue` IR.
pub fn compile_attr_value(
    name: &str,
    value: &str,
    table: &ResourceCatalogTable,
    symbols: Option<&ResourceSymbols>,
    strictness: Strictness,
) -> Result<CompiledAttrValue> {
    let format = framework_attribute_format(name);
    if format == AttributeValueFormat::StringOnly {
        return Ok(CompiledAttrValue::String(value.to_string()));
    }

    // 1. Explicit null / empty references
    if value == "@null" {
        return Ok(CompiledAttrValue::NullUndefined);
    }
    if value == "@empty" {
        return Ok(CompiledAttrValue::NullEmpty);
    }

    // 2. Resource references (@...) and attribute references (?...)
    let is_attr_ref = value.starts_with('?');
    if (value.starts_with('@') || is_attr_ref) && ResourceIdentifierReference::parse(value).is_ok()
    {
        if let Some(id) = resolve_reference_id(value, table, symbols) {
            return Ok(if is_attr_ref {
                CompiledAttrValue::Attribute(id)
            } else {
                CompiledAttrValue::Reference(id)
            });
        }
        match strictness {
            Strictness::Strict => {
                bail!(
                    "Unresolved Android resource reference `{value}` on attribute `{name}`: \
                     symbol was not found in ResourceSymbols, ResourceCatalogTable, or framework tables"
                );
            }
            Strictness::Permissive => {
                return Ok(CompiledAttrValue::String(value.to_string()));
            }
        }
    }

    // 3. String-or-reference attributes (e.g. android:label="2026") must stay String when not @/?
    if format == AttributeValueFormat::StringOrReference {
        return Ok(CompiledAttrValue::String(value.to_string()));
    }

    // 4. Hex color literals (#RGB, #ARGB, #RRGGBB, #AARRGGBB)
    if value.starts_with('#') {
        if let Some(color_val) = parse_color_typed(value) {
            return Ok(color_val);
        }
    }

    // 5. Layout dimension constants
    if value == "match_parent" || value == "fill_parent" {
        return Ok(CompiledAttrValue::IntDec(-1));
    }
    if value == "wrap_content" {
        return Ok(CompiledAttrValue::IntDec(-2));
    }

    // 6. Dimension units (dp, dip, sp, px, pt, in, mm) and fractions (%, %p)
    if let Some(dimen) = parse_dimension(value) {
        return Ok(CompiledAttrValue::Dimension(dimen));
    }
    if let Some(frac) = parse_fraction(value) {
        return Ok(CompiledAttrValue::Fraction(frac));
    }

    // 7. Booleans
    if value == "true" {
        return Ok(CompiledAttrValue::IntBoolean(true));
    }
    if value == "false" {
        return Ok(CompiledAttrValue::IntBoolean(false));
    }

    // 8. Hex and decimal numbers
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .and_then(|h| u32::from_str_radix(h, 16).ok())
    {
        return Ok(CompiledAttrValue::IntHex(hex));
    }
    if let Ok(num) = value.parse::<i32>() {
        return Ok(CompiledAttrValue::IntDec(num));
    }

    // 9. Floating point numbers
    if value.contains('.') {
        if let Ok(f) = value.parse::<f32>() {
            return Ok(CompiledAttrValue::Float(f));
        }
    }

    // 10. Pipe-delimited flags or enum values
    let custom_attr_def = symbols
        .and_then(|s| s.table_ir.as_ref())
        .and_then(|ir| ir.attrs.get(name));
    if value.contains('|') {
        let mut flag_data = 0u32;
        let mut matched = false;
        for part in value.split('|') {
            let flag = part.trim();
            if let Some(val) = custom_attr_def.and_then(|def| def.symbols.get(flag)) {
                flag_data |= *val as u32;
                matched = true;
                continue;
            }
            if let Ok(entry) = table.entry_by_ref(ResourceIdentifierReference::id(flag)) {
                if let Ok(attr_entry) = table.entry_by_ref(ResourceIdentifierReference::attr(name))
                {
                    if let Some(val) = attr_entry.lookup_value(entry.id()) {
                        flag_data |= val.data_payload;
                        matched = true;
                        continue;
                    }
                }
            }
            if let Some(val) = lookup_manifest_flag(name, flag) {
                flag_data |= val;
                matched = true;
            }
        }
        if matched {
            return Ok(CompiledAttrValue::IntHex(flag_data));
        }
    } else {
        if let Some(val) = custom_attr_def.and_then(|def| def.symbols.get(value)) {
            return Ok(CompiledAttrValue::IntDec(*val));
        }
        if let Ok(entry) = table.entry_by_ref(ResourceIdentifierReference::id(value)) {
            if let Ok(attr_entry) = table.entry_by_ref(ResourceIdentifierReference::attr(name)) {
                if let Some(val) = attr_entry.lookup_value(entry.id()) {
                    return Ok(match val.data_type_tag {
                        t if t == ResourceValueType::IntHex as u8 => {
                            CompiledAttrValue::IntHex(val.data_payload)
                        }
                        t if t == ResourceValueType::IntBoolean as u8 => {
                            CompiledAttrValue::IntBoolean(val.data_payload != 0)
                        }
                        _ => CompiledAttrValue::IntDec(val.data_payload as i32),
                    });
                }
            }
        }
        if let Some(val) = lookup_manifest_enum(name, value) {
            return Ok(CompiledAttrValue::IntDec(val as i32));
        }
        if let Some(val) = lookup_manifest_flag(name, value) {
            return Ok(CompiledAttrValue::IntHex(val));
        }
    }

    // 11. Fallback to string
    Ok(CompiledAttrValue::String(value.to_string()))
}

pub fn parse_color_typed(val: &str) -> Option<CompiledAttrValue> {
    let hex = val.strip_prefix('#')?;
    if !hex.is_ascii() {
        return None;
    }
    match hex.len() {
        3 => {
            let r = u8::from_str_radix(&hex[0..1], 16).ok()?;
            let g = u8::from_str_radix(&hex[1..2], 16).ok()?;
            let b = u8::from_str_radix(&hex[2..3], 16).ok()?;
            let argb = 0xff00_0000
                | ((r as u32 * 0x11) << 16)
                | ((g as u32 * 0x11) << 8)
                | (b as u32 * 0x11);
            Some(CompiledAttrValue::ColorRgb4(argb))
        }
        4 => {
            let a = u8::from_str_radix(&hex[0..1], 16).ok()?;
            let r = u8::from_str_radix(&hex[1..2], 16).ok()?;
            let g = u8::from_str_radix(&hex[2..3], 16).ok()?;
            let b = u8::from_str_radix(&hex[3..4], 16).ok()?;
            let argb = ((a as u32 * 0x11) << 24)
                | ((r as u32 * 0x11) << 16)
                | ((g as u32 * 0x11) << 8)
                | (b as u32 * 0x11);
            Some(CompiledAttrValue::ColorArgb4(argb))
        }
        6 => {
            let rgb = u32::from_str_radix(hex, 16).ok()?;
            Some(CompiledAttrValue::ColorRgb8(0xff00_0000 | rgb))
        }
        8 => Some(CompiledAttrValue::ColorArgb8(
            u32::from_str_radix(hex, 16).ok()?,
        )),
        _ => None,
    }
}

pub fn parse_dimension(val: &str) -> Option<u32> {
    const UNITS: &[(&str, u32)] = &[
        ("dip", 1),
        ("dp", 1),
        ("sp", 2),
        ("pt", 3),
        ("in", 4),
        ("mm", 5),
        ("px", 0),
    ];

    let val = val.trim();
    for &(suffix, unit_code) in UNITS {
        if let Some(num_str) = val.strip_suffix(suffix) {
            if let Ok(num) = num_str.trim().parse::<f32>() {
                if !num.is_finite() {
                    return None;
                }
                return Some(pack_complex(num, unit_code));
            }
        }
    }
    None
}

pub fn parse_fraction(val: &str) -> Option<u32> {
    let val = val.trim();
    let (num_str, unit_code) = if let Some(s) = val.strip_suffix("%p") {
        (s, 1u32) // COMPLEX_UNIT_FRACTION_PARENT
    } else {
        let s = val.strip_suffix('%')?;
        (s, 0u32) // COMPLEX_UNIT_FRACTION
    };
    let num = num_str.trim().parse::<f32>().ok()? / 100.0;
    if !num.is_finite() {
        return None;
    }
    Some(pack_complex(num, unit_code))
}

fn pack_complex(num: f32, unit_code: u32) -> u32 {
    const MAX_MANTISSA_ABS: f32 = 8_388_608.0; // 1 << 23
    let (mantissa, radix) = if (num - num.trunc()).abs() < 1e-5 || num.abs() >= 32768.0 {
        (num.round() as i32, 0u32) // COMPLEX_RADIX_23p0
    } else if (num * 8_388_608.0).round().abs() < MAX_MANTISSA_ABS {
        ((num * 8_388_608.0).round() as i32, 3u32) // COMPLEX_RADIX_0p23
    } else if (num * 32_768.0).round().abs() < MAX_MANTISSA_ABS {
        ((num * 32_768.0).round() as i32, 2u32) // COMPLEX_RADIX_8p15
    } else if (num * 128.0).round().abs() < MAX_MANTISSA_ABS {
        ((num * 128.0).round() as i32, 1u32) // COMPLEX_RADIX_16p7
    } else {
        (num.round() as i32, 0u32) // COMPLEX_RADIX_23p0
    };
    (((mantissa as u32) & 0x00ff_ffff) << 8) | (radix << 4) | unit_code
}

pub fn lookup_manifest_flag(attr_name: &str, flag_name: &str) -> Option<u32> {
    match attr_name {
        "protectionLevel" => match flag_name {
            "normal" => Some(0x0),
            "dangerous" => Some(0x1),
            "signature" => Some(0x2),
            "signatureOrSystem" => Some(0x3),
            "privileged" | "system" => Some(0x10),
            "development" => Some(0x20),
            "appop" => Some(0x40),
            "pre23" => Some(0x80),
            "installer" => Some(0x100),
            "verifier" => Some(0x200),
            "preinstalled" => Some(0x400),
            "setup" => Some(0x800),
            "instant" => Some(0x1000),
            "runtime" => Some(0x2000),
            "oem" => Some(0x4000),
            "custom" => Some(0x8000),
            "vendorPrivileged" => Some(0x10000),
            "companion" => Some(0x80000),
            "retailDemo" => Some(0x1000000),
            "recents" => Some(0x2000000),
            "role" => Some(0x4000000),
            "knownSigner" => Some(0x8000000),
            _ => None,
        },
        "configChanges" => match flag_name {
            "mcc" => Some(0x0001),
            "mnc" => Some(0x0002),
            "locale" => Some(0x0004),
            "touchscreen" => Some(0x0008),
            "keyboard" => Some(0x0010),
            "keyboardHidden" => Some(0x0020),
            "navigation" => Some(0x0040),
            "orientation" => Some(0x0080),
            "screenLayout" => Some(0x0100),
            "uiMode" => Some(0x0200),
            "screenSize" => Some(0x0400),
            "smallestScreenSize" => Some(0x0800),
            "density" => Some(0x1000),
            "layoutDirection" => Some(0x2000),
            "colorMode" => Some(0x4000),
            "fontScale" => Some(0x4000_0000),
            _ => None,
        },
        "windowSoftInputMode" => match flag_name {
            "stateUnspecified" => Some(0),
            "stateUnchanged" => Some(1),
            "stateHidden" => Some(2),
            "stateAlwaysHidden" => Some(3),
            "stateVisible" => Some(4),
            "stateAlwaysVisible" => Some(5),
            "adjustUnspecified" => Some(0x00),
            "adjustResize" => Some(0x10),
            "adjustPan" => Some(0x20),
            "adjustNothing" => Some(0x30),
            _ => None,
        },
        "foregroundServiceType" => match flag_name {
            "manifest" => Some(0xffff_ffff),
            "dataSync" => Some(1),
            "mediaPlayback" => Some(2),
            "phoneCall" => Some(4),
            "location" => Some(8),
            "connectedDevice" => Some(16),
            "mediaProjection" => Some(32),
            "camera" => Some(64),
            "microphone" => Some(128),
            "health" => Some(256),
            "remoteMessaging" => Some(512),
            "systemExempted" => Some(1024),
            "shortService" => Some(2048),
            "specialUse" => Some(1_073_741_824),
            _ => None,
        },
        _ => None,
    }
}

pub fn lookup_manifest_enum(attr_name: &str, enum_name: &str) -> Option<u32> {
    match attr_name {
        "protectionLevel" => match enum_name {
            "normal" => Some(0),
            "dangerous" => Some(1),
            "signature" => Some(2),
            "signatureOrSystem" => Some(3),
            _ => None,
        },
        "launchMode" => match enum_name {
            "standard" => Some(0),
            "singleTop" => Some(1),
            "singleTask" => Some(2),
            "singleInstance" => Some(3),
            "singleInstancePerTask" => Some(4),
            _ => None,
        },
        "screenOrientation" => match enum_name {
            "unspecified" => Some(0xffff_ffff),
            "landscape" => Some(0),
            "portrait" => Some(1),
            "user" => Some(2),
            "behind" => Some(3),
            "sensor" => Some(4),
            "nosensor" => Some(5),
            "sensorLandscape" => Some(6),
            "sensorPortrait" => Some(7),
            "reverseLandscape" => Some(8),
            "reversePortrait" => Some(9),
            "fullSensor" => Some(10),
            "userLandscape" => Some(11),
            "userPortrait" => Some(12),
            "fullUser" => Some(13),
            "locked" => Some(14),
            _ => None,
        },
        "windowSoftInputMode" => match enum_name {
            "stateUnspecified" => Some(0),
            "stateUnchanged" => Some(1),
            "stateHidden" => Some(2),
            "stateAlwaysHidden" => Some(3),
            "stateVisible" => Some(4),
            "stateAlwaysVisible" => Some(5),
            "adjustUnspecified" => Some(0x00),
            "adjustResize" => Some(0x10),
            "adjustPan" => Some(0x20),
            "adjustNothing" => Some(0x30),
            _ => None,
        },
        "colorMode" => match enum_name {
            "default" => Some(0),
            "wideColorGamut" => Some(1),
            "hdr" => Some(2),
            _ => None,
        },
        "installLocation" => match enum_name {
            "auto" => Some(0),
            "internalOnly" => Some(1),
            "preferExternal" => Some(2),
            _ => None,
        },
        _ => None,
    }
}
