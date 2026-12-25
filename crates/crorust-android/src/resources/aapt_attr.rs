use crate::manifest::typed_values::{
    parse_color_typed, parse_dimension, parse_fraction, CompiledAttrValue,
};
use crate::resources::ir::{
    ResourceValueIr, ATTR_FORMAT_ANY, ATTR_FORMAT_BOOLEAN, ATTR_FORMAT_COLOR,
    ATTR_FORMAT_DIMENSION, ATTR_FORMAT_ENUM, ATTR_FORMAT_FLAG, ATTR_FORMAT_FLOAT,
    ATTR_FORMAT_FRACTION, ATTR_FORMAT_INTEGER, ATTR_FORMAT_REFERENCE, ATTR_FORMAT_STRING,
    PLURAL_FEW, PLURAL_MANY, PLURAL_ONE, PLURAL_OTHER, PLURAL_TWO, PLURAL_ZERO,
};
use anyhow::{bail, Result};
use std::collections::BTreeMap;

const MAX_MACRO_RECURSION_DEPTH: usize = 16;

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

pub(crate) fn parse_attr_format(fmt: Option<&str>) -> u32 {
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

pub(crate) fn parse_int_or_hex(s: &str) -> Option<i32> {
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

pub(crate) fn plural_quantity_id(q: &str) -> Option<u32> {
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
    fn flush_utf16(u16_buf: &mut Vec<u16>, out: &mut String) {
        if u16_buf.is_empty() {
            return;
        }
        for decoded in char::decode_utf16(u16_buf.drain(..)) {
            out.push(decoded.unwrap_or(char::REPLACEMENT_CHARACTER));
        }
    }

    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    let mut in_quotes = false;
    let mut pending_space = false;
    let mut u16_buf: Vec<u16> = Vec::new();

    while let Some(c) = chars.next() {
        if c == '\\' {
            if pending_space && !out.is_empty() {
                flush_utf16(&mut u16_buf, &mut out);
                out.push(' ');
                pending_space = false;
            }
            match chars.next() {
                Some('u') => {
                    let mut hex = String::with_capacity(4);
                    for _ in 0..4 {
                        if let Some(h) = chars.next() {
                            hex.push(h);
                        }
                    }
                    if let Ok(code) = u16::from_str_radix(&hex, 16) {
                        u16_buf.push(code);
                    }
                }
                Some(esc) => {
                    flush_utf16(&mut u16_buf, &mut out);
                    match esc {
                        'n' => out.push('\n'),
                        't' => out.push('\t'),
                        '\'' => out.push('\''),
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        '@' => out.push('@'),
                        '?' => out.push('?'),
                        other => out.push(other),
                    }
                }
                None => {}
            }
        } else {
            flush_utf16(&mut u16_buf, &mut out);
            if c == '"' {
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
    }

    flush_utf16(&mut u16_buf, &mut out);
    out
}

pub(crate) fn compile_scalar_ir(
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
    if trimmed.starts_with('@')
        && !raw.trim_start().starts_with("\\@")
        && super::symbol_catalog::ResourceIdentifierReference::parse(trimmed).is_ok()
    {
        return Ok(ResourceValueIr::DeferredRef {
            raw: trimmed.to_string(),
            is_attr: false,
        });
    }
    if trimmed.starts_with('?')
        && !raw.trim_start().starts_with("\\?")
        && super::symbol_catalog::ResourceIdentifierReference::parse(trimmed).is_ok()
    {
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

pub(crate) fn compile_array_item(
    raw: &str,
    is_integer: bool,
    is_string: bool,
) -> CompiledAttrValue {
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
    let trimmed_start = raw.trim_start();
    if trimmed_start.starts_with("\\@") || trimmed_start.starts_with("\\?") {
        return CompiledAttrValue::EscapedString(clean_android_string(raw));
    }
    if is_string {
        if trimmed.starts_with('@') || trimmed.starts_with('?') {
            return CompiledAttrValue::String(trimmed.to_string());
        }
        return CompiledAttrValue::String(clean_android_string(raw));
    }
    // Generic `<array>`: compile colors, dimensions, fractions, booleans, ints, floats;
    // keep `@...` / `?attr/...` as String so ARSC/AAB compilers resolve them to Reference/Attribute!
    if trimmed.starts_with('@') || trimmed.starts_with('?') {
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
