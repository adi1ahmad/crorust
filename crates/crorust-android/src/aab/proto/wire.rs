#[derive(Default, Debug, Clone)]
pub struct ProtoWriter {
    buf: Vec<u8>,
}

impl ProtoWriter {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    pub fn write_varint(&mut self, mut val: u64) {
        while val >= 0x80 {
            self.buf.push(((val as u8) & 0x7f) | 0x80);
            val >>= 7;
        }
        self.buf.push(val as u8);
    }

    pub fn write_tag(&mut self, field_number: u32, wire_type: u8) {
        self.write_varint(((field_number as u64) << 3) | (wire_type as u64));
    }

    pub fn write_uint32(&mut self, field_number: u32, val: u32) {
        self.write_tag(field_number, 0);
        self.write_varint(val as u64);
    }

    pub fn write_int32(&mut self, field_number: u32, val: i32) {
        self.write_tag(field_number, 0);
        // Protobuf int32 wire type 0 sign-extends negative values to 64-bit (10-byte varint).
        self.write_varint(val as i64 as u64);
    }

    pub fn write_bool(&mut self, field_number: u32, val: bool) {
        self.write_tag(field_number, 0);
        self.write_varint(if val { 1 } else { 0 });
    }

    pub fn write_float(&mut self, field_number: u32, val: f32) {
        self.write_tag(field_number, 5);
        self.buf.extend_from_slice(&val.to_le_bytes());
    }

    pub fn write_string(&mut self, field_number: u32, val: &str) {
        self.write_tag(field_number, 2);
        self.write_varint(val.len() as u64);
        self.buf.extend_from_slice(val.as_bytes());
    }

    pub fn write_bytes(&mut self, field_number: u32, bytes: &[u8]) {
        self.write_tag(field_number, 2);
        self.write_varint(bytes.len() as u64);
        self.buf.extend_from_slice(bytes);
    }

    pub fn write_message(&mut self, field_number: u32, submsg: &ProtoWriter) {
        self.write_bytes(field_number, submsg.as_bytes());
    }
}

// AOSP tools/aapt2/Resources.proto — message XmlElement field numbers:
// 1 = namespace_declaration, 2 = namespace_uri, 3 = name, 4 = attribute, 5 = child
pub(super) const XML_ELEMENT_NAMESPACE_DECLARATION: u32 = 1;
pub(super) const XML_ELEMENT_NAME: u32 = 3;
pub(super) const XML_ELEMENT_ATTRIBUTE: u32 = 4;
pub(super) const XML_ELEMENT_CHILD: u32 = 5;

/// Writes an `aapt.pb.Reference` message (field 1 = `type` [1=ATTRIBUTE], 2 = `id`, 3 = `name`).
pub(crate) fn write_proto_reference(
    is_attr: bool,
    id: Option<u32>,
    name: Option<&str>,
) -> ProtoWriter {
    let mut r = ProtoWriter::new();
    if is_attr {
        // aapt.pb.Reference.Type.ATTRIBUTE = 1
        r.write_uint32(1, 1);
    }
    if let Some(id_val) = id {
        r.write_uint32(2, id_val);
    }
    if let Some(name_str) = name {
        r.write_string(3, name_str);
    }
    r
}

/// Wraps an `aapt.pb.Reference` message into `aapt.pb.Item.ref` (field 1).
pub(crate) fn write_proto_item_ref(
    is_attr: bool,
    id: Option<u32>,
    name: Option<&str>,
) -> ProtoWriter {
    let mut item = ProtoWriter::new();
    item.write_message(1, &write_proto_reference(is_attr, id, name));
    item
}

/// Wraps a UTF-8 string into `aapt.pb.Item.str` (`aapt.pb.String.value`, field 2 -> 1).
pub(crate) fn write_proto_item_str(value: &str) -> ProtoWriter {
    let mut sv = ProtoWriter::new();
    sv.write_string(1, value);
    let mut item = ProtoWriter::new();
    item.write_message(2, &sv);
    item
}

/// `aapt.pb.Primitive` oneof variants matching AOSP `tools/aapt2/Resources.proto`.
pub(crate) enum ProtoPrimitive {
    NullUndefined,
    NullEmpty,
    Float(f32),
    /// Field 13 (`dimension_value`, uint32 varint; field 4 is deprecated float).
    Dimension(u32),
    /// Field 14 (`fraction_value`, uint32 varint; field 5 is deprecated float).
    Fraction(u32),
    IntDec(i32),
    IntHex(u32),
    IntBool(bool),
    ColorArgb8(u32),
    ColorRgb8(u32),
    ColorArgb4(u32),
    ColorRgb4(u32),
}

/// Writes an `aapt.pb.Primitive` submessage.
pub(crate) fn write_proto_primitive(prim_val: ProtoPrimitive) -> ProtoWriter {
    let mut prim = ProtoWriter::new();
    match prim_val {
        ProtoPrimitive::NullUndefined => prim.write_message(1, &ProtoWriter::new()),
        ProtoPrimitive::NullEmpty => prim.write_message(2, &ProtoWriter::new()),
        ProtoPrimitive::Float(f) => prim.write_float(3, f),
        ProtoPrimitive::Dimension(d) => prim.write_uint32(13, d),
        ProtoPrimitive::Fraction(f) => prim.write_uint32(14, f),
        ProtoPrimitive::IntDec(v) => prim.write_int32(6, v),
        ProtoPrimitive::IntHex(v) => prim.write_uint32(7, v),
        ProtoPrimitive::IntBool(b) => prim.write_bool(8, b),
        ProtoPrimitive::ColorArgb8(c) => prim.write_uint32(9, c),
        ProtoPrimitive::ColorRgb8(c) => prim.write_uint32(10, c),
        ProtoPrimitive::ColorArgb4(c) => prim.write_uint32(11, c),
        ProtoPrimitive::ColorRgb4(c) => prim.write_uint32(12, c),
    }
    prim
}

/// Wraps an `aapt.pb.Primitive` into `aapt.pb.Item.prim` (field 7).
pub(crate) fn write_proto_item_primitive(prim_val: ProtoPrimitive) -> ProtoWriter {
    let mut item = ProtoWriter::new();
    item.write_message(7, &write_proto_primitive(prim_val));
    item
}

/// Converts a [`crate::manifest::CompiledAttrValue`] into an `aapt.pb.Item`, delegating string
/// fallback reference resolution to the caller's closure when needed.
pub(crate) fn write_proto_item_from_compiled(
    value_str: &str,
    compiled: &crate::manifest::CompiledAttrValue,
    resolve_ref: impl FnOnce(&str) -> Option<u32>,
) -> Option<ProtoWriter> {
    use crate::manifest::CompiledAttrValue;
    let item = match compiled {
        CompiledAttrValue::EscapedString(_) => return None,
        CompiledAttrValue::String(_) => {
            if let Some(stripped) = value_str.strip_prefix('@') {
                let normalized = stripped.strip_prefix('+').unwrap_or(stripped);
                write_proto_item_ref(false, resolve_ref(value_str), Some(normalized))
            } else {
                let stripped = value_str.strip_prefix('?')?;
                let normalized = stripped.strip_prefix('+').unwrap_or(stripped);
                write_proto_item_ref(true, resolve_ref(value_str), Some(normalized))
            }
        }
        CompiledAttrValue::Reference(id) => {
            let stripped = value_str.strip_prefix('@').unwrap_or(value_str);
            let normalized = stripped.strip_prefix('+').unwrap_or(stripped);
            write_proto_item_ref(false, Some(*id), Some(normalized))
        }
        CompiledAttrValue::Attribute(id) => {
            let stripped = value_str.strip_prefix('?').unwrap_or(value_str);
            write_proto_item_ref(true, Some(*id), Some(stripped))
        }
        CompiledAttrValue::NullUndefined => {
            write_proto_item_primitive(ProtoPrimitive::NullUndefined)
        }
        CompiledAttrValue::NullEmpty => write_proto_item_primitive(ProtoPrimitive::NullEmpty),
        CompiledAttrValue::Float(f) => write_proto_item_primitive(ProtoPrimitive::Float(*f)),
        CompiledAttrValue::Dimension(d) => {
            write_proto_item_primitive(ProtoPrimitive::Dimension(*d))
        }
        CompiledAttrValue::Fraction(f) => write_proto_item_primitive(ProtoPrimitive::Fraction(*f)),
        CompiledAttrValue::IntDec(v) => write_proto_item_primitive(ProtoPrimitive::IntDec(*v)),
        CompiledAttrValue::IntHex(v) => write_proto_item_primitive(ProtoPrimitive::IntHex(*v)),
        CompiledAttrValue::IntBoolean(b) => write_proto_item_primitive(ProtoPrimitive::IntBool(*b)),
        CompiledAttrValue::ColorArgb8(c) => {
            write_proto_item_primitive(ProtoPrimitive::ColorArgb8(*c))
        }
        CompiledAttrValue::ColorRgb8(c) => {
            write_proto_item_primitive(ProtoPrimitive::ColorRgb8(*c))
        }
        CompiledAttrValue::ColorArgb4(c) => {
            write_proto_item_primitive(ProtoPrimitive::ColorArgb4(*c))
        }
        CompiledAttrValue::ColorRgb4(c) => {
            write_proto_item_primitive(ProtoPrimitive::ColorRgb4(*c))
        }
    };
    Some(item)
}

/// Converts a binary AXML [`crate::protocol::chunks::TypedResourceValue`] into an `aapt.pb.Item`.
pub(crate) fn write_proto_item_from_typed(
    tv: crate::protocol::chunks::TypedResourceValue,
    strings: &[String],
) -> Option<ProtoWriter> {
    use crate::protocol::ResourceValueType;
    let item = match tv.data_type_tag {
        t if t == ResourceValueType::Null as u8 => {
            let prim = if tv.data_payload == 1 {
                ProtoPrimitive::NullEmpty
            } else {
                ProtoPrimitive::NullUndefined
            };
            write_proto_item_primitive(prim)
        }
        t if t == ResourceValueType::Reference as u8 => {
            write_proto_item_ref(false, Some(tv.data_payload), None)
        }
        t if t == ResourceValueType::Attribute as u8 => {
            write_proto_item_ref(true, Some(tv.data_payload), None)
        }
        t if t == ResourceValueType::String as u8 => {
            let s = strings.get(tv.data_payload as usize)?;
            write_proto_item_str(s)
        }
        t if t == ResourceValueType::Float as u8 => {
            write_proto_item_primitive(ProtoPrimitive::Float(f32::from_bits(tv.data_payload)))
        }
        t if t == ResourceValueType::Dimension as u8 => {
            write_proto_item_primitive(ProtoPrimitive::Dimension(tv.data_payload))
        }
        t if t == ResourceValueType::Fraction as u8 => {
            write_proto_item_primitive(ProtoPrimitive::Fraction(tv.data_payload))
        }
        t if t == ResourceValueType::IntDec as u8 => {
            write_proto_item_primitive(ProtoPrimitive::IntDec(tv.data_payload as i32))
        }
        t if t == ResourceValueType::IntHex as u8 => {
            write_proto_item_primitive(ProtoPrimitive::IntHex(tv.data_payload))
        }
        t if t == ResourceValueType::IntBoolean as u8 => {
            write_proto_item_primitive(ProtoPrimitive::IntBool(tv.data_payload != 0))
        }
        t if t == ResourceValueType::IntColorArgb8 as u8 => {
            write_proto_item_primitive(ProtoPrimitive::ColorArgb8(tv.data_payload))
        }
        t if t == ResourceValueType::IntColorRgb8 as u8 => {
            write_proto_item_primitive(ProtoPrimitive::ColorRgb8(tv.data_payload))
        }
        t if t == ResourceValueType::IntColorArgb4 as u8 => {
            write_proto_item_primitive(ProtoPrimitive::ColorArgb4(tv.data_payload))
        }
        t if t == ResourceValueType::IntColorRgb4 as u8 => {
            write_proto_item_primitive(ProtoPrimitive::ColorRgb4(tv.data_payload))
        }
        _ => return None,
    };
    Some(item)
}
