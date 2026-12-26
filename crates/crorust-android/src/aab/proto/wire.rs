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
