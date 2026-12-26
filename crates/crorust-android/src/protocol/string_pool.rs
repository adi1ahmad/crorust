use anyhow::{ensure, Context, Result};
use byteorder::{LittleEndian, ReadBytesExt, WriteBytesExt};
use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom, Write};

pub const RES_STRING_POOL_TYPE: u16 = 0x0001;
pub const UTF8_FLAG: u32 = 1 << 8;
const STYLE_SPAN_END: u32 = 0xFFFF_FFFF;
const CHUNK_META_MAGIC: &[u8; 4] = b"CRSP";

/// A single styled text span inside an Android `ResStringPool` (`ResStringPool_span`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StringPoolSpan {
    pub name_index: u32,
    pub first_char: u32,
    pub last_char: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StringPoolBuilder {
    strings: Vec<String>,
    styles: Vec<Vec<StringPoolSpan>>,
    resource_attr_cache: BTreeMap<u32, u32>,
    general_index_cache: BTreeMap<String, u32>,
    resource_phase_closed: bool,
    utf8: bool,
}

impl StringPoolBuilder {
    pub fn new_utf8() -> Self {
        Self {
            strings: Vec::new(),
            styles: Vec::new(),
            resource_attr_cache: BTreeMap::new(),
            general_index_cache: BTreeMap::new(),
            resource_phase_closed: false,
            utf8: true,
        }
    }

    pub fn new_utf16() -> Self {
        Self {
            strings: Vec::new(),
            styles: Vec::new(),
            resource_attr_cache: BTreeMap::new(),
            general_index_cache: BTreeMap::new(),
            resource_phase_closed: false,
            utf8: false,
        }
    }

    /// Constructs a UTF-8 pool preserving exact string indices (including duplicate
    /// text slots required when two distinct resource IDs share a local name).
    pub fn from_strings_utf8(strings: &[String]) -> Self {
        Self::from_strings_with_options(strings, true, Vec::new())
    }

    /// Constructs a pool preserving exact string indices, encoding mode, and style spans.
    pub fn from_strings_with_options(
        strings: &[String],
        utf8: bool,
        styles: Vec<Vec<StringPoolSpan>>,
    ) -> Self {
        let mut general_index_cache = BTreeMap::new();
        for (i, s) in strings.iter().enumerate() {
            general_index_cache.entry(s.clone()).or_insert(i as u32);
        }
        Self {
            strings: strings.to_vec(),
            styles,
            resource_attr_cache: BTreeMap::new(),
            general_index_cache,
            resource_phase_closed: true,
            utf8,
        }
    }

    pub fn is_utf8(&self) -> bool {
        self.utf8
    }

    pub fn styles(&self) -> &[Vec<StringPoolSpan>] {
        &self.styles
    }

    /// Encodes non-default pool metadata (UTF-16 flag and style spans) for round-tripping
    /// through `AndroidChunk::StringPool(strings, meta)` without breaking callers that pass `Vec::new()`.
    pub(crate) fn encode_chunk_meta(&self) -> Vec<u8> {
        if self.utf8 && self.styles.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        out.extend_from_slice(CHUNK_META_MAGIC);
        out.push(u8::from(self.utf8));
        out.extend_from_slice(&(self.styles.len() as u32).to_le_bytes());
        for span_list in &self.styles {
            out.extend_from_slice(&(span_list.len() as u32).to_le_bytes());
            for span in span_list {
                out.extend_from_slice(&span.name_index.to_le_bytes());
                out.extend_from_slice(&span.first_char.to_le_bytes());
                out.extend_from_slice(&span.last_char.to_le_bytes());
            }
        }
        out
    }

    /// Decodes pool metadata previously produced by `encode_chunk_meta`.
    pub(crate) fn decode_chunk_meta(meta: &[u8]) -> Option<(bool, Vec<Vec<StringPoolSpan>>)> {
        if meta.len() < 9 || &meta[0..4] != CHUNK_META_MAGIC {
            return None;
        }
        let utf8 = meta[4] != 0;
        let style_count = u32::from_le_bytes(meta[5..9].try_into().ok()?) as usize;
        let mut pos = 9usize;
        let mut styles = Vec::with_capacity(style_count.min(65_536));
        for _ in 0..style_count {
            if pos + 4 > meta.len() {
                return None;
            }
            let span_count = u32::from_le_bytes(meta[pos..pos + 4].try_into().ok()?) as usize;
            pos += 4;
            let mut spans = Vec::with_capacity(span_count.min(1024));
            for _ in 0..span_count {
                if pos + 12 > meta.len() {
                    return None;
                }
                let name_index = u32::from_le_bytes(meta[pos..pos + 4].try_into().ok()?);
                let first_char = u32::from_le_bytes(meta[pos + 4..pos + 8].try_into().ok()?);
                let last_char = u32::from_le_bytes(meta[pos + 8..pos + 12].try_into().ok()?);
                pos += 12;
                spans.push(StringPoolSpan {
                    name_index,
                    first_char,
                    last_char,
                });
            }
            styles.push(spans);
        }
        Some((utf8, styles))
    }

    /// Pass 1 ONLY: intern a resource-backed attribute name keyed strictly by `res_id`.
    /// Never inserts into `general_index_cache`, so `android:name` and `app:name` receive
    /// distinct indices matching `XmlResourceMap[0..N]` 1-to-1.
    pub fn intern_resource_attr(&mut self, res_id: u32, local_name: &str) -> u32 {
        if let Some(&idx) = self.resource_attr_cache.get(&res_id) {
            return idx;
        }
        debug_assert!(
            !self.resource_phase_closed,
            "intern_resource_attr called for new res_id 0x{res_id:08x} after general interning began"
        );
        let idx = self.strings.len() as u32;
        self.strings.push(local_name.to_string());
        self.resource_attr_cache.insert(res_id, idx);
        idx
    }

    /// Pass 2: intern any non-resource string (tag names, namespace prefixes/URIs,
    /// attribute values, and un-namespaced attributes like `package`/`style`/`class`/`id`).
    /// Always returns an index >= N so `ResXMLTree::getAttributeNameResID` returns 0.
    pub fn intern_general(&mut self, s: &str) -> u32 {
        self.resource_phase_closed = true;
        if let Some(&idx) = self.general_index_cache.get(s) {
            return idx;
        }
        let idx = self.strings.len() as u32;
        self.strings.push(s.to_string());
        self.general_index_cache.insert(s.to_string(), idx);
        idx
    }

    /// Backwards-compatible alias for general strings (used by ARSC table compiler).
    pub fn intern(&mut self, s: &str) -> u32 {
        self.intern_general(s)
    }

    pub fn len(&self) -> usize {
        self.strings.len()
    }

    pub fn is_empty(&self) -> bool {
        self.strings.is_empty()
    }

    pub fn strings(&self) -> &[String] {
        &self.strings
    }

    pub fn compile(&self) -> Result<Vec<u8>> {
        // Android's UTF-8 string pool length prefixes are capped at 0x7FFF (15-bit varint).
        // If any string exceeds that limit in UTF-16 code units or Modified UTF-8 bytes,
        // transparently switch the pool to UTF-16 so long strings never fail compilation.
        let mut effective_utf8 = self.utf8;
        let encoded_utf8_strings: Vec<Vec<u8>> = if effective_utf8 {
            let mut list = Vec::with_capacity(self.strings.len());
            for s in &self.strings {
                let encoded = encode_modified_utf8(s);
                let utf16_len = s.encode_utf16().count();
                if utf16_len > 0x7FFF || encoded.len() > 0x7FFF {
                    effective_utf8 = false;
                    list.clear();
                    break;
                }
                list.push(encoded);
            }
            list
        } else {
            Vec::new()
        };

        let mut string_bytes_data = Vec::new();
        let mut offsets = Vec::with_capacity(self.strings.len());

        for (i, s) in self.strings.iter().enumerate() {
            let off = u32::try_from(string_bytes_data.len())
                .context("StringPool data offset exceeded u32::MAX")?;
            offsets.push(off);
            if effective_utf8 {
                let bytes = &encoded_utf8_strings[i];
                let utf16_len = s.encode_utf16().count();

                if utf16_len <= 127 {
                    string_bytes_data.write_u8(utf16_len as u8)?;
                } else {
                    string_bytes_data.write_u8(((utf16_len >> 8) as u8) | 0x80)?;
                    string_bytes_data.write_u8((utf16_len & 0xff) as u8)?;
                }

                if bytes.len() <= 127 {
                    string_bytes_data.write_u8(bytes.len() as u8)?;
                } else {
                    string_bytes_data.write_u8(((bytes.len() >> 8) as u8) | 0x80)?;
                    string_bytes_data.write_u8((bytes.len() & 0xff) as u8)?;
                }

                string_bytes_data.write_all(bytes)?;
                string_bytes_data.write_u8(0)?;
            } else {
                let utf16: Vec<u16> = s.encode_utf16().collect();
                let u16_len = utf16.len();
                ensure!(
                    u16_len <= 0x7FFF_FFFF,
                    "UTF-16 StringPool entry exceeds 31-bit length prefix limit"
                );
                if u16_len <= 32767 {
                    string_bytes_data.write_u16::<LittleEndian>(u16_len as u16)?;
                } else {
                    string_bytes_data
                        .write_u16::<LittleEndian>(((u16_len >> 16) as u16) | 0x8000)?;
                    string_bytes_data.write_u16::<LittleEndian>((u16_len & 0xffff) as u16)?;
                }
                for code_unit in utf16 {
                    string_bytes_data.write_u16::<LittleEndian>(code_unit)?;
                }
                string_bytes_data.write_u16::<LittleEndian>(0)?;
            }
        }

        while string_bytes_data.len() % 4 != 0 {
            string_bytes_data.push(0);
        }

        let mut style_offsets = Vec::with_capacity(self.styles.len());
        let mut style_bytes_data = Vec::new();
        if !self.styles.is_empty() {
            for span_list in &self.styles {
                let off = u32::try_from(style_bytes_data.len())
                    .context("StringPool style offset exceeded u32::MAX")?;
                style_offsets.push(off);
                for span in span_list {
                    style_bytes_data.write_u32::<LittleEndian>(span.name_index)?;
                    style_bytes_data.write_u32::<LittleEndian>(span.first_char)?;
                    style_bytes_data.write_u32::<LittleEndian>(span.last_char)?;
                }
                style_bytes_data.write_u32::<LittleEndian>(STYLE_SPAN_END)?;
            }
            // AOSP ResStringPool terminates the style data block with two END sentinels.
            style_bytes_data.write_u32::<LittleEndian>(STYLE_SPAN_END)?;
            style_bytes_data.write_u32::<LittleEndian>(STYLE_SPAN_END)?;
        }

        let header_size: u16 = 28;
        let string_count = u32::try_from(self.strings.len())
            .context("StringPool string_count exceeded u32::MAX")?;
        let style_count =
            u32::try_from(self.styles.len()).context("StringPool style_count exceeded u32::MAX")?;
        let flags: u32 = if effective_utf8 { UTF8_FLAG } else { 0 };
        let offsets_bytes = offsets
            .len()
            .checked_add(style_offsets.len())
            .and_then(|n| n.checked_mul(4))
            .context("StringPool offsets table size overflow")?;
        let strings_start = u32::try_from(usize::from(header_size) + offsets_bytes)
            .context("StringPool strings_start exceeded u32::MAX")?;
        let data_len = u32::try_from(string_bytes_data.len())
            .context("StringPool string data exceeded u32::MAX")?;
        let styles_start = if style_count > 0 {
            strings_start
                .checked_add(data_len)
                .context("StringPool styles_start overflow")?
        } else {
            0
        };
        let style_data_len = u32::try_from(style_bytes_data.len())
            .context("StringPool style data exceeded u32::MAX")?;
        let total_size = strings_start
            .checked_add(data_len)
            .and_then(|v| v.checked_add(style_data_len))
            .context("StringPool total chunk size overflow")?;

        let mut out = Vec::new();
        out.write_u16::<LittleEndian>(RES_STRING_POOL_TYPE)?;
        out.write_u16::<LittleEndian>(header_size)?;
        out.write_u32::<LittleEndian>(total_size)?;
        out.write_u32::<LittleEndian>(string_count)?;
        out.write_u32::<LittleEndian>(style_count)?;
        out.write_u32::<LittleEndian>(flags)?;
        out.write_u32::<LittleEndian>(strings_start)?;
        out.write_u32::<LittleEndian>(styles_start)?;

        for offset in offsets {
            out.write_u32::<LittleEndian>(offset)?;
        }
        for offset in style_offsets {
            out.write_u32::<LittleEndian>(offset)?;
        }
        out.write_all(&string_bytes_data)?;
        out.write_all(&style_bytes_data)?;

        Ok(out)
    }

    pub fn parse(reader: &mut (impl Read + Seek)) -> Result<Self> {
        let start = reader.stream_position()?;
        let stream_len = reader.seek(SeekFrom::End(0))?;
        reader.seek(SeekFrom::Start(start))?;
        Self::parse_bounded(reader, stream_len)
    }

    pub fn parse_bounded(reader: &mut (impl Read + Seek), parent_end: u64) -> Result<Self> {
        let start = reader.stream_position()?;
        let total_len = parent_end.saturating_sub(start);
        let max_bytes = usize::try_from(total_len)
            .unwrap_or(usize::MAX)
            .saturating_mul(4)
            .clamp(64 * 1024, 64 * 1024 * 1024);
        let mut budget = crorust_common::ParseBudget::new(max_bytes, 64);
        Self::parse_bounded_with_budget(reader, parent_end, &mut budget)
    }

    pub fn parse_bounded_with_budget(
        reader: &mut (impl Read + Seek),
        parent_end: u64,
        budget: &mut crorust_common::ParseBudget,
    ) -> Result<Self> {
        const MAX_INITIAL_CAPACITY: usize = 65_536;

        let chunk_base = reader.stream_position()?;
        ensure!(
            chunk_base.checked_add(28).is_some_and(|e| e <= parent_end),
            "Truncated StringPool header at offset {chunk_base}"
        );

        let chunk_type = reader.read_u16::<LittleEndian>()?;
        ensure!(
            chunk_type == RES_STRING_POOL_TYPE,
            "Expected StringPool chunk (0x0001), got 0x{:04x}",
            chunk_type
        );
        let header_size = reader.read_u16::<LittleEndian>()?;
        let chunk_size = reader.read_u32::<LittleEndian>()?;
        ensure!(
            header_size >= 28,
            "Invalid StringPool header_size {header_size} (< 28)"
        );
        ensure!(
            chunk_size >= u32::from(header_size),
            "Invalid StringPool chunk_size {chunk_size} (< header_size {header_size})"
        );
        let chunk_end = chunk_base
            .checked_add(u64::from(chunk_size))
            .filter(|&end| end <= parent_end)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "StringPool chunk at {chunk_base} size {chunk_size} exceeds parent_end {parent_end}"
                )
            })?;

        let string_count = reader.read_u32::<LittleEndian>()? as usize;
        let style_count = reader.read_u32::<LittleEndian>()? as usize;
        let flags = reader.read_u32::<LittleEndian>()?;
        let strings_start = u64::from(reader.read_u32::<LittleEndian>()?);
        let styles_start = u64::from(reader.read_u32::<LittleEndian>()?);

        let is_utf8 = (flags & UTF8_FLAG) != 0;

        // Seek explicitly to `chunk_base + header_size` so extended headers (> 28 bytes) never shift offsets.
        let offsets_start = chunk_base
            .checked_add(u64::from(header_size))
            .context("StringPool header_size overflow")?;
        reader.seek(SeekFrom::Start(offsets_start))?;

        let remaining_after_header = chunk_end.saturating_sub(offsets_start);
        let required_offset_bytes = (string_count as u64)
            .checked_add(style_count as u64)
            .and_then(|n| n.checked_mul(4))
            .context("StringPool offsets table size overflow")?;
        ensure!(
            required_offset_bytes <= remaining_after_header,
            "StringPool offsets ({string_count} strings + {style_count} styles) exceed remaining chunk bytes {remaining_after_header}"
        );

        let initial_cap = string_count.min(MAX_INITIAL_CAPACITY);
        let mut offsets = Vec::with_capacity(initial_cap);
        for _ in 0..string_count {
            offsets.push(reader.read_u32::<LittleEndian>()?);
        }

        let mut style_offsets = Vec::with_capacity(style_count.min(MAX_INITIAL_CAPACITY));
        for _ in 0..style_count {
            style_offsets.push(reader.read_u32::<LittleEndian>()?);
        }

        let absolute_strings_start = chunk_base
            .checked_add(strings_start)
            .context("StringPool strings_start overflow")?;

        let mut strings = Vec::with_capacity(initial_cap);

        for (i, offset) in offsets.into_iter().enumerate() {
            let str_pos = absolute_strings_start
                .checked_add(u64::from(offset))
                .context("StringPool string offset overflow")?;
            ensure!(
                str_pos < chunk_end,
                "StringPool string {i} offset {str_pos} out of chunk bounds ({chunk_end})"
            );
            reader.seek(SeekFrom::Start(str_pos))?;
            let s = if is_utf8 {
                read_utf8_string(reader, chunk_end)?
            } else {
                read_utf16_string(reader, chunk_end)?
            };
            budget.charge(s.len(), 24, "StringPool string")?;
            strings.push(s);
        }

        let mut styles = Vec::with_capacity(style_count.min(MAX_INITIAL_CAPACITY));
        if style_count > 0 {
            let absolute_styles_start = chunk_base
                .checked_add(styles_start)
                .context("StringPool styles_start overflow")?;
            for (i, offset) in style_offsets.into_iter().enumerate() {
                budget.charge(
                    0,
                    std::mem::size_of::<Vec<StringPoolSpan>>(),
                    "StringPool style entry",
                )?;
                let style_pos = absolute_styles_start
                    .checked_add(u64::from(offset))
                    .context("StringPool style offset overflow")?;
                ensure!(
                    style_pos < chunk_end,
                    "StringPool style {i} offset {style_pos} out of chunk bounds ({chunk_end})"
                );
                reader.seek(SeekFrom::Start(style_pos))?;
                let mut spans = Vec::new();
                loop {
                    ensure_chunk_remaining(reader, chunk_end, 4)?;
                    let name_index = reader.read_u32::<LittleEndian>()?;
                    if name_index == STYLE_SPAN_END {
                        break;
                    }
                    ensure_chunk_remaining(reader, chunk_end, 8)?;
                    let first_char = reader.read_u32::<LittleEndian>()?;
                    let last_char = reader.read_u32::<LittleEndian>()?;
                    budget.charge(
                        std::mem::size_of::<StringPoolSpan>(),
                        4,
                        "StringPool style span",
                    )?;
                    spans.push(StringPoolSpan {
                        name_index,
                        first_char,
                        last_char,
                    });
                }
                styles.push(spans);
            }
        }

        reader.seek(SeekFrom::Start(chunk_end))?;

        Ok(Self {
            strings,
            styles,
            resource_attr_cache: BTreeMap::new(),
            general_index_cache: BTreeMap::new(),
            resource_phase_closed: true,
            utf8: is_utf8,
        })
    }
}

/// Encodes a Rust UTF-8 string into Android's Modified UTF-8 (CESU-8) format:
/// supplementary codepoints (> U+FFFF) become paired 3-byte UTF-8 surrogates,
/// and embedded NUL (`\0`) becomes `0xC0 0x80`.
pub(crate) fn encode_modified_utf8(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut utf8_buf = [0u8; 4];
    let mut utf16_buf = [0u16; 2];
    for c in s.chars() {
        let cp = c as u32;
        if cp == 0 {
            out.push(0xC0);
            out.push(0x80);
        } else if cp <= 0xFFFF {
            let encoded = c.encode_utf8(&mut utf8_buf);
            out.extend_from_slice(encoded.as_bytes());
        } else {
            let surrogates = c.encode_utf16(&mut utf16_buf);
            for &mut u in surrogates {
                out.push(0xE0 | ((u >> 12) as u8));
                out.push(0x80 | (((u >> 6) & 0x3F) as u8));
                out.push(0x80 | ((u & 0x3F) as u8));
            }
        }
    }
    out
}

/// Decodes Android Modified UTF-8 (CESU-8) bytes into a Rust `String`.
/// Also accepts standard 4-byte UTF-8 sequences emitted by non-aapt tools.
pub(crate) fn decode_modified_utf8(bytes: &[u8]) -> Result<String> {
    if let Ok(valid) = std::str::from_utf8(bytes) {
        return Ok(valid.to_string());
    }

    let mut out = String::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b0 = bytes[i];
        if b0 < 0x80 {
            out.push(b0 as char);
            i += 1;
        } else if b0 == 0xC0 && bytes.get(i + 1) == Some(&0x80) {
            out.push('\0');
            i += 2;
        } else if (0xC2..=0xDF).contains(&b0) {
            ensure!(
                i + 1 < bytes.len(),
                "Truncated 2-byte Modified UTF-8 sequence"
            );
            let b1 = bytes[i + 1];
            ensure!(
                (b1 & 0xC0) == 0x80,
                "Invalid continuation byte in 2-byte Modified UTF-8 sequence"
            );
            let cp = ((u32::from(b0 & 0x1F)) << 6) | u32::from(b1 & 0x3F);
            out.push(char::from_u32(cp).context("Invalid 2-byte Modified UTF-8 codepoint")?);
            i += 2;
        } else if (0xE0..=0xEF).contains(&b0) {
            ensure!(
                i + 2 < bytes.len(),
                "Truncated 3-byte Modified UTF-8 sequence"
            );
            let b1 = bytes[i + 1];
            let b2 = bytes[i + 2];
            ensure!(
                (b1 & 0xC0) == 0x80 && (b2 & 0xC0) == 0x80,
                "Invalid continuation bytes in 3-byte Modified UTF-8 sequence"
            );
            let u = ((u16::from(b0 & 0x0F)) << 12)
                | ((u16::from(b1 & 0x3F)) << 6)
                | u16::from(b2 & 0x3F);
            if (0xD800..=0xDBFF).contains(&u) {
                ensure!(
                    i + 5 < bytes.len(),
                    "Truncated CESU-8 surrogate pair in Modified UTF-8"
                );
                let b3 = bytes[i + 3];
                let b4 = bytes[i + 4];
                let b5 = bytes[i + 5];
                ensure!(
                    (0xE0..=0xEF).contains(&b3) && (b4 & 0xC0) == 0x80 && (b5 & 0xC0) == 0x80,
                    "Invalid low surrogate prefix in CESU-8 sequence"
                );
                let lo = ((u16::from(b3 & 0x0F)) << 12)
                    | ((u16::from(b4 & 0x3F)) << 6)
                    | u16::from(b5 & 0x3F);
                ensure!(
                    (0xDC00..=0xDFFF).contains(&lo),
                    "High surrogate 0x{u:04x} not followed by low surrogate (got 0x{lo:04x})"
                );
                let cp = 0x10000 + (((u32::from(u) - 0xD800) << 10) | (u32::from(lo) - 0xDC00));
                out.push(char::from_u32(cp).context("Invalid surrogate pair codepoint")?);
                i += 6;
            } else if (0xDC00..=0xDFFF).contains(&u) {
                anyhow::bail!("Unpaired low surrogate 0x{u:04x} in Modified UTF-8 StringPool");
            } else {
                out.push(
                    char::from_u32(u32::from(u))
                        .context("Invalid 3-byte Modified UTF-8 codepoint")?,
                );
                i += 3;
            }
        } else if (0xF0..=0xF4).contains(&b0) {
            ensure!(i + 3 < bytes.len(), "Truncated 4-byte UTF-8 sequence");
            let b1 = bytes[i + 1];
            let b2 = bytes[i + 2];
            let b3 = bytes[i + 3];
            ensure!(
                (b1 & 0xC0) == 0x80 && (b2 & 0xC0) == 0x80 && (b3 & 0xC0) == 0x80,
                "Invalid continuation bytes in 4-byte UTF-8 sequence"
            );
            let cp = ((u32::from(b0 & 0x07)) << 18)
                | ((u32::from(b1 & 0x3F)) << 12)
                | ((u32::from(b2 & 0x3F)) << 6)
                | u32::from(b3 & 0x3F);
            ensure!(
                (0x10000..=0x10FFFF).contains(&cp),
                "Out-of-range 4-byte UTF-8 codepoint 0x{cp:x}"
            );
            out.push(char::from_u32(cp).context("Invalid 4-byte UTF-8 codepoint")?);
            i += 4;
        } else {
            anyhow::bail!("Invalid Modified UTF-8 leading byte 0x{b0:02x} at offset {i}");
        }
    }
    Ok(out)
}

fn ensure_chunk_remaining(
    reader: &mut (impl Read + Seek),
    chunk_end: u64,
    needed: u64,
) -> Result<()> {
    let pos = reader.stream_position()?;
    let avail = chunk_end.checked_sub(pos).ok_or_else(|| {
        anyhow::anyhow!("StringPool read position {pos} exceeds chunk boundary {chunk_end}")
    })?;
    ensure!(
        needed <= avail,
        "StringPool read of {needed} bytes exceeds remaining chunk bytes {avail}"
    );
    Ok(())
}

fn read_utf8_string(reader: &mut (impl Read + Seek), chunk_end: u64) -> Result<String> {
    ensure_chunk_remaining(reader, chunk_end, 1)?;
    let mut b1 = reader.read_u8()?;
    let _char_len = if (b1 & 0x80) != 0 {
        ensure_chunk_remaining(reader, chunk_end, 1)?;
        let b2 = reader.read_u8()?;
        ((b1 as usize & 0x7f) << 8) | (b2 as usize)
    } else {
        b1 as usize
    };

    ensure_chunk_remaining(reader, chunk_end, 1)?;
    b1 = reader.read_u8()?;
    let byte_len = if (b1 & 0x80) != 0 {
        ensure_chunk_remaining(reader, chunk_end, 1)?;
        let b2 = reader.read_u8()?;
        ((b1 as usize & 0x7f) << 8) | (b2 as usize)
    } else {
        b1 as usize
    };

    let needed = (byte_len as u64)
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("StringPool UTF-8 length overflow"))?;
    ensure_chunk_remaining(reader, chunk_end, needed)?;

    let mut bytes = vec![0u8; byte_len];
    reader.read_exact(&mut bytes)?;
    let _null = reader.read_u8()?;
    decode_modified_utf8(&bytes).context("Invalid Modified UTF-8 in StringPool")
}

fn read_utf16_string(reader: &mut (impl Read + Seek), chunk_end: u64) -> Result<String> {
    const MAX_INITIAL_CAPACITY: usize = 65_536;

    ensure_chunk_remaining(reader, chunk_end, 2)?;
    let u1 = reader.read_u16::<LittleEndian>()?;
    let len = if (u1 & 0x8000) != 0 {
        ensure_chunk_remaining(reader, chunk_end, 2)?;
        let u2 = reader.read_u16::<LittleEndian>()?;
        ((u1 as usize & 0x7fff) << 16) | (u2 as usize)
    } else {
        u1 as usize
    };

    let needed_bytes = (len as u64)
        .checked_add(1)
        .and_then(|units| units.checked_mul(2))
        .ok_or_else(|| anyhow::anyhow!("StringPool UTF-16 length overflow"))?;
    ensure_chunk_remaining(reader, chunk_end, needed_bytes)?;

    let mut units = Vec::with_capacity(len.min(MAX_INITIAL_CAPACITY));
    for _ in 0..len {
        units.push(reader.read_u16::<LittleEndian>()?);
    }
    let _null = reader.read_u16::<LittleEndian>()?;
    String::from_utf16(&units).context("Invalid UTF-16 in StringPool")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::chunks::ResourceTableEntry;
    use std::io::Cursor;

    #[test]
    fn test_truncated_complex_entry_and_string_pool_prefix_fail_cleanly() {
        // 1. Complex ResourceTableEntry claiming count=10 (120 bytes of maps) when chunk_end
        // allows only 20 bytes total, even though the underlying buffer has 256 trailing bytes.
        let mut buf = Vec::new();
        buf.extend_from_slice(&16u16.to_le_bytes()); // entry_byte_size
        buf.extend_from_slice(&ResourceTableEntry::FLAG_COMPLEX.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes()); // key_string_index
        buf.extend_from_slice(&0u32.to_le_bytes()); // parent
        buf.extend_from_slice(&10u32.to_le_bytes()); // count = 10 -> needs 120 bytes
        buf.resize(256, 0xAA); // trailing bytes belong to a subsequent chunk

        let mut cursor = Cursor::new(buf);
        let err = ResourceTableEntry::read_bounded(&mut cursor, 20)
            .expect_err("complex entry exceeding chunk_end must fail");
        assert!(
            err.to_string().contains("exceed chunk boundary"),
            "unexpected error: {err}"
        );

        // 2. UTF-8 string length prefix truncated at chunk_end (2-byte char_len starts at chunk_end-1)
        let utf8_buf = vec![0x80, 0x05, 0x05, b'h', b'e', b'l', b'l', b'o', 0];
        let mut cursor = Cursor::new(&utf8_buf);
        let err = read_utf8_string(&mut cursor, 1)
            .expect_err("UTF-8 length prefix crossing chunk_end must fail");
        assert!(
            err.to_string().contains("exceeds remaining chunk bytes"),
            "unexpected error: {err}"
        );

        // 3. UTF-16 string length prefix truncated at chunk_end (only 1 byte left, u16 needs 2)
        let utf16_buf = vec![0x02, 0x00, b'a', 0x00, b'b', 0x00, 0x00, 0x00];
        let mut cursor = Cursor::new(&utf16_buf);
        let err = read_utf16_string(&mut cursor, 1)
            .expect_err("UTF-16 length prefix crossing chunk_end must fail");
        assert!(
            err.to_string().contains("exceeds remaining chunk bytes"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_modified_utf8_cesu8_emoji_and_auto_utf16_fallback() -> Result<()> {
        // H12: supplementary emoji (U+1F680) must be encoded as 6-byte CESU-8 surrogate pair
        // in UTF-8 ResStringPool mode, and decoded back to identical Rust strings.
        let emoji = "Hello 🚀🌍\0World";
        let encoded = encode_modified_utf8(emoji);
        // 🚀 (U+1F680) -> UTF-16 surrogates 0xD83D 0xDE80 -> ED A0 BD ED BA 80
        assert!(
            encoded
                .windows(6)
                .any(|w| w == [0xED, 0xA0, 0xBD, 0xED, 0xBA, 0x80]),
            "Expected CESU-8 surrogate pair for U+1F680 in Modified UTF-8 bytes"
        );
        // Embedded NUL -> C0 80
        assert!(
            encoded.windows(2).any(|w| w == [0xC0, 0x80]),
            "Expected Modified UTF-8 C0 80 for embedded NUL"
        );
        assert_eq!(decode_modified_utf8(&encoded)?, emoji);

        let mut pool = StringPoolBuilder::new_utf8();
        pool.intern_general(emoji);
        let compiled = pool.compile()?;
        let parsed = StringPoolBuilder::parse(&mut Cursor::new(&compiled))?;
        assert!(parsed.is_utf8(), "short emoji pool should stay UTF-8");
        assert_eq!(parsed.strings(), &[emoji.to_string()]);

        // H12: a string exceeding 0x7FFF encoded bytes must automatically switch the pool to UTF-16.
        let long_str = "x".repeat(0x8005);
        let mut long_pool = StringPoolBuilder::new_utf8();
        long_pool.intern_general(&long_str);
        long_pool.intern_general("🚀");
        let compiled_long = long_pool.compile()?;
        let parsed_long = StringPoolBuilder::parse(&mut Cursor::new(&compiled_long))?;
        assert!(
            !parsed_long.is_utf8(),
            "pool with >0x7FFF byte string must auto-switch to UTF-16"
        );
        assert_eq!(parsed_long.strings(), &[long_str, "🚀".to_string()]);
        Ok(())
    }

    #[test]
    fn test_string_pool_utf16_and_style_spans_roundtrip_and_axml_payload_bounds() -> Result<()> {
        use crate::protocol::chunks::AndroidChunk;

        // M16: UTF-16 encoding and style spans must survive AndroidChunk::parse -> write -> parse.
        let spans = vec![
            vec![StringPoolSpan {
                name_index: 1,
                first_char: 0,
                last_char: 4,
            }],
            vec![],
        ];
        let pool = StringPoolBuilder::from_strings_with_options(
            &["Hello world".to_string(), "b".to_string()],
            false,
            spans.clone(),
        );
        let raw = pool.compile()?;
        let chunk = AndroidChunk::parse(&mut Cursor::new(&raw))?;
        let mut reserialized = Vec::new();
        chunk.write(&mut reserialized)?;
        let reparsed = StringPoolBuilder::parse(&mut Cursor::new(&reserialized))?;
        assert!(!reparsed.is_utf8(), "UTF-16 flag must be preserved");
        assert_eq!(reparsed.strings(), &["Hello world", "b"]);
        assert_eq!(reparsed.styles(), spans.as_slice());

        // M16: Truncated XmlStartNamespace (0x0100) claiming chunk_size=20 (only 4 bytes payload,
        // needs 8) followed by trailing bytes must fail with a payload bounds error.
        let mut bad_ns = Vec::new();
        bad_ns.extend_from_slice(&0x0100u16.to_le_bytes()); // chunk_type
        bad_ns.extend_from_slice(&16u16.to_le_bytes()); // header_size
        bad_ns.extend_from_slice(&20u32.to_le_bytes()); // chunk_size (header 16 + only 4 payload)
        bad_ns.extend_from_slice(&1u32.to_le_bytes()); // line
        bad_ns.extend_from_slice(&(-1i32).to_le_bytes()); // comment
        bad_ns.extend_from_slice(&[0u8; 32]); // trailing bytes outside chunk_end
        let err = AndroidChunk::parse(&mut Cursor::new(&bad_ns))
            .expect_err("truncated XmlStartNamespace payload must fail");
        assert!(
            err.to_string().contains("Truncated XmlStartNamespace"),
            "unexpected error: {err}"
        );

        // M16: Truncated XmlStartElement (0x0102) claiming chunk_size=28 (only 12 bytes payload,
        // needs 20) must fail cleanly.
        let mut bad_elem = Vec::new();
        bad_elem.extend_from_slice(&0x0102u16.to_le_bytes());
        bad_elem.extend_from_slice(&16u16.to_le_bytes());
        bad_elem.extend_from_slice(&28u32.to_le_bytes());
        bad_elem.extend_from_slice(&[0u8; 40]);
        let err = AndroidChunk::parse(&mut Cursor::new(&bad_elem))
            .expect_err("truncated XmlStartElement payload must fail");
        assert!(
            err.to_string().contains("Truncated XmlStartElement"),
            "unexpected error: {err}"
        );
        Ok(())
    }

    #[test]
    fn test_string_pool_aliased_style_offsets_bomb_rejected_quickly() {
        // Craft a compact StringPool with 10,000 aliased style_offsets all pointing to the same
        // 50-span style record (would amplify to 500,000 spans / ~8 MB from ~40 KB without budget).
        let string_count = 1u32;
        let style_count = 10_000u32;
        let header_size = 28u16;
        let offsets_bytes = (string_count + style_count) * 4;
        let strings_start = u32::from(header_size) + offsets_bytes;

        // Single UTF-8 string "b": char_len=1, byte_len=1, 'b', '\0' (4 bytes, already 4-byte aligned)
        let string_data: [u8; 4] = [1, 1, b'b', 0];
        let styles_start = strings_start + string_data.len() as u32;

        // One 50-span style entry + END sentinel + two trailing END sentinels
        let mut style_data = Vec::new();
        for _ in 0..50 {
            style_data.extend_from_slice(&0u32.to_le_bytes());
            style_data.extend_from_slice(&0u32.to_le_bytes());
            style_data.extend_from_slice(&1u32.to_le_bytes());
        }
        style_data.extend_from_slice(&STYLE_SPAN_END.to_le_bytes());
        style_data.extend_from_slice(&STYLE_SPAN_END.to_le_bytes());
        style_data.extend_from_slice(&STYLE_SPAN_END.to_le_bytes());

        let chunk_size = styles_start + style_data.len() as u32;
        let mut buf = Vec::with_capacity(chunk_size as usize);
        buf.extend_from_slice(&RES_STRING_POOL_TYPE.to_le_bytes());
        buf.extend_from_slice(&header_size.to_le_bytes());
        buf.extend_from_slice(&chunk_size.to_le_bytes());
        buf.extend_from_slice(&string_count.to_le_bytes());
        buf.extend_from_slice(&style_count.to_le_bytes());
        buf.extend_from_slice(&UTF8_FLAG.to_le_bytes());
        buf.extend_from_slice(&strings_start.to_le_bytes());
        buf.extend_from_slice(&styles_start.to_le_bytes());
        // 1 string offset = 0
        buf.extend_from_slice(&0u32.to_le_bytes());
        // 10,000 aliased style offsets all = 0
        for _ in 0..style_count {
            buf.extend_from_slice(&0u32.to_le_bytes());
        }
        buf.extend_from_slice(&string_data);
        buf.extend_from_slice(&style_data);

        let started = std::time::Instant::now();
        let len = buf.len() as u64;
        let err = StringPoolBuilder::parse_bounded(&mut Cursor::new(&buf), len)
            .expect_err("aliased style_offsets bomb must be rejected by ParseBudget");
        let elapsed = started.elapsed();
        assert!(
            err.to_string().contains("parse memory budget"),
            "unexpected error: {err}"
        );
        assert!(
            elapsed < std::time::Duration::from_millis(250),
            "rejection took too long: {elapsed:?}"
        );
    }
}
