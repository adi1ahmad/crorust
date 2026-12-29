use super::chunk_stream::ResourceValueType;
use anyhow::{Context, Result};
use std::io::{Read, Seek, SeekFrom, Write};

#[inline]
fn read_u8(r: &mut impl Read) -> Result<u8> {
    let mut buf = [0u8; 1];
    r.read_exact(&mut buf)?;
    Ok(buf[0])
}

#[inline]
fn read_u16_le(r: &mut impl Read) -> Result<u16> {
    let mut buf = [0u8; 2];
    r.read_exact(&mut buf)?;
    Ok(u16::from_le_bytes(buf))
}

#[inline]
fn read_u32_le(r: &mut impl Read) -> Result<u32> {
    let mut buf = [0u8; 4];
    r.read_exact(&mut buf)?;
    Ok(u32::from_le_bytes(buf))
}

#[inline]
fn read_i32_le(r: &mut impl Read) -> Result<i32> {
    let mut buf = [0u8; 4];
    r.read_exact(&mut buf)?;
    Ok(i32::from_le_bytes(buf))
}

#[inline]
fn write_u8(w: &mut impl Write, val: u8) -> Result<()> {
    w.write_all(&[val])?;
    Ok(())
}

#[inline]
fn write_u16_le(w: &mut impl Write, val: u16) -> Result<()> {
    w.write_all(&val.to_le_bytes())?;
    Ok(())
}

#[inline]
fn write_u32_le(w: &mut impl Write, val: u32) -> Result<()> {
    w.write_all(&val.to_le_bytes())?;
    Ok(())
}

#[inline]
fn write_i32_le(w: &mut impl Write, val: i32) -> Result<()> {
    w.write_all(&val.to_le_bytes())?;
    Ok(())
}

#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ResourceIdentifier(pub u32);

impl ResourceIdentifier {
    pub const fn new(pkg_id: u8, type_id: u8, entry_index: u16) -> Self {
        Self(((pkg_id as u32) << 24) | ((type_id as u32) << 16) | (entry_index as u32))
    }

    pub const fn package_id(self) -> u8 {
        ((self.0 & 0xFF00_0000) >> 24) as u8
    }

    pub const fn type_id(self) -> u8 {
        ((self.0 & 0x00FF_0000) >> 16) as u8
    }

    pub const fn entry_index(self) -> u16 {
        (self.0 & 0x0000_FFFF) as u16
    }
}

impl From<u32> for ResourceIdentifier {
    fn from(val: u32) -> Self {
        Self(val)
    }
}

impl From<ResourceIdentifier> for u32 {
    fn from(r: ResourceIdentifier) -> Self {
        r.0
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TypedResourceValue {
    pub struct_byte_size: u16,
    pub padding_zero: u8,
    pub data_type_tag: u8,
    pub data_payload: u32,
}

impl TypedResourceValue {
    pub fn new(type_tag: ResourceValueType, payload: u32) -> Self {
        Self {
            struct_byte_size: 8,
            padding_zero: 0,
            data_type_tag: type_tag as u8,
            data_payload: payload,
        }
    }

    pub fn read(r: &mut impl Read) -> Result<Self> {
        let struct_byte_size = read_u16_le(r)?;
        let padding_zero = read_u8(r)?;
        let data_type_tag = read_u8(r)?;
        let data_payload = read_u32_le(r)?;
        Ok(Self {
            struct_byte_size,
            padding_zero,
            data_type_tag,
            data_payload,
        })
    }

    pub fn write(&self, w: &mut impl Write) -> Result<()> {
        write_u16_le(w, self.struct_byte_size)?;
        write_u8(w, self.padding_zero)?;
        write_u8(w, self.data_type_tag)?;
        write_u32_le(w, self.data_payload)?;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct XmlNodeHeader {
    pub source_line_number: u32,
    pub comment_string_index: i32,
}

impl XmlNodeHeader {
    pub fn read(r: &mut impl Read) -> Result<Self> {
        let source_line_number = read_u32_le(r)?;
        let comment_string_index = read_i32_le(r)?;
        Ok(Self {
            source_line_number,
            comment_string_index,
        })
    }

    pub fn write(&self, w: &mut impl Write) -> Result<()> {
        write_u32_le(w, self.source_line_number)?;
        write_i32_le(w, self.comment_string_index)?;
        Ok(())
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct XmlNamespaceRecord {
    pub prefix_string_index: i32,
    pub uri_string_index: i32,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct XmlStartElementHeader {
    pub namespace_uri_index: i32,
    pub element_name_index: i32,
    pub attr_byte_offset: u16,
    pub attr_record_size: u16,
    pub attr_record_count: u16,
    pub id_attribute_index: u16,
    pub class_attribute_index: u16,
    pub style_attribute_index: u16,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct XmlEndElementHeader {
    pub namespace_uri_index: i32,
    pub element_name_index: i32,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct XmlAttributeRecord {
    pub namespace_uri_index: i32,
    pub attribute_name_index: i32,
    pub raw_string_index: i32,
    pub typed_value_entry: TypedResourceValue,
}

impl XmlAttributeRecord {
    pub fn read(r: &mut impl Read) -> Result<Self> {
        let namespace_uri_index = read_i32_le(r)?;
        let attribute_name_index = read_i32_le(r)?;
        let raw_string_index = read_i32_le(r)?;
        let typed_value_entry = TypedResourceValue::read(r)?;
        Ok(Self {
            namespace_uri_index,
            attribute_name_index,
            raw_string_index,
            typed_value_entry,
        })
    }

    pub fn write(&self, w: &mut impl Write) -> Result<()> {
        write_i32_le(w, self.namespace_uri_index)?;
        write_i32_le(w, self.attribute_name_index)?;
        write_i32_le(w, self.raw_string_index)?;
        self.typed_value_entry.write(w)?;
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResourcePackageHeader {
    pub package_id: u32,
    pub package_name: String,
    pub type_strings_offset: u32,
    pub last_public_type_id: u32,
    pub key_strings_offset: u32,
    pub last_public_key_id: u32,
    pub type_id_offset_val: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResourceTypeSpecHeader {
    pub type_id_number: u8,
    pub reserved_zero_byte: u8,
    pub reserved_zero_short: u16,
    pub total_entry_count: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResourceTypeHeader {
    pub type_id_number: u8,
    pub configuration_flags: u8,
    pub reserved_word: u16,
    pub total_entry_count: u32,
    pub entries_byte_offset: u32,
    pub config_payload: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum ResourceTableValue {
    Simple(TypedResourceValue),
    Complex(u32, Vec<ResourceTableMapEntry>),
}

#[derive(Clone, Debug, PartialEq)]
pub struct ResourceTableMapEntry {
    pub map_key_id: u32,
    pub entry_value: TypedResourceValue,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ResourceTableEntry {
    pub entry_byte_size: u16,
    pub entry_flags: u16,
    pub key_string_index: u32,
    pub table_value: ResourceTableValue,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct XmlCdataRecord {
    pub data_string_index: i32,
    pub typed_data: TypedResourceValue,
}

#[derive(Clone, Debug, PartialEq)]
pub enum AndroidChunk {
    Unknown(u16, Vec<u8>),
    StringPool(Vec<String>, Vec<u8>),
    Table(u32, Vec<AndroidChunk>),
    TablePackage(ResourcePackageHeader, Vec<AndroidChunk>),
    TableType(
        ResourceTypeHeader,
        Vec<u32>,
        Vec<Option<ResourceTableEntry>>,
    ),
    TableTypeSpec(ResourceTypeSpecHeader, Vec<u32>),
    Xml(Vec<AndroidChunk>),
    XmlStartNamespace(XmlNodeHeader, XmlNamespaceRecord),
    XmlEndNamespace(XmlNodeHeader, XmlNamespaceRecord),
    XmlStartElement(
        XmlNodeHeader,
        XmlStartElementHeader,
        Vec<XmlAttributeRecord>,
    ),
    XmlEndElement(XmlNodeHeader, XmlEndElementHeader),
    XmlCdata(XmlNodeHeader, XmlCdataRecord),
    XmlResourceMap(Vec<u32>),
}

const MAX_CHUNK_DEPTH: usize = 32;
const MAX_INITIAL_CAPACITY: usize = 65_536;

fn bounded_capacity(count: usize, min_item_bytes: usize, remaining_bytes: u64) -> Result<usize> {
    let max_items =
        usize::try_from(remaining_bytes / (min_item_bytes.max(1) as u64)).unwrap_or(usize::MAX);
    anyhow::ensure!(
        count <= max_items,
        "Untrusted item count {count} requires more bytes than remaining {remaining_bytes}"
    );
    Ok(count.min(MAX_INITIAL_CAPACITY))
}

impl AndroidChunk {
    pub fn write(&self, w: &mut impl Write) -> Result<()> {
        match self {
            Self::Unknown(chunk_type, data) => {
                let data_len =
                    u32::try_from(data.len()).context("Unknown chunk payload exceeded u32::MAX")?;
                let chunk_size = 8u32
                    .checked_add(data_len)
                    .context("Unknown chunk size overflow")?;
                write_u16_le(w, *chunk_type)?;
                write_u16_le(w, 8)?;
                write_u32_le(w, chunk_size)?;
                w.write_all(data)?;
                Ok(())
            }
            Self::StringPool(strings, styles_meta) => {
                let pool = if let Some((utf8, styles)) =
                    super::string_pool::StringPoolBuilder::decode_chunk_meta(styles_meta)
                {
                    super::string_pool::StringPoolBuilder::from_strings_with_options(
                        strings, utf8, styles,
                    )
                } else {
                    super::string_pool::StringPoolBuilder::from_strings_utf8(strings)
                };
                let bytes = pool.compile()?;
                w.write_all(&bytes)?;
                Ok(())
            }
            Self::XmlResourceMap(ids) => {
                let header_size: u16 = 8;
                let ids_bytes = u32::try_from(
                    ids.len()
                        .checked_mul(4)
                        .context("XmlResourceMap size overflow")?,
                )
                .context("XmlResourceMap payload exceeded u32::MAX")?;
                let chunk_size = u32::from(header_size)
                    .checked_add(ids_bytes)
                    .context("XmlResourceMap chunk size overflow")?;
                write_u16_le(w, 0x0180)?;
                write_u16_le(w, header_size)?;
                write_u32_le(w, chunk_size)?;
                for &id in ids {
                    write_u32_le(w, id)?;
                }
                Ok(())
            }
            Self::XmlStartNamespace(node_header, ns) => {
                let header_size: u16 = 16;
                let chunk_size = u32::from(header_size) + 8;
                write_u16_le(w, 0x0100)?;
                write_u16_le(w, header_size)?;
                write_u32_le(w, chunk_size)?;
                node_header.write(w)?;
                write_i32_le(w, ns.prefix_string_index)?;
                write_i32_le(w, ns.uri_string_index)?;
                Ok(())
            }
            Self::XmlEndNamespace(node_header, ns) => {
                let header_size: u16 = 16;
                let chunk_size = u32::from(header_size) + 8;
                write_u16_le(w, 0x0101)?;
                write_u16_le(w, header_size)?;
                write_u32_le(w, chunk_size)?;
                node_header.write(w)?;
                write_i32_le(w, ns.prefix_string_index)?;
                write_i32_le(w, ns.uri_string_index)?;
                Ok(())
            }
            Self::XmlStartElement(node_header, elem, attrs) => {
                let header_size: u16 = 16;
                let elem_size = 20u32;
                let attr_count_u16 = u16::try_from(attrs.len())
                    .context("XmlStartElement attribute count exceeded u16::MAX")?;
                let attrs_size = u32::from(attr_count_u16) * 20;
                let chunk_size = u32::from(header_size) + elem_size + attrs_size;

                write_u16_le(w, 0x0102)?;
                write_u16_le(w, header_size)?;
                write_u32_le(w, chunk_size)?;
                node_header.write(w)?;

                write_i32_le(w, elem.namespace_uri_index)?;
                write_i32_le(w, elem.element_name_index)?;
                write_u16_le(w, elem.attr_byte_offset)?;
                write_u16_le(w, elem.attr_record_size)?;
                write_u16_le(w, attr_count_u16)?;
                write_u16_le(w, elem.id_attribute_index)?;
                write_u16_le(w, elem.class_attribute_index)?;
                write_u16_le(w, elem.style_attribute_index)?;

                for attr in attrs {
                    attr.write(w)?;
                }
                Ok(())
            }
            Self::XmlEndElement(node_header, elem) => {
                let header_size: u16 = 16;
                let chunk_size = u32::from(header_size) + 8;
                write_u16_le(w, 0x0103)?;
                write_u16_le(w, header_size)?;
                write_u32_le(w, chunk_size)?;
                node_header.write(w)?;
                write_i32_le(w, elem.namespace_uri_index)?;
                write_i32_le(w, elem.element_name_index)?;
                Ok(())
            }
            Self::XmlCdata(node_header, cdata) => {
                let header_size: u16 = 16;
                let chunk_size = u32::from(header_size) + 12;
                write_u16_le(w, 0x0104)?;
                write_u16_le(w, header_size)?;
                write_u32_le(w, chunk_size)?;
                node_header.write(w)?;
                write_i32_le(w, cdata.data_string_index)?;
                cdata.typed_data.write(w)?;
                Ok(())
            }
            Self::Xml(children) => {
                let mut body = Vec::new();
                for child in children {
                    child.write(&mut body)?;
                }
                let header_size: u16 = 8;
                let body_len = u32::try_from(body.len()).context("XML chunk exceeded u32::MAX")?;
                let chunk_size = u32::from(header_size)
                    .checked_add(body_len)
                    .context("XML chunk size overflow")?;
                write_u16_le(w, 0x0003)?;
                write_u16_le(w, header_size)?;
                write_u32_le(w, chunk_size)?;
                w.write_all(&body)?;
                Ok(())
            }
            Self::Table(pkg_count, packages) => {
                let mut body = Vec::new();
                for pkg in packages {
                    pkg.write(&mut body)?;
                }
                let header_size: u16 = 12;
                let body_len =
                    u32::try_from(body.len()).context("Table chunk exceeded u32::MAX")?;
                let chunk_size = u32::from(header_size)
                    .checked_add(body_len)
                    .context("Table chunk size overflow")?;
                write_u16_le(w, 0x0002)?;
                write_u16_le(w, header_size)?;
                write_u32_le(w, chunk_size)?;
                write_u32_le(w, *pkg_count)?;
                w.write_all(&body)?;
                Ok(())
            }
            Self::TablePackage(header, children) => {
                let mut body = Vec::new();
                for child in children {
                    child.write(&mut body)?;
                }
                let header_size: u16 = 288;
                let body_len =
                    u32::try_from(body.len()).context("TablePackage chunk exceeded u32::MAX")?;
                let chunk_size = u32::from(header_size)
                    .checked_add(body_len)
                    .context("TablePackage chunk size overflow")?;
                write_u16_le(w, 0x0200)?;
                write_u16_le(w, header_size)?;
                write_u32_le(w, chunk_size)?;
                write_u32_le(w, header.package_id)?;

                let mut name_u16: Vec<u16> = header.package_name.encode_utf16().collect();
                name_u16.resize(128, 0);
                // Always reserve index 127 for the trailing UTF-16 NUL terminator.
                name_u16[127] = 0;
                for cu in name_u16 {
                    write_u16_le(w, cu)?;
                }

                write_u32_le(w, header.type_strings_offset)?;
                write_u32_le(w, header.last_public_type_id)?;
                write_u32_le(w, header.key_strings_offset)?;
                write_u32_le(w, header.last_public_key_id)?;
                write_u32_le(w, header.type_id_offset_val)?;
                w.write_all(&body)?;
                Ok(())
            }
            Self::TableType(header, offsets, entries) => {
                let header_size = u16::try_from(20usize + header.config_payload.len())
                    .context("TableType header_size exceeded u16::MAX")?;
                let is_sparse = (header.configuration_flags & 0x01) != 0;
                let is_offset16 = (header.configuration_flags & 0x02) != 0;

                let mut entries_bytes = Vec::new();
                let mut recomputed_offsets = Vec::with_capacity(offsets.len());
                for (slot_idx, opt_entry) in entries.iter().enumerate() {
                    if let Some(e) = opt_entry {
                        let rel_off = entries_bytes.len();
                        e.write(&mut entries_bytes)?;
                        if is_sparse {
                            let idx_part = u32::from(
                                u16::try_from(slot_idx)
                                    .context("FLAG_SPARSE entry index exceeds u16")?,
                            );
                            let word_off =
                                u32::from(u16::try_from(rel_off / 4).context(
                                    "TableType FLAG_SPARSE entry exceeded u16::MAX words",
                                )?);
                            recomputed_offsets.push((word_off << 16) | idx_part);
                        } else if is_offset16 {
                            let word_off = u32::from(u16::try_from(rel_off / 4).context(
                                "TableType FLAG_OFFSET16 entry exceeded u16::MAX words",
                            )?);
                            recomputed_offsets.push(word_off);
                        } else {
                            recomputed_offsets.push(u32::try_from(rel_off)?);
                        }
                    } else if !is_sparse {
                        recomputed_offsets.push(if is_offset16 { 0xFFFF } else { 0xFFFF_FFFF });
                    }
                }
                let active_offsets = if is_sparse || recomputed_offsets.len() == offsets.len() {
                    &recomputed_offsets[..]
                } else {
                    &offsets[..]
                };

                let (offsets_byte_len, pad_len) = if is_offset16 && !is_sparse {
                    let raw_len = active_offsets
                        .len()
                        .checked_mul(2)
                        .context("TableType offsets overflow")?;
                    let pad = (4 - (raw_len % 4)) % 4;
                    (raw_len, pad)
                } else {
                    let raw_len = active_offsets
                        .len()
                        .checked_mul(4)
                        .context("TableType offsets overflow")?;
                    (raw_len, 0)
                };

                let entries_byte_offset =
                    u32::try_from(usize::from(header_size) + offsets_byte_len + pad_len)
                        .context("TableType entries_byte_offset exceeded u32::MAX")?;
                let chunk_size = u32::try_from(
                    usize::from(header_size) + offsets_byte_len + pad_len + entries_bytes.len(),
                )
                .context("TableType chunk_size exceeded u32::MAX")?;

                write_u16_le(w, 0x0201)?;
                write_u16_le(w, header_size)?;
                write_u32_le(w, chunk_size)?;
                write_u8(w, header.type_id_number)?;
                write_u8(w, header.configuration_flags)?;
                write_u16_le(w, header.reserved_word)?;
                write_u32_le(w, header.total_entry_count)?;
                write_u32_le(w, entries_byte_offset)?;
                w.write_all(&header.config_payload)?;

                if is_offset16 && !is_sparse {
                    for &offset in active_offsets {
                        let off16 = u16::try_from(offset)
                            .context("TableType FLAG_OFFSET16 entry exceeded u16::MAX")?;
                        write_u16_le(w, off16)?;
                    }
                    for _ in 0..pad_len {
                        write_u8(w, 0)?;
                    }
                } else {
                    for &offset in active_offsets {
                        write_u32_le(w, offset)?;
                    }
                }

                w.write_all(&entries_bytes)?;
                Ok(())
            }
            Self::TableTypeSpec(header, flags) => {
                let header_size: u16 = 16;
                let flags_bytes = u32::try_from(
                    flags
                        .len()
                        .checked_mul(4)
                        .context("TableTypeSpec flags overflow")?,
                )
                .context("TableTypeSpec flags exceeded u32::MAX")?;
                let chunk_size = u32::from(header_size)
                    .checked_add(flags_bytes)
                    .context("TableTypeSpec chunk_size overflow")?;
                write_u16_le(w, 0x0202)?;
                write_u16_le(w, header_size)?;
                write_u32_le(w, chunk_size)?;
                write_u8(w, header.type_id_number)?;
                write_u8(w, header.reserved_zero_byte)?;
                write_u16_le(w, header.reserved_zero_short)?;
                write_u32_le(w, header.total_entry_count)?;
                for &f in flags {
                    write_u32_le(w, f)?;
                }
                Ok(())
            }
        }
    }

    pub fn parse(reader: &mut (impl Read + Seek)) -> Result<Self> {
        let start_pos = reader.stream_position()?;
        let stream_len = reader.seek(SeekFrom::End(0))?;
        reader.seek(SeekFrom::Start(start_pos))?;
        Self::parse_bounded(reader, stream_len)
    }

    /// Minimum cumulative parse memory budget (64 KiB) for small valid AXML/ARSC chunks.
    const MIN_PARSE_BUDGET_BYTES: usize = 64 * 1024;
    /// Maximum cumulative parse memory budget (256 MiB) for large framework
    /// `resources.arsc` tables (e.g. Android API 35/36 `android.jar`, where
    /// hundreds of `FLAG_SPARSE` `TableType` chunks expand 4-byte on-disk
    /// sparse pairs into dense `Vec<Option<ResourceTableEntry>>` slots).
    const MAX_PARSE_BUDGET_BYTES: usize = 256 * 1024 * 1024;

    /// Computes the cumulative `ParseBudget` byte limit for an AXML/ARSC stream
    /// of `total_len` bytes. Small inputs stay tightly bounded linearly
    /// (`16 * total_len`, floor 64 KiB) while large framework tables (e.g.
    /// Android API 35/36 `android.jar` `resources.arsc`, ~16.4 MiB expanding to
    /// ~137 MiB of dense `Option<ResourceTableEntry>` slots) scale up to 256 MiB.
    pub fn parse_budget_bytes_for_len(total_len: u64) -> usize {
        usize::try_from(total_len)
            .unwrap_or(usize::MAX)
            .saturating_mul(16)
            .clamp(Self::MIN_PARSE_BUDGET_BYTES, Self::MAX_PARSE_BUDGET_BYTES)
    }

    pub fn parse_bounded(reader: &mut (impl Read + Seek), parent_end: u64) -> Result<Self> {
        let start_pos = reader.stream_position()?;
        let total_len = parent_end.saturating_sub(start_pos);
        let max_bytes = Self::parse_budget_bytes_for_len(total_len);
        let mut budget = crorust_common::ParseBudget::new(max_bytes, MAX_CHUNK_DEPTH);
        Self::parse_bounded_with_depth(reader, parent_end, &mut budget)
    }

    pub(crate) fn parse_bounded_with_depth(
        reader: &mut (impl Read + Seek),
        parent_end: u64,
        budget: &mut crorust_common::ParseBudget,
    ) -> Result<Self> {
        budget.enter_depth("ARSC/AXML chunk")?;
        let res = Self::parse_bounded_inner(reader, parent_end, budget);
        budget.exit_depth();
        res
    }

    fn parse_bounded_inner(
        reader: &mut (impl Read + Seek),
        parent_end: u64,
        budget: &mut crorust_common::ParseBudget,
    ) -> Result<Self> {
        let chunk_base = reader.stream_position()?;
        anyhow::ensure!(
            chunk_base.checked_add(8).is_some_and(|e| e <= parent_end),
            "Truncated Android chunk header at offset {chunk_base}"
        );
        let chunk_type = read_u16_le(reader)?;
        let header_size = read_u16_le(reader)?;
        let chunk_size = read_u32_le(reader)?;
        anyhow::ensure!(
            header_size >= 8,
            "Invalid chunk header_size {header_size} (< 8)"
        );
        anyhow::ensure!(
            chunk_size >= u32::from(header_size),
            "Invalid chunk_size {chunk_size} (< header_size {header_size})"
        );
        let chunk_end = chunk_base
            .checked_add(u64::from(chunk_size))
            .filter(|&end| end <= parent_end)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "Chunk at {chunk_base} size {chunk_size} exceeds parent_end {parent_end}"
                )
            })?;
        let header_end = chunk_base + u64::from(header_size);
        reader.seek(SeekFrom::Start(chunk_base))?;

        let result = match chunk_type {
            0x0001 => {
                let pool = super::string_pool::StringPoolBuilder::parse_bounded_with_budget(
                    reader, chunk_end, budget,
                )?;
                let meta = pool.encode_chunk_meta();
                Ok(Self::StringPool(pool.strings().to_vec(), meta))
            }
            0x0002 => {
                anyhow::ensure!(
                    header_size >= 12,
                    "Invalid Table chunk header_size {header_size} (< 12)"
                );
                reader.seek(SeekFrom::Start(chunk_base + 8))?;
                let pkg_count = read_u32_le(reader)?;
                reader.seek(SeekFrom::Start(header_end))?;
                let mut packages = Vec::new();
                while reader.stream_position()? < chunk_end {
                    let child = Self::parse_bounded_with_depth(reader, chunk_end, budget)?;
                    budget.charge(std::mem::size_of::<Self>(), 0, "ARSC Table package slot")?;
                    packages.push(child);
                }
                Ok(Self::Table(pkg_count, packages))
            }
            0x0200 => {
                anyhow::ensure!(
                    header_size >= 284,
                    "Invalid TablePackage header_size {header_size} (< 284)"
                );
                reader.seek(SeekFrom::Start(chunk_base + 8))?;
                let id = read_u32_le(reader)?;
                let mut name_units = [0u16; 128];
                for u in &mut name_units {
                    *u = read_u16_le(reader)?;
                }
                let end_name = name_units.iter().position(|&x| x == 0).unwrap_or(128);
                let name = String::from_utf16_lossy(&name_units[..end_name]);
                let type_strings = read_u32_le(reader)?;
                let last_public_type = read_u32_le(reader)?;
                let key_strings = read_u32_le(reader)?;
                let last_public_key = read_u32_le(reader)?;
                let type_id_offset = if header_size >= 288 {
                    read_u32_le(reader)?
                } else {
                    0
                };

                reader.seek(SeekFrom::Start(header_end))?;
                let mut children = Vec::new();
                while reader.stream_position()? < chunk_end {
                    let child = Self::parse_bounded_with_depth(reader, chunk_end, budget)?;
                    budget.charge(
                        std::mem::size_of::<Self>(),
                        0,
                        "ARSC TablePackage child slot",
                    )?;
                    children.push(child);
                }

                Ok(Self::TablePackage(
                    ResourcePackageHeader {
                        package_id: id,
                        package_name: name,
                        type_strings_offset: type_strings,
                        last_public_type_id: last_public_type,
                        key_strings_offset: key_strings,
                        last_public_key_id: last_public_key,
                        type_id_offset_val: type_id_offset,
                    },
                    children,
                ))
            }
            0x0201 => {
                anyhow::ensure!(
                    header_size >= 20,
                    "Invalid TableType header_size {header_size} (< 20)"
                );
                reader.seek(SeekFrom::Start(chunk_base + 8))?;
                let id = read_u8(reader)?;
                let flags = read_u8(reader)?;
                let reserved = read_u16_le(reader)?;
                let entry_count = read_u32_le(reader)?;
                let entries_start = read_u32_le(reader)?;
                let config_len = usize::from(header_size) - 20;
                let mut config = vec![0u8; config_len];
                reader.read_exact(&mut config)?;

                let remaining = chunk_end.saturating_sub(reader.stream_position()?);

                let (offsets, entries) = if (flags & 0x01) != 0 {
                    // FLAG_SPARSE: entry_count pairs of ResTable_sparseTypeEntry (idx: u16, offset_word: u16)
                    let cap = bounded_capacity(entry_count as usize, 4, remaining)?;
                    let mut raw_offsets = Vec::with_capacity(cap);
                    let mut sparse_items = Vec::with_capacity(cap);
                    let mut max_idx = 0usize;
                    for _ in 0..entry_count {
                        let idx = read_u16_le(reader)? as usize;
                        let off_word = read_u16_le(reader)?;
                        let raw_val = (u32::from(off_word) << 16) | (idx as u32);
                        raw_offsets.push(raw_val);
                        let byte_offset = u64::from(off_word) * 4;
                        sparse_items.push((idx, byte_offset));
                        if idx > max_idx {
                            max_idx = idx;
                        }
                    }

                    if entry_count > 0 {
                        let required_slots = max_idx.saturating_add(1);
                        let max_allowed_slots =
                            (entry_count as usize).saturating_mul(1024).max(4096);
                        if required_slots > max_allowed_slots {
                            anyhow::bail!(
                                "FLAG_SPARSE chunk amplification limit exceeded: max_idx + 1 ({required_slots}) > limit ({max_allowed_slots}) for {entry_count} entries"
                            );
                        }
                        budget.charge(
                            required_slots
                                .saturating_mul(std::mem::size_of::<Option<ResourceTableEntry>>()),
                            0,
                            "ARSC TableType sparse slot table",
                        )?;
                    }

                    let mut entries = vec![None; if entry_count > 0 { max_idx + 1 } else { 0 }];
                    for (idx, byte_offset) in sparse_items {
                        if let Some(abs_pos) = chunk_base
                            .checked_add(u64::from(entries_start))
                            .and_then(|p| p.checked_add(byte_offset))
                        {
                            if abs_pos < chunk_end {
                                reader.seek(SeekFrom::Start(abs_pos))?;
                                let entry = ResourceTableEntry::read_bounded(reader, chunk_end)?;
                                budget.charge(
                                    entry.encoded_byte_len(),
                                    24,
                                    "ARSC TableType sparse entry",
                                )?;
                                entries[idx] = Some(entry);
                            }
                        }
                    }
                    (raw_offsets, entries)
                } else if (flags & 0x02) != 0 {
                    // FLAG_OFFSET16: entry_count 16-bit offsets scaled by 4, 0xffff is NO_ENTRY
                    let cap = bounded_capacity(entry_count as usize, 2, remaining)?;
                    budget.charge(
                        cap.saturating_mul(std::mem::size_of::<u32>())
                            .saturating_add(
                                cap.saturating_mul(
                                    std::mem::size_of::<Option<ResourceTableEntry>>(),
                                ),
                            ),
                        0,
                        "ARSC TableType offset16 table",
                    )?;
                    let mut raw_offsets16 = Vec::with_capacity(cap);
                    for _ in 0..entry_count {
                        raw_offsets16.push(read_u16_le(reader)?);
                    }

                    let mut entries = Vec::with_capacity(cap);
                    for &off16 in &raw_offsets16 {
                        if off16 == 0xffff {
                            entries.push(None);
                        } else {
                            let byte_offset = u64::from(off16) * 4;
                            if let Some(abs_pos) = chunk_base
                                .checked_add(u64::from(entries_start))
                                .and_then(|p| p.checked_add(byte_offset))
                            {
                                if abs_pos < chunk_end {
                                    reader.seek(SeekFrom::Start(abs_pos))?;
                                    let entry =
                                        ResourceTableEntry::read_bounded(reader, chunk_end)?;
                                    budget.charge(
                                        entry.encoded_byte_len(),
                                        24,
                                        "ARSC TableType offset16 entry",
                                    )?;
                                    entries.push(Some(entry));
                                } else {
                                    entries.push(None);
                                }
                            } else {
                                entries.push(None);
                            }
                        }
                    }
                    let raw_offsets = raw_offsets16.into_iter().map(u32::from).collect();
                    (raw_offsets, entries)
                } else {
                    // Standard dense 32-bit offsets
                    let cap = bounded_capacity(entry_count as usize, 4, remaining)?;
                    budget.charge(
                        cap.saturating_mul(std::mem::size_of::<u32>())
                            .saturating_add(
                                cap.saturating_mul(
                                    std::mem::size_of::<Option<ResourceTableEntry>>(),
                                ),
                            ),
                        0,
                        "ARSC TableType dense offset table",
                    )?;
                    let mut raw_offsets = Vec::with_capacity(cap);
                    for _ in 0..entry_count {
                        raw_offsets.push(read_u32_le(reader)?);
                    }

                    let mut entries = Vec::with_capacity(cap);
                    for &offset in &raw_offsets {
                        if offset == 0xffff_ffff {
                            entries.push(None);
                        } else if let Some(abs_pos) = chunk_base
                            .checked_add(u64::from(entries_start))
                            .and_then(|p| p.checked_add(u64::from(offset)))
                        {
                            if abs_pos < chunk_end {
                                reader.seek(SeekFrom::Start(abs_pos))?;
                                let entry = ResourceTableEntry::read_bounded(reader, chunk_end)?;
                                budget.charge(
                                    entry.encoded_byte_len(),
                                    24,
                                    "ARSC TableType entry",
                                )?;
                                entries.push(Some(entry));
                            } else {
                                entries.push(None);
                            }
                        } else {
                            entries.push(None);
                        }
                    }
                    (raw_offsets, entries)
                };

                reader.seek(SeekFrom::Start(chunk_end))?;

                Ok(Self::TableType(
                    ResourceTypeHeader {
                        type_id_number: id,
                        configuration_flags: flags,
                        reserved_word: reserved,
                        total_entry_count: entry_count,
                        entries_byte_offset: entries_start,
                        config_payload: config,
                    },
                    offsets,
                    entries,
                ))
            }
            0x0202 => {
                anyhow::ensure!(
                    header_size >= 16,
                    "Invalid TableTypeSpec header_size {header_size} (< 16)"
                );
                reader.seek(SeekFrom::Start(chunk_base + 8))?;
                let id = read_u8(reader)?;
                let res0 = read_u8(reader)?;
                let res1 = read_u16_le(reader)?;
                let entry_count = read_u32_le(reader)?;
                reader.seek(SeekFrom::Start(header_end))?;
                let remaining = chunk_end.saturating_sub(header_end);
                let cap = bounded_capacity(entry_count as usize, 4, remaining)?;
                budget.charge(
                    cap.saturating_mul(std::mem::size_of::<u32>()),
                    0,
                    "ARSC TableTypeSpec flags",
                )?;
                let mut flags = Vec::with_capacity(cap);
                for _ in 0..entry_count {
                    flags.push(read_u32_le(reader)?);
                }
                Ok(Self::TableTypeSpec(
                    ResourceTypeSpecHeader {
                        type_id_number: id,
                        reserved_zero_byte: res0,
                        reserved_zero_short: res1,
                        total_entry_count: entry_count,
                    },
                    flags,
                ))
            }
            0x0003 => {
                reader.seek(SeekFrom::Start(header_end))?;
                let mut children = Vec::new();
                while reader.stream_position()? < chunk_end {
                    let child = Self::parse_bounded_with_depth(reader, chunk_end, budget)?;
                    budget.charge(std::mem::size_of::<Self>(), 0, "AXML Xml child slot")?;
                    children.push(child);
                }
                Ok(Self::Xml(children))
            }
            0x0100 => {
                anyhow::ensure!(
                    header_size >= 16,
                    "Invalid XmlStartNamespace header_size {header_size} (< 16)"
                );
                anyhow::ensure!(
                    header_end.checked_add(8).is_some_and(|e| e <= chunk_end),
                    "Truncated XmlStartNamespace payload at offset {chunk_base}"
                );
                reader.seek(SeekFrom::Start(chunk_base + 8))?;
                let node_header = XmlNodeHeader::read(reader)?;
                reader.seek(SeekFrom::Start(header_end))?;
                let prefix = read_i32_le(reader)?;
                let uri = read_i32_le(reader)?;
                Ok(Self::XmlStartNamespace(
                    node_header,
                    XmlNamespaceRecord {
                        prefix_string_index: prefix,
                        uri_string_index: uri,
                    },
                ))
            }
            0x0101 => {
                anyhow::ensure!(
                    header_size >= 16,
                    "Invalid XmlEndNamespace header_size {header_size} (< 16)"
                );
                anyhow::ensure!(
                    header_end.checked_add(8).is_some_and(|e| e <= chunk_end),
                    "Truncated XmlEndNamespace payload at offset {chunk_base}"
                );
                reader.seek(SeekFrom::Start(chunk_base + 8))?;
                let node_header = XmlNodeHeader::read(reader)?;
                reader.seek(SeekFrom::Start(header_end))?;
                let prefix = read_i32_le(reader)?;
                let uri = read_i32_le(reader)?;
                Ok(Self::XmlEndNamespace(
                    node_header,
                    XmlNamespaceRecord {
                        prefix_string_index: prefix,
                        uri_string_index: uri,
                    },
                ))
            }
            0x0102 => {
                anyhow::ensure!(
                    header_size >= 16,
                    "Invalid XmlStartElement header_size {header_size} (< 16)"
                );
                anyhow::ensure!(
                    header_end.checked_add(20).is_some_and(|e| e <= chunk_end),
                    "Truncated XmlStartElement payload at offset {chunk_base}"
                );
                reader.seek(SeekFrom::Start(chunk_base + 8))?;
                let node_header = XmlNodeHeader::read(reader)?;
                reader.seek(SeekFrom::Start(header_end))?;
                let ns = read_i32_le(reader)?;
                let name = read_i32_le(reader)?;
                let attribute_start = read_u16_le(reader)?;
                let attribute_size = read_u16_le(reader)?;
                let attribute_count = read_u16_le(reader)?;
                let id_index = read_u16_le(reader)?;
                let class_index = read_u16_le(reader)?;
                let style_index = read_u16_le(reader)?;

                let mut attrs =
                    Vec::with_capacity(usize::from(attribute_count).min(MAX_INITIAL_CAPACITY));
                if attribute_count > 0 {
                    anyhow::ensure!(
                        attribute_size >= 20,
                        "Invalid XmlStartElement attribute_size {attribute_size} (< 20)"
                    );
                    let attrs_base = header_end
                        .checked_add(u64::from(attribute_start))
                        .context("XmlStartElement attribute_start overflow")?;
                    let attrs_total = u64::from(attribute_count)
                        .checked_mul(u64::from(attribute_size))
                        .context("XmlStartElement attributes total size overflow")?;
                    let attrs_end = attrs_base
                        .checked_add(attrs_total)
                        .context("XmlStartElement attributes end overflow")?;
                    anyhow::ensure!(
                        attrs_end <= chunk_end,
                        "XmlStartElement attributes ({attrs_base}..{attrs_end}) exceed chunk_end {chunk_end}"
                    );
                    budget.charge(
                        usize::from(attribute_count)
                            .saturating_mul(std::mem::size_of::<XmlAttributeRecord>()),
                        0,
                        "AXML XmlStartElement attributes",
                    )?;
                    for idx in 0..u64::from(attribute_count) {
                        reader.seek(SeekFrom::Start(
                            attrs_base + idx * u64::from(attribute_size),
                        ))?;
                        attrs.push(XmlAttributeRecord::read(reader)?);
                    }
                }
                Ok(Self::XmlStartElement(
                    node_header,
                    XmlStartElementHeader {
                        namespace_uri_index: ns,
                        element_name_index: name,
                        attr_byte_offset: attribute_start,
                        attr_record_size: attribute_size,
                        attr_record_count: attribute_count,
                        id_attribute_index: id_index,
                        class_attribute_index: class_index,
                        style_attribute_index: style_index,
                    },
                    attrs,
                ))
            }
            0x0103 => {
                anyhow::ensure!(
                    header_size >= 16,
                    "Invalid XmlEndElement header_size {header_size} (< 16)"
                );
                anyhow::ensure!(
                    header_end.checked_add(8).is_some_and(|e| e <= chunk_end),
                    "Truncated XmlEndElement payload at offset {chunk_base}"
                );
                reader.seek(SeekFrom::Start(chunk_base + 8))?;
                let node_header = XmlNodeHeader::read(reader)?;
                reader.seek(SeekFrom::Start(header_end))?;
                let ns = read_i32_le(reader)?;
                let name = read_i32_le(reader)?;
                Ok(Self::XmlEndElement(
                    node_header,
                    XmlEndElementHeader {
                        namespace_uri_index: ns,
                        element_name_index: name,
                    },
                ))
            }
            0x0104 => {
                anyhow::ensure!(
                    header_size >= 16,
                    "Invalid XmlCdata header_size {header_size} (< 16)"
                );
                anyhow::ensure!(
                    header_end.checked_add(12).is_some_and(|e| e <= chunk_end),
                    "Truncated XmlCdata chunk at offset {chunk_base}"
                );
                reader.seek(SeekFrom::Start(chunk_base + 8))?;
                let node_header = XmlNodeHeader::read(reader)?;
                reader.seek(SeekFrom::Start(header_end))?;
                let data_string_index = read_i32_le(reader)?;
                let typed_data = TypedResourceValue::read(reader)?;
                Ok(Self::XmlCdata(
                    node_header,
                    XmlCdataRecord {
                        data_string_index,
                        typed_data,
                    },
                ))
            }
            0x0180 => {
                reader.seek(SeekFrom::Start(header_end))?;
                let payload_bytes = chunk_end.saturating_sub(header_end);
                let count = usize::try_from(payload_bytes / 4).unwrap_or(0);
                let cap = bounded_capacity(count, 4, payload_bytes)?;
                budget.charge(
                    cap.saturating_mul(std::mem::size_of::<u32>()),
                    0,
                    "AXML XmlResourceMap ids",
                )?;
                let mut ids = Vec::with_capacity(cap);
                for _ in 0..count {
                    ids.push(read_u32_le(reader)?);
                }
                Ok(Self::XmlResourceMap(ids))
            }
            _ => {
                const MAX_UNKNOWN_CHUNK_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;
                let payload_len = usize::try_from(chunk_end.saturating_sub(header_end))
                    .context("Unknown chunk payload length overflow")?;
                if payload_len > MAX_UNKNOWN_CHUNK_PAYLOAD_BYTES {
                    anyhow::bail!(
                        "Unknown chunk (0x{chunk_type:04x}) payload length {payload_len} exceeds 16 MiB limit"
                    );
                }
                budget.charge(payload_len, 0, "AndroidChunk unknown payload")?;
                let mut data = vec![0u8; payload_len];
                reader.seek(SeekFrom::Start(header_end))?;
                reader.read_exact(&mut data)?;
                Ok(Self::Unknown(chunk_type, data))
            }
        };

        reader.seek(SeekFrom::Start(chunk_end))?;
        result
    }
}

impl ResourceTableEntry {
    pub const FLAG_COMPLEX: u16 = 0x0001;
    pub const FLAG_PUBLIC: u16 = 0x0002;
    pub const FLAG_WEAK: u16 = 0x0004;
    pub const FLAG_COMPACT: u16 = 0x0008;

    /// Reads a resource table entry while strictly enforcing that no field or complex map
    /// array crosses `chunk_end`.
    pub fn read_bounded(r: &mut (impl Read + Seek), chunk_end: u64) -> Result<Self> {
        let pos = r.stream_position()?;
        let avail = chunk_end.checked_sub(pos).ok_or_else(|| {
            anyhow::anyhow!("ResourceTableEntry starts past chunk boundary ({pos} > {chunk_end})")
        })?;
        // Both compact (2+2+4) and standard (2+2+4 header) entries require at least 8 bytes.
        anyhow::ensure!(
            avail >= 8,
            "ResourceTableEntry truncated: need at least 8 bytes, have {avail}"
        );

        let entry_start = r.stream_position()?;
        let first_word = read_u16_le(r)?;
        let entry_flags = read_u16_le(r)?;

        if (entry_flags & Self::FLAG_COMPACT) != 0 {
            let key_string_index = first_word as u32;
            let data_type_tag = (entry_flags >> 8) as u8;
            let data_payload = read_u32_le(r)?;
            let typed_value = TypedResourceValue {
                struct_byte_size: 8,
                padding_zero: 0,
                data_type_tag,
                data_payload,
            };
            return Ok(Self {
                entry_byte_size: 8,
                entry_flags,
                key_string_index,
                table_value: ResourceTableValue::Simple(typed_value),
            });
        }

        let entry_byte_size = first_word;
        let key_string_index = read_u32_le(r)?;
        let table_value = if (entry_flags & Self::FLAG_COMPLEX) != 0 {
            let pos = r.stream_position()?;
            let avail = chunk_end.checked_sub(pos).ok_or_else(|| {
                anyhow::anyhow!(
                    "Complex ResourceTableEntry exceeds chunk boundary ({pos} > {chunk_end})"
                )
            })?;
            anyhow::ensure!(
                avail >= 8,
                "Complex ResourceTableEntry truncated before parent/count: need 8 bytes, have {avail}"
            );
            let parent = read_u32_le(r)?;
            let count = read_u32_le(r)?;
            anyhow::ensure!(
                count <= 0x10000,
                "Resource table map entry count ({count}) exceeds maximum allowed 65536"
            );
            let maps_bytes = u64::from(count)
                .checked_mul(12)
                .ok_or_else(|| anyhow::anyhow!("Complex ResourceTableEntry map size overflow"))?;
            let pos = r.stream_position()?;
            let avail = chunk_end.checked_sub(pos).ok_or_else(|| {
                anyhow::anyhow!(
                    "Complex ResourceTableEntry exceeds chunk boundary ({pos} > {chunk_end})"
                )
            })?;
            anyhow::ensure!(
                avail >= maps_bytes,
                "Complex ResourceTableEntry map entries ({count} * 12 = {maps_bytes} bytes) exceed chunk boundary ({avail} bytes remaining)"
            );
            let mut maps = Vec::with_capacity(count.min(1024) as usize);
            for _ in 0..count {
                let map_key_id = read_u32_le(r)?;
                let entry_value = TypedResourceValue::read(r)?;
                maps.push(ResourceTableMapEntry {
                    map_key_id,
                    entry_value,
                });
            }
            ResourceTableValue::Complex(parent, maps)
        } else {
            let pos = r.stream_position()?;
            let avail = chunk_end.checked_sub(pos).ok_or_else(|| {
                anyhow::anyhow!(
                    "Simple ResourceTableEntry exceeds chunk boundary ({pos} > {chunk_end})"
                )
            })?;
            anyhow::ensure!(
                avail >= 8,
                "Simple ResourceTableEntry value truncated: need 8 bytes, have {avail}"
            );
            let entry_value = TypedResourceValue::read(r)?;
            ResourceTableValue::Simple(entry_value)
        };
        if entry_byte_size >= 8 {
            let expected_end = entry_start.saturating_add(u64::from(entry_byte_size));
            if expected_end <= chunk_end && r.stream_position()? != expected_end {
                r.seek(SeekFrom::Start(expected_end))?;
            }
        }
        Ok(Self {
            entry_byte_size,
            entry_flags,
            key_string_index,
            table_value,
        })
    }

    pub fn read(r: &mut impl Read) -> Result<Self> {
        let first_word = read_u16_le(r)?;
        let entry_flags = read_u16_le(r)?;

        if (entry_flags & Self::FLAG_COMPACT) != 0 {
            let key_string_index = first_word as u32;
            let data_type_tag = (entry_flags >> 8) as u8;
            let data_payload = read_u32_le(r)?;
            let typed_value = TypedResourceValue {
                struct_byte_size: 8,
                padding_zero: 0,
                data_type_tag,
                data_payload,
            };
            return Ok(Self {
                entry_byte_size: 8,
                entry_flags,
                key_string_index,
                table_value: ResourceTableValue::Simple(typed_value),
            });
        }

        let entry_byte_size = first_word;
        let key_string_index = read_u32_le(r)?;
        let table_value = if (entry_flags & Self::FLAG_COMPLEX) != 0 {
            let parent = read_u32_le(r)?;
            let count = read_u32_le(r)?;
            anyhow::ensure!(
                count <= 0x10000,
                "Resource table map entry count ({count}) exceeds maximum allowed 65536"
            );
            let mut maps = Vec::with_capacity(count.min(1024) as usize);
            for _ in 0..count {
                let map_key_id = read_u32_le(r)?;
                let entry_value = TypedResourceValue::read(r)?;
                maps.push(ResourceTableMapEntry {
                    map_key_id,
                    entry_value,
                });
            }
            ResourceTableValue::Complex(parent, maps)
        } else {
            let entry_value = TypedResourceValue::read(r)?;
            ResourceTableValue::Simple(entry_value)
        };
        Ok(Self {
            entry_byte_size,
            entry_flags,
            key_string_index,
            table_value,
        })
    }

    /// Returns the exact serialized byte length of this entry without allocating or writing.
    pub fn encoded_byte_len(&self) -> usize {
        if (self.entry_flags & Self::FLAG_COMPACT) != 0 {
            return 8;
        }
        match &self.table_value {
            // 8-byte ResTable_entry header + 8-byte Res_value.
            ResourceTableValue::Simple(_) => 16,
            // 8-byte ResTable_entry header + 4-byte parent + 4-byte count + 12 bytes per map entry.
            ResourceTableValue::Complex(_, maps) => 16 + maps.len() * 12,
        }
    }

    pub fn write(&self, w: &mut impl Write) -> Result<()> {
        if (self.entry_flags & Self::FLAG_COMPACT) != 0 {
            write_u16_le(w, self.key_string_index as u16)?;
            write_u16_le(w, self.entry_flags)?;
            match &self.table_value {
                ResourceTableValue::Simple(v) => {
                    write_u32_le(w, v.data_payload)?;
                }
                ResourceTableValue::Complex(_, _) => {
                    anyhow::bail!("Compact entries cannot be complex");
                }
            }
            return Ok(());
        }

        write_u16_le(w, self.entry_byte_size)?;
        write_u16_le(w, self.entry_flags)?;
        write_u32_le(w, self.key_string_index)?;
        match &self.table_value {
            ResourceTableValue::Simple(v) => v.write(w)?,
            ResourceTableValue::Complex(parent, maps) => {
                write_u32_le(w, *parent)?;
                write_u32_le(w, maps.len() as u32)?;
                for m in maps {
                    write_u32_le(w, m.map_key_id)?;
                    m.entry_value.write(w)?;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod encoded_len_tests {
    use super::*;

    #[test]
    fn test_resource_table_entry_encoded_byte_len_matches_write() -> Result<()> {
        let entries = vec![
            ResourceTableEntry {
                entry_byte_size: 8,
                entry_flags: ResourceTableEntry::FLAG_COMPACT
                    | ((ResourceValueType::IntDec as u16) << 8),
                key_string_index: 3,
                table_value: ResourceTableValue::Simple(TypedResourceValue::new(
                    ResourceValueType::IntDec,
                    99,
                )),
            },
            ResourceTableEntry {
                entry_byte_size: 8,
                entry_flags: 0,
                key_string_index: 7,
                table_value: ResourceTableValue::Simple(TypedResourceValue::new(
                    ResourceValueType::String,
                    12,
                )),
            },
            ResourceTableEntry {
                entry_byte_size: 16,
                entry_flags: ResourceTableEntry::FLAG_COMPLEX,
                key_string_index: 9,
                table_value: ResourceTableValue::Complex(0x01030005, Vec::new()),
            },
            ResourceTableEntry {
                entry_byte_size: 16,
                entry_flags: ResourceTableEntry::FLAG_COMPLEX,
                key_string_index: 10,
                table_value: ResourceTableValue::Complex(
                    0,
                    vec![
                        ResourceTableMapEntry {
                            map_key_id: 0x01010001,
                            entry_value: TypedResourceValue::new(ResourceValueType::IntBoolean, 1),
                        },
                        ResourceTableMapEntry {
                            map_key_id: 0x01010002,
                            entry_value: TypedResourceValue::new(ResourceValueType::IntDec, 42),
                        },
                    ],
                ),
            },
        ];

        for entry in entries {
            let mut buf = Vec::new();
            entry.write(&mut buf)?;
            assert_eq!(entry.encoded_byte_len(), buf.len());
        }
        Ok(())
    }

    #[test]
    fn test_flag_sparse_amplification_rejected() {
        // Craft a TableType chunk (0x0201) with FLAG_SPARSE (0x01), entry_count = 1, idx = 0xFFFF.
        // Without the amplification cap, this would allocate 65,536 Option slots from 1 entry.
        let header_size: u16 = 20;
        let chunk_size: u32 = u32::from(header_size) + 4;
        let mut buf = Vec::new();
        buf.extend_from_slice(&0x0201u16.to_le_bytes()); // TableType
        buf.extend_from_slice(&header_size.to_le_bytes());
        buf.extend_from_slice(&chunk_size.to_le_bytes());
        buf.push(1); // type_id
        buf.push(0x01); // flags = FLAG_SPARSE
        buf.extend_from_slice(&0u16.to_le_bytes()); // reserved
        buf.extend_from_slice(&1u32.to_le_bytes()); // entry_count = 1
        buf.extend_from_slice(&chunk_size.to_le_bytes()); // entries_start
                                                          // Sparse entry: idx = 0xFFFF, offset_word = 0xFFFF
        buf.extend_from_slice(&0xFFFFu16.to_le_bytes());
        buf.extend_from_slice(&0xFFFFu16.to_le_bytes());

        let mut cursor = std::io::Cursor::new(&buf);
        let err = AndroidChunk::parse(&mut cursor)
            .expect_err("crafted FLAG_SPARSE chunk with idx=0xFFFF must be rejected");
        assert!(
            err.to_string().contains("FLAG_SPARSE"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_flag_sparse_serializer_uses_slot_idx_directly() -> Result<()> {
        let entry_3 = ResourceTableEntry {
            entry_byte_size: 8,
            entry_flags: 0,
            key_string_index: 1,
            table_value: ResourceTableValue::Simple(TypedResourceValue::new(
                ResourceValueType::IntDec,
                33,
            )),
        };
        let entry_9 = ResourceTableEntry {
            entry_byte_size: 8,
            entry_flags: 0,
            key_string_index: 2,
            table_value: ResourceTableValue::Simple(TypedResourceValue::new(
                ResourceValueType::IntDec,
                99,
            )),
        };
        let mut entries = vec![None; 10];
        entries[3] = Some(entry_3.clone());
        entries[9] = Some(entry_9.clone());

        // Deliberately pass stale/wrong offsets `[0, 1]` to ensure `write()` uses `slot_idx`.
        let chunk = AndroidChunk::TableType(
            ResourceTypeHeader {
                type_id_number: 1,
                configuration_flags: 0x01,
                reserved_word: 0,
                total_entry_count: 2,
                entries_byte_offset: 0,
                config_payload: vec![0u8; 48],
            },
            vec![0, 1],
            entries,
        );
        let mut buf = Vec::new();
        chunk.write(&mut buf)?;
        let parsed = AndroidChunk::parse(&mut std::io::Cursor::new(&buf))?;
        let AndroidChunk::TableType(_, _, parsed_entries) = parsed else {
            anyhow::bail!("expected TableType");
        };
        assert_eq!(parsed_entries.len(), 10);
        assert_eq!(parsed_entries[3], Some(entry_3));
        assert_eq!(parsed_entries[9], Some(entry_9));
        assert!(parsed_entries[0].is_none());
        assert!(parsed_entries[1].is_none());
        Ok(())
    }
}
