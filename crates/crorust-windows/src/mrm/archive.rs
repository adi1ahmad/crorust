use anyhow::{ensure, Context, Result};
use byteorder::{LittleEndian, ReadBytesExt, WriteBytesExt};
use crorust_common::ParseBudget;
use std::collections::BTreeMap;
use std::io::{Cursor, Read, Seek, SeekFrom, Write};

pub const MRM_MAGIC_HEADER: &[u8; 8] = b"mrm_pri2";
pub const MRM_MAGIC_FOOTER: &[u8; 8] = b"mrm_pri2";

pub const DEFFILE_SECTION_TRAILER: u32 = 0xDEF5_FADE;
pub const DEFFILE_FILE_TRAILER: u32 = 0xDEFF_FADE;

pub const SECTION_PRI_DESCRIPTOR: &[u8; 16] = b"[mrm_pridescex] ";
pub const SECTION_HSCHEMA: &[u8; 16] = b"[mrm_hschemaex] ";
pub const SECTION_DECISION_INFO: &[u8; 16] = b"[mrm_decn_info] ";
pub const SECTION_RESOURCE_MAP: &[u8; 16] = b"[mrm_res_map2_] ";
pub const SECTION_DATA_ITEM: &[u8; 16] = b"[mrm_dataitem]  ";

const DEFFILE_HEADER_SIZE: u32 = 48;
const TOC_ENTRY_SIZE: u32 = 32;
const SECTION_HEADER_SIZE: u32 = 32;
const DEFFILE_TRAILER_SIZE: u32 = 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetVariantRecord {
    pub qualifier_scale: u32,
    pub target_relative_path: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MrmPriPackage {
    pub package_identity: String,
    pub resources: BTreeMap<String, Vec<AssetVariantRecord>>,
}

impl MrmPriPackage {
    pub fn new(package_identity: impl Into<String>) -> Self {
        Self {
            package_identity: package_identity.into(),
            resources: BTreeMap::new(),
        }
    }

    /// Internal/experimental MRM PRI container serializer.
    ///
    /// Note: Windows `MrmCoreR.dll` expects a 48-byte (0x30) `DEFFILE_HEADER` and full
    /// hierarchical scope/qualifier/decision-tree schemas. Until full MakePri binary
    /// parity is implemented, this format is kept opt-in and is not bundled by default
    /// into `.msix` packages.
    pub fn write(&self, writer: &mut impl Write) -> Result<()> {
        let mut scales: Vec<u32> = Vec::new();
        for variants in self.resources.values() {
            for v in variants {
                if !scales.contains(&v.qualifier_scale) {
                    scales.push(v.qualifier_scale);
                }
            }
        }
        scales.sort_unstable();
        if scales.is_empty() {
            scales.push(100);
        }

        // Collect all data items (NUL-terminated UTF-16LE relative paths)
        let mut data_items: Vec<Vec<u8>> = Vec::new();
        let mut resource_map_entries: Vec<(u16, Vec<(u16, u16)>)> = Vec::new();
        for (item_idx, variants) in self.resources.values().enumerate() {
            let mut candidates = Vec::new();
            for v in variants {
                let scale_idx = u16::try_from(
                    scales
                        .iter()
                        .position(|&s| s == v.qualifier_scale)
                        .unwrap_or(0),
                )
                .context("MRM PRI scale index exceeds u16")?;
                let data_idx = u16::try_from(data_items.len())
                    .context("MRM PRI data item count exceeds u16")?;
                let mut utf16 = Vec::with_capacity((v.target_relative_path.len() + 1) * 2);
                for code_unit in v.target_relative_path.encode_utf16() {
                    utf16.write_u16::<LittleEndian>(code_unit)?;
                }
                utf16.write_u16::<LittleEndian>(0)?;
                data_items.push(utf16);
                candidates.push((scale_idx, data_idx));
            }
            let item_idx_u16 =
                u16::try_from(item_idx).context("MRM PRI resource map index exceeds u16")?;
            resource_map_entries.push((item_idx_u16, candidates));
        }

        // Section 0: [mrm_pridescex]  (Primary Resource Descriptor referencing sections 1..=4)
        let mut pridesc = Vec::new();
        pridesc.write_u16::<LittleEndian>(0)?; // pri_flags
        pridesc.write_u16::<LittleEndian>(1)?; // included_file_list_count = 1
        pridesc.write_u16::<LittleEndian>(1)?; // num_schemas
        pridesc.write_u16::<LittleEndian>(1)?; // num_decision_infos
        pridesc.write_u16::<LittleEndian>(1)?; // num_resource_maps
        pridesc.write_u16::<LittleEndian>(1)?; // num_referenced_files / data items
        pridesc.write_u16::<LittleEndian>(1)?; // schema section index
        pridesc.write_u16::<LittleEndian>(2)?; // decision info section index
        pridesc.write_u16::<LittleEndian>(3)?; // resource map section index
        pridesc.write_u16::<LittleEndian>(4)?; // data item section index

        // Section 1: [mrm_hschemaex]  (Hierarchical Schema with UTF-16LE package identity & resource names)
        let mut hschema = Vec::new();
        let pkg_utf16: Vec<u16> = self.package_identity.encode_utf16().collect();
        hschema.write_u16::<LittleEndian>(1)?; // hschema major
        hschema.write_u16::<LittleEndian>(0)?; // hschema minor
        let pkg_len = u32::try_from(pkg_utf16.len())
            .context("MRM PRI package identity length exceeds u32")?;
        let res_count =
            u32::try_from(self.resources.len()).context("MRM PRI resource count exceeds u32")?;
        hschema.write_u32::<LittleEndian>(pkg_len)?;
        hschema.write_u32::<LittleEndian>(res_count)?;
        for cu in &pkg_utf16 {
            hschema.write_u16::<LittleEndian>(*cu)?;
        }
        hschema.write_u16::<LittleEndian>(0)?; // NUL
        for name in self.resources.keys() {
            let name_utf16: Vec<u16> = name.encode_utf16().collect();
            let name_len =
                u16::try_from(name_utf16.len()).context("MRM PRI resource name exceeds u16")?;
            hschema.write_u16::<LittleEndian>(name_len)?;
            for cu in &name_utf16 {
                hschema.write_u16::<LittleEndian>(*cu)?;
            }
            hschema.write_u16::<LittleEndian>(0)?;
        }

        // Section 2: [mrm_decn_info]  (Decision Info: Scale qualifiers)
        let mut decn = Vec::new();
        let scales_count =
            u16::try_from(scales.len()).context("MRM PRI scale count exceeds u16")?;
        decn.write_u16::<LittleEndian>(scales_count)?; // distinct qualifiers
        decn.write_u16::<LittleEndian>(scales_count)?; // qualifier sets
        decn.write_u16::<LittleEndian>(1)?; // decisions
        decn.write_u16::<LittleEndian>(0)?; // reserved
        for &scale in &scales {
            decn.write_u16::<LittleEndian>(5)?; // QualifierType::Scale = 5
            decn.write_u16::<LittleEndian>(0)?; // priority
            decn.write_u32::<LittleEndian>(scale)?;
        }

        // Section 3: [mrm_res_map2_]  (Resource Map v2: item -> (qualifier_set, data_item))
        let mut resmap = Vec::new();
        resmap.write_u16::<LittleEndian>(1)?; // schema_section_index
        resmap.write_u16::<LittleEndian>(2)?; // decision_info_section_index
        let resmap_count = u32::try_from(resource_map_entries.len())
            .context("MRM PRI resource map count exceeds u32")?;
        resmap.write_u32::<LittleEndian>(resmap_count)?;
        for (item_idx, candidates) in &resource_map_entries {
            resmap.write_u16::<LittleEndian>(*item_idx)?;
            let candidates_count =
                u16::try_from(candidates.len()).context("MRM PRI candidate count exceeds u16")?;
            resmap.write_u16::<LittleEndian>(candidates_count)?;
            for &(scale_idx, data_idx) in candidates {
                resmap.write_u16::<LittleEndian>(scale_idx)?;
                resmap.write_u16::<LittleEndian>(data_idx)?;
            }
        }

        // Section 4: [mrm_dataitem]   (UTF-16LE relative asset file paths)
        let mut dataitem = Vec::new();
        let dataitem_count =
            u32::try_from(data_items.len()).context("MRM PRI dataitem count exceeds u32")?;
        dataitem.write_u32::<LittleEndian>(dataitem_count)?;
        let mut blob_offset = 0u32;
        for blob in &data_items {
            let blob_len =
                u32::try_from(blob.len()).context("MRM PRI dataitem length exceeds u32")?;
            dataitem.write_u32::<LittleEndian>(blob_offset)?;
            dataitem.write_u32::<LittleEndian>(blob_len)?;
            blob_offset = blob_offset
                .checked_add(blob_len)
                .context("MRM PRI dataitem offset overflow")?;
        }
        for blob in &data_items {
            dataitem.extend_from_slice(blob);
        }

        let sections: [(&[u8; 16], Vec<u8>); 5] = [
            (SECTION_PRI_DESCRIPTOR, pridesc),
            (SECTION_HSCHEMA, hschema),
            (SECTION_DECISION_INFO, decn),
            (SECTION_RESOURCE_MAP, resmap),
            (SECTION_DATA_ITEM, dataitem),
        ];

        let mut framed_sections: Vec<(&[u8; 16], Vec<u8>)> = Vec::with_capacity(sections.len());
        for (sec_id, payload) in sections {
            let mut block = Vec::with_capacity(SECTION_HEADER_SIZE as usize + payload.len() + 16);
            let mut padded_payload = payload;
            pad_to_boundary(&mut padded_payload, 8);
            let padded_len = u32::try_from(padded_payload.len())
                .context("MRM PRI section payload length exceeds u32")?;
            let total_sec_len = SECTION_HEADER_SIZE
                .checked_add(padded_len)
                .and_then(|v| v.checked_add(8))
                .context("MRM PRI section length overflow")?;

            block.write_all(sec_id)?;
            block.write_u32::<LittleEndian>(0)?; // qualifier
            block.write_u16::<LittleEndian>(0)?; // flags
            block.write_u16::<LittleEndian>(0)?; // section_flags
            block.write_u32::<LittleEndian>(total_sec_len)?;
            block.write_u32::<LittleEndian>(0)?; // metadata
            block.write_all(&padded_payload)?;
            block.write_u32::<LittleEndian>(0)?; // reserved
            block.write_u32::<LittleEndian>(DEFFILE_SECTION_TRAILER)?;

            framed_sections.push((sec_id, block));
        }

        let section_count =
            u16::try_from(framed_sections.len()).context("MRM PRI section count exceeds u16")?;
        let toc_offset = DEFFILE_HEADER_SIZE;
        let toc_bytes = (section_count as u32)
            .checked_mul(TOC_ENTRY_SIZE)
            .context("MRM PRI TOC size overflow")?;
        let section_data_offset = toc_offset
            .checked_add(toc_bytes)
            .context("MRM PRI section data offset overflow")?;
        let total_section_bytes = framed_sections.iter().try_fold(0u32, |acc, (_, b)| {
            let block_len =
                u32::try_from(b.len()).context("MRM PRI framed section length exceeds u32")?;
            acc.checked_add(block_len)
                .context("MRM PRI total section size overflow")
        })?;
        let total_file_size = section_data_offset
            .checked_add(total_section_bytes)
            .and_then(|v| v.checked_add(DEFFILE_TRAILER_SIZE))
            .context("MRM PRI total file size overflow")?;

        // 1. DEFFILE_HEADER (48 bytes)
        writer.write_all(MRM_MAGIC_HEADER)?;
        writer.write_u16::<LittleEndian>(0)?; // version_minor
        writer.write_u16::<LittleEndian>(1)?; // version_major
        writer.write_u32::<LittleEndian>(total_file_size)?;
        writer.write_u32::<LittleEndian>(toc_offset)?;
        writer.write_u32::<LittleEndian>(section_data_offset)?;
        writer.write_u16::<LittleEndian>(section_count)?;
        writer.write_u16::<LittleEndian>(0)?; // pri_flags
        writer.write_all(&[0u8; 20])?; // reserved

        // 2. Section TOC (5 * 32 bytes)
        let mut rel_offset = 0u32;
        for (sec_id, block) in &framed_sections {
            let block_len =
                u32::try_from(block.len()).context("MRM PRI framed section length exceeds u32")?;
            writer.write_all(*sec_id)?;
            writer.write_u16::<LittleEndian>(0)?; // flags
            writer.write_u16::<LittleEndian>(0)?; // section_flags
            writer.write_u32::<LittleEndian>(0)?; // qualifier
            writer.write_u32::<LittleEndian>(rel_offset)?;
            writer.write_u32::<LittleEndian>(block_len)?;
            rel_offset = rel_offset
                .checked_add(block_len)
                .context("MRM PRI section relative offset overflow")?;
        }

        // 3. Framed Section Data Blocks
        for (_, block) in &framed_sections {
            writer.write_all(block)?;
        }

        // 4. DEFFILE_TRAILER (16 bytes)
        writer.write_u32::<LittleEndian>(DEFFILE_FILE_TRAILER)?;
        writer.write_u32::<LittleEndian>(total_file_size)?;
        writer.write_all(MRM_MAGIC_FOOTER)?;

        Ok(())
    }

    pub fn read(reader: &mut (impl Read + Seek)) -> Result<Self> {
        const MAX_PRI_BYTES: u64 = 64 * 1024 * 1024;
        let mut raw = Vec::new();
        reader.seek(SeekFrom::Start(0))?;
        reader
            .by_ref()
            .take(MAX_PRI_BYTES + 1)
            .read_to_end(&mut raw)?;
        ensure!(
            raw.len() as u64 <= MAX_PRI_BYTES,
            "MRM PRI exceeds maximum allowed size ({MAX_PRI_BYTES} bytes)"
        );

        ensure!(
            raw.len() >= (DEFFILE_HEADER_SIZE + DEFFILE_TRAILER_SIZE) as usize,
            "MRM PRI buffer too small"
        );

        let mut cur = Cursor::new(raw.as_slice());
        let mut magic = [0u8; 8];
        cur.read_exact(&mut magic)?;
        ensure!(
            matches!(
                &magic,
                b"mrm_pri0" | b"mrm_pri1" | b"mrm_pri2" | b"mrm_pri3"
            ),
            "Invalid MRM PRI header magic: {:?}",
            magic
        );

        let _ver_minor = cur.read_u16::<LittleEndian>()?;
        let _ver_major = cur.read_u16::<LittleEndian>()?;
        let total_file_size = cur.read_u32::<LittleEndian>()?;
        let toc_offset = cur.read_u32::<LittleEndian>()?;
        let section_data_offset = cur.read_u32::<LittleEndian>()?;
        let section_count = cur.read_u16::<LittleEndian>()?;
        let _pri_flags = cur.read_u16::<LittleEndian>()?;

        ensure!(
            total_file_size as usize == raw.len(),
            "MRM PRI total_file_size ({total_file_size}) does not match buffer length ({})",
            raw.len()
        );

        // Validate DEFFILE_TRAILER
        let trailer_pos = raw.len() - DEFFILE_TRAILER_SIZE as usize;
        let mut tcur = Cursor::new(&raw[trailer_pos..]);
        let trailer_magic = tcur.read_u32::<LittleEndian>()?;
        let trailer_size = tcur.read_u32::<LittleEndian>()?;
        let mut footer_magic = [0u8; 8];
        tcur.read_exact(&mut footer_magic)?;
        ensure!(
            trailer_magic == DEFFILE_FILE_TRAILER
                && trailer_size == total_file_size
                && footer_magic == magic,
            "Invalid MRM PRI DEFFILE_TRAILER"
        );

        // Validate header offsets and TOC span before seeking.
        ensure!(
            toc_offset >= DEFFILE_HEADER_SIZE,
            "MRM PRI toc_offset ({toc_offset}) overlaps DEFFILE_HEADER"
        );
        let toc_bytes = (section_count as usize)
            .checked_mul(TOC_ENTRY_SIZE as usize)
            .context("MRM PRI TOC size overflow")?;
        let toc_end = (toc_offset as usize)
            .checked_add(toc_bytes)
            .context("MRM PRI TOC end overflow")?;
        ensure!(
            section_data_offset % 8 == 0,
            "MRM PRI section_data_offset ({section_data_offset}) is not 8-byte aligned"
        );
        ensure!(
            toc_end <= section_data_offset as usize
                && (section_data_offset as usize) <= trailer_pos,
            "MRM PRI TOC/section_data_offset out of bounds"
        );

        // Read Section TOC
        let mut sections: BTreeMap<[u8; 16], &[u8]> = BTreeMap::new();
        let mut section_ranges: Vec<(usize, usize)> = Vec::with_capacity(section_count as usize);
        let mut toc_ids: Vec<[u8; 16]> = Vec::with_capacity(section_count as usize);
        cur.seek(SeekFrom::Start(toc_offset as u64))?;
        for _ in 0..section_count {
            let mut sec_id = [0u8; 16];
            cur.read_exact(&mut sec_id)?;
            toc_ids.push(sec_id);
            let _flags = cur.read_u16::<LittleEndian>()?;
            let _sec_flags = cur.read_u16::<LittleEndian>()?;
            let _qual = cur.read_u32::<LittleEndian>()?;
            let rel_off = cur.read_u32::<LittleEndian>()?;
            let sec_len = cur.read_u32::<LittleEndian>()?;
            ensure!(
                rel_off % 8 == 0 && sec_len % 8 == 0,
                "MRM PRI section offset ({rel_off}) and length ({sec_len}) must be 8-byte aligned"
            );

            let start = (section_data_offset as usize)
                .checked_add(rel_off as usize)
                .context("MRM PRI section offset overflow")?;
            let end = start
                .checked_add(sec_len as usize)
                .context("MRM PRI section end overflow")?;
            ensure!(
                end <= trailer_pos && sec_len >= SECTION_HEADER_SIZE + 8,
                "MRM PRI section bounds out of range"
            );
            section_ranges.push((start, end));

            let sec_slice = raw
                .get(start..end)
                .context("MRM PRI section slice out of bounds")?;
            // Verify the framed section header matches the TOC entry.
            ensure!(
                sec_slice[..16] == sec_id,
                "MRM PRI section header ID does not match TOC entry"
            );
            let hdr_sec_len = u32::from_le_bytes(sec_slice[24..28].try_into()?);
            ensure!(
                hdr_sec_len == sec_len,
                "MRM PRI section header length ({hdr_sec_len}) does not match TOC length ({sec_len})"
            );
            let trailer_start = sec_slice
                .len()
                .checked_sub(4)
                .context("MRM PRI section too short for trailer")?;
            let sec_trailer = u32::from_le_bytes(sec_slice[trailer_start..].try_into()?);
            ensure!(
                sec_trailer == DEFFILE_SECTION_TRAILER,
                "MRM PRI section {:?} missing 0xDEF5FADE trailer",
                std::str::from_utf8(&sec_id)
            );
            let payload_end = sec_slice
                .len()
                .checked_sub(8)
                .context("MRM PRI section too short for payload")?;
            ensure!(
                sections
                    .insert(
                        sec_id,
                        sec_slice
                            .get(SECTION_HEADER_SIZE as usize..payload_end)
                            .context("MRM PRI section payload out of bounds")?,
                    )
                    .is_none(),
                "Duplicate MRM PRI section {:?}",
                std::str::from_utf8(&sec_id)
            );
        }

        section_ranges.sort_unstable_by_key(|&(s, _)| s);
        for w in section_ranges.windows(2) {
            ensure!(
                w[0].1 <= w[1].0,
                "MRM PRI TOC sections overlap ({}..{} and {}..{})",
                w[0].0,
                w[0].1,
                w[1].0,
                w[1].1
            );
        }

        let check_section_ref = |idx: u16, expected_id: &[u8; 16], field: &str| -> Result<()> {
            let actual = toc_ids.get(idx as usize).with_context(|| {
                format!(
                    "MRM PRI {field} index {idx} out of bounds (len {})",
                    toc_ids.len()
                )
            })?;
            ensure!(
                actual == expected_id,
                "MRM PRI {field} index {idx} points to wrong section type"
            );
            Ok(())
        };

        // Validate [mrm_pridescex] header and section counts/indices.
        let desc_bytes = *sections
            .get(SECTION_PRI_DESCRIPTOR)
            .context("MRM PRI missing [mrm_pridescex] section")?;
        ensure!(
            desc_bytes.len() >= 20,
            "MRM PRI [mrm_pridescex] section too short"
        );
        {
            let mut pcur = Cursor::new(desc_bytes);
            let _pri_flags = pcur.read_u16::<LittleEndian>()?;
            let _included_file_list_count = pcur.read_u16::<LittleEndian>()?;
            let num_schemas = pcur.read_u16::<LittleEndian>()?;
            let num_decision_infos = pcur.read_u16::<LittleEndian>()?;
            let num_resource_maps = pcur.read_u16::<LittleEndian>()?;
            let num_referenced_files = pcur.read_u16::<LittleEndian>()?;
            let schema_idx = pcur.read_u16::<LittleEndian>()?;
            let decn_idx = pcur.read_u16::<LittleEndian>()?;
            let rmap_idx = pcur.read_u16::<LittleEndian>()?;
            let data_idx = pcur.read_u16::<LittleEndian>()?;
            ensure!(
                num_schemas <= section_count
                    && num_decision_infos <= section_count
                    && num_resource_maps <= section_count
                    && num_referenced_files <= section_count,
                "MRM PRI [mrm_pridescex] section counts exceed total section_count ({section_count})"
            );
            ensure!(
                schema_idx < section_count
                    && decn_idx < section_count
                    && rmap_idx < section_count
                    && data_idx < section_count,
                "MRM PRI [mrm_pridescex] section index out of bounds"
            );
            check_section_ref(schema_idx, SECTION_HSCHEMA, "pridescex.schema_idx")?;
            check_section_ref(decn_idx, SECTION_DECISION_INFO, "pridescex.decn_idx")?;
            check_section_ref(rmap_idx, SECTION_RESOURCE_MAP, "pridescex.rmap_idx")?;
            check_section_ref(data_idx, SECTION_DATA_ITEM, "pridescex.data_idx")?;
        }

        // Parse [mrm_hschemaex]
        const MAX_PRI_PATH_UTF16_UNITS: usize = 4096;
        let max_decoded_bytes = (raw.len().saturating_mul(4)).min(MAX_PRI_BYTES as usize);
        let mut budget = ParseBudget::new(max_decoded_bytes, 16);

        let hs_bytes = *sections
            .get(SECTION_HSCHEMA)
            .context("MRM PRI missing [mrm_hschemaex] section")?;
        let mut hcur = Cursor::new(hs_bytes);
        let _hs_maj = hcur.read_u16::<LittleEndian>()?;
        let _hs_min = hcur.read_u16::<LittleEndian>()?;
        let pkg_len = hcur.read_u32::<LittleEndian>()? as usize;
        let res_count = hcur.read_u32::<LittleEndian>()? as usize;
        ensure!(
            pkg_len <= MAX_PRI_PATH_UTF16_UNITS,
            "MRM PRI package identity length ({pkg_len} UTF-16 units) exceeds maximum ({MAX_PRI_PATH_UTF16_UNITS})"
        );
        let pkg_bytes = pkg_len
            .checked_add(1)
            .and_then(|v| v.checked_mul(2))
            .context("MRM PRI package identity length overflow")?;
        ensure!(
            pkg_bytes <= hs_bytes.len().saturating_sub(hcur.position() as usize),
            "MRM PRI package identity length exceeds section bounds"
        );
        let mut pkg_u16 = Vec::with_capacity(pkg_len);
        for _ in 0..pkg_len {
            pkg_u16.push(hcur.read_u16::<LittleEndian>()?);
        }
        let nul = hcur.read_u16::<LittleEndian>()?;
        ensure!(nul == 0, "MRM PRI package identity missing NUL terminator");
        budget
            .charge(
                pkg_u16.len().saturating_mul(2),
                0,
                "PRI schema package name",
            )
            .context("MRM PRI decoded schema memory exceeds amplification cap")?;
        let package_identity = String::from_utf16(&pkg_u16)?;

        ensure!(
            res_count.checked_mul(4).is_some_and(|need| {
                need <= hs_bytes.len().saturating_sub(hcur.position() as usize)
            }),
            "MRM PRI resource count exceeds section bounds"
        );
        let mut res_names = Vec::with_capacity(res_count.min(4096));
        for _ in 0..res_count {
            let nlen = hcur.read_u16::<LittleEndian>()? as usize;
            ensure!(
                nlen <= MAX_PRI_PATH_UTF16_UNITS,
                "MRM PRI resource name length ({nlen} UTF-16 units) exceeds maximum ({MAX_PRI_PATH_UTF16_UNITS})"
            );
            let name_bytes = nlen
                .checked_add(1)
                .and_then(|v| v.checked_mul(2))
                .context("MRM PRI resource name length overflow")?;
            ensure!(
                name_bytes <= hs_bytes.len().saturating_sub(hcur.position() as usize),
                "MRM PRI resource name length exceeds section bounds"
            );
            let mut u16buf = Vec::with_capacity(nlen);
            for _ in 0..nlen {
                u16buf.push(hcur.read_u16::<LittleEndian>()?);
            }
            let nul = hcur.read_u16::<LittleEndian>()?;
            ensure!(nul == 0, "MRM PRI resource name missing NUL terminator");
            let decoded_name = String::from_utf16(&u16buf)?;
            budget
                .charge(decoded_name.len(), 24, "PRI schema resource name")
                .context("MRM PRI decoded schema memory exceeds amplification cap")?;
            res_names.push(decoded_name);
        }

        // Parse [mrm_decn_info]
        let decn_bytes = *sections
            .get(SECTION_DECISION_INFO)
            .context("MRM PRI missing [mrm_decn_info] section")?;
        let mut dcur = Cursor::new(decn_bytes);
        let num_quals = dcur.read_u16::<LittleEndian>()? as usize;
        let _num_sets = dcur.read_u16::<LittleEndian>()?;
        let _num_decs = dcur.read_u16::<LittleEndian>()?;
        let _res = dcur.read_u16::<LittleEndian>()?;
        ensure!(
            num_quals.checked_mul(8).is_some_and(|need| {
                need <= decn_bytes.len().saturating_sub(dcur.position() as usize)
            }),
            "MRM PRI qualifier count exceeds section bounds"
        );
        let mut scales = Vec::with_capacity(num_quals.min(4096));
        for _ in 0..num_quals {
            let _qtype = dcur.read_u16::<LittleEndian>()?;
            let _prio = dcur.read_u16::<LittleEndian>()?;
            budget
                .charge(4, 0, "PRI scale qualifier")
                .context("MRM PRI decoded decision info memory exceeds amplification cap")?;
            scales.push(dcur.read_u32::<LittleEndian>()?);
        }

        // Parse [mrm_dataitem]
        let di_bytes = *sections
            .get(SECTION_DATA_ITEM)
            .context("MRM PRI missing [mrm_dataitem] section")?;
        let mut icur = Cursor::new(di_bytes);
        let num_items = icur.read_u32::<LittleEndian>()? as usize;
        ensure!(
            num_items.checked_mul(8).is_some_and(|need| {
                need <= di_bytes.len().saturating_sub(icur.position() as usize)
            }),
            "MRM PRI dataitem count exceeds section bounds"
        );
        let mut spans = Vec::with_capacity(num_items.min(4096));
        for _ in 0..num_items {
            let off = icur.read_u32::<LittleEndian>()? as usize;
            let len = icur.read_u32::<LittleEndian>()? as usize;
            spans.push((off, len));
        }
        let blob_base = icur.position() as usize;
        let mut decoded_paths = Vec::with_capacity(num_items.min(4096));
        for (off, len) in spans {
            ensure!(
                len % 2 == 0,
                "MRM PRI dataitem UTF-16LE slice has odd byte length ({len})"
            );
            ensure!(
                len <= MAX_PRI_PATH_UTF16_UNITS * 2,
                "MRM PRI dataitem UTF-16LE slice ({len} bytes) exceeds maximum path length"
            );
            let start = blob_base
                .checked_add(off)
                .context("MRM dataitem offset overflow")?;
            let end = start
                .checked_add(len)
                .context("MRM dataitem slice overflow")?;
            let slice = di_bytes
                .get(start..end)
                .context("MRM dataitem slice out of bounds")?;
            let mut u16s = Vec::with_capacity((len / 2).min(4096));
            let mut saw_nul = false;
            for chunk in slice.as_chunks::<2>().0 {
                let cu = u16::from_le_bytes(*chunk);
                if cu == 0 {
                    saw_nul = true;
                    break;
                }
                u16s.push(cu);
            }
            ensure!(
                saw_nul,
                "MRM PRI [mrm_dataitem] string missing trailing UTF-16LE NUL"
            );
            let decoded = String::from_utf16(&u16s)?;
            budget
                .charge(decoded.len(), 24, "PRI data item")
                .context("MRM PRI decoded dataitem memory exceeds amplification cap")?;
            decoded_paths.push(decoded);
        }

        // Parse [mrm_res_map2_]
        let rm_bytes = *sections
            .get(SECTION_RESOURCE_MAP)
            .context("MRM PRI missing [mrm_res_map2_] section")?;
        let mut rcur = Cursor::new(rm_bytes);
        let rm_schema_idx = rcur.read_u16::<LittleEndian>()?;
        let rm_decn_idx = rcur.read_u16::<LittleEndian>()?;
        check_section_ref(rm_schema_idx, SECTION_HSCHEMA, "res_map2.schema_idx")?;
        check_section_ref(rm_decn_idx, SECTION_DECISION_INFO, "res_map2.decn_idx")?;
        let map_count = rcur.read_u32::<LittleEndian>()? as usize;
        ensure!(
            map_count.checked_mul(4).is_some_and(|need| {
                need <= rm_bytes.len().saturating_sub(rcur.position() as usize)
            }),
            "MRM PRI resource map count exceeds section bounds"
        );
        let mut resources = BTreeMap::new();
        for _ in 0..map_count {
            let item_idx = rcur.read_u16::<LittleEndian>()? as usize;
            let cand_count = rcur.read_u16::<LittleEndian>()? as usize;
            ensure!(
                cand_count.checked_mul(4).is_some_and(|need| {
                    need <= rm_bytes.len().saturating_sub(rcur.position() as usize)
                }),
                "MRM PRI candidate count exceeds section bounds"
            );
            let mut variants = Vec::with_capacity(cand_count.min(1024));
            for _ in 0..cand_count {
                let scale_idx = rcur.read_u16::<LittleEndian>()? as usize;
                let data_idx = rcur.read_u16::<LittleEndian>()? as usize;
                let qualifier_scale = *scales
                    .get(scale_idx)
                    .context("MRM PRI scale index out of bounds")?;
                let target_relative_path = decoded_paths
                    .get(data_idx)
                    .context("MRM PRI dataitem index out of bounds")?
                    .clone();
                budget
                    .charge(target_relative_path.len(), 32, "PRI candidate")
                    .context("MRM PRI decoded candidate memory exceeds amplification cap")?;
                variants.push(AssetVariantRecord {
                    qualifier_scale,
                    target_relative_path,
                });
            }
            let res_name = res_names
                .get(item_idx)
                .context("MRM PRI resource name index out of bounds")?
                .clone();
            budget
                .charge(res_name.len(), 24, "PRI resource key")
                .context("MRM PRI decoded resource memory exceeds amplification cap")?;
            ensure!(
                resources.insert(res_name, variants).is_none(),
                "Duplicate MRM PRI resource key in [mrm_res_map2_]"
            );
        }

        Ok(Self {
            package_identity,
            resources,
        })
    }
}

#[derive(Clone, Debug, Default)]
pub struct MrmPriPackageBuilder {
    file: MrmPriPackage,
}

impl MrmPriPackageBuilder {
    pub fn new(package_identity: impl Into<String>) -> Self {
        Self {
            file: MrmPriPackage::new(package_identity),
        }
    }

    pub fn add_asset_scale_variants(
        &mut self,
        scope: &str,
        item_name: &str,
        variants: &[(u32, String)],
    ) {
        let normalized_scope = scope.replace('\\', "/");
        let trimmed = normalized_scope.trim_matches('/');
        let trimmed_scope = if trimmed.eq_ignore_ascii_case("Files") {
            ""
        } else if trimmed.len() > 6 && trimmed[..6].eq_ignore_ascii_case("Files/") {
            &trimmed[6..]
        } else {
            trimmed
        };
        let key = if trimmed_scope.is_empty() {
            format!("Files/{item_name}")
        } else {
            format!("Files/{trimmed_scope}/{item_name}")
        };
        let list = self.file.resources.entry(key).or_default();
        for (scale, target_path) in variants {
            if !list
                .iter()
                .any(|r| r.qualifier_scale == *scale && r.target_relative_path == *target_path)
            {
                list.push(AssetVariantRecord {
                    qualifier_scale: *scale,
                    target_relative_path: target_path.clone(),
                });
            }
        }
    }

    pub fn finish(self) -> Result<MrmPriPackage> {
        Ok(self.file)
    }
}

fn pad_to_boundary(buffer: &mut Vec<u8>, alignment: usize) {
    let remainder = buffer.len() % alignment;
    if remainder != 0 {
        let padding = alignment - remainder;
        buffer.extend(std::iter::repeat_n(0u8, padding));
    }
}
