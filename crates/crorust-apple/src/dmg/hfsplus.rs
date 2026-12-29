use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use unicode_normalization::UnicodeNormalization;
use walkdir::WalkDir;

pub(crate) const HFSX_SIGNATURE: u16 = 0x4858; // 'HX'
pub(crate) const HFSX_VERSION: u16 = 5;
pub(crate) const HFS_BLOCK_SIZE: u32 = 4096;
pub(crate) const HFS_CATALOG_NODE_SIZE: u16 = 8192;
pub(crate) const HFS_EXTENTS_NODE_SIZE: u16 = 4096;
pub(crate) const HFS_EPOCH_OFFSET: u64 = 2_082_844_800; // 1904-01-01 -> 1970-01-01
pub(crate) const HFS_VOL_ATTRS_RO: u32 = (1 << 8) | (1 << 15); // Unmounted | SoftwareLock
pub(crate) const K_BT_BIG_KEYS: u32 = 0x0000_0002;
pub(crate) const K_BT_BIG_KEYS_AND_VAR_INDEX: u32 = 0x0000_0006;
pub(crate) const K_HFS_BINARY_COMPARE: u8 = 0xBC;

const K_HFS_ROOT_PARENT_ID: u32 = 1;
const K_HFS_ROOT_FOLDER_ID: u32 = 2;
const K_HFS_FIRST_USER_CNID: u32 = 16;

const K_HFS_FOLDER_RECORD: u16 = 0x0001;
const K_HFS_FILE_RECORD: u16 = 0x0002;
const K_HFS_FOLDER_THREAD_RECORD: u16 = 0x0003;
const K_HFS_FILE_THREAD_RECORD: u16 = 0x0004;
const K_HFS_HAS_FOLDER_COUNT_MASK: u16 = 0x0010;

const K_BT_LEAF_NODE: i8 = -1;
const K_BT_INDEX_NODE: i8 = 0;
const K_BT_HEADER_NODE: i8 = 1;

const S_IFDIR: u16 = 0o040000;
const S_IFREG: u16 = 0o100000;
const S_IFLNK: u16 = 0o120000;
const UNKNOWN_UID_GID: u32 = 99;

const STREAM_BUF_SIZE: usize = 128 * 1024;

/// A finalized read-only HFSX volume backed by an anonymous temporary file.
pub(crate) struct HfsxVolumeImage {
    pub file: File,
    pub total_blocks: u32,
    pub total_bytes: u64,
}

#[derive(Clone, Debug)]
enum DataSource {
    DiskFile(PathBuf),
    InlineBytes(Vec<u8>),
}

#[derive(Clone, Debug)]
struct DiscoveredFolder {
    cnid: u32,
    parent_cnid: u32,
    utf16_name: Vec<u16>,
    mode: u16,
    valence: u32,
    folder_count: u32,
}

#[derive(Clone, Debug)]
struct DiscoveredFile {
    cnid: u32,
    parent_cnid: u32,
    utf16_name: Vec<u16>,
    mode: u16,
    is_symlink: bool,
    logical_size: u64,
    block_count: u32,
    rel_start_block: u32,
    source: DataSource,
}

/// Big-endian 14-byte B-Tree Node Descriptor (`TN1150`).
pub(crate) fn encode_bt_node_descriptor(
    f_link: u32,
    b_link: u32,
    kind: i8, // -1 = leaf, 0 = index, 1 = header, 2 = map
    height: u8,
    num_records: u16,
) -> [u8; 14] {
    let mut out = [0u8; 14];
    out[0..4].copy_from_slice(&f_link.to_be_bytes());
    out[4..8].copy_from_slice(&b_link.to_be_bytes());
    out[8] = kind as u8;
    out[9] = height;
    out[10..12].copy_from_slice(&num_records.to_be_bytes());
    out
}

/// Big-endian 106-byte B-Tree Header Record (`TN1150` `BTHeaderRec`).
pub(crate) struct BtHeaderRec {
    pub tree_depth: u16,
    pub root_node: u32,
    pub leaf_records: u32,
    pub first_leaf_node: u32,
    pub last_leaf_node: u32,
    pub node_size: u16,
    pub max_key_length: u16, // 516 for Catalog, 10 for Extents Overflow
    pub total_nodes: u32,
    pub free_nodes: u32,
    pub clump_size: u32,
    pub key_compare_type: u8, // 0xBC (kHFSBinaryCompare) for HFSX
    pub attributes: u32,      // 0x0000_0006 for Catalog, 0x0000_0002 for Extents
}

impl BtHeaderRec {
    pub(crate) fn to_bytes(&self) -> [u8; 106] {
        let mut b = [0u8; 106];
        b[0..2].copy_from_slice(&self.tree_depth.to_be_bytes());
        b[2..6].copy_from_slice(&self.root_node.to_be_bytes());
        b[6..10].copy_from_slice(&self.leaf_records.to_be_bytes());
        b[10..14].copy_from_slice(&self.first_leaf_node.to_be_bytes());
        b[14..18].copy_from_slice(&self.last_leaf_node.to_be_bytes());
        b[18..20].copy_from_slice(&self.node_size.to_be_bytes());
        b[20..22].copy_from_slice(&self.max_key_length.to_be_bytes());
        b[22..26].copy_from_slice(&self.total_nodes.to_be_bytes());
        b[26..30].copy_from_slice(&self.free_nodes.to_be_bytes());
        b[32..36].copy_from_slice(&self.clump_size.to_be_bytes());
        b[37] = self.key_compare_type;
        b[38..42].copy_from_slice(&self.attributes.to_be_bytes());
        b
    }
}

/// Encodes an HFSX Catalog Key (`keyLength`, `parentID`, UTF-16BE `HFSUniStr255`).
pub(crate) fn encode_catalog_key(parent_cnid: u32, utf16_name: &[u16]) -> Vec<u8> {
    let key_len = (4 + 2 + utf16_name.len() * 2) as u16;
    let mut out = Vec::with_capacity(2 + key_len as usize);
    out.extend_from_slice(&key_len.to_be_bytes());
    out.extend_from_slice(&parent_cnid.to_be_bytes());
    out.extend_from_slice(&(utf16_name.len() as u16).to_be_bytes());
    for &cu in utf16_name {
        out.extend_from_slice(&cu.to_be_bytes());
    }
    out
}

/// Packs a single B-Tree node (records from front, 2-byte offset table backwards from end).
pub(crate) fn pack_btree_node(
    node_size: usize,
    desc: [u8; 14],
    records: &[Vec<u8>],
) -> Result<Vec<u8>> {
    let mut page = vec![0u8; node_size];
    page[0..14].copy_from_slice(&desc);
    let mut cursor = 14usize;
    let mut offsets = Vec::with_capacity(records.len() + 1);
    for rec in records {
        offsets.push(cursor as u16);
        let end = cursor + rec.len();
        let padded_end = (end + 1) & !1; // 2-byte aligned per TN1150
        let table_bytes = (records.len() + 1) * 2;
        anyhow::ensure!(
            padded_end + table_bytes <= node_size,
            "B-Tree node overflow (cursor={padded_end}, table={table_bytes}, node_size={node_size})"
        );
        page[cursor..end].copy_from_slice(rec);
        cursor = padded_end;
    }
    offsets.push(cursor as u16); // free-space offset
    for (i, off) in offsets.iter().enumerate() {
        let pos = node_size - (i + 1) * 2;
        page[pos..pos + 2].copy_from_slice(&off.to_be_bytes());
    }
    Ok(page)
}

/// Returns true for Unicode code points excluded from NFD decomposition by
/// Apple Technical Note TN1150 (HFS+ / HFSX Catalog B-tree filename rules).
fn is_tn1150_nfd_excluded(c: char) -> bool {
    matches!(
        c as u32,
        0x2000..=0x2FFF | 0xF900..=0xFAFF | 0x2F800..=0x2FAFF
    )
}

/// Normalizes a filename to Apple-modified Unicode NFD per TN1150.
///
/// Standard NFD is applied to runs of non-excluded characters so combining marks
/// stay canonically ordered, while characters in the three TN1150 exclusion
/// ranges are emitted verbatim.
pub(crate) fn apple_nfd(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut run_start = 0usize;
    for (idx, ch) in input.char_indices() {
        if is_tn1150_nfd_excluded(ch) {
            if run_start < idx {
                out.extend(input[run_start..idx].nfd());
            }
            out.push(ch);
            run_start = idx + ch.len_utf8();
        }
    }
    if run_start < input.len() {
        out.extend(input[run_start..].nfd());
    }
    out
}

fn encode_utf16_name(name: &str, context_label: &str) -> Result<Vec<u16>> {
    anyhow::ensure!(
        !name.is_empty(),
        "HFSX entry name cannot be empty ({context_label})"
    );
    anyhow::ensure!(
        !name.contains(':') && !name.contains('\0'),
        "HFSX entry name `{name}` contains forbidden ':' or NUL character ({context_label})"
    );
    let normalized = apple_nfd(name);
    let units: Vec<u16> = normalized.encode_utf16().collect();
    anyhow::ensure!(
        units.len() <= 255,
        "HFSX filename `{name}` ({} UTF-16 code units after TN1150 NFD) exceeds 255-unit HFS+ limit",
        units.len()
    );
    Ok(units)
}

/// Default deterministic Unix timestamp (`2020-01-01T00:00:00Z`) for HFSX catalog entries
/// when no explicit timestamp is supplied by the caller.
const DEFAULT_HFS_UNIX_EPOCH: u64 = 1_577_836_800;

/// Converts an optional UNIX epoch timestamp (seconds since `1970-01-01T00:00:00Z`, e.g. from
/// `SOURCE_DATE_EPOCH`) into an HFS+ timestamp (seconds since `1904-01-01T00:00:00Z`).
/// When `None`, defaults to [`DEFAULT_HFS_UNIX_EPOCH`] for deterministic, reproducible DMGs.
pub(crate) fn resolve_hfs_timestamp(unix_epoch_secs: Option<u32>) -> u32 {
    let unix_secs = unix_epoch_secs
        .map(u64::from)
        .unwrap_or(DEFAULT_HFS_UNIX_EPOCH);
    let hfs_secs = unix_secs.saturating_add(HFS_EPOCH_OFFSET);
    u32::try_from(hfs_secs).unwrap_or(u32::MAX)
}

fn detect_file_mode(path: &Path, metadata: &std::fs::Metadata) -> u16 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = path;
        let perm = (metadata.permissions().mode() & 0o777) as u16;
        S_IFREG | perm
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        // On Windows, infer +x for Mach-O binaries, scripts with shebangs, or files under Contents/MacOS.
        let in_macos_dir = path
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == "MacOS");
        if in_macos_dir || is_macho_or_script(path) {
            S_IFREG | 0o755
        } else {
            S_IFREG | 0o644
        }
    }
}

#[cfg(not(unix))]
fn is_macho_or_script(path: &Path) -> bool {
    if crate::codesign::macho::is_macho_file(path) {
        return true;
    }
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 2];
    f.read_exact(&mut magic).is_ok() && &magic == b"#!"
}

fn detect_dir_mode(metadata: &std::fs::Metadata) -> u16 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perm = (metadata.permissions().mode() & 0o777) as u16;
        S_IFDIR | perm
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        S_IFDIR | 0o755
    }
}

fn encode_bsd_info(file_mode: u16) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0..4].copy_from_slice(&UNKNOWN_UID_GID.to_be_bytes());
    b[4..8].copy_from_slice(&UNKNOWN_UID_GID.to_be_bytes());
    b[10..12].copy_from_slice(&file_mode.to_be_bytes());
    b
}

fn encode_fork_data(
    logical_size: u64,
    clump_size: u32,
    start_block: u32,
    block_count: u32,
) -> [u8; 80] {
    let mut b = [0u8; 80];
    b[0..8].copy_from_slice(&logical_size.to_be_bytes());
    b[8..12].copy_from_slice(&clump_size.to_be_bytes());
    b[12..16].copy_from_slice(&block_count.to_be_bytes());
    if block_count > 0 {
        b[16..20].copy_from_slice(&start_block.to_be_bytes());
        b[20..24].copy_from_slice(&block_count.to_be_bytes());
    }
    b
}

fn encode_folder_record(folder: &DiscoveredFolder, timestamp: u32) -> [u8; 88] {
    let mut b = [0u8; 88];
    b[0..2].copy_from_slice(&K_HFS_FOLDER_RECORD.to_be_bytes());
    b[2..4].copy_from_slice(&K_HFS_HAS_FOLDER_COUNT_MASK.to_be_bytes());
    b[4..8].copy_from_slice(&folder.valence.to_be_bytes());
    b[8..12].copy_from_slice(&folder.cnid.to_be_bytes());
    b[12..16].copy_from_slice(&timestamp.to_be_bytes()); // createDate
    b[16..20].copy_from_slice(&timestamp.to_be_bytes()); // contentModDate
    b[20..24].copy_from_slice(&timestamp.to_be_bytes()); // attributeModDate
    b[24..28].copy_from_slice(&timestamp.to_be_bytes()); // accessDate
    b[32..48].copy_from_slice(&encode_bsd_info(folder.mode));
    b[84..88].copy_from_slice(&folder.folder_count.to_be_bytes());
    b
}

fn encode_file_record(file: &DiscoveredFile, data_start_block: u32, timestamp: u32) -> [u8; 248] {
    let mut b = [0u8; 248];
    b[0..2].copy_from_slice(&K_HFS_FILE_RECORD.to_be_bytes());
    b[8..12].copy_from_slice(&file.cnid.to_be_bytes());
    b[12..16].copy_from_slice(&timestamp.to_be_bytes()); // createDate
    b[16..20].copy_from_slice(&timestamp.to_be_bytes()); // contentModDate
    b[20..24].copy_from_slice(&timestamp.to_be_bytes()); // attributeModDate
    b[24..28].copy_from_slice(&timestamp.to_be_bytes()); // accessDate
    b[32..48].copy_from_slice(&encode_bsd_info(file.mode));
    if file.is_symlink {
        // Native HFS+ symlink FinderInfo: fdType = 'slnk', fdCreator = 'rhap'.
        b[48..52].copy_from_slice(b"slnk");
        b[52..56].copy_from_slice(b"rhap");
    }
    let abs_start = if file.block_count > 0 {
        data_start_block + file.rel_start_block
    } else {
        0
    };
    b[88..168].copy_from_slice(&encode_fork_data(
        file.logical_size,
        0,
        abs_start,
        file.block_count,
    ));
    b
}

fn encode_thread_record(record_type: u16, parent_cnid: u32, utf16_name: &[u16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(10 + utf16_name.len() * 2);
    out.extend_from_slice(&record_type.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // reserved
    out.extend_from_slice(&parent_cnid.to_be_bytes());
    out.extend_from_slice(&(utf16_name.len() as u16).to_be_bytes());
    for &cu in utf16_name {
        out.extend_from_slice(&cu.to_be_bytes());
    }
    out
}

enum CatalogItemKind {
    Folder(usize),
    FolderThread(usize),
    File(usize),
    FileThread(usize),
}

struct CatalogEntryRef {
    key_parent_cnid: u32,
    key_utf16_name: Vec<u16>,
    kind: CatalogItemKind,
}

impl CatalogEntryRef {
    fn key_encoded_len(&self) -> usize {
        8 + self.key_utf16_name.len() * 2
    }

    fn record_encoded_len(&self, folders: &[DiscoveredFolder], files: &[DiscoveredFile]) -> usize {
        let payload_len = match self.kind {
            CatalogItemKind::Folder(_) => 88,
            CatalogItemKind::File(_) => 248,
            CatalogItemKind::FolderThread(idx) => 10 + folders[idx].utf16_name.len() * 2,
            CatalogItemKind::FileThread(idx) => 10 + files[idx].utf16_name.len() * 2,
        };
        self.key_encoded_len() + payload_len
    }

    fn encode(
        &self,
        folders: &[DiscoveredFolder],
        files: &[DiscoveredFile],
        data_start_block: u32,
        timestamp: u32,
    ) -> (Vec<u8>, Vec<u8>) {
        let key = encode_catalog_key(self.key_parent_cnid, &self.key_utf16_name);
        let mut full = Vec::with_capacity(key.len() + 248);
        full.extend_from_slice(&key);
        match self.kind {
            CatalogItemKind::Folder(idx) => {
                full.extend_from_slice(&encode_folder_record(&folders[idx], timestamp));
            }
            CatalogItemKind::FolderThread(idx) => {
                let f = &folders[idx];
                full.extend_from_slice(&encode_thread_record(
                    K_HFS_FOLDER_THREAD_RECORD,
                    f.parent_cnid,
                    &f.utf16_name,
                ));
            }
            CatalogItemKind::File(idx) => {
                full.extend_from_slice(&encode_file_record(
                    &files[idx],
                    data_start_block,
                    timestamp,
                ));
            }
            CatalogItemKind::FileThread(idx) => {
                let f = &files[idx];
                full.extend_from_slice(&encode_thread_record(
                    K_HFS_FILE_THREAD_RECORD,
                    f.parent_cnid,
                    &f.utf16_name,
                ));
            }
        }
        (key, full)
    }
}

/// Predicts the exact total number of 8 KiB Catalog B-Tree nodes before `data_start_block`
/// is known (since every record's byte length is independent of extent block offsets).
fn predict_catalog_total_nodes(
    entries: &[CatalogEntryRef],
    folders: &[DiscoveredFolder],
    files: &[DiscoveredFile],
) -> Result<u32> {
    let node_size = HFS_CATALOG_NODE_SIZE as usize;
    let mut leaf_first_key_lens: Vec<usize> = Vec::new();

    let mut cursor = 14usize;
    let mut rec_count = 0usize;
    let mut current_first_key_len: Option<usize> = None;

    for entry in entries {
        let rec_len = entry.record_encoded_len(folders, files);
        let padded = (rec_len + 1) & !1;
        let next_table = (rec_count + 2) * 2;
        if rec_count > 0 && cursor + padded + next_table > node_size {
            leaf_first_key_lens.push(current_first_key_len.unwrap());
            cursor = 14;
            rec_count = 0;
            current_first_key_len = None;
        }
        anyhow::ensure!(
            14 + padded + 4 <= node_size,
            "Single Catalog B-Tree record ({rec_len} bytes) exceeds 8 KiB node"
        );
        if current_first_key_len.is_none() {
            current_first_key_len = Some(entry.key_encoded_len());
        }
        cursor += padded;
        rec_count += 1;
    }
    if let Some(first_len) = current_first_key_len {
        leaf_first_key_lens.push(first_len);
    }

    let mut total_nodes = 1u32 + u32::try_from(leaf_first_key_lens.len())?;
    let mut current_level = leaf_first_key_lens;

    while current_level.len() > 1 {
        let mut next_level: Vec<usize> = Vec::new();
        let mut idx_cursor = 14usize;
        let mut idx_count = 0usize;
        let mut idx_first_key_len: Option<usize> = None;

        for key_len in current_level {
            let rec_len = key_len + 4; // variable-length key + u32 child node ID
            let padded = (rec_len + 1) & !1;
            let next_table = (idx_count + 2) * 2;
            if idx_count > 0 && idx_cursor + padded + next_table > node_size {
                next_level.push(idx_first_key_len.unwrap());
                idx_cursor = 14;
                idx_count = 0;
                idx_first_key_len = None;
            }
            if idx_first_key_len.is_none() {
                idx_first_key_len = Some(key_len);
            }
            idx_cursor += padded;
            idx_count += 1;
        }
        if let Some(first_len) = idx_first_key_len {
            next_level.push(first_len);
        }
        total_nodes = total_nodes
            .checked_add(u32::try_from(next_level.len())?)
            .context("Catalog B-Tree node count overflow")?;
        current_level = next_level;
    }

    Ok(total_nodes)
}

fn build_catalog_btree_nodes(
    entries: &[CatalogEntryRef],
    folders: &[DiscoveredFolder],
    files: &[DiscoveredFile],
    data_start_block: u32,
    timestamp: u32,
) -> Result<Vec<Vec<u8>>> {
    let node_size = HFS_CATALOG_NODE_SIZE as usize;

    // 1. Pack leaf nodes sequentially (Node IDs 1..=L).
    let mut leaf_groups: Vec<(Vec<u8>, Vec<Vec<u8>>)> = Vec::new();
    let mut cur_records: Vec<Vec<u8>> = Vec::new();
    let mut cur_first_key: Option<Vec<u8>> = None;
    let mut cursor = 14usize;

    for entry in entries {
        let (key, rec) = entry.encode(folders, files, data_start_block, timestamp);
        let padded = (rec.len() + 1) & !1;
        let next_table = (cur_records.len() + 2) * 2;
        if !cur_records.is_empty() && cursor + padded + next_table > node_size {
            leaf_groups.push((
                cur_first_key.take().unwrap(),
                std::mem::take(&mut cur_records),
            ));
            cursor = 14;
        }
        if cur_first_key.is_none() {
            cur_first_key = Some(key);
        }
        cursor += padded;
        cur_records.push(rec);
    }
    if !cur_records.is_empty() {
        leaf_groups.push((cur_first_key.unwrap(), cur_records));
    }

    anyhow::ensure!(
        !leaf_groups.is_empty(),
        "Catalog B-Tree must contain at least the root folder records"
    );

    let leaf_count = leaf_groups.len() as u32;
    let first_leaf_node = 1u32;
    let last_leaf_node = leaf_count;
    let leaf_records = u32::try_from(entries.len())?;

    // Placeholder for Node 0 (Header Node) filled after all levels are built.
    let mut all_nodes: Vec<Vec<u8>> = Vec::new();
    all_nodes.push(Vec::new());

    let mut current_level_refs: Vec<(Vec<u8>, u32)> = Vec::with_capacity(leaf_groups.len());
    for (i, (first_key, recs)) in leaf_groups.into_iter().enumerate() {
        let node_id = (i as u32) + 1;
        let f_link = if node_id < last_leaf_node {
            node_id + 1
        } else {
            0
        };
        let b_link = if node_id > first_leaf_node {
            node_id - 1
        } else {
            0
        };
        let desc = encode_bt_node_descriptor(f_link, b_link, K_BT_LEAF_NODE, 1, recs.len() as u16);
        let page = pack_btree_node(node_size, desc, &recs)?;
        all_nodes.push(page);
        current_level_refs.push((first_key, node_id));
    }

    // 2. Build index levels bottom-up until a single root node remains.
    let mut height: u8 = 1;
    while current_level_refs.len() > 1 {
        height = height
            .checked_add(1)
            .context("Catalog B-Tree depth overflow")?;

        let mut idx_groups: Vec<(Vec<u8>, Vec<Vec<u8>>)> = Vec::new();
        let mut idx_recs: Vec<Vec<u8>> = Vec::new();
        let mut idx_first_key: Option<Vec<u8>> = None;
        let mut idx_cursor = 14usize;

        for (child_first_key, child_node_id) in current_level_refs {
            let mut rec = Vec::with_capacity(child_first_key.len() + 4);
            rec.extend_from_slice(&child_first_key);
            rec.extend_from_slice(&child_node_id.to_be_bytes());

            let padded = (rec.len() + 1) & !1;
            let next_table = (idx_recs.len() + 2) * 2;
            if !idx_recs.is_empty() && idx_cursor + padded + next_table > node_size {
                idx_groups.push((idx_first_key.take().unwrap(), std::mem::take(&mut idx_recs)));
                idx_cursor = 14;
            }
            if idx_first_key.is_none() {
                idx_first_key = Some(child_first_key);
            }
            idx_cursor += padded;
            idx_recs.push(rec);
        }
        if !idx_recs.is_empty() {
            idx_groups.push((idx_first_key.unwrap(), idx_recs));
        }

        let level_start_id = all_nodes.len() as u32;
        let level_count = idx_groups.len() as u32;
        let mut next_level_refs: Vec<(Vec<u8>, u32)> = Vec::with_capacity(idx_groups.len());

        for (i, (first_key, recs)) in idx_groups.into_iter().enumerate() {
            let node_id = level_start_id + i as u32;
            let f_link = if (i as u32) + 1 < level_count {
                node_id + 1
            } else {
                0
            };
            let b_link = if i > 0 { node_id - 1 } else { 0 };
            let desc = encode_bt_node_descriptor(
                f_link,
                b_link,
                K_BT_INDEX_NODE,
                height,
                recs.len() as u16,
            );
            let page = pack_btree_node(node_size, desc, &recs)?;
            all_nodes.push(page);
            next_level_refs.push((first_key, node_id));
        }

        current_level_refs = next_level_refs;
    }

    let root_node = current_level_refs[0].1;
    let total_nodes = u32::try_from(all_nodes.len())?;

    // 3. Build Node 0 (Header Node) with MSB-first node allocation map.
    let map_len = node_size - 14 - 106 - 128 - 8;
    anyhow::ensure!(
        (total_nodes as usize) <= map_len * 8,
        "Catalog B-Tree ({total_nodes} nodes) exceeds single Header Node map capacity ({} nodes)",
        map_len * 8
    );

    let header_rec = BtHeaderRec {
        tree_depth: u16::from(height),
        root_node,
        leaf_records,
        first_leaf_node,
        last_leaf_node,
        node_size: HFS_CATALOG_NODE_SIZE,
        max_key_length: 516,
        total_nodes,
        free_nodes: 0,
        clump_size: total_nodes.saturating_mul(u32::from(HFS_CATALOG_NODE_SIZE)),
        key_compare_type: K_HFS_BINARY_COMPARE,
        attributes: K_BT_BIG_KEYS_AND_VAR_INDEX,
    };

    let user_data = vec![0u8; 128];
    let mut map_record = vec![0u8; map_len];
    for node_idx in 0..(total_nodes as usize) {
        map_record[node_idx / 8] |= 1 << (7 - (node_idx % 8));
    }

    let header_desc = encode_bt_node_descriptor(0, 0, K_BT_HEADER_NODE, 0, 3);
    all_nodes[0] = pack_btree_node(
        node_size,
        header_desc,
        &[header_rec.to_bytes().to_vec(), user_data, map_record],
    )?;

    Ok(all_nodes)
}

/// Builds the 1-node (4 KiB) empty Extents Overflow B-Tree.
/// Because every file in our immutable volume is laid out contiguously in a single extent,
/// the Extents Overflow B-Tree has zero leaf records.
fn build_empty_extents_btree() -> Result<Vec<u8>> {
    let node_size = HFS_EXTENTS_NODE_SIZE as usize;
    let map_len = node_size - 14 - 106 - 128 - 8;
    let header_rec = BtHeaderRec {
        tree_depth: 0,
        root_node: 0,
        leaf_records: 0,
        first_leaf_node: 0,
        last_leaf_node: 0,
        node_size: HFS_EXTENTS_NODE_SIZE,
        max_key_length: 10,
        total_nodes: 1,
        free_nodes: 0,
        clump_size: u32::from(HFS_EXTENTS_NODE_SIZE),
        key_compare_type: 0,
        attributes: K_BT_BIG_KEYS,
    };
    let user_data = vec![0u8; 128];
    let mut map_record = vec![0u8; map_len];
    map_record[0] = 0x80; // Node 0 allocated (MSB-first)
    let desc = encode_bt_node_descriptor(0, 0, K_BT_HEADER_NODE, 0, 3);
    pack_btree_node(
        node_size,
        desc,
        &[header_rec.to_bytes().to_vec(), user_data, map_record],
    )
}

#[allow(clippy::too_many_arguments)]
fn encode_volume_header(
    timestamp: u32,
    file_count: u32,
    folder_count: u32,
    total_blocks: u32,
    next_catalog_id: u32,
    alloc_start: u32,
    alloc_blocks: u32,
    extents_start: u32,
    extents_blocks: u32,
    catalog_start: u32,
    catalog_blocks: u32,
) -> [u8; 512] {
    let mut h = [0u8; 512];
    h[0..2].copy_from_slice(&HFSX_SIGNATURE.to_be_bytes());
    h[2..4].copy_from_slice(&HFSX_VERSION.to_be_bytes());
    h[4..8].copy_from_slice(&HFS_VOL_ATTRS_RO.to_be_bytes());
    h[8..12].copy_from_slice(b"10.0"); // lastMountedVersion
    h[16..20].copy_from_slice(&timestamp.to_be_bytes()); // createDate
    h[20..24].copy_from_slice(&timestamp.to_be_bytes()); // modifyDate
    h[28..32].copy_from_slice(&timestamp.to_be_bytes()); // checkedDate
    h[32..36].copy_from_slice(&file_count.to_be_bytes());
    h[36..40].copy_from_slice(&folder_count.to_be_bytes());
    h[40..44].copy_from_slice(&HFS_BLOCK_SIZE.to_be_bytes());
    h[44..48].copy_from_slice(&total_blocks.to_be_bytes());
    h[48..52].copy_from_slice(&0u32.to_be_bytes()); // freeBlocks = 0 (all allocated in RO volume)
    h[52..56].copy_from_slice(&0u32.to_be_bytes()); // nextAllocation
    h[56..60].copy_from_slice(&65536u32.to_be_bytes()); // rsrcClumpSize
    h[60..64].copy_from_slice(&65536u32.to_be_bytes()); // dataClumpSize
    h[64..68].copy_from_slice(&next_catalog_id.to_be_bytes());
    h[68..72].copy_from_slice(&1u32.to_be_bytes()); // writeCount
    h[72..80].copy_from_slice(&1u64.to_be_bytes()); // encodingsBitmap (MacRoman bit 0)

    let alloc_size = u64::from(alloc_blocks) * u64::from(HFS_BLOCK_SIZE);
    let extents_size = u64::from(extents_blocks) * u64::from(HFS_BLOCK_SIZE);
    let catalog_size = u64::from(catalog_blocks) * u64::from(HFS_BLOCK_SIZE);

    h[112..192].copy_from_slice(&encode_fork_data(
        alloc_size,
        HFS_BLOCK_SIZE,
        alloc_start,
        alloc_blocks,
    ));
    h[192..272].copy_from_slice(&encode_fork_data(
        extents_size,
        HFS_BLOCK_SIZE,
        extents_start,
        extents_blocks,
    ));
    h[272..352].copy_from_slice(&encode_fork_data(
        catalog_size,
        u32::from(HFS_CATALOG_NODE_SIZE),
        catalog_start,
        catalog_blocks,
    ));

    h
}

fn register_name(
    seen_names: &mut HashMap<u32, HashMap<String, (String, String)>>,
    parent_cnid: u32,
    name: &str,
) -> Result<()> {
    let nfd = apple_nfd(name);
    let lower = nfd.to_ascii_lowercase();
    let dir_map = seen_names.entry(parent_cnid).or_default();
    if let Some((existing_raw, existing_nfd)) = dir_map.get(&lower) {
        if existing_nfd == &nfd {
            bail!(
                "HFSX Unicode NFD collision in DMG directory (CNID {parent_cnid}): `{existing_raw}` and `{name}` normalize to the same HFS+ NFD filename; rename one to avoid duplicate B-tree keys"
            );
        }
        bail!(
            "ASCII case collision in DMG directory (CNID {parent_cnid}): `{existing_raw}` and `{name}` differ only by case; rename one to avoid macOS case-insensitive/case-sensitive launch failures"
        );
    }
    dir_map.insert(lower, (name.to_string(), nfd));
    Ok(())
}

/// Streams a read-only HFSX (`'HX'`, `v5`, `kHFSBinaryCompare = 0xBC`) disk volume containing
/// `app_dir` (and optionally a root `/Applications` symlink) into an anonymous temporary file.
///
/// Memory usage stays bounded (~2 MiB) regardless of multi-gigabyte bundle sizes because file
/// contents are streamed directly from disk in 128 KiB chunks.
pub(crate) fn build_hfsx_volume_to_tempfile(
    app_dir: &Path,
    volume_name: &str,
    include_applications_symlink: bool,
    hfs_timestamp: Option<u32>,
) -> Result<HfsxVolumeImage> {
    anyhow::ensure!(
        app_dir.is_dir(),
        "DMG source path is not a directory: {}",
        app_dir.display()
    );
    let app_dir_name = app_dir
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .with_context(|| {
            format!(
                "DMG source directory must have a valid UTF-8 name: {}",
                app_dir.display()
            )
        })?;

    let root_utf16 = encode_utf16_name(volume_name, "volume name")?;
    let timestamp = resolve_hfs_timestamp(hfs_timestamp);

    let mut folders: Vec<DiscoveredFolder> = vec![DiscoveredFolder {
        cnid: K_HFS_ROOT_FOLDER_ID,
        parent_cnid: K_HFS_ROOT_PARENT_ID,
        utf16_name: root_utf16,
        mode: S_IFDIR | 0o755,
        valence: 0,
        folder_count: 0,
    }];
    let mut files: Vec<DiscoveredFile> = Vec::new();
    let mut next_cnid = K_HFS_FIRST_USER_CNID;
    let mut data_blocks_cursor: u32 = 0;

    // Map from parent CNID -> (ascii_lowercase_nfd -> (original_name, nfd_name)) for NFD & case-collision checks.
    let mut seen_names: HashMap<u32, HashMap<String, (String, String)>> = HashMap::new();
    let mut dir_cnids: HashMap<PathBuf, u32> = HashMap::new();
    let mut folder_idx_by_cnid: HashMap<u32, usize> = HashMap::new();
    folder_idx_by_cnid.insert(K_HFS_ROOT_FOLDER_ID, 0);

    let canonical_app_dir = crorust_common::ContainedRoot::from_canonical_path(
        dunce::canonicalize(app_dir).with_context(|| {
            format!(
                "Failed canonicalizing HFSX source directory `{}`",
                app_dir.display()
            )
        })?,
    );

    // Walk app_dir without following symlinks, preserving POSIX modes and native symlinks.
    for entry_res in WalkDir::new(app_dir)
        .follow_links(false)
        .sort_by_file_name()
    {
        let entry = entry_res.with_context(|| {
            format!(
                "Failed traversing `{}` while building HFSX volume",
                app_dir.display()
            )
        })?;
        let path = entry.path();
        let file_type = entry.file_type();

        let (parent_cnid, name_str) = if path == app_dir {
            (K_HFS_ROOT_FOLDER_ID, app_dir_name)
        } else {
            let parent_path = path
                .parent()
                .with_context(|| format!("Entry `{}` has no parent directory", path.display()))?;
            let parent_cnid = *dir_cnids.get(parent_path).with_context(|| {
                format!(
                    "Parent directory `{}` was not indexed before `{}`",
                    parent_path.display(),
                    path.display()
                )
            })?;
            let name_str = entry.file_name().to_str().with_context(|| {
                format!(
                    "Entry `{}` has a non-UTF-8 filename",
                    entry.path().display()
                )
            })?;
            (parent_cnid, name_str)
        };

        register_name(&mut seen_names, parent_cnid, name_str)?;
        let utf16_name = encode_utf16_name(name_str, &path.display().to_string())?;
        let cnid = next_cnid;
        next_cnid = next_cnid
            .checked_add(1)
            .context("HFSX Catalog Node ID (CNID) overflow")?;

        // Increment parent folder valence.
        let parent_idx = folder_idx_by_cnid[&parent_cnid];
        folders[parent_idx].valence = folders[parent_idx]
            .valence
            .checked_add(1)
            .context("Folder valence overflow")?;

        if file_type.is_symlink() {
            let target_path = std::fs::read_link(path)
                .with_context(|| format!("Failed reading symlink target `{}`", path.display()))?;
            crorust_common::boundary_archive::validate_contained_symlink_target(
                canonical_app_dir.as_path(),
                path,
                &target_path,
            )
            .with_context(|| {
                format!(
                    "HFSX symlink `{}` escapes volume root `{}`",
                    path.display(),
                    app_dir.display()
                )
            })?;
            let target_str = target_path.to_str().with_context(|| {
                format!(
                    "Symlink `{}` points to non-UTF-8 target `{}`",
                    path.display(),
                    target_path.display()
                )
            })?;
            // HFSX symlink payloads always use POSIX forward slashes even when built on Windows.
            let normalized_target = target_str.replace('\\', "/");
            let target_bytes = normalized_target.into_bytes();
            let logical_size = target_bytes.len() as u64;
            let block_count = u32::try_from(logical_size.div_ceil(u64::from(HFS_BLOCK_SIZE)))
                .context("Symlink block count overflow")?;
            let rel_start_block = if block_count > 0 {
                let s = data_blocks_cursor;
                data_blocks_cursor = data_blocks_cursor
                    .checked_add(block_count)
                    .context("HFSX volume block count exceeds u32 maximum")?;
                s
            } else {
                0
            };

            files.push(DiscoveredFile {
                cnid,
                parent_cnid,
                utf16_name,
                mode: S_IFLNK | 0o777,
                is_symlink: true,
                logical_size,
                block_count,
                rel_start_block,
                source: DataSource::InlineBytes(target_bytes),
            });
        } else if file_type.is_dir() {
            let meta = std::fs::symlink_metadata(path)
                .with_context(|| format!("Failed reading metadata for `{}`", path.display()))?;
            folders[parent_idx].folder_count = folders[parent_idx]
                .folder_count
                .checked_add(1)
                .context("Folder subfolder count overflow")?;
            let idx = folders.len();
            folders.push(DiscoveredFolder {
                cnid,
                parent_cnid,
                utf16_name,
                mode: detect_dir_mode(&meta),
                valence: 0,
                folder_count: 0,
            });
            folder_idx_by_cnid.insert(cnid, idx);
            dir_cnids.insert(path.to_path_buf(), cnid);
        } else if file_type.is_file() {
            let meta = std::fs::symlink_metadata(path)
                .with_context(|| format!("Failed reading metadata for `{}`", path.display()))?;
            let logical_size = meta.len();
            let block_count = u32::try_from(logical_size.div_ceil(u64::from(HFS_BLOCK_SIZE)))
                .context("File block count exceeds u32 maximum")?;
            let rel_start_block = if block_count > 0 {
                let s = data_blocks_cursor;
                data_blocks_cursor = data_blocks_cursor
                    .checked_add(block_count)
                    .context("HFSX volume block count exceeds u32 maximum")?;
                s
            } else {
                0
            };

            files.push(DiscoveredFile {
                cnid,
                parent_cnid,
                utf16_name,
                mode: detect_file_mode(path, &meta),
                is_symlink: false,
                logical_size,
                block_count,
                rel_start_block,
                source: DataSource::DiskFile(path.to_path_buf()),
            });
        } else {
            bail!(
                "Unsupported special filesystem entry in DMG bundle: {}",
                path.display()
            );
        }
    }

    // Optionally add standard macOS drag-to-install `/Applications` symlink at DMG root.
    if include_applications_symlink {
        let root_has_apps = seen_names
            .get(&K_HFS_ROOT_FOLDER_ID)
            .is_some_and(|m| m.contains_key("applications"));
        if !root_has_apps {
            register_name(&mut seen_names, K_HFS_ROOT_FOLDER_ID, "Applications")?;
            let target_bytes = b"/Applications".to_vec();
            let logical_size = target_bytes.len() as u64;
            let block_count = 1u32;
            let rel_start_block = data_blocks_cursor;
            data_blocks_cursor = data_blocks_cursor
                .checked_add(block_count)
                .context("HFSX volume block count exceeds u32 maximum")?;
            let cnid = next_cnid;
            next_cnid = next_cnid
                .checked_add(1)
                .context("HFSX Catalog Node ID (CNID) overflow")?;

            folders[0].valence = folders[0]
                .valence
                .checked_add(1)
                .context("Root folder valence overflow")?;
            files.push(DiscoveredFile {
                cnid,
                parent_cnid: K_HFS_ROOT_FOLDER_ID,
                utf16_name: encode_utf16_name("Applications", "Applications symlink")?,
                mode: S_IFLNK | 0o777,
                is_symlink: true,
                logical_size,
                block_count,
                rel_start_block,
                source: DataSource::InlineBytes(target_bytes),
            });
        }
    }

    // Build and sort Catalog entries (Record + Thread for every folder and file).
    let mut catalog_entries: Vec<CatalogEntryRef> =
        Vec::with_capacity((folders.len() + files.len()) * 2);
    for (idx, folder) in folders.iter().enumerate() {
        catalog_entries.push(CatalogEntryRef {
            key_parent_cnid: folder.parent_cnid,
            key_utf16_name: folder.utf16_name.clone(),
            kind: CatalogItemKind::Folder(idx),
        });
        catalog_entries.push(CatalogEntryRef {
            key_parent_cnid: folder.cnid,
            key_utf16_name: Vec::new(),
            kind: CatalogItemKind::FolderThread(idx),
        });
    }
    for (idx, file) in files.iter().enumerate() {
        catalog_entries.push(CatalogEntryRef {
            key_parent_cnid: file.parent_cnid,
            key_utf16_name: file.utf16_name.clone(),
            kind: CatalogItemKind::File(idx),
        });
        catalog_entries.push(CatalogEntryRef {
            key_parent_cnid: file.cnid,
            key_utf16_name: Vec::new(),
            kind: CatalogItemKind::FileThread(idx),
        });
    }

    // kHFSBinaryCompare (0xBC): sort by (parent_cnid, raw UTF-16 code units).
    // Empty-name thread records sort strictly before all children of `parent_cnid`.
    catalog_entries.sort_by(|a, b| {
        a.key_parent_cnid
            .cmp(&b.key_parent_cnid)
            .then_with(|| a.key_utf16_name.cmp(&b.key_utf16_name))
    });

    // Solve exact block layout.
    let predicted_catalog_nodes = predict_catalog_total_nodes(&catalog_entries, &folders, &files)?;
    let catalog_blocks = predicted_catalog_nodes
        .checked_mul(u32::from(HFS_CATALOG_NODE_SIZE) / HFS_BLOCK_SIZE)
        .context("Catalog file block count overflow")?;
    let extents_blocks: u32 = 1; // 1 x 4 KiB header node

    // Fixed-point solve for allocation bitmap blocks.
    let base_blocks = 1u32 // Block 0: boot reserve + Primary Volume Header
        .checked_add(extents_blocks)
        .and_then(|v| v.checked_add(catalog_blocks))
        .and_then(|v| v.checked_add(data_blocks_cursor))
        .and_then(|v| v.checked_add(1)) // Final block: Alternate Volume Header at EOF - 1024
        .context("HFSX volume block count overflow")?;

    let mut alloc_blocks = 1u32;
    loop {
        let total = base_blocks
            .checked_add(alloc_blocks)
            .context("HFSX volume total block count overflow")?;
        let needed_bytes = u64::from(total).div_ceil(8);
        let needed_blocks = u32::try_from(needed_bytes.div_ceil(u64::from(HFS_BLOCK_SIZE)))?.max(1);
        if needed_blocks == alloc_blocks {
            break;
        }
        alloc_blocks = needed_blocks;
    }

    let total_blocks = base_blocks + alloc_blocks;
    let alloc_start = 1u32;
    let extents_start = alloc_start + alloc_blocks;
    let catalog_start = extents_start + extents_blocks;
    let data_start = catalog_start + catalog_blocks;

    let catalog_nodes =
        build_catalog_btree_nodes(&catalog_entries, &folders, &files, data_start, timestamp)?;
    anyhow::ensure!(
        catalog_nodes.len() as u32 == predicted_catalog_nodes,
        "Internal error: predicted {} catalog nodes, built {}",
        predicted_catalog_nodes,
        catalog_nodes.len()
    );
    let extents_node = build_empty_extents_btree()?;

    let folder_count = u32::try_from(folders.len().saturating_sub(1))?; // excludes root folder
    let file_count = u32::try_from(files.len())?;
    let vol_header = encode_volume_header(
        timestamp,
        file_count,
        folder_count,
        total_blocks,
        next_cnid,
        alloc_start,
        alloc_blocks,
        extents_start,
        extents_blocks,
        catalog_start,
        catalog_blocks,
    );

    // Stream the entire HFSX volume into an anonymous temporary file.
    let tmp = tempfile::tempfile().context("Failed creating temporary HFSX volume file")?;
    let mut writer = BufWriter::with_capacity(STREAM_BUF_SIZE, tmp);

    // Block 0: 1024B boot reserve + 512B Primary Volume Header + 2560B zero padding.
    writer.write_all(&[0u8; 1024])?;
    writer.write_all(&vol_header)?;
    writer.write_all(&[0u8; 2560])?;

    // Allocation File (MSB-first bitmap marking all 0..total_blocks as allocated).
    let alloc_total_bytes = usize::try_from(u64::from(alloc_blocks) * u64::from(HFS_BLOCK_SIZE))?;
    let full_ff_bytes = (total_blocks / 8) as usize;
    let rem_bits = (total_blocks % 8) as u8;
    let mut remaining_ff = full_ff_bytes;
    let ff_chunk = [0xFFu8; 4096];
    while remaining_ff > 0 {
        let n = remaining_ff.min(ff_chunk.len());
        writer.write_all(&ff_chunk[..n])?;
        remaining_ff -= n;
    }
    let mut written_alloc = full_ff_bytes;
    if rem_bits > 0 {
        let partial_byte = 0xFFu8 << (8 - rem_bits);
        writer.write_all(&[partial_byte])?;
        written_alloc += 1;
    }
    let zero_chunk = [0u8; 4096];
    let mut remaining_zero = alloc_total_bytes - written_alloc;
    while remaining_zero > 0 {
        let n = remaining_zero.min(zero_chunk.len());
        writer.write_all(&zero_chunk[..n])?;
        remaining_zero -= n;
    }

    // Extents Overflow B-Tree (1 x 4 KiB block).
    writer.write_all(&extents_node)?;

    // Catalog B-Tree (`catalog_nodes.len()` x 8 KiB nodes).
    for node in &catalog_nodes {
        writer.write_all(node)?;
    }

    // Contiguous file & symlink data blocks (streamed in 128 KiB chunks).
    let mut copy_buf = vec![0u8; STREAM_BUF_SIZE];
    for file in &files {
        if file.block_count == 0 {
            continue;
        }
        match &file.source {
            DataSource::InlineBytes(bytes) => {
                writer.write_all(bytes)?;
            }
            DataSource::DiskFile(path) => {
                let mut src = File::open(path).with_context(|| {
                    format!(
                        "Failed opening bundle file `{}` for DMG streaming",
                        path.display()
                    )
                })?;
                let mut copied = 0u64;
                loop {
                    let n = src.read(&mut copy_buf)?;
                    if n == 0 {
                        break;
                    }
                    writer.write_all(&copy_buf[..n])?;
                    copied += n as u64;
                }
                anyhow::ensure!(
                    copied == file.logical_size,
                    "File `{}` changed size during DMG build (expected {}, read {})",
                    path.display(),
                    file.logical_size,
                    copied
                );
            }
        }
        let rem = (file.logical_size % u64::from(HFS_BLOCK_SIZE)) as usize;
        if rem != 0 {
            let pad = (HFS_BLOCK_SIZE as usize) - rem;
            writer.write_all(&zero_chunk[..pad])?;
        }
    }

    // Final block: 3072B zeros + 512B Alternate Volume Header (at EOF - 1024) + 512B reserved zeros.
    writer.write_all(&[0u8; 3072])?;
    writer.write_all(&vol_header)?;
    writer.write_all(&[0u8; 512])?;

    let mut file = writer
        .into_inner()
        .map_err(|e| anyhow::anyhow!("Failed flushing HFSX volume buffer: {}", e.error()))?;
    let total_bytes = u64::from(total_blocks) * u64::from(HFS_BLOCK_SIZE);
    let actual_len = file.seek(SeekFrom::End(0))?;
    anyhow::ensure!(
        actual_len == total_bytes,
        "Internal error: HFSX volume size mismatch (expected {total_bytes}, wrote {actual_len})"
    );
    file.seek(SeekFrom::Start(0))?;

    Ok(HfsxVolumeImage {
        file,
        total_blocks,
        total_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_u16_be(b: &[u8], off: usize) -> u16 {
        u16::from_be_bytes(b[off..off + 2].try_into().unwrap())
    }

    fn read_u32_be(b: &[u8], off: usize) -> u32 {
        u32::from_be_bytes(b[off..off + 4].try_into().unwrap())
    }

    fn read_u64_be(b: &[u8], off: usize) -> u64 {
        u64::from_be_bytes(b[off..off + 8].try_into().unwrap())
    }

    type LeafRecord = (u32, String, Vec<u8>);

    /// Walks the HFSX Catalog B-Tree from `root_node` down to leaves, verifying node descriptors,
    /// index key ordering, sibling links, and returning every leaf record `(parent_cnid, name, payload)`.
    fn traverse_catalog_btree(vol_bytes: &[u8]) -> (u16, u32, Vec<LeafRecord>) {
        let vh = &vol_bytes[1024..1536];
        let cat_start = read_u32_be(vh, 272 + 16) as usize;
        let cat_blocks = read_u32_be(vh, 272 + 20) as usize;
        let cat_off = cat_start * (HFS_BLOCK_SIZE as usize);
        let cat_bytes = &vol_bytes[cat_off..cat_off + cat_blocks * (HFS_BLOCK_SIZE as usize)];

        let node_size = read_u16_be(cat_bytes, 14 + 18) as usize;
        assert_eq!(node_size, HFS_CATALOG_NODE_SIZE as usize);
        let tree_depth = read_u16_be(cat_bytes, 14);
        let root_node = read_u32_be(cat_bytes, 14 + 2);
        let first_leaf = read_u32_be(cat_bytes, 14 + 10);
        let last_leaf = read_u32_be(cat_bytes, 14 + 14);
        let key_compare = cat_bytes[14 + 37];
        let attrs = read_u32_be(cat_bytes, 14 + 38);
        assert_eq!(key_compare, K_HFS_BINARY_COMPARE);
        assert_eq!(attrs, K_BT_BIG_KEYS_AND_VAR_INDEX);

        // Verify top-down traversal reaches `first_leaf` via leftmost child pointers.
        let mut cur = root_node as usize;
        let mut expected_height = tree_depth as u8;
        loop {
            let page = &cat_bytes[cur * node_size..(cur + 1) * node_size];
            let kind = page[8] as i8;
            let height = page[9];
            let num_recs = read_u16_be(page, 10) as usize;
            assert_eq!(height, expected_height);
            assert!(num_recs > 0);
            if kind == K_BT_LEAF_NODE {
                assert_eq!(cur as u32, first_leaf);
                break;
            }
            assert_eq!(kind, K_BT_INDEX_NODE);
            let rec0_off = read_u16_be(page, node_size - 2) as usize;
            let key_len = read_u16_be(page, rec0_off) as usize;
            let child_node = read_u32_be(page, rec0_off + 2 + key_len);
            cur = child_node as usize;
            expected_height -= 1;
        }

        // Walk all leaf nodes via fLink from first_leaf to last_leaf.
        let mut records = Vec::new();
        let mut leaf = first_leaf;
        let mut prev_leaf = 0u32;
        while leaf != 0 {
            let page = &cat_bytes[(leaf as usize) * node_size..(leaf as usize + 1) * node_size];
            let f_link = read_u32_be(page, 0);
            let b_link = read_u32_be(page, 4);
            assert_eq!(b_link, prev_leaf);
            assert_eq!(page[8] as i8, K_BT_LEAF_NODE);
            let num_recs = read_u16_be(page, 10) as usize;
            for i in 0..num_recs {
                let start = read_u16_be(page, node_size - (i + 1) * 2) as usize;
                let end = read_u16_be(page, node_size - (i + 2) * 2) as usize;
                let rec = &page[start..end];
                let key_len = read_u16_be(rec, 0) as usize;
                let parent_cnid = read_u32_be(rec, 2);
                let name_len = read_u16_be(rec, 6) as usize;
                let mut units = Vec::with_capacity(name_len);
                for j in 0..name_len {
                    units.push(read_u16_be(rec, 8 + j * 2));
                }
                let name = String::from_utf16(&units).unwrap();
                let payload = rec[2 + key_len..].to_vec();
                records.push((parent_cnid, name, payload));
            }
            prev_leaf = leaf;
            leaf = f_link;
        }
        assert_eq!(prev_leaf, last_leaf);
        (tree_depth, root_node, records)
    }

    #[test]
    fn test_hfsx_volume_header_permissions_and_native_symlinks() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let app = dir.path().join("Demo.app");
        std::fs::create_dir_all(app.join("Contents/MacOS"))?;
        let exe = app.join("Contents/MacOS/Demo");
        std::fs::write(&exe, b"#!/bin/sh\necho hi\n")?;
        let plist = app.join("Contents/Info.plist");
        std::fs::write(&plist, b"<plist/>")?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755))?;
            std::fs::set_permissions(&plist, std::fs::Permissions::from_mode(0o644))?;
            std::os::unix::fs::symlink("MacOS/Demo", app.join("Contents/LinkToDemo"))?;
        }

        let mut img = build_hfsx_volume_to_tempfile(&app, "Demo", true, None)?;
        let mut vol_bytes = Vec::new();
        img.file.read_to_end(&mut vol_bytes)?;
        assert_eq!(vol_bytes.len() as u64, img.total_bytes);

        // Verify Primary and Alternate Volume Headers match byte-for-byte.
        let primary = &vol_bytes[1024..1536];
        let alternate = &vol_bytes[vol_bytes.len() - 1024..vol_bytes.len() - 512];
        assert_eq!(primary, alternate);
        assert_eq!(read_u16_be(primary, 0), HFSX_SIGNATURE);
        assert_eq!(read_u16_be(primary, 2), HFSX_VERSION);
        assert_eq!(read_u32_be(primary, 4), HFS_VOL_ATTRS_RO);
        assert_eq!(read_u32_be(primary, 40), HFS_BLOCK_SIZE);
        assert_eq!(read_u32_be(primary, 44), img.total_blocks);
        assert_eq!(read_u32_be(primary, 48), 0); // freeBlocks

        // Verify MSB-first Allocation File marks every block including Alternate Volume Header.
        let alloc_start = read_u32_be(primary, 112 + 16) as usize;
        let alloc_off = alloc_start * (HFS_BLOCK_SIZE as usize);
        for blk in 0..(img.total_blocks as usize) {
            let byte = vol_bytes[alloc_off + blk / 8];
            let bit = 1u8 << (7 - (blk % 8));
            assert_ne!(byte & bit, 0, "Block {blk} must be marked allocated");
        }

        let (_depth, _root, records) = traverse_catalog_btree(&vol_bytes);

        // Verify /Applications symlink at DMG root (CNID 2).
        let apps_rec = records
            .iter()
            .find(|(p, name, payload)| {
                *p == K_HFS_ROOT_FOLDER_ID
                    && name == "Applications"
                    && read_u16_be(payload, 0) == K_HFS_FILE_RECORD
            })
            .expect("/Applications symlink must exist at DMG root");
        assert_eq!(read_u16_be(&apps_rec.2, 32 + 10), S_IFLNK | 0o777);
        assert_eq!(&apps_rec.2[48..52], b"slnk");
        assert_eq!(&apps_rec.2[52..56], b"rhap");
        let sym_size = read_u64_be(&apps_rec.2, 88) as usize;
        let sym_block = read_u32_be(&apps_rec.2, 88 + 16) as usize;
        let sym_data = &vol_bytes[sym_block * (HFS_BLOCK_SIZE as usize)
            ..sym_block * (HFS_BLOCK_SIZE as usize) + sym_size];
        assert_eq!(sym_data, b"/Applications");

        // Verify POSIX modes on executable (0o755) and Info.plist (0o644).
        let demo_exe = records
            .iter()
            .find(|(_, name, payload)| {
                name == "Demo" && read_u16_be(payload, 0) == K_HFS_FILE_RECORD
            })
            .expect("Demo executable record must exist");
        assert_eq!(read_u16_be(&demo_exe.2, 32 + 10), S_IFREG | 0o755);

        let info_plist = records
            .iter()
            .find(|(_, name, payload)| {
                name == "Info.plist" && read_u16_be(payload, 0) == K_HFS_FILE_RECORD
            })
            .expect("Info.plist record must exist");
        assert_eq!(read_u16_be(&info_plist.2, 32 + 10), S_IFREG | 0o644);

        // Verify every HFSX folder record sets kHFSHasFolderCountMask (0x0010) and exact folderCount.
        let folder_records: Vec<&(u32, String, Vec<u8>)> = records
            .iter()
            .filter(|(_, _, payload)| read_u16_be(payload, 0) == K_HFS_FOLDER_RECORD)
            .collect();
        assert_eq!(folder_records.len(), 4); // root, Demo.app, Contents, MacOS
        for (_, name, payload) in &folder_records {
            assert_eq!(
                read_u16_be(payload, 2),
                K_HFS_HAS_FOLDER_COUNT_MASK,
                "Folder `{name}` must set kHFSHasFolderCountMask (0x0010)"
            );
        }
        let find_folder = |target: &str| {
            folder_records
                .iter()
                .find(|(_, name, _)| name == target)
                .unwrap_or_else(|| panic!("Missing folder record `{target}`"))
        };
        let root_folder = find_folder("Demo");
        assert_eq!(read_u32_be(&root_folder.2, 4), 2); // Demo.app + Applications symlink
        assert_eq!(read_u32_be(&root_folder.2, 84), 1); // Demo.app only

        let app_folder = find_folder("Demo.app");
        assert_eq!(read_u32_be(&app_folder.2, 4), 1); // Contents
        assert_eq!(read_u32_be(&app_folder.2, 84), 1);

        let contents_folder = find_folder("Contents");
        assert_eq!(read_u32_be(&contents_folder.2, 84), 1); // MacOS only (excludes Info.plist & symlink)

        let macos_folder = find_folder("MacOS");
        assert_eq!(read_u32_be(&macos_folder.2, 4), 1); // Demo binary
        assert_eq!(read_u32_be(&macos_folder.2, 84), 0); // leaf dir

        Ok(())
    }

    #[test]
    fn test_hfsx_multilevel_catalog_btree_over_50_files() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let app = dir.path().join("ManyFiles.app");
        let res = app.join("Contents/Resources");
        std::fs::create_dir_all(&res)?;

        // 120 files -> 240+ catalog records (> 32 KiB) -> forces multiple 8 KiB leaf nodes + index level(s).
        for i in 0..120 {
            let name = format!("asset_{i:04}_with_descriptive_name.dat");
            std::fs::write(res.join(name), format!("payload-{i}"))?;
        }

        let mut img = build_hfsx_volume_to_tempfile(&app, "ManyFiles", false, None)?;
        let mut vol_bytes = Vec::new();
        img.file.read_to_end(&mut vol_bytes)?;

        let (tree_depth, root_node, records) = traverse_catalog_btree(&vol_bytes);
        assert!(
            tree_depth >= 2,
            "120 files must produce a multi-level Catalog B-Tree (got depth={tree_depth})"
        );
        assert!(
            root_node > 1,
            "Root node must be an index node (got {root_node})"
        );

        let file_records = records
            .iter()
            .filter(|(_, _, p)| read_u16_be(p, 0) == K_HFS_FILE_RECORD)
            .count();
        assert_eq!(file_records, 120);

        Ok(())
    }

    #[test]
    fn test_hfsx_three_level_catalog_btree_boundary_and_empty_files() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let app = dir.path().join("DeepTree.app");
        let res = app.join("Contents/Resources");
        std::fs::create_dir_all(&res)?;

        // 0-byte file, multi-block remainder file (4096 + 137 bytes), and exact 255-UTF-16-unit name.
        std::fs::write(res.join("empty_file.bin"), b"")?;
        let mut remainder_payload = vec![0x5Au8; 4096 + 137];
        remainder_payload[4096] = 0xA5;
        std::fs::write(res.join("remainder_block.bin"), &remainder_payload)?;
        let max_name = "m".repeat(255);
        std::fs::write(res.join(&max_name), b"boundary-255")?;

        // 400 files with 220-char ASCII names force 3-level Catalog B-Tree splits
        // (leaf records ~1.1 KiB -> ~57 leaf nodes -> index split into depth >= 3).
        let long_prefix = "x".repeat(212);
        for i in 0..400 {
            let name = format!("{long_prefix}_{i:04}.d");
            std::fs::write(res.join(name), if i % 5 == 0 { b"" as &[u8] } else { b"v" })?;
        }

        let mut img = build_hfsx_volume_to_tempfile(&app, "DeepTree", false, None)?;
        let mut vol_bytes = Vec::new();
        img.file.read_to_end(&mut vol_bytes)?;

        let (tree_depth, root_node, records) = traverse_catalog_btree(&vol_bytes);
        assert!(
            tree_depth >= 3,
            "Expected 3-level Catalog B-Tree, got depth={tree_depth} (root={root_node})"
        );

        let file_records = records
            .iter()
            .filter(|(_, _, p)| read_u16_be(p, 0) == K_HFS_FILE_RECORD)
            .count();
        assert_eq!(file_records, 403);
        Ok(())
    }

    #[test]
    fn test_hfsx_detects_ascii_case_collision() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let app = dir.path().join("Collide.app");
        std::fs::create_dir_all(&app)?;
        std::fs::write(app.join("Readme.txt"), b"a")?;
        let lower_path = app.join("readme.txt");
        // Only assert if the host filesystem is case-sensitive (e.g. Linux).
        if !lower_path.exists() {
            std::fs::write(&lower_path, b"b")?;
            let err = build_hfsx_volume_to_tempfile(&app, "Collide", false, None)
                .err()
                .expect("ASCII case collision must return an error");
            assert!(
                err.to_string().contains("case collision"),
                "Unexpected error: {err}"
            );
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn test_hfsx_normalizes_windows_backslash_symlink() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let app = dir.path().join("SymlinkNorm.app");
        std::fs::create_dir_all(&app)?;
        // On Unix, a symlink target may contain literal backslashes; HFSX must normalize them to '/'.
        std::os::unix::fs::symlink(r"Versions\Current\Foo", app.join("Foo"))?;

        let mut img = build_hfsx_volume_to_tempfile(&app, "SymlinkNorm", false, None)?;
        let mut vol_bytes = Vec::new();
        img.file.read_to_end(&mut vol_bytes)?;

        let expected = b"Versions/Current/Foo";
        let forbidden = br"Versions\Current\Foo";
        assert!(
            vol_bytes.windows(expected.len()).any(|w| w == expected),
            "HFSX volume must contain POSIX-normalized symlink target"
        );
        assert!(
            !vol_bytes.windows(forbidden.len()).any(|w| w == forbidden),
            "HFSX volume must not contain raw Windows backslash symlink target"
        );
        Ok(())
    }

    #[test]
    fn test_apple_nfd_tn1150_decomposition_and_exclusions() {
        // Precomposed Latin 'é' (U+00E9) must decompose to 'e' + U+0301.
        assert_eq!(apple_nfd("Caf\u{00E9}.txt"), "Cafe\u{0301}.txt");

        // TN1150 excluded ranges must NOT be decomposed even though standard NFD decomposes them:
        // - U+212B (Angstrom Sign, in U+2000..=U+2FFF; standard NFD -> A + U+030A)
        // - U+F900 (CJK Compatibility Ideograph, in U+F900..=U+FAFF; standard NFD -> U+8C48)
        // - U+2F800 (CJK Compatibility Supplement, in U+2F800..=U+2FAFF; standard NFD -> U+4E3D)
        assert_eq!(apple_nfd("\u{212B}"), "\u{212B}");
        assert_eq!(apple_nfd("\u{F900}"), "\u{F900}");
        assert_eq!(apple_nfd("\u{2F800}"), "\u{2F800}");

        // Mixed string: excluded code points preserved while surrounding characters decompose.
        assert_eq!(
            apple_nfd("Caf\u{00E9}-\u{212B}-\u{F900}-\u{2F800}-\u{00FC}"),
            "Cafe\u{0301}-\u{212B}-\u{F900}-\u{2F800}-u\u{0308}"
        );
    }

    #[test]
    fn test_hfsx_catalog_stores_tn1150_nfd_and_detects_nfd_collision() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let app = dir.path().join("NfdTest.app");
        std::fs::create_dir_all(&app)?;

        // Write NFC filename 'Café.txt' and verify B-tree stores NFD 'Cafe\u{0301}.txt'.
        std::fs::write(app.join("Caf\u{00E9}.txt"), b"nfc")?;
        let mut img = build_hfsx_volume_to_tempfile(&app, "NfdTest", false, None)?;
        let mut vol_bytes = Vec::new();
        img.file.read_to_end(&mut vol_bytes)?;

        let (_, _, records) = traverse_catalog_btree(&vol_bytes);
        assert!(
            records
                .iter()
                .any(|(_, name, payload)| name == "Cafe\u{0301}.txt"
                    && read_u16_be(payload, 0) == K_HFS_FILE_RECORD),
            "HFSX Catalog B-tree must store filename in Apple-modified NFD"
        );

        // On filesystems that allow both NFC and NFD forms as distinct siblings (e.g., Linux ext4),
        // register_name must catch the post-NFD collision before building duplicate B-tree keys.
        let nfd_path = app.join("Cafe\u{0301}.txt");
        if !nfd_path.exists() {
            std::fs::write(&nfd_path, b"nfd")?;
            let err = build_hfsx_volume_to_tempfile(&app, "NfdTest", false, None)
                .err()
                .expect("NFC + NFD sibling files must trigger an HFSX NFD collision error");
            assert!(
                err.to_string().contains("NFD collision"),
                "Unexpected error: {err}"
            );
        }
        Ok(())
    }

    #[test]
    fn test_build_hfsx_image_is_byte_reproducible() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let app = dir.path().join("Repro.app");
        std::fs::create_dir_all(app.join("Contents/MacOS"))?;
        std::fs::write(app.join("Contents/MacOS/app"), b"\x7fELF-repro-binary")?;
        std::fs::write(app.join("Contents/Info.plist"), b"<plist/>")?;

        let read_all = |mut image: HfsxVolumeImage| -> Result<Vec<u8>> {
            image.file.seek(SeekFrom::Start(0))?;
            let mut bytes = Vec::new();
            image.file.read_to_end(&mut bytes)?;
            Ok(bytes)
        };

        let first = read_all(build_hfsx_volume_to_tempfile(&app, "Repro", false, None)?)?;
        // Different wall-clock time must not change HFS+ catalog timestamps.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let second = read_all(build_hfsx_volume_to_tempfile(&app, "Repro", false, None)?)?;
        assert_eq!(
            first, second,
            "HFSX images from identical app trees must be byte-identical"
        );

        // Explicit UNIX epoch timestamp must propagate into the HFS+ volume header createDate.
        let custom_unix = 1_700_000_000u32;
        let custom = read_all(build_hfsx_volume_to_tempfile(
            &app,
            "Repro",
            false,
            Some(custom_unix),
        )?)?;
        assert_ne!(
            first, custom,
            "Explicit timestamp must change HFSX volume bytes"
        );
        let vh_create_date = read_u32_be(&custom[1024..1536], 16);
        assert_eq!(
            vh_create_date,
            u32::try_from(u64::from(custom_unix) + HFS_EPOCH_OFFSET).unwrap()
        );
        Ok(())
    }
}
