use anyhow::{Context, Result};
use flate2::write::ZlibEncoder;
use flate2::Compression;
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{BufWriter, Read, Write};
use std::path::Path;

use crate::dmg::hfsplus::build_hfsx_volume_to_tempfile;
use crate::dmg::DmgOptions;

/// Apple_HFS partition type GUID `48465300-0000-11AA-AA11-00306543ECAC` in UEFI mixed-endian order.
pub(crate) const APPLE_HFS_GUID_MIXED: [u8; 16] = [
    0x00, 0x53, 0x46, 0x48, 0x00, 0x00, 0xAA, 0x11, 0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC,
];

pub(crate) const BLKX_ZERO: u32 = 0x0000_0000;
pub(crate) const BLKX_RAW: u32 = 0x0000_0001;
pub(crate) const BLKX_ZLIB: u32 = 0x8000_0005;
pub(crate) const BLKX_TERM: u32 = 0xFFFF_FFFF;

const SECTOR_SIZE: usize = 512;
const CHUNK_SECTORS: usize = 2048; // 1 MiB per UDZO chunk

const CRC32_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

/// Streaming IEEE 802.3 CRC32 hasher (polynomial `0xEDB88320`).
#[derive(Clone, Debug)]
pub(crate) struct Crc32Hasher {
    state: u32,
}

impl Crc32Hasher {
    pub(crate) fn new() -> Self {
        Self { state: 0xFFFF_FFFF }
    }

    pub(crate) fn update(&mut self, bytes: &[u8]) {
        let mut crc = self.state;
        for &b in bytes {
            let idx = ((crc ^ u32::from(b)) & 0xFF) as usize;
            crc = (crc >> 8) ^ CRC32_TABLE[idx];
        }
        self.state = crc;
    }

    pub(crate) fn finalize(self) -> u32 {
        !self.state
    }
}

/// Standard IEEE 802.3 CRC32 (polynomial `0xEDB88320`) used by GPT headers, GPT partition arrays,
/// UDIF `mish` chunk tables, and `koly` v4 checksums.
pub(crate) fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut h = Crc32Hasher::new();
    h.update(bytes);
    h.finalize()
}

/// 40-byte big-endian UDIF `BLKXChunkEntry`.
#[derive(Clone, Debug)]
pub(crate) struct BlkxChunkEntry {
    pub entry_type: u32,
    pub sector_number: u64,
    pub sector_count: u64,
    pub compressed_offset: u64,
    pub compressed_length: u64,
}

impl BlkxChunkEntry {
    pub(crate) fn to_bytes(&self) -> [u8; 40] {
        let mut b = [0u8; 40];
        b[0..4].copy_from_slice(&self.entry_type.to_be_bytes());
        b[8..16].copy_from_slice(&self.sector_number.to_be_bytes());
        b[16..24].copy_from_slice(&self.sector_count.to_be_bytes());
        b[24..32].copy_from_slice(&self.compressed_offset.to_be_bytes());
        b[32..40].copy_from_slice(&self.compressed_length.to_be_bytes());
        b
    }
}

/// 204-byte big-endian UDIF `mish` header followed by `chunks` (each 40B, ending with `BLKX_TERM`).
pub(crate) fn serialize_mish_table(
    sector_number: u64,
    sector_count: u64,
    data_offset: u64,
    block_descriptors: u32,
    partition_crc32: u32,
    chunks: &[BlkxChunkEntry],
) -> Vec<u8> {
    let mut out = vec![0u8; 204 + chunks.len() * 40];
    out[0..4].copy_from_slice(b"mish");
    out[4..8].copy_from_slice(&1u32.to_be_bytes()); // version = 1
    out[8..16].copy_from_slice(&sector_number.to_be_bytes());
    out[16..24].copy_from_slice(&sector_count.to_be_bytes());
    out[24..32].copy_from_slice(&data_offset.to_be_bytes());
    out[32..36].copy_from_slice(&2056u32.to_be_bytes()); // buffersNeeded
    out[36..40].copy_from_slice(&block_descriptors.to_be_bytes());
    // UdifChecksum at bytes 64..200 (type=2 CRC32, size=32 bits, data[0]=partition_crc32)
    out[64..68].copy_from_slice(&2u32.to_be_bytes());
    out[68..72].copy_from_slice(&32u32.to_be_bytes());
    out[72..76].copy_from_slice(&partition_crc32.to_be_bytes());
    out[200..204].copy_from_slice(&(chunks.len() as u32).to_be_bytes());
    for (i, ch) in chunks.iter().enumerate() {
        let off = 204 + i * 40;
        out[off..off + 40].copy_from_slice(&ch.to_bytes());
    }
    out
}

/// Serializes a 512-byte Protective MBR at LBA 0 (`0xEE` partition type, `0x55AA` signature).
pub(crate) fn serialize_protective_mbr(total_disk_sectors: u64) -> [u8; 512] {
    let mut mbr = [0u8; 512];
    let size_lba = total_disk_sectors
        .saturating_sub(1)
        .min(u64::from(u32::MAX)) as u32;
    // Partition entry 0 at bytes 446..462
    mbr[446] = 0x00; // non-bootable
    mbr[447..450].copy_from_slice(&[0x00, 0x02, 0x00]); // CHS start (0, 0, 2)
    mbr[450] = 0xEE; // GPT Protective
    mbr[451..454].copy_from_slice(&[0xFF, 0xFF, 0xFF]); // CHS end
    mbr[454..458].copy_from_slice(&1u32.to_le_bytes()); // starting LBA = 1
    mbr[458..462].copy_from_slice(&size_lba.to_le_bytes());
    mbr[510] = 0x55;
    mbr[511] = 0xAA;
    mbr
}

/// Serializes a 128-entry (16 KiB / 32-sector) GPT Partition Entry Array containing a single
/// `Apple_HFS` partition covering `first_lba..=last_lba`.
pub(crate) fn serialize_gpt_partition_array(
    first_lba: u64,
    last_lba: u64,
    unique_guid: [u8; 16],
    partition_name: &str,
) -> Vec<u8> {
    let mut table = vec![0u8; 128 * 128];
    table[0..16].copy_from_slice(&APPLE_HFS_GUID_MIXED);
    table[16..32].copy_from_slice(&unique_guid);
    table[32..40].copy_from_slice(&first_lba.to_le_bytes());
    table[40..48].copy_from_slice(&last_lba.to_le_bytes());
    // UTF-16LE partition name (up to 35 code units + NUL terminator in 72 bytes at 56..128)
    for (i, cu) in partition_name.encode_utf16().take(35).enumerate() {
        let off = 56 + i * 2;
        table[off..off + 2].copy_from_slice(&cu.to_le_bytes());
    }
    table
}

/// Serializes a 512-byte little-endian GPT Header (Primary at LBA 1 or Backup at last LBA).
pub(crate) fn serialize_gpt_header(
    my_lba: u64,
    alternate_lba: u64,
    first_usable_lba: u64,
    last_usable_lba: u64,
    disk_guid: [u8; 16],
    partition_entry_lba: u64,
    partition_array_crc32: u32,
) -> [u8; 512] {
    let mut h = [0u8; 512];
    h[0..8].copy_from_slice(b"EFI PART");
    h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes()); // revision 1.0
    h[12..16].copy_from_slice(&92u32.to_le_bytes()); // headerSize = 92
    h[24..32].copy_from_slice(&my_lba.to_le_bytes());
    h[32..40].copy_from_slice(&alternate_lba.to_le_bytes());
    h[40..48].copy_from_slice(&first_usable_lba.to_le_bytes());
    h[48..56].copy_from_slice(&last_usable_lba.to_le_bytes());
    h[56..72].copy_from_slice(&disk_guid);
    h[72..80].copy_from_slice(&partition_entry_lba.to_le_bytes());
    h[80..84].copy_from_slice(&128u32.to_le_bytes()); // numPartitionEntries
    h[84..88].copy_from_slice(&128u32.to_le_bytes()); // sizeOfPartitionEntry
    h[88..92].copy_from_slice(&partition_array_crc32.to_le_bytes());
    let hdr_crc = crc32_ieee(&h[0..92]);
    h[16..20].copy_from_slice(&hdr_crc.to_le_bytes());
    h
}

/// Writes a 512-byte big-endian UDIF `koly` v4 trailer.
#[allow(clippy::too_many_arguments)]
pub(crate) fn serialize_koly_v4(
    data_fork_len: u64,
    plist_offset: u64,
    plist_len: u64,
    sector_count: u64,
    data_fork_crc32: u32,
    main_crc32: u32,
    code_sig_offset: u64,
    code_sig_size: u64,
) -> [u8; 512] {
    let mut k = [0u8; 512];
    k[0..4].copy_from_slice(b"koly");
    k[4..8].copy_from_slice(&4u32.to_be_bytes()); // version = 4
    k[8..12].copy_from_slice(&512u32.to_be_bytes()); // headerSize = 512
    k[12..16].copy_from_slice(&1u32.to_be_bytes()); // flags = kUDIFFlagsFlattened
    k[24..32].copy_from_slice(&0u64.to_be_bytes()); // dataForkOffset
    k[32..40].copy_from_slice(&data_fork_len.to_be_bytes()); // dataForkLength
    k[56..60].copy_from_slice(&1u32.to_be_bytes()); // segmentNumber = 1
    k[60..64].copy_from_slice(&1u32.to_be_bytes()); // segmentCount = 1
                                                    // segmentID[16] at bytes 64..80 (deterministic non-zero UUID derived from checksums + size)
    k[64..68].copy_from_slice(&data_fork_crc32.to_be_bytes());
    k[68..72].copy_from_slice(&main_crc32.to_be_bytes());
    k[72..80].copy_from_slice(&data_fork_len.to_be_bytes());
    if k[64..80] == [0u8; 16] {
        k[64] = 0x43; // 'C' fallback if all inputs were zero
    }
    // dataForkChecksum starts at offset 80: type=2 (CRC32), size=32 bits, data[0]=crc32
    k[80..84].copy_from_slice(&2u32.to_be_bytes());
    k[84..88].copy_from_slice(&32u32.to_be_bytes());
    k[88..92].copy_from_slice(&data_fork_crc32.to_be_bytes());
    k[216..224].copy_from_slice(&plist_offset.to_be_bytes()); // xmlOffset
    k[224..232].copy_from_slice(&plist_len.to_be_bytes()); // xmlLength
    k[296..304].copy_from_slice(&code_sig_offset.to_be_bytes()); // codeSignatureOffset
    k[304..312].copy_from_slice(&code_sig_size.to_be_bytes()); // codeSignatureSize
                                                               // mainChecksum: type=2 (CRC32), size=32 bits, data[0]=main_crc32
    k[352..356].copy_from_slice(&2u32.to_be_bytes());
    k[356..360].copy_from_slice(&32u32.to_be_bytes());
    k[360..364].copy_from_slice(&main_crc32.to_be_bytes());
    k[488..492].copy_from_slice(&1u32.to_be_bytes()); // imageVariant = 1 (UDIF)
    k[492..500].copy_from_slice(&sector_count.to_be_bytes()); // sectorCount
    k
}

fn deterministic_guid(label: &str, volume_name: &str, sectors: u64) -> [u8; 16] {
    let mut h = Sha256::new();
    h.update(label.as_bytes());
    h.update(b":");
    h.update(volume_name.as_bytes());
    h.update(sectors.to_le_bytes());
    let digest = h.finalize();
    let mut guid = [0u8; 16];
    guid.copy_from_slice(&digest[..16]);
    // Set UUID v4 version/variant bits for cleanliness.
    guid[7] = (guid[7] & 0x0F) | 0x40;
    guid[8] = (guid[8] & 0x3F) | 0x80;
    guid
}

struct BlkxPartitionDescriptor {
    id: i32,
    name: String,
    mish_bytes: Vec<u8>,
    partition_crc32: u32,
}

/// Streams a partition from `reader` in bounded parallel batches of 1 MiB (`2048`-sector)
/// chunks into `out`, compressing non-zero chunks via `flate2::write::ZlibEncoder` and emitting
/// `BLKX_ZERO` for all-zero runs while preserving deterministic chunk order.
#[allow(clippy::too_many_arguments)]
fn stream_partition_udzo<R: Read, W: Write>(
    reader: &mut R,
    out: &mut W,
    data_fork_offset: &mut u64,
    data_fork_crc: &mut Crc32Hasher,
    id: i32,
    name: String,
    start_lba: u64,
    sector_count: u64,
) -> Result<BlkxPartitionDescriptor> {
    struct CompressedUdzoChunk {
        entry_type: u32,
        rel_sector: u64,
        sectors: u64,
        raw_len: usize,
        compressed: Option<Vec<u8>>,
    }

    let partition_data_offset = *data_fork_offset;
    let mut part_crc = Crc32Hasher::new();
    let mut chunks: Vec<BlkxChunkEntry> = Vec::new();
    let mut rel_sector = 0u64;
    let mut rel_comp_offset = 0u64;

    let max_batch = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, 8);
    let total_chunks = sector_count.div_ceil(CHUNK_SECTORS as u64) as usize;
    let batch_count = max_batch.min(total_chunks.max(1));
    let mut batch_bufs: Vec<Vec<u8>> = (0..batch_count).map(|_| Vec::new()).collect();
    let mut batch_meta: Vec<(u64, u64, usize)> = Vec::with_capacity(batch_count);

    while rel_sector < sector_count {
        batch_meta.clear();
        for buf in &mut batch_bufs {
            if rel_sector >= sector_count {
                break;
            }
            let this_sectors = (sector_count - rel_sector).min(CHUNK_SECTORS as u64);
            let this_bytes = (this_sectors as usize) * SECTOR_SIZE;
            buf.resize(this_bytes, 0);
            reader.read_exact(&mut buf[..this_bytes]).with_context(|| {
                format!("Unexpected EOF reading partition `{name}` at sector {rel_sector}")
            })?;
            part_crc.update(&buf[..this_bytes]);
            batch_meta.push((rel_sector, this_sectors, this_bytes));
            rel_sector += this_sectors;
        }

        let active_count = batch_meta.len();
        let compressed_batch: Vec<CompressedUdzoChunk> = (&batch_bufs[..active_count], &batch_meta)
            .into_par_iter()
            .map(
                |(raw, &(chunk_rel_sector, this_sectors, this_bytes))| -> Result<CompressedUdzoChunk> {
                    if raw[..this_bytes].iter().all(|&b| b == 0) {
                        return Ok(CompressedUdzoChunk {
                            entry_type: BLKX_ZERO,
                            rel_sector: chunk_rel_sector,
                            sectors: this_sectors,
                            raw_len: this_bytes,
                            compressed: None,
                        });
                    }
                    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
                    encoder.write_all(&raw[..this_bytes])?;
                    let compressed = encoder.finish()?;
                    if compressed.len() < this_bytes {
                        Ok(CompressedUdzoChunk {
                            entry_type: BLKX_ZLIB,
                            rel_sector: chunk_rel_sector,
                            sectors: this_sectors,
                            raw_len: this_bytes,
                            compressed: Some(compressed),
                        })
                    } else {
                        Ok(CompressedUdzoChunk {
                            entry_type: BLKX_RAW,
                            rel_sector: chunk_rel_sector,
                            sectors: this_sectors,
                            raw_len: this_bytes,
                            compressed: None,
                        })
                    }
                },
            )
            .collect::<Result<Vec<_>>>()?;

        for (idx, chunk) in compressed_batch.into_iter().enumerate() {
            if chunk.entry_type == BLKX_ZERO {
                chunks.push(BlkxChunkEntry {
                    entry_type: BLKX_ZERO,
                    sector_number: chunk.rel_sector,
                    sector_count: chunk.sectors,
                    compressed_offset: rel_comp_offset,
                    compressed_length: 0,
                });
            } else {
                let payload: &[u8] = match &chunk.compressed {
                    Some(c) => c.as_slice(),
                    None => &batch_bufs[idx][..chunk.raw_len],
                };
                out.write_all(payload)?;
                data_fork_crc.update(payload);

                let comp_len = payload.len() as u64;
                chunks.push(BlkxChunkEntry {
                    entry_type: chunk.entry_type,
                    sector_number: chunk.rel_sector,
                    sector_count: chunk.sectors,
                    compressed_offset: rel_comp_offset,
                    compressed_length: comp_len,
                });
                rel_comp_offset += comp_len;
                *data_fork_offset += comp_len;
            }
        }
    }

    // Terminate every `mish` chunk table with `BLKX_TERM` (0xFFFFFFFF).
    chunks.push(BlkxChunkEntry {
        entry_type: BLKX_TERM,
        sector_number: sector_count,
        sector_count: 0,
        compressed_offset: rel_comp_offset,
        compressed_length: 0,
    });

    let partition_crc32 = part_crc.finalize();
    let mish_bytes = serialize_mish_table(
        start_lba,
        sector_count,
        partition_data_offset,
        id as u32,
        partition_crc32,
        &chunks,
    );

    Ok(BlkxPartitionDescriptor {
        id,
        name,
        mish_bytes,
        partition_crc32,
    })
}

fn build_udif_resource_fork_plist(partitions: &[BlkxPartitionDescriptor]) -> Result<Vec<u8>> {
    let mut blkx_array = Vec::with_capacity(partitions.len());
    for part in partitions {
        let mut dict = plist::Dictionary::new();
        dict.insert(
            "Attributes".to_string(),
            plist::Value::String("0x0050".to_string()),
        );
        dict.insert(
            "CFName".to_string(),
            plist::Value::String(part.name.clone()),
        );
        dict.insert(
            "Data".to_string(),
            plist::Value::Data(part.mish_bytes.clone()),
        );
        dict.insert("ID".to_string(), plist::Value::String(part.id.to_string()));
        dict.insert("Name".to_string(), plist::Value::String(part.name.clone()));
        blkx_array.push(plist::Value::Dictionary(dict));
    }

    let mut plst_entry = plist::Dictionary::new();
    plst_entry.insert(
        "Attributes".to_string(),
        plist::Value::String("0x0050".to_string()),
    );
    plst_entry.insert("Data".to_string(), plist::Value::Data(vec![0u8; 1024]));
    plst_entry.insert("ID".to_string(), plist::Value::String("0".to_string()));
    plst_entry.insert("Name".to_string(), plist::Value::String(String::new()));

    let mut rsrc_fork = plist::Dictionary::new();
    rsrc_fork.insert("blkx".to_string(), plist::Value::Array(blkx_array));
    rsrc_fork.insert(
        "plst".to_string(),
        plist::Value::Array(vec![plist::Value::Dictionary(plst_entry)]),
    );

    let mut root = plist::Dictionary::new();
    root.insert(
        "resource-fork".to_string(),
        plist::Value::Dictionary(rsrc_fork),
    );

    let mut xml = Vec::new();
    plist::to_writer_xml(&mut xml, &plist::Value::Dictionary(root))
        .context("Failed serializing UDIF resource-fork XML plist")?;
    if !xml.ends_with(b"\n") {
        xml.push(b'\n');
    }
    Ok(xml)
}

/// Builds a compressed macOS UDIF (`UDZO`) disk image containing a GPT-partitioned read-only
/// HFSX (`'HX'`, `v5`) volume with `app_dir` and a root `/Applications` symlink.
///
/// Memory usage stays bounded (~2 MiB) regardless of bundle size because both HFSX staging and
/// zlib `blkx` compression stream in bounded chunks.
#[cfg(test)]
pub fn create_udzo_hfsx_dmg(app_dir: &Path, output_dmg: &Path, volume_name: &str) -> Result<()> {
    create_udzo_hfsx_dmg_with_options(app_dir, output_dmg, volume_name, &DmgOptions::default())
}

/// Builds a compressed macOS UDIF (`UDZO`) disk image with explicit [`DmgOptions`].
pub fn create_udzo_hfsx_dmg_with_options(
    app_dir: &Path,
    output_dmg: &Path,
    volume_name: &str,
    options: &DmgOptions,
) -> Result<()> {
    let mut hfs = build_hfsx_volume_to_tempfile(
        app_dir,
        volume_name,
        options.include_applications_symlink,
        options.hfs_timestamp,
    )?;
    let hfs_sectors = hfs.total_bytes / (SECTOR_SIZE as u64);
    tracing::debug!(
        volume = %volume_name,
        hfs_blocks = hfs.total_blocks,
        hfs_sectors,
        "Built temporary HFSX volume; compressing to UDZO DMG"
    );
    let hfs_first_lba = 34u64;
    let hfs_last_lba = hfs_first_lba + hfs_sectors - 1;
    let backup_table_lba = hfs_last_lba + 1;
    let backup_hdr_lba = backup_table_lba + 32;
    let total_disk_sectors = backup_hdr_lba + 1;

    let disk_guid = deterministic_guid("crorust-dmg-disk", volume_name, total_disk_sectors);
    let part_guid = deterministic_guid("crorust-dmg-part", volume_name, total_disk_sectors);

    let mbr = serialize_protective_mbr(total_disk_sectors);
    let part_array =
        serialize_gpt_partition_array(hfs_first_lba, hfs_last_lba, part_guid, "disk image");
    let part_array_crc = crc32_ieee(&part_array);

    let primary_gpt_hdr = serialize_gpt_header(
        1,
        backup_hdr_lba,
        hfs_first_lba,
        hfs_last_lba,
        disk_guid,
        2,
        part_array_crc,
    );
    let backup_gpt_hdr = serialize_gpt_header(
        backup_hdr_lba,
        1,
        hfs_first_lba,
        hfs_last_lba,
        disk_guid,
        backup_table_lba,
        part_array_crc,
    );

    let parent = output_dmg.parent().unwrap_or_else(|| Path::new("."));
    if !parent.as_os_str().is_empty() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("Failed creating output directory {}", parent.display()))?;
    }

    let tmp_dir = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let tmp = crorust_common::unique_temp_path(tmp_dir, ".dmg.tmp");
    let mut guard = crorust_common::TempPathGuard::new(tmp.clone());

    let out_file = File::create(&tmp)
        .with_context(|| format!("Failed creating temporary DMG at {}", tmp.display()))?;
    let mut out = BufWriter::with_capacity(128 * 1024, out_file);
    let mut data_fork_offset = 0u64;
    let mut data_fork_crc = Crc32Hasher::new();

    let mut partitions = Vec::with_capacity(6);

    partitions.push(stream_partition_udzo(
        &mut &mbr[..],
        &mut out,
        &mut data_fork_offset,
        &mut data_fork_crc,
        -1,
        "Protective Master Boot Record (MBR : 0)".to_string(),
        0,
        1,
    )?);

    partitions.push(stream_partition_udzo(
        &mut &primary_gpt_hdr[..],
        &mut out,
        &mut data_fork_offset,
        &mut data_fork_crc,
        0,
        "GPT Header (Primary GPT Header : 1)".to_string(),
        1,
        1,
    )?);

    partitions.push(stream_partition_udzo(
        &mut part_array.as_slice(),
        &mut out,
        &mut data_fork_offset,
        &mut data_fork_crc,
        1,
        "GPT Partition Data (Primary GPT Table : 2)".to_string(),
        2,
        32,
    )?);

    partitions.push(stream_partition_udzo(
        &mut hfs.file,
        &mut out,
        &mut data_fork_offset,
        &mut data_fork_crc,
        2,
        format!("{volume_name} (Apple_HFS : 3)"),
        hfs_first_lba,
        hfs_sectors,
    )?);

    partitions.push(stream_partition_udzo(
        &mut part_array.as_slice(),
        &mut out,
        &mut data_fork_offset,
        &mut data_fork_crc,
        3,
        "GPT Partition Data (Backup GPT Table : 4)".to_string(),
        backup_table_lba,
        32,
    )?);

    partitions.push(stream_partition_udzo(
        &mut &backup_gpt_hdr[..],
        &mut out,
        &mut data_fork_offset,
        &mut data_fork_crc,
        4,
        "GPT Header (Backup GPT Header : 5)".to_string(),
        backup_hdr_lba,
        1,
    )?);

    let data_fork_len = data_fork_offset;
    let data_fork_crc32 = data_fork_crc.finalize();

    // `koly.mainChecksum` is the IEEE CRC32 over the concatenated big-endian `mish` checksums.
    let mut main_crc = Crc32Hasher::new();
    for part in &partitions {
        main_crc.update(&part.partition_crc32.to_be_bytes());
    }
    let main_crc32 = main_crc.finalize();

    let plist_xml = build_udif_resource_fork_plist(&partitions)?;
    let plist_offset = data_fork_len;
    let plist_len = plist_xml.len() as u64;

    out.write_all(&plist_xml)?;

    let koly = serialize_koly_v4(
        data_fork_len,
        plist_offset,
        plist_len,
        total_disk_sectors,
        data_fork_crc32,
        main_crc32,
        0,
        0,
    );
    out.write_all(&koly)?;

    let out_file = out
        .into_inner()
        .map_err(|e| anyhow::anyhow!("Failed flushing DMG file: {}", e.error()))?;
    out_file.sync_all()?;
    drop(out_file);
    crorust_common::atomic_replace_file(&tmp, output_dmg)?;
    guard.disarm();

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dmg::hfsplus::{HFSX_SIGNATURE, HFSX_VERSION};
    use flate2::read::ZlibDecoder;

    #[test]
    fn test_koly_v4_offsets_and_checksums() {
        let k = serialize_koly_v4(4096, 4096, 1024, 2048, 0x1122_3344, 0x5566_7788, 0, 0);
        assert_eq!(&k[0..4], b"koly");
        assert_eq!(u32::from_be_bytes(k[56..60].try_into().unwrap()), 1); // segmentNumber
        assert_eq!(u32::from_be_bytes(k[60..64].try_into().unwrap()), 1); // segmentCount
        assert_ne!(&k[64..80], &[0u8; 16], "segmentID must be non-zero");
        assert_eq!(u32::from_be_bytes(k[80..84].try_into().unwrap()), 2); // dataForkChecksum.type = CRC32
        assert_eq!(u32::from_be_bytes(k[84..88].try_into().unwrap()), 32);
        assert_eq!(
            u32::from_be_bytes(k[88..92].try_into().unwrap()),
            0x1122_3344
        );
        assert_eq!(
            u32::from_be_bytes(k[360..364].try_into().unwrap()),
            0x5566_7788
        );
    }

    #[test]
    fn test_gpt_header_crc32_and_mixed_endian_hfs_guid() {
        let mut hdr = serialize_gpt_header(1, 2047, 34, 2014, [0x42; 16], 2, 0xDEAD_BEEF);
        let recorded = u32::from_le_bytes(hdr[16..20].try_into().unwrap());
        hdr[16..20].fill(0);
        assert_eq!(recorded, crc32_ieee(&hdr[0..92]));
        assert_eq!(&APPLE_HFS_GUID_MIXED[0..4], &[0x00, 0x53, 0x46, 0x48]); // 0x48465300 LE
        assert_eq!(&APPLE_HFS_GUID_MIXED[8..10], &[0xAA, 0x11]); // BE
    }

    #[test]
    fn test_udzo_dmg_koly_blkx_decompression_and_crc32_roundtrip() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let app = dir.path().join("Roundtrip.app");
        std::fs::create_dir_all(app.join("Contents/MacOS"))?;
        std::fs::write(app.join("Contents/MacOS/Roundtrip"), vec![0xAB; 16_384])?;
        std::fs::write(app.join("Contents/Info.plist"), b"<plist/>")?;

        let dmg_path = dir.path().join("Roundtrip.dmg");
        create_udzo_hfsx_dmg(&app, &dmg_path, "Roundtrip")?;

        let dmg = std::fs::read(&dmg_path)?;
        assert!(dmg.len() > 512);

        // 1. Validate koly v4 trailer + data fork CRC32.
        let koly = &dmg[dmg.len() - 512..];
        assert_eq!(&koly[0..4], b"koly");
        let data_fork_len = u64::from_be_bytes(koly[32..40].try_into().unwrap()) as usize;
        let plist_off = u64::from_be_bytes(koly[216..224].try_into().unwrap()) as usize;
        let plist_len = u64::from_be_bytes(koly[224..232].try_into().unwrap()) as usize;
        let recorded_df_crc = u32::from_be_bytes(koly[88..92].try_into().unwrap());
        let recorded_main_crc = u32::from_be_bytes(koly[360..364].try_into().unwrap());
        let total_sectors = u64::from_be_bytes(koly[492..500].try_into().unwrap());

        assert_eq!(plist_off, data_fork_len);
        assert_eq!(plist_off + plist_len + 512, dmg.len());
        assert_eq!(crc32_ieee(&dmg[..data_fork_len]), recorded_df_crc);

        // 2. Parse XML resource-fork plist and decompress every blkx partition.
        let plist_val: plist::Value =
            plist::from_reader_xml(&dmg[plist_off..plist_off + plist_len])?;
        let blkx = plist_val
            .as_dictionary()
            .unwrap()
            .get("resource-fork")
            .unwrap()
            .as_dictionary()
            .unwrap()
            .get("blkx")
            .unwrap()
            .as_array()
            .unwrap();
        assert_eq!(blkx.len(), 6);

        let mut recomputed_main_crc = Crc32Hasher::new();
        let mut reconstructed_disk = Vec::with_capacity((total_sectors as usize) * SECTOR_SIZE);

        for entry in blkx {
            let mish = entry
                .as_dictionary()
                .unwrap()
                .get("Data")
                .unwrap()
                .as_data()
                .unwrap();
            assert_eq!(&mish[0..4], b"mish");
            let data_off = u64::from_be_bytes(mish[24..32].try_into().unwrap()) as usize;
            let expected_part_crc = u32::from_be_bytes(mish[72..76].try_into().unwrap());
            let chunk_count = u32::from_be_bytes(mish[200..204].try_into().unwrap()) as usize;
            recomputed_main_crc.update(&expected_part_crc.to_be_bytes());

            let mut part_bytes = Vec::new();
            let mut saw_term = false;
            for i in 0..chunk_count {
                let off = 204 + i * 40;
                let ty = u32::from_be_bytes(mish[off..off + 4].try_into().unwrap());
                let sec_cnt = u64::from_be_bytes(mish[off + 16..off + 24].try_into().unwrap());
                let comp_off =
                    u64::from_be_bytes(mish[off + 24..off + 32].try_into().unwrap()) as usize;
                let comp_len =
                    u64::from_be_bytes(mish[off + 32..off + 40].try_into().unwrap()) as usize;
                match ty {
                    BLKX_ZERO => {
                        part_bytes.extend(std::iter::repeat_n(0u8, (sec_cnt as usize) * 512))
                    }
                    BLKX_RAW => {
                        part_bytes.extend_from_slice(
                            &dmg[data_off + comp_off..data_off + comp_off + comp_len],
                        );
                    }
                    BLKX_ZLIB => {
                        let mut dec = ZlibDecoder::new(
                            &dmg[data_off + comp_off..data_off + comp_off + comp_len],
                        );
                        dec.read_to_end(&mut part_bytes)?;
                    }
                    BLKX_TERM => {
                        saw_term = true;
                        break;
                    }
                    other => panic!("Unexpected blkx chunk type: 0x{other:08x}"),
                }
            }
            assert!(saw_term, "Every mish table must end with BLKX_TERM");
            assert_eq!(crc32_ieee(&part_bytes), expected_part_crc);
            reconstructed_disk.extend_from_slice(&part_bytes);
        }

        assert_eq!(recomputed_main_crc.finalize(), recorded_main_crc);
        assert_eq!(reconstructed_disk.len(), (total_sectors as usize) * 512);

        // 3. Verify Protective MBR, Primary & Backup GPT, and HFSX volume header inside LBA 34.
        assert_eq!(&reconstructed_disk[510..512], &[0x55, 0xAA]);
        assert_eq!(reconstructed_disk[450], 0xEE);
        assert_eq!(&reconstructed_disk[512..520], b"EFI PART");
        let backup_hdr_off = ((total_sectors - 1) as usize) * 512;
        assert_eq!(
            &reconstructed_disk[backup_hdr_off..backup_hdr_off + 8],
            b"EFI PART"
        );

        let hfs_off = 34 * 512;
        let vh = &reconstructed_disk[hfs_off + 1024..hfs_off + 1536];
        assert_eq!(
            u16::from_be_bytes(vh[0..2].try_into().unwrap()),
            HFSX_SIGNATURE
        );
        assert_eq!(
            u16::from_be_bytes(vh[2..4].try_into().unwrap()),
            HFSX_VERSION
        );

        Ok(())
    }
}
