use anyhow::{bail, ensure, Context, Result};
use std::io::{Read, Seek, SeekFrom};

const EOCD_SIG: u32 = 0x0605_4b50;
const ZIP64_EOCD_LOCATOR_SIG: u32 = 0x0706_4b50;
const ZIP64_EOCD_RECORD_SIG: u32 = 0x0606_4b50;
const EOCD_MIN_LEN: u64 = 22;
const ZIP64_LOCATOR_LEN: u64 = 20;
const ZIP64_RECORD_MIN_LEN: u64 = 56;
const MAX_ZIP_COMMENT: u64 = 65_535;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CentralDirectoryLocator {
    pub cde_start: u64,
    pub cd_start: u64,
    pub cd_size: u64,
    pub is_zip64: bool,
    pub zip64_eocd_start: Option<u64>,
}

impl CentralDirectoryLocator {
    pub fn new<R: Read + Seek>(reader: &mut R) -> Result<Self> {
        let file_len = reader.seek(SeekFrom::End(0))?;
        ensure!(
            file_len >= EOCD_MIN_LEN,
            "Archive too small to contain ZIP EOCD"
        );

        let search_len = file_len.min(EOCD_MIN_LEN + MAX_ZIP_COMMENT);
        let search_start = file_len - search_len;
        reader.seek(SeekFrom::Start(search_start))?;
        let mut tail = vec![0u8; search_len as usize];
        reader.read_exact(&mut tail)?;

        let rel_offset = locate_eocd_in_slice(&tail)
            .context("Failed to locate valid ZIP End of Central Directory record")?;
        let cde_start = search_start + rel_offset as u64;

        let eocd = &tail[rel_offset..rel_offset + 22];
        let disk_num = u16::from_le_bytes([eocd[4], eocd[5]]);
        let cd_disk = u16::from_le_bytes([eocd[6], eocd[7]]);
        let entries_on_disk = u16::from_le_bytes([eocd[8], eocd[9]]);
        let total_entries = u16::from_le_bytes([eocd[10], eocd[11]]);
        let cd_size_32 = u32::from_le_bytes([eocd[12], eocd[13], eocd[14], eocd[15]]);
        let cd_offset_32 = u32::from_le_bytes([eocd[16], eocd[17], eocd[18], eocd[19]]);

        let needs_zip64 = disk_num == u16::MAX
            || cd_disk == u16::MAX
            || entries_on_disk == u16::MAX
            || total_entries == u16::MAX
            || cd_size_32 == u32::MAX
            || cd_offset_32 == u32::MAX;

        let has_zip64_locator = if cde_start >= ZIP64_LOCATOR_LEN {
            let locator_pos = cde_start - ZIP64_LOCATOR_LEN;
            reader.seek(SeekFrom::Start(locator_pos))?;
            let mut probe = [0u8; 4];
            reader.read_exact(&mut probe)?;
            u32::from_le_bytes(probe) == ZIP64_EOCD_LOCATOR_SIG
        } else {
            false
        };

        if needs_zip64 || has_zip64_locator {
            ensure!(
                cde_start >= ZIP64_LOCATOR_LEN,
                "ZIP64 sentinel set in EOCD, but archive has no room for ZIP64 EOCD Locator"
            );
            let locator_pos = cde_start - ZIP64_LOCATOR_LEN;
            reader.seek(SeekFrom::Start(locator_pos))?;
            let mut loc_buf = [0u8; 20];
            reader.read_exact(&mut loc_buf)?;

            let loc_sig = u32::from_le_bytes(loc_buf[0..4].try_into().unwrap());
            ensure!(
                loc_sig == ZIP64_EOCD_LOCATOR_SIG,
                "Invalid ZIP64 EOCD Locator signature: 0x{loc_sig:08x}"
            );
            let disk_with_zip64_eocd = u32::from_le_bytes(loc_buf[4..8].try_into().unwrap());
            let zip64_eocd_offset = u64::from_le_bytes(loc_buf[8..16].try_into().unwrap());
            let total_disks = u32::from_le_bytes(loc_buf[16..20].try_into().unwrap());
            ensure!(
                disk_with_zip64_eocd == 0 && total_disks <= 1,
                "Multi-disk ZIP64 archives are not supported (disk={disk_with_zip64_eocd}, total={total_disks})"
            );
            ensure!(
                zip64_eocd_offset
                    .checked_add(ZIP64_RECORD_MIN_LEN)
                    .is_some_and(|end| end <= locator_pos),
                "ZIP64 EOCD Record offset 0x{zip64_eocd_offset:x} out of bounds"
            );

            reader.seek(SeekFrom::Start(zip64_eocd_offset))?;
            let mut rec_buf = [0u8; 56];
            reader.read_exact(&mut rec_buf)?;
            let rec_sig = u32::from_le_bytes(rec_buf[0..4].try_into().unwrap());
            ensure!(
                rec_sig == ZIP64_EOCD_RECORD_SIG,
                "Invalid ZIP64 EOCD Record signature: 0x{rec_sig:08x}"
            );
            let size_of_record = u64::from_le_bytes(rec_buf[4..12].try_into().unwrap());
            ensure!(
                size_of_record >= 44,
                "Invalid ZIP64 EOCD Record size ({size_of_record} < 44)"
            );
            ensure!(
                zip64_eocd_offset
                    .checked_add(12)
                    .and_then(|v| v.checked_add(size_of_record))
                    .is_some_and(|end| end <= locator_pos),
                "ZIP64 EOCD Record length exceeds locator offset"
            );
            let rec_disk_num = u32::from_le_bytes(rec_buf[16..20].try_into().unwrap());
            let rec_cd_disk = u32::from_le_bytes(rec_buf[20..24].try_into().unwrap());
            ensure!(
                rec_disk_num == 0 && rec_cd_disk == 0,
                "Multi-disk ZIP64 EOCD record not supported (disk={rec_disk_num}, cd_disk={rec_cd_disk})"
            );
            let cd_size = u64::from_le_bytes(rec_buf[40..48].try_into().unwrap());
            let cd_start = u64::from_le_bytes(rec_buf[48..56].try_into().unwrap());
            ensure!(
                cd_start
                    .checked_add(cd_size)
                    .is_some_and(|end| end <= zip64_eocd_offset),
                "ZIP64 Central Directory bounds [{cd_start}..+{cd_size}] exceed ZIP64 EOCD offset {zip64_eocd_offset}"
            );

            return Ok(Self {
                cde_start,
                cd_start,
                cd_size,
                is_zip64: true,
                zip64_eocd_start: Some(zip64_eocd_offset),
            });
        }

        ensure!(
            disk_num == 0 && cd_disk == 0,
            "Multi-disk ZIP archives are not supported (disk={disk_num}, cd_disk={cd_disk})"
        );
        let cd_start = u64::from(cd_offset_32);
        let cd_size = u64::from(cd_size_32);
        ensure!(
            cd_start
                .checked_add(cd_size)
                .is_some_and(|end| end <= cde_start),
            "ZIP Central Directory bounds [{cd_start}..+{cd_size}] exceed EOCD offset {cde_start}"
        );

        Ok(Self {
            cde_start,
            cd_start,
            cd_size,
            is_zip64: false,
            zip64_eocd_start: None,
        })
    }
}

/// Locates the absolute file offset of the ZIP End of Central Directory (EOCD) record.
/// Preserves the public `<R: Read + Seek>(&mut R) -> Result<u64>` API used across workspace crates and tests.
pub fn locate_central_directory_anchor<R: Read + Seek>(reader: &mut R) -> Result<u64> {
    let file_len = reader.seek(SeekFrom::End(0))?;
    if file_len < EOCD_MIN_LEN {
        bail!("Archive is smaller than minimum EOCD header ({file_len} < {EOCD_MIN_LEN})");
    }
    let search_len = file_len.min(EOCD_MIN_LEN + MAX_ZIP_COMMENT);
    let search_start = file_len - search_len;
    reader.seek(SeekFrom::Start(search_start))?;
    let mut tail = vec![0u8; search_len as usize];
    reader.read_exact(&mut tail)?;
    let rel_offset = locate_eocd_in_slice(&tail)?;
    let eocd_pos = search_start + rel_offset as u64;
    reader.seek(SeekFrom::Start(eocd_pos))?;
    Ok(eocd_pos)
}

fn locate_eocd_in_slice(buffer: &[u8]) -> Result<usize> {
    if buffer.len() < EOCD_MIN_LEN as usize {
        bail!("Buffer is smaller than minimum EOCD header");
    }
    let sig_bytes = EOCD_SIG.to_le_bytes();
    for offset in (0..=buffer.len() - EOCD_MIN_LEN as usize).rev() {
        if buffer[offset..offset + 4] == sig_bytes {
            let comment_len =
                u16::from_le_bytes([buffer[offset + 20], buffer[offset + 21]]) as usize;
            if offset + EOCD_MIN_LEN as usize + comment_len == buffer.len() {
                return Ok(offset);
            }
        }
    }
    bail!("Could not find central directory end record with valid comment length")
}
