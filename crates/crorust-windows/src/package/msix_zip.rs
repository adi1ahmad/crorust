use anyhow::{Context, Result};
use byteorder::{LittleEndian, WriteBytesExt};
use std::fs::File;
use std::io::{Seek, Write};
use std::path::Path;

const LFH_SIGNATURE: u32 = 0x0403_4b50;
const CDH_SIGNATURE: u32 = 0x0201_4b50;
const EOCD_SIGNATURE: u32 = 0x0605_4b50;

pub const ZIP_METHOD_STORED: u16 = 0;
pub const ZIP_METHOD_DEFLATED: u16 = 8;

#[derive(Clone, Debug)]
struct CentralDirRecord {
    name: String,
    method: u16,
    crc32: u32,
    compressed_size: u32,
    uncompressed_size: u32,
    local_header_offset: u32,
}

/// Minimal, deterministic PKZIP writer for MSIX packages.
///
/// Guarantees exact Local File Header sizes (`30 + name.len()`, zero extra fields)
/// and supports writing pre-deflated `Z_SYNC_FLUSH` 64 KiB block streams required by
/// Windows `AppxBlockMap.xml`.
pub struct MsixZipWriter {
    file: File,
    records: Vec<CentralDirRecord>,
}

impl MsixZipWriter {
    pub fn create(path: &Path) -> Result<Self> {
        let file = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)
            .with_context(|| format!("Failed creating MSIX ZIP at {}", path.display()))?;
        Ok(Self {
            file,
            records: Vec::new(),
        })
    }

    /// Writes a pre-encoded entry (either raw Deflate with `Z_SYNC_FLUSH` or Stored)
    /// and returns the exact `LfhSize` (`30 + name.len()`).
    pub fn write_raw_entry(
        &mut self,
        name: &str,
        method: u16,
        crc32: u32,
        uncompressed_size: u32,
        payload: &[u8],
    ) -> Result<u32> {
        let local_header_offset = u32::try_from(self.file.stream_position()?)
            .context("MSIX entry offset exceeds ZIP32 limits")?;
        let name_bytes = name.as_bytes();
        let name_len =
            u16::try_from(name_bytes.len()).context("MSIX entry filename exceeds ZIP32 limits")?;
        let compressed_size =
            u32::try_from(payload.len()).context("MSIX entry payload exceeds ZIP32 limits")?;

        // Local File Header (30 bytes + filename, 0 extra bytes)
        self.file.write_u32::<LittleEndian>(LFH_SIGNATURE)?;
        self.file.write_u16::<LittleEndian>(20)?; // version needed: 2.0
        self.file.write_u16::<LittleEndian>(0x0800)?; // UTF-8 filename flag
        self.file.write_u16::<LittleEndian>(method)?;
        self.file.write_u16::<LittleEndian>(0)?;
        self.file.write_u16::<LittleEndian>(0x0021)?; // 1980-01-01
        self.file.write_u32::<LittleEndian>(crc32)?;
        self.file.write_u32::<LittleEndian>(compressed_size)?;
        self.file.write_u32::<LittleEndian>(uncompressed_size)?;
        self.file.write_u16::<LittleEndian>(name_len)?;
        self.file.write_u16::<LittleEndian>(0)?;
        self.file.write_all(name_bytes)?;
        self.file.write_all(payload)?;

        self.records.push(CentralDirRecord {
            name: name.to_string(),
            method,
            crc32,
            compressed_size,
            uncompressed_size,
            local_header_offset,
        });

        Ok(30 + u32::from(name_len))
    }

    /// Serializes the current Central Directory entries (strictly excluding EOCD).
    pub fn serialize_central_directory(&self) -> Result<Vec<u8>> {
        let mut buf = Vec::new();
        for rec in &self.records {
            let name_bytes = rec.name.as_bytes();
            let name_len = u16::try_from(name_bytes.len())
                .context("MSIX entry filename exceeds ZIP32 limits")?;
            buf.write_u32::<LittleEndian>(CDH_SIGNATURE)?;
            buf.write_u16::<LittleEndian>(20)?;
            buf.write_u16::<LittleEndian>(20)?;
            buf.write_u16::<LittleEndian>(0x0800)?;
            buf.write_u16::<LittleEndian>(rec.method)?;
            buf.write_u16::<LittleEndian>(0)?;
            buf.write_u16::<LittleEndian>(0x0021)?;
            buf.write_u32::<LittleEndian>(rec.crc32)?;
            buf.write_u32::<LittleEndian>(rec.compressed_size)?;
            buf.write_u32::<LittleEndian>(rec.uncompressed_size)?;
            buf.write_u16::<LittleEndian>(name_len)?;
            buf.write_u16::<LittleEndian>(0)?;
            buf.write_u16::<LittleEndian>(0)?;
            buf.write_u16::<LittleEndian>(0)?;
            buf.write_u16::<LittleEndian>(0)?;
            buf.write_u32::<LittleEndian>(0)?;
            buf.write_u32::<LittleEndian>(rec.local_header_offset)?;
            buf.write_all(name_bytes)?;
        }
        Ok(buf)
    }

    /// Computes (`AXPC`, `AXCD`) SHA-256 digests per Microsoft APPX/MSIX SIP specification:
    /// - `AXPC`: SHA-256 of all Local File Headers + Payloads (`0 .. cd_start`).
    /// - `AXCD`: SHA-256 of the Central Directory entries ONLY (excluding EOCD).
    ///
    /// Restores the file cursor to `cd_start` so `AppxSignature.p7x` can be appended directly.
    pub fn compute_axpc_axcd(&mut self) -> Result<([u8; 32], [u8; 32])> {
        use sha2::{Digest, Sha256};
        use std::io::{Read, SeekFrom};

        self.file.flush()?;
        let payload_end = self.file.stream_position()?;

        self.file.seek(SeekFrom::Start(0))?;
        let mut hasher = Sha256::new();
        let mut reader = (&mut self.file).take(payload_end);
        std::io::copy(&mut reader, &mut hasher)?;
        let axpc: [u8; 32] = hasher.finalize_reset().into();

        let cd_bytes = self.serialize_central_directory()?;
        hasher.update(&cd_bytes);
        let axcd: [u8; 32] = hasher.finalize().into();

        self.file.seek(SeekFrom::Start(payload_end))?;
        Ok((axpc, axcd))
    }

    /// Writes the Central Directory and EOCD and returns the underlying `File` handle.
    pub fn finish_into_file(mut self) -> Result<File> {
        let cd_start = u32::try_from(self.file.stream_position()?)
            .context("MSIX central directory offset exceeds ZIP32 limits")?;

        let cd_bytes = self.serialize_central_directory()?;
        self.file.write_all(&cd_bytes)?;

        let cd_end = u32::try_from(self.file.stream_position()?)
            .context("MSIX central directory end exceeds ZIP32 limits")?;
        let cd_size = cd_end
            .checked_sub(cd_start)
            .context("MSIX central directory size underflow")?;
        let entry_count =
            u16::try_from(self.records.len()).context("MSIX entry count exceeds ZIP32 limits")?;

        self.file.write_u32::<LittleEndian>(EOCD_SIGNATURE)?;
        self.file.write_u16::<LittleEndian>(0)?;
        self.file.write_u16::<LittleEndian>(0)?;
        self.file.write_u16::<LittleEndian>(entry_count)?;
        self.file.write_u16::<LittleEndian>(entry_count)?;
        self.file.write_u32::<LittleEndian>(cd_size)?;
        self.file.write_u32::<LittleEndian>(cd_start)?;
        self.file.write_u16::<LittleEndian>(0)?;
        self.file.flush()?;

        Ok(self.file)
    }
}
