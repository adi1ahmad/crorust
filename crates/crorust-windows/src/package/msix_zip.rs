use anyhow::{ensure, Context, Result};
use byteorder::{LittleEndian, WriteBytesExt};
use std::collections::HashSet;
use std::fs::File;
use std::io::{BufWriter, Seek, Write};
use std::path::Path;

const LFH_SIGNATURE: u32 = 0x0403_4b50;
const CDH_SIGNATURE: u32 = 0x0201_4b50;
const EOCD_SIGNATURE: u32 = 0x0605_4b50;

pub const ZIP_METHOD_STORED: u16 = 0;
pub const ZIP_METHOD_DEFLATED: u16 = 8;

/// Maximum single-entry or archive byte offset representable in standard ZIP32.
pub const MSIX_ZIP32_MAX_BYTES: u64 = u32::MAX as u64;
/// Maximum entry count representable in the ZIP32 End of Central Directory record.
pub const MSIX_ZIP32_MAX_ENTRIES: usize = u16::MAX as usize;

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
    file: BufWriter<File>,
    records: Vec<CentralDirRecord>,
    seen_names_lower: HashSet<String>,
    max_zip32_bytes: u64,
    max_zip32_entries: usize,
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
            file: BufWriter::with_capacity(super::block_map::BLOCK_SIZE, file),
            records: Vec::new(),
            seen_names_lower: HashSet::new(),
            max_zip32_bytes: MSIX_ZIP32_MAX_BYTES,
            max_zip32_entries: MSIX_ZIP32_MAX_ENTRIES,
        })
    }

    #[cfg(test)]
    pub(crate) fn set_zip32_limits_for_test(&mut self, max_bytes: u64, max_entries: usize) {
        self.max_zip32_bytes = max_bytes;
        self.max_zip32_entries = max_entries;
    }

    /// Rejects entries that would exceed the ZIP32 entry-count or 4 GiB limits before any
    /// bytes are written, returning the current archive position.
    fn preflight_zip32_entry(
        &mut self,
        name: &str,
        known_payload_bytes: Option<u64>,
    ) -> Result<u64> {
        ensure!(
            self.records.len() < self.max_zip32_entries,
            "MSIX ZIP32 entry-count limit ({}) exceeded before adding `{name}`. \
             Standard MSIX/ZIP32 packages cannot exceed 65,535 entries (Windows AppXPackaging.dll \
             rejects non-standard ZIP64 headers); split large asset trees into external MSIX \
             optional packages or resource bundles.",
            self.max_zip32_entries
        );
        let pos = self.file.stream_position()?;
        let lfh_bytes = 30u64.saturating_add(name.len() as u64);
        let projected = pos
            .saturating_add(lfh_bytes)
            .saturating_add(known_payload_bytes.unwrap_or(0));
        ensure!(
            pos <= self.max_zip32_bytes && projected <= self.max_zip32_bytes,
            "MSIX ZIP32 4 GiB limit ({} bytes) exceeded before adding `{name}` (projected {} bytes). \
             Split large media/assets into external MSIX asset bundles or optional packages.",
            self.max_zip32_bytes,
            projected
        );
        Ok(pos)
    }

    /// Normalizes a ZIP entry path and ensures it does not collide (case-insensitively,
    /// matching Windows/MSIX packaging semantics) with any previously written entry.
    fn check_unique_entry_key(&self, name: &str) -> Result<String> {
        let slash_name = name.replace('\\', "/");
        let normalized = crorust_common::normalize_zip_entry_path(Path::new(&slash_name))?;
        let key = normalized.to_ascii_lowercase();
        ensure!(
            !self.seen_names_lower.contains(&key),
            "Duplicate MSIX ZIP entry `{name}` (conflicts with existing entry `{normalized}`)"
        );
        Ok(key)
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
        self.preflight_zip32_entry(name, Some(payload.len() as u64))?;
        let entry_key = self.check_unique_entry_key(name)?;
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

        self.seen_names_lower.insert(entry_key);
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

    /// Streams an entry directly from `reader` into the MSIX ZIP in 64 KiB chunks,
    /// computing CRC32, block hashes, and optional `Z_SYNC_FLUSH` deflation on the fly
    /// without buffering the entire file in RAM. Patches the Local File Header in place
    /// after streaming completes.
    pub fn write_streamed_entry<R: std::io::Read>(
        &mut self,
        name: &str,
        reader: &mut R,
        compress: bool,
        algorithm: super::block_map::MsixDigestAlgorithm,
        record_blocks: bool,
    ) -> Result<(u64, u32, Vec<super::block_map::BlockRecord>)> {
        use base64::prelude::*;
        use flate2::{Compress, Compression, FlushCompress, Status};
        use std::io::SeekFrom;

        self.preflight_zip32_entry(name, None)?;
        let entry_key = self.check_unique_entry_key(name)?;
        let local_header_offset_u64 = self.file.stream_position()?;
        let local_header_offset = u32::try_from(local_header_offset_u64)
            .context("MSIX entry offset exceeds ZIP32 limits")?;
        let name_bytes = name.as_bytes();
        let name_len =
            u16::try_from(name_bytes.len()).context("MSIX entry filename exceeds ZIP32 limits")?;
        let mut method = if compress {
            ZIP_METHOD_DEFLATED
        } else {
            ZIP_METHOD_STORED
        };

        // Write placeholder Local File Header (30 bytes + filename, 0 extra bytes)
        self.file.write_u32::<LittleEndian>(LFH_SIGNATURE)?;
        self.file.write_u16::<LittleEndian>(20)?;
        self.file.write_u16::<LittleEndian>(0x0800)?;
        self.file.write_u16::<LittleEndian>(method)?;
        self.file.write_u16::<LittleEndian>(0)?;
        self.file.write_u16::<LittleEndian>(0x0021)?;
        self.file.write_u32::<LittleEndian>(0)?; // crc32 (patched below)
        self.file.write_u32::<LittleEndian>(0)?; // compressed_size (patched below)
        self.file.write_u32::<LittleEndian>(0)?; // uncompressed_size (patched below)
        self.file.write_u16::<LittleEndian>(name_len)?;
        self.file.write_u16::<LittleEndian>(0)?;
        self.file.write_all(name_bytes)?;

        let data_start = self.file.stream_position()?;
        let mut crc_hasher = flate2::Crc::new();
        let mut total_uncompressed: u64 = 0;
        let mut blocks = Vec::new();
        let mut read_buf = vec![0u8; super::block_map::BLOCK_SIZE];

        if compress {
            let mut compressor = Compress::new(Compression::default(), false);
            let mut scratch = vec![0u8; super::block_map::BLOCK_SIZE + 1024];

            // Read one block ahead so we know whether the current chunk is the final block
            // (which needs `FlushCompress::Finish`) vs an intermediate block (`FlushCompress::Sync`).
            let read_full_chunk = |r: &mut R, buf: &mut [u8]| -> Result<usize> {
                let mut filled = 0;
                while filled < buf.len() {
                    let n = r.read(&mut buf[filled..])?;
                    if n == 0 {
                        break;
                    }
                    filled += n;
                }
                Ok(filled)
            };

            let mut curr_len = read_full_chunk(reader, &mut read_buf)?;
            if curr_len == 0 {
                // Per Microsoft MakeAppx/MSIX rules, 0-byte files must be STORED (comp=0)
                // rather than deflated (comp=2) so AppxBlockMap.xml's 0-block entry matches.
                method = ZIP_METHOD_STORED;
                self.file
                    .seek(SeekFrom::Start(local_header_offset_u64 + 8))?;
                self.file.write_u16::<LittleEndian>(ZIP_METHOD_STORED)?;
                self.file.seek(SeekFrom::Start(data_start))?;
            } else {
                let mut next_buf = vec![0u8; super::block_map::BLOCK_SIZE];
                loop {
                    let next_len = read_full_chunk(reader, &mut next_buf)?;
                    let is_last = next_len == 0;
                    let chunk = &read_buf[..curr_len];
                    crc_hasher.update(chunk);
                    total_uncompressed += curr_len as u64;

                    let block_start_pos = self.file.stream_position()?;
                    let flush = if is_last {
                        FlushCompress::Finish
                    } else {
                        FlushCompress::Sync
                    };
                    let mut consumed = 0usize;
                    loop {
                        let before_in = compressor.total_in();
                        let before_out = compressor.total_out();
                        let status =
                            compressor.compress(&chunk[consumed..], &mut scratch, flush)?;
                        consumed += (compressor.total_in() - before_in) as usize;
                        let produced = (compressor.total_out() - before_out) as usize;
                        self.file.write_all(&scratch[..produced])?;

                        match flush {
                            FlushCompress::Sync => {
                                if consumed == chunk.len() && produced < scratch.len() {
                                    break;
                                }
                            }
                            FlushCompress::Finish => {
                                if status == Status::StreamEnd {
                                    break;
                                }
                            }
                            _ => unreachable!(),
                        }
                    }

                    if record_blocks {
                        let block_end_pos = self.file.stream_position()?;
                        let hash_b64 = BASE64_STANDARD.encode(algorithm.hash_bytes(chunk));
                        blocks.push(super::block_map::BlockRecord {
                            hash: hash_b64,
                            size: Some(block_end_pos - block_start_pos),
                        });
                    }

                    if is_last {
                        break;
                    }
                    std::mem::swap(&mut read_buf, &mut next_buf);
                    curr_len = next_len;
                }
            }
        } else {
            loop {
                let mut filled = 0;
                while filled < read_buf.len() {
                    let n = reader.read(&mut read_buf[filled..])?;
                    if n == 0 {
                        break;
                    }
                    filled += n;
                }
                if filled == 0 {
                    break;
                }
                let chunk = &read_buf[..filled];
                crc_hasher.update(chunk);
                total_uncompressed += filled as u64;
                self.file.write_all(chunk)?;
                if record_blocks {
                    let hash_b64 = BASE64_STANDARD.encode(algorithm.hash_bytes(chunk));
                    blocks.push(super::block_map::BlockRecord {
                        hash: hash_b64,
                        size: None,
                    });
                }
            }
        }

        let data_end = self.file.stream_position()?;
        ensure!(
            data_end <= self.max_zip32_bytes,
            "MSIX ZIP32 4 GiB limit ({} bytes) exceeded while writing `{name}` (archive offset {} bytes). \
             Split large media/assets into external MSIX asset bundles or optional packages.",
            self.max_zip32_bytes,
            data_end
        );
        ensure!(
            total_uncompressed <= self.max_zip32_bytes,
            "MSIX ZIP32 4 GiB limit ({} bytes) exceeded by entry `{name}` ({} uncompressed bytes). \
             Split large media/assets into external MSIX asset bundles or optional packages.",
            self.max_zip32_bytes,
            total_uncompressed
        );
        let crc32 = crc_hasher.sum();
        let compressed_size = u32::try_from(data_end - data_start)
            .context("MSIX entry compressed payload exceeds ZIP32 limits")?;
        let uncompressed_size = u32::try_from(total_uncompressed)
            .context("MSIX entry uncompressed size exceeds ZIP32 limits")?;

        // Patch CRC32, compressed_size, and uncompressed_size in the Local File Header (offset +14)
        self.file
            .seek(SeekFrom::Start(local_header_offset_u64 + 14))?;
        self.file.write_u32::<LittleEndian>(crc32)?;
        self.file.write_u32::<LittleEndian>(compressed_size)?;
        self.file.write_u32::<LittleEndian>(uncompressed_size)?;
        self.file.seek(SeekFrom::Start(data_end))?;

        self.seen_names_lower.insert(entry_key);
        self.records.push(CentralDirRecord {
            name: name.to_string(),
            method,
            crc32,
            compressed_size,
            uncompressed_size,
            local_header_offset,
        });

        Ok((total_uncompressed, 30 + u32::from(name_len), blocks))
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

    /// Computes (`AXPC`, `AXCD`) SHA-256 digests per Microsoft APPX/MSIX SIP specification.
    #[allow(dead_code)]
    pub fn compute_axpc_axcd(&mut self) -> Result<([u8; 32], [u8; 32])> {
        let (axpc, axcd) =
            self.compute_axpc_axcd_with_algorithm(super::block_map::MsixDigestAlgorithm::Sha256)?;
        let mut p = [0u8; 32];
        let mut c = [0u8; 32];
        p.copy_from_slice(&axpc);
        c.copy_from_slice(&axcd);
        Ok((p, c))
    }

    /// Computes (`AXPC`, `AXCD`) digests using `algorithm` (`Sha256` or `Sha384`):
    /// - `AXPC`: digest of all Local File Headers + Payloads (`0 .. cd_start`).
    /// - `AXCD`: digest of the pre-signature Central Directory entries concatenated with
    ///   the 22-byte pre-signature EOCD record, matching Windows `AppxSip.dll`.
    ///
    /// Restores the file cursor to `cd_start` so `AppxSignature.p7x` can be appended directly.
    pub fn compute_axpc_axcd_with_algorithm(
        &mut self,
        algorithm: super::block_map::MsixDigestAlgorithm,
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        use sha2::{Digest, Sha256, Sha384};
        use std::io::{Read, SeekFrom};

        // Flush buffered writes before reading back the underlying File directly.
        self.file.flush()?;
        let cd_bytes = self.serialize_central_directory()?;
        let inner = self.file.get_mut();
        let payload_end = inner.stream_position()?;

        inner.seek(SeekFrom::Start(0))?;
        let cd_start = u32::try_from(payload_end)
            .context("MSIX central directory offset exceeds ZIP32 limits")?;
        let cd_size = u32::try_from(cd_bytes.len())
            .context("MSIX central directory size exceeds ZIP32 limits")?;
        let entry_count =
            u16::try_from(self.records.len()).context("MSIX entry count exceeds ZIP32 limits")?;
        let pre_sig_eocd = serialize_eocd(entry_count, cd_size, cd_start)?;

        let (axpc, axcd) = match algorithm {
            super::block_map::MsixDigestAlgorithm::Sha256 => {
                let mut hasher = Sha256::new();
                let mut reader = (&mut *inner).take(payload_end);
                std::io::copy(&mut reader, &mut hasher)?;
                let axpc = hasher.finalize_reset().to_vec();
                hasher.update(&cd_bytes);
                hasher.update(pre_sig_eocd);
                let axcd = hasher.finalize().to_vec();
                (axpc, axcd)
            }
            super::block_map::MsixDigestAlgorithm::Sha384 => {
                let mut hasher = Sha384::new();
                let mut reader = (&mut *inner).take(payload_end);
                std::io::copy(&mut reader, &mut hasher)?;
                let axpc = hasher.finalize_reset().to_vec();
                hasher.update(&cd_bytes);
                hasher.update(pre_sig_eocd);
                let axcd = hasher.finalize().to_vec();
                (axpc, axcd)
            }
        };

        inner.seek(SeekFrom::Start(payload_end))?;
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

        let eocd = serialize_eocd(entry_count, cd_size, cd_start)?;
        self.file.write_all(&eocd)?;
        self.file.flush()?;

        self.file
            .into_inner()
            .map_err(|err| err.into_error())
            .context("Failed finalizing buffered MSIX ZIP writer")
    }
}

fn serialize_eocd(entry_count: u16, cd_size: u32, cd_start: u32) -> Result<[u8; 22]> {
    let mut buf = [0u8; 22];
    let mut cursor = std::io::Cursor::new(&mut buf[..]);
    cursor.write_u32::<LittleEndian>(EOCD_SIGNATURE)?;
    cursor.write_u16::<LittleEndian>(0)?;
    cursor.write_u16::<LittleEndian>(0)?;
    cursor.write_u16::<LittleEndian>(entry_count)?;
    cursor.write_u16::<LittleEndian>(entry_count)?;
    cursor.write_u32::<LittleEndian>(cd_size)?;
    cursor.write_u32::<LittleEndian>(cd_start)?;
    cursor.write_u16::<LittleEndian>(0)?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::package::block_map::MsixDigestAlgorithm;
    use std::io::{Cursor, Read};

    #[test]
    fn rejects_duplicate_and_case_colliding_entries_without_corrupting_archive() {
        let dir = tempfile::tempdir().expect("tempdir");
        let zip_path = dir.path().join("dup_guard.zip");
        let mut writer = MsixZipWriter::create(&zip_path).expect("create writer");

        let payload = b"hello msix";
        let mut crc = flate2::Crc::new();
        crc.update(payload);
        writer
            .write_raw_entry(
                "Assets/Logo.png",
                ZIP_METHOD_STORED,
                crc.sum(),
                payload.len() as u32,
                payload,
            )
            .expect("first entry succeeds");

        // Exact duplicate via write_raw_entry
        let err = writer
            .write_raw_entry(
                "Assets/Logo.png",
                ZIP_METHOD_STORED,
                crc.sum(),
                payload.len() as u32,
                payload,
            )
            .expect_err("exact duplicate must be rejected");
        assert!(
            err.to_string().contains("Duplicate MSIX ZIP entry"),
            "unexpected error: {err}"
        );

        // Case-insensitive + backslash + leading `./` duplicates via write_streamed_entry
        for colliding in ["assets/logo.png", "Assets\\Logo.png", "./ASSETS/LOGO.PNG"] {
            let mut cursor = Cursor::new(b"other bytes");
            let err = writer
                .write_streamed_entry(
                    colliding,
                    &mut cursor,
                    true,
                    MsixDigestAlgorithm::Sha256,
                    true,
                )
                .expect_err("normalized/case-colliding duplicate must be rejected");
            assert!(
                err.to_string().contains("Duplicate MSIX ZIP entry"),
                "unexpected error for `{colliding}`: {err}"
            );
        }

        // Distinct entry still succeeds and archive finalizes cleanly
        let mut second = Cursor::new(b"second payload");
        writer
            .write_streamed_entry(
                "Assets/Other.txt",
                &mut second,
                true,
                MsixDigestAlgorithm::Sha256,
                true,
            )
            .expect("distinct entry succeeds");

        writer.finish_into_file().expect("finish zip");

        let file = File::open(&zip_path).expect("open zip");
        let mut archive = zip::ZipArchive::new(file).expect("valid zip archive");
        assert_eq!(archive.len(), 2);

        let mut buf = Vec::new();
        archive
            .by_name("Assets/Logo.png")
            .expect("first entry readable")
            .read_to_end(&mut buf)
            .expect("read first entry");
        assert_eq!(buf, payload);

        buf.clear();
        archive
            .by_name("Assets/Other.txt")
            .expect("second entry readable")
            .read_to_end(&mut buf)
            .expect("read second entry");
        assert_eq!(buf, b"second payload");
    }

    #[test]
    fn rejects_entry_count_exceeding_zip32_limit_before_writing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let zip_path = dir.path().join("entry_limit.zip");
        let mut writer = MsixZipWriter::create(&zip_path).expect("create writer");
        writer.set_zip32_limits_for_test(1024 * 1024, 2);

        let payload = b"ok";
        let mut crc = flate2::Crc::new();
        crc.update(payload);
        writer
            .write_raw_entry(
                "one.txt",
                ZIP_METHOD_STORED,
                crc.sum(),
                payload.len() as u32,
                payload,
            )
            .expect("first entry succeeds");
        let mut second = Cursor::new(b"two");
        writer
            .write_streamed_entry(
                "two.txt",
                &mut second,
                false,
                MsixDigestAlgorithm::Sha256,
                true,
            )
            .expect("second entry succeeds");

        let pos_before = writer.file.stream_position().expect("stream position");

        // Third entry via write_raw_entry must be rejected upfront.
        let err = writer
            .write_raw_entry(
                "three.txt",
                ZIP_METHOD_STORED,
                crc.sum(),
                payload.len() as u32,
                payload,
            )
            .expect_err("third raw entry must violate entry-count limit");
        assert!(
            err.to_string().contains("MSIX ZIP32 entry-count limit"),
            "unexpected error: {err}"
        );
        assert_eq!(
            writer.file.stream_position().expect("stream position"),
            pos_before,
            "rejected raw entry must not write bytes or advance the archive cursor"
        );
        assert!(
            !writer.seen_names_lower.contains("three.txt"),
            "rejected entry name must not be inserted into the written-name set"
        );

        // Third entry via write_streamed_entry must likewise be rejected upfront.
        let mut third = Cursor::new(b"three");
        let err = writer
            .write_streamed_entry(
                "three_stream.txt",
                &mut third,
                false,
                MsixDigestAlgorithm::Sha256,
                true,
            )
            .expect_err("third streamed entry must violate entry-count limit");
        assert!(
            err.to_string().contains("MSIX ZIP32 entry-count limit"),
            "unexpected error: {err}"
        );
        assert_eq!(
            writer.file.stream_position().expect("stream position"),
            pos_before,
            "rejected streamed entry must not write bytes or advance the archive cursor"
        );
        assert!(
            !writer.seen_names_lower.contains("three_stream.txt"),
            "rejected streamed entry name must not be inserted into the written-name set"
        );

        // Rejected entries did not corrupt the archive: it finalizes cleanly with 2 entries.
        writer
            .finish_into_file()
            .expect("finish zip after rejected entries");

        let file = File::open(&zip_path).expect("open zip");
        let mut archive = zip::ZipArchive::new(file).expect("valid zip archive");
        assert_eq!(archive.len(), 2);

        let mut buf = String::new();
        archive
            .by_name("one.txt")
            .expect("first entry readable")
            .read_to_string(&mut buf)
            .expect("read first entry");
        assert_eq!(buf, "ok");
        buf.clear();
        archive
            .by_name("two.txt")
            .expect("second entry readable")
            .read_to_string(&mut buf)
            .expect("read second entry");
        assert_eq!(buf, "two");
    }

    #[test]
    fn rejects_payload_exceeding_zip32_byte_limit_before_writing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let zip_path = dir.path().join("byte_limit.zip");
        let mut writer = MsixZipWriter::create(&zip_path).expect("create writer");
        writer.set_zip32_limits_for_test(128, 100);

        let payload = vec![0x5Au8; 200];
        let pos_before = writer.file.stream_position().expect("stream position");
        let mut crc = flate2::Crc::new();
        crc.update(&payload);
        let err = writer
            .write_raw_entry(
                "elephant.bin",
                ZIP_METHOD_STORED,
                crc.sum(),
                payload.len() as u32,
                &payload,
            )
            .expect_err("200-byte payload must violate the configured ZIP32 limit");
        assert!(
            err.to_string().contains("MSIX ZIP32 4 GiB limit"),
            "unexpected error: {err}"
        );
        assert_eq!(
            writer.file.stream_position().expect("stream position"),
            pos_before,
            "rejected raw entry must not write bytes or advance the archive cursor"
        );

        // Streamed entries (unknown payload length upfront) must enforce the 4 GiB bound
        // after streaming as well.
        let streamed_path = dir.path().join("byte_limit_streamed.zip");
        let mut streamed_writer = MsixZipWriter::create(&streamed_path).expect("create writer");
        streamed_writer.set_zip32_limits_for_test(128, 100);
        let mut cursor = Cursor::new(vec![0x5Au8; 200]);
        let err = streamed_writer
            .write_streamed_entry(
                "elephant_stream.bin",
                &mut cursor,
                false,
                MsixDigestAlgorithm::Sha256,
                true,
            )
            .expect_err("streamed 200-byte payload must violate the configured ZIP32 limit");
        assert!(
            err.to_string().contains("MSIX ZIP32 4 GiB limit"),
            "unexpected error: {err}"
        );
    }
}
