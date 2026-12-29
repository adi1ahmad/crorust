use anyhow::{ensure, Context, Result};
use std::collections::HashSet;
use std::fs::File;
use std::io::{BufWriter, Seek, Write};
use std::path::Path;

const LFH_SIGNATURE: u32 = 0x0403_4b50;
const CDH_SIGNATURE: u32 = 0x0201_4b50;
const EOCD_SIGNATURE: u32 = 0x0605_4b50;
const ZIP64_EOCD_SIGNATURE: u32 = 0x0606_4b50;
const ZIP64_EOCD_LOCATOR_SIGNATURE: u32 = 0x0706_4b50;

const ZIP_VERSION_NEEDED_STANDARD: u16 = 20; // ZIP 2.0
/// ZIP 4.5 (`0x002d`), required by Windows `AppxSip.dll` on Central Directory Headers
/// (especially `AppxSignature.p7x`) and the ZIP64 EOCD Record.
const ZIP_VERSION_MADE_BY_ZIP64: u16 = 45;
const ZIP64_EOCD_RECORD_SIZE: u64 = 44; // 56-byte record minus 12-byte signature+size prefix
const ZIP64_EOCD_TAIL_LEN: usize = 98; // 56 (ZIP64 EOCD) + 20 (ZIP64 Locator) + 22 (EOCD)

pub const ZIP_METHOD_STORED: u16 = 0;
pub const ZIP_METHOD_DEFLATED: u16 = 8;

/// Maximum single-entry or archive byte offset representable in 32-bit LFH/CDH fields
/// (without per-entry ZIP64 extra fields, keeping `LfhSize` strictly `30 + name.len()`).
pub const MSIX_ZIP32_MAX_BYTES: u64 = u32::MAX as u64;
/// Maximum entry count enforced before emitting the archive.
pub const MSIX_ZIP32_MAX_ENTRIES: usize = u16::MAX as usize;

/// Threshold above which `write_streamed_entry_with_len` spills to disk and
/// falls back to the buffered AXPC re-read instead of buffering in RAM.
const SMALL_STREAMED_ENTRY_THRESHOLD: usize = 4 * 1024 * 1024;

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
/// and supports writing pre-deflated `Z_FULL_FLUSH` 64 KiB block streams required by
/// Windows `AppxBlockMap.xml`.
pub struct MsixZipWriter {
    file: BufWriter<File>,
    records: Vec<CentralDirRecord>,
    seen_names_lower: HashSet<String>,
    max_zip32_bytes: u64,
    max_zip32_entries: usize,
    axpc_sha256: sha2::Sha256,
    axpc_sha384: Option<sha2::Sha384>,
    axpc_dirty: bool,
}

impl MsixZipWriter {
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn create(path: &Path) -> Result<Self> {
        Self::create_with_algorithm(path, super::block_map::MsixDigestAlgorithm::Sha256)
    }

    pub fn create_with_algorithm(
        path: &Path,
        digest_alg: super::block_map::MsixDigestAlgorithm,
    ) -> Result<Self> {
        use sha2::Digest;

        let file = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)
            .with_context(|| format!("Failed creating MSIX ZIP at {}", path.display()))?;
        let axpc_sha384 =
            (digest_alg == super::block_map::MsixDigestAlgorithm::Sha384).then(sha2::Sha384::new);
        Ok(Self {
            file: BufWriter::with_capacity(super::block_map::BLOCK_SIZE, file),
            records: Vec::new(),
            seen_names_lower: HashSet::new(),
            max_zip32_bytes: MSIX_ZIP32_MAX_BYTES,
            max_zip32_entries: MSIX_ZIP32_MAX_ENTRIES,
            axpc_sha256: sha2::Sha256::new(),
            axpc_sha384,
            axpc_dirty: false,
        })
    }

    #[inline]
    fn update_axpc_hashers(&mut self, data: &[u8]) {
        if !self.axpc_dirty {
            use sha2::Digest;
            self.axpc_sha256.update(data);
            if let Some(sha384) = &mut self.axpc_sha384 {
                sha384.update(data);
            }
        }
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
        normalized_name: &str,
        known_payload_bytes: Option<u64>,
        compress: bool,
    ) -> Result<u64> {
        ensure!(
            self.records.len() < self.max_zip32_entries,
            "MSIX ZIP32 entry-count limit ({}) exceeded before adding `{normalized_name}`. \
             Individual MSIX entries use 32-bit LFH/CDH headers without per-entry ZIP64 extra \
             fields so AppxBlockMap LfhSize stays deterministic; split large asset trees into \
             external MSIX optional packages or resource bundles.",
            self.max_zip32_entries
        );
        let pos = self.file.stream_position()?;
        let lfh_bytes = 30u64
            .checked_add(normalized_name.len() as u64)
            .context("MSIX ZIP32 LFH length overflow")?;
        let header_end = pos
            .checked_add(lfh_bytes)
            .context("MSIX ZIP32 archive offset overflow")?;
        ensure!(
            pos <= self.max_zip32_bytes && header_end <= self.max_zip32_bytes,
            "MSIX ZIP32 4 GiB limit ({} bytes) exceeded before adding `{normalized_name}` (header end {} bytes). \
             Split large media/assets into external MSIX asset bundles or optional packages.",
            self.max_zip32_bytes,
            header_end
        );
        if let Some(len) = known_payload_bytes {
            if compress {
                // Uncompressed input itself must fit in ZIP32's 32-bit uncompressed_size field;
                // streaming writes enforce the actual compressed archive size <= max_zip32_bytes.
                ensure!(
                    len <= self.max_zip32_bytes,
                    "MSIX ZIP32 4 GiB limit ({} bytes) exceeded before adding `{normalized_name}` ({len} uncompressed bytes). \
                     Split large media/assets into external MSIX asset bundles or optional packages.",
                    self.max_zip32_bytes
                );
            } else {
                let projected = header_end
                    .checked_add(len)
                    .context("MSIX ZIP32 projected archive offset overflow")?;
                ensure!(
                    projected <= self.max_zip32_bytes,
                    "MSIX ZIP32 4 GiB limit ({} bytes) exceeded before adding `{normalized_name}` (projected {} bytes). \
                     Split large media/assets into external MSIX asset bundles or optional packages.",
                    self.max_zip32_bytes,
                    projected
                );
            }
        }
        Ok(pos)
    }

    /// Normalizes a ZIP entry path and ensures it does not collide (case-insensitively,
    /// matching Windows/MSIX packaging semantics) with any previously written entry.
    fn check_unique_entry_key(&self, name: &str) -> Result<(String, String)> {
        let slash_name = name.replace('\\', "/");
        let normalized = crorust_common::normalize_zip_entry_path(Path::new(&slash_name))?;
        let key = normalized.to_ascii_lowercase();
        ensure!(
            !self.seen_names_lower.contains(&key),
            "Duplicate MSIX ZIP entry `{name}` (conflicts with existing entry `{normalized}`)"
        );
        Ok((normalized, key))
    }

    pub fn contains_entry(&self, name: &str) -> bool {
        let slash_name = name.replace('\\', "/");
        if let Ok(normalized) = crorust_common::normalize_zip_entry_path(Path::new(&slash_name)) {
            self.seen_names_lower
                .contains(&normalized.to_ascii_lowercase())
        } else {
            false
        }
    }

    /// Writes a pre-encoded entry (either raw Deflate with `Z_FULL_FLUSH` or Stored)
    /// and returns the exact `LfhSize` (`30 + name.len()`).
    pub fn write_raw_entry(
        &mut self,
        name: &str,
        method: u16,
        crc32: u32,
        uncompressed_size: u32,
        payload: &[u8],
    ) -> Result<u32> {
        let (normalized_name, entry_key) = self.check_unique_entry_key(name)?;
        let pos =
            self.preflight_zip32_entry(&normalized_name, Some(payload.len() as u64), false)?;
        let local_header_offset =
            u32::try_from(pos).context("MSIX entry offset exceeds ZIP32 limits")?;
        let name_bytes = normalized_name.as_bytes();
        let name_len =
            u16::try_from(name_bytes.len()).context("MSIX entry filename exceeds ZIP32 limits")?;
        let compressed_size =
            u32::try_from(payload.len()).context("MSIX entry payload exceeds ZIP32 limits")?;

        // Local File Header (30 bytes + filename, 0 extra bytes)
        let lfh = serialize_local_file_header(
            method,
            crc32,
            compressed_size,
            uncompressed_size,
            name_len,
        )?;
        self.update_axpc_hashers(&lfh);
        self.update_axpc_hashers(name_bytes);
        self.update_axpc_hashers(payload);

        self.file.write_all(&lfh)?;
        self.file.write_all(name_bytes)?;
        self.file.write_all(payload)?;

        self.seen_names_lower.insert(entry_key);
        self.records.push(CentralDirRecord {
            name: normalized_name,
            method,
            crc32,
            compressed_size,
            uncompressed_size,
            local_header_offset,
        });

        Ok(30 + u32::from(name_len))
    }

    fn ensure_zip32_bounds_for_limit(
        max_zip32_bytes: u64,
        name: &str,
        archive_pos: u64,
        total_uncompressed: u64,
    ) -> Result<()> {
        ensure!(
            archive_pos <= max_zip32_bytes,
            "MSIX ZIP32 4 GiB limit ({} bytes) exceeded while writing `{name}` (archive offset {} bytes). \
             Split large media/assets into external MSIX asset bundles or optional packages.",
            max_zip32_bytes,
            archive_pos
        );
        ensure!(
            total_uncompressed <= max_zip32_bytes,
            "MSIX ZIP32 4 GiB limit ({} bytes) exceeded by entry `{name}` ({} uncompressed bytes). \
             Split large media/assets into external MSIX asset bundles or optional packages.",
            max_zip32_bytes,
            total_uncompressed
        );
        Ok(())
    }

    fn ensure_zip32_bounds(
        &self,
        name: &str,
        archive_pos: u64,
        total_uncompressed: u64,
    ) -> Result<()> {
        Self::ensure_zip32_bounds_for_limit(
            self.max_zip32_bytes,
            name,
            archive_pos,
            total_uncompressed,
        )
    }

    /// Streams an entry directly from `reader` into the MSIX ZIP in 64 KiB chunks,
    /// computing CRC32, block hashes, and optional `Z_FULL_FLUSH` deflation on the fly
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
        self.write_streamed_entry_with_len(name, reader, None, compress, algorithm, record_blocks)
    }

    /// Like [`Self::write_streamed_entry`], but accepts an optional `known_len` so
    /// [`Self::preflight_zip32_entry`] can reject oversized inputs before streaming begins.
    pub fn write_streamed_entry_with_len<R: std::io::Read>(
        &mut self,
        name: &str,
        reader: &mut R,
        known_len: Option<u64>,
        compress: bool,
        algorithm: super::block_map::MsixDigestAlgorithm,
        record_blocks: bool,
    ) -> Result<(u64, u32, Vec<super::block_map::BlockRecord>)> {
        use base64::prelude::*;
        use std::io::SeekFrom;

        let (normalized_name, entry_key) = self.check_unique_entry_key(name)?;
        let local_header_offset_u64 =
            self.preflight_zip32_entry(&normalized_name, known_len, compress)?;
        let local_header_offset = u32::try_from(local_header_offset_u64)
            .context("MSIX entry offset exceeds ZIP32 limits")?;
        let name_bytes = normalized_name.as_bytes();
        let name_len =
            u16::try_from(name_bytes.len()).context("MSIX entry filename exceeds ZIP32 limits")?;
        let mut method = if compress {
            ZIP_METHOD_DEFLATED
        } else {
            ZIP_METHOD_STORED
        };

        let lfh_total_len = 30u64 + name_bytes.len() as u64;
        let max_zip32_bytes = self.max_zip32_bytes;
        let mut small_buf: Vec<u8> = Vec::new();
        let mut spilled_to_disk = false;
        let mut current_pos: u64 = 0;

        let mut emit_chunk = |slice: &[u8], total_uncompressed_so_far: u64| -> Result<()> {
            if !spilled_to_disk {
                let projected_pos = local_header_offset_u64
                    + lfh_total_len
                    + (small_buf.len() + slice.len()) as u64;
                Self::ensure_zip32_bounds_for_limit(
                    max_zip32_bytes,
                    name,
                    projected_pos,
                    total_uncompressed_so_far,
                )?;
                if small_buf.len() + slice.len() <= SMALL_STREAMED_ENTRY_THRESHOLD {
                    small_buf.extend_from_slice(slice);
                    return Ok(());
                }

                // Entry exceeded 4 MiB: flush placeholder LFH + buffered bytes to disk,
                // free the buffer, and stream remaining chunks directly.
                spilled_to_disk = true;
                self.axpc_dirty = true;
                let placeholder_lfh = serialize_local_file_header(method, 0, 0, 0, name_len)?;
                self.file.write_all(&placeholder_lfh)?;
                self.file.write_all(name_bytes)?;
                self.file.write_all(&small_buf)?;
                current_pos = local_header_offset_u64 + lfh_total_len + small_buf.len() as u64;
                small_buf.clear();
                small_buf.shrink_to_fit();
            }

            let next_pos = current_pos
                .checked_add(slice.len() as u64)
                .context("MSIX ZIP32 archive offset overflow")?;
            Self::ensure_zip32_bounds_for_limit(
                max_zip32_bytes,
                name,
                next_pos,
                total_uncompressed_so_far,
            )?;
            self.file.write_all(slice)?;
            current_pos = next_pos;
            Ok(())
        };

        let (crc32, total_uncompressed, blocks) = if compress {
            let (crc32, total_uncompressed, blocks) =
                super::block_map::stream_deflate_blocks_full_flush(
                    reader,
                    algorithm,
                    record_blocks,
                    emit_chunk,
                )?;
            if total_uncompressed == 0 {
                // Per Microsoft MakeAppx/MSIX rules, 0-byte files must be STORED (comp=0)
                // rather than deflated (comp=2) so AppxBlockMap.xml's 0-block entry matches.
                method = ZIP_METHOD_STORED;
                small_buf.clear();
            }
            (crc32, total_uncompressed, blocks)
        } else {
            let mut crc_hasher = flate2::Crc::new();
            let mut total_uncompressed: u64 = 0;
            let mut blocks = Vec::new();
            let mut read_buf = vec![0u8; super::block_map::BLOCK_SIZE];
            loop {
                let filled = super::block_map::read_full_chunk(reader, &mut read_buf)?;
                if filled == 0 {
                    break;
                }
                let chunk = &read_buf[..filled];
                crc_hasher.update(chunk);
                total_uncompressed += filled as u64;
                emit_chunk(chunk, total_uncompressed)?;
                if record_blocks {
                    let hash_b64 = BASE64_STANDARD.encode(algorithm.hash_bytes(chunk));
                    blocks.push(super::block_map::BlockRecord {
                        hash: hash_b64,
                        size: None,
                    });
                }
            }
            (crc_hasher.sum(), total_uncompressed, blocks)
        };

        let (compressed_size, uncompressed_size) = if !spilled_to_disk {
            let compressed_size = u32::try_from(small_buf.len())
                .context("MSIX entry compressed payload exceeds ZIP32 limits")?;
            let uncompressed_size = u32::try_from(total_uncompressed)
                .context("MSIX entry uncompressed size exceeds ZIP32 limits")?;
            let final_end = local_header_offset_u64 + lfh_total_len + small_buf.len() as u64;
            self.ensure_zip32_bounds(name, final_end, total_uncompressed)?;

            let lfh = serialize_local_file_header(
                method,
                crc32,
                compressed_size,
                uncompressed_size,
                name_len,
            )?;
            self.update_axpc_hashers(&lfh);
            self.update_axpc_hashers(name_bytes);
            self.update_axpc_hashers(&small_buf);

            self.file.write_all(&lfh)?;
            self.file.write_all(name_bytes)?;
            self.file.write_all(&small_buf)?;
            (compressed_size, uncompressed_size)
        } else {
            self.axpc_dirty = true;
            let data_start = local_header_offset_u64 + lfh_total_len;
            let data_end = current_pos;
            self.ensure_zip32_bounds(name, data_end, total_uncompressed)?;
            let compressed_size = u32::try_from(data_end - data_start)
                .context("MSIX entry compressed payload exceeds ZIP32 limits")?;
            let uncompressed_size = u32::try_from(total_uncompressed)
                .context("MSIX entry uncompressed size exceeds ZIP32 limits")?;

            // Patch CRC32, compressed_size, and uncompressed_size in the Local File Header (offset +14)
            self.file
                .seek(SeekFrom::Start(local_header_offset_u64 + 14))?;
            self.file.write_all(&crc32.to_le_bytes())?;
            self.file.write_all(&compressed_size.to_le_bytes())?;
            self.file.write_all(&uncompressed_size.to_le_bytes())?;
            self.file.seek(SeekFrom::Start(data_end))?;
            (compressed_size, uncompressed_size)
        };

        self.seen_names_lower.insert(entry_key);
        self.records.push(CentralDirRecord {
            name: normalized_name,
            method,
            crc32,
            compressed_size,
            uncompressed_size,
            local_header_offset,
        });

        Ok((total_uncompressed, 30 + u32::from(name_len), blocks))
    }

    /// Serializes the current Central Directory entries (strictly excluding EOCD).
    ///
    /// Uses `version_made_by = 45` (`0x002d`, ZIP 4.5) uniformly across all entries to match
    /// Microsoft `MakeAppx.exe` / `signtool.exe` and satisfy Windows `AppxSip.dll`.
    pub fn serialize_central_directory(&self) -> Result<Vec<u8>> {
        let mut buf = Vec::new();
        for rec in &self.records {
            let name_bytes = rec.name.as_bytes();
            let name_len = u16::try_from(name_bytes.len())
                .context("MSIX entry filename exceeds ZIP32 limits")?;
            buf.extend_from_slice(&CDH_SIGNATURE.to_le_bytes());
            buf.extend_from_slice(&ZIP_VERSION_MADE_BY_ZIP64.to_le_bytes());
            buf.extend_from_slice(&ZIP_VERSION_NEEDED_STANDARD.to_le_bytes());
            buf.extend_from_slice(&0x0800u16.to_le_bytes());
            buf.extend_from_slice(&rec.method.to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(&0x0021u16.to_le_bytes());
            buf.extend_from_slice(&rec.crc32.to_le_bytes());
            buf.extend_from_slice(&rec.compressed_size.to_le_bytes());
            buf.extend_from_slice(&rec.uncompressed_size.to_le_bytes());
            buf.extend_from_slice(&name_len.to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&rec.local_header_offset.to_le_bytes());
            buf.extend_from_slice(name_bytes);
        }
        Ok(buf)
    }

    /// Computes (`AXPC`, `AXCD`) digests using `algorithm` (`Sha256` or `Sha384`):
    /// - `AXPC`: digest of all Local File Headers + Payloads (`0 .. sig_lfh_offset`).
    /// - `AXCD`: digest of the pre-signature Central Directory entries concatenated with
    ///   the 98-byte pre-signature ZIP64 EOCD tail (56-byte ZIP64 EOCD Record + 20-byte
    ///   ZIP64 EOCD Locator + 22-byte sentinel EOCD), matching Windows `AppxSip.dll`.
    ///
    /// Restores the file cursor to `payload_end` so `AppxSignature.p7x` can be appended directly.
    pub fn compute_axpc_axcd_with_algorithm(
        &mut self,
        algorithm: super::block_map::MsixDigestAlgorithm,
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        use sha2::{Digest, Sha256, Sha384};
        use std::io::{BufReader, Read, SeekFrom};

        let cd_bytes = self.serialize_central_directory()?;
        let cd_size = cd_bytes.len() as u64;
        let entry_count = self.records.len() as u64;

        let needs_reread = self.axpc_dirty
            || (algorithm == super::block_map::MsixDigestAlgorithm::Sha384
                && self.axpc_sha384.is_none());
        let axpc = if !needs_reread {
            match algorithm {
                super::block_map::MsixDigestAlgorithm::Sha256 => {
                    self.axpc_sha256.clone().finalize().to_vec()
                }
                super::block_map::MsixDigestAlgorithm::Sha384 => self
                    .axpc_sha384
                    .as_ref()
                    .context("SHA-384 AXPC hasher missing")?
                    .clone()
                    .finalize()
                    .to_vec(),
            }
        } else {
            // Flush buffered writes before reading back the underlying File directly.
            // Feed SHA-256 (always needed for final package digest) and SHA-384 only when
            // requested so `axpc_dirty` clears without redundant hashing on SHA-256 builds.
            self.file.flush()?;
            {
                let inner = self.file.get_mut();
                let payload_end = inner.stream_position()?;
                inner.seek(SeekFrom::Start(0))?;
                let mut reader =
                    BufReader::with_capacity(128 * 1024, (&mut *inner).take(payload_end));
                let mut sha256 = Sha256::new();
                let mut sha384 =
                    (algorithm == super::block_map::MsixDigestAlgorithm::Sha384).then(Sha384::new);
                let mut buf = [0u8; 64 * 1024];
                loop {
                    let n = std::io::Read::read(&mut reader, &mut buf)?;
                    if n == 0 {
                        break;
                    }
                    sha256.update(&buf[..n]);
                    if let Some(h384) = &mut sha384 {
                        h384.update(&buf[..n]);
                    }
                }
                inner.seek(SeekFrom::Start(payload_end))?;
                self.axpc_sha256 = sha256;
                self.axpc_sha384 = sha384;
                self.axpc_dirty = false;
            }
            match algorithm {
                super::block_map::MsixDigestAlgorithm::Sha256 => {
                    self.axpc_sha256.clone().finalize().to_vec()
                }
                super::block_map::MsixDigestAlgorithm::Sha384 => self
                    .axpc_sha384
                    .as_ref()
                    .context("SHA-384 AXPC hasher missing after re-read")?
                    .clone()
                    .finalize()
                    .to_vec(),
            }
        };

        let payload_end = self.file.stream_position()?;
        let pre_sig_tail = serialize_zip64_eocd_tail(entry_count, cd_size, payload_end)?;
        let axcd = match algorithm {
            super::block_map::MsixDigestAlgorithm::Sha256 => {
                let mut hasher = Sha256::new();
                hasher.update(&cd_bytes);
                hasher.update(pre_sig_tail);
                hasher.finalize().to_vec()
            }
            super::block_map::MsixDigestAlgorithm::Sha384 => {
                let mut hasher = Sha384::new();
                hasher.update(&cd_bytes);
                hasher.update(pre_sig_tail);
                hasher.finalize().to_vec()
            }
        };

        Ok((axpc, axcd))
    }

    /// Writes the Central Directory and 98-byte ZIP64 EOCD tail, returning
    /// `(file, sha256_hex, file_size_bytes)`.
    pub fn finish_into_file_with_digest(mut self) -> Result<(File, String, u64)> {
        use sha2::Digest;
        use std::io::{BufReader, SeekFrom};

        let cd_start = self.file.stream_position()?;

        let cd_bytes = self.serialize_central_directory()?;
        self.update_axpc_hashers(&cd_bytes);
        self.file.write_all(&cd_bytes)?;

        let cd_end = self.file.stream_position()?;
        let cd_size = cd_end
            .checked_sub(cd_start)
            .context("MSIX central directory size underflow")?;
        let entry_count = self.records.len() as u64;

        let tail = serialize_zip64_eocd_tail(entry_count, cd_size, cd_start)?;
        self.update_axpc_hashers(&tail);
        self.file.write_all(&tail)?;
        self.file.flush()?;

        let file_size_bytes = cd_end
            .checked_add(tail.len() as u64)
            .context("MSIX archive size overflow")?;

        let mut file = self
            .file
            .into_inner()
            .map_err(|err| err.into_error())
            .context("Failed finalizing buffered MSIX ZIP writer")?;

        let sha256_hex = if !self.axpc_dirty {
            encode_hex_lower(&self.axpc_sha256.finalize())
        } else {
            file.seek(SeekFrom::Start(0))?;
            let mut reader = BufReader::with_capacity(128 * 1024, &mut file);
            let mut hasher = sha2::Sha256::new();
            let mut buf = [0u8; 64 * 1024];
            loop {
                let n = std::io::Read::read(&mut reader, &mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            encode_hex_lower(&hasher.finalize())
        };

        Ok((file, sha256_hex, file_size_bytes))
    }

    /// Writes the Central Directory and 98-byte ZIP64 EOCD tail, returning the underlying `File`.
    #[cfg(test)]
    pub fn finish_into_file(self) -> Result<File> {
        let (file, _, _) = self.finish_into_file_with_digest()?;
        Ok(file)
    }
}

fn serialize_local_file_header(
    method: u16,
    crc32: u32,
    compressed_size: u32,
    uncompressed_size: u32,
    name_len: u16,
) -> Result<[u8; 30]> {
    let mut lfh = [0u8; 30];
    lfh[0..4].copy_from_slice(&LFH_SIGNATURE.to_le_bytes());
    lfh[4..6].copy_from_slice(&20u16.to_le_bytes()); // version needed: 2.0
    lfh[6..8].copy_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 filename flag
    lfh[8..10].copy_from_slice(&method.to_le_bytes());
    lfh[10..12].copy_from_slice(&0u16.to_le_bytes());
    lfh[12..14].copy_from_slice(&0x0021u16.to_le_bytes()); // 1980-01-01
    lfh[14..18].copy_from_slice(&crc32.to_le_bytes());
    lfh[18..22].copy_from_slice(&compressed_size.to_le_bytes());
    lfh[22..26].copy_from_slice(&uncompressed_size.to_le_bytes());
    lfh[26..28].copy_from_slice(&name_len.to_le_bytes());
    lfh[28..30].copy_from_slice(&0u16.to_le_bytes());
    Ok(lfh)
}

pub(crate) fn encode_hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Serializes the 98-byte ZIP64 End of Central Directory tail required by Microsoft
/// `MakeAppx.exe`, `signtool.exe`, and `AppxSip.dll`:
/// - 56-byte ZIP64 EOCD Record (`PK\x06\x06`, `version_made_by = 0x002d`, `version_needed = 0x002d`)
/// - 20-byte ZIP64 EOCD Locator (`PK\x06\x07`, `z64_eocd_offset = cd_start + cd_size`, `total_disks = 1`)
/// - 22-byte EOCD (`PK\x05\x06`) with `0xFFFF` / `0xFFFFFFFF` ZIP64 sentinels.
fn serialize_zip64_eocd_tail(
    entry_count: u64,
    cd_size: u64,
    cd_start: u64,
) -> Result<[u8; ZIP64_EOCD_TAIL_LEN]> {
    let z64_eocd_offset = cd_start
        .checked_add(cd_size)
        .context("MSIX ZIP64 EOCD offset overflow")?;
    let mut buf = [0u8; ZIP64_EOCD_TAIL_LEN];

    // 1. ZIP64 End of Central Directory Record (56 bytes)
    buf[0..4].copy_from_slice(&ZIP64_EOCD_SIGNATURE.to_le_bytes());
    buf[4..12].copy_from_slice(&ZIP64_EOCD_RECORD_SIZE.to_le_bytes());
    buf[12..14].copy_from_slice(&ZIP_VERSION_MADE_BY_ZIP64.to_le_bytes());
    buf[14..16].copy_from_slice(&ZIP_VERSION_MADE_BY_ZIP64.to_le_bytes());
    buf[16..20].copy_from_slice(&0u32.to_le_bytes());
    buf[20..24].copy_from_slice(&0u32.to_le_bytes());
    buf[24..32].copy_from_slice(&entry_count.to_le_bytes());
    buf[32..40].copy_from_slice(&entry_count.to_le_bytes());
    buf[40..48].copy_from_slice(&cd_size.to_le_bytes());
    buf[48..56].copy_from_slice(&cd_start.to_le_bytes());

    // 2. ZIP64 End of Central Directory Locator (20 bytes)
    buf[56..60].copy_from_slice(&ZIP64_EOCD_LOCATOR_SIGNATURE.to_le_bytes());
    buf[60..64].copy_from_slice(&0u32.to_le_bytes());
    buf[64..72].copy_from_slice(&z64_eocd_offset.to_le_bytes());
    buf[72..76].copy_from_slice(&1u32.to_le_bytes());

    // 3. End of Central Directory Record (22 bytes, ZIP64 sentinels)
    buf[76..80].copy_from_slice(&EOCD_SIGNATURE.to_le_bytes());
    buf[80..82].copy_from_slice(&0u16.to_le_bytes());
    buf[82..84].copy_from_slice(&0u16.to_le_bytes());
    buf[84..86].copy_from_slice(&u16::MAX.to_le_bytes());
    buf[86..88].copy_from_slice(&u16::MAX.to_le_bytes());
    buf[88..92].copy_from_slice(&u32::MAX.to_le_bytes());
    buf[92..96].copy_from_slice(&u32::MAX.to_le_bytes());
    buf[96..98].copy_from_slice(&0u16.to_le_bytes());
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

    #[test]
    fn test_write_streamed_entry_aborts_mid_stream_on_zip32_limit() {
        struct CountingReader {
            remaining: usize,
            bytes_read: usize,
        }

        impl std::io::Read for CountingReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.remaining == 0 {
                    return Ok(0);
                }
                let n = buf.len().min(self.remaining);
                // Mix bytes so deflate doesn't shrink 1 MiB to a few bytes.
                for (i, b) in buf[..n].iter_mut().enumerate() {
                    *b = ((self.bytes_read + i).wrapping_mul(31) ^ (i >> 3)) as u8;
                }
                self.remaining -= n;
                self.bytes_read += n;
                Ok(n)
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let limit = 256 * 1024u64;
        let total_stream = 1024 * 1024usize;

        for compress in [false, true] {
            let path = dir.path().join(format!("mid_abort_{compress}.zip"));
            let mut writer = MsixZipWriter::create(&path).expect("create writer");
            writer.set_zip32_limits_for_test(limit, 128);

            let mut reader = CountingReader {
                remaining: total_stream,
                bytes_read: 0,
            };
            let err = writer
                .write_streamed_entry_with_len(
                    "large.bin",
                    &mut reader,
                    None,
                    compress,
                    MsixDigestAlgorithm::Sha256,
                    true,
                )
                .expect_err("stream exceeding 256 KiB limit must fail");
            assert!(
                err.to_string().contains("MSIX ZIP32 4 GiB limit"),
                "unexpected error: {err}"
            );
            assert!(
                reader.bytes_read < total_stream,
                "expected mid-stream abort before consuming all {total_stream} bytes, but read {} bytes (compress={compress})",
                reader.bytes_read
            );
        }

        // Verify known_len triggers immediate preflight failure without reading any bytes.
        let path = dir.path().join("preflight_known_len.zip");
        let mut writer = MsixZipWriter::create(&path).expect("create writer");
        writer.set_zip32_limits_for_test(limit, 128);
        let mut reader = CountingReader {
            remaining: total_stream,
            bytes_read: 0,
        };
        let err = writer
            .write_streamed_entry_with_len(
                "known_large.bin",
                &mut reader,
                Some(limit + 1),
                false,
                MsixDigestAlgorithm::Sha256,
                false,
            )
            .expect_err("known_len exceeding limit must fail in preflight");
        assert!(err.to_string().contains("MSIX ZIP32 4 GiB limit"));
        assert_eq!(reader.bytes_read, 0);
    }

    #[test]
    fn rolling_axpc_and_final_digest_match_streaming_file_hash() {
        use sha2::Digest;

        let dir = tempfile::tempdir().expect("tempdir");
        for alg in [MsixDigestAlgorithm::Sha256, MsixDigestAlgorithm::Sha384] {
            let zip_path = dir.path().join(format!("rolling_{alg:?}.zip"));
            let mut writer =
                MsixZipWriter::create_with_algorithm(&zip_path, alg).expect("create writer");
            assert_eq!(
                writer.axpc_sha384.is_some(),
                alg == MsixDigestAlgorithm::Sha384,
                "axpc_sha384 must only be instantiated for Sha384"
            );

            let raw_payload = b"raw-entry-payload";
            let mut crc = flate2::Crc::new();
            crc.update(raw_payload);
            writer
                .write_raw_entry(
                    "AppxManifest.xml",
                    ZIP_METHOD_STORED,
                    crc.sum(),
                    raw_payload.len() as u32,
                    raw_payload,
                )
                .expect("write raw");

            let mut empty = Cursor::new(&[][..]);
            writer
                .write_streamed_entry("empty.bin", &mut empty, true, alg, true)
                .expect("write 0-byte compressed");

            let mut stored_small = Cursor::new(vec![0x33u8; 128 * 1024]);
            writer
                .write_streamed_entry("small_stored.bin", &mut stored_small, false, alg, true)
                .expect("write small stored");

            let mut deflated_small = Cursor::new(vec![0x44u8; 256 * 1024]);
            writer
                .write_streamed_entry("small_deflated.bin", &mut deflated_small, true, alg, true)
                .expect("write small deflated");

            assert!(
                !writer.axpc_dirty,
                "entries <= 4 MiB must keep rolling AXPC clean"
            );

            let (axpc, axcd) = writer
                .compute_axpc_axcd_with_algorithm(alg)
                .expect("compute axpc/axcd");
            let payload_end = writer.file.stream_position().expect("payload_end");

            // Append a trailing raw signature-like entry, just like AppxSignature.p7x.
            let sig_payload = b"synthetic-p7x";
            let mut sig_crc = flate2::Crc::new();
            sig_crc.update(sig_payload);
            writer
                .write_raw_entry(
                    "AppxSignature.p7x",
                    ZIP_METHOD_STORED,
                    sig_crc.sum(),
                    sig_payload.len() as u32,
                    sig_payload,
                )
                .expect("write sig");

            let (_file, digest_hex, file_size) = writer
                .finish_into_file_with_digest()
                .expect("finish with digest");

            let (expected_hex, expected_size) =
                crorust_common::hash_file_streaming(&zip_path).expect("hash_file_streaming");
            assert_eq!(digest_hex, expected_hex);
            assert_eq!(file_size, expected_size);

            let raw_bytes = std::fs::read(&zip_path).expect("read zip");
            let expected_axpc = match alg {
                MsixDigestAlgorithm::Sha256 => {
                    sha2::Sha256::digest(&raw_bytes[..payload_end as usize]).to_vec()
                }
                MsixDigestAlgorithm::Sha384 => {
                    sha2::Sha384::digest(&raw_bytes[..payload_end as usize]).to_vec()
                }
            };
            assert_eq!(axpc, expected_axpc);
            assert!(!axcd.is_empty());
        }
    }

    #[test]
    fn large_streamed_entry_spills_to_disk_and_matches_buffered_axpc_and_digest() {
        use sha2::Digest;

        let dir = tempfile::tempdir().expect("tempdir");
        let zip_path = dir.path().join("spilled.zip");
        let mut writer = MsixZipWriter::create(&zip_path).expect("create writer");

        // > 4 MiB stored entry triggers disk spill and sets axpc_dirty = true.
        let large_len = SMALL_STREAMED_ENTRY_THRESHOLD + 64 * 1024;
        let mut large_reader = Cursor::new(vec![0x7Au8; large_len]);
        writer
            .write_streamed_entry(
                "Assets/huge.bin",
                &mut large_reader,
                false,
                MsixDigestAlgorithm::Sha256,
                true,
            )
            .expect("write large stored");

        assert!(
            writer.axpc_dirty,
            "entry > 4 MiB must set axpc_dirty for buffered re-read"
        );

        let (axpc, _axcd) = writer
            .compute_axpc_axcd_with_algorithm(MsixDigestAlgorithm::Sha256)
            .expect("compute axpc/axcd");
        let payload_end = writer.file.stream_position().expect("payload_end");

        let (_file, digest_hex, file_size) = writer
            .finish_into_file_with_digest()
            .expect("finish with digest");

        let (expected_hex, expected_size) =
            crorust_common::hash_file_streaming(&zip_path).expect("hash_file_streaming");
        assert_eq!(digest_hex, expected_hex);
        assert_eq!(file_size, expected_size);

        let raw_bytes = std::fs::read(&zip_path).expect("read zip");
        let expected_axpc = sha2::Sha256::digest(&raw_bytes[..payload_end as usize]).to_vec();
        assert_eq!(axpc, expected_axpc);
    }
}
