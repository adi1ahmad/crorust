use anyhow::Result;
use base64::prelude::*;
use crorust_common::crypto::identity_keypair::{IdentityKeypair, SigningKeyAlgorithm};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha384};
use std::path::Path;

pub const BLOCK_SIZE: usize = 65536;
pub const APPX_BLOCKMAP_XMLNS: &str = "http://schemas.microsoft.com/appx/2010/blockmap";
pub const SHA256_HASH_METHOD: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
pub const SHA384_HASH_METHOD: &str = "http://www.w3.org/2001/04/xmldsig-more#sha384";

/// Hash algorithm used consistently across `AppxBlockMap.xml`, `SpcIndirectDataContent`
/// (`AXPC`/`AXCD`/`AXCT`/`AXBM`/`AXCI`), and `AppxSignature.p7x` `SignedData`.
///
/// Microsoft `AppXDeployment-Server` rejects packages with `0x8007000B` (Event ID 151)
/// if `AppxBlockMap.xml`'s `HashMethod` does not match the Authenticode signature digest.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum MsixDigestAlgorithm {
    #[default]
    Sha256,
    Sha384,
}

impl MsixDigestAlgorithm {
    pub fn from_signer(signer: &IdentityKeypair) -> Self {
        match signer.algorithm() {
            SigningKeyAlgorithm::EcdsaP384Sha384 | SigningKeyAlgorithm::EcdsaP384Sha512 => {
                Self::Sha384
            }
            _ => Self::Sha256,
        }
    }

    pub fn hash_method_uri(&self) -> &'static str {
        match self {
            Self::Sha256 => SHA256_HASH_METHOD,
            Self::Sha384 => SHA384_HASH_METHOD,
        }
    }

    pub fn digest_len(&self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
        }
    }

    pub fn hash_bytes(&self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest(data).to_vec(),
            Self::Sha384 => Sha384::digest(data).to_vec(),
        }
    }

    pub fn cms_signing_algorithm(&self, signer: &IdentityKeypair) -> Result<SigningKeyAlgorithm> {
        let key_alg = signer.algorithm();
        match (*self, key_alg) {
            (Self::Sha256, SigningKeyAlgorithm::RsaPkcs1v15Sha256)
            | (Self::Sha256, SigningKeyAlgorithm::RsaPkcs1v15Sha384)
            | (Self::Sha256, SigningKeyAlgorithm::RsaPkcs1v15Sha512) => {
                Ok(SigningKeyAlgorithm::RsaPkcs1v15Sha256)
            }
            (Self::Sha384, SigningKeyAlgorithm::RsaPkcs1v15Sha384) => {
                Ok(SigningKeyAlgorithm::RsaPkcs1v15Sha384)
            }
            (Self::Sha256, SigningKeyAlgorithm::EcdsaP256Sha256) => {
                Ok(SigningKeyAlgorithm::EcdsaP256Sha256)
            }
            (Self::Sha384, SigningKeyAlgorithm::EcdsaP384Sha384)
            | (Self::Sha384, SigningKeyAlgorithm::EcdsaP384Sha512) => {
                Ok(SigningKeyAlgorithm::EcdsaP384Sha384)
            }
            _ => anyhow::bail!(
                "MSIX HashMethod mismatch: container was built with {:?} ({}), which is incompatible with signing key algorithm {:?}",
                self,
                self.hash_method_uri(),
                key_alg
            ),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename = "BlockMap")]
pub struct MsixBlockMapDescriptor {
    #[serde(rename = "@xmlns")]
    pub xmlns: String,
    #[serde(rename = "@HashMethod")]
    pub hash_method: String,
    #[serde(rename = "File", default)]
    pub files: Vec<BlockMapFile>,
}

impl Default for MsixBlockMapDescriptor {
    fn default() -> Self {
        Self {
            xmlns: APPX_BLOCKMAP_XMLNS.to_string(),
            hash_method: SHA256_HASH_METHOD.to_string(),
            files: Vec::new(),
        }
    }
}

impl MsixBlockMapDescriptor {
    pub fn to_xml_string(&self) -> Result<String> {
        let body = quick_xml::se::to_string(self)?;
        Ok(format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>{body}"))
    }

    pub fn from_xml(xml_bytes: &[u8]) -> Result<Self> {
        let xml_bytes = xml_bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(xml_bytes);
        let xml_str = std::str::from_utf8(xml_bytes)
            .map_err(|e| anyhow::anyhow!("AppxBlockMap.xml is not valid UTF-8: {e}"))?;
        quick_xml::de::from_str(xml_str)
            .map_err(|e| anyhow::anyhow!("Failed parsing AppxBlockMap.xml: {e}"))
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BlockMapFile {
    #[serde(rename = "@Name")]
    pub name: String,
    #[serde(rename = "@Size")]
    pub size: u64,
    #[serde(rename = "@LfhSize")]
    pub lfh_size: u32,
    #[serde(rename = "Block", default)]
    pub blocks: Vec<BlockRecord>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BlockRecord {
    #[serde(rename = "@Hash")]
    pub hash: String,
    #[serde(rename = "@Size", skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
}

#[derive(Clone, Debug, Default)]
pub struct MsixBlockMapBuilder {
    algorithm: MsixDigestAlgorithm,
    files: Vec<BlockMapFile>,
}

fn normalize_block_map_path(dest: &Path) -> String {
    let raw = dest.to_string_lossy().replace('/', "\\");
    let mut clean = raw.as_str();
    loop {
        if let Some(rest) = clean.strip_prefix(".\\") {
            clean = rest;
        } else if let Some(rest) = clean.strip_prefix('\\') {
            clean = rest;
        } else {
            break;
        }
    }
    clean.to_string()
}

impl MsixBlockMapBuilder {
    pub fn new() -> Self {
        Self::new_with_algorithm(MsixDigestAlgorithm::Sha256)
    }

    pub fn new_with_algorithm(algorithm: MsixDigestAlgorithm) -> Self {
        Self {
            algorithm,
            files: Vec::new(),
        }
    }

    pub fn algorithm(&self) -> MsixDigestAlgorithm {
        self.algorithm
    }

    pub fn add_compressed_entry(
        &mut self,
        dest: &Path,
        uncompressed_size: u64,
        lfh_size: u32,
        blocks: Vec<BlockRecord>,
    ) {
        let name = normalize_block_map_path(dest);
        self.files.push(BlockMapFile {
            name,
            size: uncompressed_size,
            lfh_size,
            blocks,
        });
    }

    pub fn add_stored_entry(&mut self, dest: &Path, data: &[u8], lfh_size: u32) {
        let name = normalize_block_map_path(dest);
        let alg = self.algorithm;
        let blocks = data
            .chunks(BLOCK_SIZE)
            .map(|chunk| BlockRecord {
                hash: BASE64_STANDARD.encode(alg.hash_bytes(chunk)),
                size: None,
            })
            .collect();
        self.files.push(BlockMapFile {
            name,
            size: data.len() as u64,
            lfh_size,
            blocks,
        });
    }

    pub fn add_stored_entry_blocks(
        &mut self,
        dest: &Path,
        uncompressed_size: u64,
        lfh_size: u32,
        blocks: Vec<BlockRecord>,
    ) {
        let name = normalize_block_map_path(dest);
        self.files.push(BlockMapFile {
            name,
            size: uncompressed_size,
            lfh_size,
            blocks,
        });
    }

    pub fn finish(self) -> MsixBlockMapDescriptor {
        MsixBlockMapDescriptor {
            xmlns: APPX_BLOCKMAP_XMLNS.to_string(),
            hash_method: self.algorithm.hash_method_uri().to_string(),
            files: self.files,
        }
    }
}

/// Reads up to `buf.len()` bytes from `reader`, returning `0` only on EOF.
pub(crate) fn read_full_chunk<R: std::io::Read>(reader: &mut R, buf: &mut [u8]) -> Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = reader.read(&mut buf[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

/// Streaming 64 KiB `Z_FULL_FLUSH` raw-Deflate + `BlockRecord` encoder shared by
/// in-memory block-map generation and streaming MSIX ZIP emission.
pub(crate) struct FullFlushBlockDeflator {
    compressor: flate2::Compress,
    scratch: Vec<u8>,
    crc_hasher: flate2::Crc,
    total_uncompressed: u64,
    algorithm: MsixDigestAlgorithm,
    record_blocks: bool,
    blocks: Vec<BlockRecord>,
}

impl FullFlushBlockDeflator {
    pub(crate) fn new(algorithm: MsixDigestAlgorithm, record_blocks: bool) -> Self {
        Self {
            compressor: flate2::Compress::new(flate2::Compression::default(), false),
            scratch: vec![0u8; BLOCK_SIZE + 1024],
            crc_hasher: flate2::Crc::new(),
            total_uncompressed: 0,
            algorithm,
            record_blocks,
            blocks: Vec::new(),
        }
    }

    /// Emits a raw empty Deflate stream (`FlushCompress::Finish` on `&[]`) with no block records.
    pub(crate) fn finish_empty(mut self) -> Result<(Vec<u8>, u32, Vec<BlockRecord>)> {
        use flate2::{FlushCompress, Status};

        let mut compressed_out = Vec::with_capacity(16);
        let mut buf = [0u8; 64];
        loop {
            let before_out = self.compressor.total_out();
            let status = self
                .compressor
                .compress(&[], &mut buf, FlushCompress::Finish)?;
            let produced = (self.compressor.total_out() - before_out) as usize;
            compressed_out.extend_from_slice(&buf[..produced]);
            if status == Status::StreamEnd {
                break;
            }
        }
        Ok((compressed_out, self.crc_hasher.sum(), Vec::new()))
    }

    /// Compresses a single block (`<= BLOCK_SIZE` bytes), flushing with `FlushCompress::Finish`
    /// on the final block and `FlushCompress::Full` (`Z_FULL_FLUSH`) on intermediate blocks, and
    /// forwards each produced compressed slice alongside the running uncompressed byte count.
    pub(crate) fn push_block<F>(
        &mut self,
        chunk: &[u8],
        is_last: bool,
        mut on_compressed: F,
    ) -> Result<()>
    where
        F: FnMut(&[u8], u64) -> Result<()>,
    {
        use flate2::{FlushCompress, Status};

        self.crc_hasher.update(chunk);
        self.total_uncompressed += chunk.len() as u64;

        let flush = if is_last {
            FlushCompress::Finish
        } else {
            FlushCompress::Full
        };

        let mut consumed = 0usize;
        let mut block_compressed_len = 0u64;
        loop {
            let before_in = self.compressor.total_in();
            let before_out = self.compressor.total_out();
            let status = self
                .compressor
                .compress(&chunk[consumed..], &mut self.scratch, flush)?;
            consumed += (self.compressor.total_in() - before_in) as usize;
            let produced = (self.compressor.total_out() - before_out) as usize;
            block_compressed_len += produced as u64;
            on_compressed(&self.scratch[..produced], self.total_uncompressed)?;

            match flush {
                FlushCompress::Full => {
                    if consumed == chunk.len() && produced < self.scratch.len() {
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

        if self.record_blocks {
            let hash = BASE64_STANDARD.encode(self.algorithm.hash_bytes(chunk));
            self.blocks.push(BlockRecord {
                hash,
                size: Some(block_compressed_len),
            });
        }

        Ok(())
    }

    pub(crate) fn finish(self) -> (u32, u64, Vec<BlockRecord>) {
        (self.crc_hasher.sum(), self.total_uncompressed, self.blocks)
    }
}

/// Streams `reader` in 64 KiB (`BLOCK_SIZE`) chunks through `FullFlushBlockDeflator`,
/// double-buffering one block ahead to distinguish intermediate `Z_FULL_FLUSH`
/// (`FlushCompress::Full`) blocks from the final `Z_FINISH` block. Returns `(0, 0, Vec::new())`
/// without calling `on_compressed` when `reader` yields 0 bytes.
pub(crate) fn stream_deflate_blocks_full_flush<R, F>(
    reader: &mut R,
    algorithm: MsixDigestAlgorithm,
    record_blocks: bool,
    mut on_compressed: F,
) -> Result<(u32, u64, Vec<BlockRecord>)>
where
    R: std::io::Read,
    F: FnMut(&[u8], u64) -> Result<()>,
{
    let mut read_buf = vec![0u8; BLOCK_SIZE];
    let mut curr_len = read_full_chunk(reader, &mut read_buf)?;
    if curr_len == 0 {
        return Ok((0, 0, Vec::new()));
    }

    let mut deflator = FullFlushBlockDeflator::new(algorithm, record_blocks);
    let mut next_buf = vec![0u8; BLOCK_SIZE];
    loop {
        let next_len = read_full_chunk(reader, &mut next_buf)?;
        let is_last = next_len == 0;
        deflator.push_block(&read_buf[..curr_len], is_last, &mut on_compressed)?;
        if is_last {
            break;
        }
        std::mem::swap(&mut read_buf, &mut next_buf);
        curr_len = next_len;
    }

    Ok(deflator.finish())
}

/// Compresses `data` into a raw Deflate stream with `Z_FULL_FLUSH` (`FlushCompress::Full`)
/// boundaries every 64 KiB (`BLOCK_SIZE`), returning `(deflated_bytes, crc32, blocks)` where
/// each `BlockRecord` holds the digest of the uncompressed chunk and the exact compressed byte
/// size of that block.
pub fn deflate_blocks_full_flush(data: &[u8]) -> Result<(Vec<u8>, u32, Vec<BlockRecord>)> {
    deflate_blocks_full_flush_with_algorithm(data, MsixDigestAlgorithm::Sha256)
}

pub fn deflate_blocks_full_flush_with_algorithm(
    data: &[u8],
    algorithm: MsixDigestAlgorithm,
) -> Result<(Vec<u8>, u32, Vec<BlockRecord>)> {
    if data.is_empty() {
        return FullFlushBlockDeflator::new(algorithm, true).finish_empty();
    }

    let mut compressed_out = Vec::with_capacity(data.len() / 2 + 64);
    let mut cursor = std::io::Cursor::new(data);
    let (crc32, _total_uncompressed, records) =
        stream_deflate_blocks_full_flush(&mut cursor, algorithm, true, |slice, _| {
            compressed_out.extend_from_slice(slice);
            Ok(())
        })?;

    Ok((compressed_out, crc32, records))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn z_full_flush_allows_independent_block_decompression() -> Result<()> {
        // 150 KiB of repeated-pattern data so LZ77 would normally back-reference across 64 KiB
        // boundaries if Z_SYNC_FLUSH were used instead of Z_FULL_FLUSH.
        let pattern = b"CRORUST_MSIX_BLOCKMAP_PATTERN_0123456789_ABCDEF_";
        let mut payload = Vec::with_capacity(150 * 1024);
        while payload.len() < 150 * 1024 {
            payload.extend_from_slice(pattern);
        }
        payload.truncate(150 * 1024);

        let (compressed, _crc, blocks) = deflate_blocks_full_flush(&payload)?;
        assert_eq!(blocks.len(), 3);

        // Slice block 1 (offset = blocks[0].size, len = blocks[1].size) and inflate with a
        // fresh Decompress::new(false) without feeding block 0.
        let b0_len = blocks[0].size.expect("block 0 compressed size") as usize;
        let b1_len = blocks[1].size.expect("block 1 compressed size") as usize;
        let b1_slice = &compressed[b0_len..b0_len + b1_len];

        let mut decompressor = flate2::Decompress::new(false);
        let mut out = vec![0u8; BLOCK_SIZE + 1024];
        let status = decompressor.decompress(b1_slice, &mut out, flate2::FlushDecompress::Sync)?;
        assert!(
            matches!(status, flate2::Status::Ok | flate2::Status::StreamEnd),
            "unexpected decompress status: {status:?}"
        );
        assert_eq!(decompressor.total_out() as usize, BLOCK_SIZE);
        assert_eq!(
            &out[..BLOCK_SIZE],
            &payload[BLOCK_SIZE..BLOCK_SIZE * 2],
            "independently inflated block 1 must match original payload slice"
        );
        Ok(())
    }
}
