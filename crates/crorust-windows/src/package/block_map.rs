use anyhow::{Context, Result};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::Path;

pub const BLOCK_SIZE: usize = 65536;
pub const APPX_BLOCKMAP_XMLNS: &str = "http://schemas.microsoft.com/appx/2010/blockmap";
pub const SHA256_HASH_METHOD: &str = "http://www.w3.org/2001/04/xmlenc#sha256";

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
    files: Vec<BlockMapFile>,
}

impl MsixBlockMapBuilder {
    pub fn new() -> Self {
        Self { files: Vec::new() }
    }

    pub fn add_compressed_entry(
        &mut self,
        dest: &Path,
        uncompressed_size: u64,
        lfh_size: u32,
        blocks: Vec<BlockRecord>,
    ) {
        let name = dest.to_string_lossy().replace('/', "\\");
        self.files.push(BlockMapFile {
            name,
            size: uncompressed_size,
            lfh_size,
            blocks,
        });
    }

    pub fn add_stored_entry(&mut self, dest: &Path, data: &[u8], lfh_size: u32) {
        let name = dest.to_string_lossy().replace('/', "\\");
        let blocks = data
            .chunks(BLOCK_SIZE)
            .map(|chunk| BlockRecord {
                hash: base64::encode(Sha256::digest(chunk)),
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

    #[deprecated(
        note = "use deflate_blocks_sync_flush + add_compressed_entry (or add_stored_entry for uncompressed files)"
    )]
    #[allow(deprecated)]
    pub fn add_file(&mut self, dest: &Path, source: &Path) -> Result<()> {
        let file = File::open(source)
            .with_context(|| format!("Failed opening `{}` for block map", source.display()))?;
        let file_size = file.metadata()?.len();
        let blocks = hash_file_blocks_streaming(file)?;
        let normalized_zip_name = dest.to_string_lossy().replace('\\', "/");
        let lfh_size = 30 + normalized_zip_name.len() as u32;
        let name = dest.to_string_lossy().replace('/', "\\");
        self.files.push(BlockMapFile {
            name,
            size: file_size,
            lfh_size,
            blocks,
        });
        Ok(())
    }

    #[deprecated(
        note = "use deflate_blocks_sync_flush + add_compressed_entry (or add_stored_entry for uncompressed files)"
    )]
    #[allow(deprecated)]
    pub fn add_data(&mut self, dest: &Path, data: &[u8]) {
        let blocks = hash_payload_blocks_parallel(data);
        let normalized_zip_name = dest.to_string_lossy().replace('\\', "/");
        let lfh_size = 30 + normalized_zip_name.len() as u32;
        let name = dest.to_string_lossy().replace('/', "\\");
        self.files.push(BlockMapFile {
            name,
            size: data.len() as u64,
            lfh_size,
            blocks,
        });
    }

    pub fn finish(self) -> MsixBlockMapDescriptor {
        MsixBlockMapDescriptor {
            xmlns: APPX_BLOCKMAP_XMLNS.to_string(),
            hash_method: SHA256_HASH_METHOD.to_string(),
            files: self.files,
        }
    }
}

/// Compresses `data` into a raw Deflate stream with `Z_SYNC_FLUSH` boundaries every 64 KiB
/// (`BLOCK_SIZE`), returning `(deflated_bytes, crc32, blocks)` where each `BlockRecord` holds
/// the SHA-256 of the uncompressed chunk and the exact compressed byte size of that block.
pub fn deflate_blocks_sync_flush(data: &[u8]) -> Result<(Vec<u8>, u32, Vec<BlockRecord>)> {
    use flate2::{Compress, Compression, FlushCompress, Status};

    let mut crc_hasher = flate2::Crc::new();
    crc_hasher.update(data);
    let crc32 = crc_hasher.sum();

    let mut compressor = Compress::new(Compression::default(), false);
    let mut compressed_out = Vec::with_capacity(data.len() / 2 + 64);

    if data.is_empty() {
        let mut buf = [0u8; 64];
        loop {
            let before_out = compressor.total_out();
            let status = compressor.compress(&[], &mut buf, FlushCompress::Finish)?;
            let produced = (compressor.total_out() - before_out) as usize;
            compressed_out.extend_from_slice(&buf[..produced]);
            if status == Status::StreamEnd {
                break;
            }
        }
        return Ok((compressed_out, crc32, Vec::new()));
    }

    let chunks: Vec<&[u8]> = data.chunks(BLOCK_SIZE).collect();
    let total_chunks = chunks.len();
    let mut records = Vec::with_capacity(total_chunks);
    let mut scratch = vec![0u8; BLOCK_SIZE + 1024];

    for (idx, chunk) in chunks.iter().enumerate() {
        let hash_b64 = base64::encode(Sha256::digest(chunk));
        let start_out = compressed_out.len();
        let flush = if idx + 1 == total_chunks {
            FlushCompress::Finish
        } else {
            FlushCompress::Sync
        };

        let mut consumed = 0usize;
        loop {
            let before_in = compressor.total_in();
            let before_out = compressor.total_out();
            let status = compressor.compress(&chunk[consumed..], &mut scratch, flush)?;
            consumed += (compressor.total_in() - before_in) as usize;
            let produced = (compressor.total_out() - before_out) as usize;
            compressed_out.extend_from_slice(&scratch[..produced]);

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

        let block_compressed_len = (compressed_out.len() - start_out) as u64;
        records.push(BlockRecord {
            hash: hash_b64,
            size: Some(block_compressed_len),
        });
    }

    Ok((compressed_out, crc32, records))
}

#[deprecated(
    note = "records uncompressed chunk sizes; use deflate_blocks_sync_flush for compressed MSIX entries"
)]
pub fn hash_payload_blocks_parallel(data: &[u8]) -> Vec<BlockRecord> {
    let chunks: Vec<&[u8]> = data.chunks(BLOCK_SIZE).collect();
    chunks
        .par_iter()
        .map(|chunk| {
            let hash = Sha256::digest(chunk);
            BlockRecord {
                hash: base64::encode(hash),
                size: Some(chunk.len() as u64),
            }
        })
        .collect()
}

#[deprecated(
    note = "records uncompressed chunk sizes; use deflate_blocks_sync_flush for compressed MSIX entries"
)]
pub fn hash_file_blocks_streaming<R: Read>(mut reader: R) -> Result<Vec<BlockRecord>> {
    const STREAM_BATCH_BLOCKS: usize = 16;
    const BATCH_BYTES: usize = STREAM_BATCH_BLOCKS * BLOCK_SIZE;

    let mut all_blocks = Vec::new();
    let mut batch_buffer = vec![0u8; BATCH_BYTES];

    loop {
        let mut filled = 0;
        while filled < BATCH_BYTES {
            let n = reader.read(&mut batch_buffer[filled..])?;
            if n == 0 {
                break;
            }
            filled += n;
        }

        if filled == 0 {
            break;
        }

        let active_slice = &batch_buffer[..filled];
        let chunks: Vec<&[u8]> = active_slice.chunks(BLOCK_SIZE).collect();
        let batch_hashes: Vec<BlockRecord> = chunks
            .par_iter()
            .map(|chunk| {
                let hash = Sha256::digest(chunk);
                BlockRecord {
                    hash: base64::encode(hash),
                    size: Some(chunk.len() as u64),
                }
            })
            .collect();

        all_blocks.extend(batch_hashes);
    }

    Ok(all_blocks)
}
