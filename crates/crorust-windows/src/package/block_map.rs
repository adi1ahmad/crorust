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
        let name = dest.to_string_lossy().replace('/', "\\");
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

/// Compresses `data` into a raw Deflate stream with `Z_SYNC_FLUSH` boundaries every 64 KiB
/// (`BLOCK_SIZE`), returning `(deflated_bytes, crc32, blocks)` where each `BlockRecord` holds
/// the SHA-256 of the uncompressed chunk and the exact compressed byte size of that block.
pub fn deflate_blocks_sync_flush(data: &[u8]) -> Result<(Vec<u8>, u32, Vec<BlockRecord>)> {
    deflate_blocks_sync_flush_with_algorithm(data, MsixDigestAlgorithm::Sha256)
}

pub fn deflate_blocks_sync_flush_with_algorithm(
    data: &[u8],
    algorithm: MsixDigestAlgorithm,
) -> Result<(Vec<u8>, u32, Vec<BlockRecord>)> {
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
        let hash_b64 = BASE64_STANDARD.encode(algorithm.hash_bytes(chunk));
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
