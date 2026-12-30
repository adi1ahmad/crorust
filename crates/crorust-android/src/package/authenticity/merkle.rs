use super::{
    apk_alg_uses_sha512, write_u32_le, CHUNK_DIGEST_PREFIX, MAX_CHUNK_SIZE, MERKLE_ROOT_PREFIX,
};
use anyhow::{Context, Result};
use rayon::prelude::*;
use sha2::{Digest as _, Sha256, Sha512};
use std::io::{Cursor, Read, Seek, SeekFrom};

const STREAM_BATCH_CHUNKS: usize = 16;

/// Computed 1 MiB chunked APK Merkle root digests (SHA-256 and/or SHA-512) from a single streaming pass.
#[derive(Clone, Debug, Default)]
pub struct ApkContentDigests {
    pub sha256: Option<[u8; 32]>,
    pub sha512: Option<[u8; 64]>,
}

impl ApkContentDigests {
    pub(super) fn digest_for_alg(&self, alg_id: u32) -> Result<&[u8]> {
        if apk_alg_uses_sha512(alg_id) {
            self.sha512
                .as_ref()
                .map(|d| d.as_slice())
                .context("Internal error: SHA-512 APK digest was not computed")
        } else {
            self.sha256
                .as_ref()
                .map(|d| d.as_slice())
                .context("Internal error: SHA-256 APK digest was not computed")
        }
    }
}

#[inline]
fn hash_single_chunk_sha256(chunk_data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([CHUNK_DIGEST_PREFIX]);
    hasher.update((chunk_data.len() as u32).to_le_bytes());
    hasher.update(chunk_data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&hasher.finalize());
    out
}

#[inline]
fn hash_single_chunk_sha512(chunk_data: &[u8]) -> [u8; 64] {
    let mut hasher = Sha512::new();
    hasher.update([CHUNK_DIGEST_PREFIX]);
    hasher.update((chunk_data.len() as u32).to_le_bytes());
    hasher.update(chunk_data);
    let mut out = [0u8; 64];
    out.copy_from_slice(&hasher.finalize());
    out
}

fn hash_section_streaming_multi<R: Read + Seek>(
    r: &mut R,
    start_offset: u64,
    total_length: u64,
    batch_buffer: &mut [u8],
    digests_256: Option<&mut Vec<[u8; 32]>>,
    digests_512: Option<&mut Vec<[u8; 64]>>,
) -> Result<()> {
    r.seek(SeekFrom::Start(start_offset))?;
    let mut remaining = total_length;
    let mut d256 = digests_256;
    let mut d512 = digests_512;

    while remaining > 0 {
        let batch_size = (batch_buffer.len() as u64).min(remaining) as usize;
        let active_buf = &mut batch_buffer[..batch_size];
        r.read_exact(active_buf)?;
        remaining -= batch_size as u64;

        let batch_slices: Vec<&[u8]> = active_buf.chunks(MAX_CHUNK_SIZE).collect();
        if let Some(ref mut out256) = d256 {
            let batch_digests: Vec<[u8; 32]> = batch_slices
                .par_iter()
                .map(|chunk| hash_single_chunk_sha256(chunk))
                .collect();
            out256.extend(batch_digests);
        }
        if let Some(ref mut out512) = d512 {
            let batch_digests: Vec<[u8; 64]> = batch_slices
                .par_iter()
                .map(|chunk| hash_single_chunk_sha512(chunk))
                .collect();
            out512.extend(batch_digests);
        }
    }

    Ok(())
}

/// Computes the 1 MiB chunked APK Merkle root digest(s) (SHA-256 and/or SHA-512) in a single
/// streaming pass over the 3 ZIP sections (ZIP Contents, Central Directory, patched EOCD).
pub fn compute_apk_digests_parallel<R: Read + Seek>(
    r: &mut R,
    signing_block_start: u64,
    central_directory_start: u64,
    end_of_central_dir_start: u64,
    need_sha256: bool,
    need_sha512: bool,
) -> Result<ApkContentDigests> {
    let mut chunks_256: Option<Vec<[u8; 32]>> = need_sha256.then(Vec::new);
    let mut chunks_512: Option<Vec<[u8; 64]>> = need_sha512.then(Vec::new);

    let cd_length = end_of_central_dir_start
        .checked_sub(central_directory_start)
        .context("Invalid central directory bounds")?;

    // Reuse a single up-to-16 MiB scratch buffer across all streaming iterations and sections
    // so large APKs do not repeatedly allocate and zero multi-megabyte buffers.
    let max_batch = (STREAM_BATCH_CHUNKS * MAX_CHUNK_SIZE) as u64;
    let buf_len = max_batch.min(signing_block_start.max(cd_length)) as usize;
    let mut batch_buffer = vec![0u8; buf_len];

    // 1. Section 1: 0 .. signing_block_start
    hash_section_streaming_multi(
        r,
        0,
        signing_block_start,
        &mut batch_buffer,
        chunks_256.as_mut(),
        chunks_512.as_mut(),
    )?;

    // 2. Section 2: central_directory_start .. end_of_central_dir_start
    hash_section_streaming_multi(
        r,
        central_directory_start,
        cd_length,
        &mut batch_buffer,
        chunks_256.as_mut(),
        chunks_512.as_mut(),
    )?;

    // 3. Section 3: EOCD with patched Central Directory offset = signing_block_start
    const MAX_ZIP_EOCD_BYTES: u64 = 22 + u16::MAX as u64; // 65_557 bytes
    r.seek(SeekFrom::Start(end_of_central_dir_start))?;
    let mut eocd_record = Vec::new();
    r.take(MAX_ZIP_EOCD_BYTES + 1)
        .read_to_end(&mut eocd_record)?;
    anyhow::ensure!(
        (eocd_record.len() as u64) <= MAX_ZIP_EOCD_BYTES,
        "ZIP EOCD exceeds maximum valid size ({MAX_ZIP_EOCD_BYTES} bytes)"
    );
    if eocd_record.len() >= 20 {
        let mut eocd_cursor = Cursor::new(&mut eocd_record);
        eocd_cursor.seek(SeekFrom::Start(16))?;
        let sb_start_u32 = u32::try_from(signing_block_start)
            .context("APK exceeds ZIP32 4 GiB limit (signing_block_start > u32::MAX)")?;
        write_u32_le(&mut eocd_cursor, sb_start_u32)?;
    }

    for chunk in eocd_record.chunks(MAX_CHUNK_SIZE) {
        if let Some(ref mut out256) = chunks_256 {
            out256.push(hash_single_chunk_sha256(chunk));
        }
        if let Some(ref mut out512) = chunks_512 {
            out512.push(hash_single_chunk_sha512(chunk));
        }
    }

    let sha256 = chunks_256.map(|digests| {
        let mut root_hasher = Sha256::new();
        root_hasher.update([MERKLE_ROOT_PREFIX]);
        root_hasher.update((digests.len() as u32).to_le_bytes());
        for sub_digest in &digests {
            root_hasher.update(sub_digest);
        }
        let mut merkle_root = [0u8; 32];
        merkle_root.copy_from_slice(&root_hasher.finalize());
        merkle_root
    });

    let sha512 = chunks_512.map(|digests| {
        let mut root_hasher = Sha512::new();
        root_hasher.update([MERKLE_ROOT_PREFIX]);
        root_hasher.update((digests.len() as u32).to_le_bytes());
        for sub_digest in &digests {
            root_hasher.update(sub_digest);
        }
        let mut merkle_root = [0u8; 64];
        merkle_root.copy_from_slice(&root_hasher.finalize());
        merkle_root
    });

    Ok(ApkContentDigests { sha256, sha512 })
}

pub fn compute_apk_digest_parallel<R: Read + Seek>(
    r: &mut R,
    signing_block_start: u64,
    central_directory_start: u64,
    end_of_central_dir_start: u64,
) -> Result<[u8; 32]> {
    let digests = compute_apk_digests_parallel(
        r,
        signing_block_start,
        central_directory_start,
        end_of_central_dir_start,
        true,
        false,
    )?;
    digests
        .sha256
        .context("Failed computing SHA-256 APK Merkle digest")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hash_section_streaming_reused_buffer_matches_direct_chunks() -> Result<()> {
        // Exercise multiple loop iterations with a trailing partial batch where reusing the
        // scratch buffer must not leak stale bytes from earlier iterations.
        let data: Vec<u8> = (0..(MAX_CHUNK_SIZE * 2 + 12345))
            .map(|i| ((i * 31 + 7) & 0xff) as u8)
            .collect();
        let mut cursor = Cursor::new(&data);

        let mut reused_256 = Vec::new();
        let mut reused_512 = Vec::new();
        // Deliberately use a 1-chunk scratch buffer to force 3 loop iterations (1 MiB, 1 MiB, 12345 B).
        let mut scratch = vec![0xEEu8; MAX_CHUNK_SIZE];
        hash_section_streaming_multi(
            &mut cursor,
            0,
            data.len() as u64,
            &mut scratch,
            Some(&mut reused_256),
            Some(&mut reused_512),
        )?;

        let expected_256: Vec<[u8; 32]> = data
            .chunks(MAX_CHUNK_SIZE)
            .map(hash_single_chunk_sha256)
            .collect();
        let expected_512: Vec<[u8; 64]> = data
            .chunks(MAX_CHUNK_SIZE)
            .map(hash_single_chunk_sha512)
            .collect();

        assert_eq!(reused_256, expected_256);
        assert_eq!(reused_512, expected_512);
        Ok(())
    }
}
