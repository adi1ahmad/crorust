//! XAR table-of-contents parsing and bounded `pbzx` XZ chunk streaming
//! for Apple `.pkg` and Xcode `.xip` archives.

use anyhow::{bail, Context, Result};
use flate2::read::ZlibDecoder;
use sha1::{Digest as _, Sha1};
use sha2::Sha256;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use super::{ApplePkgExtractor, PkgSecurityError};

pub(crate) const MAX_XAR_TOC_COMPRESSED_BYTES: u64 = 64 * 1024 * 1024;
pub(crate) const MAX_XAR_TOC_UNCOMPRESSED_BYTES: u64 = 128 * 1024 * 1024;
pub(crate) const MAX_PBZX_CHUNK_BYTES: u64 = 256 * 1024 * 1024;
pub(crate) const MAX_PBZX_UNCOMPRESSED_CHUNK_BYTES: u64 = 512 * 1024 * 1024;
pub(crate) const MAX_PBZX_TOTAL_UNCOMPRESSED_BYTES: u64 = 48 * 1024 * 1024 * 1024;

const XAR_CKSUM_SHA1: u32 = 1;
const XAR_CKSUM_SHA256: u32 = 3;

#[derive(Debug)]
pub(crate) struct PayloadLocation {
    pub(crate) offset: u64,
    pub(crate) length: u64,
    pub(crate) archived_checksum: Option<(String, String)>,
}

#[derive(Debug)]
pub(crate) struct TocChecksum {
    pub(crate) style: String,
    pub(crate) offset: u64,
    pub(crate) size: u64,
}

#[derive(Debug)]
pub(crate) struct XarSignature {
    pub(crate) style: String,
    pub(crate) offset: u64,
    pub(crate) size: u64,
    pub(crate) cert_chain_der: Vec<Vec<u8>>,
}

#[derive(Debug)]
pub(crate) struct TocMetadata {
    pub(crate) payload: Option<PayloadLocation>,
    pub(crate) toc_checksum: Option<TocChecksum>,
    pub(crate) rsa_signature: Option<XarSignature>,
    pub(crate) x_signature: Option<XarSignature>,
}

enum PayloadHasher {
    Sha1 {
        hasher: Sha1,
        expected_hex: String,
    },
    Sha256 {
        hasher: Sha256,
        expected_hex: String,
    },
}

struct HashingReader<R: Read> {
    inner: R,
    hasher: PayloadHasher,
}

impl<R: Read> HashingReader<R> {
    fn new(inner: R, archived_checksum: Option<&(String, String)>) -> Result<Self> {
        let (style, expected_hex) = archived_checksum
            .context("XAR TOC Payload entry is missing required <archived-checksum>")?;
        let s = style.to_ascii_lowercase();
        let hasher = match s.as_str() {
            "sha1" => PayloadHasher::Sha1 {
                hasher: Sha1::new(),
                expected_hex: expected_hex.clone(),
            },
            "sha256" => PayloadHasher::Sha256 {
                hasher: Sha256::new(),
                expected_hex: expected_hex.clone(),
            },
            other => {
                return Err(anyhow::Error::new(PkgSecurityError(format!(
                    "Unsupported XAR <archived-checksum> style `{other}`"
                ))));
            }
        };
        Ok(Self { inner, hasher })
    }

    fn verify_checksum(self) -> Result<()> {
        match self.hasher {
            PayloadHasher::Sha1 {
                hasher,
                expected_hex,
            } => {
                let actual = hex::encode(hasher.finalize());
                if !actual.eq_ignore_ascii_case(&expected_hex) {
                    return Err(anyhow::Error::new(PkgSecurityError(format!(
                        "XAR Payload <archived-checksum> SHA-1 mismatch: expected {expected_hex}, got {actual}"
                    ))));
                }
                Ok(())
            }
            PayloadHasher::Sha256 {
                hasher,
                expected_hex,
            } => {
                let actual = hex::encode(hasher.finalize());
                if !actual.eq_ignore_ascii_case(&expected_hex) {
                    return Err(anyhow::Error::new(PkgSecurityError(format!(
                        "XAR Payload <archived-checksum> SHA-256 mismatch: expected {expected_hex}, got {actual}"
                    ))));
                }
                Ok(())
            }
        }
    }
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            match &mut self.hasher {
                PayloadHasher::Sha1 { hasher, .. } => hasher.update(&buf[..n]),
                PayloadHasher::Sha256 { hasher, .. } => hasher.update(&buf[..n]),
            }
        }
        Ok(n)
    }
}

pub(crate) fn read_xar_header_and_toc(file: &mut File) -> Result<(u64, u32, Vec<u8>, TocMetadata)> {
    let mut magic = [0u8; 4];
    file.read_exact(&mut magic)?;
    if &magic != b"xar!" {
        bail!("Invalid Apple package format: missing 'xar!' magic bytes");
    }

    let mut header_buf = [0u8; 24];
    file.read_exact(&mut header_buf)?;
    let header_size = u16::from_be_bytes([header_buf[0], header_buf[1]]) as u64;
    if header_size < 28 {
        return Err(anyhow::Error::new(PkgSecurityError(format!(
            "XAR header size ({header_size} bytes) is smaller than minimum 28 bytes"
        ))));
    }
    let toc_compressed_len = u64::from_be_bytes(header_buf[4..12].try_into().unwrap());
    let cksum_alg = u32::from_be_bytes(header_buf[20..24].try_into().unwrap());
    if cksum_alg != XAR_CKSUM_SHA1 && cksum_alg != XAR_CKSUM_SHA256 {
        return Err(anyhow::Error::new(PkgSecurityError(format!(
            "Unsupported or disabled XAR TOC checksum algorithm ({cksum_alg})"
        ))));
    }
    if toc_compressed_len > MAX_XAR_TOC_COMPRESSED_BYTES {
        return Err(anyhow::Error::new(PkgSecurityError(format!(
            "XAR TOC compressed size ({toc_compressed_len} bytes) exceeds safety limit"
        ))));
    }

    file.seek(SeekFrom::Start(header_size))?;
    let mut toc_compressed = Vec::new();
    (&mut *file)
        .take(toc_compressed_len)
        .read_to_end(&mut toc_compressed)?;
    anyhow::ensure!(
        toc_compressed.len() as u64 == toc_compressed_len,
        "Truncated XAR Table of Contents: expected {toc_compressed_len} bytes, got {}",
        toc_compressed.len()
    );

    let decoder = ZlibDecoder::new(&toc_compressed[..]);
    let mut toc_xml = String::new();
    decoder
        .take(MAX_XAR_TOC_UNCOMPRESSED_BYTES + 1)
        .read_to_string(&mut toc_xml)
        .context("Failed to decompress XAR Table of Contents")?;
    if (toc_xml.len() as u64) > MAX_XAR_TOC_UNCOMPRESSED_BYTES {
        return Err(anyhow::Error::new(PkgSecurityError(
            "Decompressed XAR TOC exceeds safety limit".into(),
        )));
    }

    let heap_offset = header_size.checked_add(toc_compressed_len).ok_or_else(|| {
        anyhow::Error::new(PkgSecurityError("XAR header + TOC offset overflow".into()))
    })?;
    let toc_meta = parse_toc_metadata(&toc_xml)?;
    Ok((heap_offset, cksum_alg, toc_compressed, toc_meta))
}

const APPLE_XAR_ALLOWED_EKUS: &[&[u32]] = &[
    crorust_common::crypto::trust::OID_EKU_APPLE_SOFTWARE_UPDATE,
    crorust_common::crypto::trust::OID_EKU_APPLE_INSTALLER,
    crorust_common::crypto::trust::OID_EKU_CODE_SIGNING,
];

/// Verifies detached XAR TOC signatures (`<x-signature style="CMS">` and/or `<signature style="RSA">`)
/// over the compressed XAR TOC and anchors the signer certificate chain(s) to `trusted_roots_pem`.
pub(crate) fn verify_xar_signature(pkg_path: &Path, trusted_roots_pem: &[u8]) -> Result<()> {
    let mut file = File::open(pkg_path)?;
    let (heap_offset, cksum_alg, toc_compressed, toc_meta) = read_xar_header_and_toc(&mut file)?;
    let toc_cksum = toc_meta.toc_checksum.as_ref().ok_or_else(|| {
        anyhow::Error::new(PkgSecurityError(
            "XAR TOC is missing required <checksum> element".into(),
        ))
    })?;
    let _ = verify_xar_toc_checksum(
        &mut file,
        heap_offset,
        cksum_alg,
        toc_cksum,
        &toc_compressed,
    )?;

    if toc_meta.x_signature.is_none() && toc_meta.rsa_signature.is_none() {
        return Err(anyhow::Error::new(PkgSecurityError(
            "XAR archive is missing both <x-signature style=\"CMS\"> and <signature style=\"RSA\">"
                .into(),
        )));
    }

    let roots = [trusted_roots_pem.to_vec()];

    // 1. If `<x-signature style="CMS">` is present, verify CMS SignedData directly over raw
    //    `toc_compressed` (CMS computes the messageDigest once; passing a pre-hashed digest would
    //    double-hash and fail against real Apple packages).
    if let Some(xsig) = toc_meta.x_signature.as_ref() {
        if !xsig.style.eq_ignore_ascii_case("CMS") || xsig.size == 0 || xsig.size > 1024 * 1024 {
            return Err(anyhow::Error::new(PkgSecurityError(format!(
                "Invalid XAR CMS signature metadata (style={}, size={})",
                xsig.style, xsig.size
            ))));
        }
        let sig_pos = heap_offset.checked_add(xsig.offset).ok_or_else(|| {
            anyhow::Error::new(PkgSecurityError(
                "XAR signature heap offset overflow".into(),
            ))
        })?;
        file.seek(SeekFrom::Start(sig_pos))?;
        let mut cms_der = vec![0u8; xsig.size as usize];
        file.read_exact(&mut cms_der)
            .context("Failed reading XAR CMS signature bytes from heap")?;

        let verified = crorust_common::crypto::cms::verify_cms_signed_data_detailed(
            &cms_der,
            Some(&toc_compressed),
            false,
        )
        .context("XAR CMS SignedData verification over compressed TOC failed")?;

        let mut intermediates: Vec<Vec<u8>> = verified
            .chain_der
            .iter()
            .filter(|c| c.as_slice() != verified.cert_der.as_slice())
            .cloned()
            .collect();
        for cert in &xsig.cert_chain_der {
            if *cert != verified.cert_der && !intermediates.contains(cert) {
                intermediates.push(cert.clone());
            }
        }

        // Apple Root CA G1 is SHA-1 self-signed; `allow_legacy_sha1_sig = true` applies strictly
        // to the pinned root anchor self-signature while leaf/intermediate links still require SHA-256+.
        crorust_common::crypto::trust::verify_x509_chain_with_ekus(
            &verified.cert_der,
            &intermediates,
            &roots,
            Some(APPLE_XAR_ALLOWED_EKUS),
            None,
            std::time::Duration::from_secs(300),
            true,
        )
        .context("XAR CMS certificate chain does not anchor to pinned Apple Root CA")?;
    }

    // 2. If `<signature style="RSA">` is present (used by Apple Software Update `.pkg` archives),
    //    verify raw RSASSA-PKCS1-v1_5 over `toc_compressed` using the leaf cert from `<KeyInfo>`.
    if let Some(rsig) = toc_meta.rsa_signature.as_ref() {
        if !rsig.style.eq_ignore_ascii_case("RSA") || rsig.size == 0 || rsig.size > 4096 {
            return Err(anyhow::Error::new(PkgSecurityError(format!(
                "Invalid XAR RSA signature metadata (style={}, size={})",
                rsig.style, rsig.size
            ))));
        }
        let (leaf_der, intermediates) = rsig.cert_chain_der.split_first().ok_or_else(|| {
            anyhow::Error::new(PkgSecurityError(
                "XAR <signature style=\"RSA\"> is missing <X509Certificate> chain".into(),
            ))
        })?;
        let sig_pos = heap_offset.checked_add(rsig.offset).ok_or_else(|| {
            anyhow::Error::new(PkgSecurityError(
                "XAR RSA signature heap offset overflow".into(),
            ))
        })?;
        file.seek(SeekFrom::Start(sig_pos))?;
        let mut sig_bytes = vec![0u8; rsig.size as usize];
        file.read_exact(&mut sig_bytes)
            .context("Failed reading XAR RSA signature bytes from heap")?;

        let rsa_alg = match cksum_alg {
            XAR_CKSUM_SHA1 => crorust_common::crypto::identity_keypair::RsaPkcs1HashAlg::Sha1Legacy,
            XAR_CKSUM_SHA256 => crorust_common::crypto::identity_keypair::RsaPkcs1HashAlg::Sha256,
            _ => unreachable!(),
        };
        crorust_common::crypto::identity_keypair::verify_cert_rsa_pkcs1_signature(
            leaf_der,
            &toc_compressed,
            &sig_bytes,
            rsa_alg,
        )
        .context("XAR <signature style=\"RSA\"> PKCS#1 v1.5 signature verification failed")?;

        crorust_common::crypto::trust::verify_x509_chain_with_ekus(
            leaf_der,
            intermediates,
            &roots,
            Some(APPLE_XAR_ALLOWED_EKUS),
            None,
            std::time::Duration::from_secs(300),
            true,
        )
        .context("XAR RSA certificate chain does not anchor to pinned Apple Root CA")?;
    }

    Ok(())
}

struct PbzxReader<R: Read> {
    inner: R,
    raw_buf: Vec<u8>,
    cur_chunk: Vec<u8>,
    cur_pos: usize,
    total_emitted: u64,
    finished: bool,
}

impl<R: Read> PbzxReader<R> {
    /// Creates a streaming `pbzx` decoder after the 4-byte `pbzx` magic has already been consumed.
    fn from_after_magic(mut inner: R) -> Result<Self> {
        let mut flags_buf = [0u8; 8];
        inner
            .read_exact(&mut flags_buf)
            .context("Failed reading pbzx header flags")?;
        Ok(Self {
            inner,
            raw_buf: Vec::new(),
            cur_chunk: Vec::new(),
            cur_pos: 0,
            total_emitted: 0,
            finished: false,
        })
    }

    fn load_next_chunk(&mut self) -> Result<bool> {
        let mut chunk_hdr = [0u8; 16];
        let mut first = [0u8; 1];
        match self.inner.read(&mut first) {
            Ok(0) => {
                self.finished = true;
                return Ok(false);
            }
            Ok(_) => {
                chunk_hdr[0] = first[0];
                self.inner
                    .read_exact(&mut chunk_hdr[1..])
                    .context("Truncated pbzx chunk header")?;
            }
            Err(e) => return Err(e.into()),
        }
        let uncompressed_len = u64::from_be_bytes(chunk_hdr[0..8].try_into().unwrap());
        let compressed_len = u64::from_be_bytes(chunk_hdr[8..16].try_into().unwrap());
        if compressed_len > MAX_PBZX_CHUNK_BYTES {
            return Err(anyhow::Error::new(PkgSecurityError(format!(
                "pbzx chunk compressed length ({compressed_len} bytes) exceeds maximum allowed ({MAX_PBZX_CHUNK_BYTES} bytes)"
            ))));
        }
        if uncompressed_len > MAX_PBZX_UNCOMPRESSED_CHUNK_BYTES {
            return Err(anyhow::Error::new(PkgSecurityError(format!(
                "pbzx chunk uncompressed length ({uncompressed_len} bytes) exceeds maximum allowed ({MAX_PBZX_UNCOMPRESSED_CHUNK_BYTES} bytes)"
            ))));
        }

        self.raw_buf.clear();
        (&mut self.inner)
            .take(compressed_len)
            .read_to_end(&mut self.raw_buf)?;
        anyhow::ensure!(
            self.raw_buf.len() as u64 == compressed_len,
            "Truncated pbzx chunk: expected {compressed_len} bytes, got {}",
            self.raw_buf.len()
        );

        self.cur_chunk.clear();
        self.cur_pos = 0;
        let written = if self.raw_buf.starts_with(b"\xfd7zX") {
            let chunk_cap = if uncompressed_len > 0 {
                uncompressed_len
            } else {
                MAX_PBZX_UNCOMPRESSED_CHUNK_BYTES
            };
            let decompressor = xz2::read::XzDecoder::new(&self.raw_buf[..]);
            let mut limited = decompressor.take(chunk_cap.saturating_add(1));
            limited
                .read_to_end(&mut self.cur_chunk)
                .context("Failed decompressing XZ chunk in pbzx payload")?;
            let n = self.cur_chunk.len() as u64;
            if n > chunk_cap {
                return Err(anyhow::Error::new(PkgSecurityError(format!(
                    "pbzx XZ chunk decompressed size exceeds limit ({chunk_cap} bytes)"
                ))));
            }
            n
        } else {
            self.cur_chunk.extend_from_slice(&self.raw_buf);
            self.cur_chunk.len() as u64
        };

        self.total_emitted = self.total_emitted.checked_add(written).ok_or_else(|| {
            anyhow::Error::new(PkgSecurityError(
                "pbzx total decompressed size overflow".into(),
            ))
        })?;
        if self.total_emitted > MAX_PBZX_TOTAL_UNCOMPRESSED_BYTES {
            return Err(anyhow::Error::new(PkgSecurityError(format!(
                "pbzx total decompressed size exceeds limit ({MAX_PBZX_TOTAL_UNCOMPRESSED_BYTES} bytes)"
            ))));
        }
        Ok(true)
    }

    fn into_inner(self) -> R {
        self.inner
    }
}

impl<R: Read> Read for PbzxReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        while self.cur_pos >= self.cur_chunk.len() {
            if self.finished {
                return Ok(0);
            }
            match self.load_next_chunk() {
                Ok(true) => {}
                Ok(false) => return Ok(0),
                Err(e) => return Err(std::io::Error::other(e)),
            }
        }
        let avail = &self.cur_chunk[self.cur_pos..];
        let to_copy = avail.len().min(buf.len());
        buf[..to_copy].copy_from_slice(&avail[..to_copy]);
        self.cur_pos += to_copy;
        Ok(to_copy)
    }
}

/// Bounded in-memory fuzz entrypoint exercising `PbzxReader` without touching disk.
#[cfg(feature = "unstable-internals")]
pub fn fuzz_pbzx_stream(data: &[u8]) -> Result<()> {
    let mut cursor = std::io::Cursor::new(data);
    let mut magic = [0u8; 4];
    cursor.read_exact(&mut magic)?;
    anyhow::ensure!(&magic == b"pbzx", "not pbzx");
    let reader = PbzxReader::from_after_magic(cursor)?;
    let mut limited = reader.take(1024 * 1024);
    let _ = std::io::copy(&mut limited, &mut std::io::sink())?;
    Ok(())
}

pub(crate) fn extract_xar_pbzx(pkg_path: &Path, staging: &Path) -> Result<()> {
    let mut file = File::open(pkg_path)?;
    let (heap_offset, cksum_alg, toc_compressed, toc_meta) = read_xar_header_and_toc(&mut file)?;
    let toc_cksum = toc_meta.toc_checksum.ok_or_else(|| {
        anyhow::Error::new(PkgSecurityError(
            "XAR TOC is missing required <checksum> element".into(),
        ))
    })?;
    let _ = verify_xar_toc_checksum(
        &mut file,
        heap_offset,
        cksum_alg,
        &toc_cksum,
        &toc_compressed,
    )?;

    let payload_info = toc_meta
        .payload
        .context("Failed to locate Payload metadata in XAR TOC")?;

    let payload_seek = heap_offset
        .checked_add(payload_info.offset)
        .ok_or_else(|| {
            anyhow::Error::new(PkgSecurityError(
                "XAR heap + payload offset overflow".into(),
            ))
        })?;
    file.seek(SeekFrom::Start(payload_seek))?;

    let unpacked = staging.join("unpacked");
    std::fs::create_dir_all(&unpacked)?;

    // Bound all reads strictly to `payload_info.length` so trailing XAR heap entries
    // (such as `Metadata` XML in `.xip` archives) are never misinterpreted as pbzx chunks,
    // and stream-hash through HashingReader to verify `<archived-checksum>`.
    let mut payload_reader = HashingReader::new(
        (&mut file).take(payload_info.length),
        payload_info.archived_checksum.as_ref(),
    )?;

    // Check if payload starts with pbzx stream
    let mut p_magic = [0u8; 4];
    payload_reader.read_exact(&mut p_magic)?;

    if &p_magic == b"pbzx" {
        let mut pbzx_reader = PbzxReader::from_after_magic(payload_reader)?;
        let unpack_res = ApplePkgExtractor::unpack_payload_reader(&mut pbzx_reader, &unpacked);
        // Drain any remaining pbzx chunks (catching truncated trailing chunk headers) and then
        // drain any trailing payload bytes before verifying `<archived-checksum>`.
        let pbzx_drain_res = std::io::copy(&mut pbzx_reader, &mut std::io::sink());
        let mut payload_reader = pbzx_reader.into_inner();
        let drain_res = std::io::copy(&mut payload_reader, &mut std::io::sink());
        unpack_res?;
        pbzx_drain_res?;
        drain_res?;
        payload_reader.verify_checksum()?;
        Ok(())
    } else if p_magic[0..2] == [0x1f, 0x8b] {
        // Gzip-compressed flat .pkg payload
        let raw_path = staging.join("payload.gz");
        {
            use std::io::Write;
            let mut raw_out = std::io::BufWriter::new(File::create(&raw_path)?);
            raw_out.write_all(&p_magic)?;
            let copied = std::io::copy(&mut payload_reader, &mut raw_out)?;
            let total_copied = 4 + copied;
            anyhow::ensure!(
                total_copied == payload_info.length,
                "Truncated XAR gzip payload: expected {} bytes, got {total_copied}",
                payload_info.length
            );
        }
        payload_reader.verify_checksum()?;
        let gz_file = std::io::BufReader::new(File::open(&raw_path)?);
        let mut gz_decoder = flate2::read::GzDecoder::new(gz_file)
            .take(MAX_PBZX_TOTAL_UNCOMPRESSED_BYTES.saturating_add(1));
        let cpio_path = staging.join("payload.cpio");
        let mut cpio_out = std::io::BufWriter::new(File::create(&cpio_path)?);
        let decompressed = std::io::copy(&mut gz_decoder, &mut cpio_out)
            .context("Failed decompressing gzip XAR payload")?;
        if decompressed > MAX_PBZX_TOTAL_UNCOMPRESSED_BYTES {
            return Err(anyhow::Error::new(PkgSecurityError(format!(
                "gzip XAR payload decompressed size exceeds limit ({MAX_PBZX_TOTAL_UNCOMPRESSED_BYTES} bytes)"
            ))));
        }
        drop(cpio_out);
        let _ = std::fs::remove_file(&raw_path);
        ApplePkgExtractor::unpack_payload_archive(&cpio_path, &unpacked)?;
        let _ = std::fs::remove_file(&cpio_path);
        Ok(())
    } else {
        // Raw uncompressed payload
        let raw_path = staging.join("payload.raw");
        {
            use std::io::Write;
            let mut raw_out = std::io::BufWriter::new(File::create(&raw_path)?);
            raw_out.write_all(&p_magic)?;
            let copied = std::io::copy(&mut payload_reader, &mut raw_out)?;
            let total_copied = 4 + copied;
            anyhow::ensure!(
                total_copied == payload_info.length,
                "Truncated XAR raw payload: expected {} bytes, got {total_copied}",
                payload_info.length
            );
        }
        payload_reader.verify_checksum()?;
        ApplePkgExtractor::unpack_payload_archive(&raw_path, &unpacked)?;
        let _ = std::fs::remove_file(&raw_path);
        Ok(())
    }
}

fn verify_xar_toc_checksum(
    file: &mut File,
    heap_offset: u64,
    cksum_alg: u32,
    toc_cksum: &TocChecksum,
    toc_compressed: &[u8],
) -> Result<Vec<u8>> {
    let expected_len: u64 = match (cksum_alg, toc_cksum.style.to_ascii_lowercase().as_str()) {
        (XAR_CKSUM_SHA1, "sha1") => 20,
        (XAR_CKSUM_SHA256, "sha256") => 32,
        (_, style) => {
            return Err(anyhow::Error::new(PkgSecurityError(format!(
                "XAR TOC <checksum style=\"{style}\"> does not match header cksum_alg ({cksum_alg})"
            ))));
        }
    };
    if toc_cksum.size != expected_len {
        return Err(anyhow::Error::new(PkgSecurityError(format!(
            "XAR TOC checksum size ({}) does not match expected {expected_len} bytes",
            toc_cksum.size
        ))));
    }
    let seek_pos = heap_offset.checked_add(toc_cksum.offset).ok_or_else(|| {
        anyhow::Error::new(PkgSecurityError(
            "XAR TOC checksum heap offset overflow".into(),
        ))
    })?;
    file.seek(SeekFrom::Start(seek_pos))?;
    let mut recorded = vec![0u8; expected_len as usize];
    file.read_exact(&mut recorded)
        .context("Failed reading XAR TOC checksum bytes from heap")?;

    let actual: Vec<u8> = match cksum_alg {
        XAR_CKSUM_SHA1 => Sha1::digest(toc_compressed).to_vec(),
        XAR_CKSUM_SHA256 => Sha256::digest(toc_compressed).to_vec(),
        _ => unreachable!(),
    };
    if actual != recorded {
        return Err(anyhow::Error::new(PkgSecurityError(
            "XAR TOC checksum mismatch (corrupt or tampered Table of Contents)".into(),
        )));
    }
    Ok(actual)
}

#[cfg(test)]
pub(crate) fn parse_payload_location_from_toc(xml: &str) -> Option<PayloadLocation> {
    parse_toc_metadata(xml).ok().and_then(|m| m.payload)
}

/// In-memory XAR TOC XML parser exposed for `cargo-fuzz` (`fuzz_apple_pkg`) and tests.
#[cfg_attr(not(feature = "unstable-internals"), allow(dead_code))]
pub fn parse_toc_metadata_for_fuzz(xml: &str) -> Result<()> {
    let _ = parse_toc_metadata(xml)?;
    Ok(())
}

pub(crate) fn parse_toc_metadata(xml: &str) -> Result<TocMetadata> {
    use quick_xml::events::Event;
    use quick_xml::Reader;

    #[derive(Default)]
    struct FileState {
        name: Option<String>,
        offset: Option<u64>,
        length: Option<u64>,
        archived_checksum: Option<(String, String)>,
        in_data: bool,
        archived_checksum_style: Option<String>,
    }

    #[derive(Default)]
    struct TocChecksumState {
        style: Option<String>,
        offset: Option<u64>,
        size: Option<u64>,
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum ActiveSigKind {
        Rsa,
        Cms,
    }

    #[derive(Default)]
    struct SignatureState {
        style: Option<String>,
        offset: Option<u64>,
        size: Option<u64>,
        cert_chain_der: Vec<Vec<u8>>,
    }

    enum ActiveField {
        Name,
        Offset,
        Length,
        ArchivedChecksum,
        TocChecksumOffset,
        TocChecksumSize,
        SigOffset,
        SigSize,
        SigCert,
    }

    let mut reader = Reader::from_str(xml);
    let mut stack: Vec<FileState> = Vec::new();
    let mut in_toc_checksum = false;
    let mut toc_cksum_state = TocChecksumState::default();
    let mut active_sig_kind: Option<ActiveSigKind> = None;
    let mut in_key_info = false;
    let mut in_x509_data = false;
    let mut sig_state = SignatureState::default();
    let mut active: Option<ActiveField> = None;
    let mut text_buf = String::new();
    let mut buf = Vec::new();

    let mut found_payload: Option<PayloadLocation> = None;
    let mut found_toc_checksum: Option<TocChecksum> = None;
    let mut found_rsa_signature: Option<XarSignature> = None;
    let mut found_x_signature: Option<XarSignature> = None;

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => match e.name().as_ref() {
                "file" => stack.push(FileState::default()),
                "checksum" if stack.is_empty() && !in_toc_checksum => {
                    in_toc_checksum = true;
                    toc_cksum_state = TocChecksumState::default();
                    for attr in e.attributes() {
                        let attr = attr.context("Malformed XML attribute in XAR TOC <checksum>")?;
                        if attr.key.as_ref() == "style" {
                            toc_cksum_state.style = Some(attr.value.into_owned());
                        }
                    }
                }
                "signature" if stack.is_empty() && active_sig_kind.is_none() => {
                    active_sig_kind = Some(ActiveSigKind::Rsa);
                    sig_state = SignatureState::default();
                    for attr in e.attributes() {
                        let attr =
                            attr.context("Malformed XML attribute in XAR TOC <signature>")?;
                        if attr.key.as_ref() == "style" {
                            sig_state.style = Some(attr.value.into_owned());
                        }
                    }
                }
                "x-signature" if stack.is_empty() && active_sig_kind.is_none() => {
                    active_sig_kind = Some(ActiveSigKind::Cms);
                    sig_state = SignatureState::default();
                    for attr in e.attributes() {
                        let attr =
                            attr.context("Malformed XML attribute in XAR TOC <x-signature>")?;
                        if attr.key.as_ref() == "style" {
                            sig_state.style = Some(attr.value.into_owned());
                        }
                    }
                }
                "KeyInfo" if active_sig_kind.is_some() => {
                    in_key_info = true;
                }
                "X509Data" if active_sig_kind.is_some() && in_key_info => {
                    in_x509_data = true;
                }
                "X509Certificate" if active_sig_kind.is_some() && in_key_info && in_x509_data => {
                    active = Some(ActiveField::SigCert);
                    text_buf.clear();
                }
                "offset" if active_sig_kind.is_some() => {
                    active = Some(ActiveField::SigOffset);
                    text_buf.clear();
                }
                "size" if active_sig_kind.is_some() => {
                    active = Some(ActiveField::SigSize);
                    text_buf.clear();
                }
                "data" => {
                    if let Some(top) = stack.last_mut() {
                        top.in_data = true;
                    }
                }
                "name" if !stack.is_empty() => {
                    active = Some(ActiveField::Name);
                    text_buf.clear();
                }
                "offset" if in_toc_checksum => {
                    active = Some(ActiveField::TocChecksumOffset);
                    text_buf.clear();
                }
                "size" if in_toc_checksum => {
                    active = Some(ActiveField::TocChecksumSize);
                    text_buf.clear();
                }
                "offset" if stack.last().is_some_and(|s| s.in_data) => {
                    active = Some(ActiveField::Offset);
                    text_buf.clear();
                }
                "length" if stack.last().is_some_and(|s| s.in_data) => {
                    active = Some(ActiveField::Length);
                    text_buf.clear();
                }
                "archived-checksum" if stack.last().is_some_and(|s| s.in_data) => {
                    let mut style = None;
                    for attr in e.attributes() {
                        let attr =
                            attr.context("Malformed XML attribute in XAR TOC <archived-checksum>")?;
                        if attr.key.as_ref() == "style" {
                            style = Some(attr.value.into_owned());
                        }
                    }
                    if let Some(top) = stack.last_mut() {
                        top.archived_checksum_style = style;
                    }
                    active = Some(ActiveField::ArchivedChecksum);
                    text_buf.clear();
                }
                _ => {}
            },
            Ok(Event::Text(t)) => {
                if active.is_some() {
                    text_buf.push_str(t.as_ref());
                }
            }
            Ok(Event::End(e)) => match e.name().as_ref() {
                "name" => {
                    if matches!(active, Some(ActiveField::Name)) {
                        if let Some(top) = stack.last_mut() {
                            top.name = Some(text_buf.trim().to_string());
                        }
                        active = None;
                        text_buf.clear();
                    }
                }
                "offset" => match active {
                    Some(ActiveField::TocChecksumOffset) => {
                        toc_cksum_state.offset = text_buf.trim().parse::<u64>().ok();
                        active = None;
                        text_buf.clear();
                    }
                    Some(ActiveField::SigOffset) => {
                        sig_state.offset = text_buf.trim().parse::<u64>().ok();
                        active = None;
                        text_buf.clear();
                    }
                    Some(ActiveField::Offset) => {
                        if let Some(top) = stack.last_mut() {
                            top.offset = text_buf.trim().parse::<u64>().ok();
                        }
                        active = None;
                        text_buf.clear();
                    }
                    _ => {}
                },
                "size" => match active {
                    Some(ActiveField::TocChecksumSize) => {
                        toc_cksum_state.size = text_buf.trim().parse::<u64>().ok();
                        active = None;
                        text_buf.clear();
                    }
                    Some(ActiveField::SigSize) => {
                        sig_state.size = text_buf.trim().parse::<u64>().ok();
                        active = None;
                        text_buf.clear();
                    }
                    _ => {}
                },
                "X509Certificate" => {
                    if matches!(active, Some(ActiveField::SigCert)) {
                        use base64::Engine as _;
                        let cleaned: String =
                            text_buf.chars().filter(|c| !c.is_whitespace()).collect();
                        if !cleaned.is_empty() {
                            let der = base64::engine::general_purpose::STANDARD
                                .decode(&cleaned)
                                .context("Invalid base64 in XAR TOC <X509Certificate>")?;
                            sig_state.cert_chain_der.push(der);
                        }
                        active = None;
                        text_buf.clear();
                    }
                }
                "X509Data" if active_sig_kind.is_some() => {
                    in_x509_data = false;
                }
                "KeyInfo" if active_sig_kind.is_some() => {
                    in_key_info = false;
                    in_x509_data = false;
                }
                "signature" if active_sig_kind == Some(ActiveSigKind::Rsa) => {
                    active_sig_kind = None;
                    in_key_info = false;
                    in_x509_data = false;
                    if let (Some(style), Some(offset), Some(size)) =
                        (sig_state.style.take(), sig_state.offset, sig_state.size)
                    {
                        if found_rsa_signature.is_none() {
                            found_rsa_signature = Some(XarSignature {
                                style,
                                offset,
                                size,
                                cert_chain_der: std::mem::take(&mut sig_state.cert_chain_der),
                            });
                        }
                    }
                }
                "x-signature" if active_sig_kind == Some(ActiveSigKind::Cms) => {
                    active_sig_kind = None;
                    in_key_info = false;
                    in_x509_data = false;
                    if let (Some(style), Some(offset), Some(size)) =
                        (sig_state.style.take(), sig_state.offset, sig_state.size)
                    {
                        if found_x_signature.is_none() {
                            found_x_signature = Some(XarSignature {
                                style,
                                offset,
                                size,
                                cert_chain_der: std::mem::take(&mut sig_state.cert_chain_der),
                            });
                        }
                    }
                }
                "length" => {
                    if matches!(active, Some(ActiveField::Length)) {
                        if let Some(top) = stack.last_mut() {
                            top.length = text_buf.trim().parse::<u64>().ok();
                        }
                        active = None;
                        text_buf.clear();
                    }
                }
                "archived-checksum" => {
                    if matches!(active, Some(ActiveField::ArchivedChecksum)) {
                        if let Some(top) = stack.last_mut() {
                            if let Some(style) = top.archived_checksum_style.take() {
                                top.archived_checksum = Some((style, text_buf.trim().to_string()));
                            }
                        }
                        active = None;
                        text_buf.clear();
                    }
                }
                "checksum" if in_toc_checksum => {
                    in_toc_checksum = false;
                    if let (Some(style), Some(offset), Some(size)) = (
                        toc_cksum_state.style.take(),
                        toc_cksum_state.offset,
                        toc_cksum_state.size,
                    ) {
                        if found_toc_checksum.is_none() {
                            found_toc_checksum = Some(TocChecksum {
                                style,
                                offset,
                                size,
                            });
                        }
                    }
                }
                "data" => {
                    if let Some(top) = stack.last_mut() {
                        top.in_data = false;
                    }
                }
                "file" => {
                    if let Some(entry) = stack.pop() {
                        if matches!(entry.name.as_deref(), Some("Payload") | Some("Content")) {
                            if let (Some(offset), Some(length)) = (entry.offset, entry.length) {
                                if found_payload.is_none() {
                                    found_payload = Some(PayloadLocation {
                                        offset,
                                        length,
                                        archived_checksum: entry.archived_checksum,
                                    });
                                }
                            }
                        }
                    }
                }
                _ => {}
            },
            Ok(Event::Eof) => break,
            Err(e) => bail!("Malformed XAR TOC XML: {e}"),
            _ => {}
        }
        buf.clear();
    }
    Ok(TocMetadata {
        payload: found_payload,
        toc_checksum: found_toc_checksum,
        rsa_signature: found_rsa_signature,
        x_signature: found_x_signature,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // Test-only SHA-1 self-signed RSA-2048 Root CA (`CN=Test Apple Software Update Root CA`,
    // valid 2024-01-01..2040-01-01) sharing the public test key of `IdentityKeypair::debug_identity()`
    // so tests exercise real `allow_legacy_sha1_sig = true` root anchor validation without
    // committing any extra private keys.
    const TEST_SHA1_ROOT_CA_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIDFzCCAf+gAwIBAgIBATANBgkqhkiG9w0BAQUFADAtMSswKQYDVQQDDCJUZXN0
IEFwcGxlIFNvZnR3YXJlIFVwZGF0ZSBSb290IENBMB4XDTI0MDEwMTAwMDAwMFoX
DTQwMDEwMTAwMDAwMFowLTErMCkGA1UEAwwiVGVzdCBBcHBsZSBTb2Z0d2FyZSBV
cGRhdGUgUm9vdCBDQTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAMfC
R9VZb5i7GKe0aIHwqLrqdQHwAVzYZ06e3YSuE+hDWfuMPzp2kJLqlvEU4U99Pbg3
42zHeYAiSoeKdQSVeXrwyu7Y+Zx5IFRSZ6Y+4wLMZDDPU+y1wZ9wYsogfQDiixPO
XtpcYOsDWO3gVM592xSHt0OVK2tGTMph590Lk9p3Tyx8y0GcnlS1kNDyNgDfkoUe
Ha8kn5n6UiCIjJisXVxitjZt64drjAIHzRsXLNcqkhKntmdCh23jKFSvpeJmCcg4
Lr8jtc7uJ4F2G5qnSjgUjIJuES6pi84gd49p4lO647g9L4nfH4LXHsBzSQ+JUmK4
yV+Kye8cts9sqH536iUCAwEAAaNCMEAwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8B
Af8EBAMCAQYwHQYDVR0OBBYEFIGcxk+N5OdyWA0osePjfMPxTl98MA0GCSqGSIb3
DQEBBQUAA4IBAQAnnTDAa8EoUjs8Nx0S3GEWpZ05NXLA77K6iBTjJwU7h5w+6BoE
7UuIcTI/BSTmMkcp1zS3QuYRkFgH3W2+hgANbnzD0jyTwakXgQHnSTItTXbmEjnc
PVuSizpiJx4ly51OcevTcmZoEjMtDU4lTSo53lE/O+Yz6g96vEOio54xb+eD12vX
w5cowjgsR9ajjZIj9frpY+tCDvWlIS+axWBwwtxoA4ZmbiJ0G3iQcVi9lGhe7rz1
hJzXg7JYoJrD9mbnLOL9bmIgbnDM24ZoPbwgXmmTydsXE+UZlZfSkd+qD5fprT0+
2zHGOoOUC8J3fw431rTWbo8GoXuMSBEGCGcn
-----END CERTIFICATE-----
";

    fn encode_x509_cn_name(cn: &str) -> Vec<u8> {
        use crorust_common::crypto::cms::{encode_asn1_oid_der, encode_der_tlv};
        let mut atv = encode_asn1_oid_der(&[2, 5, 4, 3]).unwrap();
        atv.extend_from_slice(&encode_der_tlv(0x0C, cn.as_bytes()));
        encode_der_tlv(0x30, &encode_der_tlv(0x31, &encode_der_tlv(0x30, &atv)))
    }

    fn encode_x509_extension(oid: &[u32], critical: bool, value_der: &[u8]) -> Vec<u8> {
        use crorust_common::crypto::cms::{encode_asn1_oid_der, encode_der_tlv};
        let mut body = encode_asn1_oid_der(oid).unwrap();
        if critical {
            body.extend_from_slice(&[0x01, 0x01, 0xFF]);
        }
        body.extend_from_slice(&encode_der_tlv(0x04, value_der));
        encode_der_tlv(0x30, &body)
    }

    fn build_leaf_cert_signed_by_test_root(
        serial: u8,
        subject_cn: &str,
        eku_oid: &[u32],
        critical_eku: bool,
    ) -> Result<Vec<u8>> {
        use crorust_common::crypto::cms::{encode_asn1_oid_der, encode_der_tlv};
        use crorust_common::crypto::identity_keypair::{IdentityKeypair, SigningKeyAlgorithm};

        let kp = IdentityKeypair::debug_identity();
        let mut sig_alg_body = encode_asn1_oid_der(&[1, 2, 840, 113549, 1, 1, 11])?;
        sig_alg_body.extend_from_slice(&[0x05, 0x00]); // NULL
        let sig_alg = encode_der_tlv(0x30, &sig_alg_body);

        let issuer = encode_x509_cn_name("Test Apple Software Update Root CA");
        let subject = encode_x509_cn_name(subject_cn);
        let mut validity_body = encode_der_tlv(0x17, b"240101000000Z");
        validity_body.extend_from_slice(&encode_der_tlv(0x17, b"400101000000Z"));
        let validity = encode_der_tlv(0x30, &validity_body);

        let ku_ext = encode_x509_extension(&[2, 5, 29, 15], true, &[0x03, 0x02, 0x07, 0x80]);
        let eku_seq = encode_der_tlv(0x30, &encode_asn1_oid_der(eku_oid)?);
        let eku_ext = encode_x509_extension(&[2, 5, 29, 37], critical_eku, &eku_seq);
        let mut exts_body = Vec::new();
        exts_body.extend_from_slice(&ku_ext);
        exts_body.extend_from_slice(&eku_ext);
        let exts_tagged = encode_der_tlv(0xA3, &encode_der_tlv(0x30, &exts_body));

        let mut tbs_body = Vec::new();
        tbs_body.extend_from_slice(&encode_der_tlv(0xA0, &[0x02, 0x01, 0x02])); // v3
        tbs_body.extend_from_slice(&[0x02, 0x01, serial]);
        tbs_body.extend_from_slice(&sig_alg);
        tbs_body.extend_from_slice(&issuer);
        tbs_body.extend_from_slice(&validity);
        tbs_body.extend_from_slice(&subject);
        tbs_body.extend_from_slice(kp.spki_der());
        tbs_body.extend_from_slice(&exts_tagged);
        let tbs = encode_der_tlv(0x30, &tbs_body);

        let sig = kp.sign_with_algorithm(SigningKeyAlgorithm::RsaPkcs1v15Sha256, &tbs)?;
        let mut sig_bit_str = Vec::with_capacity(1 + sig.len());
        sig_bit_str.push(0x00);
        sig_bit_str.extend_from_slice(&sig);

        let mut cert_body = Vec::new();
        cert_body.extend_from_slice(&tbs);
        cert_body.extend_from_slice(&sig_alg);
        cert_body.extend_from_slice(&encode_der_tlv(0x03, &sig_bit_str));
        Ok(encode_der_tlv(0x30, &cert_body))
    }

    fn build_signed_xar_bytes(
        sig_tag_xml: &str,
        sign_fn: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
    ) -> Result<(Vec<u8>, usize, usize)> {
        use flate2::write::ZlibEncoder;
        use flate2::Compression;
        use std::io::Write;

        let toc_xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><xar><toc><checksum style="sha256"><offset>0</offset><size>32</size></checksum>{sig_tag_xml}</toc></xar>"#
        );
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(toc_xml.as_bytes())?;
        let toc_compressed = enc.finish()?;
        let toc_digest = Sha256::digest(&toc_compressed);
        let sig_bytes = sign_fn(&toc_compressed)?;

        let mut xar = Vec::new();
        xar.extend_from_slice(b"xar!");
        xar.extend_from_slice(&28u16.to_be_bytes());
        xar.extend_from_slice(&1u16.to_be_bytes());
        xar.extend_from_slice(&(toc_compressed.len() as u64).to_be_bytes());
        xar.extend_from_slice(&(toc_xml.len() as u64).to_be_bytes());
        xar.extend_from_slice(&XAR_CKSUM_SHA256.to_be_bytes());
        let toc_start = xar.len();
        xar.extend_from_slice(&toc_compressed);
        xar.extend_from_slice(&toc_digest);
        let sig_start = xar.len();
        xar.extend_from_slice(&sig_bytes);
        Ok((xar, toc_start, sig_start))
    }

    #[test]
    fn test_apple01_rsa_signature_with_critical_swu_eku_and_sha1_root_succeeds_and_rejects_tampering(
    ) -> Result<()> {
        use base64::Engine as _;
        use crorust_common::crypto::identity_keypair::{IdentityKeypair, SigningKeyAlgorithm};
        use crorust_common::crypto::trust::OID_EKU_APPLE_SOFTWARE_UPDATE;

        let kp = IdentityKeypair::debug_identity();
        let leaf_der = build_leaf_cert_signed_by_test_root(
            2,
            "Software Update",
            OID_EKU_APPLE_SOFTWARE_UPDATE,
            true,
        )?;
        let leaf_b64 = base64::engine::general_purpose::STANDARD.encode(&leaf_der);
        let rsa_tag = format!(
            r#"<signature style="RSA"><offset>32</offset><size>256</size><KeyInfo><X509Data><X509Certificate>{leaf_b64}</X509Certificate></X509Data></KeyInfo></signature>"#
        );

        let (xar, toc_start, sig_start) = build_signed_xar_bytes(&rsa_tag, |toc| {
            kp.sign_with_algorithm(SigningKeyAlgorithm::RsaPkcs1v15Sha256, toc)
        })?;

        let tmp = tempfile::tempdir()?;
        let ok_pkg = tmp.path().join("valid_rsa.pkg");
        std::fs::write(&ok_pkg, &xar)?;
        verify_xar_signature(&ok_pkg, TEST_SHA1_ROOT_CA_PEM.as_bytes())?;

        // Flip 1 byte in `toc_compressed` -> must fail.
        let mut tampered_toc = xar.clone();
        tampered_toc[toc_start + 4] ^= 0x01;
        let toc_pkg = tmp.path().join("tampered_toc.pkg");
        std::fs::write(&toc_pkg, &tampered_toc)?;
        assert!(
            verify_xar_signature(&toc_pkg, TEST_SHA1_ROOT_CA_PEM.as_bytes()).is_err(),
            "tampered TOC must fail verification"
        );

        // Flip 1 byte in RSA signature -> must fail.
        let mut tampered_sig = xar;
        tampered_sig[sig_start] ^= 0x80;
        let sig_pkg = tmp.path().join("tampered_sig.pkg");
        std::fs::write(&sig_pkg, &tampered_sig)?;
        assert!(
            verify_xar_signature(&sig_pkg, TEST_SHA1_ROOT_CA_PEM.as_bytes()).is_err(),
            "tampered RSA signature must fail verification"
        );

        // Leaf with TLS Server Auth EKU (1.3.6.1.5.5.7.3.1) -> must fail.
        let wrong_eku_der = build_leaf_cert_signed_by_test_root(
            3,
            "Wrong EKU",
            &[1, 3, 6, 1, 5, 5, 7, 3, 1],
            true,
        )?;
        let wrong_b64 = base64::engine::general_purpose::STANDARD.encode(&wrong_eku_der);
        let wrong_tag = format!(
            r#"<signature style="RSA"><offset>32</offset><size>256</size><KeyInfo><X509Data><X509Certificate>{wrong_b64}</X509Certificate></X509Data></KeyInfo></signature>"#
        );
        let (wrong_xar, _, _) = build_signed_xar_bytes(&wrong_tag, |toc| {
            kp.sign_with_algorithm(SigningKeyAlgorithm::RsaPkcs1v15Sha256, toc)
        })?;
        let wrong_pkg = tmp.path().join("wrong_eku.pkg");
        std::fs::write(&wrong_pkg, &wrong_xar)?;
        assert!(
            verify_xar_signature(&wrong_pkg, TEST_SHA1_ROOT_CA_PEM.as_bytes()).is_err(),
            "leaf cert with TLS Server Auth EKU must be rejected"
        );

        Ok(())
    }

    #[test]
    fn test_apple01_cms_signature_single_hash_over_toc_compressed_succeeds() -> Result<()> {
        use base64::Engine as _;
        use crorust_common::crypto::cms::{
            CmsContentMode, CmsSignedDataBuilder, RsaCmsSigOidMode, OID_ID_DATA,
        };
        use crorust_common::crypto::identity_keypair::{IdentityKeypair, SigningKeyAlgorithm};
        use crorust_common::crypto::trust::OID_EKU_APPLE_SOFTWARE_UPDATE;

        let debug_kp = IdentityKeypair::debug_identity();
        let leaf_der = build_leaf_cert_signed_by_test_root(
            4,
            "CMS Software Update",
            OID_EKU_APPLE_SOFTWARE_UPDATE,
            true,
        )?;
        let leaf_pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            base64::engine::general_purpose::STANDARD.encode(&leaf_der),
            base64::engine::general_purpose::STANDARD.encode(debug_kp.private_key_pkcs8_der()),
        );
        let leaf_kp = IdentityKeypair::new(&leaf_pem)?;

        // Compute exact DER length (independent of TOC bytes because signature & digest sizes are fixed).
        let sample_cms = CmsSignedDataBuilder {
            signer: &leaf_kp,
            algorithm: SigningKeyAlgorithm::RsaPkcs1v15Sha256,
            content_type_oid: OID_ID_DATA,
            content_mode: CmsContentMode::Detached {
                external_data: b"sample",
            },
            rsa_oid_mode: RsaCmsSigOidMode::Sha256WithRsa,
            timestamp_attr_oid: None,
        }
        .build_der(None)?;
        let cms_tag = format!(
            r#"<x-signature style="CMS"><offset>32</offset><size>{}</size></x-signature>"#,
            sample_cms.len()
        );
        let (xar, _, _) = build_signed_xar_bytes(&cms_tag, |toc| {
            let der = CmsSignedDataBuilder {
                signer: &leaf_kp,
                algorithm: SigningKeyAlgorithm::RsaPkcs1v15Sha256,
                content_type_oid: OID_ID_DATA,
                content_mode: CmsContentMode::Detached { external_data: toc },
                rsa_oid_mode: RsaCmsSigOidMode::Sha256WithRsa,
                timestamp_attr_oid: None,
            }
            .build_der(None)?;
            assert_eq!(der.len(), sample_cms.len());
            Ok(der)
        })?;

        let tmp = tempfile::tempdir()?;
        let cms_pkg = tmp.path().join("valid_cms.pkg");
        std::fs::write(&cms_pkg, &xar)?;
        verify_xar_signature(&cms_pkg, TEST_SHA1_ROOT_CA_PEM.as_bytes())?;
        Ok(())
    }

    #[test]
    fn test_parse_payload_location_ignores_xml_comments() {
        let toc = r#"<?xml version="1.0" encoding="UTF-8"?>
<xar>
  <toc>
    <!-- <file><name>Payload</name><data><offset>0</offset><length>1</length></data></file> -->
    <file id="1">
      <name>Payload</name>
      <data>
        <offset>4096</offset>
        <length>8192</length>
      </data>
    </file>
  </toc>
</xar>"#;
        let loc = parse_payload_location_from_toc(toc).expect("must find real Payload");
        assert_eq!(loc.offset, 4096);
        assert_eq!(loc.length, 8192);
    }

    #[test]
    fn test_crafted_50_byte_xar_toc_rejects_oom_allocation() {
        let tmp = tempfile::tempdir().unwrap();
        let pkg = tmp.path().join("crafted.pkg");
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"xar!");
        bytes.extend_from_slice(&28u16.to_be_bytes()); // header size
        bytes.extend_from_slice(&1u16.to_be_bytes()); // version
        bytes.extend_from_slice(&(60_000_000u64).to_be_bytes()); // toc_compressed_len = 60MB
        bytes.extend_from_slice(&(60_000_000u64).to_be_bytes()); // toc_uncompressed_len
        bytes.extend_from_slice(&1u32.to_be_bytes()); // sha1
        bytes.extend_from_slice(&[0u8; 22]); // 50 bytes total
        std::fs::write(&pkg, &bytes).unwrap();

        let err = extract_xar_pbzx(&pkg, &tmp.path().join("out"))
            .expect_err("truncated 50-byte XAR claiming 60MB TOC must fail");
        assert!(
            err.to_string().contains("Truncated XAR Table of Contents"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn test_parse_toc_metadata_rejects_malformed_xml() {
        let err = parse_toc_metadata("<xar><toc><file><unclosed").unwrap_err();
        assert!(err.to_string().contains("Malformed XAR TOC XML"));
    }
}
