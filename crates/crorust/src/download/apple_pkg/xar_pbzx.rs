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
    pub(crate) x_signature: Option<XarSignature>,
}

enum PayloadHasher {
    None,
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
        let hasher = match archived_checksum {
            None => PayloadHasher::None,
            Some((style, expected_hex)) => {
                let s = style.to_ascii_lowercase();
                match s.as_str() {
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
                }
            }
        };
        Ok(Self { inner, hasher })
    }

    fn verify_checksum(self) -> Result<()> {
        match self.hasher {
            PayloadHasher::None => Ok(()),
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
                PayloadHasher::None => {}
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

/// Verifies the detached `<x-signature style="CMS">` signature over the XAR TOC checksum
/// digest and anchors the signer certificate chain to `trusted_roots_pem`.
pub(crate) fn verify_xar_cms_signature(pkg_path: &Path, trusted_roots_pem: &[u8]) -> Result<()> {
    let mut file = File::open(pkg_path)?;
    let (heap_offset, cksum_alg, toc_compressed, toc_meta) = read_xar_header_and_toc(&mut file)?;
    let toc_cksum = toc_meta.toc_checksum.as_ref().ok_or_else(|| {
        anyhow::Error::new(PkgSecurityError(
            "XAR TOC is missing required <checksum> element".into(),
        ))
    })?;
    let expected_toc_digest = verify_xar_toc_checksum(
        &mut file,
        heap_offset,
        cksum_alg,
        toc_cksum,
        &toc_compressed,
    )?;

    let xsig = toc_meta.x_signature.as_ref().ok_or_else(|| {
        anyhow::Error::new(PkgSecurityError(
            "XAR archive is missing required <x-signature style=\"CMS\">".into(),
        ))
    })?;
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
        Some(&expected_toc_digest),
        false,
    )
    .context("XAR CMS SignedData verification over TOC digest failed")?;

    let mut intermediates: Vec<Vec<u8>> = if verified.chain_der.len() > 1 {
        verified.chain_der[1..].to_vec()
    } else {
        Vec::new()
    };
    for cert in &xsig.cert_chain_der {
        if *cert != verified.cert_der && !intermediates.contains(cert) {
            intermediates.push(cert.clone());
        }
    }

    let roots = [trusted_roots_pem.to_vec()];
    crorust_common::crypto::trust::verify_x509_chain(
        &verified.cert_der,
        &intermediates,
        &roots,
        None,
        None,
        std::time::Duration::from_secs(300),
        false,
    )
    .context("XAR CMS certificate chain does not anchor to pinned Apple Root CA")?;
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
        // pbzx stream format:
        // 4 bytes: 'pbzx'
        // 8 bytes: flags (big-endian u64)
        // Sequence of chunks:
        //   8 bytes: uncompressed length (be u64)
        //   8 bytes: compressed length (be u64)
        //   compressed bytes
        let mut flags_buf = [0u8; 8];
        payload_reader.read_exact(&mut flags_buf)?;

        let cpio_path = staging.join("payload.cpio");
        {
            let mut cpio_out = std::io::BufWriter::new(File::create(&cpio_path)?);
            let mut chunk_hdr = [0u8; 16];
            let mut total_uncompressed: u64 = 0;

            loop {
                let mut first = [0u8; 1];
                match payload_reader.read(&mut first) {
                    Ok(0) => break,
                    Ok(_) => {
                        chunk_hdr[0] = first[0];
                        payload_reader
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

                let mut chunk_buf = Vec::new();
                (&mut payload_reader)
                    .take(compressed_len)
                    .read_to_end(&mut chunk_buf)?;
                anyhow::ensure!(
                    chunk_buf.len() as u64 == compressed_len,
                    "Truncated pbzx chunk: expected {compressed_len} bytes, got {}",
                    chunk_buf.len()
                );

                // Check if chunk is XZ compressed
                let written = if chunk_buf.starts_with(b"\xfd7zX") {
                    let chunk_cap = if uncompressed_len > 0 {
                        uncompressed_len
                    } else {
                        MAX_PBZX_UNCOMPRESSED_CHUNK_BYTES
                    };
                    let decompressor = xz2::read::XzDecoder::new(&chunk_buf[..]);
                    let mut limited = decompressor.take(chunk_cap.saturating_add(1));
                    let n = std::io::copy(&mut limited, &mut cpio_out)
                        .context("Failed decompressing XZ chunk in pbzx payload")?;
                    if n > chunk_cap {
                        return Err(anyhow::Error::new(PkgSecurityError(format!(
                            "pbzx XZ chunk decompressed size exceeds limit ({chunk_cap} bytes)"
                        ))));
                    }
                    n
                } else {
                    use std::io::Write;
                    cpio_out.write_all(&chunk_buf)?;
                    chunk_buf.len() as u64
                };

                total_uncompressed = total_uncompressed.checked_add(written).ok_or_else(|| {
                    anyhow::Error::new(PkgSecurityError(
                        "pbzx total decompressed size overflow".into(),
                    ))
                })?;
                if total_uncompressed > MAX_PBZX_TOTAL_UNCOMPRESSED_BYTES {
                    return Err(anyhow::Error::new(PkgSecurityError(format!(
                        "pbzx total decompressed size exceeds limit ({MAX_PBZX_TOTAL_UNCOMPRESSED_BYTES} bytes)"
                    ))));
                }
            }
        }

        // Drain any remaining bytes if pbzx ended early, then verify `<archived-checksum>`.
        std::io::copy(&mut payload_reader, &mut std::io::sink())?;
        payload_reader.verify_checksum()?;

        // Inflate CPIO or Apple Archive (YAA1/AA01) into `unpacked` directory
        ApplePkgExtractor::unpack_payload_archive(&cpio_path, &unpacked)?;
        let _ = std::fs::remove_file(&cpio_path);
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

    #[derive(Default)]
    struct XSignatureState {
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
        XSigOffset,
        XSigSize,
        XSigCert,
    }

    let mut reader = Reader::from_str(xml);
    let mut stack: Vec<FileState> = Vec::new();
    let mut in_toc_checksum = false;
    let mut toc_cksum_state = TocChecksumState::default();
    let mut in_x_signature = false;
    let mut in_key_info = false;
    let mut in_x509_data = false;
    let mut x_sig_state = XSignatureState::default();
    let mut active: Option<ActiveField> = None;
    let mut text_buf = String::new();
    let mut buf = Vec::new();

    let mut found_payload: Option<PayloadLocation> = None;
    let mut found_toc_checksum: Option<TocChecksum> = None;
    let mut found_x_signature: Option<XarSignature> = None;

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => match e.name().as_ref() {
                "file" => stack.push(FileState::default()),
                "checksum" if stack.is_empty() && !in_toc_checksum => {
                    in_toc_checksum = true;
                    toc_cksum_state = TocChecksumState::default();
                    for attr in e.attributes().flatten() {
                        if attr.key.as_ref() == "style" {
                            toc_cksum_state.style = Some(attr.value.into_owned());
                        }
                    }
                }
                "x-signature" if stack.is_empty() && !in_x_signature => {
                    in_x_signature = true;
                    x_sig_state = XSignatureState::default();
                    for attr in e.attributes().flatten() {
                        if attr.key.as_ref() == "style" {
                            x_sig_state.style = Some(attr.value.into_owned());
                        }
                    }
                }
                "KeyInfo" if in_x_signature => {
                    in_key_info = true;
                }
                "X509Data" if in_x_signature && in_key_info => {
                    in_x509_data = true;
                }
                "X509Certificate" if in_x_signature && in_key_info && in_x509_data => {
                    active = Some(ActiveField::XSigCert);
                    text_buf.clear();
                }
                "offset" if in_x_signature => {
                    active = Some(ActiveField::XSigOffset);
                    text_buf.clear();
                }
                "size" if in_x_signature => {
                    active = Some(ActiveField::XSigSize);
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
                    for attr in e.attributes().flatten() {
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
                    Some(ActiveField::XSigOffset) => {
                        x_sig_state.offset = text_buf.trim().parse::<u64>().ok();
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
                    Some(ActiveField::XSigSize) => {
                        x_sig_state.size = text_buf.trim().parse::<u64>().ok();
                        active = None;
                        text_buf.clear();
                    }
                    _ => {}
                },
                "X509Certificate" => {
                    if matches!(active, Some(ActiveField::XSigCert)) {
                        use base64::Engine as _;
                        let cleaned: String =
                            text_buf.chars().filter(|c| !c.is_whitespace()).collect();
                        if !cleaned.is_empty() {
                            if let Ok(der) =
                                base64::engine::general_purpose::STANDARD.decode(&cleaned)
                            {
                                x_sig_state.cert_chain_der.push(der);
                            }
                        }
                        active = None;
                        text_buf.clear();
                    }
                }
                "X509Data" if in_x_signature => {
                    in_x509_data = false;
                }
                "KeyInfo" if in_x_signature => {
                    in_key_info = false;
                    in_x509_data = false;
                }
                "x-signature" if in_x_signature => {
                    in_x_signature = false;
                    in_key_info = false;
                    in_x509_data = false;
                    if let (Some(style), Some(offset), Some(size)) = (
                        x_sig_state.style.take(),
                        x_sig_state.offset,
                        x_sig_state.size,
                    ) {
                        if found_x_signature.is_none() {
                            found_x_signature = Some(XarSignature {
                                style,
                                offset,
                                size,
                                cert_chain_der: std::mem::take(&mut x_sig_state.cert_chain_der),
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
        x_signature: found_x_signature,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
