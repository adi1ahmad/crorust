//! XAR table-of-contents parsing and bounded `pbzx` XZ chunk streaming
//! for Apple `.pkg` and Xcode `.xip` archives.

use anyhow::{bail, Context, Result};
use flate2::read::ZlibDecoder;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use super::{ApplePkgExtractor, PkgSecurityError};

pub(crate) const MAX_XAR_TOC_COMPRESSED_BYTES: u64 = 64 * 1024 * 1024;
pub(crate) const MAX_XAR_TOC_UNCOMPRESSED_BYTES: u64 = 128 * 1024 * 1024;
pub(crate) const MAX_PBZX_CHUNK_BYTES: u64 = 256 * 1024 * 1024;
pub(crate) const MAX_PBZX_UNCOMPRESSED_CHUNK_BYTES: u64 = 512 * 1024 * 1024;
pub(crate) const MAX_PBZX_TOTAL_UNCOMPRESSED_BYTES: u64 = 48 * 1024 * 1024 * 1024;

pub(crate) struct PayloadLocation {
    pub(crate) offset: u64,
    pub(crate) length: u64,
}

pub(crate) fn extract_xar_pbzx(pkg_path: &Path, staging: &Path) -> Result<()> {
    let mut file = File::open(pkg_path)?;

    let mut magic = [0u8; 4];
    file.read_exact(&mut magic)?;
    if &magic != b"xar!" {
        bail!("Invalid Apple package format: missing 'xar!' magic bytes");
    }

    let mut header_buf = [0u8; 24];
    file.read_exact(&mut header_buf)?;
    let header_size = u16::from_be_bytes([header_buf[0], header_buf[1]]) as u64;
    let toc_compressed_len = u64::from_be_bytes(header_buf[4..12].try_into().unwrap());
    if toc_compressed_len > MAX_XAR_TOC_COMPRESSED_BYTES {
        return Err(anyhow::Error::new(PkgSecurityError(format!(
            "XAR TOC compressed size ({toc_compressed_len} bytes) exceeds safety limit"
        ))));
    }

    file.seek(SeekFrom::Start(header_size))?;
    let mut toc_compressed = vec![0u8; toc_compressed_len as usize];
    file.read_exact(&mut toc_compressed)?;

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
    let payload_info = parse_payload_location_from_toc(&toc_xml)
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
    // (such as `Metadata` XML in `.xip` archives) are never misinterpreted as pbzx chunks.
    let mut payload_reader = (&mut file).take(payload_info.length);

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

            while payload_reader.read_exact(&mut chunk_hdr).is_ok() {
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

                let mut chunk_buf = vec![0u8; compressed_len as usize];
                payload_reader.read_exact(&mut chunk_buf)?;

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

        // Inflate CPIO or Apple Archive (YAA1/AA01) into `unpacked` directory
        ApplePkgExtractor::unpack_payload_archive(&cpio_path, &unpacked)?;
        let _ = std::fs::remove_file(&cpio_path);
        Ok(())
    } else {
        // Raw uncompressed or gzip-compressed payload
        let _ = payload_reader;
        let payload_seek = heap_offset
            .checked_add(payload_info.offset)
            .ok_or_else(|| {
                anyhow::Error::new(PkgSecurityError(
                    "XAR heap + payload offset overflow".into(),
                ))
            })?;
        file.seek(SeekFrom::Start(payload_seek))?;
        let raw_path = staging.join("payload.raw");
        {
            let mut raw_out = std::io::BufWriter::new(File::create(&raw_path)?);
            let mut take_reader = (&mut file).take(payload_info.length);
            std::io::copy(&mut take_reader, &mut raw_out)?;
        }
        ApplePkgExtractor::unpack_payload_archive(&raw_path, &unpacked)?;
        let _ = std::fs::remove_file(&raw_path);
        Ok(())
    }
}

pub(crate) fn parse_payload_location_from_toc(xml: &str) -> Option<PayloadLocation> {
    // Apple .pkg installers store `<name>Payload</name>`; Xcode .xip archives store `<name>Content</name>`.
    for target_name in ["<name>Payload</name>", "<name>Content</name>"] {
        for file_block in xml.split("<file") {
            if !file_block.contains(target_name) {
                continue;
            }
            let Some(data_start) = file_block.find("<data>") else {
                continue;
            };
            let Some(data_rel_end) = file_block[data_start..].find("</data>") else {
                continue;
            };
            let data_block = &file_block[data_start..data_start + data_rel_end];

            let Some(offset_rel) = data_block.find("<offset>") else {
                continue;
            };
            let offset_start = offset_rel + "<offset>".len();
            let Some(offset_end_rel) = data_block[offset_start..].find("</offset>") else {
                continue;
            };
            let Ok(offset) = data_block[offset_start..offset_start + offset_end_rel]
                .trim()
                .parse::<u64>()
            else {
                continue;
            };

            let Some(len_rel) = data_block.find("<length>") else {
                continue;
            };
            let len_start = len_rel + "<length>".len();
            let Some(len_end_rel) = data_block[len_start..].find("</length>") else {
                continue;
            };
            let Ok(length) = data_block[len_start..len_start + len_end_rel]
                .trim()
                .parse::<u64>()
            else {
                continue;
            };

            return Some(PayloadLocation { offset, length });
        }
    }
    None
}
