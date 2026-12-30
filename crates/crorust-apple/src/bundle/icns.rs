//! Pure-Rust Apple `.icns` container writer for modern PNG-compressed icon chunks.
//!
//! Format layout (big-endian):
//! - File header (8 bytes): magic `b"icns"` + `u32` total file length in bytes.
//! - Repeated chunks: 4-byte ASCII OSType + `u32` chunk length (`8 + png.len()`) + raw PNG bytes.
//!
//! Modern macOS (10.7+, and `crorust-apple`'s 10.15 deployment floor) decodes PNG payloads
//! directly in `icp4`–`icp6` and `ic07`–`ic14`, covering both 1x and Retina `@2x` slots
//! without re-encoding or legacy PackBits RLE masks.

use anyhow::{bail, Context, Result};
use std::io::Write;

/// 4-byte ASCII magic header at the start of every Apple `.icns` file.
pub const ICNS_MAGIC: &[u8; 4] = b"icns";
const PNG_SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

/// Returns the Apple ICNS PNG chunk OSType(s) corresponding to a square pixel dimension.
///
/// Sizes that serve both a `@1x` and a Retina `@2x` slot (32, 64, 256, 512) emit both
/// OSTypes so macOS Finder and LaunchServices select sharp artwork on standard and HiDPI
/// displays alike.
pub fn ostypes_for_png_size(size: u32) -> Result<&'static [&'static [u8; 4]]> {
    match size {
        16 => Ok(&[b"icp4"]),           // 16x16 @1x
        32 => Ok(&[b"icp5", b"ic11"]),  // 32x32 @1x, 16x16 @2x
        64 => Ok(&[b"icp6", b"ic12"]),  // 64x64 @1x, 32x32 @2x
        128 => Ok(&[b"ic07"]),          // 128x128 @1x
        256 => Ok(&[b"ic08", b"ic13"]), // 256x256 @1x, 128x128 @2x
        512 => Ok(&[b"ic09", b"ic14"]), // 512x512 @1x, 256x256 @2x
        1024 => Ok(&[b"ic10"]),         // 512x512 @2x (1024x1024)
        other => bail!(
            "Unsupported macOS ICNS PNG icon dimension {other}x{other} \
             (expected one of 16, 32, 64, 128, 256, 512, 1024)"
        ),
    }
}

/// Validates that `png_bytes` starts with a PNG signature and an IHDR chunk matching
/// `expected_size x expected_size`.
fn validate_square_png(png_bytes: &[u8], expected_size: u32) -> Result<()> {
    anyhow::ensure!(
        png_bytes.len() >= 24 && &png_bytes[0..8] == PNG_SIGNATURE,
        "ICNS icon payload for {expected_size}x{expected_size} is not a valid PNG"
    );
    anyhow::ensure!(
        &png_bytes[12..16] == b"IHDR",
        "ICNS PNG payload for {expected_size}x{expected_size} is missing leading IHDR chunk"
    );
    let width = u32::from_be_bytes(png_bytes[16..20].try_into().unwrap());
    let height = u32::from_be_bytes(png_bytes[20..24].try_into().unwrap());
    anyhow::ensure!(
        width == expected_size && height == expected_size,
        "ICNS PNG dimension mismatch: expected {expected_size}x{expected_size}, got {width}x{height}"
    );
    Ok(())
}

/// Accumulates validated PNG icon entries and serializes them into an Apple `.icns` stream.
#[derive(Default)]
pub struct IcnsWriter {
    chunks: Vec<([u8; 4], Vec<u8>)>,
}

impl IcnsWriter {
    /// Creates an empty `IcnsWriter`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a square PNG icon of dimension `size x size` for all matching macOS OSTypes.
    pub fn add_png(&mut self, size: u32, png_bytes: Vec<u8>) -> Result<()> {
        let ostypes = ostypes_for_png_size(size)?;
        validate_square_png(&png_bytes, size)?;

        if let Some((last, head)) = ostypes.split_last() {
            for ostype in head {
                self.chunks.push((**ostype, png_bytes.clone()));
            }
            self.chunks.push((**last, png_bytes));
        }
        Ok(())
    }

    /// Serializes the `.icns` header and all accumulated PNG chunks to `writer`.
    pub fn write_to<W: Write>(&self, mut writer: W) -> Result<()> {
        anyhow::ensure!(
            !self.chunks.is_empty(),
            "Cannot write an empty ICNS file with zero icon chunks"
        );

        let mut total_len: usize = 8;
        for (_, data) in &self.chunks {
            let chunk_len = 8usize
                .checked_add(data.len())
                .context("ICNS chunk length overflow")?;
            let _ = u32::try_from(chunk_len).context("ICNS chunk exceeds u32 length")?;
            total_len = total_len
                .checked_add(chunk_len)
                .context("ICNS total file length overflow")?;
        }
        let total_len_u32 =
            u32::try_from(total_len).context("ICNS total file length exceeds u32 maximum")?;

        writer.write_all(ICNS_MAGIC)?;
        writer.write_all(&total_len_u32.to_be_bytes())?;

        for (ostype, data) in &self.chunks {
            let chunk_len = (8 + data.len()) as u32;
            writer.write_all(ostype)?;
            writer.write_all(&chunk_len.to_be_bytes())?;
            writer.write_all(data)?;
        }
        writer.flush()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::MACOS_ICON_SIZES;

    fn make_synthetic_png_header(size: u32) -> Vec<u8> {
        let mut png = Vec::with_capacity(32);
        png.extend_from_slice(PNG_SIGNATURE);
        png.extend_from_slice(&13u32.to_be_bytes()); // IHDR length
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&size.to_be_bytes());
        png.extend_from_slice(&size.to_be_bytes());
        png.extend_from_slice(&[8, 6, 0, 0, 0]); // bit depth, RGBA, compression, filter, interlace
        png.extend_from_slice(&[0u8; 4]); // placeholder CRC
        png
    }

    #[test]
    fn test_icns_writer_header_length_and_chunks() -> Result<()> {
        let mut writer = IcnsWriter::new();
        for size in MACOS_ICON_SIZES {
            writer.add_png(size, make_synthetic_png_header(size))?;
        }

        let mut out = Vec::new();
        writer.write_to(&mut out)?;

        assert_eq!(&out[0..4], b"icns");
        let declared_len = u32::from_be_bytes(out[4..8].try_into().unwrap()) as usize;
        assert_eq!(declared_len, out.len());

        let mut found_types = Vec::new();
        let mut cursor = 8usize;
        while cursor < out.len() {
            let ostype: [u8; 4] = out[cursor..cursor + 4].try_into().unwrap();
            let chunk_len =
                u32::from_be_bytes(out[cursor + 4..cursor + 8].try_into().unwrap()) as usize;
            assert!(chunk_len > 8 && cursor + chunk_len <= out.len());
            let payload = &out[cursor + 8..cursor + chunk_len];
            assert_eq!(
                &payload[0..8],
                PNG_SIGNATURE,
                "chunk {} must carry a PNG payload",
                std::str::from_utf8(&ostype).unwrap_or("????")
            );
            found_types.push(ostype);
            cursor += chunk_len;
        }
        assert_eq!(cursor, out.len());

        let expected_types: Vec<[u8; 4]> = vec![
            *b"icp4", *b"icp5", *b"ic11", *b"icp6", *b"ic12", *b"ic07", *b"ic08", *b"ic13",
            *b"ic09", *b"ic14", *b"ic10",
        ];
        assert_eq!(found_types, expected_types);
        Ok(())
    }

    #[test]
    fn test_icns_writer_rejects_invalid_inputs() {
        let mut writer = IcnsWriter::new();
        assert!(writer.add_png(48, make_synthetic_png_header(48)).is_err());
        assert!(writer.add_png(128, b"not-a-png".to_vec()).is_err());
        assert!(writer.add_png(128, make_synthetic_png_header(256)).is_err());

        let mut buf = Vec::new();
        assert!(writer.write_to(&mut buf).is_err());
    }
}
