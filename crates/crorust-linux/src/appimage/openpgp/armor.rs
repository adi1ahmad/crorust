//! RFC 4880 §6.1 / §6.2 ASCII armor encoding, decoding, and CRC-24 checksums.

use anyhow::{ensure, Context, Result};
use base64::prelude::*;

use super::{MAX_ARMOR_BYTES, MAX_ARMOR_HEADER_BYTES};

/// RFC 4880 §6.1 CRC-24 (poly 0x1864CFB, init 0xB704CE).
pub(crate) fn openpgp_crc24(data: &[u8]) -> u32 {
    const CRC24_INIT: u32 = 0x00B7_04CE;
    const CRC24_POLY: u32 = 0x0186_4CFB;
    let mut crc = CRC24_INIT;
    for &byte in data {
        crc ^= (byte as u32) << 16;
        for _ in 0..8 {
            crc <<= 1;
            if (crc & 0x0100_0000) != 0 {
                crc ^= CRC24_POLY;
            }
        }
    }
    crc & 0x00FF_FFFF
}

pub(crate) fn ascii_armor(label: &str, raw_packets: &[u8]) -> String {
    let b64 = BASE64_STANDARD.encode(raw_packets);
    let crc = openpgp_crc24(raw_packets);
    let crc_b64 = BASE64_STANDARD.encode(&crc.to_be_bytes()[1..4]);
    let mut out = format!("-----BEGIN {label}-----\n\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 is valid ASCII"));
        out.push('\n');
    }
    out.push_str(&format!("={crc_b64}\n-----END {label}-----\n"));
    out
}

pub(crate) fn ascii_dearmor(armored: &str, expected_label: &str) -> Result<Vec<u8>> {
    ensure!(
        armored.len() <= MAX_ARMOR_BYTES,
        "OpenPGP ASCII armor exceeds maximum allowed size ({MAX_ARMOR_BYTES} bytes)"
    );
    let begin_marker = format!("-----BEGIN {expected_label}-----");
    let end_marker = format!("-----END {expected_label}-----");

    let mut lines = armored.lines();
    let mut found_begin = false;
    for line in &mut lines {
        let trimmed = line.trim();
        if trimmed == begin_marker {
            found_begin = true;
            break;
        }
        ensure!(
            trimmed.is_empty(),
            "Unexpected text before ASCII armor header `{begin_marker}`"
        );
    }
    ensure!(found_begin, "Missing ASCII armor header `{begin_marker}`");

    // Validate optional RFC 4880 §6.2 armor header fields (`Key: Value`) until the blank separator line.
    let mut found_blank = false;
    let mut header_bytes = 0usize;
    for line in &mut lines {
        if line.trim().is_empty() {
            found_blank = true;
            break;
        }
        header_bytes = header_bytes.saturating_add(line.len() + 1);
        ensure!(
            header_bytes <= MAX_ARMOR_HEADER_BYTES,
            "OpenPGP ASCII armor header block exceeds maximum allowed size ({MAX_ARMOR_HEADER_BYTES} bytes)"
        );
        let is_valid_header = match line
            .split_once(": ")
            .or_else(|| line.strip_suffix(':').map(|k| (k, "")))
        {
            Some((key, _)) => {
                !key.is_empty() && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            }
            None => false,
        };
        ensure!(
            is_valid_header,
            "Invalid RFC 4880 ASCII armor header line `{line}` (expected `Key: Value`)"
        );
    }
    ensure!(
        found_blank,
        "Missing blank line after OpenPGP ASCII armor headers"
    );

    let mut b64_body = String::new();
    let mut crc_str: Option<String> = None;
    let mut found_end = false;
    for line in &mut lines {
        let trimmed = line.trim();
        if trimmed == end_marker {
            found_end = true;
            break;
        }
        if let Some(c) = trimmed.strip_prefix('=') {
            ensure!(
                crc_str.is_none(),
                "Duplicate OpenPGP CRC-24 checksum line in ASCII armor"
            );
            crc_str = Some(c.to_string());
        } else if !trimmed.is_empty() {
            ensure!(
                crc_str.is_none(),
                "Unexpected base64 data after OpenPGP CRC-24 checksum line"
            );
            b64_body.push_str(trimmed);
        }
    }
    ensure!(found_end, "Missing ASCII armor footer `{end_marker}`");
    for trailing in lines {
        ensure!(
            trailing.trim().is_empty(),
            "Unexpected trailing data after ASCII armor footer `{end_marker}`"
        );
    }

    let raw = BASE64_STANDARD
        .decode(b64_body.as_bytes())
        .context("Invalid base64 payload in OpenPGP ASCII armor")?;

    let c = crc_str.context("Missing mandatory OpenPGP CRC-24 checksum line in ASCII armor")?;
    let crc_bytes = BASE64_STANDARD
        .decode(c.as_bytes())
        .context("Invalid CRC-24 base64 in OpenPGP ASCII armor")?;
    ensure!(crc_bytes.len() == 3, "Invalid OpenPGP CRC-24 length");
    let expected_crc =
        ((crc_bytes[0] as u32) << 16) | ((crc_bytes[1] as u32) << 8) | (crc_bytes[2] as u32);
    let actual_crc = openpgp_crc24(&raw);
    ensure!(
        actual_crc == expected_crc,
        "OpenPGP CRC-24 checksum mismatch (expected 0x{expected_crc:06x}, got 0x{actual_crc:06x})"
    );

    Ok(raw)
}
