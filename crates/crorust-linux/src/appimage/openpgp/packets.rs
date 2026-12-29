//! Low-level RFC 4880 OpenPGP v4 packet, MPI, subpacket, and DER helpers.

use anyhow::{bail, ensure, Context, Result};
use crorust_common::crypto::cms::encode_der_tlv;
use crorust_common::crypto::pki::{sha1_fingerprint, sha256_bytes, sha384_bytes};

use super::{MAX_PGP_SUBPACKETS, PGP_HASH_SHA256, PGP_HASH_SHA384};

/// Maximum byte length of an RFC 4880 §3.2 MPI whose bit length fits in a `u16` (`65535 / 8`).
const MAX_MPI_BYTES: usize = 8191;

/// Encodes an RFC 4880 §3.2 Multi-Precision Integer (2-byte big-endian bit length + minimal bytes).
pub(crate) fn encode_mpi(raw_be: &[u8]) -> Result<Vec<u8>> {
    let Some(idx) = raw_be.iter().position(|&b| b != 0) else {
        return Ok(vec![0, 0]);
    };
    let trimmed = &raw_be[idx..];
    ensure!(
        trimmed.len() <= MAX_MPI_BYTES,
        "OpenPGP MPI exceeds maximum representable length ({} bytes > {MAX_MPI_BYTES})",
        trimmed.len()
    );
    let leading_bits = 8 - trimmed[0].leading_zeros() as u16;
    let bit_len = ((trimmed.len() - 1) as u16) * 8 + leading_bits;
    let mut out = Vec::with_capacity(2 + trimmed.len());
    out.extend_from_slice(&bit_len.to_be_bytes());
    out.extend_from_slice(trimmed);
    Ok(out)
}

/// Decodes an RFC 4880 §3.2 MPI, returning `(raw_bytes, remaining_slice)`.
pub(crate) fn decode_mpi(input: &[u8]) -> Result<(&[u8], &[u8])> {
    ensure!(input.len() >= 2, "Truncated OpenPGP MPI header");
    let bit_len = u16::from_be_bytes([input[0], input[1]]) as usize;
    let byte_len = bit_len.div_ceil(8);
    ensure!(
        input.len() >= 2 + byte_len,
        "Truncated OpenPGP MPI payload (need {byte_len} bytes)"
    );
    let payload = &input[2..2 + byte_len];
    if bit_len > 0 {
        let expected_top_bits = ((bit_len - 1) % 8) + 1;
        ensure!(
            payload[0] != 0 && (8 - payload[0].leading_zeros() as usize) == expected_top_bits,
            "Non-canonical OpenPGP MPI encoding (bit_len={bit_len}, top_byte=0x{:02x})",
            payload[0]
        );
    }
    Ok((payload, &input[2 + byte_len..]))
}

/// Encodes a new-format OpenPGP packet (Tag 0..63, 1/2/5-byte length).
pub(crate) fn encode_packet(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + body.len());
    out.push(0xC0 | (tag & 0x3F));
    let len = body.len();
    if len < 192 {
        out.push(len as u8);
    } else if len <= 8383 {
        let adj = len - 192;
        out.push(((adj >> 8) + 192) as u8);
        out.push((adj & 0xFF) as u8);
    } else {
        out.push(0xFF);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
    out.extend_from_slice(body);
    out
}

/// Decodes one new-format or old-format OpenPGP packet, returning `(tag, body, rest)`.
pub(crate) fn decode_packet(input: &[u8]) -> Result<(u8, &[u8], &[u8])> {
    ensure!(!input.is_empty(), "Empty OpenPGP packet stream");
    let hdr = input[0];
    ensure!((hdr & 0x80) != 0, "Invalid OpenPGP packet header bit 7");
    if (hdr & 0x40) != 0 {
        // New-format packet
        let tag = hdr & 0x3F;
        ensure!(
            input.len() >= 2,
            "Truncated new-format OpenPGP packet length"
        );
        let b1 = input[1];
        let (hdr_len, body_len) = if b1 < 192 {
            (2usize, b1 as usize)
        } else if b1 <= 223 {
            ensure!(input.len() >= 3, "Truncated 2-byte OpenPGP packet length");
            let len = ((b1 as usize - 192) << 8) + (input[2] as usize) + 192;
            (3usize, len)
        } else if b1 == 255 {
            ensure!(input.len() >= 6, "Truncated 5-byte OpenPGP packet length");
            let len = u32::from_be_bytes([input[2], input[3], input[4], input[5]]) as usize;
            (6usize, len)
        } else {
            bail!("Unsupported partial-body OpenPGP packet length");
        };
        let end = hdr_len
            .checked_add(body_len)
            .context("OpenPGP packet length overflow")?;
        ensure!(input.len() >= end, "Truncated OpenPGP packet body");
        Ok((tag, &input[hdr_len..end], &input[end..]))
    } else {
        // Old-format packet
        let tag = (hdr >> 2) & 0x0F;
        let len_type = hdr & 0x03;
        let (hdr_len, body_len) = match len_type {
            0 => {
                ensure!(input.len() >= 2, "Truncated old-format 1-byte packet");
                (2usize, input[1] as usize)
            }
            1 => {
                ensure!(input.len() >= 3, "Truncated old-format 2-byte packet");
                (3usize, u16::from_be_bytes([input[1], input[2]]) as usize)
            }
            2 => {
                ensure!(input.len() >= 5, "Truncated old-format 4-byte packet");
                (
                    5usize,
                    u32::from_be_bytes([input[1], input[2], input[3], input[4]]) as usize,
                )
            }
            _ => (1usize, input.len() - 1),
        };
        let end = hdr_len
            .checked_add(body_len)
            .context("OpenPGP old-format packet length overflow")?;
        ensure!(
            input.len() >= end,
            "Truncated old-format OpenPGP packet body"
        );
        Ok((tag, &input[hdr_len..end], &input[end..]))
    }
}

/// Encodes an RFC 4880 §5.2.3.1 signature subpacket (1-, 2-, or 5-byte length header).
pub(crate) fn encode_subpacket(sub_type: u8, data: &[u8]) -> Vec<u8> {
    let len = 1 + data.len();
    let mut out = Vec::with_capacity(6 + len);
    if len < 192 {
        out.push(len as u8);
    } else if len <= 8383 {
        let adj = len - 192;
        out.push(((adj >> 8) + 192) as u8);
        out.push((adj & 0xFF) as u8);
    } else {
        out.push(0xFF);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
    out.push(sub_type);
    out.extend_from_slice(data);
    out
}

/// Parses an ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }` ECDSA signature into `(r, s)` big-endian bytes.
pub(crate) fn parse_der_ecdsa_sig(der: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    use crorust_common::crypto::cms::{split_der_tlv, strip_der_tlv_header};
    let (seq_tlv, seq_rest) = split_der_tlv(der)?;
    ensure!(
        seq_rest.is_empty(),
        "Trailing bytes after ECDSA DER SEQUENCE"
    );
    ensure!(seq_tlv[0] == 0x30, "ECDSA signature is not a DER SEQUENCE");
    let seq_body = strip_der_tlv_header(seq_tlv)?;
    let (r_tlv, rest) = split_der_tlv(seq_body)?;
    let (s_tlv, tail) = split_der_tlv(rest)?;
    ensure!(tail.is_empty(), "Trailing bytes inside ECDSA DER SEQUENCE");
    ensure!(
        r_tlv[0] == 0x02 && s_tlv[0] == 0x02,
        "ECDSA r/s must be DER INTEGERs"
    );
    let r_raw = strip_der_tlv_header(r_tlv)?;
    let s_raw = strip_der_tlv_header(s_tlv)?;
    let r = r_raw
        .iter()
        .position(|&b| b != 0)
        .map(|i| &r_raw[i..])
        .unwrap_or(&[0]);
    let s = s_raw
        .iter()
        .position(|&b| b != 0)
        .map(|i| &s_raw[i..])
        .unwrap_or(&[0]);
    Ok((r.to_vec(), s.to_vec()))
}

pub(crate) fn encode_der_integer(unsigned_be: &[u8]) -> Vec<u8> {
    let trimmed = unsigned_be
        .iter()
        .position(|&b| b != 0)
        .map(|i| &unsigned_be[i..])
        .unwrap_or(&[0]);
    let mut body = Vec::with_capacity(1 + trimmed.len());
    if (trimmed[0] & 0x80) != 0 {
        body.push(0x00);
    }
    body.extend_from_slice(trimmed);
    encode_der_tlv(0x02, &body)
}

pub(crate) fn compute_v4_fingerprint(pubkey_body: &[u8]) -> [u8; 20] {
    let mut buf = Vec::with_capacity(3 + pubkey_body.len());
    buf.push(0x99);
    buf.extend_from_slice(&(pubkey_body.len() as u16).to_be_bytes());
    buf.extend_from_slice(pubkey_body);
    sha1_fingerprint(&buf)
}

pub(crate) fn compute_left16(hash_alg: u8, data: &[u8]) -> Result<[u8; 2]> {
    match hash_alg {
        PGP_HASH_SHA256 => {
            let d = sha256_bytes(data);
            Ok([d[0], d[1]])
        }
        PGP_HASH_SHA384 => {
            let d = sha384_bytes(data);
            Ok([d[0], d[1]])
        }
        other => bail!("Unsupported OpenPGP hash algorithm: {other}"),
    }
}

pub(crate) fn parse_subpackets(mut input: &[u8]) -> Result<Vec<(u8, bool, &[u8])>> {
    let mut out = Vec::new();
    while !input.is_empty() {
        ensure!(
            out.len() < MAX_PGP_SUBPACKETS,
            "OpenPGP signature exceeds maximum subpacket limit ({MAX_PGP_SUBPACKETS})"
        );
        let b0 = input[0];
        let (hdr_len, len) = if b0 < 192 {
            (1usize, b0 as usize)
        } else if b0 < 255 {
            ensure!(
                input.len() >= 2,
                "Truncated 2-byte OpenPGP subpacket length"
            );
            let len = ((b0 as usize - 192) << 8) + (input[1] as usize) + 192;
            (2usize, len)
        } else {
            ensure!(
                input.len() >= 5,
                "Truncated 5-byte OpenPGP subpacket length"
            );
            let len = u32::from_be_bytes([input[1], input[2], input[3], input[4]]) as usize;
            (5usize, len)
        };
        ensure!(len >= 1, "Empty OpenPGP signature subpacket");
        let end = hdr_len
            .checked_add(len)
            .context("OpenPGP signature subpacket length overflow")?;
        ensure!(
            input.len() >= end,
            "Truncated OpenPGP signature subpacket body"
        );
        let raw_type = input[hdr_len];
        let critical = (raw_type & 0x80) != 0;
        let sub_type = raw_type & 0x7F;
        let data = &input[hdr_len + 1..end];
        out.push((sub_type, critical, data));
        input = &input[end..];
    }
    Ok(out)
}

/// Parses and validates the structure and subpackets of an OpenPGP v4 Signature packet body.
pub fn parse_v4_signature_packet_body(sig_body: &[u8]) -> Result<()> {
    ensure!(
        sig_body.len() >= 10,
        "Truncated OpenPGP v4 signature packet body"
    );
    ensure!(
        sig_body[0] == 4,
        "Expected OpenPGP v4 signature packet (got v{})",
        sig_body[0]
    );
    let hashed_len = u16::from_be_bytes([sig_body[4], sig_body[5]]) as usize;
    let hdr_end = 6usize
        .checked_add(hashed_len)
        .context("OpenPGP v4 hashed subpacket length overflow")?;
    ensure!(
        sig_body.len() >= hdr_end + 2,
        "Truncated OpenPGP v4 hashed subpackets"
    );
    let unhashed_len = u16::from_be_bytes([sig_body[hdr_end], sig_body[hdr_end + 1]]) as usize;
    let left16_off = hdr_end
        .checked_add(2)
        .and_then(|v| v.checked_add(unhashed_len))
        .context("OpenPGP v4 unhashed subpacket length overflow")?;
    ensure!(
        sig_body.len() >= left16_off + 2,
        "Truncated OpenPGP v4 signature left16 prefix"
    );
    let _hashed = parse_subpackets(&sig_body[6..hdr_end])?;
    let _unhashed = parse_subpackets(&sig_body[hdr_end + 2..left16_off])?;
    Ok(())
}
