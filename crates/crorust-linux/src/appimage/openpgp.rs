//! Pure-Rust RFC 4880 / RFC 6637 OpenPGP v4 signer & verifier for AppImage Type-2
//! embedded ELF `.sha256_sig` and `.sig_key` sections.
//!
//! Emits 100% upstream-compatible OpenPGP v4 packets (passing `gpg --import && gpg --verify`
//! and AppImageKit `validate`) across RSA-2048, ECDSA P-256, and ECDSA P-384 keys using
//! `crorust_common::IdentityKeypair` with zero external `gpg` subprocesses.

use anyhow::{bail, ensure, Context, Result};
use base64::prelude::*;
use crorust_common::crypto::cms::encode_der_tlv;
use crorust_common::crypto::identity_keypair::{
    IdentityKeypair, RawPublicKeyComponents, SigningKeyAlgorithm,
};
use crorust_common::crypto::pki::{sha1_fingerprint, sha256_bytes, sha384_bytes};
use crorust_common::{TrustPolicy, TrustStatus, VerificationReport, VerifiedSigner};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const PGP_ALG_RSA: u8 = 1;
const PGP_ALG_ECDSA: u8 = 19;
const PGP_HASH_SHA256: u8 = 8;
const PGP_HASH_SHA384: u8 = 9;

// RFC 6637 §9: raw OID value bytes (without ASN.1 0x06 tag or length prefix)
const P256_OID_VALUE: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
const P384_OID_VALUE: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x22];

use crate::appimage::{scan_elf64_appimage_layout, ElfSectionSpan};

#[derive(Clone, Copy, Debug)]
pub(crate) struct AppImageSigSections {
    pub sha256_sig: ElfSectionSpan,
    pub sig_key: ElfSectionSpan,
    pub digest_md5: Option<ElfSectionSpan>,
}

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

/// Encodes an RFC 4880 §3.2 Multi-Precision Integer (2-byte big-endian bit length + minimal bytes).
pub(crate) fn encode_mpi(raw_be: &[u8]) -> Vec<u8> {
    let Some(idx) = raw_be.iter().position(|&b| b != 0) else {
        return vec![0, 0];
    };
    let trimmed = &raw_be[idx..];
    let leading_bits = 8 - trimmed[0].leading_zeros() as u16;
    let bit_len = ((trimmed.len() - 1) as u16) * 8 + leading_bits;
    let mut out = Vec::with_capacity(2 + trimmed.len());
    out.extend_from_slice(&bit_len.to_be_bytes());
    out.extend_from_slice(trimmed);
    out
}

/// Decodes an RFC 4880 §3.2 MPI, returning `(raw_bytes, remaining_slice)`.
fn decode_mpi(input: &[u8]) -> Result<(&[u8], &[u8])> {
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
fn decode_packet(input: &[u8]) -> Result<(u8, &[u8], &[u8])> {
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

    // Skip optional armor header fields until the mandatory blank separator line
    let mut found_blank = false;
    for line in &mut lines {
        if line.trim().is_empty() {
            found_blank = true;
            break;
        }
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

fn encode_subpacket(sub_type: u8, data: &[u8]) -> Vec<u8> {
    let len = 1 + data.len();
    let mut out = Vec::with_capacity(5 + len);
    if len < 192 {
        out.push(len as u8);
    } else {
        let adj = len - 192;
        out.push(((adj >> 8) + 192) as u8);
        out.push((adj & 0xFF) as u8);
    }
    out.push(sub_type);
    out.extend_from_slice(data);
    out
}

/// Parses an ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }` ECDSA signature into `(r, s)` big-endian bytes.
fn parse_der_ecdsa_sig(der: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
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

fn encode_der_integer(unsigned_be: &[u8]) -> Vec<u8> {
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

fn build_pubkey_body(
    signer: &IdentityKeypair,
    creation_time: u32,
) -> Result<(Vec<u8>, u8, u8, SigningKeyAlgorithm)> {
    let components = signer.raw_public_key_components()?;
    let mut body = Vec::new();
    body.push(4); // OpenPGP v4
    body.extend_from_slice(&creation_time.to_be_bytes());

    let (pub_alg, hash_alg, sign_alg) = match components {
        RawPublicKeyComponents::Rsa {
            modulus_be,
            exponent_be,
        } => {
            body.push(PGP_ALG_RSA);
            body.extend_from_slice(&encode_mpi(&modulus_be));
            body.extend_from_slice(&encode_mpi(&exponent_be));
            (
                PGP_ALG_RSA,
                PGP_HASH_SHA256,
                SigningKeyAlgorithm::RsaPkcs1v15Sha256,
            )
        }
        RawPublicKeyComponents::EcdsaP256 { uncompressed_point } => {
            body.push(PGP_ALG_ECDSA);
            body.push(P256_OID_VALUE.len() as u8);
            body.extend_from_slice(P256_OID_VALUE);
            body.extend_from_slice(&encode_mpi(&uncompressed_point));
            (
                PGP_ALG_ECDSA,
                PGP_HASH_SHA256,
                SigningKeyAlgorithm::EcdsaP256Sha256,
            )
        }
        RawPublicKeyComponents::EcdsaP384 { uncompressed_point } => {
            body.push(PGP_ALG_ECDSA);
            body.push(P384_OID_VALUE.len() as u8);
            body.extend_from_slice(P384_OID_VALUE);
            body.extend_from_slice(&encode_mpi(&uncompressed_point));
            (
                PGP_ALG_ECDSA,
                PGP_HASH_SHA384,
                SigningKeyAlgorithm::EcdsaP384Sha384,
            )
        }
    };

    Ok((body, pub_alg, hash_alg, sign_alg))
}

fn compute_v4_fingerprint(pubkey_body: &[u8]) -> [u8; 20] {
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

fn sign_openpgp_payload(
    signer: &IdentityKeypair,
    pub_alg: u8,
    sign_alg: SigningKeyAlgorithm,
    hash_input: &[u8],
) -> Result<Vec<u8>> {
    let raw_sig = signer.sign_with_algorithm(sign_alg, hash_input)?;
    if pub_alg == PGP_ALG_RSA {
        Ok(encode_mpi(&raw_sig))
    } else {
        let (r, s) = parse_der_ecdsa_sig(&raw_sig)?;
        let mut out = encode_mpi(&r);
        out.extend_from_slice(&encode_mpi(&s));
        Ok(out)
    }
}

/// Builds the ASCII-armored RFC 4880 OpenPGP v4 `.sig_key` (Tag 6 + Tag 13 + Tag 2 `0x13`
/// self-signature) and `.sha256_sig` (Tag 2 `0x00` detached signature over the 64-byte lowercase
/// ASCII hex SHA-256 digest of the AppImage).
pub fn build_openpgp_appimage_signatures(
    signer: &IdentityKeypair,
    sha256_hex_64: &str,
) -> Result<(String, String)> {
    build_openpgp_appimage_signatures_with_timestamp(signer, sha256_hex_64, None)
}

/// Builds the ASCII-armored RFC 4880 OpenPGP v4 `.sig_key` and `.sha256_sig` blocks using an
/// optional explicit Unix `creation_time` for reproducible builds (e.g. `SOURCE_DATE_EPOCH`).
pub fn build_openpgp_appimage_signatures_with_timestamp(
    signer: &IdentityKeypair,
    sha256_hex_64: &str,
    creation_time: Option<u32>,
) -> Result<(String, String)> {
    ensure!(
        sha256_hex_64.len() == 64 && sha256_hex_64.bytes().all(|b| b.is_ascii_hexdigit()),
        "AppImage SHA-256 hex digest must be 64 ASCII hex characters"
    );

    let creation_time = creation_time.unwrap_or_else(|| {
        let now_u32 = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs().min(u32::MAX as u64) as u32)
            .unwrap_or(1_700_000_000);
        now_u32.saturating_sub(60)
    });

    let (pubkey_body, pub_alg, hash_alg, sign_alg) = build_pubkey_body(signer, creation_time)?;
    let fp = compute_v4_fingerprint(&pubkey_body);
    let key_id = &fp[12..20];

    let uid = if signer.subject_dn().is_empty() {
        "CroRust AppImage Signer"
    } else {
        signer.subject_dn()
    };
    let uid_bytes = uid.as_bytes();

    // 1. Self-certification Tag 2 (0x13) for `.sig_key` (required by `gpg --import`)
    let mut cert_hashed_subs = Vec::new();
    cert_hashed_subs.extend_from_slice(&encode_subpacket(2, &creation_time.to_be_bytes()));
    cert_hashed_subs.extend_from_slice(&encode_subpacket(27, &[0x03])); // Certify + Sign
    let mut fp_sub = Vec::with_capacity(21);
    fp_sub.push(0x04);
    fp_sub.extend_from_slice(&fp);
    cert_hashed_subs.extend_from_slice(&encode_subpacket(33, &fp_sub));

    let unhashed_subs = encode_subpacket(16, key_id);

    let mut cert_sig_hdr = Vec::with_capacity(6 + cert_hashed_subs.len());
    cert_sig_hdr.push(4); // v4
    cert_sig_hdr.push(0x13); // Positive certification of User ID and Public-Key
    cert_sig_hdr.push(pub_alg);
    cert_sig_hdr.push(hash_alg);
    cert_sig_hdr.extend_from_slice(&(cert_hashed_subs.len() as u16).to_be_bytes());
    cert_sig_hdr.extend_from_slice(&cert_hashed_subs);

    let mut cert_hash_input = Vec::new();
    cert_hash_input.push(0x99);
    cert_hash_input.extend_from_slice(&(pubkey_body.len() as u16).to_be_bytes());
    cert_hash_input.extend_from_slice(&pubkey_body);
    cert_hash_input.push(0xB4);
    cert_hash_input.extend_from_slice(&(uid_bytes.len() as u32).to_be_bytes());
    cert_hash_input.extend_from_slice(uid_bytes);
    cert_hash_input.extend_from_slice(&cert_sig_hdr);
    cert_hash_input.extend_from_slice(&[0x04, 0xFF]);
    cert_hash_input.extend_from_slice(&(cert_sig_hdr.len() as u32).to_be_bytes());

    let cert_left16 = compute_left16(hash_alg, &cert_hash_input)?;
    let cert_sig_mpis = sign_openpgp_payload(signer, pub_alg, sign_alg, &cert_hash_input)?;

    let mut cert_sig_body = cert_sig_hdr;
    cert_sig_body.extend_from_slice(&(unhashed_subs.len() as u16).to_be_bytes());
    cert_sig_body.extend_from_slice(&unhashed_subs);
    cert_sig_body.extend_from_slice(&cert_left16);
    cert_sig_body.extend_from_slice(&cert_sig_mpis);

    let mut pubkey_packets = Vec::new();
    pubkey_packets.extend_from_slice(&encode_packet(6, &pubkey_body));
    pubkey_packets.extend_from_slice(&encode_packet(13, uid_bytes));
    pubkey_packets.extend_from_slice(&encode_packet(2, &cert_sig_body));
    let sig_key_armored = ascii_armor("PGP PUBLIC KEY BLOCK", &pubkey_packets);

    // 2. Detached binary document signature Tag 2 (0x00) for `.sha256_sig`
    let mut doc_hashed_subs = Vec::new();
    doc_hashed_subs.extend_from_slice(&encode_subpacket(2, &creation_time.to_be_bytes()));
    doc_hashed_subs.extend_from_slice(&encode_subpacket(33, &fp_sub));

    let mut doc_sig_hdr = Vec::with_capacity(6 + doc_hashed_subs.len());
    doc_sig_hdr.push(4); // v4
    doc_sig_hdr.push(0x00); // Binary document signature
    doc_sig_hdr.push(pub_alg);
    doc_sig_hdr.push(hash_alg);
    doc_sig_hdr.extend_from_slice(&(doc_hashed_subs.len() as u16).to_be_bytes());
    doc_sig_hdr.extend_from_slice(&doc_hashed_subs);

    let mut doc_hash_input = Vec::with_capacity(64 + doc_sig_hdr.len() + 6);
    doc_hash_input.extend_from_slice(sha256_hex_64.as_bytes());
    doc_hash_input.extend_from_slice(&doc_sig_hdr);
    doc_hash_input.extend_from_slice(&[0x04, 0xFF]);
    doc_hash_input.extend_from_slice(&(doc_sig_hdr.len() as u32).to_be_bytes());

    let doc_left16 = compute_left16(hash_alg, &doc_hash_input)?;
    let doc_sig_mpis = sign_openpgp_payload(signer, pub_alg, sign_alg, &doc_hash_input)?;

    let mut doc_sig_body = doc_sig_hdr;
    doc_sig_body.extend_from_slice(&(unhashed_subs.len() as u16).to_be_bytes());
    doc_sig_body.extend_from_slice(&unhashed_subs);
    doc_sig_body.extend_from_slice(&doc_left16);
    doc_sig_body.extend_from_slice(&doc_sig_mpis);

    let sig_packet = encode_packet(2, &doc_sig_body);
    let sha256_sig_armored = ascii_armor("PGP SIGNATURE", &sig_packet);

    Ok((sha256_sig_armored, sig_key_armored))
}

fn normalize_hex_fingerprint(fp: &str) -> String {
    fp.trim()
        .chars()
        .filter(|c| !matches!(c, ':' | '-' | ' '))
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

pub(crate) fn locate_appimage_sig_sections_reader<R: Read + Seek>(
    reader: &mut R,
    file_len: u64,
) -> Result<AppImageSigSections> {
    let layout = scan_elf64_appimage_layout(reader, file_len, true)?;
    Ok(AppImageSigSections {
        sha256_sig: layout
            .sha256_sig
            .context("AppImage runtime stub is missing `.sha256_sig` section")?,
        sig_key: layout
            .sig_key
            .context("AppImage runtime stub is missing `.sig_key` section")?,
        digest_md5: layout.digest_md5,
    })
}

pub(crate) fn locate_appimage_sig_sections(file: &mut File) -> Result<AppImageSigSections> {
    let file_len = file.metadata()?.len();
    locate_appimage_sig_sections_reader(file, file_len)
}

fn zero_ranges_for_sections(sec: &AppImageSigSections) -> Vec<(u64, u64)> {
    let mut ranges = vec![
        (sec.sha256_sig.offset, sec.sha256_sig.size),
        (sec.sig_key.offset, sec.sig_key.size),
    ];
    if let Some(md5) = sec.digest_md5 {
        ranges.push((md5.offset, md5.size));
    }
    ranges
}

/// Signs an assembled AppImage in place by zeroing `.sha256_sig`/`.sig_key` during streaming
/// SHA-256, generating RFC 4880 OpenPGP v4 blocks, and atomically committing via a staged sibling.
pub fn sign_appimage_in_place(appimage_path: &Path, signer: &IdentityKeypair) -> Result<()> {
    sign_appimage_with_timestamp(appimage_path, signer, None)
}

/// Signs an assembled AppImage with an optional explicit OpenPGP creation timestamp, staging a
/// sibling copy and committing atomically via `atomic_replace_file`.
pub fn sign_appimage_with_timestamp(
    appimage_path: &Path,
    signer: &IdentityKeypair,
    creation_time: Option<u32>,
) -> Result<()> {
    let parent = appimage_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let staging_path = crorust_common::unique_temp_path(parent, ".appimage-sign-staging");
    let mut staging_guard = crorust_common::TempPathGuard::new(staging_path.clone());
    std::fs::copy(appimage_path, &staging_path).with_context(|| {
        format!(
            "Failed staging AppImage `{}` to `{}` for signing",
            appimage_path.display(),
            staging_path.display()
        )
    })?;

    sign_appimage_in_place_on_staged_file(&staging_path, signer, creation_time)?;
    crorust_common::atomic_replace_file(&staging_path, appimage_path)?;
    staging_guard.disarm();
    Ok(())
}

pub(crate) fn sign_appimage_in_place_on_staged_file(
    staged_path: &Path,
    signer: &IdentityKeypair,
    signing_timestamp: Option<u32>,
) -> Result<()> {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(staged_path)
        .with_context(|| {
            format!(
                "Failed opening AppImage `{}` for signing",
                staged_path.display()
            )
        })?;

    let sections = locate_appimage_sig_sections(&mut file)?;
    let zero_ranges = zero_ranges_for_sections(&sections);

    let (sha256_hex, _) =
        crorust_common::hash_file_streaming_zeroing_ranges(staged_path, &zero_ranges)?;

    let (sha256_sig_armored, sig_key_armored) =
        build_openpgp_appimage_signatures_with_timestamp(signer, &sha256_hex, signing_timestamp)?;

    ensure!(
        sha256_sig_armored.len() as u64 <= sections.sha256_sig.size,
        "OpenPGP `.sha256_sig` payload ({} bytes) exceeds ELF section capacity ({} bytes)",
        sha256_sig_armored.len(),
        sections.sha256_sig.size
    );
    ensure!(
        sig_key_armored.len() as u64 <= sections.sig_key.size,
        "OpenPGP `.sig_key` payload ({} bytes) exceeds ELF section capacity ({} bytes)",
        sig_key_armored.len(),
        sections.sig_key.size
    );

    // Patch `.sha256_sig` (NUL-padded to full section size)
    let mut sig_buf = vec![0u8; sections.sha256_sig.size as usize];
    sig_buf[..sha256_sig_armored.len()].copy_from_slice(sha256_sig_armored.as_bytes());
    file.seek(SeekFrom::Start(sections.sha256_sig.offset))?;
    file.write_all(&sig_buf)?;

    // Patch `.sig_key` (NUL-padded to full section size)
    let mut key_buf = vec![0u8; sections.sig_key.size as usize];
    key_buf[..sig_key_armored.len()].copy_from_slice(sig_key_armored.as_bytes());
    file.seek(SeekFrom::Start(sections.sig_key.offset))?;
    file.write_all(&key_buf)?;
    file.flush()?;
    file.sync_all()?;

    Ok(())
}

struct ParsedOpenPgpPubKey {
    spki_der: Vec<u8>,
    pub_alg: u8,
    rsa_modulus_len: Option<usize>,
}

/// Reconstructs an X.509 SubjectPublicKeyInfo DER from an OpenPGP v4 Tag 6 Public-Key packet body.
fn spki_der_from_openpgp_pubkey(pubkey_body: &[u8]) -> Result<ParsedOpenPgpPubKey> {
    ensure!(
        pubkey_body.len() >= 6,
        "Truncated OpenPGP Public-Key packet"
    );
    ensure!(
        pubkey_body[0] == 4,
        "Only OpenPGP v4 public keys are supported"
    );
    let pub_alg = pubkey_body[5];
    let rest = &pubkey_body[6..];

    match pub_alg {
        PGP_ALG_RSA => {
            let (n, rest) = decode_mpi(rest)?;
            let (e, tail) = decode_mpi(rest)?;
            ensure!(
                tail.is_empty(),
                "Trailing bytes in OpenPGP RSA public-key packet"
            );
            let mut rsa_pub_body = encode_der_integer(n);
            rsa_pub_body.extend_from_slice(&encode_der_integer(e));
            let rsa_pub_der = encode_der_tlv(0x30, &rsa_pub_body);

            // AlgorithmIdentifier: SEQUENCE { OID(1.2.840.113549.1.1.1), NULL }
            let alg_id = [
                0x30u8, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
                0x05, 0x00,
            ];
            let mut bit_str = Vec::with_capacity(1 + rsa_pub_der.len());
            bit_str.push(0x00);
            bit_str.extend_from_slice(&rsa_pub_der);
            let mut spki_body = alg_id.to_vec();
            spki_body.extend_from_slice(&encode_der_tlv(0x03, &bit_str));
            Ok(ParsedOpenPgpPubKey {
                spki_der: encode_der_tlv(0x30, &spki_body),
                pub_alg,
                rsa_modulus_len: Some(n.len()),
            })
        }
        PGP_ALG_ECDSA => {
            ensure!(!rest.is_empty(), "Truncated OpenPGP ECDSA OID length");
            let oid_len = rest[0] as usize;
            ensure!(rest.len() > oid_len, "Truncated OpenPGP ECDSA OID");
            let oid_val = &rest[1..1 + oid_len];
            let (point, tail) = decode_mpi(&rest[1 + oid_len..])?;
            ensure!(
                tail.is_empty(),
                "Trailing bytes in OpenPGP ECDSA public-key packet"
            );

            let curve_oid_tlv = if oid_val == P256_OID_VALUE {
                ensure!(
                    point.len() == 65 && point[0] == 0x04,
                    "Invalid OpenPGP ECDSA P-256 uncompressed point (len={})",
                    point.len()
                );
                encode_der_tlv(0x06, P256_OID_VALUE)
            } else if oid_val == P384_OID_VALUE {
                ensure!(
                    point.len() == 97 && point[0] == 0x04,
                    "Invalid OpenPGP ECDSA P-384 uncompressed point (len={})",
                    point.len()
                );
                encode_der_tlv(0x06, P384_OID_VALUE)
            } else {
                bail!("Unsupported OpenPGP ECDSA curve OID: {oid_val:02x?}");
            };
            // ecPublicKey OID: 1.2.840.10045.2.1
            let ec_oid_tlv = [0x06u8, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
            let mut alg_body = ec_oid_tlv.to_vec();
            alg_body.extend_from_slice(&curve_oid_tlv);
            let alg_id = encode_der_tlv(0x30, &alg_body);

            let mut bit_str = Vec::with_capacity(1 + point.len());
            bit_str.push(0x00);
            bit_str.extend_from_slice(point);
            let mut spki_body = alg_id;
            spki_body.extend_from_slice(&encode_der_tlv(0x03, &bit_str));
            Ok(ParsedOpenPgpPubKey {
                spki_der: encode_der_tlv(0x30, &spki_body),
                pub_alg,
                rsa_modulus_len: None,
            })
        }
        other => bail!("Unsupported OpenPGP public key algorithm: {other}"),
    }
}

/// Metadata extracted from a cryptographically verified AppImage OpenPGP v4 signature.
#[derive(Debug, Clone)]
pub struct VerifiedAppImageSignature {
    pub fingerprint: [u8; 20],
    pub fingerprint_hex: String,
    pub spki_sha256_hex: String,
    pub key_algorithm: String,
    pub pubkey_body: Vec<u8>,
    pub spki_der: Vec<u8>,
    pub uid: Option<String>,
    pub key_revoked: bool,
    pub key_expired: bool,
    pub sig_expired: bool,
    pub policy_diagnostics: Vec<String>,
}

fn parse_subpackets(mut input: &[u8]) -> Result<Vec<(u8, bool, &[u8])>> {
    let mut out = Vec::new();
    while !input.is_empty() {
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

/// Returns `true` if `appimage_path` carries non-empty `.sha256_sig` / `.sig_key` ELF sections.
/// Rejects malformed, duplicate, or overlapping signature sections even when unsigned.
pub fn appimage_has_embedded_signature(appimage_path: &Path) -> Result<bool> {
    let mut file = File::open(appimage_path)
        .with_context(|| format!("Failed opening AppImage `{}`", appimage_path.display()))?;
    let file_len = file.metadata()?.len();
    let layout =
        crorust_path_policy::elf_squashfs::scan_elf64_appimage_layout(&mut file, file_len, false)
            .map_err(anyhow::Error::msg)?;
    if layout.sha256_sig.is_none() && layout.sig_key.is_none() {
        return Ok(false);
    }

    // At least one signature section exists: re-validate strictly so malformed/half-signed ELFs error.
    let sections =
        crorust_path_policy::elf_squashfs::scan_elf64_appimage_layout(&mut file, file_len, true)
            .map_err(anyhow::Error::msg)?;
    let sig_span = sections.sha256_sig.context("missing `.sha256_sig`")?;
    let key_span = sections.sig_key.context("missing `.sig_key`")?;

    let mut sig_raw = vec![0u8; sig_span.size as usize];
    file.seek(SeekFrom::Start(sig_span.offset))?;
    file.read_exact(&mut sig_raw)?;
    if sig_raw.iter().any(|&b| b != 0) {
        return Ok(true);
    }

    let mut key_raw = vec![0u8; key_span.size as usize];
    file.seek(SeekFrom::Start(key_span.offset))?;
    file.read_exact(&mut key_raw)?;
    Ok(key_raw.iter().any(|&b| b != 0))
}

/// Cryptographically verifies an AppImage Type-2 embedded OpenPGP v4 signature, returning the
/// verified signer's OpenPGP v4 fingerprint and key metadata.
///
/// This establishes **structural integrity and embedded-signer self-consistency**: the RFC 4880
/// detached signature in `.sha256_sig` is checked against the public key embedded in `.sig_key`,
/// including issuer fingerprint/key-ID subpackets and key/signature expiration subpackets, and the
/// `left16` hash prefix is recomputed over the AppImage bytes (with the signature sections zeroed).
/// Use [`verify_appimage_authenticity`] to enforce a [`TrustPolicy`].
#[derive(Debug, Clone)]
pub struct VerifiedOpenPgpKey {
    pub fingerprint: [u8; 20],
    pub pub_alg: u8,
    pub key_created: u32,
    pub pubkey_body: Vec<u8>,
    pub spki_der: Vec<u8>,
    pub rsa_modulus_len: Option<usize>,
    pub uid: String,
    pub key_expiration: Option<u32>,
    pub key_revoked: bool,
    pub self_cert_expired: bool,
    pub key_expired: bool,
    pub policy_diagnostics: Vec<String>,
}

fn verify_openpgp_v4_sig_mpis(
    parsed_pubkey: &ParsedOpenPgpPubKey,
    sig_pub_alg: u8,
    hash_alg: u8,
    hash_input: &[u8],
    sig_mpi_slice: &[u8],
) -> Result<&'static str> {
    let (verify_alg, verify_sig_bytes, alg_label) = match (sig_pub_alg, hash_alg) {
        (PGP_ALG_RSA, PGP_HASH_SHA256) => {
            let (s_bytes, mpi_rest) = decode_mpi(sig_mpi_slice)?;
            ensure!(
                mpi_rest.is_empty(),
                "Trailing bytes after OpenPGP RSA signature MPI"
            );
            let modulus_len = parsed_pubkey
                .rsa_modulus_len
                .context("Missing RSA modulus length in OpenPGP public key")?;
            let padded = pad_rsa_sig_mpi(s_bytes, modulus_len)?;
            (SigningKeyAlgorithm::RsaPkcs1v15Sha256, padded, "RSA-SHA256")
        }
        (PGP_ALG_ECDSA, PGP_HASH_SHA256) => {
            let (r, rest) = decode_mpi(sig_mpi_slice)?;
            let (s, mpi_rest) = decode_mpi(rest)?;
            ensure!(
                mpi_rest.is_empty(),
                "Trailing bytes after OpenPGP ECDSA signature MPIs"
            );
            let mut seq = encode_der_integer(r);
            seq.extend_from_slice(&encode_der_integer(s));
            (
                SigningKeyAlgorithm::EcdsaP256Sha256,
                encode_der_tlv(0x30, &seq),
                "ECDSA-P256-SHA256",
            )
        }
        (PGP_ALG_ECDSA, PGP_HASH_SHA384) => {
            let (r, rest) = decode_mpi(sig_mpi_slice)?;
            let (s, mpi_rest) = decode_mpi(rest)?;
            ensure!(
                mpi_rest.is_empty(),
                "Trailing bytes after OpenPGP ECDSA signature MPIs"
            );
            let mut seq = encode_der_integer(r);
            seq.extend_from_slice(&encode_der_integer(s));
            (
                SigningKeyAlgorithm::EcdsaP384Sha384,
                encode_der_tlv(0x30, &seq),
                "ECDSA-P384-SHA384",
            )
        }
        _ => bail!(
            "Unsupported OpenPGP signature algorithm combination (pub_alg={sig_pub_alg}, hash_alg={hash_alg})"
        ),
    };

    IdentityKeypair::verify_with_algorithm(
        &parsed_pubkey.spki_der,
        verify_alg,
        hash_input,
        &verify_sig_bytes,
    )
    .context("OpenPGP cryptographic signature verification failed")?;

    Ok(alg_label)
}

enum SelfIssuerMatch {
    Matched,
    Absent,
    Mismatch,
}

fn subpackets_match_self_issuer(
    hashed: &[(u8, bool, &[u8])],
    unhashed: &[(u8, bool, &[u8])],
    fp: &[u8; 20],
) -> SelfIssuerMatch {
    let mut saw_issuer = false;
    for &(sub_type, _, data) in hashed.iter().chain(unhashed.iter()) {
        match sub_type {
            16 => {
                saw_issuer = true;
                if data != &fp[12..20] {
                    return SelfIssuerMatch::Mismatch;
                }
            }
            33 => {
                saw_issuer = true;
                if !(data.len() == 21 && data[0] == 4 && &data[1..21] == fp.as_slice()) {
                    return SelfIssuerMatch::Mismatch;
                }
            }
            _ => {}
        }
    }
    if saw_issuer {
        SelfIssuerMatch::Matched
    } else {
        SelfIssuerMatch::Absent
    }
}

pub fn verify_transferable_public_key_packets_raw(
    key_packets: &[u8],
) -> Result<VerifiedOpenPgpKey> {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    verify_transferable_public_key_packets_raw_at(key_packets, now_unix)
}

pub fn verify_transferable_public_key_packets_raw_at(
    key_packets: &[u8],
    now_unix: u64,
) -> Result<VerifiedOpenPgpKey> {
    let (key_tag, pubkey_body, mut key_rest) = decode_packet(key_packets)?;
    ensure!(
        key_tag == 6,
        "Expected OpenPGP Tag 6 Public-Key packet, got Tag {key_tag}"
    );
    ensure!(
        pubkey_body.len() <= u16::MAX as usize,
        "OpenPGP Public-Key packet exceeds v4 16-bit length"
    );
    let parsed_pubkey = spki_der_from_openpgp_pubkey(pubkey_body)?;
    let fp = compute_v4_fingerprint(pubkey_body);
    let key_created = u32::from_be_bytes([
        pubkey_body[1],
        pubkey_body[2],
        pubkey_body[3],
        pubkey_body[4],
    ]);

    struct VerifiedSelfCert<'a> {
        uid_bytes: &'a [u8],
        created: u32,
        key_expiration: Option<u32>,
        key_flags: Option<u8>,
        sig_expired_at: Option<u64>,
    }

    struct VerifiedDirectKeySig {
        created: u32,
        key_expiration: Option<u32>,
        key_flags: Option<u8>,
        sig_expired_at: Option<u64>,
    }

    let mut current_uid: Option<&[u8]> = None;
    let mut self_certs: Vec<VerifiedSelfCert<'_>> = Vec::new();
    let mut direct_key_sigs: Vec<VerifiedDirectKeySig> = Vec::new();
    let mut uid_revocations: Vec<(&[u8], u32)> = Vec::new();
    let mut key_revoked = false;
    let mut policy_diagnostics = Vec::new();

    while !key_rest.is_empty() {
        let (pkt_tag, pkt_body, next) = decode_packet(key_rest)?;
        key_rest = next;
        match pkt_tag {
            6 => {
                bail!("Multiple Tag 6 primary key packets in .sig_key");
            }
            13 => {
                current_uid = Some(pkt_body);
            }
            14 | 17 => {
                current_uid = None;
            }
            2 => {
                ensure!(
                    pkt_body.len() >= 10,
                    "Truncated OpenPGP v4 Signature packet in public key block"
                );
                if pkt_body[0] != 4 {
                    continue;
                }
                let sig_type = pkt_body[1];
                let sig_pub_alg = pkt_body[2];
                let hash_alg = pkt_body[3];
                let hashed_len = u16::from_be_bytes([pkt_body[4], pkt_body[5]]) as usize;
                let hdr_end = 6 + hashed_len;
                ensure!(
                    pkt_body.len() >= hdr_end + 2,
                    "Truncated hashed subpackets in public key signature"
                );
                let v4_sig_hdr = &pkt_body[..hdr_end];
                let unhashed_len =
                    u16::from_be_bytes([pkt_body[hdr_end], pkt_body[hdr_end + 1]]) as usize;
                let left16_off = hdr_end + 2 + unhashed_len;
                ensure!(
                    pkt_body.len() >= left16_off + 2,
                    "Truncated left16 in public key signature"
                );
                let hashed_subs = parse_subpackets(&pkt_body[6..hdr_end])?;
                let unhashed_subs = parse_subpackets(&pkt_body[hdr_end + 2..left16_off])?;

                let issuer_match = subpackets_match_self_issuer(&hashed_subs, &unhashed_subs, &fp);
                if matches!(issuer_match, SelfIssuerMatch::Mismatch) {
                    continue;
                }

                let expected_left16 = [pkt_body[left16_off], pkt_body[left16_off + 1]];
                let sig_mpi_slice = &pkt_body[left16_off + 2..];

                match sig_type {
                    0x20 => {
                        // Key revocation signature (RFC 4880 §5.2.1): 0x99 || pk || trailer
                        if sig_pub_alg != parsed_pubkey.pub_alg {
                            if matches!(issuer_match, SelfIssuerMatch::Absent) {
                                continue;
                            }
                            bail!(
                                "OpenPGP 0x20 key revocation algorithm ({sig_pub_alg}) does not match key algorithm ({})",
                                parsed_pubkey.pub_alg
                            );
                        }
                        let mut rev_created: Option<u32> = None;
                        for &(sub_type, critical, data) in &hashed_subs {
                            match sub_type {
                                2 => {
                                    ensure!(
                                        rev_created.is_none(),
                                        "Duplicate creation time subpacket (2) in 0x20 key revocation"
                                    );
                                    ensure!(
                                        data.len() == 4,
                                        "Invalid creation time subpacket (2) in 0x20 key revocation"
                                    );
                                    rev_created = Some(u32::from_be_bytes([
                                        data[0], data[1], data[2], data[3],
                                    ]));
                                }
                                16 | 29 | 33 => {}
                                other if critical => {
                                    bail!("Unsupported critical OpenPGP key revocation subpacket {other}");
                                }
                                _ => {}
                            }
                        }
                        for &(sub_type, critical, _) in &unhashed_subs {
                            if critical && !matches!(sub_type, 16 | 33) {
                                bail!(
                                    "Unsupported critical unhashed OpenPGP key revocation subpacket {sub_type}"
                                );
                            }
                        }
                        let mut hash_input =
                            Vec::with_capacity(3 + pubkey_body.len() + v4_sig_hdr.len() + 6);
                        hash_input.push(0x99);
                        hash_input.extend_from_slice(&(pubkey_body.len() as u16).to_be_bytes());
                        hash_input.extend_from_slice(pubkey_body);
                        hash_input.extend_from_slice(v4_sig_hdr);
                        hash_input.extend_from_slice(&[0x04, 0xFF]);
                        hash_input.extend_from_slice(&(v4_sig_hdr.len() as u32).to_be_bytes());
                        let actual_left16 = match compute_left16(hash_alg, &hash_input) {
                            Ok(l16) => l16,
                            Err(err) => {
                                if matches!(issuer_match, SelfIssuerMatch::Absent) {
                                    continue;
                                }
                                return Err(err).context(
                                    "OpenPGP 0x20 key revocation hash computation failed",
                                );
                            }
                        };
                        if actual_left16 != expected_left16 {
                            if matches!(issuer_match, SelfIssuerMatch::Absent) {
                                continue;
                            }
                            bail!(
                                "OpenPGP 0x20 key revocation left16 mismatch in public key block"
                            );
                        }
                        if let Err(err) = verify_openpgp_v4_sig_mpis(
                            &parsed_pubkey,
                            sig_pub_alg,
                            hash_alg,
                            &hash_input,
                            sig_mpi_slice,
                        ) {
                            if matches!(issuer_match, SelfIssuerMatch::Absent) {
                                continue;
                            }
                            return Err(err).context(
                                "OpenPGP 0x20 key revocation signature verification failed",
                            );
                        }
                        let _created = rev_created.context(
                            "OpenPGP 0x20 key revocation signature missing mandatory creation time subpacket (2)",
                        )?;
                        key_revoked = true;
                        policy_diagnostics.push(format!(
                            "OpenPGP public key `{}` has been revoked (0x20 key revocation)",
                            hex::encode(fp)
                        ));
                    }
                    0x1F => {
                        // Direct-Key Signature (RFC 4880 §5.2.1): 0x99 || pk || trailer
                        if sig_pub_alg != parsed_pubkey.pub_alg {
                            if matches!(issuer_match, SelfIssuerMatch::Absent) {
                                continue;
                            }
                            bail!(
                                "OpenPGP 0x1F direct-key signature algorithm ({sig_pub_alg}) does not match key algorithm ({})",
                                parsed_pubkey.pub_alg
                            );
                        }

                        let mut created: Option<u32> = None;
                        let mut sig_exp: Option<u32> = None;
                        let mut key_exp: Option<u32> = None;
                        let mut key_flags: Option<u8> = None;
                        for &(sub_type, critical, data) in &hashed_subs {
                            match sub_type {
                                2 => {
                                    ensure!(
                                        created.is_none(),
                                        "Duplicate creation time subpacket (2) in 0x1F direct-key signature"
                                    );
                                    ensure!(data.len() == 4, "Invalid creation time subpacket (2)");
                                    created = Some(u32::from_be_bytes([
                                        data[0], data[1], data[2], data[3],
                                    ]));
                                }
                                3 => {
                                    ensure!(
                                        sig_exp.is_none(),
                                        "Duplicate sig expiration subpacket (3) in 0x1F direct-key signature"
                                    );
                                    ensure!(
                                        data.len() == 4,
                                        "Invalid sig expiration subpacket (3)"
                                    );
                                    sig_exp = Some(u32::from_be_bytes([
                                        data[0], data[1], data[2], data[3],
                                    ]));
                                }
                                9 => {
                                    ensure!(
                                        data.len() == 4,
                                        "Invalid key expiration subpacket (9)"
                                    );
                                    let exp =
                                        u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
                                    if exp != 0 {
                                        key_exp = Some(key_exp.map_or(exp, |p| p.min(exp)));
                                    }
                                }
                                27 => {
                                    key_flags = Some(data.first().copied().unwrap_or(0x00));
                                }
                                11 | 16 | 21 | 22 | 23 | 25 | 30 | 33 => {}
                                other if critical => {
                                    bail!("Unsupported critical OpenPGP 0x1F direct-key subpacket {other}");
                                }
                                _ => {}
                            }
                        }
                        for &(sub_type, critical, _) in &unhashed_subs {
                            if critical && !matches!(sub_type, 16 | 33) {
                                bail!(
                                    "Unsupported critical unhashed OpenPGP 0x1F direct-key subpacket {sub_type}"
                                );
                            }
                        }

                        let mut hash_input =
                            Vec::with_capacity(3 + pubkey_body.len() + v4_sig_hdr.len() + 6);
                        hash_input.push(0x99);
                        hash_input.extend_from_slice(&(pubkey_body.len() as u16).to_be_bytes());
                        hash_input.extend_from_slice(pubkey_body);
                        hash_input.extend_from_slice(v4_sig_hdr);
                        hash_input.extend_from_slice(&[0x04, 0xFF]);
                        hash_input.extend_from_slice(&(v4_sig_hdr.len() as u32).to_be_bytes());

                        let actual_left16 = compute_left16(hash_alg, &hash_input)?;
                        if actual_left16 != expected_left16 {
                            if matches!(issuer_match, SelfIssuerMatch::Absent) {
                                continue;
                            }
                            bail!("OpenPGP 0x1F direct-key signature left16 mismatch in public key block");
                        }
                        if let Err(err) = verify_openpgp_v4_sig_mpis(
                            &parsed_pubkey,
                            sig_pub_alg,
                            hash_alg,
                            &hash_input,
                            sig_mpi_slice,
                        ) {
                            if matches!(issuer_match, SelfIssuerMatch::Absent) {
                                continue;
                            }
                            return Err(err)
                                .context("OpenPGP 0x1F direct-key signature verification failed");
                        }

                        let created = created.context(
                            "OpenPGP 0x1F direct-key signature missing mandatory creation time subpacket (2)",
                        )?;
                        ensure!(
                            created >= key_created,
                            "OpenPGP 0x1F direct-key signature creation time ({created}) precedes key creation time ({key_created})"
                        );
                        let sig_expired_at = sig_exp
                            .filter(|&e| e != 0)
                            .map(|se| (created as u64) + (se as u64))
                            .filter(|&expires_at| now_unix > expires_at);
                        direct_key_sigs.push(VerifiedDirectKeySig {
                            created,
                            key_expiration: key_exp,
                            key_flags,
                            sig_expired_at,
                        });
                    }
                    0x10..=0x13 | 0x30 => {
                        let Some(uid_bytes) = current_uid else {
                            continue;
                        };
                        if sig_pub_alg != parsed_pubkey.pub_alg {
                            if matches!(issuer_match, SelfIssuerMatch::Absent) {
                                continue;
                            }
                            bail!(
                                "OpenPGP self-certification algorithm ({sig_pub_alg}) does not match key algorithm ({})",
                                parsed_pubkey.pub_alg
                            );
                        }

                        let mut created: Option<u32> = None;
                        let mut sig_exp: Option<u32> = None;
                        let mut key_exp: Option<u32> = None;
                        let mut key_flags: Option<u8> = None;
                        for &(sub_type, critical, data) in &hashed_subs {
                            match sub_type {
                                2 => {
                                    ensure!(
                                        created.is_none(),
                                        "Duplicate creation time subpacket (2) in self-certification"
                                    );
                                    ensure!(data.len() == 4, "Invalid creation time subpacket (2)");
                                    created = Some(u32::from_be_bytes([
                                        data[0], data[1], data[2], data[3],
                                    ]));
                                }
                                3 => {
                                    ensure!(
                                        sig_exp.is_none(),
                                        "Duplicate sig expiration subpacket (3) in self-certification"
                                    );
                                    ensure!(
                                        data.len() == 4,
                                        "Invalid sig expiration subpacket (3)"
                                    );
                                    sig_exp = Some(u32::from_be_bytes([
                                        data[0], data[1], data[2], data[3],
                                    ]));
                                }
                                9 => {
                                    ensure!(
                                        data.len() == 4,
                                        "Invalid key expiration subpacket (9)"
                                    );
                                    let exp =
                                        u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
                                    if exp != 0 {
                                        key_exp = Some(key_exp.map_or(exp, |p| p.min(exp)));
                                    }
                                }
                                27 => {
                                    key_flags = Some(data.first().copied().unwrap_or(0x00));
                                }
                                11 | 16 | 21 | 22 | 23 | 25 | 30 | 33 => {}
                                other if critical => {
                                    bail!("Unsupported critical OpenPGP certification subpacket {other}");
                                }
                                _ => {}
                            }
                        }
                        for &(sub_type, critical, _) in &unhashed_subs {
                            if critical && !matches!(sub_type, 16 | 33) {
                                bail!(
                                    "Unsupported critical unhashed OpenPGP certification subpacket {sub_type}"
                                );
                            }
                        }

                        let mut hash_input = Vec::with_capacity(
                            3 + pubkey_body.len() + 5 + uid_bytes.len() + v4_sig_hdr.len() + 6,
                        );
                        hash_input.push(0x99);
                        hash_input.extend_from_slice(&(pubkey_body.len() as u16).to_be_bytes());
                        hash_input.extend_from_slice(pubkey_body);
                        hash_input.push(0xB4);
                        hash_input.extend_from_slice(&(uid_bytes.len() as u32).to_be_bytes());
                        hash_input.extend_from_slice(uid_bytes);
                        hash_input.extend_from_slice(v4_sig_hdr);
                        hash_input.extend_from_slice(&[0x04, 0xFF]);
                        hash_input.extend_from_slice(&(v4_sig_hdr.len() as u32).to_be_bytes());

                        let actual_left16 = compute_left16(hash_alg, &hash_input)?;
                        if actual_left16 != expected_left16 {
                            if matches!(issuer_match, SelfIssuerMatch::Absent) {
                                continue;
                            }
                            bail!("OpenPGP self-certification left16 mismatch in public key block");
                        }
                        if let Err(err) = verify_openpgp_v4_sig_mpis(
                            &parsed_pubkey,
                            sig_pub_alg,
                            hash_alg,
                            &hash_input,
                            sig_mpi_slice,
                        ) {
                            if matches!(issuer_match, SelfIssuerMatch::Absent) {
                                continue;
                            }
                            return Err(err).context(
                                "OpenPGP User ID self-certification signature verification failed",
                            );
                        }

                        let created = created.context(
                            "OpenPGP self-certification signature missing mandatory creation time subpacket (2)",
                        )?;
                        ensure!(
                            created >= key_created,
                            "OpenPGP self-certification creation time ({created}) precedes key creation time ({key_created})"
                        );

                        if sig_type == 0x30 {
                            uid_revocations.push((uid_bytes, created));
                        } else {
                            let sig_expired_at = sig_exp
                                .filter(|&e| e != 0)
                                .map(|se| (created as u64) + (se as u64))
                                .filter(|&expires_at| now_unix > expires_at);
                            self_certs.push(VerifiedSelfCert {
                                uid_bytes,
                                created,
                                key_expiration: key_exp,
                                key_flags,
                                sig_expired_at,
                            });
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    let active_cert = self_certs
        .into_iter()
        .filter(|cert| {
            !uid_revocations
                .iter()
                .any(|&(rev_uid, rev_time)| rev_uid == cert.uid_bytes && rev_time >= cert.created)
        })
        .max_by_key(|cert| cert.created)
        .context(
            "OpenPGP public key block is missing a valid non-revoked Tag 2 (0x10..=0x13) User ID self-certification",
        )?;

    let latest_direct = direct_key_sigs.into_iter().max_by_key(|d| d.created);
    let effective_flags = active_cert
        .key_flags
        .or_else(|| latest_direct.as_ref().and_then(|d| d.key_flags));
    if let Some(flags) = effective_flags {
        ensure!(
            (flags & 0x02) != 0,
            "OpenPGP public key flags (0x{flags:02x}) do not authorize Sign Data (0x02)"
        );
    }
    if let Some(d_flags) = latest_direct.as_ref().and_then(|d| d.key_flags) {
        ensure!(
            (d_flags & 0x02) != 0,
            "OpenPGP 0x1F direct-key flags (0x{d_flags:02x}) do not authorize Sign Data (0x02)"
        );
    }

    let mut self_cert_expired = if let Some(expires_at) = active_cert.sig_expired_at {
        policy_diagnostics.push(format!(
            "OpenPGP self-certification signature expired at unix timestamp {expires_at}"
        ));
        true
    } else {
        false
    };
    if let Some(expires_at) = latest_direct.as_ref().and_then(|d| d.sig_expired_at) {
        policy_diagnostics.push(format!(
            "OpenPGP 0x1F direct-key signature expired at unix timestamp {expires_at}"
        ));
        self_cert_expired = true;
    }

    let effective_key_expiration = match (
        active_cert.key_expiration,
        latest_direct.as_ref().and_then(|d| d.key_expiration),
    ) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) | (None, Some(a)) => Some(a),
        (None, None) => None,
    };

    let mut key_expired = false;
    if let Some(key_exp) = effective_key_expiration.filter(|&e| e != 0) {
        let expires_at = (key_created as u64) + (key_exp as u64);
        if now_unix > expires_at {
            key_expired = true;
            policy_diagnostics.push(format!(
                "OpenPGP public key `{}` expired at unix timestamp {expires_at}",
                hex::encode(fp)
            ));
        }
    }

    Ok(VerifiedOpenPgpKey {
        fingerprint: fp,
        pub_alg: parsed_pubkey.pub_alg,
        key_created,
        pubkey_body: pubkey_body.to_vec(),
        spki_der: parsed_pubkey.spki_der,
        rsa_modulus_len: parsed_pubkey.rsa_modulus_len,
        uid: String::from_utf8_lossy(active_cert.uid_bytes).into_owned(),
        key_expiration: effective_key_expiration,
        key_revoked,
        self_cert_expired,
        key_expired,
        policy_diagnostics,
    })
}

pub(crate) fn verify_transferable_public_key_packets(
    key_packets: &[u8],
) -> Result<VerifiedOpenPgpKey> {
    let verified = verify_transferable_public_key_packets_raw(key_packets)?;
    ensure!(
        !verified.key_revoked && !verified.self_cert_expired && !verified.key_expired,
        "{}",
        verified.policy_diagnostics.join("; ")
    );
    Ok(verified)
}

pub fn parse_and_verify_openpgp_transferable_key_armor(armor: &str) -> Result<VerifiedOpenPgpKey> {
    let key_packets = ascii_dearmor(armor, "PGP PUBLIC KEY BLOCK")?;
    verify_transferable_public_key_packets(&key_packets)
}

pub fn verify_appimage_integrity(appimage_path: &Path) -> Result<VerifiedAppImageSignature> {
    let file = File::open(appimage_path)
        .with_context(|| format!("Failed opening AppImage `{}`", appimage_path.display()))?;
    let file_len = file.metadata()?.len();
    verify_appimage_integrity_reader(file, file_len)
}

pub fn verify_appimage_integrity_reader<R: Read + Seek>(
    reader: R,
    file_len: u64,
) -> Result<VerifiedAppImageSignature> {
    let verified = verify_appimage_integrity_reader_raw(reader, file_len)?;
    ensure!(
        !verified.key_revoked && !verified.key_expired && !verified.sig_expired,
        "{}",
        verified.policy_diagnostics.join("; ")
    );
    Ok(verified)
}

pub fn verify_appimage_integrity_reader_raw<R: Read + Seek>(
    reader: R,
    file_len: u64,
) -> Result<VerifiedAppImageSignature> {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    verify_appimage_integrity_reader_raw_at(reader, file_len, now_unix)
}

pub fn verify_appimage_integrity_reader_raw_at<R: Read + Seek>(
    mut reader: R,
    file_len: u64,
    now_unix: u64,
) -> Result<VerifiedAppImageSignature> {
    let layout = crate::appimage::scan_elf64_appimage_layout(&mut reader, file_len, true)?;
    crate::appimage::verify_appimage_structure_with_layout(
        &mut reader,
        file_len,
        &layout,
        "<reader>",
    )?;
    let sections = AppImageSigSections {
        sha256_sig: layout
            .sha256_sig
            .context("AppImage runtime stub is missing `.sha256_sig` section")?,
        sig_key: layout
            .sig_key
            .context("AppImage runtime stub is missing `.sig_key` section")?,
        digest_md5: layout.digest_md5,
    };

    let mut sig_raw = vec![0u8; sections.sha256_sig.size as usize];
    reader.seek(SeekFrom::Start(sections.sha256_sig.offset))?;
    reader.read_exact(&mut sig_raw)?;
    while sig_raw.last() == Some(&0) {
        sig_raw.pop();
    }
    ensure!(
        !sig_raw.is_empty(),
        "AppImage is unsigned (.sha256_sig section is empty)"
    );

    let mut key_raw = vec![0u8; sections.sig_key.size as usize];
    reader.seek(SeekFrom::Start(sections.sig_key.offset))?;
    reader.read_exact(&mut key_raw)?;
    while key_raw.last() == Some(&0) {
        key_raw.pop();
    }
    ensure!(
        !key_raw.is_empty(),
        "AppImage is missing embedded public key (.sig_key section is empty)"
    );

    let sig_str = std::str::from_utf8(&sig_raw).context("Invalid UTF-8 in .sha256_sig")?;
    let key_str = std::str::from_utf8(&key_raw).context("Invalid UTF-8 in .sig_key")?;

    let sig_packets = ascii_dearmor(sig_str, "PGP SIGNATURE")?;
    let key_packets = ascii_dearmor(key_str, "PGP PUBLIC KEY BLOCK")?;

    let verified_key = verify_transferable_public_key_packets_raw_at(&key_packets, now_unix)?;
    let fp = verified_key.fingerprint;
    let key_created = verified_key.key_created;
    let mut key_expiration = verified_key.key_expiration;
    let key_revoked = verified_key.key_revoked;
    let mut key_expired = verified_key.key_expired;
    let mut sig_expired = verified_key.self_cert_expired;
    let mut policy_diagnostics = verified_key.policy_diagnostics.clone();
    let parsed_pubkey = ParsedOpenPgpPubKey {
        spki_der: verified_key.spki_der.clone(),
        pub_alg: verified_key.pub_alg,
        rsa_modulus_len: verified_key.rsa_modulus_len,
    };

    // Extract Tag 2 Detached Signature packet (reject trailing bytes)
    let (sig_tag, sig_body, sig_rest) = decode_packet(&sig_packets)?;
    ensure!(
        sig_rest.is_empty(),
        "Trailing bytes after OpenPGP Tag 2 Signature packet in .sha256_sig"
    );
    ensure!(
        sig_tag == 2,
        "Expected OpenPGP Tag 2 Signature packet in .sha256_sig, got Tag {sig_tag}"
    );
    ensure!(
        sig_body.len() >= 10,
        "Truncated OpenPGP v4 Signature packet"
    );
    ensure!(sig_body[0] == 4, "Only OpenPGP v4 signatures are supported");
    ensure!(
        sig_body.get(1) == Some(&0x00),
        "Expected OpenPGP binary document signature type (0x00), got 0x{:02x}",
        sig_body[1]
    );
    let sig_pub_alg = sig_body[2];
    let hash_alg = sig_body[3];
    ensure!(
        sig_pub_alg == parsed_pubkey.pub_alg,
        "Signature public-key algorithm ({sig_pub_alg}) does not match key algorithm ({})",
        parsed_pubkey.pub_alg
    );

    let hashed_len = u16::from_be_bytes([sig_body[4], sig_body[5]]) as usize;
    let hdr_end = 6 + hashed_len;
    ensure!(sig_body.len() >= hdr_end + 2, "Truncated hashed subpackets");
    let v4_sig_hdr = &sig_body[..hdr_end];

    let unhashed_len = u16::from_be_bytes([sig_body[hdr_end], sig_body[hdr_end + 1]]) as usize;
    let left16_off = hdr_end + 2 + unhashed_len;
    ensure!(
        sig_body.len() >= left16_off + 2,
        "Truncated OpenPGP signature left16 prefix"
    );

    let mut sig_creation_time: Option<u32> = None;
    let mut sig_expiration: Option<u32> = None;
    let mut saw_issuer = false;
    for (sub_type, critical, data) in parse_subpackets(&sig_body[6..hdr_end])? {
        match sub_type {
            2 => {
                ensure!(
                    sig_creation_time.is_none(),
                    "Duplicate OpenPGP Signature Creation Time subpacket (2)"
                );
                ensure!(
                    data.len() == 4,
                    "Invalid OpenPGP Signature Creation Time subpacket length"
                );
                sig_creation_time = Some(u32::from_be_bytes([data[0], data[1], data[2], data[3]]));
            }
            3 => {
                ensure!(
                    sig_expiration.is_none(),
                    "Duplicate OpenPGP Signature Expiration Time subpacket (3)"
                );
                ensure!(
                    data.len() == 4,
                    "Invalid OpenPGP Signature Expiration Time subpacket length"
                );
                sig_expiration = Some(u32::from_be_bytes([data[0], data[1], data[2], data[3]]));
            }
            9 => {
                ensure!(
                    data.len() == 4,
                    "Invalid OpenPGP Key Expiration Time subpacket length"
                );
                let exp = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
                if exp != 0 {
                    key_expiration = Some(key_expiration.map_or(exp, |prev| prev.min(exp)));
                }
            }
            16 => {
                ensure!(
                    data.len() == 8 && data == &fp[12..20],
                    "OpenPGP hashed Issuer subpacket (16) does not match .sig_key key ID"
                );
                saw_issuer = true;
            }
            33 => {
                ensure!(
                    data.len() == 21 && data[0] == 4 && &data[1..21] == fp.as_slice(),
                    "OpenPGP hashed Issuer Fingerprint subpacket (33) does not match .sig_key v4 fingerprint"
                );
                saw_issuer = true;
            }
            27 => {
                let flags = data.first().copied().unwrap_or(0x00);
                ensure!(
                    (flags & 0x02) != 0,
                    "OpenPGP detached signature key flags (0x{flags:02x}) do not authorize Sign Data (0x02)"
                );
            }
            other if critical => {
                bail!("Unsupported critical OpenPGP signature subpacket {other}");
            }
            _ => {}
        }
    }
    for (sub_type, critical, data) in parse_subpackets(&sig_body[hdr_end + 2..left16_off])? {
        match sub_type {
            16 => {
                ensure!(
                    data.len() == 8 && data == &fp[12..20],
                    "OpenPGP unhashed Issuer subpacket (16) does not match .sig_key key ID"
                );
                saw_issuer = true;
            }
            33 => {
                ensure!(
                    data.len() == 21 && data[0] == 4 && &data[1..21] == fp.as_slice(),
                    "OpenPGP unhashed Issuer Fingerprint subpacket (33) does not match .sig_key v4 fingerprint"
                );
                saw_issuer = true;
            }
            other if critical => {
                bail!("Unsupported critical unhashed OpenPGP signature subpacket {other}");
            }
            _ => {}
        }
    }

    ensure!(
        saw_issuer,
        "OpenPGP detached signature in .sha256_sig is missing mandatory Issuer Key ID (16) or Issuer Fingerprint (33) subpacket"
    );

    let created = sig_creation_time
        .context("OpenPGP detached signature missing mandatory creation time subpacket (2)")?;
    ensure!(
        created >= key_created,
        "OpenPGP detached signature creation time ({created}) precedes signing key creation time ({key_created})"
    );
    if let Some(sig_exp) = sig_expiration.filter(|&e| e != 0) {
        let expires_at = (created as u64) + (sig_exp as u64);
        if now_unix > expires_at {
            sig_expired = true;
            policy_diagnostics.push(format!(
                "AppImage OpenPGP signature expired at unix timestamp {expires_at}"
            ));
        }
    }
    if let Some(key_exp) = key_expiration.filter(|&e| e != 0) {
        let expires_at = (key_created as u64) + (key_exp as u64);
        if now_unix > expires_at && !key_expired {
            key_expired = true;
            policy_diagnostics.push(format!(
                "AppImage OpenPGP signing key expired at unix timestamp {expires_at}"
            ));
        }
    }

    let expected_left16 = [sig_body[left16_off], sig_body[left16_off + 1]];
    let sig_mpi_slice = &sig_body[left16_off + 2..];

    let zero_ranges = zero_ranges_for_sections(&sections);
    reader.seek(SeekFrom::Start(0))?;
    let (sha256_hex, _) =
        crorust_common::fs::hash_reader_streaming_zeroing_ranges(&mut reader, &zero_ranges)?;

    let mut hash_input = Vec::with_capacity(64 + v4_sig_hdr.len() + 6);
    hash_input.extend_from_slice(sha256_hex.as_bytes());
    hash_input.extend_from_slice(v4_sig_hdr);
    hash_input.extend_from_slice(&[0x04, 0xFF]);
    hash_input.extend_from_slice(&(v4_sig_hdr.len() as u32).to_be_bytes());

    let actual_left16 = compute_left16(hash_alg, &hash_input)?;
    ensure!(
        actual_left16 == expected_left16,
        "AppImage OpenPGP signature hash prefix (left16) mismatch — payload may be tampered"
    );

    let alg_label = verify_openpgp_v4_sig_mpis(
        &parsed_pubkey,
        sig_pub_alg,
        hash_alg,
        &hash_input,
        sig_mpi_slice,
    )?;

    Ok(VerifiedAppImageSignature {
        fingerprint: fp,
        fingerprint_hex: hex::encode(fp),
        spki_sha256_hex: hex::encode(sha256_bytes(&parsed_pubkey.spki_der)),
        key_algorithm: alg_label.to_string(),
        pubkey_body: verified_key.pubkey_body,
        spki_der: parsed_pubkey.spki_der,
        uid: Some(verified_key.uid),
        key_revoked,
        key_expired,
        sig_expired,
        policy_diagnostics,
    })
}

/// Verifies an AppImage's structural and OpenPGP v4 integrity, returning `()`.
pub fn verify_appimage_signature(appimage_path: &Path) -> Result<()> {
    verify_appimage_integrity(appimage_path).map(|_| ())
}

fn evaluate_pinned_openpgp_policy(
    verified: &VerifiedAppImageSignature,
    is_debug_key: bool,
    armored_pubkeys: &[String],
    allowed_fingerprints: &[String],
    diagnostics: &mut Vec<String>,
) -> Result<TrustStatus> {
    let mut pinned_rejection: Option<String> = None;
    let key_matched = if armored_pubkeys.is_empty() {
        true
    } else {
        let mut found = false;
        for armored in armored_pubkeys {
            let packets = ascii_dearmor(armored, "PGP PUBLIC KEY BLOCK")?;
            let (tag, body, _) = decode_packet(&packets)?;
            ensure!(
                tag == 6,
                "Pinned OpenPGP key block does not start with Tag 6 Public-Key packet"
            );
            if body == verified.pubkey_body.as_slice() {
                match verify_transferable_public_key_packets_raw(&packets) {
                    Ok(pinned_verified) => {
                        if pinned_verified.key_revoked
                            || pinned_verified.self_cert_expired
                            || pinned_verified.key_expired
                        {
                            pinned_rejection = Some(format!(
                                "Pinned OpenPGP key `{}` failed lifecycle check: {}",
                                verified.fingerprint_hex,
                                pinned_verified.policy_diagnostics.join("; ")
                            ));
                            break;
                        }
                        found = true;
                        break;
                    }
                    Err(err) => {
                        pinned_rejection = Some(format!(
                            "Pinned OpenPGP key `{}` failed verification/revocation check: {err:#}",
                            verified.fingerprint_hex
                        ));
                        break;
                    }
                }
            }
        }
        found
    };
    let fp_matched = if allowed_fingerprints.is_empty() {
        true
    } else {
        allowed_fingerprints.iter().any(|pin| {
            let norm = normalize_hex_fingerprint(pin);
            norm == verified.fingerprint_hex || norm == verified.spki_sha256_hex
        })
    };
    if pinned_rejection.is_none()
        && (!armored_pubkeys.is_empty() || !allowed_fingerprints.is_empty())
        && key_matched
        && fp_matched
    {
        Ok(TrustStatus::Trusted)
    } else if let Some(rejection) = pinned_rejection {
        diagnostics.push(rejection);
        Ok(TrustStatus::Untrusted)
    } else if is_debug_key {
        diagnostics.push(
            "Signed with CroRust built-in debug identity (not in PinnedOpenPgpKeys policy)"
                .to_string(),
        );
        Ok(TrustStatus::DebugKey)
    } else {
        diagnostics.push(format!(
            "Signer OpenPGP key `{}` did not satisfy PinnedOpenPgpKeys policy",
            verified.fingerprint_hex
        ));
        Ok(TrustStatus::Untrusted)
    }
}

/// Verifies an AppImage stream's structural + OpenPGP v4 integrity and evaluates signer
/// authenticity against `policy` (`PinnedOpenPgpKeys` or `PinnedFingerprints`).
pub fn verify_appimage_authenticity_reader<R: Read + Seek>(
    reader: R,
    file_len: u64,
    policy: &TrustPolicy,
) -> Result<VerificationReport> {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    verify_appimage_authenticity_reader_at(reader, file_len, policy, now_unix)
}

pub fn verify_appimage_authenticity_reader_at<R: Read + Seek>(
    reader: R,
    file_len: u64,
    policy: &TrustPolicy,
    now_unix: u64,
) -> Result<VerificationReport> {
    let verified = verify_appimage_integrity_reader_raw_at(reader, file_len, now_unix)?;

    let mut diagnostics = vec![format!(
        "OpenPGP v4 fingerprint: {}",
        verified.fingerprint_hex
    )];
    diagnostics.extend(verified.policy_diagnostics.iter().cloned());
    let subject_dn = verified
        .uid
        .clone()
        .unwrap_or_else(|| format!("OpenPGP v4 key {}", verified.fingerprint_hex));
    let signer = Some(VerifiedSigner {
        subject_dn,
        fingerprint_sha256: verified.spki_sha256_hex.clone(),
        key_algorithm: verified.key_algorithm.clone(),
    });

    let is_debug_key = verified.spki_der == IdentityKeypair::debug_identity().spki_der();
    let lifecycle_invalid = verified.key_revoked || verified.key_expired || verified.sig_expired;

    let trust_status = if lifecycle_invalid {
        TrustStatus::Untrusted
    } else {
        match policy {
            TrustPolicy::IntegrityOnly => {
                if is_debug_key {
                    diagnostics.push("Signed with CroRust built-in debug identity".to_string());
                    TrustStatus::DebugKey
                } else {
                    TrustStatus::IntegrityOnly
                }
            }
            TrustPolicy::PinnedFingerprints(allowed) => {
                let matched = allowed.iter().any(|pin| {
                    let norm = normalize_hex_fingerprint(pin);
                    norm == verified.fingerprint_hex || norm == verified.spki_sha256_hex
                });
                if matched {
                    TrustStatus::Trusted
                } else if is_debug_key {
                    diagnostics.push(
                        "Signed with CroRust built-in debug identity (not in pinned fingerprints)"
                            .to_string(),
                    );
                    TrustStatus::DebugKey
                } else {
                    diagnostics.push(format!(
                        "Signer fingerprint `{}` (SPKI SHA-256 `{}`) is not in pinned fingerprints",
                        verified.fingerprint_hex, verified.spki_sha256_hex
                    ));
                    TrustStatus::Untrusted
                }
            }
            TrustPolicy::PinnedOpenPgpKeys {
                armored_pubkeys,
                allowed_fingerprints,
            } => evaluate_pinned_openpgp_policy(
                &verified,
                is_debug_key,
                armored_pubkeys,
                allowed_fingerprints,
                &mut diagnostics,
            )?,
            TrustPolicy::X509TrustStore { .. } => {
                diagnostics.push(
                    "AppImage OpenPGP v4 signatures require PinnedOpenPgpKeys or PinnedFingerprints, not X509TrustStore"
                        .to_string(),
                );
                TrustStatus::Untrusted
            }
        }
    };

    Ok(VerificationReport {
        artifact_path: PathBuf::new(),
        verified_integrity: true,
        trust_status,
        signer,
        timestamp: None,
        diagnostics,
    })
}

/// Verifies an AppImage's structural + OpenPGP v4 integrity and evaluates signer authenticity
/// against `policy` (`PinnedOpenPgpKeys` or `PinnedFingerprints`).
pub fn verify_appimage_authenticity(
    appimage_path: &Path,
    policy: &TrustPolicy,
) -> Result<VerificationReport> {
    let file = File::open(appimage_path)
        .with_context(|| format!("Failed opening AppImage `{}`", appimage_path.display()))?;
    let file_len = file.metadata()?.len();
    let mut report = verify_appimage_authenticity_reader(file, file_len, policy)?;
    report.artifact_path = appimage_path.to_path_buf();
    Ok(report)
}

fn pad_rsa_sig_mpi(s_bytes: &[u8], modulus_len: usize) -> Result<Vec<u8>> {
    ensure!(
        s_bytes.len() <= modulus_len,
        "OpenPGP RSA signature MPI ({} bytes) exceeds modulus length ({modulus_len})",
        s_bytes.len()
    );
    let mut padded = vec![0u8; modulus_len];
    padded[modulus_len - s_bytes.len()..].copy_from_slice(s_bytes);
    Ok(padded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_openpgp_crc24_rfc4880_vector() {
        // Empty input returns CRC24_INIT = 0xB704CE
        assert_eq!(openpgp_crc24(&[]), 0x00B7_04CE);
        // Round-trip ASCII armor preserves payload and CRC-24
        let raw = b"hello-openpgp-v4";
        let armored = ascii_armor("PGP SIGNATURE", raw);
        let decoded = ascii_dearmor(&armored, "PGP SIGNATURE").expect("dearmor");
        assert_eq!(decoded, raw);
    }

    #[test]
    fn test_encode_mpi_zero_is_two_bytes() {
        assert_eq!(encode_mpi(&[]), vec![0, 0]);
        assert_eq!(encode_mpi(&[0]), vec![0, 0]);
        assert_eq!(encode_mpi(&[0, 0, 0]), vec![0, 0]);
        let (decoded, rest) = decode_mpi(&[0, 0]).expect("decode zero MPI");
        assert!(decoded.is_empty());
        assert!(rest.is_empty());
    }

    #[test]
    fn test_openpgp_rsa_mpi_leading_zero_pads_to_modulus_len() {
        // Simulate an RSA-2048 signature whose top 2 bytes are 0x00, 0x00:
        // OpenPGP MPI strips leading zero bytes to 254 bytes, and verifier must
        // left-pad back to the 256-byte modulus length before RSA PKCS#1 verification.
        let mut raw_sig = vec![0xABu8; 256];
        raw_sig[0] = 0x00;
        raw_sig[1] = 0x00;
        raw_sig[2] = 0x0F;

        let mpi = encode_mpi(&raw_sig);
        let (decoded, rest) = decode_mpi(&mpi).expect("decode shortened RSA MPI");
        assert!(rest.is_empty());
        assert_eq!(decoded.len(), 254);

        let padded = pad_rsa_sig_mpi(decoded, 256).expect("pad RSA MPI to modulus len");
        assert_eq!(padded.len(), 256);
        assert_eq!(padded, raw_sig);

        // Oversized MPI exceeding modulus length must be rejected.
        let oversized = vec![0xFFu8; 257];
        assert!(pad_rsa_sig_mpi(&oversized, 256).is_err());
    }

    #[test]
    fn test_compute_left16_rejects_unknown_hash_alg() {
        assert!(compute_left16(PGP_HASH_SHA256, b"payload").is_ok());
        assert!(compute_left16(PGP_HASH_SHA384, b"payload").is_ok());
        for bad_alg in [0u8, 1, 2, 10, 11, 255] {
            assert!(
                compute_left16(bad_alg, b"payload").is_err(),
                "expected compute_left16 to reject unsupported hash_alg {bad_alg}"
            );
        }
    }

    fn build_synthetic_appimage(path: &Path, signer: Option<&IdentityKeypair>) -> Result<()> {
        build_synthetic_appimage_with_timestamp(path, signer, None)
    }

    fn build_synthetic_appimage_with_timestamp(
        path: &Path,
        signer: Option<&IdentityKeypair>,
        creation_time: Option<u32>,
    ) -> Result<()> {
        let mut bytes = crate::appimage::RUNTIME_X86_64.to_vec();
        let mut superblock = [0u8; 96];
        superblock[0..4].copy_from_slice(b"hsqs");
        superblock[12..16].copy_from_slice(&131_072u32.to_le_bytes());
        superblock[28..30].copy_from_slice(&4u16.to_le_bytes());
        superblock[30..32].copy_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&superblock);
        std::fs::write(path, &bytes)?;
        if let Some(kp) = signer {
            sign_appimage_with_timestamp(path, kp, creation_time)?;
        }
        Ok(())
    }

    /// Builds a minimal ELF64 + `hsqs` file with custom section headers for testing
    /// `locate_appimage_sig_sections` duplicate and overlap rejection.
    fn write_minimal_elf_with_sections(path: &Path, sections: &[(&str, u64, u64)]) -> Result<()> {
        let mut strtab = vec![0u8];
        let mut name_offsets = Vec::with_capacity(sections.len());
        for (name, _, _) in sections {
            name_offsets.push(strtab.len() as u32);
            strtab.extend_from_slice(name.as_bytes());
            strtab.push(0);
        }
        let shstrtab_name_off = strtab.len() as u32;
        strtab.extend_from_slice(b".shstrtab\0");

        let mut buf = vec![0u8; 64];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELF64
        buf[5] = 1; // Little-endian
        buf[6] = 1; // EV_CURRENT

        // Place section payloads starting at offset 256 (well past ELF header)
        let mut max_end = 256u64;
        for &(_, off, size) in sections {
            max_end = max_end.max(off + size);
        }
        if buf.len() < max_end as usize {
            buf.resize(max_end as usize, 0);
        }

        let strtab_off = buf.len() as u64;
        buf.extend_from_slice(&strtab);

        let shoff = buf.len() as u64;
        let shnum = (1 + sections.len() + 1) as u16; // NULL + sections + .shstrtab
        let shstrndx = shnum - 1;

        // Write e_shoff, e_shentsize, e_shnum, e_shstrndx
        buf[40..48].copy_from_slice(&shoff.to_le_bytes());
        buf[58..60].copy_from_slice(&64u16.to_le_bytes());
        buf[60..62].copy_from_slice(&shnum.to_le_bytes());
        buf[62..64].copy_from_slice(&shstrndx.to_le_bytes());

        // Helper to push a 64-byte Elf64_Shdr
        let push_shdr = |out: &mut Vec<u8>, name: u32, ty: u32, off: u64, size: u64| {
            let mut sh = [0u8; 64];
            sh[0..4].copy_from_slice(&name.to_le_bytes());
            sh[4..8].copy_from_slice(&ty.to_le_bytes());
            sh[24..32].copy_from_slice(&off.to_le_bytes());
            sh[32..40].copy_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&sh);
        };

        // [0] NULL
        push_shdr(&mut buf, 0, 0, 0, 0);
        // [1..] custom sections (SHT_PROGBITS = 1, sh_flags = 0)
        for (i, &(_, off, size)) in sections.iter().enumerate() {
            push_shdr(&mut buf, name_offsets[i], 1, off, size);
        }
        // [shstrndx] .shstrtab (SHT_STRTAB = 3)
        push_shdr(
            &mut buf,
            shstrtab_name_off,
            3,
            strtab_off,
            strtab.len() as u64,
        );

        // Append SquashFS superblock
        let mut superblock = [0u8; 96];
        superblock[0..4].copy_from_slice(b"hsqs");
        superblock[12..16].copy_from_slice(&131_072u32.to_le_bytes());
        superblock[28..30].copy_from_slice(&4u16.to_le_bytes());
        superblock[30..32].copy_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&superblock);

        std::fs::write(path, &buf)?;
        Ok(())
    }

    #[test]
    fn test_appimage_authenticity_pinned_fingerprint_pass_and_wrong_fail() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let appimage = tmp.path().join("signed.AppImage");
        let signer = IdentityKeypair::test_ecdsa_p256_identity();
        build_synthetic_appimage_with_timestamp(&appimage, Some(&signer), Some(1000))?;

        let verified = verify_appimage_integrity(&appimage)?;

        // 1. Pinned OpenPGP v4 SHA-1 fingerprint passes
        let report = verify_appimage_authenticity(
            &appimage,
            &TrustPolicy::PinnedFingerprints(vec![verified.fingerprint_hex.clone()]),
        )?;
        assert!(report.verified_integrity);
        assert_eq!(report.trust_status, TrustStatus::Trusted);

        // 2. Pinned SPKI SHA-256 fingerprint passes
        let report_spki = verify_appimage_authenticity(
            &appimage,
            &TrustPolicy::PinnedFingerprints(vec![verified.spki_sha256_hex.clone()]),
        )?;
        assert!(report_spki.verified_integrity);
        assert_eq!(report_spki.trust_status, TrustStatus::Trusted);

        // 3. PinnedOpenPgpKeys with armored key passes
        let mut f = File::open(&appimage)?;
        let secs = locate_appimage_sig_sections(&mut f)?;
        let mut key_buf = vec![0u8; secs.sig_key.size as usize];
        f.seek(SeekFrom::Start(secs.sig_key.offset))?;
        f.read_exact(&mut key_buf)?;
        while key_buf.last() == Some(&0) {
            key_buf.pop();
        }
        let armored_key = String::from_utf8(key_buf)?;
        let report_pgp = verify_appimage_authenticity(
            &appimage,
            &TrustPolicy::PinnedOpenPgpKeys {
                armored_pubkeys: vec![armored_key],
                allowed_fingerprints: vec![verified.fingerprint_hex.clone()],
            },
        )?;
        assert_eq!(report_pgp.trust_status, TrustStatus::Trusted);

        // 4. Wrong fingerprint fails with Untrusted
        let wrong_report = verify_appimage_authenticity(
            &appimage,
            &TrustPolicy::PinnedFingerprints(vec![
                "0000000000000000000000000000000000000000".into()
            ]),
        )?;
        assert!(wrong_report.verified_integrity);
        assert_eq!(wrong_report.trust_status, TrustStatus::Untrusted);

        Ok(())
    }

    #[test]
    fn test_locate_sig_sections_rejects_duplicate_and_overlapping_digest_md5() -> Result<()> {
        let tmp = tempfile::tempdir()?;

        // Duplicate `.digest_md5`
        let dup_path = tmp.path().join("dup_md5.AppImage");
        write_minimal_elf_with_sections(
            &dup_path,
            &[
                (".sha256_sig", 256, 128),
                (".sig_key", 384, 128),
                (".digest_md5", 512, 32),
                (".digest_md5", 544, 32),
            ],
        )?;
        let mut f = File::open(&dup_path)?;
        let err = locate_appimage_sig_sections(&mut f)
            .expect_err("duplicate .digest_md5 must be rejected");
        assert!(
            err.to_string().to_lowercase().contains("duplicate")
                && err.to_string().contains(".digest_md5"),
            "unexpected error: {err:#}"
        );

        // Overlapping `.digest_md5` with `.sha256_sig`
        let overlap_sig_path = tmp.path().join("overlap_sig.AppImage");
        write_minimal_elf_with_sections(
            &overlap_sig_path,
            &[
                (".sha256_sig", 256, 128),
                (".sig_key", 384, 128),
                (".digest_md5", 300, 32),
            ],
        )?;
        let mut f = File::open(&overlap_sig_path)?;
        let err = locate_appimage_sig_sections(&mut f)
            .expect_err("overlapping .digest_md5 must be rejected");
        assert!(
            err.to_string().contains("overlap"),
            "unexpected error: {err:#}"
        );

        // Overlapping `.digest_md5` with ELF header (0..64)
        let overlap_ehdr_path = tmp.path().join("overlap_ehdr.AppImage");
        write_minimal_elf_with_sections(
            &overlap_ehdr_path,
            &[
                (".sha256_sig", 256, 128),
                (".sig_key", 384, 128),
                (".digest_md5", 32, 32),
            ],
        )?;
        let mut f = File::open(&overlap_ehdr_path)?;
        let err = locate_appimage_sig_sections(&mut f)
            .expect_err(".digest_md5 overlapping ELF header must be rejected");
        assert!(
            err.to_string().contains("overlaps"),
            "unexpected error: {err:#}"
        );

        Ok(())
    }

    #[test]
    fn test_verify_appimage_rejects_trailing_bytes_bad_issuer_and_expired_sig() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let appimage = tmp.path().join("signed.AppImage");
        let signer = IdentityKeypair::test_ecdsa_p256_identity();
        build_synthetic_appimage_with_timestamp(&appimage, Some(&signer), Some(1000))?;

        let mut f = OpenOptions::new().read(true).write(true).open(&appimage)?;
        let secs = locate_appimage_sig_sections(&mut f)?;
        let mut sig_raw = vec![0u8; secs.sha256_sig.size as usize];
        f.seek(SeekFrom::Start(secs.sha256_sig.offset))?;
        f.read_exact(&mut sig_raw)?;
        while sig_raw.last() == Some(&0) {
            sig_raw.pop();
        }
        let sig_str = std::str::from_utf8(&sig_raw)?;
        let orig_packets = ascii_dearmor(sig_str, "PGP SIGNATURE")?;

        // 1. Trailing bytes after Tag 2 packet
        let mut with_trailing_pkt = orig_packets.clone();
        with_trailing_pkt.extend_from_slice(&encode_packet(11, b"extra"));
        let armored_trailing = ascii_armor("PGP SIGNATURE", &with_trailing_pkt);
        let mut patched = vec![0u8; secs.sha256_sig.size as usize];
        patched[..armored_trailing.len()].copy_from_slice(armored_trailing.as_bytes());
        f.seek(SeekFrom::Start(secs.sha256_sig.offset))?;
        f.write_all(&patched)?;
        f.flush()?;
        let err = verify_appimage_integrity(&appimage)
            .expect_err("trailing packet after Tag 2 must be rejected");
        assert!(
            err.to_string().contains("Trailing bytes"),
            "unexpected error: {err:#}"
        );

        // 2. Trailing bytes after ECDSA MPIs
        let (_, sig_body, _) = decode_packet(&orig_packets)?;
        let mut sig_body_trailing_mpi = sig_body.to_vec();
        sig_body_trailing_mpi.push(0x00);
        let armored_mpi = ascii_armor("PGP SIGNATURE", &encode_packet(2, &sig_body_trailing_mpi));
        let mut patched = vec![0u8; secs.sha256_sig.size as usize];
        patched[..armored_mpi.len()].copy_from_slice(armored_mpi.as_bytes());
        f.seek(SeekFrom::Start(secs.sha256_sig.offset))?;
        f.write_all(&patched)?;
        f.flush()?;
        let err = verify_appimage_integrity(&appimage)
            .expect_err("trailing bytes after MPIs must be rejected");
        assert!(
            err.to_string().contains("Trailing bytes"),
            "unexpected error: {err:#}"
        );

        // 3. Mismatched Issuer Fingerprint (subpacket 33)
        let mut sig_body_bad_fp = sig_body.to_vec();
        // Flip a byte inside hashed subpackets where subpacket 33's fingerprint lives (last byte of v4_sig_hdr)
        let hashed_len = u16::from_be_bytes([sig_body_bad_fp[4], sig_body_bad_fp[5]]) as usize;
        sig_body_bad_fp[6 + hashed_len - 1] ^= 0xFF;
        let armored_bad_fp = ascii_armor("PGP SIGNATURE", &encode_packet(2, &sig_body_bad_fp));
        let mut patched = vec![0u8; secs.sha256_sig.size as usize];
        patched[..armored_bad_fp.len()].copy_from_slice(armored_bad_fp.as_bytes());
        f.seek(SeekFrom::Start(secs.sha256_sig.offset))?;
        f.write_all(&patched)?;
        f.flush()?;
        let err = verify_appimage_integrity(&appimage)
            .expect_err("mismatched Issuer Fingerprint must be rejected");
        assert!(
            err.to_string().contains("Issuer Fingerprint"),
            "unexpected error: {err:#}"
        );

        // 4. Expired signature (subpacket 2 = 1000, subpacket 3 = 10, subpacket 33 = key fp)
        let (_, key_pkts_for_fp) = read_sig_key_packets(&appimage)?;
        let (_, pk_body_for_fp, _) = decode_packet(&key_pkts_for_fp)?;
        let key_fp = compute_v4_fingerprint(pk_body_for_fp);
        let mut fp_sub_for_exp = vec![0x04];
        fp_sub_for_exp.extend_from_slice(&key_fp);
        let zero_ranges = zero_ranges_for_sections(&secs);
        let (sha256_hex, _) =
            crorust_common::hash_file_streaming_zeroing_ranges(&appimage, &zero_ranges)?;
        let mut expired_subs = Vec::new();
        expired_subs.extend_from_slice(&encode_subpacket(2, &1000u32.to_be_bytes()));
        expired_subs.extend_from_slice(&encode_subpacket(3, &10u32.to_be_bytes()));
        expired_subs.extend_from_slice(&encode_subpacket(33, &fp_sub_for_exp));
        let mut expired_hdr = vec![4u8, 0x00, sig_body[2], sig_body[3]];
        expired_hdr.extend_from_slice(&(expired_subs.len() as u16).to_be_bytes());
        expired_hdr.extend_from_slice(&expired_subs);
        let mut exp_hash_input = Vec::with_capacity(64 + expired_hdr.len() + 6);
        exp_hash_input.extend_from_slice(sha256_hex.as_bytes());
        exp_hash_input.extend_from_slice(&expired_hdr);
        exp_hash_input.extend_from_slice(&[0x04, 0xFF]);
        exp_hash_input.extend_from_slice(&(expired_hdr.len() as u32).to_be_bytes());
        let exp_left16 = compute_left16(PGP_HASH_SHA256, &exp_hash_input)?;
        let exp_mpis = sign_openpgp_payload(
            &signer,
            PGP_ALG_ECDSA,
            SigningKeyAlgorithm::EcdsaP256Sha256,
            &exp_hash_input,
        )?;
        let mut expired_body = expired_hdr;
        expired_body.extend_from_slice(&0u16.to_be_bytes()); // unhashed_len = 0
        expired_body.extend_from_slice(&exp_left16);
        expired_body.extend_from_slice(&exp_mpis);
        let armored_expired = ascii_armor("PGP SIGNATURE", &encode_packet(2, &expired_body));
        let mut patched = vec![0u8; secs.sha256_sig.size as usize];
        patched[..armored_expired.len()].copy_from_slice(armored_expired.as_bytes());
        f.seek(SeekFrom::Start(secs.sha256_sig.offset))?;
        f.write_all(&patched)?;
        f.flush()?;
        let err = verify_appimage_integrity(&appimage)
            .expect_err("expired OpenPGP signature must be rejected");
        assert!(
            err.to_string().contains("expired"),
            "unexpected error: {err:#}"
        );

        Ok(())
    }

    fn read_sig_key_packets(appimage: &Path) -> Result<(ElfSectionSpan, Vec<u8>)> {
        let mut f = File::open(appimage)?;
        let secs = locate_appimage_sig_sections(&mut f)?;
        let mut key_raw = vec![0u8; secs.sig_key.size as usize];
        f.seek(SeekFrom::Start(secs.sig_key.offset))?;
        f.read_exact(&mut key_raw)?;
        while key_raw.last() == Some(&0) {
            key_raw.pop();
        }
        let key_str = std::str::from_utf8(&key_raw)?;
        Ok((
            secs.sig_key,
            ascii_dearmor(key_str, "PGP PUBLIC KEY BLOCK")?,
        ))
    }

    fn patch_sig_key_packets(
        appimage: &Path,
        span: ElfSectionSpan,
        raw_packets: &[u8],
    ) -> Result<()> {
        let armored = ascii_armor("PGP PUBLIC KEY BLOCK", raw_packets);
        let mut patched = vec![0u8; span.size as usize];
        patched[..armored.len()].copy_from_slice(armored.as_bytes());
        let mut f = OpenOptions::new().read(true).write(true).open(appimage)?;
        f.seek(SeekFrom::Start(span.offset))?;
        f.write_all(&patched)?;
        f.flush()?;
        Ok(())
    }

    #[test]
    fn test_sig_key_tampered_uid_and_prepended_decoy_uid_rejected() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let appimage = tmp.path().join("signed.AppImage");
        let signer = IdentityKeypair::test_ecdsa_p256_identity();
        build_synthetic_appimage_with_timestamp(&appimage, Some(&signer), Some(1000))?;

        let (span, orig_packets) = read_sig_key_packets(&appimage)?;
        let (t1, pk_body, rest) = decode_packet(&orig_packets)?;
        let (t2, uid_body, rest) = decode_packet(rest)?;
        let (t3, self_sig_body, _) = decode_packet(rest)?;
        assert_eq!((t1, t2, t3), (6, 13, 2));

        // 1. Mutate 1 byte of Tag 13 UID without re-signing self-cert -> must fail
        let mut bad_uid = uid_body.to_vec();
        bad_uid[0] ^= 0x01;
        let mut tampered_uid_pkts = Vec::new();
        tampered_uid_pkts.extend_from_slice(&encode_packet(6, pk_body));
        tampered_uid_pkts.extend_from_slice(&encode_packet(13, &bad_uid));
        tampered_uid_pkts.extend_from_slice(&encode_packet(2, self_sig_body));
        patch_sig_key_packets(&appimage, span, &tampered_uid_pkts)?;
        assert!(
            verify_appimage_integrity(&appimage).is_err(),
            "mutated Tag 13 UID must fail self-certification verification"
        );

        // 2. Prepend an unsigned decoy Tag 13 before the real (Tag 13, Tag 2) -> verified UID must remain the signed one
        let mut decoy_pkts = Vec::new();
        decoy_pkts.extend_from_slice(&encode_packet(6, pk_body));
        decoy_pkts.extend_from_slice(&encode_packet(13, b"CN=Spoofed Decoy"));
        decoy_pkts.extend_from_slice(&encode_packet(13, uid_body));
        decoy_pkts.extend_from_slice(&encode_packet(2, self_sig_body));
        patch_sig_key_packets(&appimage, span, &decoy_pkts)?;
        let verified = verify_appimage_integrity(&appimage)?;
        assert_eq!(
            verified.uid.as_deref(),
            Some(std::str::from_utf8(uid_body)?),
            "prepended uncertified Tag 13 must never spoof verified UID"
        );

        Ok(())
    }

    #[test]
    fn test_sig_key_stripped_or_corrupted_self_cert_rejected() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let appimage = tmp.path().join("signed.AppImage");
        let signer = IdentityKeypair::test_ecdsa_p256_identity();
        build_synthetic_appimage_with_timestamp(&appimage, Some(&signer), Some(1000))?;

        let (span, orig_packets) = read_sig_key_packets(&appimage)?;
        let (_, pk_body, rest) = decode_packet(&orig_packets)?;
        let (_, uid_body, rest) = decode_packet(rest)?;
        let (_, self_sig_body, _) = decode_packet(rest)?;

        // 1. Strip Tag 2 self-certification packet completely
        let mut stripped = Vec::new();
        stripped.extend_from_slice(&encode_packet(6, pk_body));
        stripped.extend_from_slice(&encode_packet(13, uid_body));
        patch_sig_key_packets(&appimage, span, &stripped)?;
        assert!(
            verify_appimage_integrity(&appimage).is_err(),
            "stripping Tag 2 self-cert from .sig_key must be rejected"
        );

        // 2. Corrupt 1 byte of Tag 2 self-cert signature MPI
        let mut bad_sig = self_sig_body.to_vec();
        let last = bad_sig.len() - 1;
        bad_sig[last] ^= 0x01;
        let mut corrupted = Vec::new();
        corrupted.extend_from_slice(&encode_packet(6, pk_body));
        corrupted.extend_from_slice(&encode_packet(13, uid_body));
        corrupted.extend_from_slice(&encode_packet(2, &bad_sig));
        patch_sig_key_packets(&appimage, span, &corrupted)?;
        assert!(
            verify_appimage_integrity(&appimage).is_err(),
            "corrupted Tag 2 self-cert MPI must be rejected"
        );

        Ok(())
    }

    #[test]
    fn test_pinned_key_revocation_overrides_old_sig_key() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let appimage = tmp.path().join("signed.AppImage");
        let signer = IdentityKeypair::test_ecdsa_p256_identity();
        build_synthetic_appimage_with_timestamp(&appimage, Some(&signer), Some(1000))?;

        let verified = verify_appimage_integrity(&appimage)?;
        let (_, orig_packets) = read_sig_key_packets(&appimage)?;
        let (_, pk_body, _) = decode_packet(&orig_packets)?;

        // Sign a valid 0x20 Key Revocation packet for `pk_body` and append to the pinned key.
        let now_u32 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        let fp = compute_v4_fingerprint(pk_body);
        let mut fp_sub = vec![0x04];
        fp_sub.extend_from_slice(&fp);
        let mut rev_hashed = Vec::new();
        rev_hashed.extend_from_slice(&encode_subpacket(2, &now_u32.to_be_bytes()));
        rev_hashed.extend_from_slice(&encode_subpacket(33, &fp_sub));

        let mut rev_hdr = vec![4, 0x20, PGP_ALG_ECDSA, PGP_HASH_SHA256];
        rev_hdr.extend_from_slice(&(rev_hashed.len() as u16).to_be_bytes());
        rev_hdr.extend_from_slice(&rev_hashed);

        let mut rev_hash_input = Vec::new();
        rev_hash_input.push(0x99);
        rev_hash_input.extend_from_slice(&(pk_body.len() as u16).to_be_bytes());
        rev_hash_input.extend_from_slice(pk_body);
        rev_hash_input.extend_from_slice(&rev_hdr);
        rev_hash_input.extend_from_slice(&[0x04, 0xFF]);
        rev_hash_input.extend_from_slice(&(rev_hdr.len() as u32).to_be_bytes());

        let rev_left16 = compute_left16(PGP_HASH_SHA256, &rev_hash_input)?;
        let rev_mpis = sign_openpgp_payload(
            &signer,
            PGP_ALG_ECDSA,
            SigningKeyAlgorithm::EcdsaP256Sha256,
            &rev_hash_input,
        )?;
        let mut rev_body = rev_hdr;
        rev_body.extend_from_slice(&0u16.to_be_bytes());
        rev_body.extend_from_slice(&rev_left16);
        rev_body.extend_from_slice(&rev_mpis);

        let mut revoked_pinned_pkts = orig_packets.clone();
        revoked_pinned_pkts.extend_from_slice(&encode_packet(2, &rev_body));
        let revoked_armored = ascii_armor("PGP PUBLIC KEY BLOCK", &revoked_pinned_pkts);

        let report = verify_appimage_authenticity(
            &appimage,
            &TrustPolicy::PinnedOpenPgpKeys {
                armored_pubkeys: vec![revoked_armored],
                allowed_fingerprints: vec![verified.fingerprint_hex],
            },
        )?;
        assert_eq!(
            report.trust_status,
            TrustStatus::Untrusted,
            "revocation packet on pinned OpenPGP key must reject an older unrevoked .sig_key"
        );
        assert!(
            report.diagnostics.iter().any(|d| d.contains("revoked")),
            "expected revocation diagnostic, got: {:?}",
            report.diagnostics
        );
        Ok(())
    }

    #[test]
    fn test_key_flags_without_sign_bit_rejected() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let appimage = tmp.path().join("signed.AppImage");
        let signer = IdentityKeypair::test_ecdsa_p256_identity();
        build_synthetic_appimage_with_timestamp(&appimage, Some(&signer), Some(1000))?;

        let (span, orig_packets) = read_sig_key_packets(&appimage)?;
        let (_, pk_body, rest) = decode_packet(&orig_packets)?;
        let (_, uid_body, _) = decode_packet(rest)?;

        // Re-sign Tag 2 (0x13) self-cert with Key Flags = 0x01 (Certify only, missing 0x02 Sign Data)
        let now_u32 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        let mut hashed = Vec::new();
        hashed.extend_from_slice(&encode_subpacket(2, &now_u32.to_be_bytes()));
        hashed.extend_from_slice(&encode_subpacket(27, &[0x01]));
        let mut hdr = vec![4, 0x13, PGP_ALG_ECDSA, PGP_HASH_SHA256];
        hdr.extend_from_slice(&(hashed.len() as u16).to_be_bytes());
        hdr.extend_from_slice(&hashed);

        let mut hash_input = Vec::new();
        hash_input.push(0x99);
        hash_input.extend_from_slice(&(pk_body.len() as u16).to_be_bytes());
        hash_input.extend_from_slice(pk_body);
        hash_input.push(0xB4);
        hash_input.extend_from_slice(&(uid_body.len() as u32).to_be_bytes());
        hash_input.extend_from_slice(uid_body);
        hash_input.extend_from_slice(&hdr);
        hash_input.extend_from_slice(&[0x04, 0xFF]);
        hash_input.extend_from_slice(&(hdr.len() as u32).to_be_bytes());

        let left16 = compute_left16(PGP_HASH_SHA256, &hash_input)?;
        let mpis = sign_openpgp_payload(
            &signer,
            PGP_ALG_ECDSA,
            SigningKeyAlgorithm::EcdsaP256Sha256,
            &hash_input,
        )?;
        let mut sig_body = hdr;
        sig_body.extend_from_slice(&0u16.to_be_bytes());
        sig_body.extend_from_slice(&left16);
        sig_body.extend_from_slice(&mpis);

        let mut pkts = Vec::new();
        pkts.extend_from_slice(&encode_packet(6, pk_body));
        pkts.extend_from_slice(&encode_packet(13, uid_body));
        pkts.extend_from_slice(&encode_packet(2, &sig_body));
        patch_sig_key_packets(&appimage, span, &pkts)?;

        let err = verify_appimage_integrity(&appimage)
            .expect_err("key without Sign Data flag (0x02) must be rejected");
        assert!(
            err.to_string().contains("Sign Data"),
            "unexpected error: {err:#}"
        );
        Ok(())
    }

    #[test]
    fn test_non_canonical_mpi_and_strict_armor_rejected() {
        // Non-canonical MPI with leading zero byte (bit_len=9 -> 2 bytes, but top byte is 0x00)
        assert!(decode_mpi(&[0x00, 0x09, 0x00, 0x01]).is_err());
        // Non-canonical MPI with wrong top-bit count (bit_len=8 requires top bit 0x80 set)
        assert!(decode_mpi(&[0x00, 0x08, 0x7F]).is_err());

        // Missing CRC-24 footer
        let no_crc = "-----BEGIN PGP SIGNATURE-----\n\nAAAA\n-----END PGP SIGNATURE-----\n";
        assert!(ascii_dearmor(no_crc, "PGP SIGNATURE").is_err());

        // Trailing non-whitespace after END marker
        let mut valid = ascii_armor("PGP SIGNATURE", b"hello");
        valid.push_str("trailing-junk\n");
        assert!(ascii_dearmor(&valid, "PGP SIGNATURE").is_err());
    }

    #[test]
    fn test_sig_section_overlapping_pt_load_rejected() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("pt_load_overlap.AppImage");
        write_minimal_elf_with_sections(
            &path,
            &[(".sha256_sig", 256, 128), (".sig_key", 384, 128)],
        )?;
        // Patch a PT_LOAD program header at offset 64 (unused space before 256) covering [0..512)
        let mut bytes = std::fs::read(&path)?;
        bytes[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff = 64
        bytes[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize = 56
        bytes[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum = 1
        bytes[64..68].copy_from_slice(&1u32.to_le_bytes()); // p_type = PT_LOAD (1)
        bytes[72..80].copy_from_slice(&0u64.to_le_bytes()); // p_offset = 0
        bytes[96..104].copy_from_slice(&512u64.to_le_bytes()); // p_filesz = 512 (overlaps .sha256_sig at 256)
        std::fs::write(&path, &bytes)?;

        let mut f = File::open(&path)?;
        let err = locate_appimage_sig_sections(&mut f)
            .expect_err(".sha256_sig overlapping PT_LOAD must be rejected");
        assert!(
            err.to_string().contains("PT_LOAD"),
            "unexpected error: {err:#}"
        );
        Ok(())
    }

    #[test]
    fn test_verify_appimage_authenticity_expired_and_revoked_return_ok_untrusted() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let signer = IdentityKeypair::test_ecdsa_p256_identity();
        let now_u32 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        // Use distinct creation timestamps for the two synthetic AppImages so their RFC 4880 v4
        // fingerprints always differ, eliminating any hidden 1-second wall-clock race.
        let revoked_ts = now_u32.saturating_sub(120);
        let expired_ts = now_u32.saturating_sub(60);

        // 1. Revoked embedded .sig_key: mathematical integrity passes, TrustStatus::Untrusted.
        let revoked_app = tmp.path().join("revoked.AppImage");
        build_synthetic_appimage_with_timestamp(&revoked_app, Some(&signer), Some(revoked_ts))?;
        let (sig_key_span, orig_packets) = read_sig_key_packets(&revoked_app)?;
        let (_, pk_body, _) = decode_packet(&orig_packets)?;
        let rev_fp = compute_v4_fingerprint(pk_body);
        let mut rev_fp_sub = vec![0x04];
        rev_fp_sub.extend_from_slice(&rev_fp);
        let mut rev_hashed = Vec::new();
        rev_hashed.extend_from_slice(&encode_subpacket(2, &now_u32.to_be_bytes()));
        rev_hashed.extend_from_slice(&encode_subpacket(33, &rev_fp_sub));

        let mut rev_hdr = vec![4, 0x20, PGP_ALG_ECDSA, PGP_HASH_SHA256];
        rev_hdr.extend_from_slice(&(rev_hashed.len() as u16).to_be_bytes());
        rev_hdr.extend_from_slice(&rev_hashed);

        let mut rev_hash_input = Vec::new();
        rev_hash_input.push(0x99);
        rev_hash_input.extend_from_slice(&(pk_body.len() as u16).to_be_bytes());
        rev_hash_input.extend_from_slice(pk_body);
        rev_hash_input.extend_from_slice(&rev_hdr);
        rev_hash_input.extend_from_slice(&[0x04, 0xFF]);
        rev_hash_input.extend_from_slice(&(rev_hdr.len() as u32).to_be_bytes());

        let rev_left16 = compute_left16(PGP_HASH_SHA256, &rev_hash_input)?;
        let rev_mpis = sign_openpgp_payload(
            &signer,
            PGP_ALG_ECDSA,
            SigningKeyAlgorithm::EcdsaP256Sha256,
            &rev_hash_input,
        )?;
        let mut rev_body = rev_hdr;
        rev_body.extend_from_slice(&0u16.to_be_bytes());
        rev_body.extend_from_slice(&rev_left16);
        rev_body.extend_from_slice(&rev_mpis);

        let mut revoked_pkts = orig_packets.clone();
        revoked_pkts.extend_from_slice(&encode_packet(2, &rev_body));
        let revoked_armored = ascii_armor("PGP PUBLIC KEY BLOCK", &revoked_pkts);
        let mut key_patch = vec![0u8; sig_key_span.size as usize];
        key_patch[..revoked_armored.len()].copy_from_slice(revoked_armored.as_bytes());
        {
            let mut f = OpenOptions::new().write(true).open(&revoked_app)?;
            f.seek(SeekFrom::Start(sig_key_span.offset))?;
            f.write_all(&key_patch)?;
        }

        let rev_report = verify_appimage_authenticity(&revoked_app, &TrustPolicy::IntegrityOnly)?;
        assert!(rev_report.verified_integrity);
        assert_eq!(rev_report.trust_status, TrustStatus::Untrusted);
        assert!(
            rev_report.diagnostics.iter().any(|d| d.contains("revoked")),
            "expected revocation diagnostic, got: {:?}",
            rev_report.diagnostics
        );

        // 2. Cryptographically valid but expired detached signature: TrustStatus::Untrusted.
        let expired_app = tmp.path().join("expired.AppImage");
        build_synthetic_appimage_with_timestamp(&expired_app, Some(&signer), Some(expired_ts))?;
        let (_, exp_key_packets) = read_sig_key_packets(&expired_app)?;
        let (_, exp_pk_body, _) = decode_packet(&exp_key_packets)?;
        let exp_fp = compute_v4_fingerprint(exp_pk_body);
        assert_ne!(
            exp_fp, rev_fp,
            "distinct key creation timestamps must yield distinct v4 fingerprints"
        );
        let mut exp_fp_sub = vec![0x04];
        exp_fp_sub.extend_from_slice(&exp_fp);

        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&expired_app)?;
        let secs = locate_appimage_sig_sections(&mut f)?;
        let zero_ranges = zero_ranges_for_sections(&secs);
        let (sha256_hex, _) =
            crorust_common::hash_file_streaming_zeroing_ranges(&expired_app, &zero_ranges)?;

        let write_expired_sig = |f: &mut File, fp_sub: &[u8]| -> Result<()> {
            let mut exp_hashed = Vec::new();
            exp_hashed.extend_from_slice(&encode_subpacket(2, &expired_ts.to_be_bytes()));
            exp_hashed.extend_from_slice(&encode_subpacket(3, &10u32.to_be_bytes()));
            exp_hashed.extend_from_slice(&encode_subpacket(33, fp_sub));

            let mut exp_hdr = vec![4u8, 0x00, PGP_ALG_ECDSA, PGP_HASH_SHA256];
            exp_hdr.extend_from_slice(&(exp_hashed.len() as u16).to_be_bytes());
            exp_hdr.extend_from_slice(&exp_hashed);

            let mut exp_hash_input = Vec::with_capacity(64 + exp_hdr.len() + 6);
            exp_hash_input.extend_from_slice(sha256_hex.as_bytes());
            exp_hash_input.extend_from_slice(&exp_hdr);
            exp_hash_input.extend_from_slice(&[0x04, 0xFF]);
            exp_hash_input.extend_from_slice(&(exp_hdr.len() as u32).to_be_bytes());

            let exp_left16 = compute_left16(PGP_HASH_SHA256, &exp_hash_input)?;
            let exp_mpis = sign_openpgp_payload(
                &signer,
                PGP_ALG_ECDSA,
                SigningKeyAlgorithm::EcdsaP256Sha256,
                &exp_hash_input,
            )?;
            let mut exp_body = exp_hdr;
            exp_body.extend_from_slice(&0u16.to_be_bytes());
            exp_body.extend_from_slice(&exp_left16);
            exp_body.extend_from_slice(&exp_mpis);

            let exp_armored = ascii_armor("PGP SIGNATURE", &encode_packet(2, &exp_body));
            let mut sig_patch = vec![0u8; secs.sha256_sig.size as usize];
            sig_patch[..exp_armored.len()].copy_from_slice(exp_armored.as_bytes());
            f.seek(SeekFrom::Start(secs.sha256_sig.offset))?;
            f.write_all(&sig_patch)?;
            f.flush()?;
            Ok(())
        };

        // Regression check: a signature bearing another timestamp's fingerprint must be rejected.
        write_expired_sig(&mut f, &rev_fp_sub)?;
        let mismatch_err = verify_appimage_authenticity(&expired_app, &TrustPolicy::IntegrityOnly)
            .expect_err("signature with mismatched timestamp fingerprint must fail integrity");
        assert!(
            mismatch_err.to_string().contains("Issuer Fingerprint"),
            "unexpected error: {mismatch_err:#}"
        );

        // Now write the expired signature with `expired_app`'s own fingerprint.
        write_expired_sig(&mut f, &exp_fp_sub)?;
        let exp_report = verify_appimage_authenticity(&expired_app, &TrustPolicy::IntegrityOnly)?;
        assert!(exp_report.verified_integrity);
        assert_eq!(exp_report.trust_status, TrustStatus::Untrusted);
        assert!(
            exp_report.diagnostics.iter().any(|d| d.contains("expired")),
            "expected expiration diagnostic, got: {:?}",
            exp_report.diagnostics
        );
        Ok(())
    }

    #[test]
    fn test_verify_appimage_authenticity_detects_debug_key() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let appimage = tmp.path().join("debug.AppImage");
        let debug_signer = IdentityKeypair::debug_identity();
        build_synthetic_appimage(&appimage, Some(debug_signer))?;

        let report = verify_appimage_authenticity(&appimage, &TrustPolicy::IntegrityOnly)?;
        assert!(report.verified_integrity);
        assert_eq!(report.trust_status, TrustStatus::DebugKey);
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.contains("debug identity")),
            "expected debug identity diagnostic, got: {:?}",
            report.diagnostics
        );
        Ok(())
    }

    #[test]
    fn test_signed_appimage_reproducible_with_explicit_timestamp() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let app_a = tmp.path().join("repro-a.AppImage");
        let app_b = tmp.path().join("repro-b.AppImage");
        build_synthetic_appimage(&app_a, None)?;
        std::fs::copy(&app_a, &app_b)?;

        let signer = IdentityKeypair::debug_identity();
        sign_appimage_with_timestamp(&app_a, signer, Some(1_700_000_000))?;
        sign_appimage_with_timestamp(&app_b, signer, Some(1_700_000_000))?;

        let (hash_a, _) = crorust_common::hash_file_streaming(&app_a)?;
        let (hash_b, _) = crorust_common::hash_file_streaming(&app_b)?;
        assert_eq!(
            hash_a, hash_b,
            "AppImages signed with identical explicit timestamps must be byte-for-byte reproducible"
        );
        verify_appimage_signature(&app_a)?;
        Ok(())
    }

    #[test]
    fn test_pinned_debug_key_returns_trusted_via_authenticity_reader() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let appimage = tmp.path().join("debug-pinned.AppImage");
        let debug_signer = IdentityKeypair::debug_identity();
        build_synthetic_appimage(&appimage, Some(debug_signer))?;

        let raw_bytes = std::fs::read(&appimage)?;
        let verified = verify_appimage_integrity_reader(
            std::io::Cursor::new(&raw_bytes),
            raw_bytes.len() as u64,
        )?;

        // Pinning the debug key's OpenPGP fingerprint must return Trusted (not DebugKey).
        let report_fp = verify_appimage_authenticity_reader(
            std::io::Cursor::new(&raw_bytes),
            raw_bytes.len() as u64,
            &TrustPolicy::PinnedFingerprints(vec![verified.fingerprint_hex.clone()]),
        )?;
        assert!(report_fp.verified_integrity);
        assert_eq!(report_fp.trust_status, TrustStatus::Trusted);

        // Pinning the debug key via PinnedOpenPgpKeys must also return Trusted.
        let (_, key_packets) = read_sig_key_packets(&appimage)?;
        let armored_debug_key = ascii_armor("PGP PUBLIC KEY BLOCK", &key_packets);
        let report_pgp = verify_appimage_authenticity_reader(
            std::io::Cursor::new(&raw_bytes),
            raw_bytes.len() as u64,
            &TrustPolicy::PinnedOpenPgpKeys {
                armored_pubkeys: vec![armored_debug_key],
                allowed_fingerprints: vec![verified.fingerprint_hex.clone()],
            },
        )?;
        assert_eq!(report_pgp.trust_status, TrustStatus::Trusted);

        // Unpinned debug key under PinnedFingerprints falls back to DebugKey.
        let report_unpinned = verify_appimage_authenticity_reader(
            std::io::Cursor::new(&raw_bytes),
            raw_bytes.len() as u64,
            &TrustPolicy::PinnedFingerprints(vec![
                "0000000000000000000000000000000000000000".into()
            ]),
        )?;
        assert_eq!(report_unpinned.trust_status, TrustStatus::DebugKey);

        Ok(())
    }

    #[test]
    fn test_openpgp_packet_and_subpacket_strictness_lin02() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let appimage = tmp.path().join("strict.AppImage");
        let signer = IdentityKeypair::test_ecdsa_p256_identity();
        build_synthetic_appimage_with_timestamp(&appimage, Some(&signer), Some(1000))?;

        let (sig_key_span, orig_key_packets) = read_sig_key_packets(&appimage)?;
        let (_, pk_body, rest) = decode_packet(&orig_key_packets)?;
        let (_, uid_body, rest) = decode_packet(rest)?;
        let (_, self_sig_body, _) = decode_packet(rest)?;

        // 1. Multiple Tag 6 primary key packets in `.sig_key` must be rejected.
        let mut dup_tag6 = orig_key_packets.clone();
        dup_tag6.extend_from_slice(&encode_packet(6, pk_body));
        let err = verify_transferable_public_key_packets_raw(&dup_tag6)
            .expect_err("duplicate Tag 6 primary key must be rejected");
        assert!(
            err.to_string().contains("Multiple Tag 6"),
            "unexpected error: {err:#}"
        );

        // 2. Tag 14 (subkey) or Tag 17 (user attribute) clears `current_uid` so a trailing
        // Tag 2 certification cannot attach to an earlier Tag 13 UID.
        for clearing_tag in [14u8, 17u8] {
            let mut cleared = Vec::new();
            cleared.extend_from_slice(&encode_packet(6, pk_body));
            cleared.extend_from_slice(&encode_packet(13, uid_body));
            cleared.extend_from_slice(&encode_packet(clearing_tag, b"dummy-body"));
            cleared.extend_from_slice(&encode_packet(2, self_sig_body));
            assert!(
                verify_transferable_public_key_packets_raw(&cleared).is_err(),
                "Tag {clearing_tag} must clear current_uid before Tag 2 self-cert"
            );
        }

        // 3. 0x20 key revocation missing creation time subpacket (2) must be rejected.
        let fp = compute_v4_fingerprint(pk_body);
        let mut fp_sub = vec![0x04];
        fp_sub.extend_from_slice(&fp);
        let rev_hashed_no_time = encode_subpacket(33, &fp_sub);
        let mut rev_hdr = vec![4, 0x20, PGP_ALG_ECDSA, PGP_HASH_SHA256];
        rev_hdr.extend_from_slice(&(rev_hashed_no_time.len() as u16).to_be_bytes());
        rev_hdr.extend_from_slice(&rev_hashed_no_time);
        let mut rev_hash_input = Vec::new();
        rev_hash_input.push(0x99);
        rev_hash_input.extend_from_slice(&(pk_body.len() as u16).to_be_bytes());
        rev_hash_input.extend_from_slice(pk_body);
        rev_hash_input.extend_from_slice(&rev_hdr);
        rev_hash_input.extend_from_slice(&[0x04, 0xFF]);
        rev_hash_input.extend_from_slice(&(rev_hdr.len() as u32).to_be_bytes());
        let rev_left16 = compute_left16(PGP_HASH_SHA256, &rev_hash_input)?;
        let rev_mpis = sign_openpgp_payload(
            &signer,
            PGP_ALG_ECDSA,
            SigningKeyAlgorithm::EcdsaP256Sha256,
            &rev_hash_input,
        )?;
        let mut rev_body = rev_hdr;
        rev_body.extend_from_slice(&0u16.to_be_bytes());
        rev_body.extend_from_slice(&rev_left16);
        rev_body.extend_from_slice(&rev_mpis);
        let mut rev_no_time_pkts = orig_key_packets.clone();
        rev_no_time_pkts.extend_from_slice(&encode_packet(2, &rev_body));
        let err = verify_transferable_public_key_packets_raw(&rev_no_time_pkts)
            .expect_err("0x20 revocation without creation time subpacket (2) must be rejected");
        assert!(
            err.to_string().contains("creation time subpacket (2)"),
            "unexpected error: {err:#}"
        );

        // 4. 0x20 key revocation carrying unknown critical hashed subpacket (0x80 | 42) must be rejected.
        let mut rev_hashed_crit = Vec::new();
        rev_hashed_crit.extend_from_slice(&encode_subpacket(2, &1_700_000_000u32.to_be_bytes()));
        rev_hashed_crit.extend_from_slice(&encode_subpacket(0x80 | 42, b"crit"));
        let mut rev_crit_body = vec![4, 0x20, PGP_ALG_ECDSA, PGP_HASH_SHA256];
        rev_crit_body.extend_from_slice(&(rev_hashed_crit.len() as u16).to_be_bytes());
        rev_crit_body.extend_from_slice(&rev_hashed_crit);
        rev_crit_body.extend_from_slice(&0u16.to_be_bytes());
        rev_crit_body.extend_from_slice(&[0u8, 0u8]);
        let mut rev_crit_pkts = orig_key_packets.clone();
        rev_crit_pkts.extend_from_slice(&encode_packet(2, &rev_crit_body));
        let err = verify_transferable_public_key_packets_raw(&rev_crit_pkts)
            .expect_err("0x20 revocation with unknown critical subpacket must be rejected");
        assert!(
            err.to_string().contains("critical"),
            "unexpected error: {err:#}"
        );

        // Restore valid key section and test detached `.sha256_sig` rules.
        patch_sig_key_packets(&appimage, sig_key_span, &orig_key_packets)?;
        let mut f = OpenOptions::new().read(true).write(true).open(&appimage)?;
        let secs = locate_appimage_sig_sections(&mut f)?;
        let zero_ranges = zero_ranges_for_sections(&secs);
        let (sha256_hex, _) =
            crorust_common::hash_file_streaming_zeroing_ranges(&appimage, &zero_ranges)?;

        let write_sig_packet = |f: &mut File, sig_body: &[u8]| -> Result<()> {
            let armored = ascii_armor("PGP SIGNATURE", &encode_packet(2, sig_body));
            let mut patched = vec![0u8; secs.sha256_sig.size as usize];
            patched[..armored.len()].copy_from_slice(armored.as_bytes());
            f.seek(SeekFrom::Start(secs.sha256_sig.offset))?;
            f.write_all(&patched)?;
            f.flush()?;
            Ok(())
        };

        // 5. `.sha256_sig` omitting both subpacket 16 (Issuer) and 33 (Issuer Fingerprint) -> rejected.
        let now_u32 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        let hashed_no_issuer = encode_subpacket(2, &now_u32.to_be_bytes());
        let mut no_issuer_hdr = vec![4, 0x00, PGP_ALG_ECDSA, PGP_HASH_SHA256];
        no_issuer_hdr.extend_from_slice(&(hashed_no_issuer.len() as u16).to_be_bytes());
        no_issuer_hdr.extend_from_slice(&hashed_no_issuer);
        let mut hash_input = Vec::with_capacity(64 + no_issuer_hdr.len() + 6);
        hash_input.extend_from_slice(sha256_hex.as_bytes());
        hash_input.extend_from_slice(&no_issuer_hdr);
        hash_input.extend_from_slice(&[0x04, 0xFF]);
        hash_input.extend_from_slice(&(no_issuer_hdr.len() as u32).to_be_bytes());
        let left16 = compute_left16(PGP_HASH_SHA256, &hash_input)?;
        let mpis = sign_openpgp_payload(
            &signer,
            PGP_ALG_ECDSA,
            SigningKeyAlgorithm::EcdsaP256Sha256,
            &hash_input,
        )?;
        let mut no_issuer_body = no_issuer_hdr.clone();
        no_issuer_body.extend_from_slice(&0u16.to_be_bytes());
        no_issuer_body.extend_from_slice(&left16);
        no_issuer_body.extend_from_slice(&mpis);
        write_sig_packet(&mut f, &no_issuer_body)?;
        let err = verify_appimage_integrity(&appimage)
            .expect_err(".sha256_sig missing both subpacket 16 and 33 must be rejected");
        assert!(
            err.to_string().contains("Issuer Key ID (16)"),
            "unexpected error: {err:#}"
        );

        // 6. `.sha256_sig` with unknown critical unhashed subpacket (0x80 | 42) -> rejected.
        let mut unhashed_crit = encode_subpacket(16, &fp[12..20]);
        unhashed_crit.extend_from_slice(&encode_subpacket(0x80 | 42, b"crit"));
        let mut crit_unhashed_body = no_issuer_hdr;
        crit_unhashed_body.extend_from_slice(&(unhashed_crit.len() as u16).to_be_bytes());
        crit_unhashed_body.extend_from_slice(&unhashed_crit);
        crit_unhashed_body.extend_from_slice(&left16);
        crit_unhashed_body.extend_from_slice(&mpis);
        write_sig_packet(&mut f, &crit_unhashed_body)?;
        let err = verify_appimage_integrity(&appimage)
            .expect_err(".sha256_sig with unknown critical unhashed subpacket must be rejected");
        assert!(
            err.to_string().contains("critical unhashed"),
            "unexpected error: {err:#}"
        );

        Ok(())
    }

    #[test]
    fn test_build_with_options_signs_staged_appimage_in_place_cleanly() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let out_dir = tmp.path().join("out");
        let app = crate::appimage::AppImageContainerBuilder::new(
            tmp.path(),
            "SignedApp".to_string(),
            "x86_64".to_string(),
        )?;
        let bin = tmp.path().join("bin");
        std::fs::write(&bin, b"#!/bin/sh\necho signed\n")?;
        app.install_file(&bin, Path::new("SignedApp"))?;
        app.configure_apprun_entrypoint()?;

        let signer = IdentityKeypair::test_ecdsa_p256_identity();
        let out_path = out_dir.join("SignedApp.AppImage");
        app.build_with_options(
            &out_path,
            Some(signer),
            &crate::appimage::AppImageOptions {
                backend: crate::appimage::SquashfsBackend::PureRust,
                compression: crate::appimage::SquashfsCompression::Gzip,
                signing_timestamp: Some(1_700_000_000),
                ..Default::default()
            },
        )?;

        let report = verify_appimage_authenticity(&out_path, &TrustPolicy::IntegrityOnly)?;
        assert!(report.verified_integrity);
        assert_eq!(report.trust_status, TrustStatus::IntegrityOnly);

        // Verify no leftover `.appimage-staging` or `.appimage-sign-staging` files remain.
        let entries: Vec<_> = std::fs::read_dir(&out_dir)?.collect::<std::io::Result<Vec<_>>>()?;
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].file_name(), "SignedApp.AppImage");

        Ok(())
    }

    #[test]
    fn test_appimage_has_embedded_signature_unsigned_elf_returns_false() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let elf_path = tmp.path().join("unsigned.elf");
        let mut elf = vec![0u8; 128];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // ELFCLASS64
        elf[5] = 1; // ELFDATA2LSB
        elf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        elf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        elf[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
        elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        std::fs::write(&elf_path, &elf)?;

        let has_sig = appimage_has_embedded_signature(&elf_path)?;
        assert!(
            !has_sig,
            "unsigned ELF64 without signature sections must return Ok(false)"
        );
        Ok(())
    }

    #[test]
    fn test_openpgp_0x20_sha512_revocation_fails_closed() -> Result<()> {
        let signer = IdentityKeypair::test_ecdsa_p256_identity();
        let created: u32 = 1_700_000_000;
        let (pubkey_body, _, _, _) = build_pubkey_body(&signer, created)?;
        let fp = compute_v4_fingerprint(&pubkey_body);
        let mut packets = encode_packet(6, &pubkey_body);

        let uid = b"Test Signer <test@example.com>";
        packets.extend_from_slice(&encode_packet(13, uid));

        // Valid 0x13 self-certification
        let mut cert_hashed = encode_subpacket(2, &created.to_be_bytes());
        cert_hashed.extend_from_slice(&encode_subpacket(33, &{
            let mut v = vec![4u8];
            v.extend_from_slice(&fp);
            v
        }));
        let mut cert_hdr = vec![4, 0x13, PGP_ALG_ECDSA, PGP_HASH_SHA256];
        cert_hdr.extend_from_slice(&(cert_hashed.len() as u16).to_be_bytes());
        cert_hdr.extend_from_slice(&cert_hashed);
        let mut cert_hash_in = Vec::new();
        cert_hash_in.push(0x99);
        cert_hash_in.extend_from_slice(&(pubkey_body.len() as u16).to_be_bytes());
        cert_hash_in.extend_from_slice(&pubkey_body);
        cert_hash_in.push(0xB4);
        cert_hash_in.extend_from_slice(&(uid.len() as u32).to_be_bytes());
        cert_hash_in.extend_from_slice(uid);
        cert_hash_in.extend_from_slice(&cert_hdr);
        cert_hash_in.extend_from_slice(&[0x04, 0xFF]);
        cert_hash_in.extend_from_slice(&(cert_hdr.len() as u32).to_be_bytes());
        let cert_l16 = compute_left16(PGP_HASH_SHA256, &cert_hash_in)?;
        let cert_mpis = sign_openpgp_payload(
            &signer,
            PGP_ALG_ECDSA,
            SigningKeyAlgorithm::EcdsaP256Sha256,
            &cert_hash_in,
        )?;
        let mut cert_body = cert_hdr;
        cert_body.extend_from_slice(&0u16.to_be_bytes());
        cert_body.extend_from_slice(&cert_l16);
        cert_body.extend_from_slice(&cert_mpis);
        packets.extend_from_slice(&encode_packet(2, &cert_body));

        // 0x20 key revocation with SelfIssuerMatch::Matched and hash_alg = 10 (SHA-512)
        let mut rev_hashed = encode_subpacket(2, &(created + 10).to_be_bytes());
        rev_hashed.extend_from_slice(&encode_subpacket(16, &fp[12..20]));
        let mut rev_body = vec![4, 0x20, PGP_ALG_ECDSA, 10];
        rev_body.extend_from_slice(&(rev_hashed.len() as u16).to_be_bytes());
        rev_body.extend_from_slice(&rev_hashed);
        rev_body.extend_from_slice(&0u16.to_be_bytes());
        rev_body.extend_from_slice(&[0xAA, 0xBB]);
        rev_body.extend_from_slice(&[0x00, 0x08, 0x01]);
        packets.extend_from_slice(&encode_packet(2, &rev_body));

        let err = verify_transferable_public_key_packets_raw_at(&packets, (created + 100) as u64)
            .expect_err("0x20 revocation with SHA-512 must fail closed");
        assert!(
            err.to_string().contains("revocation") || err.to_string().contains("Unsupported"),
            "unexpected error: {err:#}"
        );
        Ok(())
    }

    #[test]
    fn test_openpgp_empty_subpacket_27_and_duplicate_exp_rejected() -> Result<()> {
        let signer = IdentityKeypair::test_ecdsa_p256_identity();
        let created: u32 = 1_700_000_000;
        let (pubkey_body, _, _, _) = build_pubkey_body(&signer, created)?;
        let fp = compute_v4_fingerprint(&pubkey_body);
        let uid = b"Test Signer <test@example.com>";

        let sign_cert = |hashed: &[u8]| -> Result<Vec<u8>> {
            let mut pkts = encode_packet(6, &pubkey_body);
            pkts.extend_from_slice(&encode_packet(13, uid));
            let mut hdr = vec![4, 0x13, PGP_ALG_ECDSA, PGP_HASH_SHA256];
            hdr.extend_from_slice(&(hashed.len() as u16).to_be_bytes());
            hdr.extend_from_slice(hashed);
            let mut hi = Vec::new();
            hi.push(0x99);
            hi.extend_from_slice(&(pubkey_body.len() as u16).to_be_bytes());
            hi.extend_from_slice(&pubkey_body);
            hi.push(0xB4);
            hi.extend_from_slice(&(uid.len() as u32).to_be_bytes());
            hi.extend_from_slice(uid);
            hi.extend_from_slice(&hdr);
            hi.extend_from_slice(&[0x04, 0xFF]);
            hi.extend_from_slice(&(hdr.len() as u32).to_be_bytes());
            let l16 = compute_left16(PGP_HASH_SHA256, &hi)?;
            let mpis = sign_openpgp_payload(
                &signer,
                PGP_ALG_ECDSA,
                SigningKeyAlgorithm::EcdsaP256Sha256,
                &hi,
            )?;
            let mut body = hdr;
            body.extend_from_slice(&0u16.to_be_bytes());
            body.extend_from_slice(&l16);
            body.extend_from_slice(&mpis);
            pkts.extend_from_slice(&encode_packet(2, &body));
            Ok(pkts)
        };

        let mut fp_sub = vec![4u8];
        fp_sub.extend_from_slice(&fp);

        // 1. Empty Key Flags (27) -> 0x00 -> cannot sign
        let mut hashed_empty_27 = encode_subpacket(2, &created.to_be_bytes());
        hashed_empty_27.extend_from_slice(&encode_subpacket(33, &fp_sub));
        hashed_empty_27.extend_from_slice(&encode_subpacket(27, &[]));
        let pkts_empty_27 = sign_cert(&hashed_empty_27)?;
        let err =
            verify_transferable_public_key_packets_raw_at(&pkts_empty_27, (created + 10) as u64)
                .expect_err("empty subpacket 27 must fail");
        assert!(
            err.to_string().contains("0x00"),
            "unexpected error: {err:#}"
        );

        // 2. Duplicate subpacket 3 ([100, 0]) -> rejected
        let mut hashed_dup_3 = encode_subpacket(2, &created.to_be_bytes());
        hashed_dup_3.extend_from_slice(&encode_subpacket(33, &fp_sub));
        hashed_dup_3.extend_from_slice(&encode_subpacket(3, &100u32.to_be_bytes()));
        hashed_dup_3.extend_from_slice(&encode_subpacket(3, &0u32.to_be_bytes()));
        let pkts_dup_3 = sign_cert(&hashed_dup_3)?;
        let err = verify_transferable_public_key_packets_raw_at(&pkts_dup_3, (created + 10) as u64)
            .expect_err("duplicate subpacket 3 must fail");
        assert!(
            err.to_string().contains("Duplicate sig expiration"),
            "unexpected error: {err:#}"
        );

        // 3. sig_creation_time < key_created -> rejected
        let mut hashed_early = encode_subpacket(2, &(created - 1).to_be_bytes());
        hashed_early.extend_from_slice(&encode_subpacket(33, &fp_sub));
        let pkts_early = sign_cert(&hashed_early)?;
        let err = verify_transferable_public_key_packets_raw_at(&pkts_early, (created + 10) as u64)
            .expect_err("sig creation before key creation must fail");
        assert!(
            err.to_string().contains("precedes key creation time"),
            "unexpected error: {err:#}"
        );

        Ok(())
    }

    #[test]
    fn test_openpgp_0x1f_direct_key_expiration_enforced() -> Result<()> {
        let signer = IdentityKeypair::test_ecdsa_p256_identity();
        let created: u32 = 1_700_000_000;
        let (pubkey_body, _, _, _) = build_pubkey_body(&signer, created)?;
        let fp = compute_v4_fingerprint(&pubkey_body);
        let mut packets = encode_packet(6, &pubkey_body);

        let mut fp_sub = vec![4u8];
        fp_sub.extend_from_slice(&fp);

        // 0x1F direct-key signature with key expiration = 50s
        let mut dk_hashed = encode_subpacket(2, &created.to_be_bytes());
        dk_hashed.extend_from_slice(&encode_subpacket(33, &fp_sub));
        dk_hashed.extend_from_slice(&encode_subpacket(9, &50u32.to_be_bytes()));
        let mut dk_hdr = vec![4, 0x1F, PGP_ALG_ECDSA, PGP_HASH_SHA256];
        dk_hdr.extend_from_slice(&(dk_hashed.len() as u16).to_be_bytes());
        dk_hdr.extend_from_slice(&dk_hashed);
        let mut dk_hi = Vec::new();
        dk_hi.push(0x99);
        dk_hi.extend_from_slice(&(pubkey_body.len() as u16).to_be_bytes());
        dk_hi.extend_from_slice(&pubkey_body);
        dk_hi.extend_from_slice(&dk_hdr);
        dk_hi.extend_from_slice(&[0x04, 0xFF]);
        dk_hi.extend_from_slice(&(dk_hdr.len() as u32).to_be_bytes());
        let dk_l16 = compute_left16(PGP_HASH_SHA256, &dk_hi)?;
        let dk_mpis = sign_openpgp_payload(
            &signer,
            PGP_ALG_ECDSA,
            SigningKeyAlgorithm::EcdsaP256Sha256,
            &dk_hi,
        )?;
        let mut dk_body = dk_hdr;
        dk_body.extend_from_slice(&0u16.to_be_bytes());
        dk_body.extend_from_slice(&dk_l16);
        dk_body.extend_from_slice(&dk_mpis);
        packets.extend_from_slice(&encode_packet(2, &dk_body));

        // Standard UID + 0x13 self-cert with NO key expiration
        let uid = b"Test Signer <test@example.com>";
        packets.extend_from_slice(&encode_packet(13, uid));
        let mut cert_hashed = encode_subpacket(2, &created.to_be_bytes());
        cert_hashed.extend_from_slice(&encode_subpacket(33, &fp_sub));
        let mut cert_hdr = vec![4, 0x13, PGP_ALG_ECDSA, PGP_HASH_SHA256];
        cert_hdr.extend_from_slice(&(cert_hashed.len() as u16).to_be_bytes());
        cert_hdr.extend_from_slice(&cert_hashed);
        let mut cert_hi = Vec::new();
        cert_hi.push(0x99);
        cert_hi.extend_from_slice(&(pubkey_body.len() as u16).to_be_bytes());
        cert_hi.extend_from_slice(&pubkey_body);
        cert_hi.push(0xB4);
        cert_hi.extend_from_slice(&(uid.len() as u32).to_be_bytes());
        cert_hi.extend_from_slice(uid);
        cert_hi.extend_from_slice(&cert_hdr);
        cert_hi.extend_from_slice(&[0x04, 0xFF]);
        cert_hi.extend_from_slice(&(cert_hdr.len() as u32).to_be_bytes());
        let cert_l16 = compute_left16(PGP_HASH_SHA256, &cert_hi)?;
        let cert_mpis = sign_openpgp_payload(
            &signer,
            PGP_ALG_ECDSA,
            SigningKeyAlgorithm::EcdsaP256Sha256,
            &cert_hi,
        )?;
        let mut cert_body = cert_hdr;
        cert_body.extend_from_slice(&0u16.to_be_bytes());
        cert_body.extend_from_slice(&cert_l16);
        cert_body.extend_from_slice(&cert_mpis);
        packets.extend_from_slice(&encode_packet(2, &cert_body));

        let verified =
            verify_transferable_public_key_packets_raw_at(&packets, (created + 100) as u64)?;
        assert!(
            verified.key_expired,
            "0x1F direct-key expiration must mark key_expired = true"
        );
        Ok(())
    }
}
