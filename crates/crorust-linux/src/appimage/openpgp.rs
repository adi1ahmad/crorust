//! Pure-Rust RFC 4880 / RFC 6637 OpenPGP v4 signer & verifier for AppImage Type-2
//! embedded ELF `.sha256_sig` and `.sig_key` sections.
//!
//! Emits 100% upstream-compatible OpenPGP v4 packets (passing `gpg --import && gpg --verify`
//! and AppImageKit `validate`) across RSA-2048, ECDSA P-256, and ECDSA P-384 keys using
//! `crorust_common::IdentityKeypair` with zero external `gpg` subprocesses.

use anyhow::{bail, ensure, Context, Result};
use base64::prelude::*;
use crorust_common::crypto::identity_keypair::{
    IdentityKeypair, RawPublicKeyComponents, SigningKeyAlgorithm,
};
use crorust_common::crypto::pki::{sha1_fingerprint, sha256_bytes, sha384_bytes};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

const PGP_ALG_RSA: u8 = 1;
const PGP_ALG_ECDSA: u8 = 19;
const PGP_HASH_SHA256: u8 = 8;
const PGP_HASH_SHA384: u8 = 9;
const MAX_SIG_SECTION_BYTES: u64 = 1024 * 1024;

// RFC 6637 §9: raw OID value bytes (without ASN.1 0x06 tag or length prefix)
const P256_OID_VALUE: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
const P384_OID_VALUE: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x22];

/// Located ELF64 section range on disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ElfSectionSpan {
    pub offset: u64,
    pub size: u64,
}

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
    Ok((&input[2..2 + byte_len], &input[2 + byte_len..]))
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
        ensure!(
            input.len() >= hdr_len + body_len,
            "Truncated OpenPGP packet body"
        );
        Ok((
            tag,
            &input[hdr_len..hdr_len + body_len],
            &input[hdr_len + body_len..],
        ))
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
        ensure!(
            input.len() >= hdr_len + body_len,
            "Truncated old-format OpenPGP packet body"
        );
        Ok((
            tag,
            &input[hdr_len..hdr_len + body_len],
            &input[hdr_len + body_len..],
        ))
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
        if line.trim() == begin_marker {
            found_begin = true;
            break;
        }
    }
    ensure!(found_begin, "Missing ASCII armor header `{begin_marker}`");

    // Skip optional armor headers until blank line
    for line in &mut lines {
        if line.trim().is_empty() {
            break;
        }
    }

    let mut b64_body = String::new();
    let mut crc_str: Option<String> = None;
    let mut found_end = false;
    for line in lines {
        let trimmed = line.trim();
        if trimmed == end_marker {
            found_end = true;
            break;
        }
        if let Some(c) = trimmed.strip_prefix('=') {
            crc_str = Some(c.to_string());
        } else if !trimmed.is_empty() {
            b64_body.push_str(trimmed);
        }
    }
    ensure!(found_end, "Missing ASCII armor footer `{end_marker}`");

    let raw = BASE64_STANDARD
        .decode(b64_body.as_bytes())
        .context("Invalid base64 payload in OpenPGP ASCII armor")?;

    if let Some(c) = crc_str {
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
    }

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
    fn strip_tlv(buf: &[u8]) -> Result<(u8, &[u8], &[u8])> {
        ensure!(buf.len() >= 2, "Truncated DER TLV in ECDSA signature");
        let tag = buf[0];
        let lb = buf[1];
        let (h, v) = if (lb & 0x80) == 0 {
            (2usize, lb as usize)
        } else {
            let n = (lb & 0x7F) as usize;
            ensure!(n > 0 && n <= 2 && buf.len() >= 2 + n, "Invalid DER length");
            let mut l = 0usize;
            for &b in &buf[2..2 + n] {
                l = (l << 8) | (b as usize);
            }
            (2 + n, l)
        };
        ensure!(buf.len() >= h + v, "DER TLV extends past ECDSA signature");
        Ok((tag, &buf[h..h + v], &buf[h + v..]))
    }
    let (seq_tag, seq_body, _) = strip_tlv(der)?;
    ensure!(seq_tag == 0x30, "ECDSA signature is not a DER SEQUENCE");
    let (r_tag, r_raw, rest) = strip_tlv(seq_body)?;
    let (s_tag, s_raw, _) = strip_tlv(rest)?;
    ensure!(
        r_tag == 0x02 && s_tag == 0x02,
        "ECDSA r/s must be DER INTEGERs"
    );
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

fn encode_der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    out.push(tag);
    if body.len() < 128 {
        out.push(body.len() as u8);
    } else if body.len() < 256 {
        out.push(0x81);
        out.push(body.len() as u8);
    } else {
        out.push(0x82);
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(body);
    out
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
    ensure!(
        sha256_hex_64.len() == 64 && sha256_hex_64.bytes().all(|b| b.is_ascii_hexdigit()),
        "AppImage SHA-256 hex digest must be 64 ASCII hex characters"
    );

    let now_u32 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs().min(u32::MAX as u64) as u32)
        .unwrap_or(1_700_000_000);
    let creation_time = now_u32.saturating_sub(60);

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

/// Locates `.sha256_sig`, `.sig_key`, and optional `.digest_md5` in an ELF64 AppImage,
/// verifying each is `SHT_PROGBITS` (1), non-`SHF_ALLOC` (`sh_flags & 0x2 == 0`), and within file bounds.
pub(crate) fn locate_appimage_sig_sections(file: &mut File) -> Result<AppImageSigSections> {
    let file_len = file.metadata()?.len();
    file.seek(SeekFrom::Start(0))?;
    let mut ehdr = [0u8; 64];
    file.read_exact(&mut ehdr)?;
    ensure!(
        &ehdr[0..4] == b"\x7fELF" && ehdr[4] == 2 && ehdr[5] == 1,
        "AppImage does not start with a valid little-endian ELF64 header"
    );

    let e_shoff = u64::from_le_bytes(ehdr[40..48].try_into()?);
    let e_shentsize = u16::from_le_bytes(ehdr[58..60].try_into()?) as u64;
    let e_shnum = u16::from_le_bytes(ehdr[60..62].try_into()?) as u64;
    let e_shstrndx = u16::from_le_bytes(ehdr[62..64].try_into()?) as u64;

    ensure!(
        e_shoff > 0 && e_shnum > 0 && e_shentsize >= 64 && e_shstrndx < e_shnum,
        "AppImage runtime stub has no ELF64 section header table (cannot locate .sha256_sig / .sig_key)"
    );

    let sh_table_bytes = e_shnum
        .checked_mul(e_shentsize)
        .context("ELF64 section header table size overflow")?;
    ensure!(
        e_shoff
            .checked_add(sh_table_bytes)
            .is_some_and(|end| end <= file_len),
        "ELF64 section header table exceeds file bounds"
    );

    let strtab_sh_off = e_shoff
        .checked_add(
            e_shstrndx
                .checked_mul(e_shentsize)
                .context("ELF64 shstrtab offset overflow")?,
        )
        .context("ELF64 shstrtab offset overflow")?;
    file.seek(SeekFrom::Start(strtab_sh_off))?;
    let mut strtab_shdr = [0u8; 64];
    file.read_exact(&mut strtab_shdr)?;
    let strtab_off = u64::from_le_bytes(strtab_shdr[24..32].try_into()?);
    let strtab_size = u64::from_le_bytes(strtab_shdr[32..40].try_into()?);
    ensure!(
        strtab_off
            .checked_add(strtab_size)
            .is_some_and(|e| e <= file_len)
            && strtab_size <= MAX_SIG_SECTION_BYTES,
        "Invalid ELF64 .shstrtab bounds"
    );

    file.seek(SeekFrom::Start(strtab_off))?;
    let mut strtab = vec![0u8; strtab_size as usize];
    file.read_exact(&mut strtab)?;

    let mut sha256_sig = None;
    let mut sig_key = None;
    let mut digest_md5 = None;

    for i in 0..e_shnum {
        let sh_off = e_shoff
            .checked_add(
                i.checked_mul(e_shentsize)
                    .context("ELF64 shdr offset overflow")?,
            )
            .context("ELF64 shdr offset overflow")?;
        file.seek(SeekFrom::Start(sh_off))?;
        let mut shdr = [0u8; 64];
        file.read_exact(&mut shdr)?;

        let sh_name = u32::from_le_bytes(shdr[0..4].try_into()?) as usize;
        let sh_type = u32::from_le_bytes(shdr[4..8].try_into()?);
        let sh_flags = u64::from_le_bytes(shdr[8..16].try_into()?);
        let sh_offset = u64::from_le_bytes(shdr[24..32].try_into()?);
        let sh_size = u64::from_le_bytes(shdr[32..40].try_into()?);

        if sh_name >= strtab.len() {
            continue;
        }
        let end = strtab[sh_name..]
            .iter()
            .position(|&b| b == 0)
            .map(|p| sh_name + p)
            .unwrap_or(strtab.len());
        let Ok(name) = std::str::from_utf8(&strtab[sh_name..end]) else {
            continue;
        };

        if matches!(name, ".sha256_sig" | ".sig_key" | ".digest_md5") {
            ensure!(
                sh_type == 1,
                "AppImage ELF section `{name}` must be SHT_PROGBITS (1), got {sh_type}"
            );
            ensure!(
                (sh_flags & 0x2) == 0,
                "AppImage ELF section `{name}` must not have SHF_ALLOC flag"
            );
            ensure!(
                sh_size <= MAX_SIG_SECTION_BYTES,
                "AppImage ELF section `{name}` ({sh_size} bytes) exceeds {MAX_SIG_SECTION_BYTES}-byte safety limit"
            );
            ensure!(
                sh_offset
                    .checked_add(sh_size)
                    .is_some_and(|e| e <= file_len),
                "AppImage ELF section `{name}` exceeds file bounds"
            );
            let span = ElfSectionSpan {
                offset: sh_offset,
                size: sh_size,
            };
            match name {
                ".sha256_sig" => sha256_sig = Some(span),
                ".sig_key" => sig_key = Some(span),
                ".digest_md5" => digest_md5 = Some(span),
                _ => {}
            }
        }
    }

    let sha256_sig =
        sha256_sig.context("AppImage runtime stub is missing `.sha256_sig` section")?;
    let sig_key = sig_key.context("AppImage runtime stub is missing `.sig_key` section")?;
    let sig_end = sha256_sig
        .offset
        .checked_add(sha256_sig.size)
        .context("ELF64 `.sha256_sig` end overflow")?;
    let key_end = sig_key
        .offset
        .checked_add(sig_key.size)
        .context("ELF64 `.sig_key` end overflow")?;
    ensure!(
        sig_end <= sig_key.offset || key_end <= sha256_sig.offset,
        "AppImage ELF sections `.sha256_sig` and `.sig_key` overlap"
    );

    Ok(AppImageSigSections {
        sha256_sig,
        sig_key,
        digest_md5,
    })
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
/// SHA-256, generating RFC 4880 OpenPGP v4 blocks, and patching both ELF sections in place.
pub fn sign_appimage_in_place(appimage_path: &Path, signer: &IdentityKeypair) -> Result<()> {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(appimage_path)
        .with_context(|| {
            format!(
                "Failed opening AppImage `{}` for signing",
                appimage_path.display()
            )
        })?;

    let sections = locate_appimage_sig_sections(&mut file)?;
    let zero_ranges = zero_ranges_for_sections(&sections);

    let (sha256_hex, _) =
        crorust_common::hash_file_streaming_zeroing_ranges(appimage_path, &zero_ranges)?;

    let (sha256_sig_armored, sig_key_armored) =
        build_openpgp_appimage_signatures(signer, &sha256_hex)?;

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
            let (e, _) = decode_mpi(rest)?;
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
            let (point, _) = decode_mpi(&rest[1 + oid_len..])?;

            let curve_oid_tlv = if oid_val == P256_OID_VALUE {
                encode_der_tlv(0x06, P256_OID_VALUE)
            } else if oid_val == P384_OID_VALUE {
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

/// Cryptographically verifies an AppImage Type-2 embedded OpenPGP v4 signature.
///
/// This establishes **structural integrity and embedded-signer self-consistency**: the RFC 4880
/// detached signature in `.sha256_sig` is checked against the public key embedded in `.sig_key`,
/// and the `left16` hash prefix is recomputed over the AppImage bytes (with the signature
/// sections zeroed). Because the verification key travels inside the same AppImage, this does
/// **not** prove authenticity: there is no pinned-key or trust-anchor validation yet, and an
/// attacker who replaces both the signature and the embedded key would still verify. Pinned
/// keys / trusted signer policies are deferred to `v0.0.4`.
pub fn verify_appimage_signature(appimage_path: &Path) -> Result<()> {
    let mut file = File::open(appimage_path)
        .with_context(|| format!("Failed opening AppImage `{}`", appimage_path.display()))?;
    let sections = locate_appimage_sig_sections(&mut file)?;

    let mut sig_raw = vec![0u8; sections.sha256_sig.size as usize];
    file.seek(SeekFrom::Start(sections.sha256_sig.offset))?;
    file.read_exact(&mut sig_raw)?;
    while sig_raw.last() == Some(&0) {
        sig_raw.pop();
    }
    ensure!(
        !sig_raw.is_empty(),
        "AppImage `{}` is unsigned (.sha256_sig section is empty)",
        appimage_path.display()
    );

    let mut key_raw = vec![0u8; sections.sig_key.size as usize];
    file.seek(SeekFrom::Start(sections.sig_key.offset))?;
    file.read_exact(&mut key_raw)?;
    while key_raw.last() == Some(&0) {
        key_raw.pop();
    }
    ensure!(
        !key_raw.is_empty(),
        "AppImage `{}` is missing embedded public key (.sig_key section is empty)",
        appimage_path.display()
    );

    let sig_str = std::str::from_utf8(&sig_raw).context("Invalid UTF-8 in .sha256_sig")?;
    let key_str = std::str::from_utf8(&key_raw).context("Invalid UTF-8 in .sig_key")?;

    let sig_packets = ascii_dearmor(sig_str, "PGP SIGNATURE")?;
    let key_packets = ascii_dearmor(key_str, "PGP PUBLIC KEY BLOCK")?;

    // Extract Tag 6 Public-Key packet
    let (key_tag, pubkey_body, _) = decode_packet(&key_packets)?;
    ensure!(
        key_tag == 6,
        "Expected OpenPGP Tag 6 Public-Key packet in .sig_key, got Tag {key_tag}"
    );
    let parsed_pubkey = spki_der_from_openpgp_pubkey(pubkey_body)?;

    // Extract Tag 2 Detached Signature packet
    let (sig_tag, sig_body, _) = decode_packet(&sig_packets)?;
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
    let expected_left16 = [sig_body[left16_off], sig_body[left16_off + 1]];
    let sig_mpi_slice = &sig_body[left16_off + 2..];

    let zero_ranges = zero_ranges_for_sections(&sections);
    let (sha256_hex, _) =
        crorust_common::hash_file_streaming_zeroing_ranges(appimage_path, &zero_ranges)?;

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

    let (verify_alg, verify_sig_bytes) = match (sig_pub_alg, hash_alg) {
        (PGP_ALG_RSA, PGP_HASH_SHA256) => {
            let (s_bytes, _) = decode_mpi(sig_mpi_slice)?;
            let modulus_len = parsed_pubkey
                .rsa_modulus_len
                .context("Missing RSA modulus length in OpenPGP public key")?;
            let padded = pad_rsa_sig_mpi(s_bytes, modulus_len)?;
            (SigningKeyAlgorithm::RsaPkcs1v15Sha256, padded)
        }
        (PGP_ALG_ECDSA, PGP_HASH_SHA256) => {
            let (r, rest) = decode_mpi(sig_mpi_slice)?;
            let (s, _) = decode_mpi(rest)?;
            let mut seq = encode_der_integer(r);
            seq.extend_from_slice(&encode_der_integer(s));
            (SigningKeyAlgorithm::EcdsaP256Sha256, encode_der_tlv(0x30, &seq))
        }
        (PGP_ALG_ECDSA, PGP_HASH_SHA384) => {
            let (r, rest) = decode_mpi(sig_mpi_slice)?;
            let (s, _) = decode_mpi(rest)?;
            let mut seq = encode_der_integer(r);
            seq.extend_from_slice(&encode_der_integer(s));
            (SigningKeyAlgorithm::EcdsaP384Sha384, encode_der_tlv(0x30, &seq))
        }
        _ => bail!(
            "Unsupported OpenPGP signature algorithm combination (pub_alg={sig_pub_alg}, hash_alg={hash_alg})"
        ),
    };

    IdentityKeypair::verify_with_algorithm(
        &parsed_pubkey.spki_der,
        verify_alg,
        &hash_input,
        &verify_sig_bytes,
    )
    .context("AppImage OpenPGP cryptographic signature verification failed")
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
}
