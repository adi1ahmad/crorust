//! OpenPGP v4 signing and ELF `.sha256_sig` / `.sig_key` section patching.

use anyhow::{ensure, Context, Result};
use crorust_common::crypto::identity_keypair::{
    IdentityKeypair, RawPublicKeyComponents, SigningKeyAlgorithm,
};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use crate::appimage::scan_elf64_appimage_layout;

use super::armor::ascii_armor;
use super::packets::{
    compute_left16, compute_v4_fingerprint, encode_mpi, encode_packet, encode_subpacket,
    parse_der_ecdsa_sig,
};
use super::{
    AppImageSigSections, P256_OID_VALUE, P384_OID_VALUE, PGP_ALG_ECDSA, PGP_ALG_RSA,
    PGP_HASH_SHA256, PGP_HASH_SHA384,
};

pub(crate) fn build_pubkey_body(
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
            body.extend_from_slice(&encode_mpi(&modulus_be)?);
            body.extend_from_slice(&encode_mpi(&exponent_be)?);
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
            body.extend_from_slice(&encode_mpi(&uncompressed_point)?);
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
            body.extend_from_slice(&encode_mpi(&uncompressed_point)?);
            (
                PGP_ALG_ECDSA,
                PGP_HASH_SHA384,
                SigningKeyAlgorithm::EcdsaP384Sha384,
            )
        }
    };

    Ok((body, pub_alg, hash_alg, sign_alg))
}

pub(crate) fn sign_openpgp_payload(
    signer: &IdentityKeypair,
    pub_alg: u8,
    sign_alg: SigningKeyAlgorithm,
    hash_input: &[u8],
) -> Result<Vec<u8>> {
    let raw_sig = signer.sign_with_algorithm(sign_alg, hash_input)?;
    if pub_alg == PGP_ALG_RSA {
        encode_mpi(&raw_sig)
    } else {
        let (r, s) = parse_der_ecdsa_sig(&raw_sig)?;
        let mut out = encode_mpi(&r)?;
        out.extend_from_slice(&encode_mpi(&s)?);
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

pub(crate) fn zero_ranges_for_sections(sec: &AppImageSigSections) -> Vec<(u64, u64)> {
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
