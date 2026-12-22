//! Pure-Rust UDIF `.dmg` `koly` v4 trailer code signer.
//!
//! Signs macOS UDIF disk images in Apple's unpaged single-digest mode:
//! - `pageSize = 0`, `nCodeSlots = 1` (single streaming SHA-256 over `[0 .. sig_offset)`).
//! - Special slot `-6` (`CSSLOT_REPSPECIFIC`) hashes a 512-byte copy of `koly` with
//!   `koly[296..304] = sig_offset` and `koly[304..312] = 0`.
//! - Emits `CS_CodeDirectory` `v0x20200` (with `teamOffset`) for DMGs <= 4 GiB, or
//!   automatically upgrades to `v0x20300` (`codeLimit = 0`, `codeLimit64 = sig_offset`)
//!   for DMGs > 4 GiB.

use crate::codesign::blobs::{
    encode_blob_wrapper, encode_code_directory, encode_superblob, CodeDirectoryParams,
    SpecialSlotDigests, CSSLOT_CODEDIRECTORY, CSSLOT_REQUIREMENTS, CSSLOT_SIGNATURESLOT,
    CS_SUPPORTS_CODELIMIT64, CS_SUPPORTS_TEAMID,
};
use crate::codesign::cms::sign_code_directory_cms;
use crate::codesign::requirements::{build_designated_requirement, extract_team_id_from_signer};
use crate::codesign::staple::{KOLY_SIG_OFFSET_POS, KOLY_SIG_SIZE_POS, KOLY_SIZE};
use anyhow::{Context, Result};
use crorust_common::crypto::cms::TsaTransportCallback;
use crorust_common::IdentityKeypair;
use sha2::{Digest, Sha256};
use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

const KOLY_PLIST_OFFSET_POS: usize = 216;
const KOLY_PLIST_LENGTH_POS: usize = 224;
const STREAM_CHUNK_SIZE: usize = 128 * 1024;

/// Signs a UDIF `.dmg` file in place by embedding a `CS_SuperBlob` immediately after the
/// XML resource-fork plist (`sig_offset = plist_offset + plist_length`) and updating the
/// 512-byte `koly` v4 trailer at `EOF`.
///
/// Re-signing an already-signed DMG is idempotent (any previous signature or stapled ticket
/// after `sig_offset` is stripped before re-hashing).
pub fn sign_udif_dmg(
    dmg_path: &Path,
    signer: &IdentityKeypair,
    bundle_id: &str,
    is_development: bool,
    tsa_client: Option<TsaTransportCallback<'_>>,
) -> Result<()> {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(dmg_path)
        .with_context(|| format!("Failed opening DMG for signing: {}", dmg_path.display()))?;

    let file_len = file.metadata()?.len();
    anyhow::ensure!(
        file_len >= KOLY_SIZE as u64,
        "DMG file is smaller than 512-byte koly trailer: {}",
        dmg_path.display()
    );

    // 1. Read and validate the 512-byte koly trailer at EOF - 512.
    let mut koly = [0u8; KOLY_SIZE];
    file.seek(SeekFrom::End(-(KOLY_SIZE as i64)))?;
    file.read_exact(&mut koly)?;

    anyhow::ensure!(
        &koly[0..4] == b"koly",
        "Invalid DMG trailer: expected 'koly' magic"
    );
    let version = u32::from_be_bytes(koly[4..8].try_into().unwrap());
    let header_size = u32::from_be_bytes(koly[8..12].try_into().unwrap());
    anyhow::ensure!(
        version == 4 && header_size == KOLY_SIZE as u32,
        "Unsupported DMG koly trailer (version={version}, header_size={header_size})"
    );

    let plist_offset = u64::from_be_bytes(
        koly[KOLY_PLIST_OFFSET_POS..KOLY_PLIST_OFFSET_POS + 8]
            .try_into()
            .unwrap(),
    );
    let plist_length = u64::from_be_bytes(
        koly[KOLY_PLIST_LENGTH_POS..KOLY_PLIST_LENGTH_POS + 8]
            .try_into()
            .unwrap(),
    );
    let sig_offset = plist_offset
        .checked_add(plist_length)
        .context("DMG koly plist_offset + plist_length overflow")?;
    anyhow::ensure!(
        sig_offset > 0 && sig_offset <= file_len - KOLY_SIZE as u64,
        "DMG koly plist end ({sig_offset}) is out of bounds for file length {file_len}"
    );

    // 2. Stream-hash bytes [0 .. sig_offset) in 128 KiB chunks into the single code slot 0
    //    without truncating first so a CMS/TSA failure leaves the original DMG intact.
    file.seek(SeekFrom::Start(0))?;
    let mut hasher = Sha256::new();
    let mut remaining = sig_offset;
    let mut buf = [0u8; STREAM_CHUNK_SIZE];
    while remaining > 0 {
        let to_read = remaining.min(buf.len() as u64) as usize;
        file.read_exact(&mut buf[..to_read])?;
        hasher.update(&buf[..to_read]);
        remaining -= to_read as u64;
    }
    let mut code_slot_0 = [0u8; 32];
    code_slot_0.copy_from_slice(&hasher.finalize());

    // 4. Compute special slot -6 (CSSLOT_REPSPECIFIC) over koly copy with
    //    code_signature_offset = sig_offset and code_signature_size = 0.
    let mut koly_for_hash = koly;
    koly_for_hash[KOLY_SIG_OFFSET_POS..KOLY_SIG_OFFSET_POS + 8]
        .copy_from_slice(&sig_offset.to_be_bytes());
    koly_for_hash[KOLY_SIG_SIZE_POS..KOLY_SIG_SIZE_POS + 8].copy_from_slice(&0u64.to_be_bytes());
    let mut rep_specific_hash = [0u8; 32];
    rep_specific_hash.copy_from_slice(&Sha256::digest(koly_for_hash));

    // 5. Build CS_RequirementsSet (slot -2) and resolve Team ID.
    let team_id = extract_team_id_from_signer(signer);
    if !is_development && team_id.is_none() {
        tracing::warn!(
            dmg = %dmg_path.display(),
            "Release DMG signing certificate has no subject.OU (Team ID); Apple Notarization requires a Developer ID certificate with a Team ID"
        );
    }
    let (req_blob, _) = build_designated_requirement(bundle_id, Some(signer))?;
    let mut req_hash = [0u8; 32];
    req_hash.copy_from_slice(&Sha256::digest(&req_blob));

    // 6. Build unpaged CS_CodeDirectory (v0x20200 or v0x20300 if > 4 GiB).
    let cd_version = if sig_offset > u64::from(u32::MAX) {
        CS_SUPPORTS_CODELIMIT64
    } else {
        CS_SUPPORTS_TEAMID
    };
    let cd_params = CodeDirectoryParams {
        version: cd_version,
        flags: 0,
        identifier: bundle_id,
        team_id: team_id.as_deref(),
        code_limit: sig_offset,
        page_size_shift: 0, // Unpaged single-digest mode (Page size=none)
        exec_seg_base: 0,
        exec_seg_limit: 0,
        exec_seg_flags: 0,
        runtime_version: 0,
        special_slots: SpecialSlotDigests {
            requirements: Some(req_hash),
            rep_specific: Some(rep_specific_hash),
            ..Default::default()
        },
    };
    let cd_blob = encode_code_directory(&cd_params, &[code_slot_0])?;

    // 7. Sign CS_CodeDirectory with detached CMS SignedData + optional RFC 3161 TSA.
    let cms_der = sign_code_directory_cms(&cd_blob, signer, tsa_client)?;
    let sig_wrapper = encode_blob_wrapper(&cms_der)?;
    let superblob = encode_superblob(vec![
        (CSSLOT_CODEDIRECTORY, cd_blob),
        (CSSLOT_REQUIREMENTS, req_blob),
        (CSSLOT_SIGNATURESLOT, sig_wrapper),
    ])?;

    // 8. Write CS_SuperBlob at sig_offset and append updated 512-byte koly trailer.
    let sig_size = superblob.len() as u64;
    koly[KOLY_SIG_OFFSET_POS..KOLY_SIG_OFFSET_POS + 8].copy_from_slice(&sig_offset.to_be_bytes());
    koly[KOLY_SIG_SIZE_POS..KOLY_SIG_SIZE_POS + 8].copy_from_slice(&sig_size.to_be_bytes());

    file.seek(SeekFrom::Start(sig_offset))?;
    file.write_all(&superblob)?;
    file.write_all(&koly)?;
    let final_len = sig_offset
        .checked_add(sig_size)
        .and_then(|v| v.checked_add(KOLY_SIZE as u64))
        .context("Final signed DMG size overflow")?;
    file.set_len(final_len)?;
    file.sync_all()?;

    Ok(())
}
