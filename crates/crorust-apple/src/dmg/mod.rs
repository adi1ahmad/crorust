pub(crate) mod hfsplus;
pub(crate) mod sign;
pub(crate) mod udif;

use anyhow::{bail, Context, Result};
use crorust_common::crypto::cms::{verify_cms_signed_data_detailed, TsaTransportCallback};
use crorust_common::crypto::trust::{TrustPolicy, TrustStatus, VerificationReport};
use crorust_common::IdentityKeypair;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use crate::codesign::blobs::{
    find_sha256_codedirectory, parse_code_directory, parse_superblob, CSMAGIC_BLOBWRAPPER,
    CSSLOT_REQUIREMENTS, CSSLOT_SIGNATURESLOT,
};
use crate::codesign::cms::{
    evaluate_apple_cms_trust, make_verification_report, verify_apple_cms_cdhash_attrs,
};
use crate::codesign::staple::{KOLY_SIG_OFFSET_POS, KOLY_SIG_SIZE_POS, KOLY_SIZE};

/// Safety limit for the embedded DMG `CS_SuperBlob` signature region.
const MAX_DMG_SUPERBLOB_SIZE: u64 = 64 * 1024 * 1024;

pub fn create_disk_image(app_dir: &Path, output_dmg: &Path, volume_name: &str) -> Result<()> {
    tracing::info!(
        dmg = %output_dmg.display(),
        volume = %volume_name,
        "Creating streaming read-only HFSX UDZO DMG disk image"
    );
    udif::create_udzo_hfsx_dmg(app_dir, output_dmg, volume_name).with_context(|| {
        format!(
            "Failed creating DMG disk image at {} from {}",
            output_dmg.display(),
            app_dir.display()
        )
    })?;
    Ok(())
}

pub fn sign_disk_image(path: &Path, signer: &IdentityKeypair, bundle_id: &str) -> Result<()> {
    sign_disk_image_with_tsa(path, signer, bundle_id, false, None)
}

pub fn sign_disk_image_with_mode(
    path: &Path,
    signer: &IdentityKeypair,
    bundle_id: &str,
    is_development: bool,
) -> Result<()> {
    sign_disk_image_with_tsa(path, signer, bundle_id, is_development, None)
}

pub fn sign_disk_image_with_tsa(
    path: &Path,
    signer: &IdentityKeypair,
    bundle_id: &str,
    is_development: bool,
    tsa_client: Option<TsaTransportCallback<'_>>,
) -> Result<()> {
    tracing::info!(
        dmg = %path.display(),
        is_development,
        "Signing DMG disk image"
    );
    sign::sign_udif_dmg(path, signer, bundle_id, is_development, tsa_client)
}

/// Verifies the structural integrity of a UDIF `.dmg` disk image without invoking macOS tools:
///
/// 1. The file is at least 512 bytes and ends with a `koly` v4 trailer
///    (`header_size == 512`).
/// 2. When the trailer advertises an embedded code signature
///    (`codeSignatureOffset` / `codeSignatureSize` > 0), the signature region is bounded and
///    parseable as a `CS_SuperBlob` containing a SHA-256 `CS_CodeDirectory`.
/// 3. Every `CS_CodeDirectory` code slot matches the DMG bytes `[0 .. codeLimit)` (unpaged
///    single digest or paged, per `pageSize`), and declared special slots (`-2` Requirements,
///    `-6` koly rep-specific) match their sealed bytes.
/// 4. The detached CMS `SignedData` in `CSSLOT_SIGNATURESLOT` verifies over the
///    `CS_CodeDirectory` blob.
///
/// As with every `v0.0.3` verifier, this proves structural integrity and embedded-signer
/// self-consistency only; X.509 chain / trust-anchor authenticity validation is deferred to
/// `v0.0.4`.
pub fn verify_dmg_archive(path: &Path) -> Result<()> {
    let _ = verify_dmg_authenticity(path, &TrustPolicy::IntegrityOnly)?;
    Ok(())
}

/// Verifies UDIF `.dmg` structural/cryptographic integrity and evaluates signer authenticity
/// against `policy`. Rejects unsigned DMGs under non-`IntegrityOnly` policies.
pub fn verify_dmg_authenticity(path: &Path, policy: &TrustPolicy) -> Result<VerificationReport> {
    let mut file =
        File::open(path).with_context(|| format!("Failed opening DMG `{}`", path.display()))?;
    let file_len = file.metadata()?.len();
    anyhow::ensure!(
        file_len >= KOLY_SIZE as u64,
        "DMG `{}` is smaller than the 512-byte koly trailer",
        path.display()
    );

    let mut koly = [0u8; KOLY_SIZE];
    file.seek(SeekFrom::End(-(KOLY_SIZE as i64)))?;
    file.read_exact(&mut koly)?;
    anyhow::ensure!(
        &koly[0..4] == b"koly",
        "Invalid DMG trailer for `{}`: expected 'koly' magic",
        path.display()
    );
    let version = u32::from_be_bytes(koly[4..8].try_into().unwrap());
    let header_size = u32::from_be_bytes(koly[8..12].try_into().unwrap());
    anyhow::ensure!(
        version == 4 && header_size == KOLY_SIZE as u32,
        "Unsupported DMG koly trailer for `{}` (version={version}, header_size={header_size})",
        path.display()
    );

    let sig_offset = u64::from_be_bytes(
        koly[KOLY_SIG_OFFSET_POS..KOLY_SIG_OFFSET_POS + 8]
            .try_into()
            .unwrap(),
    );
    let sig_size = u64::from_be_bytes(
        koly[KOLY_SIG_SIZE_POS..KOLY_SIG_SIZE_POS + 8]
            .try_into()
            .unwrap(),
    );
    if sig_offset == 0 && sig_size == 0 {
        if matches!(policy, TrustPolicy::IntegrityOnly) {
            return Ok(make_verification_report(
                path,
                true,
                TrustStatus::IntegrityOnly,
                None,
                None,
                vec!["DMG is unsigned".to_string()],
            ));
        }
        bail!(
            "DMG `{}` is unsigned and cannot satisfy trust policy",
            path.display()
        );
    }

    anyhow::ensure!(
        sig_offset > 0 && sig_size >= 12,
        "DMG `{}` has an incomplete code signature trailer (offset={sig_offset}, size={sig_size})",
        path.display()
    );
    anyhow::ensure!(
        sig_size <= MAX_DMG_SUPERBLOB_SIZE,
        "DMG `{}` code signature size ({sig_size} bytes) exceeds 64 MiB safety limit",
        path.display()
    );
    let sig_end = sig_offset
        .checked_add(sig_size)
        .context("DMG code signature offset + size overflow")?;
    anyhow::ensure!(
        sig_end <= file_len - KOLY_SIZE as u64,
        "DMG `{}` code signature region ({sig_offset}..{sig_end}) overlaps the koly trailer",
        path.display()
    );

    let sig_size_usize = usize::try_from(sig_size)
        .context("DMG code signature size exceeds platform address space")?;
    let mut superblob_bytes = vec![0u8; sig_size_usize];
    file.seek(SeekFrom::Start(sig_offset))?;
    file.read_exact(&mut superblob_bytes)?;
    let entries = parse_superblob(&superblob_bytes).context("Invalid DMG CS_SuperBlob framing")?;
    let cd_blob = find_sha256_codedirectory(&entries)
        .context("DMG CS_SuperBlob is missing a SHA-256 CS_CodeDirectory")?;
    let cd = parse_code_directory(cd_blob)?;

    // CodeDirectory hashes must cover the exact DMG prefix up to the signature region.
    anyhow::ensure!(
        cd.code_limit == sig_offset,
        "DMG CS_CodeDirectory codeLimit ({}) does not equal signature offset {sig_offset}",
        cd.code_limit
    );
    anyhow::ensure!(
        cd.page_size_shift == 0 || cd.page_size_shift <= 24,
        "Unsupported DMG CS_CodeDirectory pageSize shift {}",
        cd.page_size_shift
    );
    // Stream-hash the signed DMG prefix in bounded 128 KiB chunks so multi-gigabyte images
    // (including > 4 GiB `codeLimit64` DMGs) never get loaded into memory.
    file.seek(SeekFrom::Start(0))?;
    let code_limit_u64 = cd.code_limit;
    if code_limit_u64 == 0 {
        anyhow::ensure!(
            cd.code_slot_hashes.is_empty(),
            "DMG CS_CodeDirectory records {} code slots for an empty codeLimit",
            cd.code_slot_hashes.len()
        );
    } else if cd.page_size_shift == 0 {
        anyhow::ensure!(
            cd.code_slot_hashes.len() == 1,
            "DMG unpaged CS_CodeDirectory must record exactly one code slot, found {}",
            cd.code_slot_hashes.len()
        );
        let mut hasher = Sha256::new();
        stream_hash_into(&mut file, code_limit_u64, &mut hasher)?;
        let actual = hasher.finalize();
        anyhow::ensure!(
            cd.code_slot_hashes[0].as_slice() == actual.as_slice(),
            "DMG code slot 0 SHA-256 hash mismatch (DMG payload tampering detected)"
        );
    } else {
        let page_size = 1u64 << cd.page_size_shift;
        let expected_slots = code_limit_u64.div_ceil(page_size);
        anyhow::ensure!(
            cd.code_slot_hashes.len() as u64 == expected_slots,
            "DMG CS_CodeDirectory code slot count mismatch: expected {expected_slots}, recorded {}",
            cd.code_slot_hashes.len()
        );
        let mut remaining = code_limit_u64;
        for (page_idx, recorded) in cd.code_slot_hashes.iter().enumerate() {
            let page_len = remaining.min(page_size);
            let mut hasher = Sha256::new();
            stream_hash_into(&mut file, page_len, &mut hasher)?;
            let actual = hasher.finalize();
            anyhow::ensure!(
                recorded.as_slice() == actual.as_slice(),
                "DMG code slot {page_idx} SHA-256 hash mismatch (DMG payload tampering detected)"
            );
            remaining -= page_len;
        }
    }

    // Special slot -2 (Requirements): verify against the SuperBlob's requirements blob.
    let req_blob_opt = entries
        .iter()
        .find(|(slot, _)| *slot == CSSLOT_REQUIREMENTS)
        .map(|(_, b)| b.as_slice());
    match (req_blob_opt, cd.special_slot(2)) {
        (Some(requirements_blob), Some(expected)) => {
            let actual = Sha256::digest(requirements_blob);
            anyhow::ensure!(
                expected == actual.as_slice(),
                "DMG special slot -2 (Requirements) SHA-256 mismatch"
            );
        }
        (Some(_), None) => {
            bail!(
                "DMG CS_SuperBlob has Requirements but CS_CodeDirectory is missing special slot -2"
            );
        }
        (None, Some(declared)) if declared.iter().any(|&b| b != 0) => {
            bail!("DMG CS_CodeDirectory declares non-zero special slot -2 but CS_SuperBlob has no Requirements");
        }
        _ => {}
    }

    // Special slot -6 (DMG rep-specific): required for signed DMGs; hashes a 512-byte koly
    // copy with the signature size zeroed and the signature offset set.
    let expected_slot6 = cd
        .special_slot(6)
        .context("DMG CS_CodeDirectory is missing required special slot -6 (koly rep-specific)")?;
    let mut koly_for_hash = koly;
    koly_for_hash[KOLY_SIG_OFFSET_POS..KOLY_SIG_OFFSET_POS + 8]
        .copy_from_slice(&sig_offset.to_be_bytes());
    koly_for_hash[KOLY_SIG_SIZE_POS..KOLY_SIG_SIZE_POS + 8].copy_from_slice(&0u64.to_be_bytes());
    let actual_slot6 = Sha256::digest(koly_for_hash);
    anyhow::ensure!(
        expected_slot6 == actual_slot6.as_slice(),
        "DMG special slot -6 (koly rep-specific) SHA-256 mismatch"
    );

    // Detached CMS SignedData over the CS_CodeDirectory blob.
    let (_, wrapper) = entries
        .iter()
        .find(|(slot, _)| *slot == CSSLOT_SIGNATURESLOT)
        .context("DMG code signature is missing CSSLOT_SIGNATURESLOT")?;
    anyhow::ensure!(
        wrapper.len() >= 8
            && u32::from_be_bytes(wrapper[0..4].try_into().unwrap()) == CSMAGIC_BLOBWRAPPER,
        "Invalid DMG CS_BlobWrapper magic"
    );
    let wrapper_len = u32::from_be_bytes(wrapper[4..8].try_into().unwrap()) as usize;
    anyhow::ensure!(
        wrapper_len == wrapper.len(),
        "DMG CS_BlobWrapper length mismatch"
    );
    let cms_der = &wrapper[8..];
    if matches!(policy, TrustPolicy::IntegrityOnly) {
        let cms_signer = verify_cms_signed_data_detailed(cms_der, Some(cd_blob), false)
            .context("DMG CMS SignedData verification failed over CS_CodeDirectory")?;
        if let Some(ref signed_attrs) = cms_signer.signed_attrs_der {
            verify_apple_cms_cdhash_attrs(signed_attrs, cd_blob)?;
        }
        Ok(make_verification_report(
            path,
            true,
            TrustStatus::IntegrityOnly,
            None,
            None,
            Vec::new(),
        ))
    } else {
        let (trust_status, signer, timestamp, diagnostics) =
            evaluate_apple_cms_trust(cms_der, cd_blob, policy)
                .context("DMG CMS SignedData verification failed over CS_CodeDirectory")?;
        Ok(make_verification_report(
            path,
            true,
            trust_status,
            signer,
            timestamp,
            diagnostics,
        ))
    }
}

/// Feeds exactly `remaining` bytes from the current file position into `hasher` using a bounded
/// 128 KiB buffer.
fn stream_hash_into(file: &mut File, mut remaining: u64, hasher: &mut Sha256) -> Result<()> {
    let mut buffer = [0u8; 128 * 1024];
    while remaining > 0 {
        let to_read = remaining.min(buffer.len() as u64) as usize;
        file.read_exact(&mut buffer[..to_read])?;
        hasher.update(&buffer[..to_read]);
        remaining -= to_read as u64;
    }
    Ok(())
}
