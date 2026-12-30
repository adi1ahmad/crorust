pub(crate) mod hfsplus;
pub(crate) mod sign;
pub(crate) mod udif;

use anyhow::{bail, Context, Result};
use crorust_common::crypto::cms::TsaTransportCallback;
use crorust_common::crypto::trust::{TrustPolicy, TrustStatus, VerificationReport};
use crorust_common::IdentityKeypair;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use crate::codesign::blobs::{
    find_sha256_codedirectory, parse_code_directory, parse_superblob_exact, CSMAGIC_BLOBWRAPPER,
    CSSLOT_ALTERNATE_CODEDIRECTORIES_END, CSSLOT_ALTERNATE_CODEDIRECTORIES_START,
    CSSLOT_CODEDIRECTORY, CSSLOT_REQUIREMENTS, CSSLOT_SIGNATURESLOT, CSSLOT_TICKETSLOT,
    CS_HASHTYPE_SHA1, CS_HASHTYPE_SHA256, CS_HASHTYPE_SHA256_TRUNCATED, CS_HASHTYPE_SHA384,
};
use crate::codesign::cms::{evaluate_apple_cms_trust, make_verification_report};
use crate::codesign::staple::{KOLY_SIG_OFFSET_POS, KOLY_SIG_SIZE_POS, KOLY_SIZE};
use sha1::Sha1;
use sha2::Sha384;
use std::io::BufReader;

/// Safety limit for the embedded DMG `CS_SuperBlob` signature region.
pub(crate) const MAX_DMG_SUPERBLOB_SIZE: u64 = 64 * 1024 * 1024;
/// Safety limit for the DMG XML resource-fork plist.
pub(crate) const MAX_DMG_XML_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Clone, Debug)]
pub(crate) struct ParsedKolyTrailer {
    pub raw: [u8; KOLY_SIZE],
    pub data_fork_off: u64,
    pub data_fork_len: u64,
    pub xml_offset: u64,
    pub xml_len: u64,
    pub sig_offset: u64,
    pub sig_size: u64,
    pub csum_type: u32,
    pub csum_size: u32,
    pub csum_value: u32,
}

impl ParsedKolyTrailer {
    pub(crate) fn from_bytes(raw: [u8; KOLY_SIZE], file_len: u64) -> Result<Self> {
        anyhow::ensure!(
            file_len >= KOLY_SIZE as u64,
            "DMG is smaller than the 512-byte koly trailer"
        );
        anyhow::ensure!(
            &raw[0..4] == b"koly",
            "Invalid DMG trailer: expected 'koly' magic"
        );
        let version = u32::from_be_bytes(raw[4..8].try_into().unwrap());
        let header_size = u32::from_be_bytes(raw[8..12].try_into().unwrap());
        anyhow::ensure!(
            version == 4 && header_size == KOLY_SIZE as u32,
            "Unsupported DMG koly trailer (version={version}, header_size={header_size})"
        );

        let data_fork_off = u64::from_be_bytes(raw[24..32].try_into().unwrap());
        let data_fork_len = u64::from_be_bytes(raw[32..40].try_into().unwrap());
        let csum_type = u32::from_be_bytes(raw[80..84].try_into().unwrap());
        let csum_size = u32::from_be_bytes(raw[84..88].try_into().unwrap());
        let csum_value = u32::from_be_bytes(raw[88..92].try_into().unwrap());
        let xml_offset = u64::from_be_bytes(raw[216..224].try_into().unwrap());
        let xml_len = u64::from_be_bytes(raw[224..232].try_into().unwrap());
        let sig_offset = u64::from_be_bytes(
            raw[KOLY_SIG_OFFSET_POS..KOLY_SIG_OFFSET_POS + 8]
                .try_into()
                .unwrap(),
        );
        let sig_size = u64::from_be_bytes(
            raw[KOLY_SIG_SIZE_POS..KOLY_SIG_SIZE_POS + 8]
                .try_into()
                .unwrap(),
        );

        let trailer_start = file_len - KOLY_SIZE as u64;
        let data_end = data_fork_off
            .checked_add(data_fork_len)
            .context("DMG dataForkOffset + dataForkLength overflow")?;
        anyhow::ensure!(
            data_end <= trailer_start,
            "DMG dataFork ({data_fork_off}..{data_end}) overlaps koly trailer"
        );

        if sig_offset == 0 && sig_size == 0 {
            if xml_len > 0 {
                anyhow::ensure!(
                    xml_len <= MAX_DMG_XML_BYTES,
                    "DMG XML plist size ({xml_len} bytes) exceeds 64 MiB safety limit"
                );
                let xml_end = xml_offset
                    .checked_add(xml_len)
                    .context("DMG xmlOffset + xmlLength overflow")?;
                anyhow::ensure!(
                    xml_offset >= data_end && xml_end <= trailer_start,
                    "DMG xml ({xml_offset}..{xml_end}) out of bounds"
                );
            }
        } else {
            anyhow::ensure!(
                sig_offset > 0 && sig_size >= 12,
                "DMG has an incomplete code signature trailer (offset={sig_offset}, size={sig_size})"
            );
            anyhow::ensure!(
                sig_size <= MAX_DMG_SUPERBLOB_SIZE,
                "DMG code signature size ({sig_size} bytes) exceeds 64 MiB safety limit"
            );
            let sig_end = sig_offset
                .checked_add(sig_size)
                .context("DMG code signature offset + size overflow")?;
            anyhow::ensure!(
                sig_end == trailer_start,
                "DMG code signature region ({sig_offset}..{sig_end}) must abut koly trailer at {trailer_start}"
            );
            if xml_len > 0 {
                anyhow::ensure!(
                    xml_len <= MAX_DMG_XML_BYTES,
                    "DMG XML plist size ({xml_len} bytes) exceeds 64 MiB safety limit"
                );
                anyhow::ensure!(
                    xml_offset >= data_end,
                    "DMG xml ({xml_offset}) overlaps data fork (ends at {data_end})"
                );
                let xml_end = xml_offset
                    .checked_add(xml_len)
                    .context("DMG xmlOffset + xmlLength overflow")?;
                anyhow::ensure!(
                    xml_end <= sig_offset,
                    "DMG xml ({xml_offset}..{xml_end}) overlaps code signature ({sig_offset})"
                );
            }
        }

        Ok(Self {
            raw,
            data_fork_off,
            data_fork_len,
            xml_offset,
            xml_len,
            sig_offset,
            sig_size,
            csum_type,
            csum_size,
            csum_value,
        })
    }
}

/// Configuration options for creating a read-only HFSX UDIF (`UDZO`) disk image.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmgOptions {
    /// Optional UNIX epoch timestamp (seconds since `1970-01-01T00:00:00Z`, e.g. parsed from
    /// `SOURCE_DATE_EPOCH` at the CLI boundary) converted to HFS+ epoch seconds
    /// (`+ 2_082_844_800`) for HFSX catalog entries. When `None`, defaults to the fixed
    /// reproducible epoch `2020-01-01T00:00:00Z` (`1_577_836_800`).
    pub hfs_timestamp: Option<u32>,
    /// Whether to include a root `/Applications` drag-to-install symlink in the DMG volume.
    pub include_applications_symlink: bool,
}

impl DmgOptions {
    /// Sets the UNIX epoch timestamp converted to HFS+ epoch seconds for reproducible DMG builds.
    pub fn with_hfs_timestamp(mut self, hfs_timestamp: Option<u32>) -> Self {
        self.hfs_timestamp = hfs_timestamp;
        self
    }

    /// Controls whether a root `/Applications` drag-to-install symlink is included.
    pub fn with_include_applications_symlink(mut self, include: bool) -> Self {
        self.include_applications_symlink = include;
        self
    }
}

impl Default for DmgOptions {
    fn default() -> Self {
        Self {
            hfs_timestamp: None,
            include_applications_symlink: true,
        }
    }
}

/// Builds a read-only HFSX UDIF (`UDZO`) disk image using default options.
pub fn create_disk_image(app_dir: &Path, output_dmg: &Path, volume_name: &str) -> Result<()> {
    create_disk_image_with_options(app_dir, output_dmg, volume_name, &DmgOptions::default())
}

/// Builds a read-only HFSX UDIF (`UDZO`) disk image with custom [`DmgOptions`].
pub fn create_disk_image_with_options(
    app_dir: &Path,
    output_dmg: &Path,
    volume_name: &str,
    options: &DmgOptions,
) -> Result<()> {
    tracing::info!(
        dmg = %output_dmg.display(),
        volume = %volume_name,
        "Creating streaming read-only HFSX UDZO DMG disk image"
    );
    udif::create_udzo_hfsx_dmg_with_options(app_dir, output_dmg, volume_name, options)
        .with_context(|| {
            format!(
                "Failed creating DMG disk image at {} from {}",
                output_dmg.display(),
                app_dir.display()
            )
        })?;
    Ok(())
}

/// Signs a UDIF `.dmg` disk image in distribution mode without an RFC 3161 TSA callback.
pub fn sign_disk_image(path: &Path, signer: &IdentityKeypair, bundle_id: &str) -> Result<()> {
    sign_disk_image_with_tsa(path, signer, bundle_id, false, None)
}

/// Signs a UDIF `.dmg` disk image with explicit development/distribution mode.
pub fn sign_disk_image_with_mode(
    path: &Path,
    signer: &IdentityKeypair,
    bundle_id: &str,
    is_development: bool,
) -> Result<()> {
    sign_disk_image_with_tsa(path, signer, bundle_id, is_development, None)
}

/// Signs a UDIF `.dmg` disk image with explicit mode and an optional RFC 3161 TSA callback.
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
/// This checks structural integrity and embedded-signer self-consistency; for full X.509
/// chain / trust-anchor authenticity evaluation, use [`verify_dmg_authenticity`].
pub fn verify_dmg_archive(path: &Path) -> Result<()> {
    let _ = verify_dmg_authenticity(path, &TrustPolicy::IntegrityOnly)?;
    Ok(())
}

/// Verifies UDIF `.dmg` structural/cryptographic integrity and evaluates signer authenticity
/// against `policy`. Rejects unsigned DMGs under non-`IntegrityOnly` policies.
pub fn verify_dmg_authenticity(path: &Path, policy: &TrustPolicy) -> Result<VerificationReport> {
    let file =
        File::open(path).with_context(|| format!("Failed opening DMG `{}`", path.display()))?;
    let file_len = file.metadata()?.len();
    let mut report = verify_dmg_authenticity_reader(file, file_len, policy)?;
    report.artifact_path = path.to_path_buf();
    Ok(report)
}

/// Verifies UDIF `.dmg` structural/cryptographic integrity and evaluates signer authenticity
/// against `policy` from any seekable reader.
pub fn verify_dmg_authenticity_reader<R: Read + Seek>(
    mut file: R,
    file_len: u64,
    policy: &TrustPolicy,
) -> Result<VerificationReport> {
    let path = Path::new("<reader>");
    anyhow::ensure!(
        file_len >= KOLY_SIZE as u64,
        "DMG is smaller than the 512-byte koly trailer"
    );

    let mut koly = [0u8; KOLY_SIZE];
    file.seek(SeekFrom::End(-(KOLY_SIZE as i64)))?;
    file.read_exact(&mut koly)?;
    let parsed_koly = ParsedKolyTrailer::from_bytes(koly, file_len)?;
    let sig_offset = parsed_koly.sig_offset;
    let sig_size = parsed_koly.sig_size;

    if sig_offset == 0 && sig_size == 0 {
        anyhow::ensure!(
            parsed_koly.xml_len > 0 && parsed_koly.xml_len <= MAX_DMG_XML_BYTES,
            "Unsigned DMG `{}` is missing a valid XML resource-fork plist (xml_len={})",
            path.display(),
            parsed_koly.xml_len
        );
        let xml_len_usize = usize::try_from(parsed_koly.xml_len)
            .context("DMG XML plist length exceeds platform address space")?;
        let mut xml_bytes = vec![0u8; xml_len_usize];
        file.seek(SeekFrom::Start(parsed_koly.xml_offset))?;
        file.read_exact(&mut xml_bytes)
            .context("Failed reading unsigned DMG XML plist")?;
        let xml_val: plist::Value = plist::from_reader_xml(std::io::Cursor::new(&xml_bytes))
            .context("Unsigned DMG XML plist is invalid")?;
        let has_blkx = xml_val
            .as_dictionary()
            .and_then(|d| d.get("resource-fork"))
            .and_then(|v| v.as_dictionary())
            .and_then(|rf| rf.get("blkx"))
            .and_then(|b| b.as_array())
            .is_some_and(|arr| !arr.is_empty());
        anyhow::ensure!(
            has_blkx,
            "Unsigned DMG `{}` XML plist is missing non-empty resource-fork/blkx array",
            path.display()
        );
        if parsed_koly.csum_type == 2
            && parsed_koly.csum_size == 32
            && parsed_koly.data_fork_len > 0
        {
            let expected_crc = parsed_koly.csum_value;
            file.seek(SeekFrom::Start(parsed_koly.data_fork_off))?;
            let mut crc = flate2::Crc::new();
            let mut buf = vec![0u8; 64 * 1024];
            let mut rem = parsed_koly.data_fork_len;
            while rem > 0 {
                let n = rem.min(buf.len() as u64) as usize;
                file.read_exact(&mut buf[..n])?;
                crc.update(&buf[..n]);
                rem -= n as u64;
            }
            anyhow::ensure!(
                crc.sum() == expected_crc,
                "DMG `{}` dataFork CRC32 mismatch (expected 0x{expected_crc:08x}, got 0x{:08x})",
                path.display(),
                crc.sum()
            );
        }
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

    let sig_size_usize = usize::try_from(sig_size)
        .context("DMG code signature size exceeds platform address space")?;
    let mut superblob_bytes = vec![0u8; sig_size_usize];
    file.seek(SeekFrom::Start(sig_offset))?;
    file.read_exact(&mut superblob_bytes)?;
    let entries =
        parse_superblob_exact(&superblob_bytes).context("Invalid DMG CS_SuperBlob framing")?;

    let cd_blob = find_sha256_codedirectory(&entries)
        .context("DMG CS_SuperBlob is missing a SHA-256 CS_CodeDirectory")?;
    let cd = parse_code_directory(cd_blob)?;
    let cdhash_full = Sha256::digest(cd_blob);
    let mut cdhash_20 = [0u8; 20];
    cdhash_20.copy_from_slice(&cdhash_full[..20]);

    const ALLOWED_DMG_SLOTS: &[u32] = &[
        CSSLOT_CODEDIRECTORY,
        0x1000,
        0x1001,
        0x1002,
        0x1003,
        0x1004,
        0x1005,
        CSSLOT_REQUIREMENTS,
        CSSLOT_SIGNATURESLOT,
        CSSLOT_TICKETSLOT,
    ];
    let mut ticket_report: Option<VerificationReport> = None;
    let mut alt_cds: Vec<(crate::codesign::blobs::ParsedCodeDirectory, &[u8])> = Vec::new();
    for (slot, blob) in &entries {
        anyhow::ensure!(
            ALLOWED_DMG_SLOTS.contains(slot),
            "DMG CS_SuperBlob contains unexpected unauthenticated slot 0x{slot:08x}"
        );
        if (CSSLOT_ALTERNATE_CODEDIRECTORIES_START..=CSSLOT_ALTERNATE_CODEDIRECTORIES_END)
            .contains(slot)
        {
            let alt_cd = parse_code_directory(blob).with_context(|| {
                format!("Invalid alternate DMG CS_CodeDirectory in slot 0x{slot:08x}")
            })?;
            alt_cds.push((alt_cd, blob.as_slice()));
        }
        if *slot == CSSLOT_TICKETSLOT {
            anyhow::ensure!(
                blob.len() > 8
                    && u32::from_be_bytes(blob[0..4].try_into().unwrap()) == CSMAGIC_BLOBWRAPPER
                    && u32::from_be_bytes(blob[4..8].try_into().unwrap()) as usize == blob.len(),
                "Invalid CS_BlobWrapper header in DMG CSSLOT_TICKETSLOT"
            );
            let tr = crate::codesign::staple::validate_cloudkit_cms_ticket_with_policy(
                &blob[8..],
                Some(&cdhash_20),
                policy,
            )?;
            ticket_report = Some(tr);
        }
    }

    // CodeDirectory hashes must cover the exact DMG prefix up to the signature region.
    anyhow::ensure!(
        cd.code_limit == sig_offset,
        "DMG CS_CodeDirectory codeLimit ({}) does not equal signature offset {sig_offset}",
        cd.code_limit
    );
    anyhow::ensure!(
        cd.page_size_shift == 0 || (10..=24).contains(&cd.page_size_shift),
        "Unsupported DMG CS_CodeDirectory pageSize shift {}",
        cd.page_size_shift
    );
    // Stream-hash the signed DMG prefix in bounded 128 KiB chunks so multi-gigabyte images
    // (including > 4 GiB `codeLimit64` DMGs) never get loaded into memory.
    let mut scratch = vec![0u8; 128 * 1024];
    file.seek(SeekFrom::Start(0))?;
    {
        let mut buffered = BufReader::with_capacity(128 * 1024, &mut file);
        verify_dmg_cd_code_slots(&mut buffered, &cd, sig_offset, &mut scratch, "primary")?;
    }
    for (idx, (alt_cd, _)) in alt_cds.iter().enumerate() {
        anyhow::ensure!(
            alt_cd.code_limit == sig_offset,
            "Alternate DMG CS_CodeDirectory[{idx}] codeLimit ({}) does not equal signature offset {sig_offset}",
            alt_cd.code_limit
        );
        anyhow::ensure!(
            alt_cd.page_size_shift == 0 || (10..=24).contains(&alt_cd.page_size_shift),
            "Unsupported alternate DMG CS_CodeDirectory[{idx}] pageSize shift {}",
            alt_cd.page_size_shift
        );
        file.seek(SeekFrom::Start(0))?;
        let mut buffered = BufReader::with_capacity(128 * 1024, &mut file);
        verify_dmg_cd_code_slots(
            &mut buffered,
            alt_cd,
            sig_offset,
            &mut scratch,
            &format!("alternate[{idx}]"),
        )?;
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
    let slot0_cd_blob = entries
        .iter()
        .find(|(slot, _)| *slot == CSSLOT_CODEDIRECTORY)
        .map(|(_, b)| b.as_slice())
        .unwrap_or(cd_blob);
    let cms_der = &wrapper[8..];
    let alt_cd_refs: Vec<(&crate::codesign::blobs::ParsedCodeDirectory, &[u8])> =
        alt_cds.iter().map(|(c, b)| (c, *b)).collect();
    let (trust_status, signer, timestamp, diagnostics) =
        evaluate_apple_cms_trust(cms_der, slot0_cd_blob, cd_blob, &alt_cd_refs, policy)
            .context("DMG CMS SignedData verification failed over CS_CodeDirectory")?;
    let mut report =
        make_verification_report(path, true, trust_status, signer, timestamp, diagnostics);
    if let Some(tr) = ticket_report {
        merge_cloudkit_ticket_report(&mut report, tr, policy);
    }
    Ok(report)
}

pub(crate) fn merge_cloudkit_ticket_report(
    report: &mut VerificationReport,
    ticket_report: VerificationReport,
    policy: &TrustPolicy,
) {
    if matches!(policy, TrustPolicy::X509TrustStore { .. }) {
        report.merge_subreport("cloudkit-ticket", ticket_report);
    } else {
        for diag in ticket_report.diagnostics {
            report.diagnostics.push(format!("[cloudkit-ticket] {diag}"));
        }
    }
}

fn verify_dmg_cd_code_slots<R: Read>(
    file: &mut R,
    cd: &crate::codesign::blobs::ParsedCodeDirectory,
    code_limit_u64: u64,
    scratch: &mut [u8],
    label: &str,
) -> Result<()> {
    if code_limit_u64 == 0 {
        anyhow::ensure!(
            cd.n_code_slots == 0,
            "DMG {label} CS_CodeDirectory records {} code slots for an empty codeLimit",
            cd.n_code_slots
        );
        return Ok(());
    }
    if cd.page_size_shift == 0 {
        anyhow::ensure!(
            cd.n_code_slots == 1,
            "DMG {label} unpaged CS_CodeDirectory must record exactly one code slot, found {}",
            cd.n_code_slots
        );
        let actual = stream_hash_for_type(file, code_limit_u64, cd.hash_type, scratch)?;
        anyhow::ensure!(
            cd.code_slot_hash(0) == Some(actual.as_slice()),
            "DMG {label} code slot 0 hash mismatch (DMG payload tampering detected)"
        );
        return Ok(());
    }
    let page_size = 1u64 << cd.page_size_shift;
    let expected_slots = code_limit_u64.div_ceil(page_size);
    anyhow::ensure!(
        u64::from(cd.n_code_slots) == expected_slots,
        "DMG {label} CS_CodeDirectory code slot count mismatch: expected {expected_slots}, recorded {}",
        cd.n_code_slots
    );
    let mut remaining = code_limit_u64;
    for (page_idx, recorded) in cd.code_slot_hashes().enumerate() {
        let page_len = remaining.min(page_size);
        let actual = stream_hash_for_type(file, page_len, cd.hash_type, scratch)?;
        anyhow::ensure!(
            recorded == actual.as_slice(),
            "DMG {label} code slot {page_idx} hash mismatch (DMG payload tampering detected)"
        );
        remaining -= page_len;
    }
    Ok(())
}

fn stream_hash_for_type<R: Read>(
    file: &mut R,
    remaining: u64,
    hash_type: u8,
    buf: &mut [u8],
) -> Result<Vec<u8>> {
    match hash_type {
        CS_HASHTYPE_SHA1 => {
            let mut hasher = Sha1::new();
            stream_hash_into(file, remaining, &mut hasher, buf)?;
            Ok(hasher.finalize().to_vec())
        }
        CS_HASHTYPE_SHA256 => {
            let mut hasher = Sha256::new();
            stream_hash_into(file, remaining, &mut hasher, buf)?;
            Ok(hasher.finalize().to_vec())
        }
        CS_HASHTYPE_SHA256_TRUNCATED => {
            let mut hasher = Sha256::new();
            stream_hash_into(file, remaining, &mut hasher, buf)?;
            Ok(hasher.finalize()[..20].to_vec())
        }
        CS_HASHTYPE_SHA384 => {
            let mut hasher = Sha384::new();
            stream_hash_into(file, remaining, &mut hasher, buf)?;
            Ok(hasher.finalize().to_vec())
        }
        other => bail!("Unsupported DMG CS_CodeDirectory hashType {other}"),
    }
}

/// Feeds exactly `remaining` bytes from the current file position into `hasher` using the
/// caller-provided reusable scratch buffer.
fn stream_hash_into<R: Read, D: Digest>(
    file: &mut R,
    mut remaining: u64,
    hasher: &mut D,
    buffer: &mut [u8],
) -> Result<()> {
    while remaining > 0 {
        let to_read = remaining.min(buffer.len() as u64) as usize;
        file.read_exact(&mut buffer[..to_read])?;
        hasher.update(&buffer[..to_read]);
        remaining -= to_read as u64;
    }
    Ok(())
}
