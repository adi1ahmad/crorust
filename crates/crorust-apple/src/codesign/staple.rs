use crate::codesign::blobs::{
    encode_blob_wrapper, encode_superblob, find_sha256_codedirectory, parse_superblob,
};
pub use crate::codesign::blobs::{
    CSMAGIC_BLOBWRAPPER, CSMAGIC_CODEDIRECTORY, CSMAGIC_EMBEDDED_SIGNATURE,
    CSSLOT_ALTERNATE_CODEDIRECTORIES_END, CSSLOT_ALTERNATE_CODEDIRECTORIES_START,
    CSSLOT_CODEDIRECTORY, CSSLOT_TICKETSLOT,
};
use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

/// Fixed byte length of the trailing UDIF DMG `koly` header.
pub const KOLY_SIZE: usize = 512;
/// Byte offset of `codeSignatureOffset` (`u64` BE) inside the 512-byte `koly` trailer.
pub const KOLY_SIG_OFFSET_POS: usize = 296;
/// Byte offset of `codeSignatureSize` (`u64` BE) inside the 512-byte `koly` trailer.
pub const KOLY_SIG_SIZE_POS: usize = 304;

fn parse_s8ch_cdhashes(inner: &[u8]) -> Result<Vec<[u8; 20]>> {
    anyhow::ensure!(
        inner.len() >= 16 && &inner[0..4] == b"s8ch",
        "CloudKit ticket payload does not begin with 's8ch' magic header"
    );
    let _version = u32::from_le_bytes(inner[4..8].try_into().unwrap());
    let _flags = u32::from_le_bytes(inner[8..12].try_into().unwrap());
    let count = u32::from_le_bytes(inner[12..16].try_into().unwrap()) as usize;
    let entries_len = count
        .checked_mul(20)
        .context("CloudKit s8ch hash count overflow")?;
    let expected_len = 16usize
        .checked_add(entries_len)
        .context("CloudKit s8ch payload length overflow")?;
    anyhow::ensure!(
        inner.len() == expected_len,
        "CloudKit s8ch payload length {} does not match header count {count} (expected {expected_len})",
        inner.len()
    );
    let mut hashes = Vec::with_capacity(count);
    for chunk in inner[16..].as_chunks::<20>().0 {
        hashes.push(*chunk);
    }
    Ok(hashes)
}

/// Validates that `ticket_bytes` is a well-formed DER/BER CMS `SignedData` envelope
/// returned by Apple CloudKit (`com.apple.gk.ticket-delivery`) with a valid `s8ch` payload.
pub fn validate_cloudkit_cms_ticket(ticket_bytes: &[u8]) -> Result<()> {
    let inner = extract_and_verify_cloudkit_ticket_payload(ticket_bytes)?;
    let _ = parse_s8ch_cdhashes(&inner)?;
    Ok(())
}

/// Validates a CloudKit CMS notarization ticket and asserts that the artifact's 20-byte
/// `CS_CodeDirectory` CDHash is present in the encapsulated `s8ch` ticket payload.
pub fn validate_cloudkit_cms_ticket_for_cdhash(
    ticket_bytes: &[u8],
    expected_cdhash_20: &[u8; 20],
) -> Result<()> {
    let inner = extract_and_verify_cloudkit_ticket_payload(ticket_bytes)?;
    let hashes = parse_s8ch_cdhashes(&inner)?;
    anyhow::ensure!(
        hashes.iter().any(|h| h == expected_cdhash_20),
        "CloudKit s8ch ticket payload does not contain artifact 20-byte CDHash"
    );
    Ok(())
}

/// Validates a CloudKit CMS notarization ticket against an optional set of expected 20-byte
/// CDHashes (all must be present) and evaluates signer authenticity under `policy` (`ADR-0003`).
pub(crate) fn validate_cloudkit_cms_ticket_with_policy_multi(
    ticket_bytes: &[u8],
    expected_cdhashes_20: &[[u8; 20]],
    policy: &crorust_common::crypto::trust::TrustPolicy,
) -> Result<crorust_common::crypto::trust::VerificationReport> {
    use crorust_common::crypto::cms::verify_cms_signed_data_detailed;
    use crorust_common::crypto::pki::parse_x509_certificate_summaries;
    use crorust_common::crypto::trust::{
        evaluate_x509_trust_policy, TrustPolicy, VerificationReport, VerifiedSigner,
    };

    anyhow::ensure!(
        ticket_bytes.first() == Some(&0x30),
        "CloudKit ticket must begin with ASN.1 DER/BER SEQUENCE (0x30)"
    );
    let inner = crorust_common::crypto::cms::extract_cms_ber_encapsulated_content(ticket_bytes)
        .context("CloudKit ticket is not a valid CMS SignedData envelope")?;
    let hashes = parse_s8ch_cdhashes(&inner)?;
    for expected in expected_cdhashes_20 {
        anyhow::ensure!(
            hashes.iter().any(|h| h == expected),
            "CloudKit stapled ticket does not cover Mach-O slice CDHash {}",
            hex::encode(expected)
        );
    }

    let cms_signer = verify_cms_signed_data_detailed(ticket_bytes, None, false)
        .context("CloudKit CMS ticket signature verification failed")?;
    let fp = hex::encode(Sha256::digest(&cms_signer.cert_der));
    let key_algorithm = parse_x509_certificate_summaries(&cms_signer.cert_der)
        .ok()
        .and_then(|mut s| s.pop())
        .map(|s| s.key_algorithm)
        .unwrap_or_else(|| "unknown".to_string());
    let intermediates: Vec<Vec<u8>> = cms_signer
        .chain_der
        .iter()
        .filter(|c| c.as_slice() != cms_signer.cert_der.as_slice())
        .cloned()
        .collect();
    let effective_check_time = match policy {
        TrustPolicy::X509TrustStore { check_time, .. } => *check_time,
        _ => None,
    };
    let mut diagnostics = Vec::new();
    let trust_status = evaluate_x509_trust_policy(
        &cms_signer.cert_der,
        &intermediates,
        policy,
        None,
        effective_check_time,
        false,
        true,
        &mut diagnostics,
    );

    Ok(VerificationReport::new(
        std::path::PathBuf::new(),
        true,
        trust_status,
        Some(VerifiedSigner::new(
            cms_signer.subject_dn,
            fp,
            key_algorithm,
        )),
        None,
    )
    .with_diagnostics(diagnostics))
}

/// Validates a CloudKit CMS notarization ticket against an optional 20-byte CDHash and
/// evaluates signer authenticity under `policy` (`ADR-0003`).
pub fn validate_cloudkit_cms_ticket_with_policy(
    ticket_bytes: &[u8],
    expected_cdhash_20: Option<&[u8; 20]>,
    policy: &crorust_common::crypto::trust::TrustPolicy,
) -> Result<crorust_common::crypto::trust::VerificationReport> {
    let slice: Vec<[u8; 20]> = expected_cdhash_20.copied().into_iter().collect();
    validate_cloudkit_cms_ticket_with_policy_multi(ticket_bytes, &slice, policy)
}

fn extract_and_verify_cloudkit_ticket_payload(ticket_bytes: &[u8]) -> Result<Vec<u8>> {
    anyhow::ensure!(
        ticket_bytes.first() == Some(&0x30),
        "CloudKit ticket must begin with ASN.1 DER/BER SEQUENCE (0x30)"
    );
    let inner = crorust_common::crypto::cms::extract_cms_ber_encapsulated_content(ticket_bytes)
        .context("CloudKit ticket is not a valid CMS SignedData envelope")?;
    anyhow::ensure!(
        !inner.is_empty(),
        "CloudKit CMS ticket encapsulated content is empty"
    );
    crorust_common::crypto::cms::verify_cms_signed_data(ticket_bytes, None)
        .context("CloudKit CMS ticket signature verification failed")?;
    Ok(inner)
}

/// Staples a validated CloudKit notarization ticket to a macOS `.app` bundle at
/// `<app_dir>/Contents/CodeResources` using an atomic file replacement.
/// For Universal binaries, every architecture slice's CDHash must appear in the ticket.
pub fn staple_ticket_to_app(app_dir: &Path, ticket_bytes: &[u8]) -> Result<()> {
    anyhow::ensure!(
        app_dir.is_dir(),
        "Expected .app bundle directory at {}",
        app_dir.display()
    );
    let expected_cdhashes = extract_all_cdhashes_20(app_dir)?;
    anyhow::ensure!(
        !expected_cdhashes.is_empty(),
        "No SHA-256 CS_CodeDirectory CDHash found in {}",
        app_dir.display()
    );
    let inner = extract_and_verify_cloudkit_ticket_payload(ticket_bytes)?;
    let ticket_hashes = parse_s8ch_cdhashes(&inner)?;
    for expected in &expected_cdhashes {
        anyhow::ensure!(
            ticket_hashes.iter().any(|h| h == expected),
            "CloudKit s8ch ticket payload does not contain slice 20-byte CDHash {}",
            hex::encode(expected)
        );
    }

    let contents_dir = app_dir.join("Contents");
    let contents_meta = std::fs::symlink_metadata(&contents_dir).with_context(|| {
        format!(
            "macOS .app bundle is missing Contents directory: {}",
            contents_dir.display()
        )
    })?;
    anyhow::ensure!(
        !contents_meta.file_type().is_symlink() && contents_meta.is_dir(),
        "macOS .app bundle Contents must be a regular directory (not a symlink): {}",
        contents_dir.display()
    );

    let dest = contents_dir.join("CodeResources");
    if let Ok(dest_meta) = std::fs::symlink_metadata(&dest) {
        anyhow::ensure!(
            !dest_meta.file_type().is_symlink(),
            "macOS .app bundle Contents/CodeResources must not be a symlink: {}",
            dest.display()
        );
    }
    let tmp = crorust_common::unique_temp_path(&contents_dir, ".CodeResources.tmp");
    let mut guard = crorust_common::TempPathGuard::new(tmp.clone());

    std::fs::write(&tmp, ticket_bytes).with_context(|| {
        format!(
            "Failed writing temporary stapled ticket to {}",
            tmp.display()
        )
    })?;
    crorust_common::atomic_replace_file(&tmp, &dest).with_context(|| {
        format!(
            "Failed atomically stapling notarization ticket to {}",
            dest.display()
        )
    })?;
    guard.disarm();

    tracing::info!(path = %dest.display(), "Stapled notarization ticket to .app bundle");
    Ok(())
}

/// Staples a validated CloudKit notarization ticket into a signed UDIF `.dmg`
/// by inserting or replacing `CSSLOT_TICKETSLOT` (`0x0001_0002`) in the embedded
/// `CS_SuperBlob` and updating the 512-byte `koly` trailer via atomic replacement.
pub fn staple_ticket_to_dmg(dmg_path: &Path, ticket_bytes: &[u8]) -> Result<()> {
    let mut file = File::open(dmg_path)
        .with_context(|| format!("Failed opening DMG for stapling: {}", dmg_path.display()))?;
    let metadata = file.metadata()?;
    let file_len = metadata.len();
    let perms = metadata.permissions();

    anyhow::ensure!(
        file_len >= KOLY_SIZE as u64,
        "DMG file is smaller than 512-byte koly trailer: {}",
        dmg_path.display()
    );

    let (mut koly, sig_offset, superblob_bytes) =
        read_dmg_signature_region(&mut file, file_len, dmg_path)?;

    let mut entries = parse_superblob(&superblob_bytes)?;
    let cd_blob = find_sha256_codedirectory(&entries)
        .context("DMG CS_SuperBlob is missing SHA-256 CS_CodeDirectory")?;
    let cdhash_full = Sha256::digest(cd_blob);
    let mut expected_cdhash = [0u8; 20];
    expected_cdhash.copy_from_slice(&cdhash_full[..20]);
    validate_cloudkit_cms_ticket_for_cdhash(ticket_bytes, &expected_cdhash)?;
    // Strip any pre-existing ticket slot so re-stapling is idempotent.
    entries.retain(|(slot, _)| *slot != CSSLOT_TICKETSLOT);

    let ticket_wrapper = encode_blob_wrapper(ticket_bytes)
        .context("CloudKit ticket exceeds u32 CS_BlobWrapper length")?;
    entries.push((CSSLOT_TICKETSLOT, ticket_wrapper));
    let updated_superblob = encode_superblob(entries)?;

    let new_sig_size = updated_superblob.len() as u64;
    koly[KOLY_SIG_SIZE_POS..KOLY_SIG_SIZE_POS + 8].copy_from_slice(&new_sig_size.to_be_bytes());

    let parent = dmg_path.parent().unwrap_or_else(|| Path::new("."));
    let tmp = crorust_common::unique_temp_path(parent, ".dmg-staple.tmp");
    let mut guard = crorust_common::TempPathGuard::new(tmp.clone());

    file.seek(SeekFrom::Start(0))?;
    {
        let tmp_file = File::create(&tmp).with_context(|| {
            format!("Failed creating temporary stapled DMG at {}", tmp.display())
        })?;
        let mut writer = BufWriter::new(tmp_file);
        let mut prefix = (&mut file).take(sig_offset);
        let copied = std::io::copy(&mut prefix, &mut writer).with_context(|| {
            format!("Failed streaming DMG payload prefix into {}", tmp.display())
        })?;
        anyhow::ensure!(
            copied == sig_offset,
            "Short read while copying DMG payload prefix ({copied} of {sig_offset} bytes)"
        );
        writer.write_all(&updated_superblob)?;
        writer.write_all(&koly)?;
        writer.flush()?;
        writer.into_inner()?.sync_all()?;
    }
    std::fs::set_permissions(&tmp, perms)
        .with_context(|| format!("Failed setting permissions on {}", tmp.display()))?;
    // Release the source DMG handle before atomic replacement so Windows does not
    // reject renaming over an open file.
    drop(file);

    crorust_common::atomic_replace_file(&tmp, dmg_path).with_context(|| {
        format!(
            "Failed atomically replacing stapled DMG at {}",
            dmg_path.display()
        )
    })?;
    guard.disarm();

    tracing::info!(
        path = %dmg_path.display(),
        ticket_bytes = ticket_bytes.len(),
        "Stapled notarization ticket into DMG CSSLOT_TICKETSLOT"
    );
    Ok(())
}

/// Extracts the 20-byte truncated SHA-256 CDHash of **every** architecture slice in a signed
/// macOS `.app` bundle, `.dmg` disk image, or thin/Universal Mach-O binary.
pub fn extract_all_cdhashes_20(artifact_path: &Path) -> Result<Vec<[u8; 20]>> {
    let superblobs = if artifact_path.is_dir() {
        let exe_path = resolve_bundle_main_executable(artifact_path)?;
        crate::codesign::macho::extract_all_superblobs_from_macho_file(&exe_path).with_context(
            || {
                format!(
                    "Failed extracting superblobs from main bundle executable: {}",
                    exe_path.display()
                )
            },
        )?
    } else {
        extract_all_superblobs_from_file(artifact_path)?
    };

    let mut out = Vec::with_capacity(superblobs.len());
    for (idx, sb) in superblobs.iter().enumerate() {
        let entries = parse_superblob(sb)?;
        let cd_blob = find_sha256_codedirectory(&entries).with_context(|| {
            format!(
                "No SHA-256 CS_CodeDirectory found in {} (slice {idx})",
                artifact_path.display()
            )
        })?;
        let digest = Sha256::digest(cd_blob);
        let mut cdhash = [0u8; 20];
        cdhash.copy_from_slice(&digest[..20]);
        out.push(cdhash);
    }
    Ok(out)
}

/// Extracts the 20-byte truncated SHA-256 CDHash (as 40 lowercase hex characters)
/// from a signed macOS `.app` bundle, `.dmg` disk image, or Mach-O binary.
/// Used to query Apple CloudKit at `2/2/<cdhash_20_hex>`.
pub fn extract_cdhash_20_hex(artifact_path: &Path) -> Result<String> {
    let superblob = if artifact_path.is_dir() {
        let exe_path = resolve_bundle_main_executable(artifact_path)?;
        crate::codesign::extract_superblob_from_macho_file(&exe_path).with_context(|| {
            format!(
                "Failed extracting superblob from main bundle executable: {}",
                exe_path.display()
            )
        })?
    } else {
        extract_superblob_from_file(artifact_path)?
    };

    let entries = parse_superblob(&superblob)?;
    let cd_blob = find_sha256_codedirectory(&entries).with_context(|| {
        format!(
            "No SHA-256 CS_CodeDirectory found in {}",
            artifact_path.display()
        )
    })?;

    let digest = Sha256::digest(cd_blob);
    Ok(hex::encode(&digest[..20]))
}

fn read_dmg_signature_region(
    file: &mut File,
    file_len: u64,
    path: &Path,
) -> Result<([u8; KOLY_SIZE], u64, Vec<u8>)> {
    let mut koly = [0u8; KOLY_SIZE];
    file.seek(SeekFrom::End(-(KOLY_SIZE as i64)))?;
    file.read_exact(&mut koly)?;
    let parsed_koly = crate::dmg::ParsedKolyTrailer::from_bytes(koly, file_len)?;
    let sig_offset = parsed_koly.sig_offset;
    let sig_size = parsed_koly.sig_size;
    anyhow::ensure!(
        sig_offset > 0 && sig_size >= 12,
        "DMG does not contain an embedded code signature: {}",
        path.display()
    );

    let sig_size_usize = usize::try_from(sig_size)
        .context("DMG code signature size exceeds platform address space")?;
    let mut superblob_bytes = vec![0u8; sig_size_usize];
    file.seek(SeekFrom::Start(sig_offset))?;
    file.read_exact(&mut superblob_bytes)?;
    Ok((parsed_koly.raw, sig_offset, superblob_bytes))
}

fn resolve_bundle_main_executable(app_dir: &Path) -> Result<std::path::PathBuf> {
    let canonical_bundle = crorust_common::ContainedRoot::from_canonical_path(
        dunce::canonicalize(app_dir).with_context(|| {
            format!(
                "Failed canonicalizing Apple bundle root {}",
                app_dir.display()
            )
        })?,
    );
    let (resource_root, plist_path, is_macos, is_versioned_framework) =
        crate::codesign::bundle::resolve_bundle_root(app_dir)?;
    if is_macos {
        crate::codesign::bundle::ensure_not_symlink(&resource_root, "Contents directory")?;
    }
    let canonical_resource_root = crorust_common::ContainedRoot::from_canonical_path(
        dunce::canonicalize(&resource_root).with_context(|| {
            format!(
                "Failed canonicalizing Apple bundle resource root {}",
                resource_root.display()
            )
        })?,
    );
    anyhow::ensure!(
        canonical_bundle.contains(canonical_resource_root.as_path()),
        "Apple bundle resource root `{}` escapes bundle root `{}`",
        canonical_resource_root.as_path().display(),
        canonical_bundle.as_path().display()
    );
    if let Some(plist_parent) = plist_path.parent() {
        crorust_common::boundary_archive::ensure_no_symlink_ancestors(&resource_root, plist_parent)
            .with_context(|| {
                format!(
                    "Apple bundle Info.plist has a symlink ancestor: {}",
                    plist_path.display()
                )
            })?;
    }
    let plist_meta = std::fs::symlink_metadata(&plist_path)
        .with_context(|| format!("Failed inspecting Info.plist at {}", plist_path.display()))?;
    anyhow::ensure!(
        !plist_meta.file_type().is_symlink() && plist_meta.is_file(),
        "Apple bundle Info.plist must not be a symlink: {}",
        plist_path.display()
    );
    let canonical_plist = dunce::canonicalize(&plist_path).with_context(|| {
        format!(
            "Failed canonicalizing Info.plist at {}",
            plist_path.display()
        )
    })?;
    anyhow::ensure!(
        canonical_resource_root.contains(&canonical_plist),
        "Apple bundle Info.plist `{}` escapes resource root `{}`",
        canonical_plist.display(),
        canonical_resource_root.as_path().display()
    );

    let bytes = crate::codesign::bundle::read_file_bounded(
        &plist_path,
        crate::plist::property_list::MAX_PLIST_BYTES,
    )
    .with_context(|| format!("Failed reading Info.plist at {}", plist_path.display()))?;
    let val: plist::Value = plist::from_bytes(&bytes)
        .with_context(|| format!("Failed parsing Info.plist at {}", plist_path.display()))?;
    let exe_name = val
        .as_dictionary()
        .and_then(|d| d.get("CFBundleExecutable"))
        .and_then(|v| v.as_string())
        .filter(|s| !s.is_empty())
        .context("CFBundleExecutable missing from Info.plist")?;
    crate::codesign::bundle::validate_bundle_executable_name(exe_name)?;

    let exe_path = if is_macos {
        resource_root.join("MacOS").join(exe_name)
    } else {
        resource_root.join(exe_name)
    };
    crorust_common::boundary_archive::ensure_no_symlink_ancestors(&resource_root, &exe_path)
        .with_context(|| {
            format!(
                "Bundle executable has a symlink ancestor: {}",
                exe_path.display()
            )
        })?;
    let meta = std::fs::symlink_metadata(&exe_path)
        .with_context(|| format!("Bundle executable not found at {}", exe_path.display()))?;
    anyhow::ensure!(
        !meta.file_type().is_symlink() && meta.is_file(),
        "Bundle executable must be a regular file (not a symlink) at {}",
        exe_path.display()
    );
    let canonical_exe = dunce::canonicalize(&exe_path).with_context(|| {
        format!(
            "Failed canonicalizing bundle executable at {}",
            exe_path.display()
        )
    })?;
    anyhow::ensure!(
        canonical_resource_root.contains(&canonical_exe),
        "Bundle executable `{}` escapes resource root `{}`",
        canonical_exe.display(),
        canonical_resource_root.as_path().display()
    );
    let _ = is_versioned_framework;
    Ok(exe_path)
}

fn extract_all_superblobs_from_file(path: &Path) -> Result<Vec<Vec<u8>>> {
    let mut file =
        File::open(path).with_context(|| format!("Failed opening artifact: {}", path.display()))?;
    let file_len = file.metadata()?.len();

    if file_len >= KOLY_SIZE as u64 {
        let mut magic = [0u8; 4];
        file.seek(SeekFrom::End(-(KOLY_SIZE as i64)))?;
        file.read_exact(&mut magic)?;
        if &magic == b"koly" {
            let (_, _, sb) = read_dmg_signature_region(&mut file, file_len, path)?;
            return Ok(vec![sb]);
        }
    }

    crate::codesign::macho::extract_all_superblobs_from_macho_file(path)
}

fn extract_superblob_from_file(path: &Path) -> Result<Vec<u8>> {
    let mut file =
        File::open(path).with_context(|| format!("Failed opening artifact: {}", path.display()))?;
    let file_len = file.metadata()?.len();

    if file_len >= KOLY_SIZE as u64 {
        let mut magic = [0u8; 4];
        file.seek(SeekFrom::End(-(KOLY_SIZE as i64)))?;
        file.read_exact(&mut magic)?;
        if &magic == b"koly" {
            let (_, _, sb) = read_dmg_signature_region(&mut file, file_len, path)?;
            return Ok(sb);
        }
    }

    crate::codesign::extract_superblob_from_macho_file(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codesign::blobs::CS_HASHTYPE_SHA256;
    use crorust_common::crypto::cms::{CmsContentMode, CmsSignedDataBuilder, RsaCmsSigOidMode};
    use crorust_common::{IdentityKeypair, SigningKeyAlgorithm};

    const OID_DATA: &[u32] = &[1, 2, 840, 113549, 1, 7, 1];

    fn make_s8ch_payload(cdhashes: &[[u8; 20]]) -> Vec<u8> {
        let mut out = Vec::with_capacity(16 + cdhashes.len() * 20);
        out.extend_from_slice(b"s8ch");
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(cdhashes.len() as u32).to_le_bytes());
        for h in cdhashes {
            out.extend_from_slice(h);
        }
        out
    }

    fn make_mock_cloudkit_cms_ticket(payload: &[u8]) -> Vec<u8> {
        let signer = IdentityKeypair::debug_identity();
        CmsSignedDataBuilder {
            signer,
            algorithm: SigningKeyAlgorithm::RsaPkcs1v15Sha256,
            content_type_oid: OID_DATA,
            content_mode: CmsContentMode::AttachedRfc5652OctetString { data: payload },
            rsa_oid_mode: RsaCmsSigOidMode::Sha256WithRsa,
            timestamp_attr_oid: None,
        }
        .build_der(None)
        .expect("build mock CloudKit CMS ticket")
    }

    fn make_mock_codedirectory_sha256() -> Vec<u8> {
        // Minimal 44-byte CS_CodeDirectory with hashSize = 32 (offset 36),
        // hashType = 2 / SHA-256 (offset 37), pageSize = 12 (offset 39).
        let mut cd = vec![0u8; 44];
        cd[0..4].copy_from_slice(&CSMAGIC_CODEDIRECTORY.to_be_bytes());
        cd[4..8].copy_from_slice(&44u32.to_be_bytes());
        cd[8..12].copy_from_slice(&0x0002_0400u32.to_be_bytes());
        cd[36] = 32; // hashSize
        cd[37] = CS_HASHTYPE_SHA256; // hashType
        cd[39] = 12; // pageSize (4 KiB)
        cd
    }

    fn write_synthetic_signed_dmg(
        dmg_path: &Path,
        sig_offset: u64,
        superblob: &[u8],
    ) -> Result<()> {
        let mut dmg = vec![0xAAu8; sig_offset as usize];
        dmg.extend_from_slice(superblob);

        let mut koly = [0u8; KOLY_SIZE];
        koly[0..4].copy_from_slice(b"koly");
        koly[4..8].copy_from_slice(&4u32.to_be_bytes());
        koly[8..12].copy_from_slice(&(KOLY_SIZE as u32).to_be_bytes());
        koly[KOLY_SIG_OFFSET_POS..KOLY_SIG_OFFSET_POS + 8]
            .copy_from_slice(&sig_offset.to_be_bytes());
        koly[KOLY_SIG_SIZE_POS..KOLY_SIG_SIZE_POS + 8]
            .copy_from_slice(&(superblob.len() as u64).to_be_bytes());
        dmg.extend_from_slice(&koly);
        std::fs::write(dmg_path, &dmg)?;
        Ok(())
    }

    #[test]
    fn test_validate_cloudkit_cms_ticket_accepts_cms_and_rejects_raw_s8ch() {
        let cdhash = [0x42u8; 20];
        let valid_ticket = make_mock_cloudkit_cms_ticket(&make_s8ch_payload(&[cdhash]));
        validate_cloudkit_cms_ticket(&valid_ticket).expect("valid CMS ticket must pass");

        // Raw non-CMS payload (missing 0x30 SEQUENCE envelope) must fail.
        assert!(validate_cloudkit_cms_ticket(b"s8ch-raw-unwrapped").is_err());
        assert!(validate_cloudkit_cms_ticket(&[]).is_err());

        // Detached CMS with no encapsulated content must fail.
        let detached = CmsSignedDataBuilder {
            signer: IdentityKeypair::debug_identity(),
            algorithm: SigningKeyAlgorithm::RsaPkcs1v15Sha256,
            content_type_oid: OID_DATA,
            content_mode: CmsContentMode::Detached {
                external_data: b"abc",
            },
            rsa_oid_mode: RsaCmsSigOidMode::Sha256WithRsa,
            timestamp_attr_oid: None,
        }
        .build_der(None)
        .unwrap();
        assert!(validate_cloudkit_cms_ticket(&detached).is_err());

        // Ticket with matching 20-byte CDHash passes validate_cloudkit_cms_ticket_for_cdhash,
        // while a mismatched CDHash or tampered CMS byte fails.
        validate_cloudkit_cms_ticket_for_cdhash(&valid_ticket, &cdhash)
            .expect("ticket containing matching 20-byte CDHash must pass");
        assert!(
            validate_cloudkit_cms_ticket_for_cdhash(&valid_ticket, &[0x99u8; 20]).is_err(),
            "mismatched CDHash must fail"
        );
        let mut tampered = valid_ticket.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        assert!(
            validate_cloudkit_cms_ticket(&tampered).is_err(),
            "tampered CMS signature must fail"
        );
    }

    #[test]
    fn test_staple_ticket_to_app_writes_contents_coderesources() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let app_dir = tmp.path().join("Demo.app");
        let macos_dir = app_dir.join("Contents").join("MacOS");
        std::fs::create_dir_all(&macos_dir)?;

        let plist = crate::plist::DarwinPropertyList::new_macos_app(
            "com.example.demo",
            "Demo",
            "demo_bin",
            "1.0.0",
        );
        plist.write_to_file(&app_dir.join("Contents/Info.plist"))?;

        let cd = make_mock_codedirectory_sha256();
        let cdhash: [u8; 20] = Sha256::digest(&cd)[..20].try_into().unwrap();
        let sb = encode_superblob(vec![(CSSLOT_CODEDIRECTORY, cd)])?;
        let dataoff: u32 = 64;
        let mut macho = vec![0u8; dataoff as usize + sb.len()];
        macho[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
        macho[16..20].copy_from_slice(&1u32.to_le_bytes());
        macho[20..24].copy_from_slice(&16u32.to_le_bytes());
        macho[32..36].copy_from_slice(&0x1du32.to_le_bytes());
        macho[36..40].copy_from_slice(&16u32.to_le_bytes());
        macho[40..44].copy_from_slice(&dataoff.to_le_bytes());
        macho[44..48].copy_from_slice(&(sb.len() as u32).to_le_bytes());
        macho[dataoff as usize..].copy_from_slice(&sb);
        std::fs::write(macos_dir.join("demo_bin"), &macho)?;

        let ticket = make_mock_cloudkit_cms_ticket(&make_s8ch_payload(&[cdhash]));
        staple_ticket_to_app(&app_dir, &ticket)?;

        let written = std::fs::read(app_dir.join("Contents/CodeResources"))?;
        assert_eq!(written, ticket);
        Ok(())
    }

    #[test]
    fn test_staple_ticket_to_dmg_and_extract_cdhash_roundtrip_and_idempotency() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let dmg_path = tmp.path().join("Demo.dmg");

        let cd = make_mock_codedirectory_sha256();
        let cdhash: [u8; 20] = Sha256::digest(&cd)[..20].try_into().unwrap();
        let expected_cdhash = hex::encode(cdhash);
        let initial_sb = encode_superblob(vec![(CSSLOT_CODEDIRECTORY, cd)])?;

        let sig_offset = 1024u64;
        write_synthetic_signed_dmg(&dmg_path, sig_offset, &initial_sb)?;

        assert_eq!(extract_cdhash_20_hex(&dmg_path)?, expected_cdhash);

        let hashes_many: Vec<[u8; 20]> = std::iter::repeat_n(cdhash, 25).collect();
        let ticket1 = make_mock_cloudkit_cms_ticket(&make_s8ch_payload(&hashes_many));
        staple_ticket_to_dmg(&dmg_path, &ticket1)?;

        // Verify ticket slot is present and CDHash is unchanged.
        assert_eq!(extract_cdhash_20_hex(&dmg_path)?, expected_cdhash);
        let sb_after_1 = extract_superblob_from_file(&dmg_path)?;
        let entries_1 = parse_superblob(&sb_after_1)?;
        let ticket_slots_1: Vec<_> = entries_1
            .iter()
            .filter(|(s, _)| *s == CSSLOT_TICKETSLOT)
            .collect();
        assert_eq!(ticket_slots_1.len(), 1);
        assert_eq!(&ticket_slots_1[0].1[8..], ticket1.as_slice());

        // Re-stapling a SHORTER ticket replaces the slot atomically with exact length
        // (no stale trailing bytes left past the new koly trailer).
        let ticket2 = make_mock_cloudkit_cms_ticket(&make_s8ch_payload(&[cdhash]));
        staple_ticket_to_dmg(&dmg_path, &ticket2)?;
        let sb_after_2 = extract_superblob_from_file(&dmg_path)?;
        let entries_2 = parse_superblob(&sb_after_2)?;
        let ticket_slots_2: Vec<_> = entries_2
            .iter()
            .filter(|(s, _)| *s == CSSLOT_TICKETSLOT)
            .collect();
        assert_eq!(ticket_slots_2.len(), 1);
        assert_eq!(&ticket_slots_2[0].1[8..], ticket2.as_slice());
        let expected_len = sig_offset + sb_after_2.len() as u64 + KOLY_SIZE as u64;
        assert_eq!(std::fs::metadata(&dmg_path)?.len(), expected_len);

        Ok(())
    }

    #[test]
    fn test_staple_dmg_rejects_oversized_superblob_without_oom() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let dmg_path = tmp.path().join("Oversized.dmg");

        let mut dmg = vec![0u8; 2048];
        let mut koly = [0u8; KOLY_SIZE];
        koly[0..4].copy_from_slice(b"koly");
        koly[4..8].copy_from_slice(&4u32.to_be_bytes());
        koly[8..12].copy_from_slice(&(KOLY_SIZE as u32).to_be_bytes());
        koly[KOLY_SIG_OFFSET_POS..KOLY_SIG_OFFSET_POS + 8].copy_from_slice(&16u64.to_be_bytes());
        koly[KOLY_SIG_SIZE_POS..KOLY_SIG_SIZE_POS + 8]
            .copy_from_slice(&(crate::dmg::MAX_DMG_SUPERBLOB_SIZE + 1).to_be_bytes());
        dmg.extend_from_slice(&koly);
        std::fs::write(&dmg_path, &dmg)?;

        let ticket = make_mock_cloudkit_cms_ticket(b"s8ch-test");
        let err = staple_ticket_to_dmg(&dmg_path, &ticket)
            .expect_err("oversized koly sig_size must be rejected");
        assert!(err.to_string().contains("64 MiB"));
        assert!(extract_cdhash_20_hex(&dmg_path).is_err());
        Ok(())
    }

    #[test]
    fn test_extract_cdhash_supports_big_endian_macho64() -> Result<()> {
        // Minimal big-endian MH_CIGAM_64 (0xfeedfacf written big-endian) with a single
        // LC_CODE_SIGNATURE pointing to a valid CS_SuperBlob.
        let cd = make_mock_codedirectory_sha256();
        let expected_cdhash = hex::encode(&Sha256::digest(&cd)[..20]);
        let sb = encode_superblob(vec![(CSSLOT_CODEDIRECTORY, cd)])?;

        let dataoff: u32 = 64;
        let mut macho = vec![0u8; dataoff as usize + sb.len()];
        macho[0..4].copy_from_slice(&0xfeed_facfu32.to_be_bytes()); // MH_MAGIC_64 in BE
        macho[16..20].copy_from_slice(&1u32.to_be_bytes()); // ncmds = 1
        macho[20..24].copy_from_slice(&16u32.to_be_bytes()); // sizeofcmds = 16
        macho[32..36].copy_from_slice(&0x1du32.to_be_bytes()); // LC_CODE_SIGNATURE
        macho[36..40].copy_from_slice(&16u32.to_be_bytes()); // cmdsize = 16
        macho[40..44].copy_from_slice(&dataoff.to_be_bytes());
        macho[44..48].copy_from_slice(&(sb.len() as u32).to_be_bytes());
        macho[dataoff as usize..].copy_from_slice(&sb);

        let tmp = tempfile::tempdir()?;
        let bin_path = tmp.path().join("be_macho");
        std::fs::write(&bin_path, &macho)?;
        assert_eq!(extract_cdhash_20_hex(&bin_path)?, expected_cdhash);
        Ok(())
    }
}
