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

pub const KOLY_SIZE: usize = 512;
pub const KOLY_SIG_OFFSET_POS: usize = 296;
pub const KOLY_SIG_SIZE_POS: usize = 304;

/// Upper bound on embedded DMG `CS_SuperBlob` size (64 MiB) to prevent OOM DoS
/// from malformed `koly` trailers.
const MAX_DMG_SUPERBLOB_SIZE: u64 = 64 * 1024 * 1024;

/// Validates that `ticket_bytes` is a well-formed DER/BER CMS `SignedData` envelope
/// returned by Apple CloudKit (`com.apple.gk.ticket-delivery`) with non-empty
/// encapsulated ticket content.
pub fn validate_cloudkit_cms_ticket(ticket_bytes: &[u8]) -> Result<()> {
    let _ = extract_and_verify_cloudkit_ticket_payload(ticket_bytes)?;
    Ok(())
}

/// Validates a CloudKit CMS notarization ticket and asserts that the artifact's 20-byte
/// `CS_CodeDirectory` CDHash is present in the encapsulated `s8ch` ticket payload.
pub fn validate_cloudkit_cms_ticket_for_cdhash(
    ticket_bytes: &[u8],
    expected_cdhash_20: &[u8; 20],
) -> Result<()> {
    let inner = extract_and_verify_cloudkit_ticket_payload(ticket_bytes)?;
    anyhow::ensure!(
        inner
            .windows(20)
            .any(|w| w == expected_cdhash_20.as_slice()),
        "CloudKit s8ch ticket payload does not contain artifact 20-byte CDHash"
    );
    Ok(())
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
pub fn staple_ticket_to_app(app_dir: &Path, ticket_bytes: &[u8]) -> Result<()> {
    validate_cloudkit_cms_ticket(ticket_bytes)?;
    anyhow::ensure!(
        app_dir.is_dir(),
        "Expected .app bundle directory at {}",
        app_dir.display()
    );

    let contents_dir = app_dir.join("Contents");
    anyhow::ensure!(
        contents_dir.is_dir(),
        "macOS .app bundle is missing Contents directory: {}",
        contents_dir.display()
    );

    let dest = contents_dir.join("CodeResources");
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
    validate_cloudkit_cms_ticket(ticket_bytes)?;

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
    let _ = std::fs::set_permissions(&tmp, perms);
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
    validate_koly_trailer(&koly)?;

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
    anyhow::ensure!(
        sig_offset > 0 && sig_size >= 12,
        "DMG does not contain an embedded code signature: {}",
        path.display()
    );
    anyhow::ensure!(
        sig_size <= MAX_DMG_SUPERBLOB_SIZE,
        "DMG code signature size ({sig_size} bytes) exceeds 64 MiB safety limit: {}",
        path.display()
    );
    let sig_end = sig_offset
        .checked_add(sig_size)
        .context("DMG code signature offset + size overflow")?;
    anyhow::ensure!(
        sig_end <= file_len - KOLY_SIZE as u64,
        "DMG code signature region ({sig_offset}..{sig_end}) overlaps koly trailer"
    );

    let sig_size_usize = usize::try_from(sig_size)
        .context("DMG code signature size exceeds platform address space")?;
    let mut superblob_bytes = vec![0u8; sig_size_usize];
    file.seek(SeekFrom::Start(sig_offset))?;
    file.read_exact(&mut superblob_bytes)?;
    Ok((koly, sig_offset, superblob_bytes))
}

fn validate_koly_trailer(koly: &[u8; KOLY_SIZE]) -> Result<()> {
    anyhow::ensure!(
        &koly[0..4] == b"koly",
        "Invalid DMG trailer: expected 'koly' magic"
    );
    let version = u32::from_be_bytes(koly[4..8].try_into().unwrap());
    let header_size = u32::from_be_bytes(koly[8..12].try_into().unwrap());
    anyhow::ensure!(
        version == 4 && header_size == KOLY_SIZE as u32,
        "Unsupported DMG koly header (version={version}, header_size={header_size})"
    );
    Ok(())
}

fn resolve_bundle_main_executable(app_dir: &Path) -> Result<std::path::PathBuf> {
    let macos_plist = app_dir.join("Contents").join("Info.plist");
    let (plist_path, is_macos) = if macos_plist.is_file() {
        (macos_plist, true)
    } else {
        (app_dir.join("Info.plist"), false)
    };

    let bytes = std::fs::read(&plist_path)
        .with_context(|| format!("Failed reading Info.plist at {}", plist_path.display()))?;
    let val: plist::Value = plist::from_bytes(&bytes)
        .with_context(|| format!("Failed parsing Info.plist at {}", plist_path.display()))?;
    let exe_name = val
        .as_dictionary()
        .and_then(|d| d.get("CFBundleExecutable"))
        .and_then(|v| v.as_string())
        .filter(|s| !s.is_empty())
        .context("CFBundleExecutable missing from Info.plist")?;

    let exe_path = if is_macos {
        app_dir.join("Contents").join("MacOS").join(exe_name)
    } else {
        app_dir.join(exe_name)
    };
    anyhow::ensure!(
        exe_path.is_file(),
        "Bundle executable not found at {}",
        exe_path.display()
    );
    Ok(exe_path)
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

    fn make_mock_cloudkit_cms_ticket(payload: &[u8]) -> Vec<u8> {
        let signer = IdentityKeypair::debug_identity();
        CmsSignedDataBuilder {
            signer,
            algorithm: SigningKeyAlgorithm::RsaPkcs1v15Sha256,
            content_type_oid: OID_DATA,
            content_mode: CmsContentMode::AttachedRfc5652OctetString { data: payload },
            rsa_oid_mode: RsaCmsSigOidMode::Sha256WithRsa,
            extra_signed_attrs: Vec::new(),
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
        let valid_ticket = make_mock_cloudkit_cms_ticket(b"s8ch-mock-notarization-ticket");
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
            extra_signed_attrs: Vec::new(),
            timestamp_attr_oid: None,
        }
        .build_der(None)
        .unwrap();
        assert!(validate_cloudkit_cms_ticket(&detached).is_err());

        // Ticket with matching 20-byte CDHash passes validate_cloudkit_cms_ticket_for_cdhash,
        // while a mismatched CDHash or tampered CMS byte fails.
        let cdhash = [0x42u8; 20];
        let mut s8ch_payload = b"s8ch-header-".to_vec();
        s8ch_payload.extend_from_slice(&cdhash);
        let cdhash_ticket = make_mock_cloudkit_cms_ticket(&s8ch_payload);
        validate_cloudkit_cms_ticket_for_cdhash(&cdhash_ticket, &cdhash)
            .expect("ticket containing matching 20-byte CDHash must pass");
        assert!(
            validate_cloudkit_cms_ticket_for_cdhash(&cdhash_ticket, &[0x99u8; 20]).is_err(),
            "mismatched CDHash must fail"
        );
        let mut tampered = cdhash_ticket.clone();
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
        std::fs::create_dir_all(app_dir.join("Contents"))?;

        let ticket = make_mock_cloudkit_cms_ticket(b"s8ch-app-ticket");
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
        let expected_cdhash = hex::encode(&Sha256::digest(&cd)[..20]);
        let initial_sb = encode_superblob(vec![(CSSLOT_CODEDIRECTORY, cd)])?;

        let sig_offset = 1024u64;
        write_synthetic_signed_dmg(&dmg_path, sig_offset, &initial_sb)?;

        assert_eq!(extract_cdhash_20_hex(&dmg_path)?, expected_cdhash);

        let ticket1 = make_mock_cloudkit_cms_ticket(&vec![b'L'; 512]);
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
        let ticket2 = make_mock_cloudkit_cms_ticket(b"short");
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
            .copy_from_slice(&(MAX_DMG_SUPERBLOB_SIZE + 1).to_be_bytes());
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
