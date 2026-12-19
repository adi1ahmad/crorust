use anyhow::{Context, Result};
use apple_codesign::dmg::DmgSigner;
use apple_codesign::{SettingsScope, SigningSettings};
use crorust_common::IdentityKeypair;
use std::fs::OpenOptions;
use std::path::Path;

use crate::codesign::prepare_signing_key_and_cert;

fn compute_dmg_total_sectors(app_dir: &Path) -> Result<u32> {
    const SECTOR_SIZE: u64 = 512;
    const CLUSTER_ROUNDING: u64 = 4096;
    const MIN_BYTES: u64 = 8 * 1024 * 1024; // 8 MiB floor for FAT32 structures
    const FAT32_MAX_FILE_BYTES: u64 = (u32::MAX as u64) - 1;

    let mut total_bytes: u64 = 0;
    for entry_res in walkdir::WalkDir::new(app_dir).follow_links(true) {
        let entry = entry_res.with_context(|| {
            format!(
                "Failed traversing `{}` while sizing DMG image",
                app_dir.display()
            )
        })?;
        if entry.file_type().is_file() {
            let len = entry
                .metadata()
                .with_context(|| {
                    format!("Failed reading metadata for `{}`", entry.path().display())
                })?
                .len();
            anyhow::ensure!(
                len <= FAT32_MAX_FILE_BYTES,
                "File `{}` ({len} bytes) exceeds FAT32 single-file limit for DMG packaging",
                entry.path().display()
            );
            let rounded = len.div_ceil(CLUSTER_ROUNDING) * CLUSTER_ROUNDING;
            total_bytes = total_bytes.saturating_add(rounded.max(CLUSTER_ROUNDING));
        } else {
            total_bytes = total_bytes.saturating_add(CLUSTER_ROUNDING);
        }
    }

    // Add 25% + 4 MiB headroom for FAT32 tables and directory metadata.
    let padded = total_bytes
        .saturating_add(total_bytes / 4)
        .saturating_add(4 * 1024 * 1024)
        .max(MIN_BYTES);
    let sectors = padded.div_ceil(SECTOR_SIZE);
    u32::try_from(sectors).context("DMG volume size exceeds u32 sector count")
}

pub fn create_disk_image(app_dir: &Path, output_dmg: &Path, volume_name: &str) -> Result<()> {
    let total_sectors = compute_dmg_total_sectors(app_dir)?;
    tracing::info!(
        dmg = %output_dmg.display(),
        volume = %volume_name,
        total_sectors,
        "Creating DMG disk image"
    );
    apple_dmg::create_dmg(app_dir, output_dmg, volume_name, total_sectors).with_context(|| {
        format!(
            "Failed creating DMG disk image at {} from {}",
            output_dmg.display(),
            app_dir.display()
        )
    })?;
    Ok(())
}

pub fn sign_disk_image(path: &Path, signer: &IdentityKeypair, bundle_id: &str) -> Result<()> {
    sign_disk_image_with_mode(path, signer, bundle_id, false)
}

pub fn sign_disk_image_with_mode(
    path: &Path,
    signer: &IdentityKeypair,
    bundle_id: &str,
    is_development: bool,
) -> Result<()> {
    tracing::info!(
        dmg = %path.display(),
        is_development,
        "Signing DMG disk image"
    );
    let mut f = OpenOptions::new().read(true).write(true).open(path)?;
    let mut signing_settings = SigningSettings::default();
    let (key, cert) = prepare_signing_key_and_cert(signer)?;
    signing_settings.set_signing_key(&key, cert);
    signing_settings.chain_apple_certificates();
    if is_development {
        let _ = signing_settings.set_team_id_from_signing_certificate();
    } else {
        signing_settings
            .set_team_id_from_signing_certificate()
            .context("signing certificate is missing team id")?;
        signing_settings.set_time_stamp_url("http://timestamp.apple.com/ts01")?;
    }
    signing_settings.set_binary_identifier(SettingsScope::Main, bundle_id);
    DmgSigner::default().sign_file(&signing_settings, &mut f)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compute_dmg_total_sectors_scales_with_bundle_size() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let small = dir.path().join("Small.app");
        std::fs::create_dir_all(&small)?;
        std::fs::write(small.join("bin"), vec![0u8; 4096])?;
        let small_sectors = compute_dmg_total_sectors(&small)?;
        // Compact: 8 MiB floor = 16384 sectors (far below the old hardcoded 0x40000 = 262144)
        assert_eq!(small_sectors, (8 * 1024 * 1024) / 512);

        let medium = dir.path().join("Medium.app");
        std::fs::create_dir_all(&medium)?;
        std::fs::write(medium.join("payload.bin"), vec![0u8; 10 * 1024 * 1024])?;
        let med_sectors = compute_dmg_total_sectors(&medium)?;
        assert!(
            med_sectors > small_sectors,
            "DMG sector count must grow dynamically with app bundle size"
        );
        Ok(())
    }
}
