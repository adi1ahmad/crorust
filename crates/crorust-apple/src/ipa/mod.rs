use crate::codesign::macho::is_macho_file;
use anyhow::{Context, Result};
use crorust_common::crypto::trust::{TrustPolicy, VerificationReport};
use crorust_common::{ArchiveEntryOptions, BoundaryZipArchive};
use std::collections::BTreeSet;
use std::path::Path;
use walkdir::WalkDir;

/// Archives an iOS `.app` bundle directory into `Payload/<app_name>.app/` inside an `.ipa` ZIP file.
pub fn create_ipa(app_dir: &Path, out_ipa: &Path, app_name: &str) -> Result<()> {
    let base = app_name.strip_suffix(".app").unwrap_or(app_name);
    crate::codesign::bundle::validate_single_path_component(base, "IPA app_name")?;
    let executable_name = match read_bundle_executable(app_dir)? {
        Some(name) => {
            crate::codesign::bundle::validate_bundle_executable_name(&name)?;
            name
        }
        None => base.to_string(),
    };

    // Collect the main executable plus every nested Mach-O binary (frameworks, dylibs, appex)
    // so IPAs built on Windows mark all nested Mach-O files 0o755 in ZIP Unix external attrs.
    let mut exec_set = BTreeSet::new();
    exec_set.insert(executable_name);
    for entry in WalkDir::new(app_dir).follow_links(false) {
        let entry =
            entry.with_context(|| format!("Failed walking app dir {}", app_dir.display()))?;
        if entry.file_type().is_file() && is_macho_file(entry.path()) {
            if let Ok(rel) = entry.path().strip_prefix(app_dir) {
                let rel_posix = rel.to_string_lossy().replace('\\', "/");
                if !rel_posix.is_empty() {
                    exec_set.insert(rel_posix);
                }
            }
        }
    }
    let exec_relpaths: Vec<&str> = exec_set.iter().map(String::as_str).collect();

    let parent = out_ipa.parent().unwrap_or_else(|| Path::new("."));
    let tmp_dir = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        std::fs::create_dir_all(parent).with_context(|| {
            format!("Failed creating IPA output directory {}", parent.display())
        })?;
        parent
    };
    let tmp = crorust_common::unique_temp_path(tmp_dir, ".ipa.tmp");
    let mut guard = crorust_common::TempPathGuard::new(tmp.clone());

    let mut ipa = BoundaryZipArchive::new(&tmp)?;
    let dest_in_zip = Path::new("Payload").join(format!("{base}.app"));
    ipa.add_directory_preserving_unix_metadata(
        app_dir,
        &dest_in_zip,
        ArchiveEntryOptions::Compressed,
        &exec_relpaths,
    )
    .with_context(|| {
        format!(
            "Failed archiving .app directory into IPA payload: {}",
            app_dir.display()
        )
    })?;
    ipa.finalize_archive()?;
    crorust_common::atomic_replace_file(&tmp, out_ipa)?;
    guard.disarm();
    Ok(())
}

/// Unpacks an `.ipa` archive into a bounded temporary directory and verifies the
/// embedded `Payload/*.app` bundle signature and trust policy.
pub fn verify_ipa_authenticity(
    ipa_path: &Path,
    policy: &TrustPolicy,
) -> Result<VerificationReport> {
    let tmp =
        tempfile::tempdir().context("Failed creating temporary directory for IPA verification")?;
    crorust_common::unpack_archive_stream_with_limits(
        ipa_path,
        tmp.path(),
        0,
        crorust_common::ArchiveExtractionLimits::DEFAULT,
    )
    .with_context(|| format!("Failed unpacking IPA archive `{}`", ipa_path.display()))?;

    let payload_dir = tmp.path().join("Payload");
    let payload_meta = std::fs::symlink_metadata(&payload_dir).with_context(|| {
        format!(
            "IPA archive `{}` is missing required Payload/ directory",
            ipa_path.display()
        )
    })?;
    anyhow::ensure!(
        !payload_meta.file_type().is_symlink() && payload_meta.is_dir(),
        "IPA archive `{}` Payload/ must be a regular directory (not a symlink)",
        ipa_path.display()
    );

    let mut app_dirs = Vec::new();
    for entry in std::fs::read_dir(&payload_dir)
        .with_context(|| format!("Failed reading Payload/ in {}", ipa_path.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        let ft = entry
            .file_type()
            .with_context(|| format!("Failed inspecting Payload/ entry {}", path.display()))?;
        if path.extension().and_then(|e| e.to_str()) == Some("app") {
            anyhow::ensure!(
                !ft.is_symlink(),
                "IPA archive `{}` contains symlinked app bundle `{}`",
                ipa_path.display(),
                path.display()
            );
            if ft.is_dir() {
                app_dirs.push(path);
            }
        }
    }
    anyhow::ensure!(
        app_dirs.len() == 1,
        "IPA archive `{}` must contain exactly one Payload/*.app bundle (found {})",
        ipa_path.display(),
        app_dirs.len()
    );

    let mut report = crate::codesign::verify_bundle(&app_dirs[0], policy)?;
    report.artifact_path = ipa_path.to_path_buf();
    Ok(report)
}

fn read_bundle_executable(app_dir: &Path) -> Result<Option<String>> {
    let plist_path = app_dir.join("Info.plist");
    match std::fs::symlink_metadata(&plist_path) {
        Ok(meta) => {
            anyhow::ensure!(
                !meta.file_type().is_symlink() && meta.is_file(),
                "Info.plist at {} must be a regular file (not a symlink)",
                plist_path.display()
            );
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(err).with_context(|| {
                format!("Failed inspecting Info.plist at {}", plist_path.display())
            });
        }
    }
    let bytes = crate::codesign::bundle::read_file_bounded(
        &plist_path,
        crate::plist::property_list::MAX_PLIST_BYTES,
    )
    .with_context(|| format!("Failed reading Info.plist at {}", plist_path.display()))?;
    let parsed = crate::plist::DarwinPropertyList::from_bytes(&bytes)
        .with_context(|| format!("Failed parsing Info.plist at {}", plist_path.display()))?;
    Ok(parsed.executable_name.filter(|s| !s.is_empty()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codesign::macho::MH_MAGIC_64;

    #[test]
    fn test_create_ipa_marks_nested_machos_executable() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let app_dir = dir.path().join("Demo.app");
        let fw_dir = app_dir.join("Frameworks/Nested.framework");
        std::fs::create_dir_all(&fw_dir)?;
        std::fs::write(
            app_dir.join("Info.plist"),
            br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>CFBundleExecutable</key><string>Demo</string></dict></plist>"#,
        )?;
        let macho_stub = MH_MAGIC_64.to_le_bytes();
        std::fs::write(app_dir.join("Demo"), macho_stub)?;
        let nested_macho = fw_dir.join("Nested");
        std::fs::write(&nested_macho, macho_stub)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Simulate a non-executable nested Mach-O (as on Windows hosts).
            std::fs::set_permissions(&nested_macho, std::fs::Permissions::from_mode(0o644))?;
        }

        let out_ipa = dir.path().join("Demo.ipa");
        create_ipa(&app_dir, &out_ipa, "Demo")?;

        let mut archive = zip::ZipArchive::new(std::fs::File::open(&out_ipa)?)?;
        let nested_entry =
            archive.by_name("Payload/Demo.app/Frameworks/Nested.framework/Nested")?;
        let mode = nested_entry
            .unix_mode()
            .expect("IPA entry must carry Unix mode");
        assert_eq!(
            mode & 0o777,
            0o755,
            "Nested Mach-O in IPA must be marked 0o755"
        );
        Ok(())
    }
}
