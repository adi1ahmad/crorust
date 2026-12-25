use crate::codesign::macho::is_macho_file;
use anyhow::{Context, Result};
use crorust_common::{ArchiveEntryOptions, BoundaryZipArchive};
use std::collections::BTreeSet;
use std::path::Path;
use walkdir::WalkDir;

pub fn create_ipa(app_dir: &Path, out_ipa: &Path, app_name: &str) -> Result<()> {
    let base = app_name.strip_suffix(".app").unwrap_or(app_name);
    anyhow::ensure!(
        !base.is_empty() && !base.contains('/') && !base.contains('\\') && !base.contains('\0'),
        "Invalid IPA app_name `{app_name}`: must be a single non-empty path component"
    );
    let mut components = Path::new(base).components();
    anyhow::ensure!(
        matches!(
            (components.next(), components.next()),
            (Some(std::path::Component::Normal(_)), None)
        ),
        "Invalid IPA app_name `{app_name}`: must be a single normal path component without `.` or `..`"
    );
    let executable_name = match read_bundle_executable(app_dir) {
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

    let mut ipa = BoundaryZipArchive::new(out_ipa)?;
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
    ipa.finish()?;
    Ok(())
}

fn read_bundle_executable(app_dir: &Path) -> Option<String> {
    let plist_path = app_dir.join("Info.plist");
    let value = plist::Value::from_file(plist_path).ok()?;
    value
        .as_dictionary()?
        .get("CFBundleExecutable")?
        .as_string()
        .filter(|s| !s.is_empty())
        .map(str::to_string)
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
