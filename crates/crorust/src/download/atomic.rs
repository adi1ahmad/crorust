use anyhow::{Context, Result};
use std::path::Path;

pub fn extract_atomic<F>(
    archive_path: &Path,
    dest_dir: &Path,
    lock_dir: &Path,
    tool_name: &str,
    extractor: F,
) -> Result<()>
where
    F: FnOnce(&Path, &Path) -> Result<()>,
{
    let complete_marker = dest_dir.join(".complete");

    if dest_dir.exists() && complete_marker.exists() {
        return Ok(());
    }

    std::fs::create_dir_all(lock_dir)?;
    let sanitized_tool = tool_name.replace(['/', '\\', ':'], "-");
    let lock_file_path = lock_dir.join(format!("{sanitized_tool}.lock"));
    let lock_file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(&lock_file_path)
        .with_context(|| format!("Failed to open lockfile at {:?}", lock_file_path))?;
    let mut lock = fd_lock::RwLock::new(lock_file);
    let _guard = lock
        .write()
        .map_err(|e| anyhow::anyhow!("Failed to acquire exclusive lock: {}", e))?;

    if dest_dir.exists() && complete_marker.exists() {
        return Ok(());
    }

    let cache_root = lock_dir
        .parent()
        .context("lock_dir has no parent directory")?;
    let staging_root = cache_root.join("staging");
    std::fs::create_dir_all(&staging_root)?;

    let pid = std::process::id();
    let staging_dir = staging_root.join(format!(".staging-{sanitized_tool}-{pid}"));

    if staging_dir.exists() {
        let _ = std::fs::remove_dir_all(&staging_dir);
    }
    std::fs::create_dir_all(&staging_dir)?;

    let extraction_result = extractor(archive_path, &staging_dir);
    if let Err(err) = extraction_result {
        let _ = std::fs::remove_dir_all(&staging_dir);
        return Err(err).context(format!("Failed to extract archive {:?}", archive_path));
    }

    if let Some(dest_parent) = dest_dir.parent() {
        std::fs::create_dir_all(dest_parent)?;
    }
    if dest_dir.exists() {
        std::fs::remove_dir_all(dest_dir).with_context(|| {
            format!(
                "Failed removing stale destination directory `{}` before atomic install",
                dest_dir.display()
            )
        })?;
    }

    atomic_rename_with_backoff(&staging_dir, dest_dir)?;

    let marker_path = dest_dir.join(".complete");
    std::fs::write(
        &marker_path,
        format!(
            "artifact: {}\narchive: {}\npid: {}\n",
            tool_name,
            archive_path
                .file_name()
                .and_then(|f| f.to_str())
                .unwrap_or("unknown"),
            pid
        ),
    )?;

    Ok(())
}

#[allow(clippy::never_loop)]
pub fn atomic_rename_with_backoff(staging_dir: &Path, dest_dir: &Path) -> Result<()> {
    #[allow(unused_mut, unused_variables)]
    let mut attempts = 0;
    loop {
        match std::fs::rename(staging_dir, dest_dir) {
            Ok(()) => return Ok(()),
            Err(err) => {
                #[cfg(windows)]
                if err.kind() == std::io::ErrorKind::PermissionDenied && attempts < 3 {
                    attempts += 1;
                    std::thread::sleep(std::time::Duration::from_millis(25 * (1 << attempts)));
                    continue;
                }

                if err.kind() == std::io::ErrorKind::CrossesDevices
                    || (cfg!(windows) && err.kind() == std::io::ErrorKind::PermissionDenied)
                {
                    crorust_common::copy_dir_all(staging_dir, dest_dir)
                        .context("Cross-device copy fallback failed during atomic extraction")?;
                    let _ = std::fs::remove_dir_all(staging_dir);
                    return Ok(());
                }

                let _ = std::fs::remove_dir_all(staging_dir);
                return Err(err).context(format!(
                    "Failed renaming staging dir '{}' to destination '{}'",
                    staging_dir.display(),
                    dest_dir.display()
                ));
            }
        }
    }
}
