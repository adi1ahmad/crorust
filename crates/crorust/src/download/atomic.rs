use anyhow::{Context, Result};
use std::path::Path;

/// Acquires an in-process per-path `Mutex` and a cross-process `fd-lock` exclusive lock on
/// `<lock_dir>/<sanitized>.lock` for the duration of `f`.
/// Never unlinks the `.lock` sidecar file on drop to avoid Unix TOCTOU lockfile races.
pub(crate) fn with_tool_lock<F, R>(lock_dir: &Path, lock_name: &str, f: F) -> Result<R>
where
    F: FnOnce() -> Result<R>,
{
    crorust_common::with_file_lock(lock_dir, lock_name, f)
}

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

    let sanitized_tool = tool_name.replace(['/', '\\', ':'], "-");
    with_tool_lock(lock_dir, &sanitized_tool, || {
        if dest_dir.exists() && complete_marker.exists() {
            return Ok(());
        }

        let cache_root = lock_dir
            .parent()
            .context("lock_dir has no parent directory")?;
        let staging_root = cache_root.join("staging");
        std::fs::create_dir_all(&staging_root)?;

        let pid = std::process::id();
        let staging_dir =
            crorust_common::unique_temp_path(&staging_root, &format!(".staging-{sanitized_tool}"));
        if staging_dir.exists() {
            let _ = std::fs::remove_dir_all(&staging_dir);
        }
        std::fs::create_dir_all(&staging_dir)?;
        let mut staging_guard = crorust_common::TempPathGuard::new(staging_dir.clone());

        extractor(archive_path, &staging_dir)
            .with_context(|| format!("Failed to extract archive {:?}", archive_path))?;

        let marker_contents = format!(
            "artifact: {}\narchive: {}\npid: {}\n",
            tool_name,
            archive_path
                .file_name()
                .and_then(|f| f.to_str())
                .unwrap_or("unknown"),
            pid
        );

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
        staging_guard.disarm();

        // Publish `.complete` only after `dest_dir` contains the complete extracted tree so
        // cross-device or Windows `copy_dir_all` fallbacks can never expose `.complete` early.
        if let Err(err) = std::fs::write(&complete_marker, marker_contents) {
            let _ = std::fs::remove_dir_all(dest_dir);
            return Err(err).with_context(|| {
                format!(
                    "Failed writing completion marker `{}`",
                    complete_marker.display()
                )
            });
        }

        Ok(())
    })
}

pub(crate) fn copy_dir_fallback(staging_dir: &Path, dest_dir: &Path) -> Result<()> {
    // Hold back any pre-existing `.complete` marker in `staging_dir` until `copy_dir_all`
    // succeeds so readers never observe `.complete` before payload files finish copying.
    let staging_marker = staging_dir.join(".complete");
    let deferred_marker = if staging_marker.is_file() {
        let bytes = std::fs::read(&staging_marker).ok();
        let _ = std::fs::remove_file(&staging_marker);
        bytes
    } else {
        None
    };

    if let Err(copy_err) = crorust_common::copy_dir_all(staging_dir, dest_dir) {
        let _ = std::fs::remove_dir_all(dest_dir);
        let _ = std::fs::remove_dir_all(staging_dir);
        return Err(copy_err).context("Cross-device copy fallback failed during atomic extraction");
    }

    if let Some(marker_bytes) = deferred_marker {
        if let Err(write_err) = std::fs::write(dest_dir.join(".complete"), marker_bytes) {
            let _ = std::fs::remove_dir_all(dest_dir);
            let _ = std::fs::remove_dir_all(staging_dir);
            return Err(write_err).context("Failed writing deferred .complete marker");
        }
    }

    let _ = std::fs::remove_dir_all(staging_dir);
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
                    return copy_dir_fallback(staging_dir, dest_dir);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_copy_dir_fallback_defers_complete_and_cleans_dest_on_error() -> Result<()> {
        let tmp = tempfile::tempdir()?;

        // 1. Success path: pre-existing `.complete` in staging is held back during copy
        //    and written to `dest_dir` after payload files finish copying.
        let staging_ok = tmp.path().join("staging_ok");
        let dest_ok = tmp.path().join("dest_ok");
        std::fs::create_dir_all(&staging_ok)?;
        std::fs::write(staging_ok.join("payload.bin"), b"tool-binary")?;
        std::fs::write(staging_ok.join(".complete"), b"artifact: test\n")?;

        copy_dir_fallback(&staging_ok, &dest_ok)?;
        assert!(
            !staging_ok.exists(),
            "staging_dir must be removed on success"
        );
        assert_eq!(std::fs::read(dest_ok.join("payload.bin"))?, b"tool-binary");
        assert_eq!(
            std::fs::read(dest_ok.join(".complete"))?,
            b"artifact: test\n"
        );

        // 2. Failure path: if `copy_dir_all` fails (missing staging_dir), `dest_dir` is cleaned
        //    and no `.complete` marker is left behind.
        let missing_staging = tmp.path().join("does_not_exist");
        let dest_err = tmp.path().join("dest_err");
        std::fs::create_dir_all(&dest_err)?;
        std::fs::write(dest_err.join("stale.txt"), b"stale")?;

        let err = copy_dir_fallback(&missing_staging, &dest_err)
            .expect_err("copy_dir_fallback must fail when staging_dir does not exist");
        assert!(
            err.to_string()
                .contains("Cross-device copy fallback failed"),
            "unexpected error: {err:#}"
        );
        assert!(
            !dest_err.exists(),
            "dest_dir must be cleaned up on copy_dir_all failure"
        );
        Ok(())
    }

    #[test]
    fn test_extract_atomic_publishes_complete_only_after_install() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let cache_root = tmp.path().join("cache");
        let lock_dir = cache_root.join("locks");
        let archive = tmp.path().join("dummy.tar");
        std::fs::write(&archive, b"dummy")?;

        // 1. Failing extractor must leave neither `dest_dir` nor `.complete`.
        let dest_fail = cache_root.join("tool-fail");
        let err = extract_atomic(&archive, &dest_fail, &lock_dir, "tool-fail", |_, stage| {
            std::fs::write(stage.join("partial.bin"), b"partial")?;
            anyhow::bail!("simulated extraction error")
        })
        .expect_err("extractor failure must propagate");
        assert!(err.to_string().contains("Failed to extract archive"));
        assert!(!dest_fail.exists());

        // 2. Succeeding extractor publishes payload and `.complete` in `dest_dir`.
        let dest_ok = cache_root.join("tool-ok");
        extract_atomic(&archive, &dest_ok, &lock_dir, "tool-ok", |_, stage| {
            std::fs::write(stage.join("ok.bin"), b"complete")?;
            Ok(())
        })?;
        assert!(dest_ok.join(".complete").is_file());
        assert_eq!(std::fs::read(dest_ok.join("ok.bin"))?, b"complete");
        Ok(())
    }
}
