use anyhow::{Context, Result};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

fn remove_existing_path(dst: &Path) {
    match std::fs::symlink_metadata(dst) {
        Ok(meta) => {
            if meta.file_type().is_dir() {
                if let Err(err) = std::fs::remove_dir_all(dst) {
                    if err.kind() != std::io::ErrorKind::NotFound {
                        tracing::warn!("Failed removing directory `{}`: {err}", dst.display());
                    }
                }
            } else if let Err(err) = std::fs::remove_file(dst) {
                if err.kind() != std::io::ErrorKind::NotFound {
                    // On Windows, directory symlinks require remove_dir instead of remove_file.
                    if let Err(dir_err) = std::fs::remove_dir(dst) {
                        if dir_err.kind() != std::io::ErrorKind::NotFound {
                            tracing::warn!(
                                "Failed removing path `{}` ({err}; remove_dir: {dir_err})",
                                dst.display()
                            );
                        }
                    }
                }
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            tracing::warn!("Failed inspecting `{}` for removal: {err}", dst.display());
        }
    }
}

/// Publishes a fully prepared sibling entry `staged` at `dst` without deleting `dst`
/// beforehand. If `dst` is a directory or direct rename fails, moves `dst` aside to a
/// sibling backup first and restores it if moving `staged` into place fails.
fn replace_path_from_staged(staged: &Path, dst: &Path) -> Result<()> {
    let dst_meta = std::fs::symlink_metadata(dst);
    let staged_is_dir = std::fs::symlink_metadata(staged)
        .with_context(|| format!("Failed inspecting staged entry `{}`", staged.display()))?
        .file_type()
        .is_dir();

    match dst_meta {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => std::fs::rename(staged, dst)
            .with_context(|| {
                format!(
                    "Failed to move staged entry `{}` to `{}`",
                    staged.display(),
                    dst.display()
                )
            }),
        Err(err) => Err(err).with_context(|| format!("Failed inspecting `{}`", dst.display())),
        Ok(meta) if !meta.file_type().is_dir() && !staged_is_dir => {
            if std::fs::rename(staged, dst).is_ok() {
                return Ok(());
            }
            swap_with_backup(staged, dst)
        }
        Ok(_) => swap_with_backup(staged, dst),
    }
}

fn swap_with_backup(staged: &Path, dst: &Path) -> Result<()> {
    let parent = dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let backup = crate::fs::unique_temp_path(parent, ".symlink-bak");

    std::fs::rename(dst, &backup).with_context(|| {
        format!(
            "Failed to move existing `{}` aside before replacement",
            dst.display()
        )
    })?;

    if let Err(err) = std::fs::rename(staged, dst) {
        // Best-effort rollback so a failed swap never destroys the prior destination.
        let _ = std::fs::rename(&backup, dst);
        return Err(err).with_context(|| {
            format!(
                "Failed to move staged entry `{}` into `{}`",
                staged.display(),
                dst.display()
            )
        });
    }

    remove_existing_path(&backup);
    Ok(())
}

pub fn safe_symlink_or_copy(src: &Path, dst: &Path) -> Result<()> {
    let resolved_src = if src.is_relative() {
        dst.parent()
            .map(|p| p.join(src))
            .unwrap_or_else(|| src.to_path_buf())
    } else {
        src.to_path_buf()
    };
    let source_present = resolved_src.exists()
        || std::fs::symlink_metadata(&resolved_src).is_ok()
        || (src.is_relative() && (src.exists() || std::fs::symlink_metadata(src).is_ok()));
    anyhow::ensure!(
        source_present,
        "Refusing to symlink/copy missing source `{}` to `{}`",
        src.display(),
        dst.display()
    );

    let parent = dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)
        .with_context(|| format!("Failed to create parent directory `{}`", parent.display()))?;

    // Stage in the same parent directory so relative symlink targets resolve identically
    // and an existing `dst` is untouched if both symlink creation and copy fallback fail.
    let staged = crate::fs::unique_temp_path(parent, ".symlink-stage");
    let mut staged_guard = crate::temp::TempPathGuard::new(&staged);

    if symlink(src, &staged).is_ok() {
        replace_path_from_staged(&staged, dst)?;
        staged_guard.disarm();
        return Ok(());
    }

    tracing::debug!(
        "Symlink failed for `{}` -> `{}`; falling back to copy",
        src.display(),
        dst.display()
    );

    let copy_src = if src.is_relative() {
        dst.parent()
            .map(|p| p.join(src))
            .filter(|candidate| candidate.exists())
            .unwrap_or_else(|| src.to_path_buf())
    } else {
        src.to_path_buf()
    };

    if copy_src.is_dir() {
        copy_dir_all(&copy_src, &staged)?;
    } else {
        std::fs::copy(&copy_src, &staged).with_context(|| {
            format!(
                "Failed to copy `{}` to `{}`",
                copy_src.display(),
                dst.display()
            )
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = copy_src
                .metadata()
                .with_context(|| format!("Failed reading metadata for `{}`", copy_src.display()))?;
            std::fs::set_permissions(
                &staged,
                std::fs::Permissions::from_mode(meta.permissions().mode() & 0o0777),
            )
            .with_context(|| format!("Failed setting permissions on `{}`", staged.display()))?;
        }
    }

    replace_path_from_staged(&staged, dst)?;
    staged_guard.disarm();
    Ok(())
}

/// Directory-aware RAII rollback guard shared by ZIP and TAR extractors (`[SMELL-14]`).
/// Removes BOTH regular files/symlinks AND fallback-copied directories if extraction aborts.
#[derive(Debug, Default)]
pub struct SymlinkRollbackGuard {
    created: Vec<PathBuf>,
    committed: bool,
}

impl SymlinkRollbackGuard {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn record(&mut self, path: PathBuf) {
        self.created.push(path);
    }
    pub fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for SymlinkRollbackGuard {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        for path in self.created.iter().rev() {
            if let Ok(meta) = std::fs::symlink_metadata(path) {
                if meta.file_type().is_dir() {
                    let _ = std::fs::remove_dir_all(path);
                } else if std::fs::remove_file(path).is_err() {
                    let _ = std::fs::remove_dir(path);
                }
            }
        }
    }
}

/// Checks whether `dest` (even when `dest` does not exist yet!) lies inside `source`
/// by canonicalizing `dest`'s deepest existing ancestor (`[SEC-27]`).
pub fn is_descendant_of_source(source: &Path, dest: &Path) -> Result<bool> {
    let canon_source = dunce::canonicalize(source).with_context(|| {
        format!(
            "Failed canonicalizing symlink copy source `{}`",
            source.display()
        )
    })?;
    let mut probe = dest.to_path_buf();
    let mut tail = Vec::new();
    while !probe.exists() {
        if let Some(name) = probe.file_name() {
            tail.push(name.to_os_string());
        } else {
            break;
        }
        if !probe.pop() {
            break;
        }
    }
    let mut resolved_dest = loop {
        match dunce::canonicalize(&probe) {
            Ok(p) => break p,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Some(name) = probe.file_name() {
                    tail.push(name.to_os_string());
                } else {
                    break dest.to_path_buf();
                }
                if !probe.pop() {
                    break dest.to_path_buf();
                }
            }
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("Failed to canonicalize `{}`", probe.display()));
            }
        }
    };
    for part in tail.into_iter().rev() {
        resolved_dest.push(part);
    }
    Ok(crate::path::is_path_contained(
        &resolved_dest,
        &canon_source,
    ))
}

pub fn copy_dir_all(source: &Path, dest: &Path) -> Result<()> {
    let mut active_sources = HashSet::new();
    let mut blocked_dests = HashSet::new();
    if let Ok(canon_dest) = dunce::canonicalize(dest) {
        blocked_dests.insert(crate::path::normalize_for_containment(&canon_dest).into_owned());
    }
    copy_dir_all_guarded(source, dest, &mut active_sources, &mut blocked_dests)
}

fn copy_dir_all_guarded(
    source: &Path,
    dest: &Path,
    active_sources: &mut HashSet<PathBuf>,
    blocked_dests: &mut HashSet<PathBuf>,
) -> Result<()> {
    let inserted_source = if let Ok(canon_source) = dunce::canonicalize(source) {
        let norm_source = crate::path::normalize_for_containment(&canon_source).into_owned();
        if blocked_dests.contains(&norm_source) {
            tracing::debug!(
                "Destination-reentry cycle prevented in copy_dir_all at `{}`",
                source.display()
            );
            return Ok(());
        }
        if !active_sources.insert(norm_source.clone()) {
            tracing::debug!(
                "Cyclic directory traversal prevented in copy_dir_all at `{}`",
                source.display()
            );
            return Ok(());
        }
        Some(norm_source)
    } else {
        None
    };

    if is_descendant_of_source(source, dest)? {
        anyhow::bail!(
            "Refusing ancestor-into-descendant directory copy `{}` -> `{}`",
            source.display(),
            dest.display()
        );
    }

    let result = (|| -> Result<()> {
        // Snapshot source entries before creating `dest` so that if `dest` is inside `source`,
        // `dest` is never observed as a child entry of `source`.
        let entries: Vec<std::fs::DirEntry> = std::fs::read_dir(source)
            .with_context(|| format!("Failed reading directory `{}`", source.display()))?
            .collect::<std::io::Result<Vec<_>>>()
            .with_context(|| format!("Failed iterating directory `{}`", source.display()))?;

        std::fs::create_dir_all(dest)
            .with_context(|| format!("Failed creating directory `{}`", dest.display()))?;
        if let Ok(canon_dest) = dunce::canonicalize(dest) {
            blocked_dests.insert(crate::path::normalize_for_containment(&canon_dest).into_owned());
        }

        for entry in entries {
            let file_name = entry.file_name();
            let src_child = source.join(&file_name);
            let dst_child = dest.join(&file_name);
            let file_type = entry.file_type().with_context(|| {
                format!("Failed reading file type for `{}`", src_child.display())
            })?;

            if file_type.is_dir() {
                copy_dir_all_guarded(&src_child, &dst_child, active_sources, blocked_dests)?;
            } else if file_type.is_file() {
                std::fs::copy(&src_child, &dst_child).with_context(|| {
                    format!(
                        "Failed copying `{}` to `{}`",
                        src_child.display(),
                        dst_child.display()
                    )
                })?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let meta = entry.metadata().with_context(|| {
                        format!("Failed reading metadata for `{}`", src_child.display())
                    })?;
                    std::fs::set_permissions(
                        &dst_child,
                        std::fs::Permissions::from_mode(meta.permissions().mode() & 0o0777),
                    )
                    .with_context(|| {
                        format!("Failed setting permissions on `{}`", dst_child.display())
                    })?;
                }
            } else if file_type.is_symlink() {
                let raw_target = std::fs::read_link(&src_child).with_context(|| {
                    format!(
                        "Failed to read symlink target for `{}`",
                        src_child.display()
                    )
                })?;

                let resolved_src = if raw_target.is_relative() {
                    source.join(&raw_target)
                } else {
                    raw_target.clone()
                };

                copy_symlink_entry_guarded(
                    &raw_target,
                    &resolved_src,
                    &dst_child,
                    active_sources,
                    blocked_dests,
                )?;
            }
        }
        Ok(())
    })();

    if let Some(canon_source) = inserted_source {
        active_sources.remove(&canon_source);
    }
    result
}

pub fn copy_symlink_entry(raw_target: &Path, resolved_src: &Path, dst: &Path) -> Result<()> {
    let mut active_sources = HashSet::new();
    let mut blocked_dests = HashSet::new();
    copy_symlink_entry_guarded(
        raw_target,
        resolved_src,
        dst,
        &mut active_sources,
        &mut blocked_dests,
    )
}

fn copy_symlink_entry_guarded(
    raw_target: &Path,
    resolved_src: &Path,
    dst: &Path,
    active_sources: &mut HashSet<PathBuf>,
    blocked_dests: &mut HashSet<PathBuf>,
) -> Result<()> {
    let parent = dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)
        .with_context(|| format!("Failed to create parent directory `{}`", parent.display()))?;

    let staged = crate::fs::unique_temp_path(parent, ".symlink-stage");
    let mut staged_guard = crate::temp::TempPathGuard::new(&staged);

    let symlink_result = if raw_target.as_os_str().is_empty() {
        Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "symlink target cannot be empty",
        ))
    } else {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(raw_target, &staged)
        }
        #[cfg(windows)]
        {
            let win_target = PathBuf::from(raw_target.to_string_lossy().replace('/', "\\"));
            if resolved_src.is_dir() {
                std::os::windows::fs::symlink_dir(&win_target, &staged)
            } else {
                std::os::windows::fs::symlink_file(&win_target, &staged)
            }
        }
    };

    if symlink_result.is_ok() {
        replace_path_from_staged(&staged, dst)?;
        staged_guard.disarm();
        return Ok(());
    }

    tracing::debug!(
        "Recreating symlink `{}` -> `{}` failed ({:?}); falling back to copy from `{}`",
        dst.display(),
        raw_target.display(),
        symlink_result.err(),
        resolved_src.display()
    );

    if !resolved_src.exists() {
        anyhow::bail!(
            "Cannot copy dangling symlink `{}`: target `{}` does not exist and symlink creation failed",
            dst.display(),
            resolved_src.display()
        );
    }

    if resolved_src.is_dir() {
        copy_dir_all_guarded(resolved_src, &staged, active_sources, blocked_dests)?;
    } else {
        std::fs::copy(resolved_src, &staged).with_context(|| {
            format!(
                "Failed to copy resolved symlink target `{}` to `{}`",
                resolved_src.display(),
                dst.display()
            )
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = resolved_src.metadata().with_context(|| {
                format!("Failed reading metadata for `{}`", resolved_src.display())
            })?;
            std::fs::set_permissions(
                &staged,
                std::fs::Permissions::from_mode(meta.permissions().mode() & 0o0777),
            )
            .with_context(|| format!("Failed setting permissions on `{}`", staged.display()))?;
        }
    }

    replace_path_from_staged(&staged, dst)?;
    staged_guard.disarm();
    Ok(())
}

pub fn symlink(target: &Path, dest: &Path) -> Result<()> {
    if target.as_os_str().is_empty() {
        anyhow::bail!(
            "Cannot create symlink `{}` with empty target",
            dest.display()
        );
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, dest)?;
    #[cfg(windows)]
    {
        let resolved_for_kind = if target.is_relative() {
            dest.parent()
                .map(|p| p.join(target))
                .unwrap_or_else(|| target.to_path_buf())
        } else {
            target.to_path_buf()
        };
        let win_target = PathBuf::from(target.to_string_lossy().replace('/', "\\"));
        if resolved_for_kind.is_dir() {
            std::os::windows::fs::symlink_dir(&win_target, dest)?;
        } else {
            std::os::windows::fs::symlink_file(&win_target, dest)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ancestor_into_descendant_dir_copy_rejected() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let src = dir.path().join("src");
        std::fs::create_dir_all(src.join("nested"))?;
        std::fs::write(src.join("root.txt"), b"root")?;
        std::fs::write(src.join("nested").join("child.txt"), b"child")?;

        // Copying into a pre-existing descendant inside `src` must be rejected.
        let existing_descendant = src.join("nested").join("dest_existing");
        std::fs::create_dir_all(&existing_descendant)?;
        let err_existing = copy_dir_all(&src, &existing_descendant)
            .expect_err("ancestor-into-existing-descendant copy must be rejected");
        assert!(err_existing
            .to_string()
            .contains("ancestor-into-descendant"));

        // Copying into a non-existent descendant inside `src` must also be rejected before
        // creating `dest_fresh`.
        let fresh_descendant = src.join("dest_fresh");
        let err_fresh = copy_dir_all(&src, &fresh_descendant)
            .expect_err("ancestor-into-fresh-descendant copy must be rejected");
        assert!(err_fresh.to_string().contains("ancestor-into-descendant"));
        assert!(!fresh_descendant.exists());
        Ok(())
    }

    #[test]
    fn test_copy_symlink_entry_preserves_existing_dst_on_failure() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let existing_dst = dir.path().join("important.bin");
        std::fs::write(&existing_dst, b"precious-existing-data")?;

        // Empty symlink targets are rejected upfront across all OSes (macOS APFS otherwise
        // allows creating a broken 0-byte symlink); with a missing `resolved_src`, the
        // fallback copy also fails and existing `dst` must remain intact.
        let missing_resolved = dir.path().join("does-not-exist");
        let err = copy_symlink_entry(Path::new(""), &missing_resolved, &existing_dst)
            .expect_err("dangling symlink with failed symlink creation must error");
        assert!(
            err.to_string().contains("Cannot copy dangling symlink"),
            "unexpected error: {err}"
        );
        assert_eq!(
            std::fs::read(&existing_dst)?,
            b"precious-existing-data",
            "existing destination must not be deleted when copy_symlink_entry fails"
        );
        Ok(())
    }

    #[test]
    fn test_empty_symlink_target_is_rejected_and_falls_back_cleanly() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let link_dst = dir.path().join("empty-link");

        // Direct `symlink` must reject an empty target on every OS (including macOS APFS).
        let err = symlink(Path::new(""), &link_dst)
            .expect_err("empty symlink target must be rejected across all platforms");
        assert!(
            err.to_string().contains("empty target"),
            "unexpected error: {err}"
        );
        assert!(!link_dst.exists() && !link_dst.is_symlink());

        // `copy_symlink_entry` with an empty raw target but an existing `resolved_src`
        // must fall back to copying `resolved_src` instead of creating a 0-byte symlink.
        let src = dir.path().join("real.txt");
        std::fs::write(&src, b"fallback-payload")?;
        copy_symlink_entry(Path::new(""), &src, &link_dst)?;
        assert!(
            !link_dst.is_symlink(),
            "must fall back to a regular file copy"
        );
        assert_eq!(std::fs::read(&link_dst)?, b"fallback-payload");
        Ok(())
    }

    #[test]
    fn test_safe_symlink_or_copy_preserves_dst_on_missing_src_and_replaces_dir_cleanly(
    ) -> Result<()> {
        let dir = tempfile::tempdir()?;

        // 1. Missing source must leave an existing destination untouched.
        let existing_file = dir.path().join("existing.txt");
        std::fs::write(&existing_file, b"keep-me")?;
        assert!(safe_symlink_or_copy(&dir.path().join("missing.txt"), &existing_file).is_err());
        assert_eq!(std::fs::read(&existing_file)?, b"keep-me");

        // 2. Replacing an existing directory with a symlink/copy to a file must succeed
        //    without leaving `.symlink-stage-*` or `.symlink-bak-*` leftovers.
        let src_file = dir.path().join("source.txt");
        std::fs::write(&src_file, b"new-content")?;
        let dst_dir = dir.path().join("target_slot");
        std::fs::create_dir_all(&dst_dir)?;
        std::fs::write(dst_dir.join("old.txt"), b"old")?;

        safe_symlink_or_copy(&src_file, &dst_dir)?;
        assert_eq!(std::fs::read(&dst_dir)?, b"new-content");

        for entry in std::fs::read_dir(dir.path())? {
            let name = entry?.file_name().to_string_lossy().into_owned();
            assert!(
                !name.starts_with(".symlink-stage") && !name.starts_with(".symlink-bak"),
                "leftover temp entry found: {name}"
            );
        }
        Ok(())
    }
}
