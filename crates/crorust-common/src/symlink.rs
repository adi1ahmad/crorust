use anyhow::{Context, Result};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

fn remove_existing_path(dst: &Path) {
    if let Ok(meta) = std::fs::symlink_metadata(dst) {
        if meta.file_type().is_dir() {
            let _ = std::fs::remove_dir_all(dst);
        } else if std::fs::remove_file(dst).is_err() {
            // On Windows, directory symlinks require remove_dir instead of remove_file.
            let _ = std::fs::remove_dir(dst);
        }
    }
}

pub fn safe_symlink_or_copy(src: &Path, dst: &Path) -> Result<()> {
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create parent directory `{}`", parent.display()))?;
    }

    remove_existing_path(dst);

    if let Ok(()) = symlink(src, dst) {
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
        copy_dir_all(&copy_src, dst)?;
    } else {
        std::fs::copy(&copy_src, dst).with_context(|| {
            format!(
                "Failed to copy `{}` to `{}`",
                copy_src.display(),
                dst.display()
            )
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = copy_src.metadata() {
                let _ = std::fs::set_permissions(
                    dst,
                    std::fs::Permissions::from_mode(meta.permissions().mode()),
                );
            }
        }
    }

    Ok(())
}

pub fn copy_dir_all(source: &Path, dest: &Path) -> Result<()> {
    let mut active_sources = HashSet::new();
    let mut blocked_dests = HashSet::new();
    if let Ok(canon_dest) = dunce::canonicalize(dest) {
        blocked_dests.insert(canon_dest);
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
        if blocked_dests.contains(&canon_source) {
            tracing::debug!(
                "Destination-reentry cycle prevented in copy_dir_all at `{}`",
                source.display()
            );
            return Ok(());
        }
        if let Ok(canon_dest) = dunce::canonicalize(dest) {
            if canon_dest.starts_with(&canon_source) {
                tracing::debug!(
                    "Ancestor-to-descendant directory copy cycle prevented: `{}` -> `{}`",
                    source.display(),
                    dest.display()
                );
                return Ok(());
            }
        }
        if !active_sources.insert(canon_source.clone()) {
            tracing::debug!(
                "Cyclic directory traversal prevented in copy_dir_all at `{}`",
                source.display()
            );
            return Ok(());
        }
        Some(canon_source)
    } else {
        None
    };

    let result = (|| -> Result<()> {
        // Snapshot source entries before creating `dest` so that if `dest` is inside `source`,
        // `dest` is never observed as a child entry of `source`.
        let entries: Vec<std::fs::DirEntry> =
            std::fs::read_dir(source)?.collect::<std::io::Result<Vec<_>>>()?;

        std::fs::create_dir_all(dest)?;
        if let Ok(canon_dest) = dunce::canonicalize(dest) {
            blocked_dests.insert(canon_dest);
        }

        for entry in entries {
            let file_name = entry.file_name();
            let src_child = source.join(&file_name);
            let dst_child = dest.join(&file_name);
            let file_type = entry.file_type()?;

            if file_type.is_dir() {
                copy_dir_all_guarded(&src_child, &dst_child, active_sources, blocked_dests)?;
            } else if file_type.is_file() {
                std::fs::copy(&src_child, &dst_child)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if let Ok(meta) = entry.metadata() {
                        let _ = std::fs::set_permissions(
                            &dst_child,
                            std::fs::Permissions::from_mode(meta.permissions().mode()),
                        );
                    }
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
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create parent directory `{}`", parent.display()))?;
    }

    remove_existing_path(dst);

    let symlink_result = {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(raw_target, dst)
        }
        #[cfg(windows)]
        {
            let win_target = PathBuf::from(raw_target.to_string_lossy().replace('/', "\\"));
            if resolved_src.is_dir() {
                std::os::windows::fs::symlink_dir(&win_target, dst)
            } else {
                std::os::windows::fs::symlink_file(&win_target, dst)
            }
        }
    };

    if symlink_result.is_ok() {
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
        copy_dir_all_guarded(resolved_src, dst, active_sources, blocked_dests)?;
    } else {
        std::fs::copy(resolved_src, dst).with_context(|| {
            format!(
                "Failed to copy resolved symlink target `{}` to `{}`",
                resolved_src.display(),
                dst.display()
            )
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = resolved_src.metadata() {
                let _ = std::fs::set_permissions(
                    dst,
                    std::fs::Permissions::from_mode(meta.permissions().mode()),
                );
            }
        }
    }

    Ok(())
}

pub fn symlink(target: &Path, dest: &Path) -> Result<()> {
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
