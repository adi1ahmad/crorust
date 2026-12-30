use anyhow::{ensure, Context, Result};
use crorust_path_policy::{normalize_for_containment, ContainedRoot};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// An entry yielded by [`walk_contained_files`] with its relative path under the root
/// and its canonical on-disk source path (guaranteed contained within the root).
#[derive(Debug, Clone)]
pub struct ContainedFileEntry {
    pub relative_path: PathBuf,
    pub canonical_source: PathBuf,
}

/// Default upper bound on yielded entries to prevent diamond-DAG symlink expansion bombs.
pub const MAX_WALK_ENTRIES: usize = 500_000;
/// Default upper bound on directory recursion depth during [`walk_contained_files`].
pub const MAX_WALK_DEPTH: usize = 128;

/// Deterministic, cycle-safe, symlink-contained directory tree walker.
///
/// - Canonicalizes the root with `dunce::canonicalize` into a [`ContainedRoot`].
/// - Sorts entries by `file_name()` for cross-OS determinism.
/// - Tracks only *active* recursion ancestors (popping on exit) so valid DAG
///   symlinks succeed while true directory cycles fail closed.
/// - Enforces [`MAX_WALK_ENTRIES`] and [`MAX_WALK_DEPTH`] so adversarial 0-byte
///   symlink diamonds cannot hang CPU or exhaust memory.
/// - Propagates all `read_dir` and `metadata` errors (Invariant 37).
pub fn walk_contained_files(root_dir: &Path) -> Result<Vec<ContainedFileEntry>> {
    walk_contained_files_with_limits(root_dir, MAX_WALK_ENTRIES, MAX_WALK_DEPTH)
}

/// Variant of [`walk_contained_files`] with explicit entry-count and recursion-depth caps.
pub fn walk_contained_files_with_limits(
    root_dir: &Path,
    max_entries: usize,
    max_depth: usize,
) -> Result<Vec<ContainedFileEntry>> {
    let canonical_root = ContainedRoot::from_canonical_path(
        dunce::canonicalize(root_dir)
            .with_context(|| format!("Canonicalizing directory root `{}`", root_dir.display()))?,
    );
    let mut active_ancestors = HashSet::new();
    active_ancestors.insert(normalize_for_containment(canonical_root.as_path()).into_owned());
    let mut out = Vec::new();
    let mut visited_entries = 0usize;
    walk_recursive(
        &canonical_root,
        canonical_root.as_path(),
        Path::new(""),
        &mut active_ancestors,
        &mut out,
        0,
        &mut visited_entries,
        max_entries,
        max_depth,
    )?;
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn walk_recursive(
    root: &ContainedRoot,
    current_dir: &Path,
    rel_prefix: &Path,
    active_ancestors: &mut HashSet<PathBuf>,
    out: &mut Vec<ContainedFileEntry>,
    depth: usize,
    visited_entries: &mut usize,
    max_entries: usize,
    max_depth: usize,
) -> Result<()> {
    ensure!(
        depth <= max_depth,
        "Directory walk depth ({depth}) exceeded maximum ({max_depth}) at `{}`",
        current_dir.display()
    );
    let mut entries: Vec<std::fs::DirEntry> = std::fs::read_dir(current_dir)
        .with_context(|| format!("Reading directory `{}`", current_dir.display()))?
        .collect::<std::io::Result<Vec<_>>>()
        .with_context(|| format!("Iterating directory `{}`", current_dir.display()))?;
    entries.sort_by_key(|e| e.file_name());

    for item in entries {
        *visited_entries = visited_entries.saturating_add(1);
        ensure!(
            *visited_entries <= max_entries,
            "Directory walk entry count exceeded maximum ({max_entries}) at `{}`",
            current_dir.display()
        );
        let name = item.file_name();
        let child_path = item.path();
        let child_rel = rel_prefix.join(&name);
        let ftype = item
            .file_type()
            .with_context(|| format!("Inspecting file type of `{}`", child_path.display()))?;

        if ftype.is_dir() {
            let canon_dir = dunce::canonicalize(&child_path).with_context(|| {
                format!("Canonicalizing subdirectory `{}`", child_path.display())
            })?;
            ensure!(
                root.contains(&canon_dir),
                "Directory `{}` escapes root `{}`",
                child_path.display(),
                root.as_path().display()
            );
            let ancestor_key = normalize_for_containment(&canon_dir).into_owned();
            ensure!(
                active_ancestors.insert(ancestor_key.clone()),
                "Directory cycle detected at `{}`",
                child_path.display()
            );
            let res = walk_recursive(
                root,
                &canon_dir,
                &child_rel,
                active_ancestors,
                out,
                depth + 1,
                visited_entries,
                max_entries,
                max_depth,
            );
            active_ancestors.remove(&ancestor_key);
            res?;
        } else if ftype.is_file() {
            out.push(ContainedFileEntry {
                relative_path: child_rel,
                canonical_source: child_path,
            });
        } else if ftype.is_symlink() {
            let resolved = dunce::canonicalize(&child_path)
                .with_context(|| format!("Resolving symlink `{}`", child_path.display()))?;
            ensure!(
                root.contains(&resolved),
                "Symlink `{}` resolves to `{}` outside root `{}`",
                child_path.display(),
                resolved.display(),
                root.as_path().display()
            );
            let meta = std::fs::metadata(&resolved).with_context(|| {
                format!(
                    "Reading metadata for symlink target `{}`",
                    resolved.display()
                )
            })?;
            if meta.is_dir() {
                let ancestor_key = normalize_for_containment(&resolved).into_owned();
                ensure!(
                    active_ancestors.insert(ancestor_key.clone()),
                    "Symlink directory cycle detected at `{}` -> `{}`",
                    child_path.display(),
                    resolved.display()
                );
                let res = walk_recursive(
                    root,
                    &resolved,
                    &child_rel,
                    active_ancestors,
                    out,
                    depth + 1,
                    visited_entries,
                    max_entries,
                    max_depth,
                );
                active_ancestors.remove(&ancestor_key);
                res?;
            } else if meta.is_file() {
                out.push(ContainedFileEntry {
                    relative_path: child_rel,
                    canonical_source: resolved,
                });
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_walk_contained_files_deterministic_and_dag_symlinks() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().join("root");
        std::fs::create_dir_all(root.join("shared"))?;
        std::fs::write(root.join("shared/data.txt"), b"shared")?;
        std::fs::write(root.join("z.txt"), b"z")?;
        std::fs::write(root.join("a.txt"), b"a")?;

        #[cfg(unix)]
        {
            // Valid internal file symlink and DAG directory symlinks (two aliases to `shared`)
            std::os::unix::fs::symlink(Path::new("a.txt"), root.join("link_a.txt"))?;
            std::os::unix::fs::symlink(Path::new("shared"), root.join("alias_1"))?;
            std::os::unix::fs::symlink(Path::new("shared"), root.join("alias_2"))?;
        }

        let entries = walk_contained_files(&root)?;
        let rels: Vec<String> = entries
            .iter()
            .map(|e| e.relative_path.to_string_lossy().replace('\\', "/"))
            .collect();

        #[cfg(unix)]
        assert_eq!(
            rels,
            vec![
                "a.txt",
                "alias_1/data.txt",
                "alias_2/data.txt",
                "link_a.txt",
                "shared/data.txt",
                "z.txt",
            ]
        );
        #[cfg(not(unix))]
        assert_eq!(rels, vec!["a.txt", "shared/data.txt", "z.txt"]);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn test_walk_contained_files_rejects_escape_and_cycle() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let outside = dir.path().join("secret.txt");
        std::fs::write(&outside, b"secret")?;

        // 1. Escaping symlink must fail closed
        let esc_root = dir.path().join("esc");
        std::fs::create_dir_all(&esc_root)?;
        std::os::unix::fs::symlink(Path::new("../secret.txt"), esc_root.join("leak.txt"))?;
        let err = walk_contained_files(&esc_root).expect_err("escaping symlink must fail");
        assert!(err.to_string().contains("outside root"), "got: {err:#}");

        // 2. Cyclic directory symlink must fail closed
        let cyc_root = dir.path().join("cyc");
        std::fs::create_dir_all(cyc_root.join("sub"))?;
        std::os::unix::fs::symlink(Path::new(".."), cyc_root.join("sub/back"))?;
        let err = walk_contained_files(&cyc_root).expect_err("cyclic symlink must fail");
        assert!(err.to_string().contains("cycle"), "got: {err:#}");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn test_walk_contained_files_enforces_entry_and_depth_caps() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().join("dag");
        let leaf = root.join("leaf");
        std::fs::create_dir_all(&leaf)?;
        std::fs::write(leaf.join("a.txt"), b"")?;
        std::fs::write(leaf.join("b.txt"), b"")?;
        // 2-level diamond expanding > 4 entries
        std::fs::create_dir_all(root.join("l1"))?;
        std::os::unix::fs::symlink("../leaf", root.join("l1/x"))?;
        std::os::unix::fs::symlink("../leaf", root.join("l1/y"))?;

        let err = walk_contained_files_with_limits(&root, 4, 16)
            .expect_err("entry cap must stop diamond expansion");
        assert!(err.to_string().contains("entry count"), "got: {err:#}");

        let depth_err = walk_contained_files_with_limits(&root, 100, 1)
            .expect_err("depth cap must stop deep recursion");
        assert!(
            depth_err.to_string().contains("depth"),
            "got: {depth_err:#}"
        );
        Ok(())
    }
}
