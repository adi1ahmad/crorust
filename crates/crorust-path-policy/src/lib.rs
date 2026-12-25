//! Dependency-free path containment, normalization, and archive entry sanitization policy.
//!
//! Shared by both `crorust-common` (ZIP/TAR/archive extraction) and `crorust-runtime-stub`
//! (AppImage Type 2 SquashFS launcher) to guarantee identical traversal and symlink-chain
//! defenses without pulling `anyhow` or other crates into the minimal runtime stub.

use std::borrow::Cow;
use std::fmt;
use std::path::{Component, Path, PathBuf};

/// Maximum number of on-disk symlink hops followed while resolving a relative link target.
pub const MAX_SYMLINK_HOPS: usize = 40;

pub mod elf_squashfs;

/// Typed error returned by path policy validation and containment checks.
#[allow(missing_docs)]
#[derive(Debug)]
pub enum PathPolicyError {
    EscapesRoot {
        path: PathBuf,
        root: Option<PathBuf>,
    },
    EmptyPath {
        path: PathBuf,
    },
    UnsafeComponent {
        path: PathBuf,
    },
    PrefixNotAllowed {
        path: PathBuf,
        prefix: String,
    },
    ParentTraversal {
        path: PathBuf,
    },
    NonUtf8Segment {
        path: PathBuf,
        detail: String,
    },
    NonRelativeLinkTarget {
        target: PathBuf,
    },
    SymlinkLoop {
        path: PathBuf,
        max_hops: usize,
    },
    AbsoluteChainedSymlink {
        link: PathBuf,
        target: PathBuf,
    },
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
}

impl fmt::Display for PathPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EscapesRoot {
                path,
                root: Some(root),
            } => write!(
                f,
                "path `{}` escapes root `{}`",
                path.display(),
                root.display()
            ),
            Self::EscapesRoot { path, root: None } => {
                write!(f, "entry `{}` escapes destination root", path.display())
            }
            Self::EmptyPath { path } => {
                write!(f, "entry path cannot be empty: `{}`", path.display())
            }
            Self::UnsafeComponent { path } => {
                write!(f, "unsafe path component in entry `{}`", path.display())
            }
            Self::PrefixNotAllowed { path, prefix } => write!(
                f,
                "Invalid ZIP entry path `{}`: filesystem prefix `{prefix}` is not allowed in archive entries",
                path.display()
            ),
            Self::ParentTraversal { path } => write!(
                f,
                "ZIP entry path `{}`: parent directory traversal ('..') is strictly prohibited",
                path.display()
            ),
            Self::NonUtf8Segment { path, detail } => write!(
                f,
                "Invalid non-UTF-8 path segment in ZIP entry `{}`: {detail}. All entry paths in APK, MSIX, and IPA packages must be valid UTF-8.",
                path.display()
            ),
            Self::NonRelativeLinkTarget { target } => write!(
                f,
                "non-relative link target `{}` is prohibited",
                target.display()
            ),
            Self::SymlinkLoop { path, max_hops } => write!(
                f,
                "symlink loop exceeded {max_hops} hops at `{}`",
                path.display()
            ),
            Self::AbsoluteChainedSymlink { link, target } => write!(
                f,
                "chained symlink `{}` points to absolute path `{}`",
                link.display(),
                target.display()
            ),
            Self::Io { path, source } => {
                write!(f, "I/O error inspecting `{}`: {source}", path.display())
            }
        }
    }
}

impl std::error::Error for PathPolicyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Strips Windows verbatim prefixes (`\\?\` and `\\?\UNC\`) for path
/// containment comparisons so a long canonical path (`>= 260` chars, where
/// `dunce::canonicalize` preserves `\\?\`) matches a short canonical root
/// (where `dunce::canonicalize` stripped `\\?\`).
///
/// Only use the normalized path for prefix checks; keep the original path
/// for filesystem I/O so long-path syscalls continue to work on Windows.
pub fn normalize_for_containment(path: &Path) -> Cow<'_, Path> {
    if let Some(s) = path.to_str() {
        if let Some(unc_rest) = s.strip_prefix(r"\\?\UNC\") {
            return Cow::Owned(PathBuf::from(format!(r"\\{unc_rest}")));
        }
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            return Cow::Borrowed(Path::new(rest));
        }
    }
    Cow::Borrowed(path)
}

/// Returns `true` if `candidate` is equal to or strictly inside `root`,
/// tolerating Windows `\\?\` / `\\?\UNC\` verbatim-prefix asymmetry between
/// short (`< 260` chars) and long (`>= 260` chars) canonical paths.
pub fn is_path_contained(candidate: &Path, root: &Path) -> bool {
    normalize_for_containment(candidate).starts_with(normalize_for_containment(root))
}

fn has_windows_drive_prefix(segment: &str) -> bool {
    let b = segment.as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

/// Validates a single UTF-8 segment against cross-host traversal hazards (`\`, `C:`, `\0`).
fn split_cross_host_segments<'a>(
    raw: &'a str,
    orig_path: &Path,
    allow_leading_sep: bool,
) -> Result<Vec<&'a str>, PathPolicyError> {
    if raw.contains('\0') {
        return Err(PathPolicyError::UnsafeComponent {
            path: orig_path.to_path_buf(),
        });
    }
    if !allow_leading_sep && (raw.starts_with('/') || raw.starts_with('\\')) {
        return Err(PathPolicyError::EscapesRoot {
            path: orig_path.to_path_buf(),
            root: None,
        });
    }
    let mut out = Vec::new();
    for seg in raw.split(['/', '\\']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(PathPolicyError::ParentTraversal {
                path: orig_path.to_path_buf(),
            });
        }
        if has_windows_drive_prefix(seg) {
            return Err(PathPolicyError::PrefixNotAllowed {
                path: orig_path.to_path_buf(),
                prefix: seg[..2].to_string(),
            });
        }
        out.push(seg);
    }
    Ok(out)
}

/// Validates that a TAR entry path is strictly relative with no `..`, root, or prefix components.
pub fn validate_safe_relative_tar_path(path: &Path) -> Result<PathBuf, PathPolicyError> {
    if let Some(raw_str) = path.to_str() {
        let segs = split_cross_host_segments(raw_str, path, false).map_err(|err| match err {
            PathPolicyError::ParentTraversal { .. } | PathPolicyError::PrefixNotAllowed { .. } => {
                PathPolicyError::EscapesRoot {
                    path: path.to_path_buf(),
                    root: None,
                }
            }
            other => other,
        })?;
        if segs.is_empty() {
            return Err(PathPolicyError::EmptyPath {
                path: path.to_path_buf(),
            });
        }
        let mut clean = PathBuf::new();
        for seg in segs {
            clean.push(seg);
        }
        return Ok(clean);
    }
    let mut clean = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Normal(seg) => {
                #[cfg(unix)]
                {
                    use std::os::unix::ffi::OsStrExt;
                    if seg.as_bytes().contains(&b'\\') || seg.as_bytes().contains(&0) {
                        return Err(PathPolicyError::UnsafeComponent {
                            path: path.to_path_buf(),
                        });
                    }
                }
                clean.push(seg);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(PathPolicyError::EscapesRoot {
                    path: path.to_path_buf(),
                    root: None,
                });
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(PathPolicyError::EmptyPath {
            path: path.to_path_buf(),
        });
    }
    Ok(clean)
}

/// Sanitizes an archive entry path into a relative `PathBuf` by stripping leading `/` and `.`
/// components while rejecting `..` and Windows drive/UNC prefixes.
///
/// Unlike [`validate_safe_relative_tar_path`], a root-only path such as `"/"` returns an empty
/// `PathBuf` so callers like SquashFS root-node extraction can handle it as the root directory.
pub fn sanitize_relative_path(raw: &Path) -> Result<PathBuf, PathPolicyError> {
    if let Some(s) = raw.to_str() {
        let segs = split_cross_host_segments(s, raw, true).map_err(|err| match err {
            PathPolicyError::ParentTraversal { .. } | PathPolicyError::PrefixNotAllowed { .. } => {
                PathPolicyError::UnsafeComponent {
                    path: raw.to_path_buf(),
                }
            }
            other => other,
        })?;
        let mut clean = PathBuf::new();
        for seg in segs {
            clean.push(seg);
        }
        return Ok(clean);
    }
    let mut clean = PathBuf::new();
    for comp in raw.components() {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(part) => {
                #[cfg(unix)]
                {
                    use std::os::unix::ffi::OsStrExt;
                    if part.as_bytes().contains(&b'\\') || part.as_bytes().contains(&0) {
                        return Err(PathPolicyError::UnsafeComponent {
                            path: raw.to_path_buf(),
                        });
                    }
                }
                clean.push(part);
            }
            Component::ParentDir | Component::Prefix(_) => {
                return Err(PathPolicyError::UnsafeComponent {
                    path: raw.to_path_buf(),
                });
            }
        }
    }
    Ok(clean)
}

/// Normalizes a ZIP entry path into forward-slash-separated UTF-8 components, rejecting
/// filesystem prefixes, `..` traversal, non-UTF-8 segments, and empty paths.
pub fn normalize_zip_entry_path(dest: &Path) -> Result<String, PathPolicyError> {
    if let Some(s) = dest.to_str() {
        let segs = split_cross_host_segments(s, dest, true)?;
        if segs.is_empty() {
            return Err(PathPolicyError::EmptyPath {
                path: dest.to_path_buf(),
            });
        }
        return Ok(segs.join("/"));
    }

    let mut path_components = Vec::new();

    for comp in dest.components() {
        match comp {
            Component::Prefix(prefix) => {
                return Err(PathPolicyError::PrefixNotAllowed {
                    path: dest.to_path_buf(),
                    prefix: prefix.as_os_str().to_string_lossy().into_owned(),
                });
            }
            Component::RootDir | Component::CurDir => continue,
            Component::ParentDir => {
                return Err(PathPolicyError::ParentTraversal {
                    path: dest.to_path_buf(),
                });
            }
            Component::Normal(segment) => match segment.to_str() {
                Some(valid_str) => path_components.push(valid_str),
                None => {
                    #[cfg(unix)]
                    let detail = {
                        use std::os::unix::ffi::OsStrExt;
                        let raw_bytes = segment.as_bytes();
                        let hex_repr: String =
                            raw_bytes.iter().map(|b| format!("\\x{:02x}", b)).collect();
                        format!("segment contains raw bytes `{hex_repr}`")
                    };
                    #[cfg(not(unix))]
                    let detail = format!(
                        "`{}` contains invalid Unicode or unpaired surrogates",
                        segment.to_string_lossy()
                    );
                    return Err(PathPolicyError::NonUtf8Segment {
                        path: dest.to_path_buf(),
                        detail,
                    });
                }
            },
        }
    }

    if path_components.is_empty() {
        return Err(PathPolicyError::EmptyPath {
            path: dest.to_path_buf(),
        });
    }

    Ok(path_components.join("/"))
}

/// Resolves `start_dir` + `rel_target` step by step, following any existing
/// symlinks on disk (up to `MAX_SYMLINK_HOPS`) before applying `..` so
/// chained symlinks cannot bypass lexical containment.
pub fn resolve_contained_path(
    canonical_root: &Path,
    start_dir: &Path,
    rel_target: &Path,
    hops: &mut usize,
) -> Result<PathBuf, PathPolicyError> {
    let empty = std::collections::HashMap::new();
    resolve_contained_path_with_virtual_links(canonical_root, start_dir, rel_target, hops, &empty)
}

/// Resolves `start_dir` + `rel_target` step by step, following both virtual
/// links (for platforms/phases where symlinks are not materialized on disk)
/// and existing on-disk symlinks (up to `MAX_SYMLINK_HOPS`) before applying
/// `..` so chained symlinks and loops cannot bypass containment.
pub fn resolve_contained_path_with_virtual_links(
    canonical_root: &Path,
    start_dir: &Path,
    rel_target: &Path,
    hops: &mut usize,
    virtual_links: &std::collections::HashMap<PathBuf, PathBuf>,
) -> Result<PathBuf, PathPolicyError> {
    let mut current = start_dir.to_path_buf();
    for comp in rel_target.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => {
                current.push(seg);
                let link_dest = if let Some(target) = virtual_links
                    .get(&current)
                    .or_else(|| virtual_links.get(normalize_for_containment(&current).as_ref()))
                {
                    Some(target.clone())
                } else if let Ok(meta) = std::fs::symlink_metadata(&current) {
                    if meta.file_type().is_symlink() {
                        Some(std::fs::read_link(&current).map_err(|source| {
                            PathPolicyError::Io {
                                path: current.clone(),
                                source,
                            }
                        })?)
                    } else {
                        None
                    }
                } else {
                    None
                };

                if let Some(link_dest) = link_dest {
                    *hops += 1;
                    if *hops > MAX_SYMLINK_HOPS {
                        return Err(PathPolicyError::SymlinkLoop {
                            path: current,
                            max_hops: MAX_SYMLINK_HOPS,
                        });
                    }
                    if link_dest.is_absolute() {
                        return Err(PathPolicyError::AbsoluteChainedSymlink {
                            link: current,
                            target: link_dest,
                        });
                    }
                    let parent = current.parent().unwrap_or(canonical_root).to_path_buf();
                    current = resolve_contained_path_with_virtual_links(
                        canonical_root,
                        &parent,
                        &link_dest,
                        hops,
                        virtual_links,
                    )?;
                }
            }
            Component::ParentDir => {
                let popped = current.pop();
                if !(popped && is_path_contained(&current, canonical_root)) {
                    return Err(PathPolicyError::EscapesRoot {
                        path: rel_target.to_path_buf(),
                        root: Some(canonical_root.to_path_buf()),
                    });
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(PathPolicyError::NonRelativeLinkTarget {
                    target: rel_target.to_path_buf(),
                });
            }
        }
    }

    if !is_path_contained(&current, canonical_root) {
        return Err(PathPolicyError::EscapesRoot {
            path: current,
            root: Some(canonical_root.to_path_buf()),
        });
    }
    Ok(current)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_safe_relative_tar_path() {
        assert_eq!(
            validate_safe_relative_tar_path(Path::new("./a/b/c.txt")).unwrap(),
            PathBuf::from("a/b/c.txt")
        );
        assert!(matches!(
            validate_safe_relative_tar_path(Path::new("../escape")),
            Err(PathPolicyError::EscapesRoot { .. })
        ));
        assert!(matches!(
            validate_safe_relative_tar_path(Path::new("/abs/path")),
            Err(PathPolicyError::EscapesRoot { .. })
        ));
        assert!(matches!(
            validate_safe_relative_tar_path(Path::new(".")),
            Err(PathPolicyError::EmptyPath { .. })
        ));
    }

    #[test]
    fn test_sanitize_relative_path() {
        assert_eq!(
            sanitize_relative_path(Path::new("/usr/bin/app")).unwrap(),
            PathBuf::from("usr/bin/app")
        );
        assert_eq!(
            sanitize_relative_path(Path::new("/")).unwrap(),
            PathBuf::new()
        );
        assert!(matches!(
            sanitize_relative_path(Path::new("../etc/passwd")),
            Err(PathPolicyError::UnsafeComponent { .. })
        ));
        assert!(matches!(
            sanitize_relative_path(Path::new("/usr/../../etc/passwd")),
            Err(PathPolicyError::UnsafeComponent { .. })
        ));
    }

    #[test]
    fn test_normalize_zip_entry_path() {
        assert_eq!(
            normalize_zip_entry_path(Path::new("/lib/./x86_64/app.so")).unwrap(),
            "lib/x86_64/app.so"
        );
        assert!(matches!(
            normalize_zip_entry_path(Path::new("a/../b")),
            Err(PathPolicyError::ParentTraversal { .. })
        ));
        assert!(matches!(
            normalize_zip_entry_path(Path::new("")),
            Err(PathPolicyError::EmptyPath { .. })
        ));
    }

    #[test]
    fn test_is_path_contained_windows_verbatim_prefixes() {
        assert_eq!(
            normalize_for_containment(Path::new(r"\\?\C:\work\out\file.txt")),
            Path::new(r"C:\work\out\file.txt")
        );
        #[cfg(windows)]
        {
            assert!(is_path_contained(
                Path::new(r"\\?\C:\work\out\file.txt"),
                Path::new(r"C:\work\out")
            ));
            assert!(!is_path_contained(
                Path::new(r"\\?\C:\work\other\file.txt"),
                Path::new(r"C:\work\out")
            ));
        }
        #[cfg(not(windows))]
        {
            assert!(is_path_contained(
                Path::new("/work/out/file.txt"),
                Path::new("/work/out")
            ));
            assert!(!is_path_contained(
                Path::new("/work/other/file.txt"),
                Path::new("/work/out")
            ));
        }
    }

    #[test]
    fn cross_host_backslash_drive_prefix_and_nul_rejected_on_all_oses() {
        assert!(normalize_zip_entry_path(Path::new(r"lib\..\evil.so")).is_err());
        assert!(normalize_zip_entry_path(Path::new("C:/Windows/evil.dll")).is_err());
        assert!(normalize_zip_entry_path(Path::new("C:\\Windows\\evil.dll")).is_err());
        assert!(normalize_zip_entry_path(Path::new("ok/file\0.txt")).is_err());
        assert!(validate_safe_relative_tar_path(Path::new(r"..\escape")).is_err());
        assert!(validate_safe_relative_tar_path(Path::new("D:/secret")).is_err());
        assert!(sanitize_relative_path(Path::new(r"a\..\b")).is_err());
        assert_eq!(
            normalize_zip_entry_path(Path::new(r"a\b\c.txt")).unwrap(),
            "a/b/c.txt"
        );
    }

    #[test]
    fn elf64_scanner_rejects_oob_section_and_shf_alloc_sig() {
        use std::io::Cursor;
        // Truncated header
        assert!(
            elf_squashfs::scan_elf64_appimage_layout(&mut Cursor::new(&[0u8; 32]), 32, false)
                .is_err()
        );
        // Superblock validator rejects non-power-of-two block_size
        let mut sb = [0u8; 96];
        sb[0..4].copy_from_slice(b"hsqs");
        sb[12..16].copy_from_slice(&3000u32.to_le_bytes());
        sb[28..30].copy_from_slice(&4u16.to_le_bytes());
        assert!(!elf_squashfs::is_valid_squashfs_v4_superblock(&sb));
        sb[12..16].copy_from_slice(&131072u32.to_le_bytes());
        assert!(elf_squashfs::is_valid_squashfs_v4_superblock(&sb));
    }
}
