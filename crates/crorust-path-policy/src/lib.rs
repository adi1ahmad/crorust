#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::print_stdout, clippy::print_stderr))]
#![warn(missing_docs)]
#![doc(
    html_logo_url = "https://raw.githubusercontent.com/adi1ahmad/crorust/main/crorust.png",
    html_favicon_url = "https://raw.githubusercontent.com/adi1ahmad/crorust/main/templates/crorust.ruxt/assets/icon_192.png"
)]

//! Dependency-free path containment, normalization, and archive entry sanitization policy.
//!
//! Part of [crorust](https://crorust.com) · [crates.io](https://crates.io/crates/crorust-path-policy) · [GitHub](https://github.com/adi1ahmad/crorust)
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
#[non_exhaustive]
#[derive(Debug)]
pub enum PathPolicyError {
    /// A candidate path or resolved symlink escapes the containment root.
    EscapesRoot {
        /// Offending path.
        path: PathBuf,
        /// Containment root when known.
        root: Option<PathBuf>,
    },
    /// An archive entry path is empty or normalizes to empty.
    EmptyPath {
        /// Original entry path.
        path: PathBuf,
    },
    /// A path segment contains an unsafe character, trailing dot/space, or reserved DOS device name.
    UnsafeComponent {
        /// Original entry path.
        path: PathBuf,
    },
    /// An archive entry includes a forbidden filesystem prefix (drive letter or UNC path).
    PrefixNotAllowed {
        /// Original entry path.
        path: PathBuf,
        /// Rejected prefix text.
        prefix: String,
    },
    /// An archive entry attempts parent-directory traversal (`..`).
    ParentTraversal {
        /// Original entry path.
        path: PathBuf,
    },
    /// An archive entry contains a non-UTF-8 segment where UTF-8 is required.
    NonUtf8Segment {
        /// Original entry path.
        path: PathBuf,
        /// Diagnostic detail describing the invalid bytes.
        detail: String,
    },
    /// A symbolic link target is absolute or otherwise not strictly relative.
    NonRelativeLinkTarget {
        /// Rejected link target.
        target: PathBuf,
    },
    /// Symlink resolution exceeded the maximum hop count.
    SymlinkLoop {
        /// Path being resolved when the hop cap tripped.
        path: PathBuf,
        /// Maximum allowed hops.
        max_hops: usize,
    },
    /// A chained symlink resolves to an absolute path.
    AbsoluteChainedSymlink {
        /// Symlink location.
        link: PathBuf,
        /// Absolute target path.
        target: PathBuf,
    },
    /// Filesystem I/O failed while inspecting a path or symlink.
    Io {
        /// Path being inspected.
        path: PathBuf,
        /// Underlying OS I/O error.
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
                "Invalid archive entry path `{}`: filesystem prefix `{prefix}` is not allowed in archive entries",
                path.display()
            ),
            Self::ParentTraversal { path } => write!(
                f,
                "Archive entry path `{}`: parent directory traversal ('..') is strictly prohibited",
                path.display()
            ),
            Self::NonUtf8Segment { path, detail } => write!(
                f,
                "Invalid non-UTF-8 path segment in archive entry `{}`: {detail}. All entry paths in APK, MSIX, and IPA packages must be valid UTF-8.",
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
    #[cfg(windows)]
    {
        use std::os::windows::ffi::{OsStrExt, OsStringExt};
        let units: Vec<u16> = path.as_os_str().encode_wide().collect();
        const VERBATIM_UNC: [u16; 8] = [
            b'\\' as u16,
            b'\\' as u16,
            b'?' as u16,
            b'\\' as u16,
            b'U' as u16,
            b'N' as u16,
            b'C' as u16,
            b'\\' as u16,
        ];
        const VERBATIM: [u16; 4] = [b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16];
        if units.starts_with(&VERBATIM_UNC) {
            let mut out = Vec::with_capacity(2 + units.len() - VERBATIM_UNC.len());
            out.push(b'\\' as u16);
            out.push(b'\\' as u16);
            out.extend_from_slice(&units[VERBATIM_UNC.len()..]);
            return Cow::Owned(PathBuf::from(std::ffi::OsString::from_wide(&out)));
        }
        if units.starts_with(&VERBATIM) {
            return Cow::Owned(PathBuf::from(std::ffi::OsString::from_wide(
                &units[VERBATIM.len()..],
            )));
        }
    }
    Cow::Borrowed(path)
}

/// Returns `true` if `candidate` is equal to or strictly inside `root`,
/// tolerating Windows `\\?\` / `\\?\UNC\` verbatim-prefix asymmetry between
/// short (`< 260` chars) and long (`>= 260` chars) canonical paths.
pub fn is_path_contained(candidate: &Path, root: &Path) -> bool {
    let norm_cand = normalize_for_containment(candidate);
    let norm_root = normalize_for_containment(root);
    #[cfg(windows)]
    {
        let mut c_iter = norm_cand.components();
        let mut r_iter = norm_root.components();
        loop {
            match (r_iter.next(), c_iter.next()) {
                (None, _) => return true,
                (Some(_), None) => return false,
                (Some(Component::Prefix(rp)), Some(Component::Prefix(cp))) => {
                    let rs = rp.as_os_str().to_string_lossy().to_ascii_lowercase();
                    let cs = cp.as_os_str().to_string_lossy().to_ascii_lowercase();
                    if rs != cs {
                        return false;
                    }
                }
                (Some(r), Some(c)) => {
                    if r != c {
                        return false;
                    }
                }
            }
        }
    }
    #[cfg(not(windows))]
    {
        norm_cand.starts_with(norm_root)
    }
}

/// A canonicalized root directory that enforces type-safe path containment.
///
/// Wrapping the root in a distinct type makes swapping `(candidate, root)`
/// arguments a compile-time error rather than an inverted security check.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ContainedRoot {
    canonical: PathBuf,
}

impl ContainedRoot {
    /// Wraps an already-canonicalized root path (e.g. from `dunce::canonicalize`).
    pub fn from_canonical_path(canonical: PathBuf) -> Self {
        Self { canonical }
    }

    /// Returns the canonicalized root directory path.
    pub fn as_path(&self) -> &Path {
        &self.canonical
    }

    /// Returns `true` if `candidate` is equal to or strictly inside `self`.
    pub fn contains(&self, candidate: &Path) -> bool {
        is_path_contained(candidate, &self.canonical)
    }

    /// Resolves `start_dir + rel_target` step by step, rejecting escapes,
    /// cross-host separators, empty targets, and symlink loops.
    pub fn resolve_contained_path(
        &self,
        start_dir: &Path,
        rel_target: &Path,
        hops: &mut usize,
    ) -> Result<PathBuf, PathPolicyError> {
        resolve_contained_path(&self.canonical, start_dir, rel_target, hops)
    }

    /// Virtual-link-aware counterpart to [`Self::resolve_contained_path`].
    pub fn resolve_contained_path_with_virtual_links(
        &self,
        start_dir: &Path,
        rel_target: &Path,
        hops: &mut usize,
        virtual_links: &std::collections::HashMap<PathBuf, PathBuf>,
    ) -> Result<PathBuf, PathPolicyError> {
        resolve_contained_path_with_virtual_links(
            &self.canonical,
            start_dir,
            rel_target,
            hops,
            virtual_links,
        )
    }
}

impl AsRef<Path> for ContainedRoot {
    fn as_ref(&self) -> &Path {
        &self.canonical
    }
}

fn has_windows_drive_prefix_bytes(b: &[u8]) -> bool {
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

fn has_windows_drive_prefix(segment: &str) -> bool {
    has_windows_drive_prefix_bytes(segment.as_bytes())
}

fn validate_non_utf8_normal_segment(
    seg: &std::ffi::OsStr,
    orig_path: &Path,
    allow_leading_sep: bool,
) -> Result<Vec<std::ffi::OsString>, PathPolicyError> {
    if let Some(valid) = seg.to_str() {
        let segs = split_cross_host_segments(valid, orig_path, allow_leading_sep)?;
        return Ok(segs.into_iter().map(std::ffi::OsString::from).collect());
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let bytes = seg.as_bytes();
        if bytes.contains(&b'\\') || bytes.contains(&0) {
            return Err(PathPolicyError::UnsafeComponent {
                path: orig_path.to_path_buf(),
            });
        }
        if has_windows_drive_prefix_bytes(bytes) {
            return Err(PathPolicyError::PrefixNotAllowed {
                path: orig_path.to_path_buf(),
                prefix: String::from_utf8_lossy(&bytes[..2]).into_owned(),
            });
        }
        // Mirror UTF-8 Windows safety checks on raw bytes: reject NTFS ADS (`:`),
        // trailing dot/space, and reserved DOS device stems even when later bytes are non-UTF-8.
        if bytes.contains(&b':')
            || matches!(bytes.last(), Some(b'.' | b' '))
            || is_windows_reserved_device_name_bytes(bytes)
        {
            return Err(PathPolicyError::UnsafeComponent {
                path: orig_path.to_path_buf(),
            });
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        let units: Vec<u16> = seg.encode_wide().collect();
        if units.contains(&(b'\\' as u16)) || units.contains(&0) {
            return Err(PathPolicyError::UnsafeComponent {
                path: orig_path.to_path_buf(),
            });
        }
        if units.len() >= 2
            && units[0] <= 0x7F
            && (units[0] as u8).is_ascii_alphabetic()
            && units[1] == b':' as u16
        {
            return Err(PathPolicyError::PrefixNotAllowed {
                path: orig_path.to_path_buf(),
                prefix: format!("{}:", units[0] as u8 as char),
            });
        }
        if units.contains(&(b':' as u16))
            || matches!(units.last(), Some(&u) if u == b'.' as u16 || u == b' ' as u16)
            || is_windows_reserved_device_name_u16(&units)
        {
            return Err(PathPolicyError::UnsafeComponent {
                path: orig_path.to_path_buf(),
            });
        }
    }
    Ok(vec![seg.to_os_string()])
}

#[cfg(unix)]
fn is_windows_reserved_device_name_bytes(seg: &[u8]) -> bool {
    let stem = seg.split(|&b| b == b'.').next().unwrap_or(seg);
    let Some(stem_str) = std::str::from_utf8(stem).ok() else {
        return false;
    };
    is_windows_reserved_device_name(stem_str)
}

#[cfg(windows)]
fn is_windows_reserved_device_name_u16(seg: &[u16]) -> bool {
    let stem = seg.split(|&u| u == b'.' as u16).next().unwrap_or(seg);
    if stem.len() > 4 || stem.iter().any(|&u| u > 0x7F) {
        return false;
    }
    let bytes: Vec<u8> = stem.iter().map(|&u| u as u8).collect();
    std::str::from_utf8(&bytes)
        .map(is_windows_reserved_device_name)
        .unwrap_or(false)
}

fn is_windows_unc_or_device_prefix(raw: &str) -> bool {
    raw.starts_with(r"\\") || raw.starts_with("//")
}

fn is_windows_reserved_device_name(seg: &str) -> bool {
    // Strip optional extension (`CON.txt` is still reserved on Windows).
    let stem = seg.split('.').next().unwrap_or(seg);
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn validate_segment_windows_safety(seg: &str, orig_path: &Path) -> Result<(), PathPolicyError> {
    if has_windows_drive_prefix(seg) {
        return Err(PathPolicyError::PrefixNotAllowed {
            path: orig_path.to_path_buf(),
            prefix: seg[..2].to_string(),
        });
    }
    // Reject NTFS Alternate Data Streams (`foo:bar`, `foo::$DATA`).
    if seg.contains(':') {
        return Err(PathPolicyError::UnsafeComponent {
            path: orig_path.to_path_buf(),
        });
    }
    // Reject trailing dots or spaces (Win32 silently strips them, causing alias collisions).
    if seg.ends_with('.') || seg.ends_with(' ') {
        return Err(PathPolicyError::UnsafeComponent {
            path: orig_path.to_path_buf(),
        });
    }
    if is_windows_reserved_device_name(seg) {
        return Err(PathPolicyError::UnsafeComponent {
            path: orig_path.to_path_buf(),
        });
    }
    Ok(())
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
    if is_windows_unc_or_device_prefix(raw) {
        return Err(PathPolicyError::PrefixNotAllowed {
            path: orig_path.to_path_buf(),
            prefix: raw[..2].to_string(),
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
        validate_segment_windows_safety(seg, orig_path)?;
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
                let parts =
                    validate_non_utf8_normal_segment(seg, path, false).map_err(
                        |err| match err {
                            PathPolicyError::ParentTraversal { .. }
                            | PathPolicyError::PrefixNotAllowed { .. } => {
                                PathPolicyError::EscapesRoot {
                                    path: path.to_path_buf(),
                                    root: None,
                                }
                            }
                            other => other,
                        },
                    )?;
                for part in parts {
                    clean.push(part);
                }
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
                let parts =
                    validate_non_utf8_normal_segment(part, raw, true).map_err(|err| match err {
                        PathPolicyError::ParentTraversal { .. }
                        | PathPolicyError::PrefixNotAllowed { .. } => {
                            PathPolicyError::UnsafeComponent {
                                path: raw.to_path_buf(),
                            }
                        }
                        other => other,
                    })?;
                for sub in parts {
                    clean.push(sub);
                }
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
                Some(valid_str) => {
                    let segs = split_cross_host_segments(valid_str, dest, true)?;
                    path_components.extend(segs);
                }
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

enum SymlinkStep {
    Normal(std::ffi::OsString),
    Parent,
}

fn parse_relative_symlink_steps(rel_target: &Path) -> Result<Vec<SymlinkStep>, PathPolicyError> {
    if rel_target.as_os_str().is_empty() {
        return Err(PathPolicyError::EmptyPath {
            path: rel_target.to_path_buf(),
        });
    }
    if let Some(raw) = rel_target.to_str() {
        if raw.contains('\0') {
            return Err(PathPolicyError::UnsafeComponent {
                path: rel_target.to_path_buf(),
            });
        }
        if raw.starts_with('/') || raw.starts_with('\\') || has_windows_drive_prefix(raw) {
            return Err(PathPolicyError::NonRelativeLinkTarget {
                target: rel_target.to_path_buf(),
            });
        }
        let mut steps = Vec::new();
        for seg in raw.split(['/', '\\']) {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if has_windows_drive_prefix(seg) {
                return Err(PathPolicyError::NonRelativeLinkTarget {
                    target: rel_target.to_path_buf(),
                });
            }
            if seg == ".." {
                steps.push(SymlinkStep::Parent);
            } else {
                steps.push(SymlinkStep::Normal(std::ffi::OsString::from(seg)));
            }
        }
        return Ok(steps);
    }

    let mut steps = Vec::new();
    for comp in rel_target.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => steps.push(SymlinkStep::Parent),
            Component::Normal(seg) => {
                if let Some(valid) = seg.to_str() {
                    if valid.contains('\0') {
                        return Err(PathPolicyError::UnsafeComponent {
                            path: rel_target.to_path_buf(),
                        });
                    }
                    if valid.contains('\\') || has_windows_drive_prefix(valid) {
                        return Err(PathPolicyError::NonRelativeLinkTarget {
                            target: rel_target.to_path_buf(),
                        });
                    }
                    steps.push(SymlinkStep::Normal(seg.to_os_string()));
                    continue;
                }
                #[cfg(unix)]
                {
                    use std::os::unix::ffi::OsStrExt;
                    let b = seg.as_bytes();
                    if b.contains(&b'\\') || b.contains(&0) || has_windows_drive_prefix_bytes(b) {
                        return Err(PathPolicyError::NonRelativeLinkTarget {
                            target: rel_target.to_path_buf(),
                        });
                    }
                }
                #[cfg(windows)]
                {
                    use std::os::windows::ffi::OsStrExt;
                    let units: Vec<u16> = seg.encode_wide().collect();
                    if units.contains(&(b'\\' as u16))
                        || units.contains(&0)
                        || (units.len() >= 2
                            && units[0] <= 0x7F
                            && (units[0] as u8).is_ascii_alphabetic()
                            && units[1] == b':' as u16)
                    {
                        return Err(PathPolicyError::NonRelativeLinkTarget {
                            target: rel_target.to_path_buf(),
                        });
                    }
                }
                steps.push(SymlinkStep::Normal(seg.to_os_string()));
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(PathPolicyError::NonRelativeLinkTarget {
                    target: rel_target.to_path_buf(),
                });
            }
        }
    }
    Ok(steps)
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
    let steps = parse_relative_symlink_steps(rel_target)?;
    let mut current = start_dir.to_path_buf();
    for step in steps {
        match step {
            SymlinkStep::Normal(seg) => {
                current.push(&seg);
                let link_dest = if let Some(target) = virtual_links
                    .get(&current)
                    .or_else(|| virtual_links.get(normalize_for_containment(&current).as_ref()))
                {
                    Some(target.clone())
                } else {
                    match std::fs::symlink_metadata(&current) {
                        Ok(meta) if meta.file_type().is_symlink() => {
                            Some(std::fs::read_link(&current).map_err(|source| {
                                PathPolicyError::Io {
                                    path: current.clone(),
                                    source,
                                }
                            })?)
                        }
                        Ok(_) => None,
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                        Err(source) => {
                            return Err(PathPolicyError::Io {
                                path: current,
                                source,
                            });
                        }
                    }
                };

                if let Some(link_dest) = link_dest {
                    *hops += 1;
                    if *hops > MAX_SYMLINK_HOPS {
                        return Err(PathPolicyError::SymlinkLoop {
                            path: current,
                            max_hops: MAX_SYMLINK_HOPS,
                        });
                    }
                    if link_dest.as_os_str().is_empty() {
                        return Err(PathPolicyError::EmptyPath { path: link_dest });
                    }
                    if link_dest.is_absolute()
                        || link_dest.to_str().is_some_and(|s| {
                            s.starts_with('/') || s.starts_with('\\') || has_windows_drive_prefix(s)
                        })
                    {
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
            SymlinkStep::Parent => {
                let popped = current.pop();
                if !(popped && is_path_contained(&current, canonical_root)) {
                    return Err(PathPolicyError::EscapesRoot {
                        path: rel_target.to_path_buf(),
                        root: Some(canonical_root.to_path_buf()),
                    });
                }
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

    #[test]
    fn test_contained_root_blocks_ancestor_escape_and_accepts_descendant() {
        let root = ContainedRoot::from_canonical_path(PathBuf::from("/tmp/project/assets"));
        assert!(root.contains(Path::new("/tmp/project/assets/icons/logo.png")));
        assert!(root.contains(Path::new("/tmp/project/assets")));
        assert!(!root.contains(Path::new("/tmp/project")));
        assert!(!root.contains(Path::new("/")));
    }

    #[test]
    fn test_symlink_target_rejects_empty_backslashes_and_windows_drives() {
        let root = ContainedRoot::from_canonical_path(PathBuf::from("/tmp/root"));
        let start = Path::new("/tmp/root/a/b");
        for bad in [
            "",
            r"..\..\..\etc\passwd",
            r"C:\Windows\System32",
            "C:rel",
            r"\rooted",
        ] {
            let mut hops = 0;
            let res = root.resolve_contained_path(start, Path::new(bad), &mut hops);
            assert!(
                res.is_err(),
                "expected error for bad symlink target `{bad}`"
            );
        }
        // Depth-1 start escapes on two backslash-separated parent hops too.
        let mut hops = 0;
        assert!(root
            .resolve_contained_path(
                Path::new("/tmp/root/a"),
                Path::new(r"..\..\etc\passwd"),
                &mut hops
            )
            .is_err());
    }

    #[cfg(unix)]
    #[test]
    fn test_non_utf8_paths_reject_drive_prefix_and_embedded_backslash() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let drive_non_utf8 = Path::new(OsStr::from_bytes(b"C:\xfffoo"));
        assert!(validate_safe_relative_tar_path(drive_non_utf8).is_err());
        assert!(sanitize_relative_path(drive_non_utf8).is_err());

        let mixed_backslash = Path::new(OsStr::from_bytes(b"a\\..\\b/\xff"));
        assert!(validate_safe_relative_tar_path(mixed_backslash).is_err());
        assert!(sanitize_relative_path(mixed_backslash).is_err());
        assert!(normalize_zip_entry_path(mixed_backslash).is_err());
    }

    #[test]
    fn test_rejects_unc_ads_trailing_dots_spaces_and_reserved_devices() {
        for unc in [
            r"\\server\share\evil",
            r"\\?\UNC\server\share",
            "//server/share/evil",
        ] {
            assert!(
                sanitize_relative_path(Path::new(unc)).is_err(),
                "expected sanitize_relative_path to reject UNC `{unc}`"
            );
            assert!(
                normalize_zip_entry_path(Path::new(unc)).is_err(),
                "expected normalize_zip_entry_path to reject UNC `{unc}`"
            );
        }
        for bad in [
            "file.txt:stream",
            "foo::$DATA",
            "foo.",
            "foo ",
            "NUL",
            "CON.txt",
            "COM1",
            "LPT9",
        ] {
            assert!(
                sanitize_relative_path(Path::new(bad)).is_err(),
                "expected sanitize_relative_path to reject `{bad}`"
            );
            assert!(
                normalize_zip_entry_path(Path::new(bad)).is_err(),
                "expected normalize_zip_entry_path to reject `{bad}`"
            );
            assert!(
                validate_safe_relative_tar_path(Path::new(bad)).is_err(),
                "expected validate_safe_relative_tar_path to reject `{bad}`"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn test_resolve_contained_path_propagates_non_not_found_error() {
        use std::os::unix::fs::PermissionsExt;
        // Skip if running as root (chmod 0o000 won't block root).
        let uid = std::process::Command::new("id")
            .arg("-u")
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .and_then(|s| s.trim().parse::<u32>().ok());
        if uid == Some(0) {
            return;
        }
        let dir =
            std::env::temp_dir().join(format!("crorust-path-policy-perm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let locked = dir.join("locked");
        std::fs::create_dir_all(&locked).unwrap();
        let child = locked.join("inner");
        std::fs::write(&child, b"secret").unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let mut hops = 0;
        let res = resolve_contained_path_with_virtual_links(
            &dir,
            &dir,
            Path::new("locked/inner"),
            &mut hops,
            &std::collections::HashMap::new(),
        );
        // Restore permissions before cleanup.
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            matches!(res, Err(PathPolicyError::Io { .. })),
            "expected PathPolicyError::Io on EACCES, got {res:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_non_utf8_windows_safety_checks() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        for bad in [
            &b"foo:stream\xff"[..],
            &b"bar\xff."[..],
            &b"bar\xff "[..],
            &b"CON.\xff"[..],
            &b"nul.\xff"[..],
        ] {
            let p = Path::new(OsStr::from_bytes(bad));
            assert!(
                matches!(
                    validate_safe_relative_tar_path(p),
                    Err(PathPolicyError::UnsafeComponent { .. })
                ),
                "expected UnsafeComponent for {bad:?}"
            );
        }
    }

    #[test]
    fn test_read_elf64_section_trimmed_absent_returns_none() {
        let mut elf = vec![0u8; 64];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2;
        elf[5] = 1;
        let len = elf.len() as u64;
        let res = elf_squashfs::read_elf64_section_trimmed(
            &mut std::io::Cursor::new(elf),
            len,
            ".sha256_sig",
        );
        assert_eq!(res, Ok(None));
    }
}

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
mod readme_doctests {}
