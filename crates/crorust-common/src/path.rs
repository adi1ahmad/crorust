use std::borrow::Cow;
use std::path::{Path, PathBuf};

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn GetShortPathNameW(lpszLongPath: *const u16, lpszShortPath: *mut u16, cchBuffer: u32) -> u32;
}

#[cfg(windows)]
fn to_short_path_if_has_spaces(path: &Path) -> std::path::PathBuf {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    let path_str = path.to_string_lossy();
    if !path_str.contains(' ') {
        return path.to_path_buf();
    }

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let needed = GetShortPathNameW(wide.as_ptr(), std::ptr::null_mut(), 0);
        if needed > 0 {
            let mut buf = vec![0u16; needed as usize];
            let written = GetShortPathNameW(wide.as_ptr(), buf.as_mut_ptr(), needed);
            if written > 0 && written < needed {
                buf.truncate(written as usize);
                return std::path::PathBuf::from(std::ffi::OsString::from_wide(&buf));
            }
        }
    }
    path.to_path_buf()
}

pub fn sanitize_path(path: &Path) -> String {
    let simplified = dunce::simplified(path);
    #[cfg(windows)]
    let simplified_buf = to_short_path_if_has_spaces(simplified);
    #[cfg(windows)]
    let simplified = simplified_buf.as_path();

    let s = simplified.to_string_lossy().replace('\\', "/");

    if let Some(stripped) = s.strip_prefix("//?/UNC/") {
        format!("//{stripped}")
    } else if let Some(stripped) = s.strip_prefix("//?/") {
        stripped.to_string()
    } else {
        s
    }
}

pub fn platform_executable_name(name: &str, is_windows: bool) -> String {
    if is_windows {
        format!("{name}.exe")
    } else {
        name.to_string()
    }
}

pub fn host_executable_name(name: &str) -> String {
    platform_executable_name(name, cfg!(target_os = "windows"))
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
