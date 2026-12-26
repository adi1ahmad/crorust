//! Locating LLVM helper tools.
//!
//! `cc-rs` (used by build scripts such as `ring`) reads `AR_<triple>` and
//! `CC_<triple>`. If we hand it a bare name that is not on `PATH` the build
//! dies deep inside a dependency with `failed to find tool "llvm-ar"`. We look
//! for the tool ourselves, so we either pass an absolute path or fail early
//! with a message that says how to fix it.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use anyhow::{bail, Result};

/// A tool we need, plus the other places and names it may be found under.
#[derive(Debug)]
pub struct ToolSpec {
    pub canonical: &'static str,
    /// Environment variable that pins an exact path, e.g. `CRORUST_LLVM_AR`.
    pub env_override: &'static str,
    /// Distro-style suffixed names, tried after the canonical one.
    pub versioned_names: &'static [&'static str],
    /// Acceptable stand-ins that behave the same for our purposes (e.g. the
    /// system `ar` for `llvm-ar` on Unix). Only used when nothing else exists.
    pub fallback_names: &'static [&'static str],
    /// When the tool is just another LLVM binary under a different name
    /// (`clang-cl` is `clang`, `llvm-lib` is `llvm-ar`), the program whose
    /// symlink we can create under the canonical name.
    pub shim_of: Option<&'static ToolSpec>,
}

pub static CLANG: ToolSpec = ToolSpec {
    canonical: "clang",
    env_override: "CRORUST_CLANG",
    versioned_names: &["clang-21", "clang-20", "clang-19", "clang-18", "clang-17"],
    fallback_names: &[],
    shim_of: None,
};

#[cfg(windows)]
const LLVM_AR_FALLBACKS: &[&str] = &[];
#[cfg(not(windows))]
const LLVM_AR_FALLBACKS: &[&str] = &["ar"];

pub static LLVM_AR: ToolSpec = ToolSpec {
    canonical: "llvm-ar",
    env_override: "CRORUST_LLVM_AR",
    versioned_names: &[
        "llvm-ar-21",
        "llvm-ar-20",
        "llvm-ar-19",
        "llvm-ar-18",
        "llvm-ar-17",
    ],
    // Xcode's `ar` and GNU `ar` both produce archives cc-rs can use.
    fallback_names: LLVM_AR_FALLBACKS,
    shim_of: None,
};

pub static LLVM_LIB: ToolSpec = ToolSpec {
    canonical: "llvm-lib",
    env_override: "CRORUST_LLVM_LIB",
    versioned_names: &[
        "llvm-lib-21",
        "llvm-lib-20",
        "llvm-lib-19",
        "llvm-lib-18",
        "llvm-lib-17",
    ],
    fallback_names: &[],
    shim_of: Some(&LLVM_AR),
};

pub static CLANG_CXX: ToolSpec = ToolSpec {
    canonical: "clang++",
    env_override: "CRORUST_CLANG_CXX",
    versioned_names: &[
        "clang++-21",
        "clang++-20",
        "clang++-19",
        "clang++-18",
        "clang++-17",
    ],
    fallback_names: &[],
    shim_of: None,
};

pub static CLANG_CL: ToolSpec = ToolSpec {
    canonical: "clang-cl",
    env_override: "CRORUST_CLANG_CL",
    versioned_names: &[
        "clang-cl-21",
        "clang-cl-20",
        "clang-cl-19",
        "clang-cl-18",
        "clang-cl-17",
    ],
    fallback_names: &[],
    shim_of: Some(&CLANG),
};

pub static LLD: ToolSpec = ToolSpec {
    canonical: "lld",
    env_override: "CRORUST_LLD",
    versioned_names: &["ld.lld", "lld-21", "lld-20", "lld-19", "lld-18", "lld-17"],
    fallback_names: &[],
    shim_of: None,
};

pub static LLD_LINK: ToolSpec = ToolSpec {
    canonical: "lld-link",
    env_override: "CRORUST_LLD_LINK",
    versioned_names: &[
        "lld-link-21",
        "lld-link-20",
        "lld-link-19",
        "lld-link-18",
        "lld-link-17",
    ],
    fallback_names: &[],
    shim_of: None,
};

pub static LLVM_READOBJ: ToolSpec = ToolSpec {
    canonical: "llvm-readobj",
    env_override: "CRORUST_LLVM_READOBJ",
    versioned_names: &[
        "llvm-readobj-21",
        "llvm-readobj-20",
        "llvm-readobj-19",
        "llvm-readobj-18",
        "llvm-readobj-17",
    ],
    fallback_names: &[],
    shim_of: None,
};

pub static LLDB: ToolSpec = ToolSpec {
    canonical: "lldb",
    env_override: "CRORUST_LLDB",
    versioned_names: &["lldb-21", "lldb-20", "lldb-19", "lldb-18", "lldb-17"],
    fallback_names: &[],
    shim_of: None,
};

/// Directories that commonly hold LLVM binaries without being on `PATH`.
pub fn well_known_llvm_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = [
        "/opt/homebrew/opt/llvm/bin",
        "/opt/homebrew/opt/llvm@21/bin",
        "/opt/homebrew/opt/llvm@20/bin",
        "/opt/homebrew/opt/llvm@19/bin",
        "/opt/homebrew/opt/llvm@18/bin",
        "/opt/homebrew/opt/lld/bin",
        "/usr/local/opt/llvm/bin",
        "/usr/local/opt/llvm@21/bin",
        "/usr/local/opt/llvm@20/bin",
        "/usr/local/opt/llvm@19/bin",
        "/usr/local/opt/llvm@18/bin",
        "/usr/local/opt/lld/bin",
        "/usr/lib/llvm-21/bin",
        "/usr/lib/llvm-20/bin",
        "/usr/lib/llvm-19/bin",
        "/usr/lib/llvm-18/bin",
        "/usr/lib/llvm-17/bin",
    ]
    .iter()
    .map(PathBuf::from)
    .collect();

    let mut push_unique = |p: PathBuf| {
        if !dirs.contains(&p) {
            dirs.push(p);
        }
    };

    for var in ["ProgramFiles", "ProgramFiles(x86)"] {
        if let Ok(pf) = std::env::var(var) {
            let trimmed = pf.trim();
            if !trimmed.is_empty() {
                push_unique(PathBuf::from(trimmed).join("LLVM").join("bin"));
            }
        }
    }
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        let trimmed = local_app_data.trim();
        if !trimmed.is_empty() {
            push_unique(
                PathBuf::from(trimmed)
                    .join("Programs")
                    .join("LLVM")
                    .join("bin"),
            );
        }
    }
    push_unique(PathBuf::from(r"C:\Program Files\LLVM\bin"));

    dirs
}

/// Directory where symlink shims are created under a specific cache root.
pub fn shim_dir_for_cache(cache_dir: &Path) -> PathBuf {
    cache_dir.join("shims")
}

/// Default global directory where symlink shims are created when no scoped cache is provided.
pub fn default_shim_dir() -> PathBuf {
    dirs::cache_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join("crorust")
        .join("shims")
}

/// Returns `true` if `path` resolves to a non-empty regular file (and on Unix,
/// has at least one executable permission bit set). Prevents corrupted 0-byte
/// binaries (e.g. broken runner NDK `llvm-ar`) from being wired into Cargo/cc-rs,
/// where POSIX `ENOEXEC` `/bin/sh` fallback silently exits 0 with empty archives.
pub(crate) fn is_usable_executable(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    let has_exec_bit = {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    };
    #[cfg(not(unix))]
    let has_exec_bit = true;
    meta.is_file() && meta.len() > 0 && has_exec_bit
}

fn which_usable_in(name: &str, path_var: &std::ffi::OsStr) -> Option<PathBuf> {
    which::which_in_all(name, Some(path_var), ".")
        .ok()?
        .find(|cand| is_usable_executable(cand))
}

/// Resolves `spec` using the real process environment and `PATH`.
pub fn resolve(spec: &ToolSpec, extra_dirs: &[PathBuf], shim_dir: &Path) -> Result<PathBuf> {
    resolve_with(
        spec,
        std::env::var_os(spec.env_override),
        std::env::var_os("PATH"),
        extra_dirs,
        true,
        shim_dir,
    )
}

/// Read-only probe for `spec` that reports both the discovered binary path and its `ToolSource`
/// (without synthesizing shims). Used by `crorust i`, `env_builder` PATH wiring, and `lldb` lookup.
pub fn locate_readonly(
    spec: &ToolSpec,
    extra_dirs: &[PathBuf],
) -> Option<crate::toolchain::host_discovery::LocatedTool> {
    locate_readonly_with(
        spec,
        std::env::var_os(spec.env_override),
        std::env::var_os("PATH"),
        extra_dirs,
        true,
    )
}

pub fn locate_readonly_with(
    spec: &ToolSpec,
    env_override: Option<OsString>,
    path_var: Option<OsString>,
    extra_dirs: &[PathBuf],
    include_well_known: bool,
) -> Option<crate::toolchain::host_discovery::LocatedTool> {
    use crate::toolchain::host_discovery::{LocatedTool, ToolSource};

    if let Some(v) = env_override {
        let p = PathBuf::from(&v);
        if is_usable_executable(&p) {
            return Some(LocatedTool {
                path: dunce::simplified(&p).to_path_buf(),
                source: ToolSource::EnvOverride {
                    var: spec.env_override.to_string(),
                },
            });
        }
        return None;
    }

    let names: Vec<&str> = std::iter::once(spec.canonical)
        .chain(spec.versioned_names.iter().copied())
        .collect();

    for &name in &names {
        if let Some(found) = lookup_in_dirs(name, extra_dirs) {
            let dir = found.parent().unwrap_or(Path::new(".")).to_path_buf();
            return Some(LocatedTool {
                path: dunce::simplified(&found).to_path_buf(),
                source: ToolSource::StandardHostDir { dir },
            });
        }
    }

    if let Some(p) = path_var.as_deref() {
        for &name in &names {
            if let Some(found) = which_usable_in(name, p) {
                return Some(LocatedTool {
                    path: dunce::simplified(&found).to_path_buf(),
                    source: ToolSource::SystemPath,
                });
            }
        }
    }

    if include_well_known {
        let wk = well_known_llvm_dirs();
        for &name in &names {
            if let Some(found) = lookup_in_dirs(name, &wk) {
                let dir = found.parent().unwrap_or(Path::new(".")).to_path_buf();
                return Some(LocatedTool {
                    path: dunce::simplified(&found).to_path_buf(),
                    source: ToolSource::StandardHostDir { dir },
                });
            }
        }
    }

    None
}

/// Same as [`resolve`] but with the environment passed in, so it can be tested
/// without touching process-global state.
pub fn resolve_with(
    spec: &ToolSpec,
    env_override: Option<OsString>,
    path_var: Option<OsString>,
    extra_dirs: &[PathBuf],
    include_well_known: bool,
    shim_dir: &Path,
) -> Result<PathBuf> {
    if let Some(v) = env_override {
        let p = PathBuf::from(&v);
        if is_usable_executable(&p) {
            return Ok(p);
        }
        if p.is_file() {
            bail!(
                "{} is set to `{}` but that file is empty (0 bytes) or not executable",
                spec.env_override,
                p.display()
            );
        }
        bail!(
            "{} is set to `{}` but that file does not exist",
            spec.env_override,
            p.display()
        );
    }

    if let Some(p) = find_primary(spec, path_var.as_deref(), extra_dirs, include_well_known) {
        return Ok(p);
    }

    // Before creating a shim of a base tool, check if the real canonical tool exists
    // in well-known distribution directories (e.g. Homebrew LLVM /opt/homebrew/opt/llvm/bin/clang-cl)
    if include_well_known {
        let wk = well_known_llvm_dirs();
        if let Some(found) = lookup_in_dirs(spec.canonical, &wk) {
            return Ok(found);
        }
    }

    if let Some(base) = spec.shim_of {
        if let Some(src) = find_primary(base, path_var.as_deref(), extra_dirs, include_well_known) {
            if !is_apple_clang(&src) {
                return make_shim(&src, spec.canonical, shim_dir);
            }
        }
    }

    for name in spec.fallback_names {
        if let Some(p) = lookup(name, path_var.as_deref(), &[]) {
            return Ok(p);
        }
    }

    bail!(
        "`{}` was not found. Install LLVM (apt: `sudo apt install llvm clang lld`, \
         brew: `brew install llvm lld`) or set {} to its full path.",
        spec.canonical,
        spec.env_override
    )
}

fn is_apple_clang(path: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        if path.starts_with("/usr/bin") || path.starts_with("/Applications/Xcode.app") {
            return true;
        }
        if let Ok(output) = std::process::Command::new(path).arg("--version").output() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            return stdout.contains("Apple clang") || stdout.contains("Apple LLVM");
        }
    }
    let _ = path;
    false
}

/// Checks for an executable file named `name` in the given directories.
/// On Windows, checks `<name>.exe` first (when `name` does not already end with `.exe`)
/// before falling back to the bare filename.
fn lookup_in_dirs(name: &str, dirs: &[PathBuf]) -> Option<PathBuf> {
    for dir in dirs {
        #[cfg(windows)]
        if !name.to_ascii_lowercase().ends_with(".exe") {
            let with_exe = dir.join(format!("{name}.exe"));
            if is_usable_executable(&with_exe) {
                return Some(with_exe);
            }
        }
        let direct = dir.join(name);
        if is_usable_executable(&direct) {
            return Some(direct);
        }
    }
    None
}

fn lookup(
    name: &str,
    path_var: Option<&std::ffi::OsStr>,
    extra_dirs: &[PathBuf],
) -> Option<PathBuf> {
    if let Some(found) = lookup_in_dirs(name, extra_dirs) {
        return Some(found);
    }
    if let Some(p) = path_var {
        if let Some(found) = which_usable_in(name, p) {
            return Some(found);
        }
    }
    None
}

/// Canonical name, then versioned names; prioritized in target-specific extra_dirs,
/// then on PATH, then in well-known distribution locations.
fn find_primary(
    spec: &ToolSpec,
    path_var: Option<&std::ffi::OsStr>,
    extra_dirs: &[PathBuf],
    include_well_known: bool,
) -> Option<PathBuf> {
    let names: Vec<&str> = std::iter::once(spec.canonical)
        .chain(spec.versioned_names.iter().copied())
        .collect();

    // 1. Target-specific extra dirs (e.g. Android NDK toolchain bin) take top priority
    for &name in &names {
        if let Some(found) = lookup_in_dirs(name, extra_dirs) {
            return Some(found);
        }
    }

    // 2. System PATH
    if let Some(p) = path_var {
        for &name in &names {
            if let Some(found) = which_usable_in(name, p) {
                return Some(found);
            }
        }
    }

    // 3. Well-known fallback locations
    if include_well_known {
        let fallback_dirs = well_known_llvm_dirs();
        for &name in &names {
            if let Some(found) = lookup_in_dirs(name, &fallback_dirs) {
                return Some(found);
            }
        }
    }

    None
}

fn make_shim(src: &Path, name: &str, shim_dir: &Path) -> Result<PathBuf> {
    std::fs::create_dir_all(shim_dir)?;
    let host_name = crorust_common::host_executable_name(name);
    let link = shim_dir.join(&host_name);
    let sidecar = shim_dir.join(format!(".{host_name}.shim-src"));

    if std::fs::read_link(&link).ok().as_deref() == Some(src) {
        return Ok(link);
    }

    let expected_stamp = {
        let meta = std::fs::metadata(src)?;
        let mtime_secs = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        format!("{}\n{}\n{}", src.display(), meta.len(), mtime_secs)
    };

    if link.is_file() && std::fs::read_to_string(&sidecar).ok().as_deref() == Some(&expected_stamp)
    {
        return Ok(link);
    }

    #[cfg(unix)]
    {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_link = shim_dir.join(format!(".{host_name}.tmp.{}.{seq}", std::process::id()));
        let _ = std::fs::remove_file(&tmp_link);
        std::os::unix::fs::symlink(src, &tmp_link)?;
        if let Err(err) = std::fs::rename(&tmp_link, &link) {
            let _ = std::fs::remove_file(&tmp_link);
            return Err(err.into());
        }
        let _ = std::fs::remove_file(&sidecar);
    }
    #[cfg(not(unix))]
    {
        if link.exists() || link.is_symlink() {
            let _ = std::fs::remove_file(&link);
        }
        crorust_common::safe_symlink_or_copy(src, &link)?;
        if std::fs::read_link(&link).is_err() {
            let _ = std::fs::write(&sidecar, expected_stamp);
        } else {
            let _ = std::fs::remove_file(&sidecar);
        }
    }
    Ok(link)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn fake_tool(dir: &Path, name: &str) -> PathBuf {
        std::fs::create_dir_all(dir).unwrap();
        let p = dir.join(name);
        std::fs::write(&p, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    fn path_of(dir: &Path) -> Option<OsString> {
        Some(dir.as_os_str().to_owned())
    }

    #[test]
    fn prefers_canonical_name_over_versioned() {
        let t = tempfile::tempdir().unwrap();
        let want = fake_tool(t.path(), "llvm-ar");
        fake_tool(t.path(), "llvm-ar-18");
        let got = resolve_with(
            &LLVM_AR,
            None,
            path_of(t.path()),
            &[],
            false,
            &t.path().join("shims"),
        )
        .unwrap();
        assert_eq!(got, want);
    }

    #[test]
    fn falls_back_to_versioned_name() {
        let t = tempfile::tempdir().unwrap();
        let want = fake_tool(t.path(), "llvm-ar-18");
        let got = resolve_with(
            &LLVM_AR,
            None,
            path_of(t.path()),
            &[],
            false,
            &t.path().join("shims"),
        )
        .unwrap();
        assert_eq!(got, want);
    }

    /// Resolves a tool from extra search directories when not present on system PATH.
    #[test]
    fn finds_tool_in_extra_dir_when_not_on_path() {
        let empty = tempfile::tempdir().unwrap();
        let ndk = tempfile::tempdir().unwrap();
        let want = fake_tool(ndk.path(), "llvm-ar");
        let got = resolve_with(
            &LLVM_AR,
            None,
            path_of(empty.path()),
            &[ndk.path().to_path_buf()],
            false,
            &empty.path().join("shims"),
        )
        .unwrap();
        assert_eq!(got, want);
    }

    #[test]
    fn env_override_wins_over_path() {
        let t = tempfile::tempdir().unwrap();
        fake_tool(t.path(), "llvm-ar");
        let pinned = fake_tool(&t.path().join("pinned"), "my-ar");
        let got = resolve_with(
            &LLVM_AR,
            Some(pinned.clone().into_os_string()),
            path_of(t.path()),
            &[],
            false,
            &t.path().join("shims"),
        )
        .unwrap();
        assert_eq!(got, pinned);
    }

    #[test]
    fn env_override_pointing_nowhere_names_the_variable() {
        let t = tempfile::tempdir().unwrap();
        let err = resolve_with(
            &LLVM_AR,
            Some(OsString::from("/definitely/not/here")),
            path_of(t.path()),
            &[],
            false,
            &t.path().join("shims"),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("CRORUST_LLVM_AR"), "{err}");
    }

    /// Synthesizes a clang-cl shim when only plain clang is available.
    #[test]
    fn clang_cl_is_shimmed_from_clang() {
        let t = tempfile::tempdir().unwrap();
        let clang = fake_tool(t.path(), "clang");
        let shims = t.path().join("shims");
        let got = resolve_with(&CLANG_CL, None, path_of(t.path()), &[], false, &shims).unwrap();
        assert_eq!(got, shims.join("clang-cl"));
        assert_eq!(std::fs::read_link(&got).unwrap(), clang);
    }

    #[test]
    fn llvm_lib_is_shimmed_from_llvm_ar() {
        let t = tempfile::tempdir().unwrap();
        let ar = fake_tool(t.path(), "llvm-ar");
        let shims = t.path().join("shims");
        let got = resolve_with(&LLVM_LIB, None, path_of(t.path()), &[], false, &shims).unwrap();
        assert_eq!(std::fs::read_link(&got).unwrap(), ar);
    }

    #[test]
    fn shim_is_refreshed_when_source_moves() {
        let t = tempfile::tempdir().unwrap();
        let shims = t.path().join("shims");
        let first = tempfile::tempdir().unwrap();
        fake_tool(first.path(), "clang");
        resolve_with(&CLANG_CL, None, path_of(first.path()), &[], false, &shims).unwrap();
        let second = tempfile::tempdir().unwrap();
        let clang2 = fake_tool(second.path(), "clang");
        let got =
            resolve_with(&CLANG_CL, None, path_of(second.path()), &[], false, &shims).unwrap();
        assert_eq!(std::fs::read_link(&got).unwrap(), clang2);
    }

    #[test]
    fn system_ar_is_last_resort_for_llvm_ar() {
        let t = tempfile::tempdir().unwrap();
        let ar = fake_tool(t.path(), "ar");
        let got = resolve_with(
            &LLVM_AR,
            None,
            path_of(t.path()),
            &[],
            false,
            &t.path().join("s"),
        )
        .unwrap();
        assert_eq!(got, ar);
    }

    #[test]
    fn extra_dirs_take_precedence_over_system_path() {
        let t = tempfile::tempdir().unwrap();
        let sys_dir = t.path().join("sys");
        let target_dir = t.path().join("target_ndk");
        std::fs::create_dir_all(&sys_dir).unwrap();
        std::fs::create_dir_all(&target_dir).unwrap();

        let sys_clang = fake_tool(&sys_dir, "clang++");
        let target_clang = fake_tool(&target_dir, "clang++");

        let shims = t.path().join("shims");
        let got = resolve_with(
            &CLANG_CXX,
            None,
            path_of(&sys_dir),
            std::slice::from_ref(&target_dir),
            false,
            &shims,
        )
        .unwrap();

        assert_eq!(
            got, target_clang,
            "Target toolchain from extra_dirs must be selected over host PATH"
        );
        assert_ne!(got, sys_clang);
    }

    #[test]
    fn test_clang_cl_prefers_direct_tool_in_extra_dirs_over_shimming() {
        let t = tempfile::tempdir().unwrap();
        let path_dir = t.path().join("path_bin");
        let extra_dir = t.path().join("extra_llvm");
        let shims = t.path().join("shims");

        fake_tool(&path_dir, "clang");
        let direct_cl = fake_tool(&extra_dir, "clang-cl");

        let got = resolve_with(
            &CLANG_CL,
            None,
            path_of(&path_dir),
            std::slice::from_ref(&extra_dir),
            false,
            &shims,
        )
        .unwrap();

        assert_eq!(
            got, direct_cl,
            "Direct clang-cl in tool search dirs must be preferred over creating a shim from clang on PATH"
        );
    }

    #[test]
    fn test_well_known_llvm_dirs_contains_homebrew_paths() {
        let dirs = well_known_llvm_dirs();
        let idx = |p: &str| {
            dirs.iter()
                .position(|d| d == &PathBuf::from(p))
                .unwrap_or_else(|| panic!("well_known_llvm_dirs missing expected path {p}"))
        };

        let unversioned = idx("/opt/homebrew/opt/llvm/bin");
        let v21 = idx("/opt/homebrew/opt/llvm@21/bin");
        let v20 = idx("/opt/homebrew/opt/llvm@20/bin");
        let v19 = idx("/opt/homebrew/opt/llvm@19/bin");
        let v18 = idx("/opt/homebrew/opt/llvm@18/bin");
        let _lld = idx("/opt/homebrew/opt/lld/bin");

        assert!(
            unversioned < v21 && v21 < v20 && v20 < v19 && v19 < v18,
            "Homebrew LLVM search order must prefer unversioned llvm, then newest-to-oldest versioned formulas"
        );
    }

    #[test]
    fn test_lookup_in_dirs_resolves_host_executable() {
        let t = tempfile::tempdir().unwrap();
        let extra = t.path().join("llvm_bin");
        std::fs::create_dir_all(&extra).unwrap();

        #[cfg(windows)]
        let expected = extra.join("clang.exe");
        #[cfg(not(windows))]
        let expected = extra.join("clang");

        std::fs::write(&expected, b"#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&expected, std::fs::Permissions::from_mode(0o755)).unwrap();
        let found = lookup_in_dirs("clang", std::slice::from_ref(&extra));
        assert_eq!(found, Some(expected));
    }

    #[test]
    fn test_ndk01_skips_zero_byte_and_non_executable_tools_in_extra_dirs_and_path() {
        let t = tempfile::tempdir().unwrap();
        let broken_dir = t.path().join("broken_ndk_bin");
        let nonexec_dir = t.path().join("nonexec_bin");
        let healthy_dir = t.path().join("healthy_ndk_bin");
        std::fs::create_dir_all(&broken_dir).unwrap();
        std::fs::create_dir_all(&nonexec_dir).unwrap();
        std::fs::create_dir_all(&healthy_dir).unwrap();

        // 0-byte executable (reproduces CI Run 51939767630 macos-15 NDK 27.3 `llvm-ar`)
        let zero_ar = broken_dir.join("llvm-ar");
        std::fs::write(&zero_ar, b"").unwrap();
        std::fs::set_permissions(&zero_ar, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(!is_usable_executable(&zero_ar));

        // Non-empty but non-executable file (0o644)
        let nonexec_ar = nonexec_dir.join("llvm-ar");
        std::fs::write(&nonexec_ar, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&nonexec_ar, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!is_usable_executable(&nonexec_ar));

        // Healthy executable
        let healthy_ar = fake_tool(&healthy_dir, "llvm-ar");
        assert!(is_usable_executable(&healthy_ar));

        // 1. extra_dirs skips broken & non-executable and resolves healthy_ar
        let got_extra = resolve_with(
            &LLVM_AR,
            None,
            None,
            &[broken_dir.clone(), nonexec_dir.clone(), healthy_dir.clone()],
            false,
            &t.path().join("shims"),
        )
        .unwrap();
        assert_eq!(got_extra, healthy_ar);

        // 2. PATH with broken earlier than healthy skips broken via which_in_all
        let joined_path =
            std::env::join_paths([&broken_dir, &nonexec_dir, &healthy_dir]).unwrap();
        let got_path = resolve_with(
            &LLVM_AR,
            None,
            Some(joined_path.clone()),
            &[],
            false,
            &t.path().join("shims"),
        )
        .unwrap();
        assert_eq!(got_path, healthy_ar);

        let located = locate_readonly_with(&LLVM_AR, None, Some(joined_path), &[], false)
            .expect("locate_readonly_with must find healthy llvm-ar later on PATH");
        assert_eq!(located.path, healthy_ar);

        // 3. Explicit env_override pointing to 0-byte file must fail with explicit diagnostic
        let err = resolve_with(
            &LLVM_AR,
            Some(zero_ar.into_os_string()),
            None,
            &[],
            false,
            &t.path().join("shims"),
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("CRORUST_LLVM_AR") && err.contains("empty (0 bytes) or not executable"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_make_shim_atomically_replaces_existing_link() {
        let t = tempfile::tempdir().unwrap();
        let shims = t.path().join("shims");
        let tool_v1 = fake_tool(t.path(), "clang-17");
        let tool_v2 = fake_tool(t.path(), "clang-18");

        let link1 = make_shim(&tool_v1, "clang-cl", &shims).unwrap();
        assert_eq!(std::fs::read_link(&link1).unwrap(), tool_v1);

        let link2 = make_shim(&tool_v2, "clang-cl", &shims).unwrap();
        assert_eq!(link1, link2);
        assert_eq!(std::fs::read_link(&link2).unwrap(), tool_v2);

        // No temporary staging symlinks should remain in shim_dir.
        let entries: Vec<_> = std::fs::read_dir(&shims)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["clang-cl".to_string()]);
    }
}
