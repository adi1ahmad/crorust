//! Unified, read-only host SDK and managed cache tool discovery.
//!
//! Shared across `crorust i`, `crorust devices`, `devices::adb`, `core::env`,
//! and `cargo::tool_resolver` so diagnostics, device discovery, and builds
//! always agree on where tools live.

use crate::config::ManifestConfig;
use crate::core::env::SessionExecutionContext;
use crate::toolchain::catalog::read_jdk_version;
use serde::Serialize;
use std::path::{Path, PathBuf};

/// Describes where a discovered binary or SDK came from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ToolSource {
    /// Explicit environment variable override (e.g. `CRORUST_CLANG`, `JAVA_HOME`).
    EnvOverride { var: String },
    /// Found directly on the process `PATH`.
    SystemPath,
    /// Found in `$CARGO_HOME/bin` or `~/.cargo/bin`.
    CargoHomeBin,
    /// Found in a well-known OS installation directory (e.g. `C:\Program Files\LLVM\bin`, Homebrew).
    StandardHostDir { dir: PathBuf },
    /// Found via `ANDROID_HOME` or `ANDROID_SDK_ROOT`.
    AndroidSdkEnv { var: String },
    /// Found inside a `crorust`-managed cache directory with a `.complete` marker.
    ManagedCache {
        cache_root: PathBuf,
        version: String,
    },
}

impl ToolSource {
    /// Concise human-readable description for CLI tables and doctor output.
    pub fn short_label(&self) -> String {
        match self {
            Self::EnvOverride { var } => format!("env {var}"),
            Self::SystemPath => "system PATH".to_string(),
            Self::CargoHomeBin => "cargo bin".to_string(),
            Self::StandardHostDir { dir } => dir.display().to_string(),
            Self::AndroidSdkEnv { var } => format!("env {var}"),
            Self::ManagedCache { version, .. } => format!("managed cache v{version}"),
        }
    }
}

/// A resolved executable or SDK root paired with its discovery source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocatedTool {
    pub path: PathBuf,
    pub source: ToolSource,
}

/// Detected native Visual Studio MSVC + Windows Kits SDK on a Windows host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostWindowsSdk {
    pub vs_root: Option<PathBuf>,
    pub sdk_root: PathBuf,
    pub sdk_version: String,
    pub has_arm64_libs: bool,
}

/// Detected Linux host C linker and NixOS FHS status.
#[derive(Clone, Debug)]
pub struct HostLinuxInfo {
    pub linker: Option<LocatedTool>,
    pub distro: crate::download::env::LinuxDistro,
}

/// Returns `$CARGO_HOME/bin` if `CARGO_HOME` is set, otherwise `~/.cargo/bin`.
pub fn cargo_home_bin_dir() -> Option<PathBuf> {
    if let Ok(cargo_home) = std::env::var("CARGO_HOME") {
        let trimmed = cargo_home.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed).join("bin"));
        }
    }
    dirs::home_dir().map(|h| h.join(".cargo").join("bin"))
}

/// Returns `true` if `cache_dir` already contains a populated `crorust` cache
/// (at least one extracted tool, sysroot, or Android platform directory).
///
/// Used to provide backward-compatible read/write fallback for repositories
/// that previously provisioned into `<project>/.cache/crorust` before global
/// caching became the default in 0.0.3.
pub fn is_populated_cache_dir(cache_dir: &Path) -> bool {
    if !cache_dir.is_dir() {
        return false;
    }
    for bucket in ["tools", "sysroots", "Android.sdk"] {
        let bucket_dir = cache_dir.join(bucket);
        if bucket_dir.is_dir() && dir_has_non_hidden_child(&bucket_dir) {
            return true;
        }
    }
    false
}

fn dir_has_non_hidden_child(dir: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if !name.to_string_lossy().starts_with('.') {
            return true;
        }
    }
    false
}

/// Builds the deterministic, deduplicated list of cache roots to inspect for
/// read-only discovery (`crorust i`, `crorust devices`, `adb` lookup).
///
/// Search order:
/// 1. Explicit `--cache-dir` (if provided)
/// 2. `CRORUST_CACHE_DIR` env var (if non-empty)
/// 3. Manifest explicit `[toolchain].cache_dir` (if set)
/// 4. Project-local `<project_root>/.cache/crorust` (if a project root is detected)
/// 5. Global user cache (`SessionExecutionContext::global_cache_dir()`)
pub fn ordered_cache_roots(
    explicit_cache_dir: Option<&Path>,
    project_root: Option<&Path>,
    manifest: Option<&ManifestConfig>,
) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let mut push_unique = |p: PathBuf| {
        let simplified = dunce::simplified(&p).to_path_buf();
        if !roots.contains(&simplified) {
            roots.push(simplified);
        }
    };

    if let Some(explicit) = explicit_cache_dir {
        push_unique(explicit.to_path_buf());
    }

    if let Ok(env_dir) = std::env::var("CRORUST_CACHE_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            push_unique(PathBuf::from(trimmed));
        }
    }

    if let Some(cfg) = manifest {
        if let Some(cfg_dir) = cfg.toolchain.explicit_cache_dir() {
            let resolved = if cfg_dir.is_absolute() {
                cfg_dir.to_path_buf()
            } else if let Some(root) = project_root {
                root.join(cfg_dir)
            } else {
                cfg_dir.to_path_buf()
            };
            push_unique(resolved);
        }
    }

    if let Some(root) = project_root {
        push_unique(root.join(".cache").join("crorust"));
    }

    push_unique(SessionExecutionContext::global_cache_dir());
    roots
}

/// Compares version directory names so numeric segments sort naturally (e.g. `35.0.10` > `35.0.2`).
fn version_sort_key(ver: &str) -> Vec<(u8, u64, String)> {
    ver.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .map(|part| match part.parse::<u64>() {
            Ok(n) => (1, n, String::new()),
            Err(_) => (0, 0, part.to_ascii_lowercase()),
        })
        .collect()
}

/// Searches `cache_roots` for a complete managed tool directory matching any of `tool_names`.
///
/// Returns `(installed_dir, owning_cache_root, version_string)` preferring earlier
/// cache roots and higher version numbers with a `.complete` marker.
pub fn locate_managed_tool_dir(
    cache_roots: &[PathBuf],
    tool_names: &[&str],
) -> Option<(PathBuf, PathBuf, String)> {
    let host_triple = crate::cargo::CargoWorkspaceSession::detect_host_triple();

    for root in cache_roots {
        let mut search_bases = vec![
            root.join("tools").join(host_triple),
            root.join("tools"),
            root.clone(),
        ];

        // Also scan any other host subdirs under `tools/` (e.g. legacy `linux-x64`)
        let tools_dir = root.join("tools");
        if let Ok(entries) = std::fs::read_dir(&tools_dir) {
            let mut extra_hosts: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.is_dir() && !search_bases.contains(p))
                .collect();
            extra_hosts.sort();
            search_bases.extend(extra_hosts);
        }

        for base in search_bases {
            for &tool_name in tool_names {
                let tool_parent = base.join(tool_name);
                if !tool_parent.is_dir() {
                    continue;
                }
                if tool_parent.join(".complete").is_file() {
                    return Some((
                        dunce::simplified(&tool_parent).to_path_buf(),
                        root.clone(),
                        "installed".to_string(),
                    ));
                }

                let Ok(entries) = std::fs::read_dir(&tool_parent) else {
                    continue;
                };
                let mut candidates: Vec<(String, PathBuf)> = entries
                    .flatten()
                    .filter_map(|e| {
                        let name = e.file_name().to_string_lossy().into_owned();
                        if name.starts_with('.') {
                            return None;
                        }
                        let path = e.path();
                        if path.is_dir() && path.join(".complete").is_file() {
                            Some((name, path))
                        } else {
                            None
                        }
                    })
                    .collect();

                candidates.sort_by(|a, b| {
                    version_sort_key(&a.0)
                        .cmp(&version_sort_key(&b.0))
                        .then_with(|| a.0.cmp(&b.0))
                });

                if let Some((ver, dir)) = candidates.pop() {
                    return Some((dunce::simplified(&dir).to_path_buf(), root.clone(), ver));
                }
            }
        }
    }

    None
}

/// Locates a binary inside a managed tool directory across `cache_roots`.
pub fn locate_managed_binary(
    cache_roots: &[PathBuf],
    tool_names: &[&str],
    rel_candidates: &[&str],
) -> Option<LocatedTool> {
    let (tool_dir, cache_root, version) = locate_managed_tool_dir(cache_roots, tool_names)?;
    for rel in rel_candidates {
        let candidate = tool_dir.join(rel);
        if candidate.is_file() {
            return Some(LocatedTool {
                path: dunce::simplified(&candidate).to_path_buf(),
                source: ToolSource::ManagedCache {
                    cache_root,
                    version,
                },
            });
        }
    }
    None
}

/// Locates a cached sysroot directory (e.g. `Windows.sdk`, `MacOSX.sdk`, `iPhoneOS.sdk`,
/// `Linux.sysroot-x86_64`) across `cache_roots`.
pub fn locate_managed_sysroot(
    cache_roots: &[PathBuf],
    sdk_name: &str,
) -> Option<(PathBuf, PathBuf, String)> {
    let is_valid_dir = |p: &Path| -> bool {
        p.is_dir()
            && (p.join(".complete").is_file()
                || p.join("SDKSettings.json").is_file()
                || p.join("SDKSettings.plist").is_file()
                || (p.join("crt").join("include").is_dir()
                    && p.join("sdk").join("include").is_dir()))
    };

    for root in cache_roots {
        let sdk_parent = root.join("sysroots").join(sdk_name);
        if sdk_parent.is_dir() {
            if let Ok(entries) = std::fs::read_dir(&sdk_parent) {
                let mut candidates: Vec<(String, PathBuf)> = entries
                    .flatten()
                    .filter_map(|e| {
                        let name = e.file_name().to_string_lossy().into_owned();
                        if name.starts_with('.') {
                            return None;
                        }
                        let p = e.path();
                        is_valid_dir(&p).then_some((name, p))
                    })
                    .collect();
                candidates.sort_by(|a, b| {
                    version_sort_key(&a.0)
                        .cmp(&version_sort_key(&b.0))
                        .then_with(|| a.0.cmp(&b.0))
                });
                if let Some((ver, dir)) = candidates.pop() {
                    return Some((dunce::simplified(&dir).to_path_buf(), root.clone(), ver));
                }
            }
            if is_valid_dir(&sdk_parent) {
                return Some((
                    dunce::simplified(&sdk_parent).to_path_buf(),
                    root.clone(),
                    "installed".to_string(),
                ));
            }
        }
    }
    None
}

/// Locates `android.jar` for `api_level` across managed caches and host Android SDK paths.
pub fn locate_android_platform_jar(cache_roots: &[PathBuf], api_level: u32) -> Option<LocatedTool> {
    let platform_dir = format!("android-{api_level}");

    for root in cache_roots {
        let direct = root
            .join("Android.sdk")
            .join("platforms")
            .join(&platform_dir)
            .join("android.jar");
        if direct.is_file()
            && direct
                .parent()
                .is_some_and(|p| p.join(".complete").is_file())
        {
            return Some(LocatedTool {
                path: dunce::simplified(&direct).to_path_buf(),
                source: ToolSource::ManagedCache {
                    cache_root: root.clone(),
                    version: format!("API {api_level}"),
                },
            });
        }
    }

    if let Some(found) = locate_managed_binary(
        cache_roots,
        &[&format!("platforms/{platform_dir}")],
        &["android.jar"],
    ) {
        return Some(found);
    }

    for var in ["ANDROID_HOME", "ANDROID_SDK_ROOT"] {
        if let Ok(sdk) = std::env::var(var) {
            let jar = PathBuf::from(sdk)
                .join("platforms")
                .join(&platform_dir)
                .join("android.jar");
            if jar.is_file() {
                return Some(LocatedTool {
                    path: dunce::simplified(&jar).to_path_buf(),
                    source: ToolSource::AndroidSdkEnv {
                        var: var.to_string(),
                    },
                });
            }
        }
    }

    for sdk_dir in standard_android_sdk_dirs() {
        let jar = sdk_dir
            .join("platforms")
            .join(&platform_dir)
            .join("android.jar");
        if jar.is_file() {
            return Some(LocatedTool {
                path: dunce::simplified(&jar).to_path_buf(),
                source: ToolSource::StandardHostDir { dir: sdk_dir },
            });
        }
    }

    None
}

/// Standard OS-specific Android SDK install roots (excluding env vars).
pub fn standard_android_sdk_dirs() -> Vec<PathBuf> {
    let candidates: Vec<Option<PathBuf>> = if cfg!(target_os = "macos") {
        vec![
            dirs::home_dir().map(|h| h.join("Library").join("Android").join("sdk")),
            Some(PathBuf::from("/opt/homebrew/share/android-sdk")),
            Some(PathBuf::from("/usr/local/share/android-sdk")),
        ]
    } else if cfg!(target_os = "windows") {
        vec![
            dirs::data_local_dir().map(|d| d.join("Android").join("Sdk")),
            dirs::home_dir().map(|h| h.join("AppData").join("Local").join("Android").join("Sdk")),
            std::env::var("ProgramFiles")
                .ok()
                .map(|p| PathBuf::from(p).join("Android").join("android-sdk")),
            std::env::var("ProgramFiles(x86)")
                .ok()
                .map(|p| PathBuf::from(p).join("Android").join("android-sdk")),
        ]
    } else {
        vec![
            dirs::home_dir().map(|h| h.join("Android").join("Sdk")),
            Some(PathBuf::from("/opt/android-sdk")),
            Some(PathBuf::from("/usr/lib/android-sdk")),
            Some(PathBuf::from("/opt/android-sdk-linux")),
        ]
    };

    let mut out = Vec::new();
    for dir in candidates.into_iter().flatten() {
        if !out.contains(&dir) {
            out.push(dir);
        }
    }
    out
}

/// Locates `adb` across `PATH`, managed caches, `ANDROID_HOME`/`ANDROID_SDK_ROOT`,
/// and standard OS Android SDK directories.
pub fn locate_adb_in_roots(cache_roots: &[PathBuf]) -> Option<LocatedTool> {
    let adb_name = crorust_common::host_executable_name("adb");

    // 1. System PATH
    if let Ok(path) = which::which(&adb_name) {
        return Some(LocatedTool {
            path: dunce::simplified(&path).to_path_buf(),
            source: ToolSource::SystemPath,
        });
    }

    // 2. Managed cache roots
    let managed_candidates: &[&str] = if cfg!(windows) {
        &["adb.exe", "adb"]
    } else {
        &["adb"]
    };
    if let Some(found) = locate_managed_binary(cache_roots, &["platform-tools"], managed_candidates)
    {
        return Some(found);
    }

    // 3. ANDROID_HOME / ANDROID_SDK_ROOT
    for var in ["ANDROID_HOME", "ANDROID_SDK_ROOT"] {
        if let Ok(sdk) = std::env::var(var) {
            let trimmed = sdk.trim();
            if trimmed.is_empty() {
                continue;
            }
            let adb_path = PathBuf::from(trimmed)
                .join("platform-tools")
                .join(&adb_name);
            if adb_path.is_file() {
                return Some(LocatedTool {
                    path: dunce::simplified(&adb_path).to_path_buf(),
                    source: ToolSource::AndroidSdkEnv {
                        var: var.to_string(),
                    },
                });
            }
        }
    }

    // 4. Standard OS Android SDK directories
    for sdk_dir in standard_android_sdk_dirs() {
        let adb_path = sdk_dir.join("platform-tools").join(&adb_name);
        if adb_path.is_file() {
            return Some(LocatedTool {
                path: dunce::simplified(&adb_path).to_path_buf(),
                source: ToolSource::StandardHostDir {
                    dir: sdk_dir.join("platform-tools"),
                },
            });
        }
    }

    None
}

/// Parses the major version from a JDK `JAVA_VERSION` string (e.g. `"17.0.10"` -> `17`, `"1.8.0_392"` -> `8`).
pub fn parse_java_major_version(ver: &str) -> Option<u32> {
    let cleaned = ver.trim().trim_matches(|c| c == '"' || c == '\'');
    let mut parts = cleaned.split(|c: char| !c.is_ascii_digit());
    let first = parts.next()?.parse::<u32>().ok()?;
    if first == 1 {
        parts.next().and_then(|s| s.parse::<u32>().ok()).or(Some(1))
    } else {
        Some(first)
    }
}

/// Validates that `jdk_root` is a real JDK home (not a macOS `/usr/bin/java` stub
/// and not a JRE missing `javac`) and satisfies `min_major` when `release` metadata exists.
pub fn is_valid_jdk_home(jdk_root: &Path, min_major: u32) -> bool {
    // Reject the macOS `/usr/bin/java` Apple stub which canonicalizes to `/usr`
    // and pops up a "No Java runtime present" dialog on fresh macOS machines.
    if jdk_root == Path::new("/usr") || jdk_root == Path::new("/System/Library/Frameworks") {
        return false;
    }

    let java_bin = jdk_root
        .join("bin")
        .join(crorust_common::host_executable_name("java"));
    let javac_bin = jdk_root
        .join("bin")
        .join(crorust_common::host_executable_name("javac"));

    if !java_bin.is_file() || !javac_bin.is_file() {
        return false;
    }

    if let Some(ver_str) = read_jdk_version(jdk_root) {
        if let Some(major) = parse_java_major_version(&ver_str) {
            return major >= min_major;
        }
    }

    // If no `release` file exists (e.g., minimalist/symlinked distro JDKs), require
    // `lib/` or `jmods/` alongside `bin/java` + `bin/javac` so bogus `/usr`-like stubs fail.
    jdk_root.join("lib").is_dir() || jdk_root.join("jmods").is_dir()
}

/// Locates a valid JDK home directory (`>= min_major`, typically 17) across
/// `JAVA_HOME`, `PATH`, standard host JDK directories, and managed caches.
pub fn locate_java_jdk_in_roots(cache_roots: &[PathBuf], min_major: u32) -> Option<LocatedTool> {
    // 1. JAVA_HOME override
    if let Ok(java_home) = std::env::var("JAVA_HOME") {
        let home = PathBuf::from(java_home.trim());
        if !java_home.trim().is_empty() && is_valid_jdk_home(&home, min_major) {
            return Some(LocatedTool {
                path: dunce::simplified(&home).to_path_buf(),
                source: ToolSource::EnvOverride {
                    var: "JAVA_HOME".to_string(),
                },
            });
        }
    }

    // 2. Valid JDK on system PATH (skipping macOS `/usr/bin/java` stub and JDK < min_major)
    if let Ok(javac_bin) = which::which(crorust_common::host_executable_name("javac")) {
        let resolved = dunce::canonicalize(&javac_bin).unwrap_or(javac_bin);
        if let Some(bin_dir) = resolved.parent() {
            if bin_dir.file_name().and_then(|n| n.to_str()) == Some("bin") {
                if let Some(jdk_root) = bin_dir.parent() {
                    if is_valid_jdk_home(jdk_root, min_major) {
                        return Some(LocatedTool {
                            path: dunce::simplified(jdk_root).to_path_buf(),
                            source: ToolSource::SystemPath,
                        });
                    }
                }
            }
        }
    }

    // 3. Managed cache JDK (checked before heuristic system dirs so `crorust i --fix` is authoritative)
    if let Some((dir, cache_root, version)) = locate_managed_tool_dir(cache_roots, &["jdk"]) {
        for candidate in [dir.clone(), dir.join("Contents").join("Home")] {
            if is_valid_jdk_home(&candidate, min_major) {
                return Some(LocatedTool {
                    path: dunce::simplified(&candidate).to_path_buf(),
                    source: ToolSource::ManagedCache {
                        cache_root,
                        version,
                    },
                });
            }
        }
    }

    // 4. Standard OS JDK directories
    let candidates: Vec<PathBuf> = standard_jdk_dirs();
    for candidate in candidates {
        if is_valid_jdk_home(&candidate, min_major) {
            let dir = dunce::simplified(&candidate).to_path_buf();
            return Some(LocatedTool {
                path: dir.clone(),
                source: ToolSource::StandardHostDir { dir },
            });
        }
    }

    None
}

fn standard_jdk_dirs() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if cfg!(target_os = "macos") {
        paths.push(PathBuf::from(
            "/Library/Java/JavaVirtualMachines/temurin-17.jdk/Contents/Home",
        ));
        paths.push(PathBuf::from("/Library/Java/Home"));
        paths.push(PathBuf::from(
            "/opt/homebrew/opt/openjdk@17/libexec/openjdk.jdk/Contents/Home",
        ));
        paths.push(PathBuf::from("/opt/homebrew/opt/openjdk@17"));
        if let Ok(entries) = std::fs::read_dir("/Library/Java/JavaVirtualMachines") {
            for entry in entries.flatten() {
                paths.push(entry.path().join("Contents").join("Home"));
            }
        }
    } else if cfg!(target_os = "windows") {
        if let Ok(pf) = std::env::var("ProgramFiles") {
            let pf_path = PathBuf::from(pf);
            for vendor in ["Eclipse Adoptium", "Java", "Microsoft", "Temurin", "Zulu"] {
                let vendor_dir = pf_path.join(vendor);
                if let Ok(entries) = std::fs::read_dir(&vendor_dir) {
                    for entry in entries.flatten() {
                        if entry.path().is_dir() {
                            paths.push(entry.path());
                        }
                    }
                }
            }
        }
    } else {
        paths.push(PathBuf::from("/usr/lib/jvm/default"));
        paths.push(PathBuf::from("/usr/lib/jvm/java-17-openjdk"));
        paths.push(PathBuf::from("/usr/lib/jvm/java-21-openjdk"));
        paths.push(PathBuf::from("/usr/lib/jvm/default-runtime"));
        if let Ok(entries) = std::fs::read_dir("/usr/lib/jvm") {
            for entry in entries.flatten() {
                if entry.path().is_dir() {
                    paths.push(entry.path());
                }
            }
        }
    }
    paths
}

/// Locates `java` or `javac` binary via `locate_java_jdk_in_roots`.
pub fn locate_jdk_binary_in_roots(
    cache_roots: &[PathBuf],
    binary: &str,
    min_major: u32,
) -> Option<LocatedTool> {
    let jdk = locate_java_jdk_in_roots(cache_roots, min_major)?;
    let bin = jdk
        .path
        .join("bin")
        .join(crorust_common::host_executable_name(binary));
    bin.is_file().then(|| LocatedTool {
        path: dunce::simplified(&bin).to_path_buf(),
        source: jdk.source,
    })
}

/// Locates `kotlinc` across `PATH` and managed caches.
pub fn locate_kotlinc_in_roots(cache_roots: &[PathBuf]) -> Option<LocatedTool> {
    let path_candidates: &[&str] = if cfg!(windows) {
        &["kotlinc.bat", "kotlinc.cmd", "kotlinc.exe", "kotlinc"]
    } else {
        &["kotlinc"]
    };
    for candidate in path_candidates {
        if let Ok(bin) = which::which(candidate) {
            return Some(LocatedTool {
                path: dunce::simplified(&bin).to_path_buf(),
                source: ToolSource::SystemPath,
            });
        }
    }

    let managed_rels: &[&str] = if cfg!(windows) {
        &["bin/kotlinc.bat", "bin/kotlinc.cmd", "bin/kotlinc"]
    } else {
        &["bin/kotlinc"]
    };
    locate_managed_binary(cache_roots, &["kotlinc", "kotlin"], managed_rels)
}

/// Locates `gradle` across `PATH` and managed caches.
pub fn locate_gradle_in_roots(cache_roots: &[PathBuf]) -> Option<LocatedTool> {
    let path_candidates: &[&str] = if cfg!(windows) {
        &["gradle.bat", "gradle.cmd", "gradle.exe", "gradle"]
    } else {
        &["gradle"]
    };
    for candidate in path_candidates {
        if let Ok(bin) = which::which(candidate) {
            return Some(LocatedTool {
                path: dunce::simplified(&bin).to_path_buf(),
                source: ToolSource::SystemPath,
            });
        }
    }

    let managed_rels: &[&str] = if cfg!(windows) {
        &["bin/gradle.bat", "bin/gradle"]
    } else {
        &["bin/gradle"]
    };
    locate_managed_binary(cache_roots, &["gradle"], managed_rels)
}

/// Locates `trunk` (Web WASM bundler) across `PATH` and `$CARGO_HOME/bin` / `~/.cargo/bin`.
pub fn locate_trunk() -> Option<LocatedTool> {
    let exe_name = crorust_common::host_executable_name("trunk");
    if let Ok(path) = which::which(&exe_name) {
        return Some(LocatedTool {
            path: dunce::simplified(&path).to_path_buf(),
            source: ToolSource::SystemPath,
        });
    }
    if let Some(cargo_bin) = cargo_home_bin_dir() {
        let candidate = cargo_bin.join(&exe_name);
        if candidate.is_file() {
            return Some(LocatedTool {
                path: dunce::simplified(&candidate).to_path_buf(),
                source: ToolSource::CargoHomeBin,
            });
        }
    }
    None
}

#[cfg(any(target_os = "windows", test))]
/// Inspects a Windows Kits 10 root directory (e.g. `C:\Program Files (x86)\Windows Kits\10`)
/// and returns `(sdk_version, has_arm64_libs)` for the newest valid SDK version installed.
pub fn detect_windows_sdk_in_kits_root(kits_root: &Path) -> Option<(String, bool)> {
    let lib_root = kits_root.join("Lib");
    let entries = std::fs::read_dir(&lib_root).ok()?;

    let host_arch_dir = if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "x64"
    };

    let mut versions: Vec<(String, bool)> = entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.starts_with("10.") {
                return None;
            }
            let ver_lib = entry.path();
            let has_host_um = ver_lib.join("um").join(host_arch_dir).is_dir();
            let has_host_ucrt = ver_lib.join("ucrt").join(host_arch_dir).is_dir();
            if !(has_host_um && has_host_ucrt) {
                return None;
            }
            let has_arm64 = ver_lib.join("um").join("arm64").is_dir()
                && ver_lib.join("ucrt").join("arm64").is_dir();
            Some((name, has_arm64))
        })
        .collect();

    versions.sort_by_key(|a| version_sort_key(&a.0));
    versions.pop()
}

/// Detects native Visual Studio MSVC + Windows 10/11 SDK on Windows hosts.
/// Always returns `None` on non-Windows hosts.
pub fn detect_host_windows_sdk() -> Option<HostWindowsSdk> {
    #[cfg(not(target_os = "windows"))]
    {
        None
    }

    #[cfg(target_os = "windows")]
    {
        let vs_root = detect_visual_studio_msvc_root();

        // Check WindowsSdkDir env var first, then standard Windows Kits\10 paths.
        let mut kit_candidates = Vec::new();
        if let Ok(env_sdk) = std::env::var("WindowsSdkDir") {
            let trimmed = env_sdk.trim();
            if !trimmed.is_empty() {
                kit_candidates.push(PathBuf::from(trimmed));
            }
        }
        if let Ok(pf86) = std::env::var("ProgramFiles(x86)") {
            kit_candidates.push(PathBuf::from(pf86).join("Windows Kits").join("10"));
        }
        if let Ok(pf) = std::env::var("ProgramFiles") {
            kit_candidates.push(PathBuf::from(pf).join("Windows Kits").join("10"));
        }
        kit_candidates.push(PathBuf::from(r"C:\Program Files (x86)\Windows Kits\10"));

        let mut found_kit = None;
        for kits_root in kit_candidates {
            if let Some((ver, has_arm64)) = detect_windows_sdk_in_kits_root(&kits_root) {
                found_kit = Some((dunce::simplified(&kits_root).to_path_buf(), ver, has_arm64));
                break;
            }
        }

        let (sdk_root, sdk_version, has_arm64_libs) = found_kit?;
        // Require either a detected Visual Studio MSVC toolset or `link.exe` on PATH
        // so Windows Kits headers alone (without a C/MSVC linker) don't falsely report ready.
        if vs_root.is_none() && which::which("link.exe").is_err() && which::which("cl.exe").is_err()
        {
            return None;
        }

        Some(HostWindowsSdk {
            vs_root,
            sdk_root,
            sdk_version,
            has_arm64_libs,
        })
    }
}

#[cfg(target_os = "windows")]
fn detect_visual_studio_msvc_root() -> Option<PathBuf> {
    for var in ["VCINSTALLDIR", "VCToolsInstallDir"] {
        if let Ok(val) = std::env::var(var) {
            let p = PathBuf::from(val.trim());
            if p.is_dir() {
                return Some(dunce::simplified(&p).to_path_buf());
            }
        }
    }

    let pf86 = std::env::var("ProgramFiles(x86)")
        .unwrap_or_else(|_| r"C:\Program Files (x86)".to_string());
    let vswhere = PathBuf::from(&pf86)
        .join("Microsoft Visual Studio")
        .join("Installer")
        .join("vswhere.exe");

    if vswhere.is_file() {
        let component = if cfg!(target_arch = "aarch64") {
            "Microsoft.VisualStudio.Component.VC.Tools.ARM64"
        } else {
            "Microsoft.VisualStudio.Component.VC.Tools.x86.x64"
        };
        if let Ok(output) = std::process::Command::new(&vswhere)
            .args([
                "-latest",
                "-products",
                "*",
                "-requires",
                component,
                "-property",
                "installationPath",
            ])
            .output()
        {
            if output.status.success() {
                let path_str = String::from_utf8_lossy(&output.stdout).trim().to_string();
                if !path_str.is_empty() {
                    let p = PathBuf::from(path_str);
                    if p.is_dir() {
                        return Some(dunce::simplified(&p).to_path_buf());
                    }
                }
            }
        }
    }

    let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".to_string());
    for base in [pf, pf86] {
        for year in ["2022", "2019"] {
            for edition in ["BuildTools", "Community", "Professional", "Enterprise"] {
                let root = PathBuf::from(&base)
                    .join("Microsoft Visual Studio")
                    .join(year)
                    .join(edition);
                if root.join("VC").join("Tools").join("MSVC").is_dir() {
                    return Some(dunce::simplified(&root).to_path_buf());
                }
            }
        }
    }

    None
}

/// Detects the Linux host C linker (`cc`, `gcc`, or `clang`) and NixOS FHS status.
pub fn detect_host_linux_info() -> HostLinuxInfo {
    let linker = ["cc", "gcc", "clang"].iter().find_map(|name| {
        which::which(name).ok().map(|p| LocatedTool {
            path: dunce::simplified(&p).to_path_buf(),
            source: ToolSource::SystemPath,
        })
    });
    let distro = crate::download::env::detect_linux_environment();
    HostLinuxInfo { linker, distro }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_parse_java_major_version() {
        assert_eq!(parse_java_major_version("17.0.10"), Some(17));
        assert_eq!(parse_java_major_version("\"21.0.2\""), Some(21));
        assert_eq!(parse_java_major_version("1.8.0_392"), Some(8));
        assert_eq!(parse_java_major_version("11.0.22"), Some(11));
        assert_eq!(parse_java_major_version("invalid"), None);
    }

    #[test]
    fn test_is_valid_jdk_home_rejects_stub_and_old_jdk_and_accepts_jdk17() {
        assert!(!is_valid_jdk_home(Path::new("/usr"), 17));

        let tmp = tempdir().unwrap();

        // JDK 11 must be rejected when min_major == 17
        let jdk11 = tmp.path().join("jdk11");
        std::fs::create_dir_all(jdk11.join("bin")).unwrap();
        std::fs::write(
            jdk11
                .join("bin")
                .join(crorust_common::host_executable_name("java")),
            b"stub",
        )
        .unwrap();
        std::fs::write(
            jdk11
                .join("bin")
                .join(crorust_common::host_executable_name("javac")),
            b"stub",
        )
        .unwrap();
        std::fs::write(jdk11.join("release"), "JAVA_VERSION=\"11.0.22\"\n").unwrap();
        assert!(!is_valid_jdk_home(&jdk11, 17));
        assert!(is_valid_jdk_home(&jdk11, 11));

        // JRE 17 without javac must be rejected
        let jre17 = tmp.path().join("jre17");
        std::fs::create_dir_all(jre17.join("bin")).unwrap();
        std::fs::write(
            jre17
                .join("bin")
                .join(crorust_common::host_executable_name("java")),
            b"stub",
        )
        .unwrap();
        std::fs::write(jre17.join("release"), "JAVA_VERSION=\"17.0.10\"\n").unwrap();
        assert!(!is_valid_jdk_home(&jre17, 17));

        // Real JDK 17 must be accepted
        let jdk17 = tmp.path().join("jdk17");
        std::fs::create_dir_all(jdk17.join("bin")).unwrap();
        std::fs::write(
            jdk17
                .join("bin")
                .join(crorust_common::host_executable_name("java")),
            b"stub",
        )
        .unwrap();
        std::fs::write(
            jdk17
                .join("bin")
                .join(crorust_common::host_executable_name("javac")),
            b"stub",
        )
        .unwrap();
        std::fs::write(jdk17.join("release"), "JAVA_VERSION=\"17.0.10\"\n").unwrap();
        assert!(is_valid_jdk_home(&jdk17, 17));
    }

    #[test]
    fn test_locate_managed_binary_picks_highest_complete_version_and_respects_root_order() {
        let proj = tempdir().unwrap();
        let global = tempdir().unwrap();
        let host = crate::cargo::CargoWorkspaceSession::detect_host_triple();
        let adb_name = crorust_common::host_executable_name("adb");

        // Stage incomplete 36.0.0 and complete 35.0.0 / 35.0.2 in global cache
        let v35_0 = global
            .path()
            .join("tools")
            .join(host)
            .join("platform-tools")
            .join("35.0.0");
        let v35_2 = global
            .path()
            .join("tools")
            .join(host)
            .join("platform-tools")
            .join("35.0.2");
        let v36_incomplete = global
            .path()
            .join("tools")
            .join(host)
            .join("platform-tools")
            .join("36.0.0");

        for dir in [&v35_0, &v35_2, &v36_incomplete] {
            std::fs::create_dir_all(dir).unwrap();
            std::fs::write(dir.join(&adb_name), b"adb").unwrap();
        }
        std::fs::write(v35_0.join(".complete"), b"ok").unwrap();
        std::fs::write(v35_2.join(".complete"), b"ok").unwrap();
        // v36_incomplete intentionally has no .complete

        let roots = vec![proj.path().to_path_buf(), global.path().to_path_buf()];
        let found = locate_managed_binary(&roots, &["platform-tools"], &[adb_name.as_str()])
            .expect("should find complete managed adb in global cache");
        assert_eq!(found.path, dunce::simplified(&v35_2.join(&adb_name)));
        assert_eq!(
            found.source,
            ToolSource::ManagedCache {
                cache_root: global.path().to_path_buf(),
                version: "35.0.2".to_string(),
            }
        );
    }

    #[test]
    fn test_is_populated_cache_dir_detects_non_empty_buckets() {
        let tmp = tempdir().unwrap();
        let cache = tmp.path().join(".cache").join("crorust");
        assert!(!is_populated_cache_dir(&cache));

        std::fs::create_dir_all(cache.join("tools")).unwrap();
        assert!(!is_populated_cache_dir(&cache));

        // Hidden lock/gitkeep files alone do not count as populated
        std::fs::write(cache.join("tools").join(".gitkeep"), b"").unwrap();
        assert!(!is_populated_cache_dir(&cache));

        std::fs::create_dir_all(cache.join("tools").join("x86_64-pc-windows-msvc")).unwrap();
        assert!(is_populated_cache_dir(&cache));
    }

    #[test]
    fn test_detect_windows_sdk_in_kits_root_picks_latest_valid_version() {
        let tmp = tempdir().unwrap();
        let kits = tmp.path().join("Windows Kits").join("10");
        let arch = if cfg!(target_arch = "aarch64") {
            "arm64"
        } else {
            "x64"
        };

        let v1 = kits.join("Lib").join("10.0.19041.0");
        std::fs::create_dir_all(v1.join("um").join(arch)).unwrap();
        std::fs::create_dir_all(v1.join("ucrt").join(arch)).unwrap();

        let v2 = kits.join("Lib").join("10.0.22621.0");
        std::fs::create_dir_all(v2.join("um").join(arch)).unwrap();
        std::fs::create_dir_all(v2.join("ucrt").join(arch)).unwrap();
        std::fs::create_dir_all(v2.join("um").join("arm64")).unwrap();
        std::fs::create_dir_all(v2.join("ucrt").join("arm64")).unwrap();

        // Incomplete version should be ignored
        let v3 = kits.join("Lib").join("10.0.26100.0");
        std::fs::create_dir_all(v3.join("um").join(arch)).unwrap();

        let (ver, has_arm64) = detect_windows_sdk_in_kits_root(&kits).unwrap();
        assert_eq!(ver, "10.0.22621.0");
        assert!(has_arm64);
    }

    #[test]
    fn test_ordered_cache_roots_deduplicates_and_preserves_precedence() {
        let _guard = crate::core::env::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let prev = std::env::var_os("CRORUST_CACHE_DIR");
        let tmp = tempdir().unwrap();
        let explicit = tmp.path().join("explicit");
        let env_dir = tmp.path().join("from_env");
        let project = tmp.path().join("my_proj");
        std::env::set_var("CRORUST_CACHE_DIR", &env_dir);

        let roots = ordered_cache_roots(Some(&explicit), Some(&project), None);

        match prev {
            Some(v) => std::env::set_var("CRORUST_CACHE_DIR", v),
            None => std::env::remove_var("CRORUST_CACHE_DIR"),
        }

        assert_eq!(roots[0], dunce::simplified(&explicit));
        assert_eq!(roots[1], dunce::simplified(&env_dir));
        assert_eq!(roots[2], dunce::simplified(&project.join(".cache/crorust")));
        assert_eq!(
            roots.last().unwrap(),
            &dunce::simplified(&SessionExecutionContext::global_cache_dir())
        );
    }
}
