//! Linux host system-library diagnostics for `Cargo.lock` `-sys` crates.
//!
//! Scans `Cargo.lock` for known native `-sys` dependencies (GTK3, WebKitGTK, libsoup, libxdo,
//! alsa, libudev, OpenSSL) and checks whether their development headers/linker symlinks are
//! present via `pkg-config` or unversioned `.so` entries in `ldconfig -p`.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Supported Linux distro package managers for host `-dev` library installation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub enum LinuxPackageManager {
    Apt,
    Dnf,
    Pacman,
}

impl LinuxPackageManager {
    /// Detects the first available package manager (`apt-get`, `dnf`, or `pacman`) on `PATH`.
    pub fn detect() -> Option<Self> {
        if which::which("apt-get").is_ok() {
            Some(Self::Apt)
        } else if which::which("dnf").is_ok() {
            Some(Self::Dnf)
        } else if which::which("pacman").is_ok() {
            Some(Self::Pacman)
        } else {
            None
        }
    }

    /// Returns the human-readable install command prefix shown in remediation hints.
    pub fn install_prefix(self) -> &'static str {
        match self {
            Self::Apt => "sudo apt-get install -y",
            Self::Dnf => "sudo dnf install -y",
            Self::Pacman => "sudo pacman -S --noconfirm",
        }
    }
}

/// Mapping from a Rust `-sys` crate to its host `pkg-config` / `ldconfig` probe and distro packages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct LinuxSysDep {
    pub sys_crate: &'static str,
    pub display_name: &'static str,
    pub pkg_config_name: &'static str,
    /// Whether the upstream library ships a `.pc` file; when `false`, only `ldconfig -p` is probed.
    pub has_pkg_config: bool,
    /// Unversioned `.so` filename prefix (e.g. `libxdo.so`) matched with a trailing space in `ldconfig -p`
    /// so runtime-only SONAMEs (`libxdo.so.3`) do not satisfy development link checks.
    pub shared_lib_prefix: &'static str,
    pub apt_pkg: &'static str,
    pub dnf_pkg: &'static str,
    pub pacman_pkg: &'static str,
}

impl LinuxSysDep {
    /// Returns the distro package name for `pm`.
    pub fn package_for(self, pm: LinuxPackageManager) -> &'static str {
        match pm {
            LinuxPackageManager::Apt => self.apt_pkg,
            LinuxPackageManager::Dnf => self.dnf_pkg,
            LinuxPackageManager::Pacman => self.pacman_pkg,
        }
    }
}

/// Known Linux host `-sys` crates and their distro development package mappings.
pub const LINUX_SYS_DEPS: &[LinuxSysDep] = &[
    LinuxSysDep {
        sys_crate: "libxdo-sys",
        display_name: "libxdo (-lxdo)",
        pkg_config_name: "libxdo",
        has_pkg_config: false,
        shared_lib_prefix: "libxdo.so",
        apt_pkg: "libxdo-dev",
        dnf_pkg: "xdotool-devel",
        pacman_pkg: "xdotool",
    },
    LinuxSysDep {
        sys_crate: "webkit2gtk-sys",
        display_name: "webkit2gtk-4.1",
        pkg_config_name: "webkit2gtk-4.1",
        has_pkg_config: true,
        shared_lib_prefix: "libwebkit2gtk-4.1.so",
        apt_pkg: "libwebkit2gtk-4.1-dev",
        dnf_pkg: "webkit2gtk4.1-devel",
        pacman_pkg: "webkit2gtk-4.1",
    },
    LinuxSysDep {
        sys_crate: "gtk-sys",
        display_name: "gtk-3",
        pkg_config_name: "gtk+-3.0",
        has_pkg_config: true,
        shared_lib_prefix: "libgtk-3.so",
        apt_pkg: "libgtk-3-dev",
        dnf_pkg: "gtk3-devel",
        pacman_pkg: "gtk3",
    },
    LinuxSysDep {
        sys_crate: "soup3-sys",
        display_name: "libsoup-3.0",
        pkg_config_name: "libsoup-3.0",
        has_pkg_config: true,
        shared_lib_prefix: "libsoup-3.0.so",
        apt_pkg: "libsoup-3.0-dev",
        dnf_pkg: "libsoup3-devel",
        pacman_pkg: "libsoup3",
    },
    LinuxSysDep {
        sys_crate: "libappindicator-sys",
        display_name: "libayatana-appindicator3",
        pkg_config_name: "ayatana-appindicator3-0.1",
        has_pkg_config: true,
        shared_lib_prefix: "libayatana-appindicator3.so",
        apt_pkg: "libayatana-appindicator3-dev",
        dnf_pkg: "libayatana-appindicator-gtk3-devel",
        pacman_pkg: "libayatana-appindicator",
    },
    LinuxSysDep {
        sys_crate: "alsa-sys",
        display_name: "alsa (-lasound)",
        pkg_config_name: "alsa",
        has_pkg_config: true,
        shared_lib_prefix: "libasound.so",
        apt_pkg: "libasound2-dev",
        dnf_pkg: "alsa-lib-devel",
        pacman_pkg: "alsa-lib",
    },
    LinuxSysDep {
        sys_crate: "libudev-sys",
        display_name: "libudev (-ludev)",
        pkg_config_name: "libudev",
        has_pkg_config: true,
        shared_lib_prefix: "libudev.so",
        apt_pkg: "libudev-dev",
        dnf_pkg: "systemd-devel",
        pacman_pkg: "systemd-libs",
    },
    LinuxSysDep {
        sys_crate: "openssl-sys",
        display_name: "openssl (-lssl)",
        pkg_config_name: "openssl",
        has_pkg_config: true,
        shared_lib_prefix: "libssl.so",
        apt_pkg: "libssl-dev",
        dnf_pkg: "openssl-devel",
        pacman_pkg: "openssl",
    },
];

/// Scans `Cargo.lock` text for `name = "<crate>"` lines matching `LINUX_SYS_DEPS`.
pub fn scan_cargo_lock_sys_deps(lock_content: &str) -> Vec<&'static LinuxSysDep> {
    let mut found_names = HashSet::new();
    for line in lock_content.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("name = \"") {
            if let Some(name) = rest.strip_suffix('"') {
                found_names.insert(name);
            }
        }
    }

    LINUX_SYS_DEPS
        .iter()
        .filter(|dep| found_names.contains(dep.sys_crate))
        .collect()
}

/// Walks ancestors starting from `start` to locate the nearest directory containing `Cargo.lock`.
pub fn find_cargo_lock_root(start: &Path) -> Option<PathBuf> {
    let mut cur = Some(start);
    while let Some(dir) = cur {
        if dir.join("Cargo.lock").is_file() {
            return Some(dir.to_path_buf());
        }
        cur = dir.parent();
    }
    None
}

fn ldconfig_has_unversioned_dev_lib(dep: &LinuxSysDep, cache: &str) -> bool {
    // Only the unversioned linker symlink (`libfoo.so ` before `(...) =>`) satisfies `-lfoo`.
    // Versioned runtime SONAMEs like `libfoo.so.0` are installed without `-dev`/`-devel`.
    let space_prefix = format!("{} ", dep.shared_lib_prefix);
    cache
        .lines()
        .any(|line| line.trim_start().starts_with(&space_prefix))
}

/// Checks whether a system library is available on the Linux host via `pkg-config` or `ldconfig`.
fn is_dep_installed_on_host(
    dep: &LinuxSysDep,
    has_pkg_config_bin: bool,
    ldconfig_cache: Option<&str>,
) -> bool {
    is_dep_installed_with(dep, has_pkg_config_bin, ldconfig_cache, |pkg_name| {
        Command::new("pkg-config")
            .args(["--exists", pkg_name])
            .status()
            .is_ok_and(|s| s.success())
    })
}

fn is_dep_installed_with<F>(
    dep: &LinuxSysDep,
    has_pkg_config_bin: bool,
    ldconfig_cache: Option<&str>,
    pkg_config_exists: F,
) -> bool
where
    F: Fn(&str) -> bool,
{
    if has_pkg_config_bin && dep.has_pkg_config && pkg_config_exists(dep.pkg_config_name) {
        return true;
    }

    ldconfig_cache.is_some_and(|cache| ldconfig_has_unversioned_dev_lib(dep, cache))
}

/// Returns missing Linux host libraries required by `<project_root>/Cargo.lock`.
/// Returns an empty vector on non-Linux hosts or if `Cargo.lock` does not exist.
pub fn find_missing_host_deps(project_root: &Path) -> Vec<&'static LinuxSysDep> {
    if !cfg!(target_os = "linux") {
        return Vec::new();
    }

    let lock_path = project_root.join("Cargo.lock");
    let Ok(lock_content) = std::fs::read_to_string(&lock_path) else {
        return Vec::new();
    };

    let required = scan_cargo_lock_sys_deps(&lock_content);
    if required.is_empty() {
        return Vec::new();
    }

    let has_pkg_config_bin = which::which("pkg-config").is_ok();
    let ldconfig_output = Command::new("ldconfig")
        .arg("-p")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned());

    required
        .into_iter()
        .filter(|dep| {
            !is_dep_installed_on_host(dep, has_pkg_config_bin, ldconfig_output.as_deref())
        })
        .collect()
}

/// Resolves and deduplicates distro package names for `missing` in deterministic order.
pub fn distro_packages_for_missing(
    missing: &[&LinuxSysDep],
    pm: LinuxPackageManager,
) -> Vec<&'static str> {
    let mut seen = HashSet::new();
    let mut pkgs = Vec::new();
    for dep in missing {
        let pkg = dep.package_for(pm);
        if seen.insert(pkg) {
            pkgs.push(pkg);
        }
    }
    pkgs
}

/// Formats actionable remediation lines for missing Linux host libraries.
pub fn format_missing_deps_hint(
    missing: &[&LinuxSysDep],
    pm: Option<LinuxPackageManager>,
    is_nix: bool,
) -> Vec<String> {
    if missing.is_empty() {
        return Vec::new();
    }
    let names: Vec<_> = missing.iter().map(|d| d.display_name).collect();
    let mut lines = vec![format!(
        "Missing Linux host system libraries ({}):",
        names.join(", ")
    )];
    if is_nix {
        lines.push("  NixOS / Nix: Add these libraries to your devShell or flake.nix.".to_string());
    } else if let Some(pm) = pm {
        let pkgs = distro_packages_for_missing(missing, pm);
        lines.push(format!(
            "  Install with: {} {}",
            pm.install_prefix(),
            pkgs.join(" ")
        ));
        lines.push("  Or run:       crorust i --fix --system".to_string());
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_cargo_lock_detects_dioxus_sys_crates() {
        let lock = r#"
[[package]]
name = "libxdo-sys"
version = "0.8.1"

[[package]]
name = "webkit2gtk-sys"
version = "2.0.1"

[[package]]
name = "unrelated-crate"
version = "1.0.0"
"#;
        let deps = scan_cargo_lock_sys_deps(lock);
        let names: Vec<_> = deps.iter().map(|d| d.sys_crate).collect();
        assert_eq!(names, vec!["libxdo-sys", "webkit2gtk-sys"]);
    }

    #[test]
    fn ldconfig_matching_does_not_confuse_libxdot_with_libxdo() {
        let fake_ldconfig = "\tlibxdot.so.5 (libc6,x86-64) => /usr/lib/libxdot.so.5\n\tlibxdot.so (libc6,x86-64) => /usr/lib/libxdot.so\n";
        let xdo = &LINUX_SYS_DEPS[0];
        assert_eq!(xdo.sys_crate, "libxdo-sys");
        assert!(
            !ldconfig_has_unversioned_dev_lib(xdo, fake_ldconfig),
            "libxdot.so must not satisfy libxdo.so"
        );
    }

    #[test]
    fn runtime_soname_does_not_satisfy_dev_library_check() {
        let runtime_only =
            "\tlibgtk-3.so.0 (libc6,x86-64) => /usr/lib/x86_64-linux-gnu/libgtk-3.so.0\n";
        let with_dev_link =
            "\tlibgtk-3.so (libc6,x86-64) => /usr/lib/x86_64-linux-gnu/libgtk-3.so\n";
        let gtk = LINUX_SYS_DEPS
            .iter()
            .find(|d| d.sys_crate == "gtk-sys")
            .unwrap();
        assert!(!ldconfig_has_unversioned_dev_lib(gtk, runtime_only));
        assert!(ldconfig_has_unversioned_dev_lib(gtk, with_dev_link));
    }

    #[test]
    fn distro_packages_deduplicates_entries() {
        let deps = [&LINUX_SYS_DEPS[0], &LINUX_SYS_DEPS[0], &LINUX_SYS_DEPS[1]];
        let pacman_pkgs = distro_packages_for_missing(&deps, LinuxPackageManager::Pacman);
        assert_eq!(pacman_pkgs, vec!["xdotool", "webkit2gtk-4.1"]);
    }

    #[test]
    fn dep_without_pkg_config_skips_pkg_config_and_uses_ldconfig() {
        let xdo = &LINUX_SYS_DEPS[0];
        assert!(!xdo.has_pkg_config);

        let calls = std::cell::Cell::new(0usize);
        let ldconfig_with_xdo = "\tlibxdo.so (libc6,x86-64) => /usr/lib/libxdo.so\n";

        let installed = is_dep_installed_with(xdo, true, Some(ldconfig_with_xdo), |_| {
            calls.set(calls.get() + 1);
            true
        });

        assert!(installed);
        assert_eq!(
            calls.get(),
            0,
            "pkg-config must not be invoked when dep.has_pkg_config is false"
        );
    }

    #[test]
    fn dep_with_pkg_config_checks_pkg_config_first_and_falls_back_to_ldconfig() {
        let gtk = LINUX_SYS_DEPS
            .iter()
            .find(|d| d.sys_crate == "gtk-sys")
            .unwrap();
        assert!(gtk.has_pkg_config);

        assert!(is_dep_installed_with(gtk, true, None, |_| true));

        let with_dev = "\tlibgtk-3.so (libc6,x86-64) => /usr/lib/libgtk-3.so\n";
        assert!(is_dep_installed_with(gtk, true, Some(with_dev), |_| false));

        assert!(!is_dep_installed_with(gtk, true, Some(""), |_| false));
    }

    #[test]
    fn format_missing_deps_hint_covers_distro_and_nix() {
        let missing = [&LINUX_SYS_DEPS[0], &LINUX_SYS_DEPS[1]];
        let apt_lines = format_missing_deps_hint(&missing, Some(LinuxPackageManager::Apt), false);
        assert!(apt_lines[0].contains("libxdo (-lxdo), webkit2gtk-4.1"));
        assert!(apt_lines[1].contains("sudo apt-get install -y libxdo-dev libwebkit2gtk-4.1-dev"));
        assert!(apt_lines[2].contains("crorust i --fix --system"));

        let nix_lines = format_missing_deps_hint(&missing, Some(LinuxPackageManager::Apt), true);
        assert_eq!(nix_lines.len(), 2);
        assert!(nix_lines[1].contains("devShell"));
    }
}
