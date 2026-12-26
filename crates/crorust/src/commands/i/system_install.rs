use crate::toolchain::linux_sys_deps::{
    distro_packages_for_missing, LinuxPackageManager, LinuxSysDep,
};
use anyhow::{Context, Result};
use std::path::Path;
use std::process::Command;

fn is_nix_managed(nix_override: Option<bool>) -> bool {
    match nix_override {
        Some(explicit) => explicit,
        None => Path::new("/etc/NIXOS").exists() || std::env::var_os("IN_NIX_SHELL").is_some(),
    }
}

fn is_effective_root() -> bool {
    #[cfg(unix)]
    {
        Command::new("id")
            .arg("-u")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .is_some_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
    }
    #[cfg(not(unix))]
    {
        false
    }
}

fn run_privileged(program: &str, args: &[&str]) -> Result<std::process::ExitStatus> {
    if is_effective_root() || which::which("sudo").is_err() {
        Command::new(program)
            .args(args)
            .stdout(std::process::Stdio::from(std::io::stderr()))
            .status()
            .with_context(|| format!("Failed to invoke {program}"))
    } else {
        Command::new("sudo")
            .arg(program)
            .args(args)
            .stdout(std::process::Stdio::from(std::io::stderr()))
            .status()
            .with_context(|| format!("Failed to invoke sudo {program}"))
    }
}

fn run_linux_pm_install(
    pm: LinuxPackageManager,
    pkgs: &[&str],
) -> Result<std::process::ExitStatus> {
    match pm {
        LinuxPackageManager::Apt => {
            let _ = run_privileged("apt-get", &["update"]);
            let mut args = vec!["install", "-y"];
            args.extend(pkgs.iter().copied());
            run_privileged("apt-get", &args)
        }
        LinuxPackageManager::Dnf => {
            let mut args = vec!["install", "-y"];
            args.extend(pkgs.iter().copied());
            run_privileged("dnf", &args)
        }
        LinuxPackageManager::Pacman => {
            let mut args = vec!["-S", "--noconfirm"];
            args.extend(pkgs.iter().copied());
            run_privileged("pacman", &args)
        }
    }
}

pub(super) fn execute_system_package_installation(
    missing: &[&str],
    nix_override: Option<bool>,
) -> Result<()> {
    if missing.is_empty() {
        return Ok(());
    }

    let needs_llvm = missing.iter().any(|t| {
        matches!(
            *t,
            "clang"
                | "clang++"
                | "llvm-ar"
                | "llvm-lib"
                | "llvm-readobj"
                | "lld"
                | "lld-link"
                | "lldb"
                | "lldb-server"
        )
    });
    let needs_imobile = missing.iter().any(|t| t.starts_with("idevice"));

    if !needs_llvm && !needs_imobile {
        return Ok(());
    }

    eprintln!("\n  [i --fix --system] Installing host system packages...");
    if cfg!(target_os = "linux") {
        if is_nix_managed(nix_override) {
            eprintln!("  [i --fix --system] NixOS detected: Run `nix develop` in the repository root to enter the hermetic devShell.");
        } else if let Some(pm) = LinuxPackageManager::detect() {
            let mut pkgs = Vec::new();
            if needs_llvm {
                pkgs.extend(["clang", "llvm", "lld", "lldb"]);
            }
            if needs_imobile {
                match pm {
                    LinuxPackageManager::Apt | LinuxPackageManager::Dnf => {
                        pkgs.extend(["libimobiledevice-utils", "ideviceinstaller"]);
                    }
                    LinuxPackageManager::Pacman => {
                        pkgs.extend(["libimobiledevice", "ideviceinstaller"]);
                    }
                }
            }
            eprintln!(
                "  [i --fix --system] Running: {} {}",
                pm.install_prefix(),
                pkgs.join(" ")
            );
            let status = run_linux_pm_install(pm, &pkgs)?;
            if !status.success() {
                eprintln!(
                    "  [i --fix --system] Warning: package installation exited with non-zero status."
                );
            }
        }
    } else if cfg!(target_os = "macos") {
        if which::which("brew").is_ok() {
            let mut pkgs = Vec::new();
            if needs_llvm {
                pkgs.extend(["llvm", "lld"]);
            }
            if needs_imobile {
                pkgs.extend(["libimobiledevice", "ideviceinstaller"]);
            }
            eprintln!(
                "  [i --fix --system] Running: brew install {}",
                pkgs.join(" ")
            );
            let mut cmd = Command::new("brew");
            cmd.arg("install");
            cmd.args(&pkgs);
            cmd.stdout(std::process::Stdio::from(std::io::stderr()));
            let status = cmd.status().context("Failed to invoke brew install")?;
            if !status.success() {
                eprintln!("  [i --fix --system] Warning: brew install exited with non-zero status.");
            }
        } else if needs_llvm {
            eprintln!("  [i --fix --system] Running: xcode-select --install");
            let _ = Command::new("xcode-select")
                .arg("--install")
                .stdout(std::process::Stdio::from(std::io::stderr()))
                .status();
        }
    } else if cfg!(target_os = "windows") && needs_llvm && which::which("winget").is_ok() {
        eprintln!("  [i --fix --system] Running: winget install LLVM.LLVM --silent");
        let status = Command::new("winget")
            .args([
                "install",
                "LLVM.LLVM",
                "--silent",
                "--accept-package-agreements",
                "--accept-source-agreements",
            ])
            .stdout(std::process::Stdio::from(std::io::stderr()))
            .status()
            .context("Failed to invoke winget")?;
        if !status.success() {
            eprintln!("  [i --fix --system] Warning: winget exited with non-zero status.");
        }
    }
    Ok(())
}

pub(super) fn print_system_remediation_hints(
    missing_core: &[&str],
    missing_imobile: &[&str],
    nix_override: Option<bool>,
) {
    let needs_llvm = missing_core.iter().any(|t| {
        matches!(
            *t,
            "clang"
                | "clang++"
                | "llvm-ar"
                | "llvm-lib"
                | "llvm-readobj"
                | "lld"
                | "lld-link"
                | "lldb"
                | "lldb-server"
        )
    });
    let needs_imobile = !missing_imobile.is_empty() && !cfg!(target_os = "windows");

    if !needs_llvm && !needs_imobile {
        return;
    }

    eprintln!("\nOptional System Package Suggestions:");
    if needs_llvm {
        eprintln!("  Note: System LLVM is NOT required for native desktop, Android, or Web builds.");
        eprintln!("        Install it only when cross-compiling to Linux (glibc), Windows, macOS, or iOS:");
    }
    if cfg!(target_os = "linux") {
        if is_nix_managed(nix_override) {
            eprintln!("  NixOS / Nix:   Run `nix develop` in the repository root to enter the hermetic devShell.");
        } else if which::which("apt-get").is_ok() {
            if needs_llvm {
                eprintln!(
                    "  Debian/Ubuntu (Cross-OS LLVM): sudo apt-get install clang llvm lld lldb"
                );
            }
            if needs_imobile {
                eprintln!("  Debian/Ubuntu (iOS USB):       sudo apt-get install libimobiledevice-utils ideviceinstaller");
            }
        } else if which::which("dnf").is_ok() {
            if needs_llvm {
                eprintln!("  Fedora/RHEL (Cross-OS LLVM):   sudo dnf install clang llvm lld lldb");
            }
            if needs_imobile {
                eprintln!("  Fedora/RHEL (iOS USB):         sudo dnf install libimobiledevice-utils ideviceinstaller");
            }
        } else if which::which("pacman").is_ok() {
            if needs_llvm {
                eprintln!("  Arch Linux (Cross-OS LLVM):    sudo pacman -S clang llvm lld lldb");
            }
            if needs_imobile {
                eprintln!("  Arch Linux (iOS USB):          sudo pacman -S libimobiledevice ideviceinstaller");
            }
        }
    } else if cfg!(target_os = "macos") {
        if needs_llvm {
            eprintln!("  macOS (Cross-OS LLVM): brew install llvm lld");
        }
        if needs_imobile {
            eprintln!("  macOS (iOS USB):       brew install libimobiledevice ideviceinstaller");
        }
    } else if cfg!(target_os = "windows") && needs_llvm {
        eprintln!("  Windows (Cross-OS LLVM): winget install LLVM.LLVM");
    }
}

pub(super) fn install_linux_project_sys_deps(
    missing_deps: &[&LinuxSysDep],
    nix_override: Option<bool>,
) -> Result<()> {
    if !cfg!(target_os = "linux") || missing_deps.is_empty() {
        return Ok(());
    }
    if is_nix_managed(nix_override) {
        eprintln!(
            "  [i --fix --system] NixOS detected: Add the missing native libraries ({}) to your flake.nix / devShell.",
            missing_deps
                .iter()
                .map(|d| d.display_name)
                .collect::<Vec<_>>()
                .join(", ")
        );
        return Ok(());
    }

    let Some(pm) = LinuxPackageManager::detect() else {
        eprintln!(
            "  [i --fix --system] No supported Linux package manager (apt-get/dnf/pacman) found."
        );
        return Ok(());
    };

    let pkgs = distro_packages_for_missing(missing_deps, pm);
    eprintln!(
        "  [i --fix --system] Installing project Linux libraries: {} {}",
        pm.install_prefix(),
        pkgs.join(" ")
    );

    let status = run_linux_pm_install(pm, &pkgs)?;

    if !status.success() {
        eprintln!("  [i --fix --system] Warning: package installation exited with non-zero status.");
    }
    Ok(())
}

pub(super) fn print_linux_project_sys_dep_hints(
    missing_deps: &[&LinuxSysDep],
    nix_override: Option<bool>,
) {
    if !cfg!(target_os = "linux") || missing_deps.is_empty() {
        return;
    }

    let lines = crate::toolchain::linux_sys_deps::format_missing_deps_hint(
        missing_deps,
        LinuxPackageManager::detect(),
        is_nix_managed(nix_override),
    );
    eprintln!();
    for line in lines {
        eprintln!("{line}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nix_override_takes_precedence_over_host_detection() {
        assert!(is_nix_managed(Some(true)));
        assert!(!is_nix_managed(Some(false)));
    }
}
