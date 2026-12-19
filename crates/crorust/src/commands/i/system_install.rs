use anyhow::{Context, Result};
use std::path::Path;
use std::process::Command;

fn is_nix_managed(nix_override: Option<bool>) -> bool {
    match nix_override {
        Some(explicit) => explicit,
        None => Path::new("/etc/NIXOS").exists() || Path::new("/nix/store").exists(),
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

    println!("\n  [i --fix --system] Installing host system packages...");
    if cfg!(target_os = "linux") {
        if is_nix_managed(nix_override) {
            println!("  [i --fix --system] NixOS detected: Run `nix develop` in the repository root to enter the hermetic devShell.");
        } else if which::which("apt-get").is_ok() {
            let mut pkgs = Vec::new();
            if needs_llvm {
                pkgs.extend(["clang", "llvm", "lld", "lldb"]);
            }
            if needs_imobile {
                pkgs.extend(["libimobiledevice-utils", "ideviceinstaller"]);
            }
            println!(
                "  [i --fix --system] Running: sudo apt-get update && sudo apt-get install -y {}",
                pkgs.join(" ")
            );
            let _ = Command::new("sudo").args(["apt-get", "update"]).status();
            let mut cmd = Command::new("sudo");
            cmd.args(["apt-get", "install", "-y"]);
            cmd.args(&pkgs);
            let status = cmd.status().context("Failed to invoke apt-get install")?;
            if !status.success() {
                println!(
                    "  [i --fix --system] Warning: apt-get install exited with non-zero status."
                );
            }
        } else if which::which("dnf").is_ok() {
            let mut pkgs = Vec::new();
            if needs_llvm {
                pkgs.extend(["clang", "llvm", "lld", "lldb"]);
            }
            if needs_imobile {
                pkgs.extend(["libimobiledevice-utils", "ideviceinstaller"]);
            }
            println!(
                "  [i --fix --system] Running: sudo dnf install -y {}",
                pkgs.join(" ")
            );
            let mut cmd = Command::new("sudo");
            cmd.args(["dnf", "install", "-y"]);
            cmd.args(&pkgs);
            let status = cmd.status().context("Failed to invoke dnf install")?;
            if !status.success() {
                println!("  [i --fix --system] Warning: dnf install exited with non-zero status.");
            }
        } else if which::which("pacman").is_ok() {
            let mut pkgs = Vec::new();
            if needs_llvm {
                pkgs.extend(["clang", "llvm", "lld", "lldb"]);
            }
            if needs_imobile {
                pkgs.extend(["libimobiledevice", "ideviceinstaller"]);
            }
            println!(
                "  [i --fix --system] Running: sudo pacman -S --noconfirm {}",
                pkgs.join(" ")
            );
            let mut cmd = Command::new("sudo");
            cmd.args(["pacman", "-S", "--noconfirm"]);
            cmd.args(&pkgs);
            let status = cmd.status().context("Failed to invoke pacman")?;
            if !status.success() {
                println!("  [i --fix --system] Warning: pacman exited with non-zero status.");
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
            println!(
                "  [i --fix --system] Running: brew install {}",
                pkgs.join(" ")
            );
            let mut cmd = Command::new("brew");
            cmd.arg("install");
            cmd.args(&pkgs);
            let status = cmd.status().context("Failed to invoke brew install")?;
            if !status.success() {
                println!("  [i --fix --system] Warning: brew install exited with non-zero status.");
            }
        } else if needs_llvm {
            println!("  [i --fix --system] Running: xcode-select --install");
            let _ = Command::new("xcode-select").arg("--install").status();
        }
    } else if cfg!(target_os = "windows") && needs_llvm && which::which("winget").is_ok() {
        println!("  [i --fix --system] Running: winget install LLVM.LLVM --silent");
        let status = Command::new("winget")
            .args([
                "install",
                "LLVM.LLVM",
                "--silent",
                "--accept-package-agreements",
                "--accept-source-agreements",
            ])
            .status()
            .context("Failed to invoke winget")?;
        if !status.success() {
            println!("  [i --fix --system] Warning: winget exited with non-zero status.");
        }
    }
    Ok(())
}

pub(super) fn print_system_remediation_hints(missing: &[&str], nix_override: Option<bool>) {
    if missing.is_empty() {
        return;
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
        return;
    }

    println!("\nSystem Package Remediation Suggestions:");
    if cfg!(target_os = "linux") {
        if is_nix_managed(nix_override) {
            println!("  NixOS / Nix: Run `nix develop` in the repository root to enter the hermetic devShell.");
        } else if which::which("apt-get").is_ok() {
            let mut pkgs = Vec::new();
            if needs_llvm {
                pkgs.extend(["clang", "llvm", "lld", "lldb"]);
            }
            if needs_imobile {
                pkgs.extend(["libimobiledevice-utils", "ideviceinstaller"]);
            }
            println!("  Debian/Ubuntu: sudo apt-get install {}", pkgs.join(" "));
        } else if which::which("dnf").is_ok() {
            let mut pkgs = Vec::new();
            if needs_llvm {
                pkgs.extend(["clang", "llvm", "lld", "lldb"]);
            }
            if needs_imobile {
                pkgs.extend(["libimobiledevice-utils", "ideviceinstaller"]);
            }
            println!("  Fedora/RHEL:   sudo dnf install {}", pkgs.join(" "));
        } else if which::which("pacman").is_ok() {
            let mut pkgs = Vec::new();
            if needs_llvm {
                pkgs.extend(["clang", "llvm", "lld", "lldb"]);
            }
            if needs_imobile {
                pkgs.extend(["libimobiledevice", "ideviceinstaller"]);
            }
            println!("  Arch Linux:    sudo pacman -S {}", pkgs.join(" "));
        }
    } else if cfg!(target_os = "macos") {
        if needs_llvm {
            println!("  macOS (LLVM):  xcode-select --install   OR   brew install llvm lld");
        }
        if needs_imobile {
            println!("  macOS (iOS):   brew install libimobiledevice ideviceinstaller");
        }
    } else if cfg!(target_os = "windows") && needs_llvm {
        println!("  Windows:       winget install LLVM.LLVM");
    }
}
