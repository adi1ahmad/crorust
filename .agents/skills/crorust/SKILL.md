---
name: crorust
description: >-
  Build, cross-compile, run, debug, and package Rust applications with crorust across
  Linux, macOS, Windows, Android, iOS, and Web. Use when installing crorust, running
  crorust i/doctor, build, run, deploy, debug, devices, template, cache, or completions,
  scaffolding any of the 7 templates (minimal, bevy, slint, gpui, iced, dioxus, showcase),
  adding crorust to an existing Rust project, editing manifest.toml, or troubleshooting
  crorust toolchain, device, and build errors.
license: AGPL-3.0-only
compatibility: Requires crorust CLI and Rust toolchain; works on Linux, macOS, and Windows.
metadata:
  author: crorust
  version: "0.0.5"
  homepage: "https://crorust.com"
  repository: "https://github.com/adi1ahmad/crorust"
---

# croRust Application Development Skill

`crorust` builds, cross-compiles, packages, signs, and runs Rust applications for **Linux, macOS, Windows, Android, iOS, and Web** from any workstation OS using hermetic toolchains and pure-Rust bundlers.

## 1. Preflight & Inspection Habits (Always Run First)

Use machine-readable JSON output before guessing about toolchains, devices, or build targets:

```bash
crorust i --json                           # Audit host compilers, SDKs, sysroots, and missing tools
crorust devices --json                     # Enumerate host, ADB Android, USB iOS, and macOS Simulators
crorust build -p android --dry-run --json  # Inspect resolved BuildPlan without compiling
```

## 2. Install & Provision Toolchains

```bash
# Install CLI (pick one)
cargo install crorust
# or from Git: cargo install --git https://github.com/adi1ahmad/crorust crorust
# or Nix:      nix profile add github:adi1ahmad/crorust

# Provision hermetic SDKs into global cache (~/.cache/crorust/ on Linux,
# ~/Library/Caches/crorust/ on macOS, %LOCALAPPDATA%\crorust\ on Windows)
crorust i --fix                        # All platforms
crorust i --fix -p android,windows     # Faster: scope to needed platforms only
crorust i --fix --system               # Also install optional host OS packages (apt/brew/winget)
```

## 3. Core Command Cheat Sheet

| Command | Purpose | Common Invocation |
| :--- | :--- | :--- |
| `crorust i` (`doctor`) | Audit/install toolchains & sysroots | `crorust i --fix -p android` |
| `crorust template` | List, inspect, scaffold, check templates | `crorust template init my_app --template bevy` |
| `crorust build` | Compile & package artifacts | `crorust build -p linux --musl --release` |
| `crorust run` | Build, install, launch & stream logs (debug) | `crorust run --device adb:<id>` |
| `crorust deploy` | Build, package & launch (release mode) | `crorust deploy -p android --pem release.pem` |
| `crorust debug` | Build & attach remote/host LLDB | `crorust debug -p android --device adb:<id>` |
| `crorust devices` | List connected devices & backend health | `crorust devices --json` |
| `crorust cache` | Inspect, prune, clean caches; import Xcode | `crorust cache info` / `crorust cache prune` |
| `crorust cert` | Inspect PEMs, export debug cert, Apple API key | `crorust cert inspect release.pem` |
| `crorust verify` | Verify cryptographic integrity & trust | `crorust verify app.apk --pin-sha256 <HEX>` |
| `crorust completions` | Generate shell completions | `crorust completions zsh` |

## 4. Workflow Router (Read References On Demand)

- **Exact CLI flags, default formats, cache/Xcode import:** read [CLI Reference](references/cli-reference.md)
- **All 7 templates or adding `crorust` to an existing Rust project:** read [Templates & Existing-Project Migration](references/templates-and-migration.md)
- **Editing `manifest.toml` or `[package.metadata.crorust]`:** read [Manifest & Configuration](references/manifest-and-config.md)
- **Build, device, SDK, NixOS, or platform errors:** read [Troubleshooting & Gotchas](references/troubleshooting-and-gotchas.md)
- **Production signing, key rotation, Notary v2, MSIX TSA, AppImage OpenPGP, or store publishing:** switch to the **`crorust-release-signing`** skill.

## 5. High-Impact Gotchas (Check Before Running)

1. **Strict `manifest.toml` schema:** Every table uses `#[serde(deny_unknown_fields)]`. Typos or unknown keys fail immediately.
2. **`--allow-debug-signing` is CLI-only:** Never put `allow_debug_signing = true` in `manifest.toml`. Release builds (`--release`, `deploy`, `--store`) refuse to sign APK/AAB/MSIX/DMG/IPA without a production `--pem`/`CRORUST_PEM` unless `--allow-debug-signing` is explicitly passed on the CLI (smoke tests only).
3. **Stable vs. Nightly templates:** `minimal`, `bevy`, `slint`, `iced`, and `dioxus` compile on **stable Rust**. `gpui` and `showcase` require **nightly** (`rust-toolchain.toml`).
4. **Android requires `cdylib`:** Desktop, iOS, and Web use `[[bin]]`, while Android loads a shared library (`[lib] crate-type = ["cdylib", "rlib"]`) with `android_main`.
5. **Windows default format is `.exe`:** Pass `--format msix` or `--store microsoft` to produce an MSIX package.
6. **Single-arch Apple builds:** Universal fat Mach-O (`-a arm64 -a x64`) is not yet implemented; pass one architecture (`-a arm64` or `-a x64`).
7. **iOS Simulator debugging & formats:** Only supports `--format appbundle` (never `.ipa`) and requires macOS Xcode `iPhoneSimulator.sdk` (not redistributed on Linux); `crorust debug -p ios` supports both physical devices and iOS Simulator via `simctl` + `xcrun lldb`.
8. **Android `crorust debug`:** Automatically installs, launches via `am start -D` when an APK is provided, forwards LLDB, and attaches.
