<div align="center">
  <img src="https://raw.githubusercontent.com/adi1ahmad/crorust/main/crorust.png" alt="CroRust Logo" width="140" />
  <h1>crorust</h1>
  <p><strong>Build, cross-compile, sign, and ship Rust apps to Android, iOS, macOS, Windows, Linux, and Web from any host.</strong></p>
  <p>Includes 6-platform starters for <strong>egui</strong>, <strong>Bevy</strong>, <strong>Slint</strong>, <strong>GPUI</strong>, <strong>Iced</strong>, and <strong>Dioxus</strong> — or drop one <code>manifest.toml</code> into an existing Rust project.</p>
  <p>
    <a href="https://crates.io/crates/crorust"><img src="https://img.shields.io/crates/v/crorust.svg?style=flat-square&color=orange" alt="crates.io" /></a>
    <a href="https://docs.rs/crorust/latest/crorust/"><img src="https://docs.rs/crorust/badge.svg" alt="docs.rs" /></a>
    <a href="https://github.com/adi1ahmad/crorust/actions"><img src="https://img.shields.io/github/actions/workflow/status/adi1ahmad/crorust/ci.yml?branch=main&label=CI&style=flat-square" alt="CI" /></a>
    <img src="https://img.shields.io/badge/Platforms-Android%20%7C%20iOS%20%7C%20Linux%20%7C%20macOS%20%7C%20Windows%20%7C%20Web-blue?style=flat-square" alt="Platforms" />
    <img src="https://img.shields.io/badge/License-AGPL--3.0--only-blue?style=flat-square" alt="License" />
  </p>
  <p>
    <a href="https://crorust.com"><strong>Website (crorust.com)</strong></a> ·
    <a href="https://crorust.com/articles/"><strong>Articles</strong></a> ·
    <a href="https://crorust.com/templates/"><strong>Starter Templates</strong></a> ·
    <a href="https://crorust.com/existing-project.html"><strong>Existing Projects</strong></a> ·
    <a href="https://crorust.com/platforms.html"><strong>Platform Matrix</strong></a> ·
    <a href="https://crorust.com/llms.txt"><strong>llms.txt</strong></a> ·
    <a href="https://docs.rs/crorust/latest/crorust/"><strong>API Docs</strong></a> ·
    <a href="https://github.com/adi1ahmad/crorust"><strong>GitHub</strong></a>
  </p>
</div>

---

## Start Here

| Where you are | Fastest next step |
| :--- | :--- |
| **Starting fresh (undecided framework)** | `crorust template init my_app` (stable `egui`/`wgpu`; switch frameworks later with the same `manifest.toml`) |
| **Already picked Bevy, Slint, GPUI, Iced, Dioxus, or egui** | `crorust template init my_app --template <name>` |
| **Already have a Rust project** | Add `manifest.toml` (or `[package.metadata.crorust]`) and preview with `crorust build -p android --dry-run --json` |
| **Using an AI coding agent** | `npx skills add adi1ahmad/crorust` (or feed it [`llms.txt`](https://crorust.com/llms.txt)) |

---

## Overview

`crorust` is a self-contained build, cross-compilation, packaging, and signing CLI for Rust apps. It rests on two principles:

1. **Multi-Host Development:** Engineers on Linux, macOS, or Windows run identical commands and share the same `manifest.toml` without shell wrappers or IDE lock-in.
2. **Cross-Target Delivery:** Any host can compile, package, and sign artifacts (`.apk`, `.aab`, `.app`, `.dmg`, `.ipa`, `.exe`, `.msix`, `.AppImage`, and Web `dist/`) for Android, iOS, macOS, Windows, Linux, and Web.

![One CLI, Four Native OS Wire Formats implemented in Pure Rust](https://raw.githubusercontent.com/adi1ahmad/crorust/main/docs/articles/assets/pure-rust-wire-formats-map.png)

---

## Starter Templates (All 6 Platforms)

| Template | Framework | Renderer / Backend | Toolchain | Command |
| :--- | :--- | :--- | :--- | :--- |
| **[`minimal`](https://crorust.com/templates/minimal.html)** *(default)* | `egui` / `eframe` `0.36.2` | `wgpu` | stable | `crorust template init my_app` |
| **[`bevy`](https://crorust.com/templates/bevy.html)** | Bevy `0.20` | `wgpu` (`GameActivity`) | stable | `crorust template init my_game --template bevy` |
| **[`slint`](https://crorust.com/templates/slint.html)** | Slint `1.19` | `FemtoVG` | stable | `crorust template init my_ui --template slint` |
| **[`gpui`](https://crorust.com/templates/gpui.html)** | Zed GPUI `0.3.0` | `gpui_renderer_wgpu` | nightly | `crorust template init my_gpui --template gpui` |
| **[`iced`](https://crorust.com/templates/iced.html)** | Iced `0.14` | `iced_wgpu` + `winit` | stable | `crorust template init my_iced --template iced` |
| **[`dioxus`](https://crorust.com/templates/dioxus.html)** | Dioxus `0.7.10` | `wry` / WebView | stable | `crorust template init my_dioxus --template dioxus` |
| **[`showcase`](https://crorust.com/templates/showcase.html)** | `egui` `0.36.2` (`crorust.ruxt`) | `wgpu` (native) / `glow` (Web) | nightly | `crorust template init my_app --template showcase` |

![Six Rust GUI Frameworks Decision Map](https://raw.githubusercontent.com/adi1ahmad/crorust/main/docs/articles/assets/gui-framework-decision-map.png)

Linux desktop note for `dioxus`: `dioxus-desktop` links against system GTK, WebKitGTK, and `xdotool` (`crorust i --fix --system`).

---

## Why crorust vs. Traditional Toolchains

| Target Platform | Traditional Requirements | With `crorust` |
| :--- | :--- | :--- |
| **Android** | Android Studio, Gradle Daemon, `aapt2`, `apksigner`, JVM | `crorust build -p android` (pure-Rust AXML/ProtoXML/ARSC, `.9.png` `npTc`, APK Sig v2/v3/v3.1) |
| **iOS** | macOS host, Xcode GUI, CocoaPods, `codesign` | `crorust build -p ios` (clean-room Mach-O signing from Linux, Windows, or macOS) |
| **macOS** | macOS host, Xcode, `create-dmg`, Apple notarytool | `crorust build -p macos --format dmg` (Mach-O `v0x20500` signing, HFSX UDIF DMG, CloudKit stapling & Notary v2) |
| **Windows** | Windows host, Visual Studio, Windows SDK, `MakeAppx`, `signtool` | `crorust build -p windows` (`.exe` default; `--format msix` or `--store microsoft` for MSIX with OPC, PKCS#7 & RFC 3161 TSA; opt-in `experimental-mrm` PRI) |
| **Linux** | `linuxdeploy`, `mksquashfs`, desktop runtime scripts | `crorust build -p linux` (debug AppDir; `--release` or `--format appimage` for FUSE-free Gzip SquashFS AppImage with OpenPGP v4 signing) |
| **Web (WASM)** | `trunk`, `wasm-bindgen`, custom static bundler | `crorust build -p web` (static `dist/` WASM bundle) |

---

## Installation

```bash
# From crates.io
cargo install crorust --locked

# From Git
cargo install --git https://github.com/adi1ahmad/crorust crorust --locked

# Nix flakes
nix profile add github:adi1ahmad/crorust
```

---

## Command-Line Reference

```bash
# Audit host environment and installed toolchains (alias: crorust doctor)
crorust i
crorust i --fix --platform android

# List available templates and scaffold a 6-platform project
crorust template list
crorust template init my_app

# Preview BuildPlan and deliverables without compiling or writing to disk
crorust build -p android --dry-run --json

# Build, deploy to a connected phone/emulator, and stream logs
crorust devices
crorust run -p android

# Build signed packages for any target
crorust build -p android --release
crorust build -p windows --format msix --release
crorust build -p macos --format dmg
crorust build -p ios --release
crorust build -p linux --release
crorust build -p web

# Interactive LLDB remote debugging
crorust debug -p android

# Inspect certificates and verify packaged artifact signatures
crorust cert inspect release.pem
crorust verify target/crorust/android/arm64/my_app.apk --pin-sha256 <HEX> --json

# Manage hermetic SDK cache and shell completions
crorust cache info
crorust cache prune
crorust cache clean
crorust completions bash
```

---

## Engineering Articles

| Article | Focus |
| :--- | :--- |
| **[Cross-Platform Rust Made Easy: One Codebase, Six Targets](https://crorust.com/articles/cross-platform-rust-made-easy.html)** | End-to-end 6-target workflow from `cargo install crorust` to signed release packages |
| **[Package an Existing Rust App With One `manifest.toml`](https://crorust.com/articles/ship-existing-rust-app-six-platforms.html)** | Adopting `crorust` in an existing Rust repo with dry-run CI checks |
| **[Comparing 6 Rust UI Frameworks in 2026](https://crorust.com/articles/rust-gui-frameworks-six-platforms.html)** | Trade-offs across egui, Bevy, Dioxus, Slint, Iced, and GPUI |
| **[Shipping a Bevy 0.20 Game (and an egui Tool) Without Gradle](https://crorust.com/articles/bevy-and-egui-cross-platform-rust.html)** | `GameActivity`, `wgpu`, and WebGL2 packaging walkthrough |
| **[Pure-Rust APK, DMG, MSIX, and AppImage Signing Deep Dive](https://crorust.com/articles/pure-rust-packaging-signing-deep-dive.html)** | Binary container & cryptographic signing internals across all four OS formats |

---

## Documentation & AI Agent Skills

Every guide is embedded directly in [`docs.rs/crorust`](https://docs.rs/crorust/latest/crorust/docs/index.html) and maintained on GitHub:

| Guide | What It Covers | docs.rs | GitHub |
| :--- | :--- | :--- | :--- |
| **System Overview** | Multi-host philosophy, 3 tiers, LLVM wiring | [docs::overview](https://docs.rs/crorust/latest/crorust/docs/overview/index.html) | [overview.md](https://github.com/adi1ahmad/crorust/blob/main/docs/overview.md) |
| **Toolchains & Sysroots** | Hermetic SDK acquisition, SHA-256 streaming, NDK & Windows sysroots | [docs::toolchains](https://docs.rs/crorust/latest/crorust/docs/toolchains/index.html) | [toolchains-and-sysroots.md](https://github.com/adi1ahmad/crorust/blob/main/docs/toolchains-and-sysroots.md) |
| **Packaging Internals** | AXML, ARSC, OPC block maps, Mach-O codesign, AppImage stubs | [docs::packaging](https://docs.rs/crorust/latest/crorust/docs/packaging/index.html) | [packaging-internals.md](https://github.com/adi1ahmad/crorust/blob/main/docs/packaging-internals.md) |
| **Devices & Debugging** | ADB, `usbmuxd`, `simctl`, LLDB remote debugging | [docs::devices](https://docs.rs/crorust/latest/crorust/docs/devices/index.html) | [devices-and-debugging.md](https://github.com/adi1ahmad/crorust/blob/main/docs/devices-and-debugging.md) |
| **Configuration Reference** | Full `manifest.toml` schema and existing-project adoption | [docs::configuration](https://docs.rs/crorust/latest/crorust/docs/configuration/index.html) | [configuration-guide.md](https://github.com/adi1ahmad/crorust/blob/main/docs/configuration-guide.md) |
| **Starter Templates** | All 7 templates (`minimal`, `bevy`, `slint`, `gpui`, `iced`, `dioxus`, `showcase`) | [docs::templates](https://docs.rs/crorust/latest/crorust/docs/templates/index.html) | [template-guide.md](https://github.com/adi1ahmad/crorust/blob/main/docs/template-guide.md) |
| **Cache Scope & CI** | Global vs. project cache scoping and CI matrix | [docs::cache_ci](https://docs.rs/crorust/latest/crorust/docs/cache_ci/index.html) | [cache-and-ci.md](https://github.com/adi1ahmad/crorust/blob/main/docs/cache-and-ci.md) |
| **Signing & Release** | APK v3.1 rotation, Apple Notary v2, MSIX TSA, AppImage PGP, `crorust verify` | [docs::signing_and_release](https://docs.rs/crorust/latest/crorust/docs/signing_and_release/index.html) | [signing-and-release.md](https://github.com/adi1ahmad/crorust/blob/main/docs/signing-and-release.md) |
| **AI Agent Skills** | Installable `agentskills.io` skills (`npx skills add adi1ahmad/crorust`) & [`llms.txt`](https://crorust.com/llms.txt) | [docs::agent_skills](https://docs.rs/crorust/latest/crorust/docs/agent_skills/index.html) | [agent-skills.md](https://github.com/adi1ahmad/crorust/blob/main/docs/agent-skills.md) |

---

## License

`crorust` uses a clear four-part license boundary so the build engine stays open while the apps you build stay completely yours:

- **`crorust` CLI and core packaging crates (`crorust`, `crorust-common`, `crorust-android`, `crorust-apple`, `crorust-windows`, `crorust-linux`, `crorust-mvn`):** Licensed under the [GNU Affero General Public License v3.0 (`AGPL-3.0-only`)](https://github.com/adi1ahmad/crorust/blob/main/LICENSE). Forks, modified builds, hosted services, or tools linking these crates must comply with AGPL-3.0.
- **Apps you build, package, and sign with `crorust`:** Running the `crorust` CLI on your project does **not** impose AGPL on your application — your compiled app stays under whatever license you choose (proprietary, MIT, Apache-2.0, etc.).
- **Embedded AppImage runtime (`crorust-runtime-stub` and `crorust-path-policy`):** Dual-licensed under **`MIT OR Apache-2.0`**, so Linux `.AppImage` packages emitted by `crorust` contain zero AGPL code and can be distributed under any license.
- **Starter templates (`templates/*`):** The six starter templates (`minimal`, `bevy`, `slint`, `gpui`, `iced`, `dioxus`) are licensed under **`MIT-0`** (MIT No Attribution — copy, modify, and ship commercially with no attribution required). The `showcase` (`crorust.ruxt`) reference app is licensed under **`MIT OR Apache-2.0`**.

Portions derive from [xbuild](https://github.com/rust-mobile/xbuild), licensed Apache-2.0 OR MIT (© 2022–2025 David Craven, Marijn Suijten and contributors). Attribution notices are in [`thirdparty/`](https://github.com/adi1ahmad/crorust/tree/main/thirdparty) and [thirdparty/xbuild/NOTICE.md](https://github.com/adi1ahmad/crorust/blob/main/thirdparty/xbuild/NOTICE.md).
