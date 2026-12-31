<div align="center">
  <img src="crorust.png" alt="CroRust Logo" width="160" />
  <h1>crorust</h1>
  <p><strong>Build, cross-compile, sign, and ship Rust apps to Android, iOS, macOS, Windows, Linux, and Web from any host.</strong></p>
  <p>Includes 6-platform starters for <strong>egui</strong>, <strong>Bevy</strong>, <strong>Slint</strong>, <strong>GPUI</strong>, <strong>Iced</strong>, and <strong>Dioxus</strong> — or drop one <code>manifest.toml</code> into an existing Rust project.</p>
  <p>
    <a href="https://crates.io/crates/crorust"><img src="https://img.shields.io/crates/v/crorust.svg?style=flat-square&color=orange" alt="crates.io" /></a>
    <a href="https://docs.rs/crorust/latest/crorust/"><img src="https://img.shields.io/docsrs/crorust/latest?style=flat-square&label=docs.rs" alt="docs.rs" /></a>
    <a href="https://crorust.com"><img src="https://img.shields.io/badge/website-crorust.com-blue?style=flat-square" alt="Website" /></a>
    <a href="https://github.com/adi1ahmad/crorust/actions"><img src="https://img.shields.io/github/actions/workflow/status/adi1ahmad/crorust/ci.yml?branch=main&label=CI&style=flat-square" alt="CI" /></a>
    <img src="https://img.shields.io/badge/Platforms-Android%20%7C%20iOS%20%7C%20Linux%20%7C%20macOS%20%7C%20Windows%20%7C%20Web-blue?style=flat-square" alt="Platforms" />
    <img src="https://img.shields.io/badge/License-AGPL--3.0--only-blue?style=flat-square" alt="License" />
  </p>
  <p>
    <a href="https://crorust.com">Website</a> ·
    <a href="https://crorust.com/articles/">Articles</a> ·
    <a href="https://crorust.com/templates/">Templates</a> ·
    <a href="https://crorust.com/platforms.html">Platform Matrix</a> ·
    <a href="https://crates.io/crates/crorust">Crates.io</a> ·
    <a href="https://docs.rs/crorust/latest/crorust/">Docs.rs</a>
  </p>
  <p>
    <a href="#installation">Install</a> ·
    <a href="#quickstart">Quickstart</a> ·
    <a href="#starter-templates">Templates</a> ·
    <a href="#existing-rust-projects">Existing Projects</a> ·
    <a href="#what-can-build-what">Compatibility</a> ·
    <a href="#architecture">Architecture</a> ·
    <a href="#command-line-reference">CLI</a> ·
    <a href="#configuration-reference-manifesttoml">Config</a> ·
    <a href="#documentation">Docs</a>
  </p>
</div>

---

`crorust` is a self-contained build, cross-compilation, packaging, and signing CLI for Rust projects. It rests on two ideas:

- **Multi-host development:** Linux, macOS, and Windows engineers run the exact same commands against the same `manifest.toml`, with no host-specific shell scripts or IDE lock-in.
- **Cross-target delivery:** Any host can compile, package, and cryptographically sign production artifacts (`.apk`, `.aab`, `.app`, `.dmg`, `.ipa`, `.exe`, `.msix`, `.AppImage`, and Web `dist/`) for all six targets.

**Website:** [crorust.com](https://crorust.com) · **Articles:** [crorust.com/articles/](https://crorust.com/articles/) · **Templates:** [crorust.com/templates/](https://crorust.com/templates/) · **LLM Index:** [crorust.com/llms.txt](https://crorust.com/llms.txt) · **Author:** Adil Ahmad &lt;adilahmad@tuta.io&gt;

### Start Here

| Where you are | Fastest next step | Jump to |
| :--- | :--- | :--- |
| **Starting fresh (undecided on a framework)** | `crorust template init my_app` (stable `egui`/`wgpu`; switch frameworks later with the same `manifest.toml`) | [Starter Templates](#starter-templates) |
| **Already picked Bevy, Slint, GPUI, Iced, Dioxus, or egui** | `crorust template init my_app --template <name>` | [Starter Templates](#starter-templates) |
| **Already have a Rust project** | Add `manifest.toml` and preview safely with `crorust build -p android --dry-run --json` | [Existing Rust Projects](#existing-rust-projects) |
| **Using an AI coding agent** | `npx skills add adi1ahmad/crorust` (or point it at [llms.txt](https://crorust.com/llms.txt)) | [AI Agent Skills](docs/agent-skills.md) |

---

## Why crorust

Shipping a Rust app to six platforms normally means six separate toolchains, and half of them only run on one host OS. `crorust` replaces them with one CLI.

| To ship to | You normally need | With crorust |
| :--- | :--- | :--- |
| **Android** | Android Studio, Gradle, `aapt2`, `apksigner` | `crorust build -p android` (pure-Rust AXML/ARSC + APK v2/v3/v3.1) |
| **iOS** | a Mac, Xcode, `codesign` | `crorust build -p ios` (clean-room Mach-O signing from any OS) |
| **macOS** | a Mac, notarization tools, `create-dmg` | `crorust build -p macos --format dmg` (HFSX UDIF DMG + Notary v2) |
| **Windows** | Visual Studio, Windows SDK, `MakeAppx`, `signtool` | `crorust build -p windows` (`.exe` or `--format msix` w/ PKCS#7 + TSA) |
| **Linux** | `linuxdeploy`, `mksquashfs`, AppImage runtime | `crorust build -p linux` (AppDir or FUSE-free Type-2 AppImage + PGP) |
| **Web (WASM)** | `trunk`, `wasm-bindgen`, custom static bundler | `crorust build -p web` (static `dist/` bundle) |

- **No Gradle by default.** Android compiles with `kotlinc`/`javac`, D8, and `crorust-mvn` (a pure-Rust PubGrub Maven solver). Gradle remains an opt-in fallback (`--gradle`).
- **Pure-Rust packaging and signing.** Every container writer and signer lives in-tree, so builds produce identical artifacts regardless of host OS. Built-in debug certificates make debug runs zero-config.
- **Hermetic toolchains.** Missing SDKs (NDK, JDK 17, Kotlin, D8, Windows SDK, Apple SDKs) are downloaded once, streaming SHA-256 verified, and cached globally (`~/.cache/crorust/`, `~/Library/Caches/crorust/`, `%LOCALAPPDATA%\crorust\`). Opt into per-project isolation with `--project-cache`.
- **Plain LLVM under the hood.** Drives `clang`, `lld`, `llvm-ar`, and Cargo via child-process-only `RUSTFLAGS`/`CFLAGS` synthesis — never mutating host `std::env`.

---

## Installation

**From crates.io** *(recommended)*:
```sh
cargo install crorust --locked
```

**From source** (clone, enter, install):
```sh
git clone https://github.com/adi1ahmad/crorust
cd crorust
cargo i
```
`cargo i` is a repo alias (see [`.cargo/config.toml`](.cargo/config.toml)) for `cargo install --path crates/crorust --locked`.

**Straight from Git** (no clone):
```sh
cargo install --git https://github.com/adi1ahmad/crorust crorust --locked
```

**Nix and flakes:**
```sh
nix profile add github:adi1ahmad/crorust      # or: nix profile add .
nix run github:adi1ahmad/crorust -- i         # run without installing
```

<details>
<summary>Use <code>crorust</code> in your project's <code>flake.nix</code></summary>

```nix
{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    crorust.url = "github:adi1ahmad/crorust";
  };

  outputs = { self, nixpkgs, crorust }:
    let
      system = "x86_64-linux"; # or "aarch64-linux", "aarch64-darwin", etc.
      pkgs = import nixpkgs { inherit system; };
    in
    {
      devShells.${system}.default = pkgs.mkShell {
        packages = [ crorust.packages.${system}.default ];
      };
    };
}
```

The overlay `crorust.overlays.default` provides `pkgs.crorust` (wrapped with runtime fallbacks) and `pkgs.crorust-unwrapped`.
</details>

---

## Quickstart

```mermaid
flowchart LR
    A["template init"] --> B["i --fix"] --> C["run"]
```

**1. Scaffold a 6-platform app and stage toolchains:**
```sh
crorust template list                             # view all 7 starter templates
crorust template init my_app                      # default minimal egui starter
# Or pick a specific framework:
# crorust template init my_game --template bevy
# crorust template init my_ui --template slint
# crorust template init my_gpui --template gpui
# crorust template init my_iced --template iced
# crorust template init my_dioxus --template dioxus
# crorust template init my_app --template showcase
cd my_app
crorust i --fix --platform android                # fast (~1 min): Android only (or `crorust i --fix` for all)
```

**2. Run it (no flags needed):**
```sh
crorust run
```
`run` compiles, packages, signs, installs, launches, and streams stdout/logcat to your terminal. It picks the target automatically:

| Priority | Target | When |
| :---: | :--- | :--- |
| 1 | Connected Android device (USB or Wi-Fi ADB) | one is attached |
| 2 | Connected iPhone or booted iOS Simulator | no Android device, one of these is present |
| 3 | The host machine | nothing else is connected |

Plug in a phone and `crorust run` deploys to the phone. Unplug it and the same command runs on desktop.

**3. Target devices explicitly when needed:**
```sh
crorust devices                          # list Android, iOS, simulator, and host targets
crorust run --device adb:16ee50bc        # a specific phone
crorust run -p android                   # first Android device, error if none
crorust run -p ios --simulator           # iOS Simulator (macOS host)
crorust run --device host                # force the host even with a phone attached
crorust run -1                           # first connected device, never the host
```

> [!NOTE]
> `crorust build` does not look for devices. Without `-p` it builds for the host; pass `-p <platform>` to package for another target.

---

## Starter Templates

Every starter targets Linux, macOS, Windows, Android, iOS, and Web from one `manifest.toml`.

| Template | Framework | Renderer / Backend | Toolchain | Good fit for | Command |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`minimal`** *(default)* | `egui` / `eframe` `0.36.2` | `wgpu` | stable | Starting fresh with the canonical `manifest.toml` | `crorust template init my_app` |
| **`bevy`** | Bevy `0.20` | `wgpu` (`GameActivity`) | stable | 2D/3D games and ECS apps | `crorust template init my_game --template bevy` |
| **`slint`** | Slint `1.19` | `FemtoVG` | stable | Declarative native-feel UIs with `ui/` live-reload | `crorust template init my_ui --template slint` |
| **`gpui`** | Zed GPUI `0.3.0` | `gpui_renderer_wgpu` | nightly | Code-first GPU-accelerated desktop & mobile UIs | `crorust template init my_gpui --template gpui` |
| **`iced`** | Iced `0.14` | `iced_wgpu` + `winit` | stable | Elm-architecture GUIs | `crorust template init my_iced --template iced` |
| **`dioxus`** | Dioxus `0.7.10` | `wry` / WebView | stable | Reactive HTML/CSS-style cross-platform apps | `crorust template init my_dioxus --template dioxus` |
| **`showcase`** | `egui` `0.36.2` (`crorust.ruxt`) | `wgpu` (native) / `glow` (Web) | nightly | Reference app behind [crorust.com](https://crorust.com) (MIT OR Apache-2.0) | `crorust template init my_app --template showcase` |

![Six Rust GUI Frameworks Decision Map](docs/articles/assets/gui-framework-decision-map.png)

Live framework walkthroughs: [crorust.com/templates/](https://crorust.com/templates/) · [Comparing 6 Rust UI Frameworks](https://crorust.com/articles/rust-gui-frameworks-six-platforms.html) · [Template guide](docs/template-guide.md)

> **Linux desktop note for `dioxus`:** `dioxus-desktop` links against system GTK, WebKitGTK, and `xdotool`. Run `crorust i --fix --system` or see [`templates/dioxus/README.md`](templates/dioxus/README.md).

---

## Existing Rust Projects

You do not need a starter template or a specific UI framework. Keep your existing `Cargo.toml` and workspace layout untouched:

1. **Add a `manifest.toml`** at your project root (or put the same keys under `[package.metadata.crorust]` in `Cargo.toml`).
2. **Preview without touching disk:** `crorust build -p android --dry-run --json` prints the resolved `BuildPlan` and expected deliverables.
3. **Run, debug, sign, and verify:**
   ```sh
   crorust i --fix --platform android
   crorust devices
   crorust run -p android
   crorust debug -p android
   crorust build -p android --release --pem release.pem
   crorust verify target/crorust/android/arm64/my_app.apk --json
   ```

![Terminal proof of crorust build --dry-run --json and crorust verify](docs/articles/assets/verify-json-terminal-proof.png)

Step-by-step adoption walkthrough: [crorust.com/existing-project.html](https://crorust.com/existing-project.html) · [Existing-project engineering article](https://crorust.com/articles/ship-existing-rust-app-six-platforms.html) · [Configuration manual](docs/configuration-guide.md)

---

## Reliability & Safety

`crorust` is pre-1.0 (`v0.0.5`), backed by verifiable engineering checks:

- **`#![forbid(unsafe_code)]`** in the CLI orchestrator (`crorust`) and path-containment crate (`crorust-path-policy`). Format crates never read `std::env` or invoke vendor IDEs.
- **Child-process-only environment synthesis** (`ADR-0007`): `RUSTFLAGS`, `CFLAGS`, and Cargo `[env]` are passed only to child processes — host `std::env` is never mutated.
- **Verified hermetic caches:** Streaming SHA-256 checks on downloads, `fd-lock` advisory locking, atomic staging with `.complete` markers, and `--offline` fail-closed mode.
- **Built-in artifact verification:** `crorust verify <artifact>` checks cryptographic signatures, certificate chains, and trust policies across APK/AAB, Apple `.app`/`.dmg`/`.ipa`, MSIX, and AppImage packages.
- **Continuous testing & fuzzing:** 3-host CI matrix (Linux, macOS, Windows), native container verifiers, 12 in-memory `cargo-fuzz` targets (`fuzz/`), and 11 accepted Architecture Decision Records (`docs/adr/`).
- **Clear about limits:** iOS Simulator still requires macOS, desktop binaries run only on their matching OS, `gpui` and `showcase` pin nightly, and Windows MRM `.pri` is opt-in (`experimental-mrm`).

---

## What can build what

Pick your host OS (row) and target platform (column). Full matrix: [crorust.com/platforms.html](https://crorust.com/platforms.html).

|  | Linux | Android | iOS device | iOS Simulator | macOS | Windows | Web (WASM) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Linux host** | 🟢 | 🟢 | 🟢 | 🔨 | 🔨 | 🔨 | 🟢 |
| **macOS host** | 🔨 | 🟢 | 🟢 | 🟢 | 🟢 | 🔨 | 🟢 |
| **Windows host** | 🔨 | 🟢 | 🟢 | 🔨 | 🔨 | 🟢 | 🟢 |

🟢 **Full:** build, package, sign, deploy, and run. 🔨 **Build & sign:** produces a valid signed artifact; running it requires a machine of that OS (iOS Simulators run Mach-O natively on the Darwin kernel).

### How each target is built

| Target | Architectures | Toolchain | Packaging & signing | Deploy & debug |
| :--- | :--- | :--- | :--- | :--- |
| **Linux** | `x86_64`, `aarch64` (glibc or static musl) | `clang` + `lld`, Linux sysroot | AppDir + FUSE-free Type-2 AppImage (Gzip SquashFS via `backhand` or `mksquashfs -comp gzip`, OpenPGP v4 `.sha256_sig`/`.sig_key`) | Local run, LLDB |
| **Android** | `aarch64`, `x86_64` | NDK sysroot, `kotlinc`, D8, JDK 17 | AXML/ProtoXML/ARSC (AAR `values.xml`, `.9.png` `npTc`, 16 KiB `.so` align) + APK v2/v3/v3.1 (key rotation, ECDSA/RSA-PSS) & AAB. Built-in debug cert | ADB over USB or Wi-Fi, `lldb-server` |
| **iOS device** | `aarch64` | iPhoneOS SDK | Clean-room pure-Rust Mach-O `CS_SuperBlob` codesigner (no Xcode) | `libimobiledevice` + `usbmuxd`, `debugserver` |
| **iOS Simulator** | `aarch64`, `x86_64` | iPhoneSimulator SDK | Simulator `.app` bundle | macOS only: `xcrun simctl` |
| **macOS** | `aarch64`, `x86_64` | MacOSX SDK + `lld` | `.app`, clean-room `v0x20500` hardened-runtime codesign, streaming HFSX UDIF `.dmg`, CloudKit stapling, Notary v2 | Local run on macOS |
| **Windows** | `x86_64`, `aarch64` | Windows SDK + `lld-link` | `.exe` or MSIX (OPC, 64 KiB block maps, PKCS#7 v1.5 w/ CA chain & RFC 3161 TSA). Built-in debug cert | Local run on Windows |
| **Web (WASM)** | `wasm32` | `wasm32-unknown-unknown` + `trunk` | Static `dist/` bundle (`index.html`, `.wasm`, JS glue) | Local dev server (`crorust run -p web`) |

<details>
<summary>Supported target triples &amp; why physical iPhones work from Linux and Windows</summary>

| Platform | Triples | Output |
| :--- | :--- | :--- |
| **Android** | `aarch64-linux-android`, `x86_64-linux-android` | `apk`, `aab` |
| **iOS device** | `aarch64-apple-ios` | `.app`, `ipa` |
| **iOS Simulator** | `aarch64-apple-ios-sim`, `x86_64-apple-ios` | `.app` |
| **macOS** | `aarch64-apple-darwin`, `x86_64-apple-darwin` | `.app`, `dmg` |
| **Linux (glibc)** | `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu` | `AppDir`, `AppImage` |
| **Linux (musl, static)** | `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl` | `AppDir`, `AppImage` |
| **Windows** | `x86_64-pc-windows-msvc`, `aarch64-pc-windows-msvc` | `exe`, `msix` |
| **Web (WASM)** | `wasm32-unknown-unknown` | `dist/` (`index.html`, `.wasm`, JS) |

**Physical iPhones from Linux/Windows:** Apple devices expose a multiplexed USB protocol (`usbmuxd`). With `libimobiledevice`, `crorust` pairs with the phone, mounts the Developer Disk Image, installs the signed `.app`, launches it, and tunnels the LLDB `debugserver` port over USB. On Windows, the iPhoneOS SDK is staged with NTFS-safe path sanitization.
</details>

---

## Architecture

Three tiers: your workstation, the `crorust` engine, and the six targets it delivers to.

![One CLI, Four Native OS Wire Formats implemented in Pure Rust](docs/articles/assets/pure-rust-wire-formats-map.png)

```mermaid
flowchart LR
    classDef host fill:#1f3354,stroke:#388bfd,color:#e6edf3
    classDef core fill:#3d2e14,stroke:#d29922,color:#e6edf3
    classDef target fill:#163824,stroke:#3fb950,color:#e6edf3

    subgraph T1["1. Host"]
        direction TB
        Lin["Linux"]:::host
        Mac["macOS"]:::host
        Win["Windows"]:::host
    end

    subgraph T2["2. crorust engine"]
        direction TB
        CLI["CLI + manifest.toml"]:::core
        SDK[("Managed SDKs and sysroots")]:::core
        LLVM["Cargo + LLVM driver"]:::core
        Pack["Pure-Rust packagers and signers"]:::core
        CLI --> LLVM --> Pack
        SDK -.-> LLVM
    end

    subgraph T3["3. Target"]
        direction TB
        And["Android: .apk .aab"]:::target
        iOS["iOS: .app .ipa"]:::target
        MacT["macOS: .app .dmg"]:::target
        WinT["Windows: .msix .exe"]:::target
        LinT["Linux: AppDir .AppImage"]:::target
        WebT["Web: dist/ .wasm"]:::target
    end

    T1 ==>|"same commands"| T2
    T2 ==> T3

    style T1 fill:none,stroke:#388bfd,stroke-dasharray:4 4
    style T2 fill:none,stroke:#d29922,stroke-dasharray:4 4
    style T3 fill:none,stroke:#3fb950,stroke-dasharray:4 4
```

**Android standalone pipeline** (default, zero Gradle):

```mermaid
flowchart LR
    classDef step fill:#3d2e14,stroke:#d29922,color:#e6edf3

    Mvn["crorust-mvn<br/>resolve &amp; unpack AARs"]:::step
    Src["R.java + Kotlin/Java<br/>kotlinc / javac"]:::step
    D8["D8 / R8<br/>classes.dex"]:::step
    Man["Merge AAR manifests"]:::step
    Res["Build resources.arsc"]:::step
    Sign["Align &amp; sign<br/>APK v2/v3/v3.1 &amp; AAB"]:::step

    Mvn --> Src --> D8 --> Sign
    Mvn --> Man --> Res --> Sign
```

### Workspace Crates

The workspace is split into 9 focused crates (8 published on crates.io) with a strict bottom-up dependency DAG:

| Crate | Role | Docs |
| :--- | :--- | :--- |
| `crorust` | CLI, Cargo/LLVM driver, toolchain downloads, Android standalone compiler, device deploy | [docs/crates/crorust.md](docs/crates/crorust.md) |
| `crorust-android` | AXML/ProtoXML/ARSC writers (`.9.png` `npTc`, AAR `values.xml`), 16 KiB `.so` alignment, APK v2/v3/v3.1 & AAB signing | [docs/crates/android.md](docs/crates/android.md) |
| `crorust-apple` | macOS/iOS `.app`, ICNS, clean-room Mach-O `CS_SuperBlob` codesigner, HFSX UDIF `.dmg`, CloudKit stapling, IPA | [docs/crates/apple.md](docs/crates/apple.md) |
| `crorust-windows` | MSIX (OPC), 64 KiB `Z_FULL_FLUSH` block maps, opt-in MRM `.pri`, PKCS#7 Authenticode w/ CA chain & RFC 3161 TSA | [docs/crates/windows.md](docs/crates/windows.md) |
| `crorust-linux` | AppDir, FUSE-free Type-2 AppImage via Gzip SquashFS (`backhand` / `mksquashfs`), OpenPGP v4 ELF signing | [docs/crates/linux.md](docs/crates/linux.md) |
| `crorust-mvn` | Pure-Rust PubGrub Maven resolver for `.aar` / `.jar` without Maven or Gradle | [docs/crates/mvn.md](docs/crates/mvn.md) |
| `crorust-common` | Aligned ZIP sinks, bounded extraction, streaming SHA-256, minimal-DER CMS/X.509/TSA, Rayon image scaling | [docs/crates/crorust-common.md](docs/crates/crorust-common.md) |
| `crorust-path-policy` | Zero-dependency path containment (`ContainedRoot`), Zip Slip & symlink-hop guards | [crates/crorust-path-policy](crates/crorust-path-policy/README.md) |
| `crorust-runtime-stub` | Static-PIE musl AppImage Type-2 launcher stub (`x86_64`, `aarch64`, internal) | [crates/crorust-runtime-stub](crates/crorust-runtime-stub/README.md) |

---

## Hermetic Toolchain Management

When a cross-compile needs an SDK or sysroot, `crorust` stages it in the cache. Nothing is installed system-wide.

![Android Packaging Architecture: Traditional Multi-Tool vs. crorust Default](docs/articles/assets/android-standalone-cache-flow.png)

| Platform | What gets staged |
| :--- | :--- |
| **Android** | NDK sysroot, Adoptium JDK 17, Kotlin compiler, D8/R8, platform-tools (`adb`) |
| **Apple** | `MacOSX.sdk`, `iPhoneOS.sdk`, `iPhoneSimulator.sdk` (compact headers and frameworks) |
| **Windows** | Windows SDK CRT headers, UCRT, and import libraries (`x86_64`, `arm64`) |
| **Linux** | AppImage Type-2 runtimes (`x86_64`, `aarch64`) |

- **Cache layout:** `tools/<host-triple>/` holds host executables (safe across shared VMs/dual boots); `sysroots/` holds host-independent target SDKs. Global scope is default (`~/.cache/crorust/`, `~/Library/Caches/crorust/`, `%LOCALAPPDATA%\crorust\`); switch to project scope with `toolchain.cache_scope = "project"` or `--project-cache`.
- **Fail-closed reliability:** Streaming SHA-256 verification, isolated `fd-lock` staging with `.complete` markers, corporate mirror support (`toolchain.mirror_url`), strict `--offline` mode, and automatic Nix/NixOS dynamic-linker detection.

<details>
<summary>What <code>crorust i --fix</code> installs</summary>

Every row works on Linux, macOS, and Windows hosts unless noted.

| Component | Kind | For | Cached at |
| :--- | :--- | :--- | :--- |
| Rustup targets (16 triples) | rustup | all | `rustup target add` |
| `llvm-tools-preview` | rustup component | all | provides `rust-lld`, `llvm-ar`, `llvm-readobj` |
| Adoptium OpenJDK 17 | tool | Android | `tools/<host>/jdk/` |
| Kotlin compiler 2.1.0 | tool | Android | `tools/<host>/kotlinc/` |
| Android D8/R8 9.5.26 | tool | Android | `tools/<host>/r8/` |
| Android platform-tools 35.0.0 (`adb`) | tool | Android | `tools/<host>/platform-tools/` |
| Desugar JDK Libs 2.1.4 | tool | Android | `tools/<host>/` |
| Gradle 8.7 / 8.8 | tool, **opt-in** (`use_gradle = true`) | Android legacy | `tools/<host>/gradle/` |
| Android NDK r30 | sysroot | Android | `tools/<host>/ndk/` |
| Windows SDK 10.0.22621 | sysroot | Windows | `sysroots/Windows.sdk/` |
| `MacOSX.sdk` 14.0 | sysroot | macOS | `sysroots/MacOSX.sdk/` |
| `iPhoneOS.sdk` 16.5 | sysroot | iOS device | `sysroots/iPhoneOS.sdk/` |
| `iPhoneSimulator.sdk` | sysroot | iOS Simulator | `sysroots/` |
| Linux sysroots 2.35 | sysroot | Linux cross | x86_64 and AArch64 glibc |

Host packages installed via `crorust i --fix --system`: **Clang / LLD / LLDB** (`apt`, `dnf`, `pacman` / `brew` / `winget`) and **`libimobiledevice` / `usbmuxd`** (`apt`, `dnf`, `pacman` / `brew` / not on Windows).
</details>

---

## Command-Line Reference

```sh
crorust template list          # list all 7 available starter & framework templates
crorust template init <name>   # scaffold a new cross-platform app
crorust template info|check|run|deploy|build   # work with starter templates
crorust i                      # audit compilers, SDKs, linkers (alias: `crorust doctor`)
crorust i --fix                # install missing toolchains and SDKs
crorust devices                # list Android, iOS, simulator, and host targets
crorust build [flags]          # compile and package (supports --dry-run, --json)
crorust run [flags]            # build, install, launch, stream logs (debug)
crorust deploy [flags]         # build, package, launch (release)
crorust debug [flags]          # attach an interactive LLDB session
crorust verify <artifact>      # verify cryptographic integrity & trust policy of packaged artifacts
crorust cert inspect <file>    # certificate metadata and SHA-256
crorust cert export-debug --out debug.cer  # export built-in Android or Windows debug cert
crorust cert apple-api-key --issuer-id <uuid> --key-id <id> --private-key <AuthKey.p8> --api-key <key.json>
crorust cert apple-cert --api-key <key.json> --type developer-id-application --pem <dev-id.pem>
crorust cache info             # disk usage and active scope
crorust cache prune            # remove stale .staging-*/.part-*/>1h tmp entries
crorust cache clean            # purge project cache and packaging output (--all, --cargo, --web)
crorust cache import-xcode <Xcode.xip>   # import Apple SDKs from an Xcode archive
crorust completions <shell>    # bash, zsh, fish, powershell
```

<details>
<summary>All build, run, signing, and cache flags</summary>

```sh
# Target
--platform, -p <p>        android, ios, linux, macos, windows, web
--arch, -a <arch>         arm64, x64
--device <id>             adb:<id>, imd:<udid>, sim:<udid>, host (infers platform and arch)
--first-device, -1        use the first discovered device
--simulator               build for the Apple iOS Simulator
--musl                    static musl libc on Linux

# Project
--project <path>          project directory or Cargo.toml (conflicts with --manifest-path)
--manifest-path <path>    explicit Cargo.toml
--package, -P <name>      package in a multi-crate workspace
--bin <name>              binary target
--target-dir <path>       Cargo target directory

# Compilation and output
--release, -r             optimized build
--debug                   debug build (default)
--format <fmt>            apk, aab, appbundle, appdir, appimage, dmg, exe, ipa, msix
--features, -F <list>     Cargo features
--no-default-features
--offline                 strict hermetic offline mode
--gradle                  use the legacy Gradle backend for Android
--squashfs-backend <b>    auto, system, pure-rust (AppImage)
--dry-run                 resolve BuildPlan and print planned deliverables without disk/network side effects
--json                    emit machine-readable JSON output to stdout
--verbose, -v

# Cache
--global-cache            ~/.cache/crorust/ or %LOCALAPPDATA%\crorust\ (default)
--project-cache           <project>/.cache/crorust/
--cache-dir <path>        explicit location
--skip-artifact-verification

# Signing
--pem <path>              PEM private key and X.509 certificate
--allow-debug-signing     explicitly allow built-in debug key for --release builds
--provisioning-profile <p>  Apple .mobileprovision
--api-key <path>          Apple Notarization / App Store Connect API key (JSON)
--store <store>           target app store

# `crorust i`
--fix  --platform, -p <android|windows|linux|macos|ios|web|all>  --force-xwin  --include-gradle  --system  --allow-partial  --clean-cache  --cache-dir <p>  --global-cache  --project-cache

# `crorust devices`
--json  --cache-dir <p>  --project, -C <p>
```
</details>

---

## Configuration Reference (`manifest.toml`)

Config lives in `manifest.toml` next to `Cargo.toml`, or under `[package.metadata.crorust]`. Unknown keys are a hard error (`deny_unknown_fields`), so typos fail fast.

> [!TIP]
> [`templates/minimal/manifest.toml`](templates/minimal/manifest.toml) is the canonical full reference with every optional block documented. Field-by-field docs: [configuration guide](docs/configuration-guide.md).

```toml
package = "my_app"                   # optional, defaults come from Cargo.toml
name = "My Application"
version = "1.0.0"
version_code = 1
icon = "assets/icon.png"             # PNG or WebP, square, at least 512x512

[toolchain]
cache_scope = "global"               # "global" (default) | "project"
offline = false
# mirror_url = "https://artifactory.corp/mirrors"

[android]
min_sdk = 23
target_sdk = 34
compile_sdk = 35
use_gradle = false                   # standalone pipeline (default) | legacy Gradle
kotlin_version = "2.1.0"
# game_activity = true               # auto-detects android-activity version from Cargo.lock
dependencies = ["androidx.core:core-ktx:1.10.1"]
repositories = [{ standard = "google" }, { standard = "mavenCentral" }]

[ios]
minimum_os_version = "15.0"
bundle_identifier = "com.example.myapp"

[macos]
minimum_system_version = "11.0"
bundle_identifier = "com.example.myapp"

[linux]
libc = "gnu"                         # "gnu" | "musl"

[windows]
sdk_version = "10.0.22621.0"
publisher = "CN=My Organization, O=My Organization, C=US"

[web]
port = 8080
address = "127.0.0.1"
```

<details>
<summary>Environment variables &amp; troubleshooting</summary>

### Environment Variables

| Variable | Description | Default |
| :--- | :--- | :--- |
| `CRORUST_LOG` | Tracing filter (e.g. `error`, `warn`, `info`, `debug`, `trace`) | `crorust=warn,error` |
| `CRORUST_CACHE_DIR` | Explicit toolchain/sysroot cache directory (overrides `cache_scope`) | none |
| `CRORUST_PEM` | Raw PEM signing identity (certificate and private key) for any target platform | none |
| `CRORUST_PROVISIONING_PROFILE` | Base64-encoded Apple `.mobileprovision` file (whitespace ignored) | none |
| `CRORUST_BOOTSTRAP` | `1` during bootstrap builds when templates are not yet available | none |
| `ANDROID_HOME` | Android SDK root (skips download) | none |
| `ANDROID_NDK_ROOT` / `CRORUST_ANDROID_NDK` | Android NDK root override (skips download) | none |
| `CRORUST_ANDROID_SDK` / `CRORUST_WINDOWS_SDK` / `CRORUST_MACOS_SDK` / `CRORUST_IOS_SDK` | Explicit per-platform SDK root overrides | none |
| `JAVA_HOME` | JDK directory (skips download) | none |

### Troubleshooting

- **Toolchain health:** `crorust i` diagnoses missing compilers/SDKs; `crorust i --fix --platform <target>` stages one target; `crorust i --fix --system` installs optional host LLVM / `libimobiledevice`.
- **Linux GUI builds (`glib-sys` / `gtk`):**
  ```sh
  sudo apt install libgtk-3-dev libwebkit2gtk-4.1-dev     # Ubuntu / Debian
  sudo pacman -S gtk3 webkit2gtk-4.1                      # Arch
  sudo dnf install gtk3-devel webkit2gtk4.1-devel         # Fedora
  ```
- **Apple signing without Xcode:** `crorust-apple` implements thin/Universal Mach-O `CS_SuperBlob` (`v0x20500` hardened runtime + DER entitlements), HFSX UDIF `.dmg` creation/signing, and offline CloudKit ticket stapling in pure Rust, paired with Notary v2 / S3 SigV4 upload in `crates/crorust`. Pass `--pem` and `--api-key`.
</details>

---

## Engineering Articles

Deep-dive engineering guides hosted on [crorust.com/articles/](https://crorust.com/articles/) (and tracked in [`docs/articles/`](docs/articles/)):

| Article | What you'll learn |
| :--- | :--- |
| **[Cross-Platform Rust Made Easy: One Codebase, Six Targets](https://crorust.com/articles/cross-platform-rust-made-easy.html)** | End-to-end walkthrough from `cargo install crorust` to signed Android, iOS, macOS, Windows, Linux, and Web packages |
| **[Package an Existing Rust App With One `manifest.toml`](https://crorust.com/articles/ship-existing-rust-app-six-platforms.html)** | Adopt `crorust` in an existing repo without rewriting your UI framework, plus dry-run CI verification |
| **[Comparing 6 Rust UI Frameworks in 2026](https://crorust.com/articles/rust-gui-frameworks-six-platforms.html)** | Side-by-side trade-offs for egui, Bevy, Dioxus, Slint, Iced, and GPUI across desktop, mobile, and Web |
| **[Shipping a Bevy 0.20 Game (and an egui Tool) Without Gradle](https://crorust.com/articles/bevy-and-egui-cross-platform-rust.html)** | Practical `GameActivity`, `wgpu`, and WebGL2 setup for Bevy and egui apps |
| **[Pure-Rust APK, DMG, MSIX, and AppImage Signing Deep Dive](https://crorust.com/articles/pure-rust-packaging-signing-deep-dive.html)** | Wire-format internals for APK v2/v3/v3.1, Mach-O `CS_SuperBlob`, OPC Authenticode, and OpenPGP v4 ELF signatures |

---

## Documentation

| Section | Guide | What it covers |
| :--- | :--- | :--- |
| **Foundations** | [Architecture overview](docs/overview.md) | Three tiers, workspace, build lifecycle |
| | [Hermetic toolchains and sysroots](docs/toolchains-and-sysroots.md) | SDK staging, SHA-256, Clang synthesis |
| | [Packaging internals](docs/packaging-internals.md) | APK, AppImage, MSIX, `.app` without vendor IDEs |
| **Guides** | [Devices and debugging](docs/devices-and-debugging.md) | ADB, `usbmuxd`, `simctl`, LLDB |
| | [Configuration manual](docs/configuration-guide.md) | Every `manifest.toml` table and field |
| | [Production signing and release](docs/signing-and-release.md) | Release keys, APK v3.1 rotation, Apple Notary v2, MSIX TSA, AppImage PGP, `crorust verify` |
| | [Reference templates](docs/template-guide.md) | All 7 starter templates (`minimal`, `bevy`, `slint`, `gpui`, `iced`, `dioxus`, `showcase`) |
| | [Caching and CI](docs/cache-and-ci.md) | Cache scopes, pruning, and the host-to-target CI matrix |
| | [AI Agent Skills](docs/agent-skills.md) | Installable `agentskills.io` skills (`npx skills add adi1ahmad/crorust`) for Claude Code, Cursor, Codex & Antigravity |
| **Crates** | [crorust](docs/crates/crorust.md) · [cargo and toolchains](docs/crates/cargo-and-toolchains.md) | CLI, Cargo env synthesis, tool resolution |
| | [crorust-android](docs/crates/android.md) · [crorust-apple](docs/crates/apple.md) | AXML/ARSC/APK v2/v3/v3.1 · `.app`, codesign, notarization |
| | [crorust-windows](docs/crates/windows.md) · [crorust-linux](docs/crates/linux.md) | MSIX and block maps · AppDir and AppImage |
| | [crorust-mvn](docs/crates/mvn.md) · [crorust-common](docs/crates/crorust-common.md) | Maven resolution · ZIP sinks, ELF parsing |
| **Ecosystem** | [crorust.com](https://crorust.com) · [docs.rs](https://docs.rs/crorust/latest/crorust/) · [crates.io](https://crates.io/crates/crorust) | Live showcase, API docs, release tarballs, and [llms.txt](https://crorust.com/llms.txt) |

---

## Contributing

Before sending a change, run the fast verification suite:
```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --workspace --all-targets --features crorust/unstable-internals --locked -- -D warnings
cargo clippy --workspace --lib --bins --no-default-features --locked -- -D warnings
cargo test --workspace --all-features --locked --no-fail-fast
```
Or run the full local CI dogfood gate:
```sh
./scripts/local_ci_dogfood_test.sh --doctor
./scripts/local_ci_dogfood_test.sh --tier 1
```
Config changes must also update `templates/minimal/manifest.toml`.

---

## License

`crorust` uses a clear four-part license boundary so the build engine stays open while the apps you build stay completely yours:

- **`crorust` CLI and core packaging crates (`crorust`, `crorust-common`, `crorust-android`, `crorust-apple`, `crorust-windows`, `crorust-linux`, `crorust-mvn`):** Licensed under the **GNU Affero General Public License v3.0** (`AGPL-3.0-only`). See [LICENSE](LICENSE). Forks, modified builds, hosted services, or tools linking these crates must comply with AGPL-3.0.
- **Apps you build, package, and sign with `crorust`:** Running the `crorust` CLI on your project does **not** impose AGPL on your application — your compiled app stays under whatever license you choose (proprietary, MIT, Apache-2.0, etc.).
- **Embedded AppImage runtime (`crorust-runtime-stub` and `crorust-path-policy`):** Dual-licensed under **`MIT OR Apache-2.0`**, so Linux `.AppImage` packages emitted by `crorust` contain zero AGPL code and can be distributed under any license.
- **Starter templates (`templates/*`):** The six starter templates (`minimal`, `bevy`, `slint`, `gpui`, `iced`, `dioxus`) are licensed under **`MIT-0`** (MIT No Attribution — copy, modify, and ship commercially with no attribution required). The `showcase` (`crorust.ruxt`) reference app is licensed under **`MIT OR Apache-2.0`**.

Portions derive from [xbuild](https://github.com/rust-mobile/xbuild), licensed Apache-2.0 OR MIT (© 2022–2025 David Craven, Marijn Suijten and contributors). Attribution notices are in [`thirdparty/`](thirdparty/) and [thirdparty/xbuild/NOTICE.md](thirdparty/xbuild/NOTICE.md).
