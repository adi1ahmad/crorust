# Package and Sign an Existing Rust App for Android, macOS, Windows, and Linux

![Adding crorust to an existing Rust project to build and sign packages for six platforms.](assets/existing-rust-six-targets-cover.png)

Getting `cargo build --target` to emit a binary is rarely where cross-platform shipping stalls. The friction starts afterward, when every operating system refuses a raw binary and expects its own installer format, signature, and host-locked tooling: Android wants a compiled resource table, 16 KiB-aligned `.so` libraries, and an APK signature; macOS Gatekeeper blocks unsigned Mach-O bundles; Windows requires MSIX package identity plus 64 KiB streaming block hashes; and classic AppImages fail on Ubuntu 24.04 when `libfuse.so.2` is missing (`dlopen(): error loading libfuse.so.2`).

[`crorust`](https://crorust.com) (`v0.0.5`, Rust `1.92+`) is a build, packaging, and signing CLI for native Rust apps. You keep your `Cargo.toml`, your `src/`, and whatever renderer you already chose (`winit`, `wgpu`, `egui`, Bevy, Dioxus, Slint, Iced, or GPUI) without wrapping your UI in a WebView, then drop one `manifest.toml` beside `Cargo.toml`.

What this walkthrough covers:

- Adding a `cdylib` entrypoint for Android while leaving desktop, iOS, and Web as normal binaries.
- Auditing your host and previewing the exact build plan with `--dry-run --json` before downloading anything.
- Building, signing, and verifying release packages for all six targets from one Linux GitHub Actions job.

---

## Keep your desktop binary and add a `cdylib` for Android

Desktop, iOS, and Web continue to boot a standard binary (`src/main.rs` → `fn main()`). Android works differently: the OS launches an Activity and loads your crate as a shared library (`libmy_app.so`) through `#[no_mangle] fn android_main` (or `#[bevy_main]` if you use Bevy). Moving shared initialization into `src/lib.rs` lets both entrypoints call the same app code.

Point `icon = "assets/icon.png"` at a 512×512 or larger PNG/WebP, and `crorust` generates Android mipmaps, Apple `.icns`, Windows tiles, and Linux AppDir icons in parallel during packaging. `manifest.toml` uses `deny_unknown_fields`, so typos in bundle IDs or keys fail immediately instead of being silently ignored.

```toml
# 1. Cargo.toml — expose both cdylib (Android) and bin (Desktop/iOS/Web)
[lib]
name = "my_app"
crate-type = ["cdylib", "rlib"]

[[bin]]
name = "my-app"
path = "src/main.rs"

# 2. manifest.toml (or [package.metadata.crorust] inside Cargo.toml)
package = "my-app"
name = "my_app"
bin = "my-app"
version = "0.1.0"
version_code = 1
icon = "assets/icon.png"

[android.manifest]
package = "com.example.myapp"

[macos]
bundle_identifier = "com.example.myapp"

[ios]
bundle_identifier = "com.example.myapp"
```

In `src/lib.rs`, export `#[cfg(target_os = "android")] #[no_mangle] fn android_main(app: AndroidApp)` (or `#[bevy_main] fn main()` for Bevy) alongside your shared `pub fn run_app()`.

![Shared manifest and entrypoint layout across six platforms.](assets/new-project-template-architecture.png)

---

## Preview the build plan before anything downloads

Before staging a few gigabytes of Android or cross-compilation SDKs, inspect what `crorust` plans to do. `crorust i` performs a read-only host audit, and `crorust build -p android --dry-run --json` prints the resolved plan without writing anything to disk.

```sh
cargo install crorust
crorust i                                  # Read-only host & toolchain audit
crorust build -p android --dry-run --json  # Print the plan with zero disk writes
```

The Android plan lists `android-sdk`, `android-ndk`, `jdk-17`, `kotlinc`, and `r8` with no Gradle daemon required by default. Downloads land in `~/.cache/crorust/` (shared across projects on the machine, or isolated per repo with `toolchain.cache_scope = "project"`) and are verified via streaming SHA-256. Local debug builds sign with a built-in debug identity, while `--release` refuses debug keys unless you pass `--pem`, `CRORUST_PEM`, or a store configuration.

![Terminal output of crorust build --dry-run --json validating the Android build plan without writing to disk.](assets/verify-json-terminal-proof.png)

---

## Run on a phone, then emit signed packages

Tools like [`cross`](https://github.com/cross-rs/cross), [`cargo-zigbuild`](https://github.com/rust-cross/cargo-zigbuild), [`cargo-xwin`](https://github.com/rust-cross/cargo-xwin), and [`xbuild`](https://github.com/rust-mobile/xbuild) already handle cross-compilation compilers and sysroots well. `crorust` builds on that layer by handling SDK staging, device deployment, LLDB attachment, pure-Rust container packaging, signing, and output verification through one CLI. Switch targets by changing `-p <platform>` and `--format <fmt>` against the same `manifest.toml`.

```sh
# 1. Stage hermetic Android SDK/NDK/JDK/R8 & run/debug on a connected phone
crorust i --fix --platform android
crorust devices
crorust run -p android
crorust debug -p android

# 2. Build signed release deliverables for all 6 platforms
crorust build -p android --release --format aab   # Google Play Android App Bundle (.aab)
crorust build -p ios --release --format ipa       # Signed iOS .ipa archive
crorust build -p macos --release --format dmg     # Codesigned macOS HFSX UDIF .dmg
crorust build -p windows --release --format msix  # Authenticode-signed Windows .msix
crorust build -p linux --release                  # FUSE-free Type-2 .AppImage + OpenPGP v4
crorust build -p web --release                    # Optimized WebAssembly dist/ bundle
```

If you are curious how those formats are generated without calling `aapt2`, `codesign`, `hdiutil`, `makeappx`, `signtool`, or `appimagetool`, read [What Happens After cargo build: Pure-Rust APK, DMG, MSIX, and AppImage Signing](pure-rust-packaging-signing-deep-dive.md).

---

## One Linux GitHub Actions job that verifies its own outputs

Because packaging and signing happen in pure-Rust crates, one `ubuntu-latest` runner can build, sign, and verify Android, Windows, and Linux release artifacts without juggling separate macOS/Windows runners or Gradle caches. `crorust verify <artifact> --json` checks archive digests, block maps, and certificate pins, exiting non-zero if anything fails.

Pin `0.0.5` in CI while pre-1.0 CLI flags settle. If you automate workflows with coding agents, `npx skills add adi1ahmad/crorust` ([agent skills](../agent-skills.md)) installs structured CLI playbooks so scripts do not have to guess flags. Store certificate setup lives in the [Signing & Release Guide](../signing-and-release.md).

```yaml
name: Release Packages
on:
  push:
    tags: ["v*"]

jobs:
  package:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
      - uses: actions/cache@v4
        with:
          path: ~/.cache/crorust
          key: crorust-sdks-v0.0.5-${{ runner.os }}
      - run: cargo install crorust --version 0.0.5 --locked
      - name: Build and verify signed Android, Windows, and Linux releases
        env:
          CRORUST_PEM: ${{ secrets.RELEASE_SIGNING_PEM }}
        run: |
          crorust build -p android --release --format aab
          crorust build -p windows --format msix --release
          crorust build -p linux --release
          crorust verify target/crorust/release/android/my_app.aab --json
          crorust verify target/crorust/release/windows/my_app.msix --json
          crorust verify target/crorust/release/linux/my_app.AppImage --json
```

---

## Sharp edges and licensing before you adopt it

- **Off-host packaging differs from off-host execution:** Linux, macOS, and Windows hosts can compile, package, sign, and verify artifacts for all six targets, while booting the **iOS Simulator** still requires macOS (`simctl`) and running desktop binaries still needs that OS or a VM.
- **Production credentials:** Built-in debug keys cover local device testing; Google Play, the App Store, and the Microsoft Store require your own developer certificates and provisioning profiles.
- **Custom Gradle plugins:** The default Android path sets `use_gradle = false` to avoid Gradle daemon startup, yet projects that genuinely rely on plugins like Firebase Crashlytics can still opt into `use_gradle = true` or pass `--gradle`.
- **Three-tier license boundary:** The `crorust` CLI and seven host crates are `AGPL-3.0-only`, and running the CLI to build or sign your app leaves your app under whatever license you choose. For Linux AppImages (where the launcher stub is prepended to the output binary), both `crorust-runtime-stub` and `crorust-path-policy` are `MIT OR Apache-2.0`. All six starter templates are `MIT-0`.

To test it without modifying your repo or downloading SDKs, run `crorust build -p android --dry-run --json` inside an existing Rust project. Full adoption details live in the [Existing Project Guide](https://crorust.com/existing-project.html), source on [GitHub](https://github.com/adi1ahmad/crorust), crate metadata on [crates.io](https://crates.io/crates/crorust), and API docs on [docs.rs](https://docs.rs/crorust/latest/crorust/).
