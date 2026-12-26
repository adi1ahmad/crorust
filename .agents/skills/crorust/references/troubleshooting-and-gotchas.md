# Troubleshooting & Gotchas Catalog

Use this lookup table whenever a `crorust` command fails or behaves unexpectedly. Always inspect state first with `crorust i --json`, `crorust devices --json`, or `crorust build ... --dry-run --json`.

---

## 1. Configuration & CLI Errors

| Symptom / Error | Root Cause | Exact Fix |
| :--- | :--- | :--- |
| `unknown field ...` when parsing `manifest.toml` | `ManifestConfig` enforces `#[serde(deny_unknown_fields)]` with `snake_case` keys. | Check spelling and table nesting against [Manifest Reference](manifest-and-config.md). |
| `unknown field 'allow_debug_signing'` in `manifest.toml` | `--allow-debug-signing` is intentionally **CLI-only** so insecure overrides cannot be committed. | Remove it from `manifest.toml`. Pass `--allow-debug-signing` on the CLI only for non-production smoke tests. |
| `Store '...' is not compatible with target platform '...'` or `requires explicit platform flag` | `--store apple` / `--store sideload` need `-p`, `--store sideload` needs `-a`, and `--store` cannot be combined with `--format` or `--device`. | Pass `-p <platform>` (and `-a <arch>` for `sideload`) and omit `--format`/`--device`. |
| `Multiple target architectures ... are only supported with crorust build` | Repeated `-a` flags passed to `run`, `deploy`, or `debug`. | Pass a single `-a` for `run`/`deploy`/`debug`. |

---

## 2. Release & Signing Guard Errors

| Symptom / Error | Root Cause | Exact Fix |
| :--- | :--- | :--- |
| Release build refuses to sign APK/AAB/MSIX/DMG/IPA | `--release`, `deploy`, or `--store` requires a production signing identity (`--pem` or `CRORUST_PEM`, plus `--provisioning-profile` for iOS IPA). | Supply `--pem <PATH>` (or `CRORUST_PEM`). For local smoke tests only, pass `--allow-debug-signing`. See the **`crorust-release-signing`** skill. |
| Release Android build rejects `debuggable = true` | `android.manifest.application.debuggable = true` is explicitly set in `manifest.toml`. | Remove or comment out `debuggable = true` (release builds already default it to `false`). |
| `Specified cryptographic PEM file does not exist` even though `CRORUST_PEM` is set | `crorust` fails closed when `--pem` points to a missing path rather than silently falling back. | Fix the `--pem` path or omit `--pem` to use `CRORUST_PEM`. |
| Offline mode rejects `--timestamp-url` or `--api-key` | RFC 3161 TSA and Apple Notary v2 require network access. | Remove `--offline` / `toolchain.offline = true` for timestamped/notarized builds, or omit `--timestamp-url`/`--api-key` for offline smoke builds. |

---

## 3. Android Errors

| Symptom / Error | Root Cause | Exact Fix |
| :--- | :--- | :--- |
| Missing `.so` library or Android linker error | Crate only defines `[[bin]]` and lacks `[lib] crate-type = ["cdylib", "rlib"]`. | Add `[lib]` with `crate-type = ["cdylib", "rlib"]` and export `android_main`. |
| `GameActivity` JNI signature crash at runtime | Mismatch between `android-activity` crate version and `games-activity` AAR (`0.5.x`/`0.6.0` uses 2-arg JNI `2.0.2`; `>= 0.6.1` uses 17-arg JNI `4.4.2`). | Set `game_activity = true` (auto-detects from `Cargo.lock`) rather than hardcoding an incompatible version. |
| `adb` device shows `unauthorized`, `offline`, or `no permissions` | Phone USB debugging prompt not accepted, stale ADB daemon, or missing Linux udev rules. | Unlock phone and accept RSA prompt; on Linux add udev rules (`plugdev`) and run `adb kill-server && adb start-server`. |
| `crorust debug -p android` attaches but app is not running | `crorust debug` builds and connects LLDB via `lldb-server`, but does not install/launch the APK. | Run `crorust run -p android` first (or launch/attach inside the LLDB session). |

---

## 4. Apple (macOS & iOS) Errors

| Symptom / Error | Root Cause | Exact Fix |
| :--- | :--- | :--- |
| `Multiple macos/ios architectures ... universal fat Mach-O assembly is not yet implemented` | Passing both `-a arm64 -a x64` on Apple targets. | Pass a single architecture explicitly (`-a arm64` or `-a x64`). |
| `iOS Simulator only supports appbundle` | Passing `--format ipa` with `--simulator` or `sim:<uuid>`. | Omit `--format` or pass `--format appbundle`. |
| `iPhoneSimulator.sdk` missing on Linux/Windows | Apple's `iPhoneSimulator.sdk` is proprietary and cannot be publicly redistributed. | Build/run iOS Simulator targets on macOS, or import an official Xcode archive via `crorust cache import-xcode <Xcode.xip>`. |
| `crorust debug` fails on `sim:<uuid>` (or Windows/Web) | Remote LLDB is not supported for iOS Simulator, Windows, or Web. | Use `crorust run -p ios --simulator` and attach Xcode's debugger if needed. |
| `idevice_id not found` in `crorust devices` | Optional `libimobiledevice` / `usbmuxd` not installed for physical iOS USB deployment. | Install `libimobiledevice` via your host package manager (`crorust i --fix --system`). |

---

## 5. Windows Errors

| Symptom / Error | Root Cause | Exact Fix |
| :--- | :--- | :--- |
| Windows MSIX installation fails with `0x80073CF0` or `crorust` reports Publisher DN mismatch | `[windows.manifest.identity] publisher` does not exactly match the signing certificate's X.500 Subject DN. Note: `[windows] publisher` only sets `PublisherDisplayName`. | Omit `[windows.manifest.identity] publisher` so `crorust` derives it from the certificate automatically, or copy the exact Subject DN from `crorust cert inspect <cert.pem>`. |
| Windows build produced `.exe` instead of `.msix` | Windows defaults to portable `.exe`. | Pass `--format msix` or `--store microsoft`. |

---

## 6. Linux & NixOS Errors

| Symptom / Error | Root Cause | Exact Fix |
| :--- | :--- | :--- |
| `SquashFS XZ compression ... is not supported by the pure-Rust FUSE-free AppImage runtime` | `[linux] compression = "xz"` configured in `manifest.toml`. | Set `compression = "gzip"` (or omit it; gzip is default and works without `libfuse.so.2`). |
| `--musl` build fails to find C headers on Linux | Missing host `musl-tools` headers (`/usr/include/<arch>-linux-musl`). | Install `musl-tools` (`crorust i --fix --system`) or provide an explicit musl sysroot. |
| `No such file or directory` when running hermetic JDK or Android NDK on NixOS | NixOS has no `/lib64/ld-linux-x86-64.so.2` dynamic linker stub. | Enable `programs.nix-ld.enable = true;` in NixOS config or enter the project's `flake.nix` devShell. |

---

## 7. Cache, Network & Template Errors

| Symptom / Error | Root Cause | Exact Fix |
| :--- | :--- | :--- |
| Interrupted download leaves stale `.part-*` or `.staging-*` directories | Previous download crashed or was killed. | Run `crorust cache prune` (safely cleans entries > 1h without touching active `.lock` inodes) or `crorust cache clean --downloads-only`. |
| `gpui` or `showcase` template fails to compile on stable Rust | Both templates require a nightly Rust toolchain. | Install the pinned nightly toolchain (`rustup toolchain install nightly` or honor the template's `rust-toolchain.toml`). |
| Air-gapped CI fails trying to download SDKs | `toolchain.offline = true` without pre-staged cache or internal mirror. | Configure `[toolchain] mirror_url = "https://..."` or generate a sideload manifest via `crorust i --emit-sideload-manifest`. |
