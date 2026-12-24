# Changelog

All notable changes to `crorust` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **Declarative Template Registry & 5 New 6-Platform Starters**: Added `TemplateRegistry` backed by per-template `template.toml` descriptors, `crorust template list`, and five new 6-platform starter templates (`bevy`, `slint`, `gpui`, `iced`, `dioxus`).
- **Android WebView (`wry`/`tauri`) & Network Security Helpers**: Added `android.activity.type = "wry" | "tauri"` with automatic `WRY_ANDROID_*`/`TAURI_ANDROID_*` Kotlin bridge wiring, `uses_cleartext_traffic` manifest support, and `ios.info.NSAppTransportSecurity` local-networking helper.
- **Linux Host `-dev` Diagnostics & LLVM `musl` Support**: Added `linux_sys_deps` scanning of `Cargo.lock` for missing Linux `-dev`/`-devel` host packages (`crorust i --fix --system` and `build` hints), plus LLVM-driven `*-unknown-linux-musl` compilation.

### Changed
- **Android NDK Default Upgraded**: Updated default Android NDK from `r26d` to `r30`.
- **Windows MSVC Cross-Compilation Flags**: Routed `-imsvc` and `-vfsoverlay` through `CL` for `clang-cl` while keeping `CFLAGS` driver-neutral and sending `-isystem`/`-ivfsoverlay` to `BINDGEN_EXTRA_CLANG_ARGS`.
- **Icon Upscaling Relaxation**: `RasterResizer` now allows square icons `< 512px` with a structured warning while still rejecting `0x0` and non-square icons.

## [0.0.3] - 2026-12-21

### Breaking Changes
- **Removed no-op `platform-*` Cargo features**: All platform packagers are unconditionally compiled into `crorust`. Remove any `--features platform-android` (or similar) flags from scripts and CI jobs.
- **MSRV raised to Rust `>= 1.90`**: Verified across the full workspace (`Cargo.toml` `rust-version = "1.90"`).
- **Default starter template switched to `minimal`**: `crorust template init <name>` now scaffolds the embedded `templates/minimal/` stable-Rust starter (with the canonical reference `manifest.toml`). Pass `--template showcase` to scaffold the full `egui`/`wgpu`/`GameActivity` reference app (`templates/crorust.ruxt/`).
- **Global managed cache by default**: Toolchains and sysroots now default to the shared user cache (`~/.cache/crorust/` on Linux, `~/Library/Caches/crorust/` on macOS, `%LOCALAPPDATA%\crorust\` on Windows) instead of duplicating ~6.9 GB per project directory. Existing populated `<project>/.cache/crorust/` directories are automatically reused as a backward-compatible fallback, and `--cache-dir`, `CRORUST_CACHE_DIR`, `--project-cache`, and `toolchain.cache_scope = "project"` remain fully supported. Both starter template manifests (`templates/minimal/manifest.toml` and `templates/crorust.ruxt/manifest.toml`) now default to `cache_scope = "global"`.
- **Clean-room pure-Rust Apple codesigning, DMG & Notary v2**: Replaced all four `apple-platform-rs` crates (`apple-codesign`, `apple-dmg`, `x509-certificate`, `app-store-connect`) with in-tree clean-room implementations in `crorust-apple` and `crates/crorust::apple_notary`. `crorust-apple` is now 100% network-free.
- **Gzip-only AppImage SquashFS**: Both `squashfs_backend = "pure-rust"` (`backhand`) and `squashfs_backend = "system"` (`mksquashfs -comp gzip`) emit Gzip-compressed SquashFS v4 images matching the FUSE-free user-space `crorust-runtime-stub`.

### Added
- **Clean-Room Apple Packaging (`crorust-apple` + `crates/crorust::apple_notary`)**:
  - Thin and Universal (`arm64`/`x86_64`) Mach-O `CS_SuperBlob` codesigning (`CS_CodeDirectory` `v0x20500` with hardened runtime and entitlement-derived `execSegFlags`, `v0x20400`, and `v0x20600`-compatible parser), plus XML (`0xfade7171`) and DER (`0xfade7172`) entitlements.
  - Streaming Read-Only HFSX (`'HX'`, `kHFSBinaryCompare`) + GPT + UDIF (`UDZO` `blkx` + `koly`) `.dmg` builder and exact `koly` trailer signer (`v0x20200`/`v0x20300`, unpaged `pageSize = 0`, slot `-6` `koly` digest) preserving POSIX permissions and symlinks.
  - Dual-artifact offline CloudKit ticket stapling (`2/2/<cdhash>`, `CSSLOT_TICKETSLOT = 0x00010002`) and single-pass outer-container Notary v2 + S3 SigV4 upload + PKCS#10 CSR generation.
- **Android Resource & Signing Engine (`crorust-android`)**:
  - Full AAR `values.xml` compilation (XLIFF, `<macro>`, `<aapt:attr>`, resource qualifiers, and per-library sorted `<declare-styleable>` / `R$styleable` remapping), `res/*.xml` AXML/ProtoXML encoding with two-namespace `StringPoolBuilder`, and pure-Rust `.9.png` nine-patch `npTc`/`npLb` crunching.
  - APK Signature Scheme v3 (`0xf05368c0`) and v3.1 (`0x1b93ad61`, `POR_ATTR_VERSION = 1`) with multi-signer key rotation (`lineage_path`, `legacy_v2_key_path`, `rotation_min_sdk`), ECDSA (P-256/P-384 with SEC1 PEM auto-wrapping) and RSA-PSS support, and an explicit ZIP64 EOCD locator guard (`0x07064b50`).
- **Linux AppImage OpenPGP v4 ELF Signing (`crorust-linux` & `crorust-runtime-stub`)**:
  - Pure-Rust RFC 4880 OpenPGP v4 detached signing directly into the 16 KiB `.sha256_sig` and `.sig_key` ELF sections (over the 64-byte lowercase ASCII hex SHA-256 digest), verifiable by `verify_appimage_signature` and upstream `gpg`/`validate`.
  - Hardened FUSE-free `crorust-runtime-stub` with ELF64 section-header sizing, `--appimage-signature`, `0o0777` permission masking, and symlink-vs-directory containment defense.
- **Windows Authenticode CA Chain & RFC 3161 Timestamping (`crorust-windows`)**:
  - Full intermediate CA chain embedding, multi-algorithm RSA/ECDSA canonical DER PKCS#7 v1.5 signing, and optional RFC 3161 counter-signature timestamping (`szOID_RFC3161_counterSign` `1.3.6.1.4.1.311.3.3.1` via `windows.timestamp_url`).
- **Shared Pure-Rust Cryptography (`crorust-common::crypto`)**:
  - Multi-algorithm `IdentityKeypair` (RSA, ECDSA P-256/P-384, SEC1 PEM), canonical DER `SET OF`-sorted RFC 5652 & PKCS#7 v1.5 `cms` engine, BER `.mobileprovision` decoder, RFC 3161 TSA, PKCS#10 CSR + RSA-2048 keygen, and ES256/HMAC-SHA256 primitives.
- **Maven Resolver Enhancements (`crorust-mvn`)**:
  - Structured `tracing` telemetry, solve-time dependency exclusions, artifact classifiers, and metadata cache TTL enforcement.
- **Release & CI Infrastructure**:
  - `.github/workflows/release.yml` (least-privilege permissions, `verify-release-gate` tag/runtime/docs pre-check, 6 workstation binaries with `clang`/`lld`, `template-showcase.tar.zst`, `SHA256SUMS.txt`, and manual-approval `crates.io` publish), `.github/workflows/nightly-matrix.yml` (secondary target matrix), and `.github/workflows/scheduled-health.yml` (weekly upstream toolchain URL and `xwin` health checks).
  - Tier 4.5 native OS-loader verification (`verify_android.sh`, `verify_appimage.sh`, `verify_apple.sh` with ephemeral DMG test signing and strict `codesign --verify`, `verify_msix.ps1`, `verify_web.sh` with ephemeral port and `mktemp -d`), 3-host artifact count assertions, `verify-docs-sync.sh`, `verify-appimage-runtimes.sh`, and Nix `devShell` (`inputsFrom` + `availableOn` guards) validated by `nix flake check` in Tier 1.
  - Signed Tier 4.5 verification legs: real GNU `gpg` OpenPGP v4 AppImage verification, APK v3.1 key-rotation verification against an `apksigner rotate` lineage, RFC 3161 timestamped MSIX verification (`Get-AuthenticodeSignature` `TimeStamperCertificate`), and `bundletool dump resources` AAB resource-table verification.
- **Zero-Friction Developer Onboarding DX (`crorust i`, `crorust i --fix`, `crorust devices`)**:
  - Unified cache- and host-install-aware tool discovery (`toolchain::host_discovery`) across `crorust i`, `crorust devices`, `adb`, `cargo::tool_resolver`, and build subprocesses (auto-detecting `C:\Program Files\LLVM\bin`, `%LOCALAPPDATA%\Programs\LLVM\bin`, keg-only Homebrew LLVM/LLD on macOS, and injecting discovered LLVM/LLD dirs into Cargo's `PATH`).
  - Transparent `crorust devices` with **Device Discovery Backends** health status, `--json` / `--cache-dir` / `--project` flags, cold-daemon-safe `adb devices -l` parsing, actionable `unauthorized`/`offline`/`no permissions` hints, and on-demand ADB provisioning for `crorust run -p android`.
  - Platform-oriented `crorust i` with a top-level **Platform Readiness** summary, cache-aware probes, and scoped `crorust i --fix --platform <android|windows|linux|macos|ios|web|all>` provisioning (`android.jar` included, Gradle skipped unless opted in, `wasm32-unknown-unknown` + `trunk` supported, `iPhoneSimulator.sdk` marked macOS-only).
  - Non-admin Windows and native host fixes: `crorust i --fix` detects host Visual Studio MSVC / Windows Kits (skipping `xwin` unless `--force-xwin`), passes `--disable-symlinks` when `xwin splat` runs on Windows (eliminating `os error 1314`), isolates `cargo install xwin` from local `rust-toolchain.toml`, prevents cached `Windows.sdk`/`MacOSX.sdk` from hijacking native host builds, rejects the macOS `/usr/bin/java` stub and JDK < 17 in favor of managed JDK 17, adds Windows ARM64 JDK fallback, and fixes the `crorust template init` next-steps hint.
- **Production Signing & Release Polish (Phase 3A)**:
  - New `docs/signing-and-release.md` operator guide (mirrored into Rustdoc as `crorust::docs::signing_and_release`) covering release signing guards, `--allow-debug-signing`, Android v2/v3/v3.1 key rotation, Apple Developer ID + Notary v2 + CloudKit stapling, Windows Authenticode + RFC 3161 timestamps, and Linux AppImage OpenPGP v4 signing.
  - ZIP32 pre-flight guards (4 GiB / 65,535 entries) with actionable diagnostics in `AlignedArchiveSink` and `MsixZipWriter`, opt-in `with_zip64(true)` for generic archives only, and pinned deterministic DOS timestamps.
  - Large-App scalability: `LazyFile` FD cap for `backhand` AppDir packing, idempotent `AppRun` creation without Windows binary duplication, Freedesktop `.desktop` escaping, and deterministic `mksquashfs` timestamps (`-mkfs-time 0 -all-time 0`).
  - Streaming Apple resource hashing (constant 64 KiB RAM), zero-copy `Arc<[u8]>` S3 SigV4 uploads, and reproducible HFSX catalog timestamps (`SOURCE_DATE_EPOCH`, default `2020-01-01T00:00:00Z`).
  - Opt-in `experimental-mrm` Cargo feature gating the experimental `crorust-windows::mrm` PRI writer while keeping `WindowsPackageContainer::add_pri` unconditional.

### Changed
- **Dependency Modernization & Zero-EOL Cleanup**: Upgraded to `reqwest 0.13`, `rustls >= 0.23.48`, `ring 0.17`, `zip 9.x` (ZIP64-capable), `base64 0.23`, and `rasn 0.30`. Completely eliminated `apple-codesign`, `apple-dmg`, `x509-certificate`, `app-store-connect`, `aws-sdk-*`, `reqwest 0.11`, `hyper 0.14`, `ring 0.16`, `rustls 0.20/0.21`, `rsa` (`RUSTSEC-2023-0071`), `md5`, `fatfs`, and `gpt` from the workspace dependency graph.
- **Unified Facades**: Consolidated toolchain discovery, downloading, and LLVM/sysroot wiring under `crates/crorust/src/toolchain/` and decomposed the Android standalone compiler into `crates/crorust/src/android/compiler/`.
- **Versionless `docs.rs` Links**: Switched all hardcoded `docs.rs/crorust/<version>/crorust/` links to `https://docs.rs/crorust/latest/crorust/`.
- **CLI `--signing-scheme` Values**: Aligned CLI accepted values with `manifest.toml` (`auto`, `v2-v3`, `v1-v2-v3`, `v3-only`, `v2-only`).

### Fixed
- **`apksigner` Proof-of-Rotation Lineage Framing**: Disk lineage files are now parsed and emitted as `MAGIC(4) || VERSION(4) || len(payload)(4) || payload`, where the payload is the embedded `0x3ba06f8c` POR attribute (inner version word + nodes), matching files written by `apksigner rotate`.
- **Verified Cross-Host Determinism**: ZIP entries, AAR dependency JARs, HFSX catalog records, and `mksquashfs` images no longer embed wall-clock timestamps.

### Security
- **Windows Batch Execution Hardening (CVE-2024-24576)**: Replaced manual `cmd.exe /C` wrapping in `create_platform_command` with direct `Command::new(resolved_bat_path)` so Rust std's batch-escaping rules are preserved.
- **Parser & Bounds Hardening**: Enforced strict bounds checking across binary format parsers (AXML/ARSC, Mach-O, ELF, ZIP, PRI) and removed legacy `rsa` (`RUSTSEC-2023-0071`).

## [0.0.2] - 2026-04-01

Initial public release of `crorust` with pure-Rust packaging for Android, iOS, macOS, Windows, Linux, and WebAssembly.
