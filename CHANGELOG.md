# Changelog

All notable changes to `crorust` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.0.5] - 2026-12-30

### Added
- **Interactive Diagram Engine & Technical Content Hub (`templates/crorust.ruxt`)**: Added a native `egui` + static HTML/SVG interactive diagram engine (`dsl`, Mermaid flowchart/sequence/state parsers, Sugiyama DAG layout, orthogonal edge routing, pan/zoom viewport, node inspector popups) with 25 built-in architecture diagrams, plus 5 technical articles (`docs/articles/*.md` and static HTML pages), 7 template landing pages, `existing-project.html`, `platforms.html`, `llms.txt`/`llms-full.txt`, `sitemap.xml`, `robots.txt`, OpenGraph cards, and `scripts/verify-seo.py`.
- **Pure-Rust Universal Mach-O `lipo` & CloudKit Stapling**: Added `create_universal_macho_file`, universal CloudKit ticket stapling, and `#[non_exhaustive]` builders across `crorust-apple`, `crorust-windows`, and public spec/option/report types.
- **Additional Fuzzing & Verification Coverage**: Added `fuzz_tar_zip_extract`, wired in-memory PBZX/CPIO/YAA1 fuzzing into `fuzz_apple_pkg`, added `--expect-static` mode to `scripts/verify-containers/verify_appimage.sh` for static musl AppImages (assertions for zero `PT_INTERP`/`DT_NEEDED` and `--smoke` execution), and added `scripts/tests/test_ci_workflow_hygiene.py`.
- **Dynamic Dependency Tracing & License Standardization**: Added non-strict `trace_available_dynamic_dependencies` with `$ORIGIN`/`${ORIGIN}` `DT_RUNPATH`/`DT_RPATH` expansion and standardized `crorust-path-policy` and `crorust-runtime-stub` under dual `MIT OR Apache-2.0`, starter templates under `MIT-0`, and `showcase` under `MIT OR Apache-2.0`.

### Changed
- **MSRV Raised to Rust `1.92`**: Updated workspace `rust-version = "1.92"` (pinning `cargo-platform@0.3.3` for `1.92` compatibility), upgraded stable dependencies (removing `number_prefix 0.4.0` / `RUSTSEC-2025-0119`), and ported `crorust-mvn` to `pubgrub 0.4.0`.
- **Public API Encapsulation & Missing-Docs Checks**: Encapsulated `rasn`/`image` leaks in `crorust-common` (`ResizeFilter`, `validate_x509_certificate_der`), split `crorust-common`'s `serde` feature, dropped redundant direct dependencies from Tier-2 format crates, added `#[non_exhaustive]` + constructors across public types, and enabled `warn(missing_docs)` on `crorust-path-policy`, `crorust-apple`, and `crorust` default features.
- **Pipeline Ordering & Tooling Orchestration**: Implemented `Verify-Before-Stamp` (`PendingStamp` committed only after `packager.verify_output` succeeds), redirected child compilation `stdout` to `stderr` during `--json` builds, streamed Apple `.pkg`/`.xip` extraction via `PbzxReader<R: Read>`, respected explicit `manifest.toml` SDK overrides, added fail-closed corporate mirror checks with opt-in `allow_mirror_fallback`, defaulted omitted iOS arch to `arm64` and `--store apple -p macos` to `[Arm64]`, and ordered `.dmg`/`.ipa` before `.app`.
- **Nix & CI Parity**: Updated `nix/package.nix` and `nix/upstream/package.nix` to `0.0.5` (`9` workspace crates) and aligned `ci.yml`, `release.yml`, `nightly-matrix.yml`, and `local_ci_dogfood_test.sh` (including `--expect-static` for `linux-x64-musl` and container verifiers in Tier 4).

### Fixed
- **macOS SDK CPIO Extraction & Cross-Target Sysroots/Triples**: Pre-validated raw CPIO paths before skipping `usr/share/{man,doc,info}` and Windows-illegal filenames (such as `B::Xref.3pm` in `MacOSX15.5.sdk`), exported staged CRT/UCRT/Win32 headers via `INCLUDE` for GNU-driver `clang --target=*-pc-windows-msvc`, detected nested Bootlin/Buildroot `linux-musl` sysroots, and translated `aarch64-apple-ios-sim` / `x86_64-apple-ios-sim` to Clang's `*-apple-ios-simulator` triples.
- **Rustdoc & Container Edge Cases**: Removed a private intra-doc link to `PbzxReader` in `fuzz_pbzx_stream` so `cargo doc --all-features` passes under `-D warnings`; fixed non-ASCII UTF-8 slicing in `is_jar_signature_entry`, exact-64 KiB MSIX `Z_FULL_FLUSH` block inflation (`BLOCK_SIZE + 1` cap), AAB `framework_table` threading in `ProtoManifestVisitor`, `appdir_only` staging cleanup, SquashFS root inode mode (`0o755`) and `-no-xattrs`, incremental icon freshness in `crorust-apple`, glob `workspace.members` expansion in Web stamps, bare-filename empty-parent guards, and case-insensitive `resources.pri` detection.
- **Multi-Format Correctness & Locking**: Deduplicated APK ZIP entries on normalized keys, preserved Maven `<dependencyManagement>` BOM ranges, held `.appdir.lock` across AppDir commit and SquashFS generation, pruned stale `embedded.mobileprovision` on unsigned rebuilds, added `180x180` (`60x60@3x`) iOS icons, and hardened `crorust-runtime-stub` PID-recycle signal waiting.

### Security
- **Template Dependency Advisories Resolved**: Updated `zbus` (`5.19.2`/`6.10.0`) and `zvariant` (`5.15.2`) in `crorust.ruxt`, `gpui`, `iced`, and `slint` template lockfiles to clear `RUSTSEC-2026-0740` and `RUSTSEC-2026-0741`.
- **Containment, Symlink & Path Hardening**: Rejected UNC paths, Windows ADS/reserved device names, trailing dots/spaces, and duplicate archive symlinks; added entry/depth caps to `walk_contained_files` and `measure_copy_bytes_within_budget` against 0-byte diamond-DAG symlink DoS; enforced symlink-ancestor containment in `crorust-apple` and `crorust-linux`; routed CPIO/YAA extraction through `copy_dir_all_with_budget` and `MAX_SYMLINK_PASSES = 16`; normalized `\\?\` / `\\?\UNC\` prefixes; and added deterministic cross-OS `ExtractionPolicy::skip_colon_entries`.
- **Parser & Cryptographic Bounds Hardening**: Capped APK Signing Block pair counts (`256`), Maven POM/metadata XML nesting depth (`128`), MSIX `AppxSignature.p7x` pre-EOF bounds, Apple embedded provisioning profile size (`4 MiB`), ELF header tables, DMG/plist parsing, `xar_pbzx` TOC size, and `imd` plist size; enforced single-signer checks, SPKI pinning, `cA=true` leaf rejection, multi-cert `SigningCertificateV2`, RFC 5280 minimal DER integers, strict `TSTInfo` wrapping, cross-hash ECDSA checks, `0x1F` Direct-Key self-sigs, fail-closed `0x20` SHA-512 revocations, duplicate `CS_SuperBlob` slot rejection, and `Zeroizing` transient key buffers.

## [0.0.4] - 2026-12-27

### Added
- **Declarative Template Registry & 5 New 6-Platform Starters**: Added `TemplateRegistry` backed by per-template `template.toml` descriptors, `crorust template list`, and five new 6-platform starter templates (`bevy`, `slint`, `gpui`, `iced`, `dioxus`) alongside `minimal` and `showcase` (`crorust.ruxt`).
- **Android WebView (`wry`/`tauri`) & Network Security Helpers**: Added `android.activity.type = "wry" | "tauri"` with automatic AndroidX dependencies and `WRY_ANDROID_*`/`TAURI_ANDROID_*` Kotlin bridge wiring, `uses_cleartext_traffic` manifest support, and `ios.info.NSAppTransportSecurity` local-networking helper.
- **Linux Host `-dev` Diagnostics & LLVM `musl` Support**: Added `linux_sys_deps` scanning of `Cargo.lock` for missing Linux `-dev`/`-devel` host packages (`crorust i --fix --system` and `build` hints), plus LLVM-driven `*-unknown-linux-musl` compilation.
- **Cryptographic Verification CLI & PKI `TrustPolicy` (`ADR-0003`)**: Added `crorust verify` and authenticity verifiers across APK/AAB, Mach-O/DMG/IPA/CloudKit tickets, MSIX, and AppImage (OpenPGP v4), backed by canonical `TrustPolicy`, `#[must_use] VerificationReport`, `TrustStatus::combine`, backtracking X.509 DFS with root self-signature verification, and strict RFC 3161 TSA validation at `genTime`.
- **Multi-Arch Packaging, Entitlements & Diagnostics**: Added multi-arch `-a` Linux and Windows packaging, typed `[macos.entitlements]` and iOS `entitlements` (overlaying `.mobileprovision` defaults), iOS Simulator LLDB debugging, `doctor` alias for `crorust i`, `--json` output, and pure `--dry-run --json` planning.
- **Published `crorust-path-policy` Crate (`ADR-0005`, `ADR-0009`)**: Extracted and published the zero-dependency path-containment and wire-header crate providing `ContainedRoot`, cross-host path sanitization, virtual-symlink loop detection, and shared ELF64/SquashFS header parsing.
- **Fuzzing, Property Testing & Benchmarks**: Added standalone `fuzz/` package (`cargo-fuzz` targets), `proptest` suites, Criterion benchmarks, and `#[global_allocator]` peak-heap `memory_bounds` tests.
- **CroRust Agent Skills & Discoverability**: Added the `.agents/skills/*` suite (`crorust`, `crorust-release-signing`, `crorust-workspace-dev`) with `verify-agent-skills.py`, `crorust.com` static companion pages for all 7 templates, `llms.txt`/`llms-full.txt`, `sitemap.xml`, and `verify-seo.py`.
- **ADRs & Automated Doc/Invariant Guards (`ADR-0008`)**: Documented `ADR-0001` through `ADR-0011` and added `scripts/sync-docs.py`, `scripts/verify-doc-links.py`, and `scripts/verify-workspace-invariants.py`.

### Changed
- **Pure Planning & Canonical Packager Architecture (`ADR-0001`, `ADR-0002`, `ADR-0004`)**: Inverted build startup to `ResolvedProject -> BuildPlan -> SessionExecutionContext`, promoted `crorust_common::BuildWarning` and `PackageOutputDescriptor`, wired `PackagingRequest`/`Deliverable` across all 6 packagers, consolidated canonical `assemble_*_package` engines inside Tier-2 format crates (including Android AAR/XML/9-patch assembly and Windows TOML vs. `AppxManifest` XML separation), and unified toolchain discovery into `ToolManager` + `ToolchainManager` with 4-tier SDK precedence.
- **Public API & Compile-Time Purity Guardrails (`ADR-0006`, `ADR-0007`, `ADR-0010`)**: Gated internal modules and `cli` behind `unstable-internals`, enforced child-process-only Cargo `[env]` synthesis, enabled `#![forbid(unsafe_code)]` and Tier-2 print/env purity checks, and enforced Stage-Before-Freeze, Prune-On-Sync, and Verify-Before-Stamp pipeline ordering.
- **Android NDK Default Upgraded**: Updated default Android NDK from `r26d` to `r30` (`30.0.16248370`).
- **Windows MSVC Cross-Compilation Flags**: Routed `-imsvc` and `-vfsoverlay` through `CL` for `clang-cl` while keeping `CFLAGS` driver-neutral and sending `-isystem`/`-ivfsoverlay` to `BINDGEN_EXTRA_CLANG_ARGS`.
- **Icon Upscaling Relaxation**: `RasterResizer` now allows square icons `< 512px` with a structured warning while still rejecting `0x0` and non-square icons.
- **Streaming & Parallel Packaging Performance**: Added streaming/Rayon-batched Mach-O and CodeResources hashing, parallel UDZO DMG compression, single-pass Android `ResourceTreeIr` and Web precompression, lock-free `.mvn-part` Maven batch downloads (preventing `EMFILE`), and `crorust-runtime-stub` `[profile.stub-release]` optimizations.
- **Dependency & Lockfile Deduplication**: Upgraded workspace `sha1`/`sha2` (`digest 0.11`), `toml 1.2`, `which 8.0`, and `pem-rfc7468`, and narrowed `crorust-common` default features across format crates.
- **3-Tier Resilient CI & Supply-Chain Checks (`ADR-0011`)**: Compressed macOS CI into unified `macos-ci` with graceful shared-VM timeouts and fail-closed `ci_summary_gate.py`, expanded smoke testing to all 7 templates, audited all 9 lockfiles with `cargo-audit`, and added `cargo-deny` and SLSA release provenance.

### Fixed
- **Vendor Wire-Format Compliance**: Emitted PKCS#7 v1 (`SignedData.version = 1`) for MSIX Authenticode (fixing Windows `0x80092009`) and `Z_FULL_FLUSH` 64 KiB Deflate blocks (fixing `0x8007000B`), verified real Apple `.pkg` XAR `<signature style="RSA">` + CMS + Software Update EKU chains, and enforced Apple slot-0 CMS binding.
- **Corrupted Host NDK & Executable Validation**: Added `is_usable_executable` and `is_healthy_android_ndk` checks so corrupted 0-byte preinstalled host tools (such as `llvm-ar` on `macos-15` runners) are skipped instead of breaking downstream linking.
- **Cross-Host Symlinks, Temp Staging & Windows Portability**: Replaced `tempfile` `make_in().keep()` with `getrandom`-backed `unique_temp_path` + `TempPathGuard` + `atomic_replace_file`, added virtual symlink loop detection and versioned `.framework` verification for unprivileged Windows copy-fallback trees, and fixed `crorust-mvn` `DownloadError` downcasting.
- **Android ARSC Parse Budget Scaling**: Scaled `AndroidChunk` parse memory budget linearly (`16 * total_len`, clamped to `64 KiB..=256 MiB`) so API 35/36 `android.jar` sparse resource tables parse cleanly while small crafted inputs remain tightly bounded.

### Security
- **Type-Safe Containment & Bounds Hardening**: Added `ContainedRoot`, `walk_contained_files`, cross-host `\`/drive/NUL archive path rejection, unified multi-pass deferred symlink materialization, `ParseBudget`, `ExtractionLimitTracker`, and dimension-first `decode_image_bounded` to prevent path traversal, symlink escapes, and offset-aliasing OOMs.
- **Fail-Closed Download Verification**: Enforced SHA-256 verification across all toolchain and SDK download paths (with pinned fallback URLs and Apple `.sucatalog` XAR CMS verification against the pinned Apple Software Update CA).
- **Three-Wave Audit Remediation**: Remediated 223 security, architecture, and durability findings across all 9 workspace crates.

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
