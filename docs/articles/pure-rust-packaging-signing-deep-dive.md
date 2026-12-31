# What Happens After cargo build: Pure-Rust APK, DMG, MSIX, and AppImage Signing

![Pure-Rust packaging and cryptographic signing across Android, Apple, Windows, and Linux from any host.](assets/pure-rust-packaging-cover.png)

Compiling Rust for another CPU architecture is largely handled by LLVM, Cargo, and projects like [`cross`](https://github.com/cross-rs/cross), [`cargo-zigbuild`](https://github.com/rust-cross/cargo-zigbuild), [`cargo-xwin`](https://github.com/rust-cross/cargo-xwin), and [`xbuild`](https://github.com/rust-mobile/xbuild). Host lock-in tends to start after `cargo build` succeeds, when target platforms demand OS-specific packagers and signers: `aapt2`, Gradle, and `apksigner` on Android; `codesign`, `hdiutil`, and `stapler` on Apple; `makeappx` and `signtool` on Windows; and `appimagetool` plus `libfuse.so.2` on Linux.

[`crorust`](https://crorust.com) (`v0.0.5`) implements those four container formats and their matching streaming verifiers in host-agnostic Rust crates, backed by `TrustPolicy` checks and 12 `cargo-fuzz` targets. You can test `crorust verify` today on an `.apk`, `.dmg`, `.msix`, or `.AppImage` you already have on disk.

---

## Android: binary XML, 16 KiB `.so` alignment, and APK Sig Block 42

Android's package manager rejects plain XML manifests and unaligned native libraries because it maps resources and shared libraries straight from the archive without unpacking them first. On Android 15+, uncompressed `.so` files must sit on **16 KiB page boundaries** for zero-copy `mmap`, and DEX files require 4-byte alignment.

Nine-patch images (`.9.png`) add another wrinkle: authoring assets carry a 1-pixel black guide border that has to be stripped and compiled into big-endian `npTc` and `npLb` PNG chunks. Then APK Sig Block 42 inserts a signature block between the ZIP entries and the Central Directory, hashing ZIP sections 1, 3, and 4 in 1 MiB merkle chunks while patching the End of Central Directory (EOCD) offset. If signer and verifier disagree by even one byte on that patched EOCD offset, every phone rejects the APK with a generic parse error.

[`crorust-android`](https://docs.rs/crorust-android) builds the resource tree in pure Rust, compiles AXML, ProtoXML (for `.aab`), and `resources.arsc` (including `FLAG_SPARSE`, `OFFSET16`, and AAR `R$styleable` remapping), crunches `.9.png`, merges manifests, and signs JAR v1 alongside APK v2, v3, and v3.1 (including key rotation and ECDSA/RSA-PSS). [`crorust-mvn`](https://docs.rs/crorust-mvn) resolves Maven `.aar`/`.jar` dependency graphs with PubGrub and per-artifact locked caching. By default (`use_gradle = false`), `crorust` invokes standalone `kotlinc` and D8/R8 instead of starting a Gradle daemon, while keeping `use_gradle = true` available when a project genuinely needs custom Gradle plugins.

![Architectural diagram comparing traditional Gradle-based Android packaging with crorust's default standalone Rust resource compiler and shared SDK cache.](assets/android-standalone-cache-flow.png)

---

## Apple: Mach-O `CS_SuperBlob` and HFSX UDIF DMGs from Linux

When a user launches a macOS `.app`/`.dmg` or installs an iOS `.ipa`, Gatekeeper and AMFI verify an embedded `LC_CODE_SIGNATURE` load command in every Mach-O slice, a `CodeResources` plist hashing bundle files, DER entitlements, and (for distributed DMGs) a stapled Apple Notary v2 ticket.

Inside `LC_CODE_SIGNATURE`, the `CS_SuperBlob` container (`0xfade0cc0`) bundles a `CodeDirectory` (`v0x20500` for hardened runtime), 4 KiB code-page hashes, and negative special slots (`-1` `Info.plist`, `-2` requirements, `-3` `CodeResources`, `-5` XML entitlements, `-7` DER entitlements). A macOS `.dmg` wraps that `.app` in a read-only, case-sensitive HFSX (`'HX'`) filesystem compressed into `UDZO` `blkx` runs, sealed with a 512-byte `koly` trailer that carries its own SuperBlob and an offline CloudKit ticket slot (`CSSLOT_TICKETSLOT = 0x00010002`).

[`crorust-apple`](https://docs.rs/crorust-apple) signs Fat and 64-bit Mach-O binaries, generates `.icns` and `CodeResources`, streams HFSX + `UDZO` `.dmg` and `.ipa` archives, and staples CloudKit tickets offline from Linux, macOS, or Windows. Network transport for Notary v2 and S3 SigV4 stays isolated in the top-level `crorust` CLI crate rather than the format library.

---

## Windows: 64 KiB `Z_FULL_FLUSH` streams and Authenticode

Renaming a standard ZIP archive to `.msix` fails Windows AppInstaller immediately. MSIX follows Open Packaging Conventions (OPC) designed for streaming partial verification, which imposes strict Deflate framing: every compressed entry has to emit a `Z_FULL_FLUSH` boundary every **64 KiB** of uncompressed input so Windows can validate individual chunks on demand.

`AppxBlockMap.xml` records each 64 KiB block's SHA-256 digest and compressed size. `AppxSignature.p7x` applies a PKCS#7 Authenticode signature over five section digests (`AXPC`, `AXCD`, `AXCT`, `AXBM`, `AXCI`), and the signing certificate `Subject` must match `Identity/@Publisher` in `AppxManifest.xml` under RFC 4514 Distinguished Name rules.

[`crorust-windows`](https://docs.rs/crorust-windows) implements the 64 KiB flushing deflator, generates block maps and MRM `.pri` resource tables, validates DN equivalence, and applies PKCS#7 Authenticode signatures with RFC 3161 timestamps from any host OS.

---

## Linux: FUSE-free AppImages with a static-PIE musl stub

Classic AppImage Type-2 runtimes dynamically link `libfuse.so.2`. On Ubuntu 24.04+, minimal distros, and unprivileged Docker or CI environments without `/dev/fuse`, launching one crashes with `dlopen(): error loading libfuse.so.2`.

[`crorust-linux`](https://docs.rs/crorust-linux) packs the executable and its shared-library closure into Gzip SquashFS v4 via pure-Rust `backhand` (avoiding `lzma` link bloat) and prepends `crorust-runtime-stub` — a static-PIE `ET_DYN` musl launcher built for `x86_64` and `aarch64` with zero dynamic `NEEDED` entries that extracts and runs SquashFS in user space without FUSE. RFC 4880 OpenPGP v4 signatures live inside 16 KiB non-`SHF_ALLOC` `.sha256_sig` and `.sig_key` ELF sections.

---

## Workspace boundaries and keeping the parsers honest

The workspace follows a strict bottom-up DAG of **9 crates** (8 published on [crates.io](https://crates.io/crates/crorust)), documented under [ADR-0004](https://github.com/adi1ahmad/crorust/blob/main/docs/adr/0004-canonical-packagers.md), [ADR-0005](https://github.com/adi1ahmad/crorust/blob/main/docs/adr/0005-shared-security-primitives.md), and [ADR-0010](https://github.com/adi1ahmad/crorust/blob/main/docs/adr/0010-compile-time-purity-and-pipeline-ordering.md). Format crates never depend on each other, never read `std::env`, and never write to stdout or stderr; `crorust` and `crorust-path-policy` enforce `#![forbid(unsafe_code)]`.

- **Path policy (`MIT OR Apache-2.0`):** [`crorust-path-policy`](https://docs.rs/crorust-path-policy) — zero external dependencies, Zip Slip and symlink-hop containment, shared with the AppImage launcher stub.
- **Shared primitives:** [`crorust-common`](https://docs.rs/crorust-common) — page-aligned ZIP writer, 128 KiB streaming SHA-256, CMS / X.509 / RFC 3161 verification, `TrustPolicy`, and Rayon parallel image resizing.
- **Android & Maven:** [`crorust-android`](https://docs.rs/crorust-android) and [`crorust-mvn`](https://docs.rs/crorust-mvn) — replaces `aapt2`, Gradle, `zipalign`, and `apksigner`.
- **Apple & Windows:** [`crorust-apple`](https://docs.rs/crorust-apple) and [`crorust-windows`](https://docs.rs/crorust-windows) — replaces `codesign`, `hdiutil`, `iconutil`, `stapler`, `makeappx`, `signtool`, and `makepri`.
- **Linux & stub:** [`crorust-linux`](https://docs.rs/crorust-linux) and `crorust-runtime-stub` — replaces `appimagetool`, `libfuse.so.2`, and `gpg`.
- **Orchestrator CLI:** [`crorust`](https://docs.rs/crorust/latest/crorust/) — drives LLVM/Cargo with child-process-only env synthesis and manages `~/.cache/crorust/`.

![Diagram of binary container and cryptographic signing formats implemented in pure Rust across Android, Apple, Windows, and Linux.](assets/pure-rust-wire-formats-map.png)

Every packager ships with a matching streaming verifier exposed via `crorust verify`, evaluating artifacts under `IntegrityOnly`, `PinnedFingerprints`, `X509TrustStore`, or `PinnedOpenPgpKeys` and returning a `#[must_use] VerificationReport` ([ADR-0003](https://github.com/adi1ahmad/crorust/blob/main/docs/adr/0003-trust-policy.md)). Twelve in-memory `cargo-fuzz` targets under `fuzz/fuzz_targets/` exercise AXML, ARSC, Mach-O, DMG, MSIX, ELF/SquashFS, CMS/ASN.1, and path containment with bounded amplification caps.

```sh
cargo install crorust
crorust verify app-release.apk --pin-sha256 <HEX> --json
crorust verify app.msix --trust-roots root-ca.pem --json
crorust verify App.AppImage --pgp-key signing-key.asc --json
```

**Limits and licensing:** `crorust` is `v0.0.5` pre-1.0, so CLI flags and `manifest.toml` keys are still settling; running the iOS Simulator still requires macOS; and we have not published speed benchmarks against Gradle or `xbuild` yet (we plan to only after building a reproducible harness). Host crates are `AGPL-3.0-only`, while the embedded Linux launcher (`crorust-runtime-stub` + `crorust-path-policy`) is `MIT OR Apache-2.0` so shipped binaries contain zero AGPL code.

Browse the 9-crate workspace, fuzz targets, and ADRs on [GitHub](https://github.com/adi1ahmad/crorust), published crates on [crates.io](https://crates.io/crates/crorust) and [docs.rs](https://docs.rs/crorust/latest/crorust/), or the platform compatibility matrix at [crorust.com/platforms.html](https://crorust.com/platforms.html).

---

## Continue Reading & Next Steps

- [Cross-Platform Rust Made Easy: One Codebase, Six Targets](https://crorust.com/articles/cross-platform-rust-made-easy.html) — end-to-end walkthrough from `cargo install crorust` to CI workflows and FAQs.
- [Package an Existing Rust App for Desktop, Android, iOS, and Web](https://crorust.com/articles/ship-existing-rust-app-six-platforms.html) — apply these pure-Rust packagers to your existing Cargo workspace.
- [7 Six-Platform Starter Templates](https://crorust.com/templates/) — try the packagers on a working `egui`, Bevy, Slint, GPUI, Iced, or Dioxus project.
