# 05 — Bloat, Dead Code, `deny.toml` & `v0.0.5` Dependency Upgrade Matrix

Every item flagged below was checked against `unstable-internals`, `#[cfg(...)]`, `fuzz/`, all 7 templates, and CLI subcommands before being classified as dead or redundant.

---

### [BLOAT-01] Root cause of all 20 Stage 0 default-feature dead-code errors: mis-gated helpers + dead code
- **Severity / Status**: `high` · `confirmed`
- **Location**:
  - Mis-gated (integration-test-only; used under `unstable-internals`, never in unit tests — should be `#[cfg(feature = "unstable-internals")]`):
    - [`android/mod.rs`](../../crates/crorust/src/android/mod.rs#L13-L14), [`android/abi.rs`](../../crates/crorust/src/android/abi.rs#L120-L145), [`r_generator.rs`](../../crates/crorust/src/android/compiler/r_generator.rs#L408-L602)
    - [`cloudkit.rs`](../../crates/crorust/src/apple_notary/cloudkit.rs#L50), [`scaffold.rs`](../../crates/crorust/src/commands/template/scaffold.rs#L12-L283), [`adb.rs`](../../crates/crorust/src/devices/adb.rs#L549)
    - [`apple_pkg/mod.rs`](../../crates/crorust/src/download/apple_pkg/mod.rs#L206), [`download/env.rs`](../../crates/crorust/src/download/env.rs#L56-L61), [`download/http.rs`](../../crates/crorust/src/download/http.rs#L8)
    - [`packaging_cache.rs`](../../crates/crorust/src/packaging_cache.rs#L254), [`toolchain/mod.rs`](../../crates/crorust/src/toolchain/mod.rs#L27-L37), [`catalog.rs`](../../crates/crorust/src/toolchain/catalog.rs#L621)
  - Genuinely dead code (unused in production; safe to remove or wire in):
    - [`packaging_cache.rs`](../../crates/crorust/src/packaging_cache.rs#L206-L333) (`PackagingRecipe`, `PackagingExecutionResult`, `PackagingCache` — 128 lines, `#[cfg(test)]`-only)
    - [`packaging_cache.rs`](../../crates/crorust/src/packaging_cache.rs#L122) (`PackagingStamp::FILE_NAME` — only referenced by buggy `assemble.rs#L31` and 1 test)
    - [`core/env/mod.rs`](../../crates/crorust/src/core/env/mod.rs#L32-L46), [`core/mod.rs`](../../crates/crorust/src/core/mod.rs#L13-L14), [`lib.rs`](../../crates/crorust/src/lib.rs#L133-L134) (`AndroidSdkRoot`, `AndroidNdkRoot`, `AppleSdkSysroot`, `WindowsSdkDirectory` never constructed)
    - [`download/env.rs`](../../crates/crorust/src/download/env.rs#L106-L141) (`is_nix_store_path`, `format_nixos_tool_error`, `check_nixos_tool_execution_for_distro` — only called by `tests/nixos_integration_tests.rs`, never by production)
    - [`download/http.rs`](../../crates/crorust/src/download/http.rs#L53-L66) (`generate_unique_part_path`)
    - [`toolchain/mod.rs`](../../crates/crorust/src/toolchain/mod.rs#L51-L143) (`ResolvedToolchainSdkPaths` + write-only `sdk_paths` cache)
  - (`AGENTS.md` Invariant 36, ADR-0006)
- **The Problem**: Under default features, `internal_mod!` lowers visibility to `pub(crate)`. When Cargo builds `crorust --lib --tests`, `cfg(test)` is active without `unstable-internals`, so helpers marked `#[cfg(any(test, feature = "unstable-internals"))]` that are only called by `tests/*.rs` trigger 20 dead-code / unused-import errors under `-D warnings`. Alongside them sit ~250 lines of dead abstractions never invoked in production.
- **Why It Matters**: Breaks default-feature `cargo clippy --workspace --all-targets -- -D warnings` (Stage 0 failure #1) and obscures active code ahead of `v0.0.5`.
- **Suggested Fix**: Narrow the 12 integration-test-only gates to `#[cfg(feature = "unstable-internals")]`, delete the dead `PackagingCache`/`PackagingRecipe`, `PackagingStamp::FILE_NAME`, unused `core/env` newtypes, `generate_unique_part_path`, and `ResolvedToolchainSdkPaths`, and decide whether to wire `check_nixos_tool_execution_for_distro` into `ToolResolver` or remove it.
- **Effort & Risk**: `M` · regression risk `low`

### [BLOAT-02] Redundant direct `rasn` & `rasn-pkix` dependencies in `crorust-android` (and decoupling path in `crorust-windows`)
- **Severity / Status**: `medium` · `confirmed`
- **Location**: [`crates/crorust-android/Cargo.toml`](../../crates/crorust-android/Cargo.toml#L30-L31), [`verify.rs`](../../crates/crorust-android/src/package/authenticity/verify.rs#L18), [`lineage.rs`](../../crates/crorust-android/src/package/lineage.rs#L4), [`jar_sign.rs`](../../crates/crorust-android/src/package/jar_sign.rs#L11), [`crates/crorust-windows/Cargo.toml`](../../crates/crorust-windows/Cargo.toml#L30-L42) (`AGENTS.md` ADR-0005)
- **The Problem**: `crorust-android` depends directly on `rasn`/`rasn-pkix` solely to decode `Certificate` (already re-exported by `crorust-common`) and re-encode `subject_public_key_info` to DER. Re-encoding SPKI via `rasn::der::encode` can even produce false negatives on real-world certs with non-canonical DER compared to slicing raw TLV bytes. `crorust-windows` similarly uses `rasn`/`rasn-pkix` only for 4 SPC structs, leaf `Certificate` decode, and `format_windows_x500_dn`.
- **Why It Matters**: Ties both Tier-2 crates directly to `rasn 0.30` (the sole source of unmaintained `chrono 0.4.46` in `Cargo.lock`) and duplicates X.509 plumbing outside `crorust-common`.
- **Suggested Fix**: Expose `decode_x509_certificate` and raw-TLV `extract_x509_spki_der` from `crorust-common` and drop `rasn`/`rasn-pkix` from `crorust-android/Cargo.toml`. In `crorust-windows`, hide `rasn_pkix::Name` behind a DER/RDN API (`ARCH-10`) so future migration off `rasn` is non-breaking.
- **Effort & Risk**: `S`–`M` · regression risk `low`

### [BLOAT-03] Unused `zeroize/derive` feature, `crorust-windows` `byteorder`/`image`, and `crorust-linux` non-dev `elf`
- **Severity / Status**: `low` · `confirmed`
- **Location**: [`Cargo.toml`](../../Cargo.toml#L96), [`crates/crorust-windows/Cargo.toml`](../../crates/crorust-windows/Cargo.toml#L30-L42), [`msix_container.rs`](../../crates/crorust-windows/src/package/msix_container.rs#L1014-L1020), [`crates/crorust-linux/Cargo.toml`](../../crates/crorust-linux/Cargo.toml#L27), [`crates/crorust-linux/src/lib.rs`](../../crates/crorust-linux/src/lib.rs#L219)
- **The Problem**:
  - Workspace `zeroize = { version = "1.8", features = ["derive", "serde"] }` enables `derive` (`zeroize_derive` proc-macro), yet `rg` across `crates/` finds zero `#[derive(Zeroize)]` usages — only `Zeroizing<T>` is used. *(Keep `"serde"` because `Zeroizing<String>` is serialized/deserialized in `apple_notary/{jwt,s3}.rs`.)*
  - `crorust-windows` uses `byteorder` only for LE integer reads/writes (`from_le_bytes`/`to_le_bytes` are in std) and `image` only for `FilterType::Lanczos3` plus a 7-line `synthesize_transparent_png`.
  - `crorust-linux` enables `crorust-common/elf` in non-dev `[dependencies]`, though `elf_resolver` is only called inside `#[cfg(test)]` at `lib.rs#L219`.
- **Why It Matters**: Compiles unnecessary proc-macro and library code in production builds.
- **Suggested Fix**: Remove `"derive"` from `zeroize` in root `Cargo.toml` (verify `"serde"` remains); drop `byteorder` and move `synthesize_transparent_png` to `crorust-common::imaging` to drop direct `image` in `crorust-windows`; move `crorust-common/elf` to `[dev-dependencies]` in `crorust-linux`.
- **Effort & Risk**: `S` · regression risk `low`

### [BLOAT-04] Stale `deny.toml` license allowances and unnecessary duplicate skips
- **Severity / Status**: `low` · `confirmed`
- **Location**: [`deny.toml`](../../deny.toml#L23-L27), [`deny.toml`](../../deny.toml#L36-L38)
- **The Problem**: Stage 0 `cargo deny check` reports 5 warnings: unmatched licenses `OpenSSL`, `Unicode-DFS-2016`, `bzip2-1.0.6`, and single-version skips `itertools`, `quick-error`.
- **Why It Matters**: Standing warnings mask newly introduced license or ban regressions in CI.
- **Suggested Fix**: Remove the 5 obsolete entries after finishing `v0.0.5` dependency upgrades so `deny.toml` reflects the final lockfiles cleanly.
- **Effort & Risk**: `S` · regression risk `low`

### [BLOAT-05] Minor unused Tier-2 wrappers, duplicate constants, and test-only visibility
- **Severity / Status**: `low` · `confirmed`
- **Location**: [`manifest/mod.rs`](../../crates/crorust-android/src/manifest/mod.rs#L22-L33), [`aab/sign.rs`](../../crates/crorust-android/src/aab/sign.rs#L13-L58), [`staple.rs`](../../crates/crorust-apple/src/codesign/staple.rs#L21-L22), [`dmg/mod.rs`](../../crates/crorust-apple/src/dmg/mod.rs#L22), [`udif.rs`](../../crates/crorust-apple/src/dmg/udif.rs#L471-L474)
- **The Problem**: `encode_xml_document_to_axml` has zero callers; `synthesize_binary_manifest` is used in only 1 test; `generate_jar_signature` in `aab/sign.rs` is unused by `Aab::finish` and re-implements streaming SHA-256; `staple.rs` duplicates `MAX_DMG_SUPERBLOB_SIZE` from `dmg/mod.rs`; `udif::create_udzo_hfsx_dmg` is `#[cfg(test)] pub`.
- **Why It Matters**: Small dead-surface noise across Tier-2 crates.
- **Suggested Fix**: Remove or deprecate unused wrappers, delegate `aab/sign.rs` hashing to `crorust_common::hash_file_streaming`, share `pub(crate) const MAX_DMG_SUPERBLOB_SIZE`, and narrow `create_udzo_hfsx_dmg` to `pub(crate)`.
- **Effort & Risk**: `S` · regression risk `low`

---

### [BLOAT-06] `v0.0.5` Dependency Upgrade & Supply-Chain Modernization Matrix
- **Severity / Status**: `medium` · `confirmed`
- **Location**: [`Cargo.toml`](../../Cargo.toml#L46-L98), [`Cargo.lock`](../../Cargo.lock), [`fuzz/Cargo.lock`](../../fuzz/Cargo.lock), [`templates/iced/Cargo.lock`](../../templates/iced/Cargo.lock), [`templates/dioxus/Cargo.lock`](../../templates/dioxus/Cargo.lock)
- **The Problem**: Several workspace dependencies are behind current stable releases — most notably `indicatif 0.17` (pulling unmaintained `number_prefix 0.4.0`), `plist 1.3.1` (from 2022, parsing untrusted Apple plists), `quick-xml 0.42`, `flate2 1.1`, and `zeroize 1.8`. Meanwhile `templates/iced` and `templates/dioxus` carry denied RustSec unsound advisories.
- **Why It Matters**: `v0.0.5` is a long-term stable milestone; refreshing low-risk deps and eliminating avoidable advisories now reduces security exposure and maintenance churn across the `0.0.5.x` branch.

#### Workspace Direct Dependency Upgrade Table (verified against crates.io API)

| Crate | Current | Latest Stable | Recommendation for `v0.0.5` | Notes / Risk |
| :--- | :--- | :--- | :--- | :--- |
| `indicatif` | `0.17` | `0.18.6` | **Upgrade** | Eliminates unmaintained `number_prefix 0.4.0` (`RUSTSEC-2025-0119`) from `Cargo.lock` and `fuzz/Cargo.lock`. |
| `console` | `0.15` | `0.16.8` | **Upgrade** | Pair with `indicatif 0.18.6`; minor API check. |
| `plist` | `1.3.1` | `1.11.1` | **Upgrade (High priority)** | Fixes 4 years of `bplist00`/XML parser bugs on untrusted Apple plists (`SEC-12`). |
| `flate2` | `1.1` | `1.2.0` | **Upgrade** | Pure-Rust `zlib-rs` backend; low risk. |
| `zeroize` | `1.8` | `1.9.2` | **Upgrade** | Drop unused `"derive"` feature (`BLOAT-03`); verify `"serde"` remains. |
| `zip` | `9.0` | `9.10.1` | **Upgrade (lockfile)** | Already resolves `9.10.1`; verify alignment/`DateTime` tests. |
| `quick-xml` | `0.42` | `0.43.0` | **Upgrade** | Check `normalized_value` / `xml10_content()` compat across Android/Windows/Maven. |
| `tracing-log` | `0.1` | `0.2.0` | **Upgrade** | Small surface in `crorust`. |
| `walkdir` | `2` | `3.1.1` | **Evaluate** | Major bump used in `boundary_archive.rs` & `crorust-linux`; verify MSRV `1.90` & API. |
| `brotli` | `7.0` | `9.1.6` | **Evaluate** | Moderate bump; Web asset compression only. |
| `cargo_metadata` | `0.18` | `0.23.1` | **Evaluate** | Dev-dependency (`Utf8PathBuf` / enum updates). |
| `criterion` | `0.5` | `0.8.2` | **Evaluate** | Dev-dependency bench harness update. |
| `backhand` | `0.25` | `0.25.5` | **Keep `>= 0.25` Gzip-only** | Non-negotiable Invariant 18 (`default-features = false, features = ["gzip"]`). |
| `pubgrub` | `0.2.1` | `0.4.0` | **Decision needed** | Breaking API rewrite (`Version`, `Ranges`, `DependencyProvider`). Either hide behind `crorust-mvn` types now or execute full `0.4.0` port pre-`0.0.5` (`ARCH-10`). |
| `rasn` / `rasn-cms` / `rasn-pkix` | `0.30` | `0.30.0` | **Track upstream** | Sole source of unconditional `chrono 0.4.46` (`RUSTSEC-2026-0543`); decoupling `crorust-android`/`windows` (`BLOAT-02`, `ARCH-10`) prepares for post-`0.0.5` migration to RustCrypto (`der`/`x509-cert`/`cms`). |
| Patch/minor (`anyhow`, `base64`, `byteorder`, `clap*`, `dunce`, `fd-lock`, `glob`, `hex`, `image`, `libc`, `proptest`, `rayon`, `reqwest`, `rustls`, `serde*`, `sha1`/`sha2`, `shlex`, `tar`, `tempfile`, `toml`, `tracing*`, `unicode-normalization`, `which`, `zstd`) | Current | Up-to-date | **`cargo update`** | 15 compatible lockfile bumps ready (`bitflags`, `hyper-util`, `plist`, `proc-macro2`, `pxfm`, `reqwest`, `syn`, `thiserror`, `tokio`, `tower-http`, etc.). |

#### 7 Template Lockfiles (`templates/*/Cargo.lock`)
- **`templates/iced/Cargo.lock` (`iced 0.14`):** `RUSTSEC-2026-0253` (`lru 0.16.4`, pulled via `cryoglyph 0.1.0`) requires **`>= 0.18.2`** (breaking upstream major — **cannot** be fixed by a simple `0.16.5` patch). Keep scoped `--ignore` unless `iced`/`cryoglyph` ships an update before `0.0.5` freeze.
- **`templates/dioxus/Cargo.lock` (`dioxus 0.7.10`):** 3 denied unsound advisories (`RUSTSEC-2024-0429` `glib 0.18.5`, `RUSTSEC-2026-0097` `rand 0.7.3` via `phf_generator 0.8.0`, `RUSTSEC-2026-0717` `tao 0.34.8`) are upstream-pinned in `dioxus-desktop` 0.7.x. Keep scoped `--ignore` unless a newer `dioxus` release drops them.
- **`templates/{bevy,gpui,slint,minimal,crorust.ruxt}/Cargo.lock`:** Clean of denied unsound/yanked advisories; only transitive unmaintained warnings (`ttf-parser`, `zbus_names`/`zvariant`). Note: `templates/{crorust.ruxt,gpui}/rust-toolchain.toml` must stay lockstepped with `RUST_NIGHTLY` in `.github/workflows/{ci,nightly-matrix}.yml`.

- **Effort & Risk**: `M` · regression risk `medium`
