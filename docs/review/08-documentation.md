# 08 — Documentation, Rustdoc, CLI Help & Sync Review

Stage 0 confirmed zero drift across all 17 `docs/` <-> `crates/*/docs/` mirrors (`verify-docs-sync.sh`), zero broken local links or `file://` URLs (`verify-doc-links.py`), valid `.agents/skills/*` (`verify-agent-skills.py`), valid SEO (`verify-seo.py`), and zero schema drift between `ManifestConfig` (`deny_unknown_fields`), `config/merge.rs`, and `templates/minimal/manifest.toml`.

---

### [DOC-01] Contradictory `Z_SYNC_FLUSH` docs/names on MSIX `Z_FULL_FLUSH` and false `RSA-2048 keygen` claim
- **Severity / Status**: `medium` · `confirmed`
- **Location**: [`block_map.rs`](../../crates/crorust-windows/src/package/block_map.rs#L251), [`block_map.rs`](../../crates/crorust-windows/src/package/block_map.rs#L362), [`block_map.rs`](../../crates/crorust-windows/src/package/block_map.rs#L397-L404), [`crates/crorust-common/README.md`](../../crates/crorust-common/README.md#L54) (`AGENTS.md` Invariant 30d, ADR-0008)
- **The Problem**:
  - In `crorust-windows`, `SyncFlushBlockDeflator`, `stream_deflate_blocks_sync_flush`, and `deflate_blocks_sync_flush*` actually use `FlushCompress::Full` (`Z_FULL_FLUSH`, required for independent 64 KiB block inflation), yet lines 362 and 397 explicitly describe them as `Z_SYNC_FLUSH`.
  - `crates/crorust-common/README.md#L54` claims the crate provides `RSA-2048 keygen`, which does not exist anywhere in `crates/crorust-common/src/`.
- **Why It Matters**: Misleads contributors about a critical MSIX wire-format invariant (switching to `Z_SYNC_FLUSH` breaks Windows install with `0x8007000B`) and advertises a nonexistent API feature on crates.io.
- **Suggested Fix**: Fix the doc comments in `block_map.rs` to `Z_FULL_FLUSH` (optionally adding `deflate_blocks_full_flush` aliases and deprecating the old names), and remove `RSA-2048 keygen` from `crorust-common/README.md`.
- **Effort & Risk**: `S` · regression risk `low`

### [DOC-02] `AGENTS.md` factual drift against current workspace state
- **Severity / Status**: `medium` · `confirmed`
- **Location**: [`AGENTS.md`](../../AGENTS.md#L204-L205), [`AGENTS.md`](../../AGENTS.md#L276), [`AGENTS.md`](../../AGENTS.md#L441-L445) (`AGENTS.md` Invariant 32, ADR-0008)
- **The Problem**: (1) Invariant 32 says `16 Crate Mirrors`, contradicting `17` elsewhere in `AGENTS.md` and `scripts/sync-docs.py`. (2) Invariant 36 cites `pub use crate::cli::run as run_cli;` instead of `pub fn run_cli()` in [`crates/crorust/src/lib.rs`](../../crates/crorust/src/lib.rs#L102). (3) §4.4 lists only `test_analyze_ci_log.py` and 3 lockfiles instead of `python3 -m unittest discover -s scripts/tests` and all 9 lockfiles.
- **Why It Matters**: Agents and contributors following `AGENTS.md` checklists run incomplete audit commands or look for wrong symbol shapes.
- **Suggested Fix**: Update the three stale sections in `AGENTS.md` and run `verify-doc-links.py`.
- **Effort & Risk**: `S` · regression risk `low`

### [DOC-03] Stale CLI `--help` text and outdated `v0.0.3`/`v0.0.4` milestone comments
- **Severity / Status**: `medium` · `confirmed`
- **Location**: [`cli.rs`](../../crates/crorust/src/cli.rs#L45), [`cli.rs`](../../crates/crorust/src/cli.rs#L238-L277), [`cli.rs`](../../crates/crorust/src/cli.rs#L350-L352), [`packaging/apple.rs`](../../crates/crorust/src/packaging/apple.rs#L20), [`core/args.rs`](../../crates/crorust/src/core/args.rs#L813), [`blobs.rs`](../../crates/crorust-apple/src/codesign/blobs.rs#L896), [`codesign/bundle.rs`](../../crates/crorust-apple/src/codesign/bundle.rs#L69)
- **The Problem**: `TemplateCommands::{Run, Deploy, Build, Check}` help text still lists only `(minimal or showcase)` instead of all 7 templates (`minimal, showcase, bevy, slint, gpui, iced, dioxus`). `cli.rs:45` labels `--json` as `(used with --dry-run)` even though `crorust build --json` emits `PackagingReport` directly. Several source comments retain stale `v0.0.3`/`v0.0.4` milestone markers.
- **Why It Matters**: Users checking `crorust --help` see incomplete template choices and inaccurate flag descriptions.
- **Suggested Fix**: Update the 5 `cli.rs` doc strings (and re-run `python3 scripts/verify-agent-skills.py` if any subcommand text changes) and clean up stale milestone comments.
- **Effort & Risk**: `S` · regression risk `low`

### [DOC-04] Missing rustdoc across `v0.0.5` LTS public APIs
- **Severity / Status**: `medium` · `confirmed`
- **Location**: [`Cargo.toml`](../../Cargo.toml#L30), [`crates/crorust/src/lib.rs`](../../crates/crorust/src/lib.rs#L2), [`crates/crorust-common/src/lib.rs`](../../crates/crorust-common/src/lib.rs#L3), [`elf_squashfs.rs`](../../crates/crorust-path-policy/src/elf_squashfs.rs#L3-L25), plus 132 undocumented `pub` items in `crorust-apple`, and primary public structs/functions in `crorust-windows`, `crorust-android`, and `crorust-mvn` (`AGENTS.md` ADR-0006)
- **The Problem**: Workspace `missing_docs = "allow"` (plus crate-level `#![allow(missing_docs)]`) hides blank `docs.rs` entries on core `v0.0.5` entry points (`BuildPlan`, `ResolvedProject`, `SessionExecutionContext`, `build`, `Deliverable`, `PackagingReport`, `assemble_darwin_package*`, `DarwinPackageSpec`, `AppBundleDirector`, `assemble_windows_package*`, `AndroidFullPackageSpec`, `RepositoryClient`). Security preconditions are also missing on key helpers (e.g., `evaluate_x509_trust_policy` does not document that callers must enforce `require_publisher_match`).
- **Why It Matters**: A long-term stable `v0.0.5` release needs self-contained `docs.rs` documentation and explicit security contracts on public APIs.
- **Suggested Fix**: Document all default-feature public items across the 8 published crates, document security preconditions on `crorust-path-policy` and `crorust-common::crypto`, and switch `crorust` to `#![cfg_attr(not(feature = "unstable-internals"), warn(missing_docs))]`.
- **Effort & Risk**: `M` · regression risk `low`

### [DOC-05] Architecture doc drift across `docs/crates/*.md`, `README.md`s, and `0.0.4 -> 0.0.5` version bump inventory
- **Severity / Status**: `low` · `confirmed`
- **Location**:
  - [`docs/crates/android.md`](../../docs/crates/android.md#L23-L25), [`docs/crates/android.md`](../../docs/crates/android.md#L88), [`docs/crates/android.md`](../../docs/crates/android.md#L119)
  - [`docs/crates/mvn.md`](../../docs/crates/mvn.md#L25), [`docs/crates/mvn.md`](../../docs/crates/mvn.md#L81)
  - [`docs/crates/apple.md`](../../docs/crates/apple.md#L17-L30), [`docs/crates/apple.md`](../../docs/crates/apple.md#L63-L73), [`docs/crates/apple.md`](../../docs/crates/apple.md#L127-L132)
  - [`docs/crates/windows.md`](../../docs/crates/windows.md#L26-L76)
  - [`docs/crates/linux.md`](../../docs/crates/linux.md#L79-L90)
  - [`docs/crates/crorust-common.md`](../../docs/crates/crorust-common.md#L1-L90)
  - [`crorust-runtime-stub/README.md`](../../crates/crorust-runtime-stub/README.md#L15)
  - Crate READMEs: `crorust-{android,apple,common,linux,mvn,windows}/README.md`, [`docs/overview.md`](../../docs/overview.md#L3), `.agents/skills/*/SKILL.md`
  - (`AGENTS.md` Invariant 32, ADR-0008)
- **The Problem**:
  - `android.md`: misattributes ProtoXML to `axml_encoder.rs`, describes `boundary_align.rs` as calculating offsets (it only verifies), references `SimpleFileOptions::with_alignment`, and omits SHA-512 Merkle hashing.
  - `mvn.md`: depicts `solver::mod.rs` as the CDCL solver (3-line re-export) and overstates `ParallelAarUnpacker` responsibilities.
  - `apple.md`: cites legacy `AppleBundleContainer`, `512x512` icon (now `1024x1024`), omits `PkgInfo`/`CodeResources` and `verify_*` / `DmgOptions` / `assemble_darwin_package_with_options`.
  - `windows.md`: uses `"64KB"` instead of `"64 KiB"`, omits `verify_msix_*`, `TrustPolicy`, `repackage_windows_binaries`, `UnifiedWindowsPackageSpec`, and `Z_FULL_FLUSH` framing.
  - `linux.md`: omits `verify_appimage_authenticity`, `PinnedOpenPgpKeys`, `signing_timestamp`, and `LazyFile`.
  - `crorust-common.md`: covers only 3 of 14 modules (omits `crypto/*`, `tar_archive`, `tree_walk`, `parse_budget`, `lock`, `temp`, `raster_transform`, and `crorust-path-policy`).
  - `crorust-runtime-stub/README.md`: omits `ARGV0` and `--appimage-{version,offset,extract,extract-and-run}`.
  - README snippets and skill metadata hardcode `0.0.4` (update in lockstep when bumping `Cargo.toml` to `0.0.5`).
- **Why It Matters**: Outdated module maps and `0.0.4` examples slow onboarding and break copy-pasted Cargo snippets after `v0.0.5`.
- **Suggested Fix**: Update canonical `docs/crates/*.md` files, run `python3 scripts/sync-docs.py`, refresh `crorust-runtime-stub/README.md`, and bump `0.0.4 -> 0.0.5` snippets only during the actual release cut.
- **Effort & Risk**: `S` · regression risk `low`
