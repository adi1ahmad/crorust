# 04 — Code Quality, Cross-Host Portability & Maintainability

---

### [QUAL-01] Bare-filename `output_path` fails with `ENOENT` in Windows packager
- **Severity / Status**: `high` · `confirmed`
- **Location**: [`msix_packager.rs`](../../crates/crorust-windows/src/package/msix_packager.rs#L89-L96), [`msix_container.rs`](../../crates/crorust-windows/src/package/msix_container.rs#L604) (`AGENTS.md` Invariant 2)
- **The Problem**: `Path::new("app.msix").parent()` returns `Some(Path::new(""))`, not `None`. Calling `std::fs::create_dir_all(Path::new(""))` fails unconditionally with `NotFound` (`"No such file or directory"`). `WindowsPackageContainer::new_with_algorithm` filters empty parents, but `assemble_windows_package_unified` and `repackage_binaries_with_tsa` forgot to.
- **Why It Matters**: Any CLI or library call passing a bare relative output filename like `"out.msix"` fails immediately before creating the package.
- **Suggested Fix**: Add `.filter(|p| !p.as_os_str().is_empty())` before `create_dir_all` in both locations.
- **Effort & Risk**: `S` · regression risk `low`

### [QUAL-02] UTF-8 char-boundary panic in `MrmPriPackageBuilder::add_asset_scale_variants`
- **Severity / Status**: `high` · `confirmed`
- **Location**: [`mrm/archive.rs`](../../crates/crorust-windows/src/mrm/archive.rs#L737-L738) (`AGENTS.md` Invariants 2, 38)
- **The Problem**: `trimmed.len() > 6 && trimmed[..6].eq_ignore_ascii_case("Files/")` slices at byte offset `6` without checking UTF-8 char boundaries. Any non-ASCII scope string longer than 6 bytes where byte 6 lands inside a multibyte character panics at runtime.
- **Why It Matters**: Unrecoverable panic in library code on internationalized asset folder names.
- **Suggested Fix**: Replace with `trimmed.get(..6).is_some_and(|p| p.eq_ignore_ascii_case("Files/"))`.
- **Effort & Risk**: `S` · regression risk `low`

### [QUAL-03] Missing Unicode NFD/NFC normalization in `CodeResources` and Windows drive-casing / non-UTF-8 asymmetry in `normalize_for_containment`
- **Severity / Status**: `medium` · `confirmed`
- **Location**: [`resources.rs`](../../crates/crorust-apple/src/codesign/resources.rs#L112-L116), [`codesign/bundle.rs`](../../crates/crorust-apple/src/codesign/bundle.rs#L1037-L1063), [`crorust-path-policy/src/lib.rs`](../../crates/crorust-path-policy/src/lib.rs#L142-L159) (`AGENTS.md` Invariant 2, ADR-0009)
- **The Problem**:
  - `crorust-apple` normalizes Unicode to TN1150 NFD inside `hfsplus.rs`, but neither `build_code_resources_xml` nor `verify_bundle_inner` normalizes NFC vs NFD (or detects NFD-colliding siblings), and both use `.to_string_lossy()`. A bundle with `Café.png` signed on Linux (NFC) gets rewritten to NFD on macOS/HFSX, breaking `CodeResources` key lookups.
  - `normalize_for_containment` in `crorust-path-policy` calls `path.to_str()`, so on Windows a non-UTF-8 path with an unpaired surrogate does *not* have `\\?\` stripped, and `Path::starts_with` compares Windows drive-letter casing (`C:` vs `c:`) case-sensitively.
- **Why It Matters**: Cross-host Apple bundle verification failures on non-ASCII resources and spurious containment rejections on Windows hosts with drive-letter casing or unpaired-surrogate path differences.
- **Suggested Fix**: Reject non-UTF-8 paths and detect NFD collisions in `CodeResources` with consistent normalization lookup on verify. In `crorust-path-policy`, strip `\\?\` / `\\?\UNC\` via `encode_wide()` on `#[cfg(windows)]` and fold ASCII drive-letter casing on `Component::Prefix` during `is_path_contained` (note: rebuild `runtime-{x86_64,aarch64}` if `crorust-path-policy` changes).
- **Effort & Risk**: `M` · regression risk `low`

### [QUAL-04] Double-escaping bug in `DesktopEntrySpec::serialize_to_string` breaks quoted `Exec=` lines
- **Severity / Status**: `medium` · `confirmed`
- **Location**: [`appimage/mod.rs`](../../crates/crorust-linux/src/appimage/mod.rs#L182-L265), [`appimage/mod.rs`](../../crates/crorust-linux/src/appimage/mod.rs#L1123) (`AGENTS.md` Invariant 1)
- **The Problem**: `DesktopEntrySpec::for_app` escapes `name` via `escape_desktop_exec_token(name)` (producing `\"`, `\\`, `\n`), and `serialize_to_string` passes the result through `escape_desktop_string` a second time. For an identifier containing `"`, `\"` becomes `\\"`, which terminates the quoted `Exec=` token prematurely per the Freedesktop Desktop Entry spec. The existing test at line 1123 asserts the double-escaped `\\\\n`.
- **Why It Matters**: Produces malformed `.desktop` files whenever a public caller passes quotes, backslashes, or escaped characters to `DesktopEntrySpec::for_app`.
- **Suggested Fix**: Apply Freedesktop Exec-level quoting and Desktop-Entry string escaping deliberately once in `serialize_to_string` (keeping raw/logical tokens separate) and update the test at line 1123.
- **Effort & Risk**: `S` · regression risk `low`

### [QUAL-05] Apple incremental rebuild and Windows `Versions/Current` copy-fallback violate Prune-On-Sync
- **Severity / Status**: `medium` · `confirmed`
- **Location**: [`bundle/pipeline.rs`](../../crates/crorust-apple/src/bundle/pipeline.rs#L113-L135), [`director.rs`](../../crates/crorust-apple/src/bundle/director.rs#L295-L317), [`codesign/bundle.rs`](../../crates/crorust-apple/src/codesign/bundle.rs#L319-L428) (`AGENTS.md` Invariants 7, 45)
- **The Problem**: (1) When `opts.incremental_reuse` is true, `pipeline.rs` skips `attach_application_icon` whenever `bundle.has_existing_icon()` is true — even if the source icon changed — and never prunes removed frameworks/resources. (2) On Unix, `add_framework_or_dylib` sets `0o755` only on single `.dylib` files, not on Mach-O binaries inside copied `.framework` trees. (3) During Windows `Versions/Current` copy-fallback mirroring, `sign_bundle_inner` copies updated files without pruning stale extra files, causing subsequent incremental re-signs to fail `verify_framework_current_dir_matches_sealed`.
- **Why It Matters**: Incremental macOS/iOS builds ship stale icons or deleted frameworks, copied frameworks can lose executable bits on Unix, and repeated Windows builds fail self-verification.
- **Suggested Fix**: Let `RasterResizer` govern icon freshness, chmod Mach-Os inside copied frameworks on Unix, prune stale files during Windows `Versions/Current` mirroring, and track/prune staged frameworks on incremental reuse.
- **Effort & Risk**: `M` · regression risk `medium`

### [QUAL-06] MSIX XML/casing/MIME/percent-encoding/multi-app gaps and Android `repackage_libs` validation gap
- **Severity / Status**: `medium` · `confirmed`
- **Location**:
  - Windows: [`authenticode.rs`](../../crates/crorust-windows/src/security/authenticode.rs#L606-L609), [`msix_container.rs`](../../crates/crorust-windows/src/package/msix_container.rs#L665-L754), [`manifest.rs`](../../crates/crorust-windows/src/package/manifest.rs#L101-L105), [`opc.rs`](../../crates/crorust-windows/src/package/opc.rs#L58-L80), [`opc.rs`](../../crates/crorust-windows/src/package/opc.rs#L122-L132), [`opc.rs`](../../crates/crorust-windows/src/package/opc.rs#L225)
  - Android: [`apk_container.rs`](../../crates/crorust-android/src/package/apk_container.rs#L578-L595)
  - (`AGENTS.md` Invariants 1, 2, 39)
- **The Problem**:
  - `verify_zip_metadata_parts` and `repackage_binaries_with_tsa` do not strip a leading UTF-8 BOM from `[Content_Types].xml` (unlike `MsixBlockMapDescriptor::from_xml`, breaking interop with `MakeAppx.exe` output).
  - `repackage_binaries_with_tsa` matches `CodeIntegrity.cat` case-insensitively but writes input casing, while the verifier calls `zip.by_name("AppxMetadata/CodeIntegrity.cat")` case-sensitively.
  - `guess_opc_content_type` maps `.cat` to `application/octet-stream` instead of `application/vnd.ms-pkiseccat`; `encode_opc_part_name` treats `%XX` in raw filesystem names as already percent-encoded; `normalize_for_target` backfills `executable` only on the first `<Application>`.
  - `repackage_libs_with_options` (`crorust-android`) omits `validate_single_path_segment` and duplicate `(abi, filename)` checks, allowing duplicate ZIP entries that immediately fail `verify_apk_signature`.
- **Why It Matters**: Interop failures against real `MakeAppx.exe` packages, broken roundtrips on non-canonical casing, and unverifiable APKs on duplicate `.so` basenames.
- **Suggested Fix**: Add `OpcContentTypesManifest::from_xml` stripping `\xEF\xBB\xBF`; canonicalize `CODE_INTEGRITY_PART` / `PACKAGE_MANIFEST_PART` names in `repackage_binaries_with_tsa`; fix `.cat` MIME, percent-encoding, and multi-`<Application>` backfill; add segment validation and `BTreeSet` deduplication in `repackage_libs_with_options`.
- **Effort & Risk**: `S` · regression risk `low`

### [QUAL-07] `commands/i/provision.rs` ignores `rustup` exit status; CLI flag typos and misleading host warning
- **Severity / Status**: `medium` · `confirmed`
- **Location**: [`provision.rs`](../../crates/crorust/src/commands/i/provision.rs#L212-L279), [`packaging/apple.rs`](../../crates/crorust/src/packaging/apple.rs#L254), [`core/args.rs`](../../crates/crorust/src/core/args.rs#L250), [`core/args.rs`](../../crates/crorust/src/core/args.rs#L554), [`sysroot.rs`](../../crates/crorust/src/cargo/sysroot.rs#L395-L399) (`AGENTS.md` Invariants 3, 19, 37)
- **The Problem**: `provision.rs` calls raw `Command::new("rustup")` (bypassing `create_platform_command`) and parses stdout without checking `output.status.success()`, so a broken `rust-toolchain.toml` looks like zero installed targets. In user-facing errors, `packaging/apple.rs:254` tells users to pass `--apple-api-key` (real flag is `--api-key`), `core/args.rs:554` says `(-a/--arc)` (real flag is `-a/--arch`), and `sysroot.rs:395-399` claims `"on a non-Linux host"` whenever `allow_host_discovery == false` even on Linux.
- **Why It Matters**: Users hitting toolchain errors get misleading flags and trigger unnecessary `rustup target add` runs.
- **Suggested Fix**: Route `rustup` through `create_platform_command` and bail with stderr on non-zero exit; fix the two flag typos and condition the sysroot diagnostic on `cfg!(target_os = "linux")`.
- **Effort & Risk**: `S` · regression risk `low`

### [QUAL-08] Manual `.part` cleanup, fixed `staged_assets` dir, and non-atomic `CodeResources` write
- **Severity / Status**: `medium` · `confirmed`
- **Location**: [`download/http.rs`](../../crates/crorust/src/download/http.rs#L279-L338), [`packaging_cache.rs`](../../crates/crorust/src/packaging_cache.rs#L158-L163), [`assemble.rs`](../../crates/crorust/src/packaging/android/assemble.rs#L197-L201), [`codesign/bundle.rs`](../../crates/crorust-apple/src/codesign/bundle.rs#L302) (`AGENTS.md` Invariant 40)
- **The Problem**: `download/http.rs` and `packaging_cache.rs` manually delete temp files on selected error branches instead of using `TempPathGuard` (leaking orphans on `?` or panic). `assemble.rs` uses a fixed `staged_assets` directory name instead of `unique_temp_path`. `sign_bundle_inner` writes `_CodeSignature/CodeResources` via `std::fs::write` rather than atomic temp replacement.
- **Why It Matters**: Concurrent builds can collide on `staged_assets`, and crashes mid-sign leave half-written `CodeResources` files.
- **Suggested Fix**: Wrap temp files in `TempPathGuard`, allocate `staged_assets` via `unique_temp_path`, and write `CodeResources` via `unique_temp_path` + `atomic_replace_file`.
- **Effort & Risk**: `S` · regression risk `low`

### [QUAL-09] `runtime-stub` BSD `errno_ptr`/PID-reuse window and `8b9fed5` `env_builder`/`sysroot` gaps
- **Severity / Status**: `low` · `confirmed`
- **Location**: [`crorust-runtime-stub/src/main.rs`](../../crates/crorust-runtime-stub/src/main.rs#L22-L30), [`crorust-runtime-stub/src/main.rs`](../../crates/crorust-runtime-stub/src/main.rs#L60-L72), [`crorust-runtime-stub/src/main.rs`](../../crates/crorust-runtime-stub/src/main.rs#L279-L282), [`env_builder.rs`](../../crates/crorust/src/cargo/env_builder.rs#L159-L175), [`sysroot.rs`](../../crates/crorust/src/cargo/sysroot.rs#L409-L459) (`AGENTS.md` Invariant 2)
- **The Problem**:
  - `runtime-stub`'s `signals::errno_ptr` defines `#[cfg(...)]` arms only for `linux`/`android`/`macos`/`ios`/`freebsd`, breaking compilation on OpenBSD/NetBSD. Between `child.wait()` reaping the child and `signals::clear_child_pid()`, a signal handler could theoretically signal a recycled PID.
  - In `env_builder.rs`, missing `llvm-ar` fails fast while missing `CLANG`/`CLANG_CXX` silently falls back to bare `"clang"`/`"clang++"`. In `sysroot.rs` (from `8b9fed5`), `resolve_musl_sysroot_root` only scans 1 directory level deep for `<arch>-buildroot-linux-musl/sysroot`, missing archives wrapped in an extra top-level folder.
- **Why It Matters**: Cleaner error diagnostics on fresh machines, support for extra wrapper dirs in Bootlin musl tarballs, and tighter signal safety in `runtime-stub`.
- **Suggested Fix**: Block `SIGINT`/`SIGTERM`/`SIGHUP` via `sigprocmask` around `waitpid` + `clear_child_pid()` and add BSD fallback for `errno_ptr`; emit a structured warning or fail fast on `CLANG` fallback; scan up to depth 2 in `resolve_musl_sysroot_root`.
- **Effort & Risk**: `S` · regression risk `low`

### [QUAL-10] Missing `anyhow::Context`, Android alignment heuristic, and mega-file/mega-function inventory
- **Severity / Status**: `low` · `confirmed`
- **Location**:
  - Missing `.context(...)`: [`authenticode.rs`](../../crates/crorust-windows/src/security/authenticode.rs#L505), [`authenticode.rs`](../../crates/crorust-windows/src/security/authenticode.rs#L1234), [`authenticode.rs`](../../crates/crorust-windows/src/security/authenticode.rs#L1264), [`msix_container.rs`](../../crates/crorust-windows/src/package/msix_container.rs#L142), [`msix_container.rs`](../../crates/crorust-windows/src/package/msix_container.rs#L611), [`director.rs`](../../crates/crorust-apple/src/bundle/director.rs#L198-L397), [`codesign/bundle.rs`](../../crates/crorust-apple/src/codesign/bundle.rs#L169-L302)
  - Android stored-entry alignment heuristic & raw-copy cap: [`jar_sign.rs`](../../crates/crorust-android/src/package/jar_sign.rs#L365-L397), [`apk_container.rs`](../../crates/crorust-android/src/package/apk_container.rs#L501-L575)
  - Mega-files & mega-functions: `openpgp.rs` (3,441 LOC), `authenticode.rs` (2,677 LOC), `manifest_dom.rs` (2,624 LOC), `merger.rs` (2,548 LOC), `boundary_archive.rs` (2,365 LOC), `macho.rs` (2,203 LOC), `cms.rs` (1,892 LOC), `verify.rs` (1,845 LOC), `trust.rs` (1,738 LOC), `hfsplus.rs` (1,640 LOC), `jar_sign.rs` (1,597 LOC), `identity_keypair.rs` (1,533 LOC); functions `compile_resources_with_framework` (702 LOC), `resolve_effective_pom_inner` (646 LOC), `verify_bundle_inner` (607 LOC), `yaa.rs` (454 LOC), `build_hfsx_volume_to_tempfile` (443 LOC), `MrmPriPackage::read` (438 LOC), `sign_bundle_inner` (384 LOC), `cpio.rs` (349 LOC), `resolve_detailed_with_warnings` (347 LOC), `xar_pbzx.rs` (335 LOC), `commands/i/mod.rs` (315 LOC)
  - (`AGENTS.md` Invariants 3, 4)
- **The Problem**: Bare `?` on `File::open` / `create_dir_all` omits the failing path. Android rewriters infer 16 KiB alignment whenever `data_start % 16384 == 0` (over-padding arbitrary small stored assets) and charge `declared_size` rather than `compressed_size.max(declared_size)`. Eleven multi-thousand-line files and 300–700 LOC functions concentrate bug density (including `PERF-03`, `PERF-05`, `SEC-01`, `SEC-06`, and `SMELL-03`).
- **Why It Matters**: Poor failure diagnostics and high maintenance friction over the `v0.0.5` LTS lifecycle.
- **Suggested Fix**: Attach `.with_context(...)` to all bare I/O calls, align Android entries by type (`lib/*.so` -> 16384, others -> 4) while charging `compressed_size.max(declared_size)`, and opportunistically decompose the top mega-files into cohesive submodules during Phase 4 (preserving all public re-exports).
- **Effort & Risk**: `M` · regression risk `low`
