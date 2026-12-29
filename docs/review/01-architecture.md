# 01 — Architecture, DAG, ADRs & Public API Review

The 9-crate bottom-up dependency DAG is verified clean across every `crates/*/Cargo.toml`: `crorust-path-policy` has zero external dependencies, `crorust-common` depends only on `crorust-path-policy`, format crates depend only on `crorust-common` (with `default-features = false`) and `crorust-path-policy`, and only `crorust` pulls all format crates together.

### ADR `0001`–`0011` Compliance Summary

| ADR | Status | Notes / Findings |
| :--- | :---: | :--- |
| ADR-0001 (`ResolvedProject` -> `BuildPlan`) | Partial | [`ARCH-02`](#arch-02-crorust-build--p-ios-without--a-on-x86_64-resolves-x64--device-and-planrs-misclassifies-x86_64-simulator) misclassifies `x86_64` iOS simulator SDKs in `BuildPlan`. |
| ADR-0002 (`Deliverable` & `BuildWarning`) | Partial | [`ARCH-08`](#arch-08-assemble_linux_package_with_options-deletes-returned-appdir-when-appdir_only-is-true-and-appdir_root-is-none), [`ARCH-13`](#arch-13-orchestrator-stamp-multi-arch-warning-and-workspace-incremental-gaps) (`LinuxPackager` drops multi-arch warnings). |
| ADR-0003 (`TrustPolicy` & `VerificationReport`) | Partial | See [`SEC-10`](./07-security.md), [`SEC-11`](./07-security.md), [`SEC-12`](./07-security.md), [`SEC-14`](./07-security.md). |
| ADR-0004 (Canonical Packagers) | Partial | [`ARCH-05`](#arch-05-aabadd_resources_with_framework-silently-drops-framework_table-on-manifest-re-encode), [`ARCH-06`](#arch-06-windowspackagecontainer-mis-packages-appxmetadatacodeintegritycat), [`ARCH-12`](#arch-12-apk-vs-aab-dex-entry-naming-inconsistency-and-ignored-file_len), [`ARCH-14`](#arch-14-missing-universal-mach-o-lipo-write-only-sdk_paths-windows-unsafe-scope-and-experimental-mrm-status). |
| ADR-0005 (Shared Security Primitives) | Partial | See [`SEC-03`](./07-security.md), [`SEC-04`](./07-security.md), [`SEC-05`](./07-security.md), [`SMELL-04`](./02-ai-code-smells.md), [`BLOAT-02`](./05-bloat.md). |
| ADR-0006 (`unstable-internals` Public API Boundary) | **Fail** | [`ARCH-09`](#arch-09-wave2_remediation_tests-breaks-default-feature---all-targets-builds), [`ARCH-10`](#arch-10-v005-lts-public-api-semver-hazards-leaked-third-party-types-and-non-exhaustive-structs), [`ARCH-11`](#arch-11-broken-feature-flag-matrix-in-crorust-common). |
| ADR-0007 (Child-Process-Only Cargo `[env]`) | Pass | Zero `std::env::set_var`/`remove_var` in `crates/*/src/**`. |
| ADR-0008 (Canonical `docs/` Source of Truth) | Partial | All 17 mirrors match; factual drift tracked in [`08-documentation.md`](./08-documentation.md). |
| ADR-0009 (Type-Safe Containment) | Partial | Bypassed in `ResourceTreeIr::visit_res_dir` and `extract_bundle_identifier_from_package` ([`SEC-05`](./07-security.md)). |
| ADR-0010 (Compile-Time Purity & Pipeline Ordering) | Partial | [`ARCH-07`](#arch-07-staple_ticket_to_app-and-extract_cdhash_20_hex-only-inspect-primary-slice), [`ARCH-13`](#arch-13-orchestrator-stamp-multi-arch-warning-and-workspace-incremental-gaps), [`ARCH-14`](#arch-14-missing-universal-mach-o-lipo-write-only-sdk_paths-windows-unsafe-scope-and-experimental-mrm-status). |
| ADR-0011 (Resilient Shared-VM CI & Complete Coverage) | Partial | [`TEST-01`](./06-tests.md), [`TEST-07`](./06-tests.md). |

---

### [ARCH-01] Cross-architecture host library contamination in `elf_resolver` (`DT_RPATH`/`DT_RUNPATH`)
- **Severity / Status**: `high` · `confirmed`
- **Location**: [`elf_resolver.rs`](../../crates/crorust-common/src/elf_resolver.rs#L30-L55), [`elf_resolver.rs`](../../crates/crorust-common/src/elf_resolver.rs#L115-L154), [`elf_resolver.rs`](../../crates/crorust-common/src/elf_resolver.rs#L620-L638) (`AGENTS.md` Invariant 9)
- **The Problem**: Dynamic ELF binaries can embed `DT_RPATH`/`DT_RUNPATH` entries pointing to absolute host directories (`/usr/lib`, `/lib/x86_64-linux-gnu`) or relative paths (`.`, `../lib`). Because `expand_origin_search_paths` prepends these paths ahead of caller-supplied `search_directories` and `locate_shared_object` never checks the ELF header (`EI_CLASS`, `EI_DATA`, `e_machine`) of candidate `.so` files, cross-host dependency tracing picks up whatever matching filename sits in the host directory.
- **Why It Matters**: Packaging an `aarch64` Linux binary on an `x86_64` Linux host (or a musl binary on a glibc host) can silently bundle wrong-architecture host `.so` libraries into the AppImage, causing immediate dynamic-loader failure on target machines.
- **Suggested Fix**: Record `(EI_CLASS, EI_DATA, e_machine)` from `target_binary` and require every resolved `.so` in `locate_shared_object` / `trace_dynamic_dependencies_inner` to match. Reject relative `DT_RPATH`/`DT_RUNPATH` entries that do not anchor on `$ORIGIN`, and place `origin_dirs` after explicit sysroot `search_directories` (or gate absolute RPATHs behind sysroot containment).
- **Effort & Risk**: `S` · regression risk `low`

### [ARCH-02] `crorust build -p ios` without `-a` on x86_64 resolves `X64 + Device`, and `plan.rs` misclassifies `x86_64` simulator
- **Severity / Status**: `high` · `confirmed`
- **Location**: [`args.rs`](../../crates/crorust/src/core/args.rs#L608-L633), [`args.rs`](../../crates/crorust/src/core/args.rs#L693-L703), [`plan.rs`](../../crates/crorust/src/core/plan.rs#L95-L110) (`AGENTS.md` Invariant 9, ADR-0001)
- **The Problem**: When a user omits `-a`, `resolve_target_architectures` defaults to `[TargetArch::X64]` on x86_64 hosts. Immediately afterward, `resolve_apple_environment` inspects the raw CLI vector `self.arch` (which is empty) instead of the resolved architectures, so it returns `AppleTargetEnv::Device`. No physical `x86_64` iOS device exists, so this selects `iPhoneOS.sdk`, `-miphoneos-version-min`, and `--target=x86_64-apple-ios`. Separately, `required_sdks_for_target` checks `t.contains("sim")` on `rust_target_triple()`, which misses `"x86_64-apple-ios"` (no `"sim"` substring) and requests `ios-sdk` instead of `ios-simulator-sdk`.
- **Why It Matters**: Default `crorust build -p ios` fails on Linux and Windows x86_64 hosts, and `--dry-run --json` plans/SDK pre-fetching choose the wrong SDK for x86_64 iOS simulators.
- **Suggested Fix**: Pass resolved `&[TargetArch]` into `resolve_apple_environment` (default omitted iOS `-a` to `[TargetArch::Arm64]` for `Device`, inferring `Simulator` only on `--simulator` or explicit `-a x64`). In `plan.rs`, check `u.target_apple_env() == Some(AppleTargetEnv::Simulator)` instead of substring-matching `"sim"`.
- **Effort & Risk**: `S` · regression risk `medium`

### [ARCH-03] Physical iOS LLDB debugging fails due to mismatched `-s crorust_lldb.cmd` working directory
- **Severity / Status**: `high` · `confirmed`
- **Location**: [`imd.rs`](../../crates/crorust/src/devices/apple/imd.rs#L376-L397), [`imd.rs`](../../crates/crorust/src/devices/apple/imd.rs#L426-L429)
- **The Problem**: `imd.rs` writes the LLDB command script to `cmd_script_path = lldb_session_dir.join("crorust_lldb.cmd")`, then spawns `lldb` with `.current_dir(work_dir)` and `.args(["-s", "crorust_lldb.cmd"])`. Because `lldb` resolves a bare filename relative to `work_dir` rather than `lldb_session_dir`, the script cannot be opened.
- **Why It Matters**: Every `crorust debug -p ios` invocation against a physical device fails immediately at LLDB launch.
- **Suggested Fix**: Pass `.arg("-s").arg(&cmd_script_path)` (canonicalized/sanitized) to `lldb` and add a unit test asserting the constructed command arguments reference `cmd_script_path`.
- **Effort & Risk**: `S` · regression risk `low`

### [ARCH-04] Host-vs-target conflation in `crorust template check --platform <desktop>`
- **Severity / Status**: `high` · `confirmed`
- **Location**: [`commands/template/mod.rs`](../../crates/crorust/src/commands/template/mod.rs#L314-L335) (`AGENTS.md` Invariant 9)
- **The Problem**: `TemplatePlatform::Linux | Macos | Windows` all set `target_triple = None`, so `cargo check` runs against the host OS triple regardless of the `--platform` flag passed by the user.
- **Why It Matters**: Running `crorust template check --platform windows` or `--platform macos` on Linux silently executes a Linux `cargo check` and prints `PASS`, masking target-specific `cfg(target_os = ...)` compile errors.
- **Suggested Fix**: Resolve an explicit target triple for desktop cross-checks, or fail with a clear diagnostic when checking a non-host desktop target without cross-compilation sysroot wiring.
- **Effort & Risk**: `S` · regression risk `low`

### [ARCH-05] `Aab::add_resources_with_framework` silently drops `framework_table` on manifest re-encode
- **Severity / Status**: `high` · `confirmed`
- **Location**: [`aab/mod.rs`](../../crates/crorust-android/src/aab/mod.rs#L100-L116), [`container.rs`](../../crates/crorust-android/src/package/container.rs#L386-L392) (`AGENTS.md` Invariant 17, ADR-0004)
- **The Problem**: `assemble_aab_canonical` encodes `base/manifest/AndroidManifest.xml` with `framework_table`, then invokes `add_resources_with_framework`. Whenever `icon` or `theme` mutates `self.manifest`, line 115 re-encodes using `self.add_manifest_with_symbols(symbols)?` instead of `add_manifest_with_symbols_and_framework(symbols, framework_table)?`, throwing away the framework reference table. In addition, `Aab::finish` ([`aab/mod.rs`](../../crates/crorust-android/src/aab/mod.rs#L291-L304)) omits `create_dir_all(parent)` unlike `AndroidPackageContainer::new`.
- **Why It Matters**: Any AAB build with an app icon or theme loses `@android:*` manifest attribute resolution against `android.jar`, breaking Google Play / `bundletool` validation.
- **Suggested Fix**: Call `self.add_manifest_with_symbols_and_framework(symbols, framework_table)?` on line 115 (or apply icon/theme before encoding the manifest once) and create missing parent directories in `Aab::finish`.
- **Effort & Risk**: `S` · regression risk `low`

### [ARCH-06] `WindowsPackageContainer` mis-packages `AppxMetadata/CodeIntegrity.cat`
- **Severity / Status**: `high` · `confirmed`
- **Location**: [`msix_container.rs`](../../crates/crorust-windows/src/package/msix_container.rs#L36-L41), [`msix_container.rs`](../../crates/crorust-windows/src/package/msix_container.rs#L300-L363), [`msix_container.rs`](../../crates/crorust-windows/src/package/msix_container.rs#L549-L557) (`AGENTS.md` Invariants 1, 30d)
- **The Problem**: Microsoft's APPX/MSIX spec forbids `AppxMetadata/CodeIntegrity.cat` from appearing in `AppxBlockMap.xml` and requires its digest in the `AXCI` slot of `AppxSignature.p7x`. `repackage_binaries_with_tsa` handles this properly, but `WindowsPackageContainer` lacks an `axci_digest` field: adding `CodeIntegrity.cat` via `embed_file`, `add_data`, or `embed_directory` puts it in `AppxBlockMap.xml` and hardcodes `axci: None` at line 555.
- **Why It Matters**: Any MSIX built via `assemble_windows_package*` containing `CodeIntegrity.cat` fails both `verify_msix_integrity` (`"unauthenticated AppxMetadata/CodeIntegrity.cat"`) and Windows `AppXDeployment-Server`.
- **Suggested Fix**: Detect `CODE_INTEGRITY_PART` case-insensitively in `embed_file`/`add_data`, canonicalize its ZIP entry name to `"AppxMetadata/CodeIntegrity.cat"`, enforce `MAX_CODE_INTEGRITY_BYTES`, hash into `self.axci_digest`, skip `self.block_map`, and pass `self.axci_digest` into `sign_and_finish_writer`.
- **Effort & Risk**: `S` · regression risk `low`

### [ARCH-07] `staple_ticket_to_app` and `extract_cdhash_20_hex` only inspect primary slice
- **Severity / Status**: `high` · `confirmed`
- **Location**: [`staple.rs`](../../crates/crorust-apple/src/codesign/staple.rs#L172-L184), [`staple.rs`](../../crates/crorust-apple/src/codesign/staple.rs#L312-L335), [`bundle.rs`](../../crates/crorust-apple/src/codesign/bundle.rs#L754-L761) (`AGENTS.md` Invariants 30c, 45)
- **The Problem**: `extract_cdhash_20_hex` extracts only the primary slice (`CPU_TYPE_ARM64` or slice 0), and `staple_ticket_to_app` validates only that single CDHash against the CloudKit `s8ch` ticket. By contrast, `verify_bundle_inner` requires **every** architecture slice's CDHash in a Universal/Fat binary to be covered by the stapled ticket.
- **Why It Matters**: Stapling a partial ticket (missing `x86_64`) onto a Universal `.app` succeeds in `staple_ticket_to_app` and then fails `verify_bundle` and Gatekeeper on Intel Macs.
- **Suggested Fix**: Add `extract_all_cdhashes_20(artifact_path: &Path) -> Result<Vec<[u8; 20]>>` and require `staple_ticket_to_app` to verify all slice CDHashes appear in `s8ch`.
- **Effort & Risk**: `S` · regression risk `low`

### [ARCH-08] `assemble_linux_package_with_options` deletes returned AppDir when `appdir_only: true` and `appdir_root: None`
- **Severity / Status**: `high` · `confirmed`
- **Location**: [`pipeline.rs`](../../crates/crorust-linux/src/appimage/pipeline.rs#L177-L209) (`AGENTS.md` Invariant 40, ADR-0002)
- **The Problem**: When `opts.appdir_root` is `None` and `opts.appdir_only` is `true`, the function creates `_temp_staging_guard = Some(TempPathGuard::new(staging_dir))` and a staged `AppImageContainerBuilder`, populates it, and returns `Ok(PackageOutputDescriptor::new(app.bundle_appdir().to_path_buf(), ...))` without committing or disarming either guard. When the function returns, both `Drop` impls delete the directory path just returned to the caller.
- **Why It Matters**: Library callers requesting `appdir_only: true` without an explicit `appdir_root` receive a `PackageOutputDescriptor` pointing to a deleted directory.
- **Suggested Fix**: Either fail closed requiring `appdir_root.is_some()` when `appdir_only == true`, or move/commit the staged AppDir to `spec.output_path` and disarm the staging guard.
- **Effort & Risk**: `S` · regression risk `low`

### [ARCH-09] `wave2_remediation_tests` breaks default-feature `--all-targets` builds
- **Severity / Status**: `high` · `confirmed`
- **Location**: [`crates/crorust/Cargo.toml`](../../crates/crorust/Cargo.toml#L91-L189), [`wave2_remediation_tests.rs`](../../crates/crorust/tests/wave2_remediation_tests.rs#L1) (`AGENTS.md` Invariant 36, ADR-0006)
- **The Problem**: `wave2_remediation_tests.rs` imports `crorust::parse_toc_metadata_for_fuzz` (gated behind `#[cfg(feature = "unstable-internals")]`), but `crates/crorust/Cargo.toml` omits a `[[test]]` entry with `required-features = ["unstable-internals"]`.
- **Why It Matters**: `cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace` fail to compile under default features.
- **Suggested Fix**: Add `[[test]] name = "wave2_remediation_tests" required-features = ["unstable-internals"]` in `crates/crorust/Cargo.toml`.
- **Effort & Risk**: `S` · regression risk `low`

### [ARCH-10] `v0.0.5` LTS public API SemVer hazards: leaked third-party types and non-exhaustive structs
- **Severity / Status**: `medium` · `confirmed`
- **Location**:
  - `crorust-android`: [`lib.rs`](../../crates/crorust-android/src/lib.rs#L101) (`pub use zip;`, zero workspace callers)
  - `crorust-mvn`: [`lib.rs`](../../crates/crorust-mvn/src/lib.rs#L65-L82), [`interval/parser.rs`](../../crates/crorust-mvn/src/interval/parser.rs#L132), [`model/dependency.rs`](../../crates/crorust-mvn/src/model/dependency.rs#L136), [`solver/report.rs`](../../crates/crorust-mvn/src/solver/report.rs#L7) (`pubgrub::range::Range`, `pubgrub::error::PubGrubError`)
  - `crorust-windows`: [`lib.rs`](../../crates/crorust-windows/src/lib.rs#L60-L81), [`msix_container.rs`](../../crates/crorust-windows/src/package/msix_container.rs#L886), [`authenticode.rs`](../../crates/crorust-windows/src/security/authenticode.rs#L40-L44), [`msix_packager.rs`](../../crates/crorust-windows/src/package/msix_packager.rs#L16-L88) (`rasn_pkix::Name`, `&rasn::types::Oid`, 3 overlapping entry points/specs, no `#[non_exhaustive]`, `DEBUG_PEM` / `read_p7x_from_archive` aliases)
  - `crorust-apple`: [`director.rs`](../../crates/crorust-apple/src/bundle/director.rs#L536-L586), [`bundle/mod.rs`](../../crates/crorust-apple/src/bundle/mod.rs#L12-L13), [`bundle/pipeline.rs`](../../crates/crorust-apple/src/bundle/pipeline.rs#L10-L32), [`dmg/mod.rs`](../../crates/crorust-apple/src/dmg/mod.rs#L142-L151), [`codesign/bundle.rs`](../../crates/crorust-apple/src/codesign/bundle.rs#L32-L36), [`codesign/macho.rs`](../../crates/crorust-apple/src/codesign/macho.rs#L86-L93), [`property_list.rs`](../../crates/crorust-apple/src/plist/property_list.rs#L7-L39) (12 undeprecated `AppBundleDirector` aliases, `AppleBundleContainer` alias, no `#[non_exhaustive]` on spec/options structs)
  - (`AGENTS.md` ADR-0004, ADR-0006)
- **The Problem**: Several Tier-2 format crates re-export pre-1.0 or rapidly bumping external dependency types (`pubgrub 0.2.1`, `rasn`/`rasn-pkix 0.30`, `zip 9.0`) directly in public function signatures and root modules, leave spec/options structs exhaustively constructible without `#[non_exhaustive]`, and retain undeprecated duplicate API aliases.
- **Why It Matters**: Once `v0.0.5` establishes long-term stability, upgrading `pubgrub`, removing `rasn`/`chrono`, adding fields to `DarwinPackageOptions`/`WindowsPackageOptions`, or pruning aliases becomes a SemVer-breaking change.
- **Suggested Fix**: Remove `pub use zip;` from `crorust-android`; wrap `pubgrub` behind `crorust-mvn` types (or upgrade to `pubgrub 0.4` pre-`0.0.5`); replace `format_windows_x500_dn(&rasn_pkix::Name)` with a DER/RDN helper and `SPC_*_OID_ARCS: &[u32]`; add `#[non_exhaustive]` + `Default` builders to public spec/option structs; deprecate or remove duplicate aliases in `crorust-apple` and `crorust-windows`.
- **Effort & Risk**: `M` · regression risk `medium`

### [ARCH-11] Broken feature-flag matrix in `crorust-common`
- **Severity / Status**: `medium` · `confirmed`
- **Location**: [`crates/crorust-common/Cargo.toml`](../../crates/crorust-common/Cargo.toml#L23-L31), [`crates/crorust-common/Cargo.toml`](../../crates/crorust-common/Cargo.toml#L65-L95), [`crates/crorust-common/src/lib.rs`](../../crates/crorust-common/src/lib.rs#L84-L91) (`AGENTS.md` Invariant 36, ADR-0002, ADR-0006)
- **The Problem**: (1) `BuildWarning` gates `serde::{Serialize, Deserialize}` on `feature = "crypto"`, tying diagnostic serialization to `ring`/`p384`/`rasn`. (2) `tests/lock_and_tar_tests.rs` imports `with_file_lock` (`feature = "lock"`) while declaring only `required-features = ["tar"]`. (3) `tests/wave0_remediation_tests.rs` imports `archive`, `crypto`, and `elf` symbols without a `[[test]]` `required-features` declaration, breaking `--no-default-features` test builds.
- **Why It Matters**: Published library consumers cannot enable `serde` on `BuildWarning` without pulling the full crypto stack, and feature-powerset test builds fail.
- **Suggested Fix**: Add an explicit `serde = ["dep:serde"]` feature (implied by `crypto` and `default`) for `BuildWarning`; set `required-features = ["tar", "lock"]` on `lock_and_tar_tests` and `required-features = ["archive", "crypto", "elf"]` on `wave0_remediation_tests`.
- **Effort & Risk**: `S` · regression risk `low`

### [ARCH-12] APK vs AAB DEX entry naming inconsistency and ignored `file_len` parameter
- **Severity / Status**: `medium` · `confirmed`
- **Location**: [`container.rs`](../../crates/crorust-android/src/package/container.rs#L268-L289), [`container.rs`](../../crates/crorust-android/src/package/container.rs#L397-L409), [`apk_container.rs`](../../crates/crorust-android/src/package/apk_container.rs#L325-L328), [`verify.rs`](../../crates/crorust-android/src/package/authenticity/verify.rs#L55-L61), [`verify.rs`](../../crates/crorust-android/src/package/authenticity/verify.rs#L149-L152) (`AGENTS.md` ADR-0004)
- **The Problem**: For APK `AndroidPayloadSource::File(path)`, `bundle_dex` copies `path.file_name()` verbatim into the ZIP instead of normalizing to `classes.dex` / `classes{N}.dex`, whereas AAB `add_dex` always normalizes (and ignores `Bytes { name, .. }`). Meanwhile `verify_apk_signature_reader<R>(mut reader: R, file_len: u64)` silently ignores `_file_len`.
- **Why It Matters**: Passing a non-`classes*.dex` filename (e.g., `app.dex`) produces an APK that Android ART refuses to load and `verify_apk_boundary_alignments` skips.
- **Suggested Fix**: Normalize `dex_inputs` identically for APK and AAB, and either bound `reader` using `file_len` or deprecate the unused parameter.
- **Effort & Risk**: `S` · regression risk `low`

### [ARCH-13] Orchestrator stamp, multi-arch warning, and workspace incremental gaps
- **Severity / Status**: `medium` · `confirmed`
- **Location**:
  - [`assemble.rs`](../../crates/crorust/src/packaging/android/assemble.rs#L31) vs [`packaging/android/mod.rs`](../../crates/crorust/src/packaging/android/mod.rs#L51)
  - [`packaging/linux.rs`](../../crates/crorust/src/packaging/linux.rs#L260), [`packaging/linux.rs`](../../crates/crorust/src/packaging/linux.rs#L396-L457), [`packaging/linux.rs`](../../crates/crorust/src/packaging/linux.rs#L506-L512), [`commands/build.rs`](../../crates/crorust/src/commands/build.rs#L157)
  - [`packaging/web.rs`](../../crates/crorust/src/packaging/web.rs#L85-L107)
  - (`AGENTS.md` ADR-0002, ADR-0010, Invariant 45)
- **The Problem**: Three separate incremental/reporting defects: (1) `assemble_via_gradle` deletes legacy `.packaging_stamp.toml` instead of `PackagingStamp::file_name_for_format(format)` (`.packaging_stamp.{apk,aab}.toml`), leaving stale stamps across standalone <-> `--gradle` switches. (2) `LinuxPackager::compute_arch_incremental` discards `lib_warnings`, so multi-arch builds silently lose `LINUX_UNRESOLVED_SHARED_LIB` warnings in `PackagingReport`, and `.appdir.complete` is written before `commands/build.rs` calls `verify_output`. (3) `WebPackager::check_incremental` only fingerprints `project_root/{src,assets,ui,static}` and root files, missing edits in Cargo workspace member crates or local `path =` dependencies.
- **Why It Matters**: Users hit stale `SkipAll` builds after editing workspace crates or switching Gradle mode, lose unresolved `.so` warnings on multi-arch Linux builds, and mark unverified AppDirs `.complete`.
- **Suggested Fix**: Delete `file_name_for_format(format)` in `assemble_via_gradle`; persist `lib_warnings` on `ResolvedArchInputs` and move `.appdir.complete` commit into `PendingStamp` post-`verify_output`; include workspace member `src/` dirs (via `cargo_metadata`) in `WebPackager`'s fingerprint.
- **Effort & Risk**: `M` · regression risk `low`

### [ARCH-14] Missing universal Mach-O `lipo`, write-only `sdk_paths`, Windows `unsafe_code` scope, and `experimental-mrm` status
- **Severity / Status**: `low` · `confirmed`
- **Location**:
  - [`macho.rs`](../../crates/crorust-apple/src/codesign/macho.rs#L105-L163), [`macho.rs`](../../crates/crorust-apple/src/codesign/macho.rs#L1265-L1446), [`bundle/pipeline.rs`](../../crates/crorust-apple/src/bundle/pipeline.rs#L11-L20), [`packaging/apple.rs`](../../crates/crorust/src/packaging/apple.rs#L221)
  - [`toolchain/mod.rs`](../../crates/crorust/src/toolchain/mod.rs#L51-L143)
  - [`crates/crorust-common/src/lib.rs`](../../crates/crorust-common/src/lib.rs#L1), [`crates/crorust-common/src/path.rs`](../../crates/crorust-common/src/path.rs#L3-L34)
  - [`mrm/archive.rs`](../../crates/crorust-windows/src/mrm/archive.rs#L44-L181), [`crates/crorust-windows/Cargo.toml`](../../crates/crorust-windows/Cargo.toml#L24-L27)
- **The Problem**: Four lower-urgency architectural items: (1) `crorust-apple` parses, signs, and verifies FAT32/FAT64 binaries, yet provides no `create_universal_macho_file` (`lipo`) assembler, so multi-arch macOS builds fail in `packaging/apple.rs`. (2) `ToolchainManager.sdk_paths` (`ResolvedToolchainSdkPaths`) is populated on every `ensure_platform_ready` call via `let _ =` and never read anywhere. (3) `crorust-common` uses `#![cfg_attr(not(windows), forbid(unsafe_code))]`, allowing unreviewed `unsafe` anywhere on Windows instead of denying it crate-wide with a scoped `#[allow(unsafe_code)]` on `to_short_path_if_has_spaces` (`GetShortPathNameW` itself was audited as sound). (4) `experimental-mrm` emits a simplified custom PRI table layout rather than full `MakePri`/`MrmCoreR.dll` schema tables — keep it default-off for `v0.0.5`.
- **Why It Matters**: Cleanliness and future-proofing for the `v0.0.5` LTS line without blocking immediate security fixes.
- **Suggested Fix**: Scope `unsafe_code = "deny"` on Windows in `crorust-common` with item-level `#[allow]` on `to_short_path_if_has_spaces`; delete (or wire up) `ToolchainManager.sdk_paths`; decide whether to include pure-Rust `lipo` in `v0.0.5` or defer behind `#[non_exhaustive]` `DarwinPackageSpec`; keep `experimental-mrm` opt-in.
- **Effort & Risk**: `S`–`M` · regression risk `low`
