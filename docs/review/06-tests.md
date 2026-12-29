# 06 — Test, CI & Fuzz Coverage Review

No existing tests are recommended for deletion; all findings below identify missing negative, boundary, CI-matrix, or fuzz coverage. The only cleanup recommendation is deduplicating the repeated `minimal_macho64` helper (`TEST-04`) without dropping any assertions.

---

### [TEST-01] CI never runs default-feature `cargo clippy --workspace --all-targets -- -D warnings`
- **Severity / Status**: `high` · `confirmed`
- **Location**: [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml#L330), [`scripts/local_ci_dogfood_test.sh`](../../scripts/local_ci_dogfood_test.sh) (`AGENTS.md` Invariant 36, ADR-0006, ADR-0011)
- **The Problem**: CI runs `--all-targets` only with `--features crorust/unstable-internals`, and runs `--no-default-features` only with `--lib --bins`. Default-feature `--all-targets` is never compiled in CI or local Tier 1.
- **Why It Matters**: This blind spot allowed both `wave2_remediation_tests` missing `required-features = ["unstable-internals"]` (`ARCH-09`) and 20 lib-test dead-code errors (`BLOAT-01`) to land on green CI.
- **Suggested Fix**: Add `cargo clippy --workspace --all-targets --locked -- -D warnings` to both `.github/workflows/ci.yml` and `scripts/local_ci_dogfood_test.sh --tier 1` (plus `cargo test -p crorust-common --no-default-features --features <subset>` checks for `ARCH-11`).
- **Effort & Risk**: `S` · regression risk `low`

### [TEST-02] `fuzz/` target blind spots and shallow harnesses
- **Severity / Status**: `medium` · `confirmed`
- **Location**: [`fuzz/Cargo.toml`](../../fuzz/Cargo.toml), [`fuzz_msix_cms.rs`](../../fuzz/fuzz_targets/fuzz_msix_cms.rs), [`fuzz_macho.rs`](../../fuzz/fuzz_targets/fuzz_macho.rs#L1-L33), [`fuzz_mvn_parsers.rs`](../../fuzz/fuzz_targets/fuzz_mvn_parsers.rs#L1-L22), [`fuzz_crypto_der_and_tsa.rs`](../../fuzz/fuzz_targets/fuzz_crypto_der_and_tsa.rs#L27-L71), [`fuzz_openpgp.rs`](../../fuzz/fuzz_targets/fuzz_openpgp.rs#L13-L35), [`fuzz_elf_resolver.rs`](../../fuzz/fuzz_targets/fuzz_elf_resolver.rs#L6-L8) (`AGENTS.md` Invariant 38, ADR-0005)
- **The Problem**:
  - **Completely unfuzzed parsers:** `tar_archive::for_each_safe_tar_entry` (TAR + PAX/GNU long-name stream bounds), `decode_image_bounded` (PNG/WebP), ZIP extraction + deferred symlink graphs, `sign_macho_bytes` (where `align_up` panics), `parse_superblob_exact`, `verify_apple_cms_cdhash_attrs`, `DarwinPropertyList`/`plist` parsing, `encode_plist_der_entitlements_blob`, `hfsplus::apple_nfd`, `MavenMetadataDocument`, `try_interpolate_properties`, `MavenLockfile`, `OpcContentTypesManifest`, `encode_opc_part_name`, and `MrmPriPackageBuilder::add_asset_scale_variants`.
  - **Shallow existing harnesses:** `fuzz_msix_cms.rs` only calls SHA-256 `read_from_spc` (never SHA-384); `fuzz_crypto_der_and_tsa.rs` only calls detached CMS with `allow_legacy_sha1 = false` and never splits multi-cert `(leaf, intermediates[], roots[])` chains; `fuzz_openpgp.rs` passes the same `data` slice as both AppImage and `armored_pubkeys` and never fuzzes raw Tag 2 or `ascii_dearmor` directly.
- **Why It Matters**: Several bugs found in this review (`SEC-01`, `SEC-02`, `QUAL-02`, `PERF-05`) sit directly inside unfuzzed or shallowly fuzzed entry points.
- **Suggested Fix**: Add a `fuzz_tar_zip_extract` target (in-memory TAR + ZIP + `decode_image_bounded`) and expand the existing harnesses with simple length-prefixed slice splitting to exercise attached CMS, SHA-384 SPC, multi-cert X.509 DFS, `MavenMetadataDocument`/`try_interpolate_properties`, `sign_macho_bytes`, and raw OpenPGP armor/packets.
- **Effort & Risk**: `M` · regression risk `low`

### [TEST-03] Missing Windows MSIX negative and boundary tests
- **Severity / Status**: `medium` · `confirmed`
- **Location**: [`authenticode.rs`](../../crates/crorust-windows/src/security/authenticode.rs#L1450-L2677), [`msix_conformance_tests.rs`](../../crates/crorust-windows/tests/msix_conformance_tests.rs#L1941-L1942) (`AGENTS.md` Invariants 30d, 38, 43)
- **The Problem**: Missing tests for: (1) Authenticode tamper matrix on `AXCT`, `AXBM`, `AXCI`, bad `PKCX` magic, truncated `p7x` (`len <= 4`), and trailing garbage after CMS `ContentInfo`; (2) *trusted* TSA (`tsa_trusted == true`) validating an expired leaf cert, plus `genTime` outside leaf validity and tampered `TimeStampToken`; (3) `65,535` and `65,537` byte boundary files (Stored and Deflated) plus Deflated CRC32 mismatch; (4) `AppxManifest.xml` XML escaping (`&`, `<`, `>`, `"`, `'`), multiple `<Application>` entries, and duplicate `<Identity>` rejection; (5) `CodeIntegrity.cat` added via `WindowsPackageContainer` (`ARCH-06`), bare `"out.msix"` (`QUAL-01`), UTF-8 non-ASCII scope (`QUAL-02`), and forged `comp_buf` ZIP64 OOM regression (`SEC-02`).
- **Why It Matters**: Nearly every confirmed Windows defect (`SEC-02`, `SEC-11`, `ARCH-06`, `QUAL-01`, `QUAL-02`) falls squarely in these untested branches.
- **Suggested Fix**: Add targeted unit/conformance tests in `authenticode.rs` and `msix_conformance_tests.rs` alongside the Phase 1/3 fixes.
- **Effort & Risk**: `M` · regression risk `low`

### [TEST-04] Missing Apple negative/interop tests and duplicated `minimal_macho64` fixture
- **Severity / Status**: `medium` · `confirmed`
- **Location**: [`hfsplus.rs`](../../crates/crorust-apple/src/dmg/hfsplus.rs#L1458-L1491), [`crates/crorust-apple/src/lib.rs`](../../crates/crorust-apple/src/lib.rs#L95), [`crates/crorust-apple/tests/common/mod.rs`](../../crates/crorust-apple/tests/common/mod.rs#L4), [`apple_perf.rs`](../../crates/crorust-apple/benches/apple_perf.rs#L11) (`AGENTS.md` Invariants 30c, 38, 43)
- **The Problem**: Missing tests for: (1) unauthenticated `0x1000` alternate CodeDirectory slots in DMG/Mach-O and non-empty `CSSLOT_SIGNATURESLOT` on ad-hoc Mach-O (`SEC-01`); (2) DMG `page_size_shift` `1..=9` rejection (`PERF-01`), valid 4 KiB paged DMG, >4 GiB `codeLimit64` boundary, and unsigned DMG with zeroed `csum_type`/`xml_len` (`SEC-12`); (3) 3-level HFSX Catalog B-tree splits (current test stops at 120 files / 2 levels), 0-byte files, multi-block remainder padding, and 255-UTF-16-unit filenames; (4) expired/mismatched `embedded.mobileprovision` during `verify_bundle`/`verify_ipa_authenticity` (`SEC-12`); (5) non-ASCII NFD/NFC `CodeResources` signing/verification (`QUAL-03`); (6) Universal `.app` partial-ticket stapling rejection (`ARCH-07`). Separately, `minimal_macho64` is copy-pasted across 5 files.
- **Why It Matters**: `SEC-01`, `PERF-01`, `ARCH-07`, and `SEC-12` escaped earlier suites because these exact negative cases lacked tests.
- **Suggested Fix**: Add targeted regression tests paired with each Apple fix, and share one `minimal_macho64` helper without removing any test assertions.
- **Effort & Risk**: `M` · regression risk `low`

### [TEST-05] Missing Android and Maven negative/security tests
- **Severity / Status**: `medium` · `confirmed`
- **Location**: [`crates/crorust-android/tests/`](../../crates/crorust-android/tests/), [`crates/crorust-mvn/tests/`](../../crates/crorust-mvn/tests/) (`AGENTS.md` Invariants 30a, 38, 43)
- **The Problem**: Missing tests for: (1) AAB build with `icon` + `theme` + `framework_table` preserving `@android:*` manifest references (`ARCH-05`); (2) `ResourceTreeIr::collect_res_dirs` rejecting symlinks escaping `res/` (`SEC-05`); (3) `merge_manifest_xml_str` rejecting deeply nested unknown elements without stack overflow (`SEC-06`); (4) snapshot `maven-metadata.xml` with `<value>../../secret</value>` and lockfile `url` containing `..` / `%2e%2e` (`SEC-07`); (5) Janus prepended-bytes prefix and `META-INF/SIG-*` smuggling on v1-only AAB/JAR archives (`SEC-13`); (6) APK v3/v3.1 `CAPABILITY_ROLLBACK` and multi-signer disjoint SDK ranges under `PinnedFingerprints` / `X509TrustStore`.
- **Why It Matters**: Regression coverage is missing for all high-severity Android/Maven security and format fixes.
- **Suggested Fix**: Add these 6 focused negative tests alongside their Phase 1/3 fixes.
- **Effort & Risk**: `S` · regression risk `low`

### [TEST-06] Missing Common, Linux, Path Policy & `runtime-stub` negative tests
- **Severity / Status**: `medium` · `confirmed`
- **Location**: [`crorust-path-policy/src/lib.rs`](../../crates/crorust-path-policy/src/lib.rs#L693-L869), [`boundary_archive.rs`](../../crates/crorust-common/src/boundary_archive.rs#L1624-L2365), [`tsa.rs`](../../crates/crorust-common/src/crypto/tsa.rs#L665-L1292), [`trust.rs`](../../crates/crorust-common/src/crypto/trust.rs#L1034-L1738), [`openpgp.rs`](../../crates/crorust-linux/src/appimage/openpgp.rs#L2068-L3441), [`runtime_stub_integration.rs`](../../crates/crorust-runtime-stub/tests/runtime_stub_integration.rs) (`AGENTS.md` Invariant 43)
- **The Problem**: Untested high-value cases:
  - `crorust-path-policy`: Windows UNC (`\\server\share\file`, `\\?\UNC\...`), ADS (`file.txt:stream`), trailing dots/spaces (`file. `), reserved device names (`NUL`, `CON.txt`), and non-`NotFound` I/O errors during symlink resolution.
  - `boundary_archive`: depth-10 diamond-DAG symlink copy-fallback bomb (`SEC-03`), duplicate symlink entries (`SEC-14`), and ZIP64 EOCD boundary via `AlignedArchiveSink::with_zip64(true)`.
  - `tsa.rs`: multi-cert `SigningCertificateV2.certs` + optional `policies`, `ESSCertID` v1 SHA-1, pre-1970 `genTime`, and `clock_skew` on `genTime` (`SEC-14`).
  - `trust.rs`: non-root leaf cert with `BasicConstraints cA=true` (`SEC-14`), self-issued rollover `pathLenConstraint`, and mismatched SPKI algorithm OID.
  - `openpgp.rs`: `verify_appimage_authenticity_reader_at(..., now_unix)` with expiry pinned against `now_unix` (`SEC-10`), duplicate subpacket 27, third-party SHA-512 cert without issuer subpacket (`SMELL-03`), and `0x20` revocation with `rev_created < key_created`.
  - `runtime-stub`: duplicate symlinks in SquashFS, `--appimage-extract` into a directory with an escaping symlink ancestor, and `SIGHUP` forwarding.
- **Why It Matters**: Each gap directly corresponds to a verified defect in `SEC-03`, `SEC-04`, `SEC-10`, `SEC-14`, or `SMELL-03`.
- **Suggested Fix**: Add targeted regression tests alongside each fix.
- **Effort & Risk**: `M` · regression risk `low`

### [TEST-07] Orchestrator (`verify`, `debug`, `8b9fed5`) and CI (`release.yml`, `verify-doc-links.py`) gaps
- **Severity / Status**: `medium` · `confirmed`
- **Location**: [`commands/verify.rs`](../../crates/crorust/src/commands/verify.rs), [`imd.rs`](../../crates/crorust/src/devices/apple/imd.rs), [`apple_pkg_tests.rs`](../../crates/crorust/tests/apple_pkg_tests.rs), [`sysroot.rs`](../../crates/crorust/src/cargo/sysroot.rs), [`.github/workflows/release.yml`](../../.github/workflows/release.yml#L69-L74), [`scripts/verify-doc-links.py`](../../scripts/verify-doc-links.py#L65-L79)
- **The Problem**:
  - `commands/verify.rs` has only 2 unit tests (unsupported extension + `build_trust_policy`); no tests cover exit codes (`Untrusted`, `DebugKey`, `--allow-debug`), `--json` schema, or dispatching signed `.apk`/`.msix`/`.AppImage`/`.dmg` fixtures.
  - `devices/apple/imd.rs` has no test asserting `lldb` CLI args reference `cmd_script_path` (`ARCH-03`).
  - Recent commit `8b9fed5` added `cpio.rs` tests for `B::Xref.3pm`, traversal, and drive letters, but lacks tests for orphaned `deferred_hardlinks` (`SEC-09`), `YaaExtractor` encountering `B::Xref.3pm` (`SEC-08`), `crorust build -p ios` without `-a` on x86_64, and `BuildPlan::required_sdks` for x86_64 simulator (`ARCH-02`).
  - `release.yml` omits 4 workspace verification scripts (`verify-doc-links.py`, `verify-agent-skills.py`, `verify-workspace-invariants.py`, `verify-seo.py`).
  - `verify-doc-links.py` scans `docs/articles/*.md` twice (line 67 `docs.rglob("*.md")` already covers line 75).
- **Why It Matters**: A release tag can bypass 4 invariant/link/skill gates, and critical CLI/device workflows lack regression nets.
- **Suggested Fix**: Add the missing orchestrator/device/`8b9fed5` tests, add the 4 scripts to `release.yml`, and deduplicate the file list in `verify-doc-links.py`.
- **Effort & Risk**: `M` · regression risk `low`
