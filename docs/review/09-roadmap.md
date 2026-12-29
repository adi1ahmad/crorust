# 09 — `v0.0.5` Remediation Roadmap (`Tracks` → `Phases` → `Sections` → `Parts`)

This roadmap converts all **76 findings** into a conflict-free implementation blueprint using lessons from [`plans/DOMAIN_EXPANSION_SUMMARY.md`](../../plans/DOMAIN_EXPANSION_SUMMARY.md) §3.3: **execute bottom-up along the 4-Tier Crate DAG (`Wave 0 → Wave 1 → Wave 2 → Wave 3`)** so parallel tracks never collide on shared files or public signatures.

---

## Execution Topology (DAG Waves vs. Ordered Phases)

### Parallelizable Tracks (`Track A`–`Track G`)

| Wave | Track | Exclusive File Scope | Depends On |
| :-: | :---: | :--- | :--- |
| **0** | **Track A** | `crates/crorust-path-policy/**`, `crates/crorust-common/**` | None |
| **1** | **Track B** | `crates/crorust-android/**`, `crates/crorust-mvn/**` | Track A signatures |
| **1** | **Track C** | `crates/crorust-apple/**` | Track A signatures |
| **1** | **Track D** | `crates/crorust-windows/**` | Track A signatures |
| **1** | **Track E** | `crates/crorust-linux/**`, `crates/crorust-runtime-stub/**` | Track A signatures |
| **2** | **Track F** | `crates/crorust/**`, `templates/**` | Tracks A–E |
| **3** | **Track G** | `fuzz/**`, `.github/**`, `scripts/**`, `docs/**`, `.agents/skills/**`, `AGENTS.md`, `Cargo.toml`, `deny.toml`, §2.3 asset sync | Tracks A–F |

### 5 Ordered Phases (Check-In Gates)

1. **Phase 1 — Security, Containment & Binary Wire-Format Corruption** (`SEC-01`–`SEC-15`, `PERF-01`–`PERF-05`, `ARCH-05`–`ARCH-08`, `QUAL-01`–`QUAL-02`)
2. **Phase 2 — Missing Behavioral, Negative & Fuzz Test Coverage** (`TEST-01`–`TEST-07`, paired directly with Phase 1 fixes)
3. **Phase 3 — Invariants, Cross-Host Portability & `v0.0.5` Public API Stabilization** (`ARCH-01`–`ARCH-04`, `ARCH-09`–`ARCH-13`, `QUAL-03`–`QUAL-09`, `SMELL-01`–`SMELL-02`, `BLOAT-01`)
4. **Phase 4 — Architecture Refactors, Performance & `v0.0.5` Dependency Modernization** (`PERF-06`–`PERF-10`, `SMELL-03`–`SMELL-08`, `BLOAT-02`..`BLOAT-04`, `BLOAT-06`, `SEC-16`, `ARCH-14`, `QUAL-10`)
5. **Phase 5 — Cleanup, §2.3 Committed Asset Sync, Docs & `v0.0.5` Release Gate** (`BLOAT-05`, `DOC-01`–`DOC-05`, asset rebuilds, 9-lockfile audit, `./scripts/local_ci_dogfood_test.sh --tier 1`)

---

## Track A — Foundation (`crorust-path-policy`, `crorust-common`) · Wave 0

### Phase 1: Containment, Amplification & Crypto Hardening
- **Section A1.1 — Path Policy Containment (`SEC-04`, `SMELL-02`)**
  - Part: `crates/crorust-path-policy/src/lib.rs` — reject leading `\\`/`//` UNC/device prefixes in `split_cross_host_segments` even when `allow_leading_sep == true`; reject `:`, trailing `.`/`' '`, and Windows reserved device stems (`CON`/`PRN`/`AUX`/`NUL`/`COM1..9`/`LPT1..9`) keeping `skip_colons_on_windows` opt-in; handle only `ErrorKind::NotFound` explicitly in `resolve_contained_path_with_virtual_links`.
- **Section A1.2 — Archive Symlink-DAG Copy Budget & Duplicate Guards (`SEC-03`, `SEC-14`)**
  - Part: `crates/crorust-common/src/boundary_archive.rs`, `crates/crorust-common/src/symlink.rs` — add `copy_dir_all_with_budget` enforcing `ExtractionLimitTracker` (bytes + entries), align `measure_copy_bytes_within_budget` recursion stack, and reject duplicate `link_path` entries during pre-validation.
- **Section A1.3 — CMS/X.509/TSA/Zeroization & Bounded Reads (`PERF-04`, `PERF-07`, `SEC-14`, `SEC-15`)**
  - Part: `crates/crorust-common/src/crypto/{cms,trust,tsa,identity_keypair,pki,mod}.rs` — add `MAX_CMS_CERTS`/`MAX_CMS_SIGNERS` caps and precompute DER/hashes; pin SPKI algorithm OIDs, reject trailing bytes in `IssuerAndSerialNumber` and non-`0x30` tags in `decode_alg_id_oid`, reject `cA=true` non-root leaves, surface/reject multi-signer CMS; accept RFC 5035 multi-cert `SigningCertificateV2.certs` + optional `policies` + `clock_skew` + reject `genTime < 0`; wrap transient key buffers in `Zeroizing`.
  - Part: `crates/crorust-common/src/raster_transform.rs` — cap `RasterResizer::open` at 64 MiB via `.take(...)`.
- **Gate:** `cargo test -p crorust-path-policy -p crorust-common`

### Phase 2: Foundation Negative & Boundary Tests (`TEST-06`)
- **Section A2.1 — Path Policy, Symlink-DAG, TSA & Trust Regressions**
  - Part: Add tests for UNC/ADS/trailing-dot/reserved-name/non-`NotFound`, depth-10 diamond-DAG bomb + duplicate symlinks + ZIP64 boundary, multi-cert `SigningCertificateV2` + `policies` + `ESSCertID` v1 + `clock_skew`, and `cA=true` non-root leaf / SPKI mismatch.

### Phase 3: Cross-Host Portability, Feature Matrix & Shared Primitives
- **Section A3.1 — `elf_resolver` Target Isolation (`ARCH-01`)**
  - Part: `crates/crorust-common/src/elf_resolver.rs` — match `(EI_CLASS, EI_DATA, e_machine)` on every resolved `.so`, reject non-`$ORIGIN` relative RPATHs, order explicit sysroot dirs appropriately.
- **Section A3.2 — Windows Normalization & `unsafe_code` Scope (`QUAL-03`, `ARCH-14`, `ARCH-11`)**
  - Part: `crates/crorust-path-policy/src/lib.rs` — `encode_wide()` `\\?\` stripping & ASCII drive-letter folding on `#[cfg(windows)]`.
  - Part: `crates/crorust-common/Cargo.toml`, `src/lib.rs`, `src/path.rs` — add `serde = ["dep:serde"]` for `BuildWarning`; fix `required-features` on `lock_and_tar_tests` (`["tar", "lock"]`) and `wave0_remediation_tests` (`["archive", "crypto", "elf"]`); set `#![cfg_attr(windows, deny(unsafe_code))]` with scoped `#[allow(unsafe_code)]` on `to_short_path_if_has_spaces`.
- **Section A3.3 — Shared Helpers for Wave 1 Consumers (`BLOAT-02`, `SMELL-02`, `SMELL-04`, `SMELL-07`, `SEC-14`)**
  - Part: `crates/crorust-common/src/{crypto/mod.rs,crypto/identity_keypair.rs,crypto/cms.rs,crypto/trust.rs,fs.rs,symlink.rs,tar_archive.rs,boundary_archive.rs,raster_transform.rs}` — expose `decode_x509_certificate`, raw-TLV `extract_x509_spki_der`, `decode_x509_directory_string`, `synthesize_transparent_png`, unified `parse_der_tlv_header`, unified `normalize_hex_fingerprint`, `in_process_lock_for`; fix `CaseFoldCache` / `symlink.rs` / `tar_archive.rs` error swallowing; document/deprecate `unpack_tar_archive_with_*` in favor of `unpack_tar_reader_with_*`.

### Phase 4: Performance & API Hygiene (`PERF-10`, `SMELL-08`)
- **Section A4.1 — ELF Scan Batching, Checked OID Math & Alias Cleanup**
  - Part: `crates/crorust-path-policy/src/elf_squashfs.rs` (cap/batch `e_phnum`/`e_shnum`), `crates/crorust-common/src/crypto/tsa.rs` (checked `encode_oid_der`), `raster_transform.rs` & `boundary_archive.rs` (canonical method names, deprecate/remove 1-line aliases), `crypto/pki.rs` (remove redundant `let _ = OID_SECP384R1`).
- **Gate:** `cargo clippy -p crorust-path-policy -p crorust-common --no-default-features -- -D warnings && cargo test -p crorust-common --all-features`

---

## Track B — Android & Maven (`crorust-android`, `crorust-mvn`) · Wave 1

*(Depends on Track A Phase 3 shared exports: `extract_x509_spki_der`, `decode_x509_certificate`.)*

### Phase 1: Security & Wire-Format Fixes
- **Section B1.1 — Android Manifest, Containment & AAB Integrity (`ARCH-05`, `SEC-05`, `SEC-06`, `SEC-13`, `PERF-03`, `PERF-04`, `PERF-05`)**
  - Part: `crates/crorust-android/src/aab/mod.rs` — pass `framework_table` on manifest re-encode and `create_dir_all(parent)` in `Aab::finish`.
  - Part: `crates/crorust-android/src/resources/tree_ir.rs` — wrap `res/` traversal in `ContainedRoot` / `walk_contained_files`.
  - Part: `crates/crorust-android/src/manifest/{merger.rs,manifest_dom.rs}` — enforce `MAX_XML_ELEMENT_DEPTH = 128` on `raw_node_stack`, `sub_raw_node`, and `visit_raw_xml_node_with_ns`.
  - Part: `crates/crorust-android/src/protocol/chunks.rs` — charge `ParseBudget` + `STRUCT_OVERHEAD` for `FLAG_OFFSET16`, dense `TableType`, `TableTypeSpec`, `XmlResourceMap`, attributes, and tree nodes.
  - Part: `crates/crorust-android/src/package/authenticity/{v2_v3_codec.rs,merkle.rs}`, `package/lineage.rs`, `package/jar_sign.rs`, `resources/table_compiler.rs` — add cumulative `ParseBudget` + chunked reads (no pre-EOF `vec![0u8; n]`), `checked_add(4)`, `u32::try_from`; cap `eocd_record` at `65,557` bytes; reject Janus prefix + `META-INF/SIG-*` in v1 JAR/AAB; `checked_add(1)` on ARSC `u8` type IDs + `sym.id_map` collision checks.
- **Section B1.2 — Maven Credential/URL Safety & Bounded Reads (`SEC-07`, `SEC-13`, `PERF-04`)**
  - Part: `crates/crorust-mvn/src/registry/client/{mod.rs,transport.rs,pom_resolver.rs,checksum.rs}`, `registry/metadata.rs`, `model/{coordinate.rs,pom.rs}`, `lockfile.rs` — harden `url_matches_repo_prefix` and validate `-SNAPSHOT` `ts_ver` (`[A-Za-z0-9._-]`); add `read_to_string_bounded` (4 KiB checksums, 16 MiB POM/`.module`/metadata); enforce XML size 16 MiB + depth 128 in `ProjectObjectModel::from_xml`/`try_parse_pom_properties`; preserve repo precedence in `compute_root_fingerprint` (if approved).

### Phase 2: Android & Maven Negative Tests (`TEST-05`)
- **Section B2.1 — Regression Suite**
  - Part: Add all 6 targeted negative tests (AAB `icon`+`theme`+`framework_table`, `res/` symlink escape, deep manifest XML, snapshot/lockfile traversal, Janus/`META-INF/SIG-*`, v3/v3.1 rollback & disjoint SDK ranges).

### Phase 3: Parity, Error Handling & SemVer Surface (`ARCH-10`, `ARCH-12`, `SMELL-02`, `QUAL-06`)
- **Section B3.1 — Packager Parity & API Surface**
  - Part: `crates/crorust-android/src/lib.rs`, `package/{container.rs,apk_container.rs}`, `package/authenticity/verify.rs` — remove `pub use zip;` (pre-`0.0.5`), normalize `dex_inputs` across APK/AAB, bound/deprecate `_file_len`, add `validate_single_path_segment` + `BTreeSet` dedup in `repackage_libs_with_options`, case-insensitive `is_jar_signature_file`.
  - Part: `crates/crorust-mvn/src/{lib.rs,interval/parser.rs,model/dependency.rs,solver/report.rs,registry/client/mod.rs,registry/client/pom_resolver.rs}` — encapsulate `pubgrub` types (or migrate to `pubgrub 0.4` per open decision), log non-`NotFound` `remove_file` errors, call `self.push_warning(...)` on ignored BOMs/404 parent POMs.

### Phase 4: Dedup, Performance & Dependency Slimming (`SMELL-06`, `PERF-08`, `BLOAT-02`, `QUAL-10`)
- **Section B4.1 — Codec Consolidation & Hashing**
  - Part: Consolidate `aapt.pb.Item` encoders into `aab/proto/wire.rs`; parameterize v2/v3 codec/verifier on `Option<(u32, u32)>`; return verified SHA-256 digests from `download_batch_locked` (eliminate 2–3× hashing); switch `crorust-android` to `crorust-common`'s raw-TLV `extract_x509_spki_der` and drop direct `rasn`/`rasn-pkix` deps; refine `jar_sign.rs` alignment heuristic + raw-copy cap; decompose `compile_resources_with_framework` & `resolve_effective_pom_inner` as needed.

### Phase 5: Cleanup (`BLOAT-05`)
- **Section B5.1 — Dead Wrappers**
  - Part: Remove/deprecate `encode_xml_document_to_axml` and switch `aab/sign.rs` hashing to `crorust_common::hash_file_streaming`.
- **Gate:** `cargo test -p crorust-android -p crorust-mvn`

---

## Track C — Apple (`crorust-apple`) · Wave 1

### Phase 1: Critical Smuggling, Bounds & Stapling Fixes
- **Section C1.1 — `CS_SuperBlob` Smuggling & Unsigned DMG (`SEC-01`, `SEC-12`)**
  - Part: `crates/crorust-apple/src/dmg/mod.rs`, `codesign/macho.rs` — parse/authenticate every present alternate CodeDirectory slot (`0x1000..=0x1005`) against CMS `.9.1`/`.9.2` and binary/DMG code slots (or reject unreferenced slots); on `CS_ADHOC` Mach-Os require `CSSLOT_SIGNATURESLOT` absent or exact 8-byte empty `CS_BlobWrapper`; require `xml_len > 0` + valid `blkx` for unsigned DMGs.
- **Section C1.2 — Containment, Bounded Reads & Universal Stapling (`SEC-05`, `PERF-01`, `PERF-04`, `PERF-05`, `ARCH-07`, `SEC-12`)**
  - Part: `crates/crorust-apple/src/codesign/mod.rs`, `codesign/bundle.rs`, `plist/property_list.rs`, `ipa/mod.rs`, `bundle/pipeline.rs`, `codesign/cms.rs` — delegate `extract_bundle_identifier_from_package` to `resolve_bundle_root` with containment + `read_file_bounded`; bound `DarwinPropertyList::read_from_file` to 16 MiB and parse from single slice; switch `cms.rs#L115` to `plist::from_reader_xml`; add embedded `.mobileprovision`/`.provisionprofile` CMS + expiry + team check in `verify_bundle_inner`.
  - Part: `crates/crorust-apple/src/dmg/mod.rs` — restrict `page_size_shift` to `0 || (10..=24)` and lift a buffered heap scratch buffer outside the page loop.
  - Part: `crates/crorust-apple/src/codesign/macho.rs`, `codesign/requirements.rs` — return `Result` from `align_up`/`align_up_u64`, clamp `batch_buf` to `code_limit`, use `u32::try_from` in `push_req_data`.
  - Part: `crates/crorust-apple/src/codesign/staple.rs` — validate **all** Universal slice CDHashes against `s8ch`.

### Phase 2: Apple Negative & Interop Tests (`TEST-04`)
- **Section C2.1 — Regression Suite & Fixture Dedup**
  - Part: Add tests for `0x1000` smuggling, ad-hoc `CSSLOT_SIGNATURESLOT`, `page_size_shift` `1..=9`, 4 KiB paged & >4 GiB `codeLimit64`, unsigned stub DMG, 3-level HFSX B-tree, expired/mismatched provisioning profile, non-ASCII `CodeResources`, and partial Universal ticket rejection. Share one `minimal_macho64` fixture.

### Phase 3: Cross-Host Portability, Atomicity & API Surface (`QUAL-03`, `QUAL-05`, `QUAL-08`, `ARCH-10`, `ARCH-14`)
- **Section C3.1 — Unicode, Prune-On-Sync & Atomic `CodeResources`**
  - Part: `codesign/resources.rs`, `codesign/bundle.rs`, `bundle/pipeline.rs`, `bundle/director.rs` — reject non-UTF-8 paths and handle NFD/NFC + collision detection in `CodeResources`; prune stale Windows `Versions/Current` files and staged frameworks; chmod Mach-Os inside copied frameworks on Unix; let `RasterResizer` handle icon freshness; write `CodeResources` via `unique_temp_path` + `atomic_replace_file`.
- **Section C3.2 — `v0.0.5` API Cleanup (plus optional `lipo`)**
  - Part: Add `#[non_exhaustive]` + builders on `DarwinPackageOptions`, `DmgOptions`, `BundleSignOptions`, `MachoSignOptions`; deprecate/remove 12 `AppBundleDirector` aliases and `AppleBundleContainer`; implement `create_universal_macho_file` if approved for `0.0.5`.

### Phase 4: Dedup, Performance & Cleanup (`SMELL-05`, `SMELL-08`, `PERF-09`, `PERF-10`, `BLOAT-05`, `QUAL-10`)
- **Section C4.1 — Consolidation & SIMD CRC32**
  - Part: Replace `udif.rs` scalar `Crc32Hasher` with `flate2::Crc`; unify `macho.rs` file/bytes sign+verify over `Read + Seek`; extract shared `validate_single_path_component`, `read_file_bounded`, `merge_cloudkit_ticket_report`; heap-allocate 128 KiB stack buffers; attach `.with_context(...)` on bare I/O calls; share `pub(crate) const MAX_DMG_SUPERBLOB_SIZE` and narrow `create_udzo_hfsx_dmg`; decompose `verify_bundle_inner` / `build_hfsx_volume_to_tempfile`.
- **Gate:** `cargo test -p crorust-apple`

---

## Track D — Windows (`crorust-windows`) · Wave 1

*(Depends on Track A Phase 3: `decode_x509_directory_string`, `synthesize_transparent_png`.)*

### Phase 1: Critical OOM, `CodeIntegrity.cat` & Verifier Hardening
- **Section D1.1 — MSIX OOM & Authenticode Fixes (`SEC-02`, `SEC-11`, `ARCH-06`, `QUAL-01`, `QUAL-02`)**
  - Part: `crates/crorust-windows/src/security/authenticode.rs`, `package/manifest.rs` — cap `comp_len` at `BLOCK_SIZE + 4096` before `comp_buf.resize`; parse ZIP64 `0x0001` 64-bit `compressed_size` and use `lfh_comp_64.max(cdh_comp_64)`; check `total_inflated <= entry_size` (and `MAX_XML_PART_BYTES`) inside inflate loop; verify `flate2::Crc` on raw-deflate entries; share one `ExtractionLimitTracker`; parse `AppxManifest.xml` to EOF rejecting duplicates/empty `Publisher`; pass `detect_unverified_self_signed = true`.
  - Part: `crates/crorust-windows/src/package/{msix_container.rs,msix_packager.rs}` — add `axci_digest` state on `WindowsPackageContainer` (canonicalizing `CodeIntegrity.cat`, skipping block map, enforcing `MAX_CODE_INTEGRITY_BYTES`); filter empty parent path before `create_dir_all`.
  - Part: `crates/crorust-windows/src/mrm/archive.rs` — replace `&trimmed[..6]` with `trimmed.get(..6)`.

### Phase 2: Windows Negative & Boundary Tests (`TEST-03`)
- **Section D2.1 — Tamper, TSA & Boundary Matrix**
  - Part: Add tests for `AXCT`/`AXBM`/`AXCI`/bad `PKCX`/trailing garbage, trusted TSA + expired leaf, `65,535`/`65,537` byte Stored+Deflated, CRC32 mismatch, XML escaping, multi-`<Application>`, duplicate `<Identity>`, `CodeIntegrity.cat` assembly, bare `"out.msix"`, non-ASCII scope, and ZIP64 `comp_buf` OOM regression.

### Phase 3: Interop, DN Dedup & API Surface (`QUAL-06`, `SMELL-04`, `ARCH-10`)
- **Section D3.1 — `MakeAppx` Interop & SemVer Cleanup**
  - Part: Add `OpcContentTypesManifest::from_xml` stripping UTF-8 BOM; canonicalize entry casing in `repackage_binaries_with_tsa`; fix `.cat` MIME, raw `%XX` encoding, and multi-`<Application>` executable backfill; reuse `extract_x509_name_rdns` / `decode_x509_directory_string`; hide `rasn_pkix::Name` & `&rasn::types::Oid` from public API; add `#[non_exhaustive]` on spec/option structs and deprecate `DEBUG_PEM` / `read_p7x_from_archive`.

### Phase 4: Streaming Throughput, Dedup & Dep Slimming (`PERF-02`, `PERF-08`, `PERF-09`, `SMELL-07`, `SMELL-08`, `BLOAT-03`, `QUAL-10`)
- **Section D4.1 — Zero-Flush Streaming & Single-Pass Verify**
  - Part: Track `current_pos` in `msix_zip.rs` instead of calling `BufWriter::stream_position()` twice per chunk; fix `preflight_zip32_entry` for `compress == true`; collapse double `ZipArchive::new` in `authenticode.rs`; replace `.unwrap()` at line 856 with `.context(...)` and unify hex/verifier/test helpers; drop `byteorder` (and `image` once `synthesize_transparent_png` moves to `crorust-common`); add `.with_context(...)` on bare `File::open` calls; split `MrmPriPackage::read` / `verify_zip_block_map`.
- **Gate:** `cargo test -p crorust-windows --all-features`

---

## Track E — Linux & Runtime Stub (`crorust-linux`, `crorust-runtime-stub`) · Wave 1

### Phase 1: `appdir_only` Return, OpenPGP & `mksquashfs` Hardening
- **Section E1.1 — Linux Pipeline & OpenPGP Fixes (`ARCH-08`, `SEC-10`, `SEC-14`, `PERF-07`)**
  - Part: `crates/crorust-linux/src/appimage/pipeline.rs` — fail closed if `appdir_only && appdir_root.is_none()` (or commit to `spec.output_path` and disarm guard).
  - Part: `crates/crorust-linux/src/appimage/openpgp.rs` — thread `now_unix` into `evaluate_pinned_openpgp_policy`, reject duplicate subpacket 27, enforce `rev_created >= key_created`, validate RFC 4880 §6.2 armor headers + `.digest_md5`, add `MAX_PGP_PACKETS = 256` / `MAX_PGP_SUBPACKETS = 128`.
  - Part: `crates/crorust-linux/src/appimage/mod.rs` — canonicalize or `./`-prefix paths passed to `mksquashfs`.
  - Part: `crates/crorust-runtime-stub/src/main.rs` — reject duplicate `link_path` entries during symlink pre-validation.

### Phase 2: Linux & Runtime-Stub Negative Tests (`TEST-06`)
- **Section E2.1 — Regression Suite**
  - Part: Add tests for `now_unix`-pinned OpenPGP expiry, duplicate subpacket 27, third-party SHA-512 cert without issuer subpacket, `rev_created < key_created`, duplicate SquashFS symlinks, escaping symlink ancestor during `--appimage-extract`, `SIGHUP` forwarding, and `appdir_only` with `appdir_root: None`.

### Phase 3: Portability & Error Hygiene (`QUAL-04`, `QUAL-09`, `SMELL-02`, `SMELL-07`)
- **Section E3.1 — `.desktop` Escaping, Signal Masking & Lock Reuse**
  - Part: `crates/crorust-linux/src/appimage/mod.rs` — fix double-escaping in `DesktopEntrySpec::serialize_to_string`, update test at line 1123, reuse `crorust_common::in_process_lock_for` / `normalize_hex_fingerprint`.
  - Part: `crates/crorust-runtime-stub/src/main.rs` — mask `SIGINT`/`SIGTERM`/`SIGHUP` around `waitpid` + `clear_child_pid()`, add BSD `errno_ptr` fallback, address swallowed errors.

### Phase 4: OpenPGP Refactor, Integer Bounds & Feature Slimming (`SMELL-03`, `PERF-10`, `BLOAT-03`, `QUAL-10`)
- **Section E4.1 — Module Split & Checked Widths**
  - Part: Extract unified `verify_v4_sig_packet` and split `openpgp.rs` into `openpgp/{armor,packets,sign,verify}.rs`; add 5-byte `0xFF` branch in `encode_subpacket` and checked math in `encode_mpi`; move `crorust-common/elf` to `[dev-dependencies]` in `crates/crorust-linux/Cargo.toml`.
- **Gate:** `cargo test -p crorust-linux -p crorust-runtime-stub`

---

## Track F — Orchestrator & Templates (`crates/crorust`, `templates/`) · Wave 2

*(Depends on Tracks A–E.)*

### Phase 1: `apple_pkg` Extraction Security (`SEC-08`, `SEC-09`)
- **Section F1.1 — YAA/CPIO Parity & `.complete` Ordering**
  - Part: `crates/crorust/src/download/apple_pkg/{mod.rs,cpio.rs,yaa.rs}` — share `prevalidate_raw_sdk_path` + `is_skippable_sdk_entry` across `cpio.rs` and `yaa.rs`; charge symlink target bytes to `ExtractionLimitTracker` (cap 4,096 B) and fail closed on orphaned `deferred_hardlinks` at `TRAILER!!!`; write `.complete` inside `dest` only after `rename`/`copy_dir_all` succeeds.

### Phase 2: Orchestrator, Device & `8b9fed5` Tests (`TEST-07`)
- **Section F2.1 — Regression Suite**
  - Part: Add tests covering `commands/verify.rs` exit codes/`--json`/fixture dispatch, `devices/apple/imd.rs` `-s <cmd_script_path>`, `YaaExtractor` `B::Xref.3pm` + orphaned CPIO hardlinks, default `crorust build -p ios` on x86_64, and `BuildPlan::required_sdks` for `x86_64-apple-ios` simulator.

### Phase 3: Cross-Target Bugs, Feature Gating, Stamps & Security (`ARCH-02`, `ARCH-03`, `ARCH-04`, `ARCH-09`, `ARCH-13`, `BLOAT-01`, `SMELL-01`, `SMELL-02`, `QUAL-07`, `QUAL-08`, `QUAL-09`, `SEC-15`)
- **Section F3.1 — Target Resolution, iOS LLDB & Default-Feature Clippy**
  - Part: `crates/crorust/src/core/{args.rs,plan.rs}` — pass resolved `&[TargetArch]` into `resolve_apple_environment`; check `target_apple_env() == Some(Simulator)` in `required_sdks_for_target`.
  - Part: `crates/crorust/src/devices/apple/imd.rs` — pass `.arg("-s").arg(&cmd_script_path)`.
  - Part: `crates/crorust/src/commands/template/mod.rs` — resolve explicit target triple (or fail clearly) for cross-OS desktop `template check`; verify SHA-256 on cached template archives (`SEC-15`).
  - Part: `crates/crorust/Cargo.toml` — add `[[test]] name = "wave2_remediation_tests" required-features = ["unstable-internals"]`.
  - Part: Narrow the 12 mis-gated `#[cfg(any(test, feature = "unstable-internals"))]` items to `#[cfg(feature = "unstable-internals")]` and delete dead `PackagingCache`/`PackagingRecipe`, `PackagingStamp::FILE_NAME`, unused `core/env` newtypes, `generate_unique_part_path`, and `ResolvedToolchainSdkPaths` (`BLOAT-01`, `ARCH-14`).
- **Section F3.2 — Stamps, Warnings, Error Chains, Mirrors & Atomicity**
  - Part: `packaging/android/assemble.rs` (`file_name_for_format`, `unique_temp_path` for `staged_assets`); `packaging/linux.rs` (preserve `lib_warnings` on multi-arch, move `.appdir.complete` post-`verify_output`); `packaging/web.rs` (include workspace member `src/` dirs in fingerprint); `download/manager.rs` (downcast `ArchiveSecurityError` via `err.chain()`); `download/{dynamic_platform.rs,sdk_fetch.rs}` (enforce `https://`, validate against `mirror_base`, make mirror->CDN fallback opt-in); `download/http.rs` & `packaging_cache.rs` (`TempPathGuard`); `commands/i/{mod.rs,provision.rs}`, `commands/run.rs`, `android/compiler/mod.rs`, `packaging/apple.rs`, `cargo/{env_builder.rs,sysroot.rs}` (check `rustup` exit via `create_platform_command`, fix `--api-key`/`--arch`/host warning, surface malformed `manifest.toml`, scan depth 2 in `resolve_musl_sysroot_root`, warn on `CLANG` fallback).

### Phase 4: Streaming `pbzx`, Multi-Arch Caching & Orchestrator Dedup (`PERF-06`, `PERF-08`, `SMELL-07`, `SEC-14`)
- **Section F4.1 — Performance & Hygiene**
  - Part: Implement streaming `PbzxReader<R: Read>` in `xar_pbzx.rs`; cache per-arch `ResolvedArchInputs` across `check_incremental` -> `package_with_request` in `packaging/{linux,windows}.rs`; migrate `scaffold.rs` to `unpack_tar_reader_with_limits`; deduplicate `find_installed`, `i/mod.rs` JSON payload, XZ check, and `DEFAULT_R8_VERSION`/`DEFAULT_DESUGAR_VERSION` constants; switch `crorust-windows` callers off `read_p7x_from_archive`.
- **Gate:** `cargo clippy --workspace --all-targets --locked -- -D warnings && cargo clippy --workspace --all-targets --features crorust/unstable-internals --locked -- -D warnings`

---

## Track G — Fuzz, CI, Dependencies, Docs & Asset Sync · Wave 3

*(Depends on Tracks A–F.)*

### Phase 2: CI Gates & Fuzz Expansion (`TEST-01`, `TEST-02`, `TEST-07`)
- **Section G2.1 — Workflow Gates & Script Fixes**
  - Part: `.github/workflows/ci.yml` & `scripts/local_ci_dogfood_test.sh` — add default-feature `cargo clippy --workspace --all-targets --locked -- -D warnings`.
  - Part: `.github/workflows/release.yml` — add `verify-doc-links.py`, `verify-agent-skills.py`, `verify-workspace-invariants.py`, `verify-seo.py`.
  - Part: `scripts/verify-doc-links.py` — deduplicate `docs/articles/*.md`.
- **Section G2.2 — `fuzz/` Targets**
  - Part: Add `fuzz_tar_zip_extract` (TAR + ZIP + `decode_image_bounded`) and deepen `fuzz_msix_cms`, `fuzz_macho`, `fuzz_mvn_parsers`, `fuzz_crypto_der_and_tsa`, and `fuzz_openpgp`.

### Phase 4: Dependency Modernization & `deny.toml` (`BLOAT-03`, `BLOAT-04`, `BLOAT-06`, `SEC-16`)
- **Section G4.1 — Workspace & Template Updates**
  - Part: `Cargo.toml` — upgrade `indicatif 0.18.6`, `console 0.16.8`, `plist 1.11.1`, `flate2 1.2.0`, `zeroize 1.9.2` (dropping `"derive"`), `quick-xml 0.43.0`, `tracing-log 0.2.0`; evaluate `walkdir 3`, `brotli 9`, `cargo_metadata 0.23`, `criterion 0.8`; run `cargo update` + refresh `fuzz/Cargo.lock`; re-check `templates/{iced,dioxus}` upstream releases; prune the 5 stale entries in `deny.toml`.

### Phase 5: Docs, Rustdoc, Committed Asset Sync & Final Release Gate (`DOC-01`–`DOC-05`)
- **Section G5.1 — Documentation & Rustdoc**
  - Part: Fix `block_map.rs` `Z_FULL_FLUSH` docs, `crorust-common/README.md` (`RSA-2048 keygen`), `AGENTS.md` (17 mirrors, `run_cli`, §4.4), `cli.rs` `--help` strings, `docs/crates/*.md`, `crorust-runtime-stub/README.md`, and rustdoc across `v0.0.5` public APIs (enabling `#![cfg_attr(not(feature = "unstable-internals"), warn(missing_docs))]` in `crorust`). Update `0.0.4 -> 0.0.5` snippets only during the actual release bump.
- **Section G5.2 — Mandatory §2.3 Asset Sync & Verification**
  - Part: Because Track A/E touch `crorust-path-policy`/`crorust-runtime-stub` and Track G touches `docs/` (and `templates/minimal/` if changed):
    - `bash scripts/build-appimage-runtimes.sh && bash scripts/verify-appimage-runtimes.sh`
    - `python3 scripts/sync-docs.py && bash scripts/verify-docs-sync.sh && python3 scripts/verify-doc-links.py`
    - `CRORUST_REFRESH_TEMPLATE_ARCHIVE=1 cargo build -p crorust --lib && bash scripts/verify-template-archive.sh` *(if `templates/minimal/**` or `template.toml` touched)*
    - `python3 scripts/verify-agent-skills.py && python3 scripts/verify-workspace-invariants.py && python3 scripts/verify-seo.py && python3 -m unittest discover -s scripts/tests`
    - `cargo deny check && cargo check --manifest-path fuzz/Cargo.toml --locked`
    - 9-lockfile `cargo audit --deny unsound --deny yanked -f <lockfile>`
    - `./scripts/local_ci_dogfood_test.sh --tier 1`

---

## 100% Finding Coverage Verification Table (All 76 Findings)

| Report | Findings | Mapped Track(s) / Phase(s) |
| :--- | :--- | :--- |
| `01-architecture.md` (14) | `ARCH-01`..`ARCH-14` | `ARCH-01` (A/P3), `ARCH-02`..`04` (F/P3), `ARCH-05` (B/P1), `ARCH-06` (D/P1), `ARCH-07` (C/P1), `ARCH-08` (E/P1), `ARCH-09` (F/P3), `ARCH-10` (B,C,D/P3), `ARCH-11` (A/P3), `ARCH-12` (B/P3), `ARCH-13` (F/P3), `ARCH-14` (A,C,F/P3–P4) |
| `02-ai-code-smells.md` (8) | `SMELL-01`..`SMELL-08` | `SMELL-01` (F/P3), `SMELL-02` (A,B,E,F/P3), `SMELL-03` (E/P4), `SMELL-04` (A,D/P3), `SMELL-05` (C/P4), `SMELL-06` (B/P4), `SMELL-07` (A,D,E,F/P3–P4), `SMELL-08` (A,C,D/P4) |
| `03-performance.md` (10) | `PERF-01`..`PERF-10` | `PERF-01` (C/P1), `PERF-02` (D/P4), `PERF-03` (B/P1), `PERF-04` (A,B,C/P1), `PERF-05` (B,C/P1), `PERF-06` (F/P4), `PERF-07` (A,E/P1), `PERF-08` (B,D,F/P4), `PERF-09` (C,D/P4), `PERF-10` (A,C,E/P4) |
| `04-code-quality.md` (10) | `QUAL-01`..`QUAL-10` | `QUAL-01`..`02` (D/P1), `QUAL-03` (A,C/P3), `QUAL-04` (E/P3), `QUAL-05` (C/P3), `QUAL-06` (B,D/P3), `QUAL-07`..`08` (C,F/P3), `QUAL-09` (E,F/P3), `QUAL-10` (B,C,D,E/P4) |
| `05-bloat.md` (6) | `BLOAT-01`..`BLOAT-06` | `BLOAT-01` (F/P3), `BLOAT-02` (A,B/P3–P4), `BLOAT-03` (D,E,G/P4), `BLOAT-04` (G/P4), `BLOAT-05` (B,C/P4–P5), `BLOAT-06` (G/P4) |
| `06-tests.md` (7) | `TEST-01`..`TEST-07` | `TEST-01` (G/P2), `TEST-02` (G/P2), `TEST-03` (D/P2), `TEST-04` (C/P2), `TEST-05` (B/P2), `TEST-06` (A,E/P2), `TEST-07` (F,G/P2) |
| `07-security.md` (16) | `SEC-01`..`SEC-16` | `SEC-01` (C/P1), `SEC-02` (D/P1), `SEC-03`..`04` (A/P1), `SEC-05` (B,C/P1), `SEC-06`..`07` (B/P1), `SEC-08`..`09` (F/P1), `SEC-10` (E/P1), `SEC-11` (D/P1), `SEC-12` (C/P1), `SEC-13` (B/P1), `SEC-14` (A,E,F/P1–P4), `SEC-15` (A,F/P1–P3), `SEC-16` (G/P4) |
| `08-documentation.md` (5) | `DOC-01`..`DOC-05` | `DOC-01`..`05` (G/P5; `DOC-01` touches `block_map.rs` & `crorust-common/README.md`) |

*(Note: Track D `PERF-02` is scheduled in Track D Phase 4 above for cohesion alongside `PERF-08`/`PERF-09`; pull it forward to Phase 1 if prioritizing large-MSIX streaming throughput first.)*
