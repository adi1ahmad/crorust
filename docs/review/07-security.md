# 07 — Security, Containment, PKI & Supply-Chain Review

No secrets, tokens, or private keys appear in this report.

---

### [SEC-01] Unauthenticated data smuggling via Apple `CS_SuperBlob` alternate slots (`0x1000..=0x1005`) and ad-hoc `CSSLOT_SIGNATURESLOT`
- **Severity / Status**: `critical` · `confirmed`
- **Location**: [`dmg/mod.rs`](../../crates/crorust-apple/src/dmg/mod.rs#L320-L352), [`macho.rs`](../../crates/crorust-apple/src/codesign/macho.rs#L1782-L1806), [`macho.rs`](../../crates/crorust-apple/src/codesign/macho.rs#L1849-L1859) (`AGENTS.md` Invariants 30c, 35, ADR-0003)
- **The Problem**: Both `ALLOWED_DMG_SLOTS` and `ALLOWED_MACHO_SLOTS` allow alternate CodeDirectory slots `0x1000..=0x1005`. When slot `0x0000` is already a SHA-256 `CS_CodeDirectory`, `find_sha256_codedirectory` returns slot `0x0000` and neither verifier inspects or authenticates any `0x1000..=0x1005` slot. Because a signed DMG's `koly.sig_size` is excluded from special slot `-6` (to allow offline CloudKit ticket stapling), an attacker can insert up to **64 MiB of arbitrary bytes** into slot `0x1000` of a genuinely Apple-signed DMG, bump `koly.sig_size`, and still pass `verify_dmg_authenticity` with `TrustStatus::Trusted` under strict `X509TrustStore`. Likewise, on ad-hoc Mach-Os (`CS_ADHOC`), `verify_slice_superblob_and_cms` skips `CSSLOT_SIGNATURESLOT` completely, allowing up to 64 MiB of arbitrary unauthenticated bytes in slot `0x10000`.
- **Why It Matters**: Enables post-signing payload smuggling (polyglot/trojan payloads) inside cryptographically `Trusted` DMGs and signed Mach-O binaries without breaking signature validation.
- **Suggested Fix**: For every present alternate CodeDirectory slot (`0x1000..=0x1005`), parse it as a valid `CS_CodeDirectory`, confirm its CDHash is bound inside the CMS signed attributes (`.9.1`/`.9.2`), and verify its code-slot hashes against the image/binary (or reject unreferenced alternate slots). When `(cd.flags & CS_ADHOC) != 0`, require `CSSLOT_SIGNATURESLOT` to be absent or an exact 8-byte empty `CS_BlobWrapper` (`0xfade0b01`, len `8`).
- **Effort & Risk**: `M` · regression risk `low`

### [SEC-02] Unbounded `comp_buf.resize(comp_len, 0)` + ZIP64 `min_comp = 0` multi-GB OOM DoS in MSIX verifier
- **Severity / Status**: `critical` · `confirmed`
- **Location**: [`authenticode.rs`](../../crates/crorust-windows/src/security/authenticode.rs#L856-L859), [`authenticode.rs`](../../crates/crorust-windows/src/security/authenticode.rs#L1089-L1095) (`AGENTS.md` Invariant 38)
- **The Problem**: In `verify_zip_block_map`, `comp_buf.resize(comp_len, 0)` allocates the full declared `<Block Size="...">` **before** reading a single byte from `raw_entry` and with no per-block cap. A valid Deflated 64 KiB block is at most ~65.6 KiB even for incompressible data, yet `comp_len` is uncapped up to `u32::MAX`/`usize::MAX`. Worse, when a ZIP64 entry sets both `lfh_comp_32 == u32::MAX` and `cdh.comp_size_32 == u32::MAX`, `verify_axcd_and_axpc` falls back to `min_comp = 0` instead of reading the ZIP64 `0x0001` extra field. Because integrity runs **before** trust evaluation, a ~10 KiB self-signed ZIP64 MSIX declaring `<Block Size="2147483648"/>` immediately forces a 2 GiB allocation before hitting EOF.
- **Why It Matters**: Remote/offline OOM DoS against `crorust verify`, CI pipelines, and `fuzz_msix_cms`.
- **Suggested Fix**: Cap `comp_len` before `comp_buf.resize` (e.g., `MAX_DEFLATED_BLOCK_BYTES = (BLOCK_SIZE as u64) + 4096`), and parse 64-bit `compressed_size` from the ZIP64 `0x0001` extra field in `resolve_cdh_lfh_offset` so `local_end <= last_lfh_offset` cannot be bypassed.
- **Effort & Risk**: `S` · regression risk `low`

### [SEC-03] Exponential symlink-DAG copy bomb bypasses `ExtractionLimitTracker` in `boundary_archive.rs`
- **Severity / Status**: `high` · `confirmed`
- **Location**: [`boundary_archive.rs`](../../crates/crorust-common/src/boundary_archive.rs#L1065-L1080), [`boundary_archive.rs`](../../crates/crorust-common/src/boundary_archive.rs#L1108-L1154), [`symlink.rs`](../../crates/crorust-common/src/symlink.rs#L223-L339) (`AGENTS.md` Invariant 38, ADR-0005)
- **The Problem**: Under unprivileged copy fallback (`allow_native == false` or unprivileged Windows), `materialize_deferred_symlinks_inner` checks disk usage via `measure_copy_bytes_within_budget`, which records directories in a global `visited_dirs: HashSet<PathBuf>` that never pops on backtrack. It then invokes `copy_dir_all`, which pops `active_sources` on backtrack (duplicating DAG symlinks on every branch) and enforces zero byte/entry budget itself.
- **Why It Matters**: A crafted ZIP/TAR containing a depth-10 diamond DAG of internal symlinks passes `max_total_bytes` as 1× payload size and expands to **1,024×** payload size on disk — a trivial disk-exhaustion DoS on Windows/copy-fallback hosts.
- **Suggested Fix**: Enforce `ExtractionLimitTracker` (remaining bytes and entries) *inside* a bounded `copy_dir_all_with_budget` helper (and make `measure_copy_bytes_within_budget` use an active-ancestor recursion stack matching the copy traversal).
- **Effort & Risk**: `M` · regression risk `low`

### [SEC-04] Windows UNC prefixes bypass path policy; ADS, reserved device names, and trailing dots unchecked
- **Severity / Status**: `high` · `confirmed`
- **Location**: [`crorust-path-policy/src/lib.rs`](../../crates/crorust-path-policy/src/lib.rs#L278-L337), [`crorust-path-policy/src/lib.rs`](../../crates/crorust-path-policy/src/lib.rs#L381-L396), [`crorust-path-policy/src/lib.rs`](../../crates/crorust-path-policy/src/lib.rs#L428-L437), [`tar_archive.rs`](../../crates/crorust-common/src/tar_archive.rs#L220-L226) (`AGENTS.md` Invariants 22, 24, ADR-0005)
- **The Problem**: In `sanitize_relative_path` and `normalize_zip_entry_path`, the UTF-8 fast path calls `split_cross_host_segments(s, path, true)` before `path.components()`. Because `allow_leading_sep = true`, Windows UNC/device paths (`\\server\share\evil`, `\\?\UNC\...`, `//server/share/evil`) are silently rewritten to `"server/share/evil"` instead of being rejected. In addition, none of the archive path validators reject Windows Alternate Data Streams (`file.txt:evil`, `foo::$DATA`), trailing dots/spaces (`foo. `), or Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`..`9`, `LPT1`..`9`).
- **Why It Matters**: Untrusted ZIP/TAR/SquashFS archives extracted on Windows can write NTFS Alternate Data Streams, stall/fail on device names, or alias/truncate paths via trailing dots/spaces. *(Note: changing `crorust-path-policy` requires rebuilding `runtime-{x86_64,aarch64}`.)*
- **Suggested Fix**: Reject leading `\\` / `//` UNC/device prefixes in `split_cross_host_segments` even when `allow_leading_sep == true`; reject `:` in archive entry segments (keeping `skip_colons_on_windows` strictly opt-in for SDK tarballs), trailing `.`/`' '`, and Windows reserved device stems.
- **Effort & Risk**: `M` · regression risk `medium`

### [SEC-05] Symlink containment escapes in `ResourceTreeIr::visit_res_dir` and `extract_bundle_identifier_from_package`
- **Severity / Status**: `high` · `confirmed`
- **Location**: [`tree_ir.rs`](../../crates/crorust-android/src/resources/tree_ir.rs#L79-L167), [`codesign/mod.rs`](../../crates/crorust-apple/src/codesign/mod.rs#L48-L84) (`AGENTS.md` Invariants 22, 24, 39, ADR-0009)
- **The Problem**:
  - `ResourceTreeIr::visit_res_dir` (`crorust-android`) walks `res/` using raw `std::fs::read_dir`, `is_dir()`, and `is_file()` without checking symlink targets or using `ContainedRoot`/`walk_contained_files`, so a symlink inside an untrusted AAR's `res/` directory (e.g., `res/raw/leak -> ~/.ssh/id_rsa`) is followed and packaged.
  - `extract_bundle_identifier_from_package` (`crorust-apple`) checks containment only on the `Versions/Current/Resources/Info.plist` framework branch; the macOS (`Contents/Info.plist`) and iOS (`Info.plist`) branches blindly follow symlinks and call unbounded `std::fs::read`.
- **Why It Matters**: Arbitrary host file read/exfiltration from untrusted AARs or `.app` bundles processed by `crorust` or device bridges.
- **Suggested Fix**: Construct `ContainedRoot::new(res_dir)?` and verify/walk entries via `ContainedRoot::resolve_existing` or `walk_contained_files` in `tree_ir.rs`. Delegate `extract_bundle_identifier_from_package` to `codesign::bundle::resolve_bundle_root` with `ensure_not_symlink`, `ContainedRoot`, and `read_file_bounded(..., MAX_PLIST_BYTES)`.
- **Effort & Risk**: `S` · regression risk `low`

### [SEC-06] Unbounded XML nesting depth in `merge_manifest_xml_str` (`raw_node_stack`) -> stack overflow DoS
- **Severity / Status**: `high` · `confirmed`
- **Location**: [`merger.rs`](../../crates/crorust-android/src/manifest/merger.rs#L77-L86), [`merger.rs`](../../crates/crorust-android/src/manifest/merger.rs#L1109-L1119), [`manifest_dom.rs`](../../crates/crorust-android/src/manifest/manifest_dom.rs#L981-L1007) (`AGENTS.md` Invariant 38)
- **The Problem**: Unlike `axml_encoder.rs`, `values_parser.rs`, `xml_resource_compiler.rs`, and `xml_proto.rs` (all capped at `MAX_XML_ELEMENT_DEPTH = 128`), `ManifestMergeState::handle_element` pushes onto `self.raw_node_stack` with zero depth limit. Deeply nested unknown XML elements build an unbounded `RawXmlNode` tree that overflows the stack in `Drop`, `sub_raw_node`, or `visit_raw_xml_node_with_ns`. `fuzz_android_xml_and_ninepatch` directly reaches this code.
- **Why It Matters**: Immediate process abort (`SIGSEGV`/stack overflow) when merging an untrusted AAR `AndroidManifest.xml`.
- **Suggested Fix**: Enforce `anyhow::ensure!(self.raw_node_stack.len() < MAX_XML_ELEMENT_DEPTH, ...)` in `merger.rs` and thread a depth guard through `sub_raw_node` and `visit_raw_xml_node_with_ns`.
- **Effort & Risk**: `S` · regression risk `low`

### [SEC-07] Authenticated URL injection in `crorust-mvn` (`url_matches_repo_prefix` and `-SNAPSHOT` metadata)
- **Severity / Status**: `high` · `confirmed`
- **Location**: [`registry/client/mod.rs`](../../crates/crorust-mvn/src/registry/client/mod.rs#L819-L833), [`registry/client/mod.rs`](../../crates/crorust-mvn/src/registry/client/mod.rs#L994-L1002), [`transport.rs`](../../crates/crorust-mvn/src/registry/client/transport.rs#L489-L508), [`metadata.rs`](../../crates/crorust-mvn/src/registry/metadata.rs#L37-L74), [`coordinate.rs`](../../crates/crorust-mvn/src/model/coordinate.rs#L520-L540) (`AGENTS.md` Invariant 41)
- **The Problem**: (1) `materialize_locked` attaches enterprise Basic/Bearer credentials whenever `url_matches_repo_prefix(u, &r.url)` returns true, yet that check only inspects `u.strip_prefix(repo_trimmed).starts_with('/')` — allowing `..`, `?`, `#`, `\`, and `%2e%2e` traversal to arbitrary endpoints on the corporate Nexus/Artifactory host. (2) `resolve_artifact_url` interpolates remote `-SNAPSHOT` `ts_ver` strings from untrusted `maven-metadata.xml` directly into authenticated URLs without character validation (and `safe_cache_path` never sees `ts_ver`).
- **Why It Matters**: A tampered `crorust-mvn.lock` or compromised snapshot metadata file can send enterprise credentials to unintended paths/endpoints.
- **Suggested Fix**: In `url_matches_repo_prefix`, reject `.`, `..`, `\`, `?`, `#`, whitespace, control chars, and encoded `%2e`/`%2f`/`%5c`, and verify the suffix matches the expected coordinate path for `(group, name, version, packaging)`. Restrict `ts_ver` to `[A-Za-z0-9._-]` with no `..`.
- **Effort & Risk**: `S` · regression risk `low`

### [SEC-08] `YaaExtractor` lacks `8b9fed5` pre-validation and `import_xcode_sdks` writes `.complete` before cross-FS copy
- **Severity / Status**: `high` · `confirmed`
- **Location**: [`yaa.rs`](../../crates/crorust/src/download/apple_pkg/yaa.rs#L227-L252), [`apple_pkg/mod.rs`](../../crates/crorust/src/download/apple_pkg/mod.rs#L344-L354) (`AGENTS.md` Invariants 39, 40, 45)
- **The Problem**: Commit `8b9fed5` added `prevalidate_raw_cpio_path` + `is_skippable_sdk_entry` only to `cpio.rs`, leaving `yaa.rs` vulnerable to `:` manpages (`B::Xref.3pm`) in modern Xcode `.xip` YAA payloads. Worse, `import_xcode_sdks` writes `staged_sdk.join(".complete")` **before** calling `rename` / `copy_dir_all(&staged_sdk, &dest)` fallback.
- **Why It Matters**: On cross-device mounts (`EXDEV`), an interrupted `copy_dir_all` can leave a truncated SDK directory permanently stamped `.complete`. YAA `.xip` imports fail on Windows/cross-platform sanitization.
- **Suggested Fix**: Extract shared `prevalidate_raw_sdk_path` + `is_skippable_sdk_entry` used by both `cpio.rs` and `yaa.rs`. Write `.complete` inside `dest` only *after* `rename`/`copy_dir_all` succeeds (or stage inside `dest`'s parent for atomic rename).
- **Effort & Risk**: `M` · regression risk `low`

### [SEC-09] `CpioExtractor` omits symlink payload bytes from budget and silently drops orphaned hardlinks
- **Severity / Status**: `high` · `confirmed`
- **Location**: [`cpio.rs`](../../crates/crorust/src/download/apple_pkg/cpio.rs#L262-L279), [`cpio.rs`](../../crates/crorust/src/download/apple_pkg/cpio.rs#L303-L314), [`cpio.rs`](../../crates/crorust/src/download/apple_pkg/cpio.rs#L385-L390) (`AGENTS.md` Invariants 38, 39)
- **The Problem**: Symlink entries read up to 64 KiB target strings into `deferred_symlinks` without charging `tracker.record_bytes(filesize)`. At `TRAILER!!!`, `deferred_hardlinks` is never checked for unresolved entries — if the payload-bearing hardlink was skipped (e.g., via `is_skippable_sdk_entry`) or omitted in a crafted archive, all earlier links silently vanish.
- **Why It Matters**: Heap RAM amplification via many 64 KiB CPIO symlinks, and silent loss of SDK files on skipped/missing hardlink payloads.
- **Suggested Fix**: Charge `tracker.record_bytes(filesize)?` for symlink targets (cap at 4,096 bytes) and fail closed at `TRAILER!!!` if `!deferred_hardlinks.is_empty()` (unless all affected links were skippable manpages).
- **Effort & Risk**: `S` · regression risk `low`

### [SEC-10] `evaluate_pinned_openpgp_policy` ignores `now_unix`, duplicate subpacket 27, revocation time, and armor header smuggling
- **Severity / Status**: `high` · `confirmed`
- **Location**: [`openpgp.rs`](../../crates/crorust-linux/src/appimage/openpgp.rs#L207-L217), [`openpgp.rs`](../../crates/crorust-linux/src/appimage/openpgp.rs#L1197-L1200), [`openpgp.rs`](../../crates/crorust-linux/src/appimage/openpgp.rs#L1258-L1260), [`openpgp.rs`](../../crates/crorust-linux/src/appimage/openpgp.rs#L1378-L1380), [`openpgp.rs`](../../crates/crorust-linux/src/appimage/openpgp.rs#L1860-L1907), [`openpgp.rs`](../../crates/crorust-linux/src/appimage/openpgp.rs#L1954-L2022) (`AGENTS.md` Invariants 30b, 35, ADR-0003)
- **The Problem**: (1) `evaluate_pinned_openpgp_policy` calls `verify_transferable_public_key_packets_raw(&packets)` instead of `..._raw_at(&packets, now_unix)`, silently evaluating pinned key expiration against `SystemTime::now()`. (2) Duplicate subpacket 27 (Key Flags) in `0x1F` and `0x10..=0x13` silently overwrites earlier flags instead of failing closed. (3) `0x20` key revocation discards `rev_created` without checking `rev_created >= key_created`. (4) `ascii_dearmor` ignores arbitrary unvalidated text between `-----BEGIN ...-----` and the blank line, allowing ~15 KiB per section (~30 KiB total) of unauthenticated data inside signed `.sha256_sig`/`.sig_key` ELF sections (and `.digest_md5` is ignored).
- **Why It Matters**: Breaks deterministic/historical verification under `PinnedOpenPgpKeys`, allows key-flag ambiguity, and leaves an unverified data-smuggling channel inside signed AppImages.
- **Suggested Fix**: Thread `now_unix` into `evaluate_pinned_openpgp_policy`, reject duplicate subpacket 27, enforce `rev_created >= key_created`, validate RFC 4880 §6.2 armor headers (with a tight byte cap), and check `.digest_md5` is absent or all-zero/valid.
- **Effort & Risk**: `S` · regression risk `low`

### [SEC-11] MSIX verifier hardening gaps (manifest RAM cap, Deflated CRC32, Bit-3 overlap, duplicate `<Identity>`, self-signed status)
- **Severity / Status**: `medium` · `confirmed`
- **Location**: [`authenticode.rs`](../../crates/crorust-windows/src/security/authenticode.rs#L753-L757), [`authenticode.rs`](../../crates/crorust-windows/src/security/authenticode.rs#L851-L941), [`authenticode.rs`](../../crates/crorust-windows/src/security/authenticode.rs#L968), [`authenticode.rs`](../../crates/crorust-windows/src/security/authenticode.rs#L1079-L1106), [`authenticode.rs`](../../crates/crorust-windows/src/security/authenticode.rs#L1363-L1372), [`manifest.rs`](../../crates/crorust-windows/src/package/manifest.rs#L405-L457) (`AGENTS.md` Invariants 1, 30d, 38, ADR-0003)
- **The Problem**: Five related MSIX verification gaps: (1) `manifest_bytes` accumulates up to 2 GiB before checking `total_inflated == entry_size` (`MAX_XML_PART_BYTES = 64 MiB` is checked only before inflation). (2) Raw-Deflate entries (`by_index_raw`) skip CRC32 verification. (3) General Purpose Bit 3 (`0x0008`) sets `lfh_comp_32 = 0`, bypassing the `local_end <= last_lfh_offset` overlap check. (4) `extract_appx_manifest_publisher` returns early on the first `<Identity>`, ignoring duplicate `<Identity>`, trailing malformed XML, and empty `Publisher=""`. (5) `verify_msix_authenticity_reader` passes `detect_unverified_self_signed = false`, unlike Android and Apple (`true`). Also `verify_zip_metadata_parts` and `verify_zip_block_map` use separate `ExtractionLimitTracker` instances.
- **Why It Matters**: Amplification beyond 64 MiB on crafted manifests, parser-differential ambiguity on `<Identity>`, acceptance of bad CRC32s, and inconsistent `TrustStatus` reporting across platforms.
- **Suggested Fix**: Check `total_inflated <= entry_size` (and `MAX_XML_PART_BYTES` for manifests) inside the inflate loop, verify `flate2::Crc` on raw-deflate entries, thread one `ExtractionLimitTracker`, compute `effective_comp = lfh_comp_64.max(cdh_comp_64)`, parse `AppxManifest.xml` to EOF rejecting duplicates/empty `Publisher`, and pass `detect_unverified_self_signed = true`.
- **Effort & Risk**: `S` · regression risk `low`

### [SEC-12] Missing `embedded.mobileprovision` verification, unsigned DMG bypass, and unhardened `plist::from_bytes`
- **Severity / Status**: `medium` · `confirmed`
- **Location**: [`codesign/bundle.rs`](../../crates/crorust-apple/src/codesign/bundle.rs#L600-L1206), [`ipa/mod.rs`](../../crates/crorust-apple/src/ipa/mod.rs#L83-L124), [`dmg/mod.rs`](../../crates/crorust-apple/src/dmg/mod.rs#L82-L91), [`dmg/mod.rs`](../../crates/crorust-apple/src/dmg/mod.rs#L267-L304), [`codesign/cms.rs`](../../crates/crorust-apple/src/codesign/cms.rs#L115), [`property_list.rs`](../../crates/crorust-apple/src/plist/property_list.rs#L293), [`director.rs`](../../crates/crorust-apple/src/bundle/director.rs#L328) (`AGENTS.md` Invariant 38, ADR-0003, ADR-0005)
- **The Problem**: (1) `verify_bundle` and `verify_ipa_authenticity` treat `embedded.mobileprovision`/`embedded.provisionprofile` as an opaque regular file without verifying CMS validity, `ExpirationDate`, or `TeamIdentifier`/`DeveloperCertificates` match. (2) A 512-byte stub with `koly`, version 4, headerSize 512, and zeroed `csum_type`/`xml_len` passes `verify_dmg_archive` as a valid unsigned DMG. (3) `codesign/cms.rs#L115` calls `plist::from_bytes` (accepting `bplist00`) on XML-only `.9.1` signed attributes, and `crorust-apple` parses untrusted plists on outdated `plist 1.3.1` with no `ParseBudget`.
- **Why It Matters**: Expired/mismatched IPAs pass `crorust verify`, truncated unsigned DMGs pass integrity checks, and crafted binary plists carry DoS exposure on `plist 1.3.1`.
- **Suggested Fix**: Verify embedded provisioning profile CMS/expiration/team match in `verify_bundle_inner`; require `xml_len > 0` + valid `blkx` on unsigned DMGs; switch `cms.rs#L115` to `plist::from_reader_xml`; upgrade `plist` to `1.11.1` (`BLOAT-06`) and enforce node/depth bounds on untrusted plist trees.
- **Effort & Risk**: `M` · regression risk `low`

### [SEC-13] Janus prefix & `META-INF/SIG-*` in v1-only JAR/AAB; unbounded POM XML nesting; lockfile repo order
- **Severity / Status**: `medium` · `confirmed`
- **Location**: [`jar_sign.rs`](../../crates/crorust-android/src/package/jar_sign.rs#L88-L163), [`jar_sign.rs`](../../crates/crorust-android/src/package/jar_sign.rs#L592-L828), [`pom.rs`](../../crates/crorust-mvn/src/model/pom.rs#L255-L366), [`lockfile.rs`](../../crates/crorust-mvn/src/lockfile.rs#L68-L81) (`AGENTS.md` Invariants 30a, 38)
- **The Problem**: (1) `verify_jar_signature_archive_all_reader` (used for `.aab` and v1 JARs) does not reject prepended bytes before offset-0 `PK\x03\x04` (Janus prefix attack) and excludes `META-INF/SIG-*` from `MANIFEST.MF` hashing without verifying or rejecting them. (2) `try_parse_pom_properties` bounds count (4,096) and bytes (1 MiB) but has no XML nesting depth cap (and `quick_xml::de::from_str` runs first with no size limit). (3) `MavenLockfile::compute_root_fingerprint` sorts repositories, ignoring declared precedence order.
- **Why It Matters**: Unverified bytes can ride inside a v1-signed `.aab`, deeply nested POMs risk stack overflow, and swapping mirror precedence silently reuses an old lockfile.
- **Suggested Fix**: Verify offset 0 starts with `PK\x03\x04` (or `PK\x05\x06`) and reject unexpected `META-INF/SIG-*` entries; enforce 16 MiB size + depth 128 in `ProjectObjectModel::from_xml`/`try_parse_pom_properties`; hash repositories in declared order (or document normalization).
- **Effort & Risk**: `S` · regression risk `low`

### [SEC-14] `mksquashfs` arg injection, CMS/X.509/TSA hardening gaps, duplicate symlinks, and `unpack_tar_archive_with_*` cap
- **Severity / Status**: `medium` · `confirmed`
- **Location**:
  - `mksquashfs`: [`appimage/mod.rs`](../../crates/crorust-linux/src/appimage/mod.rs#L758-L773)
  - CMS/X.509: [`cms.rs`](../../crates/crorust-common/src/crypto/cms.rs#L437-L473), [`cms.rs`](../../crates/crorust-common/src/crypto/cms.rs#L606-L664), [`cms.rs`](../../crates/crorust-common/src/crypto/cms.rs#L883-L889), [`trust.rs`](../../crates/crorust-common/src/crypto/trust.rs#L557-L586), [`trust.rs`](../../crates/crorust-common/src/crypto/trust.rs#L755-L810)
  - TSA: [`tsa.rs`](../../crates/crorust-common/src/crypto/tsa.rs#L474-L498), [`tsa.rs`](../../crates/crorust-common/src/crypto/tsa.rs#L544-L558), [`tsa.rs`](../../crates/crorust-common/src/crypto/tsa.rs#L607-L621)
  - Duplicate symlinks & TAR cap: [`crorust-runtime-stub/src/main.rs`](../../crates/crorust-runtime-stub/src/main.rs#L624-L666), [`boundary_archive.rs`](../../crates/crorust-common/src/boundary_archive.rs#L926-L962), [`tar_archive.rs`](../../crates/crorust-common/src/tar_archive.rs#L113-L172), [`scaffold.rs`](../../crates/crorust/src/commands/template/scaffold.rs#L184)
  - (`AGENTS.md` Invariants 2, 22, 30, 35, 38, ADR-0003, ADR-0009)
- **The Problem**: (1) `assemble_with_system_mksquashfs` passes relative `build_root` paths directly as positional args (a `-work` path is parsed as a CLI option). (2) `cms.rs` (`EcdsaCrossHash`/`LegacyRsaPkcs1v15Sha1`) and `trust.rs` pass SPKI keys to `ring` without pinning `spki.algorithm.algorithm`; `cms.rs` verifies all `SignerInfo`s but returns only the first for trust evaluation; `cert_matches_signer_id` ignores trailing bytes and `decode_alg_id_oid` omits outer `0x30` tag checks; `trust.rs` never rejects non-root leaf certs with `BasicConstraints cA=true`. (3) `verify_ess_signing_cert_binding` rejects valid multi-cert `SigningCertificateV2.certs` / optional `policies` from real TSAs, omits `clock_skew` on `genTime`, and accepts negative pre-1970 `genTime` via fallback. (4) `virtual_links.insert` silently overwrites duplicate symlink entries, and `unpack_tar_archive_with_*` accepts unwrapped `&mut tar::Archive<R>` without `reader.take(stream_cap)`.
- **Why It Matters**: Option injection on leading-dash dirs, defense-in-depth gaps in X.509/CMS, false rejections of real-world DigiCert/Apple/Sectigo TSA tokens, and an archive-bomb footgun for downstream callers.
- **Suggested Fix**: Canonicalize (or `./`-prefix) `mksquashfs` paths; pin SPKI OIDs, check `0x30`/trailing bytes, reject `cA=true` non-root leaves, and report/reject multi-signer CMS; support RFC 5035 `SEQUENCE OF ESSCertIDv2` + optional `policies` + `clock_skew` + reject `genTime < 0`; reject duplicate `link_path` entries; migrate `scaffold.rs` to `unpack_tar_reader_with_limits` and deprecate/document `unpack_tar_archive_with_*`.
- **Effort & Risk**: `M` · regression risk `low`

### [SEC-15] Cleartext `http://` / mirror bypass, unverified cached templates, and incomplete key zeroization
- **Severity / Status**: `medium` · `confirmed`
- **Location**: [`dynamic_platform.rs`](../../crates/crorust/src/download/dynamic_platform.rs#L235-L244), [`sdk_fetch.rs`](../../crates/crorust/src/download/sdk_fetch.rs#L593-L606), [`commands/template/mod.rs`](../../crates/crorust/src/commands/template/mod.rs#L92-L101), [`crypto/mod.rs`](../../crates/crorust-common/src/crypto/mod.rs#L36-L90), [`identity_keypair.rs`](../../crates/crorust-common/src/crypto/identity_keypair.rs#L73-L125), [`identity_keypair.rs`](../../crates/crorust-common/src/crypto/identity_keypair.rs#L522-L691), [`identity_keypair.rs`](../../crates/crorust-common/src/crypto/identity_keypair.rs#L836-L849), [`pki.rs`](../../crates/crorust-common/src/crypto/pki.rs#L185-L206) (`AGENTS.md` Invariant 41)
- **The Problem**: (1) `dynamic_platform.rs` accepts cleartext `http://` and arbitrary external origins from Android SDK XML manifests even when `mirror_base` is configured; `sdk_fetch.rs` falls back from a corporate `mirror_url` 404 directly to Apple CDN. (2) `download_template_archive` returns an existing CWD-relative `.cache/crorust/templates/<archive>` file without verifying its SHA-256 digest. (3) Transient private-key buffers (`decode_pem_block`, `compact_b64`, `wrap_pkcs1_rsa_in_pkcs8_der`, `wrap_sec1_ec_in_pkcs8_der`, `sign_es256_fixed`, `validate_p256_pkcs8_pem`) use plain `Vec<u8>`/`String` instead of `Zeroizing<...>`.
- **Why It Matters**: Mirror-perimeter bypass, poisoned local template cache acceptance, and lingering plaintext private-key bytes in freed heap memory.
- **Suggested Fix**: Require `https://` (except localhost test overrides) and validate origins against `mirror_base`; make mirror-to-CDN fallback opt-in; verify SHA-256 on cached template archives; wrap transient key buffers in `Zeroizing`.
- **Effort & Risk**: `S` · regression risk `low`

### [SEC-16] Supply-chain audit advisories across the 9 lockfiles
- **Severity / Status**: `medium` · `confirmed`
- **Location**: [`Cargo.lock`](../../Cargo.lock), [`fuzz/Cargo.lock`](../../fuzz/Cargo.lock), [`templates/iced/Cargo.lock`](../../templates/iced/Cargo.lock), [`templates/dioxus/Cargo.lock`](../../templates/dioxus/Cargo.lock), [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml#L349-L357), [`.github/workflows/scheduled-health.yml`](../../.github/workflows/scheduled-health.yml#L46-L54)
- **The Problem**: Stage 0 `cargo audit --deny unsound --deny yanked` across all 9 lockfiles reports:
  - Root & `fuzz/Cargo.lock`: `number_prefix 0.4.0` (unmaintained, via `indicatif 0.17` — **fixable now** by upgrading to `indicatif 0.18.6`) and `chrono 0.4.46` (unmaintained, unconditional dep of `rasn 0.30`).
  - `templates/iced/Cargo.lock`: 1 denied unsound (`RUSTSEC-2026-0253`, `lru 0.16.4` via `cryoglyph 0.1.0`; fix requires breaking `>= 0.18.2`).
  - `templates/dioxus/Cargo.lock`: 3 denied unsound (`RUSTSEC-2024-0429` `glib 0.18.5`, `RUSTSEC-2026-0097` `rand 0.7.3`, `RUSTSEC-2026-0717` `tao 0.34.8`), upstream-pinned in `dioxus 0.7.10`.
  - Other 5 templates: unmaintained warnings only (`ttf-parser`, `zbus_names`/`zvariant`).
- **Why It Matters**: `number_prefix` is eliminated with a straightforward bump before `v0.0.5`, while `chrono`, `iced/lru`, and `dioxus` need explicit tracking and documented `--ignore` policies for `v0.0.5`.
- **Suggested Fix**: Upgrade `indicatif` to `0.18.6` (`console` `0.16.8`) in `v0.0.5`; re-check `iced`/`dioxus` releases right before `v0.0.5` freeze; keep scoped `--ignore` flags only where upstream pins remain. Full upgrade table in [`05-bloat.md`](./05-bloat.md#bloat-06-v005-dependency-upgrade--supply-chain-modernization-matrix).
- **Effort & Risk**: `S` · regression risk `low`
