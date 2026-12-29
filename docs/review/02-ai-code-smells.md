# 02 — AI Code Smells, Duplication & Error-Swallowing Review

This report focuses on duplicated wire-format helpers that have already drifted in behavior, swallowed errors that break diagnostics or containment, and redundant wrappers across the workspace.

---

### [SMELL-01] Substring matching in `extract_any_archive_with_strip` misses typed `ArchiveSecurityError` variants
- **Severity / Status**: `medium` · `confirmed`
- **Location**: [`download/manager.rs`](../../crates/crorust/src/download/manager.rs#L634-L642) (`AGENTS.md` Invariants 37, 39)
- **The Problem**: When tar extraction fails, `extract_any_archive_with_strip` checks three display-string substrings (`"Security violation"`, `"path traversal"`, `"escapes extraction root"`) before falling back to ZIP extraction. Checking formatted messages instead of downcasting `err.chain()` breaks whenever a security error uses different wording (such as byte-budget, entry-count, or symlink-escape errors).
- **Why It Matters**: A real `ArchiveSecurityError` from a tar archive can silently fall through to the ZIP extractor instead of aborting immediately with the security error.
- **Suggested Fix**: Replace the substring checks with `if err.chain().any(|c| c.downcast_ref::<crorust_common::ArchiveSecurityError>().is_some()) { return Err(err); }`.
- **Effort & Risk**: `S` · regression risk `low`

### [SMELL-02] Silent error swallowing (`let _ =`, `.ok()`, `if let Ok`) across security and config paths
- **Severity / Status**: `medium` · `confirmed`
- **Location**:
  - Orchestrator: [`commands/run.rs`](../../crates/crorust/src/commands/run.rs#L140-L149), [`android/compiler/mod.rs`](../../crates/crorust/src/android/compiler/mod.rs#L177-L206), [`dynamic_platform.rs`](../../crates/crorust/src/download/dynamic_platform.rs#L146), [`commands/i/mod.rs`](../../crates/crorust/src/commands/i/mod.rs#L126-L135), [`cpio.rs`](../../crates/crorust/src/download/apple_pkg/cpio.rs#L617-L655)
  - Path policy & common: [`crorust-path-policy/src/lib.rs`](../../crates/crorust-path-policy/src/lib.rs#L626-L639), [`symlink.rs`](../../crates/crorust-common/src/symlink.rs#L5-L26), [`symlink.rs`](../../crates/crorust-common/src/symlink.rs#L138), [`symlink.rs`](../../crates/crorust-common/src/symlink.rs#L210), [`symlink.rs`](../../crates/crorust-common/src/symlink.rs#L303), [`symlink.rs`](../../crates/crorust-common/src/symlink.rs#L427), [`fs.rs`](../../crates/crorust-common/src/fs.rs#L127-L139), [`boundary_archive.rs`](../../crates/crorust-common/src/boundary_archive.rs#L959-L961), [`boundary_archive.rs`](../../crates/crorust-common/src/boundary_archive.rs#L1236), [`boundary_archive.rs`](../../crates/crorust-common/src/boundary_archive.rs#L1454), [`tar_archive.rs`](../../crates/crorust-common/src/tar_archive.rs#L329)
  - Android & Maven: [`registry/client/mod.rs`](../../crates/crorust-mvn/src/registry/client/mod.rs#L599), [`registry/client/mod.rs`](../../crates/crorust-mvn/src/registry/client/mod.rs#L674), [`registry/client/mod.rs`](../../crates/crorust-mvn/src/registry/client/mod.rs#L795-L798), [`registry/client/mod.rs`](../../crates/crorust-mvn/src/registry/client/mod.rs#L870), [`registry/client/mod.rs`](../../crates/crorust-mvn/src/registry/client/mod.rs#L936), [`pom_resolver.rs`](../../crates/crorust-mvn/src/registry/client/pom_resolver.rs#L115-L117), [`pom_resolver.rs`](../../crates/crorust-mvn/src/registry/client/pom_resolver.rs#L247-L249), [`pom_resolver.rs`](../../crates/crorust-mvn/src/registry/client/pom_resolver.rs#L540-L583), [`apk_container.rs`](../../crates/crorust-android/src/package/apk_container.rs#L420-L424)
  - Runtime stub: [`crorust-runtime-stub/src/main.rs`](../../crates/crorust-runtime-stub/src/main.rs#L237), [`crorust-runtime-stub/src/main.rs`](../../crates/crorust-runtime-stub/src/main.rs#L408), [`crorust-runtime-stub/src/main.rs`](../../crates/crorust-runtime-stub/src/main.rs#L598)
  - (`AGENTS.md` Invariant 37)
- **The Problem**: Several non-cleanup filesystem, parsing, and cache calls discard errors without distinguishing `ErrorKind::NotFound` from `EACCES`, `ELOOP`, `ENAMETOOLONG`, or malformed input. Notably:
  - `resolve_contained_path_with_virtual_links` (`crorust-path-policy`) swallows non-`NotFound` `symlink_metadata` errors, skipping symlink resolution.
  - `is_descendant_of_source` (`symlink.rs#L210`) falls back to uncanonicalized `probe` on error, weakening containment.
  - `CaseFoldCache` (`fs.rs#L127-L139`) caches an empty directory listing permanently if `read_dir` fails.
  - `commands/i/mod.rs` hides malformed `manifest.toml` via `.ok()`, and `pom_resolver.rs` logs `MVN_BOM_VERSION_IGNORED` / 404 parent POMs without calling `self.push_warning(...)`.
  - `registry/client/mod.rs` ignores `remove_file` failures when purging corrupted cached artifacts (Windows file locks leave poisoned artifacts behind silently).
- **Why It Matters**: Masked I/O failures turn recoverable configuration bugs into silent cache poisoning, skipped security checks, or confusing downstream errors.
- **Suggested Fix**: Explicitly match `Err(e) if e.kind() == ErrorKind::NotFound`, propagate all other errors with `.with_context(...)` (or `tracing::warn!` on best-effort `Drop` cleanup), push Maven warnings into `ResolutionOutput.warnings`, and drop the unreachable `remove_dir_all` calls in `cpio.rs`.
- **Effort & Risk**: `S` · regression risk `low`

### [SMELL-03] Four-way duplicated OpenPGP v4 signature verification pipeline
- **Severity / Status**: `medium` · `confirmed`
- **Location**: [`openpgp.rs`](../../crates/crorust-linux/src/appimage/openpgp.rs#L1115-L1205), [`openpgp.rs`](../../crates/crorust-linux/src/appimage/openpgp.rs#L1206-L1323), [`openpgp.rs`](../../crates/crorust-linux/src/appimage/openpgp.rs#L1324-L1454), [`openpgp.rs`](../../crates/crorust-linux/src/appimage/openpgp.rs#L1695-L1838) (`AGENTS.md` Invariant 39)
- **The Problem**: Subpacket parsing, critical-subpacket rejection, `0x99 || pk || ... || 0x04 0xFF || len` trailer hashing, `left16` verification, and `SelfIssuerMatch::Absent` error-skipping are copy-pasted across `0x20`, `0x1F`, `0x10..=0x13|0x30`, and detached `0x00`. This duplication has already drifted: `0x20` skips unsupported `hash_alg` under `SelfIssuerMatch::Absent`, whereas `0x1F` and `0x10..=0x13` immediately abort with `?`, rejecting valid keys carrying a third-party SHA-512 certification without an issuer subpacket.
- **Why It Matters**: Every OpenPGP security fix must be applied in four places, causing recurring divergence (see also [`SEC-10`](./07-security.md)).
- **Suggested Fix**: Extract a single `verify_v4_sig_packet` parameterized by a signature-class policy enum (`KeyRevocation`, `DirectKey`, `UserIdCert`, `DetachedDoc`), and split `openpgp.rs` (3,441 lines) into `{armor,packets,sign,verify}.rs`.
- **Effort & Risk**: `M` · regression risk `low`

### [SMELL-04] Duplicated X.509 RDN / directory string decoding in `crorust-windows` misses `UniversalString`
- **Severity / Status**: `medium` · `confirmed`
- **Location**: [`msix_container.rs`](../../crates/crorust-windows/src/package/msix_container.rs#L886-L939) vs [`identity_keypair.rs`](../../crates/crorust-common/src/crypto/identity_keypair.rs#L920-L936), [`identity_keypair.rs`](../../crates/crorust-common/src/crypto/identity_keypair.rs#L1132-L1150) (`AGENTS.md` Invariant 39, ADR-0005)
- **The Problem**: `format_windows_x500_dn` re-implements X.509 OID mapping and a partial `decode_directory_string` handling only `BMPString (0x1E)` and UTF-8, omitting `UniversalString (0x1C)` and `TeletexString` already decoded by `crorust_common::extract_x509_name_rdns` (already imported in the same file).
- **Why It Matters**: Certificates with `UniversalString` in their Subject DN emit corrupted UTF-32 bytes into `AppxManifest.xml` `Identity/@Publisher`, failing `rdns_match_windows_publisher` and Windows install (`0x80073CF0`).
- **Suggested Fix**: Reuse `extract_x509_name_rdns` / expose `decode_x509_directory_string` from `crorust-common` and remove the local copy in `msix_container.rs`.
- **Effort & Risk**: `S` · regression risk `low`

### [SMELL-05] Duplicated Apple sign/verify/path/CloudKit/trust boilerplate with diverging guards
- **Severity / Status**: `medium` · `confirmed`
- **Location**:
  - Mach-O file vs bytes verify & sign: [`macho.rs`](../../crates/crorust-apple/src/codesign/macho.rs#L1265-L1446), [`macho.rs`](../../crates/crorust-apple/src/codesign/macho.rs#L1480-L1772)
  - Bundle root resolution (diverging symlink/size guard): [`codesign/mod.rs`](../../crates/crorust-apple/src/codesign/mod.rs#L48-L84) vs [`codesign/bundle.rs`](../../crates/crorust-apple/src/codesign/bundle.rs#L450-L538)
  - Single-component filename validators: [`ipa/mod.rs`](../../crates/crorust-apple/src/ipa/mod.rs#L10-L22), [`director.rs`](../../crates/crorust-apple/src/bundle/director.rs#L613-L626), [`codesign/bundle.rs`](../../crates/crorust-apple/src/codesign/bundle.rs#L558-L574)
  - CloudKit subreport merge & X.509 trust boilerplate & `read_file_bounded`: [`codesign/bundle.rs`](../../crates/crorust-apple/src/codesign/bundle.rs#L742-L768), [`codesign/bundle.rs`](../../crates/crorust-apple/src/codesign/bundle.rs#L1283-L1298), [`macho.rs`](../../crates/crorust-apple/src/codesign/macho.rs#L1906-L1914), [`dmg/mod.rs`](../../crates/crorust-apple/src/dmg/mod.rs#L475-L483), [`staple.rs`](../../crates/crorust-apple/src/codesign/staple.rs#L112-L138), [`staple.rs`](../../crates/crorust-apple/src/codesign/staple.rs#L386-L396), [`codesign/cms.rs`](../../crates/crorust-apple/src/codesign/cms.rs#L193-L243)
  - Nested Universal slice identity check: [`codesign/bundle.rs`](../../crates/crorust-apple/src/codesign/bundle.rs#L927-L964)
  - (`AGENTS.md` Invariant 39)
- **The Problem**: Parallel implementations of Mach-O signing/verification, bundle root lookup, filename validation, and CloudKit ticket checking have drifted — most seriously, `codesign/mod.rs` skipped the symlink and size guards added to `bundle.rs` (see [`SEC-05`](./07-security.md)), and `bundle.rs` re-parses CloudKit CMS BER once per slice after `validate_cloudkit_cms_ticket_with_policy` already parsed it.
- **Why It Matters**: Security fixes land in only one copy while sibling copies remain exposed, and Universal apps waste CPU re-parsing BER payloads.
- **Suggested Fix**: Unify `macho.rs` signing/verification over `Read + Seek`, extract shared `validate_single_path_component`, `read_file_bounded`, and `merge_cloudkit_ticket_report` helpers, and delegate `extract_bundle_identifier_from_package` to `resolve_bundle_root`.
- **Effort & Risk**: `M` · regression risk `low`

### [SMELL-06] Triplicated `aapt.pb.Item` Protobuf encoders and duplicated APK v2/v3 codecs
- **Severity / Status**: `medium` · `confirmed`
- **Location**:
  - Proto encoders: [`xml_proto.rs`](../../crates/crorust-android/src/aab/proto/xml_proto.rs#L33-L153), [`table_proto.rs`](../../crates/crorust-android/src/aab/proto/table_proto.rs#L101-L145), [`xml_resource_compiler.rs`](../../crates/crorust-android/src/resources/xml_resource_compiler.rs#L476-L563)
  - v2/v3 codec & verify: [`v2_v3_codec.rs`](../../crates/crorust-android/src/package/authenticity/v2_v3_codec.rs#L589-L699), [`v2_v3_codec.rs`](../../crates/crorust-android/src/package/authenticity/v2_v3_codec.rs#L780-L904), [`verify.rs`](../../crates/crorust-android/src/package/authenticity/verify.rs#L540-L768)
  - (`AGENTS.md` Invariant 39)
- **The Problem**: Three hand-written encoders emit `aapt.pb.Item`/`Primitive`/`Reference` wire tags (`1..14`), and APK v2/v3 builders, parsers, and verifiers duplicate ~60 lines each differing only by `(min_sdk, max_sdk)`.
- **Why It Matters**: Any wire-tag update or `ParseBudget`/`u32::try_from` fix must be applied in 2–3 places simultaneously.
- **Suggested Fix**: Consolidate Protobuf item encoding into `aab/proto/wire.rs` and parameterize the v2/v3 signer codec/verifier on `Option<(u32, u32)>`.
- **Effort & Risk**: `S` · regression risk `low`

### [SMELL-07] Duplicated DER, lock-map, fingerprint, hex, JSON, XZ check, and R8/desugar version literals
- **Severity / Status**: `low` · `confirmed`
- **Location**:
  - DER length header parsing: [`cms.rs`](../../crates/crorust-common/src/crypto/cms.rs#L1062-L1135) (`split_der_tlv` vs `strip_der_tlv_header`)
  - In-process lock map: [`appimage/mod.rs`](../../crates/crorust-linux/src/appimage/mod.rs#L429-L455) vs [`lock.rs`](../../crates/crorust-common/src/lock.rs#L9-L22) (Linux copy omits `normalize_for_containment`)
  - Fingerprint normalization: [`openpgp.rs`](../../crates/crorust-linux/src/appimage/openpgp.rs#L540-L546) (strips `:`, `-`, space) vs [`trust.rs`](../../crates/crorust-common/src/crypto/trust.rs#L131-L133) (strips `:` only)
  - Hex encoders & verifier scaffolding: [`msix_zip.rs`](../../crates/crorust-windows/src/package/msix_zip.rs#L652-L659), [`authenticode.rs`](../../crates/crorust-windows/src/security/authenticode.rs#L509-L523), [`authenticode.rs`](../../crates/crorust-windows/src/security/authenticode.rs#L1239-L1296), [`authenticode.rs`](../../crates/crorust-windows/src/security/authenticode.rs#L1401-L1409)
  - Orchestrator duplicates: [`download/manager.rs`](../../crates/crorust/src/download/manager.rs#L134-L181) (`find_installed` vs `find_installed_in`), [`commands/i/mod.rs`](../../crates/crorust/src/commands/i/mod.rs#L375-L420) (JSON payload x2), [`commands/build.rs`](../../crates/crorust/src/commands/build.rs#L50-L58) vs [`core/args.rs`](../../crates/crorust/src/core/args.rs#L705-L713) (XZ rejection), hardcoded `"9.5.26"` / `"2.1.4"` in [`sdk_fetch.rs`](../../crates/crorust/src/download/sdk_fetch.rs#L277-L289), [`android/compiler/mod.rs`](../../crates/crorust/src/android/compiler/mod.rs#L445), [`packaging/android/stamp.rs`](../../crates/crorust/src/packaging/android/stamp.rs#L59)
- **The Problem**: Small utility functions and magic version strings (`DEFAULT_R8_VERSION`, `DEFAULT_DESUGAR_VERSION`) are duplicated across files and crates.
- **Why It Matters**: Updating R8/`desugar_jdk_libs` in `catalog.rs` silently desynchronizes stamp invalidation and `sdk_fetch.rs`, and fingerprint/lock-key normalization behaves slightly differently across platforms.
- **Suggested Fix**: Consolidate each duplicate into its canonical owner (`crorust-common`, `toolchain::catalog`, `download/manager.rs`, `authenticode.rs`).
- **Effort & Risk**: `S` · regression risk `low`

### [SMELL-08] Redundant API aliases, `.unwrap()` in MSIX deflate loop, and leftover draft lines
- **Severity / Status**: `low` · `confirmed`
- **Location**:
  - `RasterResizer` / `BoundaryZipArchive` aliases: [`raster_transform.rs`](../../crates/crorust-common/src/raster_transform.rs#L280-L417), [`boundary_archive.rs`](../../crates/crorust-common/src/boundary_archive.rs#L319-L321), [`boundary_archive.rs`](../../crates/crorust-common/src/boundary_archive.rs#L1477-L1570)
  - Unnecessary `.unwrap()` & inline test helpers: [`authenticode.rs`](../../crates/crorust-windows/src/security/authenticode.rs#L856), [`authenticode.rs`](../../crates/crorust-windows/src/security/authenticode.rs#L2227-L2254), [`msix_conformance_tests.rs`](../../crates/crorust-windows/tests/msix_conformance_tests.rs#L831-L855), [`mrm_tests.rs`](../../crates/crorust-windows/tests/mrm_tests.rs#L261-L282)
  - Swallowed ASN.1/non-UTF-8 helpers & dead lines: [`requirements.rs`](../../crates/crorust-apple/src/codesign/requirements.rs#L117-L148), [`requirements.rs`](../../crates/crorust-apple/src/codesign/requirements.rs#L223-L228), [`codesign/bundle.rs`](../../crates/crorust-apple/src/codesign/bundle.rs#L179-L183), [`codesign/bundle.rs`](../../crates/crorust-apple/src/codesign/bundle.rs#L255-L258), [`dmg/mod.rs`](../../crates/crorust-apple/src/dmg/mod.rs#L109-L111), [`staple.rs`](../../crates/crorust-apple/src/codesign/staple.rs#L579-L608), [`pki.rs`](../../crates/crorust-common/src/crypto/pki.rs#L204)
- **The Problem**: One-line synonym methods bloat public API docs right before `0.0.5`; `block.size.unwrap()` relies on an earlier loop invariant; non-UTF-8 bundle filenames silently turn into `""` via `.unwrap_or_default()`; minor dead/draft lines remain in `dmg/mod.rs`, `staple.rs`, and `pki.rs`.
- **Why It Matters**: Non-UTF-8 Apple bundle filenames silently produce corrupt `CodeResources` keys like `"Frameworks/"`, and redundant aliases confuse `docs.rs` consumers.
- **Suggested Fix**: Pick one canonical name per method in `RasterResizer`/`BoundaryZipArchive`, replace `.unwrap()` with `.context(...)`, propagate UTF-8 filename errors explicitly, and remove the dead/draft lines.
- **Effort & Risk**: `S` · regression risk `low`
