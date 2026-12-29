# `crorust` `v0.0.5` Release Code & Architecture Review — Summary

> **Baseline audited:** `v0.0.4` (`HEAD` at `8b9fed5`, 2026-12-29) · ~153,303 lines of Rust across 9 workspace crates, 11 `fuzz/` targets, 7 starter/framework templates, and 9 `Cargo.lock` files.
> **Authoritative criteria:** [`AGENTS.md`](../../AGENTS.md) (all 46 invariants — a superset of the 36 historical invariants — and ADRs `0001`–`0011`) plus retrospective lessons from [`plans/DOMAIN_EXPANSION_SUMMARY.md`](../../plans/DOMAIN_EXPANSION_SUMMARY.md).
> **Mode:** Review only. Zero source, test, config, template, script, or lockfile edits were made.

---

## 1. Workspace Health Snapshot

`crorust` enters the `v0.0.5` long-term stable milestone from a strong structural baseline. All 7 automated verification scripts pass, formatting passes, both `--features crorust/unstable-internals` and `--no-default-features` Clippy matrices pass, `rustdoc --no-default-features` passes with `-D warnings`, `fuzz/` type-checks cleanly, the 9-crate bottom-up dependency DAG is strictly honored, and all Tier-2 pure-Rust format crates enforce `#![forbid(unsafe_code)]`, zero `std::env` reads, and zero `println!`/`eprintln!` writes.

This audit uncovered **76 consolidated findings** (**2 Critical, 25 High, 39 Medium, 10 Low**) that should be resolved or explicitly triaged before cutting `v0.0.5` as an LTS milestone. The highest-risk clusters are:

1. **Post-signing payload smuggling and pre-trust OOM DoS** in `crorust-apple` and `crorust-windows` (`SEC-01`, `SEC-02`, `PERF-01`).
2. **Containment, amplification, and traversal gaps** across `crorust-common`, `crorust-path-policy`, `crorust-android`, `crorust-apple`, `crorust-mvn`, and `apple_pkg` (`SEC-03`–`SEC-09`).
3. **Broken cross-target/device paths and default-feature CI blind spots** (`ARCH-01`–`ARCH-04`, `ARCH-09`, `BLOAT-01`, `TEST-01`).
4. **SemVer surface leaks and stale dependencies** that would freeze avoidable breakage or unmaintained transitive crates into `v0.0.5` (`ARCH-10`, `BLOAT-02`, `BLOAT-06`, `SEC-16`).

### Findings by Dimension and Severity

| Report | Area | Critical | High | Medium | Low | Total |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| [`01-architecture.md`](./01-architecture.md) | Architecture, DAG, ADRs & API Surface | 0 | 9 | 4 | 1 | **14** |
| [`02-ai-code-smells.md`](./02-ai-code-smells.md) | Duplication, Swallowed Errors & Smells | 0 | 0 | 6 | 2 | **8** |
| [`03-performance.md`](./03-performance.md) | Performance, Streaming & Wire Formats | 0 | 4 | 5 | 1 | **10** |
| [`04-code-quality.md`](./04-code-quality.md) | Portability, Atomicity & Maintainability | 0 | 2 | 6 | 2 | **10** |
| [`05-bloat.md`](./05-bloat.md) | Dead Code, `deny.toml` & Dep Upgrades | 0 | 1 | 2 | 3 | **6** |
| [`06-tests.md`](./06-tests.md) | Test, CI & Fuzz Coverage Gaps | 0 | 1 | 6 | 0 | **7** |
| [`07-security.md`](./07-security.md) | Security, Containment, PKI & Supply Chain | 2 | 8 | 6 | 0 | **16** |
| [`08-documentation.md`](./08-documentation.md) | Docs, Rustdoc, CLI Help & Sync | 0 | 0 | 4 | 1 | **5** |
| **Total** | **All 8 Dimensions** | **2** | **25** | **39** | **10** | **76** |

> All 76 findings are labeled `confirmed` against inspected source code, lockfiles, or Stage 0 command output. Where runtime target-OS verification is still recommended (e.g., Windows `MAX_PATH`, live iOS LLDB, real `MakeAppx.exe`), the finding calls it out explicitly in its fix/verification notes.

---

## 2. Top 10 Highest-Leverage Findings

| Rank | ID(s) | Severity | Summary & Why It Must Be Addressed for `v0.0.5` |
| :-: | :--- | :---: | :--- |
| 1 | [`SEC-01`](./07-security.md#sec-01-unauthenticated-data-smuggling-via-apple-cs_superblob-alternate-slots-0x10000x1005-and-ad-hoc-csslot_signatureslot) | Critical | Apple DMG and Mach-O verifiers allow `CS_SuperBlob` alternate slots `0x1000..=0x1005` without inspecting or authenticating them, and ad-hoc Mach-Os skip `CSSLOT_SIGNATURESLOT` — enabling up to 64 MiB of unauthenticated payload smuggling inside a `TrustStatus::Trusted` DMG or signed Mach-O. |
| 2 | [`SEC-02`](./07-security.md#sec-02-unbounded-comp_bufresizecomp_len-0--zip64-min_comp--0-multi-gb-oom-dos-in-msix-verifier) | Critical | `verify_zip_block_map` calls `comp_buf.resize(comp_len, 0)` with no per-block upper bound before reading from disk, and `verify_axcd_and_axpc` falls back to `min_comp = 0` on ZIP64 entries — allowing a ~10 KiB self-signed MSIX to trigger a multi-GB OOM kill before trust evaluation runs. |
| 3 | [`SEC-03`](./07-security.md#sec-03-exponential-symlink-dag-copy-bomb-bypasses-extractionlimittracker-in-boundary_archivers) | High | `measure_copy_bytes_within_budget` never pops visited directories on backtrack, whereas `copy_dir_all` copies diamond-DAG symlinks on every branch without any byte cap — turning a depth-10 DAG into a 1,024× disk-exhaustion bomb on unprivileged Windows/copy-fallback hosts. |
| 4 | [`SEC-04`](./07-security.md#sec-04-windows-unc-prefixes-bypass-path-policy-ads-reserved-device-names-and-trailing-dots-unchecked) | High | `sanitize_relative_path` and `normalize_zip_entry_path` rewrite leading `\\server\share` / `//server/share` UNC paths instead of rejecting them, and omit Windows ADS (`:`), reserved device names (`CON`, `NUL`, `COM1`..`9`), and trailing dots/spaces. |
| 5 | [`SEC-05`](./07-security.md#sec-05-symlink-containment-escapes-in-resourcetreeirvisit_res_dir-and-extract_bundle_identifier_from_package) | High | `ResourceTreeIr::visit_res_dir` (`crorust-android`) and the macOS/iOS branches of `extract_bundle_identifier_from_package` (`crorust-apple`) follow uncontained symlinks outside the root directory, allowing arbitrary host file reads from untrusted AARs or `.app` bundles. |
| 6 | [`SEC-06`](./07-security.md#sec-06-unbounded-xml-nesting-depth-in-merge_manifest_xml_str-raw_node_stack--stack-overflow-dos) | High | `ManifestMergeState::handle_element` pushes onto `raw_node_stack` with zero depth limit (and `fuzz_android_xml_and_ninepatch` directly calls it), enabling an immediate stack-overflow crash on deeply nested AAR manifests. |
| 7 | [`SEC-07`](./07-security.md#sec-07-authenticated-url-injection-in-crorust-mvn-url_matches_repo_prefix-and-snapshot-metadata) | High | `url_matches_repo_prefix` permits `..`, `?`, `#`, and `%2e%2e` when attaching Basic/Bearer credentials from lockfile URLs, and remote `-SNAPSHOT` `ts_ver` strings are interpolated raw into authenticated HTTP URLs. |
| 8 | [`ARCH-01`](./01-architecture.md#arch-01-cross-architecture-host-library-contamination-in-elf_resolver-dt_rpathdt_runpath), [`ARCH-02`](./01-architecture.md#arch-02-crorust-build--p-ios-without--a-on-x86_64-resolves-x64--device-and-planrs-misclassifies-x86_64-simulator), [`ARCH-03`](./01-architecture.md#arch-03-physical-ios-lldb-debugging-fails-due-to-mismatched--s-crorust_lldbcmd-working-directory) | High | Three direct cross-platform/device correctness bugs: `elf_resolver` can bundle wrong-arch host `.so` files from `DT_RPATH`/`DT_RUNPATH`; `crorust build -p ios` without `-a` on x86_64 selects impossible `X64 + Device` (and `BuildPlan::required_sdks` misclassifies `x86_64-apple-ios` simulator); physical iOS `lldb` launches with `-s crorust_lldb.cmd` from `work_dir` instead of the temp script path. |
| 9 | [`ARCH-09`](./01-architecture.md#arch-09-wave2_remediation_tests-breaks-default-feature---all-targets-builds), [`BLOAT-01`](./05-bloat.md#bloat-01-root-cause-of-all-20-stage-0-default-feature-dead-code-errors-mis-gated-helpers--dead-code), [`TEST-01`](./06-tests.md#test-01-ci-never-runs-default-feature-cargo-clippy---workspace---all-targets----d-warnings) | High | Default-feature `cargo clippy --workspace --all-targets -- -D warnings` fails right now with `E0432` in `wave2_remediation_tests.rs` (missing `required-features = ["unstable-internals"]`) plus 20 dead-code/unused-import errors in `crorust (lib test)`. CI never runs this exact command. |
| 10 | [`ARCH-10`](./01-architecture.md#arch-10-v005-lts-public-api-semver-hazards-leaked-third-party-types-and-non-exhaustive-structs), [`BLOAT-06`](./05-bloat.md#bloat-06-v005-dependency-upgrade--supply-chain-modernization-matrix), [`SEC-16`](./07-security.md#sec-16-supply-chain-audit-advisories-across-the-9-lockfiles) | Medium | Stabilizing `v0.0.5` before cleaning leaked third-party types (`pubgrub 0.2.1`, `rasn`/`rasn-pkix 0.30`, `zip 9.0`) and adding `#[non_exhaustive]` on spec/options structs locks breaking upgrades into future `0.0.5.x` patches. Upgrading `indicatif 0.17 -> 0.18.6` removes unmaintained `number_prefix 0.4.0` from root/`fuzz`. |

*(Also notable High bugs: [`PERF-01`](./03-performance.md#perf-01-dmg-verifier-allows-page_size_shift-19--128-kib-stack-buffer-per-page), [`PERF-02`](./03-performance.md#perf-02-bufwriterstream_position-called-twice-per-chunk-on-spilled-msix-entries), [`PERF-03`](./03-performance.md#perf-03-parsebudget-gaps-in-androidchunk-and-missing-caps-in-apk-sig-block-parsers), [`PERF-04`](./03-performance.md#perf-04-unbounded-reads-of-infoplist-provisioning-profiles-maven-sidecars-eocd-and-rasterresizer), [`QUAL-01`](./04-code-quality.md#qual-01-bare-filename-output_path-fails-with-enoent-in-windows-packager), [`QUAL-02`](./04-code-quality.md#qual-02-utf-8-char-boundary-panic-in-mrmpripackagebuilderadd_asset_scale_variants), [`ARCH-05`](./01-architecture.md#arch-05-aabadd_resources_with_framework-silently-drops-framework_table-on-manifest-re-encode), [`ARCH-06`](./01-architecture.md#arch-06-windowspackagecontainer-mis-packages-appxmetadatacodeintegritycat), [`ARCH-07`](./01-architecture.md#arch-07-staple_ticket_to_app-and-extract_cdhash_20_hex-only-inspect-primary-slice), [`ARCH-08`](./01-architecture.md#arch-08-assemble_linux_package_with_options-deletes-returned-appdir-when-appdir_only-is-true-and-appdir_root-is-none), [`SEC-08`](./07-security.md#sec-08-yaaextractor-lacks-8b9fed5-pre-validation-and-import_xcode_sdks-writes-complete-before-cross-fs-copy), [`SEC-09`](./07-security.md#sec-09-cpioextractor-omits-symlink-payload-bytes-from-budget-and-silently-drops-orphaned-hardlinks), and [`SEC-10`](./07-security.md#sec-10-evaluate_pinned_openpgp_policy-ignores-now_unix-duplicate-subpacket-27-revocation-time-and-armor-header-smuggling).)*

---

## 3. Blast-Radius & Committed Asset Impact Matrix

Per [`AGENTS.md`](../../AGENTS.md) §2.3, several findings touch sources tied to committed binary or mirrored artifacts. Any remediation plan touching these sources **must** regenerate and verify the corresponding target:

| Findings Touching Source | Source Directory / File | Affected Committed / Bundled Artifact(s) | Required Sync & Verify Commands |
| :--- | :--- | :--- | :--- |
| `SEC-04`, `QUAL-03`, `QUAL-09`, `SEC-14` | `crates/crorust-path-policy/**`, `crates/crorust-runtime-stub/**`, root `Cargo.toml` `version` | `crates/crorust-linux/assets/runtime-{x86_64,aarch64}` | `bash scripts/build-appimage-runtimes.sh` && `bash scripts/verify-appimage-runtimes.sh` |
| `DOC-01`, `DOC-05` | `docs/*.md`, `docs/crates/*.md` (17 canonical files) | `crates/*/docs/*.md` (17 rustdoc mirrors) | `python3 scripts/sync-docs.py` && `bash scripts/verify-docs-sync.sh` && `python3 scripts/verify-doc-links.py` |
| `DOC-05` (if `templates/minimal/` touched) | `templates/minimal/**`, `templates/*/template.toml` | `crates/crorust/assets/template.tar.zst`, `template_manifests/*.toml` | `CRORUST_REFRESH_TEMPLATE_ARCHIVE=1 cargo build -p crorust --lib` && `bash scripts/verify-template-archive.sh` |
| `BLOAT-06`, `SEC-16` | `Cargo.toml`, `crates/*/Cargo.toml`, `templates/*/Cargo.toml` | 9 lockfiles (`Cargo.lock`, `fuzz/Cargo.lock`, 7 `templates/*/Cargo.lock`) | `cargo check --manifest-path fuzz/Cargo.toml --locked` && 9-lockfile `cargo audit --deny unsound --deny yanked -f <lockfile>` |
| `DOC-03` (if CLI subcommands change) | `crates/crorust/src/cli.rs` | `.agents/skills/{crorust,crorust-release-signing,crorust-workspace-dev}/` | `python3 scripts/verify-agent-skills.py` && `python3 -m unittest scripts/tests/test_verify_agent_skills.py` |

*(No schema drift was found between `ManifestConfig` (`deny_unknown_fields`), `config/merge.rs`, and `templates/minimal/manifest.toml` in this review.)*

---

## 4. What's Solid

- **Strict 9-crate bottom-up DAG & Tier-2 purity:** Confirmed across every `crates/*/Cargo.toml`: `crorust-path-policy` has zero external dependencies; format crates depend only on `crorust-common` (with `default-features = false` minimal feature sets) and `crorust-path-policy`; zero cross-format dependencies; zero `std::env` calls or `println!`/`eprintln!` writes; `#![forbid(unsafe_code)]` on all Tier-0/Tier-2 crates.
- **Apple Notary v2, S3 SigV4, XAR, CoreEntitlements & HFSX:** Strong secret hygiene (`Zeroizing`, error redaction, `redirect::Policy::none()` on S3 SigV4), streaming `HashingReader` + XAR signature verification, page-0 circular-hash safety in Mach-O codesigning with 2 MiB Rayon batching, UTF-8 byte-sorted CoreEntitlements DER (`0xfade7172`), `.9.1`/`.9.2` CMS attributes, TN1150 NFD HFSX with GPT protective MBR and parallel 1 MiB `UDZO` compression.
- **Android APK v2/v3/v3.1 & Maven solver:** AOSP-aligned anti-downgrade (`0xbeeff00d` v2->v3, `0x559f8b02` v3.0->v3.1), 1-to-1 signature/digest algorithm parity, Proof-of-Rotation chain validation, duplicate ZIP CD rejection, `crorust-mvn` zero-`zip` invariant with `.mvn-part` atomic staging outside network I/O, and solid CDCL/PubGrub exclusion & KMP `.module` handling.
- **Windows MSIX Authenticode & MRM bounds:** `SignedData.version = 1` (`AttachedPkcs7RawAny`) avoiding `0x80092009`, `FlushCompress::Full` (`Z_FULL_FLUSH`) independent 64 KiB blocks with `BLOCK_SIZE + 1` verification, `PKCX` header, RFC 3161 counter-signature `genTime` + `tsa_trusted` validation, deterministic ZIP64 EOCD tail matching `MakeAppx.exe`, and `ParseBudget` caps across MRM sections.
- **Linux AppImage & `runtime-stub` hardening:** `0o700` atomic mount dir creation, `O_CREAT | O_EXCL` writes, `fchmod(mode & 0o0777)` stripping SUID/SGID/sticky bits, deepest-first deferred directory permissions, `LazyFile` `EMFILE` defense, `backhand >= 0.25` Gzip-only avoiding `liblzma`, real `gpg --verify` interop tests, and `write_secret_file` (`0o600` + `O_NOFOLLOW` + atomic rename).
- **Orchestrator & CI discipline:** Exhaustive struct destructuring in `ManifestConfig::merge`, `task::run` redirecting child output to stderr during `--json`, `127.0.0.1` ADB debug bind, SHA-pinned GitHub Actions with `persist-credentials: false`, and fail-closed `ci_summary_gate.py`.

---

## 5. Stage 0 Verification Results & Skipped Checks

| Check / Command | Result | Key Detail |
| :--- | :---: | :--- |
| `bash scripts/verify-docs-sync.sh` | PASS | All 17 doc mirrors and 8 `mermaid-header.html` copies match. |
| `python3 scripts/verify-doc-links.py` | PASS | 76 Markdown files checked (note: `docs/articles/*.md` scanned twice; see [`TEST-07`](./06-tests.md)). |
| `python3 scripts/verify-agent-skills.py` | PASS | 3 skills valid with CLI/template parity. |
| `python3 scripts/verify-workspace-invariants.py` | PASS | 0 env mutations, 0 Tier-2 env reads, 0 `ProgressDrawTarget::stdout` calls. |
| `python3 scripts/verify-seo.py` | PASS | SEO, JSON-LD, backlinks, `og-card.png`, and 7 templates valid. |
| `bash scripts/verify-appimage-runtimes.sh` | PASS | `runtime-{x86_64,aarch64}` v0.0.4, `AI\x02`, static-PIE, zeroed 16 KiB sig sections. |
| `bash scripts/verify-template-archive.sh` | PASS | `template.tar.zst` and 7 `template_manifests/*.toml` match live `templates/`. |
| `cargo fmt --all -- --check` | PASS | Clean formatting. |
| `cargo clippy --workspace --all-targets --features crorust/unstable-internals --locked -- -D warnings` | PASS | Clean under `unstable-internals`. |
| `cargo clippy --workspace --lib --bins --no-default-features --locked -- -D warnings` | PASS | Clean under `--no-default-features` (`--lib --bins` only). |
| `cargo clippy --workspace --all-targets -- -D warnings` (default features) | **FAIL** | `E0432` in `wave2_remediation_tests.rs` + 20 lib-test dead-code/unused-import errors (`ARCH-09`, `BLOAT-01`). |
| `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --no-default-features` | PASS | Zero rustdoc warnings. |
| `cargo check --manifest-path fuzz/Cargo.toml --locked` | PASS | All 11 fuzz targets type-check. |
| `python3 -m unittest discover -s scripts/tests -v` | PASS | All Python script tests pass. |
| `cargo deny check` | PASS (5 warn) | 2 unnecessary skips (`itertools`, `quick-error`) + 3 unmatched licenses (`OpenSSL`, `Unicode-DFS-2016`, `bzip2-1.0.6`). |
| `cargo audit --deny unsound --deny yanked -f <lockfile>` (9 lockfiles) | **2 FAIL / 7 PASS (warn)** | Root/`fuzz`: `chrono 0.4.46` + `number_prefix 0.4.0` (unmaintained). `templates/dioxus`: 3 denied unsound (`glib`, `rand`, `tao`). `templates/iced`: 1 denied unsound (`lru 0.16.4`). Other templates: unmaintained warnings only. |
| `cargo tree --workspace --duplicates --depth 1` | OK | Expected upstream duplicates (`getrandom`, `itertools`, `miniz_oxide`, `quick-error`, `syn`, `thiserror`, `toml_*`, `winnow`). |
| `cargo update --dry-run` + crates.io API check | OK | 15 compatible updates + full direct-dep version delta captured in [`05-bloat.md`](./05-bloat.md). |

### Unreviewed Areas & Skipped Checks
- **Full `cargo test --workspace` and template builds:** Skipped per review token discipline; no code changes were made, and `cargo test --workspace` will currently fail to compile `wave2_remediation_tests.rs` and `crorust (lib test)` under default features (`ARCH-09`, `BLOAT-01`).
- **Live target-OS runtime verification:** macOS Gatekeeper/notary, physical iOS `lldb`/CoreDevice, Windows `MakeAppx.exe`/`Crypt32`/`MAX_PATH` (`\\?\`), and Android emulator ART/Play Store checks were not executed on this Linux review host.
- **`cargo publish --workspace --dry-run`:** Skipped (expected to fail before bumping `0.0.4` -> `0.0.5` on crates.io).
- **`scripts/check-release-assets.sh` & `scripts/verify-containers/*`:** Skipped to avoid external SDK range-GETs and container rebuilds during a read-only code review.
- **`cargo-outdated` / `cargo-udeps`:** Not installed on this host; crates.io latest-version inspection ran via Python stdlib against the crates.io API instead.
