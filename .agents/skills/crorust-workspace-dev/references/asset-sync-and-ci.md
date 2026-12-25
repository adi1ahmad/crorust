# Asset Sync, Local Dogfood & CI Workflows

## 1. Local CI Dogfood Runner (`scripts/local_ci_dogfood_test.sh`)

`./scripts/local_ci_dogfood_test.sh` mirrors `.github/workflows/ci.yml` locally:

```bash
./scripts/local_ci_dogfood_test.sh --doctor               # Inspect host prerequisites
./scripts/local_ci_dogfood_test.sh --fix-deps             # Install missing nightly targets/trunk
./scripts/local_ci_dogfood_test.sh --tier 1               # Full lint, test, audit, doc, skill & supply-chain gate
./scripts/local_ci_dogfood_test.sh --tier 2               # Build release CLI -> ./bin/crorust
./scripts/local_ci_dogfood_test.sh --tier 3               # Template init E2E smoke test
./scripts/local_ci_dogfood_test.sh --tier 4 --platform android,linux  # Showcase multi-target packaging
./scripts/local_ci_dogfood_test.sh --all                  # Run all tiers end-to-end
```

---

## 2. Script Reference (`scripts/`)

| Script | Purpose |
| :--- | :--- |
| `python3 scripts/sync-docs.py` (`--check`) | Syncs canonical `docs/**/*.md` files into `crates/*/docs/*.md` with GitHub blob/tree links for `docs.rs`. |
| `bash scripts/verify-docs-sync.sh` | Runs `sync-docs.py --check` and verifies byte-for-byte parity across all 8 `mermaid-header.html` copies. |
| `python3 scripts/verify-doc-links.py` | Validates every local Markdown link and `#heading-anchor` across `README.md`, `AGENTS.md`, `docs/`, `crates/*/README.md`, `templates/*/README.md`, and `.agents/skills/`. Forbids `file://` links. |
| `python3 scripts/verify-agent-skills.py` | Validates `.agents/skills/*` against `agentskills.io`, progressive-disclosure limits, invisible Unicode, and live CLI/template parity. |
| `bash scripts/verify-template-archive.sh` | Verifies committed `crates/crorust/assets/template.tar.zst` matches `templates/minimal/` byte-for-byte and all 7 `template_manifests/*.toml` match `templates/*/template.toml`. |
| `bash scripts/build-appimage-runtimes.sh` | Cross-compiles `crorust-runtime-stub` (`--profile stub-release`) for `x86_64` & `aarch64` musl as static-PIE `ET_DYN` with 16 KiB `.sha256_sig`/`.sig_key` sections and `AI\x02` magic. |
| `bash scripts/verify-appimage-runtimes.sh` | Verifies embedded AppImage stubs have `AI\x02` magic, zero `NEEDED` libs, matching workspace version, zero leaked host paths, and zero-filled 16 KiB signature sections. |
| `bash scripts/fetch-ci-logs.sh` & `python3 scripts/analyze-ci-log.py` | Downloads GitHub Actions logs into `.ci-logs/` and parses structured failure reports (`python3 -m unittest scripts/tests/test_analyze_ci_log.py`). |
| `bash scripts/check-release-assets.sh` | HTTP range-GET reachability check for every URL in `crates/crorust/src/toolchain/catalog.rs`. |
| `scripts/verify-containers/verify_{android,appimage,apple,web}.sh` & `verify_msix.ps1` | Tier 3 native container verifiers for packaged `.apk`/`.aab`, `.AppImage`, `.app`/`.dmg`/`.ipa`, Web `dist/`, and `.msix`. |

---

## 3. 3-Tier GitHub Actions Architecture (`.github/workflows/ci.yml`)

- **Tier 1:** Fast gates (`tier1-linux`, `tier1-msrv`, `tier1-nix`, `tier1-windows`) + inline release CLI staging on Linux/Windows, alongside single-VM `macos-ci` (with conditional `macos-ci-fallback` to `macos-26` if `macos-15` fails to acquire a runner).
- **Tier 2:** Parallel scaffolding E2E smoke tests (`tier2-smoke-{linux,windows}`) and 6-way parallel dogfood matrices (`tier2-dogfood-{linux,windows}`).
- **Tier 3:** Decoupled native OS-loader verification (`tier3-verify-ubuntu-via-{linux,windows,macos}` and `tier3-verify-windows-via-{windows,linux,macos}`). Native Apple verification (`codesign`/`hdiutil`/`fsck_hfs`) for all 3 builder hosts runs inside `macos-ci`.
- **Gate Summary:** `scripts/ci_summary_gate.py` cross-checks job outputs against the GitHub Jobs REST API step timeline so a 0-step macOS queue timeout records `runner-unavailable` while any started-step failure or mid-run timeout always fails CI.
