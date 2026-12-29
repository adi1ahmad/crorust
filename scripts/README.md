# Developer & CI Scripts

Internal utilities for local CI simulation, diagnostics retrieval, log analysis, and asset validation.

| Script | Purpose |
| :--- | :--- |
| `local_ci_dogfood_test.sh` | Runs the full multi-tier CI pipeline locally (Tier 1 lint/unit tests, Tier 2 binary staging, Tier 3 packaging, and Tier 4 cross-target builds). Supports `--doctor` to inspect required host tools. |
| `fetch-ci-logs.sh` | Retrieves workflow run logs, failed step logs, and platform build artifacts from GitHub Actions via `gh` or `GITHUB_TOKEN`. |
| `analyze-ci-log.py` | Parses raw GitHub Actions logs (`gh run view --log`) to extract failing steps, rule-based diagnoses, and test summaries into Markdown or JSON. |
| `ci_summary_gate.py` | Evaluates GitHub Actions CI and Nightly gates fail-closed by combining job `outputs` with the Jobs REST API step ledger, distinguishing 0-step macOS queue starvation from telemetry fetch failures, real step failures, or timeouts. |
| `verify-agent-skills.py` | Validates all `.agents/skills/*` packages against the `agentskills.io` spec (YAML frontmatter, progressive-disclosure limits, relative links, zero invisible Unicode) and checks live CLI subcommand and template ID parity. |
| `verify-workspace-invariants.py` | Statically enforces Invariant 44 (`ADR-0010`): zero `std::env::set_var`/`remove_var` in `crates/*/src/**`, zero `std::env::var`/`var_os` in Tier-2 format crates, and zero `ProgressDrawTarget::stdout` in `crates/crorust/src/**`. |
| `verify-seo.py` | Validates SEO metadata, JSON-LD, backlinks, `og-card.png`, `llms.txt` budgets, and 7-template page parity. |
| `tests/test_verify_seo.py` | Unit tests for `verify-seo.py` covering JSON-LD, invisible Unicode, keyword overflow, and template page parity. |
| `tests/test_analyze_ci_log.py` | Unit tests for `analyze-ci-log.py` covering log parsing, failure classification, disk-full diagnosis, and JSON/Markdown output. |
| `tests/test_ci_summary_gate.py` | Unit tests for `ci_summary_gate.py` covering full/degraded/failover modes, API-failure fail-closed handling, and timeout-with-dropped-outputs regressions. |
| `tests/test_ci_workflow_hygiene.py` | Unit tests validating GitHub Actions workflow invariants (`!cancelled() &&`, lockfile loops, action pinning, and summary wiring). |
| `tests/test_verify_agent_skills.py` | Unit tests for `verify-agent-skills.py` covering frontmatter validation, link checks, and CLI/template parity checks. |
| `check-release-assets.sh` | Periodically tests that all external toolchain download URLs in `toolchain/catalog.rs` are reachable and resolve with HTTP 200. |
| `build-appimage-runtimes.sh` | Cross-compiles the static-PIE musl `crorust-runtime-stub` binaries (`runtime-x86_64`, `runtime-aarch64`) and embeds them into `crates/crorust-linux/assets/`. |
| `verify-appimage-runtimes.sh` | Verifies the committed `crorust-linux` AppImage runtime stubs (ELF64 static-PIE headers, `AI\x02` magic bytes, 16 KiB `.sha256_sig`/`.sig_key` sections, and zero dynamic dependencies). |
| `sync-docs.py` | Synchronizes all 17 canonical `docs/` markdown files into `crates/*/docs/` Rustdoc mirrors while rewriting relative repository links to GitHub URLs (`--check` verifies zero drift and fails on unmapped `docs/*.md` or `docs/crates/*.md` files). |
| `verify-docs-sync.sh` | Ensures all 17 `docs/` <-> `crates/*/docs/` markdown pairs (via `sync-docs.py --check`) and 8 `mermaid-header.html` copies are in sync (enforced in CI Tier 1). |
| `verify-doc-links.py` | Validates every local Markdown file link and `#heading-anchor` across `README.md`, `AGENTS.md`, `scripts/README.md`, `docs/**/*.md`, `crates/*/README.md`, and `templates/*/README.md` (and forbids `file://` links). |
| `verify-template-archive.sh` | Verifies the embedded `minimal` starter template archive (`crates/crorust/assets/template.tar.zst`) matches `templates/minimal/` cleanly and verifies all 7 `crates/crorust/assets/template_manifests/*.toml` manifests against `templates/*/template.toml`. |
| `build_manual_diagrams.sh` | Renders Mermaid diagrams from the documentation into SVG assets for the interactive showcase manual. |
| `sanitize_svg.py` | Normalizes and sanitizes rendered SVG diagrams for deterministic embedding in web and egui views. |
| `verify-containers/verify_android.sh` | Tier 3 native Android verification: validates APK/AAB structure, 16KB `.so` alignment, AXML/ARSC tables, and APK Signature Scheme v2/v3/v3.1 via `apksigner` / `aapt2`. |
| `verify-containers/verify_appimage.sh` | Tier 3 Linux AppImage verification: executes the Type-2 AppImage runtime stub, checks FUSE-free Gzip SquashFS extraction, and validates OpenPGP v4 `.sha256_sig`/`.sig_key` signatures. |
| `verify-containers/verify_apple.sh` | Tier 3 / inline macOS/iOS verification: audits `.app`, `.dmg`, and `.ipa` bundles with native macOS `codesign --verify` and `hdiutil`. |
| `verify-containers/verify_msix.ps1` | Tier 3 Windows MSIX verification: inspects OPC package structure, 64KB block map, `resources.pri`, and Authenticode PKCS#7 / RFC 3161 signatures via `Get-AuthenticodeSignature`. |
| `verify-containers/verify_web.sh` | Tier 3 WebAssembly verification: validates the compiled `dist/` bundle (`index.html`, `.wasm`, JS glue) and runs a headless HTTP smoke check. |

### Running the Local CI Runner

```sh
# Pre-flight environment check
./scripts/local_ci_dogfood_test.sh --doctor

# Run unit checks only (Tier 1)
./scripts/local_ci_dogfood_test.sh --tier 1

# Run full multi-tier local CI
./scripts/local_ci_dogfood_test.sh --all
```
