# ADR-0011: Resilient Shared-VM CI, Fail-Closed Telemetry & Complete Artifact Coverage

- **Status:** Implemented (v0.0.4)
- **Date:** 2026-12-26

## Context

Consolidating macOS CI tiers onto a single unified VM (`macos-all-in-one`) reduced runner queue starvation, but introduced two operational hazards:
1. Immediate `SIGKILL` timeouts bypassed `verify_apple.sh` and `verify_web.sh` cleanup traps, leaking mounted `/dev/diskN` DMG devices, temporary certificates in `/Library/Keychains/System.keychain`, or orphan Chromium processes across subsequent steps on the same VM.
2. Transient GitHub API (`gh api`) 502/503/504 errors could either abort long runs or return empty job payloads that `ci_summary_gate.py` misclassified as `runner-unavailable` (exit 0), masking real timeouts.

In addition, hardcoded lists left blind spots: `ci.yml` audited only 3 of 9 `Cargo.lock` files, `scaffolding-smoke-test` skipped `rust_toolchain = "nightly"` templates (`templates/gpui`), and `build_manual_diagrams.sh --check` depended on gitignored `.cache/` files.

## Decision

1. **Graceful Process-Group Cleanup on Shared Runners (Invariant 46):** Spawn stateful verification scripts (`verify_apple.sh`, `verify_web.sh`) in dedicated process groups (`start_new_session=True`), send `SIGTERM` on timeout with a 10-second grace window before escalating to `SIGKILL`, pair every script with idempotent `INT`, `TERM`, and `EXIT` traps, and wrap blocking host commands (`hdiutil`, `codesign`, `fsck_hfs`, headless Chromium) with bounded sub-timeouts.
2. **Fail-Closed CI Telemetry & Cancellation Hygiene:** Retry transient `gh api` and `gh run download` calls with backoff; pass an explicit API-health sentinel to `ci_summary_gate.py` so telemetry fetch failures fail closed (`exit 1`) instead of masquerading as queue starvation; use `!cancelled() &&` rather than `always() &&` on fallback/tier-3 jobs; and enforce explicit `$LASTEXITCODE` checks in Windows PowerShell CI steps.
3. **Complete Dynamic Artifact Coverage:**
   - Iterate `cargo audit --deny unsound --deny yanked` and forbidden/EOL crate checks across all 9 lockfiles (`Cargo.lock`, `fuzz/Cargo.lock`, and `templates/*/Cargo.lock`).
   - Compile-check all 7 templates (including `nightly` templates such as `templates/gpui`) in `.github/actions/scaffolding-smoke-test/action.yml` and `scripts/local_ci_dogfood_test.sh --tier 3`.
   - Embed deterministic source hashes directly in committed manual SVG diagrams so `scripts/build_manual_diagrams.sh --check` runs cleanly without `mmdc`/`npx` or `.cache/`.

## Consequences

- **Positive:** Prevents cross-step VM contamination on shared macOS runners and eliminates silent false-green CI summaries.
- **Positive:** Guarantees that every template, lockfile, and committed diagram in the repository is continuously verified in both local and GitHub Actions CI.
- **Negative:** Adds minor retry/grace-window latency on failing CI jobs and requires keeping `templates/gpui/rust-toolchain.toml` synchronized with `RUST_NIGHTLY`.
