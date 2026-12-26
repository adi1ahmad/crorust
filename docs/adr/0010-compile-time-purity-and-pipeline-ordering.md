# ADR-0010: Compile-Time Purity Guardrails & Phase-Ordered Packaging Pipelines

- **Status:** Implemented (v0.0.4)
- **Date:** 2026-12-26

## Context

In `v0.0.4`, several critical workspace invariants—no `unsafe` code in orchestration/path-policy crates, no `println!`/`eprintln!` or `std::env` reads in pure-Rust Tier-2 format crates, no host `std::env::set_var` mutations, strict stdout purity for `--json` output, and correct ordering of resource staging, pruning, signing, and verification—were enforced only by prose rules in `AGENTS.md`. Relying on manual review allowed stray `eprintln!`, `std::env::var` reads, post-freeze IR mutations, stale staging artifacts, and pre-stapling digest calculations to slip into production code.

## Decision

1. **Compile-Time Memory & Print Guardrails (Invariant 44):**
   - Enable `#![forbid(unsafe_code)]` in `crorust-path-policy` and `crorust` (library and binary), and `#![cfg_attr(not(windows), forbid(unsafe_code))]` in `crorust-common`.
   - Enable `#![cfg_attr(not(test), deny(clippy::print_stdout, clippy::print_stderr))]` across all 7 Tier-2 library crates (`crorust-path-policy`, `crorust-common`, `crorust-android`, `crorust-apple`, `crorust-windows`, `crorust-linux`, `crorust-mvn`).
   - Enforce zero `std::env::set_var`/`remove_var` in `crates/*/src/**`, zero `std::env::var`/`var_os` in Tier-2 `src/**` (outside `#[cfg(test)]`), and zero `ProgressDrawTarget::stdout` in `crates/crorust/src/**` via `scripts/verify-workspace-invariants.py` in Tier 1 CI and `local_ci_dogfood_test.sh`.
   - Reserve `stdout` in `crates/crorust` strictly for machine-readable `--json` payloads and explicit final command output; route all banners, progress bars (`ProgressDrawTarget::stderr()`), child-process logs, and warnings to `stderr`.
2. **Phase-Ordered Packaging Pipelines (Invariant 45):**
   - **Stage-Before-Freeze:** Synthesize derived inputs (such as Android `res/xml/network_security_config.xml`) before freezing resource IR / symbol tables (`ResourceTreeIr` -> `ResourceTableIr` -> `R.java` -> DEX).
   - **Prune-On-Sync:** Prune stale entries from managed staging directories (`unpacked_aars/`, `.app/Contents/Resources`, stale stapled tickets) before assembling new packages.
   - **Finalize-Before-Hash & Verify-Before-Stamp:** Complete signing and notarization/stapling before computing `Deliverable` SHA-256 digests, and verify produced outputs before writing incremental stamp markers.

## Consequences

- **Positive:** Turns prose-only purity rules into automated compiler, Clippy, and Tier 1 CI failures.
- **Positive:** Eliminates stale-artifact leaks, `--json` stdout corruption, and post-freeze IR or digest mismatches across all platform packagers.
- **Negative:** Library crates must return structured diagnostics (`BuildWarning`, `VerificationReport`, `anyhow::Error`) instead of writing directly to terminal streams.
