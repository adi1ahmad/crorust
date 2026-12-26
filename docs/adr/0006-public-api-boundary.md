# ADR-0006: `unstable-internals` Feature Gate Narrowing `crorust` Public API

- **Status:** Implemented (Phase 2 Stage E; hardened & amended in v0.0.4)
- **Date:** 2026-12-24 (amended 2026-12-26)

## Context

`crates/crorust/src/lib.rs` currently exposes almost all internal subsystems as `pub mod` (`android`, `apple_notary`, `cargo`, `cli`, `commands`, `config`, `core`, `devices`, `docs`, `packaging`, `packaging_cache`, `task`, `toolchain`) alongside top-level `pub use` re-exports. Because `crorust` is published as both a CLI binary and a library crate on crates.io, exposing every internal module unconditionally turns internal refactoring (such as introducing `BuildPlan` or `PackagingReport`) into SemVer-breaking changes and encourages external callers to couple to implementation details.

## Decision

Introduce an opt-in Cargo feature `unstable-internals` (disabled by default) in `crates/crorust/Cargo.toml`:

1. **Default Public Surface:** Without `unstable-internals`, `crorust` exports only the supported, SemVer-governed orchestration API (high-level `BuildPlan`, `ResolvedProject`, `PackagingReport`, `Deliverable`, `TrustPolicy`, `VerificationReport`, and top-level runner entrypoints) plus `docs`.
2. **Gated Internal Modules:** Internal implementation modules (`cargo`, `config`, `packaging`, `packaging_cache`, `toolchain`, `android`, `apple_notary`, `devices`, `core`, `cli`, `commands`, `task`) are marked `#[cfg(feature = "unstable-internals")] pub mod ...` (or `pub(crate)` when not enabled).
3. **Internal Tests & Binaries:** Integration tests or tools that intentionally inspect internal modules opt in via `--features unstable-internals` or `required-features = ["unstable-internals"]`.

## Consequences

- **Positive:** Establishes a clear, minimal public API boundary for `crorust` library consumers while allowing internal architecture to evolve freely.
- **Positive:** Prevents accidental external coupling to `SessionExecutionContext` or internal `packaging::*` helpers.
- **Negative / Migration:** Existing integration tests in `crates/crorust/tests/` that import internal modules must either migrate to the public orchestration API or declare `required-features = ["unstable-internals"]`.
