# ADR-0008: Canonical `docs/` Source-of-Truth, Crate Mirrors, and Executable Doc Checks

- **Status:** Implemented (Phase 2 Stage E; hardened in v0.0.4)
- **Date:** 2026-12-24

## Context

`crorust` publishes documentation both in the repository root (`docs/`) for GitHub/website readers and inside individual crates (`crates/crorust/docs/`, `crates/crorust-android/docs/`, `crates/crorust-apple/docs/`, `crates/crorust-common/docs/`, `crates/crorust-linux/docs/`, `crates/crorust-mvn/docs/`, `crates/crorust-windows/docs/`) so `cargo doc` / `docs.rs` embeds complete architectural guides via `#[doc = include_str!(...)]`. Maintaining these copies by hand leads to drift, broken relative links on `docs.rs`, and stale configuration examples that no longer match `ManifestConfig` (`#[serde(deny_unknown_fields)]`).

## Decision

1. **Single Canonical Source of Truth:** Root `docs/` (together with `templates/minimal/manifest.toml` for configuration reference) is the authoritative source for all human-edited architectural and user documentation.
2. **Generated & Link-Rewritten Crate Mirrors:** Crate-local `crates/*/docs/` files are treated as synchronized mirrors derived from `docs/`, with relative repository links rewritten as needed so intra-doc and `docs.rs` links resolve cleanly when packaged into standalone `.crate` tarballs.
3. **Executable Documentation Checks:** Integration tests (such as `crates/crorust/tests/config_doc_tests.rs` and `crates/crorust/tests/config_tests.rs`) validate that documented manifest examples parse under `#[serde(deny_unknown_fields)]`, that `templates/minimal/manifest.toml` covers all supported fields, and that crate doc mirrors do not silently diverge from `docs/`.

## Consequences

- **Positive:** Prevents documentation drift between GitHub, `crorust.com`, and `docs.rs`.
- **Positive:** Catches stale TOML snippets and broken doc references in CI before release.
- **Negative:** Contributors editing `docs/` must regenerate or sync the corresponding `crates/*/docs/` mirrors rather than editing crate mirrors directly.
