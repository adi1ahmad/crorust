# ADR-0003: `IntegrityVerifier` vs `TrustPolicy` & `VerificationReport` Split

- **Status:** Implemented (Phase 2 Stage E; hardened & amended in v0.0.4)
- **Date:** 2026-12-24 (amended 2026-12-26)

## Context

As documented in `crates/crorust-windows/src/security/authenticode.rs`, current verification routines (`verify_cms_signed_data`, `verify_appimage_signature`, APK/AAB signature checks) establish **structural integrity and embedded-signer self-consistency**: cryptographic signatures match the embedded certificate, and declared block/ZIP/manifest digests match the archive payload. They do **not** decide whether the embedded signer is trusted against a root store, pinned fingerprint, or expected publisher identity. Conflating cryptographic integrity with trust policy forces every format verifier to hardcode policy assumptions or silently pass untrusted self-signed keys.

## Decision

Separate package verification into two composable layers with a shared output model and a single canonical evaluation engine:

1. **`IntegrityVerifier` (format-level, pure-Rust):** Implemented per package format (`crorust-android`, `crorust-apple`, `crorust-windows`, `crorust-linux`). Verifies container structure, payload digests (e.g., APK Sig Block v2/v3/v3.1, MSIX `AXPC`/`AXCD`/`AXCT`/`AXBM`/`AXCI` digests, Mach-O `CS_SuperBlob` CDHashes), and CMS `SignedData` mathematical validity against the embedded leaf certificate, returning extracted signer metadata.
2. **`TrustPolicy` (policy-level, canonical in `crorust-common::crypto::trust`):** Evaluates the extracted signer chain and timestamps against caller-supplied rules—allowed root CAs, expected publisher DN / certificate SHA-256 pins, timestamping requirements, or explicit debug-certificate allowance—in **policy-before-debug** order (explicit pins and trust-store roots are evaluated before classifying a built-in debug certificate). X.509 path building uses **backtracking DFS** with full chain validation (validity window, BasicConstraints, multi-OID EKU allowlists with RFC 5280 critical-EKU enforcement, and root self-signature verification) inside each DFS branch so expired cross-signed intermediates backtrack cleanly to valid chains.
3. **`#[must_use] VerificationReport` & `TrustStatus::combine`:** Structured output annotated with `#[must_use]` so callers cannot silently discard nested sub-reports (such as stapled CloudKit tickets or multi-slice Fat Mach-O checks). Nested reports fold conservatively via `VerificationReport::merge_subreport` and the `TrustStatus::combine` lattice (weakest/most-untrusted status wins).

## Consequences

- **Positive:** Pure-Rust format crates remain policy-agnostic and free of host OS trust-store dependencies (`AGENTS.md` Invariant 9).
- **Positive:** Callers can enforce strict production trust policies in release/CI workflows while still inspecting structural integrity on debug-signed local builds.
- **Negative / Migration:** Existing `verify_*` functions that return `Result<()>` will need thin wrappers or updated signatures returning structured integrity facts for `TrustPolicy` evaluation.
