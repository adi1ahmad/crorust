# ADR-0002: Explicit `Deliverable`, `BuildWarning`, and `PackagingReport` Contract

- **Status:** Implemented (Phase 2 Stage E; hardened & amended in v0.0.4)
- **Date:** 2026-12-24 (amended 2026-12-26)

## Context

Packaging pipelines in `crates/crorust/src/packaging/` currently return ad-hoc `PathBuf` or `Vec<PathBuf>` values while emitting non-fatal diagnostics (such as debug-signing fallbacks, missing optional metadata, or incremental cache hits) directly to stderr or `tracing` logs. Downstream callers—including `commands/build.rs`, `commands/deploy.rs`, CI integrations, and library consumers—lack a structured, machine-readable summary of what artifacts were produced, their SHA-256 digests, and any non-fatal warnings encountered.

## Decision

Standardize the return contract of `crorust`'s packaging orchestrator around three explicit types and a single canonical deliverable planner:

1. **`Deliverable` & `plan_deliverables`:** `plan_deliverables` (`crates/crorust/src/packaging/deliverable.rs`) is the single source of truth computing `Vec<PlannedDeliverable>` across all platforms, multi-arch targets, Web `dist/` bundles, and custom Apple `CFBundleName` layouts. Each produced `Deliverable` records its `PackageFormat`, filesystem `PathBuf`, byte size, streaming SHA-256 digest (computed via `crorust_common::hash_file_streaming` *after* signing and notarization/stapling), and signing identity summary (e.g., production vs. built-in debug key).
2. **`BuildWarning`:** Captures structured, non-fatal diagnostics with a stable warning code, human-readable message, and optional remediation hint, rather than printing unstructured text mid-pipeline.
3. **`PackagingReport` & Packager-Owned `SkipAll` Hydration:** The top-level result returned by packaging dispatch (`Vec<Deliverable>`, `Vec<BuildWarning>`, cache hit/miss status, and elapsed stage timings). Incremental `IncrementalDecision::SkipAll` cache hits delegate back to the platform packager's `SkipAll` branch rather than reconstructing deliverables in `commands/build.rs`, guaranteeing identical multi-arch, Web, and custom-bundle reports on both fresh and cached builds.

CLI command handlers remain responsible for rendering `PackagingReport` to human-readable terminal output or structured JSON.

## Consequences

- **Positive:** CI pipelines, IDE integrations, and automated tests can assert on produced artifacts, digests, and warnings programmatically without scraping stdout/stderr.
- **Positive:** Enforces `AGENTS.md` Invariant 21 (zero-copy streaming package verification) at the boundary where `Deliverable` digests are populated.
- **Negative / Migration:** Packaging entrypoints in `crates/crorust/src/packaging/` must collect warnings into a sink rather than logging directly, and callers must unwrap `PackagingReport` instead of bare `PathBuf`.
