# ADR-0001: Immutable `BuildPlan` & `ResolvedProject` vs Mutable `SessionExecutionContext`

- **Status:** Implemented (Phase 2 Stage E; hardened & amended in v0.0.4)
- **Date:** 2026-12-24 (amended 2026-12-26)

## Context

`crates/crorust/src/core/env/mod.rs` currently centers orchestration around `SessionExecutionContext`, which bundles resolved configuration (`ManifestConfig`, `SessionBuildTarget`, `CargoWorkspaceSession`, `name`, `icon`) together with execution-time paths (`build_dir`, `cache_dir`), runtime flags (`verbose`, `offline`, `skip_artifact_verification`), and mutable workspace/session state. Mixing pure resolution outputs with imperative execution state makes it harder to reason about determinism, inspect planned actions before side effects occur, and test target/configuration resolution without constructing a full execution environment.

## Decision

Split the orchestration state into three distinct layers:

1. **`ResolvedProject` (immutable):** Represents the canonical, validated project inputs derived from `Cargo.toml`, `manifest.toml`, and workspace discovery (`ManifestConfig`, package metadata, resolved icon/assets, target matrix). Supports `ResolveMode::Pure` (zero filesystem mutations, zero `adb`/`simctl` probing, zero network access for `--dry-run`) vs. `ResolveMode::Live`, and executes `cargo metadata` at most once per build session.
2. **`BuildPlan` (immutable):** Represents the deterministic, side-effect-free execution plan computed from `ResolvedProject` and CLI `ProjectBuildArguments` (selected `SessionBuildTarget`, `PackageFormat`, required toolchain/SDK components, planned Cargo invocations, and output deliverable paths).
3. **`SessionExecutionContext` (mutable runtime state):** Constructed from an already-resolved `ResolvedProject` (`SessionExecutionContext::from_resolved`) only after planning completes (never during `--dry-run`). Holds only live execution concerns—provisioned SDK handles, `ToolManager` / `ToolchainManager` caches (creating cache subdirectories lazily on first write/lock), progress reporters (`CliTaskReporter`), incremental packaging stamps, and temporary staging directories—consuming `&BuildPlan` by reference during execution.

## Consequences

- **Positive:** Planning (`ResolvedProject -> BuildPlan`) becomes pure, fast, and unit-testable without filesystem mutation, SDK downloads, or host environment probing.
- **Positive:** Dry-run, `--json` plan inspection, and incremental cache key computation operate directly on `BuildPlan` without duplicating resolution logic.
- **Negative / Migration:** Existing callers in `crates/crorust/src/commands/` and `crates/crorust/src/packaging/` that read configuration fields off `SessionExecutionContext` must be updated to read from `&BuildPlan` / `&ResolvedProject`.
