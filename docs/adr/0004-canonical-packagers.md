# ADR-0004: Single Canonical `assemble_*_package` Engines + Thin CLI Adapters

- **Status:** Implemented (Phase 2 Stage E; hardened in v0.0.4)
- **Date:** 2026-12-24

## Context

`crorust` separates host orchestration (`crates/crorust`) from pure-Rust format bundlers (`crorust-android`, `crorust-apple`, `crorust-windows`, `crorust-linux`). Each format crate exposes a canonical, host-agnostic entrypoint:
- `crorust_android::assemble_android_package(&AndroidPackageSpec)`
- `crorust_apple::assemble_darwin_package(&DarwinPackageSpec)`
- `crorust_windows::assemble_windows_package(&WindowsPackageSpec)`
- `crorust_linux::assemble_linux_package(&LinuxPackageSpec)`

Without discipline, platform-specific assembly logic (icon resizing, manifest merging, resource table synthesis, signing wiring) tends to creep into `crates/crorust/src/packaging/*`, creating parallel code paths between the orchestrator and the standalone bundler crates.

## Decision

1. **Single Canonical Assembly Engine per Format:** All format-specific packaging, resource compilation, alignment, and signing logic lives exclusively inside the respective `assemble_*_package` function and its pure-Rust crate modules.
2. **Thin Orchestrator Adapters:** Modules in `crates/crorust/src/packaging/` act strictly as thin adapters that translate `BuildPlan` / Cargo `CompilationArtifact`s and `ManifestConfig` into the target crate's `*PackageSpec`, invoke `assemble_*_package`, and map the resulting `PackageOutputDescriptor` into a `PackagingReport`.
3. **Strict Crate Dependency Direction:** Standalone bundler crates (`crorust-android`, `crorust-apple`, `crorust-windows`, `crorust-linux`, `crorust-mvn`, `crorust-common`) **never** depend on `crates/crorust` or on each other (except through `crorust-common` and `crorust-path-policy`). Host-specific network transport (Notary v2, S3 SigV4, RFC 3161 TSA HTTP clients) remains isolated in `crates/crorust` and is injected via callbacks (`TsaTransportCallback`).

## Consequences

- **Positive:** Every format bundler is independently testable, usable as a standalone library crate, and guaranteed host-agnostic (`AGENTS.md` Invariant 9).
- **Positive:** Eliminates duplicate packaging code paths between CLI execution and library/integration tests.
- **Negative:** Adding a new packaging capability requires designing a clean `*PackageSpec` field in the format crate rather than quick-patching `crates/crorust/src/packaging/`.
