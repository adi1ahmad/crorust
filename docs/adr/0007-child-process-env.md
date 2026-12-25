# ADR-0007: Child-Process-Only Cargo `[env]` Synthesis Without Mutating Host `std::env`

- **Status:** Implemented (Phase 2 Stage E; hardened in v0.0.4)
- **Date:** 2026-12-24

## Context

Cross-compiling with `crorust` requires synthesizing target-specific environment variables: Cargo `[env]` overrides from `.cargo/config.toml` (`crates/crorust/src/cargo/config.rs`), `PATH`, `CARGO_ENCODED_RUSTFLAGS`, `CFLAGS`/`CXXFLAGS`, `CL`, linker variables, and sysroot flags (`crates/crorust/src/cargo/env_builder.rs`). Mutating the host `crorust` process environment via `std::env::set_var` is unsound in multi-threaded Rust programs (and `unsafe` in Rust 2024 edition), leaks target state across concurrent builds or tests, and violates host/target isolation.

## Decision

1. **Pure In-Memory Environment Synthesis:** `CargoCompilationEnvironment` (`crates/crorust/src/cargo/env_builder.rs`) materializes all `[env]` entries, toolchain `PATH` prepends, and compiler/linker flags into an isolated key-value map (`BTreeMap<String, ...>`) associated with the `CargoWorkspaceSession`.
2. **Child-Process-Only Injection:** Synthesized variables are applied exclusively to spawned `std::process::Command` child processes (`Command::envs` / `Command::env`). `crorust` must **never** call `std::env::set_var` or `std::env::remove_var` to pass build configuration.
3. **Regression Enforcement:** Automated tests (`crates/crorust/tests/env_synthesis_tests.rs`) verify that Cargo `[env]` overrides (e.g. `FOO_TEST_VAR`, `CARGO_TARGET_DIR`) are visible to child Cargo invocations while never leaking into the host `crorust` process environment.

## Consequences

- **Positive:** Thread-safe and concurrency-safe when running parallel target builds or parallel `cargo test` suites.
- **Positive:** Eliminates cross-target environment pollution (e.g., Android NDK `CFLAGS` leaking into a subsequent Linux or host build).
- **Negative:** Any helper that invokes a compiler or Cargo outside `CargoCompilationEnvironment` must explicitly receive the synthesized environment map rather than relying on ambient process variables.
