---
name: crorust-workspace-dev
description: >-
  Contributor and maintainer workflow for developing, modifying, and testing the crorust
  repository itself (crates/crorust*, templates/*, docs/*, scripts/*, .github/workflows/*).
  Enforces the 9-crate dependency DAG, committed asset/doc sync scripts, ADRs 0001-0011,
  coding invariants, and local CI dogfood gates. Use ONLY inside a checkout of the crorust
  codebase — do not use for downstream apps that simply invoke the crorust CLI.
license: AGPL-3.0-only
compatibility: For contributors inside the crorust Git repository (Rust >= 1.92, Python 3, Bash).
metadata:
  author: crorust
  version: "0.0.4"
  homepage: "https://crorust.com"
  repository: "https://github.com/adi1ahmad/crorust"
---

# croRust Workspace Contributor Skill

Use this skill whenever editing code, templates, docs, scripts, or workflows inside the `crorust` repository.

## 1. Strict 9-Crate Dependency DAG

```text
crorust-path-policy (zero external deps)
  ├──► crorust-runtime-stub (publish=false, static-PIE musl AppImage launcher)
  └──► crorust-common (ZIP/TAR bounds, CMS/X.509/TSA, RasterResizer, create_platform_command)
         └──► format crates: crorust-android | crorust-apple | crorust-windows | crorust-linux | crorust-mvn
                └──► crorust (CLI, BuildPlan, toolchain/, devices/, Notary/S3/TSA network transports)
```

- **Hard boundary:** Format crates NEVER depend on `crates/crorust` or on each other.
- **Excluded workspace roots:** `fuzz/` (11 `cargo-fuzz` targets, own `Cargo.lock`) and `templates/*` (7 templates, own `Cargo.lock` / `crorust-mvn.lock`).

## 2. Mandatory Committed Asset & Doc Sync Registry

Whenever you modify any source on the left, you **must** run both its regeneration and verification commands before finishing:

| Modified Source | Regeneration Command | Verification Command |
| :--- | :--- | :--- |
| `templates/minimal/**` or `templates/*/template.toml` | `CRORUST_REFRESH_TEMPLATE_ARCHIVE=1 cargo build -p crorust --lib` | `bash scripts/verify-template-archive.sh` |
| `crates/crorust-runtime-stub/**`, `crates/crorust-path-policy/**`, or root `Cargo.toml` `version` | `bash scripts/build-appimage-runtimes.sh` | `bash scripts/verify-appimage-runtimes.sh` |
| `docs/*.md` or `docs/crates/*.md` | `python3 scripts/sync-docs.py` | `bash scripts/verify-docs-sync.sh && python3 scripts/verify-doc-links.py` |
| `docs/mermaid-header.html` | Copy to all 8 paths checked by `verify-docs-sync.sh` | `bash scripts/verify-docs-sync.sh` |
| `templates/{crorust.ruxt,gpui}/rust-toolchain.toml` | Sync `RUST_NIGHTLY` in `.github/workflows/{ci,nightly-matrix}.yml` | `./scripts/local_ci_dogfood_test.sh --tier 1` |
| `.agents/skills/**` or `crates/crorust/src/cli.rs` | Update affected skill(s) | `python3 scripts/verify-agent-skills.py` |
| Workspace or crate `Cargo.toml` deps | `cargo check --manifest-path fuzz/Cargo.toml` (or `cargo update`) | `cargo check --manifest-path fuzz/Cargo.toml --locked` |

## 3. Non-Negotiable Contributor Invariants

1. **No host `std::env` mutation (ADR-0007):** Never call `std::env::set_var` or `remove_var`. Synthesize child env maps via `CargoCompilationEnvironment`.
2. **Pure-Rust format crate purity (Invariants 9, 42):** `crorust-{android,apple,windows,linux,mvn,common}` must never read `std::env`, write `println!`/`eprintln!`, or invoke host OS proprietary APIs. Network transports (Notary v2, S3 SigV4, TSA HTTP) live in `crates/crorust`.
3. **Manifest schema & living reference (Invariant 5):** All `ManifestConfig` structs enforce `#[serde(deny_unknown_fields)]` with `snake_case` keys. Every new key must be documented in `templates/minimal/manifest.toml` (active or commented) and tested in `config_tests`.
4. **Zero silent error swallowing (Invariant 37):** Do not hide errors with `let _ =` or `.ok()` unless explicitly justified (e.g., `ErrorKind::NotFound`).
5. **Bounded & contained archives (Invariants 22, 24, 38):** Route all extraction through `crorust-path-policy` and `ExtractionLimitTracker`.
6. **Atomic temp writes (Invariant 40):** Use `unique_temp_path` + `TempPathGuard` + `atomic_replace_file`.
7. **Cross-platform subprocess & symlink hygiene (Invariants 7, 19):** Use `create_platform_command` for external tools/scripts (never `cmd.exe /C`) and `safe_symlink_or_copy` for symlinks.
8. **Public API boundary (ADR-0006):** Gate internal `crorust` modules behind `unstable-internals` and ensure `cargo doc --no-default-features` stays clean.
9. **No `file://` links in repo Markdown (Invariant 32):** Enforced by `verify-doc-links.py` and `verify-agent-skills.py`.

## 4. Deep-Dive References (Read On Demand)

- **Local CI tiers, asset scripts, CI log analyzer, 3-tier GitHub Actions:** [Asset Sync & CI Workflows](references/asset-sync-and-ci.md)
- **ADRs 0001–0011, crate boundaries, and test/fuzz conventions:** [Architecture & Invariants](references/architecture-and-invariants.md)
