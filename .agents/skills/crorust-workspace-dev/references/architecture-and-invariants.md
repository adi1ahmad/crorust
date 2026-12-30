# Workspace Architecture, ADRs & Testing Conventions

## 1. The 9 Workspace Crates

| Crate | Responsibility | Allowed Internal Dependencies |
| :--- | :--- | :--- |
| `crorust-path-policy` | Zero-dependency path normalization, Zip Slip defense, relative archive path validation, symlink-hop containment (`resolve_contained_path`). | *(none)* |
| `crorust-runtime-stub` | Clean-room FUSE-free user-space AppImage Type-2 ELF launcher (`publish = false`, static-PIE musl). | `crorust-path-policy` |
| `crorust-common` | Shared security, archive (`AlignedArchiveSink`, `ExtractionLimitTracker`), streaming SHA-256 (`hash_file_streaming`), minimal-DER ASN.1/CMS/X.509/TSA (`TrustPolicy`, `VerificationReport`), `DEFAULT_DEBUG_PEM`, `create_platform_command`, `RasterResizer`. | `crorust-path-policy` |
| `crorust-android` | Pure-Rust AXML/ProtoXML/ARSC compiler, `.9.png` `npTc`/`npLb` crunching, `ManifestDomVisitor`, 16 KiB `.so` page alignment, JAR v1 + APK Sig v2/v3/v3.1 signer & verifier. | `crorust-common` |
| `crorust-mvn` | Pure-Rust PubGrub Maven dependency resolver (`.module`/POM) with `.mvn-part` locked caching for `.aar`/`classes.jar`. | `crorust-common` |
| `crorust-apple` | Pure-Rust `.app`/HFSX UDIF `.dmg`/`.ipa` bundler, Mach-O `CS_SuperBlob` codesigner & verifier, ICNS converter, offline CloudKit ticket stapler. | `crorust-common` |
| `crorust-windows` | Pure-Rust OPC MSIX bundler, 64 KiB `Z_FULL_FLUSH` block maps, PKCS#7 Authenticode signer/verifier, PRI parser/serializer. | `crorust-common` |
| `crorust-linux` | AppDir bundler, Gzip SquashFS v4 (`backhand` + optional host `mksquashfs`), AppImage Type-2 assembly, RFC 4880 OpenPGP v4 `.sha256_sig`/`.sig_key` signing/verification. | `crorust-common`, `crorust-path-policy` |
| `crorust` | Top-level CLI, `ResolvedProject` -> `BuildPlan` -> `SessionExecutionContext` -> `PackagingReport`, standalone Android compiler (`kotlinc`/D8/R8), `ToolchainManager`, `devices/`, and network transports (Apple Notary v2, S3 SigV4, RFC 3161 TSA HTTP). | All format crates + `crorust-common` |

---

## 2. Accepted Architecture Decision Records (`docs/adr/`)

| ADR | Core Rule |
| :--- | :--- |
| **ADR-0001** | Immutable `ResolvedProject` & `BuildPlan` separated from mutable `SessionExecutionContext`. |
| **ADR-0002** | Explicit `Deliverable`, `BuildWarning`, and `PackagingReport` contract. |
| **ADR-0003** | Split `IntegrityVerifier` vs. `TrustPolicy` & `VerificationReport` (`*_authenticity*` verifiers). |
| **ADR-0004** | Single canonical `assemble_*_package` engines in format crates + thin CLI adapters in `crorust`. |
| **ADR-0005** | Consolidated shared security & format primitives (`crorust-path-policy`, `ExtractionLimitTracker`, `crorust_common::crypto::cms`, `ManifestDomVisitor`). |
| **ADR-0006** | `unstable-internals` Cargo feature gate keeping `crorust`'s default public API narrow. |
| **ADR-0007** | Child-process-only Cargo `[env]` synthesis — never mutate host `std::env`. |
| **ADR-0008** | Canonical `docs/` source of truth, self-checking crate mirrors via `sync-docs.py`, and executable link/doc checks. |
| **ADR-0009** | Type-safe path containment (`ContainedRoot`), `walk_contained_files`, and unified deferred symlink materialization. |
| **ADR-0010** | Compile-time purity guardrails (`#![forbid(unsafe_code)]`, Tier-2 print/env checks, Invariant 44) and phase-ordered packaging pipelines (Invariant 45). |
| **ADR-0011** | Resilient shared-VM CI timeouts, fail-closed telemetry, and complete 7-template / 9-lockfile coverage (Invariant 46). |

---

## 3. Testing, Style & Hygiene Conventions

- **Rust Edition & MSRV:** Rust 2021 edition, MSRV `1.92`.
- **Standard workspace checks:**
  ```bash
  cargo fmt --all -- --check
  cargo clippy --workspace --all-targets
  cargo test --workspace
  cargo doc --no-default-features --no-deps
  ```
- **Environment-sensitive tests:** Guard any test reading process env vars with `TEST_ENV_LOCK` so parallel test threads never race.
- **Fuzz targets:** 12 in-memory `cargo-fuzz` targets live in `fuzz/fuzz_targets/*.rs` with their own `fuzz/Cargo.lock`; whenever parser/archive code or dependencies change, run `cargo check --manifest-path fuzz/Cargo.toml --locked`.
- **Backhand / SquashFS constraint (Invariant 18):** Keep `backhand >= 0.25` Gzip-only and avoid `links = "lzma"` dependencies that conflict with static musl linking.
