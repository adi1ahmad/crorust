# Hermetic Caching & Continuous Integration (CI)

## 1. Hermetic Caching Architecture

When cross-compiling, build performance and reproducibility depend on how toolchains, sysroots, and intermediate compilation artifacts are stored. `crorust` supports two caching scopes:

| Cache Scope | Location | Primary Use Case | Advantages |
| :--- | :--- | :--- | :--- |
| **Global** *(Default)* | Linux: `~/.cache/crorust/`<br/>macOS: `~/Library/Caches/crorust/`<br/>Windows: `%LOCALAPPDATA%\crorust\` | Day-to-day local development across multiple projects | Shared toolchains across all projects on the machine; downloads JDK, NDK, and SDKs only once. Existing populated `.cache/crorust/` folders remain automatically reused as a backward-compatible fallback. |
| **Project-Local** | `<workspace_root>/.cache/crorust/` | Strict per-project isolation; CI uses `CRORUST_CACHE_DIR` for a single OS-independent path | Hermetic isolation: deleting the project folder cleans 100% of artifacts without leaving orphaned files on the host. |

To toggle between scopes, configure `[toolchain] cache_scope` in `manifest.toml` or pass the `--global-cache` or `--project-cache` CLI flag:

```sh
# Force project-local cache usage for a single command
crorust build --project-cache -p android
```

---

## 2. Cache Maintenance & Pruning

Over time, building multiple targets and updating SDKs accumulates disk usage. `crorust cache` provides subcommands to inspect and clean the cache:

```sh
# Inspect disk usage and breakdown by category (tools, sysroots, cargo target)
crorust cache info

# Clean project intermediate artifacts and packaging outputs
crorust cache clean

# Clean everything including cached sysroots and compilers
crorust cache clean --all

# Prune stale downloads (.part-* files) and incomplete staging directories (> 1 hour old)
crorust cache prune
```

### Safety Guarantees
- `crorust cache clean` never deletes source code or tracked files.
- `crorust cache prune` only removes `.staging-*`, `.part-*`, and `tasks/.tmp*` entries older than 1 hour and deliberately preserves `.lock` files in `locks/` so Unix advisory `flock` inodes are never unlinked out from under active concurrent builds.

---

## 3. The 18-Platform Continuous Integration Matrix

To guarantee that `crorust` works identically on all three workstation operating systems (Linux, macOS, and Windows) when targeting all six deployment platforms, the CI workflow ([`.github/workflows/ci.yml`](https://github.com/adi1ahmad/crorust/blob/main/.github/workflows/ci.yml)) executes the full **$3 \times 6 = 18$ cross-platform matrix**:

```mermaid
flowchart TB
    %% Styling Classes (Dark Mode & Dual-Theme High Contrast)
    classDef host fill:#1f3354,stroke:#388bfd,stroke-width:1.5px,color:#e6edf3
    classDef target fill:#163824,stroke:#3fb950,stroke-width:1.5px,color:#e6edf3

    subgraph Hosts["Development Host Runners (3)"]
        H_Lin["🐧 Linux Runner<br/><code>ubuntu-24.04</code>"]
        H_Mac["🍎 macOS Runner<br/><code>macos-15 (arm64)</code>"]
        H_Win["🪟 Windows Runner<br/><code>windows-2025</code>"]
    end

    subgraph Targets["Target Deliverables (6)"]
        T_Lin["🐧 Linux Desktop<br/><i>.AppDir / .AppImage</i>"]
        T_Win["🪟 Windows Desktop<br/><i>.exe / .msix</i>"]
        T_Mac["🍏 macOS Desktop<br/><i>signed .app / .dmg</i>"]
        T_iOS["📱 Apple iOS<br/><i>signed .app / .ipa</i>"]
        T_And["🤖 Android Mobile<br/><i>signed .apk / .aab</i>"]
        T_Web["🌐 WebAssembly<br/><i>dist/ bundle</i>"]
    end

    H_Lin ==> T_Lin & T_Win & T_Mac & T_iOS & T_And & T_Web
    H_Mac ==> T_Lin & T_Win & T_Mac & T_iOS & T_And & T_Web
    H_Win ==> T_Lin & T_Win & T_Mac & T_iOS & T_And & T_Web

    %% Subgraph Styling
    style Hosts fill:none,stroke:#388bfd,stroke-width:1.5px,stroke-dasharray:4 4,color:#e6edf3
    style Targets fill:none,stroke:#3fb950,stroke-width:1.5px,stroke-dasharray:4 4,color:#e6edf3

    %% Class Assignments
    class H_Lin,H_Mac,H_Win host
    class T_Lin,T_Win,T_Mac,T_iOS,T_And,T_Web target
```

### The 18 Combinations Table

| Host Runner | Target Platform | Architecture | Output Package | CI Verification Step |
| :--- | :--- | :--- | :--- | :--- |
| **Linux** (`ubuntu-24.04`) | `linux` | `x64` | `ruxt-linux-x64.AppDir` | AppDir/ELF + native launch + Tier 4.5 verification |
| | `android` | `arm64` | `ruxt-android-arm64.apk` | APK structure + Tier 4.5 `apksigner`/`aapt2` verify |
| | `windows` | `x64` | `ruxt-windows-x64.exe` | PE header + Tier 4.5 MSIX Authenticode verify |
| | `web` | `x64` | `ruxt-web-dist/` | index.html + wasm presence + Tier 4.5 Web smoke |
| | `macos` | `arm64` | `ruxt-macos-arm64.app` | Mach-O + Info.plist + Tier 4.5 `codesign` verify |
| | `ios` | `arm64` | `ruxt-ios-arm64.app` | Mach-O + Info.plist + Tier 4.5 `codesign` verify |
| **macOS** (`macos-15`, fallback `macos-26`) | `macos` | `arm64` | `ruxt-macos-arm64.app` | Mach-O + Info.plist + native `codesign --verify` / `hdiutil` |
| | `ios` | `arm64` | `ruxt-ios-arm64.app` | Mach-O + Info.plist + `codesign --verify` |
| | `android` | `arm64` | `ruxt-android-arm64.apk` | APK structure + `apksigner` verify |
| | `web` | `x64` | `ruxt-web-dist/` | index.html + wasm presence + Web smoke |
| | `linux` | `x64` | `ruxt-linux-x64.AppDir` | AppDir/ELF structure + AppImage runtime verify |
| | `windows` | `x64` | `ruxt-windows-x64.exe` | PE header + size |
| **Windows** (`windows-2025`) | `windows` | `x64` | `ruxt-windows-x64.exe` | PE header + native `Get-AuthenticodeSignature` / MSIX verify |
| | `android` | `arm64` | `ruxt-android-arm64.apk` | APK structure + `apksigner` verify |
| | `web` | `x64` | `ruxt-web-dist/` | index.html + wasm presence + Web smoke |
| | `linux` | `x64` | `ruxt-linux-x64.AppDir` | AppDir/ELF structure |
| | `macos` | `arm64` | `ruxt-macos-arm64.app` | Mach-O + Info.plist |
| | `ios` | `arm64` | `ruxt-ios-arm64.app` | Mach-O + Info.plist |

> **macOS Runner Fallback (`macos-26` / `disabled`) & Queue-Starvation Resilience:** All workflows (`ci.yml`, `nightly-matrix.yml`, `release.yml`) default to `macos-15` for higher GitHub-hosted runner availability. To fall back to `macos-26` for a single run, trigger `workflow_dispatch` with `macos_runner=macos-26`; to switch all workflows repository-wide without a commit, set the GitHub Actions repository variable `MACOS_RUNNER=macos-26`. During extended GitHub macOS runner shortages, set `MACOS_RUNNER=disabled` to skip macOS-hosted jobs cleanly with zero queue wait (while still cross-compiling and verifying macOS `.app`/`.dmg` and iOS `.app`/`.ipa` bundles from Linux and Windows hosts). Even when `MACOS_RUNNER` is active (`macos-15` or `macos-26`), if a macOS job fails to acquire a hosted runner before any step executes, `Tier 5: CI Run Summary` records `⚠️ runner-unavailable` and passes in degraded mode so runner shortages never turn the repository CI badge red—whereas any real step failure on an acquired macOS runner still fails CI immediately. Cargo caches are keyed by runner image so switching between `macos-15` and `macos-26` never mixes SDK artifacts.

---

## 4. CI Caching

GitHub Actions cache storage is capped at **10 GB per repository** (LRU eviction above that).
The 3x6 dogfood matrix cannot cache every toolchain and target directory, so the design is:

- **One toolchain cache per OS + target platform**, stored in a workspace-local directory via
  `CRORUST_CACHE_DIR`. This avoids the macOS `~/Library/Caches` vs `~/.cache` mismatch entirely.
- **Restore on every run, save on `main` only** (`save-if` in rust-cache, a guarded
  `actions/cache/save` for the tool cache). Pull requests restore `main`'s caches and never
  create PR-scoped duplicates.
- **Prune raw downloads** (`<cache>/download`) before saving; extracted tools keep their
  `.complete` marker and remain valid.
- Cache keys include `toolchain/catalog.rs`, `toolchain/**`, and `manifest.toml`, so tool/version changes
  invalidate the cache instead of silently reusing stale SDKs.

```yaml
env:
  CRORUST_CACHE_DIR: ${{ github.workspace }}/.cache/crorust-tools

steps:
  - uses: actions/cache/restore@v5
    id: tools
    with:
      path: ${{ env.CRORUST_CACHE_DIR }}
      key: crorust-tools-v2-${{ runner.os }}-${{ matrix.target-platform }}-${{ hashFiles('crates/crorust/src/toolchain/catalog.rs', 'crates/crorust/src/toolchain/**', 'templates/crorust.ruxt/manifest.toml') }}
      restore-keys: |
        crorust-tools-v2-${{ runner.os }}-${{ matrix.target-platform }}-

  # ... build ...

  - uses: actions/cache/save@v5
    if: github.ref == 'refs/heads/main' && steps.tools.outputs.cache-hit != 'true'
    with:
      path: ${{ env.CRORUST_CACHE_DIR }}
      key: ${{ steps.tools.outputs.cache-primary-key }}
```

Because `crorust` validates cached archives with `.complete` markers and streaming SHA-256
digests, a cache hit is guaranteed to be uncorrupted and ready for immediate compilation.

### 4.1 Matrix and toolchain policy

- The full 18-combination matrix runs across the three runner operating systems
  (Ubuntu, macOS, and Windows) in `.github/workflows/ci.yml`.
- The three host jobs are thin wrappers around `.github/actions/dogfood-build/action.yml`;
  the build, cache, verification, staging and upload logic lives in that one composite action.
- The `crorust` workspace is built with stable Rust; the reference template is built with the
  **pinned** nightly from `templates/crorust.ruxt/rust-toolchain.toml` (`RUST_NIGHTLY` in
  `ci.yml` must match it). This is why CI can use the template's `-Z*` and wasm cfg flags.
- Dogfood builds use `--release`. In addition to structural checks (ELF/PE/Mach-O headers,
  `Info.plist`, APK entries, WASM output, AppDir layout), **Tier 4.5 native OS-loader verification**
  audits cryptographic signatures and container integrity using native platform validators
  (`apksigner`/`aapt2` on Android, `codesign --verify`/`hdiutil` on macOS, `Get-AuthenticodeSignature`
  on Windows, runtime extraction + OpenPGP v4 verification on Linux, and headless Web smoke checks),
  complemented by the nightly secondary-target matrix in `.github/workflows/nightly-matrix.yml` and
  weekly upstream URL / `xwin` health checks in `.github/workflows/scheduled-health.yml`.
- In `nightly-matrix.yml`, `ios-sim` (`aarch64-apple-ios-sim`) is built on the resolved macOS runner
  (`build-cli-macos` -> `macos-15` / `macos-26`) rather than `ubuntu-24.04` because `iPhoneSimulator.sdk`
  is proprietary and cannot be redistributed publicly; running on macOS lets `AppleSdkDiscovery` stage
  it directly from Xcode.

### 4.2 CI Artifact Taxonomy & Staging Convention

CI distinguishes between the host toolchain executables and the cross-compiled application packages:

| Tier | Artifact Classification | Naming Pattern | Example |
| :--- | :--- | :--- | :--- |
| **Tier 2** | Host CLI Executables | `crorust-${host_slug}` | `crorust-linux-x64` |
| **Tier 4** | Target Application Packages | `ruxt-${target_platform}-${target_arch}-via-${host_slug}` | `ruxt-ios-arm64-via-linux-x64` |

- **`ruxt`**: Identifies the reference application package produced from `templates/crorust.ruxt`.
- **`-via-${host_slug}`**: Captures the builder host that performed the cross-compilation, preventing artifact name collisions across concurrent matrix runners while ensuring full provenance.
