# croRust CLI Reference

## 1. Default Output Format Matrix

When `--format` is omitted, `crorust` picks the default container from `(platform, mode, --store)`:

| Platform (`-p`) | Debug (`build` / `run`) | Release (`--release` / `deploy`) | Store Pipeline (`--store`) | Supported `--format` Values |
| :--- | :--- | :--- | :--- | :--- |
| `android` | `apk` | `apk` | `--store play` -> `aab` | `apk`, `aab` |
| `ios` (device) | `appbundle` (`.app`) | `ipa` | `--store apple` -> `ipa` (`arm64`) | `appbundle`, `ipa` |
| `ios` (`--simulator`) | `appbundle` (`.app`) | `appbundle` (`.app`) | *(N/A)* | `appbundle` only |
| `macos` | `appbundle` (`.app`) | `dmg` | `--store apple` -> `dmg` | `appbundle`, `dmg` |
| `windows` | `exe` | `exe` | `--store microsoft` -> `msix` | `exe`, `msix` |
| `linux` | `appdir` | `appimage` | `--store sideload` -> `appimage` | `appdir`, `appimage` |
| `web` | `web` (`dist/`) | `web` (`dist/`) | `--store sideload` -> `web` | `web` |

- `--store` always implies `--release` and conflicts with `--format` and `--device`.
- `--store apple` and `--store sideload` require an explicit `-p/--platform` flag; `--store sideload` also requires `-a/--arch`.

---

## 2. Build, Run, Deploy & Debug Flags

Shared flags across `crorust build`, `crorust run`, `crorust deploy`, and `crorust debug`:

### Cargo & Workspace Flags
- `--project <DIR|Cargo.toml>` / `--manifest-path <Cargo.toml>`: Target a specific project or manifest (mutually exclusive).
- `-P, --package <NAME>`: Target a specific package inside a Cargo workspace.
- `--bin <NAME>`: Target a specific binary executable.
- `-F, --features <LIST>` & `--no-default-features`: Control Cargo features.
- `--target-dir <PATH>`: Override Cargo target artifact directory.
- `--offline`: Strictly forbid network access (fails fast if any crate or SDK is uncached).
- `--global-cache` / `--project-cache` / `--cache-dir <PATH>`: Control hermetic toolchain cache scope.
- `-v, --verbose`: Verbose diagnostic output.

### Target Platform & Execution Flags
- `-p, --platform <android|ios|linux|macos|windows|web>`: Target OS.
- `-a, --arch <arm64|x64>`: Target CPU architecture (requires `-p`; repeatable on `build` for non-Apple targets).
- `-r, --release` / `--debug`: Optimization profile (`deploy` defaults to release; `run`/`debug`/`build` default to debug).
- `--simulator`: Target Apple iOS Simulator runtime (`appbundle` only).
- `--musl`: Target static Musl libc on Linux (`x86_64-unknown-linux-musl` / `aarch64-unknown-linux-musl`).
- `--squashfs-backend <auto|system|pure-rust>`: SquashFS generator for Linux AppImage.
- `--gradle`: Opt in to legacy Gradle project synthesis for Android (default is pure-Rust standalone).
- `--device <ID>` / `-1, --first-device`: Select connected device (`adb:<id>`, `imd:<udid>`, `sim:<uuid>`, or `host`).
- `-- <ARGS...>`: Pass runtime arguments directly to the launched app (`run` and `deploy`).

### Inspection Flags (`crorust build` only)
- `--dry-run`: Print the resolved `BuildPlan` and exit without compiling or packaging.
- `--json`: Emit machine-readable JSON (`BuildPlan` with `--dry-run`, or `PackagingReport` on full build).

### Signing Flags (see `crorust-release-signing` skill for full details)
- `--pem <PATH>`, `--provisioning-profile <PATH>`, `--api-key <PATH>`, `--timestamp-url <URL>`
- `--signing-scheme <auto|v2-v3|v1-v2-v3|v3-only|v2-only>`, `--lineage <PATH>`, `--legacy-v2-signer <PATH>`, `--rotation-min-sdk <API>`, `--rsa-pss`
- `--allow-debug-signing`: CLI-only smoke-test escape hatch (never for production).

---

## 3. Diagnostics & Provisioning (`crorust i` / `crorust doctor`)

```bash
crorust i                                 # Human-readable readiness table
crorust i --json                          # Structured JSON diagnostics
crorust i --fix                           # Provision all missing rustup targets + hermetic SDKs
crorust i --fix -p android,windows        # Provision only Android and Windows toolchains
crorust i --fix --system                  # Invoke host package manager (apt/dnf/pacman/brew/winget)
crorust i --fix --include-gradle          # Also stage legacy Gradle 8.7
crorust i --fix --force-xwin              # Download xwin Windows SDK even on Windows with VS
crorust i --fix --allow-partial           # Exit 0 even if optional tools could not be provisioned
crorust i --emit-sideload-manifest --sideload-out sideload_tools.sh  # Air-gapped download script (plus companion sideload_tools.ps1)
```

---

## 4. Device Discovery & Debugging (`devices` & `debug`)

```bash
crorust devices                           # Table of host + Android ADB + iOS USB + macOS Simulators
crorust devices --json                    # Machine-readable device list
crorust run --device adb:16ee50bc         # Build, install, launch & stream filtered logcat
crorust debug --device adb:16ee50bc       # Build + push lldb-server + forward ephemeral port + attach LLDB
crorust debug --device imd:<udid>         # Build + mount DDI + idevicedebugserverproxy + attach LLDB
```

- `crorust debug` is supported on **Android**, **physical iOS**, and **host desktop** (Linux/macOS). It is **not** supported on iOS Simulator (`sim:`), Windows, or Web.

---

## 5. Templates (`crorust template`)

```bash
crorust template list [--json]
crorust template info [--template <id>] [--json]
crorust template init <name> [--template <id>] [--offline]
crorust template check [--template <id>] [--platform <p>] [--offline]
crorust template build|run|deploy [--template <id>] [build-args...]
```

---

## 6. Cache & Xcode SDK Import (`crorust cache`)

```bash
crorust cache info [--project <dir>] [--json]        # Active cache scope & disk breakdown
crorust cache prune [--project <dir>]                # Remove stale .part-* / .staging-* (> 1h)
crorust cache clean                                  # Purge project caches & packaging outputs
crorust cache clean --all                            # Purge project + machine-wide global cache
crorust cache clean --cargo --web                    # Selective cleanup (--cargo|--web|--tools|--build|--downloads-only)
crorust cache import-xcode /Applications/Xcode.app   # Import proprietary Apple SDKs into global cache
crorust cache import-xcode Xcode_16.xip --project-cache  # Import into project-local cache
```

---

## 7. Certificates, Verification & Shell Completions

```bash
crorust cert inspect release.pem
crorust cert export-debug --platform android --out debug.pem
crorust cert apple-api-key --issuer-id <UUID> --key-id <ID> --private-key AuthKey.p8 --api-key asc-api-key.json
crorust cert apple-cert --api-key asc-api-key.json --type developer-id-application --pem dev-id.pem
crorust verify dist/app.apk --pin-sha256 <HEX> --json
crorust completions bash|zsh|fish|powershell
```
