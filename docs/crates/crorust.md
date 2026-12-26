# Crate: `crorust` (CLI & Workflow Orchestrator)

> **Ecosystem Links:** [Official Website (crorust.com)](https://crorust.com) | [Crates.io: crorust](https://crates.io/crates/crorust) | [Docs.rs: crorust API v0.0.4](https://docs.rs/crorust/latest/crorust/) | [GitHub Repository](https://github.com/adi1ahmad/crorust)

## 1. Overview & Architectural Role

`crates/crorust` serves as the user-facing CLI binary and top-level pipeline coordinator. It interprets command-line flags, parses `manifest.toml`, queries device backends, provisions hermetic SDKs, synthesizes LLVM compiler environments, drives Cargo, and invokes platform bundlers.

```mermaid
flowchart TB
    %% Styling Classes (Dark Mode & Dual-Theme High Contrast)
    classDef cli fill:#1f3354,stroke:#388bfd,stroke-width:1.5px,color:#e6edf3
    classDef cmd fill:#3d2e14,stroke:#d29922,stroke-width:1.5px,color:#e6edf3
    classDef driver fill:#163824,stroke:#3fb950,stroke-width:1.5px,color:#e6edf3

    subgraph CLI["CLI Ingestion & Session"]
        Args["Command Line Arguments<br/><i>clap derive</i>"]
        Man["manifest.toml<br/><i>serde strict validation</i>"]
        Ctx["SessionExecutionContext<br/><i>target, cache scope, offline</i>"]
        Args & Man --> Ctx
    end

    subgraph Dispatch["Command Dispatcher"]
        Ctx --> CMD{"Subcommand"}
        CMD -->|build| C_Bld["commands::build"]
        CMD -->|run| C_Run["commands::run"]
        CMD -->|deploy| C_Dep["commands::deploy"]
        CMD -->|debug| C_Dbg["commands::debug"]
        CMD -->|devices| C_Dev["commands::devices"]
        CMD -->|i / doctor| C_I["commands::i"]
        CMD -->|cert| C_Crt["commands::cert"]
        CMD -->|verify| C_Ver["commands::verify"]
        CMD -->|cache| C_Cch["commands::cache"]
        CMD -->|completions| C_Cmp["commands::completions"]
        CMD -->|template| C_Tmp["commands::template"]
    end

    subgraph Drivers["Engine Drivers"]
        C_Bld & C_Run & C_Dep --> ToolMgr["toolchain::ToolManager"]
        C_Bld & C_Run & C_Dep --> Synth["cargo::CargoCompilationEnvironment"]
        C_Bld & C_Run & C_Dep --> Exec["cargo::CargoWorkspaceSession"]
        C_Run & C_Dep & C_Dbg --> DevBridge["devices::TargetDevice"]
    end

    %% Subgraph Styling
    style CLI fill:none,stroke:#388bfd,stroke-width:1.5px,stroke-dasharray:4 4,color:#e6edf3
    style Dispatch fill:none,stroke:#d29922,stroke-width:1.5px,stroke-dasharray:4 4,color:#e6edf3
    style Drivers fill:none,stroke:#3fb950,stroke-width:1.5px,stroke-dasharray:4 4,color:#e6edf3

    %% Class Assignments
    class Args,Man,Ctx cli
    class CMD,C_Bld,C_Run,C_Dep,C_Dbg,C_Dev,C_I,C_Crt,C_Ver,C_Cch,C_Cmp,C_Tmp cmd
    class ToolMgr,Synth,Exec,DevBridge driver
```

---

## 2. Key Modules & Subsystems

### 1. `cli.rs` & `commands/`
`crorust` uses `clap` with derive macros to parse user input. Subcommands are cleanly separated into dedicated modules:
- `commands::build`: Coordinates compilation and packaging without running the artifact.
- `commands::run`: Builds, installs to target device, launches the process, and streams stdout/logcat logs (supports `--release` for release runs).
- `commands::deploy`: Builds, packages, and launches a release artifact on the target device.
- `commands::debug`: Builds a debug artifact and opens an interactive LLDB debugging session via port forwarding for Android devices, physical iOS devices, and host targets (iOS Simulator LLDB is not yet supported).
- `commands::devices`: Discovers and displays connected physical and virtual devices.
- `commands::i`: Audits compilers, linkers, and SDKs (`crorust i`, alias `doctor`). With `--fix`, provisions all missing components automatically.
- `commands::cert`: Inspects signing certificates, exports built-in debug certificates, and generates Apple signing credentials (`cert inspect`, `cert export-debug`, `cert apple-api-key`, `cert apple-cert`).
- `commands::verify`: Verifies cryptographic integrity and trust policy compliance of packaged artifacts (`.apk`, `.aab`, `.msix`, `.AppImage`, `.app`, `.dmg`, `.ipa`).
- `commands::cache`: Manages disk usage, cleaning targets, and pruning stale `.staging-*` / `.part-*` entries (> 1h) while preserving `.lock` inodes.
- `commands::completions`: Generates shell completion scripts (`bash`, `zsh`, `fish`, `powershell`).
- `commands::template`: Lists (`template list`), inspects (`template info`), checks, and scaffolds new projects from all 7 templates: the embedded `minimal` stable-Rust starter (`templates/minimal/`), framework starters (`bevy`, `slint`, `gpui`, `iced`, `dioxus`), and the full egui/wgpu showcase (`--template showcase`, `templates/crorust.ruxt/`).

### 2. `core/`
Encapsulates domain models:
- `target.rs`: Defines `SessionBuildTarget`, `TargetPlatform`, `TargetArch`, and `LinuxLibcVariant`.
- `env/`: `SessionExecutionContext` containing immutable session settings and SDK resolvers.

### 3. `toolchain/`
Unified facade for hermetic toolchain acquisition and wiring:
- `catalog.rs`: Declarative index of verified tool release archives (Adoptium JDK, Android NDK, Kotlin, Windows SDK).
- `manager.rs`: `ToolManager` / `ToolchainManager` implementing cross-process locking (`fd-lock`), streaming SHA-256 checks, and atomic extractions.

### 4. `task.rs`
Provides terminal user feedback:
- Wraps `indicatif` to render multi-line progress bars and activity spinners.
- Silences animation in non-interactive CI environments to keep logs clean.
