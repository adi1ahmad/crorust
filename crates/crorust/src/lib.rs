#![allow(missing_docs)]

//! # crorust: Universal Cross-Compilation & Packaging Orchestrator
//!
//! [![Crates.io](https://img.shields.io/crates/v/crorust.svg)](https://crates.io/crates/crorust)
//! [![Documentation](https://docs.rs/crorust/badge.svg)](https://docs.rs/crorust/latest/crorust/)
//! [![Website](https://img.shields.io/badge/website-crorust.com-blue)](https://crorust.com)
//! [![Source](https://img.shields.io/badge/github-adi1ahmad%2Fcrorust-blue)](https://github.com/adi1ahmad/crorust)
//!
//! `crorust` orchestrates the complete cross-compilation, packaging, cryptographic signing,
//! and device deployment pipeline for multi-platform Rust applications.
//!
//! ## Official Ecosystem Links
//! - **Website & Interactive Guide:** <https://crorust.com>
//! - **Crates.io Package:** <https://crates.io/crates/crorust>
//! - **API Documentation (v0.0.4):** <https://docs.rs/crorust/latest/crorust/>
//! - **Canonical API Docs:** <https://docs.rs/crorust>
//! - **GitHub Repository:** <https://github.com/adi1ahmad/crorust>
//!
//! ```mermaid
//! flowchart LR
//!     CLI[CLI Subcommand] --> Res[Target & Arch Resolution]
//!     Res --> Tool[Hermetic Tool Provisioning]
//!     Tool --> Synth[Environment Synthesis]
//!     Synth --> Cargo[Cargo / LLVM Compilation]
//!     Cargo --> Pack[Pure-Rust Platform Bundler]
//!     Pack --> Dev[Device Runner & Logcat Streamer]
//! ```
//!
//! ## Core Subsystems
//! - `cargo`: Environment synthesis (`RUSTFLAGS`, `CFLAGS`), linker wiring, and compiler driving.
//! - `commands`: Implementations of all subcommands (`build`, `run`, `deploy`, `debug`, `i`, `devices`, `cert`, `cache`).
//! - `core`: Contracts, argument types, target models, and path sanitization.
//! - `devices`: Device bridge controllers for Android (ADB), Apple (`libimobiledevice`, `simctl`), and local hosts.
//! - `toolchain`: Unified toolchain facade for catalog discovery, streaming SHA-256 verification, cross-process `fd-lock` provisioning, and LLVM/sysroot wiring.
//! - `packaging`: Dispatch layer invoking format bundlers (`crorust-android`, `crorust-apple`, `crorust-windows`, `crorust-linux`).
//! - `task`: Terminal progress bars and spinners powered by `indicatif`.
//! - [`docs`]: Comprehensive architectural guides and operational manuals.

macro_rules! internal_mod {
    ($name:ident) => {
        #[cfg(feature = "unstable-internals")]
        pub mod $name;
        #[cfg(not(feature = "unstable-internals"))]
        pub(crate) mod $name;
    };
}

internal_mod!(android);
internal_mod!(apple_notary);
internal_mod!(cargo);
internal_mod!(cli);
internal_mod!(commands);
internal_mod!(config);
internal_mod!(core);
internal_mod!(devices);
pub mod docs;
pub(crate) mod download;
internal_mod!(packaging);
internal_mod!(packaging_cache);
internal_mod!(task);
internal_mod!(toolchain);

// Stable ADR-0006 public orchestration surface (available without `unstable-internals`).
#[cfg(feature = "unstable-internals")]
pub use crate::cli::TemplateCommands;
pub use crate::commands::build::{build, build_with_services};
#[cfg(feature = "unstable-internals")]
pub use crate::commands::cache::CacheSubcommand;
#[cfg(feature = "unstable-internals")]
pub use crate::commands::cert::CertSubcommand;
#[cfg(feature = "unstable-internals")]
pub use crate::commands::devices::DevicesArgs;
#[cfg(feature = "unstable-internals")]
pub use crate::commands::i::IArgs;
#[cfg(feature = "unstable-internals")]
pub use crate::commands::template::TemplateVariant;
#[cfg(feature = "unstable-internals")]
pub use crate::commands::verify::VerifyArgs;

/// Narrow CLI entrypoint for the `crorust` binary target (ADR-0006).
pub fn run_cli() -> anyhow::Result<()> {
    use clap::Parser;
    cli::CliArguments::parse().run()
}
pub use crate::config::ManifestConfig;
pub use crate::core::args::{
    BuildMode, CargoPipelineArguments, PlatformTargetArguments, ProjectBuildArguments,
};
pub use crate::core::env::SessionExecutionContext;
pub use crate::core::plan::{BuildPlan, ResolvedProject};
pub use crate::core::services::BuildServices;
pub use crate::core::target::{
    PackageFormat, SessionBuildTarget, TargetArch, TargetCompilationUnit, TargetOpt, TargetPlatform,
};
pub use crate::packaging::{BuildWarning, Deliverable, DeliverableKind, PackagingReport};
pub use crorust_common::{TrustPolicy, VerificationReport};

macro_rules! internal_reexports {
    ($vis:vis) => {
        #[allow(unused_imports)]
        $vis use crate::cargo::{
            CargoCompilationEnvironment, CargoWorkspaceSession, CompilationArtifact,
            CompilationCrateKind,
        };
        #[allow(unused_imports)]
        $vis use crate::commands::i::{run_system_i_check, SystemIEngine};
        #[allow(unused_imports)]
        $vis use crate::core::env::{
            resolve_ndk_sysroot, sanitize_path, AndroidNdkRoot, AndroidSdkRoot, AppleSdkSysroot,
            WindowsSdkDirectory,
        };
        #[allow(unused_imports)]
        $vis use crate::core::target::{AppStore, AppleTargetEnv, LinuxLibcVariant};
        #[allow(unused_imports)]
        $vis use crate::devices::{AndroidDebugBridgeController, DeviceBackend, TargetDevice};
        #[allow(unused_imports)]
        $vis use crate::task::{CliTaskReporter, ProgressIndicator};
        #[allow(unused_imports)]
        $vis use crate::toolchain::{ToolManager, ToolchainManager};
    };
}

#[cfg(feature = "unstable-internals")]
internal_reexports!(pub);
#[cfg(not(feature = "unstable-internals"))]
internal_reexports!(pub(crate));
