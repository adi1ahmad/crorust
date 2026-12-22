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
//! - **API Documentation (v0.0.3):** <https://docs.rs/crorust/latest/crorust/>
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
//! - [`cargo`]: Environment synthesis (`RUSTFLAGS`, `CFLAGS`), linker wiring, and compiler driving.
//! - [`commands`]: Implementations of all subcommands (`build`, `run`, `deploy`, `debug`, `i`, `devices`, `cert`, `cache`).
//! - [`core`]: Contracts, argument types, target models, and path sanitization.
//! - [`devices`]: Device bridge controllers for Android (ADB), Apple (`libimobiledevice`, `simctl`), and local hosts.
//! - [`toolchain`]: Unified toolchain facade for catalog discovery, streaming SHA-256 verification, cross-process `fd-lock` provisioning, and LLVM/sysroot wiring.
//! - [`packaging`]: Dispatch layer invoking format bundlers (`crorust-android`, `crorust-apple`, `crorust-windows`, `crorust-linux`).
//! - [`task`]: Terminal progress bars and spinners powered by `indicatif`.
//! - [`docs`]: Comprehensive architectural guides and operational manuals.

pub mod android;
pub mod apple_notary;
pub mod cargo;
pub mod cli;
pub mod commands;
pub mod config;
pub mod core;
pub mod devices;
pub mod docs;
pub(crate) mod download;
pub mod packaging;
pub mod packaging_cache;
pub mod task;
pub mod toolchain;

pub use cargo::{
    CargoCompilationEnvironment, CargoWorkspaceSession, CompilationArtifact, CompilationCrateKind,
};
pub use commands::i::{run_system_i_check, IArgs, SystemIEngine};
pub use core::args::{
    BuildMode, CargoPipelineArguments, PlatformTargetArguments, ProjectBuildArguments,
};
pub use core::env::{
    resolve_ndk_sysroot, sanitize_path, AndroidNdkRoot, AndroidSdkRoot, AppleSdkSysroot,
    SessionExecutionContext, WindowsSdkDirectory,
};
pub use core::target::{
    AppStore, AppleTargetEnv, LinuxLibcVariant, PackageFormat, SessionBuildTarget, TargetArch,
    TargetCompilationUnit, TargetOpt, TargetPlatform,
};
pub use devices::{AndroidDebugBridgeController, DeviceBackend, TargetDevice};
pub use task::{CliTaskReporter, ProgressIndicator};
pub use toolchain::{ToolManager, ToolchainManager};
