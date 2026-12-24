mod artifact;
pub mod config;
mod env_builder;
pub mod manifest;
mod session;
mod sysroot;
pub mod tool_resolver;
mod utils;

pub use artifact::{CompilationArtifact, CompilationCrateKind};
pub use config::{
    CargoBuildConfig, CargoEnvEntry, CargoEnvVarSpec, CargoTomlConfig, CargoWorkspaceConfig,
};
pub use env_builder::{CargoCompilationEnvironment, CompilationTool};
pub use manifest::{
    CargoBinTarget, CargoLibTarget, CargoPackageManifest, CargoPackageSection,
    CargoWorkspacePackageMetadata, CargoWorkspaceSection, WorkspaceInheritable,
};
pub use session::CargoWorkspaceSession;
pub use sysroot::find_ndk_clang_lib_dir;
