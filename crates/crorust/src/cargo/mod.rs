mod artifact;
pub mod config;
mod env_builder;
pub mod manifest;
mod session;
mod sysroot;
pub mod tool_resolver;
pub(crate) mod utils;

pub use artifact::{CompilationArtifact, CompilationCrateKind};
#[cfg_attr(not(feature = "unstable-internals"), allow(unused_imports))]
pub use config::{
    CargoBuildConfig, CargoEnvEntry, CargoEnvVarSpec, CargoTomlConfig, CargoWorkspaceConfig,
};
#[cfg_attr(not(feature = "unstable-internals"), allow(unused_imports))]
pub use env_builder::{CargoCompilationEnvironment, CompilationTool};
#[cfg_attr(not(feature = "unstable-internals"), allow(unused_imports))]
pub use manifest::{
    CargoBinTarget, CargoLibTarget, CargoPackageManifest, CargoPackageSection,
    CargoWorkspacePackageMetadata, CargoWorkspaceSection, WorkspaceInheritable,
};
pub use session::CargoWorkspaceSession;
pub use sysroot::find_ndk_clang_lib_dir;
