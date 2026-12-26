pub mod args;
pub mod env;
pub mod plan;
pub mod services;
pub mod target;

#[cfg_attr(not(feature = "unstable-internals"), allow(unused_imports))]
pub use args::{
    BuildMode, CargoPipelineArguments, PlatformTargetArguments, ProjectBuildArguments, ResolveMode,
};
#[cfg_attr(not(feature = "unstable-internals"), allow(unused_imports))]
pub use env::{
    resolve_ndk_sysroot, sanitize_path, AndroidNdkRoot, AndroidSdkRoot, AppleSdkSysroot,
    SessionExecutionContext, WindowsSdkDirectory,
};
#[cfg_attr(not(feature = "unstable-internals"), allow(unused_imports))]
pub use plan::{BuildPlan, ResolvedProject, SigningMaterial, SigningPolicy};
#[cfg_attr(not(feature = "unstable-internals"), allow(unused_imports))]
pub use services::BuildServices;
#[allow(dead_code)]
pub type BuildEnv = SessionExecutionContext;
#[cfg_attr(not(feature = "unstable-internals"), allow(unused_imports))]
pub use target::{
    AppStore, AppleTargetEnv, LinuxLibcVariant, PackageFormat, SessionBuildTarget, TargetArch,
    TargetCompilationUnit, TargetOpt, TargetPlatform,
};
