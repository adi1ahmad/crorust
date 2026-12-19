pub mod coordinate;
pub mod dependency;
pub mod gradle_module;
pub mod pom;

pub use coordinate::{MavenCoordinates, MavenVersion, RemoteArtifactRef, SemverVersion};
pub use dependency::{DependencyExclusion, DependencyRequirement, DependencyScopeKind};
pub use gradle_module::GradleModuleMetadata;
pub use pom::{
    DependencyContainer, EffectivePom, ManagedDependencyCatalog, ParentReference,
    ProjectObjectModel,
};
