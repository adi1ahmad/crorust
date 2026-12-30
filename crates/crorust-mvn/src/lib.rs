#![doc(
    html_logo_url = "https://raw.githubusercontent.com/adi1ahmad/crorust/main/crorust.png",
    html_favicon_url = "https://raw.githubusercontent.com/adi1ahmad/crorust/main/templates/crorust.ruxt/assets/icon_192.png"
)]

//! # crorust-mvn: Pure-Rust Maven Dependency Resolution Engine
//!
//! Part of [crorust](https://crorust.com) · [crates.io](https://crates.io/crates/crorust-mvn) · [GitHub](https://github.com/adi1ahmad/crorust)
//!
//! Resolves Android and Java Maven dependencies using the PubGrub algorithm to download
//! `.aar` and `.jar` libraries without requiring the JVM, Gradle, or Maven.
//!
//! ```mermaid
//! flowchart LR
//!     subgraph Inputs["Dependency Requirements"]
//!         Req["androidx.core:core-ktx:1.10.1"]
//!     end
//!
//!     subgraph Engine["Resolution Engine"]
//!         Client["RepositoryClient<br/><i>Google Maven / Central</i>"]
//!         POM["ProjectObjectModel<br/><i>Fast XML parsing</i>"]
//!         Solver["PubGrub Version Solver<br/><i>Conflict-driven clause learning</i>"]
//!         Client --> POM --> Solver
//!     end
//!
//!     subgraph Artifacts["Downloaded Libraries"]
//!         Solver --> AAR["ParallelAarUnpacker<br/><i>classes.jar & resources</i>"]
//!     end
//!
//!     Req --> Engine --> Artifacts
//! ```
//!
//! ## Core Modules
//! - [`extract`]: Multi-threaded `.aar` unpacking for `classes.jar` and Android resources.
//! - [`interval`]: Mathematical version interval parsing (`[1.0, 2.0)`).
//! - [`model`]: Streaming XML Project Object Model (`pom.xml`) reader and dependency models.
//! - [`registry`]: Remote artifact repository client (Google Maven, Maven Central) with caching.
//! - `solver`: Internal PubGrub version-solving algorithm adaptation.
//! - [`manual`]: In-depth architectural guide for pure-Rust Maven dependency resolution.
//!
//! Official Website: [crorust.com](https://crorust.com)

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::print_stdout, clippy::print_stderr))]

/// Parallel `.aar` and `.jar` extraction helpers.
pub mod extract;
/// Maven version-range lexer, parser, and interval algebra.
pub mod interval;
/// Reproducible `crorust-mvn.lock` serialization and fingerprinting.
pub mod lockfile;
/// In-depth architectural manual for pure-Rust Maven dependency resolution.
pub mod manual {
    #![doc = include_str!("../docs/mvn.md")]
}
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
mod readme_doctests {}
/// Maven coordinates, POM, Gradle module metadata, and dependency models.
pub mod model;
/// Remote repository client, metadata parsing, caching, and transport abstractions.
pub mod registry;
mod solver;

pub use extract::ParallelAarUnpacker;
pub use lockfile::{
    LockedMavenArtifact, MavenLockfile, MAVEN_LOCKFILE_NAME, MAVEN_LOCKFILE_VERSION,
};

pub use interval::{
    parse_version_constraint, IntervalBoundEndpoint, IntervalLexer, IntervalParser, IntervalToken,
    VersionConstraint, VersionRange,
};

pub use model::{
    DependencyContainer, DependencyExclusion, DependencyRequirement, DependencyScopeKind,
    EffectivePom, GradleModuleMetadata, ManagedDependencyCatalog, MavenCoordinates, MavenVersion,
    ParentReference, ProjectObjectModel, RemoteArtifactRef, SemverVersion,
};

pub use registry::{
    CachedMetadataEntry, Download, DownloadBatchItem, DownloadError, ExpectedChecksum,
    MavenMetadataDocument, PersistentMavenCache, ReleaseTimeline, RemoteArtifactRepository,
    RepositoryClient, RepositoryHttpCredentials, ResolutionOutput, ResolvedArtifact, GOOGLE_MAVEN,
    GRADLE_PLUGIN_PORTAL, MAVEN_CENTRAL,
};

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;
    use std::path::Path;

    struct MockDownload;

    impl Download for MockDownload {
        fn download(&self, _url: &str, _dest: &Path) -> Result<()> {
            Ok(())
        }
    }

    #[test]
    fn test_repository_registration_and_url_normalization() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let mut resolver = RepositoryClient::new(temp.path().to_path_buf(), MockDownload)?;

        resolver.add_repository("https://maven.google.com///");
        assert_eq!(resolver.repositories()[0], "https://maven.google.com");

        let dynamic_url = format!("https://nexus.internal.corp/{}/maven", "team-a");
        resolver.add_repository(dynamic_url.clone());
        assert_eq!(resolver.repositories()[1], dynamic_url);

        let pkg = MavenCoordinates::new("androidx.core", "core");
        assert_eq!(
            pkg.url(&resolver.repositories()[0]),
            "https://maven.google.com/androidx/core/core/maven-metadata.xml"
        );

        let mut default_resolver = RepositoryClient::new(temp.path().to_path_buf(), MockDownload)?;
        default_resolver.add_default_repositories();
        assert_eq!(default_resolver.repositories().len(), 2);
        assert_eq!(default_resolver.repositories()[0], GOOGLE_MAVEN);
        assert_eq!(default_resolver.repositories()[1], MAVEN_CENTRAL);

        let mut auth_resolver = RepositoryClient::new(temp.path().to_path_buf(), MockDownload)?;
        auth_resolver.add_repository_with_auth(
            "https://nexus.corp/maven",
            RepositoryHttpCredentials::Basic {
                username: "user".into(),
                password: "pass".to_string().into(),
            },
        );
        assert_eq!(auth_resolver.repositories().len(), 1);
        assert_eq!(auth_resolver.repositories()[0], "https://nexus.corp/maven");

        Ok(())
    }

    #[test]
    fn test_repository_credentials_debug_redacts_secrets() {
        let basic = RepositoryHttpCredentials::Basic {
            username: "deploy-bot".into(),
            password: "super-secret-password-999".to_string().into(),
        };
        let basic_dbg = format!("{basic:?}");
        assert!(basic_dbg.contains("deploy-bot"));
        assert!(basic_dbg.contains("<redacted>"));
        assert!(!basic_dbg.contains("super-secret-password-999"));

        let bearer = RepositoryHttpCredentials::Bearer {
            token: "ghp_verySecretBearerToken12345".to_string().into(),
        };
        let bearer_dbg = format!("{bearer:?}");
        assert!(bearer_dbg.contains("<redacted>"));
        assert!(!bearer_dbg.contains("ghp_verySecretBearerToken12345"));
    }
}
