pub mod cache;
pub mod client;
pub mod metadata;

pub use cache::{CachedMetadataEntry, PersistentMavenCache};
pub use client::{
    Download, DownloadBatchItem, DownloadError, ExpectedChecksum, RemoteArtifactRepository,
    RepositoryClient, RepositoryHttpCredentials, ResolutionOutput, ResolvedArtifact, GOOGLE_MAVEN,
    GRADLE_PLUGIN_PORTAL, MAVEN_CENTRAL,
};
pub use metadata::{MavenMetadataDocument, ReleaseTimeline, VersionEnumeration};
