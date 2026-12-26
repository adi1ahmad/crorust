use crate::model::coordinate::SemverVersion;
use pubgrub::error::PubGrubError;
use pubgrub::package::Package;
use pubgrub::report::{DefaultStringReporter, Reporter};
use std::fmt::Display;

pub fn format_resolution_conflict<P: Package + Display>(
    error: &PubGrubError<P, SemverVersion>,
) -> String {
    match error {
        PubGrubError::NoSolution(tree) => {
            let mut collapsed = tree.clone();
            collapsed.collapse_no_versions();
            DefaultStringReporter::report(&collapsed)
        }
        PubGrubError::ErrorRetrievingDependencies {
            package,
            version,
            source,
        } => {
            format!("Failed to retrieve dependencies for {package} {version}: {source:?}")
        }
        PubGrubError::DependencyOnTheEmptySet {
            package,
            version,
            dependent,
        } => {
            format!("{package} {version} depends on empty set for {dependent}")
        }
        PubGrubError::SelfDependency { package, version } => {
            format!("{package} {version} depends on itself")
        }
        PubGrubError::ErrorChoosingPackageVersion(err) => {
            format!("Failed to choose package version: {err:?}")
        }
        PubGrubError::ErrorInShouldCancel(err) => {
            format!("Error in resolution cancellation check: {err}")
        }
        PubGrubError::Failure(msg) => msg.clone(),
    }
}
