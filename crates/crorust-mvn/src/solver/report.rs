use pubgrub::{DefaultStringReporter, DependencyProvider, PubGrubError, Reporter};

pub(crate) fn format_resolution_conflict<DP: DependencyProvider>(
    error: &PubGrubError<DP>,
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
        PubGrubError::ErrorChoosingVersion { package, source } => {
            format!("Failed to choose version for {package}: {source:?}")
        }
        PubGrubError::ErrorInShouldCancel(err) => {
            format!("Error in resolution cancellation check: {err}")
        }
    }
}
