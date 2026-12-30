use super::{is_not_found_error, Download, RepositoryClient};
use crate::model::coordinate::{MavenCoordinates, RemoteArtifactRef, SemverVersion};
use crate::model::dependency::{DependencyExclusion, DependencyRequirement, DependencyScopeKind};
use anyhow::Result;
use pubgrub::{
    Dependencies, DependencyConstraints, DependencyProvider, PackageResolutionStatistics, Ranges,
};
use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::error::Error;
use std::ops::Bound;
use std::str::FromStr;

fn parse_gradle_reject_range(raw: &str) -> Result<Ranges<SemverVersion>> {
    let trimmed = raw.trim();
    if trimmed == "+" {
        return Ok(Ranges::full());
    }
    if trimmed.starts_with('[') || trimmed.starts_with('(') || trimmed.starts_with(']') {
        return Ok(crate::interval::parse_version_constraint(trimmed)?.0);
    }
    let v = SemverVersion::from_str(trimmed)?;
    Ok(Ranges::singleton(v))
}

#[derive(Debug)]
pub(super) struct SolverError(anyhow::Error);

impl std::fmt::Display for SolverError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:#}", self.0)
    }
}

impl Error for SolverError {}

impl From<anyhow::Error> for SolverError {
    fn from(err: anyhow::Error) -> Self {
        Self(err)
    }
}

/// Inserts `(pkg, range)` into `deps`, intersecting with any existing range for `pkg` instead of
/// silently overwriting earlier constraints when duplicate coordinates appear in a POM or manifest.
pub(super) fn insert_or_intersect_dep<P: Eq + std::hash::Hash>(
    deps: &mut HashMap<P, Ranges<SemverVersion>>,
    pkg: P,
    range: Ranges<SemverVersion>,
) {
    if let Some(existing) = deps.get_mut(&pkg) {
        *existing = existing.intersection(&range);
    } else {
        deps.insert(pkg, range);
    }
}

/// Internal PubGrub package key that encodes non-empty per-edge `<exclusions>` into the package
/// identity so PubGrub's context-free memoization stays sound:
/// - `A -> B (excludes C)` solves `Excluded(B, [C])` without ever requesting `C`.
/// - `D -> B (no exclusions)` solves `Canonical(B)` which still resolves `C`.
/// - Both `Canonical(B)` and `Excluded(B, _)` depend on `VersionLock(B) == version`, guaranteeing
///   they unify to the exact same version of `B` across the entire dependency graph.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub(super) enum SolverPackage {
    Canonical(MavenCoordinates),
    Excluded(MavenCoordinates, Vec<DependencyExclusion>),
    VersionLock(MavenCoordinates),
}

impl SolverPackage {
    fn coord(&self) -> &MavenCoordinates {
        match self {
            Self::Canonical(c) | Self::Excluded(c, _) | Self::VersionLock(c) => c,
        }
    }

    fn active_exclusions(&self) -> &[DependencyExclusion] {
        match self {
            Self::Excluded(_, ex) => ex.as_slice(),
            Self::Canonical(_) | Self::VersionLock(_) => &[],
        }
    }

    fn for_child(coord: MavenCoordinates, mut exclusions: Vec<DependencyExclusion>) -> Self {
        if exclusions.is_empty() {
            Self::Canonical(coord)
        } else {
            exclusions.sort_by(|a, b| a.group.cmp(&b.group).then_with(|| a.name.cmp(&b.name)));
            exclusions.dedup();
            Self::Excluded(coord, exclusions)
        }
    }
}

impl std::fmt::Display for SolverPackage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.coord())
    }
}

pub(super) struct ExclusionAwareProvider<'a, D: Download> {
    pub(super) client: &'a RepositoryClient<D>,
}

impl<D: Download> RepositoryClient<D> {
    /// Walks the solved dependency graph from `(root_coord, root_ver)` using per-path
    /// exclusion sets so diamond dependencies, classifiers, and dual-scoped (`provided` + `compile`)
    /// coordinates follow Maven's exact reachability semantics.
    #[allow(clippy::type_complexity)]
    pub(super) fn compute_reachable_scopes(
        &self,
        root_coord: &MavenCoordinates,
        root_ver: &SemverVersion,
        solution: &HashMap<MavenCoordinates, SemverVersion>,
    ) -> Result<HashMap<MavenCoordinates, (DependencyScopeKind, BTreeSet<Option<String>>)>> {
        let outgoing =
            |coord: &MavenCoordinates, ver: &SemverVersion| -> Result<Vec<DependencyRequirement>> {
                if let Some(reqs) = self.pinned_requirements.get(&(coord.clone(), ver.clone())) {
                    return Ok(reqs.clone());
                }
                match self.resolve_effective_pom(RemoteArtifactRef::new(coord, ver), 0) {
                    Ok(eff) => Ok(eff.dependencies.clone()),
                    Err(err) if is_not_found_error(&err) => Ok(Vec::new()),
                    Err(err) => Err(err),
                }
            };

        let mut runtime_reachable: HashSet<MavenCoordinates> = HashSet::new();
        let mut requested_classifiers: HashMap<MavenCoordinates, BTreeSet<Option<String>>> =
            HashMap::new();
        if !self
            .pinned_keys
            .contains(&(root_coord.clone(), root_ver.clone()))
        {
            runtime_reachable.insert(root_coord.clone());
            requested_classifiers
                .entry(root_coord.clone())
                .or_default()
                .insert(None);
        }
        let mut compile_only_reachable: HashSet<MavenCoordinates> = HashSet::new();
        let mut visited: HashSet<(MavenCoordinates, bool, Vec<DependencyExclusion>)> =
            HashSet::new();
        let mut queue: VecDeque<(MavenCoordinates, bool, Vec<DependencyExclusion>)> =
            VecDeque::new();

        queue.push_back((root_coord.clone(), true, self.root_exclusions.clone()));

        while let Some((curr_coord, is_runtime_path, active_exclusions)) = queue.pop_front() {
            let Some(curr_ver) = solution.get(&curr_coord) else {
                continue;
            };
            let is_root = &curr_coord == root_coord && curr_ver == root_ver;

            for req in outgoing(&curr_coord, curr_ver)? {
                let scope = req.effective_scope();
                let next_is_runtime = if is_root {
                    match scope {
                        DependencyScopeKind::Compile | DependencyScopeKind::Runtime => true,
                        DependencyScopeKind::Provided | DependencyScopeKind::System => false,
                        DependencyScopeKind::Test | DependencyScopeKind::Import => continue,
                    }
                } else {
                    if !matches!(
                        scope,
                        DependencyScopeKind::Compile | DependencyScopeKind::Runtime
                    ) {
                        continue;
                    }
                    is_runtime_path
                };

                let child_coord = req.package();
                if active_exclusions.iter().any(|ex| ex.matches(&child_coord)) {
                    continue;
                }
                if !solution.contains_key(&child_coord) {
                    continue;
                }

                let normalized_classifier = req
                    .classifier
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                requested_classifiers
                    .entry(child_coord.clone())
                    .or_default()
                    .insert(normalized_classifier);

                if next_is_runtime {
                    runtime_reachable.insert(child_coord.clone());
                } else {
                    compile_only_reachable.insert(child_coord.clone());
                }

                let mut next_exclusions = active_exclusions.clone();
                for ex in req.exclusions() {
                    if !next_exclusions.contains(ex) {
                        next_exclusions.push(ex.clone());
                    }
                }
                next_exclusions
                    .sort_by(|a, b| a.group.cmp(&b.group).then_with(|| a.name.cmp(&b.name)));

                let state_key = (
                    child_coord.clone(),
                    next_is_runtime,
                    next_exclusions.clone(),
                );
                if visited.insert(state_key) {
                    queue.push_back((child_coord, next_is_runtime, next_exclusions));
                }
            }
        }

        let mut scopes = HashMap::new();
        for coord in compile_only_reachable {
            let classifiers = requested_classifiers
                .get(&coord)
                .cloned()
                .unwrap_or_else(|| BTreeSet::from([None]));
            scopes.insert(coord, (DependencyScopeKind::Provided, classifiers));
        }
        // Runtime reachability always wins over Provided (dual-scoped deps must be packaged into DEX).
        for coord in runtime_reachable {
            let classifiers = requested_classifiers
                .get(&coord)
                .cloned()
                .unwrap_or_else(|| BTreeSet::from([None]));
            scopes.insert(coord, (DependencyScopeKind::Compile, classifiers));
        }
        Ok(scopes)
    }

    pub(super) fn versions(
        &self,
        package: &MavenCoordinates,
        constraint_range: &Ranges<SemverVersion>,
    ) -> Result<Vec<SemverVersion>> {
        let mut pinned_versions: Vec<SemverVersion> = self
            .pinned_keys
            .iter()
            .filter(|(coord, ver)| coord == package && constraint_range.contains(ver))
            .map(|(_, ver)| ver.clone())
            .collect();
        if !pinned_versions.is_empty() {
            pinned_versions.sort_by(|a, b| b.cmp(a));
            return Ok(pinned_versions);
        }

        match self.metadata(package) {
            Ok(metadata) => {
                let mut all_candidates: Vec<SemverVersion> = metadata
                    .versions()
                    .iter()
                    .filter_map(|v| SemverVersion::from_str(v).ok())
                    .filter(|v| constraint_range.contains(v))
                    .collect();
                // Sort descending by Maven ComparableVersion rather than trusting XML order
                all_candidates.sort_by(|a, b| b.cmp(a));

                // Order candidates `[stable_desc..., prerelease_desc...]` so PubGrub
                // prefers stable releases first while still being able to backtrack into
                // prereleases when a constraint explicitly requires one.
                let (mut stable_candidates, prerelease_candidates): (
                    Vec<SemverVersion>,
                    Vec<SemverVersion>,
                ) = all_candidates
                    .into_iter()
                    .partition(|v| v.is_stable_release());
                stable_candidates.extend(prerelease_candidates);
                Ok(stable_candidates)
            }
            Err(err) => {
                if !is_not_found_error(&err) {
                    return Err(err);
                }
                tracing::debug!("Metadata not found for {}: {err}", package);
                match constraint_range.bounding_range() {
                    Some((Bound::Included(v), _)) => Ok(vec![v.clone()]),
                    _ => Err(err),
                }
            }
        }
    }
}

impl<D: Download> DependencyProvider for ExclusionAwareProvider<'_, D> {
    type P = SolverPackage;
    type V = SemverVersion;
    type VS = Ranges<SemverVersion>;
    type Priority = Reverse<usize>;
    type M = String;
    type Err = SolverError;

    fn prioritize(
        &self,
        package: &Self::P,
        range: &Self::VS,
        _package_conflicts_counts: &PackageResolutionStatistics,
    ) -> Self::Priority {
        if matches!(package, SolverPackage::VersionLock(_)) {
            return Reverse(0);
        }
        let coord = package.coord();
        match self.client.versions(coord, range) {
            Ok(candidates) => Reverse(candidates.len()),
            // Surface fetch errors immediately in `choose_version` rather than hiding them.
            Err(_) => Reverse(1),
        }
    }

    fn choose_version(
        &self,
        package: &Self::P,
        range: &Self::VS,
    ) -> Result<Option<Self::V>, Self::Err> {
        let available = match package {
            SolverPackage::VersionLock(coord) => match range.bounding_range() {
                Some((Bound::Included(v), _)) if range.contains(v) => vec![v.clone()],
                Some(_) => self.client.versions(coord, range)?,
                None => Vec::new(),
            },
            other => self.client.versions(other.coord(), range)?,
        };
        Ok(available.into_iter().next())
    }

    fn get_dependencies(
        &self,
        package: &Self::P,
        version: &Self::V,
    ) -> Result<Dependencies<Self::P, Self::VS, Self::M>, Self::Err> {
        if matches!(package, SolverPackage::VersionLock(_)) {
            return Ok(Dependencies::Available(Default::default()));
        }

        let coord = package.coord();
        let inherited_exclusions = package.active_exclusions();
        let mut deps: HashMap<SolverPackage, Ranges<SemverVersion>> = Default::default();

        // Bind every exclusion view of `coord` to a single unified version via `VersionLock`.
        let is_pinned = self
            .client
            .pinned_requirements
            .contains_key(&(coord.clone(), version.clone()));
        if !is_pinned {
            deps.insert(
                SolverPackage::VersionLock(coord.clone()),
                Ranges::singleton(version.clone()),
            );
        }

        let requirements: Vec<DependencyRequirement> = if let Some(pinned_reqs) = self
            .client
            .pinned_requirements
            .get(&(coord.clone(), version.clone()))
        {
            pinned_reqs.clone()
        } else {
            match self
                .client
                .resolve_effective_pom(RemoteArtifactRef::new(coord, version), 0)
            {
                Ok(eff) => eff.dependencies.clone(),
                Err(err) => {
                    if !is_not_found_error(&err) {
                        return Err(err.into());
                    }
                    let msg = format!("POM descriptor not found for {coord} {version}: {err}");
                    tracing::warn!("{msg}");
                    self.client.push_warning("MVN_POM_NOT_FOUND", msg, None);
                    return Ok(Dependencies::Available(deps.into_iter().collect()));
                }
            }
        };

        for dep in requirements {
            let scope = dep.effective_scope();
            if is_pinned {
                if matches!(
                    scope,
                    DependencyScopeKind::Test | DependencyScopeKind::Import
                ) {
                    continue;
                }
            } else if !matches!(
                scope,
                DependencyScopeKind::Compile | DependencyScopeKind::Runtime
            ) {
                continue;
            }

            let child_coord = dep.package();
            if child_coord == *coord {
                continue;
            }
            if self
                .client
                .root_exclusions
                .iter()
                .any(|ex| ex.matches(&child_coord))
                || inherited_exclusions
                    .iter()
                    .any(|ex| ex.matches(&child_coord))
            {
                continue;
            }

            let mut range = match dep.range() {
                Ok(r) => r.0,
                Err(err) => {
                    let msg = format!(
                        "Skipping dependency {:?} with invalid range: {err}",
                        child_coord
                    );
                    tracing::warn!("{msg}");
                    self.client
                        .push_warning("MVN_INVALID_DEPENDENCY_RANGE", msg, None);
                    continue;
                }
            };
            for rej in &dep.rejects {
                match parse_gradle_reject_range(rej) {
                    Ok(rejected) => {
                        range = range.intersection(&rejected.complement());
                    }
                    Err(err) => {
                        let msg = format!(
                            "Ignoring unparseable Gradle reject `{rej}` on {:?}: {err}",
                            child_coord
                        );
                        tracing::warn!("{msg}");
                        self.client
                            .push_warning("MVN_INVALID_GRADLE_REJECT", msg, None);
                    }
                }
            }

            let mut next_exclusions = inherited_exclusions.to_vec();
            for ex in dep.exclusions() {
                if !next_exclusions.contains(ex) {
                    next_exclusions.push(ex.clone());
                }
            }
            let child_pkg = SolverPackage::for_child(child_coord, next_exclusions);
            insert_or_intersect_dep(&mut deps, child_pkg, range);
        }

        Ok(Dependencies::Available(
            deps.into_iter()
                .collect::<DependencyConstraints<SolverPackage, Ranges<SemverVersion>>>(),
        ))
    }
}
