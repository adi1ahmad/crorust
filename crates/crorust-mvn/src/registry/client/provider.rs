use super::{is_not_found_error, Download, RepositoryClient};
use crate::model::coordinate::{MavenCoordinates, RemoteArtifactRef, SemverVersion};
use crate::model::dependency::{DependencyExclusion, DependencyRequirement, DependencyScopeKind};
use anyhow::Result;
use pubgrub::range::Range;
use pubgrub::solver::{Dependencies, DependencyProvider};
use std::borrow::Borrow;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::error::Error;
use std::str::FromStr;

/// Inserts `(pkg, range)` into `deps`, intersecting with any existing range for `pkg` instead of
/// silently overwriting earlier constraints when duplicate coordinates appear in a POM or manifest.
pub(super) fn insert_or_intersect_dep<P: Eq + std::hash::Hash>(
    deps: &mut pubgrub::solver::DependencyConstraints<P, SemverVersion>,
    pkg: P,
    range: Range<SemverVersion>,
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
        solution: &pubgrub::type_aliases::SelectedDependencies<MavenCoordinates, SemverVersion>,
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
            .pinned_dependencies
            .contains_key(&(root_coord.clone(), root_ver.clone()))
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
        constraint_range: &Range<SemverVersion>,
    ) -> Result<Vec<SemverVersion>> {
        let mut pinned_versions: Vec<SemverVersion> = self
            .pinned_dependencies
            .keys()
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
                match constraint_range.lowest_version() {
                    Some(v) if !v.is_lowest() && !v.is_bumped() => Ok(vec![v.clone()]),
                    _ => Err(err),
                }
            }
        }
    }
}

impl<D: Download> DependencyProvider<SolverPackage, SemverVersion>
    for ExclusionAwareProvider<'_, D>
{
    fn choose_package_version<T: Borrow<SolverPackage>, U: Borrow<Range<SemverVersion>>>(
        &self,
        potential_packages: impl Iterator<Item = (T, U)>,
    ) -> Result<(T, Option<SemverVersion>), Box<dyn Error>> {
        let collected: Vec<(T, U)> = potential_packages.collect();

        // Concurrently prefetch missing metadata descriptors for non-virtual candidates.
        let mut seen_prefetch: HashSet<&MavenCoordinates> = HashSet::new();
        let missing_candidates: Vec<&MavenCoordinates> = collected
            .iter()
            .filter_map(|(pkg, _)| match pkg.borrow() {
                SolverPackage::VersionLock(_) => None,
                other => Some(other.coord()),
            })
            .filter(|coord| {
                seen_prefetch.insert(*coord)
                    && !self
                        .client
                        .pinned_dependencies
                        .keys()
                        .any(|(c, _)| c == *coord)
                    && self
                        .client
                        .safe_cache_path(&coord.file_name())
                        .map(|p| !p.exists())
                        .unwrap_or(false)
            })
            .collect();

        if missing_candidates.len() > 1 {
            use rayon::prelude::*;
            missing_candidates.par_iter().for_each(|pkg| {
                let _ = self.client.metadata(pkg);
            });
        }

        let mut best_selection: Option<(_, Vec<_>)> = None;
        for (pkg, range) in collected {
            let available = match pkg.borrow() {
                SolverPackage::VersionLock(coord) => {
                    let r = range.borrow();
                    if let Some(v) = r.lowest_version() {
                        if !v.is_lowest() && !v.is_bumped() && r.contains(&v) {
                            vec![v]
                        } else {
                            self.client.versions(coord, r)?
                        }
                    } else {
                        Vec::new()
                    }
                }
                other => self.client.versions(other.coord(), range.borrow())?,
            };
            if let Some((_, ref prior)) = best_selection {
                if prior.len() < available.len() {
                    continue;
                }
            }
            let can_short_circuit = available.len() < 2;
            best_selection = Some((pkg, available));
            if can_short_circuit {
                break;
            }
        }

        let (chosen_pkg, version_list) = best_selection
            .ok_or_else(|| anyhow::anyhow!("No packages provided in candidate iteration"))?;
        let primary_version = version_list.into_iter().next();
        Ok((chosen_pkg, primary_version))
    }

    fn get_dependencies(
        &self,
        package: &SolverPackage,
        version: &SemverVersion,
    ) -> Result<Dependencies<SolverPackage, SemverVersion>, Box<dyn Error>> {
        if matches!(package, SolverPackage::VersionLock(_)) {
            return Ok(Dependencies::Known(Default::default()));
        }

        let coord = package.coord();
        let inherited_exclusions = package.active_exclusions();
        let mut deps: pubgrub::solver::DependencyConstraints<SolverPackage, SemverVersion> =
            Default::default();

        // Bind every exclusion view of `coord` to a single unified version via `VersionLock`.
        let is_pinned = self
            .client
            .pinned_requirements
            .contains_key(&(coord.clone(), version.clone()));
        if !is_pinned {
            deps.insert(
                SolverPackage::VersionLock(coord.clone()),
                Range::exact(version.clone()),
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
                    tracing::warn!("POM descriptor not found for {coord} {version}: {err}");
                    return Ok(Dependencies::Known(deps));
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

            let range = match dep.range() {
                Ok(r) => r,
                Err(err) => {
                    tracing::warn!(
                        "Skipping dependency {:?} with invalid range: {err}",
                        child_coord
                    );
                    continue;
                }
            };

            let mut next_exclusions = inherited_exclusions.to_vec();
            for ex in dep.exclusions() {
                if !next_exclusions.contains(ex) {
                    next_exclusions.push(ex.clone());
                }
            }
            let child_pkg = SolverPackage::for_child(child_coord, next_exclusions);
            insert_or_intersect_dep(&mut deps, child_pkg, range);
        }

        Ok(Dependencies::Known(deps))
    }
}

impl<D: Download> DependencyProvider<MavenCoordinates, SemverVersion> for RepositoryClient<D> {
    fn choose_package_version<T: Borrow<MavenCoordinates>, U: Borrow<Range<SemverVersion>>>(
        &self,
        potential_packages: impl Iterator<Item = (T, U)>,
    ) -> Result<(T, Option<SemverVersion>), Box<dyn Error>> {
        let collected: Vec<(T, U)> = potential_packages.collect();

        // Concurrently prefetch any missing metadata descriptors for candidates
        let missing_candidates: Vec<&MavenCoordinates> = collected
            .iter()
            .map(|(pkg, _)| pkg.borrow())
            .filter(|pkg| {
                !self.pinned_dependencies.keys().any(|(c, _)| c == *pkg)
                    && self
                        .safe_cache_path(&pkg.file_name())
                        .map(|p| !p.exists())
                        .unwrap_or(false)
            })
            .collect();

        if missing_candidates.len() > 1 {
            use rayon::prelude::*;
            missing_candidates.par_iter().for_each(|pkg| {
                let _ = self.metadata(pkg);
            });
        }

        let mut best_selection: Option<(_, Vec<_>)> = None;
        for (pkg, range) in collected {
            let available = self.versions(pkg.borrow(), range.borrow())?;
            if let Some((_, ref prior)) = best_selection {
                if prior.len() < available.len() {
                    continue;
                }
            }
            let can_short_circuit = available.len() < 2;
            best_selection = Some((pkg, available));
            if can_short_circuit {
                break;
            }
        }

        let (chosen_pkg, version_list) = best_selection
            .ok_or_else(|| anyhow::anyhow!("No packages provided in candidate iteration"))?;
        let primary_version = version_list.into_iter().next();
        Ok((chosen_pkg, primary_version))
    }

    fn get_dependencies(
        &self,
        package: &MavenCoordinates,
        version: &SemverVersion,
    ) -> Result<Dependencies<MavenCoordinates, SemverVersion>, Box<dyn Error>> {
        if let Some(pinned) = self
            .pinned_dependencies
            .get(&(package.clone(), version.clone()))
        {
            return Ok(pinned.clone());
        }

        let eff_pom = match self.resolve_effective_pom(RemoteArtifactRef::new(package, version), 0)
        {
            Ok(p) => p,
            Err(err) => {
                if !is_not_found_error(&err) {
                    return Err(err.into());
                }
                tracing::warn!("POM descriptor not found for {package} {version}: {err}");
                return Ok(Dependencies::Known(Default::default()));
            }
        };

        let mut deps: pubgrub::solver::DependencyConstraints<MavenCoordinates, SemverVersion> =
            Default::default();
        for dep in &eff_pom.dependencies {
            // Transitive Maven scope rules: only Compile and Runtime propagate transitively
            if !matches!(
                dep.effective_scope(),
                DependencyScopeKind::Compile | DependencyScopeKind::Runtime
            ) {
                continue;
            }
            let coord = dep.package();
            if coord == *package {
                continue;
            }
            // Pure global root exclusions: safe for PubGrub memoization because
            // `self.root_exclusions` is immutable throughout the solve.
            if self.root_exclusions.iter().any(|ex| ex.matches(&coord)) {
                continue;
            }
            match dep.range() {
                Ok(r) => insert_or_intersect_dep(&mut deps, coord, r),
                Err(err) => {
                    tracing::warn!("Skipping dependency {:?} with invalid range: {err}", coord);
                }
            }
        }

        Ok(Dependencies::Known(deps))
    }
}
