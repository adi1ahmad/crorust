use super::{is_not_found_error, Download, RepositoryClient};
use crate::model::coordinate::{MavenCoordinates, RemoteArtifactRef, SemverVersion};
use crate::model::dependency::{DependencyExclusion, DependencyRequirement};
use crate::model::gradle_module::GradleModuleMetadata;
use crate::model::pom::{try_interpolate_properties, EffectivePom, ProjectObjectModel};
use anyhow::{ensure, Context, Result};
use std::collections::{HashMap, HashSet};
use std::str::FromStr;
use std::sync::Arc;

pub(super) enum PomFetchOutcome {
    Found(Box<ProjectObjectModel>),
    NotFound(anyhow::Error),
}

impl<D: Download> RepositoryClient<D> {
    pub(super) fn fetch_pom(&self, artifact: RemoteArtifactRef) -> Result<PomFetchOutcome> {
        match self.artifact(artifact, "pom") {
            Ok(pom_path) => {
                let content = std::fs::read_to_string(&pom_path)?;
                let parsed = ProjectObjectModel::from_xml(&content)
                    .with_context(|| format!("Failed parsing POM from {}", pom_path.display()))?;
                Ok(PomFetchOutcome::Found(Box::new(parsed)))
            }
            Err(err) => {
                if !is_not_found_error(&err) {
                    return Err(err);
                }
                tracing::debug!("POM not found for {artifact}: {err}");
                Ok(PomFetchOutcome::NotFound(err))
            }
        }
    }

    pub(super) fn pom(&self, artifact: RemoteArtifactRef) -> Result<ProjectObjectModel> {
        match self.fetch_pom(artifact)? {
            PomFetchOutcome::Found(pom) => Ok(*pom),
            PomFetchOutcome::NotFound(_) => Ok(Default::default()),
        }
    }

    pub(super) fn resolve_effective_pom(
        &self,
        artifact: RemoteArtifactRef,
        depth: usize,
    ) -> Result<Arc<EffectivePom>> {
        let mut visiting = HashSet::new();
        let mut chain = Vec::new();
        self.resolve_effective_pom_inner(artifact, depth, &mut visiting, &mut chain)
    }

    fn resolve_effective_pom_inner(
        &self,
        artifact: RemoteArtifactRef,
        depth: usize,
        visiting: &mut HashSet<(MavenCoordinates, SemverVersion)>,
        chain: &mut Vec<String>,
    ) -> Result<Arc<EffectivePom>> {
        let key = (artifact.package.clone(), artifact.version.clone());
        if let Ok(guard) = self.effective_pom_cache.read() {
            if let Some(cached) = guard.get(&key) {
                return Ok(cached.clone());
            }
        }
        if !visiting.insert(key.clone()) {
            let mut cycle_chain = chain.clone();
            cycle_chain.push(artifact.to_string());
            anyhow::bail!(
                "POM inheritance / BOM cycle detected: {}",
                cycle_chain.join(" -> ")
            );
        }
        chain.push(artifact.to_string());

        let result = (|| -> Result<Arc<EffectivePom>> {
            ensure!(
                depth <= 16,
                "POM inheritance / BOM depth limit exceeded while resolving {artifact}"
            );

            let raw_pom = match self.fetch_pom(artifact)? {
                PomFetchOutcome::Found(pom) => pom,
                PomFetchOutcome::NotFound(err) => return Err(err),
            };
            let mut properties: HashMap<String, String> = HashMap::new();
            let mut parent_managed: HashMap<
                (String, String, String, String),
                crate::model::pom::ManagedDependencySpec,
            > = HashMap::new();
            let mut parent_dependencies: Vec<DependencyRequirement> = Vec::new();

            // Pass 1: Inherit from <parent> chain
            if let Some(ref parent) = raw_pom.parent {
                let parent_ver_raw =
                    try_interpolate_properties(parent.version.trim(), &raw_pom.properties)?;
                let parent_ver =
                    SemverVersion::from_str(parent_ver_raw.trim()).with_context(|| {
                        format!(
                            "Invalid parent POM version `{}` in {artifact}",
                            parent.version
                        )
                    })?;
                let parent_group =
                    try_interpolate_properties(parent.group.trim(), &raw_pom.properties)?;
                let parent_name =
                    try_interpolate_properties(parent.name.trim(), &raw_pom.properties)?;
                let parent_coord = MavenCoordinates::new(parent_group.trim(), parent_name.trim());
                let parent_ref = RemoteArtifactRef::new(&parent_coord, &parent_ver);
                match self.resolve_effective_pom_inner(parent_ref, depth + 1, visiting, chain) {
                    Ok(parent_eff) => {
                        properties.extend(parent_eff.properties.clone());
                        parent_managed.extend(parent_eff.managed_versions.clone());
                        parent_dependencies = parent_eff.dependencies.clone();
                    }
                    Err(err) if is_not_found_error(&err) => {
                        tracing::debug!("Parent POM {parent_ref} not found for {artifact}: {err}");
                    }
                    Err(err) => return Err(err),
                }
            }

            // Child properties override parent properties
            properties.extend(raw_pom.properties.clone());
            if let Some(ref parent) = raw_pom.parent {
                properties.insert("project.parent.groupId".to_string(), parent.group.clone());
                properties.insert("project.parent.artifactId".to_string(), parent.name.clone());
                properties.insert("project.parent.version".to_string(), parent.version.clone());
            }

            let raw_group = raw_pom
                .effective_group_id()
                .unwrap_or_else(|| artifact.package.group_id());
            let raw_name = raw_pom
                .artifact_id
                .as_deref()
                .unwrap_or_else(|| artifact.package.artifact_id());
            let raw_version = raw_pom
                .effective_version()
                .unwrap_or_else(|| artifact.version.as_raw());

            let group = try_interpolate_properties(raw_group, &properties)?;
            let name = try_interpolate_properties(raw_name, &properties)?;
            let version = try_interpolate_properties(raw_version, &properties)?;

            properties.insert("project.groupId".to_string(), group.clone());
            properties.insert("pom.groupId".to_string(), group.clone());
            properties.insert("project.artifactId".to_string(), name.clone());
            properties.insert("pom.artifactId".to_string(), name.clone());
            properties.insert("project.version".to_string(), version.clone());
            properties.insert("pom.version".to_string(), version.clone());

            let norm_type = |t: Option<&str>| -> String {
                t.map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_ascii_lowercase())
                    .unwrap_or_else(|| "jar".to_string())
            };
            let norm_cls =
                |c: Option<&str>| -> String { c.map(str::trim).unwrap_or("").to_string() };

            // Pass 2 & 3: Expand <dependencyManagement> (direct entries + BOM imports; first-declared wins)
            let mut direct_managed: HashMap<
                (String, String, String, String),
                crate::model::pom::ManagedDependencySpec,
            > = HashMap::new();
            let mut bom_imports: Vec<(MavenCoordinates, SemverVersion)> = Vec::new();

            for dep in &raw_pom.dependency_management.dependencies.dependencies {
                let g = try_interpolate_properties(&dep.group, &properties)?;
                let n = try_interpolate_properties(&dep.name, &properties)?;
                let v = dep
                    .version
                    .as_deref()
                    .map(|raw| try_interpolate_properties(raw, &properties))
                    .transpose()?;
                let s = dep
                    .scope
                    .as_deref()
                    .map(|raw| try_interpolate_properties(raw, &properties))
                    .transpose()?;
                let t = dep
                    .artifact_type
                    .as_deref()
                    .map(|raw| try_interpolate_properties(raw, &properties))
                    .transpose()?;
                let c = dep
                    .classifier
                    .as_deref()
                    .map(|raw| try_interpolate_properties(raw, &properties))
                    .transpose()?;
                let is_bom = s
                    .as_deref()
                    .is_some_and(|sv| sv.trim().eq_ignore_ascii_case("import"))
                    && t.as_deref()
                        .is_some_and(|tv| tv.trim().eq_ignore_ascii_case("pom"));
                let mut interpolated_exclusions = Vec::with_capacity(dep.exclusions().len());
                for ex in dep.exclusions() {
                    interpolated_exclusions.push(DependencyExclusion {
                        group: try_interpolate_properties(&ex.group, &properties)?,
                        name: try_interpolate_properties(&ex.name, &properties)?,
                    });
                }
                if is_bom {
                    if let Some(bom_v_str) = v {
                        match SemverVersion::from_str(&bom_v_str) {
                            Ok(bom_ver) => {
                                bom_imports.push((MavenCoordinates::new(&g, &n), bom_ver));
                            }
                            Err(err) => {
                                let msg = format!(
                                    "Ignoring BOM import `{g}:{n}` with unparseable version `{bom_v_str}`: {err}"
                                );
                                tracing::warn!("{msg}");
                                self.push_warning("MVN_BOM_VERSION_IGNORED", msg, None);
                            }
                        }
                    }
                } else if v.is_some()
                    || s.is_some()
                    || c.is_some()
                    || !interpolated_exclusions.is_empty()
                {
                    let key = (g, n, norm_type(t.as_deref()), norm_cls(c.as_deref()));
                    direct_managed
                        .entry(key)
                        .or_insert(crate::model::pom::ManagedDependencySpec {
                            version: v,
                            scope: s,
                            classifier: c,
                            exclusions: interpolated_exclusions,
                        });
                }
            }

            // Precedence: child direct managed entries > child BOM imports > parent managed entries.
            // Keep `child_managed` separate before merging `parent_managed` so child
            // <dependencyManagement> can override explicit versions on inherited parent <dependencies>.
            let mut child_managed = direct_managed;
            for (bom_coord, bom_ver) in bom_imports {
                let bom_ref = RemoteArtifactRef::new(&bom_coord, &bom_ver);
                match self.resolve_effective_pom_inner(bom_ref, depth + 1, visiting, chain) {
                    Ok(bom_eff) => {
                        for (k, v) in &bom_eff.managed_versions {
                            child_managed.entry(k.clone()).or_insert_with(|| v.clone());
                        }
                    }
                    Err(err) if is_not_found_error(&err) => {
                        tracing::debug!("BOM {bom_ref} not found for {artifact}: {err}");
                    }
                    Err(err) => return Err(err),
                }
            }
            let mut managed_versions = child_managed.clone();
            for (k, v) in parent_managed {
                managed_versions.entry(k).or_insert(v);
            }

            let apply_managed = |dep: &mut DependencyRequirement,
                                 table: &HashMap<
                (String, String, String, String),
                crate::model::pom::ManagedDependencySpec,
            >,
                                 override_existing: bool| {
                let t_key = norm_type(dep.artifact_type.as_deref());
                let c_key = norm_cls(dep.classifier.as_deref());
                let exact_key = (
                    dep.group.to_string(),
                    dep.name.to_string(),
                    t_key.clone(),
                    c_key.clone(),
                );
                let managed = table.get(&exact_key).or_else(|| {
                    if c_key.is_empty() && t_key != "jar" {
                        table.get(&(
                            dep.group.to_string(),
                            dep.name.to_string(),
                            "jar".to_string(),
                            String::new(),
                        ))
                    } else {
                        None
                    }
                });
                if let Some(managed) = managed {
                    if override_existing || dep.version.is_none() {
                        if let Some(ref managed_ver) = managed.version {
                            dep.version = Some(managed_ver.clone());
                        }
                    }
                    if override_existing || dep.scope.is_none() {
                        if let Some(ref managed_scope) = managed.scope {
                            dep.scope = Some(managed_scope.clone());
                        }
                    }
                    if override_existing || dep.classifier.is_none() {
                        if let Some(ref managed_cls) = managed.classifier {
                            dep.classifier = Some(managed_cls.clone());
                        }
                    }
                    if dep.exclusions.exclusions.is_empty() && !managed.exclusions.is_empty() {
                        dep.exclusions.exclusions = managed.exclusions.clone();
                    }
                }
            };

            // Interpolate direct <dependencies> and fill missing versions/scopes from managed_versions
            let mut dependencies = Vec::new();
            let mut child_declared_coords: HashSet<(String, String, String, String)> =
                HashSet::new();
            for mut dep in raw_pom.dependencies.dependencies.clone() {
                let g = try_interpolate_properties(&dep.group, &properties)?;
                let n = try_interpolate_properties(&dep.name, &properties)?;
                if let Some(ref opt) = dep.optional {
                    dep.optional = Some(try_interpolate_properties(opt, &properties)?);
                }
                if let Some(ref t) = dep.artifact_type {
                    dep.artifact_type = Some(try_interpolate_properties(t, &properties)?);
                }
                for ex in &mut dep.exclusions.exclusions {
                    ex.group = try_interpolate_properties(&ex.group, &properties)?;
                    ex.name = try_interpolate_properties(&ex.name, &properties)?;
                }
                if let Some(ref c) = dep.classifier {
                    dep.classifier = Some(try_interpolate_properties(c, &properties)?);
                }
                child_declared_coords.insert((
                    g.clone(),
                    n.clone(),
                    norm_type(dep.artifact_type.as_deref()),
                    norm_cls(dep.classifier.as_deref()),
                ));
                if dep.is_optional() {
                    continue;
                }
                dep.group = Arc::from(g.as_str());
                dep.name = Arc::from(n.as_str());
                if let Some(ref v) = dep.version {
                    dep.version = Some(try_interpolate_properties(v, &properties)?);
                }
                if let Some(ref s) = dep.scope {
                    dep.scope = Some(try_interpolate_properties(s, &properties)?);
                }
                apply_managed(&mut dep, &managed_versions, false);
                dependencies.push(dep);
            }

            // Inherit parent <dependencies> not explicitly redeclared by the child.
            // Child <dependencyManagement> overrides inherited parent dependency versions/scopes
            // even when the parent had an explicit version.
            for mut parent_dep in parent_dependencies {
                let dep_key = (
                    parent_dep.group.to_string(),
                    parent_dep.name.to_string(),
                    norm_type(parent_dep.artifact_type.as_deref()),
                    norm_cls(parent_dep.classifier.as_deref()),
                );
                if !child_declared_coords.contains(&dep_key) {
                    apply_managed(&mut parent_dep, &child_managed, true);
                    apply_managed(&mut parent_dep, &managed_versions, false);
                    dependencies.push(parent_dep);
                }
            }

            let mut effective_packaging = raw_pom.packaging().to_string();

            // Pass 3b: Follow Maven <distributionManagement><relocation> redirects.
            if let Some(reloc) = raw_pom
                .distribution_management
                .as_ref()
                .and_then(|dm| dm.relocation.as_ref())
            {
                let target_group = reloc
                    .group_id
                    .as_deref()
                    .map(|s| try_interpolate_properties(s, &properties))
                    .transpose()?
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| group.clone());
                let target_name = reloc
                    .artifact_id
                    .as_deref()
                    .map(|s| try_interpolate_properties(s, &properties))
                    .transpose()?
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| name.clone());
                let target_ver_str = reloc
                    .version
                    .as_deref()
                    .map(|s| try_interpolate_properties(s, &properties))
                    .transpose()?
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| version.clone());

                if (
                    target_group.as_str(),
                    target_name.as_str(),
                    target_ver_str.as_str(),
                ) != (group.as_str(), name.as_str(), version.as_str())
                {
                    let target_coord = MavenCoordinates::new(&target_group, &target_name);
                    if let Ok(target_ver) = SemverVersion::from_str(&target_ver_str) {
                        let target_ref = RemoteArtifactRef::new(&target_coord, &target_ver);
                        // Validate relocation chains eagerly so cycles and excessive depth fail fast.
                        match self.resolve_effective_pom_inner(
                            target_ref,
                            depth + 1,
                            visiting,
                            chain,
                        ) {
                            Ok(_) => {}
                            Err(err) if is_not_found_error(&err) => {
                                tracing::debug!(
                                    "Relocated target POM {target_ref} not found for {artifact}: {err}"
                                );
                            }
                            Err(err) => return Err(err),
                        }
                    }

                    // Relocated POMs are metadata-only redirects; the real artifact lives at the
                    // target coordinate.
                    effective_packaging = "pom".to_string();
                    let already_listed = dependencies.iter().any(|d| {
                        d.group.as_ref() == target_group && d.name.as_ref() == target_name
                    });
                    if !already_listed {
                        dependencies.push(DependencyRequirement {
                            group: Arc::from(target_group.as_str()),
                            name: Arc::from(target_name.as_str()),
                            version: Some(target_ver_str),
                            scope: Some("compile".to_string()),
                            artifact_type: None,
                            classifier: None,
                            optional: None,
                            exclusions: Default::default(),
                            rejects: Vec::new(),
                        });
                    }
                }
            }

            // Pass 4: Check Gradle Module Metadata (.module) for KMP available-at redirects,
            // variant dependencies, and dependencyConstraints (including Gradle-published BOMs).
            if raw_pom.has_gradle_metadata_marker
                || (raw_pom.packaging() == "pom" && dependencies.is_empty())
            {
                match self.artifact(artifact, "module") {
                    Ok(module_path) => {
                        let json_str =
                            std::fs::read_to_string(&module_path).with_context(|| {
                                format!(
                                    "Failed reading Gradle module metadata `{}`",
                                    module_path.display()
                                )
                            })?;
                        let module_meta =
                            GradleModuleMetadata::from_json(&json_str).with_context(|| {
                                format!(
                                    "Failed parsing Gradle module metadata `{}`",
                                    module_path.display()
                                )
                            })?;
                        let selected_variant =
                            module_meta.select_android_jvm_variant().or_else(|| {
                                if raw_pom.packaging() == "pom" {
                                    module_meta.select_platform_variant()
                                } else {
                                    None
                                }
                            });
                        if let Some(variant) = selected_variant {
                            // 4a. Merge variant dependencyConstraints into managed_versions
                            for constraint in &variant.dependency_constraints {
                                if let Some(ver) = constraint
                                    .version
                                    .as_ref()
                                    .and_then(|v| v.to_maven_version())
                                {
                                    let entry = managed_versions
                                        .entry((
                                            constraint.group.clone(),
                                            constraint.module.clone(),
                                            "jar".to_string(),
                                            String::new(),
                                        ))
                                        .or_default();
                                    if entry.version.is_none() {
                                        entry.version = Some(ver);
                                    }
                                }
                            }

                            // When the POM carries Gradle's `published-with-gradle-metadata`
                            // marker, its `<dependencies>` act as a legacy Maven fallback (e.g.
                            // KMP `-jvm` redirects). Once a matching `.module` variant supplies
                            // `available_at` or `dependencies`, replace those fallback POM
                            // dependencies so `-jvm` and `-android` variants never collide.
                            if raw_pom.has_gradle_metadata_marker
                                && (variant.available_at.is_some()
                                    || !variant.dependencies.is_empty())
                            {
                                dependencies.clear();
                            }

                            // 4b. Handle KMP available-at redirect
                            if let Some(ref avail) = variant.available_at {
                                let already_listed = dependencies.iter().any(|d| {
                                    d.group.as_ref() == avail.group
                                        && d.name.as_ref() == avail.module
                                });
                                if !already_listed {
                                    dependencies.push(DependencyRequirement {
                                        group: Arc::from(avail.group.as_str()),
                                        name: Arc::from(avail.module.as_str()),
                                        version: Some(format!("[{}]", avail.version)),
                                        scope: Some("compile".to_string()),
                                        artifact_type: None,
                                        classifier: None,
                                        optional: None,
                                        exclusions: Default::default(),
                                        rejects: Vec::new(),
                                    });
                                }
                            }

                            // 4c. Merge variant dependencies (and expand Gradle platform BOM deps)
                            for gdep in &variant.dependencies {
                                let ver_opt =
                                    gdep.version.as_ref().and_then(|v| v.to_maven_version());

                                if gdep.is_platform_bom() {
                                    if let Some(bom_v_str) = ver_opt {
                                        let bom_coord =
                                            MavenCoordinates::new(&gdep.group, &gdep.module);
                                        let raw_bom = bom_v_str.trim();
                                        if raw_bom.contains(',')
                                            || raw_bom.starts_with('(')
                                            || raw_bom.ends_with(')')
                                        {
                                            tracing::warn!(
                                                code = "MVN_BOM_VERSION_IGNORED",
                                                bom = %bom_coord,
                                                version = %raw_bom,
                                                "Ignoring Gradle platform BOM with non-exact version range"
                                            );
                                            continue;
                                        }
                                        let trimmed =
                                            raw_bom.trim_start_matches('[').trim_end_matches(']');
                                        match SemverVersion::from_str(trimmed) {
                                            Ok(bom_ver) => {
                                                let bom_ref =
                                                    RemoteArtifactRef::new(&bom_coord, &bom_ver);
                                                match self.resolve_effective_pom_inner(
                                                    bom_ref,
                                                    depth + 1,
                                                    visiting,
                                                    chain,
                                                ) {
                                                    Ok(bom_eff) => {
                                                        for (k, v) in &bom_eff.managed_versions {
                                                            managed_versions
                                                                .entry(k.clone())
                                                                .or_insert_with(|| v.clone());
                                                        }
                                                    }
                                                    Err(err) if is_not_found_error(&err) => {
                                                        tracing::debug!(
                                                            "Gradle platform BOM {bom_ref} not found: {err}"
                                                        );
                                                    }
                                                    Err(err) => return Err(err),
                                                }
                                            }
                                            Err(err) => {
                                                tracing::warn!(
                                                    code = "MVN_BOM_VERSION_IGNORED",
                                                    bom = %bom_coord,
                                                    version = %raw_bom,
                                                    error = %err,
                                                    "Ignoring Gradle platform BOM with unparseable version"
                                                );
                                            }
                                        }
                                    }
                                    continue;
                                }

                                let cls = gdep.classifier().map(str::to_string);
                                let mapped_exclusions: Vec<DependencyExclusion> = gdep
                                    .excludes
                                    .iter()
                                    .map(|ex| DependencyExclusion {
                                        group: ex.group.clone().unwrap_or_else(|| "*".to_string()),
                                        name: ex.module.clone().unwrap_or_else(|| "*".to_string()),
                                    })
                                    .collect();

                                if let Some(existing) = dependencies.iter_mut().find(|d| {
                                    d.group.as_ref() == gdep.group
                                        && d.name.as_ref() == gdep.module
                                        && d.classifier == cls
                                }) {
                                    let is_strict = gdep
                                        .version
                                        .as_ref()
                                        .and_then(|v| v.strictly.as_ref())
                                        .is_some();
                                    if (is_strict || existing.version.is_none())
                                        && ver_opt.is_some()
                                    {
                                        existing.version = ver_opt;
                                    }
                                    if let Some(ref gv) = gdep.version {
                                        for rej in &gv.rejects {
                                            if !existing.rejects.contains(rej) {
                                                existing.rejects.push(rej.clone());
                                            }
                                        }
                                    }
                                    for ex in mapped_exclusions {
                                        if !existing.exclusions.exclusions.contains(&ex) {
                                            existing.exclusions.exclusions.push(ex);
                                        }
                                    }
                                } else {
                                    let mut req = DependencyRequirement {
                                        group: Arc::from(gdep.group.as_str()),
                                        name: Arc::from(gdep.module.as_str()),
                                        version: ver_opt,
                                        scope: Some("compile".to_string()),
                                        artifact_type: None,
                                        classifier: cls,
                                        optional: None,
                                        exclusions: crate::model::dependency::ExclusionContainer {
                                            exclusions: mapped_exclusions,
                                        },
                                        rejects: gdep
                                            .version
                                            .as_ref()
                                            .map(|v| v.rejects.clone())
                                            .unwrap_or_default(),
                                    };
                                    apply_managed(&mut req, &managed_versions, false);
                                    dependencies.push(req);
                                }
                            }

                            // Re-apply newly merged dependencyConstraints to any dependencies that
                            // were declared without a version in the POM.
                            for dep in &mut dependencies {
                                apply_managed(dep, &managed_versions, false);
                            }
                        }
                    }
                    Err(err) if is_not_found_error(&err) => {
                        tracing::debug!("No Gradle .module file for {artifact}: {err}");
                    }
                    Err(err)
                        if self.offline
                            && (raw_pom.packaging() != "pom" || !dependencies.is_empty()) =>
                    {
                        tracing::debug!(
                            "Offline mode: optional Gradle .module not cached for {artifact}: {err}"
                        );
                    }
                    Err(err) if raw_pom.has_gradle_metadata_marker => {
                        return Err(err).with_context(|| {
                            format!("Failed fetching Gradle .module metadata for {artifact}")
                        });
                    }
                    Err(err) => {
                        tracing::debug!("Skipping optional .module lookup for {artifact}: {err}");
                    }
                }
            }

            let effective = Arc::new(EffectivePom {
                group,
                name,
                version,
                packaging: effective_packaging,
                properties,
                managed_versions,
                dependencies,
                has_gradle_metadata_marker: raw_pom.has_gradle_metadata_marker,
            });

            if let Ok(mut guard) = self.effective_pom_cache.write() {
                guard.insert(key.clone(), effective.clone());
            }
            Ok(effective)
        })();

        visiting.remove(&key);
        chain.pop();
        result
    }
}
