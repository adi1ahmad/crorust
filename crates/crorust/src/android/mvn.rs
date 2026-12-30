use crate::config::{AndroidPlatformConfig, RepositoryEntry};
use crate::core::env::SessionExecutionContext;
use crate::toolchain::SdkToolchainFetcher;
use anyhow::{Context, Result};
use crorust_android::AndroidAbi;
use crorust_mvn::{
    DependencyRequirement, MavenCoordinates, ParallelAarUnpacker, RepositoryClient,
    RepositoryHttpCredentials, SemverVersion, GOOGLE_MAVEN, MAVEN_CENTRAL,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;

#[derive(Clone, Debug, Default)]
pub struct ResolvedArtifacts {
    /// Runtime & compile JARs packaged into `classes.dex`.
    pub classpath_jars: Vec<PathBuf>,

    /// Compile-only JARs (`provided` / `system` scope): passed to `kotlinc`/`javac` `-cp`
    /// and D8 `--classpath`, but NOT dexed into the APK.
    pub compile_only_jars: Vec<PathBuf>,

    pub native_libs: Vec<(AndroidAbi, PathBuf)>,

    pub res_dirs: Vec<PathBuf>,

    pub asset_dirs: Vec<PathBuf>,

    pub manifest_files: Vec<PathBuf>,

    pub r_txt_files: Vec<(String, PathBuf)>,

    pub warnings: Vec<crorust_common::BuildWarning>,
}

pub struct AndroidMvnResolver<'a> {
    env: Option<&'a SessionExecutionContext>,
    maven_cache_dir: PathBuf,
    unpack_dir: PathBuf,
}

impl<'a> AndroidMvnResolver<'a> {
    pub fn new(env: &'a SessionExecutionContext) -> Result<Self> {
        let maven_cache_dir = env.cache_directory().join("maven");
        let unpack_dir = env.target_platform_dir().join("unpacked_aars");
        std::fs::create_dir_all(&maven_cache_dir)?;
        std::fs::create_dir_all(&unpack_dir)?;

        Ok(Self {
            env: Some(env),
            maven_cache_dir,
            unpack_dir,
        })
    }
}

#[cfg(test)]
impl AndroidMvnResolver<'static> {
    pub fn new_for_test(unpack_dir: PathBuf) -> Self {
        Self {
            env: None,
            maven_cache_dir: unpack_dir.join("cache"),
            unpack_dir,
        }
    }
}

impl<'a> AndroidMvnResolver<'a> {
    pub fn build_root_dependencies(
        config: &AndroidPlatformConfig,
    ) -> Result<Vec<DependencyRequirement>> {
        let mut root_deps = Vec::new();
        let target_kotlin_version = config.kotlin_version();

        for dep_str in &config.dependencies {
            let mut dep = DependencyRequirement::from_str(dep_str).with_context(|| {
                format!(
                    "Invalid dependency coordinate `{}`. Expected format `group:artifact:version`",
                    dep_str
                )
            })?;

            // Align Kotlin runtime standard libraries with the hermetic kotlinc compiler version.
            // If an unconstrained or higher version of kotlin-stdlib is requested, clamp it to
            // [kotlin_version] so kotlinc never encounters incompatible forward metadata versions.
            if dep.group.as_ref() == "org.jetbrains.kotlin"
                && (dep.name.as_ref() == "kotlin-stdlib"
                    || dep.name.as_ref() == "kotlin-stdlib-jdk7"
                    || dep.name.as_ref() == "kotlin-stdlib-jdk8"
                    || dep.name.as_ref() == "kotlin-stdlib-common")
            {
                dep.version = Some(format!("[{target_kotlin_version}]"));
            }

            // Ensure games-activity is pinned to the exact version requested (unless a custom range was provided),
            // because games-activity has a strict binary JNI ABI contract with native C headers in android-activity.
            if dep.group.as_ref() == "androidx.games" && dep.name.as_ref() == "games-activity" {
                if let Some(ref v) = dep.version {
                    if !v.starts_with('[') && !v.starts_with('(') {
                        dep.version = Some(format!("[{v}]"));
                    }
                }
            }

            root_deps.push(dep);
        }

        // Also ensure an explicit root dependency on kotlin-stdlib pinned to [kotlin_version]
        // to prevent transitive dependencies from resolving a Kotlin standard library newer
        // than the active kotlinc compiler.
        let kotlin_stdlib_coord = DependencyRequirement::from_str(&format!(
            "org.jetbrains.kotlin:kotlin-stdlib:[{target_kotlin_version}]"
        ))?;
        if !root_deps
            .iter()
            .any(|d| d.package() == kotlin_stdlib_coord.package())
        {
            root_deps.push(kotlin_stdlib_coord);
        }

        Ok(root_deps)
    }

    /// Resolves and unpacks Maven dependencies, injecting the pinned `kotlin-stdlib` root
    /// dependency whenever Kotlin sources are present even if `config.dependencies` is empty.
    pub fn resolve_and_unpack_with_kotlin(
        &self,
        config: &AndroidPlatformConfig,
        has_kotlin_sources: bool,
    ) -> Result<ResolvedArtifacts> {
        if config.dependencies.is_empty() && !has_kotlin_sources {
            return Ok(ResolvedArtifacts::default());
        }

        let env = self.env.ok_or_else(|| {
            anyhow::anyhow!("SessionExecutionContext required for network resolution")
        })?;
        let download_mgr = SdkToolchainFetcher::new(env)?;
        let mut maven = RepositoryClient::new(self.maven_cache_dir.clone(), download_mgr)?
            .with_offline(env.is_offline());

        if config.repositories.is_empty() {
            maven.add_repository(GOOGLE_MAVEN);
            maven.add_repository(MAVEN_CENTRAL);
        } else {
            let mut has_google = false;
            let mut has_central = false;
            for repo in &config.repositories {
                match repo {
                    RepositoryEntry::Standard { standard } => match standard.as_str() {
                        "google" => {
                            has_google = true;
                            maven.add_repository(GOOGLE_MAVEN);
                        }
                        "mavenCentral" => {
                            has_central = true;
                            maven.add_repository(MAVEN_CENTRAL);
                        }
                        "gradlePluginPortal" => {
                            maven.add_repository(crorust_mvn::GRADLE_PLUGIN_PORTAL);
                        }
                        unknown => {
                            tracing::warn!(
                                "Unrecognized standard repository `{unknown}` in android.repositories; ignoring"
                            );
                        }
                    },
                    RepositoryEntry::Maven {
                        maven: url,
                        username_env,
                        password_env,
                    } => {
                        if url.trim_end_matches('/') == GOOGLE_MAVEN.trim_end_matches('/') {
                            has_google = true;
                        }
                        if url.trim_end_matches('/') == MAVEN_CENTRAL.trim_end_matches('/') {
                            has_central = true;
                        }
                        if username_env.is_some() || password_env.is_some() {
                            let u_var = username_env.as_deref().ok_or_else(|| {
                                anyhow::anyhow!(
                                    "Maven repository `{url}` sets `password_env` without `username_env`"
                                )
                            })?;
                            let p_var = password_env.as_deref().ok_or_else(|| {
                                anyhow::anyhow!(
                                    "Maven repository `{url}` sets `username_env` without `password_env`"
                                )
                            })?;
                            let user = std::env::var(u_var)
                                .ok()
                                .filter(|s| !s.is_empty())
                                .ok_or_else(|| {
                                    anyhow::anyhow!(
                                        "Maven repository `{url}` requires environment variable `{u_var}` for HTTP authentication, but it is unset or empty"
                                    )
                                })?;
                            let pass = std::env::var(p_var)
                                .ok()
                                .filter(|s| !s.is_empty())
                                .ok_or_else(|| {
                                    anyhow::anyhow!(
                                        "Maven repository `{url}` requires environment variable `{p_var}` for HTTP authentication, but it is unset or empty"
                                    )
                                })?;
                            maven.add_repository_with_auth(
                                url.clone(),
                                RepositoryHttpCredentials::Basic {
                                    username: user,
                                    password: zeroize::Zeroizing::new(pass),
                                },
                            );
                        } else {
                            maven.add_repository(url.clone());
                        }
                    }
                }
            }
            if !has_google {
                maven.add_repository(GOOGLE_MAVEN);
            }
            if !has_central {
                maven.add_repository(MAVEN_CENTRAL);
            }
        }

        let lockfile_path = env
            .cargo_session()
            .package_root_path()
            .join(crorust_mvn::MAVEN_LOCKFILE_NAME);
        let root_exclusion_keys: Vec<String> = maven
            .root_exclusions()
            .iter()
            .map(|ex| format!("{}:{}", ex.group, ex.name))
            .collect();
        let fingerprint = crorust_mvn::MavenLockfile::compute_root_fingerprint_with_exclusions(
            &config.dependencies,
            maven.repositories(),
            config.kotlin_version(),
            &root_exclusion_keys,
        );

        let (resolved, maven_warnings) = if let Some(locked) = crorust_mvn::MavenLockfile::load(&lockfile_path)?
            .filter(|l| {
                l.root_fingerprint == fingerprint
                    && l.artifacts
                        .iter()
                        .all(|a| a.topo_order.is_some() && !a.sha256.is_empty())
            })
        {
            tracing::info!(
                "Using deterministic Maven lockfile ({} artifacts)",
                locked.artifacts.len()
            );
            (
                maven
                    .materialize_locked(&locked)
                    .context("Failed materializing locked Android Maven dependencies")?,
                Vec::new(),
            )
        } else {
            let root_deps = Self::build_root_dependencies(config)?;
            let root_pkg = MavenCoordinates::new("crorust.internal", "root-application");
            let root_ver = SemverVersion::from_str("1.0.0")?;
            maven.add_package(root_pkg.clone(), root_ver.clone(), root_deps)?;
            let output = maven
                .resolve_detailed_with_warnings(root_pkg, root_ver)
                .context("Failed to resolve Android Maven dependencies")?;
            let mut new_lock =
                crorust_mvn::MavenLockfile::from_resolved(fingerprint, &output.artifacts);
            if let Err(err) = new_lock.save(&lockfile_path) {
                tracing::warn!("Could not persist {}: {err}", lockfile_path.display());
            }
            (output.artifacts, output.warnings)
        };

        let mut runtime_files = Vec::new();
        let mut compile_only_jars = Vec::new();
        let mut compile_only_aars = Vec::new();
        for art in resolved {
            if art.scope.is_compile_only() {
                if art.packaging == "jar" {
                    compile_only_jars.push(art.path);
                } else if art.packaging == "aar" {
                    compile_only_aars.push((art.path, art.sha256));
                }
            } else {
                runtime_files.push((art.path, art.sha256));
            }
        }

        let mut unpacked =
            self.unpack_artifacts_with_hashes(&runtime_files, &self.unpack_dir, true)?;
        if !compile_only_aars.is_empty() {
            let compile_only_dir = self
                .unpack_dir
                .parent()
                .unwrap_or(&self.unpack_dir)
                .join("unpacked_compile_only_aars");
            std::fs::create_dir_all(&compile_only_dir)?;
            let compile_only_unpacked =
                self.unpack_artifacts_with_hashes(&compile_only_aars, &compile_only_dir, true)?;
            compile_only_jars.extend(compile_only_unpacked.classpath_jars);
        }
        unpacked.compile_only_jars = compile_only_jars;
        unpacked.warnings = maven_warnings;
        Ok(unpacked)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn unpack_artifacts(
        &self,
        files: &[PathBuf],
        dest_root: &Path,
        prune_stale: bool,
    ) -> Result<ResolvedArtifacts> {
        let with_hashes: Vec<(PathBuf, Option<String>)> =
            files.iter().cloned().map(|p| (p, None)).collect();
        self.unpack_artifacts_with_hashes(&with_hashes, dest_root, prune_stale)
    }

    fn unpack_artifacts_with_hashes(
        &self,
        files: &[(PathBuf, Option<String>)],
        dest_root: &Path,
        prune_stale: bool,
    ) -> Result<ResolvedArtifacts> {
        let mut artifacts = ResolvedArtifacts::default();
        let mut raw_jars = Vec::new();
        let mut aars_to_unpack = Vec::new();
        let mut aar_dest_folders: Vec<(PathBuf, PathBuf)> = Vec::new();
        let mut active_dirs: HashSet<std::ffi::OsString> = HashSet::new();
        // Preserve deterministic collision-filtered JARs across incremental builds.
        active_dirs.insert(std::ffi::OsString::from("_filtered_jars"));

        for (file, known_sha256) in files {
            let file_name = file
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or_default();

            if file_name.ends_with(".jar") {
                raw_jars.push(file.clone());
            } else if file_name.ends_with(".aar") {
                let stem = file.file_stem().and_then(|s| s.to_str()).unwrap_or("aar");
                let content_hash = if let Some(hash) = known_sha256.as_deref().filter(|h| h.len() >= 8) {
                    hash.to_string()
                } else {
                    crorust_common::hash_file_streaming(file)
                        .map(|(h, _)| h)
                        .unwrap_or_else(|_| {
                            hex::encode(Sha256::digest(file.to_string_lossy().as_bytes()))
                        })
                };
                let unique_dir_name = format!("{stem}-{}", &content_hash[..8]);
                active_dirs.insert(std::ffi::OsString::from(&unique_dir_name));
                let dest_folder = dest_root.join(&unique_dir_name);
                let complete_marker = dest_folder.join(".complete");

                if !complete_marker.exists() {
                    if dest_folder.exists() {
                        let _ = std::fs::remove_dir_all(&dest_folder);
                    }
                    aars_to_unpack.push((file.clone(), dest_folder.clone()));
                }
                aar_dest_folders.push((dest_folder, file.clone()));
            }
        }

        if prune_stale && dest_root.is_dir() {
            for entry in std::fs::read_dir(dest_root).with_context(|| {
                format!(
                    "Scanning `{}` to prune stale unpacked AARs",
                    dest_root.display()
                )
            })? {
                let entry = entry.with_context(|| {
                    format!(
                        "Failed iterating `{}` while pruning stale unpacked AARs",
                        dest_root.display()
                    )
                })?;
                if entry.file_type()?.is_dir() && !active_dirs.contains(&entry.file_name()) {
                    let path = entry.path();
                    std::fs::remove_dir_all(&path).with_context(|| {
                        format!(
                            "Pruning stale unpacked AAR directory `{}`",
                            path.display()
                        )
                    })?;
                }
            }
        }

        if !aars_to_unpack.is_empty() {
            ParallelAarUnpacker::unpack_all_parallel(&aars_to_unpack)?;
            for (_, dest_folder) in &aars_to_unpack {
                File::create(dest_folder.join(".complete"))?;
            }
        }

        let mut candidate_jars = Vec::new();
        for (dest_folder, aar_source) in aar_dest_folders {
            let classes_jar = dest_folder.join("classes.jar");
            if classes_jar.exists() {
                candidate_jars.push(classes_jar);
            }

            let libs_dir = dest_folder.join("libs");
            if libs_dir.is_dir() {
                let mut lib_jars = Vec::new();
                for entry in std::fs::read_dir(&libs_dir).with_context(|| {
                    format!(
                        "Failed reading AAR embedded libs directory `{}`",
                        libs_dir.display()
                    )
                })? {
                    let entry = entry.with_context(|| {
                        format!(
                            "Failed iterating AAR embedded libs directory `{}`",
                            libs_dir.display()
                        )
                    })?;
                    let path = entry.path();
                    if path.is_file() && path.extension().is_some_and(|ext| ext == "jar") {
                        lib_jars.push(path);
                    }
                }
                lib_jars.sort();
                candidate_jars.extend(lib_jars);
            }

            let jni_dir = dest_folder.join("jni");
            if jni_dir.exists() {
                self.collect_jni_libs(&jni_dir, &mut artifacts.native_libs)?;
            }

            let res_dir = dest_folder.join("res");
            if res_dir.exists() && res_dir.is_dir() {
                artifacts.res_dirs.push(res_dir);
            }

            let asset_dir = dest_folder.join("assets");
            if asset_dir.exists() && asset_dir.is_dir() {
                artifacts.asset_dirs.push(asset_dir);
            }

            let manifest = dest_folder.join("AndroidManifest.xml");
            if manifest.exists() {
                artifacts.manifest_files.push(manifest.clone());
            }

            let r_txt = dest_folder.join("R.txt");
            if r_txt.exists() && manifest.exists() {
                let pkg = Self::extract_package_from_manifest(&manifest).with_context(|| {
                    format!(
                        "Failed to read Java package from AAR `{}` (manifest `{}`)",
                        aar_source.display(),
                        manifest.display()
                    )
                })?;
                artifacts.r_txt_files.push((pkg, r_txt));
            }
        }

        candidate_jars.extend(raw_jars);

        let filtered_dir = dest_root.join("_filtered_jars");
        let mut seen_classes: HashMap<String, ([u8; 32], String)> = HashMap::new();
        for jar in candidate_jars {
            if let Some(effective_jar) =
                Self::filter_and_register_jar(&jar, &filtered_dir, &mut seen_classes)?
            {
                artifacts.classpath_jars.push(effective_jar);
            }
        }

        Ok(artifacts)
    }

    fn is_tracked_class(name: &str) -> bool {
        name.ends_with(".class")
            && !name.ends_with("module-info.class")
            && !name.starts_with("META-INF/versions/")
    }

    fn is_jar_signature_entry(name: &str) -> bool {
        let Some(prefix) = name.as_bytes().get(..9) else {
            return false;
        };
        if name.len() <= 9 || !prefix.eq_ignore_ascii_case(b"META-INF/") {
            return false;
        }
        let rest = &name[9..];
        if rest.contains('/') {
            return false;
        }
        let upper = rest.to_ascii_uppercase();
        upper.ends_with(".SF")
            || upper.ends_with(".RSA")
            || upper.ends_with(".EC")
            || upper.ends_with(".DSA")
    }

    pub fn filter_and_register_jar(
        jar_path: &Path,
        filtered_dir: &Path,
        seen_classes: &mut HashMap<String, ([u8; 32], String)>,
    ) -> Result<Option<PathBuf>> {
        let file = File::open(jar_path).with_context(|| {
            format!(
                "Failed opening Maven JAR `{}` for classpath filtering",
                jar_path.display()
            )
        })?;
        let mut archive = zip::ZipArchive::new(std::io::BufReader::with_capacity(64 * 1024, file))
            .with_context(|| {
                format!(
                    "Failed parsing Maven JAR `{}` as ZIP archive",
                    jar_path.display()
                )
            })?;

        let limits = crorust_common::ArchiveExtractionLimits::AAR_DEPENDENCY;
        anyhow::ensure!(
            archive.len() <= limits.max_entries,
            "Maven JAR `{}` exceeds entry limit ({} > {})",
            jar_path.display(),
            archive.len(),
            limits.max_entries
        );

        let jar_label = jar_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("unknown.jar")
            .to_string();

        let mut kept_indices: BTreeMap<String, usize> = BTreeMap::new();
        let mut tracked_hashes: HashMap<String, [u8; 32]> = HashMap::new();
        let mut scratch = [0u8; 32 * 1024];
        let mut total_bytes: u64 = 0;
        let mut has_services = false;

        // Pass 1: stream entries through a single 32 KiB scratch buffer, hashing only tracked `.class` files.
        for i in 0..archive.len() {
            let entry = archive.by_index(i).with_context(|| {
                format!(
                    "Failed reading entry #{i} from Maven JAR `{}`",
                    jar_path.display()
                )
            })?;
            if entry.is_dir() {
                continue;
            }
            let raw_name = entry
                .name()
                .with_context(|| {
                    format!(
                        "Failed reading entry name #{i} from Maven JAR `{}`",
                        jar_path.display()
                    )
                })?
                .into_owned();
            let normalized_name =
                crorust_common::boundary_archive::normalize_zip_entry_path(Path::new(&raw_name))
                    .with_context(|| {
                        format!(
                            "Maven JAR `{}` contains unsafe entry path `{raw_name}`",
                            jar_path.display()
                        )
                    })?;

            let is_tracked = Self::is_tracked_class(&normalized_name);
            let mut hasher = is_tracked.then(Sha256::new);
            let remaining = limits.max_total_bytes.saturating_sub(total_bytes);
            let cap = limits.max_entry_bytes.min(remaining);
            let mut reader = entry.take(cap.saturating_add(1));
            let mut entry_bytes: u64 = 0;
            loop {
                let n = reader.read(&mut scratch).with_context(|| {
                    format!(
                        "Failed reading `{normalized_name}` from Maven JAR `{}`",
                        jar_path.display()
                    )
                })?;
                if n == 0 {
                    break;
                }
                entry_bytes = entry_bytes.saturating_add(n as u64);
                anyhow::ensure!(
                    entry_bytes <= cap,
                    "Maven JAR `{}` entry `{normalized_name}` exceeds safety byte limit ({cap} bytes)",
                    jar_path.display()
                );
                if let Some(h) = hasher.as_mut() {
                    h.update(&scratch[..n]);
                }
            }
            total_bytes = total_bytes.saturating_add(entry_bytes);

            if normalized_name.starts_with("META-INF/services/")
                && normalized_name.len() > "META-INF/services/".len()
            {
                has_services = true;
            }

            kept_indices.insert(normalized_name.clone(), i);
            if let Some(h) = hasher {
                let mut digest = [0u8; 32];
                digest.copy_from_slice(&h.finalize());
                tracked_hashes.insert(normalized_name, digest);
            } else {
                tracked_hashes.remove(&normalized_name);
            }
        }

        let mut dropped_classes: HashSet<String> = HashSet::new();
        let mut new_classes: Vec<(String, [u8; 32])> = Vec::new();
        let mut colliding_count = 0usize;
        let mut diff_bytecode_count = 0usize;
        let mut first_prior_jar: Option<String> = None;

        for name in kept_indices.keys() {
            let Some(hash) = tracked_hashes.get(name) else {
                continue;
            };
            if let Some((prev_hash, prev_jar)) = seen_classes.get(name) {
                colliding_count += 1;
                if prev_hash != hash {
                    diff_bytecode_count += 1;
                }
                if first_prior_jar.is_none() {
                    first_prior_jar = Some(prev_jar.clone());
                }
                dropped_classes.insert(name.clone());
            } else {
                new_classes.push((name.clone(), *hash));
            }
        }

        let has_kept_classes = !new_classes.is_empty();
        if colliding_count == 0 {
            if !has_kept_classes && !has_services {
                return Ok(None);
            }
            for (name, hash) in new_classes {
                seen_classes.insert(name, (hash, jar_label.clone()));
            }
            return Ok(Some(jar_path.to_path_buf()));
        }

        let prior_label = first_prior_jar.as_deref().unwrap_or("earlier JAR");
        if diff_bytecode_count > 0 {
            tracing::warn!(
                "JAR `{}` has {} colliding .class entries ({} with differing bytecode SHA-256) already provided by `{}` — filtering duplicates",
                jar_path.display(),
                colliding_count,
                diff_bytecode_count,
                prior_label
            );
        } else {
            tracing::warn!(
                "JAR `{}` has {} colliding .class entries (identical bytecode) already provided by `{}` — filtering duplicates",
                jar_path.display(),
                colliding_count,
                prior_label
            );
        }

        if !has_kept_classes && !has_services {
            return Ok(None);
        }

        std::fs::create_dir_all(filtered_dir)?;
        let stem = jar_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("filtered");
        let path_hash = hex::encode(Sha256::digest(jar_path.to_string_lossy().as_bytes()));
        let filtered_path = filtered_dir.join(format!("{stem}-{}.jar", &path_hash[..8]));

        // Pass 2: stream non-colliding entries directly from source ZIP to filtered ZIP.
        let tmp_path = crorust_common::unique_temp_path(filtered_dir, ".jar-filter.tmp");
        let mut tmp_guard = crorust_common::TempPathGuard::new(tmp_path.clone());
        {
            let out_file = File::create(&tmp_path)?;
            let buf_writer = std::io::BufWriter::with_capacity(64 * 1024, out_file);
            let mut writer = zip::ZipWriter::new(buf_writer);
            let deterministic_mtime = zip::DateTime::from_date_and_time(1980, 1, 1, 0, 0, 0)
                .expect("1980-01-01 00:00:00 is a valid DOS timestamp");
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated)
                .last_modified_time(deterministic_mtime);

            for (name, idx) in &kept_indices {
                if dropped_classes.contains(name) || Self::is_jar_signature_entry(name) {
                    continue;
                }
                let mut entry = archive.by_index(*idx).with_context(|| {
                    format!(
                        "Failed re-reading `{name}` (entry #{idx}) from Maven JAR `{}`",
                        jar_path.display()
                    )
                })?;
                writer.start_file(name, opts)?;
                loop {
                    let n = entry.read(&mut scratch).with_context(|| {
                        format!(
                            "Failed streaming `{name}` from Maven JAR `{}`",
                            jar_path.display()
                        )
                    })?;
                    if n == 0 {
                        break;
                    }
                    writer.write_all(&scratch[..n])?;
                }
            }
            let mut buf_writer = writer.finish()?;
            buf_writer.flush()?;
        }
        crorust_common::atomic_replace_file(&tmp_path, &filtered_path)?;
        tmp_guard.disarm();

        for (name, hash) in new_classes {
            seen_classes.insert(name, (hash, jar_label.clone()));
        }

        Ok(Some(filtered_path))
    }

    fn collect_jni_libs(&self, jni_dir: &Path, out: &mut Vec<(AndroidAbi, PathBuf)>) -> Result<()> {
        let mut abi_dirs: Vec<PathBuf> = std::fs::read_dir(jni_dir)?
            .collect::<std::io::Result<Vec<_>>>()?
            .into_iter()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        abi_dirs.sort();

        for path in abi_dirs {
            let abi_name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let target = match abi_name.as_str() {
                "arm64-v8a" => AndroidAbi::Arm64V8a,
                "armeabi-v7a" => AndroidAbi::ArmV7a,
                "x86_64" => AndroidAbi::X86_64,
                "x86" => AndroidAbi::X86,
                _ => continue,
            };

            let mut lib_paths: Vec<PathBuf> = std::fs::read_dir(&path)?
                .collect::<std::io::Result<Vec<_>>>()?
                .into_iter()
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|ext| ext == "so"))
                .collect();
            lib_paths.sort();

            for lib_path in lib_paths {
                out.push((target, lib_path));
            }
        }
        Ok(())
    }

    fn extract_package_from_manifest(manifest_path: &Path) -> Result<String> {
        let content = std::fs::read_to_string(manifest_path)
            .with_context(|| format!("Failed to read manifest at `{}`", manifest_path.display()))?;

        let mut reader = quick_xml::Reader::from_str(&content);
        let mut buf = Vec::new();
        loop {
            match reader.read_event_into(&mut buf) {
                Ok(quick_xml::events::Event::Start(ref e))
                | Ok(quick_xml::events::Event::Empty(ref e)) => {
                    if e.name().as_ref() == "manifest" {
                        for attr in e.attributes() {
                            let attr =
                                attr.map_err(|e| anyhow::anyhow!("XML attribute error: {}", e))?;
                            if attr.key.as_ref() == "package" {
                                let val = attr
                                    .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                                    .map_err(|e| anyhow::anyhow!("XML decode error: {}", e))?;
                                let val = val.into_owned();
                                crate::android::compiler::validate_java_package_name(&val)
                                    .with_context(|| {
                                        format!(
                                            "Invalid AAR Java package `{val}` in manifest `{}`",
                                            manifest_path.display()
                                        )
                                    })?;
                                return Ok(val);
                            }
                        }
                    }
                }
                Ok(quick_xml::events::Event::Eof) => break,
                Err(e) => {
                    return Err(anyhow::anyhow!(
                        "XML error parsing `{}`: {}",
                        manifest_path.display(),
                        e
                    ))
                }
                _ => {}
            }
        }

        anyhow::bail!(
            "Could not find `package` attribute in manifest `{}`",
            manifest_path.display()
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    #[test]
    fn test_unpack_aar_and_deduplicate_jars() -> Result<()> {
        let temp_dir = tempfile::tempdir()?;
        let unpack_dir = temp_dir.path().join("unpacked");
        let resolver = AndroidMvnResolver::new_for_test(unpack_dir);

        let aar_path = temp_dir.path().join("library.aar");
        {
            let file = File::create(&aar_path)?;
            let mut zip = zip::ZipWriter::new(file);

            zip.start_file("AndroidManifest.xml", SimpleFileOptions::default())?;
            zip.write_all(b"<manifest package=\"com.example.lib\"></manifest>")?;

            zip.start_file("R.txt", SimpleFileOptions::default())?;
            zip.write_all(b"int string app_name 0x7f010001\n")?;

            let mut classes_jar_buf = Vec::new();
            {
                let mut inner_zip = zip::ZipWriter::new(std::io::Cursor::new(&mut classes_jar_buf));
                inner_zip.start_file("com/example/lib/Foo.class", SimpleFileOptions::default())?;
                inner_zip.write_all(b"\xca\xfe\xba\xbe")?;
                inner_zip.finish()?;
            }
            zip.start_file("classes.jar", SimpleFileOptions::default())?;
            zip.write_all(&classes_jar_buf)?;

            zip.start_file("jni/arm64-v8a/libnative.so", SimpleFileOptions::default())?;
            zip.write_all(b"\x7fELF")?;

            zip.start_file("res/values/strings.xml", SimpleFileOptions::default())?;
            zip.write_all(b"<resources></resources>")?;

            zip.finish()?;
        }

        let colliding_jar_path = temp_dir.path().join("colliding.jar");
        {
            let file = File::create(&colliding_jar_path)?;
            let mut zip = zip::ZipWriter::new(file);
            zip.start_file("com/example/lib/Foo.class", SimpleFileOptions::default())?;
            zip.write_all(b"\xca\xfe\xba\xbe")?;
            zip.finish()?;
        }

        let unique_jar_path = temp_dir.path().join("unique.jar");
        {
            let file = File::create(&unique_jar_path)?;
            let mut zip = zip::ZipWriter::new(file);
            zip.start_file("com/example/lib/Bar.class", SimpleFileOptions::default())?;
            zip.write_all(b"\xca\xfe\xba\xbe")?;
            zip.finish()?;
        }

        let artifacts = resolver.unpack_artifacts(
            &[aar_path, colliding_jar_path, unique_jar_path],
            &resolver.unpack_dir,
            true,
        )?;

        assert_eq!(artifacts.manifest_files.len(), 1);
        assert_eq!(artifacts.r_txt_files.len(), 1);
        assert_eq!(artifacts.r_txt_files[0].0, "com.example.lib");
        assert_eq!(artifacts.native_libs.len(), 1);
        assert_eq!(
            artifacts.native_libs[0].0,
            crorust_android::AndroidAbi::Arm64V8a
        );
        assert_eq!(artifacts.res_dirs.len(), 1);

        assert_eq!(artifacts.classpath_jars.len(), 2);
        assert!(artifacts.classpath_jars[0].ends_with("classes.jar"));
        assert!(artifacts.classpath_jars[1].ends_with("unique.jar"));

        Ok(())
    }

    #[test]
    fn test_android_mvn_clamps_kotlin_stdlib_to_compiler_version() -> Result<()> {
        let config = AndroidPlatformConfig {
            kotlin_version: Some("2.1.0".to_string()),
            dependencies: vec![
                "org.jetbrains.kotlin:kotlin-stdlib:1.8.10".to_string(),
                "androidx.core:core-ktx:1.10.1".to_string(),
            ],
            ..Default::default()
        };

        let root_deps = AndroidMvnResolver::build_root_dependencies(&config)?;
        let kotlin_dep = root_deps
            .iter()
            .find(|d| {
                d.group.as_ref() == "org.jetbrains.kotlin" && d.name.as_ref() == "kotlin-stdlib"
            })
            .expect("kotlin-stdlib must be present");

        assert_eq!(kotlin_dep.version.as_deref(), Some("[2.1.0]"));
        Ok(())
    }

    #[test]
    fn test_android_mvn_injects_kotlin_stdlib_when_absent() -> Result<()> {
        let config = AndroidPlatformConfig {
            kotlin_version: Some("2.1.0".to_string()),
            dependencies: vec!["androidx.core:core-ktx:1.10.1".to_string()],
            ..Default::default()
        };

        let root_deps = AndroidMvnResolver::build_root_dependencies(&config)?;
        let kotlin_dep = root_deps
            .iter()
            .find(|d| {
                d.group.as_ref() == "org.jetbrains.kotlin" && d.name.as_ref() == "kotlin-stdlib"
            })
            .expect("kotlin-stdlib must be injected");

        assert_eq!(kotlin_dep.version.as_deref(), Some("[2.1.0]"));
        Ok(())
    }

    #[test]
    fn test_android_mvn_resolves_kotlin_stdlib_with_empty_dependencies() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let resolver = AndroidMvnResolver::new_for_test(tmp.path().join("unpacked"));
        let config = AndroidPlatformConfig::default();
        assert!(config.dependencies.is_empty());

        let root_deps = AndroidMvnResolver::build_root_dependencies(&config)?;
        assert!(
            root_deps.iter().any(|d| {
                d.group.as_ref() == "org.jetbrains.kotlin" && d.name.as_ref() == "kotlin-stdlib"
            }),
            "kotlin-stdlib must always be injected as a root dependency"
        );

        let skipped = resolver.resolve_and_unpack_with_kotlin(&config, false)?;
        assert!(
            skipped.classpath_jars.is_empty(),
            "empty dependencies without Kotlin sources must short-circuit"
        );

        // With Kotlin sources the resolver must proceed past the early return. The test
        // resolver has no session context, so it fails with the explicit context diagnostic
        // rather than reaching the network.
        let err = resolver
            .resolve_and_unpack_with_kotlin(&config, true)
            .expect_err("empty dependencies with Kotlin sources must not short-circuit");
        let message = format!("{err:#}");
        assert!(
            message.contains("SessionExecutionContext required for network resolution"),
            "unexpected error: {message}"
        );
        Ok(())
    }

    fn write_zip_entries(path: &Path, entries: &[(&str, &[u8])]) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let f = File::create(path)?;
        let mut w = zip::ZipWriter::new(f);
        let opts = zip::write::SimpleFileOptions::default();
        for (name, data) in entries {
            w.start_file(*name, opts)?;
            w.write_all(data)?;
        }
        w.finish()?;
        Ok(())
    }

    #[test]
    fn test_aar_unpack_disambiguates_same_stem_across_groups() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let unpack_dir = tmp.path().join("unpacked");
        std::fs::create_dir_all(&unpack_dir)?;

        // Two distinct groups sharing the exact same artifact filename `runtime-1.0.0.aar`
        let aar_a = tmp.path().join("repo/androidx/lifecycle/runtime-1.0.0.aar");
        let aar_b = tmp.path().join("repo/androidx/compose/runtime-1.0.0.aar");

        let mut jar_a_buf = std::io::Cursor::new(Vec::new());
        {
            let mut w = zip::ZipWriter::new(&mut jar_a_buf);
            w.start_file(
                "androidx/lifecycle/A.class",
                zip::write::SimpleFileOptions::default(),
            )?;
            w.write_all(b"classA")?;
            w.finish()?;
        }
        let mut jar_b_buf = std::io::Cursor::new(Vec::new());
        {
            let mut w = zip::ZipWriter::new(&mut jar_b_buf);
            w.start_file(
                "androidx/compose/B.class",
                zip::write::SimpleFileOptions::default(),
            )?;
            w.write_all(b"classB")?;
            w.finish()?;
        }

        write_zip_entries(
            &aar_a,
            &[
                ("classes.jar", jar_a_buf.get_ref()),
                (
                    "AndroidManifest.xml",
                    br#"<manifest package="androidx.lifecycle.runtime"/>"#,
                ),
            ],
        )?;
        write_zip_entries(
            &aar_b,
            &[
                ("classes.jar", jar_b_buf.get_ref()),
                (
                    "AndroidManifest.xml",
                    br#"<manifest package="androidx.compose.runtime"/>"#,
                ),
            ],
        )?;

        let resolver = AndroidMvnResolver::new_for_test(unpack_dir.clone());
        let artifacts = resolver.unpack_artifacts(&[aar_a, aar_b], &unpack_dir, true)?;

        assert_eq!(
            artifacts.manifest_files.len(),
            2,
            "Both same-stem AARs must unpack into distinct directories"
        );
        assert_ne!(
            artifacts.manifest_files[0].parent(),
            artifacts.manifest_files[1].parent(),
            "Unpack directories must be disambiguated by path hash"
        );
        assert_eq!(artifacts.classpath_jars.len(), 2);
        Ok(())
    }

    #[test]
    fn test_jar_class_collision_filters_duplicates_and_preserves_unique_classes() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let unpack_dir = tmp.path().join("unpacked");
        std::fs::create_dir_all(&unpack_dir)?;

        let jar_a = tmp.path().join("repo/lib-a-1.0.jar");
        let jar_b = tmp.path().join("repo/lib-b-1.0.jar");

        write_zip_entries(
            &jar_a,
            &[
                ("com/example/Shared.class", b"bytecode-v1"),
                ("com/example/OnlyA.class", b"only-a"),
            ],
        )?;
        write_zip_entries(
            &jar_b,
            &[
                ("com/example/Shared.class", b"bytecode-v2-different"),
                ("com/example/OnlyB.class", b"only-b"),
                ("META-INF/CERT.SF", b"stale-sig-file"),
                ("META-INF/CERT.RSA", b"stale-sig-block"),
            ],
        )?;

        let resolver = AndroidMvnResolver::new_for_test(unpack_dir.clone());
        let artifacts =
            resolver.unpack_artifacts(&[jar_a.clone(), jar_b.clone()], &unpack_dir, true)?;

        assert_eq!(
            artifacts.classpath_jars.len(),
            2,
            "Colliding JAR with unique classes must be filtered rather than dropped"
        );
        assert_eq!(artifacts.classpath_jars[0], jar_a);
        let filtered_jar = &artifacts.classpath_jars[1];
        assert_ne!(filtered_jar, &jar_b);
        assert!(
            filtered_jar.starts_with(unpack_dir.join("_filtered_jars")),
            "Filtered JAR must live under _filtered_jars"
        );

        let f = File::open(filtered_jar)?;
        let mut archive = zip::ZipArchive::new(f)?;
        let mut names = Vec::new();
        for i in 0..archive.len() {
            let entry = archive.by_index(i)?;
            names.push(entry.name()?.into_owned());
        }
        assert!(names.contains(&"com/example/OnlyB.class".to_string()));
        assert!(
            !names.contains(&"com/example/Shared.class".to_string()),
            "Colliding .class must be stripped from filtered JAR"
        );
        assert!(
            !names
                .iter()
                .any(|n| n.ends_with(".SF") || n.ends_with(".RSA")),
            "JAR signature files must be stripped when filtering classes"
        );
        Ok(())
    }

    #[test]
    fn test_filter_and_register_jar_rejects_traversal_entry() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let jar = tmp.path().join("traversal.jar");
        write_zip_entries(&jar, &[("../escape.class", b"evil-bytes")])?;

        let filtered_dir = tmp.path().join("filtered");
        let mut seen_classes = HashMap::new();
        let err =
            AndroidMvnResolver::filter_and_register_jar(&jar, &filtered_dir, &mut seen_classes)
                .expect_err("JAR entry traversing out of the archive root must be rejected");
        let message = format!("{err:#}");
        assert!(
            message.contains("unsafe entry path"),
            "unexpected error: {message}"
        );
        assert!(
            !filtered_dir.exists(),
            "no filtered JAR may be synthesized for a rejected JAR"
        );
        Ok(())
    }

    #[test]
    fn test_filter_and_register_jar_rejects_corrupt_jar() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let jar = tmp.path().join("corrupt.jar");
        std::fs::write(&jar, b"this is not a ZIP archive")?;

        let filtered_dir = tmp.path().join("filtered");
        let mut seen_classes = HashMap::new();
        let err =
            AndroidMvnResolver::filter_and_register_jar(&jar, &filtered_dir, &mut seen_classes)
                .expect_err("corrupt JAR must return a contextual error instead of Ok(None)");
        let message = format!("{err:#}");
        assert!(
            message.contains("Failed parsing Maven JAR"),
            "unexpected error: {message}"
        );
        assert!(
            message.contains("corrupt.jar"),
            "error must name the offending JAR, got: {message}"
        );
        Ok(())
    }

    #[test]
    fn test_unpack_aar_rejects_invalid_manifest_package() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let unpack_dir = tmp.path().join("unpacked");
        std::fs::create_dir_all(&unpack_dir)?;

        let aar = tmp.path().join("evil-package.aar");
        let mut classes_jar = std::io::Cursor::new(Vec::new());
        {
            let mut zip = zip::ZipWriter::new(&mut classes_jar);
            zip.start_file(
                "com/example/lib/Foo.class",
                zip::write::SimpleFileOptions::default(),
            )?;
            zip.write_all(b"\xca\xfe\xba\xbe")?;
            zip.finish()?;
        }
        write_zip_entries(
            &aar,
            &[
                (
                    "AndroidManifest.xml",
                    br#"<manifest package="../../escape"/>"#,
                ),
                ("R.txt", b"int string app_name 0x7f010001\n"),
                ("classes.jar", classes_jar.get_ref()),
            ],
        )?;

        let resolver = AndroidMvnResolver::new_for_test(unpack_dir.clone());
        let err = resolver
            .unpack_artifacts(&[aar], &unpack_dir, false)
            .expect_err("invalid AAR manifest package must be rejected at extraction");
        let message = format!("{err:#}");
        assert!(
            message.contains("Invalid AAR Java package"),
            "unexpected error: {message}"
        );
        assert!(
            message.contains("evil-package.aar"),
            "error must name the offending AAR, got: {message}"
        );
        Ok(())
    }

    #[test]
    fn test_unpack_artifacts_prunes_stale_aar_directories_and_preserves_filtered_jars() -> Result<()>
    {
        let tmp = tempfile::tempdir()?;
        let unpack_dir = tmp.path().join("unpacked_aars");
        let stale_jni = unpack_dir
            .join("old-lib-12345678")
            .join("jni")
            .join("arm64-v8a");
        std::fs::create_dir_all(&stale_jni)?;
        std::fs::write(stale_jni.join("libold.so"), b"\x7fELF")?;

        let filtered_jars = unpack_dir.join("_filtered_jars");
        std::fs::create_dir_all(&filtered_jars)?;
        std::fs::write(filtered_jars.join("keep.jar"), b"placeholder")?;

        let new_aar = tmp.path().join("new-lib.aar");
        write_zip_entries(
            &new_aar,
            &[
                ("AndroidManifest.xml", br#"<manifest package="com.example.newlib"/>"#),
                ("jni/arm64-v8a/libnew.so", b"\x7fELF"),
            ],
        )?;

        let resolver = AndroidMvnResolver::new_for_test(unpack_dir.clone());
        let artifacts = resolver.unpack_artifacts(&[new_aar], &unpack_dir, true)?;

        assert!(
            !unpack_dir.join("old-lib-12345678").exists(),
            "stale unpacked AAR directory must be pruned on sync"
        );
        assert!(
            filtered_jars.join("keep.jar").is_file(),
            "_filtered_jars directory must be preserved across sync"
        );
        assert_eq!(artifacts.native_libs.len(), 1);
        assert!(artifacts.native_libs[0].1.ends_with("libnew.so"));
        Ok(())
    }

    #[test]
    fn test_is_jar_signature_entry_handles_non_ascii_utf8_safely() {
        assert!(!AndroidMvnResolver::is_jar_signature_entry("ééééé"));
        assert!(!AndroidMvnResolver::is_jar_signature_entry("META-INF/"));
        assert!(AndroidMvnResolver::is_jar_signature_entry("META-INF/CERT.SF"));
        assert!(AndroidMvnResolver::is_jar_signature_entry(
            "meta-inf/debug.rsa"
        ));
        assert!(!AndroidMvnResolver::is_jar_signature_entry(
            "META-INF/sub/CERT.SF"
        ));
    }
}
