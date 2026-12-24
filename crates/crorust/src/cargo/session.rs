use super::artifact::{CompilationArtifact, CompilationCrateKind};
use super::config::{CargoEnvEntry, CargoWorkspaceConfig};
use super::env_builder::CargoCompilationEnvironment;
use super::manifest::CargoPackageManifest;
use super::utils;
use crate::TargetCompilationUnit;
use anyhow::{bail, ensure, Context, Result};
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

/// Loads the `manifest.toml` (or `[package.metadata.crorust]` fallback) for a directory.
///
/// A missing file means "no configuration", but a malformed file must fail loudly:
/// silently ignoring a typo here would drop user overrides such as `bin` or `package`.
fn load_optional_manifest_config(dir: &Path) -> Result<Option<crate::config::ManifestConfig>> {
    let manifest_toml = dir.join("manifest.toml");
    if manifest_toml.is_file() {
        return crate::config::ManifestConfig::parse_file(&manifest_toml)
            .with_context(|| format!("Failed parsing `{}`", manifest_toml.display()))
            .map(Some);
    }
    let cargo_toml = dir.join("Cargo.toml");
    if cargo_toml.is_file() {
        return crate::config::ManifestConfig::parse_cargo_metadata(&cargo_toml).with_context(
            || {
                format!(
                    "Failed parsing [package.metadata.crorust] in `{}`",
                    cargo_toml.display()
                )
            },
        );
    }
    Ok(None)
}

#[derive(Debug)]
pub struct CargoWorkspaceSession {
    selected_package_name: String,
    selected_binary_target: Option<String>,
    active_cargo_features: Vec<String>,
    disable_default_features: bool,
    workspace_manifest_cache: Option<CargoPackageManifest>,
    workspace_root_dir: Option<PathBuf>,
    package_manifest_cache: CargoPackageManifest,
    package_source_root: PathBuf,
    build_target_directory: PathBuf,
    offline_mode_enabled: bool,
    cargo_config_env: BTreeMap<String, CargoEnvEntry>,
    merged_manifest_config: crate::config::ManifestConfig,
}

impl CargoWorkspaceSession {
    pub fn new(
        requested_package: Option<&str>,
        requested_bin: Option<&str>,
        enabled_features: Vec<String>,
        disable_default_features: bool,
        explicit_manifest_path: Option<PathBuf>,
        explicit_target_dir: Option<PathBuf>,
        offline_mode: bool,
    ) -> Result<Self> {
        let validated_manifest_path = explicit_manifest_path
            .map(|raw_path| {
                if raw_path.file_name() != Some(OsStr::new("Cargo.toml")) || !raw_path.is_file() {
                    bail!(
                        "The manifest-path argument must point directly to a valid Cargo.toml file"
                    );
                }
                Ok(raw_path)
            })
            .transpose()?;

        let discovery_dir = match validated_manifest_path {
            Some(ref explicit_path) => utils::canonicalize_safe_path(
                explicit_path
                    .parent()
                    .context("Manifest path has no parent folder")?,
            )?,
            None => {
                std::env::current_dir().context("Unable to access current working directory")?
            }
        };

        let nearest_manifest_info = utils::locate_nearest_manifest(&discovery_dir)?;
        let mut workspace_manifest_info = utils::locate_nearest_workspace_root(&discovery_dir)?;

        if let Some((ref ws_file, ref ws_dom)) = workspace_manifest_info {
            let ws_folder = ws_file
                .parent()
                .context("Workspace Cargo.toml path has no parent directory")?;
            let pkg_folder = nearest_manifest_info
                .0
                .parent()
                .context("Package Cargo.toml path has no parent directory")?;
            if ws_dom.is_excluded(ws_folder, pkg_folder)? {
                workspace_manifest_info = None;
            }
        }

        let detected_workspace_root = workspace_manifest_info
            .as_ref()
            .map(|(p, _)| {
                p.parent()
                    .context("Workspace manifest path has no parent directory")
                    .map(Path::to_path_buf)
            })
            .transpose()?;

        // Single-pass cache so `manifest.toml` / `[package.metadata.crorust]` is parsed at most
        // once per directory across package selection, bin selection, and project resolution.
        let mut manifest_cache: std::collections::HashMap<
            PathBuf,
            Option<crate::config::ManifestConfig>,
        > = std::collections::HashMap::new();
        let mut load_cached_manifest =
            |dir: &Path| -> Result<Option<crate::config::ManifestConfig>> {
                if let Some(cached) = manifest_cache.get(dir) {
                    return Ok(cached.clone());
                }
                let parsed = load_optional_manifest_config(dir)?;
                manifest_cache.insert(dir.to_path_buf(), parsed.clone());
                Ok(parsed)
            };

        // Resolve the selected package first: CLI `-p`, then the manifest in the discovery
        // directory, then the workspace-root manifest. Parse errors are propagated rather
        // than silently downgraded to "no override".
        let mut manifest_package_override = None;
        if requested_package.is_none() {
            let discovery_config = load_cached_manifest(&discovery_dir)?;
            manifest_package_override = discovery_config
                .as_ref()
                .and_then(|cfg| cfg.package_id())
                .map(str::to_string);

            if manifest_package_override.is_none() {
                if let Some(workspace_root) = detected_workspace_root.as_ref() {
                    let workspace_config = load_cached_manifest(workspace_root)?;
                    manifest_package_override = workspace_config
                        .as_ref()
                        .and_then(|cfg| cfg.package_id())
                        .map(str::to_string);
                }
            }
        }

        let effective_package_name = requested_package
            .map(str::to_string)
            .or(manifest_package_override);

        let (chosen_manifest_path, parsed_manifest) = match workspace_manifest_info {
            Some(ref ws_info) => utils::locate_package_manifest_in_workspace(
                ws_info,
                nearest_manifest_info,
                effective_package_name.as_deref(),
            )?,
            None => {
                let (path, dom) = nearest_manifest_info;
                dom.resolve_nonvirtual_package(path, effective_package_name.as_deref())?
            }
        };

        let resolved_package_name = parsed_manifest
            .package
            .as_ref()
            .context("Resolved manifest contains no [package] definition")?
            .name
            .clone();

        let package_root_dir = chosen_manifest_path
            .parent()
            .context("Manifest path has no parent")?;

        // Resolve the merged workspace + member manifest config once, and reuse it for `bin`
        // selection and downstream `ResolvedProject` / `SessionExecutionContext` harmonization.
        let mut merged_manifest_config = match detected_workspace_root.as_ref() {
            Some(workspace_root) => load_cached_manifest(workspace_root)?.unwrap_or_default(),
            None => crate::config::ManifestConfig::default(),
        };
        if detected_workspace_root.as_deref() != Some(package_root_dir) {
            if let Some(member_config) = load_cached_manifest(package_root_dir)? {
                merged_manifest_config.merge(member_config);
            }
        }

        let effective_binary_name = if let Some(req_bin) = requested_bin {
            Some(req_bin.to_string())
        } else {
            merged_manifest_config.bin().map(str::to_string)
        };

        let resolved_binary_target = if let Some(ref req_bin) = effective_binary_name {
            let available_bins =
                utils::discover_available_binaries(package_root_dir, &parsed_manifest)?;
            if !available_bins.iter().any(|b| b == req_bin) {
                bail!(
                    "binary `{}` not found in package `{}`. Available binaries: {}",
                    req_bin,
                    resolved_package_name,
                    if available_bins.is_empty() {
                        "none found".to_string()
                    } else {
                        available_bins.join(", ")
                    }
                );
            }
            Some(req_bin.clone())
        } else if let Some(primary) = parsed_manifest.primary_bin_name() {
            Some(primary.to_string())
        } else if package_root_dir.join("src").join("main.rs").is_file() {
            Some(resolved_package_name.clone())
        } else {
            let available_bins =
                utils::discover_available_binaries(package_root_dir, &parsed_manifest)?;
            match available_bins.len() {
                0 => None,
                1 => Some(available_bins[0].clone()),
                _ => bail!(
                    "package `{}` contains multiple binaries ({}) and no `default-run` or `src/main.rs`. \
                     Pass `--bin <NAME>` or set `bin = \"<NAME>\"` in `manifest.toml`.",
                    resolved_package_name,
                    available_bins.join(", ")
                ),
            }
        };

        let cargo_cfg = CargoWorkspaceConfig::locate_workspace_cargo_config(package_root_dir)?;
        let cargo_config_env = match cargo_cfg.as_ref() {
            Some(c) => c.resolve_cargo_environment_overrides()?,
            None => BTreeMap::new(),
        };

        let env_target_dir_var = |key: &str| -> Option<PathBuf> {
            let host_val = std::env::var_os(key);
            if let Some(entry) = cargo_config_env.get(key) {
                if entry.force || host_val.is_none() {
                    return Some(PathBuf::from(&entry.value));
                }
            }
            host_val.map(PathBuf::from)
        };

        let explicit_or_env_target_dir = explicit_target_dir
            .or_else(|| {
                env_target_dir_var("CARGO_BUILD_TARGET_DIR")
                    .or_else(|| env_target_dir_var("CARGO_TARGET_DIR"))
            })
            .map(|td| -> Result<PathBuf> {
                if td.is_relative() {
                    Ok(std::env::current_dir()
                        .context("Unable to access current working directory")?
                        .join(td))
                } else {
                    Ok(td)
                }
            })
            .transpose()?;

        let resolved_target_dir = match explicit_or_env_target_dir
            .or_else(|| cargo_cfg.as_ref().and_then(|c| c.resolved_target_dir()))
        {
            Some(dir) => dir,
            None => {
                let base_manifest = workspace_manifest_info
                    .as_ref()
                    .map(|(p, _)| p)
                    .unwrap_or(&chosen_manifest_path);
                let base_dir = base_manifest
                    .parent()
                    .context("Base manifest path has no parent directory")?;
                let target_dir_name =
                    utils::resolve_target_dir_name(cargo_cfg.as_ref().map(|c| &c.config))
                        .context("Failed to resolve Cargo target directory name")?;
                base_dir.join(target_dir_name)
            }
        };

        Ok(Self {
            selected_package_name: resolved_package_name,
            selected_binary_target: resolved_binary_target,
            active_cargo_features: enabled_features,
            disable_default_features,
            workspace_manifest_cache: workspace_manifest_info.map(|(_, m)| m),
            workspace_root_dir: detected_workspace_root,
            package_manifest_cache: parsed_manifest,
            package_source_root: package_root_dir.to_path_buf(),
            build_target_directory: resolved_target_dir,
            offline_mode_enabled: offline_mode,
            cargo_config_env,
            merged_manifest_config,
        })
    }

    #[inline]
    pub fn merged_manifest_config(&self) -> &crate::config::ManifestConfig {
        &self.merged_manifest_config
    }

    #[inline]
    pub fn resolved_cargo_config_env(&self) -> &BTreeMap<String, CargoEnvEntry> {
        &self.cargo_config_env
    }

    #[inline]
    pub fn target_directory(&self) -> &Path {
        &self.build_target_directory
    }

    #[inline]
    pub fn package_identifier(&self) -> &str {
        &self.selected_package_name
    }

    #[inline]
    pub fn selected_bin(&self) -> Option<&str> {
        self.selected_binary_target.as_deref()
    }

    pub fn set_offline(&mut self, offline: bool) {
        self.offline_mode_enabled = offline;
    }

    pub fn is_offline(&self) -> bool {
        self.offline_mode_enabled
    }

    pub fn detect_host_triple() -> &'static str {
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        return "x86_64-unknown-linux-gnu";
        #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
        return "aarch64-unknown-linux-gnu";
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        return "x86_64-apple-darwin";
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        return "aarch64-apple-darwin";
        #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
        return "x86_64-pc-windows-msvc";
        #[cfg(all(target_os = "windows", target_arch = "aarch64"))]
        return "aarch64-pc-windows-msvc";
        #[cfg(not(any(
            all(
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ),
            all(
                target_os = "macos",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ),
            all(
                target_os = "windows",
                any(target_arch = "x86_64", target_arch = "aarch64")
            )
        )))]
        return "unknown-host-triple";
    }

    pub fn host_triple(&self) -> &'static str {
        Self::detect_host_triple()
    }

    #[inline]
    pub fn workspace_root_path(&self) -> Option<&Path> {
        self.workspace_root_dir.as_deref()
    }

    #[inline]
    pub fn workspace_manifest_data(&self) -> Option<&CargoPackageManifest> {
        self.workspace_manifest_cache.as_ref()
    }

    #[inline]
    pub fn package_manifest_data(&self) -> &CargoPackageManifest {
        &self.package_manifest_cache
    }

    #[inline]
    pub fn package_root_path(&self) -> &Path {
        &self.package_source_root
    }

    #[inline]
    pub fn cargo_manifest_file_path(&self) -> PathBuf {
        self.package_source_root.join("Cargo.toml")
    }

    pub fn discover_example_artifacts(&self) -> Result<Vec<CompilationArtifact>> {
        let mut list = Vec::new();
        for file_path in
            utils::discover_rust_source_stems(&self.package_root_path().join("examples"))?
        {
            list.push(CompilationArtifact::ExampleTarget(file_path));
        }
        Ok(list)
    }

    pub fn discover_binary_artifacts(&self) -> Result<Vec<CompilationArtifact>> {
        let mut list = Vec::new();
        for file_path in
            utils::discover_rust_source_stems(&self.package_root_path().join("src").join("bin"))?
        {
            list.push(CompilationArtifact::PackageRoot(file_path));
        }
        Ok(list)
    }

    pub fn create_compilation_invocation(
        &self,
        target_spec: TargetCompilationUnit,
        destination_dir: &Path,
    ) -> Result<CargoCompilationEnvironment> {
        Ok(CargoCompilationEnvironment::new(
            target_spec,
            &self.active_cargo_features,
            self.disable_default_features,
            self.package_root_path(),
            destination_dir,
            self.offline_mode_enabled,
            Some(&self.selected_package_name),
            self.selected_binary_target.as_deref(),
        )?
        .with_cargo_config_env(&self.cargo_config_env))
    }

    pub fn resolve_compiled_artifact_path(
        &self,
        base_target_dir: &Path,
        compile_target: TargetCompilationUnit,
        specified_artifact: Option<CompilationArtifact>,
        crate_kind: CompilationCrateKind,
    ) -> Result<PathBuf> {
        let architecture_folder = if compile_target.targets_current_host()? {
            base_target_dir.to_path_buf()
        } else {
            base_target_dir.join(compile_target.rust_target_triple()?)
        };

        let profile_folder =
            architecture_folder.join(compile_target.optimization_profile().to_string());
        let selected_artifact = specified_artifact.unwrap_or_else(|| {
            match crate_kind {
                CompilationCrateKind::Bin => {
                    if let Some(ref binary_name) = self.selected_binary_target {
                        return CompilationArtifact::PackageRoot(binary_name.clone());
                    }
                    if let Some(target) = self.package_manifest_cache.bin.first() {
                        return CompilationArtifact::PackageRoot(target.name.clone());
                    }
                }
                CompilationCrateKind::Lib
                | CompilationCrateKind::Staticlib
                | CompilationCrateKind::Cdylib => {
                    if let Some(custom_lib_name) = self
                        .package_manifest_cache
                        .lib
                        .as_ref()
                        .and_then(|l| l.name.as_ref())
                    {
                        return CompilationArtifact::PackageRoot(custom_lib_name.clone());
                    }
                }
            }
            CompilationArtifact::PackageRoot(self.selected_package_name.clone())
        });

        let target_triple_name = compile_target.rust_target_triple()?;
        let output_binary_path = profile_folder
            .join(selected_artifact.as_ref())
            .join(selected_artifact.target_file_name(crate_kind, target_triple_name));

        ensure!(
            output_binary_path.exists(),
            "Compiled binary not found at expected location: {}",
            output_binary_path.display()
        );

        Ok(output_binary_path)
    }

    pub fn collect_build_dependency_search_paths(
        &self,
        base_target_dir: &Path,
        compile_target: TargetCompilationUnit,
    ) -> Result<Vec<PathBuf>> {
        let arch_dir = if compile_target.targets_current_host()? {
            base_target_dir.to_path_buf()
        } else {
            base_target_dir.join(compile_target.rust_target_triple()?)
        };

        let deps_dir = arch_dir
            .join(compile_target.optimization_profile().to_string())
            .join("build");

        let mut discovered_paths = Vec::new();

        if deps_dir.is_dir() {
            for entry_res in deps_dir.read_dir().with_context(|| {
                format!("Failed scanning dependencies in {}", deps_dir.display())
            })? {
                let output_file = entry_res?.path().join("output");
                if output_file.is_file() {
                    for line_res in BufReader::new(File::open(output_file)?).lines() {
                        let text = line_res?;
                        if let Some(search_suffix) = text.strip_prefix("cargo:rustc-link-search=") {
                            let (scope, directory) = search_suffix
                                .split_once('=')
                                .unwrap_or(("all", search_suffix));
                            match scope {
                                "dependency" | "native" | "all" => {
                                    discovered_paths.push(PathBuf::from(directory))
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
        }

        Ok(discovered_paths)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::target::{TargetArch, TargetOpt, TargetPlatform};

    fn write_src_bin_crate(dir: &Path, package_name: &str, bins: &[&str]) -> Result<()> {
        std::fs::create_dir_all(dir.join("src").join("bin"))?;
        std::fs::write(
            dir.join("Cargo.toml"),
            format!(
                "[package]\nname = \"{package_name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"
            ),
        )?;
        for bin in bins {
            std::fs::write(
                dir.join("src").join("bin").join(format!("{bin}.rs")),
                "fn main() {}",
            )?;
        }
        Ok(())
    }

    #[test]
    fn test_implicit_single_src_bin_target_is_auto_selected_and_passed_to_cargo() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path();
        write_src_bin_crate(root, "demo-crate", &["demo"])?;

        let session = CargoWorkspaceSession::new(
            None,
            None,
            Vec::new(),
            false,
            Some(root.join("Cargo.toml")),
            Some(root.join("target")),
            true,
        )?;
        assert_eq!(session.package_identifier(), "demo-crate");
        assert_eq!(session.selected_bin(), Some("demo"));

        // The implicit selection must make it all the way into the Cargo invocation,
        // otherwise the build would compile every binary or the wrong one.
        let compile_target = TargetCompilationUnit::new(
            TargetPlatform::detect_host()?,
            TargetArch::detect_host()?,
            TargetOpt::Debug,
        );
        let invocation =
            session.create_compilation_invocation(compile_target, &root.join("cargo-out"))?;
        let args: Vec<String> = invocation
            .execution_command
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        assert!(
            args.windows(2)
                .any(|pair| pair[0] == "--bin" && pair[1] == "demo"),
            "cargo invocation must select implicit bin `demo`: {args:?}"
        );
        Ok(())
    }

    #[test]
    fn test_multiple_implicit_src_bins_return_actionable_error() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path();
        write_src_bin_crate(root, "multi-bin-crate", &["alpha", "beta"])?;

        let err = CargoWorkspaceSession::new(
            None,
            None,
            Vec::new(),
            false,
            Some(root.join("Cargo.toml")),
            None,
            true,
        )
        .expect_err("multiple implicit binaries without --bin must be rejected");
        let msg = err.to_string();
        assert!(
            msg.contains("contains multiple binaries"),
            "unexpected error: {msg}"
        );
        assert!(
            msg.contains("alpha") && msg.contains("beta"),
            "error must list every available binary: {msg}"
        );
        assert!(
            msg.contains("--bin") && msg.contains("manifest.toml"),
            "error must tell the user how to disambiguate: {msg}"
        );
        Ok(())
    }

    #[test]
    fn test_workspace_member_manifest_bin_override_from_root_and_member_dir() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path();
        std::fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"member\"]\n",
        )?;
        let member_dir = root.join("member");
        write_src_bin_crate(&member_dir, "member", &["worker", "other"])?;
        std::fs::write(member_dir.join("manifest.toml"), "bin = \"worker\"\n")?;

        let from_workspace_root = CargoWorkspaceSession::new(
            Some("member"),
            None,
            Vec::new(),
            false,
            Some(root.join("Cargo.toml")),
            None,
            true,
        )?;
        assert_eq!(from_workspace_root.package_identifier(), "member");
        assert_eq!(from_workspace_root.selected_bin(), Some("worker"));

        let from_member_dir = CargoWorkspaceSession::new(
            None,
            None,
            Vec::new(),
            false,
            Some(member_dir.join("Cargo.toml")),
            None,
            true,
        )?;
        assert_eq!(from_member_dir.package_identifier(), "member");
        assert_eq!(from_member_dir.selected_bin(), Some("worker"));
        Ok(())
    }

    #[test]
    fn test_malformed_manifest_toml_returns_error_instead_of_being_ignored() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path();
        std::fs::create_dir_all(root.join("src"))?;
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"bad-config\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )?;
        std::fs::write(root.join("src/main.rs"), "fn main() {}")?;
        // Invalid TOML value: previously swallowed by `.ok()`.
        std::fs::write(root.join("manifest.toml"), "bin = \n")?;

        let err = CargoWorkspaceSession::new(
            None,
            None,
            Vec::new(),
            false,
            Some(root.join("Cargo.toml")),
            None,
            true,
        )
        .expect_err("malformed manifest.toml must surface a parse error");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("Failed parsing") && msg.contains("manifest.toml"),
            "error must identify the malformed manifest: {msg}"
        );
        Ok(())
    }

    #[test]
    fn test_malformed_member_manifest_toml_returns_error_from_workspace_root() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path();
        std::fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"member\"]\n",
        )?;
        let member_dir = root.join("member");
        std::fs::create_dir_all(member_dir.join("src"))?;
        std::fs::write(
            member_dir.join("Cargo.toml"),
            "[package]\nname = \"member\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )?;
        std::fs::write(member_dir.join("src/main.rs"), "fn main() {}")?;
        // Unknown field triggers `deny_unknown_fields`.
        std::fs::write(member_dir.join("manifest.toml"), "bni = \"worker\"\n")?;

        let err = CargoWorkspaceSession::new(
            Some("member"),
            None,
            Vec::new(),
            false,
            Some(root.join("Cargo.toml")),
            None,
            true,
        )
        .expect_err("malformed member manifest.toml must surface a parse error");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("Failed parsing") && msg.contains("member"),
            "error must identify the malformed member manifest: {msg}"
        );
        Ok(())
    }

    #[test]
    fn test_resolve_compiled_artifact_respects_custom_lib_name() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let pkg_dir = tmp.path().join("my-app");
        std::fs::create_dir_all(pkg_dir.join("src"))?;
        std::fs::write(
            pkg_dir.join("Cargo.toml"),
            r#"
[package]
name = "my-app"
version = "0.1.0"
edition = "2021"

[lib]
name = "custom_native"
crate-type = ["cdylib"]
"#,
        )?;
        std::fs::write(pkg_dir.join("src/lib.rs"), "")?;

        let target_dir = tmp.path().join("target");
        let expected_so = target_dir
            .join("aarch64-linux-android")
            .join("debug")
            .join("libcustom_native.so");
        std::fs::create_dir_all(expected_so.parent().unwrap())?;
        std::fs::write(&expected_so, b"ELF")?;

        let session = CargoWorkspaceSession::new(
            None,
            None,
            Vec::new(),
            false,
            Some(pkg_dir.join("Cargo.toml")),
            Some(target_dir.clone()),
            true,
        )?;
        let android_target = TargetCompilationUnit::new(
            TargetPlatform::Android,
            TargetArch::Arm64,
            TargetOpt::Debug,
        );
        let resolved = session.resolve_compiled_artifact_path(
            &target_dir,
            android_target,
            None,
            CompilationCrateKind::Cdylib,
        )?;
        assert_eq!(resolved, expected_so);
        Ok(())
    }
}
