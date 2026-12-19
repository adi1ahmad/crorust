use super::artifact::{CompilationArtifact, CompilationCrateKind};
use super::config::CargoWorkspaceConfig;
use super::env_builder::CargoCompilationEnvironment;
use super::manifest::CargoPackageManifest;
use super::utils;
use crate::TargetCompilationUnit;
use anyhow::{bail, ensure, Context, Result};
use std::ffi::OsStr;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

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
            let ws_folder = ws_file.parent().unwrap();
            let pkg_folder = nearest_manifest_info.0.parent().unwrap();
            if ws_dom.is_excluded(ws_folder, pkg_folder)? {
                workspace_manifest_info = None;
            }
        }

        let detected_workspace_root = workspace_manifest_info
            .as_ref()
            .map(|(p, _)| p.parent().unwrap().to_path_buf());

        let mut manifest_package_override = None;
        let mut manifest_bin_override = None;

        if requested_package.is_none() || requested_bin.is_none() {
            let search_manifest_toml = discovery_dir.join("manifest.toml");
            let ws_manifest_toml = detected_workspace_root
                .as_ref()
                .map(|root| root.join("manifest.toml"));

            let parsed_config = if search_manifest_toml.is_file() {
                crate::config::ManifestConfig::parse_file(&search_manifest_toml).ok()
            } else if let Some(ws_path) = ws_manifest_toml.filter(|p| p.is_file()) {
                crate::config::ManifestConfig::parse_file(&ws_path).ok()
            } else {
                let pkg_cargo = discovery_dir.join("Cargo.toml");
                crate::config::ManifestConfig::parse_cargo_metadata(&pkg_cargo)
                    .ok()
                    .flatten()
            };

            if let Some(cfg) = parsed_config {
                manifest_package_override = cfg.package_id().map(|s| s.to_string());
                manifest_bin_override = cfg.bin().map(|s| s.to_string());
            }
        }

        let effective_package_name = requested_package
            .map(|s| s.to_string())
            .or(manifest_package_override);

        let effective_binary_name = requested_bin
            .map(|s| s.to_string())
            .or(manifest_bin_override);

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
        } else {
            parsed_manifest
                .primary_bin_name()
                .map(|s| s.to_string())
                .or_else(|| {
                    if package_root_dir.join("src").join("main.rs").is_file() {
                        Some(resolved_package_name.clone())
                    } else {
                        None
                    }
                })
        };

        let cargo_cfg = CargoWorkspaceConfig::locate_workspace_cargo_config(package_root_dir)?;
        if let Some(ref c) = cargo_cfg {
            c.apply_cargo_environment_overrides()?;
        }

        let resolved_target_dir = explicit_target_dir
            .or_else(|| {
                let env_var = std::env::var_os("CARGO_BUILD_TARGET_DIR");
                env_var
                    .or_else(|| std::env::var_os("CARGO_TARGET_DIR"))
                    .map(PathBuf::from)
            })
            .map(|td| {
                if td.is_relative() {
                    std::env::current_dir().unwrap().join(td)
                } else {
                    td
                }
            })
            .or_else(|| cargo_cfg.as_ref().and_then(|c| c.resolved_target_dir()))
            .unwrap_or_else(|| {
                workspace_manifest_info
                    .as_ref()
                    .map(|(p, _)| p)
                    .unwrap_or(&chosen_manifest_path)
                    .parent()
                    .unwrap()
                    .join(
                        utils::resolve_target_dir_name(cargo_cfg.as_ref().map(|c| &c.config))
                            .unwrap(),
                    )
            });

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
        })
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
        CargoCompilationEnvironment::new(
            target_spec,
            &self.active_cargo_features,
            self.disable_default_features,
            self.package_root_path(),
            destination_dir,
            self.offline_mode_enabled,
            Some(&self.selected_package_name),
            self.selected_binary_target.as_deref(),
        )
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
            if crate_kind == CompilationCrateKind::Bin {
                if let Some(ref binary_name) = self.selected_binary_target {
                    return CompilationArtifact::PackageRoot(binary_name.clone());
                }
                if let Some(target) = self.package_manifest_cache.bin.first() {
                    return CompilationArtifact::PackageRoot(target.name.clone());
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
