mod cargo_wiring;
pub(crate) mod sdk_locator;

use super::args::{BuildMode, CargoPipelineArguments, ProjectBuildArguments};
use super::plan::{BuildPlan, ResolvedProject, SigningMaterial};
use super::target::{PackageFormat, SessionBuildTarget, TargetArch, TargetPlatform};
use crate::cargo::CargoWorkspaceSession;
use crate::config::ManifestConfig;
use anyhow::Result;
use std::path::{Path, PathBuf};

pub use crorust_common::sanitize_path;

pub fn resolve_ndk_sysroot(path: &Path) -> PathBuf {
    if path.join("usr").join("lib").exists() {
        return dunce::simplified(path).to_path_buf();
    }
    let prebuilt = path.join("toolchains").join("llvm").join("prebuilt");
    if prebuilt.exists() {
        if let Ok(entries) = std::fs::read_dir(&prebuilt) {
            for entry in entries.flatten() {
                let sysroot = entry.path().join("sysroot");
                if sysroot.join("usr").join("lib").exists() {
                    return dunce::simplified(&sysroot).to_path_buf();
                }
            }
        }
    }
    dunce::simplified(path).to_path_buf()
}

/// Mutable execution context holding resolved project metadata, target plan, and workspace paths.
pub struct SessionExecutionContext {
    pub(crate) project: ResolvedProject,
    pub(crate) plan: BuildPlan,
    pub(crate) build_target: SessionBuildTarget,
    pub(crate) build_dir: PathBuf,
    pub(crate) cache_dir: PathBuf,
    pub(crate) verbose: bool,
    pub(crate) offline: bool,
    pub(crate) skip_artifact_verification: bool,
    #[cfg(test)]
    pub(crate) disable_host_sdk_discovery: bool,
}

impl SessionExecutionContext {
    /// Builds a session execution context from CLI arguments using [`BuildMode::Build`].
    pub fn new(args: ProjectBuildArguments) -> Result<Self> {
        Self::new_with_mode(args, BuildMode::Build)
    }

    /// Builds a session execution context for deploy or run mode.
    pub fn new_with_context(args: ProjectBuildArguments, is_deploy: bool) -> Result<Self> {
        let mode = if is_deploy {
            BuildMode::Deploy
        } else {
            BuildMode::Run
        };
        Self::new_with_mode(args, mode)
    }

    /// Builds a session execution context from CLI arguments and an explicit [`BuildMode`].
    pub fn new_with_mode(args: ProjectBuildArguments, mode: BuildMode) -> Result<Self> {
        let verbose = args.verbose;
        let skip_artifact_verification = args.cargo.skip_artifact_verification;
        let (project, build_target, cache_dir, offline) = ResolvedProject::from_args(&args, mode)?;
        let build_dir = project.target_dir.join("crorust");
        let plan = BuildPlan::from_resolved(&project, &build_target, cache_dir.clone(), offline);

        Ok(Self {
            project,
            plan,
            build_target,
            build_dir,
            cache_dir,
            verbose,
            offline,
            skip_artifact_verification,
            #[cfg(test)]
            disable_host_sdk_discovery: false,
        })
    }

    pub(crate) fn host_sdk_discovery_enabled(&self) -> bool {
        #[cfg(test)]
        if self.disable_host_sdk_discovery {
            return false;
        }
        !matches!(
            std::env::var("CRORUST_DISABLE_HOST_SDK_DISCOVERY").as_deref(),
            Ok("1") | Ok("true") | Ok("TRUE")
        )
    }

    #[cfg(test)]
    pub(crate) fn with_host_sdk_discovery_disabled(mut self) -> Self {
        self.disable_host_sdk_discovery = true;
        self
    }

    /// Computes the effective cache directory path from CLI flags, environment, and manifest config.
    pub fn resolve_cache_dir_from_options(
        project_root: Option<&Path>,
        config: Option<&crate::config::ManifestConfig>,
        explicit_cli_dir: Option<&Path>,
        global_cache_flag: bool,
        project_cache_flag: bool,
    ) -> PathBuf {
        let project_cache_path = || {
            let base = project_root
                .map(PathBuf::from)
                .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
            base.join(".cache").join("crorust")
        };

        if let Some(custom_dir) = explicit_cli_dir {
            return dunce::simplified(custom_dir).to_path_buf();
        }
        if global_cache_flag {
            return Self::global_cache_dir();
        }
        if project_cache_flag {
            return project_cache_path();
        }
        if let Ok(env_path) = std::env::var("CRORUST_CACHE_DIR") {
            let trimmed = env_path.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed);
            }
        }
        if let Ok(env_scope) = std::env::var("CRORUST_CACHE_SCOPE") {
            if let Ok(scope) = env_scope.parse::<crate::config::CacheScope>() {
                return match scope {
                    crate::config::CacheScope::Global => Self::global_cache_dir(),
                    crate::config::CacheScope::Project => project_cache_path(),
                };
            }
        }
        if let Some(cfg) = config {
            if let Some(cfg_dir) = cfg.toolchain.explicit_cache_dir() {
                if cfg_dir.is_absolute() {
                    return cfg_dir.to_path_buf();
                } else if let Some(root) = project_root {
                    return root.join(cfg_dir);
                } else {
                    return cfg_dir.to_path_buf();
                }
            }
            if let Some(scope) = cfg.toolchain.cache_scope {
                return match scope {
                    crate::config::CacheScope::Global => Self::global_cache_dir(),
                    crate::config::CacheScope::Project => project_cache_path(),
                };
            }
        }
        // Backward-compatible fallback: if this project already has a populated
        // `.cache/crorust/` (e.g. from pre-0.0.3 checkouts), keep reusing it rather
        // than forcing a re-download.
        if let Some(root) = project_root {
            let existing_proj_cache = root.join(".cache").join("crorust");
            if crate::toolchain::host_discovery::is_populated_cache_dir(&existing_proj_cache) {
                return existing_proj_cache;
            }
        }
        Self::global_cache_dir()
    }

    /// Computes the effective cache directory path for `project_root` from `config` and `args`.
    pub fn resolve_cache_dir(
        project_root: &Path,
        config: &crate::config::ManifestConfig,
        args: &CargoPipelineArguments,
    ) -> PathBuf {
        Self::resolve_cache_dir_from_options(
            Some(project_root),
            Some(config),
            args.cache_dir.as_deref(),
            args.global_cache,
            args.project_cache,
        )
    }

    /// Returns the default machine-wide `crorust` cache directory (`~/.cache/crorust`).
    pub fn global_cache_dir() -> PathBuf {
        dirs::cache_dir()
            .unwrap_or_else(|| PathBuf::from(".cache"))
            .join("crorust")
    }

    /// Returns the resolved application display name.
    pub fn app_name(&self) -> &str {
        &self.project.app_name
    }

    /// Returns the Cargo package identifier.
    pub fn package_name(&self) -> &str {
        self.project.cargo.package_identifier()
    }

    /// Returns the explicitly selected binary target name, if any.
    pub fn bin_name(&self) -> Option<&str> {
        self.project.cargo.selected_bin()
    }

    /// Returns the resolved build target configuration for this session.
    pub fn build_target(&self) -> &SessionBuildTarget {
        &self.build_target
    }

    /// Returns a cloned immutable [`BuildPlan`] snapshot for this session.
    pub fn build_plan(&self) -> BuildPlan {
        self.plan.clone()
    }

    /// Extracts live signing secrets and provisioning material for this session.
    pub fn signing_material(&self) -> SigningMaterial {
        SigningMaterial::from_build_target(&self.build_target)
    }

    /// Returns `true` if the Cargo package exposes a binary target.
    pub fn has_bin(&self) -> bool {
        self.project.has_bin
    }

    /// Returns `true` if the Cargo package exposes a library target.
    pub fn has_lib(&self) -> bool {
        self.project.has_lib
    }

    /// Returns `true` if the Cargo package exposes a `cdylib` target.
    pub fn has_cdylib(&self) -> bool {
        self.project.has_cdylib
    }

    /// Returns `true` when verbose logging is enabled.
    pub fn is_verbose(&self) -> bool {
        self.verbose
    }

    /// Returns `true` when offline mode is enforced by CLI flag or manifest config.
    pub fn is_offline(&self) -> bool {
        self.offline || self.project.config.toolchain.is_offline_enforced()
    }

    /// Returns `true` when SDK archive checksum verification is disabled.
    pub fn skip_artifact_verification(&self) -> bool {
        self.skip_artifact_verification
    }

    /// Returns the package root directory containing `Cargo.toml`.
    pub fn project_root_dir(&self) -> &Path {
        self.project.cargo.package_root_path()
    }

    /// Returns the `target/crorust` build output root directory.
    pub fn build_directory(&self) -> &Path {
        &self.build_dir
    }

    /// Returns the cached generated icons directory.
    pub fn icon_cache_dir(&self) -> PathBuf {
        self.build_directory().join("cache").join("icons")
    }

    /// Returns the resolved toolchain cache directory.
    pub fn cache_directory(&self) -> &Path {
        &self.cache_dir
    }

    /// Returns the cached task state directory inside the toolchain cache.
    pub fn task_cache_dir(&self) -> PathBuf {
        self.cache_directory().join("tasks")
    }

    /// Returns the detected host Rust target triple.
    pub fn host_triple(&self) -> &'static str {
        self.project.cargo.host_triple()
    }

    /// Returns the optimization profile output directory (`debug` or `release`).
    pub fn optimization_directory(&self) -> PathBuf {
        self.build_directory()
            .join(self.build_target().optimization_profile().to_string())
    }

    /// Returns the target platform output directory under the active profile.
    pub fn target_platform_dir(&self) -> PathBuf {
        self.optimization_directory()
            .join(self.build_target().target_platform().to_string())
    }

    /// Per-app directory where Cargo `build.rs` scripts (`wry`, `tauri`) emit Android Kotlin sources.
    pub fn android_generated_kotlin_root(&self) -> PathBuf {
        self.target_platform_dir()
            .join("generated_kotlin")
            .join(self.app_name().replace('-', "_"))
    }

    /// Ordered Android Kotlin/Java source roots for both standalone `kotlinc` and Gradle fallback.
    pub fn android_kotlin_source_dirs(&self) -> Vec<PathBuf> {
        let gen_root = self.android_generated_kotlin_root();
        vec![
            self.cargo_session().package_root_path().join("kotlin"),
            gen_root.join("wry"),
            gen_root.join("tauri"),
        ]
    }

    /// Returns the architecture-specific output directory under the target platform directory.
    pub fn target_arch_dir(&self, arch: TargetArch) -> PathBuf {
        self.target_platform_dir().join(arch.to_string())
    }

    /// Returns the primary planned deliverable output path.
    pub fn output_path(&self) -> PathBuf {
        crate::packaging::deliverable::plan_deliverables(&self.project, self.build_target())
            .into_iter()
            .next()
            .map(|d| d.path)
            .unwrap_or_else(|| {
                self.target_platform_dir().join(format!(
                    "{}.{}",
                    self.app_name(),
                    self.build_target().package_format().file_extension()
                ))
            })
    }

    /// Returns the runnable executable path inside the packaged output (or `AppRun` / Mach-O binary).
    pub fn executable_path(&self) -> PathBuf {
        let package_output = self.output_path();
        match (
            self.build_target().package_format(),
            self.build_target().target_platform(),
        ) {
            (PackageFormat::Appdir, _) => package_output.join("AppRun"),
            (PackageFormat::Appbundle | PackageFormat::Dmg, TargetPlatform::Macos) => {
                let bundle_name = crate::packaging::apple::resolved_macos_bundle_name_from_config(
                    self.manifest_config(),
                    self.app_name(),
                );
                let exe_name = self
                    .manifest_config()
                    .macos_platform_config()
                    .info
                    .executable_name
                    .as_deref()
                    .unwrap_or_else(|| self.app_name());
                let app_bundle = if self.build_target().package_format() == PackageFormat::Dmg {
                    package_output
                        .parent()
                        .unwrap_or_else(|| Path::new("."))
                        .join(format!("{bundle_name}.app"))
                } else {
                    package_output
                };
                app_bundle.join(format!("Contents/MacOS/{exe_name}"))
            }
            _ => package_output,
        }
    }

    /// Returns the resolved application icon path, if configured or discovered.
    pub fn app_icon_path(&self) -> Option<&Path> {
        self.project.icon.as_deref()
    }

    /// Returns the active `CargoWorkspaceSession`.
    pub fn cargo_session(&self) -> &CargoWorkspaceSession {
        &self.project.cargo
    }

    /// Returns the harmonized [`ManifestConfig`] for this session.
    pub fn manifest_config(&self) -> &ManifestConfig {
        &self.project.config
    }

    /// Returns the effective Android `compileSdk` API level.
    pub fn android_compile_sdk_version(&self) -> u32 {
        self.manifest_config()
            .android_platform_config()
            .resolved_sdk_levels()
            .compile_sdk
    }

    /// Returns the effective Android `targetSdk` API level.
    pub fn android_target_sdk_version(&self) -> u32 {
        self.manifest_config()
            .android_platform_config()
            .resolved_sdk_levels()
            .target_sdk
    }

    /// Returns the effective Android `minSdk` API level.
    pub fn android_min_sdk_version(&self) -> u32 {
        self.manifest_config()
            .android_platform_config()
            .resolved_sdk_levels()
            .min_sdk
    }
}

#[cfg(test)]
pub static TEST_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod cache_tests {
    use super::*;
    use crate::config::{CacheScope, ManifestConfig};
    use tempfile::tempdir;

    #[test]
    fn test_cache_resolution_cascade_exhaustive() {
        let _guard = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let prev_cache = std::env::var("CRORUST_CACHE_DIR").ok();
        let prev_scope = std::env::var("CRORUST_CACHE_SCOPE").ok();
        std::env::remove_var("CRORUST_CACHE_DIR");
        std::env::remove_var("CRORUST_CACHE_SCOPE");

        let temp = tempdir().unwrap();
        let project_root = temp.path();

        let make_args = |cache_dir: Option<PathBuf>, project_cache: bool, global_cache: bool| {
            CargoPipelineArguments {
                package: None,
                bin: None,
                project: None,
                manifest_path: None,
                target_dir: None,
                offline: false,
                features: Vec::new(),
                no_default_features: false,
                project_cache,
                global_cache,
                cache_dir,
                skip_artifact_verification: false,
            }
        };

        let config = ManifestConfig::default();
        let args = make_args(None, false, false);
        // Fresh project without populated `.cache/crorust` defaults to global cache.
        assert_eq!(
            SessionExecutionContext::resolve_cache_dir(project_root, &config, &args),
            SessionExecutionContext::global_cache_dir()
        );

        // Explicit manifest `cache_scope = "project"` overrides the global default.
        let mut cfg_project = ManifestConfig::default();
        cfg_project.toolchain.cache_scope = Some(CacheScope::Project);
        assert_eq!(
            SessionExecutionContext::resolve_cache_dir(project_root, &cfg_project, &args),
            project_root.join(".cache").join("crorust")
        );

        // Backward-compatible fallback: populated `.cache/crorust` is reused when manifest omits scope.
        let populated = project_root
            .join(".cache")
            .join("crorust")
            .join("tools")
            .join("jdk");
        std::fs::create_dir_all(&populated).unwrap();
        assert_eq!(
            SessionExecutionContext::resolve_cache_dir(project_root, &config, &args),
            project_root.join(".cache").join("crorust")
        );

        // Explicit manifest `cache_scope = "global"` overrides even a populated `.cache/crorust`.
        let mut cfg_global = ManifestConfig::default();
        cfg_global.toolchain.cache_scope = Some(CacheScope::Global);
        assert_eq!(
            SessionExecutionContext::resolve_cache_dir(project_root, &cfg_global, &args),
            SessionExecutionContext::global_cache_dir()
        );

        let mut cfg_dir = cfg_global.clone();
        cfg_dir.toolchain.cache_dir = Some(PathBuf::from("custom_manifest_cache"));
        assert_eq!(
            SessionExecutionContext::resolve_cache_dir(project_root, &cfg_dir, &args),
            project_root.join("custom_manifest_cache")
        );

        std::env::set_var("CRORUST_CACHE_SCOPE", "project");
        assert_eq!(
            SessionExecutionContext::resolve_cache_dir(project_root, &cfg_dir, &args),
            project_root.join(".cache").join("crorust")
        );
        std::env::remove_var("CRORUST_CACHE_SCOPE");

        let env_cache = temp.path().join("env_cache");
        std::env::set_var("CRORUST_CACHE_DIR", env_cache.to_str().unwrap());
        assert_eq!(
            SessionExecutionContext::resolve_cache_dir(project_root, &cfg_dir, &args),
            env_cache
        );
        std::env::remove_var("CRORUST_CACHE_DIR");

        let args_global = make_args(None, false, true);
        assert_eq!(
            SessionExecutionContext::resolve_cache_dir(project_root, &cfg_dir, &args_global),
            SessionExecutionContext::global_cache_dir()
        );

        let cli_override = temp.path().join("cli_cache");
        let args_cli = make_args(Some(cli_override.clone()), false, true);
        assert_eq!(
            SessionExecutionContext::resolve_cache_dir(project_root, &cfg_dir, &args_cli),
            cli_override
        );

        if let Some(val) = prev_cache {
            std::env::set_var("CRORUST_CACHE_DIR", val);
        }
        if let Some(val) = prev_scope {
            std::env::set_var("CRORUST_CACHE_SCOPE", val);
        }
    }
}
