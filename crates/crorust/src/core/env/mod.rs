mod cargo_wiring;
mod sdk_locator;

use super::args::{BuildMode, CargoPipelineArguments, ProjectBuildArguments};
use super::target::{PackageFormat, SessionBuildTarget, TargetArch, TargetPlatform};
use crate::cargo::CargoWorkspaceSession;
use crate::config::ManifestConfig;
use anyhow::{Context, Result};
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

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct AndroidSdkRoot(pub PathBuf);

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct AndroidNdkRoot(pub PathBuf);

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct AppleSdkSysroot(pub PathBuf);

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct WindowsSdkDirectory(pub PathBuf);

pub struct SessionExecutionContext {
    pub(crate) build_target: SessionBuildTarget,
    pub(crate) build_dir: PathBuf,
    pub(crate) cache_dir: PathBuf,
    pub(crate) cargo: CargoWorkspaceSession,
    pub(crate) config: ManifestConfig,
    pub(crate) name: String,
    pub(crate) icon: Option<PathBuf>,

    pub(crate) verbose: bool,
    pub(crate) offline: bool,
    pub(crate) skip_artifact_verification: bool,
    #[cfg(test)]
    pub(crate) disable_host_sdk_discovery: bool,
}

impl SessionExecutionContext {
    pub fn new(args: ProjectBuildArguments) -> Result<Self> {
        Self::new_with_mode(args, BuildMode::Build)
    }

    pub fn new_with_context(args: ProjectBuildArguments, is_deploy: bool) -> Result<Self> {
        let mode = if is_deploy {
            BuildMode::Deploy
        } else {
            BuildMode::Run
        };
        Self::new_with_mode(args, mode)
    }

    pub fn new_with_mode(args: ProjectBuildArguments, mode: BuildMode) -> Result<Self> {
        let verbose = args.verbose;
        let cli_offline = args.cargo.offline;
        let skip_artifact_verification = args.cargo.skip_artifact_verification;
        let mut cargo = args.cargo.clone().cargo()?;
        let package = cargo
            .package_manifest_data()
            .package
            .as_ref()
            .context("Cargo.toml is missing a [package] section")?;

        let mut config = if let Some(ws_root) = cargo.workspace_root_path() {
            let ws_cargo = ws_root.join("Cargo.toml");
            let mut ws_config = ManifestConfig::parse_project(ws_root, &ws_cargo)?;
            let pkg_root = cargo.package_root_path();
            if pkg_root != ws_root {
                let pkg_cargo = pkg_root.join("Cargo.toml");
                let pkg_config = ManifestConfig::parse_project(pkg_root, &pkg_cargo)?;
                ws_config.merge(pkg_config);
            }
            ws_config
        } else {
            let pkg_root = cargo.package_root_path();
            let pkg_cargo = pkg_root.join("Cargo.toml");
            ManifestConfig::parse_project(pkg_root, &pkg_cargo)?
        };

        let offline = cli_offline || config.toolchain.is_offline_enforced();

        let project_root = cargo
            .workspace_root_path()
            .unwrap_or_else(|| cargo.package_root_path());

        let cache_dir = Self::resolve_cache_dir(project_root, &config, &args.cargo);
        std::fs::create_dir_all(&cache_dir).ok();

        let build_dir = cargo.target_directory().join("crorust");

        // Resolve target platform/environment (including iOS Device vs Simulator) before
        // harmonizing manifest defaults so Info.plist and PackagingStamp reflect the true target.
        let build_target = args.build_target.build_target_with_mode_and_cache(
            &config,
            mode,
            Some(&cache_dir),
            offline,
        )?;
        let custom_lib_name = cargo
            .package_manifest_data()
            .lib
            .as_ref()
            .and_then(|l| l.name.as_deref());
        config.harmonize_with_cargo_package_for_target(
            package,
            custom_lib_name,
            cargo.workspace_manifest_data(),
            build_target.optimization_profile(),
            build_target.target_apple_env(),
            cargo.package_root_path(),
            cargo.workspace_root_path(),
        )?;
        let icon = config
            .app_icon(build_target.target_platform())
            .map(|icon| cargo.package_root_path().join(icon));

        let name = if build_target.target_platform() == TargetPlatform::Android {
            package.name.clone()
        } else {
            cargo.selected_bin().unwrap_or(&package.name).to_string()
        };

        cargo.set_offline(offline);

        Ok(Self {
            build_target,
            build_dir,
            cache_dir,
            cargo,
            config,
            name,
            icon,
            verbose,
            offline,
            skip_artifact_verification,
            #[cfg(test)]
            disable_host_sdk_discovery: false,
        })
    }

    pub(crate) fn host_sdk_discovery_enabled(&self) -> bool {
        #[cfg(test)]
        {
            !self.disable_host_sdk_discovery
        }
        #[cfg(not(test))]
        {
            true
        }
    }

    #[cfg(test)]
    pub(crate) fn with_host_sdk_discovery_disabled(mut self) -> Self {
        self.disable_host_sdk_discovery = true;
        self
    }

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

    pub fn global_cache_dir() -> PathBuf {
        dirs::cache_dir()
            .unwrap_or_else(|| PathBuf::from(".cache"))
            .join("crorust")
    }

    pub fn app_name(&self) -> &str {
        &self.name
    }

    pub fn package_name(&self) -> &str {
        self.cargo.package_identifier()
    }

    pub fn bin_name(&self) -> Option<&str> {
        self.cargo.selected_bin()
    }

    pub fn build_target(&self) -> &SessionBuildTarget {
        &self.build_target
    }

    pub fn is_verbose(&self) -> bool {
        self.verbose
    }

    pub fn is_offline(&self) -> bool {
        self.offline || self.config.toolchain.is_offline_enforced()
    }

    pub fn skip_artifact_verification(&self) -> bool {
        self.skip_artifact_verification
    }

    pub fn project_root_dir(&self) -> &Path {
        self.cargo.package_root_path()
    }

    pub fn build_directory(&self) -> &Path {
        &self.build_dir
    }

    pub fn icon_cache_dir(&self) -> PathBuf {
        self.build_directory().join("cache").join("icons")
    }

    pub fn cache_directory(&self) -> &Path {
        &self.cache_dir
    }

    pub fn task_cache_dir(&self) -> PathBuf {
        self.cache_directory().join("tasks")
    }

    pub fn task_reporter(&self) -> crate::task::CliTaskReporter {
        crate::task::CliTaskReporter::new(self.is_verbose())
    }

    pub fn host_triple(&self) -> &'static str {
        self.cargo.host_triple()
    }

    pub fn optimization_directory(&self) -> PathBuf {
        self.build_directory()
            .join(self.build_target().optimization_profile().to_string())
    }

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

    pub fn target_arch_dir(&self, arch: TargetArch) -> PathBuf {
        self.target_platform_dir().join(arch.to_string())
    }

    pub fn output_path(&self) -> PathBuf {
        let fmt = self.build_target().package_format();
        let target_platform = self.build_target().target_platform();
        let base_destination = if fmt.allows_multiarch_payload() {
            self.target_platform_dir()
        } else if target_platform == TargetPlatform::Web {
            crate::packaging::web::resolve_web_dist_dir(
                &self.manifest_config().web,
                self.project_root_dir(),
            )
        } else if let Some(active_spec) = self.build_target().iter_compile_targets().next() {
            self.target_arch_dir(active_spec.target_arch())
        } else {
            self.target_platform_dir()
        };
        base_destination.join(format!("{}.{}", self.app_name(), fmt.file_extension()))
    }

    pub fn executable_path(&self) -> PathBuf {
        let package_output = self.output_path();
        match (
            self.build_target().package_format(),
            self.build_target().target_platform(),
        ) {
            (PackageFormat::Appdir, _) => package_output.join("AppRun"),
            (PackageFormat::Appbundle | PackageFormat::Dmg, TargetPlatform::Macos) => {
                let app_bundle = if self.build_target().package_format() == PackageFormat::Dmg {
                    package_output
                        .parent()
                        .unwrap_or_else(|| Path::new("."))
                        .join(format!("{}.app", self.app_name()))
                } else {
                    package_output
                };
                app_bundle.join(format!("Contents/MacOS/{}", self.app_name()))
            }
            _ => package_output,
        }
    }

    pub fn app_icon_path(&self) -> Option<&Path> {
        self.icon.as_deref()
    }

    pub fn cargo_session(&self) -> &CargoWorkspaceSession {
        &self.cargo
    }

    pub fn manifest_config(&self) -> &ManifestConfig {
        &self.config
    }

    pub fn android_compile_sdk_version(&self) -> u32 {
        self.manifest_config()
            .android_platform_config()
            .resolved_sdk_levels()
            .compile_sdk
    }

    pub fn android_target_sdk_version(&self) -> u32 {
        self.manifest_config()
            .android_platform_config()
            .resolved_sdk_levels()
            .target_sdk
    }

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
