mod audit;
mod cache_audit;
mod probe;
mod provision;
mod system_install;

#[cfg_attr(not(feature = "unstable-internals"), allow(unused_imports))]
pub use audit::SideloadItem;
#[cfg_attr(not(feature = "unstable-internals"), allow(unused_imports))]
pub use cache_audit::{audit_and_clean_cache, audit_and_clean_cache_with_options};
#[cfg_attr(not(feature = "unstable-internals"), allow(unused_imports))]
pub use provision::{determine_info_target_cache, UNIVERSAL_TARGET_TRIPLES};

use crate::core::target::{TargetArch, TargetCompilationUnit, TargetOpt, TargetPlatform};
use anyhow::Result;
use clap::{Parser, ValueEnum};
use probe::DiagnosticCategory;
use provision::{
    ensure_rustup_components, ensure_rustup_targets, provision_managed_tools,
    resolve_rustup_targets_for_platforms, resolve_windows_sdk_version,
};
use std::path::{Path, PathBuf};
use system_install::{execute_system_package_installation, print_system_remediation_hints};

/// Target platform scope for `crorust i --fix --platform <PLATFORM>`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum InfoPlatformScope {
    All,
    Android,
    Windows,
    Linux,
    Macos,
    Ios,
    Web,
}

#[derive(Parser, Clone, Debug, Default)]
pub struct IArgs {
    #[clap(long)]
    pub fix: bool,

    /// Scope `--fix` provisioning to specific platform(s) (repeatable or comma-separated: android, windows, linux, macos, ios, web, all)
    #[clap(long = "platform", short = 'p', value_delimiter = ',')]
    pub platforms: Vec<InfoPlatformScope>,

    /// Force downloading xwin Windows SDK even on Windows hosts with native Visual Studio / Windows Kits
    #[clap(long)]
    pub force_xwin: bool,

    /// Also provision legacy Gradle 8.7 (normally skipped unless manifest sets android.use_gradle = true)
    #[clap(long)]
    pub include_gradle: bool,

    /// With --fix: exit successfully even if some required tools could not be provisioned
    #[clap(long)]
    pub allow_partial: bool,

    #[clap(long)]
    pub clean_cache: bool,

    /// With --clean-cache: delete incomplete cache directories even if modified within the last 60s
    #[clap(long)]
    pub force: bool,

    /// Run host system package manager (apt, dnf, pacman, brew, winget) to install missing system tools
    #[clap(long)]
    pub system: bool,

    /// Explicitly override cache directory destination
    #[clap(long)]
    pub cache_dir: Option<PathBuf>,

    /// Force global cache (~/.cache/crorust/ or %LOCALAPPDATA%\crorust\)
    #[clap(long)]
    pub global_cache: bool,

    /// Force project-local cache (`<project>`/.cache/crorust/)
    #[clap(long)]
    pub project_cache: bool,

    #[clap(short = 'C', long)]
    pub project: Option<PathBuf>,

    #[clap(long)]
    pub offline: bool,

    #[clap(long)]
    pub emit_sideload_manifest: bool,

    #[clap(long)]
    pub sideload_out: Option<PathBuf>,

    /// Emit structured JSON diagnostics instead of human-readable text
    #[clap(long)]
    pub json: bool,
}

pub struct ToolStatus {
    pub name: String,
    pub system_version: Option<String>,
    pub managed_version: Option<String>,
}

#[derive(Clone, Debug)]
pub struct SystemIEngine {
    audit_groups: Vec<DiagnosticCategory>,
}

pub fn run_system_i_check(args: &IArgs) -> Result<()> {
    let search_dir = args
        .project
        .clone()
        .or_else(|| std::env::current_dir().ok());
    let detected_root = crate::commands::cache::detect_project_root(search_dir.as_deref());
    let project_cache = crate::commands::cache::discover_project_cache(search_dir.as_deref());
    let global_cache = crate::SessionExecutionContext::global_cache_dir();

    let manifest_base_dir = detected_root.as_deref().or(search_dir.as_deref());
    let parsed_manifest = manifest_base_dir.and_then(|dir| {
        let m = if dir.is_file() {
            dir.to_path_buf()
        } else {
            dir.join("manifest.toml")
        };
        if m.is_file() {
            match crate::config::ManifestConfig::parse_file(&m) {
                Ok(cfg) => Some(cfg),
                Err(err) => {
                    tracing::warn!(
                        path = %m.display(),
                        error = %err,
                        "Ignoring malformed manifest.toml during `crorust i`"
                    );
                    None
                }
            }
        } else {
            let cargo_path = if dir.is_file() {
                dir.parent().unwrap_or(Path::new(".")).join("Cargo.toml")
            } else {
                dir.join("Cargo.toml")
            };
            match crate::config::ManifestConfig::parse_cargo_metadata(&cargo_path) {
                Ok(cfg) => cfg,
                Err(err) => {
                    tracing::warn!(
                        path = %cargo_path.display(),
                        error = %err,
                        "Ignoring malformed Cargo.toml metadata during `crorust i`"
                    );
                    None
                }
            }
        }
    });

    let target_cache =
        determine_info_target_cache(args, detected_root.as_deref(), parsed_manifest.as_ref());

    let effective_offline = args.offline
        || parsed_manifest
            .as_ref()
            .is_some_and(|m| m.toolchain.is_offline_enforced());
    if effective_offline && args.fix {
        anyhow::bail!(
            "Cannot combine offline mode (`--offline` or `toolchain.offline = true`) and `--fix` (downloading missing tools requires network access)."
        );
    }

    if args.clean_cache || args.fix {
        eprintln!("Auditing and cleaning crorust toolchain caches...");
        let clean_cache_root = |root: &Path, label: &str| -> Result<(usize, u64)> {
            if args.force {
                audit_and_clean_cache_with_options(root, label, std::time::Duration::ZERO, true)
            } else {
                audit_and_clean_cache(root, label)
            }
        };
        if target_cache != global_cache {
            let (count, bytes) = clean_cache_root(&target_cache, "Target Cache")?;
            if count > 0 {
                eprintln!(
                    "  Cleaned {} corrupted/incomplete item(s) ({}) from Target Cache.",
                    count,
                    crate::commands::cache::format_bytes(bytes)
                );
            }
        }
        if let Some(proj_cache) = &project_cache {
            if *proj_cache != target_cache {
                let (count, bytes) = clean_cache_root(proj_cache, "Project Cache")?;
                if count > 0 {
                    eprintln!(
                        "  Cleaned {} corrupted/incomplete item(s) ({}) from Project Cache.",
                        count,
                        crate::commands::cache::format_bytes(bytes)
                    );
                }
            }
        }
        let (count, bytes) = clean_cache_root(&global_cache, "Global Cache")?;
        if count > 0 {
            eprintln!(
                "  Cleaned {} corrupted/incomplete item(s) ({}) from Global Cache.",
                count,
                crate::commands::cache::format_bytes(bytes)
            );
        }
        eprintln!();
    }

    if args.fix {
        eprintln!("Running diagnostic self-healing (`crorust i --fix`)...");
        let host_platform = TargetPlatform::detect_host()?;
        let host_target =
            TargetCompilationUnit::new(host_platform, TargetArch::detect_host()?, TargetOpt::Debug);
        let host_triple = host_target.rust_target_triple()?;
        let target_triples =
            resolve_rustup_targets_for_platforms(host_triple, host_platform, &args.platforms);
        let added = ensure_rustup_targets(&target_triples)?;
        if added.is_empty() {
            eprintln!("  [i --fix] ✓ Requested Rust target triples are already installed.");
        } else {
            eprintln!(
                "  [i --fix] ✓ Added Rust target triples: {}",
                added.join(", ")
            );
        }

        let added_components = ensure_rustup_components(&["llvm-tools-preview"])?;
        if added_components.is_empty() {
            eprintln!(
                "  [i --fix] ✓ Required Rustup components (`llvm-tools-preview`) already installed."
            );
        } else {
            eprintln!(
                "  [i --fix] ✓ Added Rustup components: {}",
                added_components.join(", ")
            );
        }

        let mirror = parsed_manifest
            .as_ref()
            .and_then(|c| c.toolchain().mirror_url.clone());

        let windows_sdk_version = resolve_windows_sdk_version(parsed_manifest.as_ref());
        provision_managed_tools(
            &target_cache,
            host_triple,
            mirror,
            &windows_sdk_version,
            &args.platforms,
            parsed_manifest.as_ref(),
            args.force_xwin,
            args.include_gradle,
            args.allow_partial,
        )?;
        eprintln!();
    }

    let mut cache_roots: Vec<PathBuf> = Vec::new();
    if !cache_roots.contains(&target_cache) {
        cache_roots.push(target_cache.clone());
    }
    if let Some(proj) = &project_cache {
        if !cache_roots.contains(proj) {
            cache_roots.push(proj.clone());
        }
    }
    if !cache_roots.contains(&global_cache) {
        cache_roots.push(global_cache.clone());
    }

    let compile_sdk = parsed_manifest
        .as_ref()
        .map(|m| {
            m.android_platform_config()
                .resolved_sdk_levels()
                .compile_sdk
        })
        .unwrap_or(35);

    let inspector = SystemIEngine::default();
    if !args.json {
        inspector.print_platform_readiness_summary(&cache_roots, compile_sdk);
        eprint!("{}", inspector.render_report(&cache_roots));
    }

    let managed = inspector.check_managed_tools_for_api(&cache_roots, compile_sdk);
    if !args.json && !managed.is_empty() {
        eprintln!("\n-----------------------managed tools------------------------");
        for tool in &managed {
            let status = match (&tool.managed_version, &tool.system_version) {
                (Some(managed), _) => managed.clone(),
                (None, Some(system)) => system.clone(),
                (None, None) => "Not installed (run `crorust i --fix` to provision)".into(),
            };
            eprintln!("{:<30} {}", tool.name, status);
        }
    }

    let scope_label = if target_cache == global_cache {
        "global (shared across projects)"
    } else if project_cache.as_ref() == Some(&target_cache) {
        "project-local"
    } else {
        "custom"
    };
    let active_cache_size = crate::commands::cache::compute_dir_size(&target_cache);
    let project_cache_size = project_cache
        .as_ref()
        .filter(|p| *p != &target_cache)
        .map(|p| crate::commands::cache::compute_dir_size(p));
    let global_size = if global_cache == target_cache {
        active_cache_size
    } else if project_cache.as_ref() == Some(&global_cache) {
        project_cache_size
            .unwrap_or_else(|| crate::commands::cache::compute_dir_size(&global_cache))
    } else {
        crate::commands::cache::compute_dir_size(&global_cache)
    };

    if !args.json {
        eprintln!("\nCache Diagnostics:");
        eprintln!("  Active Cache Scope:      {scope_label}");
        eprintln!(
            "  Active Cache Directory:  {} ({})",
            target_cache.display(),
            crate::commands::cache::format_bytes(active_cache_size)
        );
        if let (Some(proj_cache), Some(proj_size)) = (&project_cache, project_cache_size) {
            if proj_size > 0 {
                eprintln!(
                    "  Project Cache Directory: {} ({})",
                    proj_cache.display(),
                    crate::commands::cache::format_bytes(proj_size)
                );
            }
        }
        if global_cache != target_cache {
            eprintln!(
                "  Global Cache Directory:  {} ({})",
                global_cache.display(),
                crate::commands::cache::format_bytes(global_size)
            );
        }
    }

    let missing_sys = inspector.missing_system_packages_in(&cache_roots);
    let missing_imobile = inspector.missing_optional_imobile_tools(&cache_roots);
    let nix_override = parsed_manifest.as_ref().and_then(|m| m.toolchain.nix);
    let audit_dir = manifest_base_dir
        .map(|p| {
            if p.is_file() {
                p.parent().unwrap_or(Path::new(".")).to_path_buf()
            } else {
                p.to_path_buf()
            }
        })
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_default());
    let project_root =
        crate::toolchain::linux_sys_deps::find_cargo_lock_root(&audit_dir).unwrap_or(audit_dir);
    let missing_linux_deps =
        crate::toolchain::linux_sys_deps::find_missing_host_deps(&project_root);
    if args.fix && args.system {
        let mut all_missing = missing_sys.clone();
        all_missing.extend(missing_imobile.iter().copied());
        execute_system_package_installation(&all_missing, nix_override)?;
        system_install::install_linux_project_sys_deps(&missing_linux_deps, nix_override)?;
    } else if !args.json {
        print_system_remediation_hints(&missing_sys, &missing_imobile, nix_override);
        system_install::print_linux_project_sys_dep_hints(&missing_linux_deps, nix_override);
    }

    let emit_sideload = args.emit_sideload_manifest || args.sideload_out.is_some();
    let mut offline_ready: Option<bool> = None;
    if args.offline || emit_sideload {
        let host_platform = TargetPlatform::detect_host()?;
        let host_arch = TargetArch::detect_host()?;
        let min_sdk = parsed_manifest
            .as_ref()
            .map(|c| c.android_platform_config().resolved_sdk_levels().min_sdk);
        let ready = inspector.audit_offline_readiness(
            &cache_roots,
            host_platform,
            host_arch,
            min_sdk,
            emit_sideload,
            args.sideload_out.as_deref(),
        )?;
        offline_ready = Some(ready);
        if args.offline && !ready {
            if args.json {
                let json_payload = serde_json::json!({
                    "cache_scope": scope_label,
                    "active_cache_dir": target_cache,
                    "active_cache_bytes": active_cache_size,
                    "global_cache_dir": global_cache,
                    "global_cache_bytes": global_size,
                    "project_root": project_root,
                    "managed_tools": managed.iter().map(|t| serde_json::json!({
                        "name": t.name,
                        "managed_version": t.managed_version,
                        "system_version": t.system_version,
                    })).collect::<Vec<_>>(),
                    "missing_system_packages": missing_sys,
                    "missing_imobile_tools": missing_imobile,
                    "missing_linux_deps": missing_linux_deps,
                    "offline_ready": ready,
                });
                println!("{}", serde_json::to_string_pretty(&json_payload)?);
            }
            anyhow::bail!(
                "Offline readiness audit failed: one or more required toolchains are missing"
            );
        }
    }

    if args.json {
        let json_payload = serde_json::json!({
            "cache_scope": scope_label,
            "active_cache_dir": target_cache,
            "active_cache_bytes": active_cache_size,
            "global_cache_dir": global_cache,
            "global_cache_bytes": global_size,
            "project_root": project_root,
            "managed_tools": managed.iter().map(|t| serde_json::json!({
                "name": t.name,
                "managed_version": t.managed_version,
                "system_version": t.system_version,
            })).collect::<Vec<_>>(),
            "missing_system_packages": missing_sys,
            "missing_imobile_tools": missing_imobile,
            "missing_linux_deps": missing_linux_deps,
            "offline_ready": offline_ready,
        });
        println!("{}", serde_json::to_string_pretty(&json_payload)?);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::toolchain::catalog::ToolCatalog;
    use crate::ToolManager;
    use provision::{evaluate_report, provision_artifact_with_verification, ProvisioningReport};
    use tempfile::TempDir;

    #[test]
    fn test_audit_and_clean_cache_removes_corrupted_archive_and_incomplete_dir() {
        let temp = TempDir::new().unwrap();
        let cache_root = temp.path();

        let download_dir = cache_root.join("download");
        std::fs::create_dir_all(&download_dir).unwrap();
        let corrupted_zip = download_dir.join("gradle-8.7-bin.zip");
        std::fs::write(&corrupted_zip, b"corrupted-zip-payload").unwrap();

        let incomplete_tool = cache_root
            .join("tools")
            .join("linux-x64")
            .join("gradle")
            .join("8.7");
        std::fs::create_dir_all(&incomplete_tool).unwrap();
        std::fs::write(incomplete_tool.join("partial.jar"), b"partial").unwrap();

        let valid_tool = cache_root
            .join("tools")
            .join("linux-x64")
            .join("kotlin")
            .join("1.9.22");
        std::fs::create_dir_all(&valid_tool).unwrap();
        std::fs::write(valid_tool.join(".complete"), b"ok").unwrap();

        let (removed, freed) = audit_and_clean_cache_with_options(
            cache_root,
            "Test Cache",
            std::time::Duration::ZERO,
            false,
        )
        .unwrap();
        assert!(removed >= 2);
        assert!(freed > 0);
        assert!(
            !corrupted_zip.exists(),
            "Corrupted archive should be removed"
        );
        assert!(
            !incomplete_tool.exists(),
            "Incomplete extraction missing .complete should be removed"
        );
        assert!(
            valid_tool.exists(),
            "Valid extraction with .complete must be preserved"
        );
    }

    #[test]
    fn test_check_managed_tools_detects_project_and_global_caches() {
        let proj_tmp = TempDir::new().unwrap();
        let global_tmp = TempDir::new().unwrap();

        let kotlin_complete = proj_tmp
            .path()
            .join("tools")
            .join("linux-x64")
            .join("kotlin")
            .join("1.9.22");
        std::fs::create_dir_all(&kotlin_complete).unwrap();
        std::fs::write(kotlin_complete.join(".complete"), b"ok").unwrap();

        let d8_complete = global_tmp
            .path()
            .join("tools")
            .join("linux-x64")
            .join("d8")
            .join("34.0.0");
        std::fs::create_dir_all(&d8_complete).unwrap();
        std::fs::write(d8_complete.join(".complete"), b"ok").unwrap();

        let doc = SystemIEngine::default();
        let statuses = doc.check_managed_tools(&[
            proj_tmp.path().to_path_buf(),
            global_tmp.path().to_path_buf(),
        ]);

        let kotlin_status = statuses.iter().find(|s| s.name.contains("Kotlin")).unwrap();
        assert!(kotlin_status.managed_version.is_some());

        let d8_status = statuses.iter().find(|s| s.name.contains("D8")).unwrap();
        assert!(d8_status.managed_version.is_some());
    }

    #[test]
    fn test_determine_info_target_cache_defaults_to_global_with_populated_project_fallback() {
        let _guard = crate::core::env::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let prev_cache = std::env::var("CRORUST_CACHE_DIR").ok();
        let prev_scope = std::env::var("CRORUST_CACHE_SCOPE").ok();
        std::env::remove_var("CRORUST_CACHE_DIR");
        std::env::remove_var("CRORUST_CACHE_SCOPE");

        let temp = TempDir::new().unwrap();
        let project_root = temp.path();

        let args = IArgs::default();
        let cache = determine_info_target_cache(&args, Some(project_root), None);
        assert_eq!(cache, crate::SessionExecutionContext::global_cache_dir());

        // Backward-compatible fallback: if `<project>/.cache/crorust` is already populated,
        // reuse it automatically when no explicit scope is configured.
        std::fs::create_dir_all(
            project_root
                .join(".cache")
                .join("crorust")
                .join("tools")
                .join("jdk"),
        )
        .unwrap();
        let cache_fallback = determine_info_target_cache(&args, Some(project_root), None);

        if let Some(val) = prev_cache {
            std::env::set_var("CRORUST_CACHE_DIR", val);
        }
        if let Some(val) = prev_scope {
            std::env::set_var("CRORUST_CACHE_SCOPE", val);
        }

        assert_eq!(cache_fallback, project_root.join(".cache").join("crorust"));
    }

    #[test]
    fn test_determine_info_target_cache_respects_cli_overrides() {
        let _guard = crate::core::env::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        struct ClearEnvGuard {
            key: &'static str,
            prev: Option<std::ffi::OsString>,
        }
        impl ClearEnvGuard {
            fn clear(key: &'static str) -> Self {
                let prev = std::env::var_os(key);
                std::env::remove_var(key);
                Self { key, prev }
            }
        }
        impl Drop for ClearEnvGuard {
            fn drop(&mut self) {
                if let Some(v) = &self.prev {
                    std::env::set_var(self.key, v);
                }
            }
        }
        let _clear_cache_dir = ClearEnvGuard::clear("CRORUST_CACHE_DIR");
        let _clear_cache_scope = ClearEnvGuard::clear("CRORUST_CACHE_SCOPE");
        let temp = TempDir::new().unwrap();
        let project_root = temp.path();
        let custom_dir = temp.path().join("custom_cache_location");

        // 1. Explicit --cache-dir
        let args_explicit = IArgs {
            cache_dir: Some(custom_dir.clone()),
            ..Default::default()
        };
        let cache = determine_info_target_cache(&args_explicit, Some(project_root), None);
        assert_eq!(cache, custom_dir);

        // 2. Explicit --global-cache
        let args_global = IArgs {
            global_cache: true,
            ..Default::default()
        };
        let cache_global = determine_info_target_cache(&args_global, Some(project_root), None);
        assert_eq!(
            cache_global,
            crate::SessionExecutionContext::global_cache_dir()
        );

        // 3. Explicit --project-cache
        let args_project = IArgs {
            project_cache: true,
            ..Default::default()
        };
        let cache_proj = determine_info_target_cache(&args_project, Some(project_root), None);
        assert_eq!(cache_proj, project_root.join(".cache").join("crorust"));
    }

    #[test]
    fn test_determine_info_target_cache_respects_manifest_configuration() {
        let _guard = crate::core::env::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let prev_cache = std::env::var("CRORUST_CACHE_DIR").ok();
        std::env::remove_var("CRORUST_CACHE_DIR");

        let temp = TempDir::new().unwrap();
        let project_root = temp.path();

        // Manifest with cache_scope = "global"
        let manifest_global: crate::config::ManifestConfig = toml::from_str(
            r#"
            name = "test"
            version = "1.0.0"
            [toolchain]
            cache_scope = "global"
            "#,
        )
        .unwrap();

        let args = IArgs::default();
        let cache = determine_info_target_cache(&args, Some(project_root), Some(&manifest_global));
        assert_eq!(cache, crate::SessionExecutionContext::global_cache_dir());

        // Manifest with explicit cache_scope = "project"
        let manifest_project: crate::config::ManifestConfig = toml::from_str(
            r#"
            name = "test"
            version = "1.0.0"
            [toolchain]
            cache_scope = "project"
            "#,
        )
        .unwrap();
        let cache_proj =
            determine_info_target_cache(&args, Some(project_root), Some(&manifest_project));
        assert_eq!(cache_proj, project_root.join(".cache").join("crorust"));

        // Manifest with explicit cache_dir
        let manifest_dir: crate::config::ManifestConfig = toml::from_str(
            r#"
            name = "test"
            version = "1.0.0"
            [toolchain]
            cache_dir = "my_custom_cache"
            "#,
        )
        .unwrap();

        let cache_dir = determine_info_target_cache(&args, Some(project_root), Some(&manifest_dir));

        if let Some(val) = prev_cache {
            std::env::set_var("CRORUST_CACHE_DIR", val);
        }

        assert_eq!(cache_dir, project_root.join("my_custom_cache"));
    }

    fn failed(names: &[&str]) -> ProvisioningReport {
        ProvisioningReport {
            failed: names
                .iter()
                .map(|n| (n.to_string(), "HTTP 404".to_string()))
                .collect(),
            ..Default::default()
        }
    }

    #[test]
    fn report_with_required_failure_is_an_error() {
        // Verify that a report containing missing required tools returns an error
        let err = evaluate_report(&failed(&["Android NDK", "iOS Simulator SDK"]), false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("Android NDK"), "{err}");
        assert!(
            !err.contains("Simulator"),
            "optional tool must not be listed: {err}"
        );
    }

    #[test]
    fn report_with_only_optional_failure_is_ok() {
        assert!(evaluate_report(&failed(&["iOS Simulator SDK"]), false).is_ok());
    }

    #[test]
    fn allow_partial_downgrades_required_failure() {
        assert!(evaluate_report(&failed(&["Android NDK"]), true).is_ok());
    }

    #[test]
    fn artifact_without_url_is_skipped_without_network() {
        let temp = TempDir::new().unwrap();
        let mgr = ToolManager::with_cache_dir(
            temp.path().to_path_buf(),
            "x86_64-unknown-linux-gnu",
            None,
            true, // offline: any download attempt would error, not skip
        )
        .unwrap();
        let artifact = ToolCatalog::get_sysroot("iPhoneSimulator.sdk").unwrap();
        assert!(artifact.url.is_empty());

        let mut report = ProvisioningReport::default();
        provision_artifact_with_verification(&mgr, &artifact, "iOS Simulator SDK", &mut report);

        assert_eq!(report.skipped.len(), 1);
        assert!(report.failed.is_empty());
        assert!(report.succeeded.is_empty());
    }

    #[test]
    fn test_render_report_detects_managed_cache_android_tools() {
        let temp = TempDir::new().unwrap();
        let cache_root = temp.path();
        let host = crate::cargo::CargoWorkspaceSession::detect_host_triple();

        // Stage managed adb, jdk 17, and kotlinc
        let adb_dir = cache_root
            .join("tools")
            .join(host)
            .join("platform-tools")
            .join("35.0.0");
        std::fs::create_dir_all(&adb_dir).unwrap();
        std::fs::write(
            adb_dir.join(crorust_common::host_executable_name("adb")),
            b"stub",
        )
        .unwrap();
        std::fs::write(adb_dir.join(".complete"), b"ok").unwrap();

        let jdk_dir = cache_root
            .join("tools")
            .join(host)
            .join("jdk")
            .join("17.0.10_7");
        std::fs::create_dir_all(jdk_dir.join("bin")).unwrap();
        std::fs::write(
            jdk_dir
                .join("bin")
                .join(crorust_common::host_executable_name("java")),
            b"stub",
        )
        .unwrap();
        std::fs::write(
            jdk_dir
                .join("bin")
                .join(crorust_common::host_executable_name("javac")),
            b"stub",
        )
        .unwrap();
        std::fs::write(jdk_dir.join("release"), "JAVA_VERSION=\"17.0.10\"\n").unwrap();
        std::fs::write(jdk_dir.join(".complete"), b"ok").unwrap();

        let kotlin_dir = cache_root
            .join("tools")
            .join(host)
            .join("kotlinc")
            .join("2.1.0");
        std::fs::create_dir_all(kotlin_dir.join("bin")).unwrap();
        let kotlinc_name = if cfg!(windows) {
            "kotlinc.bat"
        } else {
            "kotlinc"
        };
        std::fs::write(kotlin_dir.join("bin").join(kotlinc_name), b"stub").unwrap();
        std::fs::write(kotlin_dir.join(".complete"), b"ok").unwrap();

        let engine = SystemIEngine::default();
        let rendered = engine.render_report(&[cache_root.to_path_buf()]);
        for tool in ["adb", "javac", "java", "kotlinc"] {
            let line = rendered
                .lines()
                .find(|l| l.trim_start().starts_with(&format!("- {tool} ")))
                .unwrap_or_else(|| panic!("missing probe line for {tool} in:\n{rendered}"));
            assert!(
                line.contains("✓"),
                "managed tool `{tool}` must be reported as ready, got: {line}"
            );
            assert!(
                !line.contains("missing from system PATH"),
                "managed tool `{tool}` must not be reported as missing from system PATH: {line}"
            );
        }
    }
}
