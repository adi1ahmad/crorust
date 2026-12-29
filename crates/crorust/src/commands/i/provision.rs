use super::{IArgs, InfoPlatformScope};
use crate::config::{ManifestConfig, WindowsPlatformConfig};
use crate::core::target::{TargetArch, TargetPlatform};
use crate::download::apple_discovery::AppleSdkDiscovery;
use crate::toolchain::catalog::ToolCatalog;
use crate::toolchain::host_discovery::{detect_host_windows_sdk, locate_trunk};
use crate::toolchain::manager::ToolManager;
use anyhow::{Context, Result};
use std::collections::HashSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const UNIVERSAL_TARGET_TRIPLES: &[&str] = &[
    "aarch64-linux-android",
    "x86_64-linux-android",
    "armv7-linux-androideabi",
    "i686-linux-android",
    "aarch64-apple-ios",
    "aarch64-apple-ios-sim",
    "x86_64-apple-ios",
    "aarch64-apple-darwin",
    "x86_64-apple-darwin",
    "x86_64-pc-windows-msvc",
    "aarch64-pc-windows-msvc",
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
    "x86_64-unknown-linux-musl",
    "aarch64-unknown-linux-musl",
    "wasm32-unknown-unknown",
];

/// Normalizes `--platform` arguments into the effective platform set.
/// An empty list or `All` activates every platform supported on the current host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ActivePlatforms {
    pub android: bool,
    pub windows: bool,
    pub linux: bool,
    pub macos: bool,
    pub ios: bool,
    pub web: bool,
    pub explicit_web: bool,
    pub all: bool,
}

impl ActivePlatforms {
    pub(super) fn from_scopes(scopes: &[InfoPlatformScope]) -> Self {
        let all = scopes.is_empty() || scopes.contains(&InfoPlatformScope::All);
        if all {
            Self {
                android: true,
                windows: true,
                linux: true,
                macos: true,
                ios: true,
                web: true,
                explicit_web: false,
                all: true,
            }
        } else {
            Self {
                android: scopes.contains(&InfoPlatformScope::Android),
                windows: scopes.contains(&InfoPlatformScope::Windows),
                linux: scopes.contains(&InfoPlatformScope::Linux),
                macos: scopes.contains(&InfoPlatformScope::Macos),
                ios: scopes.contains(&InfoPlatformScope::Ios),
                web: scopes.contains(&InfoPlatformScope::Web),
                explicit_web: scopes.contains(&InfoPlatformScope::Web),
                all: false,
            }
        }
    }
}

/// Computes the Rustup target triples to install for the selected platform scope(s).
pub(super) fn resolve_rustup_targets_for_platforms(
    host_triple: &'static str,
    host_platform: TargetPlatform,
    scopes: &[InfoPlatformScope],
) -> Vec<&'static str> {
    let active = ActivePlatforms::from_scopes(scopes);
    let mut triples = vec![host_triple];
    let mut push = |t: &'static str| {
        if !triples.contains(&t) {
            triples.push(t);
        }
    };

    if active.all {
        for &t in UNIVERSAL_TARGET_TRIPLES {
            // Skip iOS Simulator targets on non-macOS hosts unless explicitly requested.
            if host_platform != TargetPlatform::Macos
                && (t == "aarch64-apple-ios-sim" || t == "x86_64-apple-ios")
            {
                continue;
            }
            push(t);
        }
        return triples;
    }

    if active.android {
        push("aarch64-linux-android");
        push("x86_64-linux-android");
    }
    if active.windows {
        push("x86_64-pc-windows-msvc");
        push("aarch64-pc-windows-msvc");
    }
    if active.linux {
        push("x86_64-unknown-linux-gnu");
        push("aarch64-unknown-linux-gnu");
        push("x86_64-unknown-linux-musl");
        push("aarch64-unknown-linux-musl");
    }
    if active.macos {
        push("aarch64-apple-darwin");
        push("x86_64-apple-darwin");
    }
    if active.ios {
        push("aarch64-apple-ios");
        if host_platform == TargetPlatform::Macos {
            push("aarch64-apple-ios-sim");
            push("x86_64-apple-ios");
        }
    }
    if active.web {
        push("wasm32-unknown-unknown");
    }

    triples
}

/// Pure provisioning plan used both by `provision_managed_tools` and unit tests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ProvisionPlan {
    pub android_toolchain: bool,
    pub android_compile_sdk: u32,
    pub include_gradle: bool,
    pub windows_sdk: bool,
    pub macos_sdk: bool,
    pub ios_sdk: bool,
    pub ios_simulator_sdk: bool,
    pub linux_sysroot_x64: bool,
    pub linux_sysroot_arm64: bool,
    pub linux_musl_sysroot_x64: bool,
    pub linux_musl_sysroot_arm64: bool,
    pub install_trunk: bool,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn plan_provisioning_steps(
    host_platform: TargetPlatform,
    host_arch: TargetArch,
    scopes: &[InfoPlatformScope],
    manifest: Option<&ManifestConfig>,
    force_xwin: bool,
    include_gradle_flag: bool,
    has_host_windows_sdk: bool,
    has_host_macos_sdk: bool,
    has_host_ios_sdk: bool,
) -> ProvisionPlan {
    let active = ActivePlatforms::from_scopes(scopes);
    let android_cfg = manifest.map(|m| m.android_platform_config());
    let android_compile_sdk = android_cfg
        .map(|a| a.resolved_sdk_levels().compile_sdk)
        .unwrap_or(35);
    let manifest_uses_gradle = android_cfg.is_some_and(|a| a.use_gradle());

    let windows_sdk = active.windows
        && (force_xwin || host_platform != TargetPlatform::Windows || !has_host_windows_sdk);
    let macos_sdk = active.macos && (host_platform != TargetPlatform::Macos || !has_host_macos_sdk);
    let ios_sdk = active.ios && (host_platform != TargetPlatform::Macos || !has_host_ios_sdk);
    // iOS Simulator only runs on macOS; never attempt to provision it on Windows/Linux.
    let ios_simulator_sdk = active.ios && host_platform == TargetPlatform::Macos;

    let manifest_uses_musl = manifest.is_some_and(|m| {
        m.linux_platform_config().libc == Some(crate::core::target::LinuxLibcVariant::Musl)
    });
    let linux_sysroot_x64 = active.linux
        && !manifest_uses_musl
        && !(host_platform == TargetPlatform::Linux && host_arch == TargetArch::X64);
    let linux_sysroot_arm64 = active.linux
        && !manifest_uses_musl
        && !(host_platform == TargetPlatform::Linux && host_arch == TargetArch::Arm64);
    let linux_musl_sysroot_x64 = active.linux && manifest_uses_musl;
    let linux_musl_sysroot_arm64 = active.linux && manifest_uses_musl;

    ProvisionPlan {
        android_toolchain: active.android,
        android_compile_sdk,
        include_gradle: active.android && (include_gradle_flag || manifest_uses_gradle),
        windows_sdk,
        macos_sdk,
        ios_sdk,
        ios_simulator_sdk,
        linux_sysroot_x64,
        linux_sysroot_arm64,
        linux_musl_sysroot_x64,
        linux_musl_sysroot_arm64,
        install_trunk: active.explicit_web,
    }
}

pub(super) fn ensure_rustup_targets(triples: &[&str]) -> Result<Vec<String>> {
    if which::which("rustup").is_err() {
        eprintln!("  [i --fix] `rustup` not found on PATH; skipping Rust target installation.");
        return Ok(vec![]);
    }

    let output = crorust_common::create_platform_command("rustup")
        .args(["target", "list", "--installed"])
        .output()
        .context("Failed to run `rustup target list --installed`")?;
    anyhow::ensure!(
        output.status.success(),
        "`rustup target list --installed` failed ({}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );

    let installed: HashSet<String> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(|s| s.trim().to_string())
        .collect();

    let mut newly_added = Vec::new();
    for &triple in triples {
        if !installed.contains(triple) {
            eprintln!("  [i --fix] Installing missing Rust target `{triple}`...");
            let status = crorust_common::create_platform_command("rustup")
                .args(["target", "add", triple])
                .stdout(std::process::Stdio::from(std::io::stderr()))
                .status()
                .with_context(|| format!("Failed to invoke `rustup target add {triple}`"))?;
            if status.success() {
                newly_added.push(triple.to_string());
            } else {
                eprintln!(
                    "  [i --fix] Warning: `rustup target add {triple}` exited with non-zero status."
                );
            }
        }
    }

    Ok(newly_added)
}

pub(super) fn ensure_rustup_components(components: &[&str]) -> Result<Vec<String>> {
    if which::which("rustup").is_err() {
        eprintln!("  [i --fix] `rustup` not found on PATH; skipping Rustup component installation.");
        return Ok(vec![]);
    }

    let output = crorust_common::create_platform_command("rustup")
        .args(["component", "list", "--installed"])
        .output()
        .context("Failed to run `rustup component list --installed`")?;
    anyhow::ensure!(
        output.status.success(),
        "`rustup component list --installed` failed ({}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );

    let installed: HashSet<String> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(|s| s.split_whitespace().next().unwrap_or("").to_string())
        .collect();

    let mut newly_added = Vec::new();
    for &comp in components {
        if !installed.iter().any(|c| c.starts_with(comp)) {
            eprintln!("  [i --fix] Installing missing Rustup component `{comp}`...");
            let status = crorust_common::create_platform_command("rustup")
                .args(["component", "add", comp])
                .stdout(std::process::Stdio::from(std::io::stderr()))
                .status()
                .with_context(|| format!("Failed to invoke `rustup component add {comp}`"))?;
            if status.success() {
                newly_added.push(comp.to_string());
            } else {
                eprintln!(
                    "  [i --fix] Warning: `rustup component add {comp}` exited with non-zero status."
                );
            }
        }
    }

    Ok(newly_added)
}

pub fn determine_info_target_cache(
    args: &IArgs,
    project_root: Option<&Path>,
    manifest: Option<&crate::config::ManifestConfig>,
) -> PathBuf {
    crate::SessionExecutionContext::resolve_cache_dir_from_options(
        project_root,
        manifest,
        args.cache_dir.as_deref(),
        args.global_cache,
        args.project_cache,
    )
}

/// Resolves the Windows SDK version to provision from the active manifest, falling back
/// to `WindowsPlatformConfig`'s default when no project manifest is present.
pub(super) fn resolve_windows_sdk_version(manifest: Option<&ManifestConfig>) -> String {
    manifest
        .map(|m| m.windows_platform_config().sdk_version().to_string())
        .unwrap_or_else(|| WindowsPlatformConfig::default().sdk_version().to_string())
}

#[derive(Debug, Default)]
pub(super) struct ProvisioningReport {
    pub(super) succeeded: Vec<(String, PathBuf)>,
    pub(super) failed: Vec<(String, String)>,
    /// Tools we deliberately do not download (nothing to fetch, host provides them).
    pub(super) skipped: Vec<(String, String)>,
}

/// Tools whose absence is not an error: the host normally supplies them.
const OPTIONAL_TOOLS: &[&str] = &["iOS Simulator SDK"];

/// Decides whether a provisioning run counts as a failure.
///
/// Returns an error if any required platform tools could not be provisioned
/// unless partial provisioning is explicitly allowed.
pub(super) fn evaluate_report(report: &ProvisioningReport, allow_partial: bool) -> Result<()> {
    let required_failed: Vec<&str> = report
        .failed
        .iter()
        .map(|(name, _)| name.as_str())
        .filter(|name| !OPTIONAL_TOOLS.contains(name))
        .collect();
    if required_failed.is_empty() || allow_partial {
        return Ok(());
    }
    anyhow::bail!(
        "Provisioning failed for required tools: {}. \
         Re-run with --allow-partial to continue without them.",
        required_failed.join(", ")
    )
}

pub(super) fn provision_artifact_with_verification(
    mgr: &ToolManager,
    artifact: &crate::toolchain::catalog::ToolArtifact,
    display_title: &str,
    report: &mut ProvisioningReport,
) {
    eprint!(
        "  [i --fix] Provisioning {} (v{})... ",
        display_title, artifact.version
    );
    let _ = std::io::stderr().flush();

    if artifact.url.is_empty() {
        let why =
            "no download source; provided by the host (Xcode) or set an SDK path in the manifest";
        eprintln!("\x1b[33m- skipped ({why})\x1b[0m");
        report
            .skipped
            .push((display_title.to_string(), why.to_string()));
        return;
    }

    match mgr.ensure_tool(artifact) {
        Ok(dir) => {
            eprintln!("\x1b[32m✓ ready at {}\x1b[0m", dir.display());
            report.succeeded.push((display_title.to_string(), dir));
        }
        Err(err) => {
            eprintln!("\x1b[31m✗ failed ({err:#})\x1b[0m");
            report
                .failed
                .push((display_title.to_string(), format!("{err:#}")));
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn provision_managed_tools(
    cache_root: &Path,
    host_triple: &str,
    mirror: Option<String>,
    windows_sdk_version: &str,
    scopes: &[InfoPlatformScope],
    manifest: Option<&ManifestConfig>,
    force_xwin: bool,
    include_gradle: bool,
    allow_partial: bool,
) -> Result<()> {
    let host_platform = TargetPlatform::detect_host()?;
    let host_arch = TargetArch::detect_host()?;
    let mgr = ToolManager::with_cache_dir(cache_root.to_path_buf(), host_triple, mirror, false)?;

    let host_win_sdk = detect_host_windows_sdk();
    let host_mac_sdk = if host_platform == TargetPlatform::Macos {
        AppleSdkDiscovery::locate_macos_sdk()
    } else {
        None
    };
    let host_ios_sdk = if host_platform == TargetPlatform::Macos {
        AppleSdkDiscovery::locate_ios_device_sdk()
    } else {
        None
    };

    let plan = plan_provisioning_steps(
        host_platform,
        host_arch,
        scopes,
        manifest,
        force_xwin,
        include_gradle,
        host_win_sdk.is_some(),
        host_mac_sdk.is_some(),
        host_ios_sdk.is_some(),
    );

    eprintln!(
        "\n  [i --fix] Provisioning hermetic compilers & tools into {}...",
        cache_root.display()
    );

    let mut report = ProvisioningReport::default();

    // 1. Android Toolchain & Platform SDK
    if plan.android_toolchain {
        if let Some(jdk) = ToolCatalog::get_jdk(host_platform, host_arch) {
            provision_artifact_with_verification(&mgr, &jdk, "JDK 17", &mut report);
        }
        if let Some(kotlin) = ToolCatalog::get_kotlinc("2.1.0") {
            provision_artifact_with_verification(&mgr, &kotlin, "Kotlin Compiler", &mut report);
        }
        if let Some(r8) = ToolCatalog::get_r8(crate::toolchain::catalog::DEFAULT_R8_VERSION) {
            provision_artifact_with_verification(&mgr, &r8, "Android D8/R8 Dexer", &mut report);
        }
        if let Some(pt) = ToolCatalog::get_platform_tools(host_platform) {
            provision_artifact_with_verification(
                &mgr,
                &pt,
                "Android Platform Tools (ADB)",
                &mut report,
            );
        }
        if plan.include_gradle {
            if let Some(gradle) = ToolCatalog::get_gradle("8.7") {
                provision_artifact_with_verification(&mgr, &gradle, "Gradle 8.7", &mut report);
            }
        }
        if let Some(desugar) = ToolCatalog::get_desugar_jdk_libs(
            crate::toolchain::catalog::DEFAULT_DESUGAR_VERSION,
        ) {
            provision_artifact_with_verification(
                &mgr,
                &desugar,
                "Android Desugar JDK Libs",
                &mut report,
            );
        }
        if let Some(desugar_cfg) = ToolCatalog::get_desugar_jdk_libs_config(
            crate::toolchain::catalog::DEFAULT_DESUGAR_VERSION,
        ) {
            provision_artifact_with_verification(
                &mgr,
                &desugar_cfg,
                "Android Desugar Config",
                &mut report,
            );
        }

        let ndk = ToolCatalog::get_ndk();
        provision_artifact_with_verification(&mgr, &ndk, "Android NDK", &mut report);

        if let Some(platform_art) = ToolCatalog::get_android_platform(plan.android_compile_sdk) {
            let dest_dir = cache_root
                .join("Android.sdk")
                .join("platforms")
                .join(format!("android-{}", plan.android_compile_sdk));
            let title = format!("Android Platform API {}", plan.android_compile_sdk);
            eprint!("  [i --fix] Provisioning {title} (android.jar)... ");
            let _ = std::io::stderr().flush();
            match mgr.ensure_tool_to_dir(&platform_art, &dest_dir) {
                Ok(dir) => {
                    eprintln!("\x1b[32m✓ ready at {}\x1b[0m", dir.display());
                    report.succeeded.push((title, dir));
                }
                Err(err) => {
                    eprintln!("\x1b[31m✗ failed ({err:#})\x1b[0m");
                    report.failed.push((title, format!("{err:#}")));
                }
            }
        }
    }

    // 2. Cross-Target Managed Sysroots & SDKs
    let active = ActivePlatforms::from_scopes(scopes);
    let any_sysroot_stage = active.windows || active.macos || active.ios || active.linux;
    if any_sysroot_stage {
        eprintln!("\n  [i --fix] Provisioning cross-compilation target sysroots...");
    }

    if active.windows {
        if !plan.windows_sdk {
            if let Some(host_win) = &host_win_sdk {
                let why = format!(
                    "host Visual Studio MSVC / Windows Kits {} already installed (pass --force-xwin to also cache cross-sysroot)",
                    host_win.sdk_version
                );
                eprintln!("  [i --fix] Windows SDK... \x1b[32m✓ ready ({why})\x1b[0m");
                report.skipped.push(("Windows SDK".to_string(), why));
            }
        } else {
            let xwin_mgr = crate::toolchain::xwin::XWinManager::with_cache_dir_and_arch(
                cache_root,
                windows_sdk_version,
                crate::toolchain::xwin::default_host_xwin_arch(),
                false,
            );
            eprint!("  [i --fix] Provisioning Windows SDK (v{windows_sdk_version})... ");
            let _ = std::io::stderr().flush();
            match xwin_mgr.ensure_sysroot() {
                Ok(sdk_dir) => {
                    eprintln!("\x1b[32m✓ ready at {}\x1b[0m", sdk_dir.display());
                    report.succeeded.push(("Windows SDK".to_string(), sdk_dir));
                }
                Err(e) => {
                    eprintln!("\x1b[31m✗ failed ({})\x1b[0m", e);
                    report
                        .failed
                        .push(("Windows SDK".to_string(), e.to_string()));
                }
            }
        }
    }

    if active.macos {
        if !plan.macos_sdk {
            if let Some(sdk) = &host_mac_sdk {
                let why = format!("host Apple SDK already installed at {}", sdk.display());
                eprintln!("  [i --fix] macOS SDK... \x1b[32m✓ ready ({why})\x1b[0m");
                report.skipped.push(("macOS SDK".to_string(), why));
            }
        } else {
            let dest_dir = cache_root.join("sysroots").join("MacOSX.sdk").join("14.0");
            if dest_dir.join(".complete").exists() {
                eprintln!(
                    "  [i --fix] Provisioning macOS SDK (v14.0)... \x1b[32m✓ ready at {}\x1b[0m",
                    dest_dir.display()
                );
                report.succeeded.push(("macOS SDK".to_string(), dest_dir));
            } else {
                eprint!("  [i --fix] Provisioning macOS SDK (v14.0)... ");
                let _ = std::io::stderr().flush();
                match crate::toolchain::SdkToolchainFetcher::provision_macos_sdk_to_cache(
                    cache_root, &dest_dir,
                ) {
                    Ok(()) => {
                        eprintln!("\x1b[32m✓ ready at {}\x1b[0m", dest_dir.display());
                        report.succeeded.push(("macOS SDK".to_string(), dest_dir));
                    }
                    Err(e) => {
                        eprintln!("\x1b[31m✗ failed ({})\x1b[0m", e);
                        report.failed.push(("macOS SDK".to_string(), e.to_string()));
                    }
                }
            }
        }
    }

    if active.ios {
        if !plan.ios_sdk {
            if let Some(sdk) = &host_ios_sdk {
                let why = format!(
                    "host Xcode iPhoneOS SDK already installed at {}",
                    sdk.display()
                );
                eprintln!("  [i --fix] iOS Device SDK... \x1b[32m✓ ready ({why})\x1b[0m");
                report.skipped.push(("iOS Device SDK".to_string(), why));
            }
        } else if let Some(sysroot) = ToolCatalog::get_sysroot("iPhoneOS.sdk") {
            provision_artifact_with_verification(&mgr, &sysroot, "iOS Device SDK", &mut report);
        }

        if plan.ios_simulator_sdk {
            if let Some(sim_sdk) = AppleSdkDiscovery::locate_ios_simulator_sdk() {
                let why = format!(
                    "host Xcode iOS Simulator SDK already installed at {}",
                    sim_sdk.display()
                );
                eprintln!("  [i --fix] iOS Simulator SDK... \x1b[32m✓ ready ({why})\x1b[0m");
                report.skipped.push(("iOS Simulator SDK".to_string(), why));
            } else if let Some(sysroot) = ToolCatalog::get_sysroot("iPhoneSimulator.sdk") {
                provision_artifact_with_verification(
                    &mgr,
                    &sysroot,
                    "iOS Simulator SDK",
                    &mut report,
                );
            }
        } else {
            let why = format!("macOS only (skipped on {host_platform})");
            report.skipped.push(("iOS Simulator SDK".to_string(), why));
        }
    }

    if active.linux {
        if plan.linux_musl_sysroot_x64 {
            if let Some(sysroot) = ToolCatalog::get_sysroot("Linux.musl-sysroot-x86_64") {
                provision_artifact_with_verification(
                    &mgr,
                    &sysroot,
                    "Linux musl Sysroot x86_64",
                    &mut report,
                );
            }
        } else if plan.linux_sysroot_x64 {
            if let Some(sysroot) = ToolCatalog::get_sysroot("Linux.sysroot-x86_64") {
                provision_artifact_with_verification(
                    &mgr,
                    &sysroot,
                    "Linux Sysroot x86_64",
                    &mut report,
                );
            }
        } else {
            report.skipped.push((
                "Linux Sysroot x86_64".to_string(),
                "native Linux x64 host".to_string(),
            ));
        }

        if plan.linux_musl_sysroot_arm64 {
            if let Some(sysroot) = ToolCatalog::get_sysroot("Linux.musl-sysroot-aarch64") {
                provision_artifact_with_verification(
                    &mgr,
                    &sysroot,
                    "Linux musl Sysroot aarch64",
                    &mut report,
                );
            }
        } else if plan.linux_sysroot_arm64 {
            if let Some(sysroot) = ToolCatalog::get_sysroot("Linux.sysroot-aarch64") {
                provision_artifact_with_verification(
                    &mgr,
                    &sysroot,
                    "Linux Sysroot aarch64",
                    &mut report,
                );
            }
        } else {
            report.skipped.push((
                "Linux Sysroot aarch64".to_string(),
                "native Linux arm64 host".to_string(),
            ));
        }
    }

    // 3. Web (WASM / trunk)
    if active.web {
        if let Some(trunk) = locate_trunk() {
            eprintln!(
                "  [i --fix] Web bundler (trunk)... \x1b[32m✓ ready at {}\x1b[0m",
                trunk.path.display()
            );
            report
                .succeeded
                .push(("Web Bundler (trunk)".to_string(), trunk.path));
        } else if plan.install_trunk {
            eprint!("  [i --fix] Installing `trunk` via `cargo install trunk --locked`... ");
            let _ = std::io::stderr().flush();
            let dl_dir = cache_root.join("download");
            let _ = std::fs::create_dir_all(&dl_dir);
            let status = Command::new("cargo")
                .current_dir(&dl_dir)
                .env_remove("RUSTUP_TOOLCHAIN")
                .env_remove("CARGO_TARGET_DIR")
                .args(["install", "trunk", "--locked"])
                .stdout(std::process::Stdio::from(std::io::stderr()))
                .status();
            match status {
                Ok(s) if s.success() => {
                    let path = locate_trunk()
                        .map(|t| t.path)
                        .unwrap_or_else(|| PathBuf::from("trunk"));
                    eprintln!("\x1b[32m✓ ready at {}\x1b[0m", path.display());
                    report
                        .succeeded
                        .push(("Web Bundler (trunk)".to_string(), path));
                }
                Ok(s) => {
                    let msg = format!("cargo install trunk exited with status {s}");
                    eprintln!("\x1b[31m✗ failed ({msg})\x1b[0m");
                    report.failed.push(("Web Bundler (trunk)".to_string(), msg));
                }
                Err(err) => {
                    eprintln!("\x1b[31m✗ failed ({err})\x1b[0m");
                    report
                        .failed
                        .push(("Web Bundler (trunk)".to_string(), err.to_string()));
                }
            }
        } else {
            report.skipped.push((
                "Web Bundler (trunk)".to_string(),
                "run `crorust i --fix --platform web` or `cargo install trunk --locked` when targeting Web".to_string(),
            ));
        }
    }

    // Print Provisioning Summary
    eprintln!("\n  [i --fix] Provisioning Summary:");
    eprintln!(
        "    ✓ Successfully provisioned & verified: {} tools",
        report.succeeded.len()
    );
    if !report.skipped.is_empty() {
        eprintln!(
            "    - Skipped / host-provided: {} tools",
            report.skipped.len()
        );
        for (name, why) in &report.skipped {
            eprintln!("       - {}: {}", name, why);
        }
    }
    if !report.failed.is_empty() {
        eprintln!(
            "    ⚠️  Failed / deferred to runtime: {} tools",
            report.failed.len()
        );
        for (name, err) in &report.failed {
            let tag = if OPTIONAL_TOOLS.contains(&name.as_str()) {
                " (optional)"
            } else {
                ""
            };
            eprintln!("       - {}{}: {}", name, tag, err);
        }
    }

    evaluate_report(&report, allow_partial)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_windows_sdk_version_honors_manifest_and_default() {
        assert_eq!(
            resolve_windows_sdk_version(None),
            WindowsPlatformConfig::default().sdk_version()
        );

        let manifest: ManifestConfig = toml::from_str(
            r#"
[windows]
sdk_version = "10.0.19041.0"
"#,
        )
        .unwrap();
        assert_eq!(resolve_windows_sdk_version(Some(&manifest)), "10.0.19041.0");
    }

    #[test]
    fn test_resolve_rustup_targets_for_platforms_scoping() {
        let android = resolve_rustup_targets_for_platforms(
            "x86_64-pc-windows-msvc",
            TargetPlatform::Windows,
            &[InfoPlatformScope::Android],
        );
        assert!(android.contains(&"x86_64-pc-windows-msvc"));
        assert!(android.contains(&"aarch64-linux-android"));
        assert!(android.contains(&"x86_64-linux-android"));
        assert!(!android.contains(&"aarch64-apple-darwin"));
        assert!(!android.contains(&"wasm32-unknown-unknown"));

        let web = resolve_rustup_targets_for_platforms(
            "x86_64-unknown-linux-gnu",
            TargetPlatform::Linux,
            &[InfoPlatformScope::Web],
        );
        assert_eq!(
            web,
            vec!["x86_64-unknown-linux-gnu", "wasm32-unknown-unknown"]
        );

        let all_win = resolve_rustup_targets_for_platforms(
            "x86_64-pc-windows-msvc",
            TargetPlatform::Windows,
            &[],
        );
        assert!(all_win.contains(&"wasm32-unknown-unknown"));
        assert!(
            !all_win.contains(&"aarch64-apple-ios-sim"),
            "iOS simulator triples should be omitted on non-macOS hosts"
        );
    }

    #[test]
    fn test_plan_provisioning_steps_scoped_and_host_aware() {
        // Windows host with native VS/Windows SDK scoping to `--platform android`
        let android_plan = plan_provisioning_steps(
            TargetPlatform::Windows,
            TargetArch::X64,
            &[InfoPlatformScope::Android],
            None,
            false,
            false,
            true,
            false,
            false,
        );
        assert!(android_plan.android_toolchain);
        assert_eq!(android_plan.android_compile_sdk, 35);
        assert!(!android_plan.include_gradle);
        assert!(!android_plan.windows_sdk);
        assert!(!android_plan.macos_sdk);
        assert!(!android_plan.ios_sdk);
        assert!(!android_plan.ios_simulator_sdk);
        assert!(!android_plan.linux_sysroot_x64);
        assert!(!android_plan.install_trunk);

        // Windows host with native VS/Windows SDK running `--fix` (all): skips xwin & iOS sim
        let all_win = plan_provisioning_steps(
            TargetPlatform::Windows,
            TargetArch::X64,
            &[],
            None,
            false,
            false,
            true,
            false,
            false,
        );
        assert!(!all_win.windows_sdk);
        assert!(!all_win.ios_simulator_sdk);
        assert!(all_win.macos_sdk);
        assert!(all_win.linux_sysroot_x64);
        assert!(!all_win.install_trunk);

        // `--force-xwin` forces Windows SDK download even on Windows host
        let forced = plan_provisioning_steps(
            TargetPlatform::Windows,
            TargetArch::X64,
            &[InfoPlatformScope::Windows],
            None,
            true,
            false,
            true,
            false,
            false,
        );
        assert!(forced.windows_sdk);

        // macOS host with Xcode/CLT skips MacOSX.sdk and iPhoneOS.sdk
        let all_mac = plan_provisioning_steps(
            TargetPlatform::Macos,
            TargetArch::Arm64,
            &[],
            None,
            false,
            false,
            false,
            true,
            true,
        );
        assert!(!all_mac.macos_sdk);
        assert!(!all_mac.ios_sdk);
        assert!(all_mac.ios_simulator_sdk);
        assert!(all_mac.windows_sdk);

        // Linux x64 host skips x86_64 sysroot but keeps aarch64 sysroot
        let lin_plan = plan_provisioning_steps(
            TargetPlatform::Linux,
            TargetArch::X64,
            &[InfoPlatformScope::Linux],
            None,
            false,
            false,
            false,
            false,
            false,
        );
        assert!(!lin_plan.linux_sysroot_x64);
        assert!(lin_plan.linux_sysroot_arm64);

        // Explicit `--platform web` installs trunk
        let web_plan = plan_provisioning_steps(
            TargetPlatform::Linux,
            TargetArch::X64,
            &[InfoPlatformScope::Web],
            None,
            false,
            false,
            false,
            false,
            false,
        );
        assert!(web_plan.install_trunk);
        assert!(!web_plan.android_toolchain);
    }
}
