use super::IArgs;
use crate::config::{ManifestConfig, WindowsPlatformConfig};
use crate::core::target::{TargetArch, TargetPlatform};
use crate::toolchain::catalog::ToolCatalog;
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
];

pub(super) fn ensure_rustup_targets(triples: &[&str]) -> Result<Vec<String>> {
    if which::which("rustup").is_err() {
        println!("  [i --fix] `rustup` not found on PATH; skipping Rust target installation.");
        return Ok(vec![]);
    }

    let output = Command::new("rustup")
        .args(["target", "list", "--installed"])
        .output()
        .context("Failed to run `rustup target list --installed`")?;

    let installed: HashSet<String> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(|s| s.trim().to_string())
        .collect();

    let mut newly_added = Vec::new();
    for &triple in triples {
        if !installed.contains(triple) {
            println!("  [i --fix] Installing missing Rust target `{triple}`...");
            let status = Command::new("rustup")
                .args(["target", "add", triple])
                .status()
                .with_context(|| format!("Failed to invoke `rustup target add {triple}`"))?;
            if status.success() {
                newly_added.push(triple.to_string());
            } else {
                println!("  [i --fix] Warning: `rustup target add {triple}` exited with non-zero status.");
            }
        }
    }

    Ok(newly_added)
}

pub(super) fn ensure_rustup_components(components: &[&str]) -> Result<Vec<String>> {
    if which::which("rustup").is_err() {
        println!("  [i --fix] `rustup` not found on PATH; skipping Rustup component installation.");
        return Ok(vec![]);
    }

    let output = Command::new("rustup")
        .args(["component", "list", "--installed"])
        .output()
        .context("Failed to run `rustup component list --installed`")?;

    let installed: HashSet<String> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(|s| s.split_whitespace().next().unwrap_or("").to_string())
        .collect();

    let mut newly_added = Vec::new();
    for &comp in components {
        if !installed.iter().any(|c| c.starts_with(comp)) {
            println!("  [i --fix] Installing missing Rustup component `{comp}`...");
            let status = Command::new("rustup")
                .args(["component", "add", comp])
                .status()
                .with_context(|| format!("Failed to invoke `rustup component add {comp}`"))?;
            if status.success() {
                newly_added.push(comp.to_string());
            } else {
                println!("  [i --fix] Warning: `rustup component add {comp}` exited with non-zero status.");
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
    print!(
        "  [i --fix] Provisioning {} (v{})... ",
        display_title, artifact.version
    );
    let _ = std::io::stdout().flush();

    // A catalog entry without a URL has nothing to download (host-provided,
    // e.g. the iOS Simulator SDK from Xcode). Trying anyway only produced
    // "relative URL without a base".
    if artifact.url.is_empty() {
        let why =
            "no download source; provided by the host (Xcode) or set an SDK path in the manifest";
        println!("\x1b[33m- skipped ({why})\x1b[0m");
        report
            .skipped
            .push((display_title.to_string(), why.to_string()));
        return;
    }

    match mgr.ensure_tool(artifact) {
        Ok(dir) => {
            println!("\x1b[32m✓ ready at {}\x1b[0m", dir.display());
            report.succeeded.push((display_title.to_string(), dir));
        }
        Err(err) => {
            println!("\x1b[31m✗ failed ({err:#})\x1b[0m");
            report
                .failed
                .push((display_title.to_string(), format!("{err:#}")));
        }
    }
}

pub(super) fn provision_managed_tools(
    cache_root: &Path,
    host_triple: &str,
    mirror: Option<String>,
    windows_sdk_version: &str,
    allow_partial: bool,
) -> Result<()> {
    let host_platform = TargetPlatform::detect_host()?;
    let host_arch = TargetArch::detect_host()?;
    let mgr = ToolManager::with_cache_dir(cache_root.to_path_buf(), host_triple, mirror, false)?;

    println!(
        "\n  [i --fix] Provisioning hermetic compilers & tools into {}...",
        cache_root.display()
    );

    let mut report = ProvisioningReport::default();

    // 1. Managed Compilers & Bytecode Tools
    if let Some(jdk) = ToolCatalog::get_jdk(host_platform, host_arch) {
        provision_artifact_with_verification(&mgr, &jdk, "JDK 17", &mut report);
    }
    if let Some(kotlin) = ToolCatalog::get_kotlinc("2.1.0") {
        provision_artifact_with_verification(&mgr, &kotlin, "Kotlin Compiler", &mut report);
    }
    if let Some(r8) = ToolCatalog::get_r8("9.5.26") {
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
    if let Some(gradle) = ToolCatalog::get_gradle("8.7") {
        provision_artifact_with_verification(&mgr, &gradle, "Gradle 8.7", &mut report);
    }
    if let Some(desugar) = ToolCatalog::get_desugar_jdk_libs("2.1.4") {
        provision_artifact_with_verification(
            &mgr,
            &desugar,
            "Android Desugar JDK Libs",
            &mut report,
        );
    }
    if let Some(desugar_cfg) = ToolCatalog::get_desugar_jdk_libs_config("2.1.4") {
        provision_artifact_with_verification(
            &mgr,
            &desugar_cfg,
            "Android Desugar Config",
            &mut report,
        );
    }

    // 2. Cross-Target Managed Sysroots & SDKs
    println!("\n  [i --fix] Provisioning cross-compilation target sysroots...");

    let ndk = ToolCatalog::get_ndk();
    provision_artifact_with_verification(&mgr, &ndk, "Android NDK", &mut report);

    let sysroot_names = [
        ("Windows.sdk", "Windows SDK"),
        ("MacOSX.sdk", "macOS SDK"),
        ("iPhoneOS.sdk", "iOS Device SDK"),
        ("iPhoneSimulator.sdk", "iOS Simulator SDK"),
        ("Linux.sysroot-x86_64", "Linux Sysroot x86_64"),
        ("Linux.sysroot-aarch64", "Linux Sysroot aarch64"),
    ];

    for (sdk_key, sdk_title) in sysroot_names {
        if sdk_key == "Windows.sdk" {
            let xwin_mgr = crate::toolchain::xwin::XWinManager::with_cache_dir(
                cache_root,
                windows_sdk_version,
                false,
            );
            print!("  [i --fix] Provisioning Windows SDK (v{windows_sdk_version})... ");
            let _ = std::io::stdout().flush();
            match xwin_mgr.ensure_sysroot() {
                Ok(sdk_dir) => {
                    println!("\x1b[32m✓ ready at {}\x1b[0m", sdk_dir.display());
                    report.succeeded.push((sdk_title.to_string(), sdk_dir));
                }
                Err(e) => {
                    println!("\x1b[31m✗ failed ({})\x1b[0m", e);
                    report.failed.push((sdk_title.to_string(), e.to_string()));
                }
            }
        } else if sdk_key == "MacOSX.sdk" {
            let dest_dir = cache_root.join("sysroots").join("MacOSX.sdk").join("14.0");
            if dest_dir.join(".complete").exists() {
                println!(
                    "  [i --fix] Provisioning macOS SDK (v14.0)... \x1b[32m✓ ready at {}\x1b[0m",
                    dest_dir.display()
                );
                report.succeeded.push((sdk_title.to_string(), dest_dir));
            } else {
                print!("  [i --fix] Provisioning macOS SDK (v14.0)... ");
                let _ = std::io::stdout().flush();
                match crate::toolchain::SdkToolchainFetcher::provision_macos_sdk_to_cache(
                    cache_root, &dest_dir,
                ) {
                    Ok(()) => {
                        println!("\x1b[32m✓ ready at {}\x1b[0m", dest_dir.display());
                        report.succeeded.push((sdk_title.to_string(), dest_dir));
                    }
                    Err(e) => {
                        println!("\x1b[31m✗ failed ({})\x1b[0m", e);
                        report.failed.push((sdk_title.to_string(), e.to_string()));
                    }
                }
            }
        } else if let Some(sysroot) = ToolCatalog::get_sysroot(sdk_key) {
            provision_artifact_with_verification(&mgr, &sysroot, sdk_title, &mut report);
        }
    }

    // Print Provisioning Summary
    println!("\n  [i --fix] Provisioning Summary:");
    println!(
        "    ✓ Successfully provisioned & verified: {} tools",
        report.succeeded.len()
    );
    if !report.skipped.is_empty() {
        println!("    - Skipped: {} tools", report.skipped.len());
        for (name, why) in &report.skipped {
            println!("       - {}: {}", name, why);
        }
    }
    if !report.failed.is_empty() {
        println!(
            "    ⚠️  Failed / deferred to runtime: {} tools",
            report.failed.len()
        );
        for (name, err) in &report.failed {
            let tag = if OPTIONAL_TOOLS.contains(&name.as_str()) {
                " (optional)"
            } else {
                ""
            };
            println!("       - {}{}: {}", name, tag, err);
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
}
