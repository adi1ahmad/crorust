use crate::commands;
use crate::core::args::ProjectBuildArguments;
use crate::core::env::SessionExecutionContext;
use crate::core::target::TargetPlatform;
use crate::download::{create_hardened_http_client, VerifiableDownload};
use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};

pub mod scaffold;
pub use scaffold::{
    extract_raw_template_archive, extract_zst_archive_file, init, ProjectNames, ScaffoldEngine,
    TemplateTokens, TemplateVariant,
};

pub enum ShowcaseSource {
    Directory(PathBuf),
    Archive(PathBuf),
}

fn find_in_tree_template_dir(variant: TemplateVariant) -> Result<Option<PathBuf>> {
    let rel = variant.in_tree_rel_dir();
    let in_workspace = Path::new(rel);
    if in_workspace.join("Cargo.toml").exists() {
        return Ok(Some(dunce::canonicalize(in_workspace).with_context(
            || format!("Failed to canonicalize in-repo template path '{rel}'"),
        )?));
    }

    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            let candidate = parent.join("../..").join(rel);
            if candidate.join("Cargo.toml").exists() {
                return Ok(Some(dunce::canonicalize(candidate).with_context(|| {
                    format!("Failed to canonicalize template path relative to executable '{rel}'")
                })?));
            }
        }
    }

    Ok(None)
}

fn parse_sha256_for_asset(sums_content: &str, asset_name: &str) -> Option<String> {
    for line in sums_content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let hash = parts.next()?;
        let file = parts.next()?.trim_start_matches('*');
        if file == asset_name && hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

pub fn resolve_showcase_source(offline: bool) -> Result<ShowcaseSource> {
    // 1. Local in-tree `templates/crorust.ruxt` (dev & pre-tag CI)
    if let Some(dir) = find_in_tree_template_dir(TemplateVariant::Showcase)? {
        return Ok(ShowcaseSource::Directory(dir));
    }

    // 2. Cached archive (project-local `.cache/crorust/templates/` or user cache dir)
    let version = env!("CARGO_PKG_VERSION");
    let archive_name = format!("template-showcase-v{version}.tar.zst");

    let local_cache_path = PathBuf::from(".cache/crorust/templates").join(&archive_name);
    if local_cache_path.is_file() {
        return Ok(ShowcaseSource::Archive(local_cache_path));
    }

    let global_cache_dir = dirs::cache_dir()
        .unwrap_or_else(|| PathBuf::from(".cache"))
        .join("crorust/templates");
    let global_cache_path = global_cache_dir.join(&archive_name);
    if global_cache_path.is_file() {
        return Ok(ShowcaseSource::Archive(global_cache_path));
    }

    if offline {
        bail!(
            "Offline mode enabled and showcase template archive '{}' was not found in local tree or cache ('{}'). \
             Run once online or pre-stage the release archive.",
            archive_name,
            global_cache_path.display()
        );
    }

    // 3. Fetch pinned release SHA256SUMS.txt for exact `v{CARGO_PKG_VERSION}` tag (never `releases/latest`)
    let base_url = format!("https://github.com/adi1ahmad/crorust/releases/download/v{version}");
    let sums_url = format!("{base_url}/SHA256SUMS.txt");
    let asset_url = format!("{base_url}/template-showcase.tar.zst");

    let client = create_hardened_http_client()?;
    let sums_resp = client
        .get(&sums_url)
        .send()
        .with_context(|| format!("Failed to fetch release checksums from {sums_url}"))?;
    anyhow::ensure!(
        sums_resp.status().is_success(),
        "Failed to fetch showcase checksums from {sums_url} (HTTP {}). \
         Ensure release tag v{version} has been published with template-showcase.tar.zst.",
        sums_resp.status()
    );
    let sums_text = sums_resp
        .text()
        .context("Failed to read SHA256SUMS.txt response body")?;

    let expected_sha256 = parse_sha256_for_asset(&sums_text, "template-showcase.tar.zst")
        .with_context(|| {
            format!("SHA256SUMS.txt at {sums_url} does not contain an entry for template-showcase.tar.zst")
        })?;

    std::fs::create_dir_all(&global_cache_dir)?;
    VerifiableDownload::new(&asset_url, Some(&expected_sha256))
        .download(&client, &global_cache_path)
        .with_context(|| {
            format!("Failed to download and verify showcase template from {asset_url}")
        })?;

    Ok(ShowcaseSource::Archive(global_cache_path))
}

pub fn resolve_template_dir(variant: TemplateVariant, offline: bool) -> Result<PathBuf> {
    if let Some(dir) = find_in_tree_template_dir(variant)? {
        return Ok(dir);
    }

    let version = env!("CARGO_PKG_VERSION");
    let cache_dir = dirs::cache_dir()
        .unwrap_or_else(|| PathBuf::from(".cache"))
        .join("crorust/template")
        .join(variant.display_name());

    let marker = cache_dir.join(".extracted");
    let marker_matches = std::fs::read_to_string(&marker)
        .map(|s| s.trim() == version)
        .unwrap_or(false);

    if !marker_matches {
        if cache_dir.exists() {
            std::fs::remove_dir_all(&cache_dir)?;
        }
        std::fs::create_dir_all(&cache_dir)?;
        match variant {
            TemplateVariant::Minimal => {
                scaffold::extract_raw_template_archive(&cache_dir)?;
            }
            TemplateVariant::Showcase => match resolve_showcase_source(offline)? {
                ShowcaseSource::Directory(dir) => return Ok(dir),
                ShowcaseSource::Archive(archive_path) => {
                    scaffold::extract_zst_archive_file(&archive_path, &cache_dir)?;
                }
            },
        }
        std::fs::write(marker, version.as_bytes())?;
    }

    Ok(cache_dir)
}

fn inject_template_project(
    mut args: ProjectBuildArguments,
    variant: TemplateVariant,
) -> Result<ProjectBuildArguments> {
    let tmpl_dir = resolve_template_dir(variant, args.cargo.offline)?;
    args.cargo.set_project(tmpl_dir);
    Ok(args)
}

pub fn run(
    args: ProjectBuildArguments,
    variant: TemplateVariant,
    launch_args: &[String],
) -> Result<()> {
    let args = inject_template_project(args, variant)?;
    let env = SessionExecutionContext::new_with_context(args, false)?;

    if let Some(device) = env.build_target().target_device() {
        println!(
            "Targeting template [{}]: {} ({}) [{}]",
            variant.display_name(),
            device,
            device
                .device_name()
                .unwrap_or_else(|_| "Unknown Device".into()),
            env.build_target().optimization_profile()
        );
    }

    if env.build_target().target_platform() != TargetPlatform::Web {
        commands::build(&env)?;
    }
    commands::run(&env, launch_args)
}

pub fn deploy(
    args: ProjectBuildArguments,
    variant: TemplateVariant,
    launch_args: &[String],
) -> Result<()> {
    let args = inject_template_project(args, variant)?;
    let env = SessionExecutionContext::new_with_context(args, true)?;

    if let Some(device) = env.build_target().target_device() {
        println!(
            "Deploying template [{}]: {} ({}) [{}]",
            variant.display_name(),
            device,
            device
                .device_name()
                .unwrap_or_else(|_| "Unknown Device".into()),
            env.build_target().optimization_profile()
        );
    }

    if env.build_target().target_platform() != TargetPlatform::Web {
        commands::build(&env)?;
    }
    commands::run(&env, launch_args)
}

pub fn build(args: ProjectBuildArguments, variant: TemplateVariant) -> Result<()> {
    let args = inject_template_project(args, variant)?;
    let env = SessionExecutionContext::new(args)?;
    commands::build(&env)
}

pub fn check(
    platform_filter: Option<TargetPlatform>,
    variant: TemplateVariant,
    offline: bool,
) -> Result<()> {
    let tmpl_dir = resolve_template_dir(variant, offline)?;
    let tokens = TemplateTokens::for_variant(variant);
    println!(
        "Typechecking template [{}] at `{}`...",
        variant.display_name(),
        tmpl_dir.display()
    );

    let host_platform = TargetPlatform::detect_host().unwrap_or(TargetPlatform::Linux);
    let platforms = match platform_filter {
        Some(p) => vec![p],
        None => vec![host_platform, TargetPlatform::Web],
    };

    for platform in platforms {
        print!("  Checking platform [{platform}]... ");
        let mut cmd = std::process::Command::new("cargo");
        cmd.current_dir(&tmpl_dir);

        cmd.env_remove("RUSTUP_TOOLCHAIN");
        cmd.arg("check");

        match platform {
            TargetPlatform::Web => {
                cmd.arg("--target")
                    .arg("wasm32-unknown-unknown")
                    .arg("--lib");
            }
            TargetPlatform::Android => {
                cmd.arg("--target")
                    .arg("aarch64-linux-android")
                    .arg("--lib");
            }
            TargetPlatform::Linux | TargetPlatform::Macos | TargetPlatform::Windows => {}
            TargetPlatform::Ios => {
                cmd.arg("--target")
                    .arg("aarch64-apple-ios")
                    .arg("--bin")
                    .arg(tokens.bin_name);
            }
        }

        let status = cmd
            .status()
            .with_context(|| format!("Failed to run cargo check for {platform}"))?;

        if status.success() {
            println!("PASS");
        } else {
            anyhow::bail!("cargo check failed for template on platform {}", platform);
        }
    }

    println!("All requested template platform checks passed successfully.");
    Ok(())
}

/// Display metadata and capabilities of the selected template
pub fn info(variant: TemplateVariant) -> Result<()> {
    match variant {
        TemplateVariant::Minimal => {
            println!("Embedded Starter Template: minimal (crorust-minimal)");
            println!("  Rust Toolchain:     Stable Rust (Edition 2021)");
            println!("  Primary Framework:  egui / eframe (Cross-platform immediate-mode GUI)");
            println!("  Graphics Backend:   wgpu (DirectX 12, Metal, Vulkan, WebGPU, GLES 3)");
            println!("  Supported Targets:");
            println!("    - Linux Desktop:  Native X11 / Wayland (.AppImage / AppDir)");
            println!("    - macOS:          Native Cocoa (.app bundle / DMG)");
            println!("    - Windows:        Native Win32 (.exe / MSIX package)");
            println!("    - Android:        GameActivity + Kotlin bridge (.apk / .aab)");
            println!("    - iOS:            UIKit (.app / IPA)");
            println!("    - Web:            WebAssembly (wasm32-unknown-unknown + HTML5 Canvas)");
            println!("  Manifest:           Canonical Invariant 5 manifest.toml with all options documented");
            println!("\nTo scaffold a new project:");
            println!("  crorust template init <project_name>");
            println!("  crorust template init <project_name> --template showcase");
        }
        TemplateVariant::Showcase => {
            println!("Showcase Reference Template: showcase (crorust.ruxt)");
            println!("  Rust Toolchain:     Pinned Nightly (Edition 2024)");
            println!(
                "  Primary Framework:  egui / eframe (Full dogfood showcase & technical manual)"
            );
            println!("  Graphics Backend:   wgpu (DirectX 12, Metal, Vulkan, WebGPU, GLES 3)");
            println!("  Supported Targets:  Linux, macOS, Windows, Android, iOS, Web");
            println!(
                "  Included Tooling:   Hermetic Nix Flake, CI workflow scripts, VS Code settings"
            );
            println!("\nTo scaffold the showcase project:");
            println!("  crorust template init <project_name> --template showcase");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_sha256_for_asset() {
        let valid_hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let body = format!(
            "{valid_hash}  crorust-v0.0.3-linux-x64.tar.gz\n\
             {valid_hash} *template-showcase.tar.zst\n"
        );
        assert_eq!(
            parse_sha256_for_asset(&body, "template-showcase.tar.zst").as_deref(),
            Some(valid_hash)
        );
        assert_eq!(parse_sha256_for_asset(&body, "missing.tar.zst"), None);
    }
}
