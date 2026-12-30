use crate::commands;
use crate::core::args::ProjectBuildArguments;
use crate::core::env::SessionExecutionContext;
use crate::core::target::TargetPlatform;
use crate::download::VerifiableDownload;
use anyhow::{bail, Context, Result};
use std::io::Read;
use std::path::{Path, PathBuf};

pub mod registry;
pub mod scaffold;
#[cfg_attr(not(feature = "unstable-internals"), allow(unused_imports))]
pub use registry::{EntryPointKind, TemplateManifest, TemplateRegistry, TemplateTokenSpec};
#[cfg_attr(not(feature = "unstable-internals"), allow(unused_imports))]
pub use scaffold::{
    extract_raw_template_archive, extract_zst_archive_file, init, ProjectNames, ScaffoldEngine,
    TemplateVariant,
};

pub enum TemplateSource {
    Directory(PathBuf),
    Archive(PathBuf),
}

fn find_in_tree_template_dir(variant: TemplateVariant) -> Result<Option<PathBuf>> {
    let rel = variant.in_tree_rel_dir();
    if let Ok(cwd) = std::env::current_dir() {
        let mut cur = Some(cwd.as_path());
        while let Some(dir) = cur {
            let candidate = dir.join(rel);
            if candidate.join("Cargo.toml").exists() {
                return Ok(Some(dunce::canonicalize(candidate).with_context(|| {
                    format!("Failed to canonicalize in-repo template path '{rel}'")
                })?));
            }
            cur = dir.parent();
        }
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

fn template_cache_root() -> PathBuf {
    if let Ok(override_dir) = std::env::var("CRORUST_CACHE_DIR") {
        let trimmed = override_dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    crate::SessionExecutionContext::global_cache_dir()
}

pub fn resolve_template_source(variant: TemplateVariant, offline: bool) -> Result<TemplateSource> {
    let id = variant.display_name();

    // 1. Local in-tree `templates/<dir>` (dev & pre-tag CI)
    if let Some(dir) = find_in_tree_template_dir(variant)? {
        return Ok(TemplateSource::Directory(dir));
    }

    // 2. Cached archive (project-local `.cache/crorust/templates/` or user cache dir)
    let version = env!("CARGO_PKG_VERSION");
    let archive_name = format!("template-{id}-v{version}.tar.zst");

    let local_cache_path = PathBuf::from(".cache/crorust/templates").join(&archive_name);
    if local_cache_path.is_file() {
        return Ok(TemplateSource::Archive(local_cache_path));
    }

    let global_cache_dir = template_cache_root().join("templates");
    let global_cache_path = global_cache_dir.join(&archive_name);
    if global_cache_path.is_file() {
        return Ok(TemplateSource::Archive(global_cache_path));
    }

    if offline {
        bail!(
            "Offline mode enabled and {id} template archive '{}' was not found in local tree or cache ('{}'). \
             Run once online or pre-stage the release archive.",
            archive_name,
            global_cache_path.display()
        );
    }

    std::fs::create_dir_all(&global_cache_dir)?;
    let lock_name = format!("template-{id}-v{version}");
    crorust_common::with_file_lock(&global_cache_dir, &lock_name, || {
        if global_cache_path.is_file() {
            return Ok(());
        }

        // 3. Fetch pinned release SHA256SUMS.txt for exact `v{CARGO_PKG_VERSION}` tag (never `releases/latest`)
        let asset_name = variant.archive_asset_name();
        let base_url =
            format!("https://github.com/adi1ahmad/crorust/releases/download/v{version}");
        let sums_url = format!("{base_url}/SHA256SUMS.txt");
        let asset_url = format!("{base_url}/{asset_name}");

        let client = crate::core::services::BuildServices::shared_http_client()?;
        let sums_resp = client
            .get(&sums_url)
            .timeout(std::time::Duration::from_secs(30))
            .send()
            .with_context(|| format!("Failed to fetch release checksums from {sums_url}"))?;
        anyhow::ensure!(
            sums_resp.status().is_success(),
            "Failed to fetch {id} checksums from {sums_url} (HTTP {}). \
             Ensure release tag v{version} has been published with {asset_name}.",
            sums_resp.status()
        );
        const MAX_SUMS_BYTES: usize = 1024 * 1024;
        let mut sums_buf = Vec::new();
        std::io::Read::take(sums_resp, (MAX_SUMS_BYTES + 1) as u64)
            .read_to_end(&mut sums_buf)
            .context("Failed to read SHA256SUMS.txt response body")?;
        anyhow::ensure!(
            sums_buf.len() <= MAX_SUMS_BYTES,
            "SHA256SUMS.txt response from {sums_url} exceeded 1 MiB safety limit"
        );
        let sums_text = String::from_utf8(sums_buf)
            .context("SHA256SUMS.txt response is not valid UTF-8")?;

        let expected_sha256 = parse_sha256_for_asset(&sums_text, &asset_name).with_context(|| {
            format!("SHA256SUMS.txt at {sums_url} does not contain an entry for {asset_name}")
        })?;

        VerifiableDownload::new(&asset_url, Some(&expected_sha256))
            .download(&client, &global_cache_path)
            .with_context(|| {
                format!("Failed to download and verify {id} template from {asset_url}")
            })?;

        Ok(())
    })?;

    Ok(TemplateSource::Archive(global_cache_path))
}

pub fn resolve_template_dir(variant: TemplateVariant, offline: bool) -> Result<PathBuf> {
    if let Some(dir) = find_in_tree_template_dir(variant)? {
        return Ok(dir);
    }

    let version = env!("CARGO_PKG_VERSION");
    let extracted_root = template_cache_root().join("templates/extracted");
    let cache_dir = extracted_root
        .join(variant.display_name())
        .join(format!("v{version}"));
    let lock_name = format!("template-extract-{}-v{version}", variant.display_name());

    if TemplateRegistry::get(variant).manifest.template.embedded {
        crate::download::extract_atomic(
            Path::new("embedded-minimal-template.tar.zst"),
            &cache_dir,
            &extracted_root,
            &lock_name,
            |_, staged| scaffold::extract_raw_template_archive(staged),
        )?;
    } else {
        match resolve_template_source(variant, offline)? {
            TemplateSource::Directory(dir) => return Ok(dir),
            TemplateSource::Archive(archive_path) => {
                crate::download::extract_atomic(
                    &archive_path,
                    &cache_dir,
                    &extracted_root,
                    &lock_name,
                    scaffold::extract_zst_archive_file,
                )?;
            }
        }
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

    let plan = env.build_plan();
    if plan.platform != TargetPlatform::Web {
        let services = crate::core::services::BuildServices::new(&env)?;
        commands::build_with_services(&env, &plan, &services)?;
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

    let plan = env.build_plan();
    if plan.platform != TargetPlatform::Web {
        let services = crate::core::services::BuildServices::new(&env)?;
        commands::build_with_services(&env, &plan, &services)?;
    }
    commands::run(&env, launch_args)
}

pub fn build(args: ProjectBuildArguments, variant: TemplateVariant) -> Result<()> {
    let args = inject_template_project(args, variant)?;
    let env = SessionExecutionContext::new(args)?;
    let plan = env.build_plan();
    let services = crate::core::services::BuildServices::new(&env)?;
    commands::build_with_services(&env, &plan, &services)?;
    Ok(())
}

pub fn check(
    platform_filter: Option<TargetPlatform>,
    variant: TemplateVariant,
    offline: bool,
) -> Result<()> {
    let tmpl_dir = resolve_template_dir(variant, offline)?;
    let manifest = &TemplateRegistry::get(variant).manifest;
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
        let mut cmd = crorust_common::create_platform_command("cargo");
        cmd.current_dir(&tmpl_dir);

        if manifest.template.rust_toolchain.eq_ignore_ascii_case("nightly")
            && !tmpl_dir.join("rust-toolchain.toml").is_file()
        {
            cmd.env("RUSTUP_TOOLCHAIN", "nightly");
        } else {
            cmd.env_remove("RUSTUP_TOOLCHAIN");
        }
        cmd.arg("check");
        if offline {
            cmd.arg("--offline");
        }

        let (target_triple, entry_kind) = match platform {
            TargetPlatform::Web => (
                Some("wasm32-unknown-unknown"),
                manifest.template.entry_points.web,
            ),
            TargetPlatform::Android => (
                Some("aarch64-linux-android"),
                manifest.template.entry_points.android,
            ),
            TargetPlatform::Ios => (
                Some("aarch64-apple-ios"),
                manifest.template.entry_points.ios,
            ),
            TargetPlatform::Linux | TargetPlatform::Macos | TargetPlatform::Windows => {
                let host = TargetPlatform::detect_host()?;
                if platform != host {
                    bail!(
                        "Cross-OS template check for `{platform}` on `{host}` host is not wired without cross-sysroot provisioning. Run `crorust template check` for `{platform}` on a `{platform}` host or check `web`/`android`/`ios`."
                    );
                }
                (None, manifest.template.entry_points.desktop)
            }
        };

        if let Some(triple) = target_triple {
            cmd.arg("--target").arg(triple);
        }

        if target_triple.is_some() {
            match entry_kind {
                EntryPointKind::Bin => {
                    cmd.arg("--bin").arg(&manifest.tokens.bin_name);
                }
                EntryPointKind::Cdylib | EntryPointKind::Lib => {
                    cmd.arg("--lib");
                }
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

/// List all available templates in the registry
pub fn list(json: bool) -> Result<()> {
    if json {
        let entries: Vec<_> = TemplateRegistry::entries()
            .iter()
            .map(|entry| {
                let m = &entry.manifest.template;
                serde_json::json!({
                    "id": m.id,
                    "display_name": m.display_name,
                    "category": m.category,
                    "tier": m.tier,
                    "summary": m.summary,
                    "rust_toolchain": m.rust_toolchain,
                    "edition": m.edition,
                    "platforms": m.platforms,
                    "embedded": m.embedded,
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&entries)?);
        return Ok(());
    }

    println!(
        "{:<12} {:<14} {:<14} {:<10} PLATFORMS",
        "ID", "CATEGORY", "TIER", "TOOLCHAIN"
    );
    println!("{}", "-".repeat(78));
    for entry in TemplateRegistry::entries() {
        let m = &entry.manifest.template;
        println!(
            "{:<12} {:<14} {:<14} {:<10} {}",
            m.id,
            m.category,
            m.tier,
            m.rust_toolchain,
            m.platforms.join(", ")
        );
    }
    Ok(())
}

/// Display metadata and capabilities of the selected template
pub fn info(variant: TemplateVariant, json: bool) -> Result<()> {
    let entry = TemplateRegistry::get(variant);
    let m = &entry.manifest.template;
    if json {
        let payload = serde_json::json!({
            "id": m.id,
            "display_name": m.display_name,
            "category": m.category,
            "tier": m.tier,
            "summary": m.summary,
            "rust_toolchain": m.rust_toolchain,
            "edition": m.edition,
            "platforms": m.platforms,
            "embedded": m.embedded,
            "in_tree_rel_dir": entry.in_tree_rel_dir,
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
        return Ok(());
    }

    let source_kind = if m.embedded {
        "Embedded Starter Template"
    } else {
        "Release-Archive Template"
    };
    println!("{}: {} ({})", source_kind, m.id, m.display_name);
    println!("  Category:           {}", m.category);
    println!("  Tier:               {}", m.tier);
    println!(
        "  Rust Toolchain:     {} (Edition {})",
        m.rust_toolchain, m.edition
    );
    println!("  Summary:            {}", m.summary);
    println!("  Supported Targets:  {}", m.platforms.join(", "));
    println!("\nTo scaffold a new project:");
    if m.id == "minimal" {
        println!("  crorust template init <project_name>");
    } else {
        println!("  crorust template init <project_name> --template {}", m.id);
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
