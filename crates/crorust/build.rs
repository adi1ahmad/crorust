#![allow(missing_docs)]

use anyhow::{Context, Result};
use std::env;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use tar::{Builder, Header};

fn main() -> Result<()> {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=CRORUST_REFRESH_TEMPLATE_ARCHIVE");
    println!("cargo:rerun-if-env-changed=CRORUST_BOOTSTRAP");

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?);

    let template_source = manifest_dir.join("../../templates/minimal");
    let bundled_archive = manifest_dir.join("assets/template.tar.zst");

    let out_dir = PathBuf::from(env::var("OUT_DIR")?);
    let archive_path = out_dir.join("template.tar.zst");

    if fs::symlink_metadata(&template_source)
        .map(|m| m.is_dir())
        .unwrap_or(false)
    {
        println!("cargo:rerun-if-changed={}", template_source.display());

        let zstd_file = File::create(&archive_path)
            .with_context(|| format!("Failed to create archive at '{}'", archive_path.display()))?;
        let zstd_writer = zstd::Encoder::new(zstd_file, 19)?;
        let mut tar_builder = Builder::new(zstd_writer);

        pack_directory_deterministic(&template_source, &template_source, &mut tar_builder)?;
        let zstd_writer = tar_builder.into_inner()?;
        let mut zstd_file = zstd_writer.finish()?;
        zstd_file.flush()?;
        drop(zstd_file);

        // Never mutate git-tracked source files during normal `cargo build` or `cargo package`.
        // Only refresh crates/crorust/assets/template.tar.zst when explicitly requested.
        if env::var("CRORUST_REFRESH_TEMPLATE_ARCHIVE").as_deref() == Ok("1") {
            if let Some(parent) = bundled_archive.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::copy(&archive_path, &bundled_archive).with_context(|| {
                format!(
                    "Failed to refresh bundled template archive at '{}'",
                    bundled_archive.display()
                )
            })?;
        }
    } else if bundled_archive.is_file() {
        println!("cargo:rerun-if-changed={}", bundled_archive.display());
        fs::copy(&bundled_archive, &archive_path).with_context(|| {
            format!(
                "Failed to copy bundled template archive from '{}'",
                bundled_archive.display()
            )
        })?;
    } else if env::var("CRORUST_BOOTSTRAP").as_deref() == Ok("1") {
        println!(
            "cargo:warning=CRORUST_BOOTSTRAP=1 detected: Neither template directory nor bundled archive found. Creating placeholder archive."
        );
        let empty: Vec<u8> = Vec::new();
        let compressed = zstd::encode_all(&empty[..], 0)?;
        fs::write(&archive_path, compressed)?;
    } else {
        panic!(
            "\n\n========================================================================\n\
             FATAL: Template archive source not found!\n\
             Neither the template directory ('{}') nor the bundled archive ('{}') exists.\n\
             crorust requires either templates/minimal or assets/template.tar.zst to build.\n\
             To force a stub archive for bootstrapping, set CRORUST_BOOTSTRAP=1.\n\
             ========================================================================\n",
            template_source.display(),
            bundled_archive.display()
        );
    }

    stage_template_manifests(&manifest_dir, &out_dir)?;

    Ok(())
}

fn parse_template_id(raw: &str, path: &Path) -> Result<String> {
    let mut in_template_section = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_template_section = trimmed == "[template]";
            continue;
        }
        if in_template_section {
            if let Some(rest) = trimmed.strip_prefix("id") {
                let rest = rest.trim_start();
                if let Some(val) = rest.strip_prefix('=') {
                    let val = val.trim();
                    if let Some(after_open) = val.strip_prefix('"') {
                        if let Some((quoted, _)) = after_open.split_once('"') {
                            if !quoted.is_empty() {
                                return Ok(quoted.to_string());
                            }
                        }
                    }
                }
            }
        }
    }
    anyhow::bail!("Failed to parse `[template].id` from '{}'", path.display())
}

fn to_pascal_case(id: &str) -> String {
    id.split(['-', '_'])
        .filter(|part| !part.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
                None => String::new(),
            }
        })
        .collect()
}

fn stage_template_manifests(manifest_dir: &Path, out_dir: &Path) -> Result<()> {
    let out_manifests_dir = out_dir.join("template_manifests");
    let bundled_manifests_dir = manifest_dir.join("assets/template_manifests");
    let templates_dir = manifest_dir.join("../../templates");
    fs::create_dir_all(&out_manifests_dir)?;

    let refresh = env::var("CRORUST_REFRESH_TEMPLATE_ARCHIVE").as_deref() == Ok("1");
    let mut discovered: Vec<(String, String, PathBuf, bool)> = Vec::new();

    if templates_dir.is_dir() {
        println!("cargo:rerun-if-changed={}", templates_dir.display());
        for entry in fs::read_dir(&templates_dir)? {
            let entry = entry?;
            let dir_path = entry.path();
            if !dir_path.is_dir() {
                continue;
            }
            let manifest_path = dir_path.join("template.toml");
            if !manifest_path.is_file() {
                continue;
            }
            let raw = fs::read_to_string(&manifest_path).with_context(|| {
                format!(
                    "Failed to read template manifest '{}'",
                    manifest_path.display()
                )
            })?;
            let id = parse_template_id(&raw, &manifest_path)?;
            let dir_name = entry.file_name().to_string_lossy().into_owned();
            let rel_dir = format!("templates/{dir_name}");
            discovered.push((id, rel_dir, manifest_path, true));
        }
    } else if bundled_manifests_dir.is_dir() {
        println!("cargo:rerun-if-changed={}", bundled_manifests_dir.display());
        for entry in fs::read_dir(&bundled_manifests_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("toml") {
                continue;
            }
            let raw = fs::read_to_string(&path).with_context(|| {
                format!(
                    "Failed to read bundled template manifest '{}'",
                    path.display()
                )
            })?;
            let id = parse_template_id(&raw, &path)?;
            let dir_name = if id == "showcase" {
                "crorust.ruxt"
            } else {
                id.as_str()
            };
            let rel_dir = format!("templates/{dir_name}");
            discovered.push((id, rel_dir, path, false));
        }
    }

    if discovered.is_empty() {
        anyhow::bail!(
            "No template manifests found in '{}' or '{}'. \
             Run `CRORUST_REFRESH_TEMPLATE_ARCHIVE=1 cargo build -p crorust --lib` inside the workspace.",
            templates_dir.display(),
            bundled_manifests_dir.display()
        );
    }

    discovered.sort_by(|a, b| {
        let key_a = (a.0 != "minimal", a.0 != "showcase", a.0.as_str());
        let key_b = (b.0 != "minimal", b.0 != "showcase", b.0.as_str());
        key_a.cmp(&key_b)
    });

    let mut generated = String::from("&[\n");
    for (id, rel_dir, src_path, is_live) in &discovered {
        println!("cargo:rerun-if-changed={}", src_path.display());
        let out_path = out_manifests_dir.join(format!("{id}.toml"));
        fs::copy(src_path, &out_path).with_context(|| {
            format!(
                "Failed to copy template manifest '{}' to '{}'",
                src_path.display(),
                out_path.display()
            )
        })?;

        if *is_live && refresh {
            fs::create_dir_all(&bundled_manifests_dir)?;
            let bundled_path = bundled_manifests_dir.join(format!("{id}.toml"));
            fs::copy(src_path, &bundled_path).with_context(|| {
                format!(
                    "Failed to refresh bundled template manifest '{}'",
                    bundled_path.display()
                )
            })?;
        }

        let variant = to_pascal_case(id);
        generated.push_str(&format!(
            "    (\n        TemplateVariant::{variant},\n        \"{rel_dir}\",\n        include_str!(concat!(env!(\"OUT_DIR\"), \"/template_manifests/{id}.toml\")),\n    ),\n"
        ));
    }
    generated.push_str("]\n");

    let generated_path = out_dir.join("template_registry_generated.rs");
    fs::write(&generated_path, generated).with_context(|| {
        format!(
            "Failed to write generated template registry at '{}'",
            generated_path.display()
        )
    })?;

    Ok(())
}

fn pack_directory_deterministic<W: std::io::Write>(
    base_dir: &Path,
    current_dir: &Path,
    tar: &mut Builder<W>,
) -> Result<()> {
    println!("cargo:rerun-if-changed={}", current_dir.display());

    let mut entries: Vec<_> = fs::read_dir(current_dir)?.collect::<std::io::Result<Vec<_>>>()?;

    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let path = entry.path();
        let file_name = entry.file_name();
        let file_name_str = file_name.to_string_lossy();
        let ft = entry.file_type()?;

        if ft.is_symlink() {
            println!(
                "cargo:warning=Skipping symlink in template directory: {}",
                path.display()
            );
            continue;
        } else if ft.is_dir() {
            if file_name_str == "target"
                || file_name_str == ".cache"
                || file_name_str == ".direnv"
                || file_name_str == ".git"
                || file_name_str.starts_with("result")
            {
                continue;
            }
            pack_directory_deterministic(base_dir, &path, tar)?;
        } else if ft.is_file() {
            if file_name_str == "flake.lock"
                || file_name_str.ends_with(".part")
                || file_name_str.ends_with(".log")
                || file_name_str == "crorust.log"
            {
                continue;
            }

            println!("cargo:rerun-if-changed={}", path.display());

            let rel_path = path.strip_prefix(base_dir)?;
            let mut file = File::open(&path)?;
            let metadata = entry.metadata()?;

            let is_executable = is_template_file_executable(&path, &metadata)?;
            let canonical_mode = if is_executable { 0o755 } else { 0o644 };

            let mut header = Header::new_gnu();
            header.set_size(metadata.len());
            header.set_mode(canonical_mode);
            header.set_mtime(0);
            header.set_uid(0);
            header.set_gid(0);
            header.set_cksum();

            tar.append_data(&mut header, rel_path, &mut file)?;
        }
    }
    Ok(())
}

fn is_template_file_executable(path: &Path, metadata: &fs::Metadata) -> Result<bool> {
    if let Some(ext) = path.extension().and_then(|s| s.to_str()) {
        // Source files like `.rs` can start with `#![...]` inner attributes and are never executable.
        if ext.eq_ignore_ascii_case("rs") {
            return Ok(false);
        }
        if ext.eq_ignore_ascii_case("sh") || ext.eq_ignore_ascii_case("bash") {
            return Ok(true);
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode();
        if mode & 0o111 != 0 {
            return Ok(true);
        }
    }

    if metadata.len() >= 3 {
        if let Ok(mut file) = File::open(path) {
            use std::io::Read;
            let mut magic = [0u8; 3];
            if file.read_exact(&mut magic).is_ok()
                && magic[0] == b'#'
                && magic[1] == b'!'
                && matches!(magic[2], b'/' | b' ' | b'\t')
            {
                return Ok(true);
            }
        }
    }

    Ok(false)
}
