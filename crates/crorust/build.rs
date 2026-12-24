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

const TEMPLATE_MANIFEST_SOURCES: &[(&str, &str)] = &[
    ("minimal", "../../templates/minimal/template.toml"),
    ("showcase", "../../templates/crorust.ruxt/template.toml"),
    ("bevy", "../../templates/bevy/template.toml"),
    ("slint", "../../templates/slint/template.toml"),
    ("gpui", "../../templates/gpui/template.toml"),
    ("iced", "../../templates/iced/template.toml"),
    ("dioxus", "../../templates/dioxus/template.toml"),
];

fn stage_template_manifests(manifest_dir: &Path, out_dir: &Path) -> Result<()> {
    let out_manifests_dir = out_dir.join("template_manifests");
    let bundled_manifests_dir = manifest_dir.join("assets/template_manifests");
    fs::create_dir_all(&out_manifests_dir)?;

    let refresh = env::var("CRORUST_REFRESH_TEMPLATE_ARCHIVE").as_deref() == Ok("1");

    for (id, rel_src) in TEMPLATE_MANIFEST_SOURCES {
        let live_path = manifest_dir.join(rel_src);
        let bundled_path = bundled_manifests_dir.join(format!("{id}.toml"));
        let out_path = out_manifests_dir.join(format!("{id}.toml"));

        if live_path.is_file() {
            println!("cargo:rerun-if-changed={}", live_path.display());
            fs::copy(&live_path, &out_path).with_context(|| {
                format!(
                    "Failed to copy live template manifest '{}'",
                    live_path.display()
                )
            })?;
            if refresh {
                fs::create_dir_all(&bundled_manifests_dir)?;
                fs::copy(&live_path, &bundled_path).with_context(|| {
                    format!(
                        "Failed to refresh bundled template manifest '{}'",
                        bundled_path.display()
                    )
                })?;
            }
        } else if bundled_path.is_file() {
            println!("cargo:rerun-if-changed={}", bundled_path.display());
            fs::copy(&bundled_path, &out_path).with_context(|| {
                format!(
                    "Failed to copy bundled template manifest '{}'",
                    bundled_path.display()
                )
            })?;
        } else {
            anyhow::bail!(
                "Template manifest for '{id}' not found at '{}' or '{}'. \
                 Run `CRORUST_REFRESH_TEMPLATE_ARCHIVE=1 cargo build -p crorust --lib` inside the workspace.",
                live_path.display(),
                bundled_path.display()
            );
        }
    }
    Ok(())
}

fn pack_directory_deterministic<W: std::io::Write>(
    base_dir: &Path,
    current_dir: &Path,
    tar: &mut Builder<W>,
) -> Result<()> {
    println!("cargo:rerun-if-changed={}", current_dir.display());

    let mut entries: Vec<_> = fs::read_dir(current_dir)?.filter_map(Result::ok).collect();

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
