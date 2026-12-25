use crate::appimage::{AppImageContainerBuilder, AppImageOptions};
use anyhow::{Context, Result};
use std::path::Path;

#[derive(Clone, Debug)]
pub struct LinuxPackageSpec<'a> {
    pub application_name: &'a str,
    pub target_arch: &'a str,
    pub binary_path: &'a Path,
    pub icon_path: Option<&'a Path>,
    pub shared_libraries: &'a [&'a Path],
    pub desktop_file_content: Option<&'a str>,
    pub output_path: &'a Path,
    pub options: Option<AppImageOptions>,
    pub signing_identity: Option<&'a crorust_common::IdentityKeypair>,
}

#[derive(Clone, Debug, Default)]
pub struct LinuxPackageOptions<'a> {
    pub assets_dir: Option<&'a Path>,
}

pub use crorust_common::PackageOutputDescriptor;

pub fn assemble_linux_package(spec: &LinuxPackageSpec) -> Result<PackageOutputDescriptor> {
    assemble_linux_package_with_options(spec, &LinuxPackageOptions::default())
}

pub fn assemble_linux_package_with_options(
    spec: &LinuxPackageSpec,
    opts: &LinuxPackageOptions,
) -> Result<PackageOutputDescriptor> {
    let parent = spec
        .output_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent).with_context(|| {
        format!(
            "failed to create output parent directory at {}",
            parent.display()
        )
    })?;

    let staging_dir = crorust_common::unique_temp_path(parent, ".tmp-appdir");
    std::fs::create_dir_all(&staging_dir)?;
    let _staging_guard = crorust_common::TempPathGuard::new(staging_dir.clone());

    let app = AppImageContainerBuilder::new(
        &staging_dir,
        spec.application_name.to_string(),
        spec.target_arch.to_string(),
    )
    .with_context(|| {
        format!(
            "failed to initialize AppImage compounder in {}",
            staging_dir.display()
        )
    })?;

    if let Some(desktop_content) = spec.desktop_file_content {
        let desktop_name = format!("{}.desktop", spec.application_name);
        std::fs::write(app.bundle_appdir().join(desktop_name), desktop_content)?;
    } else {
        app.generate_desktop_file()?;
    }

    if let Some(icon) = spec.icon_path {
        app.install_icon(icon)?;
    }

    if let Some(assets_dir) = opts.assets_dir {
        if assets_dir.is_dir() {
            app.install_directory(assets_dir, Path::new("assets"))?;
        }
    }

    app.install_file(spec.binary_path, Path::new(spec.application_name))?;

    for lib in spec.shared_libraries {
        let filename = lib.file_name().context("invalid library path")?;
        let dest = Path::new("usr").join("lib").join(filename);
        app.install_file(lib, &dest)?;
    }

    if !spec.shared_libraries.is_empty() {
        app.configure_apprun_wrapper()?;
    } else {
        app.configure_apprun_entrypoint()?;
    }

    let options = spec.options.unwrap_or_default();
    app.build_with_options(spec.output_path, spec.signing_identity.cloned(), &options)?;

    let _ = std::fs::remove_dir_all(&staging_dir);

    let (sha256_hex, file_size_bytes) = crorust_common::hash_file_streaming(spec.output_path)
        .with_context(|| {
            format!(
                "Failed computing streaming hash of AppImage at {}",
                spec.output_path.display()
            )
        })?;

    Ok(PackageOutputDescriptor {
        path: spec.output_path.to_path_buf(),
        sha256: sha256_hex,
        file_size_bytes,
    })
}
