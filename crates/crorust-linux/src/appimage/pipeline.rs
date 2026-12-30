use crate::appimage::{AppImageContainerBuilder, AppImageOptions};
use anyhow::{Context, Result};
use std::path::Path;

#[derive(Clone, Debug)]
#[non_exhaustive]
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

impl<'a> LinuxPackageSpec<'a> {
    pub const fn new(
        application_name: &'a str,
        target_arch: &'a str,
        binary_path: &'a Path,
        output_path: &'a Path,
    ) -> Self {
        Self {
            application_name,
            target_arch,
            binary_path,
            icon_path: None,
            shared_libraries: &[],
            desktop_file_content: None,
            output_path,
            options: None,
            signing_identity: None,
        }
    }

    pub const fn with_icon_path(mut self, icon_path: Option<&'a Path>) -> Self {
        self.icon_path = icon_path;
        self
    }

    pub const fn with_shared_libraries(mut self, shared_libraries: &'a [&'a Path]) -> Self {
        self.shared_libraries = shared_libraries;
        self
    }

    pub const fn with_desktop_file_content(
        mut self,
        desktop_file_content: Option<&'a str>,
    ) -> Self {
        self.desktop_file_content = desktop_file_content;
        self
    }

    pub const fn with_options(mut self, options: Option<AppImageOptions>) -> Self {
        self.options = options;
        self
    }

    pub const fn with_signing_identity(
        mut self,
        signing_identity: Option<&'a crorust_common::IdentityKeypair>,
    ) -> Self {
        self.signing_identity = signing_identity;
        self
    }
}

#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct LinuxPackageOptions<'a> {
    pub assets_dir: Option<&'a Path>,
    /// Persistent AppDir root for incremental builds (if None, uses a sibling temp staging dir).
    pub appdir_root: Option<&'a Path>,
    /// When true, replaces only the main executable and refreshes usr/lib/ (pruning stale .so files).
    pub fast_path_binary_only: bool,
    /// When true, stops after committing the AppDir without building a SquashFS AppImage.
    pub appdir_only: bool,
    /// Replaces ambient `CRORUST_PRESERVE_SQUASHFS` env var (Invariant 42).
    pub preserve_squashfs: bool,
    /// Optional deterministic Unix timestamp for OpenPGP Tag 6/Tag 2 packets (e.g. SOURCE_DATE_EPOCH).
    pub signing_timestamp: Option<u32>,
}

impl<'a> LinuxPackageOptions<'a> {
    pub const fn new() -> Self {
        Self {
            assets_dir: None,
            appdir_root: None,
            fast_path_binary_only: false,
            appdir_only: false,
            preserve_squashfs: false,
            signing_timestamp: None,
        }
    }

    pub const fn with_assets_dir(mut self, assets_dir: Option<&'a Path>) -> Self {
        self.assets_dir = assets_dir;
        self
    }

    pub const fn with_appdir_root(mut self, appdir_root: Option<&'a Path>) -> Self {
        self.appdir_root = appdir_root;
        self
    }

    pub const fn with_fast_path_binary_only(mut self, fast_path_binary_only: bool) -> Self {
        self.fast_path_binary_only = fast_path_binary_only;
        self
    }

    pub const fn with_appdir_only(mut self, appdir_only: bool) -> Self {
        self.appdir_only = appdir_only;
        self
    }

    pub const fn with_preserve_squashfs(mut self, preserve_squashfs: bool) -> Self {
        self.preserve_squashfs = preserve_squashfs;
        self
    }

    pub const fn with_signing_timestamp(mut self, signing_timestamp: Option<u32>) -> Self {
        self.signing_timestamp = signing_timestamp;
        self
    }
}

pub use crorust_common::PackageOutputDescriptor;

pub fn assemble_linux_package(spec: &LinuxPackageSpec) -> Result<PackageOutputDescriptor> {
    assemble_linux_package_with_options(spec, &LinuxPackageOptions::default())
}

fn populate_appdir(
    app: &AppImageContainerBuilder,
    spec: &LinuxPackageSpec,
    opts: &LinuxPackageOptions,
) -> Result<()> {
    if let Some(desktop_content) = spec.desktop_file_content {
        let desktop_name = format!("{}.desktop", spec.application_name);
        let desktop_path = app.bundle_appdir().join(&desktop_name);
        std::fs::write(&desktop_path, desktop_content).with_context(|| {
            format!("Failed writing desktop entry `{}`", desktop_path.display())
        })?;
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
    Ok(())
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

    let mut options = spec.options.unwrap_or_default();
    options.preserve_squashfs = options.preserve_squashfs || opts.preserve_squashfs;
    if options.signing_timestamp.is_none() {
        options.signing_timestamp = opts.signing_timestamp;
    }

    let mut _temp_staging_guard: Option<crorust_common::TempPathGuard> = None;

    if let Some(root) = opts.appdir_root {
        std::fs::create_dir_all(root)
            .with_context(|| format!("failed to create AppDir root at {}", root.display()))?;
        let lock_name = format!("appdir-{}.lock", spec.application_name);
        let appdir_only_path = crorust_common::with_file_lock(
            root,
            &lock_name,
            || -> Result<Option<std::path::PathBuf>> {
                let expected_desktop = root
                    .join(format!("{}.AppDir", spec.application_name))
                    .join(format!("{}.desktop", spec.application_name));
                let app = if opts.fast_path_binary_only && expected_desktop.is_file() {
                    let app = AppImageContainerBuilder::open_or_new(
                        root,
                        spec.application_name.to_string(),
                        spec.target_arch.to_string(),
                    )
                    .with_context(|| {
                        format!("failed to open or initialize AppDir in {}", root.display())
                    })?;
                    let usr_lib = app.bundle_appdir().join("usr").join("lib");
                    match std::fs::remove_dir_all(&usr_lib) {
                        Ok(()) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => {
                            return Err(e).with_context(|| {
                                format!(
                                    "Failed pruning stale shared libraries at {}",
                                    usr_lib.display()
                                )
                            });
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
                    app
                } else {
                    let mut app = AppImageContainerBuilder::new(
                        root,
                        spec.application_name.to_string(),
                        spec.target_arch.to_string(),
                    )
                    .with_context(|| {
                        format!(
                            "failed to initialize AppImage compounder in {}",
                            root.display()
                        )
                    })?;
                    populate_appdir(&app, spec, opts)?;
                    app.commit_staged()?;
                    app
                };

                if opts.appdir_only {
                    return Ok(Some(app.bundle_appdir().to_path_buf()));
                }

                app.build_with_options(spec.output_path, spec.signing_identity.cloned(), &options)?;
                Ok(None)
            },
        )?;
        if let Some(appdir_path) = appdir_only_path {
            return Ok(PackageOutputDescriptor::new(appdir_path, String::new(), 0));
        }
    } else {
        let staging_dir = crorust_common::unique_temp_path(parent, ".tmp-appdir");
        std::fs::create_dir_all(&staging_dir).with_context(|| {
            format!(
                "failed to create temporary AppDir staging directory at {}",
                staging_dir.display()
            )
        })?;
        _temp_staging_guard = Some(crorust_common::TempPathGuard::new(staging_dir.clone()));

        let mut app = AppImageContainerBuilder::new(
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
        populate_appdir(&app, spec, opts)?;

        if opts.appdir_only {
            app.commit_staged_to(spec.output_path)?;
            return Ok(PackageOutputDescriptor::new(
                spec.output_path.to_path_buf(),
                String::new(),
                0,
            ));
        }

        app.build_with_options(spec.output_path, spec.signing_identity.cloned(), &options)?;
    }

    let (sha256_hex, file_size_bytes) = crorust_common::hash_file_streaming(spec.output_path)
        .with_context(|| {
            format!(
                "Failed computing streaming hash of AppImage at {}",
                spec.output_path.display()
            )
        })?;

    Ok(PackageOutputDescriptor::new(
        spec.output_path.to_path_buf(),
        sha256_hex,
        file_size_bytes,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::appimage::{SquashfsBackend, SquashfsCompression};

    #[test]
    fn test_fast_path_prunes_stale_shared_libraries_from_usr_lib() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let appdir_root = tmp.path().join("appdir-root");
        let bin_path = tmp.path().join("MyApp");
        std::fs::write(&bin_path, b"#!/bin/sh\necho v1\n")?;

        let lib_old = tmp.path().join("libold.so");
        let lib_new = tmp.path().join("libnew.so");
        std::fs::write(&lib_old, b"old-so")?;
        std::fs::write(&lib_new, b"new-so")?;

        let out = tmp.path().join("MyApp.AppImage");
        let base_opts = AppImageOptions {
            backend: SquashfsBackend::PureRust,
            compression: SquashfsCompression::Gzip,
            ..Default::default()
        };

        let spec_v1 = LinuxPackageSpec {
            application_name: "MyApp",
            target_arch: "x86_64",
            binary_path: &bin_path,
            icon_path: None,
            shared_libraries: &[&lib_old],
            desktop_file_content: None,
            output_path: &out,
            options: Some(base_opts),
            signing_identity: None,
        };
        let desc1 = assemble_linux_package_with_options(
            &spec_v1,
            &LinuxPackageOptions {
                appdir_root: Some(&appdir_root),
                appdir_only: true,
                ..Default::default()
            },
        )?;
        assert!(desc1.path.join("usr/lib/libold.so").is_file());

        std::fs::write(&bin_path, b"#!/bin/sh\necho v2\n")?;
        let spec_v2 = LinuxPackageSpec {
            shared_libraries: &[&lib_new],
            ..spec_v1
        };
        let desc2 = assemble_linux_package_with_options(
            &spec_v2,
            &LinuxPackageOptions {
                appdir_root: Some(&appdir_root),
                fast_path_binary_only: true,
                appdir_only: true,
                ..Default::default()
            },
        )?;
        assert!(
            !desc2.path.join("usr/lib/libold.so").exists(),
            "stale shared library must be pruned from usr/lib on fast-path rebuild"
        );
        assert!(
            desc2.path.join("usr/lib/libnew.so").is_file(),
            "current shared library must be installed into usr/lib"
        );
        Ok(())
    }

    #[test]
    fn test_appdir_only_without_appdir_root_commits_to_output_path() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let bin_path = tmp.path().join("SoloApp");
        std::fs::write(&bin_path, b"#!/bin/sh\necho solo\n")?;
        let out_appdir = tmp.path().join("SoloApp.AppDir");

        let spec = LinuxPackageSpec {
            application_name: "SoloApp",
            target_arch: "x86_64",
            binary_path: &bin_path,
            icon_path: None,
            shared_libraries: &[],
            desktop_file_content: None,
            output_path: &out_appdir,
            options: Some(AppImageOptions {
                backend: SquashfsBackend::PureRust,
                compression: SquashfsCompression::Gzip,
                ..Default::default()
            }),
            signing_identity: None,
        };

        let desc = assemble_linux_package_with_options(
            &spec,
            &LinuxPackageOptions {
                appdir_root: None,
                appdir_only: true,
                ..Default::default()
            },
        )?;
        assert_eq!(desc.path, out_appdir);
        assert!(
            desc.path.is_dir(),
            "returned AppDir `{}` must exist on disk after return",
            desc.path.display()
        );
        assert!(desc.path.join("SoloApp").is_file());
        assert!(desc.path.join("SoloApp.desktop").is_file());
        assert!(desc.path.join("AppRun").exists());
        Ok(())
    }
}
