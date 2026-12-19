use super::{PackagingContext, PackagingOutput, PlatformPackager};
use crate::cargo::CompilationCrateKind;
use crate::core::env::SessionExecutionContext;
use crate::core::target::{PackageFormat, TargetPlatform};
use crate::packaging_cache::{IncrementalDecision, PackagingStamp};
use anyhow::{Context, Result};
use crorust_linux::{AppImageContainerBuilder, AppImageOptions};
use std::path::Path;

#[derive(Default)]
pub struct LinuxPackager;

impl LinuxPackager {
    pub fn new() -> Self {
        Self
    }
}

impl PlatformPackager for LinuxPackager {
    fn name(&self) -> &'static str {
        "Linux AppImage / AppDir"
    }

    fn target_platform(&self) -> TargetPlatform {
        TargetPlatform::Linux
    }

    fn check_incremental(
        &self,
        env: &SessionExecutionContext,
        ctx: &PackagingContext,
    ) -> Result<(IncrementalDecision, PackagingStamp)> {
        let target = env
            .build_target()
            .iter_compile_targets()
            .next()
            .context("No Linux compile target configured")?;
        let arch_dir = ctx.platform_dir.join(target.target_arch().to_string());
        let stamp_path = arch_dir.join(PackagingStamp::file_name_for_format(
            env.build_target().package_format(),
        ));

        let main = env.resolve_cargo_artifact(&ctx.cargo_dir, target, CompilationCrateKind::Bin)?;
        let mut bins = vec![main];
        if ctx.has_cdylib {
            if let Ok(lib) =
                env.resolve_cargo_artifact(&ctx.cargo_dir, target, CompilationCrateKind::Cdylib)
            {
                bins.push(lib);
            }
        }

        let out_artifact = if env.build_target().package_format() == PackageFormat::Appimage {
            arch_dir.join(format!("{}.AppImage", env.app_name()))
        } else {
            arch_dir
                .join(format!("{}.AppDir", env.app_name()))
                .join(env.app_name())
        };

        let prev_stamp = PackagingStamp::load(&stamp_path);
        let project_assets = env.project_root_dir().join("assets");
        let asset_dirs: Vec<std::path::PathBuf> = if project_assets.is_dir() {
            vec![project_assets]
        } else {
            Vec::new()
        };
        let current_stamp = PackagingStamp::compute_incremental(
            &ctx.config_bytes,
            env.app_icon_path(),
            &asset_dirs,
            &bins,
            None,
            prev_stamp.as_ref(),
        )?;
        let decision = current_stamp.evaluate(prev_stamp.as_ref(), &out_artifact);
        Ok((decision, current_stamp))
    }

    fn package(
        &self,
        env: &SessionExecutionContext,
        ctx: &PackagingContext,
        decision: IncrementalDecision,
        stamp: PackagingStamp,
    ) -> Result<PackagingOutput> {
        let target = env
            .build_target()
            .iter_compile_targets()
            .next()
            .context("No Linux compile target configured")?;
        let arch_dir = ctx.platform_dir.join(target.target_arch().to_string());
        std::fs::create_dir_all(&arch_dir)?;
        let stamp_path = arch_dir.join(PackagingStamp::file_name_for_format(
            env.build_target().package_format(),
        ));

        let main = env.resolve_cargo_artifact(&ctx.cargo_dir, target, CompilationCrateKind::Bin)?;
        let cdylib = if ctx.has_cdylib {
            let lib =
                env.resolve_cargo_artifact(&ctx.cargo_dir, target, CompilationCrateKind::Cdylib)?;
            Some(lib)
        } else {
            None
        };

        let appimage = if decision == IncrementalDecision::FastPathBinaryOnly {
            AppImageContainerBuilder::open_or_new(
                &arch_dir,
                env.app_name().to_string(),
                target.target_arch().to_string(),
            )?
        } else {
            let app = AppImageContainerBuilder::new(
                &arch_dir,
                env.app_name().to_string(),
                target.target_arch().to_string(),
            )?;
            app.configure_apprun_entrypoint()?;
            app.generate_desktop_file()?;
            if let Some(icon) = env.app_icon_path() {
                app.install_icon(icon)?;
            }
            let project_assets = env.project_root_dir().join("assets");
            if project_assets.is_dir() {
                app.install_directory(&project_assets, Path::new("assets"))?;
            }
            app
        };

        appimage.install_file(&main, Path::new(env.app_name()))?;

        let mut bundled_shared_libs = false;
        if let Some(lib) = &cdylib {
            let lib_name = lib
                .file_name()
                .context("Resolved Linux cdylib path has no file name")?;
            appimage.install_file(lib, &Path::new("usr").join("lib").join(lib_name))?;
            bundled_shared_libs = true;
        }

        // Resolve transitive local shared libraries built alongside the binary
        let search_dirs: Vec<std::path::PathBuf> = [
            main.parent().map(|p| p.to_path_buf()),
            main.parent().map(|p| p.join("deps")),
        ]
        .into_iter()
        .flatten()
        .collect();
        let search_refs: Vec<&Path> = search_dirs.iter().map(|p| p.as_path()).collect();
        let system_libs: std::collections::HashSet<std::ffi::OsString> = [
            "libc.so.6",
            "libm.so.6",
            "libdl.so.2",
            "libpthread.so.0",
            "librt.so.1",
            "libgcc_s.so.1",
            "libstdc++.so.6",
            "ld-linux-x86-64.so.2",
            "ld-linux-aarch64.so.1",
            "linux-vdso.so.1",
        ]
        .into_iter()
        .map(std::ffi::OsString::from)
        .collect();

        match crorust_common::elf_resolver::trace_dynamic_dependencies(
            &main,
            &search_refs,
            &system_libs,
        ) {
            Ok(resolved) => {
                for so_path in resolved.resolved_paths {
                    if let Some(fname) = so_path.file_name() {
                        appimage
                            .install_file(&so_path, &Path::new("usr").join("lib").join(fname))?;
                        bundled_shared_libs = true;
                    }
                }
            }
            Err(err) => {
                log::warn!(
                    "Failed to trace ELF dynamic dependencies for {}: {err:#}",
                    main.display()
                );
            }
        }

        if bundled_shared_libs {
            appimage.configure_apprun_wrapper()?;
        } else if decision == IncrementalDecision::FastPathBinaryOnly {
            let stale_lib_dir = appimage.bundle_appdir().join("usr").join("lib");
            if stale_lib_dir.exists() {
                let _ = std::fs::remove_dir_all(&stale_lib_dir);
            }
            appimage.configure_apprun_entrypoint()?;
        }

        let primary_artifact = if env.build_target().package_format() == PackageFormat::Appimage {
            let out = arch_dir.join(format!("{}.AppImage", env.app_name()));
            let backend = env
                .build_target()
                .target_squashfs_backend()
                .or(env
                    .manifest_config()
                    .linux_platform_config()
                    .squashfs_backend)
                .unwrap_or_default();
            let compression = env
                .manifest_config()
                .linux_platform_config()
                .compression
                .unwrap_or_default();
            let options = AppImageOptions {
                backend,
                compression,
            };
            appimage.build_with_options(
                &out,
                env.build_target().target_signer().cloned(),
                &options,
            )?;
            out
        } else {
            arch_dir.join(format!("{}.AppDir", env.app_name()))
        };

        stamp.save(&stamp_path)?;

        Ok(PackagingOutput::single(primary_artifact))
    }

    fn verify(&self, artifact: &Path) -> Result<()> {
        anyhow::ensure!(
            artifact.exists(),
            "Linux artifact was not created: {}",
            artifact.display()
        );
        Ok(())
    }
}
