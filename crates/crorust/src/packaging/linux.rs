use super::{Deliverable, DeliverableKind, PackagingContext, PackagingOutput, PlatformPackager};
use crate::cargo::CompilationCrateKind;
use crate::core::env::SessionExecutionContext;
use crate::core::target::{PackageFormat, TargetPlatform};
use crate::packaging_cache::{IncrementalDecision, PackagingStamp};
use anyhow::{Context, Result};
use crorust_linux::{
    assemble_linux_package_with_options, AppImageContainerBuilder, AppImageOptions,
    LinuxPackageOptions, LinuxPackageSpec,
};
use std::path::{Path, PathBuf};

/// Marker written into a fully populated `.AppDir` so incremental builds can trust the
/// directory layout without re-deriving it from individual files.
const APPDIR_SENTINEL: &str = ".appdir.complete";

fn is_appdir_complete(appdir: &Path, app_name: &str) -> bool {
    appdir.join(APPDIR_SENTINEL).is_file()
        && appdir.join("AppRun").exists()
        && appdir.join(format!("{app_name}.desktop")).is_file()
}

/// A `FastPathBinaryOnly` decision is only valid when the existing `.AppDir` still has its
/// complete layout (AppRun, desktop entry, and completion sentinel). Otherwise fall back to a
/// full rebuild so deleted or partially populated AppDirs are recreated.
fn downgrade_fast_path_if_appdir_incomplete(
    decision: IncrementalDecision,
    appdir: &Path,
    app_name: &str,
) -> IncrementalDecision {
    if decision == IncrementalDecision::FastPathBinaryOnly && !is_appdir_complete(appdir, app_name)
    {
        IncrementalDecision::FullRebuild
    } else {
        decision
    }
}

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
        let appdir = arch_dir.join(format!("{}.AppDir", env.app_name()));
        let decision = downgrade_fast_path_if_appdir_incomplete(decision, &appdir, env.app_name());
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

        // Resolve transitive local shared libraries built alongside the binary
        let search_dirs: Vec<PathBuf> = [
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

        let mut shared_lib_paths: Vec<PathBuf> = Vec::new();
        if let Some(ref lib) = cdylib {
            shared_lib_paths.push(lib.clone());
        }
        match crorust_common::elf_resolver::trace_dynamic_dependencies(
            &main,
            &search_refs,
            &system_libs,
        ) {
            Ok(resolved) => {
                shared_lib_paths.extend(resolved.resolved_paths);
            }
            Err(err) => {
                tracing::warn!(
                    "Failed to trace ELF dynamic dependencies for {}: {err:#}",
                    main.display()
                );
            }
        }

        let project_assets = env.project_root_dir().join("assets");
        if env.build_target().package_format() == PackageFormat::Appimage
            && decision == IncrementalDecision::FullRebuild
        {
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
            let shared_refs: Vec<&Path> = shared_lib_paths.iter().map(|p| p.as_path()).collect();
            let target_arch_str = target.target_arch().to_string();
            let spec = LinuxPackageSpec {
                application_name: env.app_name(),
                target_arch: &target_arch_str,
                binary_path: &main,
                icon_path: env.app_icon_path(),
                shared_libraries: &shared_refs,
                desktop_file_content: None,
                output_path: &out,
                options: Some(options),
                signing_identity: env.build_target().target_signer(),
            };
            let pkg_opts = LinuxPackageOptions {
                assets_dir: project_assets.is_dir().then_some(project_assets.as_path()),
            };
            let descriptor = assemble_linux_package_with_options(&spec, &pkg_opts)?;
            stamp.save(&stamp_path)?;
            let deliverable =
                Deliverable::from_descriptor(&descriptor, DeliverableKind::PrimaryPackage, true);
            return Ok(PackagingOutput::single(descriptor.path).with_deliverable(deliverable));
        }

        let mut appimage = if decision == IncrementalDecision::FastPathBinaryOnly {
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
            if project_assets.is_dir() {
                app.install_directory(&project_assets, Path::new("assets"))?;
            }
            app
        };

        appimage.install_file(&main, Path::new(env.app_name()))?;

        let mut bundled_shared_libs = false;
        for so_path in &shared_lib_paths {
            let fname = so_path
                .file_name()
                .context("Resolved Linux shared library path has no file name")?;
            appimage.install_file(so_path, &Path::new("usr").join("lib").join(fname))?;
            bundled_shared_libs = true;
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

        if decision == IncrementalDecision::FullRebuild {
            let appdir = appimage.bundle_appdir();
            std::fs::write(appdir.join(APPDIR_SENTINEL), b"ok").with_context(|| {
                format!(
                    "Failed writing Linux AppDir completion sentinel in `{}`",
                    appdir.display()
                )
            })?;
            let lock_name = format!("appdir-{}", env.app_name());
            crorust_common::with_file_lock(&arch_dir, &lock_name, || appimage.commit_staged())?;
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

        let deliverable = Deliverable::from_path(
            primary_artifact.clone(),
            DeliverableKind::PrimaryPackage,
            true,
        );
        Ok(PackagingOutput::single(primary_artifact).with_deliverable(deliverable))
    }

    fn verify(&self, artifact: &Path) -> Result<()> {
        anyhow::ensure!(
            artifact.exists(),
            "Linux artifact was not created: {}",
            artifact.display()
        );
        if artifact.is_dir() {
            // AppDir layout: AppRun entrypoint plus, when derivable from `<app>.AppDir`,
            // the desktop entry and main executable that the launcher expects.
            anyhow::ensure!(
                artifact.join("AppRun").exists(),
                "Linux AppDir is missing its AppRun entrypoint: {}",
                artifact.display()
            );
            let app_name = artifact
                .file_stem()
                .and_then(|stem| stem.to_str())
                .filter(|stem| !stem.is_empty());
            if let Some(app_name) = app_name {
                let desktop_entry = artifact.join(format!("{app_name}.desktop"));
                anyhow::ensure!(
                    desktop_entry.is_file(),
                    "Linux AppDir is missing desktop entry `{}`: {}",
                    desktop_entry.display(),
                    artifact.display()
                );
                let main_executable = artifact.join(app_name);
                anyhow::ensure!(
                    main_executable.is_file(),
                    "Linux AppDir is missing main executable `{}`: {}",
                    main_executable.display(),
                    artifact.display()
                );
            }
            return Ok(());
        }
        if artifact.extension().and_then(|ext| ext.to_str()) == Some("AppImage") {
            let mut file = std::fs::File::open(artifact).with_context(|| {
                format!(
                    "Failed opening AppImage `{}` for verification",
                    artifact.display()
                )
            })?;
            let mut magic = [0u8; 4];
            std::io::Read::read_exact(&mut file, &mut magic).with_context(|| {
                format!(
                    "AppImage `{}` is truncated (fewer than 4 bytes)",
                    artifact.display()
                )
            })?;
            anyhow::ensure!(
                &magic == b"\x7fELF",
                "AppImage `{}` does not start with an ELF runtime stub",
                artifact.display()
            );
            crorust_linux::appimage::verify_appimage_structure(artifact)?;
            if crorust_linux::appimage::appimage_has_embedded_signature(artifact)? {
                crorust_linux::appimage::verify_appimage_integrity(artifact)?;
            }
        }
        Ok(())
    }

    fn verify_cached_outputs(
        &self,
        env: &SessionExecutionContext,
        ctx: &PackagingContext,
    ) -> Result<()> {
        let target = env
            .build_target()
            .iter_compile_targets()
            .next()
            .context("No Linux compile target configured")?;
        let arch_dir = ctx.platform_dir.join(target.target_arch().to_string());
        let primary = if env.build_target().package_format() == PackageFormat::Appimage {
            arch_dir.join(format!("{}.AppImage", env.app_name()))
        } else {
            arch_dir.join(format!("{}.AppDir", env.app_name()))
        };
        self.verify(&primary)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_appimage_bytes() -> Vec<u8> {
        let mut bytes = crorust_linux::appimage::RUNTIME_X86_64.to_vec();
        let mut superblock = [0u8; 32];
        superblock[0..4].copy_from_slice(b"hsqs");
        superblock[28..30].copy_from_slice(&4u16.to_le_bytes());
        bytes.extend_from_slice(&superblock);
        bytes
    }

    #[test]
    fn test_incomplete_appdir_downgrades_fast_path_binary_only() {
        let tmp = tempfile::tempdir().unwrap();
        let app_name = "demo";
        let appdir = tmp.path().join(format!("{app_name}.AppDir"));

        // Missing AppDir entirely.
        assert!(!is_appdir_complete(&appdir, app_name));
        assert_eq!(
            downgrade_fast_path_if_appdir_incomplete(
                IncrementalDecision::FastPathBinaryOnly,
                &appdir,
                app_name
            ),
            IncrementalDecision::FullRebuild
        );

        // Populate a complete AppDir, then remove each required marker in turn.
        std::fs::create_dir_all(&appdir).unwrap();
        let sentinel = appdir.join(APPDIR_SENTINEL);
        let apprun = appdir.join("AppRun");
        let desktop = appdir.join(format!("{app_name}.desktop"));
        std::fs::write(&sentinel, b"ok").unwrap();
        std::fs::write(&apprun, b"#!/bin/sh\n").unwrap();
        std::fs::write(&desktop, b"[Desktop Entry]\n").unwrap();
        assert!(is_appdir_complete(&appdir, app_name));
        assert_eq!(
            downgrade_fast_path_if_appdir_incomplete(
                IncrementalDecision::FastPathBinaryOnly,
                &appdir,
                app_name
            ),
            IncrementalDecision::FastPathBinaryOnly
        );

        for (label, path) in [
            ("sentinel", &sentinel),
            ("AppRun", &apprun),
            ("desktop", &desktop),
        ] {
            let backup = path.with_extension("bak");
            std::fs::rename(path, &backup).unwrap();
            assert!(
                !is_appdir_complete(&appdir, app_name),
                "missing {label} must mark AppDir incomplete"
            );
            assert_eq!(
                downgrade_fast_path_if_appdir_incomplete(
                    IncrementalDecision::FastPathBinaryOnly,
                    &appdir,
                    app_name
                ),
                IncrementalDecision::FullRebuild,
                "missing {label} must downgrade FastPathBinaryOnly"
            );
            std::fs::rename(&backup, path).unwrap();
        }

        // Non-fast-path decisions are left untouched.
        assert_eq!(
            downgrade_fast_path_if_appdir_incomplete(
                IncrementalDecision::SkipAll,
                &tmp.path().join("missing"),
                app_name
            ),
            IncrementalDecision::SkipAll
        );
    }

    #[test]
    fn test_verify_appdir_layout_and_reject_corrupt_or_truncated_appimage() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let packager = LinuxPackager::new();

        let appdir = temp.path().join("demo.AppDir");
        std::fs::create_dir_all(&appdir)?;
        std::fs::write(appdir.join("AppRun"), b"#!/bin/sh\n")?;
        std::fs::write(appdir.join("demo.desktop"), b"[Desktop Entry]\n")?;
        std::fs::write(appdir.join("demo"), b"#!/bin/sh\n")?;
        packager.verify(&appdir)?;

        for (label, path) in [
            ("AppRun", appdir.join("AppRun")),
            ("desktop entry", appdir.join("demo.desktop")),
            ("main executable", appdir.join("demo")),
        ] {
            let backup = path.with_file_name(format!(
                "{}.bak",
                path.file_name().unwrap().to_string_lossy()
            ));
            std::fs::rename(&path, &backup)?;
            let err = packager
                .verify(&appdir)
                .expect_err("incomplete AppDir must fail verification");
            assert!(
                err.to_string().contains("AppDir"),
                "missing {label} should report an AppDir error, got: {err:#}"
            );
            std::fs::rename(&backup, &path)?;
        }

        let valid = temp.path().join("valid.AppImage");
        let bytes = synthetic_appimage_bytes();
        std::fs::write(&valid, &bytes)?;
        packager.verify(&valid)?;

        let corrupt = temp.path().join("corrupt.AppImage");
        let mut corrupted = bytes.clone();
        corrupted[crorust_linux::appimage::RUNTIME_X86_64.len()] = b'x';
        std::fs::write(&corrupt, &corrupted)?;
        let err = packager
            .verify(&corrupt)
            .expect_err("AppImage with corrupted SquashFS magic must fail verification");
        assert!(
            err.to_string().contains("hsqs") || err.to_string().contains("SquashFS"),
            "unexpected error: {err:#}"
        );

        let truncated = temp.path().join("truncated.AppImage");
        let keep = crorust_linux::appimage::RUNTIME_X86_64.len() + 4;
        std::fs::write(&truncated, &bytes[..keep])?;
        assert!(
            packager.verify(&truncated).is_err(),
            "truncated AppImage must fail verification"
        );
        Ok(())
    }

    #[test]
    fn test_verify_cached_outputs_rejects_tampered_cached_appimage() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let env = crate::packaging::tests::test_session_env(
            temp.path(),
            TargetPlatform::Linux,
            PackageFormat::Appimage,
            "demo",
            false,
        );
        let ctx = PackagingContext::from_env(&env, Vec::new(), Vec::new());
        let arch_dir = ctx.platform_dir.join("arm64");
        std::fs::create_dir_all(&arch_dir)?;
        let artifact = arch_dir.join("demo.AppImage");
        let bytes = synthetic_appimage_bytes();
        std::fs::write(&artifact, &bytes)?;

        let packager = LinuxPackager::new();
        packager.verify_cached_outputs(&env, &ctx)?;

        let mut tampered = bytes;
        tampered[crorust_linux::appimage::RUNTIME_X86_64.len()] = b'x';
        std::fs::write(&artifact, &tampered)?;
        let err = packager
            .verify_cached_outputs(&env, &ctx)
            .expect_err("tampered cached AppImage must be rejected on the skipped-build path");
        assert!(
            err.to_string().contains("hsqs") || err.to_string().contains("SquashFS"),
            "unexpected error: {err:#}"
        );
        Ok(())
    }

    #[test]
    fn test_linux_packager_verify_checks_embedded_openpgp_signature() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let packager = LinuxPackager::new();
        let signed = temp.path().join("signed.AppImage");
        let bytes = synthetic_appimage_bytes();
        std::fs::write(&signed, &bytes)?;
        crorust_linux::appimage::openpgp::sign_appimage_in_place(
            &signed,
            &crorust_common::IdentityKeypair::test_ecdsa_p256_identity(),
        )?;
        packager.verify(&signed)?;

        // Tamper 1 byte in the SquashFS payload (keeping the `hsqs` superblock magic intact)
        let mut tampered = std::fs::read(&signed)?;
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        std::fs::write(&signed, &tampered)?;
        let err = packager
            .verify(&signed)
            .expect_err("tampered signed AppImage must fail LinuxPackager::verify");
        assert!(
            err.to_string().contains("left16") || err.to_string().contains("signature"),
            "unexpected error: {err:#}"
        );
        Ok(())
    }
}
