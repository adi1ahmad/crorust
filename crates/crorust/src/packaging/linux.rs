use super::{
    Deliverable, DeliverableKind, PackagingContext, PackagingOutput, PackagingReport,
    PackagingRequest, PlatformPackager,
};
use crate::cargo::CompilationCrateKind;
use crate::core::env::SessionExecutionContext;
use crate::core::plan::SigningMaterial;
use crate::core::target::{PackageFormat, TargetPlatform};
use crate::packaging_cache::{IncrementalDecision, PackagingStamp};
use anyhow::{Context, Result};
use crorust_linux::{
    assemble_linux_package_with_options, AppImageOptions, LinuxPackageOptions, LinuxPackageSpec,
};
use std::path::{Path, PathBuf};

/// Marker written next to `<app>.AppDir` (`arch_dir/.<app>.appdir.complete`) so incremental
/// builds can trust the directory layout without leaking a sentinel file into SquashFS.
fn appdir_sentinel_path(arch_dir: &Path, app_name: &str) -> PathBuf {
    arch_dir.join(format!(".{app_name}.appdir.complete"))
}

fn is_appdir_complete(arch_dir: &Path, appdir: &Path, app_name: &str) -> bool {
    appdir_sentinel_path(arch_dir, app_name).is_file()
        && appdir.join("AppRun").exists()
        && appdir.join(format!("{app_name}.desktop")).is_file()
}

/// A `FastPathBinaryOnly` decision — or a `SkipAll` decision for `PackageFormat::Appdir` —
/// is only valid when the existing `.AppDir` still has its complete layout (AppRun, desktop
/// entry, and sibling completion sentinel). Otherwise fall back to a full rebuild so deleted
/// or partially populated AppDirs are recreated.
fn downgrade_if_appdir_incomplete(
    decision: IncrementalDecision,
    format: PackageFormat,
    arch_dir: &Path,
    appdir: &Path,
    app_name: &str,
) -> IncrementalDecision {
    let requires_complete_appdir = decision == IncrementalDecision::FastPathBinaryOnly
        || (decision == IncrementalDecision::SkipAll && format == PackageFormat::Appdir);
    if requires_complete_appdir && !is_appdir_complete(arch_dir, appdir, app_name) {
        IncrementalDecision::FullRebuild
    } else {
        decision
    }
}

struct ResolvedArchInputs {
    main: PathBuf,
    shared_lib_paths: Vec<PathBuf>,
    lib_warnings: Vec<crorust_common::BuildWarning>,
}

#[derive(Default)]
pub struct LinuxPackager;

pub(crate) fn is_host_provided_desktop_soname(soname: &str) -> bool {
    const EXACT: &[&str] = &[
        "libc.so.6",
        "libm.so.6",
        "libdl.so.2",
        "libpthread.so.0",
        "librt.so.1",
        "libgcc_s.so.1",
        "libstdc++.so.6",
        "libresolv.so.2",
        "libutil.so.1",
        "libexpat.so.1",
        "libfontconfig.so.1",
        "libfreetype.so.6",
        "libz.so.1",
        "libdbus-1.so.3",
        "libasound.so.2",
        "libudev.so.1",
        "libdrm.so.2",
        "libgbm.so.1",
        "libGL.so.1",
        "libEGL.so.1",
        "libGLX.so.0",
        "libOpenGL.so.0",
        "libGLdispatch.so.0",
        "libvulkan.so.1",
        "libxkbcommon.so.0",
        "libxkbcommon-x11.so.0",
        "libX11.so.6",
        "libX11-xcb.so.1",
        "libXcursor.so.1",
        "libXext.so.6",
        "libXfixes.so.3",
        "libXi.so.6",
        "libXinerama.so.1",
        "libXrandr.so.2",
        "libXrender.so.1",
        "libxcb.so.1",
        "libwayland-client.so.0",
        "libwayland-cursor.so.0",
        "libwayland-egl.so.1",
    ];
    EXACT.contains(&soname)
        || soname.starts_with("ld-linux")
        || soname.starts_with("ld-musl-")
        || soname.starts_with("libc.musl-")
        || soname.starts_with("linux-vdso")
        || soname.starts_with("libgtk-3.so.")
        || soname.starts_with("libgdk-3.so.")
        || soname.starts_with("libglib-2.0.so.")
        || soname.starts_with("libgobject-2.0.so.")
        || soname.starts_with("libgio-2.0.so.")
        || soname.starts_with("libpulse.so.")
        || soname.starts_with("libpipewire-0.3.so.")
}

impl LinuxPackager {
    pub fn new() -> Self {
        Self
    }

    fn resolve_shared_libs(
        main: &Path,
        cdylib: Option<&Path>,
    ) -> (Vec<PathBuf>, Vec<super::BuildWarning>) {
        let mut search_dirs: Vec<PathBuf> = [
            main.parent().map(|p| p.to_path_buf()),
            main.parent().map(|p| p.join("deps")),
        ]
        .into_iter()
        .flatten()
        .collect();
        if let Some(lib_parent) = cdylib.and_then(Path::parent) {
            for candidate in [lib_parent.to_path_buf(), lib_parent.join("deps")] {
                if !search_dirs.contains(&candidate) {
                    search_dirs.push(candidate);
                }
            }
        }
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
            "ld-musl-x86_64.so.1",
            "ld-musl-aarch64.so.1",
            "libc.musl-x86_64.so.1",
            "libc.musl-aarch64.so.1",
            "linux-vdso.so.1",
        ]
        .into_iter()
        .map(std::ffi::OsString::from)
        .collect();

        let mut shared_lib_paths: Vec<PathBuf> = Vec::new();
        let mut unresolved_non_system: std::collections::BTreeSet<String> =
            std::collections::BTreeSet::new();
        if let Some(lib) = cdylib {
            shared_lib_paths.push(lib.to_path_buf());
        }
        let mut trace_targets = vec![main];
        if let Some(lib) = cdylib {
            trace_targets.push(lib);
        }
        for elf_path in trace_targets {
            match crorust_common::elf_resolver::trace_available_dynamic_dependencies(
                elf_path,
                &search_refs,
                &system_libs,
            ) {
                Ok(resolved) => {
                    shared_lib_paths.extend(resolved.resolved_paths);
                    for soname in resolved.unresolved_sonames {
                        if !is_host_provided_desktop_soname(&soname) {
                            unresolved_non_system.insert(soname);
                        }
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        "Failed to trace ELF dynamic dependencies for {}: {err:#}",
                        elf_path.display()
                    );
                }
            }
        }
        shared_lib_paths.sort();
        shared_lib_paths.dedup();
        let warnings = unresolved_non_system
            .into_iter()
            .map(|soname| super::BuildWarning {
                code: "LINUX_UNRESOLVED_SHARED_LIB".to_string(),
                message: format!(
                    "Shared library `{soname}` was not found in target build directories and is not in the AppImage base-desktop allowlist"
                ),
                remediation: Some(format!(
                    "Ensure `{soname}` is available on target Linux systems or place it in the build output/deps directory."
                )),
            })
            .collect();
        (shared_lib_paths, warnings)
    }

    fn arch_paths(
        env: &SessionExecutionContext,
        ctx: &PackagingContext,
        target: crate::core::target::TargetCompilationUnit,
    ) -> (PathBuf, PathBuf, PathBuf) {
        let arch_dir = ctx.platform_dir.join(target.target_arch().to_string());
        let stamp_path = arch_dir.join(PackagingStamp::file_name_for_format(
            env.build_target().package_format(),
        ));
        let out_path = if env.build_target().package_format() == PackageFormat::Appimage {
            arch_dir.join(format!("{}.AppImage", env.app_name()))
        } else {
            arch_dir.join(format!("{}.AppDir", env.app_name()))
        };
        (arch_dir, stamp_path, out_path)
    }

    fn compute_arch_incremental(
        env: &SessionExecutionContext,
        ctx: &PackagingContext,
        target: crate::core::target::TargetCompilationUnit,
        request: Option<&PackagingRequest<'_>>,
    ) -> Result<(IncrementalDecision, PackagingStamp, PathBuf, ResolvedArchInputs)> {
        let (arch_dir, stamp_path, _) = Self::arch_paths(env, ctx, target);

        let main = match request
            .and_then(|req| req.compiled.get(&target))
            .and_then(|c| c.binary.as_ref())
        {
            Some(p) => p.clone(),
            None => env.resolve_cargo_artifact(&ctx.cargo_dir, target, CompilationCrateKind::Bin)?,
        };
        let cdylib = if ctx.has_cdylib && target.supports_cdylib() {
            match request
                .and_then(|req| req.compiled.get(&target))
                .and_then(|c| c.cdylib.as_ref())
            {
                Some(p) => Some(p.clone()),
                None => match env.resolve_cargo_artifact(
                    &ctx.cargo_dir,
                    target,
                    CompilationCrateKind::Cdylib,
                ) {
                    Ok(p) => Some(p),
                    Err(err) => {
                        tracing::warn!(
                            "Failed resolving Linux Cdylib artifact during incremental check: {err:#}"
                        );
                        None
                    }
                },
            }
        } else {
            None
        };
        let (shared_lib_paths, lib_warnings) = Self::resolve_shared_libs(&main, cdylib.as_deref());
        let mut bins = vec![main.clone()];
        bins.extend(shared_lib_paths.iter().cloned());

        let format = env.build_target().package_format();
        let out_artifact = if format == PackageFormat::Appimage {
            arch_dir.join(format!("{}.AppImage", env.app_name()))
        } else {
            arch_dir
                .join(format!("{}.AppDir", env.app_name()))
                .join(env.app_name())
        };

        let prev_stamp = PackagingStamp::load(&stamp_path);
        let project_assets = env.project_root_dir().join("assets");
        let asset_dirs: Vec<PathBuf> = if project_assets.is_dir() {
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
        let decision =
            downgrade_if_appdir_incomplete(decision, format, &arch_dir, &appdir, env.app_name());
        Ok((
            decision,
            current_stamp,
            stamp_path,
            ResolvedArchInputs {
                main,
                shared_lib_paths,
                lib_warnings,
            },
        ))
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
        let targets: Vec<_> = env.build_target().iter_compile_targets().collect();
        anyhow::ensure!(!targets.is_empty(), "No Linux compile target configured");

        if targets.len() == 1 {
            let (decision, stamp, _, _) =
                Self::compute_arch_incremental(env, ctx, targets[0], None)?;
            return Ok((decision, stamp));
        }

        let mut all_skip = true;
        let mut first_stamp = None;
        for target in targets {
            let (decision, stamp, _, _) = Self::compute_arch_incremental(env, ctx, target, None)?;
            if first_stamp.is_none() {
                first_stamp = Some(stamp);
            }
            if decision != IncrementalDecision::SkipAll {
                all_skip = false;
            }
        }
        let overall_decision = if all_skip {
            IncrementalDecision::SkipAll
        } else {
            IncrementalDecision::FullRebuild
        };
        Ok((overall_decision, first_stamp.unwrap()))
    }

    fn package(
        &self,
        env: &SessionExecutionContext,
        ctx: &PackagingContext,
        decision: IncrementalDecision,
        stamp: PackagingStamp,
    ) -> Result<PackagingOutput> {
        self.package_with_request(env, ctx, decision, stamp, None)
    }

    fn package_with_request(
        &self,
        env: &SessionExecutionContext,
        ctx: &PackagingContext,
        decision: IncrementalDecision,
        stamp: PackagingStamp,
        request: Option<&PackagingRequest<'_>>,
    ) -> Result<PackagingOutput> {
        let targets: Vec<_> = env.build_target().iter_compile_targets().collect();
        anyhow::ensure!(!targets.is_empty(), "No Linux compile target configured");
        let single_target = targets.len() == 1;

        let owned_signing;
        let signing = match request {
            Some(req) => req.signing,
            None => {
                owned_signing = SigningMaterial::from_build_target(env.build_target());
                &owned_signing
            }
        };

        let signing_timestamp = std::env::var("SOURCE_DATE_EPOCH")
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok());
        let preserve_squashfs = std::env::var_os("CRORUST_PRESERVE_SQUASHFS").is_some();
        let format = env.build_target().package_format();
        let appdir_only = format == PackageFormat::Appdir;
        let signing_summary = if format == PackageFormat::Appimage && signing.identity.is_some() {
            crate::core::plan::SigningPolicy::from_build_target(env.build_target()).mode
        } else {
            "unsigned".to_string()
        };

        let mut primary_artifact: Option<PathBuf> = None;
        let mut auxiliary_artifacts: Vec<PathBuf> = Vec::new();
        let mut report = PackagingReport::new();
        let mut pending_stamps = Vec::new();

        for (idx, target) in targets.into_iter().enumerate() {
            let (arch_dir, stamp_path, out_path) = Self::arch_paths(env, ctx, target);
            let (arch_decision, arch_stamp, resolved_inputs) =
                if single_target || decision == IncrementalDecision::SkipAll {
                    (decision, stamp.clone(), None)
                } else {
                    let (d, s, _, inputs) =
                        Self::compute_arch_incremental(env, ctx, target, request)?;
                    (d, s, Some(inputs))
                };
            std::fs::create_dir_all(&arch_dir)?;

            let is_primary = idx == 0;
            let kind = DeliverableKind::PrimaryPackage;

            let artifact = if arch_decision == IncrementalDecision::SkipAll {
                report.push_deliverable(
                    Deliverable::try_from_path(out_path.clone(), kind, true)?
                        .with_format(format)
                        .with_signing_summary(signing_summary.clone()),
                );
                out_path
            } else {
                let ResolvedArchInputs {
                    main,
                    shared_lib_paths,
                    lib_warnings,
                } = match resolved_inputs {
                    Some(inputs) => inputs,
                    None => {
                        let main = match request
                            .and_then(|req| req.compiled.get(&target))
                            .and_then(|c| c.binary.as_ref())
                        {
                            Some(p) => p.clone(),
                            None => env.resolve_cargo_artifact(
                                &ctx.cargo_dir,
                                target,
                                CompilationCrateKind::Bin,
                            )?,
                        };
                        let cdylib = if ctx.has_cdylib && target.supports_cdylib() {
                            match request
                                .and_then(|req| req.compiled.get(&target))
                                .and_then(|c| c.cdylib.as_ref())
                            {
                                Some(p) => Some(p.clone()),
                                None => Some(env.resolve_cargo_artifact(
                                    &ctx.cargo_dir,
                                    target,
                                    CompilationCrateKind::Cdylib,
                                )?),
                            }
                        } else {
                            None
                        };
                        let (shared_lib_paths, lib_warnings) =
                            Self::resolve_shared_libs(&main, cdylib.as_deref());
                        ResolvedArchInputs {
                            main,
                            shared_lib_paths,
                            lib_warnings,
                        }
                    }
                };
                report.extend_warnings(lib_warnings);
                let shared_lib_refs: Vec<&Path> =
                    shared_lib_paths.iter().map(PathBuf::as_path).collect();
                let project_assets = env.project_root_dir().join("assets");
                let assets_dir = project_assets.is_dir().then_some(project_assets.as_path());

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
                let appimage_opts = AppImageOptions::new(backend, compression)
                    .with_preserve_squashfs(preserve_squashfs)
                    .with_signing_timestamp(signing_timestamp);
                let arch_str = target.target_arch().to_string();

                let spec = LinuxPackageSpec::new(
                    env.app_name(),
                    &arch_str,
                    &main,
                    &out_path,
                )
                .with_icon_path(env.app_icon_path())
                .with_shared_libraries(&shared_lib_refs)
                .with_options(Some(appimage_opts))
                .with_signing_identity(signing.identity.as_ref());
                let opts = LinuxPackageOptions::new()
                    .with_assets_dir(assets_dir)
                    .with_appdir_root(Some(&arch_dir))
                    .with_fast_path_binary_only(
                        arch_decision == IncrementalDecision::FastPathBinaryOnly,
                    )
                    .with_appdir_only(appdir_only)
                    .with_preserve_squashfs(preserve_squashfs)
                    .with_signing_timestamp(signing_timestamp);

                let desc = assemble_linux_package_with_options(&spec, &opts)?;

                let sentinel = appdir_sentinel_path(&arch_dir, env.app_name());
                std::fs::write(&sentinel, b"ok").with_context(|| {
                    format!(
                        "Failed writing Linux AppDir completion sentinel at `{}`",
                        sentinel.display()
                    )
                })?;

                pending_stamps.push((stamp_path, arch_stamp));
                report.push_descriptor(
                    &desc,
                    kind,
                    true,
                    Some(format),
                    Some(signing_summary.clone()),
                );
                desc.path
            };

            if is_primary {
                primary_artifact = Some(artifact);
            } else {
                auxiliary_artifacts.push(artifact);
            }
        }

        let mut output = PackagingOutput::single(primary_artifact.unwrap()).with_report(report);
        for aux in auxiliary_artifacts {
            output = output.with_auxiliary(aux);
        }
        for (path, s) in pending_stamps {
            output = output.with_pending_stamp(path, s);
        }
        Ok(output)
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
            if crorust_linux::appimage::appimage_has_embedded_signature(artifact)? {
                let report = crorust_linux::verify_appimage_authenticity(
                    artifact,
                    &crorust_common::crypto::trust::TrustPolicy::IntegrityOnly,
                )?;
                anyhow::ensure!(
                    report.verified_integrity,
                    "AppImage authenticity verification failed for {}",
                    artifact.display()
                );
            } else {
                crorust_linux::appimage::verify_appimage_structure(artifact)?;
            }
        }
        Ok(())
    }

    fn verify_cached_outputs(
        &self,
        env: &SessionExecutionContext,
        ctx: &PackagingContext,
    ) -> Result<()> {
        let targets: Vec<_> = env.build_target().iter_compile_targets().collect();
        anyhow::ensure!(!targets.is_empty(), "No Linux compile target configured");
        for target in targets {
            let arch_dir = ctx.platform_dir.join(target.target_arch().to_string());
            let artifact = if env.build_target().package_format() == PackageFormat::Appimage {
                arch_dir.join(format!("{}.AppImage", env.app_name()))
            } else {
                arch_dir.join(format!("{}.AppDir", env.app_name()))
            };
            self.verify(&artifact)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_appimage_bytes() -> Vec<u8> {
        let mut bytes = crorust_linux::appimage::RUNTIME_X86_64.to_vec();
        let mut superblock = [0u8; 96];
        superblock[0..4].copy_from_slice(b"hsqs");
        superblock[12..16].copy_from_slice(&131_072u32.to_le_bytes());
        superblock[28..30].copy_from_slice(&4u16.to_le_bytes());
        bytes.extend_from_slice(&superblock);
        bytes
    }

    #[test]
    fn test_incomplete_appdir_downgrades_fast_path_binary_only() {
        let tmp = tempfile::tempdir().unwrap();
        let app_name = "demo";
        let arch_dir = tmp.path();
        let appdir = arch_dir.join(format!("{app_name}.AppDir"));

        // Missing AppDir entirely.
        assert!(!is_appdir_complete(arch_dir, &appdir, app_name));
        assert_eq!(
            downgrade_if_appdir_incomplete(
                IncrementalDecision::FastPathBinaryOnly,
                PackageFormat::Appimage,
                arch_dir,
                &appdir,
                app_name
            ),
            IncrementalDecision::FullRebuild
        );
        assert_eq!(
            downgrade_if_appdir_incomplete(
                IncrementalDecision::SkipAll,
                PackageFormat::Appdir,
                arch_dir,
                &appdir,
                app_name
            ),
            IncrementalDecision::FullRebuild
        );

        // Populate a complete AppDir with sibling sentinel outside AppDir.
        std::fs::create_dir_all(&appdir).unwrap();
        let sentinel = appdir_sentinel_path(arch_dir, app_name);
        let apprun = appdir.join("AppRun");
        let desktop = appdir.join(format!("{app_name}.desktop"));
        std::fs::write(&sentinel, b"ok").unwrap();
        std::fs::write(&apprun, b"#!/bin/sh\n").unwrap();
        std::fs::write(&desktop, b"[Desktop Entry]\n").unwrap();
        assert!(is_appdir_complete(arch_dir, &appdir, app_name));
        assert_eq!(
            downgrade_if_appdir_incomplete(
                IncrementalDecision::FastPathBinaryOnly,
                PackageFormat::Appimage,
                arch_dir,
                &appdir,
                app_name
            ),
            IncrementalDecision::FastPathBinaryOnly
        );
        assert_eq!(
            downgrade_if_appdir_incomplete(
                IncrementalDecision::SkipAll,
                PackageFormat::Appdir,
                arch_dir,
                &appdir,
                app_name
            ),
            IncrementalDecision::SkipAll
        );

        for (label, path) in [
            ("sentinel", &sentinel),
            ("AppRun", &apprun),
            ("desktop", &desktop),
        ] {
            let backup = path.with_extension("bak");
            std::fs::rename(path, &backup).unwrap();
            assert!(
                !is_appdir_complete(arch_dir, &appdir, app_name),
                "missing {label} must mark AppDir incomplete"
            );
            assert_eq!(
                downgrade_if_appdir_incomplete(
                    IncrementalDecision::FastPathBinaryOnly,
                    PackageFormat::Appimage,
                    arch_dir,
                    &appdir,
                    app_name
                ),
                IncrementalDecision::FullRebuild,
                "missing {label} must downgrade FastPathBinaryOnly"
            );
            assert_eq!(
                downgrade_if_appdir_incomplete(
                    IncrementalDecision::SkipAll,
                    PackageFormat::Appdir,
                    arch_dir,
                    &appdir,
                    app_name
                ),
                IncrementalDecision::FullRebuild,
                "missing {label} must downgrade Appdir SkipAll"
            );
            std::fs::rename(&backup, path).unwrap();
        }

        // AppImage SkipAll only depends on the .AppImage output and is left untouched.
        assert_eq!(
            downgrade_if_appdir_incomplete(
                IncrementalDecision::SkipAll,
                PackageFormat::Appimage,
                arch_dir,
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

    #[test]
    fn test_qual03_host_provided_desktop_soname_allowlist() {
        assert!(is_host_provided_desktop_soname("libwayland-client.so.0"));
        assert!(is_host_provided_desktop_soname("libX11.so.6"));
        assert!(!is_host_provided_desktop_soname("libcustom_missing.so.1"));
    }
}
