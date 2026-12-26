use super::{
    Deliverable, DeliverableKind, PackagingContext, PackagingOutput, PackagingReport,
    PackagingRequest, PlatformPackager,
};
use crate::cargo::CompilationCrateKind;
use crate::core::env::SessionExecutionContext;
use crate::core::plan::SigningMaterial;
use crate::core::target::{PackageFormat, TargetOpt, TargetPlatform};
use crate::packaging_cache::{IncrementalDecision, PackagingStamp};
use anyhow::{Context, Result};
use crorust_windows::{
    assemble_windows_package_unified, repackage_windows_binaries, UnifiedWindowsPackageSpec,
    WindowsRepackageSpec,
};
use std::path::{Path, PathBuf};
use std::time::Duration;

type BoxedTsaTransport = Box<dyn FnMut(&[u8]) -> Result<Vec<u8>>>;

fn build_tsa_transport(url: &str, offline: bool) -> Result<BoxedTsaTransport> {
    anyhow::ensure!(
        !offline,
        "Offline mode enabled: cannot contact RFC 3161 timestamp authority `{url}`"
    );
    let url = url.to_string();
    let client = crate::core::services::BuildServices::shared_http_client()?;
    Ok(Box::new(move |req_der: &[u8]| -> Result<Vec<u8>> {
        let resp = crate::apple_notary::retry::send_with_retry(
            crate::apple_notary::retry::RetryPolicy::default(),
            &format!("Windows RFC 3161 TSA request to {url}"),
            || {
                client
                    .post(&url)
                    .timeout(Duration::from_secs(30))
                    .header("Content-Type", "application/timestamp-query")
                    .body(req_der.to_vec())
                    .send()
            },
        )?;
        anyhow::ensure!(
            resp.status().is_success(),
            "TSA `{url}` returned HTTP {}",
            resp.status()
        );
        crate::download::http::read_response_bytes_limited(
            resp,
            1024 * 1024,
            "Windows RFC 3161 TSA",
        )
    }))
}

fn copy_file_atomic(src: &Path, dst: &Path) -> Result<()> {
    use std::io::Write;

    let parent = dst.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let stem = dst
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("artifact");
    let (mut tmp_file, tmp_path) =
        crorust_common::fs::create_temp_file_nofollow(parent, &format!(".{stem}.tmp-"))?;
    let mut guard = crorust_common::TempPathGuard::new(tmp_path.clone());
    let mut src_file = std::fs::File::open(src)
        .with_context(|| format!("Failed opening `{}` for atomic staging", src.display()))?;
    std::io::copy(&mut src_file, &mut tmp_file).with_context(|| {
        format!(
            "Failed copying `{}` into temporary file `{}`",
            src.display(),
            tmp_path.display()
        )
    })?;
    tmp_file.flush()?;
    drop(tmp_file);
    crorust_common::atomic_replace_file(&tmp_path, dst)?;
    guard.disarm();
    Ok(())
}

#[derive(Default)]
pub struct WindowsPackager;

impl WindowsPackager {
    pub fn new() -> Self {
        Self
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
        let out = arch_dir.join(format!(
            "{}.{}",
            env.app_name(),
            env.build_target().package_format()
        ));
        (arch_dir, stamp_path, out)
    }

    fn compute_arch_incremental(
        env: &SessionExecutionContext,
        ctx: &PackagingContext,
        target: crate::core::target::TargetCompilationUnit,
    ) -> Result<(IncrementalDecision, PackagingStamp, PathBuf, PathBuf)> {
        let (_arch_dir, stamp_path, out) = Self::arch_paths(env, ctx, target);

        let main = env.resolve_cargo_artifact(&ctx.cargo_dir, target, CompilationCrateKind::Bin)?;
        let mut bins = vec![main];
        if ctx.has_cdylib {
            if let Ok(lib) =
                env.resolve_cargo_artifact(&ctx.cargo_dir, target, CompilationCrateKind::Cdylib)
            {
                bins.push(lib);
            }
        }

        let mut asset_roots = Vec::new();
        let project_assets = env.cargo_session().package_root_path().join("assets");
        if project_assets.is_dir() {
            asset_roots.push(project_assets);
        }

        let prev_stamp = PackagingStamp::load(&stamp_path);
        let current_stamp = PackagingStamp::compute_incremental(
            &ctx.config_bytes,
            env.app_icon_path(),
            &asset_roots,
            &bins,
            None,
            prev_stamp.as_ref(),
        )?;
        let decision = current_stamp.evaluate(prev_stamp.as_ref(), &out);
        Ok((decision, current_stamp, stamp_path, out))
    }
}

impl PlatformPackager for WindowsPackager {
    fn name(&self) -> &'static str {
        "Windows MSIX / Exe"
    }

    fn target_platform(&self) -> TargetPlatform {
        TargetPlatform::Windows
    }

    fn check_incremental(
        &self,
        env: &SessionExecutionContext,
        ctx: &PackagingContext,
    ) -> Result<(IncrementalDecision, PackagingStamp)> {
        let targets: Vec<_> = env.build_target().iter_compile_targets().collect();
        anyhow::ensure!(!targets.is_empty(), "No active Windows compile target");

        if targets.len() == 1 {
            let (decision, stamp, _, _) = Self::compute_arch_incremental(env, ctx, targets[0])?;
            return Ok((decision, stamp));
        }

        let mut all_skip = true;
        let mut first_stamp = None;
        for target in targets {
            let (decision, stamp, _, _) = Self::compute_arch_incremental(env, ctx, target)?;
            if first_stamp.is_none() {
                first_stamp = Some(stamp);
            }
            if decision != IncrementalDecision::SkipAll {
                all_skip = false;
            }
        }
        let overall = if all_skip {
            IncrementalDecision::SkipAll
        } else {
            IncrementalDecision::FullRebuild
        };
        Ok((overall, first_stamp.unwrap()))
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
        anyhow::ensure!(!targets.is_empty(), "No active Windows compile target");
        let single_target = targets.len() == 1;

        let owned_signing;
        let signing = match request {
            Some(req) => req.signing,
            None => {
                owned_signing = SigningMaterial::from_build_target(env.build_target());
                &owned_signing
            }
        };

        let format = env.build_target().package_format();
        let deliverable_kind = if format == PackageFormat::Exe {
            DeliverableKind::Executable
        } else {
            DeliverableKind::PrimaryPackage
        };
        let signing_summary = if format == PackageFormat::Exe {
            "unsigned".to_string()
        } else {
            let base = crate::core::plan::SigningPolicy::from_build_target(env.build_target()).mode;
            if env.build_target().windows_timestamp_url().is_some() {
                format!("{base}+tsa")
            } else {
                base
            }
        };

        let mut primary_artifact: Option<PathBuf> = None;
        let mut auxiliary_artifacts: Vec<PathBuf> = Vec::new();
        let mut report = PackagingReport::new();

        for (idx, target) in targets.into_iter().enumerate() {
            let (arch_dir, stamp_path, out) = Self::arch_paths(env, ctx, target);
            let (arch_decision, arch_stamp) =
                if single_target || decision == IncrementalDecision::SkipAll {
                    (decision, stamp.clone())
                } else {
                    let (d, s, _, _) = Self::compute_arch_incremental(env, ctx, target)?;
                    (d, s)
                };
            std::fs::create_dir_all(&arch_dir)?;

            let is_primary = idx == 0;

            let artifact = if arch_decision == IncrementalDecision::SkipAll {
                report.push_deliverable(
                    Deliverable::try_from_path(out.clone(), deliverable_kind, true)?
                        .with_format(format)
                        .with_signing_summary(signing_summary.clone()),
                );
                out
            } else {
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
                let cdylib = if ctx.has_cdylib {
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

                let mut asset_roots = Vec::new();
                let project_assets = env.cargo_session().package_root_path().join("assets");
                if project_assets.is_dir() {
                    asset_roots.push(project_assets);
                }

                match format {
                    PackageFormat::Exe => {
                        copy_file_atomic(&main, &out)?;
                        if let Some(ref lib) = cdylib {
                            let lib_file_name = lib.file_name().with_context(|| {
                                format!(
                                    "Dynamic library path `{}` is missing a filename component",
                                    lib.display()
                                )
                            })?;
                            copy_file_atomic(lib, &arch_dir.join(lib_file_name))?;
                        }
                        arch_stamp.save(&stamp_path)?;
                        report.push_deliverable(
                            Deliverable::try_from_path(out.clone(), deliverable_kind, true)?
                                .with_format(format)
                                .with_signing_summary(signing_summary.clone()),
                        );
                        out
                    }
                    PackageFormat::Msix => {
                        let mut tsa_cb = match env.build_target().windows_timestamp_url() {
                            Some(url) => Some(build_tsa_transport(url, env.is_offline())?),
                            None => None,
                        };
                        let tsa_ref = tsa_cb
                            .as_mut()
                            .map(|b| &mut **b as &mut dyn FnMut(&[u8]) -> Result<Vec<u8>>);

                        let desc = match arch_decision {
                            IncrementalDecision::SkipAll => unreachable!(),
                            IncrementalDecision::FastPathBinaryOnly => {
                                tracing::info!("Executing fast-path binary update for Windows MSIX");
                                let mut repack_bins =
                                    vec![(&main, format!("{}.exe", env.app_name()))];
                                if let Some(ref lib) = cdylib {
                                    let lib_file_name = lib.file_name().with_context(|| {
                                        format!(
                                            "Dynamic library path `{}` is missing a filename component",
                                            lib.display()
                                        )
                                    })?;
                                    repack_bins
                                        .push((lib, lib_file_name.to_string_lossy().to_string()));
                                }
                                let binaries_slice: Vec<(&Path, String)> = repack_bins
                                    .iter()
                                    .map(|(p, s)| (p.as_path(), s.clone()))
                                    .collect();
                                let repack_spec = WindowsRepackageSpec {
                                    msix_path: &out,
                                    updated_binaries: &binaries_slice,
                                    signing_identity: signing.identity.as_ref(),
                                    compress: target.optimization_profile() != TargetOpt::Debug,
                                };
                                repackage_windows_binaries(&repack_spec, tsa_ref)?
                            }
                            IncrementalDecision::FullRebuild => {
                                let manifest = &env
                                    .manifest_config()
                                    .windows_platform_config()
                                    .manifest;
                                let msix_arch = match target.target_arch() {
                                    crate::core::target::TargetArch::X64 => "x64",
                                    crate::core::target::TargetArch::Arm64 => "arm64",
                                };
                                let exe_name = format!("{}.exe", env.app_name());
                                let icon_cache_dir = env.icon_cache_dir();
                                let mut streaming_files =
                                    vec![(main.as_path(), exe_name.clone())];
                                if let Some(ref lib) = cdylib {
                                    let lib_file_name = lib.file_name().with_context(|| {
                                        format!(
                                            "Dynamic library path `{}` is missing a filename component",
                                            lib.display()
                                        )
                                    })?;
                                    streaming_files.push((
                                        lib.as_path(),
                                        lib_file_name.to_string_lossy().to_string(),
                                    ));
                                }
                                let asset_dir_refs: Vec<&Path> =
                                    asset_roots.iter().map(|p| p.as_path()).collect();
                                let spec = UnifiedWindowsPackageSpec {
                                    manifest,
                                    payload_files: &[],
                                    streaming_files: &streaming_files,
                                    assets_dirs: &asset_dir_refs,
                                    icon_path: env.app_icon_path(),
                                    icon_cache_dir: Some(&icon_cache_dir),
                                    resource_index: None,
                                    target_arch: Some(msix_arch),
                                    default_executable: Some(&exe_name),
                                    release_mode: target.optimization_profile() != TargetOpt::Debug,
                                    signing_identity: signing.identity.as_ref(),
                                    output_path: &out,
                                };
                                assemble_windows_package_unified(&spec, tsa_ref)?
                            }
                        };
                        arch_stamp.save(&stamp_path)?;
                        report.push_descriptor(
                            &desc,
                            deliverable_kind,
                            true,
                            Some(format),
                            Some(signing_summary.clone()),
                        );
                        desc.path
                    }
                    _ => {
                        anyhow::bail!("Unsupported Windows format: {format}");
                    }
                }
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
        Ok(output)
    }

    fn verify(&self, artifact: &Path) -> Result<()> {
        anyhow::ensure!(
            artifact.exists(),
            "Windows artifact was not created: {}",
            artifact.display()
        );
        if artifact
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("msix"))
        {
            // read_p7x_from_archive parses the CMS blob and cross-checks the
            // embedded digests against the actual ZIP contents.
            crorust_windows::read_p7x_from_archive(artifact).with_context(|| {
                format!(
                    "MSIX package `{}` has a missing or invalid AppxSignature.p7x",
                    artifact.display()
                )
            })?;
        }
        Ok(())
    }

    fn verify_cached_outputs(
        &self,
        env: &SessionExecutionContext,
        ctx: &PackagingContext,
    ) -> Result<()> {
        let targets: Vec<_> = env.build_target().iter_compile_targets().collect();
        anyhow::ensure!(!targets.is_empty(), "No active Windows compile target");
        for target in targets {
            let arch_dir = ctx.platform_dir.join(target.target_arch().to_string());
            let out = arch_dir.join(format!(
                "{}.{}",
                env.app_name(),
                env.build_target().package_format()
            ));
            self.verify(&out)?;
        }
        Ok(())
    }
}
