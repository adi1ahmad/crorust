use super::{Deliverable, DeliverableKind, PackagingContext, PackagingOutput, PlatformPackager};
use crate::cargo::CompilationCrateKind;
use crate::core::env::SessionExecutionContext;
use crate::core::target::{PackageFormat, TargetOpt, TargetPlatform};
use crate::packaging_cache::{IncrementalDecision, PackagingStamp};
use anyhow::{Context, Result};
use crorust_common::IdentityKeypair;
use crorust_windows::{
    assemble_windows_package_with_options, WindowsPackageContainer, WindowsPackageOptions,
    WindowsPackageSpec,
};
use std::path::Path;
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
        let mut last_err = None;
        for attempt in 1..=3 {
            match client
                .post(&url)
                .timeout(Duration::from_secs(30))
                .header("Content-Type", "application/timestamp-query")
                .body(req_der.to_vec())
                .send()
            {
                Ok(resp) if resp.status().is_success() => {
                    let bytes = resp
                        .bytes()
                        .with_context(|| format!("Failed reading TSA response from `{url}`"))?;
                    return Ok(bytes.to_vec());
                }
                Ok(resp) => {
                    last_err = Some(anyhow::anyhow!(
                        "TSA `{url}` returned HTTP {} on attempt {attempt}",
                        resp.status()
                    ));
                }
                Err(err) => {
                    last_err = Some(anyhow::Error::from(err).context(format!(
                        "HTTP POST to TSA `{url}` failed on attempt {attempt}"
                    )));
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("TSA request to `{url}` failed")))
    }))
}

#[derive(Default)]
pub struct WindowsPackager;

impl WindowsPackager {
    pub fn new() -> Self {
        Self
    }

    fn compute_arch_incremental(
        env: &SessionExecutionContext,
        ctx: &PackagingContext,
        target: crate::core::target::TargetCompilationUnit,
    ) -> Result<(IncrementalDecision, PackagingStamp, std::path::PathBuf, std::path::PathBuf)> {
        let arch_dir = ctx.platform_dir.join(target.target_arch().to_string());
        let stamp_path = arch_dir.join(PackagingStamp::file_name_for_format(
            env.build_target().package_format(),
        ));
        let out = arch_dir.join(format!(
            "{}.{}",
            env.app_name(),
            env.build_target().package_format()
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
        _decision: IncrementalDecision,
        _stamp: PackagingStamp,
    ) -> Result<PackagingOutput> {
        let targets: Vec<_> = env.build_target().iter_compile_targets().collect();
        anyhow::ensure!(!targets.is_empty(), "No active Windows compile target");

        let mut primary_artifact: Option<std::path::PathBuf> = None;
        let mut auxiliary_artifacts: Vec<std::path::PathBuf> = Vec::new();
        let mut deliverables: Vec<Deliverable> = Vec::new();

        for (idx, target) in targets.into_iter().enumerate() {
            let (decision, stamp, stamp_path, out) =
                Self::compute_arch_incremental(env, ctx, target)?;
            let arch_dir = ctx.platform_dir.join(target.target_arch().to_string());
            std::fs::create_dir_all(&arch_dir)?;

            let artifact = if decision == IncrementalDecision::SkipAll {
                out
            } else {
                let main =
                    env.resolve_cargo_artifact(&ctx.cargo_dir, target, CompilationCrateKind::Bin)?;
                let cdylib = if ctx.has_cdylib {
                    let lib = env.resolve_cargo_artifact(
                        &ctx.cargo_dir,
                        target,
                        CompilationCrateKind::Cdylib,
                    )?;
                    Some(lib)
                } else {
                    None
                };

                let mut asset_roots = Vec::new();
                let project_assets = env.cargo_session().package_root_path().join("assets");
                if project_assets.is_dir() {
                    asset_roots.push(project_assets);
                }

                match env.build_target().package_format() {
                    PackageFormat::Exe => {
                        std::fs::copy(&main, &out)?;
                        stamp.save(&stamp_path)?;
                        out
                    }
                    PackageFormat::Msix => match decision {
                        IncrementalDecision::SkipAll => out,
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
                            let mut tsa_cb = match env.build_target().windows_timestamp_url() {
                                Some(url) => Some(build_tsa_transport(url, env.is_offline())?),
                                None => None,
                            };
                            WindowsPackageContainer::repackage_binaries_with_tsa(
                                &out,
                                &binaries_slice,
                                env.build_target().target_signer().cloned(),
                                target.optimization_profile() != TargetOpt::Debug,
                                tsa_cb
                                    .as_mut()
                                    .map(|b| &mut **b as &mut dyn FnMut(&[u8]) -> Result<Vec<u8>>),
                            )?;
                            stamp.save(&stamp_path)?;
                            out
                        }
                        IncrementalDecision::FullRebuild => {
                            let mut manifest = env
                                .manifest_config()
                                .windows_platform_config()
                                .manifest
                                .clone();
                            let msix_arch = match target.target_arch() {
                                crate::core::target::TargetArch::X64 => "x64",
                                crate::core::target::TargetArch::Arm64 => "arm64",
                            };
                            if let Some(ref pinned_arch) = manifest.identity.processor_architecture
                            {
                                if !pinned_arch.eq_ignore_ascii_case(msix_arch) {
                                    anyhow::bail!(
                                        "`[windows.manifest.identity] processor_architecture = \"{pinned_arch}\"` \
                                         conflicts with target architecture `{msix_arch}`."
                                    );
                                }
                            } else {
                                manifest.identity.processor_architecture =
                                    Some(msix_arch.to_string());
                            }
                            let exe_name = format!("{}.exe", env.app_name());
                            if let Some(app_entry) = manifest.applications.application.first_mut() {
                                app_entry.executable.get_or_insert_with(|| exe_name.clone());
                            }

                            let icon_cache_dir = env.icon_cache_dir();
                            let mut streaming_files =
                                vec![(main.as_path(), format!("{}.exe", env.app_name()))];
                            if let Some(ref lib) = cdylib {
                                let lib_file_name = lib.file_name().with_context(|| {
                                    format!(
                                        "Dynamic library path `{}` is missing a filename component",
                                        lib.display()
                                    )
                                })?;
                                streaming_files
                                    .push((lib.as_path(), lib_file_name.to_string_lossy().to_string()));
                            }
                            let asset_dir_refs: Vec<&Path> =
                                asset_roots.iter().map(|p| p.as_path()).collect();

                            let debug_signer;
                            let signer_ref = match env.build_target().target_signer() {
                                Some(s) => s,
                                None => {
                                    debug_signer = IdentityKeypair::new(crorust_windows::DEBUG_PEM)?;
                                    &debug_signer
                                }
                            };

                            let mut tsa_cb = match env.build_target().windows_timestamp_url() {
                                Some(url) => Some(build_tsa_transport(url, env.is_offline())?),
                                None => None,
                            };
                            let spec = WindowsPackageSpec {
                                manifest: &manifest,
                                payload_files: &[],
                                resource_index: None,
                                signing_identity: signer_ref,
                                output_path: &out,
                            };
                            let opts = WindowsPackageOptions {
                                streaming_files: &streaming_files,
                                assets_dirs: &asset_dir_refs,
                                icon_path: env.app_icon_path(),
                                icon_cache_dir: Some(&icon_cache_dir),
                                release_mode: Some(target.optimization_profile() != TargetOpt::Debug),
                            };
                            let descriptor = assemble_windows_package_with_options(
                                &spec,
                                &opts,
                                tsa_cb
                                    .as_mut()
                                    .map(|b| &mut **b as &mut dyn FnMut(&[u8]) -> Result<Vec<u8>>),
                            )?;
                            stamp.save(&stamp_path)?;
                            descriptor.path
                        }
                    },
                    _ => {
                        anyhow::bail!(
                            "Unsupported Windows format: {}",
                            env.build_target().package_format()
                        );
                    }
                }
            };

            let is_primary = idx == 0;
            let kind = if is_primary {
                DeliverableKind::PrimaryPackage
            } else {
                DeliverableKind::Auxiliary
            };
            deliverables.push(Deliverable::from_path(artifact.clone(), kind, is_primary));
            if is_primary {
                primary_artifact = Some(artifact);
            } else {
                auxiliary_artifacts.push(artifact);
            }
        }

        let mut output = PackagingOutput::single(primary_artifact.unwrap());
        for aux in auxiliary_artifacts {
            output = output.with_auxiliary(aux);
        }
        for d in deliverables {
            output = output.with_deliverable(d);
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
