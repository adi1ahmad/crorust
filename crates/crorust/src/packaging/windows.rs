use super::{PackagingContext, PackagingOutput, PlatformPackager};
use crate::cargo::CompilationCrateKind;
use crate::core::env::SessionExecutionContext;
use crate::core::target::{PackageFormat, TargetOpt, TargetPlatform};
use crate::packaging_cache::{IncrementalDecision, PackagingStamp};
use anyhow::{Context, Result};
use crorust_common::ArchiveEntryOptions;
use crorust_windows::{MsixDigestAlgorithm, WindowsPackageContainer};
use std::path::Path;
use std::time::Duration;

type BoxedTsaTransport = Box<dyn FnMut(&[u8]) -> Result<Vec<u8>>>;

fn build_tsa_transport(url: &str, offline: bool) -> Result<BoxedTsaTransport> {
    anyhow::ensure!(
        !offline,
        "Offline mode enabled: cannot contact RFC 3161 timestamp authority `{url}`"
    );
    let url = url.to_string();
    let client = crate::toolchain::create_http_client_with_timeout(Duration::from_secs(30))?;
    Ok(Box::new(move |req_der: &[u8]| -> Result<Vec<u8>> {
        let mut last_err = None;
        for attempt in 1..=3 {
            match client
                .post(&url)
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
        let target = env
            .build_target()
            .iter_compile_targets()
            .next()
            .context("No active Windows compile target")?;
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
            .context("No active Windows compile target")?;
        let arch_dir = ctx.platform_dir.join(target.target_arch().to_string());
        std::fs::create_dir_all(&arch_dir)?;
        let out = arch_dir.join(format!(
            "{}.{}",
            env.app_name(),
            env.build_target().package_format()
        ));
        let main = env.resolve_cargo_artifact(&ctx.cargo_dir, target, CompilationCrateKind::Bin)?;
        let cdylib = if ctx.has_cdylib {
            let lib =
                env.resolve_cargo_artifact(&ctx.cargo_dir, target, CompilationCrateKind::Cdylib)?;
            Some(lib)
        } else {
            None
        };

        let mut asset_roots = Vec::new();
        let project_assets = env.cargo_session().package_root_path().join("assets");
        if project_assets.is_dir() {
            asset_roots.push(project_assets);
        }

        let stamp_path = arch_dir.join(PackagingStamp::file_name_for_format(
            env.build_target().package_format(),
        ));

        match env.build_target().package_format() {
            PackageFormat::Exe => {
                std::fs::copy(&main, &out)?;
                stamp.save(&stamp_path)?;
            }
            PackageFormat::Msix => match decision {
                IncrementalDecision::SkipAll => {
                    tracing::debug!("Windows MSIX up to date; skipping packaging");
                }
                IncrementalDecision::FastPathBinaryOnly => {
                    tracing::info!("Executing fast-path binary update for Windows MSIX");
                    let mut repack_bins = vec![(&main, format!("{}.exe", env.app_name()))];
                    if let Some(ref lib) = cdylib {
                        let lib_file_name = lib.file_name().with_context(|| {
                            format!(
                                "Dynamic library path `{}` is missing a filename component",
                                lib.display()
                            )
                        })?;
                        repack_bins.push((lib, lib_file_name.to_string_lossy().to_string()));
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
                    manifest
                        .identity
                        .processor_architecture
                        .get_or_insert_with(|| msix_arch.to_string());
                    let exe_name = format!("{}.exe", env.app_name());
                    if let Some(app_entry) = manifest.applications.application.first_mut() {
                        app_entry.executable.get_or_insert_with(|| exe_name.clone());
                    }

                    let digest_alg = env
                        .build_target()
                        .target_signer()
                        .map(MsixDigestAlgorithm::from_signer)
                        .unwrap_or(MsixDigestAlgorithm::Sha256);
                    let mut msix = WindowsPackageContainer::new_with_algorithm(
                        out.clone(),
                        manifest,
                        target.optimization_profile() != TargetOpt::Debug,
                        digest_alg,
                    )?;
                    msix.set_icon_cache_dir(env.icon_cache_dir());
                    if let Some(icon) = env.app_icon_path() {
                        msix.embed_application_icon(icon)?;
                    }

                    for asset_dir in &asset_roots {
                        if asset_dir.is_dir() {
                            msix.add_assets_dir(asset_dir, Path::new("assets"))?;
                        }
                    }

                    msix.embed_file(
                        &main,
                        format!("{}.exe", env.app_name()).as_ref(),
                        ArchiveEntryOptions::Compressed,
                    )?;

                    if let Some(lib) = cdylib {
                        let lib_file_name = lib.file_name().with_context(|| {
                            format!(
                                "Dynamic library path `{}` is missing a filename component",
                                lib.display()
                            )
                        })?;
                        msix.embed_file(
                            &lib,
                            Path::new(lib_file_name),
                            ArchiveEntryOptions::Compressed,
                        )?;
                    }

                    let mut tsa_cb = match env.build_target().windows_timestamp_url() {
                        Some(url) => Some(build_tsa_transport(url, env.is_offline())?),
                        None => None,
                    };
                    msix.finalize_package_with_tsa(
                        env.build_target().target_signer().cloned(),
                        tsa_cb
                            .as_mut()
                            .map(|b| &mut **b as &mut dyn FnMut(&[u8]) -> Result<Vec<u8>>),
                    )?;
                    stamp.save(&stamp_path)?;
                }
            },
            _ => {
                anyhow::bail!(
                    "Unsupported Windows format: {}",
                    env.build_target().package_format()
                );
            }
        }

        Ok(PackagingOutput::single(out))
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
        let target = env
            .build_target()
            .iter_compile_targets()
            .next()
            .context("No active Windows compile target")?;
        let arch_dir = ctx.platform_dir.join(target.target_arch().to_string());
        let out = arch_dir.join(format!(
            "{}.{}",
            env.app_name(),
            env.build_target().package_format()
        ));
        self.verify(&out)
    }
}
