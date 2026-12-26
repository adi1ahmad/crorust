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
use crorust_apple::{
    assemble_darwin_package_with_options, DarwinPackageOptions, DarwinPackageSpec,
};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Apple's public RFC 3161 timestamp authority. The request is intentionally sent over plain
/// HTTP: RFC 3161 timestamping security rests on the TSA's signed CMS token (whose signature is
/// verified offline), not on TLS transport confidentiality. TLS here would only protect the
/// request/response in transit. Chain-of-trust checks (TSA root pinning, `id-kp-timeStamping`
/// EKU, and `genTime` enforcement) are deferred to `v0.0.4`; `v0.0.3` validates the response
/// structure, digest, nonce, and embedded CMS signature self-consistency.
const APPLE_TSA_URL: &str = "http://timestamp.apple.com/ts01";
type BoxedTsaTransport = Box<dyn FnMut(&[u8]) -> Result<Vec<u8>>>;

fn build_apple_tsa_transport(
    is_development: bool,
    offline: bool,
) -> Result<Option<BoxedTsaTransport>> {
    if is_development || offline {
        return Ok(None);
    }
    let client = crate::core::services::BuildServices::shared_http_client()?;
    Ok(Some(Box::new(move |req_der: &[u8]| -> Result<Vec<u8>> {
        let resp = crate::apple_notary::retry::send_with_retry(
            crate::apple_notary::retry::RetryPolicy::default(),
            "Apple RFC 3161 TSA request",
            || {
                client
                    .post(APPLE_TSA_URL)
                    .timeout(Duration::from_secs(30))
                    .header("Content-Type", "application/timestamp-query")
                    .body(req_der.to_vec())
                    .send()
            },
        )?;
        anyhow::ensure!(
            resp.status().is_success(),
            "Apple TSA `{APPLE_TSA_URL}` returned HTTP {}",
            resp.status()
        );
        let bytes = crate::download::http::read_response_bytes_limited(
            resp,
            1024 * 1024,
            "Apple RFC 3161 TSA",
        )?;
        Ok(bytes)
    })))
}

pub(crate) fn resolved_macos_bundle_name_from_config<'a>(
    config: &'a crate::config::ManifestConfig,
    app_name: &'a str,
) -> &'a str {
    config
        .macos_platform_config()
        .info
        .bundle_name
        .as_deref()
        .unwrap_or(app_name)
}

pub(crate) fn resolved_ios_bundle_name_from_config<'a>(
    config: &'a crate::config::ManifestConfig,
    app_name: &'a str,
) -> &'a str {
    config
        .ios_platform_config()
        .info
        .bundle_name
        .as_deref()
        .unwrap_or(app_name)
}

fn resolved_macos_bundle_name(env: &SessionExecutionContext) -> &str {
    resolved_macos_bundle_name_from_config(env.manifest_config(), env.app_name())
}

fn resolved_ios_bundle_name(env: &SessionExecutionContext) -> &str {
    resolved_ios_bundle_name_from_config(env.manifest_config(), env.app_name())
}

fn resolve_source_date_epoch() -> Option<u32> {
    std::env::var("SOURCE_DATE_EPOCH")
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
}

/// Recomputes size and sealed digest for a macOS `.app` after notarization staples
/// `Contents/CodeResources` so the recorded deliverable reflects the final on-disk bundle.
fn compute_stapled_app_bundle_deliverable(
    app_dir: &Path,
    pre_staple_desc: &crorust_common::PackageOutputDescriptor,
    required: bool,
    signing_summary: String,
) -> Result<Deliverable> {
    use sha2::{Digest, Sha256};

    let mut total_size = 0u64;
    for entry in walkdir::WalkDir::new(app_dir).follow_links(false) {
        let entry = entry.with_context(|| {
            format!(
                "Failed walking stapled macOS bundle directory `{}`",
                app_dir.display()
            )
        })?;
        if entry.file_type().is_file() {
            total_size += entry
                .metadata()
                .with_context(|| {
                    format!("Failed reading metadata for `{}`", entry.path().display())
                })?
                .len();
        }
    }

    let ticket_path = app_dir.join("Contents").join("CodeResources");
    let sha256 = if ticket_path.is_file() {
        let (ticket_digest, ticket_len) = crorust_common::hash_file_streaming(&ticket_path)
            .with_context(|| {
                format!(
                    "Failed hashing stapled notarization ticket `{}`",
                    ticket_path.display()
                )
            })?;
        let mut hasher = Sha256::new();
        hasher.update(pre_staple_desc.sha256.as_bytes());
        hasher.update(b":Contents/CodeResources:");
        hasher.update(ticket_len.to_le_bytes());
        hasher.update(ticket_digest.as_bytes());
        Some(hex::encode(hasher.finalize()))
    } else if pre_staple_desc.sha256.is_empty() {
        None
    } else {
        Some(pre_staple_desc.sha256.clone())
    };

    Ok(Deliverable {
        path: app_dir.to_path_buf(),
        kind: DeliverableKind::AppBundle,
        sha256,
        size_bytes: total_size,
        required,
        format: Some(PackageFormat::Appbundle),
        signing_summary: Some(signing_summary),
    })
}

#[derive(Default)]
pub struct MacosPackager;

impl MacosPackager {
    pub fn new() -> Self {
        Self
    }
}

impl PlatformPackager for MacosPackager {
    fn name(&self) -> &'static str {
        "macOS AppBundle / DMG"
    }

    fn target_platform(&self) -> TargetPlatform {
        TargetPlatform::Macos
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
            .context("No Apple compile target configured")?;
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

        let bundle_name = resolved_macos_bundle_name(env);
        let app_out = arch_dir.join(format!("{bundle_name}.app"));
        let prev_stamp = PackagingStamp::load(&stamp_path);
        let current_stamp = PackagingStamp::compute_incremental(
            &ctx.config_bytes,
            env.app_icon_path(),
            &[],
            &bins,
            None,
            prev_stamp.as_ref(),
        )?;
        let mut decision = current_stamp.evaluate(prev_stamp.as_ref(), &app_out);
        if decision == IncrementalDecision::SkipAll
            && env.build_target().package_format() == PackageFormat::Dmg
            && !arch_dir.join(format!("{}.dmg", env.app_name())).is_file()
        {
            decision = IncrementalDecision::FullRebuild;
        }
        Ok((decision, current_stamp))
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
        let archs = env.build_target().target_architectures();
        anyhow::ensure!(
            archs.len() == 1,
            "Multiple {} architectures ({:?}) were requested, but universal fat Mach-O assembly is not yet implemented. \
             Pass `-a arm64` or `-a x64` to select a single architecture explicitly.",
            env.build_target().target_platform(),
            archs
        );
        let target = env
            .build_target()
            .iter_compile_targets()
            .next()
            .context("No Apple compile target configured")?;
        let arch_dir = ctx.platform_dir.join(target.target_arch().to_string());
        std::fs::create_dir_all(&arch_dir)?;
        let stamp_path = arch_dir.join(PackagingStamp::file_name_for_format(
            env.build_target().package_format(),
        ));

        let owned_signing;
        let signing = match request {
            Some(req) => req.signing,
            None => {
                owned_signing = SigningMaterial::from_build_target(env.build_target());
                &owned_signing
            }
        };

        let is_development = env.build_target().optimization_profile() == TargetOpt::Debug;
        let api_key_opt = signing
            .apple_api_key_path
            .as_deref()
            .or_else(|| env.build_target().apple_api_key());
        if api_key_opt.is_some() {
            anyhow::ensure!(
                signing.identity.is_some(),
                "Apple notarization requires a valid Developer ID signing certificate (--apple-api-key cannot be used with ad-hoc signing)."
            );
            anyhow::ensure!(
                !is_development,
                "Apple notarization requires a release build (Hardened Runtime + Developer ID), not a debug/development build."
            );
            anyhow::ensure!(
                !env.is_offline(),
                "Apple notarization requires network access and cannot run in offline mode (--offline / toolchain.offline)."
            );
        }

        let bundle_name = resolved_macos_bundle_name(env);
        let format = env.build_target().package_format();
        let app_required = format == PackageFormat::Appbundle;
        let app_signing_summary = if signing.identity.is_some() {
            if is_development {
                "debug-custom".to_string()
            } else if api_key_opt.is_some() {
                "release+notarized".to_string()
            } else {
                "release".to_string()
            }
        } else {
            "adhoc".to_string()
        };
        let dmg_signing_summary = if signing.identity.is_some() {
            if is_development {
                "debug-custom".to_string()
            } else if api_key_opt.is_some() {
                "release+notarized".to_string()
            } else {
                "release".to_string()
            }
        } else {
            "unsigned".to_string()
        };
        let mut report = PackagingReport::new();

        let app_out = if decision != IncrementalDecision::SkipAll {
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

            let mut tsa_transport = if signing.identity.is_some() {
                build_apple_tsa_transport(is_development, env.is_offline())?
            } else {
                None
            };

            let entitlements = env
                .manifest_config()
                .macos_platform_config()
                .entitlements
                .as_ref()
                .and_then(|e| e.to_plist_value());

            let icon_cache_dir = env.icon_cache_dir();
            let metadata = env.manifest_config().macos_platform_config().info.clone();
            let frameworks: Vec<&Path> = cdylib.as_deref().into_iter().collect();
            let spec = DarwinPackageSpec {
                bundle_name,
                executable_binary: &main,
                metadata,
                icon_path: env.app_icon_path(),
                frameworks: &frameworks,
                provisioning_profile: None,
                output_dir: &arch_dir,
                signing_identity: signing.identity.as_ref(),
            };
            let opts = DarwinPackageOptions {
                development_signing: Some(is_development),
                icon_cache_dir: Some(&icon_cache_dir),
                provisioning_profile_bytes: None,
                extra_resources: &[],
                entitlements,
                incremental_reuse: decision == IncrementalDecision::FastPathBinaryOnly,
            };
            let mut forward = tsa_transport.as_mut().map(|cb| move |req: &[u8]| cb(req));
            let desc = assemble_darwin_package_with_options(
                &spec,
                &opts,
                forward
                    .as_mut()
                    .map(|f| f as &mut dyn FnMut(&[u8]) -> Result<Vec<u8>>),
            )?;
            let app_dir = desc.path.clone();

            if format == PackageFormat::Dmg {
                let out = arch_dir.join(format!("{}.dmg", env.app_name()));
                let dmg_opts = crorust_apple::DmgOptions {
                    hfs_timestamp: resolve_source_date_epoch(),
                    ..Default::default()
                };
                crorust_apple::create_disk_image_with_options(
                    &app_dir,
                    &out,
                    env.app_name(),
                    &dmg_opts,
                )?;
                if let Some(signer) = signing.identity.as_ref() {
                    let bundle_id = env
                        .manifest_config()
                        .macos_platform_config()
                        .info
                        .bundle_identifier
                        .as_deref()
                        .unwrap_or("com.crorust.app");
                    match tsa_transport.as_mut() {
                        Some(cb) => {
                            let mut forward = |req: &[u8]| cb(req);
                            crorust_apple::sign_disk_image_with_tsa(
                                &out,
                                signer,
                                bundle_id,
                                is_development,
                                Some(&mut forward),
                            )?;
                        }
                        None => {
                            crorust_apple::sign_disk_image_with_tsa(
                                &out,
                                signer,
                                bundle_id,
                                is_development,
                                None,
                            )?;
                        }
                    }
                }
                if let Some(api_key) = api_key_opt {
                    crate::apple_notary::notarize_and_staple_macos_artifacts(
                        api_key,
                        &out,
                        Some(&app_dir),
                        env.is_offline(),
                    )?;
                }
            } else if let Some(api_key) = api_key_opt {
                crate::apple_notary::notarize_and_staple_macos_artifacts(
                    api_key,
                    &app_dir,
                    None,
                    env.is_offline(),
                )?;
            }

            if api_key_opt.is_some() {
                report.push_deliverable(compute_stapled_app_bundle_deliverable(
                    &app_dir,
                    &desc,
                    app_required,
                    app_signing_summary,
                )?);
                report.extend_warnings(desc.warnings.iter().cloned());
            } else {
                report.push_descriptor(
                    &desc,
                    DeliverableKind::AppBundle,
                    app_required,
                    Some(PackageFormat::Appbundle),
                    Some(app_signing_summary),
                );
            }

            stamp.save(&stamp_path)?;
            app_dir
        } else {
            let app_dir = arch_dir.join(format!("{bundle_name}.app"));
            report.push_deliverable(
                Deliverable::try_from_path(
                    app_dir.clone(),
                    DeliverableKind::AppBundle,
                    app_required,
                )?
                .with_format(PackageFormat::Appbundle)
                .with_signing_summary(app_signing_summary),
            );
            app_dir
        };

        let mut output = PackagingOutput::single(app_out).with_report(report);
        if format == PackageFormat::Dmg {
            let dmg_path = arch_dir.join(format!("{}.dmg", env.app_name()));
            output = output
                .with_deliverable(
                    Deliverable::try_from_path(
                        dmg_path.clone(),
                        DeliverableKind::DiskImage,
                        true,
                    )?
                    .with_format(PackageFormat::Dmg)
                    .with_signing_summary(dmg_signing_summary),
                )
                .with_auxiliary(dmg_path);
        }
        Ok(output)
    }

    fn verify(&self, artifact: &Path) -> Result<()> {
        anyhow::ensure!(
            artifact.exists(),
            "macOS artifact was not created: {}",
            artifact.display()
        );
        match artifact.extension().and_then(|ext| ext.to_str()) {
            Some("app") => {
                let report = crorust_apple::verify_bundle(
                    artifact,
                    &crorust_common::crypto::trust::TrustPolicy::IntegrityOnly,
                )?;
                anyhow::ensure!(
                    report.verified_integrity,
                    "macOS bundle integrity verification failed for {}",
                    artifact.display()
                );
                Ok(())
            }
            Some("dmg") => crorust_apple::dmg::verify_dmg_archive(artifact),
            other => anyhow::bail!(
                "Unsupported macOS artifact extension {:?} for `{}`",
                other,
                artifact.display()
            ),
        }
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
            .context("No Apple compile target configured")?;
        let arch_dir = ctx.platform_dir.join(target.target_arch().to_string());
        let bundle_name = resolved_macos_bundle_name(env);
        let mut output = PackagingOutput::single(arch_dir.join(format!("{bundle_name}.app")));
        if env.build_target().package_format() == PackageFormat::Dmg {
            output = output.with_auxiliary(arch_dir.join(format!("{}.dmg", env.app_name())));
        }
        self.verify_output(&output)
    }
}

#[derive(Default)]
pub struct IosPackager;

impl IosPackager {
    pub fn new() -> Self {
        Self
    }
}

impl PlatformPackager for IosPackager {
    fn name(&self) -> &'static str {
        "iOS AppBundle / IPA"
    }

    fn target_platform(&self) -> TargetPlatform {
        TargetPlatform::Ios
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
            .context("No Apple compile target configured")?;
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
        let bundle_name = resolved_ios_bundle_name(env);
        let app_out = arch_dir.join(format!("{bundle_name}.app"));
        let prev_stamp = PackagingStamp::load(&stamp_path);
        let pkg_root = env.cargo_session().package_root_path();
        let asset_roots: Vec<PathBuf> = env
            .manifest_config()
            .ios_platform_config()
            .assets_car
            .iter()
            .map(|p| if p.is_absolute() { p.clone() } else { pkg_root.join(p) })
            .collect();
        let current_stamp = PackagingStamp::compute_incremental(
            &ctx.config_bytes,
            env.app_icon_path(),
            &asset_roots,
            &bins,
            None,
            prev_stamp.as_ref(),
        )?;
        let mut decision = current_stamp.evaluate(prev_stamp.as_ref(), &app_out);
        if decision == IncrementalDecision::SkipAll
            && env.build_target().package_format() == PackageFormat::Ipa
            && !arch_dir.join(format!("{}.ipa", env.app_name())).is_file()
        {
            decision = IncrementalDecision::FullRebuild;
        }
        Ok((decision, current_stamp))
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
        let archs = env.build_target().target_architectures();
        anyhow::ensure!(
            archs.len() == 1,
            "Multiple {} architectures ({:?}) were requested, but universal fat Mach-O assembly is not yet implemented. \
             Pass `-a arm64` or `-a x64` to select a single architecture explicitly.",
            env.build_target().target_platform(),
            archs
        );
        let target = env
            .build_target()
            .iter_compile_targets()
            .next()
            .context("No Apple compile target configured")?;
        let arch_dir = ctx.platform_dir.join(target.target_arch().to_string());
        std::fs::create_dir_all(&arch_dir)?;
        let stamp_path = arch_dir.join(PackagingStamp::file_name_for_format(
            env.build_target().package_format(),
        ));

        let owned_signing;
        let signing = match request {
            Some(req) => req.signing,
            None => {
                owned_signing = SigningMaterial::from_build_target(env.build_target());
                &owned_signing
            }
        };

        let bundle_name = resolved_ios_bundle_name(env);
        let format = env.build_target().package_format();
        let app_required = format == PackageFormat::Appbundle;
        let is_development = env.build_target().optimization_profile() == TargetOpt::Debug;
        let ios_signing_summary = if signing.identity.is_some() {
            if is_development {
                "debug-custom".to_string()
            } else {
                "release".to_string()
            }
        } else {
            "adhoc".to_string()
        };
        let mut report = PackagingReport::new();

        let app_out = if decision != IncrementalDecision::SkipAll {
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

            let mut tsa_transport = if signing.identity.is_some() {
                build_apple_tsa_transport(is_development, env.is_offline())?
            } else {
                None
            };

            let entitlements = env
                .manifest_config()
                .ios_platform_config()
                .entitlements
                .as_ref()
                .and_then(|e| e.to_plist_value());

            let icon_cache_dir = env.icon_cache_dir();
            let metadata = env.manifest_config().ios_platform_config().info.clone();
            let pkg_root = env.cargo_session().package_root_path();
            let resolved_assets_car = env
                .manifest_config()
                .ios_platform_config()
                .assets_car
                .as_ref()
                .map(|p| {
                    if p.is_absolute() {
                        p.clone()
                    } else {
                        pkg_root.join(p)
                    }
                });
            let extra_resources: Vec<(&Path, &Path)> = resolved_assets_car
                .as_deref()
                .into_iter()
                .map(|p| (p, Path::new("Assets.car")))
                .collect();
            let frameworks: Vec<&Path> = cdylib.as_deref().into_iter().collect();

            let spec = DarwinPackageSpec {
                bundle_name,
                executable_binary: &main,
                metadata,
                icon_path: env.app_icon_path(),
                frameworks: &frameworks,
                provisioning_profile: None,
                output_dir: &arch_dir,
                signing_identity: signing.identity.as_ref(),
            };
            let opts = DarwinPackageOptions {
                development_signing: Some(is_development),
                icon_cache_dir: Some(&icon_cache_dir),
                provisioning_profile_bytes: signing.provisioning_profile.as_deref(),
                extra_resources: &extra_resources,
                entitlements,
                incremental_reuse: decision == IncrementalDecision::FastPathBinaryOnly,
            };
            let mut forward = tsa_transport.as_mut().map(|cb| move |req: &[u8]| cb(req));
            let desc = assemble_darwin_package_with_options(
                &spec,
                &opts,
                forward
                    .as_mut()
                    .map(|f| f as &mut dyn FnMut(&[u8]) -> Result<Vec<u8>>),
            )?;
            let app_dir = desc.path.clone();
            report.push_descriptor(
                &desc,
                DeliverableKind::AppBundle,
                app_required,
                Some(PackageFormat::Appbundle),
                Some(ios_signing_summary.clone()),
            );

            if format == PackageFormat::Ipa {
                let out = arch_dir.join(format!("{}.ipa", env.app_name()));
                crorust_apple::create_ipa(&app_dir, &out, bundle_name)?;
            }

            stamp.save(&stamp_path)?;
            app_dir
        } else {
            let app_dir = arch_dir.join(format!("{bundle_name}.app"));
            report.push_deliverable(
                Deliverable::try_from_path(
                    app_dir.clone(),
                    DeliverableKind::AppBundle,
                    app_required,
                )?
                .with_format(PackageFormat::Appbundle)
                .with_signing_summary(ios_signing_summary.clone()),
            );
            app_dir
        };

        let mut output = PackagingOutput::single(app_out).with_report(report);
        if format == PackageFormat::Ipa {
            let ipa_path = arch_dir.join(format!("{}.ipa", env.app_name()));
            output = output
                .with_deliverable(
                    Deliverable::try_from_path(
                        ipa_path.clone(),
                        DeliverableKind::PrimaryPackage,
                        true,
                    )?
                    .with_format(PackageFormat::Ipa)
                    .with_signing_summary(ios_signing_summary),
                )
                .with_auxiliary(ipa_path);
        }
        Ok(output)
    }

    fn verify(&self, artifact: &Path) -> Result<()> {
        anyhow::ensure!(
            artifact.exists(),
            "iOS artifact was not created: {}",
            artifact.display()
        );
        match artifact.extension().and_then(|ext| ext.to_str()) {
            Some("app") => {
                let report = crorust_apple::verify_bundle(
                    artifact,
                    &crorust_common::crypto::trust::TrustPolicy::IntegrityOnly,
                )?;
                anyhow::ensure!(
                    report.verified_integrity,
                    "iOS bundle integrity verification failed for {}",
                    artifact.display()
                );
                Ok(())
            }
            Some("ipa") => {
                let report = crorust_apple::ipa::verify_ipa_authenticity(
                    artifact,
                    &crorust_common::crypto::trust::TrustPolicy::IntegrityOnly,
                )?;
                anyhow::ensure!(
                    report.verified_integrity,
                    "iOS IPA integrity verification failed for {}",
                    artifact.display()
                );
                Ok(())
            }
            other => anyhow::bail!(
                "Unsupported iOS artifact extension {:?} for `{}`",
                other,
                artifact.display()
            ),
        }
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
            .context("No Apple compile target configured")?;
        let arch_dir = ctx.platform_dir.join(target.target_arch().to_string());
        let bundle_name = resolved_ios_bundle_name(env);
        let mut output = PackagingOutput::single(arch_dir.join(format!("{bundle_name}.app")));
        if env.build_target().package_format() == PackageFormat::Ipa {
            output = output.with_auxiliary(arch_dir.join(format!("{}.ipa", env.app_name())));
        }
        self.verify_output(&output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::prelude::*;
    use crorust_apple::{
        create_disk_image, sign_disk_image_with_tsa, AppleBundleContainer, DarwinPropertyList,
    };
    use crorust_common::IdentityKeypair;
    use std::io::Read;

    fn minimal_macho_executable() -> Vec<u8> {
        const GZIPPED_MACHO_B64: &str =
            "H4sICEk302oAA3Rlc3RfbWFjaG9feDg2AO2Zz0sCQRTH3+yuJv1cqENRhy1C6qRCB+lU5JKSVESCBDFZriiogSlZ\
            Jy8F3Tp2tP6SoKBj/0KXjuGpS0Q1szO26w+kWxTvA4+ZNzvzfe/N7mVnHt9ePvoAiAoACrNBZk+scwYGcCaYRZlR\
            urm8au6YWxvQAekc6oDrhAnX2TaT213WG20LpO+RpsphSstWtexMa9czVKE34vI1t64GNbdLaaV4nCumaa6YOeyi\
            F5R6Yd3xlR51UmplaaaUKljd88uOCr0ll6+61g8A7Ln1nP2Px9bXzEisqWUInSo4Prh8Aq3vZQagFuyR9zdMh8/j\
            NY4zCxuinzRECJYfbLYtUaD3nvRiWIS0v7tA5agUyOf2A+mTfFo+n5R5xOMRLZEIRa5v6veLC43XWTZmvxKt37Y5\
            Vh+fZ6it+n45L8iC+Fg7L31e109IRC+eH8x33g3d7t7ZezoFYm+bEryV+6Xx+GEQFpC58L5q10hA/1lYBEEQBEEQ\
            BEEQBEH+IGOyJadbQKo60Qf7fJcEgJ9j8POEq8anTfPcCpaH9XNlZcj7K9kiCIIgCIIgCPIvIRQ8oBRSuSJM00KW\
            WlXroFK2aNZKpa0S+FWoe123u3X5Q8JHRohz3+6zfXG7Ke5Gqa1Ju2hyvgCRA/R0eCAAAA==";
        let clean_b64 = GZIPPED_MACHO_B64.replace([' ', '\n'], "");
        let gzipped = BASE64_STANDARD
            .decode(clean_b64)
            .expect("test Mach-O fixture must be valid base64");
        let mut gz = flate2::read::GzDecoder::new(&gzipped[..]);
        let mut decompressed = Vec::new();
        gz.read_to_end(&mut decompressed)
            .expect("test Mach-O fixture must decompress");
        decompressed
    }

    fn build_signed_macos_app(temp_dir: &Path) -> Result<PathBuf> {
        let exe_path = temp_dir.join("verify_app");
        std::fs::write(&exe_path, minimal_macho_executable())?;

        let info = DarwinPropertyList::new_macos_app(
            "com.example.verifyapp",
            "VerifyApp",
            "verify_app",
            "1.0.0",
        );
        let mut bundle = AppleBundleContainer::new(temp_dir, info)?;
        bundle.stage_executable_binary(&exe_path)?;
        bundle.finalize_bundle(Some(IdentityKeypair::debug_identity().clone()))?;
        Ok(bundle.bundle_appdir().to_path_buf())
    }

    #[test]
    fn test_apple_bundle_signature_binds_info_plist_and_code_resources() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let app_dir = build_signed_macos_app(temp.path())?;

        // Positive: signed Mach-O plus special slots -1 (Info.plist) and -3 (CodeResources).
        let report = crorust_apple::verify_bundle(
            &app_dir,
            &crorust_common::crypto::trust::TrustPolicy::IntegrityOnly,
        )?;
        assert!(report.verified_integrity);

        let plist_path = app_dir.join("Contents").join("Info.plist");
        let plist_original = std::fs::read_to_string(&plist_path)?;
        let tampered_plist =
            plist_original.replace("com.example.verifyapp", "com.example.verifyapx");
        assert_ne!(plist_original, tampered_plist);
        std::fs::write(&plist_path, &tampered_plist)?;
        let err = crorust_apple::verify_bundle(
            &app_dir,
            &crorust_common::crypto::trust::TrustPolicy::IntegrityOnly,
        )
        .expect_err("tampered Info.plist must fail bundle verification");
        assert!(
            err.to_string().contains("Info.plist"),
            "unexpected error: {err:#}"
        );

        // Restore Info.plist, then tamper CodeResources: slot -3 must reject it.
        std::fs::write(&plist_path, &plist_original)?;
        let code_resources_path = app_dir
            .join("Contents")
            .join("_CodeSignature")
            .join("CodeResources");
        let mut code_resources = std::fs::read(&code_resources_path)?;
        code_resources.extend_from_slice(b"\n");
        std::fs::write(&code_resources_path, &code_resources)?;
        let err = crorust_apple::verify_bundle(
            &app_dir,
            &crorust_common::crypto::trust::TrustPolicy::IntegrityOnly,
        )
        .expect_err("tampered CodeResources must fail bundle verification");
        assert!(
            err.to_string().contains("CodeResources"),
            "unexpected error: {err:#}"
        );
        Ok(())
    }

    #[test]
    fn test_verify_dmg_dispatch_accepts_signed_and_rejects_tamper_or_truncation() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let app_dir = temp.path().join("DmgPayload");
        std::fs::create_dir_all(app_dir.join("Contents").join("MacOS"))?;
        std::fs::write(app_dir.join("Contents").join("MacOS").join("Demo"), b"demo")?;

        let dmg_path = temp.path().join("Demo.dmg");
        create_disk_image(&app_dir, &dmg_path, "Demo")?;
        let signer = IdentityKeypair::debug_identity().clone();
        sign_disk_image_with_tsa(&dmg_path, &signer, "com.example.demo", true, None)?;

        let packager = MacosPackager::new();
        packager.verify(&dmg_path)?;

        // Flip a payload byte (keeping the file size and koly trailer intact): the
        // CodeDirectory code slot must detect the modification.
        let original = std::fs::read(&dmg_path)?;
        let mut tampered = original.clone();
        tampered[0] ^= 0xFF;
        std::fs::write(&dmg_path, &tampered)?;
        let err = packager
            .verify(&dmg_path)
            .expect_err("tampered DMG payload must fail verification");
        assert!(
            err.to_string().contains("SHA-256 hash mismatch")
                || err.to_string().contains("CS_CodeDirectory"),
            "unexpected error: {err:#}"
        );

        // Truncate the trailing koly trailer: its magic is no longer at EOF - 512.
        let mut truncated = original.clone();
        truncated.truncate(truncated.len() - 1);
        std::fs::write(&dmg_path, &truncated)?;
        let err = packager
            .verify(&dmg_path)
            .expect_err("truncated DMG must fail verification");
        assert!(
            err.to_string().contains("koly")
                || err.to_string().contains("trailer")
                || err.to_string().contains("DMG"),
            "unexpected error: {err:#}"
        );
        Ok(())
    }

    #[test]
    fn test_macos_verify_output_checks_app_primary_and_dmg_auxiliary() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let app_dir = build_signed_macos_app(temp.path())?;
        let dmg_path = temp.path().join("VerifyApp.dmg");
        create_disk_image(&app_dir, &dmg_path, "VerifyApp")?;
        let signer = IdentityKeypair::debug_identity().clone();
        sign_disk_image_with_tsa(&dmg_path, &signer, "com.example.verifyapp", true, None)?;

        let packager = MacosPackager::new();
        let output = PackagingOutput::single(app_dir).with_auxiliary(dmg_path.clone());
        packager.verify_output(&output)?;

        // Corrupt only the auxiliary DMG; verify_output must still reject the output.
        let mut bytes = std::fs::read(&dmg_path)?;
        bytes[0] ^= 0xFF;
        std::fs::write(&dmg_path, &bytes)?;
        let err = packager
            .verify_output(&output)
            .expect_err("corrupt DMG auxiliary must fail verify_output");
        assert!(
            err.to_string().contains("DMG") || err.to_string().contains("SHA-256"),
            "unexpected error: {err:#}"
        );
        Ok(())
    }

    #[test]
    fn test_ios_verify_output_checks_app_primary_and_ipa_auxiliary() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let exe_path = temp.path().join("verify_ios");
        std::fs::write(&exe_path, minimal_macho_executable())?;
        let info = DarwinPropertyList::new_ios_app(
            "com.example.verifyios",
            "VerifyIos",
            "verify_ios",
            "1.0.0",
        );
        let mut bundle = AppleBundleContainer::new(temp.path(), info)?;
        bundle.stage_executable_binary(&exe_path)?;
        bundle.finalize_bundle(Some(IdentityKeypair::debug_identity().clone()))?;
        let app_dir = bundle.bundle_appdir().to_path_buf();
        let ipa_path = temp.path().join("VerifyIos.ipa");
        crorust_apple::create_ipa(&app_dir, &ipa_path, "VerifyIos")?;

        let packager = IosPackager::new();
        let output = PackagingOutput::single(app_dir).with_auxiliary(ipa_path.clone());
        packager.verify_output(&output)?;

        // Corrupt only the auxiliary IPA; verify_output must still reject the output.
        std::fs::write(&ipa_path, b"corrupt-ipa-bytes")?;
        let err = packager
            .verify_output(&output)
            .expect_err("corrupt IPA auxiliary must fail verify_output");
        assert!(
            err.to_string().contains("IPA") || err.to_string().contains("ZIP"),
            "unexpected error: {err:#}"
        );
        Ok(())
    }

    #[test]
    fn test_ios_ipa_dispatch_requires_payload_app_info_plist() -> Result<()> {
        use std::io::Write;

        let temp = tempfile::tempdir()?;
        let packager = IosPackager::new();

        let exe_path = temp.path().join("demo");
        std::fs::write(&exe_path, minimal_macho_executable())?;
        let info = DarwinPropertyList::new_ios_app("com.example.demo", "Demo", "demo", "1.0.0");
        let mut bundle = AppleBundleContainer::new(temp.path(), info)?;
        bundle.stage_executable_binary(&exe_path)?;
        bundle.finalize_bundle(Some(IdentityKeypair::debug_identity().clone()))?;
        let valid_ipa = temp.path().join("valid.ipa");
        crorust_apple::create_ipa(bundle.bundle_appdir(), &valid_ipa, "Demo")?;
        packager.verify(&valid_ipa)?;

        let missing_plist_ipa = temp.path().join("missing.ipa");
        {
            let file = std::fs::File::create(&missing_plist_ipa)?;
            let mut writer = zip::ZipWriter::new(file);
            let opts = zip::write::SimpleFileOptions::default();
            writer.start_file("Payload/Demo.app/Other.txt", opts)?;
            writer.write_all(b"not a plist")?;
            writer.finish()?;
        }
        let err = packager
            .verify(&missing_plist_ipa)
            .expect_err("IPA without Payload/*.app/Info.plist must fail verification");
        assert!(
            err.to_string().contains("Info.plist"),
            "unexpected error: {err:#}"
        );

        let corrupt_ipa = temp.path().join("corrupt.ipa");
        std::fs::write(&corrupt_ipa, b"not a zip archive")?;
        assert!(packager.verify(&corrupt_ipa).is_err());
        Ok(())
    }

    #[test]
    fn test_apple08_ios_ipa_uses_custom_bundle_name_and_skip_all_metadata() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let mut env = crate::packaging::tests::test_session_env(
            temp.path(),
            TargetPlatform::Ios,
            PackageFormat::Ipa,
            "my_ios_app",
            false,
        );
        env.project.config.ios.info.bundle_name = Some("CustomIosBundle".to_string());
        env.project.config.ios.info.bundle_identifier =
            Some("com.example.customios".to_string());
        env.project.config.ios.info.requires_ios = Some(true);

        let exe_path = temp.path().join("my_ios_app");
        std::fs::write(&exe_path, minimal_macho_executable())?;

        let target = env.build_target().iter_compile_targets().next().unwrap();
        let mut compiled = std::collections::BTreeMap::new();
        compiled.insert(
            target,
            crate::packaging::CompiledArtifacts {
                binary: Some(exe_path),
                cdylib: None,
            },
        );
        let signing = SigningMaterial::default();
        let platform_dir = env.target_platform_dir();
        let request = PackagingRequest {
            compiled,
            output_dir: &platform_dir,
            signing: &signing,
        };
        let ctx = PackagingContext::from_env(&env, Vec::new(), Vec::new());

        let packager = IosPackager::new();
        let fresh = packager.package_with_request(
            &env,
            &ctx,
            IncrementalDecision::FullRebuild,
            PackagingStamp::default(),
            Some(&request),
        )?;

        let ipa_path = platform_dir.join("arm64").join("my_ios_app.ipa");
        assert!(ipa_path.is_file(), "IPA must be created");

        // Verify the IPA contains Payload/CustomIosBundle.app/Info.plist (not my_ios_app.app).
        let mut zip = zip::ZipArchive::new(std::fs::File::open(&ipa_path)?)?;
        assert!(
            zip.by_name("Payload/CustomIosBundle.app/Info.plist").is_ok(),
            "IPA must stage Payload/<bundle_name>.app/Info.plist"
        );

        let check_report = |report: &PackagingReport, label: &str| {
            let app_d = report
                .deliverables
                .iter()
                .find(|d| d.kind == DeliverableKind::AppBundle)
                .unwrap_or_else(|| panic!("{label}: missing AppBundle deliverable"));
            assert!(app_d.path.ends_with("CustomIosBundle.app"));
            assert!(!app_d.required, "{label}: intermediate .app must be required=false for IPA");
            assert_eq!(app_d.format, Some(PackageFormat::Appbundle));
            assert_eq!(app_d.signing_summary.as_deref(), Some("adhoc"));

            let ipa_d = report
                .deliverables
                .iter()
                .find(|d| d.kind == DeliverableKind::PrimaryPackage)
                .unwrap_or_else(|| panic!("{label}: missing IPA PrimaryPackage deliverable"));
            assert_eq!(ipa_d.path, ipa_path);
            assert!(ipa_d.required);
            assert_eq!(ipa_d.format, Some(PackageFormat::Ipa));
            assert_eq!(ipa_d.signing_summary.as_deref(), Some("adhoc"));
            assert!(ipa_d.sha256.is_some());
            assert!(ipa_d.size_bytes > 0);
        };

        check_report(&fresh.report, "fresh");

        // Verify SkipAll produces identical deliverable metadata without touching the build.
        let cached = packager.package_with_request(
            &env,
            &ctx,
            IncrementalDecision::SkipAll,
            PackagingStamp::default(),
            Some(&request),
        )?;
        check_report(&cached.report, "SkipAll");
        Ok(())
    }
}
