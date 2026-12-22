use super::{PackagingContext, PackagingOutput, PlatformPackager};
use crate::cargo::CompilationCrateKind;
use crate::core::env::SessionExecutionContext;
use crate::core::target::{PackageFormat, TargetOpt, TargetPlatform};
use crate::packaging_cache::{IncrementalDecision, PackagingStamp};
use anyhow::{Context, Result};
use crorust_apple::AppleBundleContainer;
use sha2::{Digest, Sha256};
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
    let client = crate::download::http::create_http_client_with_timeout(Duration::from_secs(30))?;
    Ok(Some(Box::new(move |req_der: &[u8]| -> Result<Vec<u8>> {
        let resp = crate::apple_notary::retry::send_with_retry(
            crate::apple_notary::retry::RetryPolicy::default(),
            "Apple RFC 3161 TSA request",
            || {
                client
                    .post(APPLE_TSA_URL)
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
        let bytes = resp
            .bytes()
            .with_context(|| format!("Failed reading Apple TSA response from `{APPLE_TSA_URL}`"))?;
        Ok(bytes.to_vec())
    })))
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

        let app_out = arch_dir.join(format!("{}.app", env.app_name()));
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

        let is_development = env.build_target().optimization_profile() == TargetOpt::Debug;
        if env.build_target().apple_api_key().is_some() {
            anyhow::ensure!(
                env.build_target().target_signer().is_some(),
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

        let main = env.resolve_cargo_artifact(&ctx.cargo_dir, target, CompilationCrateKind::Bin)?;
        let cdylib = if ctx.has_cdylib {
            let lib =
                env.resolve_cargo_artifact(&ctx.cargo_dir, target, CompilationCrateKind::Cdylib)?;
            Some(lib)
        } else {
            None
        };

        let app_out = if decision != IncrementalDecision::SkipAll {
            let mut app = if decision == IncrementalDecision::FastPathBinaryOnly {
                let mut app = AppleBundleContainer::open_or_new(
                    &arch_dir,
                    env.manifest_config().macos_platform_config().info.clone(),
                )?;
                if env.app_icon_path().is_some() {
                    app.register_existing_icon();
                }
                app
            } else {
                let mut app = AppleBundleContainer::new(
                    &arch_dir,
                    env.manifest_config().macos_platform_config().info.clone(),
                )?;
                app.set_icon_cache_dir(env.icon_cache_dir());
                if let Some(icon) = env.app_icon_path() {
                    app.attach_application_icon(icon)?;
                }
                app
            };

            app.set_development_signing(is_development);
            app.stage_executable_binary(&main)?;

            if let Some(lib) = cdylib {
                app.stage_library(&lib)?;
            }

            let mut tsa_transport = if env.build_target().target_signer().is_some() {
                build_apple_tsa_transport(is_development, env.is_offline())?
            } else {
                None
            };
            match tsa_transport.as_mut() {
                Some(cb) => {
                    let mut forward = |req: &[u8]| cb(req);
                    app.finalize_bundle_with_tsa(
                        env.build_target().target_signer().cloned(),
                        Some(&mut forward),
                    )?;
                }
                None => {
                    app.finalize_bundle_with_tsa(
                        env.build_target().target_signer().cloned(),
                        None,
                    )?;
                }
            }
            if env.build_target().package_format() == PackageFormat::Dmg {
                let out = arch_dir.join(format!("{}.dmg", env.app_name()));
                crorust_apple::create_disk_image(app.bundle_appdir(), &out, env.app_name())?;
                if let Some(signer) = env.build_target().target_signer() {
                    match tsa_transport.as_mut() {
                        Some(cb) => {
                            let mut forward = |req: &[u8]| cb(req);
                            app.sign_dmg_archive_with_tsa(&out, signer, Some(&mut forward))?;
                        }
                        None => {
                            app.sign_dmg_archive_with_tsa(&out, signer, None)?;
                        }
                    }
                }
                if let Some(api_key) = env.build_target().apple_api_key() {
                    crate::apple_notary::notarize_and_staple_macos_artifacts(
                        api_key,
                        &out,
                        Some(app.bundle_appdir()),
                        env.is_offline(),
                    )?;
                }
            } else if let Some(api_key) = env.build_target().apple_api_key() {
                crate::apple_notary::notarize_and_staple_macos_artifacts(
                    api_key,
                    app.bundle_appdir(),
                    None,
                    env.is_offline(),
                )?;
            }

            stamp.save(&stamp_path)?;
            app.bundle_appdir().to_path_buf()
        } else {
            // Find existing .app directory in arch_dir or fallback to app_name.app
            arch_dir
                .read_dir()
                .ok()
                .and_then(|mut entries| {
                    entries.find_map(|e| {
                        let p = e.ok()?.path();
                        if p.extension().and_then(|ext| ext.to_str()) == Some("app") {
                            Some(p)
                        } else {
                            None
                        }
                    })
                })
                .unwrap_or_else(|| arch_dir.join(format!("{}.app", env.app_name())))
        };

        let mut output = PackagingOutput::single(app_out);
        if env.build_target().package_format() == PackageFormat::Dmg {
            output = output.with_auxiliary(arch_dir.join(format!("{}.dmg", env.app_name())));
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
            Some("app") => verify_apple_bundle_signature(artifact, true),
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
        let mut output = PackagingOutput::single(arch_dir.join(format!("{}.app", env.app_name())));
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
        let app_out = arch_dir.join(format!("{}.app", env.app_name()));
        let prev_stamp = PackagingStamp::load(&stamp_path);
        let asset_roots: Vec<PathBuf> = env
            .manifest_config()
            .ios_platform_config()
            .assets_car
            .iter()
            .cloned()
            .collect();
        let current_stamp = PackagingStamp::compute_incremental(
            &ctx.config_bytes,
            env.app_icon_path(),
            &asset_roots,
            std::slice::from_ref(&main),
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

        let main = env.resolve_cargo_artifact(&ctx.cargo_dir, target, CompilationCrateKind::Bin)?;
        let app_out = if decision != IncrementalDecision::SkipAll {
            let mut app = if decision == IncrementalDecision::FastPathBinaryOnly {
                let mut app = AppleBundleContainer::open_or_new(
                    &arch_dir,
                    env.manifest_config().ios_platform_config().info.clone(),
                )?;
                if env.app_icon_path().is_some() {
                    app.register_existing_icon();
                }
                app
            } else {
                let mut app = AppleBundleContainer::new(
                    &arch_dir,
                    env.manifest_config().ios_platform_config().info.clone(),
                )?;
                app.set_icon_cache_dir(env.icon_cache_dir());
                if let Some(icon) = env.app_icon_path() {
                    app.attach_application_icon(icon)?;
                }
                if let Some(assets_car) = env
                    .manifest_config()
                    .ios_platform_config()
                    .assets_car
                    .as_ref()
                {
                    app.install_resource_file(assets_car, "Assets.car".as_ref())?;
                }
                app
            };

            let is_development = env.build_target().optimization_profile() == TargetOpt::Debug;
            app.set_development_signing(is_development);
            app.stage_executable_binary(&main)?;
            if let Some(provisioning_profile) = env.build_target().apple_provisioning_profile() {
                app.install_provisioning_profile(provisioning_profile)?;
            }
            let mut tsa_transport = if env.build_target().target_signer().is_some() {
                build_apple_tsa_transport(is_development, env.is_offline())?
            } else {
                None
            };
            match tsa_transport.as_mut() {
                Some(cb) => {
                    let mut forward = |req: &[u8]| cb(req);
                    app.finalize_bundle_with_tsa(
                        env.build_target().target_signer().cloned(),
                        Some(&mut forward),
                    )?;
                }
                None => {
                    app.finalize_bundle_with_tsa(
                        env.build_target().target_signer().cloned(),
                        None,
                    )?;
                }
            }

            if env.build_target().package_format() == PackageFormat::Ipa {
                let app_dir = app.bundle_appdir();
                let out = arch_dir.join(format!("{}.ipa", env.app_name()));
                crorust_apple::create_ipa(app_dir, &out, env.app_name())?;
            }

            stamp.save(&stamp_path)?;
            app.bundle_appdir().to_path_buf()
        } else {
            arch_dir
                .read_dir()
                .ok()
                .and_then(|mut entries| {
                    entries.find_map(|e| {
                        let p = e.ok()?.path();
                        if p.extension().and_then(|ext| ext.to_str()) == Some("app") {
                            Some(p)
                        } else {
                            None
                        }
                    })
                })
                .unwrap_or_else(|| arch_dir.join(format!("{}.app", env.app_name())))
        };

        let mut output = PackagingOutput::single(app_out);
        if env.build_target().package_format() == PackageFormat::Ipa {
            output = output.with_auxiliary(arch_dir.join(format!("{}.ipa", env.app_name())));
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
            Some("app") => verify_apple_bundle_signature(artifact, false),
            Some("ipa") => verify_ipa_archive(artifact),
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
        let mut output = PackagingOutput::single(arch_dir.join(format!("{}.app", env.app_name())));
        if env.build_target().package_format() == PackageFormat::Ipa {
            output = output.with_auxiliary(arch_dir.join(format!("{}.ipa", env.app_name())));
        }
        self.verify_output(&output)
    }
}

fn verify_apple_bundle_signature(bundle_dir: &Path, is_macos: bool) -> Result<()> {
    let plist_path = if is_macos {
        bundle_dir.join("Contents").join("Info.plist")
    } else {
        bundle_dir.join("Info.plist")
    };
    anyhow::ensure!(
        plist_path.is_file(),
        "Apple bundle is missing Info.plist: {}",
        plist_path.display()
    );
    let info = crorust_apple::DarwinPropertyList::read_from_file(&plist_path)
        .with_context(|| format!("Failed reading Info.plist at {}", plist_path.display()))?;
    let plist_bytes = std::fs::read(&plist_path).with_context(|| {
        format!(
            "Failed reading Info.plist bytes at {}",
            plist_path.display()
        )
    })?;
    let exe_name = info
        .executable_name
        .as_deref()
        .context("Info.plist is missing CFBundleExecutable")?;
    let exe_path = if is_macos {
        bundle_dir.join("Contents").join("MacOS").join(exe_name)
    } else {
        bundle_dir.join(exe_name)
    };
    anyhow::ensure!(
        exe_path.is_file(),
        "Apple bundle main executable is missing: {}",
        exe_path.display()
    );
    let bytes = std::fs::read(&exe_path)
        .with_context(|| format!("Failed reading bundle executable {}", exe_path.display()))?;
    if crorust_apple::codesign::is_macho_bytes(&bytes) {
        let code_directories = crorust_apple::codesign::verify_macho_signature(&bytes)
            .with_context(|| {
                format!(
                    "Mach-O code signature verification failed for {}",
                    exe_path.display()
                )
            })?;

        // The bundle seals Info.plist in special slot -1 and _CodeSignature/CodeResources in
        // special slot -3. When a CodeDirectory declares either slot, the corresponding file
        // must exist and hash to the recorded value; otherwise the bundle contents were
        // modified after signing.
        let plist_hash = Sha256::digest(&plist_bytes);
        let code_resources_path = if is_macos {
            bundle_dir
                .join("Contents")
                .join("_CodeSignature")
                .join("CodeResources")
        } else {
            bundle_dir.join("_CodeSignature").join("CodeResources")
        };
        let code_resources_bytes = match std::fs::read(&code_resources_path) {
            Ok(bytes) => Some(bytes),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "Failed reading CodeResources at {}",
                        code_resources_path.display()
                    )
                });
            }
        };

        for cd in &code_directories {
            if let Some(expected) = cd.special_slot(1) {
                anyhow::ensure!(
                    expected == plist_hash.as_slice(),
                    "Apple bundle Info.plist does not match CS_CodeDirectory special slot -1 \
                     ({}); contents were modified after signing",
                    plist_path.display()
                );
            }
            if let Some(expected) = cd.special_slot(3) {
                let code_resources = code_resources_bytes.as_ref().context(format!(
                    "CS_CodeDirectory declares special slot -3 but {} is missing",
                    code_resources_path.display()
                ))?;
                let actual = Sha256::digest(code_resources);
                anyhow::ensure!(
                    expected == actual.as_slice(),
                    "Apple bundle _CodeSignature/CodeResources does not match CS_CodeDirectory \
                     special slot -3 ({}); contents were modified after signing",
                    code_resources_path.display()
                );
            }
        }
    }
    Ok(())
}

/// Verifies that an `.ipa` is a readable ZIP archive containing at least one
/// `Payload/<App>.app/Info.plist` entry.
fn verify_ipa_archive(path: &Path) -> Result<()> {
    anyhow::ensure!(
        path.is_file(),
        "iOS IPA was not created: {}",
        path.display()
    );
    let file = std::fs::File::open(path)
        .with_context(|| format!("Failed opening IPA `{}`", path.display()))?;
    let mut archive = zip::ZipArchive::new(file)
        .with_context(|| format!("IPA `{}` is not a valid ZIP archive", path.display()))?;
    let mut found_info_plist = false;
    for i in 0..archive.len() {
        let entry = archive.by_index(i)?;
        let name = entry.name()?;
        let Some(rest) = name.strip_prefix("Payload/") else {
            continue;
        };
        let mut parts = rest.split('/');
        let Some(bundle_dir) = parts.next() else {
            continue;
        };
        if !bundle_dir.ends_with(".app") || bundle_dir.len() <= ".app".len() {
            continue;
        }
        if parts.next() != Some("Info.plist") || parts.next().is_some() {
            continue;
        }
        found_info_plist = true;
        break;
    }
    anyhow::ensure!(
        found_info_plist,
        "IPA `{}` is missing a Payload/*.app/Info.plist entry",
        path.display()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::prelude::*;
    use crorust_apple::{create_disk_image, sign_disk_image_with_tsa, DarwinPropertyList};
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
        verify_apple_bundle_signature(&app_dir, true)?;

        let plist_path = app_dir.join("Contents").join("Info.plist");
        let plist_original = std::fs::read_to_string(&plist_path)?;
        let tampered_plist =
            plist_original.replace("com.example.verifyapp", "com.example.verifyapx");
        assert_ne!(plist_original, tampered_plist);
        std::fs::write(&plist_path, &tampered_plist)?;
        let err = verify_apple_bundle_signature(&app_dir, true)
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
        let err = verify_apple_bundle_signature(&app_dir, true)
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

        let valid_ipa = temp.path().join("valid.ipa");
        {
            let file = std::fs::File::create(&valid_ipa)?;
            let mut writer = zip::ZipWriter::new(file);
            let opts = zip::write::SimpleFileOptions::default();
            writer.start_file("Payload/Demo.app/Info.plist", opts)?;
            writer.write_all(b"plist")?;
            writer.finish()?;
        }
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
}
