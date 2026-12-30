pub(crate) mod assemble;
mod bytecode;
mod native_libs;
mod stamp;

#[cfg_attr(not(feature = "unstable-internals"), allow(unused_imports))]
pub use assemble::resolve_apk_default_theme;
pub(crate) use stamp::compute_android_bytecode_stamp;

use super::{
    Deliverable, DeliverableKind, PackagingContext, PackagingOutput, PackagingReport,
    PackagingRequest, PlatformPackager,
};
use crate::core::env::SessionExecutionContext;
use crate::core::plan::SigningMaterial;
use crate::core::target::TargetPlatform;
use crate::packaging_cache::{IncrementalDecision, PackagingStamp};
use anyhow::{ensure, Context, Result};
use crorust_android::AndroidPackageContainer;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

#[derive(Default)]
pub struct AndroidPackager;

impl AndroidPackager {
    pub fn new() -> Self {
        Self
    }
}

impl PlatformPackager for AndroidPackager {
    fn name(&self) -> &'static str {
        "Android APK / AAB"
    }

    fn target_platform(&self) -> TargetPlatform {
        TargetPlatform::Android
    }

    fn check_incremental(
        &self,
        env: &SessionExecutionContext,
        ctx: &PackagingContext,
    ) -> Result<(IncrementalDecision, PackagingStamp)> {
        let out = ctx.platform_dir.join(format!(
            "{}.{}",
            env.app_name(),
            env.build_target().package_format()
        ));
        let stamp_path = ctx.platform_dir.join(PackagingStamp::file_name_for_format(
            env.build_target().package_format(),
        ));

        let asset_roots: Vec<PathBuf> = env
            .manifest_config()
            .android_platform_config()
            .assets
            .iter()
            .map(|a| {
                env.cargo_session()
                    .package_root_path()
                    .join(a.source_path())
            })
            .collect();

        let unpacked_aars_dir = ctx.platform_dir.join("unpacked_aars");
        let lib_paths = stamp::collect_android_stamp_lib_paths(env, ctx, &unpacked_aars_dir)?;
        let r_concat = stamp::collect_unpacked_r_symbols(&unpacked_aars_dir)?;
        let dex_stamp = stamp::compute_android_bytecode_stamp(env, &r_concat)?;

        let prev_stamp = PackagingStamp::load(&stamp_path);
        let current_stamp = PackagingStamp::compute_incremental(
            &ctx.config_bytes,
            env.app_icon_path(),
            &asset_roots,
            &lib_paths,
            Some(dex_stamp.fingerprint()?),
            prev_stamp.as_ref(),
        )?;
        let decision = if !env.build_target().is_android_gradle_enabled() {
            current_stamp.evaluate(prev_stamp.as_ref(), &out)
        } else {
            IncrementalDecision::FullRebuild
        };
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
        let format = env.build_target().package_format();
        let out = ctx
            .platform_dir
            .join(format!("{}.{}", env.app_name(), format));
        let signing_summary =
            crate::core::plan::SigningPolicy::from_build_target(env.build_target()).mode;

        if decision == IncrementalDecision::SkipAll {
            tracing::debug!(
                "Android package is up to date ({}); skipping repackaging",
                out.display()
            );
            let mut report = PackagingReport::new();
            report.push_deliverable(
                Deliverable::try_from_path(out.clone(), DeliverableKind::PrimaryPackage, true)?
                    .with_format(format)
                    .with_signing_summary(signing_summary),
            );
            return Ok(PackagingOutput::single(out).with_report(report));
        }

        ensure!(ctx.has_lib, "Android APKs/AABs require a library");

        let mut libraries = native_libs::collect_native_libraries(env, ctx)?;

        let owned_signing;
        let signing = match request {
            Some(req) => req.signing,
            None => {
                owned_signing = SigningMaterial::from_build_target(env.build_target());
                &owned_signing
            }
        };

        if env.build_target().is_android_gradle_enabled() {
            assemble::assemble_via_gradle(env, ctx, libraries, &out, Some(signing))?;
            let deliverable =
                Deliverable::try_from_path(out.clone(), DeliverableKind::PrimaryPackage, true)?
                    .with_format(format)
                    .with_signing_summary(signing_summary);
            return Ok(PackagingOutput::single(out).with_deliverable(deliverable));
        }

        let stamp_path = ctx.platform_dir.join(PackagingStamp::file_name_for_format(format));
        let mut report = PackagingReport::new();
        let mut output = PackagingOutput::single(out.clone());

        match decision {
            IncrementalDecision::SkipAll => unreachable!("handled above"),
            IncrementalDecision::FastPathBinaryOnly => {
                let desc = assemble::repackage_fast_path(
                    env,
                    &out,
                    libraries,
                    signing,
                )?;
                report.push_descriptor(
                    &desc,
                    DeliverableKind::PrimaryPackage,
                    true,
                    Some(format),
                    Some(signing_summary),
                );
                output = output.with_pending_stamp(stamp_path, stamp);
            }
            IncrementalDecision::FullRebuild => {
                let bundle = bytecode::prepare_bytecode_and_resources(env, &mut libraries)?;
                let (desc, effective_stamp) = assemble::assemble_full_package(
                    env,
                    ctx,
                    &out,
                    &libraries,
                    bundle,
                    signing,
                    &stamp,
                )?;
                report.push_descriptor(
                    &desc,
                    DeliverableKind::PrimaryPackage,
                    true,
                    Some(format),
                    Some(signing_summary),
                );
                output = output.with_pending_stamp(stamp_path, effective_stamp);
            }
        }

        Ok(output.with_report(report))
    }

    fn verify(&self, artifact: &Path) -> Result<()> {
        ensure!(
            artifact.exists(),
            "Android artifact was not created: {}",
            artifact.display()
        );
        if artifact.extension() == Some(OsStr::new("apk")) {
            let certs =
                AndroidPackageContainer::verify_apk_target(artifact).with_context(|| {
                    format!(
                        "APK signature verification failed for {}",
                        artifact.display()
                    )
                })?;
            tracing::debug!(
                "APK signature integrity verified successfully with {} certificate(s)",
                certs.len()
            );
            crorust_android::verify_apk_boundary_alignments(artifact).with_context(|| {
                format!(
                    "APK alignment verification failed for {}",
                    artifact.display()
                )
            })?;
        } else if artifact.extension() == Some(OsStr::new("aab")) {
            {
                let file = std::fs::File::open(artifact).with_context(|| {
                    format!(
                        "Failed opening AAB `{}` for verification",
                        artifact.display()
                    )
                })?;
                let mut archive = zip::ZipArchive::new(file).with_context(|| {
                    format!("AAB `{}` is not a valid ZIP archive", artifact.display())
                })?;
                for required_entry in ["BundleConfig.pb", "base/manifest/AndroidManifest.xml"] {
                    ensure!(
                        archive.by_name(required_entry).is_ok(),
                        "AAB `{}` is missing required bundle entry `{required_entry}`",
                        artifact.display()
                    );
                }
            }
            crorust_android::package::jar_sign::verify_jar_signature_archive(artifact)
                .with_context(|| {
                    format!(
                        "AAB JAR v1 signature verification failed for {}",
                        artifact.display()
                    )
                })?;
            tracing::debug!(
                "AAB JAR v1 signature integrity verified successfully for {}",
                artifact.display()
            );
        }
        Ok(())
    }

    fn verify_cached_outputs(
        &self,
        env: &SessionExecutionContext,
        ctx: &PackagingContext,
    ) -> Result<()> {
        let out = ctx.platform_dir.join(format!(
            "{}.{}",
            env.app_name(),
            env.build_target().package_format()
        ));
        self.verify(&out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crorust_android::{Aab, AndroidXmlManifestDescriptor};
    use std::io::Write;

    fn write_zip(path: &Path, entries: &[(&str, &[u8])]) -> Result<()> {
        let file = std::fs::File::create(path)?;
        let mut writer = zip::ZipWriter::new(file);
        let opts = zip::write::SimpleFileOptions::default();
        for (name, data) in entries {
            writer.start_file(*name, opts)?;
            writer.write_all(data)?;
        }
        writer.finish()?;
        Ok(())
    }

    #[test]
    fn test_verify_aab_requires_bundle_entries_and_jar_signature() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let packager = AndroidPackager::new();

        // Valid debug-signed AAB built through the public AAB container API.
        let valid_aab = temp.path().join("valid.aab");
        let mut aab = Aab::new(valid_aab.clone(), AndroidXmlManifestDescriptor::default())?;
        aab.add_bundle_config()?;
        aab.add_manifest()?;
        aab.finish(None)?;
        packager.verify(&valid_aab)?;

        // Unsigned AAB with the required entries must fail JAR v1 verification.
        let unsigned_aab = temp.path().join("unsigned.aab");
        write_zip(
            &unsigned_aab,
            &[
                ("BundleConfig.pb", b"bundle-config"),
                ("base/manifest/AndroidManifest.xml", b"manifest"),
            ],
        )?;
        let err = packager
            .verify(&unsigned_aab)
            .expect_err("unsigned AAB must fail verification");
        assert!(
            err.to_string().contains("JAR") || err.to_string().contains("signature"),
            "unexpected error: {err:#}"
        );

        // Missing required bundle entry must fail before (or independently of) signing.
        let missing_entry_aab = temp.path().join("missing-entry.aab");
        write_zip(&missing_entry_aab, &[("BundleConfig.pb", b"bundle-config")])?;
        let err = packager
            .verify(&missing_entry_aab)
            .expect_err("AAB missing base manifest must fail verification");
        assert!(
            err.to_string().contains("missing required bundle entry"),
            "unexpected error: {err:#}"
        );

        // Corrupt (non-ZIP) AAB must fail cleanly.
        let corrupt_aab = temp.path().join("corrupt.aab");
        std::fs::write(&corrupt_aab, b"not a zip archive")?;
        let err = packager
            .verify(&corrupt_aab)
            .expect_err("corrupt AAB must fail verification");
        assert!(err.to_string().contains("ZIP"), "unexpected error: {err:#}");
        Ok(())
    }
}
