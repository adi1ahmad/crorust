use crate::cargo::CompilationCrateKind;
use crate::core::env::SessionExecutionContext;
use crate::core::plan::BuildPlan;
use crate::core::services::BuildServices;
use crate::core::target::TargetPlatform;
use crate::packaging::{
    CompiledArtifacts, PackagerRegistry, PackagingContext, PackagingReport, PackagingRequest,
};
use crate::packaging_cache::IncrementalDecision;
use crate::task::ProgressIndicator;
use anyhow::Result;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VerificationAction {
    Skip,
    VerifyFreshOutput,
    VerifyCachedOutput,
}

/// Decides which post-packaging verification must run. `SkipAll` re-verifies the cached
/// deliverable(s) instead of bypassing verification; the explicit CLI bypass
/// (`--skip-artifact-verification`) is the only path that skips all checks.
fn verification_action(
    decision: IncrementalDecision,
    skip_artifact_verification: bool,
) -> VerificationAction {
    if skip_artifact_verification {
        VerificationAction::Skip
    } else if decision == IncrementalDecision::SkipAll {
        VerificationAction::VerifyCachedOutput
    } else {
        VerificationAction::VerifyFreshOutput
    }
}

/// Builds the target artifact for `env` using default process services.
pub fn build(env: &SessionExecutionContext) -> Result<()> {
    let plan = env.build_plan();
    let services = BuildServices::new(env)?;
    let _report = build_with_services(env, &plan, &services)?;
    Ok(())
}

/// Builds and packages the target artifact for `env` and `plan` using caller-supplied `services`.
pub fn build_with_services(
    env: &SessionExecutionContext,
    plan: &BuildPlan,
    services: &BuildServices,
) -> Result<PackagingReport> {
    crate::packaging::enforce_release_signing_policy(env.build_target())?;

    let platform_dir = env.target_platform_dir();
    std::fs::create_dir_all(&platform_dir)?;

    let mut runner = ProgressIndicator::new(3, env.is_verbose());

    runner.begin_phase("Fetch precompiled artifacts");
    services.toolchain.ensure_platform_ready(env)?;
    runner.complete_verbose_phase();

    runner.begin_phase(format!("Build rust `{}`", env.app_name()));
    let has_bin = env.has_bin();
    let has_lib = env.has_lib();
    let has_cdylib = env.has_cdylib();
    let cargo_dir = env.build_directory().join("cargo");

    let mut compiled_binaries = Vec::new();
    let mut compiled_cdylibs = Vec::new();
    let mut compiled_map: BTreeMap<crate::core::target::TargetCompilationUnit, CompiledArtifacts> =
        BTreeMap::new();

    let has_trunk = plan.platform == TargetPlatform::Web
        && crate::packaging::web::has_trunk_project(env.project_root_dir());

    if (has_bin || has_lib) && !has_trunk {
        for &target in &plan.compilation_units {
            let mut cargo = services.toolchain.cargo_env_for(env, target, &cargo_dir)?;
            let build_cdylib = has_cdylib && target.supports_cdylib();
            if !has_bin || build_cdylib {
                cargo.append_cargo_argument("--lib");
                // Passing `--lib` alone suppresses binary compilation; if this crate also
                // has a binary target without an explicit `--bin <name>`, include `--bins`.
                if has_bin && env.cargo_session().selected_bin().is_none() {
                    cargo.append_cargo_argument("--bins");
                }
            }
            if let Err(err) = cargo.execute_compilation_task() {
                if cfg!(target_os = "linux")
                    && target.targets_current_host().unwrap_or(false)
                    && target.target_linux_libc()
                        != Some(crate::core::target::LinuxLibcVariant::Musl)
                {
                    let missing = crate::toolchain::linux_sys_deps::find_missing_host_deps(
                        env.project_root_dir(),
                    );
                    let pm = crate::toolchain::linux_sys_deps::LinuxPackageManager::detect();
                    let is_nix = std::path::Path::new("/etc/NIXOS").exists()
                        || std::env::var_os("IN_NIX_SHELL").is_some();
                    let lines = crate::toolchain::linux_sys_deps::format_missing_deps_hint(
                        &missing, pm, is_nix,
                    );
                    if !lines.is_empty() {
                        eprintln!();
                        for line in lines {
                            eprintln!("[hint] {line}");
                        }
                    }
                }
                return Err(err);
            }

            let mut unit_artifacts = CompiledArtifacts::default();
            if has_bin {
                let bin =
                    env.resolve_cargo_artifact(&cargo_dir, target, CompilationCrateKind::Bin)?;
                compiled_binaries.push(bin.clone());
                unit_artifacts.binary = Some(bin);
            }
            if build_cdylib {
                let lib =
                    env.resolve_cargo_artifact(&cargo_dir, target, CompilationCrateKind::Cdylib)?;
                compiled_cdylibs.push(lib.clone());
                unit_artifacts.cdylib = Some(lib);
            }
            compiled_map.insert(target, unit_artifacts);
        }
        runner.complete_verbose_phase();
    } else if has_trunk {
        runner.complete_verbose_phase();
    }

    runner.begin_phase(format!("Create {}", plan.format));

    let signing = env.signing_material();
    let request = PackagingRequest {
        compiled: compiled_map,
        output_dir: &platform_dir,
        signing: &signing,
    };

    let ctx = PackagingContext::from_env(env, compiled_binaries, compiled_cdylibs);
    let registry = PackagerRegistry::standard();
    let packager = registry.get(plan.platform)?;

    let (decision, stamp) = packager.check_incremental(env, &ctx)?;
    let action = verification_action(decision, env.skip_artifact_verification());
    let mut output = if decision != IncrementalDecision::SkipAll {
        let output = packager.package_with_request(env, &ctx, decision, stamp, Some(&request))?;
        if action == VerificationAction::VerifyFreshOutput {
            packager.verify_output(&output)?;
        }
        for pending in &output.pending_stamps {
            pending.stamp.save(&pending.path)?;
        }
        output
    } else {
        tracing::debug!("Packaging skipped: inputs unchanged ({})", plan.format);
        if action == VerificationAction::VerifyCachedOutput {
            packager.verify_cached_outputs(env, &ctx)?;
        }
        packager.package_with_request(
            env,
            &ctx,
            IncrementalDecision::SkipAll,
            stamp,
            Some(&request),
        )?
    };
    let report = std::mem::take(&mut output.report);

    runner.complete_phase();
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_skip_all_still_verifies_cached_outputs_unless_explicitly_skipped() {
        for decision in [
            IncrementalDecision::FastPathBinaryOnly,
            IncrementalDecision::FullRebuild,
        ] {
            assert_eq!(
                verification_action(decision, false),
                VerificationAction::VerifyFreshOutput
            );
            assert_eq!(
                verification_action(decision, true),
                VerificationAction::Skip
            );
        }

        assert_eq!(
            verification_action(IncrementalDecision::SkipAll, false),
            VerificationAction::VerifyCachedOutput,
            "SkipAll must verify cached deliverables instead of bypassing verification"
        );
        assert_eq!(
            verification_action(IncrementalDecision::SkipAll, true),
            VerificationAction::Skip,
            "explicit --skip-artifact-verification must bypass cached verification"
        );
    }

    #[test]
    fn test_linux_musl_targets_do_not_expect_cdylib() {
        use crate::core::target::{
            LinuxLibcVariant, TargetArch, TargetCompilationUnit, TargetOpt,
        };

        let linux_x64_musl =
            TargetCompilationUnit::new(TargetPlatform::Linux, TargetArch::X64, TargetOpt::Release)
                .with_linux_libc(LinuxLibcVariant::Musl);
        let linux_arm64_musl = TargetCompilationUnit::new(
            TargetPlatform::Linux,
            TargetArch::Arm64,
            TargetOpt::Release,
        )
        .with_linux_libc(LinuxLibcVariant::Musl);
        let linux_x64_gnu =
            TargetCompilationUnit::new(TargetPlatform::Linux, TargetArch::X64, TargetOpt::Release)
                .with_linux_libc(LinuxLibcVariant::Gnu);
        let linux_x64_default =
            TargetCompilationUnit::new(TargetPlatform::Linux, TargetArch::X64, TargetOpt::Release);
        let android_x64 = TargetCompilationUnit::new(
            TargetPlatform::Android,
            TargetArch::X64,
            TargetOpt::Release,
        );

        assert!(!linux_x64_musl.supports_cdylib());
        assert!(!linux_arm64_musl.supports_cdylib());
        assert!(linux_x64_gnu.supports_cdylib());
        assert!(linux_x64_default.supports_cdylib());
        assert!(android_x64.supports_cdylib());
    }
}
