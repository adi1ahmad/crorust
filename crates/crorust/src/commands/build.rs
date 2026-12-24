use crate::cargo::CompilationCrateKind;
use crate::core::env::SessionExecutionContext;
use crate::core::target::TargetPlatform;
use crate::packaging::{PackagerRegistry, PackagingContext};
use crate::packaging_cache::IncrementalDecision;
use crate::task::ProgressIndicator;
use crate::toolchain::SdkToolchainFetcher;
use anyhow::Result;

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

pub fn build(env: &SessionExecutionContext) -> Result<()> {
    crate::packaging::enforce_release_signing_policy(env.build_target())?;

    let platform_dir = env.target_platform_dir();
    std::fs::create_dir_all(&platform_dir)?;

    let mut runner = ProgressIndicator::new(3, env.is_verbose());

    runner.begin_phase("Fetch precompiled artifacts");
    let manager = SdkToolchainFetcher::new(env)?;
    manager.prefetch_target_toolchains()?;
    runner.complete_verbose_phase();

    runner.begin_phase(format!("Build rust `{}`", env.app_name()));
    let bin_platform = env.build_target().target_platform() != TargetPlatform::Android;
    let has_bin = bin_platform
        && (env.cargo_session().selected_bin().is_some()
            || !env.cargo_session().package_manifest_data().bin.is_empty()
            || env.project_root_dir().join("src").join("main.rs").is_file());
    let has_lib = env.project_root_dir().join("src").join("lib.rs").exists()
        || env.cargo_session().package_manifest_data().lib.is_some();
    let has_cdylib = env.cargo_session().package_manifest_data().has_cdylib();
    let cargo_dir = env.build_directory().join("cargo");

    let mut compiled_binaries = Vec::new();
    let mut compiled_cdylibs = Vec::new();

    let has_trunk = env.build_target().target_platform() == TargetPlatform::Web
        && crate::packaging::web::has_trunk_project(env.project_root_dir());

    if (has_bin || has_lib) && !has_trunk {
        for target in env.build_target().iter_compile_targets() {
            let mut cargo = env.prepare_cargo_compilation(target, &cargo_dir)?;
            if !has_bin || has_cdylib {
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

            if has_bin {
                let bin =
                    env.resolve_cargo_artifact(&cargo_dir, target, CompilationCrateKind::Bin)?;
                compiled_binaries.push(bin);
            }
            if has_cdylib {
                let lib =
                    env.resolve_cargo_artifact(&cargo_dir, target, CompilationCrateKind::Cdylib)?;
                compiled_cdylibs.push(lib);
            }
        }
        runner.complete_verbose_phase();
    } else if has_trunk {
        runner.complete_verbose_phase();
    }

    runner.begin_phase(format!("Create {}", env.build_target().package_format()));

    let ctx = PackagingContext::from_env(env, compiled_binaries, compiled_cdylibs);
    let registry = PackagerRegistry::standard();
    let packager = registry.get(env.build_target().target_platform())?;

    let (decision, stamp) = packager.check_incremental(env, &ctx)?;
    let action = verification_action(decision, env.skip_artifact_verification());
    if decision != IncrementalDecision::SkipAll {
        let output = packager.package(env, &ctx, decision, stamp)?;
        if action == VerificationAction::VerifyFreshOutput {
            packager.verify_output(&output)?;
        }
    } else {
        tracing::debug!(
            "Packaging skipped: inputs unchanged ({})",
            env.build_target().package_format()
        );
        if action == VerificationAction::VerifyCachedOutput {
            packager.verify_cached_outputs(env, &ctx)?;
        }
    }

    runner.complete_phase();
    Ok(())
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
}
