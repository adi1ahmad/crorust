use super::SessionExecutionContext;
use crate::cargo::{CargoCompilationEnvironment, CompilationCrateKind};
use crate::core::target::{
    AppleTargetEnv, LinuxLibcVariant, TargetCompilationUnit, TargetPlatform,
};
use anyhow::Result;
use std::path::{Path, PathBuf};

impl SessionExecutionContext {
    pub fn prepare_cargo_compilation(
        &self,
        target: TargetCompilationUnit,
        target_dir: &Path,
    ) -> Result<CargoCompilationEnvironment> {
        let mut builder = self
            .cargo
            .create_compilation_invocation(target, target_dir)?
            .with_shim_dir(crate::cargo::tool_resolver::shim_dir_for_cache(
                self.cache_directory(),
            ));
        match target.target_platform() {
            TargetPlatform::Linux => self.configure_linux_cargo_invocation(&mut builder, target)?,
            TargetPlatform::Android => self.configure_android_cargo_invocation(&mut builder)?,
            TargetPlatform::Windows => {
                self.configure_windows_cargo_invocation(&mut builder, target)?
            }
            TargetPlatform::Macos => self.configure_macos_cargo_invocation(&mut builder, target)?,
            TargetPlatform::Ios => self.configure_ios_cargo_invocation(&mut builder, target)?,
            _ => {}
        }
        Ok(builder)
    }

    fn configure_linux_cargo_invocation(
        &self,
        cargo: &mut CargoCompilationEnvironment,
        target: TargetCompilationUnit,
    ) -> Result<()> {
        if !target.targets_current_host()? {
            if target.target_linux_libc() == Some(LinuxLibcVariant::Musl) {
                cargo.configure_tool_executable(
                    crate::cargo::CompilationTool::BinaryLinker,
                    "rust-lld",
                );
            } else {
                let sysroot = self.linux_sysroot_for(target.target_arch());
                if sysroot.exists() {
                    cargo.attach_linux_sysroot(&sysroot, target)?;
                }
            }
        }
        cargo.append_linker_arg("-Wl,-rpath,$ORIGIN/lib");
        cargo.append_linker_arg("-Wl,-z,origin");
        Ok(())
    }

    fn configure_android_cargo_invocation(
        &self,
        cargo: &mut CargoCompilationEnvironment,
    ) -> Result<()> {
        let ndk_root = self.resolve_android_ndk();
        let min_api = self.android_min_sdk_version();
        cargo.attach_android_ndk_sysroot(&ndk_root, min_api)?;
        Ok(())
    }

    fn configure_windows_cargo_invocation(
        &self,
        cargo: &mut CargoCompilationEnvironment,
        target: TargetCompilationUnit,
    ) -> Result<()> {
        let has_explicit_sdk = self
            .manifest_config()
            .windows_platform_config()
            .sdk
            .is_some();
        // Native Windows builds use the host MSVC toolchain directly unless the user
        // explicitly pinned a custom `[windows].sdk` override. Attaching an xwin sysroot
        // on native Windows forces `clang-cl` / `llvm-lib`, breaking fresh Rust+MSVC hosts
        // that do not have LLVM installed.
        if target.targets_current_host()? && !has_explicit_sdk {
            return Ok(());
        }
        let win_sdk = self.resolve_windows_sdk();
        if win_sdk.exists() {
            cargo.attach_windows_sdk_sysroot(&win_sdk, target)?;
        }
        Ok(())
    }

    fn configure_macos_cargo_invocation(
        &self,
        cargo: &mut CargoCompilationEnvironment,
        target: TargetCompilationUnit,
    ) -> Result<()> {
        let has_explicit_sdk = self.manifest_config().macos_platform_config().sdk.is_some();
        if target.targets_current_host()? && !has_explicit_sdk {
            cargo.append_linker_arg("-rpath");
            cargo.append_linker_arg("@executable_path/../Frameworks");
            cargo.append_linker_arg("-Wl,-headerpad,0x1000");
            return Ok(());
        }
        let mac_sdk = self.resolve_macos_sdk();
        if mac_sdk.exists() {
            let min_sys = self
                .manifest_config()
                .macos_platform_config()
                .minimum_system_version();
            cargo.attach_macos_sdk_sysroot(&mac_sdk, target, min_sys)?;
        } else {
            cargo.append_linker_arg("-rpath");
            cargo.append_linker_arg("@executable_path/../Frameworks");
            cargo.append_linker_arg("-Wl,-headerpad,0x1000");
        }
        Ok(())
    }

    fn configure_ios_cargo_invocation(
        &self,
        cargo: &mut CargoCompilationEnvironment,
        target: TargetCompilationUnit,
    ) -> Result<()> {
        let sdk_path = match target.target_apple_env() {
            Some(AppleTargetEnv::Simulator) => self.resolve_ios_simulator_sdk(),
            _ => self.resolve_ios_sdk(),
        };
        if sdk_path.exists() {
            let min_ios = self
                .manifest_config()
                .ios_platform_config()
                .minimum_os_version();
            cargo.attach_ios_sdk_sysroot(&sdk_path, target, min_ios)?;
        }
        Ok(())
    }

    pub fn resolve_cargo_artifact(
        &self,
        target_dir: &Path,
        target: TargetCompilationUnit,
        crate_kind: CompilationCrateKind,
    ) -> Result<PathBuf> {
        self.cargo
            .resolve_compiled_artifact_path(target_dir, target, None, crate_kind)
    }
}
