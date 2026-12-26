use crate::cargo::CompilationCrateKind;
use crate::core::env::SessionExecutionContext;
use crate::core::target::{PackageFormat, TargetCompilationUnit, TargetPlatform};
use anyhow::Result;
use std::path::{Path, PathBuf};

/// Resolves the debuggable ELF binary for Linux targets.
///
/// When `--format appimage` is selected, `output_path` points to the squashed `.AppImage` file
/// rather than the `.AppDir` directory; LLDB needs the unstripped ELF inside the sibling
/// `<app_name>.AppDir/` staging directory that `LinuxPackager` always emits alongside it.
fn resolve_linux_debug_executable(
    output_path: &Path,
    format: PackageFormat,
    app_name: &str,
) -> PathBuf {
    let appdir = if format == PackageFormat::Appimage {
        output_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(format!("{app_name}.AppDir"))
    } else {
        output_path.to_path_buf()
    };
    appdir.join(app_name)
}

pub fn debug(env: &SessionExecutionContext) -> Result<()> {
    if let Some(device) = env.build_target().target_device() {
        let target = match env.build_target().iter_compile_targets().next() {
            Some(unit) => unit,
            None => TargetCompilationUnit::new(
                device.platform()?,
                device.arch()?,
                env.build_target().optimization_profile(),
            ),
        };
        let cargo_dir = env.build_directory().join("cargo");
        let executable = match target.target_platform() {
            TargetPlatform::Android => {
                env.resolve_cargo_artifact(&cargo_dir, target, CompilationCrateKind::Cdylib)?
            }
            TargetPlatform::Ios => env.output_path(),
            TargetPlatform::Linux => resolve_linux_debug_executable(
                &env.output_path(),
                env.build_target().package_format(),
                env.app_name(),
            ),
            TargetPlatform::Macos => env.executable_path(),
            TargetPlatform::Windows => {
                anyhow::bail!(
                    "Interactive LLDB debugging for Windows targets is not yet supported by crorust. \
                     Use Visual Studio or WinDbg with generated PDB symbols."
                );
            }
            TargetPlatform::Web => {
                anyhow::bail!(
                    "Interactive LLDB debugging is not supported for Web targets. Use browser developer tools."
                );
            }
        };
        let lldb_server = match target.target_platform() {
            TargetPlatform::Android => Some(env.resolve_lldb_server(target)?),
            _ => None,
        };
        device.lldb(env, &executable, lldb_server.as_deref())?;
    } else {
        anyhow::bail!("no device specified");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_linux_debug_executable_appdir_and_appimage() {
        let appdir_out = Path::new("/build/linux/x86_64/demo.AppDir");
        assert_eq!(
            resolve_linux_debug_executable(appdir_out, PackageFormat::Appdir, "demo"),
            PathBuf::from("/build/linux/x86_64/demo.AppDir/demo")
        );

        let appimage_out = Path::new("/build/linux/x86_64/demo.AppImage");
        assert_eq!(
            resolve_linux_debug_executable(appimage_out, PackageFormat::Appimage, "demo"),
            PathBuf::from("/build/linux/x86_64/demo.AppDir/demo")
        );
    }
}
