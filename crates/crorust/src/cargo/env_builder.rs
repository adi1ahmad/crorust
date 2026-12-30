use super::config::CargoEnvEntry;
use super::tool_resolver;
use crate::{task, TargetCompilationUnit, TargetOpt, TargetPlatform};
use anyhow::Result;
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;

pub struct CargoCompilationEnvironment {
    pub(super) execution_command: Command,
    pub(super) target: TargetCompilationUnit,
    pub(super) target_triple: Option<&'static str>,
    pub(super) c_compiler_flags: String,
    pub(super) cxx_compiler_flags: String,
    pub(super) msvc_cl_flags: String,
    pub(super) msvc_include_dirs: Vec<String>,
    pub(super) bindgen_extra_flags: String,
    pub(super) rust_compiler_flags: Vec<String>,
    pub(super) shim_dir: PathBuf,
    pub(super) output_dir: PathBuf,
    pub(super) extra_path_dirs: Vec<PathBuf>,
    pub(super) cargo_config_env: BTreeMap<String, CargoEnvEntry>,
    pub(super) synthesized_keys: HashSet<String>,
}

impl CargoCompilationEnvironment {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        target: TargetCompilationUnit,
        enabled_features: &[String],
        disable_default_features_flag: bool,
        workspace_dir: &Path,
        output_dir: &Path,
        offline_mode_flag: bool,
        package_filter: Option<&str>,
        bin_filter: Option<&str>,
    ) -> Result<Self> {
        let target_triple = if target.targets_current_host()? {
            None
        } else {
            Some(target.rust_target_triple()?)
        };

        let cargo_executable = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
        let mut cmd = Command::new(cargo_executable);
        cmd.current_dir(workspace_dir);

        cmd.args(["build", "--target-dir"]);
        cmd.arg(output_dir);

        if let Some(pkg) = package_filter {
            cmd.args(["-p", pkg]);
        }

        if target.target_platform() != TargetPlatform::Android {
            if let Some(bin_name) = bin_filter {
                cmd.args(["--bin", bin_name]);
            }
        }

        if target.optimization_profile() == TargetOpt::Release {
            cmd.args(["--release"]);
        }

        if let Some(triple) = target_triple {
            cmd.args(["--target", triple]);
        }

        if offline_mode_flag {
            cmd.args(["--offline"]);
        }

        if disable_default_features_flag {
            cmd.args(["--no-default-features"]);
        }

        for feat in enabled_features {
            cmd.args(["--features", feat]);
        }

        Ok(Self {
            execution_command: cmd,
            target,
            target_triple,
            c_compiler_flags: String::new(),
            cxx_compiler_flags: String::new(),
            msvc_cl_flags: String::new(),
            msvc_include_dirs: Vec::new(),
            bindgen_extra_flags: String::new(),
            rust_compiler_flags: Vec::new(),
            shim_dir: tool_resolver::default_shim_dir(),
            output_dir: output_dir.to_path_buf(),
            extra_path_dirs: Vec::new(),
            cargo_config_env: BTreeMap::new(),
            synthesized_keys: HashSet::new(),
        })
    }

    pub fn with_cargo_config_env(mut self, env: &BTreeMap<String, CargoEnvEntry>) -> Self {
        self.cargo_config_env = env.clone();
        self
    }

    pub fn with_shim_dir(mut self, shim_dir: PathBuf) -> Self {
        self.shim_dir = shim_dir;
        self
    }

    /// Registers a directory to be prepended to the Cargo subprocess `PATH` so
    /// tools installed in standard host locations (e.g. `C:\Program Files\LLVM\bin`,
    /// Homebrew keg-only `/opt/homebrew/opt/llvm/bin` and `/opt/homebrew/opt/lld/bin`)
    /// are visible to `clang`, `cc-rs`, and `rustc` without manual `PATH` edits.
    pub fn prepend_path_dir(&mut self, dir: PathBuf) {
        let clean = dunce::simplified(&dir).to_path_buf();
        if clean.is_dir() && !self.extra_path_dirs.contains(&clean) {
            self.extra_path_dirs.push(clean);
        }
    }

    fn record_tool_parent_dir(&mut self, tool_path: &Path) {
        if let Some(parent) = tool_path.parent() {
            if !parent.as_os_str().is_empty() {
                self.prepend_path_dir(parent.to_path_buf());
            }
        }
        if let Ok(target) = std::fs::read_link(tool_path) {
            if let Some(tp) = target.parent() {
                if !tp.as_os_str().is_empty() {
                    self.prepend_path_dir(tp.to_path_buf());
                }
            }
        } else if let Some(file_name) = tool_path.file_name().and_then(|n| n.to_str()) {
            if let Some(parent) = tool_path.parent() {
                let sidecar = parent.join(format!(".{file_name}.shim-src"));
                if let Ok(contents) = std::fs::read_to_string(&sidecar) {
                    if let Some(src_line) = contents.lines().next() {
                        if let Some(sp) = Path::new(src_line).parent() {
                            if !sp.as_os_str().is_empty() {
                                self.prepend_path_dir(sp.to_path_buf());
                            }
                        }
                    }
                }
            }
        }
    }

    /// `extra_dirs` are searched for LLVM binaries when they are not on `PATH`
    /// (for example the Android NDK's `toolchains/llvm/prebuilt/*/bin`).
    pub fn configure_llvm_toolchain(
        &mut self,
        linker_name: Option<&str>,
        extra_dirs: &[PathBuf],
    ) -> Result<()> {
        let shim_dir = self.shim_dir.clone();
        let archiver = tool_resolver::resolve(&tool_resolver::LLVM_AR, extra_dirs, &shim_dir)?;
        self.record_tool_parent_dir(&archiver);

        let c_compiler_path = tool_resolver::resolve(&tool_resolver::CLANG, extra_dirs, &shim_dir);
        let c_compiler = match &c_compiler_path {
            Ok(p) => {
                self.record_tool_parent_dir(p);
                #[cfg(target_os = "linux")]
                if let Err(err) = crate::download::env::check_nixos_tool_execution_for_distro(
                    crate::download::env::detect_linux_environment(),
                    "clang",
                    "clang",
                ) {
                    tracing::warn!(error = %err, path = %p.display(), "NixOS clang execution check warning");
                }
                p.to_string_lossy().to_string()
            }
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "Failed resolving `clang` via tool_resolver; falling back to bare `clang` on PATH"
                );
                "clang".to_string()
            }
        };
        let cxx_compiler_path =
            tool_resolver::resolve(&tool_resolver::CLANG_CXX, extra_dirs, &shim_dir);
        let cxx_compiler = match &cxx_compiler_path {
            Ok(p) => {
                self.record_tool_parent_dir(p);
                p.to_string_lossy().to_string()
            }
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "Failed resolving `clang++` via tool_resolver; falling back to bare `clang++` on PATH"
                );
                "clang++".to_string()
            }
        };

        // Ensure `lld` (e.g. Homebrew keg-only `/opt/homebrew/opt/lld/bin` or Windows `LLVM\bin`)
        // is reachable on `PATH` when `-fuse-ld=lld` is active.
        if linker_name == Some("lld") {
            if let Some(located_lld) =
                tool_resolver::locate_readonly(&tool_resolver::LLD, extra_dirs)
            {
                self.record_tool_parent_dir(&located_lld.path);
            }
        }

        self.configure_tool_executable(CompilationTool::CCompiler, &c_compiler);
        self.configure_tool_executable(CompilationTool::CxxCompiler, &cxx_compiler);
        self.configure_tool_executable(CompilationTool::StaticArchiver, archiver);
        self.configure_tool_executable(CompilationTool::BinaryLinker, &c_compiler);
        if let Some(ld) = linker_name {
            self.configure_linker_flavor(ld);
        }
        Ok(())
    }

    pub fn configure_msvc_toolchain(&mut self) -> Result<()> {
        let shim_dir = self.shim_dir.clone();
        let cl = tool_resolver::resolve(&tool_resolver::CLANG_CL, &[], &shim_dir)?;
        let lib = tool_resolver::resolve(&tool_resolver::LLVM_LIB, &[], &shim_dir)?;
        self.record_tool_parent_dir(&cl);
        self.record_tool_parent_dir(&lib);
        if let Some(lld_link) = tool_resolver::locate_readonly(&tool_resolver::LLD_LINK, &[]) {
            self.record_tool_parent_dir(&lld_link.path);
        }
        self.configure_tool_executable(CompilationTool::CCompiler, &cl);
        self.configure_tool_executable(CompilationTool::CxxCompiler, &cl);
        self.configure_tool_executable(CompilationTool::StaticArchiver, lib);
        self.configure_tool_executable(CompilationTool::BinaryLinker, "rust-lld");
        Ok(())
    }

    pub fn configure_tool_executable<P: AsRef<Path>>(
        &mut self,
        tool: CompilationTool,
        binary_path: P,
    ) {
        let path_str = binary_path.as_ref().to_string_lossy();
        match tool {
            CompilationTool::CCompiler
            | CompilationTool::CxxCompiler
            | CompilationTool::StaticArchiver => {
                self.export_triple_environment(&tool.to_string(), &path_str);
            }
            CompilationTool::BinaryLinker => {
                self.export_target_environment("LINKER", &path_str);
            }
        }
    }

    pub fn export_target_environment(&mut self, variable_suffix: &str, value: &str) {
        // Cargo ignores bare `LINKER` and only honors `CARGO_TARGET_<TRIPLE>_LINKER`.
        // Native host builds leave `self.target_triple` as `None` to avoid passing `--target <host>`,
        // so we resolve the concrete triple here strictly for the env var key.
        let triple = self
            .target_triple
            .or_else(|| self.target.rust_target_triple().ok());
        if let Some(triple) = triple {
            let normalized_triple = triple.replace('-', "_");
            let key = format!(
                "CARGO_TARGET_{}_{}",
                normalized_triple.to_uppercase(),
                variable_suffix
            );
            self.synthesized_keys.insert(key.clone());
            self.execution_command.env(key, value);
        } else {
            self.synthesized_keys.insert(variable_suffix.to_string());
            self.execution_command.env(variable_suffix, value);
        }
    }

    pub fn export_bindgen_clang_environment(&mut self, args_payload: &str) {
        if let Some(triple) = self.target_triple {
            let normalized_triple = triple.replace('-', "_");
            let key = format!("BINDGEN_EXTRA_CLANG_ARGS_{normalized_triple}");
            self.synthesized_keys.insert(key.clone());
            self.execution_command.env(key, args_payload);
        } else {
            self.synthesized_keys
                .insert("BINDGEN_EXTRA_CLANG_ARGS".to_string());
            self.execution_command
                .env("BINDGEN_EXTRA_CLANG_ARGS", args_payload);
        }
    }

    pub fn export_triple_environment(&mut self, prefix: &str, value: &str) {
        if let Some(triple) = self.target_triple {
            let key = format!("{prefix}_{triple}");
            self.synthesized_keys.insert(key.clone());
            self.execution_command.env(key, value);
        } else {
            self.synthesized_keys.insert(prefix.to_string());
            self.execution_command.env(prefix, value);
        }
    }

    pub fn append_library_search_dir(&mut self, dir_path: &Path) {
        let clean = crate::sanitize_path(dir_path);
        self.rust_compiler_flags.push(format!("-Lnative={clean}"));
    }

    pub fn append_framework_search_dir(&mut self, framework_path: &Path) {
        let clean = crate::sanitize_path(framework_path);
        self.rust_compiler_flags
            .push(format!("-Lframework={clean}"));
    }

    pub fn link_named_library(&mut self, library_name: &str) {
        self.rust_compiler_flags.push(format!("-l{library_name}"));
    }

    pub fn link_named_framework(&mut self, framework_name: &str) {
        self.rust_compiler_flags
            .push(format!("-lframework={framework_name}"));
    }

    pub fn append_target_feature(&mut self, feature: &str) {
        self.rust_compiler_flags
            .push(format!("-Ctarget-feature={feature}"));
    }

    pub fn append_linker_arg(&mut self, linker_argument: &str) {
        self.rust_compiler_flags
            .push(format!("-Clink-arg={linker_argument}"));
    }

    pub fn define_macro_constant(&mut self, macro_name: &str, macro_val: &str) {
        self.c_compiler_flags
            .push_str(&format!("-D{macro_name}={macro_val} "));
    }

    pub fn append_c_include_dir(&mut self, inc_path: &Path) {
        let clean = crate::sanitize_path(inc_path);
        self.append_c_compiler_flag(&format!("-I{clean}"));
    }

    pub fn configure_sysroot_path(&mut self, sysroot_path: &Path) {
        let clean = crate::sanitize_path(sysroot_path);
        let flag = format!("--sysroot={clean}");
        self.append_c_compiler_flag(&flag);
        self.append_linker_arg(&flag);
    }

    pub fn append_c_compiler_flag(&mut self, compiler_flag: &str) {
        let quoted = quote_c_flag_if_needed(compiler_flag);
        self.c_compiler_flags.push_str(&quoted);
        self.c_compiler_flags.push(' ');
    }

    /// Appends a flag intended for `clang-cl` via the `CL` environment variable,
    /// keeping `CFLAGS` free of MSVC-only flags when GNU-driver `clang` is invoked directly.
    pub fn append_msvc_cl_flag(&mut self, compiler_flag: &str) {
        let quoted = quote_c_flag_if_needed(compiler_flag);
        self.msvc_cl_flags.push_str(&quoted);
        self.msvc_cl_flags.push(' ');
    }

    /// Registers a system include directory to export via the semicolon-separated `INCLUDE`
    /// environment variable, which both `clang-cl` and GNU-driver `clang --target=*-pc-windows-msvc`
    /// honor (while host Linux/macOS GNU-driver invocations ignore it).
    pub fn append_msvc_include_dir(&mut self, dir: &str) {
        if !self.msvc_include_dirs.iter().any(|existing| existing == dir) {
            self.msvc_include_dirs.push(dir.to_string());
        }
    }

    /// Appends a GNU-driver flag for `bindgen` (`BINDGEN_EXTRA_CLANG_ARGS`).
    pub fn append_bindgen_clang_flag(&mut self, compiler_flag: &str) {
        let quoted = quote_c_flag_if_needed(compiler_flag);
        self.bindgen_extra_flags.push_str(&quoted);
        self.bindgen_extra_flags.push(' ');
    }

    pub fn append_cxx_compiler_flag(&mut self, compiler_flag: &str) {
        let quoted = quote_c_flag_if_needed(compiler_flag);
        self.cxx_compiler_flags.push_str(&quoted);
        self.cxx_compiler_flags.push(' ');
    }

    pub fn configure_linker_flavor(&mut self, linker_name: &str) {
        self.append_linker_arg(&format!("-fuse-ld={linker_name}"));
    }

    pub fn append_cargo_argument(&mut self, cli_argument: &str) {
        self.execution_command.arg(cli_argument);
    }

    /// Sets an environment variable on the Cargo subprocess (e.g. `ANDROID_HOME`, `JAVA_HOME`,
    /// `SDKROOT`) and records it in `synthesized_keys` so non-forced `.cargo/config.toml` `[env]`
    /// entries cannot clobber synthesized toolchain values.
    pub fn set_env_var<K: AsRef<std::ffi::OsStr>, V: AsRef<std::ffi::OsStr>>(
        &mut self,
        key: K,
        value: V,
    ) -> &mut Self {
        self.synthesized_keys
            .insert(key.as_ref().to_string_lossy().into_owned());
        self.execution_command.env(key, value);
        self
    }

    /// Reads the effective existing value of `key` taking `.cargo/config.toml` `[env]`
    /// `force = true` entries, ambient process environment, and non-forced `[env]` fallback
    /// into account in Cargo's exact precedence order.
    fn resolve_existing_env(&self, key: &str) -> Option<String> {
        if let Some(entry) = self.cargo_config_env.get(key) {
            if entry.force {
                return Some(entry.value.clone());
            }
        }
        if let Ok(val) = std::env::var(key) {
            return Some(val);
        }
        self.cargo_config_env
            .get(key)
            .map(|entry| entry.value.clone())
    }

    pub fn build_encoded_rustflags(&self) -> String {
        let mut combined: Vec<String> = Vec::new();
        if let Some(existing) = self
            .resolve_existing_env("CARGO_ENCODED_RUSTFLAGS")
            .filter(|s| !s.is_empty())
        {
            combined.extend(existing.split('\x1f').map(String::from));
        } else if let Some(existing) = self
            .resolve_existing_env("RUSTFLAGS")
            .filter(|s| !s.is_empty())
        {
            combined.extend(existing.split_whitespace().map(String::from));
        }
        combined.extend(self.rust_compiler_flags.iter().cloned());
        combined.join("\x1f")
    }

    /// Appends `addition` to any pre-existing value of `key` (from process env or
    /// `.cargo/config.toml` `[env]`) and exports it only when `addition` is non-empty.
    fn append_and_export_env_if_non_empty(&mut self, key: &str, addition: &str) {
        let trimmed = addition.trim();
        if trimmed.is_empty() {
            return;
        }
        let combined = match self.resolve_existing_env(key) {
            Some(existing) if !existing.trim().is_empty() => {
                format!("{} {trimmed}", existing.trim_end())
            }
            _ => trimmed.to_string(),
        };
        self.execution_command.env(key, combined);
    }

    /// Exports a semicolon-separated path list (e.g. MSVC `INCLUDE`), prepending `dirs` ahead of
    /// any pre-existing value so staged SDK headers take precedence.
    fn append_and_export_semicolon_env_if_non_empty(&mut self, key: &str, dirs: &[String]) {
        if dirs.is_empty() {
            return;
        }
        let joined = dirs.join(";");
        let combined = match self.resolve_existing_env(key) {
            Some(existing) if !existing.trim().is_empty() => {
                format!("{joined};{}", existing.trim_end_matches(';'))
            }
            _ => joined,
        };
        self.execution_command.env(key, combined);
    }

    /// Materializes Cargo `[env]`, PATH, `CARGO_ENCODED_RUSTFLAGS`, `CFLAGS`/`CXXFLAGS`, `CL`,
    /// and `BINDGEN_EXTRA_CLANG_ARGS` onto the underlying Cargo `Command` before execution.
    pub fn finalize_environment(&mut self) -> Result<()> {
        for (key, entry) in &self.cargo_config_env {
            if !entry.force
                && (self.synthesized_keys.contains(key) || std::env::var_os(key).is_some())
            {
                continue;
            }
            self.execution_command.env(key, &entry.value);
        }
        if !self.extra_path_dirs.is_empty() {
            let mut synth = crate::toolchain::env::EnvSynthesizer::new();
            for dir in &self.extra_path_dirs {
                synth.prepend_path(dir);
            }
            synth.apply(&mut self.execution_command)?;
        }
        let encoded_rustflags = self.build_encoded_rustflags();
        if !encoded_rustflags.is_empty() {
            self.execution_command
                .env("CARGO_ENCODED_RUSTFLAGS", &encoded_rustflags);
            self.execution_command.env_remove("RUSTFLAGS");
        }
        let bindgen_args = if self.bindgen_extra_flags.is_empty() {
            self.c_compiler_flags.clone()
        } else {
            format!("{}{}", self.c_compiler_flags, self.bindgen_extra_flags)
        };
        let bindgen_key = match self.target_triple {
            Some(triple) => format!("BINDGEN_EXTRA_CLANG_ARGS_{}", triple.replace('-', "_")),
            None => "BINDGEN_EXTRA_CLANG_ARGS".to_string(),
        };
        self.append_and_export_env_if_non_empty(&bindgen_key, &bindgen_args);

        let cflags_key = match self.target_triple {
            Some(triple) => format!("CFLAGS_{triple}"),
            None => "CFLAGS".to_string(),
        };
        let cflags_val = self.c_compiler_flags.clone();
        self.append_and_export_env_if_non_empty(&cflags_key, &cflags_val);

        let cxxflags_key = match self.target_triple {
            Some(triple) => format!("CXXFLAGS_{triple}"),
            None => "CXXFLAGS".to_string(),
        };
        let cxxflags_val = format!("{}{}", self.c_compiler_flags, self.cxx_compiler_flags);
        self.append_and_export_env_if_non_empty(&cxxflags_key, &cxxflags_val);

        let cl_val = self.msvc_cl_flags.clone();
        self.append_and_export_env_if_non_empty("CL", &cl_val);

        let include_dirs = self.msvc_include_dirs.clone();
        self.append_and_export_semicolon_env_if_non_empty("INCLUDE", &include_dirs);
        Ok(())
    }

    pub fn execute_compilation_task(mut self) -> Result<()> {
        self.finalize_environment()?;
        task::run(&mut self.execution_command)?;
        Ok(())
    }

    #[cfg(test)]
    pub fn extra_path_dirs_for_test(&self) -> &[PathBuf] {
        &self.extra_path_dirs
    }

    #[cfg(test)]
    pub fn c_compiler_flags_for_test(&self) -> &str {
        &self.c_compiler_flags
    }

    #[cfg(test)]
    pub fn cxx_compiler_flags_for_test(&self) -> &str {
        &self.cxx_compiler_flags
    }

    #[doc(hidden)]
    pub fn command_envs_for_test(&self) -> Vec<(String, Option<String>)> {
        self.execution_command
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|val| val.to_string_lossy().into_owned()),
                )
            })
            .collect()
    }

    #[cfg(test)]
    pub fn command_args_for_test(&self) -> Vec<String> {
        self.execution_command
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CompilationTool {
    CCompiler,
    CxxCompiler,
    BinaryLinker,
    StaticArchiver,
}

impl std::fmt::Display for CompilationTool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CCompiler => f.write_str("CC"),
            Self::CxxCompiler => f.write_str("CXX"),
            Self::BinaryLinker => f.write_str("LINKER"),
            Self::StaticArchiver => f.write_str("AR"),
        }
    }
}

/// Quotes a single C/Clang compiler flag if it contains whitespace so space-delimited
/// env vars (`CFLAGS`, `CXXFLAGS`, `BINDGEN_EXTRA_CLANG_ARGS`) do not split paths.
pub(crate) fn quote_c_flag_if_needed(flag: &str) -> String {
    if flag.chars().any(char::is_whitespace) && !flag.starts_with('"') {
        format!("\"{}\"", flag.replace('"', "\\\""))
    } else {
        flag.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::target::TargetArch;

    #[test]
    fn test_build_encoded_rustflags_preserves_spaces_with_unit_separator() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let target =
            TargetCompilationUnit::new(TargetPlatform::Linux, TargetArch::X64, TargetOpt::Debug);
        let mut env = CargoCompilationEnvironment::new(
            target,
            &[],
            false,
            tmp.path(),
            tmp.path(),
            true,
            None,
            None,
        )?;

        let spaced_lib_dir = tmp.path().join("sdk with spaces").join("usr").join("lib");
        env.append_library_search_dir(&spaced_lib_dir);
        env.append_linker_arg("-Wl,-rpath,$ORIGIN/lib");

        let encoded = env.build_encoded_rustflags();
        let parts: Vec<&str> = encoded.split('\x1f').collect();

        // Each flag with a spaced path must stay intact as a single \x1f-delimited token.
        assert!(
            parts
                .iter()
                .any(|p| p.contains("sdk with spaces") && p.starts_with("-Lnative=")),
            "expected -Lnative=<spaced path> as a single token, got: {parts:?}"
        );
        assert!(
            parts.contains(&"-Clink-arg=-Wl,-rpath,$ORIGIN/lib"),
            "expected linker arg token, got: {parts:?}"
        );
        Ok(())
    }

    #[test]
    fn test_quote_c_flag_if_needed_quotes_paths_with_spaces() {
        assert_eq!(quote_c_flag_if_needed("-I/usr/include"), "-I/usr/include");
        assert_eq!(
            quote_c_flag_if_needed("-IC:/Users/Jane Doe/sdk/include"),
            "\"-IC:/Users/Jane Doe/sdk/include\""
        );
        assert_eq!(
            quote_c_flag_if_needed("\"-I/already quoted\""),
            "\"-I/already quoted\""
        );
    }

    #[test]
    fn test_native_host_build_exports_cargo_target_triple_linker() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let host_platform = TargetPlatform::detect_host()?;
        let host_arch = TargetArch::detect_host()?;
        let target = TargetCompilationUnit::new(host_platform, host_arch, TargetOpt::Debug);
        assert!(target.targets_current_host()?);

        let mut env = CargoCompilationEnvironment::new(
            target,
            &[],
            false,
            tmp.path(),
            tmp.path(),
            true,
            None,
            None,
        )?;
        env.configure_tool_executable(CompilationTool::BinaryLinker, "/custom/rust-lld");

        let args = env.command_args_for_test();
        assert!(
            !args.iter().any(|a| a == "--target"),
            "native host builds must not pass --target to cargo: {args:?}"
        );

        let expected_key = format!(
            "CARGO_TARGET_{}_LINKER",
            target
                .rust_target_triple()?
                .replace('-', "_")
                .to_uppercase()
        );
        let envs = env.command_envs_for_test();
        assert!(
            envs.iter()
                .any(|(k, v)| k == &expected_key && v.as_deref() == Some("/custom/rust-lld")),
            "expected {expected_key}=/custom/rust-lld, got: {envs:?}"
        );
        assert!(
            !envs.iter().any(|(k, _)| k == "LINKER"),
            "must not export bare LINKER (Cargo ignores it): {envs:?}"
        );
        Ok(())
    }

    #[test]
    fn finalize_environment_does_not_clobber_empty_cflags_and_reads_cargo_config_rustflags() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let target =
            TargetCompilationUnit::new(TargetPlatform::Linux, TargetArch::X64, TargetOpt::Debug);
        let mut env = CargoCompilationEnvironment::new(
            target,
            &[],
            false,
            tmp.path(),
            tmp.path(),
            true,
            None,
            None,
        )?;
        env.cargo_config_env.insert(
            "RUSTFLAGS".to_string(),
            CargoEnvEntry {
                value: "-Copt-level=2".to_string(),
                force: true,
            },
        );
        env.append_linker_arg("-Wl,-z,origin");
        env.finalize_environment()?;

        let envs: std::collections::HashMap<String, Option<String>> =
            env.command_envs_for_test().into_iter().collect();
        // Empty C/C++ flags must not emit blank CFLAGS/CXXFLAGS/BINDGEN_EXTRA_CLANG_ARGS.
        assert!(!envs.contains_key("CFLAGS") && !envs.contains_key("CFLAGS_x86_64-unknown-linux-gnu"));
        let rustflags = envs
            .get("CARGO_ENCODED_RUSTFLAGS")
            .and_then(|v| v.as_deref())
            .expect("CARGO_ENCODED_RUSTFLAGS must be set");
        assert!(
            rustflags.contains("-Copt-level=2"),
            "missing cargo_config RUSTFLAGS: {rustflags}"
        );
        assert!(rustflags.contains("-Clink-arg=-Wl,-z,origin"));
        Ok(())
    }
}
