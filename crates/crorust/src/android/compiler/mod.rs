mod r_bytecode;
mod r_generator;

#[cfg_attr(not(feature = "unstable-internals"), allow(unused_imports))]
pub use r_bytecode::RClassBytecodeWriter;
pub(crate) use r_generator::validate_java_package_name;
pub use r_generator::RClassGenerator;

/// Returns true when any existing directory in `dirs` contains a file matching one of `exts`.
pub(crate) fn dirs_have_source_extensions(dirs: &[PathBuf], exts: &[&str]) -> Result<bool> {
    for dir in dirs {
        if !dir.is_dir() {
            continue;
        }
        for entry in walkdir::WalkDir::new(dir) {
            let entry = entry.with_context(|| {
                format!(
                    "Failed walking Android source directory `{}`",
                    dir.display()
                )
            })?;
            if entry.file_type().is_file()
                && entry
                    .path()
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| exts.contains(&ext))
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Quotes and escapes an argument token for JVM `@argfile` response files (`kotlinc` / `javac`).
pub(crate) fn quote_jvm_argfile_token(token: &str) -> String {
    let escaped = token.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

use crate::android::mvn::ResolvedArtifacts;
use crate::config::AndroidPlatformConfig;
use crate::core::env::SessionExecutionContext;
use crate::task;
use anyhow::{Context, Result};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Output of [`AndroidBytecodeCompiler::compile_for_packaging`].
pub(crate) struct CompiledBytecodeOutput {
    pub dex_paths: Vec<PathBuf>,
    pub resource_symbols: Option<crorust_android::ResourceSymbols>,
    pub resource_tree_ir: Option<crorust_android::ResourceTreeIr>,
}

/// Extracts the 1-based numeric index from a DEX filename (`classes.dex` -> 1, `classes2.dex` -> 2,
/// `classes10.dex` -> 10) so multi-dex files sort numerically rather than lexicographically.
fn dex_file_index(path: &Path) -> u32 {
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    if stem == "classes" {
        1
    } else if let Some(rest) = stem.strip_prefix("classes") {
        rest.parse::<u32>().unwrap_or(u32::MAX)
    } else {
        u32::MAX
    }
}

fn sort_dex_paths(paths: &mut [PathBuf]) {
    paths.sort_by(|a, b| {
        dex_file_index(a)
            .cmp(&dex_file_index(b))
            .then_with(|| a.cmp(b))
    });
}

#[derive(Debug, Clone)]
pub struct DesugarTools {
    pub desugar_json: PathBuf,
    pub desugar_jar: PathBuf,
    pub config_classes: Vec<PathBuf>,
}

pub struct AndroidBytecodeCompiler<'a> {
    env: &'a SessionExecutionContext,
    classes_out_dir: PathBuf,
    dex_out_dir: PathBuf,
}

impl<'a> AndroidBytecodeCompiler<'a> {
    pub fn new(env: &'a SessionExecutionContext) -> Result<Self> {
        let classes_out_dir = env.target_platform_dir().join("kotlin_classes");
        let dex_out_dir = env.target_platform_dir().join("dex");

        std::fs::create_dir_all(&classes_out_dir)?;
        std::fs::create_dir_all(&dex_out_dir)?;

        Ok(Self {
            env,
            classes_out_dir,
            dex_out_dir,
        })
    }

    pub(crate) fn compile_for_packaging(
        &self,
        config: &AndroidPlatformConfig,
        artifacts: &ResolvedArtifacts,
        extra_res_dirs: &[PathBuf],
        need_symbols_on_hit: bool,
    ) -> Result<CompiledBytecodeOutput> {
        let pkg_root = self.env.cargo_session().package_root_path();
        let app_res_dir = pkg_root.join("res");
        let root_package = config.manifest.package.as_deref().unwrap_or("app");
        let has_resources = !artifacts.r_txt_files.is_empty()
            || !artifacts.res_dirs.is_empty()
            || extra_res_dirs.iter().any(|d| d.is_dir())
            || app_res_dir.is_dir();

        let mut sorted_r_txt: Vec<_> = artifacts.r_txt_files.iter().collect();
        sorted_r_txt.sort_by(|(pkg_a, path_a), (pkg_b, path_b)| {
            pkg_a.cmp(pkg_b).then_with(|| path_a.cmp(path_b))
        });
        let mut r_concat = String::new();
        for (_pkg, r_txt) in sorted_r_txt {
            let content = std::fs::read_to_string(r_txt)
                .with_context(|| format!("Failed reading R.txt at `{}`", r_txt.display()))?;
            r_concat.push_str(&content);
        }
        let stamp = crate::packaging::android::compute_android_bytecode_stamp(self.env, &r_concat)?;
        let current_fp = stamp.fingerprint()?;
        let stamp_file = self.dex_out_dir.join(".dex_stamp");

        if stamp_file.is_file() && self.dex_out_dir.join("classes.dex").is_file() {
            if let Ok(saved_fp) = std::fs::read_to_string(&stamp_file) {
                if saved_fp.trim() == current_fp {
                    let mut cached_dex = Vec::new();
                    for entry in std::fs::read_dir(&self.dex_out_dir)? {
                        let path = entry?.path();
                        if path.is_file() && path.extension().is_some_and(|e| e == "dex") {
                            cached_dex.push(path);
                        }
                    }
                    sort_dex_paths(&mut cached_dex);
                    if !cached_dex.is_empty() {
                        let (symbols, tree_ir) = if has_resources && need_symbols_on_hit {
                            let (syms, tree) = build_resource_symbols_with_tree(
                                artifacts,
                                &app_res_dir,
                                extra_res_dirs,
                                root_package,
                            )?;
                            (Some(syms), tree)
                        } else {
                            (None, None)
                        };
                        tracing::debug!(
                            "AndroidBytecodeCompiler cache hit ({}); reusing {} DEX file(s)",
                            &current_fp[..8],
                            cached_dex.len()
                        );
                        return Ok(CompiledBytecodeOutput {
                            dex_paths: cached_dex,
                            resource_symbols: symbols,
                            resource_tree_ir: tree_ir,
                        });
                    }
                }
            }
        }

        if self.classes_out_dir.exists() {
            let _ = std::fs::remove_dir_all(&self.classes_out_dir);
        }
        std::fs::create_dir_all(&self.classes_out_dir)?;

        if self.dex_out_dir.exists() {
            let _ = std::fs::remove_dir_all(&self.dex_out_dir);
        }
        std::fs::create_dir_all(&self.dex_out_dir)?;

        let (symbols, tree_ir) = if has_resources {
            let (syms, tree) = self.generate_and_compile_r_classes_with_tree(
                artifacts,
                &app_res_dir,
                extra_res_dirs,
                root_package,
            )?;
            (Some(syms), tree)
        } else {
            (None, None)
        };

        let kotlin_src_dirs = self.env.android_kotlin_source_dirs();
        let has_user_kotlin = dirs_have_source_extensions(&kotlin_src_dirs, &["kt", "java"])?;

        if has_user_kotlin {
            self.compile_kotlin(&kotlin_src_dirs, config, artifacts)?;
        }

        let dex_files = self.compile_dex(config, artifacts)?;
        let stamp_parent = stamp_file.parent().unwrap_or(Path::new("."));
        let stamp_tmp = crorust_common::unique_temp_path(stamp_parent, ".dex-stamp");
        let mut stamp_guard = crorust_common::TempPathGuard::new(stamp_tmp.clone());
        match std::fs::write(&stamp_tmp, &current_fp)
            .and_then(|()| {
                crorust_common::fs::atomic_replace_file(&stamp_tmp, &stamp_file)
                    .map_err(std::io::Error::other)
            }) {
            Ok(()) => stamp_guard.disarm(),
            Err(err) => {
                tracing::warn!(
                    path = %stamp_file.display(),
                    error = %err,
                    "Failed persisting Android bytecode incremental stamp"
                );
            }
        }
        Ok(CompiledBytecodeOutput {
            dex_paths: dex_files,
            resource_symbols: symbols,
            resource_tree_ir: tree_ir,
        })
    }

    fn generate_and_compile_r_classes_with_tree(
        &self,
        artifacts: &ResolvedArtifacts,
        app_res_dir: &Path,
        extra_res_dirs: &[PathBuf],
        root_package: &str,
    ) -> Result<(
        crorust_android::ResourceSymbols,
        Option<crorust_android::ResourceTreeIr>,
    )> {
        let (table_ir, tree_ir) = match build_merged_resource_table(
            artifacts,
            app_res_dir,
            extra_res_dirs,
            root_package,
        )? {
            Some((table, tree)) => (Some(table), Some(tree)),
            None => (None, None),
        };
        let mut generator = RClassGenerator::parse(&artifacts.r_txt_files)?;
        if let Some(ref ir) = table_ir {
            generator.merge_resource_table_ir(ir, root_package);
        }
        let symbols = generator.export_resource_symbols_with_ir(table_ir)?;

        generator.emit_bytecode(&self.classes_out_dir, root_package)?;
        tracing::info!("Synthesized R.class bytecode in pure Rust (bypassing javac)");

        Ok((symbols, tree_ir))
    }

    fn locate_jdk(&self) -> Result<PathBuf> {
        let host_platform = crate::TargetPlatform::detect_host()?;
        let host_arch = crate::TargetArch::detect_host()?;

        if let Some(local_jdk) = self.env.locate_java_jdk() {
            Ok(local_jdk)
        } else if let Some(jdk_artifact) =
            crate::toolchain::catalog::ToolCatalog::get_jdk(host_platform, host_arch)
        {
            let tool_mgr = crate::toolchain::manager::ToolManager::new(self.env)?;
            tool_mgr.ensure_tool(&jdk_artifact)
        } else {
            anyhow::bail!("No compatible Java JDK 17 found on host or available in ToolCatalog");
        }
    }

    fn locate_java_executable(&self) -> Result<PathBuf> {
        if let Ok(jdk_dir) = self.locate_jdk() {
            let java_bin = jdk_dir
                .join("bin")
                .join(crorust_common::host_executable_name("java"));
            if java_bin.exists() {
                return Ok(java_bin);
            }
        }
        which::which("java")
            .context("Could not locate `java` executable in hermetic JDK or host PATH")
    }

    fn synthesize_java_env(&self, cmd: &mut Command) -> Result<()> {
        let jdk_dir = self.locate_jdk()?;
        let sdk_dir = self.env.locate_android_sdk();

        let mut synth = crate::toolchain::env::EnvSynthesizer::new();
        synth
            .prepend_path(jdk_dir.join("bin"))
            .set_var("JAVA_HOME", &jdk_dir)
            .set_var("ANDROID_HOME", &sdk_dir)
            .set_var("ANDROID_SDK_ROOT", &sdk_dir);

        synth.apply(cmd)?;
        Ok(())
    }

    fn compile_kotlin(
        &self,
        kotlin_src_dirs: &[PathBuf],
        config: &AndroidPlatformConfig,
        artifacts: &ResolvedArtifacts,
    ) -> Result<()> {
        let android_jar = self.env.resolve_android_jar();

        let mut classpath_elements = vec![android_jar];
        if self.classes_out_dir.exists() {
            classpath_elements.push(self.classes_out_dir.clone());
        }
        classpath_elements.extend(artifacts.classpath_jars.clone());
        classpath_elements.extend(artifacts.compile_only_jars.clone());

        let sep = if cfg!(target_os = "windows") {
            ";"
        } else {
            ":"
        };
        let classpath_str = classpath_elements
            .into_iter()
            .map(|p| p.to_string_lossy().to_string())
            .collect::<Vec<_>>()
            .join(sep);

        let mut kt_files = Vec::new();
        let mut java_files = Vec::new();
        for dir in kotlin_src_dirs {
            if !dir.exists() {
                continue;
            }
            for entry in walkdir::WalkDir::new(dir) {
                let entry = entry.with_context(|| {
                    format!(
                        "Failed walking Kotlin/Java source directory `{}`",
                        dir.display()
                    )
                })?;
                if !entry.file_type().is_file() {
                    continue;
                }
                match entry.path().extension().and_then(|e| e.to_str()) {
                    Some("kt") => kt_files.push(entry.into_path()),
                    Some("java") => java_files.push(entry.into_path()),
                    _ => {}
                }
            }
        }

        if kt_files.is_empty() && java_files.is_empty() {
            return Ok(());
        }

        let jvm_target = config.jvm_target();

        if !kt_files.is_empty() {
            let kotlinc_bin = self.locate_kotlinc(config)?;
            // Write compiler arguments and source files into a response file (@argfile).
            // This avoids Windows cmd.exe /C quote-stripping issues that corrupt semicolons in -cp,
            // and avoids the Windows 8,191-character command line buffer limit.
            let argfile_path = self.classes_out_dir.join("kotlinc_args.txt");
            let mut argfile_content = String::new();
            argfile_content.push_str("-jvm-target\n");
            argfile_content.push_str(jvm_target);
            argfile_content.push('\n');
            argfile_content.push_str("-cp\n");
            argfile_content.push_str(&quote_jvm_argfile_token(&classpath_str));
            argfile_content.push('\n');
            argfile_content.push_str("-d\n");
            argfile_content.push_str(&quote_jvm_argfile_token(&crorust_common::sanitize_path(
                &self.classes_out_dir,
            )));
            argfile_content.push('\n');

            for src in kt_files.iter().chain(java_files.iter()) {
                argfile_content.push_str(&quote_jvm_argfile_token(&crorust_common::sanitize_path(
                    src,
                )));
                argfile_content.push('\n');
            }

            std::fs::write(&argfile_path, &argfile_content)
                .context("Failed writing kotlinc argument file")?;

            let mut cmd = crorust_common::create_platform_command(&kotlinc_bin);
            self.synthesize_java_env(&mut cmd)?;
            cmd.arg(format!("@{}", argfile_path.display()));

            let run_result = task::run(&mut cmd)
                .context("Failed while compiling Kotlin source files with kotlinc");
            let _ = std::fs::remove_file(&argfile_path);
            run_result?;
        }

        // kotlinc parses .java files for Kotlin-Java interop but does NOT emit .class files for them.
        // Invoke javac from the hermetic JDK to compile any user .java sources.
        if !java_files.is_empty() {
            let jdk_dir = self.locate_jdk()?;
            let javac_name = if cfg!(target_os = "windows") {
                "javac.exe"
            } else {
                "javac"
            };
            let javac_candidate = jdk_dir.join("bin").join(javac_name);
            let javac_bin = if javac_candidate.exists() {
                javac_candidate
            } else {
                which::which("javac").with_context(|| {
                    format!(
                        "Could not locate `javac` at `{}` or on PATH",
                        javac_candidate.display()
                    )
                })?
            };
            let javac_argfile = self.classes_out_dir.join("javac_args.txt");
            let mut javac_args = String::new();
            javac_args.push_str("-source\n");
            javac_args.push_str(jvm_target);
            javac_args.push('\n');
            javac_args.push_str("-target\n");
            javac_args.push_str(jvm_target);
            javac_args.push('\n');
            javac_args.push_str("-cp\n");
            javac_args.push_str(&quote_jvm_argfile_token(&classpath_str));
            javac_args.push('\n');
            javac_args.push_str("-d\n");
            javac_args.push_str(&quote_jvm_argfile_token(&crorust_common::sanitize_path(
                &self.classes_out_dir,
            )));
            javac_args.push('\n');
            for src in &java_files {
                javac_args.push_str(&quote_jvm_argfile_token(&crorust_common::sanitize_path(
                    src,
                )));
                javac_args.push('\n');
            }
            std::fs::write(&javac_argfile, &javac_args)
                .context("Failed writing javac argument file")?;

            let mut cmd = crorust_common::create_platform_command(&javac_bin);
            self.synthesize_java_env(&mut cmd)?;
            cmd.arg(format!("@{}", javac_argfile.display()));

            let run_result =
                task::run(&mut cmd).context("Failed while compiling Java source files with javac");
            let _ = std::fs::remove_file(&javac_argfile);
            run_result?;
        }
        Ok(())
    }

    fn ensure_desugar_tools(&self) -> Result<DesugarTools> {
        let tool_mgr = crate::toolchain::manager::ToolManager::new(self.env)?;

        let config_artifact =
            crate::toolchain::catalog::ToolCatalog::get_desugar_jdk_libs_config(
                crate::toolchain::catalog::DEFAULT_DESUGAR_VERSION,
            )
                .context("desugar_jdk_libs_configuration 2.1.4 not found in catalog")?;
        let config_dir = tool_mgr.ensure_tool(&config_artifact)?;
        let desugar_json = config_dir
            .join("META-INF")
            .join("desugar")
            .join("d8")
            .join("desugar.json");

        anyhow::ensure!(
            desugar_json.is_file(),
            "Expected desugar.json at `{}` but file was missing from extracted configuration archive",
            desugar_json.display()
        );

        // Collect all adapter conversion classfiles from the configuration archive (e.g. TimeConversions.class)
        let mut config_classes = Vec::new();
        for entry in walkdir::WalkDir::new(&config_dir) {
            let entry = entry.with_context(|| {
                format!(
                    "Failed walking desugar configuration directory `{}`",
                    config_dir.display()
                )
            })?;
            let path = entry.path();
            if path.is_file() && path.extension().is_some_and(|ext| ext == "class") {
                config_classes.push(path.to_path_buf());
            }
        }
        config_classes.sort();

        let libs_artifact = crate::toolchain::catalog::ToolCatalog::get_desugar_jdk_libs(
            crate::toolchain::catalog::DEFAULT_DESUGAR_VERSION,
        )
            .context("desugar_jdk_libs 2.1.4 not found in catalog")?;
        let libs_dir = tool_mgr.ensure_tool(&libs_artifact)?;
        let desugar_jdk_libs_jar = libs_dir.join("desugar_jdk_libs.jar");

        anyhow::ensure!(
            desugar_jdk_libs_jar.is_file(),
            "Expected desugar_jdk_libs.jar at `{}` but file was missing",
            desugar_jdk_libs_jar.display()
        );

        Ok(DesugarTools {
            desugar_json,
            desugar_jar: desugar_jdk_libs_jar,
            config_classes,
        })
    }

    fn compile_dex(
        &self,
        config: &AndroidPlatformConfig,
        artifacts: &ResolvedArtifacts,
    ) -> Result<Vec<PathBuf>> {
        let android_jar = self.env.resolve_android_jar();
        let min_sdk_val = config.resolved_sdk_levels().min_sdk;
        let min_sdk = min_sdk_val.to_string();

        let desugar_tools = if min_sdk_val < 26 {
            Some(self.ensure_desugar_tools()?)
        } else {
            None
        };

        let (r8_jar, use_r8_jar) = if desugar_tools.is_some() {
            let artifact = crate::toolchain::catalog::ToolCatalog::get_r8(
                crate::toolchain::catalog::DEFAULT_R8_VERSION,
            )
                .context("r8 9.5.26 not found in catalog for standalone desugaring")?;
            let tool_mgr = crate::toolchain::manager::ToolManager::new(self.env)?;
            let r8_dir = tool_mgr.ensure_tool(&artifact)?;
            (r8_dir.join("r8.jar"), true)
        } else if let Some(artifact) = crate::toolchain::catalog::ToolCatalog::get_r8(
            crate::toolchain::catalog::DEFAULT_R8_VERSION,
        ) {
            let tool_mgr = crate::toolchain::manager::ToolManager::new(self.env)?;
            if let Ok(r8_dir) = tool_mgr.ensure_tool(&artifact) {
                (r8_dir.join("r8.jar"), true)
            } else {
                (PathBuf::new(), false)
            }
        } else {
            (PathBuf::new(), false)
        };

        let mut cmd = if use_r8_jar {
            let java_bin = self.locate_java_executable()?;
            let mut c = crorust_common::create_platform_command(&java_bin);
            self.synthesize_java_env(&mut c)?;
            c.arg("-Xmx2G");
            c.arg("-cp").arg(&r8_jar).arg("com.android.tools.r8.D8");
            c
        } else {
            let d8_bin = self.env.locate_d8()?;
            let mut c = crorust_common::create_platform_command(&d8_bin);
            self.synthesize_java_env(&mut c)?;
            c
        };

        let mut class_files = Vec::new();
        for entry in walkdir::WalkDir::new(&self.classes_out_dir) {
            let entry = entry.with_context(|| {
                format!(
                    "Failed walking compiled classes directory `{}`",
                    self.classes_out_dir.display()
                )
            })?;
            let path = entry.into_path();
            if path.is_file() && path.extension().is_some_and(|ext| ext == "class") {
                class_files.push(path);
            }
        }
        class_files.sort();

        let mut d8_args: Vec<String> = vec![
            "--lib".to_string(),
            android_jar.to_string_lossy().into_owned(),
            "--min-api".to_string(),
            min_sdk.clone(),
            "--output".to_string(),
            self.dex_out_dir.to_string_lossy().into_owned(),
            // Remap missing types required only for interface desugaring from warnings to none.
            // Multiplatform libraries (such as coroutines AgentPremain or optional ASM in commons-compress)
            // contain desktop JVM code paths that reference classes that do not exist on Android.
            "--map-diagnostics:InterfaceDesugarMissingTypeDiagnostic".to_string(),
            "warning".to_string(),
            "none".to_string(),
        ];

        if let Some(ref dt) = desugar_tools {
            d8_args.push("--desugared-lib".to_string());
            d8_args.push(dt.desugar_json.to_string_lossy().into_owned());
        }

        for path in &class_files {
            d8_args.push(path.to_string_lossy().into_owned());
        }

        for jar in &artifacts.compile_only_jars {
            d8_args.push("--classpath".to_string());
            d8_args.push(jar.to_string_lossy().into_owned());
        }

        for jar in &artifacts.classpath_jars {
            d8_args.push(jar.to_string_lossy().into_owned());
        }

        // R8/D8's FlagFile.expandFlagFiles reads one literal argument per line
        // without stripping quotes or unescaping backslashes, so write tokens
        // verbatim rather than using JVM/javac @argfile quoting.
        let d8_argfile = self.env.target_platform_dir().join("d8.args");
        let _d8_argfile_guard = crorust_common::TempPathGuard::new(d8_argfile.clone());
        let mut d8_argfile_contents = String::new();
        for tok in &d8_args {
            anyhow::ensure!(
                !tok.contains('\n') && !tok.contains('\r'),
                "D8 argument contains newline and cannot be written to @d8.args: {tok:?}"
            );
            d8_argfile_contents.push_str(tok);
            d8_argfile_contents.push('\n');
        }
        std::fs::write(&d8_argfile, d8_argfile_contents)
            .with_context(|| format!("Failed writing D8 argfile at {}", d8_argfile.display()))?;

        cmd.arg(format!("@{}", d8_argfile.display()));

        task::run(&mut cmd).context("Failed while compiling DEX bytecode with d8")?;

        if let Some(ref dt) = desugar_tools {
            let desugar_temp = self.env.target_platform_dir().join("desugar_dex");
            if desugar_temp.exists() {
                let _ = std::fs::remove_dir_all(&desugar_temp);
            }
            std::fs::create_dir_all(&desugar_temp)?;
            let _desugar_temp_guard = crorust_common::TempPathGuard::new(desugar_temp.clone());

            let java_bin = self.locate_java_executable()?;
            let mut l8_cmd = crorust_common::create_platform_command(&java_bin);
            self.synthesize_java_env(&mut l8_cmd)?;
            l8_cmd.arg("-Xmx2G");
            l8_cmd
                .arg("-cp")
                .arg(&r8_jar)
                .arg("com.android.tools.r8.L8");

            l8_cmd.arg("--lib").arg(&android_jar);
            l8_cmd.arg("--min-api").arg(&min_sdk);
            l8_cmd.arg("--desugared-lib").arg(&dt.desugar_json);
            l8_cmd.arg("--output").arg(&desugar_temp);
            l8_cmd.arg(&dt.desugar_jar);

            // Pass all configuration adapter conversion classfiles (e.g. TimeConversions.class)
            for cls in &dt.config_classes {
                l8_cmd.arg(cls);
            }

            task::run(&mut l8_cmd)
                .context("Failed while compiling desugared library bytecode with L8")?;

            let mut existing_dex_count = 0usize;
            for entry in std::fs::read_dir(&self.dex_out_dir).with_context(|| {
                format!(
                    "Failed reading DEX output directory `{}`",
                    self.dex_out_dir.display()
                )
            })? {
                let entry = entry?;
                if entry.path().extension().is_some_and(|ext| ext == "dex") {
                    existing_dex_count += 1;
                }
            }

            let mut desugar_entries = Vec::new();
            for entry in std::fs::read_dir(&desugar_temp)? {
                let entry = entry?;
                let path = entry.path();
                if path.extension().is_some_and(|ext| ext == "dex") {
                    desugar_entries.push(path);
                }
            }
            sort_dex_paths(&mut desugar_entries);

            for desugar_dex in desugar_entries {
                existing_dex_count += 1;
                let target_name = if existing_dex_count == 1 {
                    "classes.dex".to_string()
                } else {
                    format!("classes{}.dex", existing_dex_count)
                };
                std::fs::copy(&desugar_dex, self.dex_out_dir.join(target_name))?;
            }
        }

        let mut dex_files = Vec::new();
        for entry in std::fs::read_dir(&self.dex_out_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().is_some_and(|ext| ext == "dex") {
                dex_files.push(path);
            }
        }
        sort_dex_paths(&mut dex_files);

        anyhow::ensure!(
            !dex_files.is_empty(),
            "d8 completed successfully but no `.dex` files were found in `{}`",
            self.dex_out_dir.display()
        );

        Ok(dex_files)
    }

    fn locate_kotlinc(&self, config: &AndroidPlatformConfig) -> Result<PathBuf> {
        let kotlin_ver = config.kotlin_version.as_deref().unwrap_or("2.1.0");
        let bin_name = if cfg!(target_os = "windows") {
            "kotlinc.bat"
        } else {
            "kotlinc"
        };

        // 1. Prefer the hermetic versioned ToolCatalog archive so the project's pinned
        //    `kotlin_version` is deterministic across developer machines and CI.
        if let Some(artifact) = crate::toolchain::catalog::ToolCatalog::get_kotlinc(kotlin_ver) {
            let tool_mgr = crate::toolchain::manager::ToolManager::new(self.env)?;
            if let Some(root) = tool_mgr.find_installed(&artifact) {
                let bin = root.join("bin").join(bin_name);
                if bin.exists() {
                    return Ok(bin);
                }
            }
            if !self.env.is_offline() {
                let root = tool_mgr.ensure_tool(&artifact)?;
                let bin = root.join("bin").join(bin_name);
                if bin.exists() {
                    return Ok(bin);
                }
            }
        }

        // 2. Fall back to system PATH when the requested version is not in ToolCatalog
        //    or when running offline without a cached hermetic installation.
        if self.env.host_sdk_discovery_enabled() {
            let path_candidates: &[&str] = if cfg!(target_os = "windows") {
                &["kotlinc.bat", "kotlinc.cmd", "kotlinc.exe", "kotlinc"]
            } else {
                &["kotlinc"]
            };
            for candidate in path_candidates {
                if let Ok(bin) = which::which(candidate) {
                    return Ok(bin);
                }
            }
        }

        anyhow::bail!(
            "kotlinc `{}` is not installed in the hermetic cache and not found on system PATH",
            kotlin_ver
        );
    }
}

/// Builds the merged `ResourceTableIr` across topological AAR `res/` directories, generated
/// overlay directories (`extra_res_dirs`), and the project's own `res/` directory (app `res/`
/// last so it overrides library and generated defaults), also registering any synthetic
/// `<aapt:attr>` sibling XML resources so they receive real IDs.
pub(crate) fn build_merged_resource_table(
    artifacts: &ResolvedArtifacts,
    app_res_dir: &Path,
    extra_res_dirs: &[PathBuf],
    root_package: &str,
) -> Result<
    Option<(
        crorust_android::ResourceTableIr,
        crorust_android::ResourceTreeIr,
    )>,
> {
    let mut pkg_res_dirs: Vec<(String, PathBuf)> = Vec::new();
    for res_dir in &artifacts.res_dirs {
        let parent = res_dir.parent();
        let pkg = parent
            .and_then(|p| {
                artifacts
                    .r_txt_files
                    .iter()
                    .find(|(_, r_path)| r_path.parent() == Some(p))
                    .map(|(pkg, _)| pkg.clone())
            })
            .unwrap_or_else(|| root_package.to_string());
        pkg_res_dirs.push((pkg, res_dir.clone()));
    }
    for extra_dir in extra_res_dirs {
        if extra_dir.is_dir() {
            pkg_res_dirs.push((root_package.to_string(), extra_dir.clone()));
        }
    }
    if app_res_dir.is_dir() {
        pkg_res_dirs.push((root_package.to_string(), app_res_dir.to_path_buf()));
    }
    if pkg_res_dirs.is_empty() {
        return Ok(None);
    }

    let (tree, mut ir) =
        crorust_android::ResourceTreeIr::collect_pkg_res_dirs_with_table(&pkg_res_dirs)?;

    // Register any `<aapt:attr>` inline sibling resources into `ir` so they get real 0x7f IDs.
    let file_map = &tree.file_resources;
    for ((res_type, qualifier, base_name), (src_path, apk_rel_path)) in file_map {
        if res_type == "raw" || !src_path.extension().is_some_and(|e| e == "xml") {
            continue;
        }
        let raw_bytes = std::fs::read(src_path).with_context(|| {
            format!(
                "Failed reading XML resource `{}` while scanning for <aapt:attr>",
                src_path.display()
            )
        })?;
        if crorust_android::is_binary_axml(&raw_bytes) {
            continue;
        }
        let Ok(xml_str) = std::str::from_utf8(&raw_bytes) else {
            continue;
        };
        if let Ok(split) = crorust_android::split_aapt_inline_attrs(xml_str, res_type, base_name) {
            if !split.synthetic_siblings.is_empty() {
                let cfg =
                    crorust_android::ResourceConfig::parse_qualifier(qualifier).unwrap_or_default();
                let folder = apk_rel_path
                    .strip_prefix("res/")
                    .and_then(|r| r.split_once('/'))
                    .map(|(f, _)| f)
                    .unwrap_or(res_type.as_str());
                for (sib_name, _) in split.synthetic_siblings {
                    ir.insert_entry(
                        res_type.clone(),
                        sib_name.clone(),
                        cfg.clone(),
                        crorust_android::ResourceValueIr::FileRef {
                            relative_path: format!("res/{folder}/{sib_name}.xml"),
                            is_proto_xml: true,
                        },
                    );
                }
            }
        }
    }

    Ok(Some((ir, tree)))
}

/// Reconstructs `ResourceSymbols` (including full merged `ResourceTableIr`) from `R.txt` files
/// and `res/` directories — used on `.dex_stamp` cache hits so cached builds never lose `values.xml`.
#[cfg(test)]
pub(crate) fn build_resource_symbols(
    artifacts: &ResolvedArtifacts,
    app_res_dir: &Path,
    root_package: &str,
) -> Result<crorust_android::ResourceSymbols> {
    let (symbols, _) =
        build_resource_symbols_with_tree(artifacts, app_res_dir, &[], root_package)?;
    Ok(symbols)
}

pub(crate) fn build_resource_symbols_with_tree(
    artifacts: &ResolvedArtifacts,
    app_res_dir: &Path,
    extra_res_dirs: &[PathBuf],
    root_package: &str,
) -> Result<(
    crorust_android::ResourceSymbols,
    Option<crorust_android::ResourceTreeIr>,
)> {
    let (table_ir, tree_ir) = match build_merged_resource_table(
        artifacts,
        app_res_dir,
        extra_res_dirs,
        root_package,
    )? {
        Some((table, tree)) => (Some(table), Some(tree)),
        None => (None, None),
    };
    let mut generator = RClassGenerator::parse(&artifacts.r_txt_files)?;
    if let Some(ref ir) = table_ir {
        generator.merge_resource_table_ir(ir, root_package);
    }
    let symbols = generator.export_resource_symbols_with_ir(table_ir)?;
    Ok((symbols, tree_ir))
}

/// Combines manifest dependencies with the contents of `crorust-mvn.lock` (when present)
/// so both incremental packaging checks and DEX compilation invalidate on lockfile updates.
pub(crate) fn deps_with_lockfile(dependencies: &[String], package_root: &Path) -> Vec<String> {
    let mut deps = dependencies.to_vec();
    let lockfile_path = package_root.join(crorust_mvn::MAVEN_LOCKFILE_NAME);
    if let Ok(lock_contents) = std::fs::read_to_string(&lockfile_path) {
        deps.push(lock_contents);
    }
    deps
}
