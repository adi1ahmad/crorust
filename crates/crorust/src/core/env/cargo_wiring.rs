use super::SessionExecutionContext;
use crate::cargo::{CargoCompilationEnvironment, CompilationCrateKind};
use crate::core::target::{
    AppleTargetEnv, LinuxLibcVariant, TargetArch, TargetCompilationUnit, TargetPlatform,
};
use anyhow::Result;
use std::path::{Path, PathBuf};

impl SessionExecutionContext {
    /// Configures a Cargo invocation environment with target sysroots, linkers, and SDK variables.
    pub fn prepare_cargo_compilation(
        &self,
        target: TargetCompilationUnit,
        target_dir: &Path,
    ) -> Result<CargoCompilationEnvironment> {
        let mut builder = self
            .cargo_session()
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
        if target.target_linux_libc() == Some(LinuxLibcVariant::Musl) {
            let musl_sysroot = self.linux_musl_sysroot_for(target.target_arch());
            cargo.attach_linux_musl_toolchain(
                target,
                musl_sysroot.as_deref(),
                self.host_sdk_discovery_enabled(),
            )?;
        } else if !target.targets_current_host()? {
            let sysroot = self.linux_sysroot_for(target.target_arch());
            if sysroot.exists() {
                cargo.attach_linux_sysroot(&sysroot, target)?;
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

        let sdk_dir = self.locate_android_sdk();
        cargo.set_env_var("ANDROID_HOME", &sdk_dir);
        cargo.set_env_var("ANDROID_SDK_ROOT", &sdk_dir);

        let android_jar = self.resolve_android_jar();
        if android_jar.is_file() {
            cargo.set_env_var("ANDROID_JAR", &android_jar);
        }

        if let Some(r8_artifact) = crate::toolchain::catalog::ToolCatalog::get_r8(
            crate::toolchain::catalog::DEFAULT_R8_VERSION,
        ) {
            if let Some(r8_dir) = crate::toolchain::manager::ToolManager::find_installed_in(
                self.cache_directory(),
                self.cargo_session().host_triple(),
                &r8_artifact,
            ) {
                let r8_jar = r8_dir.join("r8.jar");
                if r8_jar.is_file() {
                    cargo.set_env_var("ANDROID_D8_JAR", &r8_jar);
                }
            }
        }

        let jdk_dir = self.locate_java_jdk().or_else(|| {
            let host_platform = TargetPlatform::detect_host().ok()?;
            let host_arch = TargetArch::detect_host().ok()?;
            let jdk_artifact =
                crate::toolchain::catalog::ToolCatalog::get_jdk(host_platform, host_arch)?;
            crate::toolchain::manager::ToolManager::find_installed_in(
                self.cache_directory(),
                self.cargo_session().host_triple(),
                &jdk_artifact,
            )
        });
        if let Some(jdk_dir) = jdk_dir {
            cargo.set_env_var("JAVA_HOME", &jdk_dir);
            cargo.prepend_path_dir(jdk_dir.join("bin"));
        }

        // Export WRY_ANDROID_* and TAURI_ANDROID_* so `wry` and `tauri` build.rs scripts
        // emit their Kotlin bridge classes into per-app subdirectories before kotlinc runs.
        let gen_root = self.android_generated_kotlin_root();
        let wry_kotlin_dir = gen_root.join("wry");
        let tauri_kotlin_dir = gen_root.join("tauri");

        let android_cfg = self.manifest_config().android_platform_config();
        let bridge_package = resolve_android_bridge_package(android_cfg, self.app_name());
        let bridge_library = self
            .cargo_session()
            .package_manifest_data()
            .lib
            .as_ref()
            .and_then(|l| l.name.as_deref())
            .unwrap_or_else(|| self.app_name())
            .replace('-', "_");

        // Clear stale generated Kotlin files if the target package or library name changed.
        let stamp_path = gen_root.join(".bridge_env_stamp");
        let expected_stamp = format!("{bridge_package}\n{bridge_library}\n");
        let prev_stamp = std::fs::read_to_string(&stamp_path).ok();
        if prev_stamp.as_deref() != Some(expected_stamp.as_str()) {
            let _ = std::fs::remove_dir_all(&wry_kotlin_dir);
            let _ = std::fs::remove_dir_all(&tauri_kotlin_dir);
        }

        std::fs::create_dir_all(&wry_kotlin_dir)?;
        std::fs::create_dir_all(&tauri_kotlin_dir)?;
        std::fs::write(&stamp_path, &expected_stamp)?;

        cargo.set_env_var("WRY_ANDROID_PACKAGE", &bridge_package);
        cargo.set_env_var("WRY_ANDROID_LIBRARY", &bridge_library);
        cargo.set_env_var("WRY_ANDROID_KOTLIN_FILES_OUT_DIR", &wry_kotlin_dir);

        cargo.set_env_var("TAURI_ANDROID_PACKAGE", &bridge_package);
        cargo.set_env_var("TAURI_ANDROID_LIBRARY", &bridge_library);
        cargo.set_env_var("TAURI_ANDROID_KOTLIN_FILES_OUT_DIR", &tauri_kotlin_dir);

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
            .is_some()
            || self
                .manifest_config()
                .toolchain()
                .get_windows_sdk_override()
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
        let has_explicit_sdk = self.manifest_config().macos_platform_config().sdk.is_some()
            || self
                .manifest_config()
                .toolchain()
                .get_macos_sdk_override()
                .is_some();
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

    /// Resolves the compiled Cargo output path for `target` and `crate_kind` under `target_dir`.
    pub fn resolve_cargo_artifact(
        &self,
        target_dir: &Path,
        target: TargetCompilationUnit,
        crate_kind: CompilationCrateKind,
    ) -> Result<PathBuf> {
        self.cargo_session()
            .resolve_compiled_artifact_path(target_dir, target, None, crate_kind)
    }
}

fn resolve_android_bridge_package(
    android_cfg: &crate::config::AndroidPlatformConfig,
    app_name: &str,
) -> String {
    let activity_name = android_cfg
        .activity
        .as_ref()
        .and_then(|a| a.name.as_deref())
        .or_else(|| {
            android_cfg
                .manifest
                .application
                .activities
                .first()
                .and_then(|a| a.name.as_deref())
        });

    if let Some(name) = activity_name {
        let is_framework_activity = name == "android.app.NativeActivity"
            || name == "com.google.androidgamesdk.GameActivity";
        if !is_framework_activity {
            if let Some((pkg_prefix, _class_name)) = name.rsplit_once('.') {
                if !pkg_prefix.is_empty() {
                    return pkg_prefix.to_string();
                }
            }
        }
    }

    android_cfg
        .manifest
        .package
        .clone()
        .unwrap_or_else(|| app_name.replace('-', "_"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::target::TargetArch;
    use crate::{CargoPipelineArguments, ProjectBuildArguments};

    /// Creates a self-contained mock Android NDK inside a test's TempDir so
    /// `resolve_android_ndk()` selects Tier 1 (`manifest.toml` `[android].ndk`)
    /// and never touches a host-preinstalled `ANDROID_NDK_HOME`.
    fn create_mock_android_ndk(ndk_root: &Path, api_level: u32) -> PathBuf {
        let host_tag = if cfg!(target_os = "windows") {
            "windows-x86_64"
        } else if cfg!(target_os = "macos") {
            "darwin-x86_64"
        } else {
            "linux-x86_64"
        };
        let prebuilt = ndk_root.join("toolchains/llvm/prebuilt").join(host_tag);
        let ndk_sysroot = prebuilt.join("sysroot");
        let ndk_bin = prebuilt.join("bin");
        std::fs::create_dir_all(
            ndk_sysroot.join(format!("usr/lib/aarch64-linux-android/{api_level}")),
        )
        .unwrap();
        std::fs::create_dir_all(&ndk_bin).unwrap();
        for tool in ["clang", "clang++", "llvm-ar", "ld.lld"] {
            let tool_path = ndk_bin.join(crorust_common::host_executable_name(tool));
            std::fs::write(&tool_path, b"#!/bin/sh\n").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&tool_path, std::fs::Permissions::from_mode(0o755))
                    .unwrap();
            }
        }
        ndk_sysroot
    }

    #[test]
    fn android_cargo_compilation_exports_sdk_d8_and_jdk_env() {
        let temp = tempfile::tempdir().unwrap();
        let project_root = temp.path().join("app");
        let cache_root = temp.path().join("cache");
        let sdk_root = temp.path().join("android-sdk");
        let ndk_root = temp.path().join("android-ndk");
        create_mock_android_ndk(&ndk_root, 24);
        std::fs::create_dir_all(project_root.join("src")).unwrap();
        std::fs::write(
            project_root.join("Cargo.toml"),
            "[package]\nname = \"dummy-android\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(project_root.join("src/lib.rs"), "").unwrap();
        std::fs::write(
            project_root.join("manifest.toml"),
            format!(
                "[android]\nsdk = \"{}\"\nndk = \"{}\"\ncompile_sdk = 35\nmin_sdk = 24\n",
                crate::sanitize_path(&sdk_root),
                crate::sanitize_path(&ndk_root),
            ),
        )
        .unwrap();

        let platform_dir = sdk_root.join("platforms").join("android-35");
        std::fs::create_dir_all(&platform_dir).unwrap();
        let android_jar = platform_dir.join("android.jar");
        std::fs::write(&android_jar, b"jar").unwrap();

        let args = ProjectBuildArguments {
            cargo: CargoPipelineArguments {
                package: None,
                bin: None,
                project: None,
                manifest_path: Some(project_root.join("Cargo.toml")),
                target_dir: None,
                offline: true,
                features: Vec::new(),
                no_default_features: false,
                project_cache: false,
                global_cache: false,
                cache_dir: Some(cache_root.clone()),
                skip_artifact_verification: false,
            },
            build_target: <crate::PlatformTargetArguments as clap::Parser>::parse_from([
                "crorust",
                "--platform",
                "android",
                "--arch",
                "arm64",
            ]),
            verbose: false,
        };
        let ctx = SessionExecutionContext::new(args).unwrap();

        let ndk_sysroot = ctx.resolve_android_ndk();
        assert!(
            ndk_sysroot.starts_with(&ndk_root),
            "test must use temp mock NDK, got {}",
            ndk_sysroot.display()
        );

        let tool_mgr = crate::toolchain::manager::ToolManager::new(&ctx).unwrap();
        let r8_artifact = crate::toolchain::catalog::ToolCatalog::get_r8(
            crate::toolchain::catalog::DEFAULT_R8_VERSION,
        )
        .unwrap();
        let r8_dir = tool_mgr.canonical_install_dir(&r8_artifact);
        std::fs::create_dir_all(&r8_dir).unwrap();
        std::fs::write(r8_dir.join(".complete"), b"").unwrap();
        let r8_jar = r8_dir.join("r8.jar");
        std::fs::write(&r8_jar, b"r8").unwrap();

        let host_platform = TargetPlatform::detect_host().unwrap();
        let host_arch = TargetArch::detect_host().unwrap();
        let jdk_artifact =
            crate::toolchain::catalog::ToolCatalog::get_jdk(host_platform, host_arch).unwrap();
        let jdk_dir = tool_mgr.canonical_install_dir(&jdk_artifact);
        let jdk_bin = jdk_dir.join("bin");
        std::fs::create_dir_all(&jdk_bin).unwrap();
        std::fs::write(jdk_dir.join(".complete"), b"").unwrap();
        std::fs::write(
            jdk_bin.join(crorust_common::host_executable_name("javac")),
            b"",
        )
        .unwrap();

        let unit = TargetCompilationUnit::new(
            TargetPlatform::Android,
            TargetArch::Arm64,
            crate::TargetOpt::Debug,
        );
        let env = ctx
            .prepare_cargo_compilation(unit, &temp.path().join("target"))
            .unwrap();
        let envs = env.command_envs_for_test();
        let get_env = |k: &str| {
            envs.iter()
                .find(|(key, _)| key == k)
                .and_then(|(_, v)| v.clone())
        };

        assert_eq!(
            get_env("ANDROID_HOME").map(PathBuf::from).as_deref(),
            Some(sdk_root.as_path())
        );
        assert_eq!(
            get_env("ANDROID_SDK_ROOT").map(PathBuf::from).as_deref(),
            Some(sdk_root.as_path())
        );
        assert_eq!(
            get_env("ANDROID_JAR").map(PathBuf::from).as_deref(),
            Some(android_jar.as_path())
        );
        assert_eq!(
            get_env("ANDROID_D8_JAR").map(PathBuf::from).as_deref(),
            Some(r8_jar.as_path())
        );
        assert!(get_env("JAVA_HOME").is_some());
        assert!(env
            .extra_path_dirs_for_test()
            .iter()
            .any(|p| p.ends_with("bin")));
        assert_eq!(
            get_env("WRY_ANDROID_LIBRARY"),
            Some("dummy_android".to_string())
        );
        assert_eq!(
            get_env("WRY_ANDROID_PACKAGE"),
            Some("com.example.dummy_android".to_string())
        );
        let wry_kotlin = get_env("WRY_ANDROID_KOTLIN_FILES_OUT_DIR").unwrap();
        assert!(
            wry_kotlin.ends_with("generated_kotlin/dummy_android/wry")
                || wry_kotlin.ends_with("generated_kotlin\\dummy_android\\wry")
        );
        assert!(Path::new(&wry_kotlin).is_dir());
        let tauri_kotlin = get_env("TAURI_ANDROID_KOTLIN_FILES_OUT_DIR").unwrap();
        assert!(
            tauri_kotlin.ends_with("generated_kotlin/dummy_android/tauri")
                || tauri_kotlin.ends_with("generated_kotlin\\dummy_android\\tauri")
        );
        assert!(Path::new(&tauri_kotlin).is_dir());
        assert_eq!(
            get_env("TAURI_ANDROID_LIBRARY"),
            Some("dummy_android".to_string())
        );
        assert_eq!(
            get_env("TAURI_ANDROID_PACKAGE"),
            Some("com.example.dummy_android".to_string())
        );
    }

    #[test]
    fn android_cargo_compilation_sets_dioxus_wry_package_for_dev_dioxus_activity() {
        let temp = tempfile::tempdir().unwrap();
        let project_root = temp.path().join("app");
        let cache_root = temp.path().join("cache");
        let sdk_root = temp.path().join("android-sdk");
        let ndk_root = temp.path().join("android-ndk");
        create_mock_android_ndk(&ndk_root, 24);
        std::fs::create_dir_all(project_root.join("src")).unwrap();
        std::fs::write(
            project_root.join("Cargo.toml"),
            "[package]\nname = \"crorust-dioxus\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(project_root.join("src/lib.rs"), "").unwrap();
        std::fs::write(
            project_root.join("manifest.toml"),
            format!(
                "[android]\nsdk = \"{}\"\nndk = \"{}\"\ncompile_sdk = 35\nmin_sdk = 24\n\n[android.activity]\ntype = \"custom\"\nname = \"dev.dioxus.main.MainActivity\"\n\n[android.manifest]\npackage = \"com.example.dioxusapp\"\n",
                crate::sanitize_path(&sdk_root),
                crate::sanitize_path(&ndk_root),
            ),
        )
        .unwrap();

        let args = ProjectBuildArguments {
            cargo: CargoPipelineArguments {
                package: None,
                bin: None,
                project: None,
                manifest_path: Some(project_root.join("Cargo.toml")),
                target_dir: None,
                offline: true,
                features: Vec::new(),
                no_default_features: false,
                project_cache: false,
                global_cache: false,
                cache_dir: Some(cache_root),
                skip_artifact_verification: false,
            },
            build_target: <crate::PlatformTargetArguments as clap::Parser>::parse_from([
                "crorust",
                "--platform",
                "android",
                "--arch",
                "arm64",
            ]),
            verbose: false,
        };
        let ctx = SessionExecutionContext::new(args).unwrap();
        let ndk_sysroot = ctx.resolve_android_ndk();
        assert!(
            ndk_sysroot.starts_with(&ndk_root),
            "test must use temp mock NDK, got {}",
            ndk_sysroot.display()
        );

        let unit = TargetCompilationUnit::new(
            TargetPlatform::Android,
            TargetArch::Arm64,
            crate::TargetOpt::Debug,
        );
        let env = ctx
            .prepare_cargo_compilation(unit, &temp.path().join("target"))
            .unwrap();
        let envs = env.command_envs_for_test();
        let get_env = |k: &str| {
            envs.iter()
                .find(|(key, _)| key == k)
                .and_then(|(_, v)| v.clone())
        };
        assert_eq!(
            get_env("WRY_ANDROID_PACKAGE"),
            Some("dev.dioxus.main".to_string())
        );
        assert_eq!(
            get_env("WRY_ANDROID_LIBRARY"),
            Some("crorust_dioxus".to_string())
        );
        assert_eq!(
            get_env("TAURI_ANDROID_PACKAGE"),
            Some("dev.dioxus.main".to_string())
        );
        assert_eq!(
            get_env("TAURI_ANDROID_LIBRARY"),
            Some("crorust_dioxus".to_string())
        );
    }

    #[test]
    fn android_cargo_compilation_derives_custom_activity_package_and_cleans_stale_files() {
        let temp = tempfile::tempdir().unwrap();
        let project_root = temp.path().join("app");
        let cache_root = temp.path().join("cache");
        let sdk_root = temp.path().join("android-sdk");
        let ndk_root = temp.path().join("android-ndk");
        create_mock_android_ndk(&ndk_root, 24);
        std::fs::create_dir_all(project_root.join("src")).unwrap();
        std::fs::write(
            project_root.join("Cargo.toml"),
            "[package]\nname = \"my-tauri-app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(project_root.join("src/lib.rs"), "").unwrap();

        let platform_dir = sdk_root.join("platforms").join("android-35");
        std::fs::create_dir_all(&platform_dir).unwrap();
        std::fs::write(platform_dir.join("android.jar"), b"jar").unwrap();

        let make_ctx = |activity_name: &str| {
            std::fs::write(
                project_root.join("manifest.toml"),
                format!(
                    "[android]\nsdk = \"{}\"\nndk = \"{}\"\ncompile_sdk = 35\nmin_sdk = 24\n[android.activity]\ntype = \"custom\"\nname = \"{activity_name}\"\n[android.manifest]\npackage = \"com.acme.app\"\n",
                    crate::sanitize_path(&sdk_root),
                    crate::sanitize_path(&ndk_root),
                ),
            )
            .unwrap();
            let args = ProjectBuildArguments {
                cargo: CargoPipelineArguments {
                    package: None,
                    bin: None,
                    project: None,
                    manifest_path: Some(project_root.join("Cargo.toml")),
                    target_dir: None,
                    offline: true,
                    features: Vec::new(),
                    no_default_features: false,
                    project_cache: false,
                    global_cache: false,
                    cache_dir: Some(cache_root.clone()),
                    skip_artifact_verification: false,
                },
                build_target: <crate::PlatformTargetArguments as clap::Parser>::parse_from([
                    "crorust",
                    "--platform",
                    "android",
                    "--arch",
                    "arm64",
                ]),
                verbose: false,
            };
            SessionExecutionContext::new(args).unwrap()
        };

        let unit = TargetCompilationUnit::new(
            TargetPlatform::Android,
            TargetArch::Arm64,
            crate::TargetOpt::Debug,
        );
        let target_dir = temp.path().join("target");
        let ctx1 = make_ctx("com.acme.custom.MainActivity");
        let ndk_sysroot = ctx1.resolve_android_ndk();
        assert!(
            ndk_sysroot.starts_with(&ndk_root),
            "test must use temp mock NDK, got {}",
            ndk_sysroot.display()
        );
        let env1 = ctx1.prepare_cargo_compilation(unit, &target_dir).unwrap();
        let envs1 = env1.command_envs_for_test();
        let get_env1 = |k: &str| {
            envs1
                .iter()
                .find(|(key, _)| key == k)
                .and_then(|(_, v)| v.clone())
        };
        assert_eq!(
            get_env1("TAURI_ANDROID_PACKAGE"),
            Some("com.acme.custom".to_string())
        );
        let wry_dir = PathBuf::from(get_env1("WRY_ANDROID_KOTLIN_FILES_OUT_DIR").unwrap());
        let stale_file = wry_dir.join("StaleOld.kt");
        std::fs::write(&stale_file, "stale").unwrap();
        assert!(stale_file.exists());

        // Change activity package and re-run wiring; stale file must be cleaned.
        let ctx2 = make_ctx("com.acme.next.MainActivity");
        let _ = ctx2.prepare_cargo_compilation(unit, &target_dir).unwrap();
        assert!(!stale_file.exists());
    }

    #[test]
    fn android_cargo_compilation_supports_older_pinned_ndk_r26d() {
        let _guard = crate::core::env::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let temp = tempfile::tempdir().unwrap();
        let project_root = temp.path().join("app");
        let cache_root = temp.path().join("cache");
        let sdk_root = temp.path().join("android-sdk");
        std::fs::create_dir_all(project_root.join("src")).unwrap();
        std::fs::write(
            project_root.join("Cargo.toml"),
            "[package]\nname = \"dummy-old-ndk\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(project_root.join("src/lib.rs"), "").unwrap();
        std::fs::write(
            project_root.join("manifest.toml"),
            format!(
                "[android]\nsdk = \"{}\"\ncompile_sdk = 35\nmin_sdk = 24\nndk_version = \"26.3.11579264\"\n",
                crate::sanitize_path(&sdk_root)
            ),
        )
        .unwrap();

        let platform_dir = sdk_root.join("platforms").join("android-35");
        std::fs::create_dir_all(&platform_dir).unwrap();
        std::fs::write(platform_dir.join("android.jar"), b"jar").unwrap();

        let ndk_root = sdk_root.join("ndk").join("26.3.11579264");
        create_mock_android_ndk(&ndk_root, 21);
        std::fs::write(
            ndk_root.join("source.properties"),
            "Pkg.Desc = Android NDK\nPkg.Revision = 26.3.11579264\nPkg.ReleaseName = r26d\n",
        )
        .unwrap();

        let args = ProjectBuildArguments {
            cargo: CargoPipelineArguments {
                package: None,
                bin: None,
                project: None,
                manifest_path: Some(project_root.join("Cargo.toml")),
                target_dir: None,
                offline: true,
                features: Vec::new(),
                no_default_features: false,
                project_cache: false,
                global_cache: false,
                cache_dir: Some(cache_root),
                skip_artifact_verification: false,
            },
            build_target: <crate::PlatformTargetArguments as clap::Parser>::parse_from([
                "crorust",
                "--platform",
                "android",
                "--arch",
                "arm64",
            ]),
            verbose: false,
        };
        let ctx = SessionExecutionContext::new(args).unwrap();
        assert!(ctx.resolve_android_ndk().starts_with(&ndk_root));

        let unit = TargetCompilationUnit::new(
            TargetPlatform::Android,
            TargetArch::Arm64,
            crate::TargetOpt::Debug,
        );
        let env = ctx
            .prepare_cargo_compilation(unit, &temp.path().join("target"))
            .unwrap();
        let rustflags = env.build_encoded_rustflags();
        assert!(
            rustflags.contains("--target=aarch64-linux-android21"),
            "Expected older NDK API 21 target in RUSTFLAGS: {rustflags}"
        );
        let envs = env.command_envs_for_test();
        assert!(envs.iter().any(|(k, _)| k == "ANDROID_HOME"));
        assert!(envs.iter().any(|(k, _)| k == "ANDROID_JAR"));
    }

    #[test]
    fn linux_musl_configures_llvm_cc_ar_and_linker() {
        let _guard = crate::core::env::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let temp = tempfile::tempdir().unwrap();
        let project_root = temp.path().join("app");
        let cache_root = temp.path().join("cache");
        std::fs::create_dir_all(project_root.join("src")).unwrap();
        std::fs::write(
            project_root.join("Cargo.toml"),
            "[package]\nname = \"dummy-musl\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(project_root.join("src/lib.rs"), "").unwrap();

        let args = ProjectBuildArguments {
            cargo: CargoPipelineArguments {
                package: None,
                bin: None,
                project: None,
                manifest_path: Some(project_root.join("Cargo.toml")),
                target_dir: None,
                offline: true,
                features: Vec::new(),
                no_default_features: false,
                project_cache: false,
                global_cache: false,
                cache_dir: Some(cache_root),
                skip_artifact_verification: false,
            },
            build_target: <crate::PlatformTargetArguments as clap::Parser>::parse_from([
                "crorust",
                "--platform",
                "linux",
                "--arch",
                "x64",
                "--musl",
            ]),
            verbose: false,
        };
        let ctx = SessionExecutionContext::new(args).unwrap();
        let unit = TargetCompilationUnit::new(
            TargetPlatform::Linux,
            TargetArch::X64,
            crate::TargetOpt::Release,
        )
        .with_linux_libc(crate::core::target::LinuxLibcVariant::Musl);

        let mut env = ctx
            .prepare_cargo_compilation(unit, &temp.path().join("target"))
            .unwrap();
        env.finalize_environment().unwrap();

        let envs: std::collections::HashMap<String, String> = env
            .command_envs_for_test()
            .into_iter()
            .filter_map(|(k, v)| v.map(|val| (k, val)))
            .collect();

        assert!(
            envs.contains_key("CC_x86_64-unknown-linux-musl"),
            "CC_x86_64-unknown-linux-musl must be set for musl"
        );
        assert!(
            envs.contains_key("CXX_x86_64-unknown-linux-musl"),
            "CXX_x86_64-unknown-linux-musl must be set for musl"
        );
        assert!(
            envs.contains_key("AR_x86_64-unknown-linux-musl"),
            "AR_x86_64-unknown-linux-musl must be set for musl"
        );
        assert!(
            envs.contains_key("CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER"),
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER must be set for musl"
        );
        let rustflags = env.build_encoded_rustflags();
        assert!(
            rustflags.contains("-fuse-ld=lld"),
            "RUSTFLAGS must configure lld for musl: {rustflags}"
        );
        let cflags = envs
            .get("CFLAGS_x86_64-unknown-linux-musl")
            .expect("CFLAGS_x86_64-unknown-linux-musl must be set");
        assert!(
            cflags.contains("--target=x86_64-unknown-linux-musl"),
            "CFLAGS must include --target=x86_64-unknown-linux-musl: {cflags}"
        );
    }
}
