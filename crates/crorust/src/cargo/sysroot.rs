use super::env_builder::CargoCompilationEnvironment;
use crate::{TargetArch, TargetCompilationUnit};
use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

impl CargoCompilationEnvironment {
    pub fn attach_android_ndk_sysroot(
        &mut self,
        ndk_sysroot: &Path,
        minimum_sdk_level: u32,
    ) -> Result<()> {
        let canonical_sysroot = dunce::canonicalize(ndk_sysroot)?;
        let ndk_abi_triple = self.target.android_ndk_triple();
        assert_eq!(Some(ndk_abi_triple), self.target_triple);

        let lib_dir = canonical_sysroot
            .join("usr")
            .join("lib")
            .join(ndk_abi_triple);

        let mut available_sdks = Vec::new();
        if let Ok(entries) = std::fs::read_dir(&lib_dir) {
            for entry in entries.flatten() {
                if let Ok(sdk_num) = entry.file_name().to_string_lossy().parse::<u32>() {
                    available_sdks.push(sdk_num);
                }
            }
        }

        let chosen_sdk_level = available_sdks
            .iter()
            .copied()
            .filter(|&level| level <= minimum_sdk_level)
            .max()
            .or_else(|| available_sdks.iter().copied().min())
            .with_context(|| {
                format!(
                    "Android NDK directory `{}` contains no API level libraries",
                    lib_dir.display()
                )
            })?;

        let versioned_ndk_target = format!("{ndk_abi_triple}{chosen_sdk_level}");
        // The NDK ships its own llvm-ar next to clang: <ndk>/toolchains/llvm/prebuilt/<host>/bin
        let ndk_bin: Vec<PathBuf> = canonical_sysroot
            .parent()
            .map(|p| vec![p.join("bin")])
            .unwrap_or_default();
        self.configure_llvm_toolchain(Some("lld"), &ndk_bin)?;
        self.configure_sysroot_path(&canonical_sysroot);

        self.append_c_compiler_flag(&format!("--target={versioned_ndk_target}"));
        self.append_cxx_compiler_flag("-stdlib=libc++");

        let api_lib_dir = lib_dir.join(chosen_sdk_level.to_string());
        let clean_api_lib = crorust_common::sanitize_path(&api_lib_dir);
        let clean_lib = crorust_common::sanitize_path(&lib_dir);

        self.append_linker_arg(&format!("--target={versioned_ndk_target}"));
        self.append_linker_arg(&format!("-B{clean_api_lib}"));
        self.append_linker_arg(&format!("-L{clean_api_lib}"));
        self.append_linker_arg(&format!("-L{clean_lib}"));

        if let Some(runtime_lib_dir) =
            find_ndk_clang_lib_dir(&canonical_sysroot, self.target.target_arch())
        {
            let clean_runtime = crorust_common::sanitize_path(&runtime_lib_dir);
            self.append_linker_arg(&format!("-L{clean_runtime}"));
        }

        Ok(())
    }

    pub fn attach_windows_sdk_sysroot(
        &mut self,
        sdk_root: &Path,
        target: TargetCompilationUnit,
    ) -> Result<()> {
        let canonical_root = dunce::canonicalize(sdk_root)?;
        let (primary_arch, fallback_arch) = match target.target_arch() {
            TargetArch::X64 => ("x86_64", "x64"),
            TargetArch::Arm64 => ("aarch64", "arm64"),
        };
        let resolve_case_insensitive = |relative: &str| -> PathBuf {
            crorust_common::case_fold_lookup(&canonical_root, Path::new(relative))
                .unwrap_or_else(|| canonical_root.join(relative))
        };
        let primary_crt_lib = resolve_case_insensitive(&format!("crt/lib/{primary_arch}"));
        let arch_dir_name = if primary_crt_lib.is_dir() {
            primary_arch
        } else {
            fallback_arch
        };

        self.configure_msvc_toolchain()?;

        // Suppress MSVC STL1000 static assertion ("Unexpected compiler version, expected Clang 19.0.0 or newer")
        // when compiling C++ sources (e.g. libmimalloc-sys) with Clang 18 on Linux/macOS cross-compilation hosts.
        self.define_macro_constant("_ALLOW_COMPILER_AND_STL_VERSION_MISMATCH", "1");

        let include_crt = resolve_case_insensitive("crt/include");
        let include_um = resolve_case_insensitive("sdk/include/um");
        let include_ucrt = resolve_case_insensitive("sdk/include/ucrt");
        let include_shared = resolve_case_insensitive("sdk/include/shared");

        // Export staged SDK include paths via semicolon-separated `INCLUDE` so both `clang-cl`
        // and GNU-driver `clang --target=*-pc-windows-msvc` (invoked directly by crates like `ring`)
        // find CRT/UCRT/Win32 headers (e.g. `assert.h`). Route `-imsvc` and `-vfsoverlay` via `CL`
        // for `clang-cl` and `-isystem` / `-ivfsoverlay` via `BINDGEN_EXTRA_CLANG_ARGS` for
        // `bindgen` (libclang, GNU-driver) without placing MSVC-only flags into `CFLAGS`.
        for inc in [&include_crt, &include_um, &include_ucrt, &include_shared] {
            let clean = crorust_common::sanitize_path(inc);
            self.append_msvc_include_dir(&clean);
            self.append_msvc_cl_flag(&format!("-imsvc{clean}"));
            self.append_bindgen_clang_flag("-isystem");
            self.append_bindgen_clang_flag(&clean);
        }

        let lib_crt = resolve_case_insensitive(&format!("crt/lib/{arch_dir_name}"));
        let lib_um = resolve_case_insensitive(&format!("sdk/lib/um/{arch_dir_name}"));
        let lib_ucrt = resolve_case_insensitive(&format!("sdk/lib/ucrt/{arch_dir_name}"));

        self.append_library_search_dir(&lib_crt);
        self.append_library_search_dir(&lib_um);
        self.append_library_search_dir(&lib_ucrt);

        #[cfg(not(target_os = "windows"))]
        {
            let include_tree = vec![include_crt, include_um, include_ucrt, include_shared];
            if let Some(overlay_yaml) =
                self.write_clang_vfs_overlay("windows", &canonical_root, &include_tree)
            {
                let overlay_arg = crorust_common::sanitize_path(&overlay_yaml);
                self.append_msvc_cl_flag("-vfsoverlay");
                self.append_msvc_cl_flag(&overlay_arg);
                self.append_bindgen_clang_flag("-ivfsoverlay");
                self.append_bindgen_clang_flag(&overlay_arg);
            }
        }

        Ok(())
    }

    pub fn attach_macos_sdk_sysroot(
        &mut self,
        sdk_root: &Path,
        target: TargetCompilationUnit,
        min_os_release: &str,
    ) -> Result<()> {
        let canonical_sdk = dunce::canonicalize(sdk_root)?;
        let triple_name = target.rust_target_triple()?;

        // Set SDKROOT unconditionally (including on macOS hosts) so a shell-level
        // `SDKROOT=<MacOSX.sdk>` cannot leak into iOS C/Obj-C dependency builds.
        self.set_env_var("SDKROOT", &canonical_sdk);

        let linker_flavor = if cfg!(target_os = "macos") {
            None
        } else {
            Some("lld")
        };
        self.configure_llvm_toolchain(linker_flavor, &[])?;
        self.configure_sysroot_path(&canonical_sdk);

        self.append_cxx_compiler_flag("-stdlib=libc++");
        self.append_c_compiler_flag(&format!("-mmacosx-version-min={min_os_release}"));
        self.append_c_compiler_flag(&format!("--target={triple_name}"));

        self.append_linker_arg(&format!("--target={triple_name}"));
        self.append_linker_arg(&format!("-mmacosx-version-min={min_os_release}"));
        self.append_linker_arg("-rpath");
        self.append_linker_arg("@executable_path/../Frameworks");
        // Reserve 4 KiB of Mach-O load-command padding for LC_CODE_SIGNATURE insertion
        // and install-name rewrites across both Apple ld64 and lld-macho.
        self.append_linker_arg("-Wl,-headerpad,0x1000");

        let resolve_path = |subpath: &str| -> PathBuf {
            crorust_common::case_fold_lookup(&canonical_sdk, Path::new(subpath))
                .unwrap_or_else(|| canonical_sdk.join(subpath))
        };

        let lib_system = resolve_path("usr/lib");
        let lib_subsystem = resolve_path("usr/lib/system");
        let sys_frameworks = resolve_path("System/Library/Frameworks");
        let private_frameworks = resolve_path("System/Library/PrivateFrameworks");

        self.append_library_search_dir(&lib_system);
        self.append_library_search_dir(&lib_subsystem);
        self.append_framework_search_dir(&sys_frameworks);
        self.append_framework_search_dir(&private_frameworks);

        #[cfg(not(target_os = "macos"))]
        {
            let inc_dirs = vec![resolve_path("usr/include"), sys_frameworks];
            if let Some(overlay_yaml) =
                self.write_clang_vfs_overlay("macos", &canonical_sdk, &inc_dirs)
            {
                let vfs_clean = crorust_common::sanitize_path(&overlay_yaml);
                self.append_c_compiler_flag("-ivfsoverlay");
                self.append_c_compiler_flag(&vfs_clean);
            }
        }

        Ok(())
    }

    pub fn attach_ios_sdk_sysroot(
        &mut self,
        sdk_root: &Path,
        target: TargetCompilationUnit,
        min_os_release: &str,
    ) -> Result<()> {
        let canonical_sdk = dunce::canonicalize(sdk_root)?;
        let clang_triple = target.clang_target_triple()?;

        // Set SDKROOT unconditionally (including on macOS hosts) so a shell-level
        // `SDKROOT=<MacOSX.sdk>` cannot leak into iOS C/Obj-C dependency builds.
        self.set_env_var("SDKROOT", &canonical_sdk);

        let linker_flavor = if cfg!(target_os = "macos") {
            None
        } else {
            Some("lld")
        };
        self.configure_llvm_toolchain(linker_flavor, &[])?;
        self.configure_sysroot_path(&canonical_sdk);
        self.append_cxx_compiler_flag("-stdlib=libc++");

        let version_flag = target
            .apple_version_min_flag(min_os_release)
            .unwrap_or_else(|| format!("-miphoneos-version-min={min_os_release}"));

        self.append_c_compiler_flag(&version_flag);
        self.append_c_compiler_flag(&format!("--target={clang_triple}"));

        self.append_linker_arg(&format!("--target={clang_triple}"));
        self.append_linker_arg(&version_flag);
        self.append_linker_arg("-rpath");
        self.append_linker_arg("@executable_path/Frameworks");
        // Reserve 4 KiB of Mach-O load-command padding for LC_CODE_SIGNATURE insertion
        // and install-name rewrites across both Apple ld64 and lld-macho.
        self.append_linker_arg("-Wl,-headerpad,0x1000");

        let resolve_path = |subpath: &str| -> PathBuf {
            crorust_common::case_fold_lookup(&canonical_sdk, Path::new(subpath))
                .unwrap_or_else(|| canonical_sdk.join(subpath))
        };

        let sys_frameworks = resolve_path("System/Library/Frameworks");
        self.append_library_search_dir(&resolve_path("usr/lib"));
        self.append_framework_search_dir(&sys_frameworks);

        #[cfg(not(target_os = "macos"))]
        {
            let inc_dirs = vec![resolve_path("usr/include"), sys_frameworks];
            if let Some(overlay_yaml) =
                self.write_clang_vfs_overlay("ios", &canonical_sdk, &inc_dirs)
            {
                let vfs_clean = crorust_common::sanitize_path(&overlay_yaml);
                self.append_c_compiler_flag("-ivfsoverlay");
                self.append_c_compiler_flag(&vfs_clean);
            }
        }

        Ok(())
    }

    /// Generates a case-insensitive Clang VFS overlay inside the build's own writable
    /// `output_dir/vfs_overlays/` rather than inside the SDK root (which may be read-only
    /// or shared across concurrent global-cache builds).
    fn write_clang_vfs_overlay(
        &self,
        platform_tag: &str,
        canonical_sdk: &Path,
        include_dirs: &[PathBuf],
    ) -> Option<PathBuf> {
        use sha2::{Digest, Sha256};

        let overlay_dir = self.output_dir.join("vfs_overlays");
        if let Err(err) = std::fs::create_dir_all(&overlay_dir) {
            tracing::warn!(
                "Failed to create VFS overlay directory `{}`: {err}",
                overlay_dir.display()
            );
            return None;
        }

        let sdk_hash = hex::encode(Sha256::digest(canonical_sdk.to_string_lossy().as_bytes()));
        let overlay_yaml = overlay_dir.join(format!("{platform_tag}-{}.vfs.yaml", &sdk_hash[..16]));
        let tmp_yaml = crorust_common::unique_temp_path(
            &overlay_dir,
            &format!("{platform_tag}-{}", &sdk_hash[..16]),
        );
        let mut tmp_guard = crorust_common::TempPathGuard::new(&tmp_yaml);

        match crorust_common::generate_clang_vfs_overlay(&tmp_yaml, include_dirs) {
            Ok(()) => {
                if let Err(err) = crorust_common::atomic_replace_file(&tmp_yaml, &overlay_yaml) {
                    tracing::warn!(
                        "Failed to finalize Clang VFS overlay `{}`: {err}",
                        overlay_yaml.display()
                    );
                    return None;
                }
                tmp_guard.disarm();
                Some(overlay_yaml)
            }
            Err(err) => {
                tracing::warn!(
                    "Failed to generate Clang VFS overlay for `{}`: {err}",
                    canonical_sdk.display()
                );
                None
            }
        }
    }

    pub fn attach_linux_sysroot(
        &mut self,
        sysroot_path: &Path,
        target: TargetCompilationUnit,
    ) -> Result<()> {
        let canonical_sysroot = dunce::canonicalize(sysroot_path)?;
        let triple_name = target.rust_target_triple()?;

        self.configure_llvm_toolchain(Some("lld"), &[])?;
        self.configure_sysroot_path(&canonical_sysroot);

        self.append_c_compiler_flag(&format!("--target={triple_name}"));
        self.append_cxx_compiler_flag("-stdlib=libc++");

        self.append_linker_arg(&format!("--target={triple_name}"));
        self.append_linker_arg("-Wl,-rpath,$ORIGIN/lib");
        self.append_linker_arg("-Wl,-z,origin");

        let usr_lib = canonical_sysroot.join("usr").join("lib");
        let base_lib = canonical_sysroot.join("lib");
        self.append_library_search_dir(&usr_lib);
        self.append_library_search_dir(&base_lib);

        let multiarch_triplet = match target.target_arch() {
            TargetArch::X64 => "x86_64-linux-gnu",
            TargetArch::Arm64 => "aarch64-linux-gnu",
        };
        let multiarch_usr_lib = usr_lib.join(multiarch_triplet);
        let multiarch_base_lib = base_lib.join(multiarch_triplet);
        if multiarch_usr_lib.is_dir() {
            self.append_library_search_dir(&multiarch_usr_lib);
        }
        if multiarch_base_lib.is_dir() {
            self.append_library_search_dir(&multiarch_base_lib);
        }

        Ok(())
    }

    /// Configures LLVM (`clang`, `clang++`, `llvm-ar`, `lld`) and optional musl sysroot/headers
    /// for `*-unknown-linux-musl` targets without requiring `<arch>-linux-musl-gcc`.
    pub fn attach_linux_musl_toolchain(
        &mut self,
        target: TargetCompilationUnit,
        musl_sysroot: Option<&Path>,
        allow_host_discovery: bool,
    ) -> Result<()> {
        let triple_name = target.rust_target_triple()?;
        self.configure_llvm_toolchain(Some("lld"), &[])?;

        self.append_c_compiler_flag(&format!("--target={triple_name}"));
        self.append_linker_arg(&format!("--target={triple_name}"));

        if let Some(sysroot) = musl_sysroot {
            if sysroot.exists() {
                let canonical = dunce::canonicalize(sysroot)?;
                let effective_sysroot = resolve_musl_sysroot_root(&canonical, target.target_arch());
                self.configure_sysroot_path(&effective_sysroot);
                if !effective_sysroot.join("usr").join("include").is_dir()
                    && effective_sysroot.join("include").is_dir()
                {
                    let inc_dir = effective_sysroot.join("include");
                    self.append_c_compiler_flag("-isystem");
                    self.append_c_compiler_flag(&crorust_common::sanitize_path(&inc_dir));
                }
            }
        } else if cfg!(target_os = "linux") && allow_host_discovery {
            let musl_inc_arch = match target.target_arch() {
                TargetArch::X64 => "x86_64-linux-musl",
                TargetArch::Arm64 => "aarch64-linux-musl",
            };
            let host_musl_inc = PathBuf::from("/usr/include").join(musl_inc_arch);
            if host_musl_inc.is_dir() {
                self.append_c_compiler_flag("-isystem");
                self.append_c_compiler_flag(&crorust_common::sanitize_path(&host_musl_inc));
            }
        } else if !cfg!(target_os = "linux") {
            tracing::warn!(
                target = %triple_name,
                "Cross-compiling Linux musl without an explicit musl sysroot on a non-Linux host; \
                 C-dependent crates may fail if musl C headers are unavailable."
            );
        }

        Ok(())
    }
}

/// Resolves the effective sysroot directory containing `usr/include` for both flat musl
/// sysroots and nested Bootlin/Buildroot toolchain archives (where headers live under
/// `<extracted>/<arch>-buildroot-linux-musl/sysroot/usr/include`).
pub(crate) fn resolve_musl_sysroot_root(base: &Path, arch: TargetArch) -> PathBuf {
    if base.join("usr").join("include").is_dir() {
        return base.to_path_buf();
    }

    let (arch_prefix, candidates) = match arch {
        TargetArch::X64 => (
            "x86_64-",
            [
                "x86_64-buildroot-linux-musl/sysroot",
                "x86_64-linux-musl/sysroot",
            ],
        ),
        TargetArch::Arm64 => (
            "aarch64-",
            [
                "aarch64-buildroot-linux-musl/sysroot",
                "aarch64-linux-musl/sysroot",
            ],
        ),
    };

    for rel in candidates {
        let candidate = base.join(rel);
        if candidate.join("usr").join("include").is_dir() {
            return candidate;
        }
    }

    if let Ok(entries) = std::fs::read_dir(base) {
        let mut subdirs: Vec<(String, PathBuf)> = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            // Depth 1: `<base>/<dir>/sysroot/usr/include`
            let sysroot = path.join("sysroot");
            if sysroot.join("usr").join("include").is_dir() {
                subdirs.push((name, sysroot));
                continue;
            }
            // Depth 2: `<base>/<wrapper>/<arch>-buildroot-linux-musl/sysroot/usr/include`
            if path.is_dir() {
                if let Ok(inner_entries) = std::fs::read_dir(&path) {
                    for inner in inner_entries.flatten() {
                        let inner_name = inner.file_name().to_string_lossy().into_owned();
                        let inner_sysroot = inner.path().join("sysroot");
                        if inner_sysroot.join("usr").join("include").is_dir() {
                            subdirs.push((inner_name, inner_sysroot));
                        }
                    }
                }
            }
        }
        subdirs.sort_by(|a, b| a.0.cmp(&b.0));

        if let Some((_, preferred)) = subdirs.iter().find(|(name, _)| name.starts_with(arch_prefix))
        {
            return preferred.clone();
        }
        if let Some((_, first)) = subdirs.into_iter().next() {
            return first;
        }
    }

    base.to_path_buf()
}

pub fn find_ndk_clang_lib_dir(ndk_sysroot: &Path, arch: TargetArch) -> Option<PathBuf> {
    let toolchain_parent = ndk_sysroot.parent()?;
    let abi_subfolder = match arch {
        TargetArch::Arm64 => "aarch64",
        TargetArch::X64 => "x86_64",
    };

    for candidate_lib in &["lib", "lib64"] {
        let base_clang = toolchain_parent.join(candidate_lib).join("clang");
        if base_clang.is_dir() {
            if let Ok(entries) = std::fs::read_dir(&base_clang) {
                for node in entries.flatten() {
                    let runtime_path = node.path().join("lib").join("linux").join(abi_subfolder);
                    if runtime_path.is_dir() {
                        return Some(runtime_path);
                    }
                }
            }
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::target::{TargetArch, TargetCompilationUnit, TargetOpt, TargetPlatform};

    struct EnvVarGuard {
        key: &'static str,
        prev: Option<std::ffi::OsString>,
    }

    impl EnvVarGuard {
        fn set(key: &'static str, val: impl AsRef<std::ffi::OsStr>) -> Self {
            let prev = std::env::var_os(key);
            std::env::set_var(key, val);
            Self { key, prev }
        }
    }

    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            match &self.prev {
                Some(v) => std::env::set_var(self.key, v),
                None => std::env::remove_var(self.key),
            }
        }
    }

    #[test]
    fn test_windows_sdk_sysroot_injects_stl_version_mismatch_guard() {
        let _env_lock = crate::core::env::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let temp = tempfile::tempdir().unwrap();
        let fake_cl = temp.path().join("fake-clang-cl");
        std::fs::write(&fake_cl, "#!/bin/sh\n").unwrap();
        let fake_lib = temp.path().join("fake-llvm-lib");
        std::fs::write(&fake_lib, "#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&fake_cl, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::set_permissions(&fake_lib, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        let _cl_guard = EnvVarGuard::set("CRORUST_CLANG_CL", &fake_cl);
        let _lib_guard = EnvVarGuard::set("CRORUST_LLVM_LIB", &fake_lib);

        let sdk_root = temp.path().join("Windows.sdk").join("10.0.22621.0");
        std::fs::create_dir_all(sdk_root.join("crt").join("include")).unwrap();
        std::fs::create_dir_all(sdk_root.join("sdk").join("include").join("um")).unwrap();
        std::fs::create_dir_all(sdk_root.join("sdk").join("include").join("ucrt")).unwrap();
        std::fs::create_dir_all(sdk_root.join("sdk").join("include").join("shared")).unwrap();
        std::fs::create_dir_all(sdk_root.join("crt").join("lib").join("x86_64")).unwrap();
        std::fs::create_dir_all(sdk_root.join("sdk").join("lib").join("um").join("x86_64"))
            .unwrap();
        std::fs::create_dir_all(sdk_root.join("sdk").join("lib").join("ucrt").join("x86_64"))
            .unwrap();

        let dummy_target =
            TargetCompilationUnit::new(TargetPlatform::Windows, TargetArch::X64, TargetOpt::Debug);

        let mut env = CargoCompilationEnvironment::new(
            dummy_target,
            &[],
            false,
            temp.path(),
            &temp.path().join("target"),
            true,
            None,
            None,
        )
        .unwrap();

        env.attach_windows_sdk_sysroot(&sdk_root, dummy_target)
            .unwrap();

        let cflags = env.c_compiler_flags_for_test();
        assert!(
            cflags.contains("-D_ALLOW_COMPILER_AND_STL_VERSION_MISMATCH=1"),
            "Expected _ALLOW_COMPILER_AND_STL_VERSION_MISMATCH macro definition in CFLAGS"
        );

        #[cfg(not(target_os = "windows"))]
        {
            env.finalize_environment().unwrap();
            let cl = env
                .command_envs_for_test()
                .into_iter()
                .find_map(|(k, v)| (k == "CL").then_some(v).flatten())
                .expect("CL env var must be set for clang-cl");
            let count = cl.matches("-vfsoverlay").count();
            assert_eq!(
                count, 1,
                "Expected exactly 1 -vfsoverlay flag in CL, found {}",
                count
            );
        }
    }

    #[test]
    fn test_macos_sdk_sysroot_vfs_overlay_on_non_macos() {
        let temp = tempfile::tempdir().unwrap();
        let sdk_root = temp.path().join("MacOSX.sdk");
        std::fs::create_dir_all(sdk_root.join("usr/lib/system")).unwrap();
        std::fs::create_dir_all(sdk_root.join("usr/include")).unwrap();
        std::fs::create_dir_all(sdk_root.join("System/Library/Frameworks")).unwrap();
        std::fs::create_dir_all(sdk_root.join("System/Library/PrivateFrameworks")).unwrap();

        let dummy_target =
            TargetCompilationUnit::new(TargetPlatform::Macos, TargetArch::Arm64, TargetOpt::Debug);

        let mut env = CargoCompilationEnvironment::new(
            dummy_target,
            &[],
            false,
            temp.path(),
            &temp.path().join("target"),
            true,
            None,
            None,
        )
        .unwrap();

        env.attach_macos_sdk_sysroot(&sdk_root, dummy_target, "11.0")
            .unwrap();

        #[cfg(not(target_os = "macos"))]
        {
            let cflags = env.c_compiler_flags_for_test();
            let cxxflags = env.cxx_compiler_flags_for_test();
            assert!(
                cflags.contains("-ivfsoverlay"),
                "Expected -ivfsoverlay in CFLAGS for macOS cross-compilation on non-macOS hosts"
            );
            assert!(
                !cxxflags.contains("-ivfsoverlay"),
                "CXXFLAGS should not duplicate -ivfsoverlay since execute_compilation_task prepends CFLAGS"
            );
            assert!(
                !sdk_root.join(".crorust_clang_vfs.yaml").exists(),
                "VFS overlay must not be written into the SDK root"
            );
            let overlay_dir = temp.path().join("target").join("vfs_overlays");
            assert!(
                std::fs::read_dir(&overlay_dir)
                    .unwrap()
                    .flatten()
                    .any(|e| e.file_name().to_string_lossy().ends_with(".vfs.yaml")),
                "Expected VFS overlay to be generated in target/vfs_overlays/"
            );
        }
    }

    #[test]
    fn test_ios_sdk_sysroot_vfs_overlay_on_non_macos() {
        let temp = tempfile::tempdir().unwrap();
        let sdk_root = temp.path().join("iPhoneOS.sdk");
        std::fs::create_dir_all(sdk_root.join("usr/lib")).unwrap();
        std::fs::create_dir_all(sdk_root.join("usr/include")).unwrap();
        std::fs::create_dir_all(sdk_root.join("System/Library/Frameworks")).unwrap();

        let dummy_target =
            TargetCompilationUnit::new(TargetPlatform::Ios, TargetArch::Arm64, TargetOpt::Debug);

        let mut env = CargoCompilationEnvironment::new(
            dummy_target,
            &[],
            false,
            temp.path(),
            &temp.path().join("target"),
            true,
            None,
            None,
        )
        .unwrap();

        env.attach_ios_sdk_sysroot(&sdk_root, dummy_target, "14.0")
            .unwrap();

        #[cfg(not(target_os = "macos"))]
        {
            let cflags = env.c_compiler_flags_for_test();
            let cxxflags = env.cxx_compiler_flags_for_test();
            assert!(
                cflags.contains("-ivfsoverlay"),
                "Expected -ivfsoverlay in CFLAGS for iOS cross-compilation on non-macOS hosts"
            );
            assert!(
                !cxxflags.contains("-ivfsoverlay"),
                "CXXFLAGS should not duplicate -ivfsoverlay since execute_compilation_task prepends CFLAGS"
            );
            assert!(
                !sdk_root.join(".crorust_clang_vfs.yaml").exists(),
                "VFS overlay must not be written into the SDK root"
            );
            let overlay_dir = temp.path().join("target").join("vfs_overlays");
            assert!(
                std::fs::read_dir(&overlay_dir)
                    .unwrap()
                    .flatten()
                    .any(|e| e.file_name().to_string_lossy().ends_with(".vfs.yaml")),
                "Expected VFS overlay to be generated in target/vfs_overlays/"
            );
        }
    }

    #[test]
    fn windows_sdk_routes_imsvc_to_cl_and_isystem_to_bindgen() {
        let temp = tempfile::tempdir().unwrap();
        let sdk_root = temp.path().join("Windows.sdk");
        for sub in [
            "crt/include",
            "sdk/include/um",
            "sdk/include/ucrt",
            "sdk/include/shared",
            "crt/lib/arm64",
            "sdk/lib/um/arm64",
            "sdk/lib/ucrt/arm64",
        ] {
            std::fs::create_dir_all(sdk_root.join(sub)).unwrap();
        }

        let target = TargetCompilationUnit::new(
            TargetPlatform::Windows,
            TargetArch::Arm64,
            TargetOpt::Release,
        );

        let mut env = CargoCompilationEnvironment::new(
            target,
            &[],
            false,
            temp.path(),
            &temp.path().join("target"),
            true,
            None,
            None,
        )
        .unwrap();

        env.attach_windows_sdk_sysroot(&sdk_root, target).unwrap();
        env.finalize_environment().unwrap();

        let envs: std::collections::HashMap<String, String> = env
            .command_envs_for_test()
            .into_iter()
            .filter_map(|(k, v)| v.map(|val| (k, val)))
            .collect();

        let cflags = envs
            .get("CFLAGS_aarch64-pc-windows-msvc")
            .expect("CFLAGS_aarch64-pc-windows-msvc must be set");
        assert!(
            !cflags.contains("-imsvc"),
            "CFLAGS must not contain -imsvc (breaks GNU-driver clang in ring): {cflags}"
        );
        assert!(
            !cflags.contains("-vfsoverlay"),
            "CFLAGS must not contain -vfsoverlay (breaks GNU-driver clang): {cflags}"
        );

        let cl = envs.get("CL").expect("CL env var must be set for clang-cl");
        assert!(cl.contains("-imsvc"), "CL must contain -imsvc: {cl}");
        #[cfg(not(target_os = "windows"))]
        assert!(
            cl.contains("-vfsoverlay"),
            "CL must contain -vfsoverlay on non-Windows: {cl}"
        );

        let include = envs
            .get("INCLUDE")
            .expect("INCLUDE env var must be set for clang and clang-cl");
        let include_entries: Vec<&str> = include.split(';').collect();
        for expected_suffix in [
            "crt/include",
            "sdk/include/um",
            "sdk/include/ucrt",
            "sdk/include/shared",
        ] {
            assert!(
                include_entries
                    .iter()
                    .any(|entry| entry.ends_with(expected_suffix)),
                "INCLUDE must contain `{expected_suffix}`, got: {include}"
            );
        }

        let bindgen = envs
            .get("BINDGEN_EXTRA_CLANG_ARGS_aarch64_pc_windows_msvc")
            .expect("BINDGEN_EXTRA_CLANG_ARGS must be set");
        assert!(
            bindgen.contains("-isystem"),
            "BINDGEN_EXTRA_CLANG_ARGS must use -isystem: {bindgen}"
        );
        #[cfg(not(target_os = "windows"))]
        assert!(
            bindgen.contains("-ivfsoverlay"),
            "BINDGEN_EXTRA_CLANG_ARGS must use -ivfsoverlay on non-Windows: {bindgen}"
        );
    }

    #[test]
    fn windows_arm64_sysroot_prefers_xwin_aarch64_and_falls_back_to_arm64() {
        let temp = tempfile::tempdir().unwrap();
        let sdk_root = temp.path().join("Windows.sdk");
        for sub in [
            "crt/include",
            "sdk/include/um",
            "sdk/include/ucrt",
            "sdk/include/shared",
            "crt/lib/aarch64",
            "sdk/lib/um/aarch64",
            "sdk/lib/ucrt/aarch64",
        ] {
            std::fs::create_dir_all(sdk_root.join(sub)).unwrap();
        }
        let target = TargetCompilationUnit::new(
            TargetPlatform::Windows,
            TargetArch::Arm64,
            TargetOpt::Release,
        );
        let mut env = CargoCompilationEnvironment::new(
            target,
            &[],
            false,
            temp.path(),
            &temp.path().join("target"),
            true,
            None,
            None,
        )
        .unwrap();
        env.attach_windows_sdk_sysroot(&sdk_root, target).unwrap();
        let rustflags = env.build_encoded_rustflags();
        assert!(
            rustflags.contains("crt/lib/aarch64") && rustflags.contains("sdk/lib/ucrt/aarch64"),
            "expected xwin aarch64 lib dirs in RUSTFLAGS, got: {rustflags}"
        );
    }

    #[test]
    fn linux_musl_resolves_bootlin_nested_sysroot_for_x64_and_arm64() {
        for (arch, nested_rel, expected_triple) in [
            (
                TargetArch::X64,
                "x86_64-buildroot-linux-musl/sysroot",
                "x86_64-unknown-linux-musl",
            ),
            (
                TargetArch::Arm64,
                "aarch64-buildroot-linux-musl/sysroot",
                "aarch64-unknown-linux-musl",
            ),
        ] {
            let temp = tempfile::tempdir().unwrap();
            let base = temp.path().join("musl-sysroot");
            let nested = base.join(nested_rel);
            std::fs::create_dir_all(nested.join("usr/include")).unwrap();
            std::fs::write(nested.join("usr/include/assert.h"), "/* assert */\n").unwrap();

            let target = TargetCompilationUnit::new(TargetPlatform::Linux, arch, TargetOpt::Release)
                .with_linux_libc(crate::core::target::LinuxLibcVariant::Musl);
            let mut env = CargoCompilationEnvironment::new(
                target,
                &[],
                false,
                temp.path(),
                &temp.path().join("target"),
                true,
                None,
                None,
            )
            .unwrap();
            env.attach_linux_musl_toolchain(target, Some(&base), false)
                .unwrap();
            env.finalize_environment().unwrap();

            let expected_sysroot = crorust_common::sanitize_path(&dunce::canonicalize(&nested).unwrap());
            let expected_flag = format!("--sysroot={expected_sysroot}");
            let envs: std::collections::HashMap<String, String> = env
                .command_envs_for_test()
                .into_iter()
                .filter_map(|(k, v)| v.map(|val| (k, val)))
                .collect();
            let cflags_key = format!("CFLAGS_{expected_triple}");
            let cflags = envs
                .get(&cflags_key)
                .unwrap_or_else(|| panic!("{cflags_key} must be set"));
            assert!(
                cflags.contains(&expected_flag),
                "expected `{expected_flag}` in {cflags_key}, got: {cflags}"
            );
            let rustflags = env.build_encoded_rustflags();
            assert!(
                rustflags.contains(&expected_flag),
                "expected `{expected_flag}` in RUSTFLAGS, got: {rustflags}"
            );
        }
    }

    #[test]
    fn linux_musl_preserves_flat_usr_include_sysroot() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().join("flat-musl");
        std::fs::create_dir_all(base.join("usr/include")).unwrap();
        std::fs::write(base.join("usr/include/assert.h"), "/* assert */\n").unwrap();

        let target = TargetCompilationUnit::new(
            TargetPlatform::Linux,
            TargetArch::X64,
            TargetOpt::Release,
        )
        .with_linux_libc(crate::core::target::LinuxLibcVariant::Musl);
        let mut env = CargoCompilationEnvironment::new(
            target,
            &[],
            false,
            temp.path(),
            &temp.path().join("target"),
            true,
            None,
            None,
        )
        .unwrap();
        env.attach_linux_musl_toolchain(target, Some(&base), false)
            .unwrap();

        let expected_sysroot = crorust_common::sanitize_path(&dunce::canonicalize(&base).unwrap());
        let expected_flag = format!("--sysroot={expected_sysroot}");
        assert!(
            env.c_compiler_flags_for_test().contains(&expected_flag),
            "expected `{expected_flag}` in CFLAGS, got: {}",
            env.c_compiler_flags_for_test()
        );
    }

    #[test]
    fn ios_simulator_uses_clang_simulator_triple_with_rust_env_keys() {
        use crate::core::target::AppleTargetEnv;

        let arm64_sim =
            TargetCompilationUnit::new(TargetPlatform::Ios, TargetArch::Arm64, TargetOpt::Debug)
                .with_apple_env(AppleTargetEnv::Simulator);
        let x64_sim =
            TargetCompilationUnit::new(TargetPlatform::Ios, TargetArch::X64, TargetOpt::Debug)
                .with_apple_env(AppleTargetEnv::Simulator);
        let arm64_dev =
            TargetCompilationUnit::new(TargetPlatform::Ios, TargetArch::Arm64, TargetOpt::Debug);

        assert_eq!(
            arm64_sim.clang_target_triple().unwrap(),
            "arm64-apple-ios-simulator"
        );
        assert_eq!(
            x64_sim.clang_target_triple().unwrap(),
            "x86_64-apple-ios-simulator"
        );
        assert_eq!(
            arm64_dev.clang_target_triple().unwrap(),
            "aarch64-apple-ios"
        );

        let temp = tempfile::tempdir().unwrap();
        let sdk_root = temp.path().join("iPhoneSimulator.sdk");
        std::fs::create_dir_all(sdk_root.join("usr/lib")).unwrap();
        std::fs::create_dir_all(sdk_root.join("usr/include")).unwrap();
        std::fs::create_dir_all(sdk_root.join("System/Library/Frameworks")).unwrap();

        let mut env = CargoCompilationEnvironment::new(
            arm64_sim,
            &[],
            false,
            temp.path(),
            &temp.path().join("target"),
            true,
            None,
            None,
        )
        .unwrap();
        env.attach_ios_sdk_sysroot(&sdk_root, arm64_sim, "15.0")
            .unwrap();
        env.finalize_environment().unwrap();

        let envs: std::collections::HashMap<String, String> = env
            .command_envs_for_test()
            .into_iter()
            .filter_map(|(k, v)| v.map(|val| (k, val)))
            .collect();

        let cflags = envs
            .get("CFLAGS_aarch64-apple-ios-sim")
            .expect("CFLAGS_aarch64-apple-ios-sim must be set");
        assert!(
            cflags.contains("--target=arm64-apple-ios-simulator"),
            "expected Clang simulator triple in CFLAGS: {cflags}"
        );
        assert!(
            !cflags.contains("--target=aarch64-apple-ios-sim"),
            "must not emit Rust simulator triple to Clang in CFLAGS: {cflags}"
        );

        let bindgen = envs
            .get("BINDGEN_EXTRA_CLANG_ARGS_aarch64_apple_ios_sim")
            .expect("BINDGEN_EXTRA_CLANG_ARGS_aarch64_apple_ios_sim must be set");
        assert!(
            bindgen.contains("--target=arm64-apple-ios-simulator"),
            "expected Clang simulator triple in BINDGEN_EXTRA_CLANG_ARGS: {bindgen}"
        );
        assert!(
            !bindgen.contains("--target=aarch64-apple-ios-sim"),
            "must not emit Rust simulator triple to Clang in BINDGEN_EXTRA_CLANG_ARGS: {bindgen}"
        );

        let rustflags = env.build_encoded_rustflags();
        assert!(
            rustflags.contains("-Clink-arg=--target=arm64-apple-ios-simulator"),
            "expected Clang simulator triple in RUSTFLAGS: {rustflags}"
        );
        assert!(
            !rustflags.contains("--target=aarch64-apple-ios-sim"),
            "must not emit Rust simulator triple in RUSTFLAGS: {rustflags}"
        );
    }
}
