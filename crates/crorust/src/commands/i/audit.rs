use super::probe::ToolImportance;
use super::{SystemIEngine, ToolStatus};
use crate::cargo::tool_resolver;
use crate::core::target::{TargetArch, TargetPlatform};
use crate::download::apple_discovery::AppleSdkDiscovery;
use crate::toolchain::catalog::{ToolArtifact, ToolCatalog, ToolCategory, DEFAULT_IOS_SDK_VERSION};
use crate::toolchain::host_discovery::{
    detect_host_linux_info, detect_host_windows_sdk, locate_adb_in_roots,
    locate_android_platform_jar, locate_gradle_in_roots, locate_java_jdk_in_roots,
    locate_kotlinc_in_roots, locate_managed_sysroot, locate_managed_tool_dir, locate_trunk,
    ordered_cache_roots,
};
use anyhow::Result;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Command;

impl SystemIEngine {
    /// Prints a concise 1-line-per-platform readiness overview so new developers
    /// know immediately which targets work right now and what (if anything) is missing.
    pub fn print_platform_readiness_summary(&self, cache_roots: &[PathBuf], compile_sdk: u32) {
        let host_platform = TargetPlatform::detect_host().unwrap_or(TargetPlatform::Linux);
        let host_arch = TargetArch::detect_host().unwrap_or(TargetArch::X64);
        let installed_targets = installed_rustup_targets();

        let has_clang = tool_resolver::locate_readonly(&tool_resolver::CLANG, &[]).is_some();
        let has_lld = tool_resolver::locate_readonly(&tool_resolver::LLD, &[]).is_some()
            || tool_resolver::locate_readonly(&tool_resolver::LLD_LINK, &[]).is_some();
        let has_llvm_cross = has_clang && has_lld;
        let has_llvm_tools = has_rustup_component("llvm-tools");

        let llvm_install_hint = if cfg!(target_os = "windows") {
            "winget install LLVM.LLVM"
        } else if cfg!(target_os = "macos") {
            "brew install llvm lld"
        } else {
            "install clang & lld (or `crorust i --fix --system`)"
        };

        println!("====================== Platform Readiness ======================");

        // 1. Windows
        let win_line = if host_platform == TargetPlatform::Windows {
            if let Some(host_win) = detect_host_windows_sdk() {
                format!(
                    "✓ ready (host Visual Studio MSVC + Windows SDK {})",
                    host_win.sdk_version
                )
            } else if let Some((_, _, ver)) = locate_managed_sysroot(cache_roots, "Windows.sdk") {
                if has_llvm_cross {
                    format!("✓ ready (managed Windows.sdk {ver} + LLVM)")
                } else {
                    format!("– needs host Visual Studio Build Tools or LLVM ({llvm_install_hint})")
                }
            } else {
                "✗ needs Visual Studio Build Tools (MSVC + Windows SDK)".to_string()
            }
        } else {
            let has_sdk = locate_managed_sysroot(cache_roots, "Windows.sdk").is_some();
            let has_target = installed_targets.contains("x86_64-pc-windows-msvc")
                || installed_targets.contains("aarch64-pc-windows-msvc");
            if has_sdk && has_llvm_cross && has_target {
                "✓ ready (managed Windows.sdk + LLVM)".to_string()
            } else {
                let mut missing = Vec::new();
                if !has_llvm_cross {
                    missing.push(llvm_install_hint.to_string());
                }
                if !has_sdk || !has_target {
                    missing.push("`crorust i --fix --platform windows`".to_string());
                }
                format!("– cross-compile needs {}", missing.join(" + "))
            }
        };
        println!("  {:<18} {}", "Windows (x64)", win_line);

        // 2. Android
        let has_android_target = installed_targets.contains("aarch64-linux-android")
            || installed_targets.contains("x86_64-linux-android");
        let has_ndk = locate_managed_tool_dir(cache_roots, &["ndk", "Android.ndk"]).is_some()
            || std::env::var_os("ANDROID_NDK_HOME").is_some()
            || std::env::var_os("ANDROID_NDK_ROOT").is_some();
        let has_jdk = locate_java_jdk_in_roots(cache_roots, 17).is_some();
        let has_kotlinc = locate_kotlinc_in_roots(cache_roots).is_some();
        let has_r8 = locate_managed_tool_dir(cache_roots, &["r8", "d8"]).is_some()
            || which::which("d8").is_ok();
        let has_adb = locate_adb_in_roots(cache_roots).is_some();
        let has_android_jar = locate_android_platform_jar(cache_roots, compile_sdk).is_some();

        let android_line =
            if has_android_target && has_ndk && has_jdk && has_kotlinc && has_r8 && has_adb {
                if has_android_jar {
                    format!("✓ ready (NDK, JDK 17, kotlinc, R8, API {compile_sdk}, ADB)")
                } else {
                    "✓ ready (NDK, JDK 17, kotlinc, R8, ADB; android.jar auto-fetches on build)"
                        .to_string()
                }
            } else {
                let mut missing = Vec::new();
                if !has_android_target {
                    missing.push("rust target");
                }
                if !has_ndk {
                    missing.push("NDK");
                }
                if !has_jdk {
                    missing.push("JDK 17");
                }
                if !has_kotlinc {
                    missing.push("kotlinc");
                }
                if !has_r8 {
                    missing.push("R8/D8");
                }
                if !has_adb {
                    missing.push("ADB");
                }
                format!(
                    "– missing {} — run `crorust i --fix --platform android`",
                    missing.join(", ")
                )
            };
        println!("  {:<18} {}", "Android (arm64)", android_line);

        // 3. Web (WASM)
        let has_wasm_target = installed_targets.contains("wasm32-unknown-unknown");
        let has_trunk = locate_trunk().is_some();
        let web_line = match (has_wasm_target, has_trunk) {
            (true, true) => "✓ ready (wasm32-unknown-unknown + trunk)".to_string(),
            (true, false) => {
                "– wasm32 target ready; install `trunk` (`crorust i --fix --platform web`)"
                    .to_string()
            }
            (false, true) => {
                "– trunk ready; add wasm32 target (`crorust i --fix --platform web`)".to_string()
            }
            (false, false) => "– run `crorust i --fix --platform web`".to_string(),
        };
        println!("  {:<18} {}", "Web (wasm32)", web_line);

        // 4. Linux
        let linux_line = if host_platform == TargetPlatform::Linux {
            let info = detect_host_linux_info();
            let nix_note = match info.distro {
                crate::download::env::LinuxDistro::NixOs {
                    has_nix_ld: false, ..
                } => " (NixOS: enable `programs.nix-ld.enable = true` or run `nix develop` for managed binaries)",
                _ => "",
            };
            if let Some(linker) = info.linker {
                format!(
                    "✓ ready (native host linker: {}){nix_note}",
                    linker.path.display()
                )
            } else {
                format!("✗ missing host C linker (`cc`/`gcc`/`clang`){nix_note}")
            }
        } else {
            let has_musl_target = installed_targets.contains("x86_64-unknown-linux-musl")
                || installed_targets.contains("aarch64-unknown-linux-musl");
            let has_gnu_target = installed_targets.contains("x86_64-unknown-linux-gnu")
                || installed_targets.contains("aarch64-unknown-linux-gnu");
            let has_sysroot = locate_managed_sysroot(cache_roots, "Linux.sysroot-x86_64").is_some()
                || locate_managed_sysroot(cache_roots, "Linux.sysroot-aarch64").is_some();
            if has_sysroot && has_llvm_cross && has_gnu_target {
                "✓ ready (managed Linux sysroot + LLVM; musl via rust-lld)".to_string()
            } else if has_musl_target && has_llvm_tools {
                format!(
                    "✓ musl ready (rust-lld); glibc needs {llvm_install_hint} + `crorust i --fix --platform linux`"
                )
            } else {
                let mut missing = Vec::new();
                if !has_llvm_cross {
                    missing.push(llvm_install_hint.to_string());
                }
                if !has_sysroot || !has_gnu_target {
                    missing.push("`crorust i --fix --platform linux`".to_string());
                }
                format!("– cross-compile needs {}", missing.join(" + "))
            }
        };
        println!("  {:<18} {}", format!("Linux ({host_arch})"), linux_line);

        // 5. macOS
        let macos_line = if host_platform == TargetPlatform::Macos {
            if let Some(sdk) = AppleSdkDiscovery::locate_macos_sdk() {
                format!("✓ ready (host Apple SDK: {})", sdk.display())
            } else {
                "✗ install Xcode Command Line Tools (`xcode-select --install`)".to_string()
            }
        } else {
            let has_sdk = locate_managed_sysroot(cache_roots, "MacOSX.sdk").is_some();
            let has_target = installed_targets.contains("aarch64-apple-darwin")
                || installed_targets.contains("x86_64-apple-darwin");
            if has_sdk && has_llvm_cross && has_target {
                "✓ ready (managed MacOSX.sdk + LLVM)".to_string()
            } else {
                let mut missing = Vec::new();
                if !has_llvm_cross {
                    missing.push(llvm_install_hint.to_string());
                }
                if !has_sdk || !has_target {
                    missing.push("`crorust i --fix --platform macos`".to_string());
                }
                format!("– cross-compile needs {}", missing.join(" + "))
            }
        };
        println!("  {:<18} {}", "macOS (arm64)", macos_line);

        // 6. iOS
        let ios_line = if host_platform == TargetPlatform::Macos {
            let has_host_ios = AppleSdkDiscovery::locate_ios_device_sdk().is_some();
            let has_cached_ios = locate_managed_sysroot(cache_roots, "iPhoneOS.sdk").is_some();
            let has_target = installed_targets.contains("aarch64-apple-ios");
            let has_sim = AppleSdkDiscovery::locate_ios_simulator_sdk().is_some();
            if (has_host_ios || has_cached_ios) && has_target {
                let sim_note = if has_sim {
                    " + iOS Simulator"
                } else {
                    " (Simulator: install Xcode)"
                };
                format!("✓ ready (iPhoneOS SDK{sim_note})")
            } else {
                "– run `crorust i --fix --platform ios`".to_string()
            }
        } else {
            let has_sdk = locate_managed_sysroot(cache_roots, "iPhoneOS.sdk").is_some();
            let has_target = installed_targets.contains("aarch64-apple-ios");
            if has_sdk && has_llvm_cross && has_target {
                "✓ ready (managed iPhoneOS.sdk + LLVM; Simulator is macOS only)".to_string()
            } else {
                let mut missing = Vec::new();
                if !has_llvm_cross {
                    missing.push(llvm_install_hint.to_string());
                }
                if !has_sdk || !has_target {
                    missing.push("`crorust i --fix --platform ios`".to_string());
                }
                format!(
                    "– cross-compile needs {} (Simulator: macOS only)",
                    missing.join(" + ")
                )
            }
        };
        println!("  {:<18} {}", "iOS (arm64)", ios_line);
        println!("================================================================\n");
    }

    pub fn check_managed_tools(&self, cache_roots: &[PathBuf]) -> Vec<ToolStatus> {
        self.check_managed_tools_for_api(cache_roots, 35)
    }

    pub fn check_managed_tools_for_api(
        &self,
        cache_roots: &[PathBuf],
        compile_sdk: u32,
    ) -> Vec<ToolStatus> {
        let mut statuses = vec![];

        let format_cached = |info: Option<(PathBuf, PathBuf, String)>| -> Option<String> {
            info.map(|(_, root, ver)| format!("{ver} [Cached ({})]", root.display()))
        };

        let jdk_managed = format_cached(locate_managed_tool_dir(cache_roots, &["jdk"]));
        let gradle_managed = format_cached(locate_managed_tool_dir(cache_roots, &["gradle"]));
        let adb_managed = format_cached(locate_managed_tool_dir(cache_roots, &["platform-tools"]));
        let kotlin_managed =
            format_cached(locate_managed_tool_dir(cache_roots, &["kotlinc", "kotlin"]));
        let r8_managed = format_cached(locate_managed_tool_dir(cache_roots, &["r8", "d8"]));
        let ndk_managed = format_cached(locate_managed_tool_dir(
            cache_roots,
            &["ndk", "Android.ndk"],
        ));
        let android_jar_loc = locate_android_platform_jar(cache_roots, compile_sdk);

        let win_sdk_managed = format_cached(locate_managed_sysroot(cache_roots, "Windows.sdk"));
        let mac_sdk_managed = format_cached(locate_managed_sysroot(cache_roots, "MacOSX.sdk"));
        let ios_sdk_managed = format_cached(locate_managed_sysroot(cache_roots, "iPhoneOS.sdk"));
        let sim_sdk_managed =
            format_cached(locate_managed_sysroot(cache_roots, "iPhoneSimulator.sdk"));
        let lin_x64_managed =
            format_cached(locate_managed_sysroot(cache_roots, "Linux.sysroot-x86_64"));
        let lin_arm_managed =
            format_cached(locate_managed_sysroot(cache_roots, "Linux.sysroot-aarch64"));

        let host_jdk =
            locate_java_jdk_in_roots(&[], 17).map(|t| format!("Host JDK ({})", t.path.display()));
        let host_win_sdk = detect_host_windows_sdk()
            .map(|w| format!("Host Visual Studio / Windows Kits {}", w.sdk_version));
        let host_mac_sdk = if cfg!(target_os = "macos") {
            AppleSdkDiscovery::locate_macos_sdk()
                .map(|p| format!("Host Xcode/CLT ({})", p.display()))
        } else {
            None
        };
        let host_ios_sdk = if cfg!(target_os = "macos") {
            AppleSdkDiscovery::locate_ios_device_sdk()
                .map(|p| format!("Host Xcode ({})", p.display()))
        } else {
            None
        };
        let host_sim_sdk = if cfg!(target_os = "macos") {
            AppleSdkDiscovery::locate_ios_simulator_sdk()
                .map(|p| format!("Host Xcode ({})", p.display()))
        } else {
            Some("macOS only (requires Xcode)".to_string())
        };

        statuses.push(ToolStatus {
            name: "JDK 17".into(),
            system_version: host_jdk,
            managed_version: jdk_managed,
        });

        statuses.push(ToolStatus {
            name: "Kotlin Compiler (kotlinc)".into(),
            system_version: locate_kotlinc_in_roots(&[]).map(|_| "System kotlinc".into()),
            managed_version: kotlin_managed,
        });

        statuses.push(ToolStatus {
            name: "Android D8/R8 Dexer".into(),
            system_version: which::which("d8").ok().map(|_| "System d8".into()),
            managed_version: r8_managed,
        });

        statuses.push(ToolStatus {
            name: "Android NDK".into(),
            system_version: std::env::var_os("ANDROID_NDK_ROOT")
                .or_else(|| std::env::var_os("ANDROID_NDK_HOME"))
                .map(|_| "Env ANDROID_NDK".into()),
            managed_version: ndk_managed,
        });

        statuses.push(ToolStatus {
            name: format!("Android Platform API {compile_sdk}"),
            system_version: android_jar_loc.as_ref().and_then(|t| match &t.source {
                crate::toolchain::host_discovery::ToolSource::ManagedCache { .. } => None,
                _ => Some(format!("Host SDK ({})", t.path.display())),
            }),
            managed_version: android_jar_loc.and_then(|t| match t.source {
                crate::toolchain::host_discovery::ToolSource::ManagedCache {
                    cache_root,
                    version,
                } => Some(format!("{version} [Cached ({})]", cache_root.display())),
                _ => None,
            }),
        });

        statuses.push(ToolStatus {
            name: "ADB (Platform Tools)".into(),
            system_version: which::which(crorust_common::host_executable_name("adb"))
                .ok()
                .map(|_| "System ADB".into()),
            managed_version: adb_managed,
        });

        statuses.push(ToolStatus {
            name: "Gradle (Optional Fallback)".into(),
            system_version: locate_gradle_in_roots(&[]).map(|_| "System Gradle".into()),
            managed_version: gradle_managed,
        });

        statuses.push(ToolStatus {
            name: "Windows SDK (Sysroot)".into(),
            system_version: host_win_sdk,
            managed_version: win_sdk_managed,
        });

        statuses.push(ToolStatus {
            name: "macOS SDK (Sysroot)".into(),
            system_version: host_mac_sdk,
            managed_version: mac_sdk_managed,
        });

        statuses.push(ToolStatus {
            name: "iOS Device SDK (Sysroot)".into(),
            system_version: host_ios_sdk,
            managed_version: ios_sdk_managed,
        });

        let _ = DEFAULT_IOS_SDK_VERSION;
        statuses.push(ToolStatus {
            name: "iOS Simulator SDK (Sysroot)".into(),
            system_version: host_sim_sdk,
            managed_version: sim_sdk_managed,
        });

        statuses.push(ToolStatus {
            name: "Linux Sysroot x86_64".into(),
            system_version: if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
                Some("Native Linux Host".into())
            } else {
                None
            },
            managed_version: lin_x64_managed,
        });

        statuses.push(ToolStatus {
            name: "Linux Sysroot aarch64".into(),
            system_version: if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
                Some("Native Linux Host".into())
            } else {
                None
            },
            managed_version: lin_arm_managed,
        });

        statuses
    }

    pub fn missing_required_tools(&self) -> Vec<&'static str> {
        let project_root = crate::commands::cache::detect_project_root(None);
        let roots = ordered_cache_roots(None, project_root.as_deref(), None);
        self.missing_system_packages_in(&roots)
    }

    /// Returns tools that are genuinely missing across `PATH`, standard host directories,
    /// and `cache_roots` for system package remediation (`--system` / hints).
    pub fn missing_system_packages_in(&self, cache_roots: &[PathBuf]) -> Vec<&'static str> {
        let mut missing = Vec::new();
        for group in &self.audit_groups {
            for probe in &group.probes {
                let is_system_remediable = matches!(
                    probe.importance,
                    ToolImportance::Required | ToolImportance::CrossCompileLlvm
                );
                if is_system_remediable && probe.resolve_in_cache(cache_roots).is_none() {
                    missing.push(probe.binary_identifier());
                }
            }
        }
        missing
    }

    /// Returns missing optional physical iOS (`libimobiledevice`) tools.
    pub fn missing_optional_imobile_tools(&self, cache_roots: &[PathBuf]) -> Vec<&'static str> {
        let mut missing = Vec::new();
        for group in &self.audit_groups {
            for probe in &group.probes {
                if probe.binary_identifier().starts_with("idevice")
                    && probe.resolve_in_cache(cache_roots).is_none()
                {
                    missing.push(probe.binary_identifier());
                }
            }
        }
        missing
    }

    pub fn audit_offline_readiness(
        &self,
        cache_roots: &[PathBuf],
        host_platform: TargetPlatform,
        host_arch: TargetArch,
        min_sdk: Option<u32>,
        emit_sideload: bool,
        sideload_out_path: Option<&Path>,
    ) -> Result<bool> {
        let mut missing_items: Vec<SideloadItem> = Vec::new();

        println!("\n================== [crorust: Offline Readiness Audit] ==================");
        println!("Host:          {} {}", host_platform, host_arch);
        println!(
            "Cache Roots:   {}",
            cache_roots
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        );
        println!("------------------------------------------------------------------------");

        self.check_offline_artifact(
            cache_roots,
            ToolCatalog::get_jdk(host_platform, host_arch),
            &mut missing_items,
        );
        self.check_offline_artifact(
            cache_roots,
            ToolCatalog::get_r8("9.5.26"),
            &mut missing_items,
        );
        self.check_offline_artifact(
            cache_roots,
            ToolCatalog::get_kotlinc("2.1.0"),
            &mut missing_items,
        );
        self.check_offline_artifact(
            cache_roots,
            ToolCatalog::get_platform_tools(host_platform),
            &mut missing_items,
        );
        self.check_offline_artifact(
            cache_roots,
            Some(ToolCatalog::get_ndk()),
            &mut missing_items,
        );

        let min_sdk_val = min_sdk.unwrap_or(crate::config::DEFAULT_ANDROID_MIN_SDK);
        if min_sdk_val < 26 {
            self.check_offline_artifact(
                cache_roots,
                ToolCatalog::get_desugar_jdk_libs("2.1.4"),
                &mut missing_items,
            );
            self.check_offline_artifact(
                cache_roots,
                ToolCatalog::get_desugar_jdk_libs_config("2.1.4"),
                &mut missing_items,
            );
        }

        if missing_items.is_empty() {
            println!("✓ Status: Workstation is 100% READY for offline compilation.");
            println!("  All required SDKs, compilers, and library descriptors are present with valid .complete markers.");
            return Ok(true);
        }

        println!("✗ Status: Workstation is NOT ready for offline compilation.");
        println!(
            "  {} required toolchain component(s) are missing from local cache.\n",
            missing_items.len()
        );

        for item in &missing_items {
            println!("  - Missing: {} v{}", item.name, item.version);
            println!("    Expected Path: {}", item.target_cache_dir.display());
            println!("    SHA-256:       {}", item.sha256);
            println!("    Download URL:  {}\n", item.url);
        }

        if emit_sideload {
            let out_file = sideload_out_path
                .map(|p| p.to_path_buf())
                .unwrap_or_else(|| PathBuf::from("sideload_tools.sh"));

            let quote_bash = |s: &str| format!("'{}'", s.replace('\'', "'\\''"));
            let quote_ps1 = |s: &str| format!("'{}'", s.replace('\'', "''"));

            let mut script = String::from(
                "#!/usr/bin/env bash\n# crorust Air-Gapped Sideload Script\nset -euo pipefail\n\n",
            );
            for item in &missing_items {
                let filename = crate::download::manager::safe_archive_filename(
                    &item.url,
                    "tool.tar.gz",
                )?;
                let check_cmd = if item.sha256.len() == 40 {
                    "sha1sum -c -"
                } else {
                    "sha256sum -c -"
                };
                let q_file = quote_bash(&filename);
                let q_url = quote_bash(&item.url);
                let q_sha_line = quote_bash(&format!("{}  {}", item.sha256, filename));
                script.push_str(&format!(
                    "# Tool: {} v{}\necho \"Fetching {}...\"\ncurl -Lo {} {}\necho {} | {}\n\n",
                    item.name, item.version, item.name, q_file, q_url, q_sha_line, check_cmd
                ));
            }

            if let Some(parent) = out_file.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            std::fs::write(&out_file, &script)?;
            println!(
                "✓ Generated air-gapped download script: {}",
                out_file.display()
            );

            let ps1_file = out_file.with_extension("ps1");
            let mut ps1_script = String::from(
                "# crorust Air-Gapped Sideload Script (Windows PowerShell)\n$ErrorActionPreference = 'Stop'\n\n",
            );
            for item in &missing_items {
                let filename =
                    crate::download::manager::safe_archive_filename(&item.url, "tool.zip")?;
                let ps_algo = if item.sha256.len() == 40 {
                    "SHA1"
                } else {
                    "SHA256"
                };
                let q_url = quote_ps1(&item.url);
                let q_file = quote_ps1(&filename);
                let q_sha = quote_ps1(&item.sha256.to_lowercase());
                let q_name = quote_ps1(&item.name);
                ps1_script.push_str(&format!(
                    "# Tool: {} v{}\nWrite-Host \"Fetching {}...\"\nInvoke-WebRequest -Uri {} -OutFile {}\n$hash = (Get-FileHash -Path {} -Algorithm {}).Hash.ToLower()\nif ($hash -ne {}) {{ throw \"Checksum mismatch for $($({}))! Expected {}, got $hash\" }}\n\n",
                    item.name, item.version, item.name, q_url, q_file, q_file, ps_algo, q_sha, q_name, item.sha256.to_lowercase()
                ));
            }
            std::fs::write(&ps1_file, ps1_script)?;
            println!(
                "✓ Generated air-gapped PowerShell script: {}",
                ps1_file.display()
            );
        }

        Ok(false)
    }

    fn check_offline_artifact(
        &self,
        cache_roots: &[PathBuf],
        artifact: Option<ToolArtifact>,
        missing: &mut Vec<SideloadItem>,
    ) {
        let Some(art) = artifact else { return };

        let host_triple = crate::cargo::CargoWorkspaceSession::detect_host_triple();
        let tool_dir_name = if art.category == ToolCategory::Ndk {
            "ndk"
        } else {
            art.name.as_ref()
        };

        let mut is_installed = false;
        for root in cache_roots {
            let canonical = crate::toolchain::manager::ToolManager::canonical_install_dir_for_root(
                root,
                host_triple,
                &art,
            );

            if canonical.join(".complete").exists()
                || root
                    .join(tool_dir_name)
                    .join(art.version.as_ref())
                    .join(".complete")
                    .exists()
            {
                is_installed = true;
                break;
            }

            let tools_dir = root.join("tools");
            if tools_dir
                .join(tool_dir_name)
                .join(art.version.as_ref())
                .join(".complete")
                .exists()
            {
                is_installed = true;
                break;
            }
            if let Ok(entries) = std::fs::read_dir(&tools_dir) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.is_dir()
                        && p.join(tool_dir_name)
                            .join(art.version.as_ref())
                            .join(".complete")
                            .exists()
                    {
                        is_installed = true;
                        break;
                    }
                }
            }
            if is_installed {
                break;
            }
        }

        if is_installed {
            println!("  [INSTALLED] {} v{}", art.name, art.version);
        } else {
            let primary_root = cache_roots
                .first()
                .cloned()
                .unwrap_or_else(|| PathBuf::from(".cache/crorust"));
            let target_dir = crate::toolchain::manager::ToolManager::canonical_install_dir_for_root(
                &primary_root,
                host_triple,
                &art,
            );
            println!("  [MISSING]   {} v{}", art.name, art.version);
            missing.push(SideloadItem {
                name: art.name,
                version: art.version,
                url: art.url,
                sha256: art.sha256,
                target_cache_dir: target_dir,
            });
        }
    }
}

fn installed_rustup_targets() -> HashSet<String> {
    Command::new("rustup")
        .args(["target", "list", "--installed"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

fn has_rustup_component(prefix: &str) -> bool {
    Command::new("rustup")
        .args(["component", "list", "--installed"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .is_some_and(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .any(|l| l.trim().starts_with(prefix))
        })
}

pub struct SideloadItem {
    pub name: std::borrow::Cow<'static, str>,
    pub version: std::borrow::Cow<'static, str>,
    pub url: std::borrow::Cow<'static, str>,
    pub sha256: std::borrow::Cow<'static, str>,
    pub target_cache_dir: PathBuf,
}
