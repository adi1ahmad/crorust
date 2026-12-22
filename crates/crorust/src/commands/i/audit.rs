use super::{SystemIEngine, ToolStatus};
use crate::core::target::{TargetArch, TargetPlatform};
use crate::toolchain::catalog::{ToolArtifact, ToolCatalog, ToolCategory, DEFAULT_IOS_SDK_VERSION};
use anyhow::Result;
use std::path::{Path, PathBuf};

impl SystemIEngine {
    pub fn check_managed_tools(&self, cache_roots: &[PathBuf]) -> Vec<ToolStatus> {
        let mut statuses = vec![];

        let has_complete = |subpath: &Path| -> Option<String> {
            for root in cache_roots {
                if root.join(subpath).join(".complete").exists() {
                    return Some(format!("Cached ({})", root.display()));
                }
                let tools_dir = root.join("tools");
                if tools_dir.join(subpath).join(".complete").exists() {
                    return Some(format!("Cached ({})", root.display()));
                }
                if let Ok(entries) = std::fs::read_dir(&tools_dir) {
                    for entry in entries.flatten() {
                        let p = entry.path();
                        if p.is_dir() && p.join(subpath).join(".complete").exists() {
                            return Some(format!("Cached ({})", root.display()));
                        }
                    }
                }
                let sysroots_dir = root.join("sysroots");
                if sysroots_dir.join(subpath).join(".complete").exists() {
                    return Some(format!("Cached ({})", root.display()));
                }
            }
            None
        };

        let jdk_loc = has_complete(&Path::new("jdk").join("17.0.10_7"))
            .or_else(|| has_complete(&Path::new("jdk").join("17.0.10+7")));
        let gradle_loc = has_complete(&Path::new("gradle").join("8.7"));
        let adb_loc = has_complete(&Path::new("platform-tools").join("35.0.0"))
            .or_else(|| has_complete(&Path::new("platform-tools").join("35.0.1")));
        let kotlin_loc = has_complete(&Path::new("kotlinc").join("2.1.0"))
            .or_else(|| has_complete(&Path::new("kotlin").join("1.9.22")));
        let r8_loc = has_complete(&Path::new("r8").join("9.5.26"))
            .or_else(|| has_complete(&Path::new("d8").join("34.0.0")));
        let ndk_loc = has_complete(&Path::new("ndk").join("26.3.11579264"))
            .or_else(|| has_complete(Path::new("Android.ndk")));

        let win_sdk_loc = has_complete(&Path::new("Windows.sdk").join("10.0.22621.0"))
            .or_else(|| has_complete(Path::new("Windows.sdk")));
        let mac_sdk_loc = has_complete(&Path::new("MacOSX.sdk").join("14.0"))
            .or_else(|| has_complete(Path::new("MacOSX.sdk")));
        let ios_sdk_ver = ToolCatalog::get_sysroot("iPhoneOS.sdk")
            .map(|a| a.version)
            .unwrap_or(std::borrow::Cow::Borrowed(DEFAULT_IOS_SDK_VERSION));
        let sim_sdk_ver = ToolCatalog::get_sysroot("iPhoneSimulator.sdk")
            .map(|a| a.version)
            .unwrap_or(std::borrow::Cow::Borrowed(DEFAULT_IOS_SDK_VERSION));
        let ios_sdk_loc = has_complete(&Path::new("iPhoneOS.sdk").join(ios_sdk_ver.as_ref()))
            .or_else(|| has_complete(&Path::new("iPhoneOS.sdk").join("17.0")))
            .or_else(|| has_complete(Path::new("iPhoneOS.sdk")));
        let sim_sdk_loc =
            has_complete(&Path::new("iPhoneSimulator.sdk").join(sim_sdk_ver.as_ref()))
                .or_else(|| has_complete(&Path::new("iPhoneSimulator.sdk").join("17.0")))
                .or_else(|| has_complete(Path::new("iPhoneSimulator.sdk")));
        let lin_x64_loc = has_complete(&Path::new("Linux.sysroot-x86_64").join("2.31"))
            .or_else(|| has_complete(&Path::new("Linux.sysroot-x86_64").join("2.35")))
            .or_else(|| has_complete(Path::new("Linux.sysroot-x86_64")));
        let lin_arm_loc = has_complete(&Path::new("Linux.sysroot-aarch64").join("2.31"))
            .or_else(|| has_complete(&Path::new("Linux.sysroot-aarch64").join("2.35")))
            .or_else(|| has_complete(Path::new("Linux.sysroot-aarch64")));

        statuses.push(ToolStatus {
            name: "JDK 17".into(),
            system_version: which::which("java").ok().map(|_| "System Java".into()),
            managed_version: jdk_loc.map(|loc| format!("17.0.10_7 [{loc}]")),
        });

        statuses.push(ToolStatus {
            name: "Kotlin Compiler (kotlinc)".into(),
            system_version: which::which("kotlinc")
                .ok()
                .map(|_| "System kotlinc".into()),
            managed_version: kotlin_loc.map(|loc| format!("2.1.0 [{loc}]")),
        });

        statuses.push(ToolStatus {
            name: "Android D8/R8 Dexer".into(),
            system_version: which::which("d8").ok().map(|_| "System d8".into()),
            managed_version: r8_loc.map(|loc| format!("9.5.26 [{loc}]")),
        });

        statuses.push(ToolStatus {
            name: "Android NDK".into(),
            system_version: std::env::var_os("ANDROID_NDK_ROOT")
                .or_else(|| std::env::var_os("ANDROID_NDK_HOME"))
                .map(|_| "Env ANDROID_NDK".into()),
            managed_version: ndk_loc.map(|loc| format!("26.3.11579264 [{loc}]")),
        });

        statuses.push(ToolStatus {
            name: "ADB (Platform Tools)".into(),
            system_version: which::which(crorust_common::host_executable_name("adb"))
                .ok()
                .map(|_| "System ADB".into()),
            managed_version: adb_loc.map(|loc| format!("35.0.0 [{loc}]")),
        });

        statuses.push(ToolStatus {
            name: "Gradle (Legacy Fallback)".into(),
            system_version: which::which("gradle").ok().map(|_| "System Gradle".into()),
            managed_version: gradle_loc.map(|loc| format!("8.7 [{loc}]")),
        });

        statuses.push(ToolStatus {
            name: "Windows SDK (Sysroot)".into(),
            system_version: None,
            managed_version: win_sdk_loc.map(|loc| format!("10.0.22621.0 [{loc}]")),
        });

        statuses.push(ToolStatus {
            name: "macOS SDK (Sysroot)".into(),
            system_version: None,
            managed_version: mac_sdk_loc.map(|loc| format!("14.0 [{loc}]")),
        });

        statuses.push(ToolStatus {
            name: "iOS Device SDK (Sysroot)".into(),
            system_version: None,
            managed_version: ios_sdk_loc.map(|loc| format!("{ios_sdk_ver} [{loc}]")),
        });

        statuses.push(ToolStatus {
            name: "iOS Simulator SDK (Sysroot)".into(),
            system_version: None,
            managed_version: sim_sdk_loc.map(|loc| format!("{sim_sdk_ver} [{loc}]")),
        });

        statuses.push(ToolStatus {
            name: "Linux Sysroot x86_64".into(),
            system_version: None,
            managed_version: lin_x64_loc.map(|loc| format!("glibc [{loc}]")),
        });

        statuses.push(ToolStatus {
            name: "Linux Sysroot aarch64".into(),
            system_version: None,
            managed_version: lin_arm_loc.map(|loc| format!("glibc [{loc}]")),
        });

        statuses
    }

    pub fn missing_required_tools(&self) -> Vec<&'static str> {
        let mut missing = Vec::new();
        for group in &self.audit_groups {
            for probe in &group.probes {
                if probe.optional_note.is_none() && probe.resolve_binary_path().is_err() {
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

            let mut script = String::from(
                "#!/usr/bin/env bash\n# crorust Air-Gapped Sideload Script\nset -euo pipefail\n\n",
            );
            for item in &missing_items {
                let filename = item.url.rsplit('/').next().unwrap_or("tool.tar.gz");
                let check_cmd = if item.sha256.len() == 40 {
                    "sha1sum -c -"
                } else {
                    "sha256sum -c -"
                };
                script.push_str(&format!(
                    "# Tool: {} v{}\necho \"Fetching {}...\"\ncurl -Lo \"{}\" \"{}\"\necho \"{}  {}\" | {}\n\n",
                    item.name, item.version, item.name, filename, item.url, item.sha256, filename, check_cmd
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
                let filename = item.url.rsplit('/').next().unwrap_or("tool.zip");
                let ps_algo = if item.sha256.len() == 40 {
                    "SHA1"
                } else {
                    "SHA256"
                };
                ps1_script.push_str(&format!(
                    "# Tool: {} v{}\nWrite-Host \"Fetching {}...\"\nInvoke-WebRequest -Uri \"{}\" -OutFile \"{}\"\n$hash = (Get-FileHash -Path \"{}\" -Algorithm {}).Hash.ToLower()\nif ($hash -ne \"{}\") {{ throw \"Checksum mismatch for {}! Expected {}, got $hash\" }}\n\n",
                    item.name, item.version, item.name, item.url, filename, filename, ps_algo, item.sha256.to_lowercase(), item.name, item.sha256.to_lowercase()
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

pub struct SideloadItem {
    pub name: std::borrow::Cow<'static, str>,
    pub version: std::borrow::Cow<'static, str>,
    pub url: std::borrow::Cow<'static, str>,
    pub sha256: std::borrow::Cow<'static, str>,
    pub target_cache_dir: PathBuf,
}
