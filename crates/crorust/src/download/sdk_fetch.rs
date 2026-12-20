use super::atomic::extract_atomic;
use super::fetcher::SdkToolchainFetcher;
use super::http::{create_hardened_http_client, VerifiableDownload};
use super::{
    apple_catalog, apple_discovery, apple_pkg, catalog, dynamic_platform, manager, xwin,
    ToolManager,
};
use crate::{TargetArch, TargetPlatform};
use anyhow::{Context, Result};
use std::path::Path;

impl<'a> SdkToolchainFetcher<'a> {
    pub fn prefetch_target_toolchains(&self) -> Result<()> {
        for target_spec in self.session_env().build_target().iter_compile_targets() {
            self.install_rustup_target(target_spec.rust_target_triple()?)?;
        }
        self.prefetch_target_platform_sdks()
    }

    fn prefetch_target_platform_sdks(&self) -> Result<()> {
        let target_platform = self.session_env().build_target().target_platform();
        let host_platform = TargetPlatform::detect_host()?;

        match target_platform {
            TargetPlatform::Linux => {
                let host_arch = TargetArch::detect_host().unwrap_or(TargetArch::X64);
                let needs_sysroot = host_platform != TargetPlatform::Linux
                    || self
                        .session_env()
                        .build_target()
                        .target_architectures()
                        .iter()
                        .any(|&a| a != host_arch);
                if needs_sysroot
                    && self.session_env().build_target().target_linux_libc()
                        != Some(crate::LinuxLibcVariant::Musl)
                {
                    self.fetch_linux_sysroot()?;
                }
            }
            TargetPlatform::Windows if host_platform != TargetPlatform::Windows => {
                self.fetch_windows_sdk()?;
            }
            TargetPlatform::Macos if host_platform != TargetPlatform::Macos => {
                self.fetch_macos_sdk()?;
            }
            TargetPlatform::Android => {
                self.fetch_android_ndk()?;
                self.fetch_android_jar()?;
                if !self
                    .session_env()
                    .build_target()
                    .is_android_gradle_enabled()
                {
                    self.fetch_android_standalone_compilers()?;
                }
            }
            TargetPlatform::Ios => {
                if self.session_env().build_target().target_apple_env()
                    == Some(crate::AppleTargetEnv::Simulator)
                {
                    self.fetch_ios_simulator_sdk()?;
                } else {
                    self.fetch_ios_sdk()?;
                }
                if let Some(dev) = self.session_env().build_target().target_device() {
                    if let Ok((maj, min)) = dev.target_ios_product_version() {
                        self.fetch_developer_disk_image(maj, min)?;
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn is_sdk_satisfied(&self, output: &Path) -> bool {
        if !output.exists() {
            return false;
        }
        if !output.starts_with(self.session_env().cache_directory()) {
            return true;
        }
        output.join(".complete").is_file()
    }

    pub fn is_sdk_valid_with_hash(&self, output: &Path, expected_sha256: &str) -> bool {
        let marker = output.join(".complete");
        if let Ok(content) = std::fs::read_to_string(marker) {
            content.contains(expected_sha256)
                || content.trim().eq_ignore_ascii_case(expected_sha256)
        } else {
            false
        }
    }

    pub fn fetch_android_jar(&self) -> Result<()> {
        let target_jar = self.env.resolve_android_jar();
        if target_jar.exists() {
            return Ok(());
        }

        let target_api_level = self.env.android_compile_sdk_version();
        let dest_dir = self
            .env
            .resolve_android_sdk()
            .join("platforms")
            .join(format!("android-{target_api_level}"));
        let tool_mgr = ToolManager::new(self.env)?;

        // Tier 1: Check Manifest Override (Option A)
        if let Some(custom) = self
            .env
            .manifest_config()
            .toolchain()
            .get_platform_override(target_api_level)
        {
            eprintln!(
                "\x1b[33m⚠️  [crorust] Supply Chain Notice: Manifest override active for Android platform {} ({}).\x1b[0m",
                target_api_level, custom.url
            );
            let sha = custom.sha256.as_deref().unwrap_or("");
            let artifact = catalog::ToolArtifact {
                category: catalog::ToolCategory::PlatformTools,
                name: "platforms/android-custom",
                version: Box::leak(target_api_level.to_string().into_boxed_str()),
                url: Box::leak(custom.url.clone().into_boxed_str()),
                sha256: Box::leak(sha.to_string().into_boxed_str()),
                archive_kind: catalog::ArchiveKind::Zip,
                strip_components: 1,
                binary_rel_paths: &["android.jar"],
                extraction_policy: catalog::ExtractionPolicy::default(),
            };
            tool_mgr.ensure_tool_to_dir(&artifact, &dest_dir)?;
            return Ok(());
        }

        // Tier 2: Check Pinned Catalog
        let pinned_artifact = catalog::ToolCatalog::get_android_platform(target_api_level);
        if let Some(artifact) = pinned_artifact {
            match tool_mgr.ensure_tool_to_dir(&artifact, &dest_dir) {
                Ok(_) => return Ok(()),
                Err(err) => {
                    if self.env.is_offline() {
                        return Err(err);
                    }
                    eprintln!(
                        "\x1b[33m⚠️  [crorust] Pinned catalog verification failed for Android platform {}: {:?}\x1b[0m",
                        target_api_level, err
                    );
                }
            }
        }

        if self.env.is_offline() {
            anyhow::bail!(
                "Offline mode enabled: Android platform API {} (`android.jar`) is missing at `{}`.",
                target_api_level,
                target_jar.display()
            );
        }

        // Tier 3: Dynamic Google Repository Manifest Fallback (Option B)
        let repo_client = dynamic_platform::GoogleSdkRepositoryClient::new(
            &self.client,
            self.env.cache_directory(),
            self.env.manifest_config().toolchain().mirror_url.as_deref(),
        );
        let dynamic_res = repo_client.resolve_platform(target_api_level)?;
        let dynamic_artifact = catalog::ToolArtifact {
            category: catalog::ToolCategory::PlatformTools,
            name: "platforms/android-dynamic",
            version: Box::leak(target_api_level.to_string().into_boxed_str()),
            url: Box::leak(dynamic_res.url.into_boxed_str()),
            sha256: Box::leak(dynamic_res.checksum.into_boxed_str()),
            archive_kind: catalog::ArchiveKind::Zip,
            strip_components: 1,
            binary_rel_paths: &["android.jar"],
            extraction_policy: catalog::ExtractionPolicy::default(),
        };

        tool_mgr.ensure_tool_to_dir(&dynamic_artifact, &dest_dir)?;
        Ok(())
    }

    pub fn fetch_android_standalone_compilers(&self) -> Result<()> {
        let tool_mgr = ToolManager::new(self.env)?;
        let mut tools_to_fetch = Vec::new();

        if let Some(r8_artifact) = catalog::ToolCatalog::get_r8("9.5.26") {
            if tool_mgr.find_installed(&r8_artifact).is_none() {
                tools_to_fetch.push(r8_artifact);
            }
        }

        if let Some(desugar_libs) = catalog::ToolCatalog::get_desugar_jdk_libs("2.1.4") {
            if tool_mgr.find_installed(&desugar_libs).is_none() {
                tools_to_fetch.push(desugar_libs);
            }
        }

        if let Some(desugar_cfg) = catalog::ToolCatalog::get_desugar_jdk_libs_config("2.1.4") {
            if tool_mgr.find_installed(&desugar_cfg).is_none() {
                tools_to_fetch.push(desugar_cfg);
            }
        }

        if !tools_to_fetch.is_empty() {
            let refs: Vec<&catalog::ToolArtifact> = tools_to_fetch.iter().collect();
            tool_mgr.ensure_tools_parallel(&refs)?;
        }

        Ok(())
    }

    pub fn fetch_windows_sdk(&self) -> Result<()> {
        let output = self.env.resolve_windows_sdk();
        if self.is_sdk_satisfied(&output) {
            return Ok(());
        }

        if let Some(override_cfg) = self
            .env
            .manifest_config()
            .toolchain()
            .get_windows_sdk_override()
        {
            return self.fetch_custom_sysroot(
                "Windows.sdk",
                self.env
                    .manifest_config()
                    .windows_platform_config()
                    .sdk_version(),
                override_cfg,
            );
        }

        // Automatic upstream acquisition via xwin from official Microsoft CDN
        let xwin_mgr = xwin::XWinManager::new(self.env);
        xwin_mgr.ensure_sysroot()?;

        Ok(())
    }

    pub fn fetch_macos_sdk(&self) -> Result<()> {
        let output = self.env.resolve_macos_sdk();
        if self.is_sdk_satisfied(&output) {
            return Ok(());
        }

        if let Some(override_cfg) = self
            .env
            .manifest_config()
            .toolchain()
            .get_macos_sdk_override()
        {
            return self.fetch_custom_sysroot(
                "MacOSX.sdk",
                self.env
                    .manifest_config()
                    .macos_platform_config()
                    .sdk_version
                    .as_deref()
                    .unwrap_or("14.0"),
                override_cfg,
            );
        }

        if self.env.is_offline() {
            anyhow::bail!(
                "macOS SDK sysroot is missing at `{}` and offline mode is enabled.",
                output.display()
            );
        }

        Self::provision_macos_sdk_to_cache(self.env.cache_directory(), &output)
    }

    pub(crate) fn provision_macos_sdk_to_cache(cache_root: &Path, output: &Path) -> Result<()> {
        println!("==> Resolving macOS SDK package from Apple CDN...");
        let resolved_pkg = apple_catalog::AppleCdnResolver::resolve_clt_sdk_package()
            .unwrap_or_else(|_| apple_catalog::ResolvedApplePackage {
                url: apple_catalog::VERIFIED_FALLBACK_APPLE_SDK_URL.to_string(),
                digest: Some(apple_catalog::VERIFIED_FALLBACK_APPLE_SDK_SHA256.to_string()),
                expected_size: Some(58_513_026),
            });
        let package_url = resolved_pkg.url;
        let expected_digest = resolved_pkg.digest;
        let expected_size = resolved_pkg.expected_size;

        let raw_filename = package_url
            .rsplit_once('/')
            .map(|(_, f)| f)
            .unwrap_or("CLTools_macOSNMOS_SDK.pkg");
        let pkg_filename = raw_filename.split('?').next().unwrap_or(raw_filename);
        let download_dir = cache_root.join("download");
        std::fs::create_dir_all(&download_dir)?;
        let pkg_path = download_dir.join(pkg_filename);

        // Anti-poisoning check: remove stub/truncated files (< 20MB) or digest mismatches
        if pkg_path.exists() {
            let mut should_remove = false;
            if let Ok(meta) = pkg_path.metadata() {
                if meta.len() < apple_catalog::MINIMUM_MACOS_SDK_PKG_SIZE_BYTES
                    || expected_size.is_some_and(|expected_len| meta.len() != expected_len)
                {
                    tracing::warn!(
                        "Removing truncated or size-mismatched package from cache: {} ({} bytes)",
                        pkg_path.display(),
                        meta.len()
                    );
                    should_remove = true;
                }
            }
            if !should_remove {
                if let Some(expected) = expected_digest.as_deref().filter(|d| !d.is_empty()) {
                    if let Err(err) = super::http::verify_file_digest_streaming(&pkg_path, expected)
                    {
                        tracing::warn!(
                            "Removing cached macOS SDK package with mismatched digest: {} ({err})",
                            pkg_path.display()
                        );
                        should_remove = true;
                    }
                }
            }
            if should_remove {
                let _ = std::fs::remove_file(&pkg_path);
            }
        }

        if !pkg_path.exists() {
            println!("==> Downloading official Apple Command Line Tools package from Apple CDN...");
            let verifier = VerifiableDownload::new(&package_url, expected_digest.as_deref());
            let client = create_hardened_http_client()?;
            verifier.download(&client, &pkg_path)?;

            // Post-download validation: enforce minimum file size, catalog size, and XAR magic
            let downloaded_len = pkg_path.metadata()?.len();
            if downloaded_len < apple_catalog::MINIMUM_MACOS_SDK_PKG_SIZE_BYTES {
                let _ = std::fs::remove_file(&pkg_path);
                anyhow::bail!(
                    "Downloaded macOS SDK package is invalid or truncated: {} bytes (expected >= {} bytes)",
                    downloaded_len,
                    apple_catalog::MINIMUM_MACOS_SDK_PKG_SIZE_BYTES
                );
            }
            if let Some(expected_len) = expected_size {
                if downloaded_len != expected_len {
                    let _ = std::fs::remove_file(&pkg_path);
                    anyhow::bail!(
                        "Downloaded macOS SDK package size mismatch: got {} bytes, catalog declared {} bytes",
                        downloaded_len,
                        expected_len
                    );
                }
            }
            let mut magic = [0u8; 4];
            {
                use std::io::Read;
                let mut f = std::fs::File::open(&pkg_path)?;
                f.read_exact(&mut magic)?;
            }
            if &magic != b"xar!" {
                let _ = std::fs::remove_file(&pkg_path);
                anyhow::bail!(
                    "Downloaded macOS SDK package is not a valid XAR archive (magic: {:02x?})",
                    magic
                );
            }
        }

        println!("==> Extracting macOS SDK into `{}`...", output.display());
        let lock_dir = cache_root.join("locks");
        extract_atomic(
            &pkg_path,
            output,
            &lock_dir,
            "macos-sdk",
            |archive_path, staging_dest| {
                apple_pkg::ApplePkgExtractor::extract_pkg(archive_path, staging_dest)
            },
        )?;

        println!("==> macOS SDK ready at `{}`", output.display());
        Ok(())
    }

    pub fn fetch_android_ndk(&self) -> Result<()> {
        let output = self.env.resolve_android_ndk();
        if self.is_sdk_satisfied(&output) {
            return Ok(());
        }

        if let Some(override_cfg) = self
            .env
            .manifest_config()
            .toolchain()
            .get_android_ndk_override()
        {
            return self.fetch_custom_ndk(override_cfg);
        }

        let artifact = catalog::ToolCatalog::get_ndk();
        let tool_mgr = ToolManager::new(self.env)?;
        tool_mgr.ensure_tool(&artifact)?;
        Ok(())
    }

    pub fn fetch_ios_sdk(&self) -> Result<()> {
        let output = self.env.resolve_ios_sdk();
        if self.is_sdk_satisfied(&output) {
            return Ok(());
        }

        // Tier 1: Check host Xcode & Apple SDK discovery
        if let Some(host_sdk) = apple_discovery::AppleSdkDiscovery::locate_ios_device_sdk() {
            println!("==> Found host Apple iOS SDK at `{}`", host_sdk.display());
            if let Some(parent) = output.parent() {
                std::fs::create_dir_all(parent)?;
            }
            crorust_common::copy_dir_all(&host_sdk, &output)?;
            std::fs::write(output.join(".complete"), b"ok\n")?;
            return Ok(());
        }

        // Tier 2: Check manifest custom override
        if let Some(override_cfg) = self
            .env
            .manifest_config()
            .toolchain()
            .get_ios_sdk_override()
        {
            return self.fetch_custom_sysroot(
                "iPhoneOS.sdk",
                self.env
                    .manifest_config()
                    .ios_platform_config()
                    .sdk_version
                    .as_deref()
                    .unwrap_or("16.5"),
                override_cfg,
            );
        }

        if self.env.is_offline() {
            anyhow::bail!(
                "Apple iOS SDK (iPhoneOS.sdk) is missing at `{}` and offline mode is enabled.\n\
                 To build offline, configure `[ios] sdk = \"/path/to/iPhoneOS.sdk\"` in manifest.toml or export CRORUST_IOS_SDK.",
                output.display()
            );
        }

        // Tier 3: Canonical upstream community catalog (theos/sdks)
        let artifact = catalog::ToolCatalog::get_sysroot("iPhoneOS.sdk")
            .context("iPhoneOS.sdk missing from ToolCatalog")?;
        println!(
            "==> Fetching upstream Apple iOS SDK from {}...",
            artifact.url
        );
        let tool_mgr = ToolManager::new(self.env)?;
        tool_mgr.ensure_tool(&artifact)?;
        Ok(())
    }

    fn fetch_custom_sysroot(
        &self,
        name: &str,
        version: &str,
        config: &crate::config::CustomPlatformArtifactConfig,
    ) -> Result<()> {
        let dest_dir = self
            .env
            .cache_directory()
            .join("sysroots")
            .join(name)
            .join(version);
        if dest_dir.join(".complete").exists() {
            return Ok(());
        }

        if self.env.is_offline() {
            anyhow::bail!(
                "Custom sysroot `{}` version `{}` is missing from cache `{}` and offline mode is enabled.",
                name,
                version,
                dest_dir.display()
            );
        }

        let download_dir = self.env.cache_directory().join("download");
        std::fs::create_dir_all(&download_dir)?;
        let raw_filename = config
            .url
            .rsplit_once('/')
            .map(|(_, f)| f)
            .unwrap_or("custom_sysroot.tar.zst");
        let filename = raw_filename.split('?').next().unwrap_or(raw_filename);
        let archive_path = download_dir.join(filename);

        if archive_path.exists() {
            if let Some(expected) = config.sha256.as_deref().filter(|d| !d.is_empty()) {
                if let Err(err) = super::http::verify_file_digest_streaming(&archive_path, expected)
                {
                    tracing::warn!(
                        "Removing cached custom sysroot `{}` with mismatched digest: {err}",
                        archive_path.display()
                    );
                    let _ = std::fs::remove_file(&archive_path);
                }
            }
        }

        if !archive_path.exists() {
            let verifier = VerifiableDownload::new(&config.url, config.sha256.as_deref());
            let client = create_hardened_http_client()?;
            verifier.download(&client, &archive_path)?;
        }

        let lock_dir = self.env.cache_directory().join("locks");
        extract_atomic(
            &archive_path,
            &dest_dir,
            &lock_dir,
            name,
            |archive, staging| {
                manager::extract_any_archive_with_strip(
                    archive,
                    staging,
                    1,
                    catalog::ExtractionPolicy::default(),
                )
            },
        )?;

        Ok(())
    }

    fn fetch_custom_ndk(&self, config: &crate::config::CustomPlatformArtifactConfig) -> Result<()> {
        let version = self
            .env
            .manifest_config()
            .android_platform_config()
            .ndk_version
            .as_deref()
            .unwrap_or("26.3.11579264");
        let dest_dir = ToolManager::canonical_ndk_dir(
            self.env.cache_directory(),
            self.env.cargo_session().host_triple(),
            version,
        );
        if dest_dir.join(".complete").exists() {
            return Ok(());
        }

        if self.env.is_offline() {
            anyhow::bail!(
                "Custom Android NDK version `{}` is missing from cache `{}` and offline mode is enabled.",
                version,
                dest_dir.display()
            );
        }

        let download_dir = self.env.cache_directory().join("download");
        std::fs::create_dir_all(&download_dir)?;
        let raw_filename = config
            .url
            .rsplit_once('/')
            .map(|(_, f)| f)
            .unwrap_or("custom_ndk.tar.zst");
        let filename = raw_filename.split('?').next().unwrap_or(raw_filename);
        let archive_path = download_dir.join(filename);

        if archive_path.exists() {
            if let Some(expected) = config.sha256.as_deref().filter(|d| !d.is_empty()) {
                if let Err(err) = super::http::verify_file_digest_streaming(&archive_path, expected)
                {
                    tracing::warn!(
                        "Removing cached custom NDK `{}` with mismatched digest: {err}",
                        archive_path.display()
                    );
                    let _ = std::fs::remove_file(&archive_path);
                }
            }
        }

        if !archive_path.exists() {
            let verifier = VerifiableDownload::new(&config.url, config.sha256.as_deref());
            let client = create_hardened_http_client()?;
            verifier.download(&client, &archive_path)?;
        }

        let lock_dir = self.env.cache_directory().join("locks");
        extract_atomic(
            &archive_path,
            &dest_dir,
            &lock_dir,
            "Android.ndk",
            |archive, staging| {
                manager::extract_any_archive_with_strip(
                    archive,
                    staging,
                    1,
                    catalog::ExtractionPolicy::default(),
                )
            },
        )?;

        Ok(())
    }

    pub fn fetch_ios_simulator_sdk(&self) -> Result<()> {
        let output = self.env.resolve_ios_simulator_sdk();
        if self.is_sdk_satisfied(&output) {
            return Ok(());
        }

        // Tier 1: Check host Xcode & Apple SDK discovery
        if let Some(host_sdk) = apple_discovery::AppleSdkDiscovery::locate_ios_simulator_sdk() {
            println!(
                "==> Found host Apple iOS Simulator SDK at `{}`",
                host_sdk.display()
            );
            if let Some(parent) = output.parent() {
                std::fs::create_dir_all(parent)?;
            }
            crorust_common::copy_dir_all(&host_sdk, &output)?;
            std::fs::write(output.join(".complete"), b"ok\n")?;
            return Ok(());
        }

        // Tier 2: Check manifest custom override
        if let Some(override_cfg) = self
            .env
            .manifest_config()
            .toolchain()
            .get_ios_simulator_sdk_override()
        {
            return self.fetch_custom_sysroot(
                "iPhoneSimulator.sdk",
                self.env
                    .manifest_config()
                    .ios_platform_config()
                    .sdk_version
                    .as_deref()
                    .unwrap_or("16.5"),
                override_cfg,
            );
        }

        // Tier 3: Actionable diagnostic error
        anyhow::bail!(
            "Apple iOS Simulator SDK (iPhoneSimulator.sdk) is not found in cache `{}`.\n\
             Due to Apple licensing constraints, proprietary Apple SDKs are not distributed publicly.\n\
             To build for iOS Simulator on this system, you can:\n\
               1. Configure a local SDK path in manifest.toml:\n\
                    [ios]\n\
                    sdk = \"/path/to/iPhoneSimulator.sdk\"\n\
                  or export CRORUST_IOS_SIMULATOR_SDK=\"/path/to/iPhoneSimulator.sdk\"\n\
               2. Specify an enterprise or community archive mirror in manifest.toml:\n\
                    [toolchain.apple.ios_simulator_sdk]\n\
                    url = \"https://your-mirror.example.com/iPhoneSimulator.sdk.tar.xz\"\n\
                    sha256 = \"...\"\n\
               3. Extract the SDK directly from an official Apple Xcode .xip or .app:\n\
                    crorust cache import-xcode /path/to/Xcode_15.xip",
            output.display()
        );
    }

    pub fn fetch_developer_disk_image(&self, major: u32, minor: u32) -> Result<()> {
        let output = self.env.resolve_developer_disk_image(major, minor);
        if output.exists() {
            return Ok(());
        }
        let target_dir = output
            .parent()
            .context("developer_disk_image has no parent")?;
        let url = format!(
            "https://github.com/mspvirajpatel/Xcode_Developer_Disk_Images/releases/download/{major}.{minor}/{major}.{minor}.zip"
        );
        let tool_mgr = ToolManager::new(self.env)?;
        tool_mgr.ensure_dynamic_zip(
            &format!("DeveloperDiskImage-{major}.{minor}"),
            &url,
            target_dir,
        )
    }

    pub fn fetch_linux_sysroot(&self) -> Result<()> {
        let host_platform = TargetPlatform::detect_host().unwrap_or(TargetPlatform::Linux);
        let host_arch = TargetArch::detect_host().unwrap_or(TargetArch::X64);
        let tool_mgr = ToolManager::new(self.env)?;

        for &arch in self.session_env().build_target().target_architectures() {
            if host_platform == TargetPlatform::Linux && arch == host_arch {
                continue;
            }
            let arch_name = match arch {
                TargetArch::X64 => "Linux.sysroot-x86_64",
                TargetArch::Arm64 => "Linux.sysroot-aarch64",
            };
            let artifact = catalog::ToolCatalog::get_sysroot(arch_name)
                .with_context(|| format!("{arch_name} missing from ToolCatalog"))?;
            if let Some(installed) = tool_mgr.find_installed(&artifact) {
                if self.is_sdk_satisfied(&installed) {
                    continue;
                }
            }
            tool_mgr.ensure_tool(&artifact)?;
        }
        Ok(())
    }
}
