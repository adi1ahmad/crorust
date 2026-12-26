use super::atomic::extract_atomic;
use super::fetcher::SdkToolchainFetcher;
use super::http::VerifiableDownload;
use super::{
    apple_catalog, apple_discovery, apple_pkg, dynamic_platform, manager, xwin, ToolManager,
};
use crate::toolchain::catalog;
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
        self.prefetch_platform_sdks(target_platform)
    }

    pub fn prefetch_platform_sdks(&self, target_platform: TargetPlatform) -> Result<()> {
        let host_platform = TargetPlatform::detect_host()?;

        match target_platform {
            TargetPlatform::Linux => {
                let host_arch = TargetArch::detect_host().unwrap_or(TargetArch::X64);
                if self.session_env().build_target().target_linux_libc()
                    == Some(crate::LinuxLibcVariant::Musl)
                {
                    for &arch in self.session_env().build_target().target_architectures() {
                        self.fetch_linux_musl_sysroot(arch)?;
                    }
                } else {
                    let needs_sysroot = host_platform != TargetPlatform::Linux
                        || self
                            .session_env()
                            .build_target()
                            .target_architectures()
                            .iter()
                            .any(|&a| a != host_arch);
                    if needs_sysroot {
                        self.fetch_linux_sysroot()?;
                    }
                }
            }
            TargetPlatform::Windows => {
                let has_override = self
                    .session_env()
                    .manifest_config()
                    .toolchain()
                    .get_windows_sdk_override()
                    .is_some();
                let host_arch = TargetArch::detect_host().unwrap_or(TargetArch::X64);
                let targets_arm64_cross = host_platform == TargetPlatform::Windows
                    && host_arch != TargetArch::Arm64
                    && self
                        .session_env()
                        .build_target()
                        .target_architectures()
                        .contains(&TargetArch::Arm64)
                    && crate::toolchain::host_discovery::detect_host_windows_sdk()
                        .is_none_or(|sdk| !sdk.has_arm64_libs);
                if host_platform != TargetPlatform::Windows || has_override || targets_arm64_cross {
                    self.fetch_windows_sdk()?;
                }
            }
            TargetPlatform::Macos => {
                let has_override = self
                    .session_env()
                    .manifest_config()
                    .toolchain()
                    .get_macos_sdk_override()
                    .is_some();
                if host_platform != TargetPlatform::Macos || has_override {
                    self.fetch_macos_sdk()?;
                }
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
                    if let Some(dev) = self.session_env().build_target().target_device() {
                        if matches!(dev.backend(), crate::devices::DeviceBackend::Apple(_)) {
                            if let Ok((maj, min)) = dev.target_ios_product_version() {
                                self.fetch_developer_disk_image(maj, min)?;
                            }
                        }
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
        let cache_dir = self.session_env().cache_directory();
        let norm_output = dunce::canonicalize(output).unwrap_or_else(|_| output.to_path_buf());
        let norm_cache = dunce::canonicalize(cache_dir).unwrap_or_else(|_| cache_dir.to_path_buf());
        if !crorust_common::is_path_contained(&norm_output, &norm_cache) {
            return true;
        }
        if output.join(".complete").is_file() {
            return true;
        }
        // `resolve_android_ndk()` returns `<ndk_root>/toolchains/llvm/prebuilt/<host_tag>/sysroot`
        // (5 directory levels beneath `<ndk_root>`), whereas `extract_atomic` writes `.complete`
        // at `<ndk_root>/.complete`.
        if norm_output.file_name().and_then(|n| n.to_str()) == Some("sysroot")
            && norm_output.join("usr").join("lib").is_dir()
        {
            let prebuilt_dir = norm_output.ancestors().nth(2);
            let llvm_dir = norm_output.ancestors().nth(3);
            let toolchains_dir = norm_output.ancestors().nth(4);
            let ndk_root = norm_output.ancestors().nth(5);
            if prebuilt_dir
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                == Some("prebuilt")
                && llvm_dir
                    .and_then(|p| p.file_name())
                    .and_then(|n| n.to_str())
                    == Some("llvm")
                && toolchains_dir
                    .and_then(|p| p.file_name())
                    .and_then(|n| n.to_str())
                    == Some("toolchains")
                && ndk_root.is_some_and(|root| root.join(".complete").is_file())
            {
                return true;
            }
        }
        false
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

    /// Only allow falling back from a pinned Android platform artifact to the dynamic Google XML
    /// repository when the pinned URL returned HTTP 404 (e.g. retired revision). Checksum
    /// mismatches and arbitrary I/O errors must never silently downgrade to unpinned XML.
    pub(crate) fn should_fallback_to_dynamic_android_platform(err: &anyhow::Error) -> bool {
        err.chain().any(|cause| {
            matches!(
                cause.downcast_ref::<super::http::DownloadError>(),
                Some(super::http::DownloadError::HttpStatus { status, .. })
                    if *status == reqwest::StatusCode::NOT_FOUND
            )
        })
    }

    pub fn fetch_android_jar(&self) -> Result<()> {
        let target_jar = self.env.resolve_android_jar();
        let target_api_level = self.env.android_compile_sdk_version();
        // `resolve_android_jar` already prefers an external SDK (manifest `sdk`, ANDROID_HOME,
        // ...), so derive the platform dir from it rather than assuming the cache-managed SDK.
        let dest_dir = target_jar
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| {
                self.env
                    .resolve_android_sdk()
                    .join("platforms")
                    .join(format!("android-{target_api_level}"))
            });
        if target_jar.is_file() && self.is_sdk_satisfied(&dest_dir) {
            return Ok(());
        }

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
            let expected_sha = manager::resolve_verified_digest(
                &format!("Android platform {target_api_level}"),
                &custom.url,
                custom.sha256.as_deref(),
                self.env.skip_artifact_verification(),
            )?;
            let sha = expected_sha.unwrap_or("");
            let artifact = catalog::ToolArtifact {
                category: catalog::ToolCategory::PlatformTools,
                name: std::borrow::Cow::Borrowed("platforms/android-custom"),
                version: std::borrow::Cow::Owned(target_api_level.to_string()),
                url: std::borrow::Cow::Owned(custom.url.clone()),
                sha256: std::borrow::Cow::Owned(sha.to_string()),
                archive_kind: catalog::ArchiveKind::Zip,
                strip_components: 1,
                binary_rel_paths: &["android.jar"],
                extraction_policy: catalog::ExtractionPolicy::default(),
            };
            self.tool_manager.ensure_tool_to_dir(&artifact, &dest_dir)?;
            return Ok(());
        }

        // Tier 2: Check Pinned Catalog
        let pinned_artifact = catalog::ToolCatalog::get_android_platform(target_api_level);
        if let Some(artifact) = pinned_artifact {
            match self.tool_manager.ensure_tool_to_dir(&artifact, &dest_dir) {
                Ok(_) => return Ok(()),
                Err(err) => {
                    if self.env.is_offline()
                        || !Self::should_fallback_to_dynamic_android_platform(&err)
                    {
                        return Err(err);
                    }
                    eprintln!(
                        "\x1b[33m⚠️  [crorust] Pinned catalog URL returned 404 for Android platform {}; falling back to Google repository manifest: {:?}\x1b[0m",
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
            name: std::borrow::Cow::Borrowed("platforms/android-dynamic"),
            version: std::borrow::Cow::Owned(target_api_level.to_string()),
            url: std::borrow::Cow::Owned(dynamic_res.url),
            sha256: std::borrow::Cow::Owned(dynamic_res.checksum),
            archive_kind: catalog::ArchiveKind::Zip,
            strip_components: 1,
            binary_rel_paths: &["android.jar"],
            extraction_policy: catalog::ExtractionPolicy::default(),
        };

        self.tool_manager
            .ensure_tool_to_dir(&dynamic_artifact, &dest_dir)?;
        Ok(())
    }

    pub fn fetch_android_standalone_compilers(&self) -> Result<()> {
        let mut tools_to_fetch = Vec::new();

        if let Some(r8_artifact) = catalog::ToolCatalog::get_r8("9.5.26") {
            if self.tool_manager.find_installed(&r8_artifact).is_none() {
                tools_to_fetch.push(r8_artifact);
            }
        }

        if let Some(desugar_libs) = catalog::ToolCatalog::get_desugar_jdk_libs("2.1.4") {
            if self.tool_manager.find_installed(&desugar_libs).is_none() {
                tools_to_fetch.push(desugar_libs);
            }
        }

        if let Some(desugar_cfg) = catalog::ToolCatalog::get_desugar_jdk_libs_config("2.1.4") {
            if self.tool_manager.find_installed(&desugar_cfg).is_none() {
                tools_to_fetch.push(desugar_cfg);
            }
        }

        if self.env.locate_java_jdk().is_none() {
            if let (Ok(host_platform), Ok(host_arch)) =
                (TargetPlatform::detect_host(), TargetArch::detect_host())
            {
                if let Some(jdk_artifact) = catalog::ToolCatalog::get_jdk(host_platform, host_arch)
                {
                    if self.tool_manager.find_installed(&jdk_artifact).is_none() {
                        tools_to_fetch.push(jdk_artifact);
                    }
                }
            }
        }

        if !tools_to_fetch.is_empty() {
            let refs: Vec<&catalog::ToolArtifact> = tools_to_fetch.iter().collect();
            self.tool_manager.ensure_tools_parallel(&refs)?;
        }

        Ok(())
    }

    pub fn fetch_windows_sdk(&self) -> Result<()> {
        let output = self.env.resolve_windows_sdk();
        let arches = self.env.build_target().target_architectures();
        let norm_output = dunce::canonicalize(&output).unwrap_or_else(|_| output.clone());
        let norm_cache = dunce::canonicalize(self.env.cache_directory())
            .unwrap_or_else(|_| self.env.cache_directory().to_path_buf());
        let external_sdk_ready =
            output.exists() && !crorust_common::is_path_contained(&norm_output, &norm_cache);
        let cached_arches_ready = if arches.is_empty() {
            xwin::XWinManager::new(self.env).is_installed()
        } else {
            let version = self
                .env
                .manifest_config()
                .windows_platform_config()
                .sdk_version();
            arches.iter().all(|arch| {
                let xwin_mgr = xwin::XWinManager::with_cache_dir_and_arch(
                    self.env.cache_directory(),
                    version,
                    xwin::xwin_arch_str(*arch),
                    self.env.is_offline(),
                );
                xwin_mgr.is_installed()
            })
        };
        if external_sdk_ready || self.is_sdk_satisfied(&output) || cached_arches_ready {
            // Note: `self.is_sdk_satisfied(&output)` returns true for custom `.complete` sysroots
            // (which cover all arches) and external SDKs; `cached_arches_ready` covers xwin's
            // per-arch `.complete.<arch>` markers.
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

        // Automatic upstream acquisition via xwin from official Microsoft CDN (per-arch, non-destructive)
        let arches = self.env.build_target().target_architectures();
        if arches.is_empty() {
            let xwin_mgr = xwin::XWinManager::new(self.env);
            xwin_mgr.ensure_sysroot()?;
        } else {
            let version = self
                .env
                .manifest_config()
                .windows_platform_config()
                .sdk_version()
                .to_string();
            for arch in arches {
                let xwin_mgr = xwin::XWinManager::with_cache_dir_and_arch(
                    self.env.cache_directory(),
                    &version,
                    xwin::xwin_arch_str(*arch),
                    self.env.is_offline(),
                );
                xwin_mgr.ensure_sysroot()?;
            }
        }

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
            // Allow offline extraction if a pre-seeded macOS SDK .pkg is already in cache/download/.
            let download_dir = self.env.cache_directory().join("download");
            let fallback_name = manager::safe_archive_filename(
                apple_catalog::VERIFIED_FALLBACK_APPLE_SDK_URL,
                "CLTools_macOSNMOS_SDK.pkg",
            )?;
            let preseeded = download_dir.join(&fallback_name);
            if preseeded.is_file() {
                super::http::verify_file_digest_streaming(
                    &preseeded,
                    apple_catalog::VERIFIED_FALLBACK_APPLE_SDK_SHA256,
                )
                .with_context(|| {
                    format!(
                        "Offline mode: pre-seeded macOS SDK `{}` failed digest verification",
                        preseeded.display()
                    )
                })?;
                let lock_dir = self.env.cache_directory().join("locks");
                extract_atomic(
                    &preseeded,
                    &output,
                    &lock_dir,
                    "MacOSX.sdk",
                    apple_pkg::ApplePkgExtractor::extract_pkg,
                )?;
                return Ok(());
            }
            anyhow::bail!(
                "macOS SDK sysroot is missing at `{}` and offline mode is enabled.",
                output.display()
            );
        }

        Self::provision_macos_sdk_to_cache_with_options(
            &self.client,
            self.env.cache_directory(),
            &output,
            self.env.manifest_config().toolchain().mirror_url.as_deref(),
            self.env.skip_artifact_verification(),
        )
    }

    pub(crate) fn provision_macos_sdk_to_cache(cache_root: &Path, output: &Path) -> Result<()> {
        let client = crate::core::services::BuildServices::shared_http_client()?;
        Self::provision_macos_sdk_to_cache_with_options(&client, cache_root, output, None, false)
    }

    fn provision_macos_sdk_to_cache_with_options(
        client: &reqwest::blocking::Client,
        cache_root: &Path,
        output: &Path,
        mirror_url: Option<&str>,
        skip_artifact_verification: bool,
    ) -> Result<()> {
        let pinned_url = match mirror_url.map(str::trim).filter(|m| !m.is_empty()) {
            Some(mirror) => format!("{}/CLTools_macOSNMOS_SDK.pkg", mirror.trim_end_matches('/')),
            None => apple_catalog::VERIFIED_FALLBACK_APPLE_SDK_URL.to_string(),
        };
        let pinned_pkg = apple_catalog::ResolvedApplePackage {
            url: pinned_url,
            digest: Some(apple_catalog::VERIFIED_FALLBACK_APPLE_SDK_SHA256.to_string()),
            expected_size: Some(58_513_026),
        };

        let mut active_pkg = pinned_pkg;
        let download_pkg = |pkg: &apple_catalog::ResolvedApplePackage| -> Result<(std::path::PathBuf, std::path::PathBuf)> {
            let pkg_filename =
                manager::safe_archive_filename(&pkg.url, "CLTools_macOSNMOS_SDK.pkg")?;
            let download_dir = cache_root.join("download");
            std::fs::create_dir_all(&download_dir)?;
            let pkg_path = download_dir.join(&pkg_filename);
            let lock_dir = cache_root.join("locks");

            crorust_common::with_file_lock(&lock_dir, &format!("download-{pkg_filename}"), || {
                if pkg_path.exists() {
                    let mut should_remove = false;
                    if let Ok(meta) = pkg_path.metadata() {
                        if meta.len() < apple_catalog::MINIMUM_MACOS_SDK_PKG_SIZE_BYTES
                            || pkg
                                .expected_size
                                .is_some_and(|expected_len| meta.len() != expected_len)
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
                        if let Some(expected) = pkg.digest.as_deref().filter(|d| !d.is_empty()) {
                            if let Err(err) =
                                super::http::verify_file_digest_streaming(&pkg_path, expected)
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
                    eprintln!(
                        "==> Downloading official Apple Command Line Tools package from Apple CDN..."
                    );
                    let verifier = VerifiableDownload::new(&pkg.url, pkg.digest.as_deref());
                    verifier.download(client, &pkg_path)?;

                    let downloaded_len = pkg_path.metadata()?.len();
                    if downloaded_len < apple_catalog::MINIMUM_MACOS_SDK_PKG_SIZE_BYTES {
                        let _ = std::fs::remove_file(&pkg_path);
                        anyhow::bail!(
                            "Downloaded macOS SDK package is invalid or truncated: {} bytes (expected >= {} bytes)",
                            downloaded_len,
                            apple_catalog::MINIMUM_MACOS_SDK_PKG_SIZE_BYTES
                        );
                    }
                    if let Some(expected_len) = pkg.expected_size {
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

                if pkg.digest.is_none() {
                    if skip_artifact_verification {
                        tracing::warn!(
                            "Skipping XAR CMS signature verification for macOS SDK ({}): --skip-artifact-verification enabled",
                            pkg.url
                        );
                    } else if let Err(err) = apple_pkg::xar_pbzx::verify_xar_cms_signature(
                        &pkg_path,
                        apple_catalog::APPLE_SOFTWARE_UPDATE_ROOT_PEM.as_bytes(),
                    ) {
                        let _ = std::fs::remove_file(&pkg_path);
                        return Err(err).context("macOS SDK XAR signature verification failed");
                    }
                }
                Ok(())
            })?;
            Ok((pkg_path, lock_dir))
        };

        let (pkg_path, lock_dir) = match download_pkg(&active_pkg) {
            Ok(paths) => paths,
            Err(err) => {
                let is_404 = err
                    .downcast_ref::<super::http::DownloadError>()
                    .is_some_and(|e| {
                        matches!(
                            e,
                            super::http::DownloadError::HttpStatus { status, .. }
                                if status.as_u16() == 404
                        )
                    });
                if !is_404 {
                    return Err(err);
                }
                tracing::warn!(
                    "Pinned macOS SDK URL returned HTTP 404 ({}); querying live Apple sucatalog",
                    active_pkg.url
                );
                active_pkg = apple_catalog::AppleCdnResolver::resolve_clt_sdk_package()?;
                download_pkg(&active_pkg)?
            }
        };

        eprintln!("==> Extracting macOS SDK into `{}`...", output.display());
        extract_atomic(
            &pkg_path,
            output,
            &lock_dir,
            "macos-sdk",
            |archive_path, staging_dest| {
                apple_pkg::ApplePkgExtractor::extract_pkg(archive_path, staging_dest)
            },
        )?;

        eprintln!("==> macOS SDK ready at `{}`", output.display());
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
        if let Some(requested_ver) = self
            .env
            .manifest_config()
            .android_platform_config()
            .ndk_version
            .as_deref()
        {
            if requested_ver != artifact.version.as_ref() {
                anyhow::bail!(
                    "Requested Android NDK version `{requested_ver}` is not installed locally and \
                     does not match the built-in catalog NDK version (`{}`).\n\
                     Configure `[toolchain.android.ndk]` in `manifest.toml` with a download URL \
                     for NDK `{requested_ver}`, or install NDK `{requested_ver}` locally and set \
                     `[android] ndk = \"/path/to/ndk\"`, `CRORUST_ANDROID_NDK`, or `ANDROID_NDK_HOME`.",
                    artifact.version
                );
            }
        }
        self.tool_manager.ensure_tool(&artifact)?;
        Ok(())
    }

    pub fn fetch_ios_sdk(&self) -> Result<()> {
        let output = self.env.resolve_ios_sdk();
        if self.is_sdk_satisfied(&output) {
            return Ok(());
        }

        // Tier 1: Check manifest custom mirror override before host/catalog fallbacks.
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

        // Tier 2: Check host Xcode & Apple SDK discovery (if enabled and distinct from output).
        if self.env.host_sdk_discovery_enabled() {
            if let Some(host_sdk) = apple_discovery::AppleSdkDiscovery::locate_ios_device_sdk() {
                if host_sdk != output {
                    eprintln!("==> Found host Apple iOS SDK at `{}`", host_sdk.display());
                    let lock_dir = self.env.cache_directory().join("locks");
                    extract_atomic(
                        &host_sdk,
                        &output,
                        &lock_dir,
                        "iPhoneOS.sdk",
                        crorust_common::copy_dir_all,
                    )?;
                }
                return Ok(());
            }
        }

        // Tier 3: Canonical upstream community catalog (theos/sdks).
        // Delegates offline enforcement to ToolManager::ensure_tool so pre-seeded
        // `cache/download/` archives still extract cleanly in offline mode.
        let artifact = catalog::ToolCatalog::get_sysroot("iPhoneOS.sdk")
            .context("iPhoneOS.sdk missing from ToolCatalog")?;
        eprintln!(
            "==> Fetching upstream Apple iOS SDK from {}...",
            artifact.url
        );
        self.tool_manager.ensure_tool(&artifact)?;
        Ok(())
    }

    fn fetch_custom_archive(
        &self,
        label: &str,
        dest_dir: &std::path::Path,
        fallback_filename: &str,
        lock_name: &str,
        config: &crate::config::CustomPlatformArtifactConfig,
    ) -> Result<()> {
        if dest_dir.join(".complete").exists() {
            return Ok(());
        }

        // Enforce fail-closed digest pinning BEFORE inspecting any pre-existing file in
        // `<cache>/download/` so a pre-seeded archive can never bypass verification.
        let expected_sha = manager::resolve_verified_digest(
            label,
            &config.url,
            config.sha256.as_deref(),
            self.env.skip_artifact_verification(),
        )?;

        let download_dir = self.env.cache_directory().join("download");
        std::fs::create_dir_all(&download_dir)?;
        let filename = manager::safe_archive_filename(&config.url, fallback_filename)?;
        let archive_path = download_dir.join(&filename);
        let lock_dir = self.env.cache_directory().join("locks");

        crorust_common::with_file_lock(&lock_dir, &format!("download-{lock_name}"), || {
            if dest_dir.join(".complete").exists() {
                return Ok(());
            }

            if archive_path.exists() && !self.env.skip_artifact_verification() {
                if let Some(expected_digest) = expected_sha {
                    if let Err(err) =
                        super::http::verify_file_digest_streaming(&archive_path, expected_digest)
                    {
                        if self.env.is_offline() {
                            anyhow::bail!(
                                "Offline mode: cached {} `{}` failed digest verification: {err}",
                                label,
                                archive_path.display()
                            );
                        }
                        tracing::warn!(
                            "Removing cached {} `{}` with mismatched digest: {err}",
                            label,
                            archive_path.display()
                        );
                        let _ = std::fs::remove_file(&archive_path);
                    }
                }
            }

            if !archive_path.exists() {
                if self.env.is_offline() {
                    anyhow::bail!(
                        "{} is missing from cache `{}` (and pre-seeded archive `{}`) and offline mode is enabled.",
                        label,
                        dest_dir.display(),
                        archive_path.display()
                    );
                }
                let verifier = VerifiableDownload::new(&config.url, expected_sha);
                verifier.download(&self.client, &archive_path)?;
            }
            Ok(())
        })?;

        extract_atomic(
            &archive_path,
            dest_dir,
            &lock_dir,
            lock_name,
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
        let label = format!("Custom sysroot `{name}` version `{version}`");
        self.fetch_custom_archive(&label, &dest_dir, "custom_sysroot.tar.zst", name, config)
    }

    fn fetch_custom_ndk(&self, config: &crate::config::CustomPlatformArtifactConfig) -> Result<()> {
        let default_ndk = catalog::ToolCatalog::get_ndk();
        let version = self
            .env
            .manifest_config()
            .android_platform_config()
            .ndk_version
            .as_deref()
            .unwrap_or(default_ndk.version.as_ref());
        let dest_dir = ToolManager::canonical_ndk_dir(
            self.env.cache_directory(),
            self.env.cargo_session().host_triple(),
            version,
        );
        let label = format!("Custom Android NDK version `{version}`");
        self.fetch_custom_archive(
            &label,
            &dest_dir,
            "custom_ndk.tar.zst",
            "Android.ndk",
            config,
        )
    }

    pub fn fetch_ios_simulator_sdk(&self) -> Result<()> {
        let output = self.env.resolve_ios_simulator_sdk();
        if self.is_sdk_satisfied(&output) {
            return Ok(());
        }

        // Tier 1: Check manifest custom mirror override before host discovery.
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

        // Tier 2: Check host Xcode & Apple SDK discovery (if enabled and distinct from output).
        if self.env.host_sdk_discovery_enabled() {
            if let Some(host_sdk) = apple_discovery::AppleSdkDiscovery::locate_ios_simulator_sdk() {
                if host_sdk != output {
                    eprintln!(
                        "==> Found host Apple iOS Simulator SDK at `{}`",
                        host_sdk.display()
                    );
                    let lock_dir = self.env.cache_directory().join("locks");
                    extract_atomic(
                        &host_sdk,
                        &output,
                        &lock_dir,
                        "iPhoneSimulator.sdk",
                        crorust_common::copy_dir_all,
                    )?;
                }
                return Ok(());
            }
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
        let target_dir = output
            .parent()
            .context("developer_disk_image has no parent")?;
        if output.exists() && target_dir.join(".complete").exists() {
            return Ok(());
        }
        let pinned_sha256 = catalog::ToolCatalog::get_developer_disk_image_sha256(major, minor);
        if pinned_sha256.is_none() && !self.env.skip_artifact_verification() {
            anyhow::bail!(
                "No pinned SHA-256 digest is registered for iOS {major}.{minor} DeveloperDiskImage. \
                 Refusing unverified download from third-party mirror. \
                 Pass `--skip-artifact-verification` to override or use a supported iOS version."
            );
        }
        let url = format!(
            "https://github.com/mspvirajpatel/Xcode_Developer_Disk_Images/releases/download/{major}.{minor}/{major}.{minor}.zip"
        );
        self.tool_manager.ensure_dynamic_zip(
            &format!("DeveloperDiskImage-{major}.{minor}"),
            &url,
            target_dir,
            pinned_sha256,
        )
    }

    pub fn fetch_linux_sysroot(&self) -> Result<()> {
        let host_platform = TargetPlatform::detect_host().unwrap_or(TargetPlatform::Linux);
        let host_arch = TargetArch::detect_host().unwrap_or(TargetArch::X64);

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
            if let Some(installed) = self.tool_manager.find_installed(&artifact) {
                if self.is_sdk_satisfied(&installed) {
                    continue;
                }
            }
            self.tool_manager.ensure_tool(&artifact)?;
        }
        Ok(())
    }

    pub fn fetch_linux_musl_sysroot(&self, arch: TargetArch) -> Result<std::path::PathBuf> {
        let arch_name = match arch {
            TargetArch::X64 => "Linux.musl-sysroot-x86_64",
            TargetArch::Arm64 => "Linux.musl-sysroot-aarch64",
        };
        let artifact = catalog::ToolCatalog::get_sysroot(arch_name)
            .with_context(|| format!("{arch_name} missing from ToolCatalog"))?;
        if let Some(installed) = self.tool_manager.find_installed(&artifact) {
            if self.is_sdk_satisfied(&installed) {
                return Ok(installed);
            }
        }
        self.tool_manager.ensure_tool(&artifact)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SessionExecutionContext;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    fn spawn_single_http_response(status_line: &'static str, body: &'static [u8]) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut req_buf = [0u8; 1024];
                let _ = stream.read(&mut req_buf);
                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.write_all(body);
                let _ = stream.flush();
            }
        });
        format!("http://{addr}/platform.zip")
    }

    #[test]
    fn test_fetch_android_jar_does_not_fallback_on_checksum_mismatch() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let client = crate::core::services::BuildServices::shared_http_client()?;

        // 1. Checksum mismatch from VerifiableDownload must NOT trigger dynamic XML fallback.
        let bad_url = spawn_single_http_response("200 OK", b"tampered-android-platform-bytes");
        let dest = dir.path().join("platform.zip");
        let expected_sha256 = "0".repeat(64);
        let mismatch_err = VerifiableDownload::new_quiet(&bad_url, Some(&expected_sha256))
            .download(&client, &dest)
            .expect_err("tampered payload must fail checksum verification")
            .context("pinned catalog download failed");
        assert!(
            !SdkToolchainFetcher::should_fallback_to_dynamic_android_platform(&mismatch_err),
            "checksum mismatch must never fall back to unpinned dynamic XML: {mismatch_err:#}"
        );

        // 2. HTTP 500 must NOT trigger dynamic XML fallback.
        let err_500_url = spawn_single_http_response("500 Internal Server Error", b"server error");
        let err_500 = VerifiableDownload::new_quiet(&err_500_url, Some(&expected_sha256))
            .download(&client, &dest)
            .expect_err("500 must fail");
        assert!(
            !SdkToolchainFetcher::should_fallback_to_dynamic_android_platform(&err_500),
            "HTTP 500 must not fall back to unpinned dynamic XML"
        );

        // 3. HTTP 404 (retired pinned revision URL) IS permitted to fall back to dynamic XML.
        let err_404_url = spawn_single_http_response("404 Not Found", b"not found");
        let err_404 = VerifiableDownload::new_quiet(&err_404_url, Some(&expected_sha256))
            .download(&client, &dest)
            .expect_err("404 must fail")
            .context("pinned catalog download failed");
        assert!(
            SdkToolchainFetcher::should_fallback_to_dynamic_android_platform(&err_404),
            "HTTP 404 should permit fallback to Google repository manifest: {err_404:#}"
        );

        Ok(())
    }

    fn make_offline_test_env(
        root: &Path,
        extra_manifest: &str,
        skip_verification: bool,
    ) -> Result<SessionExecutionContext> {
        use crate::core::args::{
            BuildMode, CargoPipelineArguments, PlatformTargetArguments, ProjectBuildArguments,
        };

        std::fs::create_dir_all(root.join("src"))?;
        std::fs::write(
            root.join("Cargo.toml"),
            r#"[package]
name = "sdk-fetch-test"
version = "0.1.0"
edition = "2021"
"#,
        )?;
        std::fs::write(root.join("src/main.rs"), "fn main() {}\n")?;
        if !extra_manifest.is_empty() {
            std::fs::write(root.join("manifest.toml"), extra_manifest)?;
        }
        let args = ProjectBuildArguments {
            cargo: CargoPipelineArguments {
                project: Some(root.to_path_buf()),
                offline: true,
                skip_artifact_verification: skip_verification,
                cache_dir: Some(root.join(".cache")),
                ..Default::default()
            },
            build_target: PlatformTargetArguments::default(),
            verbose: false,
        };
        SessionExecutionContext::new_with_mode(args, BuildMode::Build)
    }

    #[test]
    fn test_fetch_ios_sdk_offline_uses_preseeded_download_archive() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let env = make_offline_test_env(tmp.path(), "", true)?.with_host_sdk_discovery_disabled();
        let fetcher = SdkToolchainFetcher::new(&env)?;

        // Pre-seed `cache/download/iPhoneOS16.5.sdk.tar.xz` with a minimal valid tar.xz archive.
        let artifact = catalog::ToolCatalog::get_sysroot("iPhoneOS.sdk")
            .context("iPhoneOS.sdk missing from catalog")?;
        let filename = artifact
            .url
            .split('/')
            .next_back()
            .unwrap_or("iPhoneOS16.5.sdk.tar.xz");
        let download_dir = env.cache_directory().join("download");
        std::fs::create_dir_all(&download_dir)?;
        let archive_path = download_dir.join(filename);

        let mut tar_bytes = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_bytes);
            let payload = br#"{"Version":"16.5"}"#;
            let mut header = tar::Header::new_gnu();
            header.set_size(payload.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(
                &mut header,
                "iPhoneOS16.5.sdk/SDKSettings.json",
                &payload[..],
            )?;
            builder.finish()?;
        }
        let mut xz_encoder = xz2::write::XzEncoder::new(Vec::new(), 1);
        xz_encoder.write_all(&tar_bytes)?;
        let xz_bytes = xz_encoder.finish()?;
        std::fs::write(&archive_path, &xz_bytes)?;

        // Must extract offline from the pre-seeded archive without bailing early.
        fetcher.fetch_ios_sdk()?;
        let extracted_sdk = env.resolve_ios_sdk();
        assert!(
            extracted_sdk.join(".complete").is_file(),
            "expected .complete in extracted iOS SDK at `{}`",
            extracted_sdk.display()
        );
        assert!(extracted_sdk.join("SDKSettings.json").is_file());
        Ok(())
    }

    #[test]
    fn test_fetch_android_jar_accepts_external_sdk_without_complete_marker() -> Result<()> {
        let tmp = tempfile::tempdir()?;

        // 1. External Android SDK outside `cache_directory()` has `android.jar` but NO `.complete`.
        let external_sdk = tmp.path().join("external-android-sdk");
        let external_platform = external_sdk.join("platforms").join("android-35");
        std::fs::create_dir_all(&external_platform)?;
        std::fs::write(external_platform.join("android.jar"), b"PK\x05\x06external")?;

        let manifest = format!(
            "[android]\ncompile_sdk = 35\nsdk = \"{}\"\n",
            crorust_common::sanitize_path(&external_sdk)
        );
        let env = make_offline_test_env(tmp.path(), &manifest, false)?;
        let fetcher = SdkToolchainFetcher::new(&env)?;

        assert!(
            fetcher.is_sdk_satisfied(&external_platform),
            "external SDK outside cache must be satisfied without .complete"
        );
        fetcher.fetch_android_jar()?;

        // 2. Cache-managed directory WITHOUT `.complete` must NOT be considered satisfied.
        let incomplete_cache_dir = env
            .cache_directory()
            .join("sysroots")
            .join("android-sdk")
            .join("platforms")
            .join("android-35");
        std::fs::create_dir_all(&incomplete_cache_dir)?;
        std::fs::write(incomplete_cache_dir.join("android.jar"), b"partial")?;
        assert!(
            !fetcher.is_sdk_satisfied(&incomplete_cache_dir),
            "cache-managed SDK without .complete must not be satisfied"
        );
        std::fs::write(incomplete_cache_dir.join(".complete"), b"ok\n")?;
        assert!(
            fetcher.is_sdk_satisfied(&incomplete_cache_dir),
            "cache-managed SDK with .complete must be satisfied"
        );

        Ok(())
    }

    #[test]
    fn test_resolve_ios_sdk_prefers_complete_cache_and_override_over_host_xcode() -> Result<()> {
        let tmp = tempfile::tempdir()?;

        // 1. Custom `[toolchain.apple.ios_sdk]` override must resolve into cache_directory,
        //    never silently falling back to host Xcode.
        let override_manifest = r#"
[toolchain.apple.ios_sdk]
url = "https://mirror.example.invalid/iPhoneOS16.5.sdk.tar.xz"
"#;
        let env_override = make_offline_test_env(tmp.path(), override_manifest, true)?;
        let resolved_override = env_override.resolve_ios_sdk();
        assert!(
            resolved_override.starts_with(env_override.cache_directory()),
            "custom ios_sdk override must resolve inside cache_directory, got `{}`",
            resolved_override.display()
        );

        // 2. A complete cached SDK (`.complete` marker) must win over host Xcode discovery.
        let tmp_cached = tempfile::tempdir()?;
        let env_cached = make_offline_test_env(tmp_cached.path(), "", true)?;
        let cached_sdk = env_cached
            .cache_directory()
            .join("sysroots")
            .join("iPhoneOS.sdk")
            .join("16.5");
        std::fs::create_dir_all(&cached_sdk)?;
        std::fs::write(cached_sdk.join(".complete"), b"ok\n")?;
        std::fs::write(cached_sdk.join("SDKSettings.json"), b"{}")?;

        assert_eq!(
            env_cached.resolve_ios_sdk(),
            dunce::simplified(&cached_sdk).to_path_buf(),
            "complete cached iOS SDK must take precedence over host Xcode discovery"
        );
        Ok(())
    }

    #[test]
    fn is_sdk_satisfied_recognizes_ndk_root_complete_five_levels_above_sysroot() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let env = make_offline_test_env(tmp.path(), "", false)?.with_host_sdk_discovery_disabled();
        let fetcher = SdkToolchainFetcher::new(&env)?;

        let ndk_root = env
            .cache_directory()
            .join("tools")
            .join(env.cargo_session().host_triple())
            .join("ndk")
            .join("27.2.12479018");
        let sysroot = ndk_root
            .join("toolchains")
            .join("llvm")
            .join("prebuilt")
            .join("linux-x86_64")
            .join("sysroot");
        std::fs::create_dir_all(sysroot.join("usr").join("lib"))?;

        assert!(
            !fetcher.is_sdk_satisfied(&sysroot),
            "missing root .complete must not satisfy"
        );
        std::fs::write(ndk_root.join(".complete"), b"ok\n")?;
        assert!(
            fetcher.is_sdk_satisfied(&sysroot),
            "NDK root .complete 5 levels above sysroot must satisfy is_sdk_satisfied"
        );
        Ok(())
    }

    #[test]
    fn fetch_android_ndk_rejects_mismatched_ndk_version_without_override() -> Result<()> {
        let _guard = crate::core::env::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let tmp = tempfile::tempdir()?;
        let env = make_offline_test_env(
            tmp.path(),
            "[android]\nndk_version = \"25.1.8937393\"\n",
            false,
        )?
        .with_host_sdk_discovery_disabled();
        let fetcher = SdkToolchainFetcher::new(&env)?;
        let err = fetcher
            .fetch_android_ndk()
            .expect_err("mismatched ndk_version must bail instead of downloading catalog NDK");
        assert!(
            err.to_string().contains("25.1.8937393")
                && err.to_string().contains("[toolchain.android.ndk]"),
            "unexpected error: {err:#}"
        );
        Ok(())
    }

    #[test]
    fn test_sec01_fetch_custom_archive_fails_closed_even_when_download_exists() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let env = make_offline_test_env(tmp.path(), "", false)?.with_host_sdk_discovery_disabled();
        let fetcher = SdkToolchainFetcher::new(&env)?;

        // Pre-seed an arbitrary unverified file at `<cache>/download/foo.zip`.
        let download_dir = env.cache_directory().join("download");
        std::fs::create_dir_all(&download_dir)?;
        std::fs::write(download_dir.join("foo.zip"), b"attacker-controlled-bytes")?;

        let dest = env.cache_directory().join("sysroots").join("custom-test");
        let cfg = crate::config::CustomPlatformArtifactConfig {
            url: "https://example.invalid/foo.zip".to_string(),
            sha256: None,
        };
        let err = fetcher
            .fetch_custom_archive("custom-test", &dest, "foo.zip", "custom-test", &cfg)
            .expect_err("unpinned custom archive must fail closed even if archive already exists");
        assert!(
            err.to_string().contains("without a pinned SHA-256"),
            "unexpected error: {err:#}"
        );
        Ok(())
    }
}
