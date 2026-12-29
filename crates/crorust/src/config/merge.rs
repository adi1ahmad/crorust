use super::{
    AndroidActivityConfig, AndroidDebugIdentityConfig, AndroidGameActivityConfig,
    AndroidPlatformConfig, AndroidSigningConfig, GradleConfig, IosPlatformConfig,
    LinuxPlatformConfig, MacosEntitlementsConfig, MacosPlatformConfig, ManifestConfig,
    ToolchainAndroidConfig,
    ToolchainAppleConfig, ToolchainConfig, ToolchainWindowsConfig, WebPlatformConfig,
    WebviewConfig, WindowsPlatformConfig,
};

impl ManifestConfig {
    /// Overlays `incoming` configuration values on top of `self`.
    ///
    /// Uses exhaustive struct destructuring across `ManifestConfig` and every nested
    /// platform config so adding a field without defining its merge behavior fails to compile.
    ///
    /// Merge semantics:
    /// - Scalar and `Option<T>` fields: `Some` in `incoming` replaces `self`.
    /// - Maps (`platform`, `debug.{reverse,forward}`, `custom_keys`): key-wise insert/override.
    /// - Additive lists (`android.{repositories,dependencies,assets}`,
    ///   `android.manifest.{permission,uses_permission,uses_feature,queries}`):
    ///   append-and-deduplicate, preserving order.
    /// - Keyed Android application components (`uses_library`, `activities`, `providers`,
    ///   `services`, `receivers`, `meta_data`): overlay-by-name (matching `name` replaces
    ///   in place; new or unnamed entries append).
    pub fn merge(&mut self, incoming: ManifestConfig) {
        let Self {
            package,
            name,
            bin,
            version,
            version_code,
            icon,
            toolchain,
            android,
            ios,
            macos,
            linux,
            windows,
            web,
            webview,
        } = incoming;

        if package.is_some() {
            self.package = package;
        }
        if name.is_some() {
            self.name = name;
        }
        if bin.is_some() {
            self.bin = bin;
        }
        if version.is_some() {
            self.version = version;
        }
        if version_code.is_some() {
            self.version_code = version_code;
        }
        if icon.is_some() {
            self.icon = icon;
        }

        merge_toolchain(&mut self.toolchain, toolchain);
        merge_android(&mut self.android, android);
        merge_ios(&mut self.ios, ios);
        merge_macos(&mut self.macos, macos);
        merge_linux(&mut self.linux, linux);
        merge_windows(&mut self.windows, windows);
        merge_web(&mut self.web, web);
        merge_webview(&mut self.webview, webview);
    }
}

fn merge_toolchain(dst: &mut ToolchainConfig, incoming: ToolchainConfig) {
    let ToolchainConfig {
        offline,
        mirror_url,
        allow_mirror_fallback,
        nix,
        cache_scope,
        cache_dir,
        android,
        windows,
        apple,
    } = incoming;

    if offline.is_some() {
        dst.offline = offline;
    }
    if mirror_url.is_some() {
        dst.mirror_url = mirror_url;
    }
    if allow_mirror_fallback.is_some() {
        dst.allow_mirror_fallback = allow_mirror_fallback;
    }
    if nix.is_some() {
        dst.nix = nix;
    }
    if cache_scope.is_some() {
        dst.cache_scope = cache_scope;
    }
    if cache_dir.is_some() {
        dst.cache_dir = cache_dir;
    }
    if let Some(incoming_android) = android {
        let target = dst.android.get_or_insert_with(Default::default);
        let ToolchainAndroidConfig { platform, ndk } = incoming_android;
        target.platform.extend(platform);
        if ndk.is_some() {
            target.ndk = ndk;
        }
    }
    if let Some(incoming_windows) = windows {
        let target = dst.windows.get_or_insert_with(Default::default);
        let ToolchainWindowsConfig { sdk } = incoming_windows;
        if sdk.is_some() {
            target.sdk = sdk;
        }
    }
    if let Some(incoming_apple) = apple {
        let target = dst.apple.get_or_insert_with(Default::default);
        let ToolchainAppleConfig {
            macos_sdk,
            ios_sdk,
            ios_simulator_sdk,
        } = incoming_apple;
        if macos_sdk.is_some() {
            target.macos_sdk = macos_sdk;
        }
        if ios_sdk.is_some() {
            target.ios_sdk = ios_sdk;
        }
        if ios_simulator_sdk.is_some() {
            target.ios_simulator_sdk = ios_simulator_sdk;
        }
    }
}

fn merge_android(dst: &mut AndroidPlatformConfig, incoming: AndroidPlatformConfig) {
    let AndroidPlatformConfig {
        min_sdk,
        target_sdk,
        compile_sdk,
        ndk_version,
        sdk,
        ndk,
        use_gradle,
        gradle,
        signing,
        agp_version,
        kotlin_version,
        jvm_target,
        repositories,
        dependencies,
        game_activity,
        activity,
        assets,
        debug,
        manifest,
    } = incoming;

    if min_sdk.is_some() {
        dst.min_sdk = min_sdk;
    }
    if target_sdk.is_some() {
        dst.target_sdk = target_sdk;
    }
    if compile_sdk.is_some() {
        dst.compile_sdk = compile_sdk;
    }
    if ndk_version.is_some() {
        dst.ndk_version = ndk_version;
    }
    if sdk.is_some() {
        dst.sdk = sdk;
    }
    if ndk.is_some() {
        dst.ndk = ndk;
    }
    if use_gradle.is_some() {
        dst.use_gradle = use_gradle;
    }
    if let Some(incoming_gradle) = gradle {
        let target = dst.gradle.get_or_insert_with(Default::default);
        let GradleConfig {
            enabled,
            version,
            distribution_url,
            distribution_sha256,
            jvm_args,
        } = incoming_gradle;
        if enabled.is_some() {
            target.enabled = enabled;
        }
        if version.is_some() {
            target.version = version;
        }
        if distribution_url.is_some() {
            target.distribution_url = distribution_url;
        }
        if distribution_sha256.is_some() {
            target.distribution_sha256 = distribution_sha256;
        }
        if jvm_args.is_some() {
            target.jvm_args = jvm_args;
        }
    }
    if let Some(incoming_signing) = signing {
        let target = dst.signing.get_or_insert_with(Default::default);
        let AndroidSigningConfig {
            lineage_path,
            legacy_v2_key_path,
            signing_scheme,
            rsa_pss,
            rotation_min_sdk,
        } = incoming_signing;
        if lineage_path.is_some() {
            target.lineage_path = lineage_path;
        }
        if legacy_v2_key_path.is_some() {
            target.legacy_v2_key_path = legacy_v2_key_path;
        }
        if signing_scheme.is_some() {
            target.signing_scheme = signing_scheme;
        }
        if rsa_pss.is_some() {
            target.rsa_pss = rsa_pss;
        }
        if rotation_min_sdk.is_some() {
            target.rotation_min_sdk = rotation_min_sdk;
        }
    }
    if agp_version.is_some() {
        dst.agp_version = agp_version;
    }
    if kotlin_version.is_some() {
        dst.kotlin_version = kotlin_version;
    }
    if jvm_target.is_some() {
        dst.jvm_target = jvm_target;
    }
    for repo in repositories {
        if !dst.repositories.contains(&repo) {
            dst.repositories.push(repo);
        }
    }
    for dep in dependencies {
        if !dst.dependencies.contains(&dep) {
            dst.dependencies.push(dep);
        }
    }
    merge_game_activity(&mut dst.game_activity, game_activity);
    if let Some(incoming_activity) = activity {
        let target = dst.activity.get_or_insert_with(Default::default);
        let AndroidActivityConfig {
            activity_type,
            version,
            name,
        } = incoming_activity;
        if activity_type.is_some() {
            target.activity_type = activity_type;
        }
        if version.is_some() {
            target.version = version;
        }
        if name.is_some() {
            target.name = name;
        }
    }
    for asset in assets {
        if !dst.assets.contains(&asset) {
            dst.assets.push(asset);
        }
    }

    dst.manifest.merge(manifest);

    let AndroidDebugIdentityConfig { reverse, forward } = debug;
    dst.debug.reverse.extend(reverse);
    dst.debug.forward.extend(forward);
}

fn merge_game_activity(
    dst: &mut Option<AndroidGameActivityConfig>,
    incoming: Option<AndroidGameActivityConfig>,
) {
    let Some(incoming) = incoming else {
        return;
    };
    let existing_version = dst
        .as_ref()
        .and_then(|g| g.explicit_version().map(str::to_owned));
    *dst = Some(match incoming {
        AndroidGameActivityConfig::Boolean(true) => match existing_version {
            Some(version) => AndroidGameActivityConfig::Detailed {
                enabled: true,
                version: Some(version),
            },
            None => AndroidGameActivityConfig::Boolean(true),
        },
        AndroidGameActivityConfig::Boolean(false) => AndroidGameActivityConfig::Boolean(false),
        AndroidGameActivityConfig::Version(v) => AndroidGameActivityConfig::Version(v),
        AndroidGameActivityConfig::Detailed { enabled, version } => {
            AndroidGameActivityConfig::Detailed {
                enabled,
                version: version.or(existing_version),
            }
        }
    });
}

fn merge_ios(dst: &mut IosPlatformConfig, incoming: IosPlatformConfig) {
    let IosPlatformConfig {
        sdk,
        sdk_version,
        minimum_os_version,
        bundle_identifier,
        simulator,
        assets_car,
        info,
        entitlements,
    } = incoming;

    if sdk.is_some() {
        dst.sdk = sdk;
    }
    if sdk_version.is_some() {
        dst.sdk_version = sdk_version;
    }
    if minimum_os_version.is_some() {
        dst.minimum_os_version = minimum_os_version;
    }
    if bundle_identifier.is_some() {
        dst.bundle_identifier = bundle_identifier;
    }
    if simulator.is_some() {
        dst.simulator = simulator;
    }
    if assets_car.is_some() {
        dst.assets_car = assets_car;
    }
    dst.info.merge(info);
    match (&mut dst.entitlements, entitlements) {
        (Some(existing), Some(inc)) => merge_macos_entitlements(existing, inc),
        (None, Some(inc)) => dst.entitlements = Some(inc),
        (_, None) => {}
    }
}

fn merge_macos_entitlements(
    dst: &mut MacosEntitlementsConfig,
    incoming: MacosEntitlementsConfig,
) {
    let MacosEntitlementsConfig {
        app_sandbox,
        network_client,
        network_server,
        allow_jit,
        allow_unsigned_executable_memory,
        disable_library_validation,
        files_user_selected_read_only,
        files_user_selected_read_write,
        custom,
    } = incoming;

    if app_sandbox.is_some() {
        dst.app_sandbox = app_sandbox;
    }
    if network_client.is_some() {
        dst.network_client = network_client;
    }
    if network_server.is_some() {
        dst.network_server = network_server;
    }
    if allow_jit.is_some() {
        dst.allow_jit = allow_jit;
    }
    if allow_unsigned_executable_memory.is_some() {
        dst.allow_unsigned_executable_memory = allow_unsigned_executable_memory;
    }
    if disable_library_validation.is_some() {
        dst.disable_library_validation = disable_library_validation;
    }
    if files_user_selected_read_only.is_some() {
        dst.files_user_selected_read_only = files_user_selected_read_only;
    }
    if files_user_selected_read_write.is_some() {
        dst.files_user_selected_read_write = files_user_selected_read_write;
    }
    dst.custom.extend(custom);
}

fn merge_macos(dst: &mut MacosPlatformConfig, incoming: MacosPlatformConfig) {
    let MacosPlatformConfig {
        sdk,
        sdk_version,
        minimum_system_version,
        bundle_identifier,
        info,
        entitlements,
    } = incoming;

    if sdk.is_some() {
        dst.sdk = sdk;
    }
    if sdk_version.is_some() {
        dst.sdk_version = sdk_version;
    }
    if minimum_system_version.is_some() {
        dst.minimum_system_version = minimum_system_version;
    }
    if bundle_identifier.is_some() {
        dst.bundle_identifier = bundle_identifier;
    }
    dst.info.merge(info);
    match (&mut dst.entitlements, entitlements) {
        (Some(existing), Some(inc)) => merge_macos_entitlements(existing, inc),
        (None, Some(inc)) => dst.entitlements = Some(inc),
        (_, None) => {}
    }
}

fn merge_linux(dst: &mut LinuxPlatformConfig, incoming: LinuxPlatformConfig) {
    let LinuxPlatformConfig {
        libc,
        squashfs_backend,
        compression,
    } = incoming;

    if libc.is_some() {
        dst.libc = libc;
    }
    if squashfs_backend.is_some() {
        dst.squashfs_backend = squashfs_backend;
    }
    if compression.is_some() {
        dst.compression = compression;
    }
}

fn merge_windows(dst: &mut WindowsPlatformConfig, incoming: WindowsPlatformConfig) {
    let WindowsPlatformConfig {
        sdk_version,
        publisher,
        sdk,
        timestamp_url,
        manifest,
    } = incoming;

    if sdk_version.is_some() {
        dst.sdk_version = sdk_version;
    }
    if publisher.is_some() {
        dst.publisher = publisher;
    }
    if sdk.is_some() {
        dst.sdk = sdk;
    }
    if timestamp_url.is_some() {
        dst.timestamp_url = timestamp_url;
    }
    dst.manifest.merge(manifest);
}

fn merge_web(dst: &mut WebPlatformConfig, incoming: WebPlatformConfig) {
    let WebPlatformConfig {
        port,
        open,
        dist,
        address,
        watch,
        watch_ignore,
    } = incoming;

    if port.is_some() {
        dst.port = port;
    }
    if open.is_some() {
        dst.open = open;
    }
    if dist.is_some() {
        dst.dist = dist;
    }
    if address.is_some() {
        dst.address = address;
    }
    if watch.is_some() {
        dst.watch = watch;
    }
    if watch_ignore.is_some() {
        dst.watch_ignore = watch_ignore;
    }
}

fn merge_webview(dst: &mut WebviewConfig, incoming: WebviewConfig) {
    let WebviewConfig { local_networking } = incoming;

    if local_networking.is_some() {
        dst.local_networking = local_networking;
    }
}
