use super::ManifestConfig;

impl ManifestConfig {
    pub fn merge(&mut self, incoming: ManifestConfig) {
        if incoming.package.is_some() {
            self.package = incoming.package;
        }
        if incoming.name.is_some() {
            self.name = incoming.name;
        }
        if incoming.bin.is_some() {
            self.bin = incoming.bin;
        }
        if incoming.version.is_some() {
            self.version = incoming.version;
        }
        if incoming.version_code.is_some() {
            self.version_code = incoming.version_code;
        }
        if incoming.icon.is_some() {
            self.icon = incoming.icon;
        }

        if incoming.toolchain.offline.is_some() {
            self.toolchain.offline = incoming.toolchain.offline;
        }
        if incoming.toolchain.mirror_url.is_some() {
            self.toolchain.mirror_url = incoming.toolchain.mirror_url;
        }
        if incoming.toolchain.nix.is_some() {
            self.toolchain.nix = incoming.toolchain.nix;
        }
        if incoming.toolchain.cache_scope.is_some() {
            self.toolchain.cache_scope = incoming.toolchain.cache_scope;
        }
        if incoming.toolchain.cache_dir.is_some() {
            self.toolchain.cache_dir = incoming.toolchain.cache_dir;
        }
        if let Some(incoming_android) = incoming.toolchain.android {
            let android = self.toolchain.android.get_or_insert_with(Default::default);
            for (k, v) in incoming_android.platform {
                android.platform.insert(k, v);
            }
            if incoming_android.ndk.is_some() {
                android.ndk = incoming_android.ndk;
            }
        }
        if let Some(incoming_windows) = incoming.toolchain.windows {
            let windows = self.toolchain.windows.get_or_insert_with(Default::default);
            if incoming_windows.sdk.is_some() {
                windows.sdk = incoming_windows.sdk;
            }
        }
        if let Some(incoming_apple) = incoming.toolchain.apple {
            let apple = self.toolchain.apple.get_or_insert_with(Default::default);
            if incoming_apple.macos_sdk.is_some() {
                apple.macos_sdk = incoming_apple.macos_sdk;
            }
            if incoming_apple.ios_sdk.is_some() {
                apple.ios_sdk = incoming_apple.ios_sdk;
            }
            if incoming_apple.ios_simulator_sdk.is_some() {
                apple.ios_simulator_sdk = incoming_apple.ios_simulator_sdk;
            }
        }

        if incoming.android.min_sdk.is_some() {
            self.android.min_sdk = incoming.android.min_sdk;
        }
        if incoming.android.target_sdk.is_some() {
            self.android.target_sdk = incoming.android.target_sdk;
        }
        if incoming.android.compile_sdk.is_some() {
            self.android.compile_sdk = incoming.android.compile_sdk;
        }
        if incoming.android.ndk_version.is_some() {
            self.android.ndk_version = incoming.android.ndk_version;
        }
        if incoming.android.sdk.is_some() {
            self.android.sdk = incoming.android.sdk;
        }
        if incoming.android.ndk.is_some() {
            self.android.ndk = incoming.android.ndk;
        }
        if incoming.android.use_gradle.is_some() {
            self.android.use_gradle = incoming.android.use_gradle;
        }
        if let Some(incoming_gradle) = incoming.android.gradle {
            let gradle = self.android.gradle.get_or_insert_with(Default::default);
            if incoming_gradle.enabled.is_some() {
                gradle.enabled = incoming_gradle.enabled;
            }
            if incoming_gradle.version.is_some() {
                gradle.version = incoming_gradle.version;
            }
            if incoming_gradle.distribution_url.is_some() {
                gradle.distribution_url = incoming_gradle.distribution_url;
            }
            if incoming_gradle.jvm_args.is_some() {
                gradle.jvm_args = incoming_gradle.jvm_args;
            }
        }
        if incoming.android.agp_version.is_some() {
            self.android.agp_version = incoming.android.agp_version;
        }
        if incoming.android.kotlin_version.is_some() {
            self.android.kotlin_version = incoming.android.kotlin_version;
        }
        if incoming.android.jvm_target.is_some() {
            self.android.jvm_target = incoming.android.jvm_target;
        }
        if !incoming.android.repositories.is_empty() {
            self.android.repositories = incoming.android.repositories;
        }
        if !incoming.android.dependencies.is_empty() {
            self.android.dependencies = incoming.android.dependencies;
        }
        if incoming.android.game_activity.is_some() {
            self.android.game_activity = incoming.android.game_activity;
        }
        if incoming.android.activity.is_some() {
            self.android.activity = incoming.android.activity;
        }
        if !incoming.android.assets.is_empty() {
            self.android.assets = incoming.android.assets;
        }

        let incoming_m = incoming.android.manifest;
        let local_m = &mut self.android.manifest;
        if incoming_m.package.is_some() {
            local_m.package = incoming_m.package;
        }
        if incoming_m.version_code.is_some() {
            local_m.version_code = incoming_m.version_code;
        }
        if incoming_m.version_name.is_some() {
            local_m.version_name = incoming_m.version_name;
        }
        if incoming_m.compile_sdk_version.is_some() {
            local_m.compile_sdk_version = incoming_m.compile_sdk_version;
        }
        if incoming_m.compile_sdk_version_codename.is_some() {
            local_m.compile_sdk_version_codename = incoming_m.compile_sdk_version_codename;
        }
        if incoming_m.platform_build_version_code.is_some() {
            local_m.platform_build_version_code = incoming_m.platform_build_version_code;
        }
        if incoming_m.platform_build_version_name.is_some() {
            local_m.platform_build_version_name = incoming_m.platform_build_version_name;
        }
        if !incoming_m.ns_android.is_empty()
            && incoming_m.ns_android != "http://schemas.android.com/apk/res/android"
        {
            local_m.ns_android = incoming_m.ns_android;
        }
        if incoming_m.sdk.min_sdk_version.is_some() {
            local_m.sdk.min_sdk_version = incoming_m.sdk.min_sdk_version;
        }
        if incoming_m.sdk.target_sdk_version.is_some() {
            local_m.sdk.target_sdk_version = incoming_m.sdk.target_sdk_version;
        }
        if incoming_m.sdk.max_sdk_version.is_some() {
            local_m.sdk.max_sdk_version = incoming_m.sdk.max_sdk_version;
        }

        for perm in incoming_m.permission {
            if perm.name.is_none() || !local_m.permission.iter().any(|p| p.name == perm.name) {
                local_m.permission.push(perm);
            }
        }
        for perm in incoming_m.uses_permission {
            if !local_m.uses_permission.iter().any(|p| p.name == perm.name) {
                local_m.uses_permission.push(perm);
            }
        }
        for feat in incoming_m.uses_feature {
            if feat.name.is_none() || !local_m.uses_feature.iter().any(|f| f.name == feat.name) {
                local_m.uses_feature.push(feat);
            }
        }
        if incoming_m.application.debuggable.is_some() {
            local_m.application.debuggable = incoming_m.application.debuggable;
        }
        if incoming_m.application.theme.is_some() {
            local_m.application.theme = incoming_m.application.theme;
        }
        if incoming_m.application.has_code.is_some() {
            local_m.application.has_code = incoming_m.application.has_code;
        }
        if incoming_m.application.icon.is_some() {
            local_m.application.icon = incoming_m.application.icon;
        }
        if incoming_m.application.label.is_some() {
            local_m.application.label = incoming_m.application.label;
        }
        if incoming_m.application.app_component_factory.is_some() {
            local_m.application.app_component_factory =
                incoming_m.application.app_component_factory;
        }
        if incoming_m.application.extract_native_libs.is_some() {
            local_m.application.extract_native_libs = incoming_m.application.extract_native_libs;
        }
        if !incoming_m.application.activities.is_empty() {
            local_m.application.activities = incoming_m.application.activities;
        }
        if !incoming_m.application.providers.is_empty() {
            local_m.application.providers = incoming_m.application.providers;
        }
        if !incoming_m.application.meta_data.is_empty() {
            local_m.application.meta_data = incoming_m.application.meta_data;
        }

        for (k, v) in incoming.android.debug.reverse {
            self.android.debug.reverse.insert(k, v);
        }
        for (k, v) in incoming.android.debug.forward {
            self.android.debug.forward.insert(k, v);
        }

        if incoming.ios.simulator.is_some() {
            self.ios.simulator = incoming.ios.simulator;
        }
        if incoming.ios.sdk.is_some() {
            self.ios.sdk = incoming.ios.sdk;
        }
        if incoming.ios.sdk_version.is_some() {
            self.ios.sdk_version = incoming.ios.sdk_version;
        }
        if incoming.ios.minimum_os_version.is_some() {
            self.ios.minimum_os_version = incoming.ios.minimum_os_version;
        }
        if incoming.ios.bundle_identifier.is_some() {
            self.ios.bundle_identifier = incoming.ios.bundle_identifier;
        }
        if incoming.ios.assets_car.is_some() {
            self.ios.assets_car = incoming.ios.assets_car;
        }
        if incoming.ios.info.bundle_identifier.is_some() {
            self.ios.info.bundle_identifier = incoming.ios.info.bundle_identifier;
        }
        if incoming.ios.info.bundle_name.is_some() {
            self.ios.info.bundle_name = incoming.ios.info.bundle_name;
        }
        if incoming.ios.info.display_name.is_some() {
            self.ios.info.display_name = incoming.ios.info.display_name;
        }
        if incoming.ios.info.executable_name.is_some() {
            self.ios.info.executable_name = incoming.ios.info.executable_name;
        }
        if incoming.ios.info.package_type.is_some() {
            self.ios.info.package_type = incoming.ios.info.package_type;
        }
        if incoming.ios.info.short_version_string.is_some() {
            self.ios.info.short_version_string = incoming.ios.info.short_version_string;
        }
        if incoming.ios.info.bundle_version.is_some() {
            self.ios.info.bundle_version = incoming.ios.info.bundle_version;
        }
        if incoming.ios.info.icon_file.is_some() {
            self.ios.info.icon_file = incoming.ios.info.icon_file;
        }
        if !incoming.ios.info.icon_files.is_empty() {
            self.ios.info.icon_files = incoming.ios.info.icon_files;
        }
        if !incoming.ios.info.supported_platforms.is_empty() {
            self.ios.info.supported_platforms = incoming.ios.info.supported_platforms;
        }
        if incoming.ios.info.development_region.is_some() {
            self.ios.info.development_region = incoming.ios.info.development_region;
        }
        if incoming.ios.info.min_ios_version.is_some() {
            self.ios.info.min_ios_version = incoming.ios.info.min_ios_version;
        }
        if incoming.ios.info.requires_ios.is_some() {
            self.ios.info.requires_ios = incoming.ios.info.requires_ios;
        }
        for (k, v) in incoming.ios.info.custom_keys {
            self.ios.info.custom_keys.insert(k, v);
        }

        if incoming.macos.sdk.is_some() {
            self.macos.sdk = incoming.macos.sdk;
        }
        if incoming.macos.sdk_version.is_some() {
            self.macos.sdk_version = incoming.macos.sdk_version;
        }
        if incoming.macos.minimum_system_version.is_some() {
            self.macos.minimum_system_version = incoming.macos.minimum_system_version;
        }
        if incoming.macos.bundle_identifier.is_some() {
            self.macos.bundle_identifier = incoming.macos.bundle_identifier;
        }
        if incoming.macos.info.bundle_identifier.is_some() {
            self.macos.info.bundle_identifier = incoming.macos.info.bundle_identifier;
        }
        if incoming.macos.info.bundle_name.is_some() {
            self.macos.info.bundle_name = incoming.macos.info.bundle_name;
        }
        if incoming.macos.info.display_name.is_some() {
            self.macos.info.display_name = incoming.macos.info.display_name;
        }
        if incoming.macos.info.executable_name.is_some() {
            self.macos.info.executable_name = incoming.macos.info.executable_name;
        }
        if incoming.macos.info.package_type.is_some() {
            self.macos.info.package_type = incoming.macos.info.package_type;
        }
        if incoming.macos.info.short_version_string.is_some() {
            self.macos.info.short_version_string = incoming.macos.info.short_version_string;
        }
        if incoming.macos.info.bundle_version.is_some() {
            self.macos.info.bundle_version = incoming.macos.info.bundle_version;
        }
        if incoming.macos.info.icon_file.is_some() {
            self.macos.info.icon_file = incoming.macos.info.icon_file;
        }
        if !incoming.macos.info.icon_files.is_empty() {
            self.macos.info.icon_files = incoming.macos.info.icon_files;
        }
        if !incoming.macos.info.supported_platforms.is_empty() {
            self.macos.info.supported_platforms = incoming.macos.info.supported_platforms;
        }
        if incoming.macos.info.development_region.is_some() {
            self.macos.info.development_region = incoming.macos.info.development_region;
        }
        if incoming.macos.info.min_macos_version.is_some() {
            self.macos.info.min_macos_version = incoming.macos.info.min_macos_version;
        }
        if incoming.macos.info.high_resolution_capable.is_some() {
            self.macos.info.high_resolution_capable = incoming.macos.info.high_resolution_capable;
        }
        for (k, v) in incoming.macos.info.custom_keys {
            self.macos.info.custom_keys.insert(k, v);
        }

        if incoming.linux.libc.is_some() {
            self.linux.libc = incoming.linux.libc;
        }
        if incoming.linux.squashfs_backend.is_some() {
            self.linux.squashfs_backend = incoming.linux.squashfs_backend;
        }
        if incoming.linux.compression.is_some() {
            self.linux.compression = incoming.linux.compression;
        }

        if incoming.windows.sdk.is_some() {
            self.windows.sdk = incoming.windows.sdk;
        }
        if incoming.windows.sdk_version.is_some() {
            self.windows.sdk_version = incoming.windows.sdk_version;
        }
        if incoming.windows.publisher.is_some() {
            self.windows.publisher = incoming.windows.publisher;
        }
        if !incoming.windows.manifest.ns.is_empty()
            && incoming.windows.manifest.ns
                != "http://schemas.microsoft.com/appx/manifest/foundation/windows10"
        {
            self.windows.manifest.ns = incoming.windows.manifest.ns;
        }
        if !incoming.windows.manifest.ns_uap.is_empty()
            && incoming.windows.manifest.ns_uap
                != "http://schemas.microsoft.com/appx/manifest/uap/windows10"
        {
            self.windows.manifest.ns_uap = incoming.windows.manifest.ns_uap;
        }
        if !incoming.windows.manifest.ns_rescap.is_empty()
            && incoming.windows.manifest.ns_rescap
                != "http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities"
        {
            self.windows.manifest.ns_rescap = incoming.windows.manifest.ns_rescap;
        }
        if !incoming.windows.manifest.ignorable_namespaces.is_empty()
            && incoming.windows.manifest.ignorable_namespaces != "uap rescap"
        {
            self.windows.manifest.ignorable_namespaces =
                incoming.windows.manifest.ignorable_namespaces;
        }
        let dst_id = &mut self.windows.manifest.identity;
        let src_id = incoming.windows.manifest.identity;
        if src_id.name.is_some() {
            dst_id.name = src_id.name;
        }
        if src_id.version.is_some() {
            dst_id.version = src_id.version;
        }
        if src_id.publisher.is_some() {
            dst_id.publisher = src_id.publisher;
        }
        if src_id.processor_architecture.is_some() {
            dst_id.processor_architecture = src_id.processor_architecture;
        }
        let dst_props = &mut self.windows.manifest.properties;
        let src_props = incoming.windows.manifest.properties;
        if src_props.display_name.is_some() {
            dst_props.display_name = src_props.display_name;
        }
        if src_props.publisher_display_name.is_some() {
            dst_props.publisher_display_name = src_props.publisher_display_name;
        }
        if src_props.logo.is_some() {
            dst_props.logo = src_props.logo;
        }
        if src_props.description.is_some() {
            dst_props.description = src_props.description;
        }
        if !incoming.windows.manifest.resources.resource.is_empty() {
            self.windows.manifest.resources = incoming.windows.manifest.resources;
        }
        if !incoming
            .windows
            .manifest
            .dependencies
            .target_device_family
            .is_empty()
        {
            self.windows.manifest.dependencies = incoming.windows.manifest.dependencies;
        }
        if !incoming.windows.manifest.capabilities.is_empty() {
            self.windows.manifest.capabilities = incoming.windows.manifest.capabilities;
        }
        if !incoming
            .windows
            .manifest
            .applications
            .application
            .is_empty()
        {
            self.windows.manifest.applications = incoming.windows.manifest.applications;
        }

        if incoming.web.port.is_some() {
            self.web.port = incoming.web.port;
        }
        if incoming.web.open.is_some() {
            self.web.open = incoming.web.open;
        }
        if incoming.web.dist.is_some() {
            self.web.dist = incoming.web.dist;
        }
        if incoming.web.address.is_some() {
            self.web.address = incoming.web.address;
        }
        if incoming.web.watch.is_some() {
            self.web.watch = incoming.web.watch;
        }
        if incoming.web.watch_ignore.is_some() {
            self.web.watch_ignore = incoming.web.watch_ignore;
        }
    }
}
