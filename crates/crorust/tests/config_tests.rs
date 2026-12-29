use crorust::config::{
    CacheScope, LinuxLibcVariant, ManifestConfig, RepositoryEntry, SquashfsBackend,
    SquashfsCompression,
};
use std::path::{Path, PathBuf};
use tempfile::tempdir;

#[test]
fn test_parse_complete_valid_manifest_toml() {
    let toml_str = r#"
package = "com.example.modernapp"
name = "ModernApp"
version = "2.1.0"
version_code = 210
icon = "assets/icon.png"

[toolchain]
offline = true
mirror_url = "https://artifactory.corp.internal/dist"
nix = true

[android]
min_sdk = 26
target_sdk = 35
compile_sdk = 35
ndk_version = "26.3.11579264"
agp_version = "8.8.0"
kotlin_version = "2.1.10"
jvm_target = "21"
game_activity = false

dependencies = [
  "androidx.core:core-ktx:1.13.1"
]

[android.gradle]
version = "8.8"
jvm_args = "-Xmx6144m"

[[android.repositories]]
standard = "google"

[[android.repositories]]
standard = "mavenCentral"

[[android.repositories]]
maven = "https://nexus.corp.internal/repository/maven-public/"
username_env = "NEXUS_USER"
password_env = "NEXUS_PASS"

[macos]
sdk_version = "14.4"
minimum_system_version = "12.0"
bundle_identifier = "com.example.modernapp.mac"

[ios]
sdk_version = "17.4"
minimum_os_version = "16.0"
bundle_identifier = "com.example.modernapp.ios"
simulator = true

[linux]
libc = "musl"

[windows]
sdk_version = "10.0.22621.0"
publisher = "CN=Contoso"
"#;

    let config: ManifestConfig =
        toml::from_str(toml_str).expect("TOML manifest must parse successfully");

    assert_eq!(config.package_id(), Some("com.example.modernapp"));
    assert_eq!(config.app_name(), Some("ModernApp"));
    assert_eq!(config.app_version(), Some("2.1.0"));
    assert_eq!(config.app_version_code(), Some(210));
    assert_eq!(
        config.app_icon(crorust::TargetPlatform::Android),
        Some(Path::new("assets/icon.png"))
    );
    assert!(config.toolchain().offline());
    assert_eq!(
        config.toolchain().mirror_url.as_deref(),
        Some("https://artifactory.corp.internal/dist")
    );
    assert_eq!(config.toolchain().nix, Some(true));

    let android = config.android();
    assert_eq!(android.min_sdk, Some(26));
    assert_eq!(android.target_sdk, Some(35));
    assert_eq!(android.compile_sdk, Some(35));
    assert_eq!(android.ndk_version.as_deref(), Some("26.3.11579264"));
    let gradle = android.gradle.as_ref().expect("Gradle config present");
    assert_eq!(gradle.resolved_version(), "8.8");
    assert_eq!(gradle.resolved_jvm_args(), "-Xmx6144m");
    assert_eq!(android.agp_version(), "8.8.0");
    assert_eq!(android.kotlin_version(), "2.1.10");
    assert_eq!(android.jvm_target(), "21");
    assert_eq!(android.repositories.len(), 3);
    assert!(
        matches!(&android.repositories[0], RepositoryEntry::Standard { standard } if standard == "google")
    );
    assert!(
        matches!(&android.repositories[2], RepositoryEntry::Maven { maven, username_env, .. } if maven.contains("nexus") && username_env.as_deref() == Some("NEXUS_USER"))
    );
    assert!(!android.game_activity());

    assert_eq!(config.ios().simulator, Some(true));
    assert_eq!(config.ios().minimum_os_version(), "16.0");
    assert_eq!(config.macos().minimum_system_version(), "12.0");
    assert_eq!(config.linux().libc, Some(LinuxLibcVariant::Musl));
    assert_eq!(config.windows().sdk_version(), "10.0.22621.0");
}

#[test]
fn test_cargo_metadata_fallback_extraction() {
    let temp = tempdir().unwrap();
    let cargo_path = temp.path().join("Cargo.toml");
    let cargo_str = r#"
[package]
name = "embedded-config-app"
version = "0.1.0"
edition = "2021"

[package.metadata.crorust]
package = "com.example.embedded"
icon = "res/icon.png"

[package.metadata.crorust.android]
min_sdk = 26
target_sdk = 34

[package.metadata.crorust.toolchain]
offline = true
cache_scope = "global"
"#;
    std::fs::write(&cargo_path, cargo_str).unwrap();

    let config = ManifestConfig::parse_project(temp.path(), &cargo_path).unwrap();
    assert_eq!(config.package_id(), Some("com.example.embedded"));
    assert_eq!(config.android().min_sdk, Some(26));
    assert_eq!(config.android().target_sdk, Some(34));
    assert!(config.toolchain().offline());
}

#[test]
fn test_deny_unknown_fields_rejects_typos_in_toml() {
    let toml_typo_top = r#"
package = "com.example.app"
invalid_top_key = true
"#;
    let err = toml::from_str::<ManifestConfig>(toml_typo_top).unwrap_err();
    assert!(
        err.to_string().contains("unknown field `invalid_top_key`"),
        "Expected unknown field rejection, got: {err}"
    );

    let toml_typo_android = r#"
[android]
agp_vesrion = "8.7.3"
"#;
    let err = toml::from_str::<ManifestConfig>(toml_typo_android).unwrap_err();
    assert!(
        err.to_string().contains("unknown field `agp_vesrion`"),
        "Expected unknown field rejection in android block, got: {err}"
    );

    let toml_typo_toolchain = r#"
[toolchain]
offlin = true
"#;
    let err = toml::from_str::<ManifestConfig>(toml_typo_toolchain).unwrap_err();
    assert!(
        err.to_string().contains("unknown field `offlin`"),
        "Expected unknown field rejection in toolchain block, got: {err}"
    );

    // Nested platform manifest and game_activity strict schema checks
    for (label, snippet) in [
        (
            "android.game_activity",
            "[android.game_activity]\nenabled = true\nversin = \"4.4.2\"\n",
        ),
        (
            "android.manifest.application",
            "[android.manifest.application]\nlable = \"App\"\n",
        ),
        (
            "android.manifest.application.activities",
            "[[android.manifest.application.activities]]\nexportd = true\n",
        ),
        (
            "windows.manifest.identity",
            "[windows.manifest.identity]\npublsher = \"CN=Acme\"\n",
        ),
        (
            "windows.manifest.properties",
            "[windows.manifest.properties]\ndisplay_nam = \"App\"\n",
        ),
    ] {
        assert!(
            toml::from_str::<ManifestConfig>(snippet).is_err(),
            "Expected deny_unknown_fields rejection in {label}"
        );
    }
}

#[test]
fn test_default_values_populated_when_omitted() {
    let toml_str = r#"
package = "com.example.defaults"

[android]
min_sdk = 21
"#;
    let config: ManifestConfig = toml::from_str(toml_str).unwrap();
    let android = config.android();

    assert_eq!(android.agp_version(), "8.7.3");
    assert_eq!(android.kotlin_version(), "2.1.0");
    assert_eq!(android.jvm_target(), "17");
    assert_eq!(config.macos().minimum_system_version(), "11.0");
    assert_eq!(config.ios().minimum_os_version(), "15.0");
    assert_eq!(config.windows().sdk_version(), "10.0.22621.0");
    assert!(!config.toolchain().offline());
    assert_eq!(config.toolchain().mirror_url, None);
    assert!(!config.toolchain().allow_mirror_fallback());
}

#[test]
fn test_linux_libc_enum_validation() {
    let toml_valid_gnu = "[linux]\nlibc = \"gnu\"\n";
    let cfg: ManifestConfig = toml::from_str(toml_valid_gnu).unwrap();
    assert_eq!(cfg.linux().libc, Some(LinuxLibcVariant::Gnu));

    let toml_valid_musl = "[linux]\nlibc = \"musl\"\n";
    let cfg: ManifestConfig = toml::from_str(toml_valid_musl).unwrap();
    assert_eq!(cfg.linux().libc, Some(LinuxLibcVariant::Musl));

    let toml_invalid = "[linux]\nlibc = \"glibc_custom\"\n";
    let err = toml::from_str::<ManifestConfig>(toml_invalid).unwrap_err();
    assert!(err.to_string().contains("unknown variant `glibc_custom`"));
}

#[test]
fn test_template_manifest_parses_successfully() {
    // 1. Canonical Invariant 5 starter template manifest (`templates/minimal/manifest.toml`)
    let minimal_manifest_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../templates/minimal/manifest.toml");
    assert!(
        minimal_manifest_path.exists(),
        "Canonical minimal template manifest must exist at '{}'.",
        minimal_manifest_path.display()
    );
    let minimal_config = ManifestConfig::parse_file(&minimal_manifest_path)
        .expect("templates/minimal/manifest.toml must parse cleanly against ManifestConfig schema");
    assert_eq!(minimal_config.package_id(), Some("crorust-minimal"));
    assert_eq!(minimal_config.app_name(), Some("crorust_minimal"));
    assert_eq!(minimal_config.bin(), Some("crorust-minimal-app"));
    assert_eq!(minimal_config.app_version(), Some("0.1.0"));
    assert_eq!(minimal_config.app_version_code(), Some(1));
    assert_eq!(minimal_config.toolchain().cache_scope(), CacheScope::Global);
    assert!(!minimal_config.toolchain().offline());
    assert_eq!(minimal_config.android().target_sdk, Some(34));
    assert_eq!(minimal_config.android().compile_sdk, Some(35));
    assert!(!minimal_config.android().use_gradle());
    assert!(minimal_config.android().game_activity());
    assert_eq!(minimal_config.linux().libc, Some(LinuxLibcVariant::Gnu));
    assert_eq!(
        minimal_config.macos().bundle_identifier.as_deref(),
        Some("com.example.minimal")
    );
    assert_eq!(
        minimal_config.ios().bundle_identifier.as_deref(),
        Some("com.example.minimal")
    );
    assert_eq!(
        minimal_config.windows().publisher.as_deref(),
        Some("CN=Example")
    );
    assert_eq!(minimal_config.web().port, Some(8080));
    assert_eq!(minimal_config.web().open, Some(false));
    assert_eq!(
        minimal_config.web().dist.as_deref(),
        Some(Path::new(".cache/web-static/dist"))
    );
    assert_eq!(minimal_config.web().address.as_deref(), Some("127.0.0.1"));

    // Verify canonical minimal manifest documents Phase 2/3 fields without duplicate Windows app blocks
    let minimal_raw = std::fs::read_to_string(&minimal_manifest_path).unwrap();
    for required_doc in [
        "[android.signing]",
        "signing_scheme =",
        "lineage_path =",
        "legacy_v2_key_path =",
        "rsa_pss =",
        "rotation_min_sdk =",
        "[[android.manifest.queries]]",
        "[[android.manifest.application.services]]",
        "[[android.manifest.application.receivers]]",
        "timestamp_url =",
    ] {
        assert!(
            minimal_raw.contains(required_doc),
            "templates/minimal/manifest.toml must document `{required_doc}`"
        );
    }
    assert_eq!(
        minimal_raw
            .matches("[[windows.manifest.applications.application]]")
            .count(),
        1,
        "templates/minimal/manifest.toml must not contain duplicate [[windows.manifest.applications.application]] blocks"
    );

    // Ensure the committed crates.io fallback archive stays in sync whenever templates/minimal/ changes
    let committed_archive_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("assets/template.tar.zst");
    let committed_archive = std::fs::read(&committed_archive_path).unwrap_or_else(|e| {
        panic!(
            "Failed to read committed template archive '{}': {e}",
            committed_archive_path.display()
        )
    });
    assert_eq!(
        committed_archive.as_slice(),
        crorust::commands::template::scaffold::embedded_minimal_template_archive(),
        "crates/crorust/assets/template.tar.zst is out of sync with templates/minimal/.\n\
         Run: CRORUST_REFRESH_TEMPLATE_ARCHIVE=1 cargo build -p crorust --lib"
    );

    // 2. Dogfood showcase manifest (`templates/crorust.ruxt/manifest.toml`)
    let showcase_manifest_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../templates/crorust.ruxt/manifest.toml");
    assert!(
        showcase_manifest_path.exists(),
        "Showcase template manifest must exist at '{}'.",
        showcase_manifest_path.display()
    );
    let config = ManifestConfig::parse_file(&showcase_manifest_path).expect(
        "templates/crorust.ruxt/manifest.toml must parse cleanly against ManifestConfig schema",
    );
    assert_eq!(config.package_id(), Some("ruxt"));
    assert_eq!(config.app_name(), Some("ruxt"));
    assert_eq!(config.bin(), Some("ruxt-app"));
    assert_eq!(config.app_version(), Some("0.1.0"));
    assert_eq!(config.app_version_code(), Some(1));
    assert_eq!(config.toolchain().cache_scope(), CacheScope::Global);
    assert!(!config.toolchain().offline());
    assert_eq!(config.android().target_sdk, Some(34));
    assert_eq!(config.android().compile_sdk, Some(35));
    assert!(!config.android().use_gradle());
    assert!(config.android().game_activity());
    assert_eq!(config.linux().libc, Some(LinuxLibcVariant::Gnu));
    assert_eq!(
        config.macos().bundle_identifier.as_deref(),
        Some("crorust.ruxt")
    );
    assert_eq!(
        config.ios().bundle_identifier.as_deref(),
        Some("crorust.ruxt")
    );
    assert_eq!(config.windows().publisher.as_deref(), Some("CN=crorust"));
    assert_eq!(config.web().port, Some(8080));
    assert_eq!(config.web().open, Some(false));
    assert_eq!(
        config.web().dist.as_deref(),
        Some(Path::new(".cache/web-static/dist"))
    );
    assert_eq!(config.web().address.as_deref(), Some("127.0.0.1"));
}

#[test]
fn test_exhaustive_manifest_with_all_options_enabled() {
    let toml_str = r##"
package = "exhaustive-app"
name = "exhaustive_app"
bin = "exhaustive-bin"
version = "1.2.3"
version_code = 42
icon = "assets/icon_512.png"

[toolchain]
cache_scope = "global"
offline = true
mirror_url = "https://mirror.internal.net"
nix = false
cache_dir = "/custom/cache"

[toolchain.android.platform.35]
url = "https://dl.google.com/android/repository/platform-35_r02.zip"
sha256 = "0988cacad01b38a18a47bac14a0695f246bc76c1b06c0eeb8eb0dc825ab0c8e0"

[android]
min_sdk = 21
target_sdk = 34
compile_sdk = 35
use_gradle = true
agp_version = "8.7.3"
kotlin_version = "2.1.0"
jvm_target = "17"
sdk = "/opt/android-sdk"
ndk = "/opt/android-ndk"
ndk_version = "27.2.12479018"
game_activity = true

repositories = [
    { standard = "google" },
    { standard = "mavenCentral" },
    { maven = "https://maven.pkg.github.com/my-org/packages", username_env = "USER", password_env = "TOKEN" },
]

dependencies = [
    "androidx.appcompat:appcompat:1.6.1",
]

assets = [
    "assets",
    { path = "assets/model.glb", dest = "model.glb", optional = true, alignment = 4096 },
    { path = "assets/raw.bin", alignment = "unaligned" },
    { path = "assets/data.zip", alignment = "compressed" },
]

[android.gradle]
enabled = true
version = "8.7"
distribution_url = "https://services.gradle.org/distributions/gradle-8.7-bin.zip"
jvm_args = "-Xmx2048m -Dfile.encoding=UTF-8"

[android.debug.reverse]
"tcp:8080" = "tcp:8080"

[android.debug.forward]
"tcp:5005" = "tcp:5005"

[android.manifest]
package = "com.example.exhaustive"
version_code = 42
version_name = "1.2.3"
compile_sdk_version = 35
compile_sdk_version_codename = "15"
platform_build_version_code = 35
platform_build_version_name = "15"

[android.manifest.sdk]
min_sdk_version = 21
target_sdk_version = 34
max_sdk_version = 35

[[android.manifest.permission]]
name = "com.example.CUSTOM_PERMISSION"
protection_level = "signature"

[[android.manifest.uses_feature]]
name = "android.hardware.camera"
required = false
version = 1
opengles_version = [3, 2]

[[android.manifest.uses_permission]]
name = "android.permission.INTERNET"
max_sdk_version = 34

[android.manifest.application]
label = "Exhaustive App"
debuggable = false
has_code = true
theme = "@style/Theme.AppCompat.NoActionBar"
icon = "@mipmap/ic_launcher"
app_component_factory = "androidx.core.app.CoreComponentFactory"
extract_native_libs = false

[[android.manifest.application.meta_data]]
name = "app_meta"
value = "meta_val"

[[android.manifest.application.providers]]
name = "androidx.startup.InitializationProvider"
authorities = "com.example.exhaustive.startup"
exported = false
grant_uri_permissions = true

[[android.manifest.application.activities]]
name = "com.example.exhaustive.MainActivity"
theme = "@style/Theme.AppCompat.NoActionBar"
exported = true
hardware_accelerated = true
window_soft_input_mode = "adjustResize"
config_changes = "orientation|screenSize"
launch_mode = "singleTop"
orientation = "sensor"
color_mode = "wideColorGamut"

[[android.manifest.application.activities.intent_filters]]
actions = ["android.intent.action.VIEW"]
categories = ["android.intent.category.DEFAULT"]

[[android.manifest.application.activities.intent_filters.data]]
scheme = "https"
host = "crorust.com"
path_prefix = "/open"

[linux]
libc = "musl"
squashfs_backend = "pure-rust"
compression = "xz"

[macos]
sdk_version = "14.4"
minimum_system_version = "11.0"
bundle_identifier = "com.example.exhaustive"
sdk = "/opt/MacOSX.sdk"

[macos.info]
CFBundleDisplayName = "Exhaustive App"
NSCameraUsageDescription = "Camera required for inspection"

[ios]
sdk_version = "17.4"
minimum_os_version = "15.0"
bundle_identifier = "com.example.exhaustive"
simulator = true
sdk = "/opt/iPhoneOS.sdk"
assets_car = "assets/Assets.car"

[ios.info]
CFBundleDisplayName = "Exhaustive App"
MinimumOSVersion = "15.0"
LSRequiresIPhoneOS = true
UIDeviceFamily = [1, 2]

[windows]
sdk_version = "10.0.22621.0"
publisher = "CN=ExhaustiveCorp"
sdk = "C:\\SDK"

[windows.manifest.identity]
name = "ExhaustiveApp"
version = "1.2.3.0"
publisher = "CN=ExhaustiveCorp"
processor_architecture = "x64"

[windows.manifest.properties]
display_name = "Exhaustive App"
publisher_display_name = "ExhaustiveCorp"
logo = "Assets\\Logo.png"
description = "Full featured app"

[[windows.manifest.resources.resource]]
language = "en-US"

[[windows.manifest.dependencies.target_device_family]]
name = "Windows.Desktop"
min_version = "10.0.0.0"
max_version = "10.0.22621.0"

[[windows.manifest.capabilities]]
capability = { name = "internetClient" }

[[windows.manifest.applications.application]]
id = "App"
executable = "exhaustive-bin.exe"
entry_point = "Windows.FullTrustApplication"

[windows.manifest.applications.application.visual_elements]
display_name = "Exhaustive App"
description = "Full featured app"
background_color = "#1E1E1E"

[web]
port = 9090
open = true
dist = "custom_dist"
address = "0.0.0.0"
watch_ignore = [".cache", "tmp"]
"##;

    let cfg: ManifestConfig = toml::from_str(toml_str)
        .expect("Exhaustive manifest with all features enabled must deserialize without error");
    assert_eq!(cfg.package_id(), Some("exhaustive-app"));
    assert_eq!(cfg.toolchain.cache_scope(), CacheScope::Global);
    assert!(cfg.toolchain.is_offline_enforced());
    assert_eq!(cfg.android.min_sdk, Some(21));
    assert_eq!(cfg.linux.libc, Some(LinuxLibcVariant::Musl));
    assert_eq!(cfg.linux.squashfs_backend, Some(SquashfsBackend::PureRust));
    assert_eq!(cfg.linux.compression, Some(SquashfsCompression::Xz));
    assert_eq!(cfg.web.port, Some(9090));
    assert_eq!(cfg.web.address.as_deref(), Some("0.0.0.0"));
    assert_eq!(
        cfg.web.watch_ignore,
        Some(vec![PathBuf::from(".cache"), PathBuf::from("tmp")])
    );
    assert_eq!(
        cfg.android
            .debug
            .reverse
            .get("tcp:8080")
            .map(|s| s.as_str()),
        Some("tcp:8080")
    );
    assert_eq!(
        cfg.macos.info.display_name.as_deref(),
        Some("Exhaustive App")
    );
    assert_eq!(cfg.ios.simulator, Some(true));
    assert_eq!(cfg.windows.publisher.as_deref(), Some("CN=ExhaustiveCorp"));
}

#[test]
fn test_manifest_config_merge_exhaustive() {
    let base_toml = r#"
package = "base-app"
name = "base_app"

[android.debug.reverse]
"tcp:8080" = "tcp:8080"

[web]
port = 8080
address = "127.0.0.1"
watch_ignore = [".cache"]

[macos.info]
CFBundleName = "BaseApp"

[windows.manifest.identity]
name = "BaseIdentity"
publisher = "CN=BaseCorp"
version = "1.0.0.0"

[windows.manifest.properties]
display_name = "BaseDisplay"
publisher_display_name = "BaseCorp"
logo = "Assets\\BaseLogo.png"
"#;

    let override_toml = r#"
[android.manifest]
compile_sdk_version_codename = "15"
platform_build_version_code = 35
platform_build_version_name = "15"
ns_android = "http://schemas.example.com/android"

[[android.manifest.permission]]
name = "com.example.CUSTOM_PERM"
protection_level = "signature"

[android.manifest.application]
app_component_factory = "androidx.core.app.CoreComponentFactory"

[android.debug.reverse]
"tcp:9090" = "tcp:9090"

[android.debug.forward]
"tcp:5005" = "tcp:5005"

[web]
port = 9090
address = "0.0.0.0"
watch_ignore = [".cache", "target"]

[macos.info]
CFBundleDisplayName = "OverrideApp"

[windows.manifest.identity]
name = "OverrideIdentity"

[windows.manifest.properties]
description = "Override description only"
"#;

    let mut base: ManifestConfig = toml::from_str(base_toml).unwrap();
    let child: ManifestConfig = toml::from_str(override_toml).unwrap();
    base.merge(child);

    assert_eq!(base.package_id(), Some("base-app"));
    assert_eq!(base.web.port, Some(9090));
    assert_eq!(base.web.address.as_deref(), Some("0.0.0.0"));
    assert_eq!(
        base.web.watch_ignore,
        Some(vec![PathBuf::from(".cache"), PathBuf::from("target")])
    );
    assert_eq!(
        base.android
            .debug
            .reverse
            .get("tcp:8080")
            .map(|s| s.as_str()),
        Some("tcp:8080")
    );
    assert_eq!(
        base.android
            .debug
            .reverse
            .get("tcp:9090")
            .map(|s| s.as_str()),
        Some("tcp:9090")
    );
    assert_eq!(
        base.android
            .debug
            .forward
            .get("tcp:5005")
            .map(|s| s.as_str()),
        Some("tcp:5005")
    );
    assert_eq!(base.macos.info.bundle_name.as_deref(), Some("BaseApp"));
    assert_eq!(base.macos.info.display_name.as_deref(), Some("OverrideApp"));
    // Android manifest previously dropped fields must survive merge
    assert_eq!(
        base.android
            .manifest
            .compile_sdk_version_codename
            .as_deref(),
        Some("15")
    );
    assert_eq!(base.android.manifest.platform_build_version_code, Some(35));
    assert_eq!(
        base.android.manifest.platform_build_version_name.as_deref(),
        Some("15")
    );
    assert_eq!(
        base.android.manifest.ns_android,
        "http://schemas.example.com/android"
    );
    assert_eq!(base.android.manifest.permission.len(), 1);
    assert_eq!(
        base.android.manifest.permission[0].name.as_deref(),
        Some("com.example.CUSTOM_PERM")
    );
    assert_eq!(
        base.android
            .manifest
            .application
            .app_component_factory
            .as_deref(),
        Some("androidx.core.app.CoreComponentFactory")
    );
    // Windows identity partial override must not clobber sibling fields
    assert_eq!(
        base.windows.manifest.identity.name.as_deref(),
        Some("OverrideIdentity")
    );
    assert_eq!(
        base.windows.manifest.identity.publisher.as_deref(),
        Some("CN=BaseCorp")
    );
    assert_eq!(
        base.windows.manifest.identity.version.as_deref(),
        Some("1.0.0.0")
    );
    // Windows properties partial override without display_name must merge description and preserve siblings
    assert_eq!(
        base.windows.manifest.properties.display_name.as_deref(),
        Some("BaseDisplay")
    );
    assert_eq!(
        base.windows
            .manifest
            .properties
            .publisher_display_name
            .as_deref(),
        Some("BaseCorp")
    );
    assert_eq!(
        base.windows.manifest.properties.logo.as_deref(),
        Some("Assets\\BaseLogo.png")
    );
    assert_eq!(
        base.windows.manifest.properties.description.as_deref(),
        Some("Override description only")
    );
}

#[test]
fn test_toolchain_sdk_overrides_and_merge() {
    let toml_str = r#"
package = "test-toolchain"
name = "test_toolchain"

[toolchain.windows.sdk]
url = "https://custom.win.internal/Windows.sdk.tar.zst"
sha256 = "1111222233334444555566667777888899990000111122223333444455556666"

[toolchain.apple.macos_sdk]
url = "https://custom.mac.internal/MacOSX.sdk.tar.zst"

[toolchain.apple.ios_sdk]
url = "https://custom.ios.internal/iPhoneOS.sdk.tar.zst"
sha256 = "aaaabbbbccccddddeeeeffff0000111122223333444455556666777788889999"

[toolchain.android.ndk]
url = "https://custom.android.internal/Android.ndk.tar.zst"
"#;

    let config: ManifestConfig = toml::from_str(toml_str).unwrap();
    let toolchain = config.toolchain();

    let win_override = toolchain.get_windows_sdk_override().unwrap();
    assert_eq!(
        win_override.url,
        "https://custom.win.internal/Windows.sdk.tar.zst"
    );
    assert_eq!(
        win_override.sha256.as_deref(),
        Some("1111222233334444555566667777888899990000111122223333444455556666")
    );

    let mac_override = toolchain.get_macos_sdk_override().unwrap();
    assert_eq!(
        mac_override.url,
        "https://custom.mac.internal/MacOSX.sdk.tar.zst"
    );
    assert_eq!(mac_override.sha256, None);

    let ios_override = toolchain.get_ios_sdk_override().unwrap();
    assert_eq!(
        ios_override.url,
        "https://custom.ios.internal/iPhoneOS.sdk.tar.zst"
    );

    let ndk_override = toolchain.get_android_ndk_override().unwrap();
    assert_eq!(
        ndk_override.url,
        "https://custom.android.internal/Android.ndk.tar.zst"
    );

    // Test merge preserves and overrides properly
    let child_toml = r#"
[toolchain.windows.sdk]
url = "https://child.win.internal/Windows.sdk.tar.zst"
"#;
    let mut merged = config.clone();
    let child_config: ManifestConfig = toml::from_str(child_toml).unwrap();
    merged.merge(child_config);

    assert_eq!(
        merged.toolchain().get_windows_sdk_override().unwrap().url,
        "https://child.win.internal/Windows.sdk.tar.zst"
    );
    // Other fields in apple/android preserved
    assert_eq!(
        merged.toolchain().get_macos_sdk_override().unwrap().url,
        "https://custom.mac.internal/MacOSX.sdk.tar.zst"
    );
}

#[test]
fn test_wry_field_rejected_under_deny_unknown_fields() {
    let toml_with_wry = r#"
package = "com.example.rejection"
name = "rejection"
bin = "rejection"

[android]
wry = true
"#;
    let err = toml::from_str::<ManifestConfig>(toml_with_wry).unwrap_err();
    assert!(
        err.to_string().contains("unknown field `wry`"),
        "Expected unknown field rejection for obsolete `wry` key, got: {err}"
    );
}

#[test]
fn test_harmonize_respects_root_name_version_version_code_and_activity_name() {
    use crorust::cargo::manifest::{CargoPackageSection, WorkspaceInheritable};
    use crorust::core::TargetOpt;

    let toml_str = r#"
package = "com.acme.demo"
name = "My Cool App"
version = "2.3.4"
version_code = 4200

[android.activity]
name = "com.acme.demo.CustomActivity"
"#;

    let mut cfg: ManifestConfig = toml::from_str(toml_str).unwrap();
    let pkg = CargoPackageSection {
        name: "acme-bin".to_string(),
        version: WorkspaceInheritable::Value("0.1.0".to_string()),
        description: Some(WorkspaceInheritable::Value("Cargo desc".to_string())),
        default_run: None,
        autobins: None,
    };

    cfg.harmonize_with_cargo_package(&pkg, None, TargetOpt::Debug, Path::new("."), None)
        .unwrap();

    // Android manifest uses root name/version/version_code and [android.activity] name,
    // while keeping native lib_name anchored to the Cargo package name.
    let android_manifest = &cfg.android.manifest;
    assert_eq!(android_manifest.version_name.as_deref(), Some("2.3.4"));
    assert_eq!(android_manifest.version_code, Some(4200));
    assert_eq!(
        android_manifest.application.label.as_deref(),
        Some("My Cool App")
    );
    let main_act = &android_manifest.application.activities[0];
    assert_eq!(
        main_act.name.as_deref(),
        Some("com.acme.demo.CustomActivity")
    );
    assert!(main_act
        .meta_data
        .iter()
        .any(|m| m.name.as_deref() == Some("android.app.lib_name")
            && m.value.as_deref() == Some("acme_bin")));

    // iOS & macOS plists use root name & version
    assert_eq!(cfg.ios.info.bundle_name.as_deref(), Some("My Cool App"));
    assert_eq!(cfg.ios.info.short_version_string.as_deref(), Some("2.3.4"));
    assert_eq!(cfg.ios.info.bundle_version.as_deref(), Some("2.3.4"));
    assert_eq!(cfg.macos.info.bundle_name.as_deref(), Some("My Cool App"));
    assert_eq!(
        cfg.macos.info.short_version_string.as_deref(),
        Some("2.3.4")
    );
    assert_eq!(cfg.macos.info.bundle_version.as_deref(), Some("2.3.4"));

    // Windows manifest uses root name & 4-part normalized MSIX version
    assert_eq!(
        cfg.windows.manifest.properties.display_name.as_deref(),
        Some("My Cool App")
    );
    assert_eq!(
        cfg.windows.manifest.identity.version.as_deref(),
        Some("2.3.4.0")
    );
}

#[test]
fn test_target_resolution_honors_manifest_linux_libc_and_ios_simulator() {
    use crorust::core::args::PlatformTargetArguments;
    use crorust::core::{AppleTargetEnv, BuildMode, TargetArch, TargetPlatform};

    let linux_cfg: ManifestConfig = toml::from_str(
        r#"
[linux]
libc = "musl"
"#,
    )
    .unwrap();
    let linux_args = PlatformTargetArguments {
        platform: Some(TargetPlatform::Linux),
        arch: vec![TargetArch::X64],
        ..Default::default()
    };
    let linux_target = linux_args
        .build_target_with_mode(&linux_cfg, BuildMode::Build)
        .unwrap();
    assert_eq!(
        linux_target.target_linux_libc(),
        Some(LinuxLibcVariant::Musl)
    );

    let ios_cfg: ManifestConfig = toml::from_str(
        r#"
[ios]
simulator = true
"#,
    )
    .unwrap();
    let ios_args = PlatformTargetArguments {
        platform: Some(TargetPlatform::Ios),
        arch: vec![TargetArch::Arm64],
        ..Default::default()
    };
    let ios_target = ios_args
        .build_target_with_mode(&ios_cfg, BuildMode::Build)
        .unwrap();
    assert_eq!(
        ios_target.target_apple_env(),
        Some(AppleTargetEnv::Simulator)
    );
}

#[test]
fn test_android_theme_not_overwritten_when_user_sets_framework_theme() {
    use crorust::packaging::android::resolve_apk_default_theme;

    assert_eq!(
        resolve_apk_default_theme(None),
        Some("Theme.AppCompat.NoActionBar")
    );
    assert_eq!(
        resolve_apk_default_theme(Some("@style/MyCustomTheme")),
        Some("MyCustomTheme")
    );
    assert_eq!(
        resolve_apk_default_theme(Some("@android:style/Theme.Material.NoActionBar")),
        None
    );
}

#[test]
fn test_merge_android_gradle_partial_override_preserves_siblings() {
    let parent_toml = r#"
[android.gradle]
version = "8.8"
distribution_url = "https://mirrors.internal/gradle-8.8-bin.zip"
"#;
    let child_toml = r#"
[android.gradle]
jvm_args = "-Xmx4096m"
"#;

    let mut parent: ManifestConfig = toml::from_str(parent_toml).unwrap();
    let child: ManifestConfig = toml::from_str(child_toml).unwrap();
    parent.merge(child);

    let gradle = parent
        .android
        .gradle
        .as_ref()
        .expect("gradle config present");
    assert_eq!(gradle.resolved_version(), "8.8");
    assert_eq!(
        gradle.distribution_url.as_deref(),
        Some("https://mirrors.internal/gradle-8.8-bin.zip")
    );
    assert_eq!(gradle.resolved_jvm_args(), "-Xmx4096m");
}

#[test]
fn test_harmonize_windows_manifest_pads_semver_to_4_parts() {
    use crorust::cargo::manifest::{CargoPackageSection, WorkspaceInheritable};
    use crorust::core::TargetOpt;

    let toml_str = r#"
package = "com.acme.msix"
name = "MsixApp"
version = "2.3.4-rc.1"
"#;
    let mut cfg: ManifestConfig = toml::from_str(toml_str).unwrap();
    let pkg = CargoPackageSection {
        name: "msix-app".to_string(),
        version: WorkspaceInheritable::Value("0.1.0".to_string()),
        description: None,
        default_run: None,
        autobins: None,
    };

    cfg.harmonize_with_cargo_package(&pkg, None, TargetOpt::Debug, Path::new("."), None)
        .unwrap();

    assert_eq!(
        cfg.windows.manifest.identity.version.as_deref(),
        Some("2.3.4.0")
    );
}

#[test]
fn test_merge_deduplicates_uses_feature_and_permission() {
    let parent_toml = r#"
[[android.manifest.permission]]
name = "com.example.CUSTOM_PERM"
protection_level = "signature"

[[android.manifest.uses_feature]]
name = "android.hardware.camera"
required = false
"#;
    let child_toml = r#"
[[android.manifest.permission]]
name = "com.example.CUSTOM_PERM"
protection_level = "signature"

[[android.manifest.permission]]
name = "com.example.SECOND_PERM"
protection_level = "normal"

[[android.manifest.uses_feature]]
name = "android.hardware.camera"
required = false

[[android.manifest.uses_feature]]
name = "android.hardware.bluetooth"
required = false
"#;

    let mut parent: ManifestConfig = toml::from_str(parent_toml).unwrap();
    let child: ManifestConfig = toml::from_str(child_toml).unwrap();
    parent.merge(child);

    assert_eq!(parent.android.manifest.permission.len(), 2);
    assert_eq!(parent.android.manifest.uses_feature.len(), 2);
}

#[test]
fn test_harmonize_windows_manifest_populates_all_required_msix_fields() {
    use crorust::cargo::manifest::{CargoPackageSection, WorkspaceInheritable};
    use crorust::core::target::TargetOpt;

    for (rel, expected_pub) in [
        ("../../templates/minimal/manifest.toml", "Example"),
        ("../../templates/crorust.ruxt/manifest.toml", "crorust"),
    ] {
        let manifest_path = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
        let raw = std::fs::read_to_string(&manifest_path).expect("read template manifest.toml");
        let mut cfg: ManifestConfig = toml::from_str(&raw).expect("parse template manifest.toml");

        let pkg = CargoPackageSection {
            name: "ruxt_app".to_string(),
            version: WorkspaceInheritable::Value("0.1.0".to_string()),
            description: Some(WorkspaceInheritable::Value(
                "ruxt cross-platform app".to_string(),
            )),
            default_run: None,
            autobins: None,
        };

        cfg.harmonize_with_cargo_package(&pkg, None, TargetOpt::Release, Path::new("."), None)
            .unwrap();

        let xml = cfg
            .windows
            .manifest
            .to_xml_string()
            .expect("serialize harmonized AppxManifest.xml");

        assert!(
            xml.contains(r#"IgnorableNamespaces="uap rescap""#),
            "Package must declare IgnorableNamespaces for {rel}: {xml}"
        );
        let id_name = cfg
            .windows
            .manifest
            .identity
            .name
            .as_deref()
            .expect("Identity/@Name must be populated");
        assert!(
            (3..=50).contains(&id_name.len())
                && id_name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-'),
            "Identity/@Name `{id_name}` must satisfy MSIX XSD pattern for {rel}"
        );
        assert_eq!(
            cfg.windows.manifest.identity.version.as_deref(),
            Some("0.1.0.0")
        );
        assert!(
            cfg.windows.manifest.identity.publisher.is_none(),
            "Identity/@Publisher stays None until packager binds active signing cert Subject DN"
        );
        assert_eq!(
            cfg.windows
                .manifest
                .properties
                .publisher_display_name
                .as_deref(),
            Some(expected_pub)
        );
        assert_eq!(
            cfg.windows.manifest.properties.logo.as_deref(),
            Some(r"Assets\StoreLogo.png")
        );
        assert_eq!(cfg.windows.manifest.resources.resource.len(), 1);
        assert_eq!(cfg.windows.manifest.resources.resource[0].language, "en-US");
        assert_eq!(
            cfg.windows.manifest.dependencies.target_device_family.len(),
            1
        );
        assert_eq!(
            cfg.windows.manifest.dependencies.target_device_family[0].name,
            "Windows.Desktop"
        );
        assert!(
            xml.contains(r#"<rescap:Capability Name="runFullTrust"/>"#),
            "Desktop MSIX manifest must include runFullTrust capability: {xml}"
        );
        assert_eq!(cfg.windows.manifest.applications.application.len(), 1);
        let app = &cfg.windows.manifest.applications.application[0];
        assert_eq!(app.id.as_deref(), Some("App"));
        assert_eq!(
            app.entry_point.as_deref(),
            Some("Windows.FullTrustApplication")
        );
        let ve = app
            .visual_elements
            .as_ref()
            .expect("uap:VisualElements must be populated");
        assert!(ve.display_name.is_some());
        assert!(ve.description.is_some());
        assert_eq!(ve.background_color.as_deref(), Some("transparent"));
        assert_eq!(
            ve.square_150x150_logo.as_deref(),
            Some(r"Assets\Square150x150Logo.png")
        );
        assert_eq!(
            ve.square_44x44_logo.as_deref(),
            Some(r"Assets\Square44x44Logo.png")
        );
    }
}

#[test]
fn test_android_services_receivers_queries_and_windows_timestamp_url_merge() {
    let base_toml = r#"
[windows]
timestamp_url = "http://timestamp.digicert.com"

[[android.manifest.queries]]
packages = ["com.example.base"]

[[android.manifest.application.services]]
name = "com.example.SyncService"
exported = false
foreground_service_type = "dataSync"

[[android.manifest.application.receivers]]
name = "com.example.BootReceiver"
exported = false
"#;

    let overlay_toml = r#"
[windows]
timestamp_url = "http://timestamp.sectigo.com"

[[android.manifest.queries]]
packages = ["com.example.partner"]
providers = ["com.example.partner.files"]

[[android.manifest.application.services]]
name = "com.example.SyncService"
exported = true
foreground_service_type = "dataSync|location"

[[android.manifest.application.receivers]]
name = "com.example.PushReceiver"
exported = true
"#;

    let mut base: ManifestConfig = toml::from_str(base_toml).expect("base config parses");
    let overlay: ManifestConfig = toml::from_str(overlay_toml).expect("overlay config parses");

    assert_eq!(
        base.windows().timestamp_url.as_deref(),
        Some("http://timestamp.digicert.com")
    );
    base.merge(overlay);

    assert_eq!(
        base.windows().timestamp_url.as_deref(),
        Some("http://timestamp.sectigo.com")
    );
    assert_eq!(base.android().manifest.queries.len(), 2);
    assert_eq!(base.android().manifest.application.services.len(), 1);
    assert_eq!(
        base.android().manifest.application.services[0].exported,
        Some(true)
    );
    assert_eq!(
        base.android().manifest.application.services[0]
            .foreground_service_type
            .as_deref(),
        Some("dataSync|location")
    );
    assert_eq!(base.android().manifest.application.receivers.len(), 2);

    // Unknown field on service must be rejected by deny_unknown_fields
    let bad_toml = r#"
[[android.manifest.application.services]]
name = "com.example.Bad"
bogus_key = true
"#;
    assert!(toml::from_str::<ManifestConfig>(bad_toml).is_err());
}

#[test]
fn test_android_signing_config_serde_merge_and_deny_unknown_fields() {
    use crorust::config::AndroidSigningSchemeConfig;

    let base_toml = r#"
package = "com.example.signing"

[android.signing]
signing_scheme = "v1-v2-v3"
lineage_path = "signing/base.lineage"
legacy_v2_key_path = "signing/legacy-v2.pem"
rsa_pss = true
rotation_min_sdk = 28
"#;

    let mut base: ManifestConfig = toml::from_str(base_toml).expect("android.signing must parse");
    let signing = base
        .android()
        .signing
        .as_ref()
        .expect("signing table present");
    assert_eq!(
        signing.signing_scheme,
        Some(AndroidSigningSchemeConfig::V1V2V3)
    );
    assert_eq!(
        signing.lineage_path.as_deref(),
        Some(Path::new("signing/base.lineage"))
    );
    assert_eq!(
        signing.legacy_v2_key_path.as_deref(),
        Some(Path::new("signing/legacy-v2.pem"))
    );
    assert_eq!(signing.rsa_pss, Some(true));
    assert_eq!(signing.rotation_min_sdk, Some(28));

    // Verify all signing_scheme enum variants deserialize cleanly
    for (raw, expected) in [
        ("auto", AndroidSigningSchemeConfig::Auto),
        ("v2-v3", AndroidSigningSchemeConfig::V2V3),
        ("v1-v2-v3", AndroidSigningSchemeConfig::V1V2V3),
        ("v3-only", AndroidSigningSchemeConfig::V3Only),
        ("v2-only", AndroidSigningSchemeConfig::V2Only),
    ] {
        let cfg: ManifestConfig =
            toml::from_str(&format!("[android.signing]\nsigning_scheme = \"{raw}\"\n"))
                .expect("signing_scheme variant must parse");
        assert_eq!(
            cfg.android().signing.as_ref().unwrap().signing_scheme,
            Some(expected)
        );
    }

    // Verify partial overlay preserves sibling fields in ManifestConfig::merge
    let overlay_toml = r#"
[android.signing]
signing_scheme = "v2-v3"
rotation_min_sdk = 33
"#;
    let overlay: ManifestConfig = toml::from_str(overlay_toml).unwrap();
    base.merge(overlay);
    let merged = base.android().signing.as_ref().unwrap();
    assert_eq!(
        merged.signing_scheme,
        Some(AndroidSigningSchemeConfig::V2V3)
    );
    assert_eq!(merged.rotation_min_sdk, Some(33));
    assert_eq!(
        merged.lineage_path.as_deref(),
        Some(Path::new("signing/base.lineage"))
    );
    assert_eq!(
        merged.legacy_v2_key_path.as_deref(),
        Some(Path::new("signing/legacy-v2.pem"))
    );
    assert_eq!(merged.rsa_pss, Some(true));

    // Verify deny_unknown_fields rejects typos inside [android.signing]
    let bad_toml = r#"
[android.signing]
signing_schem = "auto"
"#;
    let err = toml::from_str::<ManifestConfig>(bad_toml).unwrap_err();
    assert!(
        err.to_string().contains("unknown field `signing_schem`"),
        "expected deny_unknown_fields error, got: {err}"
    );
}

#[test]
fn test_template_manifests_release_are_not_debuggable() {
    use crorust::cargo::manifest::{CargoPackageSection, WorkspaceInheritable};
    use crorust::TargetOpt;

    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for (rel, pkg_name) in [
        ("templates/minimal/manifest.toml", "minimal"),
        ("templates/crorust.ruxt/manifest.toml", "ruxt"),
    ] {
        let manifest_path = repo_root.join(rel);
        let pkg_dir = manifest_path.parent().unwrap();
        let cargo_pkg = CargoPackageSection {
            name: pkg_name.to_string(),
            version: WorkspaceInheritable::Value("0.1.0".to_string()),
            description: None,
            default_run: None,
            autobins: None,
        };

        let mut rel_cfg = ManifestConfig::parse_file(&manifest_path).unwrap();
        rel_cfg
            .harmonize_with_cargo_package(&cargo_pkg, None, TargetOpt::Release, pkg_dir, None)
            .unwrap();
        assert_eq!(
            rel_cfg.android.manifest.application.debuggable,
            Some(false),
            "{rel} release must not be debuggable"
        );

        let mut dbg_cfg = ManifestConfig::parse_file(&manifest_path).unwrap();
        dbg_cfg
            .harmonize_with_cargo_package(&cargo_pkg, None, TargetOpt::Debug, pkg_dir, None)
            .unwrap();
        assert_eq!(
            dbg_cfg.android.manifest.application.debuggable,
            Some(true),
            "{rel} debug should remain debuggable"
        );
    }
}

#[test]
fn test_android_activity_and_game_activity_subfield_merge() {
    // 1. Subfield merge on [android.activity] must preserve unspecified sibling fields.
    let base_activity_toml = r#"
[android.activity]
type = "game"
version = "3.0.5"
name = "com.example.BaseActivity"
"#;
    let override_activity_toml = r#"
[android.activity]
name = "com.example.CustomActivity"
"#;

    let mut base: ManifestConfig = toml::from_str(base_activity_toml).unwrap();
    let child: ManifestConfig = toml::from_str(override_activity_toml).unwrap();
    base.merge(child);

    let act = base
        .android
        .activity
        .as_ref()
        .expect("merged android.activity must be present");
    assert_eq!(act.activity_type.as_deref(), Some("game"));
    assert_eq!(act.version.as_deref(), Some("3.0.5"));
    assert_eq!(act.name.as_deref(), Some("com.example.CustomActivity"));
    assert!(base.android.game_activity());
    assert_eq!(base.android.explicit_game_activity_version(), Some("3.0.5"));

    // 2. Subfield merge on [android.game_activity]: toggling enabled preserves pinned version.
    let base_ga_toml = r#"
[android.game_activity]
enabled = true
version = "3.0.5"
"#;
    let override_ga_disable_toml = r#"
[android.game_activity]
enabled = false
"#;
    let override_ga_reenable_toml = r#"
[android]
game_activity = true
"#;

    let mut ga_cfg: ManifestConfig = toml::from_str(base_ga_toml).unwrap();
    let ga_disable: ManifestConfig = toml::from_str(override_ga_disable_toml).unwrap();
    ga_cfg.merge(ga_disable);
    assert!(!ga_cfg.android.game_activity());
    assert_eq!(
        ga_cfg.android.explicit_game_activity_version(),
        Some("3.0.5")
    );

    let ga_reenable: ManifestConfig = toml::from_str(override_ga_reenable_toml).unwrap();
    ga_cfg.merge(ga_reenable);
    assert!(ga_cfg.android.game_activity());
    assert_eq!(
        ga_cfg.android.explicit_game_activity_version(),
        Some("3.0.5")
    );

    // 3. Explicit version override replaces the pinned version.
    let override_ga_ver_toml = r#"
[android.game_activity]
version = "4.0.0"
"#;
    let ga_ver: ManifestConfig = toml::from_str(override_ga_ver_toml).unwrap();
    ga_cfg.merge(ga_ver);
    assert!(ga_cfg.android.game_activity());
    assert_eq!(
        ga_cfg.android.explicit_game_activity_version(),
        Some("4.0.0")
    );

    // 4. Exhaustive AndroidApplicationDescriptor::merge preserves and overlays uses_library.
    let base_lib_toml = r#"
[[android.manifest.application.uses_library]]
name = "org.apache.http.legacy"
required = false
"#;
    let child_lib_toml = r#"
[[android.manifest.application.uses_library]]
name = "org.apache.http.legacy"
required = true

[[android.manifest.application.uses_library]]
name = "androidx.window.extensions"
required = false
"#;
    let mut lib_base: ManifestConfig = toml::from_str(base_lib_toml).unwrap();
    let lib_child: ManifestConfig = toml::from_str(child_lib_toml).unwrap();
    lib_base.merge(lib_child);
    assert_eq!(lib_base.android.manifest.application.uses_library.len(), 2);
    assert_eq!(
        lib_base.android.manifest.application.uses_library[0].required,
        Some(true)
    );
    assert_eq!(
        lib_base.android.manifest.application.uses_library[1]
            .name
            .as_deref(),
        Some("androidx.window.extensions")
    );
}

#[test]
fn test_webview_dependency_injection_matches_exact_group_artifact() {
    use crorust::cargo::manifest::{CargoPackageSection, WorkspaceInheritable};
    use crorust::core::TargetOpt;

    let toml_str = r#"
package = "com.acme.webview"

[android]
dependencies = [
    "androidx.core:core-ktx-extensions:1.0.0",
    "androidx.appcompat:appcompat:1.6.1",
]

[android.activity]
type = "wry"
"#;
    let mut cfg: ManifestConfig = toml::from_str(toml_str).unwrap();
    let pkg = CargoPackageSection {
        name: "webview-app".to_string(),
        version: WorkspaceInheritable::Value("0.1.0".to_string()),
        description: None,
        default_run: None,
        autobins: None,
    };
    cfg.harmonize_with_cargo_package(&pkg, None, TargetOpt::Debug, Path::new("."), None)
        .unwrap();

    // Exact group:artifact match preserves user's pinned appcompat 1.6.1,
    // while prefix-only neighbor `core-ktx-extensions` must not block `core-ktx:1.15.0`.
    assert!(cfg
        .android
        .dependencies
        .iter()
        .any(|d| d == "androidx.appcompat:appcompat:1.6.1"));
    assert!(!cfg
        .android
        .dependencies
        .iter()
        .any(|d| d == "androidx.appcompat:appcompat:1.7.1"));
    assert!(cfg
        .android
        .dependencies
        .iter()
        .any(|d| d == "androidx.core:core-ktx:1.15.0"));
    assert!(cfg
        .android
        .dependencies
        .iter()
        .any(|d| d == "androidx.webkit:webkit:1.13.0"));
}

#[test]
fn test_webview_config_serde_deny_unknown_fields_and_merge() {
    let mut base: ManifestConfig = toml::from_str(
        r#"
[webview]
local_networking = true
"#,
    )
    .expect("valid [webview] config should parse");
    assert_eq!(base.webview.local_networking, Some(true));

    let overlay: ManifestConfig = toml::from_str(
        r#"
[webview]
local_networking = false
"#,
    )
    .unwrap();
    base.merge(overlay);
    assert_eq!(base.webview.local_networking, Some(false));

    let empty_overlay = ManifestConfig::default();
    base.merge(empty_overlay);
    assert_eq!(
        base.webview.local_networking,
        Some(false),
        "None in overlay must preserve existing local_networking value"
    );

    let bad_toml = r#"
[webview]
unknown_webview_key = true
"#;
    let err = toml::from_str::<ManifestConfig>(bad_toml).unwrap_err();
    assert!(
        err.to_string()
            .contains("unknown field `unknown_webview_key`"),
        "Expected unknown field rejection in [webview], got: {err}"
    );
}

#[test]
fn test_webview_local_networking_harmonization_debug_and_release() {
    use crorust::cargo::manifest::{CargoPackageSection, WorkspaceInheritable};
    use crorust::core::TargetOpt;

    let pkg = CargoPackageSection {
        name: "webview-app".to_string(),
        version: WorkspaceInheritable::Value("0.1.0".to_string()),
        description: None,
        default_run: None,
        autobins: None,
    };

    // Explicit local_networking = false disables loopback config even in Debug for WebView apps.
    let mut debug_disabled: ManifestConfig = toml::from_str(
        r#"
package = "com.acme.webview"

[android.activity]
type = "wry"

[webview]
local_networking = false
"#,
    )
    .unwrap();
    debug_disabled
        .harmonize_with_cargo_package(&pkg, None, TargetOpt::Debug, Path::new("."), None)
        .unwrap();
    assert_eq!(
        debug_disabled
            .android
            .manifest
            .application
            .network_security_config,
        None
    );
    assert!(!debug_disabled
        .ios
        .info
        .custom_keys
        .contains_key("NSAppTransportSecurity"));

    // Explicit local_networking = true enables loopback config even in Release.
    let mut release_enabled: ManifestConfig = toml::from_str(
        r#"
package = "com.acme.webview"

[android.activity]
type = "wry"

[webview]
local_networking = true
"#,
    )
    .unwrap();
    release_enabled
        .harmonize_with_cargo_package(&pkg, None, TargetOpt::Release, Path::new("."), None)
        .unwrap();
    assert_eq!(
        release_enabled
            .android
            .manifest
            .application
            .network_security_config
            .as_deref(),
        Some("@xml/network_security_config")
    );
    assert!(release_enabled
        .ios
        .info
        .custom_keys
        .contains_key("NSAppTransportSecurity"));
}

#[test]
fn test_harmonize_windows_manifest_prefers_root_package_over_platform_ids() {
    use crorust::cargo::manifest::{CargoPackageSection, WorkspaceInheritable};
    use crorust::core::TargetOpt;

    let pkg = CargoPackageSection {
        name: "fallback-crate".to_string(),
        version: WorkspaceInheritable::Value("0.1.0".to_string()),
        description: None,
        default_run: None,
        autobins: None,
    };

    let mut cfg: ManifestConfig = toml::from_str(
        r#"
package = "com.acme.rootpkg"

[macos]
bundle_identifier = "com.acme.mac"

[ios]
bundle_identifier = "com.acme.ios"

[android.manifest]
package = "com.acme.android"
"#,
    )
    .unwrap();
    cfg.harmonize_with_cargo_package(&pkg, None, TargetOpt::Debug, Path::new("."), None)
        .unwrap();
    assert_eq!(
        cfg.windows.manifest.identity.name.as_deref(),
        Some("com.acme.rootpkg")
    );

    // Without root `package`, falls back to macos -> ios -> android -> cargo pkg.
    let mut fallback_cfg: ManifestConfig = toml::from_str(
        r#"
[macos]
bundle_identifier = "com.acme.mac"

[ios]
bundle_identifier = "com.acme.ios"
"#,
    )
    .unwrap();
    fallback_cfg
        .harmonize_with_cargo_package(&pkg, None, TargetOpt::Debug, Path::new("."), None)
        .unwrap();
    assert_eq!(
        fallback_cfg.windows.manifest.identity.name.as_deref(),
        Some("com.acme.mac")
    );
}

#[test]
fn test_manifest_merge_preserves_android_and_windows_component_fields() {
    let parent_toml = r#"
[android.manifest.application]
label = "Parent App"
theme = "@style/ParentTheme"

[[android.manifest.application.activities]]
name = ".MainActivity"
exported = true
launch_mode = "singleTask"

[windows.manifest.identity]
name = "com.example.parent"

[[windows.manifest.applications.application]]
id = "App"
executable = "parent.exe"
entry_point = "Windows.FullTrustApplication"
"#;

    let child_toml = r#"
[android.manifest.application]
icon = "@mipmap/ic_launcher"

[[android.manifest.application.activities]]
name = ".MainActivity"
theme = "@style/ActivityTheme"

[[windows.manifest.applications.application]]
id = "App"
executable = "child.exe"
"#;

    let mut parent: ManifestConfig = toml::from_str(parent_toml).unwrap();
    let child: ManifestConfig = toml::from_str(child_toml).unwrap();
    parent.merge(child);

    let app = &parent.android.manifest.application;
    assert_eq!(app.label.as_deref(), Some("Parent App"));
    assert_eq!(app.theme.as_deref(), Some("@style/ParentTheme"));
    assert_eq!(app.icon.as_deref(), Some("@mipmap/ic_launcher"));
    assert_eq!(app.activities.len(), 1);
    assert_eq!(app.activities[0].name.as_deref(), Some(".MainActivity"));
    assert_eq!(app.activities[0].launch_mode.as_deref(), Some("singleTask"));
    assert_eq!(
        app.activities[0].theme.as_deref(),
        Some("@style/ActivityTheme")
    );

    let win = &parent.windows.manifest;
    assert_eq!(win.identity.name.as_deref(), Some("com.example.parent"));
    assert_eq!(win.applications.application.len(), 1);
    assert_eq!(win.applications.application[0].id.as_deref(), Some("App"));
    assert_eq!(
        win.applications.application[0].executable.as_deref(),
        Some("child.exe")
    );
    assert_eq!(
        win.applications.application[0].entry_point.as_deref(),
        Some("Windows.FullTrustApplication")
    );
}
