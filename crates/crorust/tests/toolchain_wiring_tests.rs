use clap::Parser;
use crorust::toolchain::catalog::{ArchiveKind, ExtractionPolicy, ToolArtifact, ToolCategory};
use std::borrow::Cow;

#[test]
fn test_tool_artifact_resolved_url_without_mirror() {
    let artifact = ToolArtifact {
        category: ToolCategory::PlatformTools,
        name: Cow::Borrowed("platform-tools"),
        version: Cow::Borrowed("35.0.1"),
        url: Cow::Borrowed(
            "https://dl.google.com/android/repository/platform-tools_r35.0.1-linux.zip",
        ),
        sha256: Cow::Borrowed("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        archive_kind: ArchiveKind::Zip,
        strip_components: 1,
        binary_rel_paths: &["adb"],
        extraction_policy: ExtractionPolicy::default(),
    };

    let resolved = artifact.resolved_url(None);
    assert_eq!(
        resolved, "https://dl.google.com/android/repository/platform-tools_r35.0.1-linux.zip",
        "Without mirror, URL must match upstream official URL exactly"
    );
}

#[test]
fn test_tool_artifact_resolved_url_with_mirror_handles_trailing_slash() {
    let artifact = ToolArtifact {
        category: ToolCategory::Gradle,
        name: Cow::Borrowed("gradle"),
        version: Cow::Borrowed("8.7"),
        url: Cow::Borrowed("https://services.gradle.org/distributions/gradle-8.7-bin.zip"),
        sha256: Cow::Borrowed("544c35d6bd849ae8a5ed0bced3134f37803e1cbcae4348a27bc52b2f689725f1"),
        archive_kind: ArchiveKind::Zip,
        strip_components: 1,
        binary_rel_paths: &["bin/gradle"],
        extraction_policy: ExtractionPolicy::default(),
    };

    let mirror_with_slash = "https://artifactory.corp.internal/dist/";
    assert_eq!(
        artifact.resolved_url(Some(mirror_with_slash)),
        "https://artifactory.corp.internal/dist/gradle-8.7-bin.zip",
        "Must correctly strip trailing slash and append filename"
    );

    let mirror_no_slash = "https://artifactory.corp.internal/dist";
    assert_eq!(
        artifact.resolved_url(Some(mirror_no_slash)),
        "https://artifactory.corp.internal/dist/gradle-8.7-bin.zip",
        "Must append filename correctly without trailing slash"
    );
}

#[test]
fn test_offline_mode_error_message_is_actionable() {
    let dir = tempfile::tempdir().unwrap();
    let tm = crorust::toolchain::manager::ToolManager::with_cache_dir(
        dir.path().to_path_buf(),
        "x86_64-unknown-linux-gnu",
        Some("https://mirror.corp.internal/toolchains".to_string()),
        true,
    )
    .unwrap();
    let artifact = crorust::toolchain::catalog::ToolCatalog::get_gradle("8.8").unwrap();

    let err = tm
        .ensure_tool(&artifact)
        .expect_err("Offline ToolManager must fail when tool is not installed in cache");
    let err_msg = format!("{err:#}");

    assert!(err_msg.contains("Offline build failed"));
    assert!(err_msg.contains("gradle"));
    assert!(err_msg.contains("8.8"));
    assert!(err_msg.contains(&dir.path().display().to_string()));
}

#[test]
fn test_ndk_version_parsing_and_compatibility() {
    let temp_dir = tempfile::tempdir().unwrap();
    let ndk_root = temp_dir.path().join("android-ndk-r29");
    std::fs::create_dir_all(&ndk_root).unwrap();

    let props = r#"Pkg.Desc = Android NDK
Pkg.Revision = 29.0.14206865
Pkg.BaseRevision = 29.0.14206865
Pkg.ReleaseName = r29
"#;
    std::fs::write(ndk_root.join("source.properties"), props).unwrap();

    let info = crorust::toolchain::catalog::read_ndk_version(&ndk_root).unwrap();
    assert_eq!(info.revision.as_deref(), Some("29.0.14206865"));
    assert_eq!(info.release_name.as_deref(), Some("r29"));

    assert!(crorust::toolchain::catalog::is_ndk_version_compatible(
        &ndk_root,
        Some("29")
    ));
    assert!(crorust::toolchain::catalog::is_ndk_version_compatible(
        &ndk_root,
        Some("r29")
    ));
    assert!(crorust::toolchain::catalog::is_ndk_version_compatible(
        &ndk_root,
        Some("29.0.14206865")
    ));
    assert!(crorust::toolchain::catalog::is_ndk_version_compatible(
        &ndk_root, None
    ));

    assert!(!crorust::toolchain::catalog::is_ndk_version_compatible(
        &ndk_root,
        Some("26.3.11579264")
    ));
    assert!(!crorust::toolchain::catalog::is_ndk_version_compatible(
        &ndk_root,
        Some("r26")
    ));
}

#[test]
fn test_google_ndk_sysroot_normalization() {
    let temp_dir = tempfile::tempdir().unwrap();
    let ndk_root = temp_dir.path().join("google-ndk");

    let sysroot_usr_lib = ndk_root
        .join("toolchains")
        .join("llvm")
        .join("prebuilt")
        .join("linux-x86_64")
        .join("sysroot")
        .join("usr")
        .join("lib");
    std::fs::create_dir_all(&sysroot_usr_lib).unwrap();

    let resolved = crorust::resolve_ndk_sysroot(&ndk_root);
    let expected = ndk_root
        .join("toolchains")
        .join("llvm")
        .join("prebuilt")
        .join("linux-x86_64")
        .join("sysroot");
    assert_eq!(resolved, expected);

    let standalone_root = temp_dir.path().join("standalone-ndk");
    std::fs::create_dir_all(standalone_root.join("usr").join("lib")).unwrap();

    let resolved_standalone = crorust::resolve_ndk_sysroot(&standalone_root);
    assert_eq!(resolved_standalone, standalone_root);
}

#[test]
fn test_jdk_and_platform_tools_version_parsing() {
    let temp_dir = tempfile::tempdir().unwrap();

    let jdk_root = temp_dir.path().join("jdk-17");
    std::fs::create_dir_all(&jdk_root).unwrap();
    let jdk_release = r#"IMPLEMENTOR="Adoptium"
JAVA_RUNTIME_VERSION="17.0.10+7"
JAVA_VERSION="17.0.10"
OS_ARCH="x86_64"
"#;
    std::fs::write(jdk_root.join("release"), jdk_release).unwrap();
    assert_eq!(
        crorust::toolchain::catalog::read_jdk_version(&jdk_root).as_deref(),
        Some("17.0.10")
    );

    let pt_root = temp_dir.path().join("platform-tools");
    std::fs::create_dir_all(&pt_root).unwrap();
    let pt_props = r#"Pkg.UserSrc=false
Pkg.Revision=35.0.1
"#;
    std::fs::write(pt_root.join("source.properties"), pt_props).unwrap();
    assert_eq!(
        crorust::toolchain::catalog::read_platform_tools_version(&pt_root).as_deref(),
        Some("35.0.1")
    );
}

static SDK_TEST_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct EnvVarGuard {
    saved: Vec<(&'static str, Option<String>)>,
}

impl EnvVarGuard {
    fn new(vars: &[&'static str]) -> Self {
        let saved = vars
            .iter()
            .map(|&k| {
                let prev = std::env::var(k).ok();
                std::env::remove_var(k);
                (k, prev)
            })
            .collect();
        Self { saved }
    }

    fn set(&self, key: &'static str, val: &std::path::Path) {
        std::env::set_var(key, val);
    }

    fn set_str(&self, key: &'static str, val: &str) {
        std::env::set_var(key, val);
    }
}

impl Drop for EnvVarGuard {
    fn drop(&mut self) {
        for (k, prev) in &self.saved {
            match prev {
                Some(v) => std::env::set_var(k, v),
                None => std::env::remove_var(k),
            }
        }
    }
}

fn write_test_project(root: &std::path::Path, manifest_toml: &str) {
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(
        root.join("Cargo.toml"),
        r#"[package]
name = "sdk_tier_test"
version = "0.1.0"
edition = "2021"
"#,
    )
    .unwrap();
    std::fs::write(root.join("src/main.rs"), "fn main() {}\n").unwrap();
    std::fs::write(root.join("manifest.toml"), manifest_toml).unwrap();
}

fn make_fake_apple_sdk(dir: &std::path::Path, platform_name: &str) {
    std::fs::create_dir_all(dir.join("usr/include")).unwrap();
    std::fs::create_dir_all(dir.join("usr/lib")).unwrap();
    std::fs::write(
        dir.join("SDKSettings.json"),
        format!("{{\"CanonicalName\":\"{platform_name}\"}}"),
    )
    .unwrap();
}

#[test]
fn test_four_tier_android_sdk_and_ndk_precedence() {
    let _lock = SDK_TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let env_guard = EnvVarGuard::new(&[
        "CRORUST_DISABLE_HOST_SDK_DISCOVERY",
        "CRORUST_ANDROID_SDK",
        "ANDROID_HOME",
        "ANDROID_SDK_ROOT",
        "CRORUST_ANDROID_NDK",
        "ANDROID_NDK_ROOT",
        "ANDROID_NDK_HOME",
        "NDK_HOME",
    ]);

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let cache = root.join("cache");

    // Tier 4 host SDK + NDK
    let ndk_ver = crorust::toolchain::catalog::ToolCatalog::get_ndk().version;
    let host_sdk = root.join("host_android_sdk");
    let host_ndk = host_sdk.join("ndk").join(ndk_ver.as_ref());
    std::fs::create_dir_all(host_sdk.join("platforms/android-35")).unwrap();
    std::fs::write(host_sdk.join("platforms/android-35/android.jar"), b"").unwrap();
    std::fs::create_dir_all(host_ndk.join("usr/lib")).unwrap();
    env_guard.set("ANDROID_HOME", &host_sdk);

    // Tier 3 cached SDK + NDK (with .complete)
    let cached_sdk = cache.join("Android.sdk");
    std::fs::create_dir_all(cached_sdk.join("platforms/android-35")).unwrap();
    std::fs::write(cached_sdk.join("platforms/android-35/.complete"), b"").unwrap();

    // Without Tier 1 or Tier 2, Tier 3 hermetic cache must beat Tier 4 ANDROID_HOME!
    write_test_project(
        root,
        &format!(
            "[toolchain]\ncache_dir = \"{}\"\n",
            cache.display().to_string().replace('\\', "/")
        ),
    );
    let args = crorust::ProjectBuildArguments::parse_from([
        "crorust",
        "--platform",
        "android",
        "--manifest-path",
        root.join("Cargo.toml").to_str().unwrap(),
    ]);
    let ctx = crorust::SessionExecutionContext::new(args).unwrap();
    let cached_ndk = cache
        .join("tools")
        .join(ctx.host_triple())
        .join("ndk")
        .join(ndk_ver.as_ref());
    std::fs::create_dir_all(cached_ndk.join("usr/lib")).unwrap();
    std::fs::write(cached_ndk.join(".complete"), b"").unwrap();
    assert_eq!(
        ctx.locate_android_sdk(),
        dunce::simplified(&cached_sdk).to_path_buf(),
        "Tier 3 hermetic cache must beat Tier 4 ANDROID_HOME"
    );
    assert_eq!(
        ctx.resolve_android_ndk(),
        dunce::simplified(&cached_ndk).to_path_buf(),
        "Tier 3 hermetic NDK cache must beat Tier 4 host NDK"
    );

    // Tier 2 env var must beat Tier 3 cache
    let tier2_sdk = root.join("tier2_sdk");
    let tier2_ndk = root.join("tier2_ndk");
    std::fs::create_dir_all(&tier2_sdk).unwrap();
    std::fs::create_dir_all(tier2_ndk.join("usr/lib")).unwrap();
    env_guard.set("CRORUST_ANDROID_SDK", &tier2_sdk);
    env_guard.set("CRORUST_ANDROID_NDK", &tier2_ndk);
    assert_eq!(ctx.locate_android_sdk(), tier2_sdk);
    assert_eq!(
        ctx.resolve_android_ndk(),
        dunce::simplified(&tier2_ndk).to_path_buf()
    );

    // Tier 1 manifest.toml must beat Tier 2 env var
    let tier1_sdk = root.join("tier1_sdk");
    let tier1_ndk = root.join("tier1_ndk");
    std::fs::create_dir_all(&tier1_sdk).unwrap();
    std::fs::create_dir_all(tier1_ndk.join("usr/lib")).unwrap();
    write_test_project(
        root,
        &format!(
            "[toolchain]\ncache_dir = \"{}\"\n\n[android]\nsdk = \"{}\"\nndk = \"{}\"\n",
            cache.display().to_string().replace('\\', "/"),
            tier1_sdk.display().to_string().replace('\\', "/"),
            tier1_ndk.display().to_string().replace('\\', "/"),
        ),
    );
    let args_t1 = crorust::ProjectBuildArguments::parse_from([
        "crorust",
        "--platform",
        "android",
        "--manifest-path",
        root.join("Cargo.toml").to_str().unwrap(),
    ]);
    let ctx_t1 = crorust::SessionExecutionContext::new(args_t1).unwrap();
    assert_eq!(
        ctx_t1.locate_android_sdk(),
        dunce::simplified(&tier1_sdk).to_path_buf()
    );
    assert_eq!(
        ctx_t1.resolve_android_ndk(),
        dunce::simplified(&tier1_ndk).to_path_buf()
    );

    // Remove .complete from Tier 3 -> falls back to Tier 4 host discovery when Tier 1 & 2 absent
    env_guard.set_str("CRORUST_ANDROID_SDK", "");
    env_guard.set_str("CRORUST_ANDROID_NDK", "");
    std::fs::remove_file(cached_sdk.join("platforms/android-35/.complete")).unwrap();
    std::fs::remove_file(cached_ndk.join(".complete")).unwrap();
    assert_eq!(
        ctx.locate_android_sdk(),
        dunce::simplified(&host_sdk).to_path_buf(),
        "Incomplete Tier 3 Android SDK must fall back to Tier 4 host discovery"
    );
    assert_eq!(
        ctx.resolve_android_ndk(),
        dunce::simplified(&host_ndk).to_path_buf(),
        "Incomplete Tier 3 Android NDK must fall back to Tier 4 host discovery"
    );
}

#[test]
fn test_four_tier_windows_macos_and_ios_simulator_sdk_precedence() {
    let _lock = SDK_TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let env_guard = EnvVarGuard::new(&[
        "CRORUST_DISABLE_HOST_SDK_DISCOVERY",
        "CRORUST_WINDOWS_SDK",
        "CRORUST_MACOS_SDK",
        "MACOSX_SDK_PATH",
        "CRORUST_IOS_SIMULATOR_SDK",
        "IPHONESIMULATOR_SDK_PATH",
    ]);
    env_guard.set_str("CRORUST_DISABLE_HOST_SDK_DISCOVERY", "1");

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let cache = root.join("cache");

    // Windows: requested sdk_version = "10.0.19041.0" with .complete.x86_64 must beat catalog version
    let win_requested = cache.join("sysroots/Windows.sdk/10.0.19041.0");
    let win_catalog = cache.join("sysroots/Windows.sdk/10.0.22621.0");
    std::fs::create_dir_all(&win_requested).unwrap();
    std::fs::create_dir_all(&win_catalog).unwrap();
    std::fs::write(win_requested.join(".complete.x86_64"), b"").unwrap();
    std::fs::write(win_catalog.join(".complete"), b"").unwrap();

    write_test_project(
        root,
        &format!(
            "[toolchain]\ncache_dir = \"{}\"\n\n[windows]\nsdk_version = \"10.0.19041.0\"\n",
            cache.display().to_string().replace('\\', "/")
        ),
    );
    let args_win = crorust::ProjectBuildArguments::parse_from([
        "crorust",
        "--platform",
        "windows",
        "--manifest-path",
        root.join("Cargo.toml").to_str().unwrap(),
    ]);
    let ctx_win = crorust::SessionExecutionContext::new(args_win).unwrap();
    assert_eq!(
        ctx_win.resolve_windows_sdk(),
        dunce::simplified(&win_requested).to_path_buf(),
        "Windows SDK Tier 3 must check windows_cfg.sdk_version() before catalog default"
    );

    let win_env = root.join("win_env_sdk");
    std::fs::create_dir_all(&win_env).unwrap();
    env_guard.set("CRORUST_WINDOWS_SDK", &win_env);
    assert_eq!(ctx_win.resolve_windows_sdk(), win_env);

    // macOS & iOS Simulator: Tier 1 manifest must beat Tier 2 env var
    let mac_tier1 = root.join("MacOSX.t1.sdk");
    let mac_tier2 = root.join("MacOSX.t2.sdk");
    let sim_tier1 = root.join("iPhoneSimulator.t1.sdk");
    let sim_tier2 = root.join("iPhoneSimulator.t2.sdk");
    make_fake_apple_sdk(&mac_tier1, "macosx");
    make_fake_apple_sdk(&mac_tier2, "macosx");
    make_fake_apple_sdk(&sim_tier1, "iphonesimulator");
    make_fake_apple_sdk(&sim_tier2, "iphonesimulator");

    env_guard.set("CRORUST_MACOS_SDK", &mac_tier2);
    env_guard.set("CRORUST_IOS_SIMULATOR_SDK", &sim_tier2);

    write_test_project(
        root,
        &format!(
            "[toolchain]\ncache_dir = \"{}\"\n\n[macos]\nsdk = \"{}\"\n\n[ios]\nsdk = \"{}\"\n",
            cache.display().to_string().replace('\\', "/"),
            mac_tier1.display().to_string().replace('\\', "/"),
            sim_tier1.display().to_string().replace('\\', "/"),
        ),
    );

    let args_mac = crorust::ProjectBuildArguments::parse_from([
        "crorust",
        "--platform",
        "macos",
        "--manifest-path",
        root.join("Cargo.toml").to_str().unwrap(),
    ]);
    let ctx_mac = crorust::SessionExecutionContext::new(args_mac).unwrap();
    assert_eq!(
        ctx_mac.resolve_macos_sdk(),
        dunce::simplified(&mac_tier1).to_path_buf()
    );

    let args_ios = crorust::ProjectBuildArguments::parse_from([
        "crorust",
        "--platform",
        "ios",
        "--manifest-path",
        root.join("Cargo.toml").to_str().unwrap(),
    ]);
    let ctx_ios = crorust::SessionExecutionContext::new(args_ios).unwrap();
    assert_eq!(
        ctx_ios.resolve_ios_simulator_sdk(),
        dunce::simplified(&sim_tier1).to_path_buf(),
        "Tier 1 manifest.ios.sdk must beat Tier 2 CRORUST_IOS_SIMULATOR_SDK"
    );
}

#[test]
fn test_ambient_android_ndk_env_is_tier4_and_version_checked() {
    let _lock = SDK_TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let env_guard = EnvVarGuard::new(&[
        "CRORUST_DISABLE_HOST_SDK_DISCOVERY",
        "CRORUST_ANDROID_NDK",
        "ANDROID_NDK_ROOT",
        "ANDROID_NDK_HOME",
        "NDK_HOME",
    ]);

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let cache = root.join("cache");

    // Simulate a GitHub Actions runner exporting preinstalled NDK 27.2 in ANDROID_NDK_ROOT.
    let ambient_ndk = root.join("runner_ndk_27");
    std::fs::create_dir_all(ambient_ndk.join("usr/lib")).unwrap();
    std::fs::write(
        ambient_ndk.join("source.properties"),
        "Pkg.Desc = Android NDK\nPkg.Revision = 27.2.12479018\n",
    )
    .unwrap();
    env_guard.set("ANDROID_NDK_ROOT", &ambient_ndk);

    // Prepare a pinned older NDK 26.3 inside the manifest-configured SDK.
    let custom_sdk = root.join("custom_sdk");
    let pinned_ndk = custom_sdk.join("ndk").join("26.3.11579264");
    std::fs::create_dir_all(pinned_ndk.join("usr/lib")).unwrap();
    std::fs::write(
        pinned_ndk.join("source.properties"),
        "Pkg.Desc = Android NDK\nPkg.Revision = 26.3.11579264\n",
    )
    .unwrap();

    write_test_project(
        root,
        &format!(
            "[toolchain]\ncache_dir = \"{}\"\n\n[android]\nsdk = \"{}\"\nndk_version = \"26.3.11579264\"\n",
            cache.display().to_string().replace('\\', "/"),
            custom_sdk.display().to_string().replace('\\', "/"),
        ),
    );
    let args = crorust::ProjectBuildArguments::parse_from([
        "crorust",
        "--platform",
        "android",
        "--manifest-path",
        root.join("Cargo.toml").to_str().unwrap(),
    ]);
    let ctx = crorust::SessionExecutionContext::new(args).unwrap();

    // 1. Pinned ndk_version must reject mismatched ambient ANDROID_NDK_ROOT and select sdk/ndk/26.3.
    assert_eq!(
        ctx.resolve_android_ndk(),
        dunce::simplified(&pinned_ndk).to_path_buf(),
        "Ambient ANDROID_NDK_ROOT (27.2) must not override pinned ndk_version 26.3"
    );

    // 2. With host discovery disabled, ambient ANDROID_NDK_ROOT must be ignored completely.
    env_guard.set_str("CRORUST_DISABLE_HOST_SDK_DISCOVERY", "1");
    assert!(
        ctx.resolve_android_ndk().starts_with(&cache),
        "Host discovery disabled must ignore ambient ANDROID_NDK_ROOT and fall back to cache path"
    );
    env_guard.set_str("CRORUST_DISABLE_HOST_SDK_DISCOVERY", "");

    // 3. Tier 3 hermetic cache must beat ambient ANDROID_NDK_ROOT even when versions match.
    let cached_ndk = cache
        .join("tools")
        .join(ctx.host_triple())
        .join("ndk")
        .join("26.3.11579264");
    std::fs::create_dir_all(cached_ndk.join("usr/lib")).unwrap();
    std::fs::write(cached_ndk.join(".complete"), b"").unwrap();
    assert_eq!(
        ctx.resolve_android_ndk(),
        dunce::simplified(&cached_ndk).to_path_buf(),
        "Tier 3 hermetic NDK cache must beat Tier 4 host SDK and ambient ANDROID_NDK_ROOT"
    );
}
