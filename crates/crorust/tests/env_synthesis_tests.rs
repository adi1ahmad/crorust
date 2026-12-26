use crorust::toolchain::env::EnvSynthesizer;
use std::path::PathBuf;

#[test]
fn test_env_synthesizer_applies_vars_to_command() {
    let mut synth = EnvSynthesizer::new();
    synth.set_var("TEST_JAVA_HOME", "/test/jdk/home");
    synth.set_var("TEST_ANDROID_HOME", "/test/sdk/home");

    let mut cmd = std::process::Command::new("dummy");
    synth.apply(&mut cmd).unwrap();

    let env_map: std::collections::HashMap<_, _> = cmd
        .get_envs()
        .filter_map(|(k, v)| v.map(|v| (k.to_os_string(), v.to_os_string())))
        .collect();

    assert_eq!(
        env_map
            .get(&std::ffi::OsString::from("TEST_JAVA_HOME"))
            .unwrap(),
        "/test/jdk/home"
    );
    assert_eq!(
        env_map
            .get(&std::ffi::OsString::from("TEST_ANDROID_HOME"))
            .unwrap(),
        "/test/sdk/home"
    );
}

#[test]
fn test_path_delimiters_match_os_rules() {
    let mut synth = EnvSynthesizer::new();
    synth.prepend_path(PathBuf::from("/a"));
    synth.prepend_path(PathBuf::from("/b"));

    let built = synth.build_path().expect("Should build synthesized path");
    let joined_str = built.to_str().expect("Path should be valid string");

    if cfg!(target_os = "windows") {
        assert!(joined_str.contains(';'));
    } else {
        assert!(joined_str.contains(':'));
    }

    let split: Vec<PathBuf> = std::env::split_paths(&built).collect();
    assert_eq!(split[0], PathBuf::from("/a"));
    assert_eq!(split[1], PathBuf::from("/b"));

    let mut cmd = std::process::Command::new("dummy");
    synth
        .apply(&mut cmd)
        .expect("EnvSynthesizer application should succeed");

    let path_val = cmd
        .get_envs()
        .find(|(k, _)| k.to_string_lossy().eq_ignore_ascii_case("PATH"))
        .and_then(|(_, v)| v)
        .expect("PATH must be set on Command");

    let split_cmd: Vec<PathBuf> = std::env::split_paths(&path_val).collect();
    assert_eq!(split_cmd[0], PathBuf::from("/a"));
    assert_eq!(split_cmd[1], PathBuf::from("/b"));
}

#[test]
fn test_android_ndk_host_prebuilt_tag_resolution() -> anyhow::Result<()> {
    let tmp = tempfile::tempdir()?;
    let ndk = tmp.path().join("android-ndk-r30");

    let host_tag = if cfg!(target_os = "windows") {
        "windows-x86_64"
    } else if cfg!(target_os = "macos") {
        "darwin-x86_64"
    } else {
        "linux-x86_64"
    };
    let expected_dir = ndk.join("toolchains/llvm/prebuilt").join(host_tag);
    std::fs::create_dir_all(expected_dir.join("sysroot/usr/lib"))?;

    let resolved = crorust::core::resolve_ndk_sysroot(&ndk);
    assert_eq!(resolved, expected_dir.join("sysroot"));
    Ok(())
}

#[test]
fn test_cargo_config_env_stays_child_only() -> anyhow::Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();

    std::fs::create_dir_all(root.join("src"))?;
    std::fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"env-test-pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )?;
    std::fs::write(root.join("src/main.rs"), "fn main() {}\n")?;

    std::fs::create_dir_all(root.join(".cargo"))?;
    std::fs::write(
        root.join(".cargo/config.toml"),
        "[env]\nFOO_TEST_VAR = \"123\"\nCARGO_TARGET_DIR = \"custom-target\"\n",
    )?;

    let session = crorust::CargoWorkspaceSession::new(
        None,
        None,
        Vec::new(),
        false,
        Some(root.join("Cargo.toml")),
        None,
        false,
    )?;

    assert!(
        std::env::var("FOO_TEST_VAR").is_err(),
        "Cargo [env] must not leak into the host process environment"
    );
    assert!(
        session.target_directory().ends_with("custom-target"),
        "expected target_directory() to end with `custom-target`, got {:?}",
        session.target_directory()
    );

    let unit = crorust::TargetCompilationUnit::new(
        crorust::TargetPlatform::Linux,
        crorust::TargetArch::X64,
        crorust::TargetOpt::Debug,
    );
    let mut env = session.create_compilation_invocation(unit, session.target_directory())?;
    env.finalize_environment()?;

    let envs = env.command_envs_for_test();
    assert!(
        envs.iter()
            .any(|(k, v)| k == "FOO_TEST_VAR" && v.as_deref() == Some("123")),
        "expected FOO_TEST_VAR=123 on child Cargo Command, got: {envs:?}"
    );

    Ok(())
}

#[test]
fn test_macos_entitlements_config_to_plist_value() {
    let mut cfg = crorust::config::MacosEntitlementsConfig::default();
    assert!(cfg.to_plist_value().is_none());

    cfg.app_sandbox = Some(true);
    cfg.network_client = Some(true);
    let plist_val = cfg.to_plist_value().expect("non-empty entitlements");
    let dict = plist_val.as_dictionary().expect("dictionary");
    assert_eq!(
        dict.get("com.apple.security.app-sandbox")
            .and_then(|v| v.as_boolean()),
        Some(true)
    );
    assert_eq!(
        dict.get("com.apple.security.network.client")
            .and_then(|v| v.as_boolean()),
        Some(true)
    );
}

#[test]
fn test_cargo_config_env_does_not_clobber_synthesized_cc_and_linker() -> anyhow::Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    std::fs::create_dir_all(root.join("src"))?;
    std::fs::create_dir_all(root.join(".cargo"))?;
    std::fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"clobber-test\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )?;
    std::fs::write(root.join("src/main.rs"), "fn main() {}\n")?;
    std::fs::write(
        root.join(".cargo/config.toml"),
        "[env]\nCC_aarch64-linux-android = \"/should/not/clobber/cc\"\nCARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER = \"/should/not/clobber/linker\"\n",
    )?;

    let session = crorust::cargo::CargoWorkspaceSession::new(
        None,
        None,
        vec![],
        false,
        Some(root.join("Cargo.toml")),
        None,
        true,
    )?;

    let unit = crorust::TargetCompilationUnit::new(
        crorust::TargetPlatform::Android,
        crorust::TargetArch::Arm64,
        crorust::TargetOpt::Debug,
    );
    let mut env = session.create_compilation_invocation(unit, session.target_directory())?;
    env.export_triple_environment("CC", "/synthesized/clang");
    env.export_target_environment("LINKER", "/synthesized/lld");
    env.finalize_environment()?;

    let envs = env.command_envs_for_test();
    let cc_val = envs
        .iter()
        .find(|(k, _)| k == "CC_aarch64-linux-android")
        .and_then(|(_, v)| v.as_deref())
        .expect("CC_aarch64-linux-android must be set");
    assert_eq!(cc_val, "/synthesized/clang");

    let linker_val = envs
        .iter()
        .find(|(k, _)| k == "CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER")
        .and_then(|(_, v)| v.as_deref())
        .expect("CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER must be set");
    assert_eq!(linker_val, "/synthesized/lld");

    Ok(())
}

#[test]
fn test_arch03_cargo_config_env_does_not_clobber_synthesized_sdkroot() -> anyhow::Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    std::fs::create_dir_all(root.join("src"))?;
    std::fs::create_dir_all(root.join(".cargo"))?;
    std::fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"sdkroot-clobber-test\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )?;
    std::fs::write(root.join("src/main.rs"), "fn main() {}\n")?;
    std::fs::write(
        root.join(".cargo/config.toml"),
        "[env]\nSDKROOT = \"/wrong/sdk/from/cargo/config\"\n",
    )?;

    let session = crorust::cargo::CargoWorkspaceSession::new(
        None,
        None,
        vec![],
        false,
        Some(root.join("Cargo.toml")),
        None,
        true,
    )?;

    let unit = crorust::TargetCompilationUnit::new(
        crorust::TargetPlatform::Macos,
        crorust::TargetArch::Arm64,
        crorust::TargetOpt::Debug,
    );
    let mut env = session.create_compilation_invocation(unit, session.target_directory())?;
    env.set_env_var("SDKROOT", "/synthesized/MacOSX.sdk");
    env.finalize_environment()?;

    let envs = env.command_envs_for_test();
    let sdkroot_val = envs
        .iter()
        .find(|(k, _)| k == "SDKROOT")
        .and_then(|(_, v)| v.as_deref())
        .expect("SDKROOT must be present on child Cargo Command");
    assert_eq!(
        sdkroot_val, "/synthesized/MacOSX.sdk",
        "Non-forced .cargo/config.toml [env] SDKROOT must not clobber synthesized SDKROOT"
    );

    Ok(())
}
