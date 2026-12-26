use crate::config::{AndroidPlatformConfig, GradleConfig, RepositoryEntry};
use crate::core::env::SessionExecutionContext;
use crate::core::target::{PackageFormat, TargetArch, TargetOpt, TargetPlatform};
use crate::task;
use anyhow::{Context, Result};
use crorust_android::AndroidAbi;
use std::path::{Path, PathBuf};

pub fn generate_adaptive_icon_manifest(
    background_drawable: &str,
    foreground_drawable: &str,
    monochrome_drawable: Option<&str>,
) -> String {
    let mut xml = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
    xml.push_str("<adaptive-icon xmlns:android=\"http://schemas.android.com/apk/res/android\">\n");
    xml.push_str(&format!(
        "    <background android:drawable=\"@mipmap/{background_drawable}\"/>\n"
    ));
    xml.push_str(&format!(
        "    <foreground android:drawable=\"@mipmap/{foreground_drawable}\"/>\n"
    ));
    if let Some(mono) = monochrome_drawable {
        xml.push_str(&format!(
            "    <monochrome android:drawable=\"@mipmap/{mono}\"/>\n"
        ));
    }
    xml.push_str("</adaptive-icon>\n");
    xml
}

pub fn escape_groovy_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 8);
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            other => out.push(other),
        }
    }
    out
}

pub fn generate_root_build_gradle(android: &AndroidPlatformConfig) -> String {
    let agp = escape_groovy_string(android.agp_version());
    let kotlin = escape_groovy_string(android.kotlin_version());

    [
        "// Automatically synthesized by crorust - DO NOT EDIT MANUALLY",
        "plugins {",
        &format!("    id 'com.android.application' version '{agp}' apply false"),
        &format!("    id 'com.android.library' version '{agp}' apply false"),
        &format!("    id 'org.jetbrains.kotlin.android' version '{kotlin}' apply false"),
        "}",
        "",
        "task clean(type: Delete) {",
        "    delete rootProject.buildDir",
        "}",
        "",
    ]
    .join("\n")
}

pub fn generate_settings_gradle(android: &AndroidPlatformConfig) -> String {
    generate_settings_gradle_with_env(android, |k| std::env::var(k).ok())
}

pub fn generate_settings_gradle_with_env<F>(
    android: &AndroidPlatformConfig,
    env_lookup: F,
) -> String
where
    F: Fn(&str) -> Option<String>,
{
    let mut repos = String::new();

    if android.repositories.is_empty() {
        repos.push_str("        google()\n        mavenCentral()\n");
    } else {
        for repo_entry in &android.repositories {
            match repo_entry {
                RepositoryEntry::Standard { standard } => match standard.as_str() {
                    "google" => repos.push_str("        google()\n"),
                    "mavenCentral" => repos.push_str("        mavenCentral()\n"),
                    "gradlePluginPortal" => repos.push_str("        gradlePluginPortal()\n"),
                    unknown => {
                        tracing::warn!("Unrecognized standard repository `{unknown}`; skipping");
                    }
                },
                RepositoryEntry::Maven {
                    maven,
                    username_env,
                    password_env,
                } => {
                    let sanitized_url = escape_groovy_string(maven);
                    if let (Some(u_name), Some(p_name)) = (username_env, password_env) {
                        let user = env_lookup(u_name).unwrap_or_default();
                        let pass = env_lookup(p_name).unwrap_or_default();
                        if !user.is_empty() || !pass.is_empty() {
                            // Never write plaintext secrets to settings.gradle on disk; emit
                            // System.getenv(...) so Gradle reads credentials from the environment.
                            let esc_u_env = escape_groovy_string(u_name);
                            let esc_p_env = escape_groovy_string(p_name);
                            repos.push_str(&format!(
                                "        maven {{\n            url '{sanitized_url}'\n            credentials {{\n                username = System.getenv('{esc_u_env}') ?: ''\n                password = System.getenv('{esc_p_env}') ?: ''\n            }}\n        }}\n"
                            ));
                            continue;
                        }
                    }
                    repos.push_str(&format!("        maven {{ url '{sanitized_url}' }}\n"));
                }
            }
        }
    }

    [
        "// Automatically synthesized by crorust - DO NOT EDIT MANUALLY",
        "pluginManagement {",
        "    repositories {",
        "        gradlePluginPortal()",
        "        google()",
        "        mavenCentral()",
        "    }",
        "}",
        "dependencyResolutionManagement {",
        "    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)",
        "    repositories {",
        &repos,
        "    }",
        "}",
        "",
        "include ':app'",
        "",
    ]
    .join("\n")
}

pub fn generate_gradle_properties(gradle: Option<&GradleConfig>) -> String {
    let jvm_opt = gradle
        .map(|g| g.resolved_jvm_args())
        .unwrap_or("-Xmx2048m -Dfile.encoding=UTF-8");
    let clean_jvm = escape_groovy_string(jvm_opt);

    [
        "# Automatically synthesized by crorust - DO NOT EDIT MANUALLY",
        &format!("org.gradle.jvmargs={clean_jvm}"),
        "android.useAndroidX=true",
        "android.nonTransitiveRClass=true",
        "",
    ]
    .join("\n")
}

struct IconDensitySpec {
    bucket: &'static str,
    dimension: u32,
}

const ICON_DENSITIES: &[IconDensitySpec] = &[
    IconDensitySpec {
        bucket: "mdpi",
        dimension: 48,
    },
    IconDensitySpec {
        bucket: "hdpi",
        dimension: 72,
    },
    IconDensitySpec {
        bucket: "xhdpi",
        dimension: 96,
    },
    IconDensitySpec {
        bucket: "xxhdpi",
        dimension: 144,
    },
    IconDensitySpec {
        bucket: "xxxhdpi",
        dimension: 192,
    },
];

pub fn gradle_task_for_target(format: PackageFormat, opt: TargetOpt) -> Result<&'static str> {
    match (format, opt) {
        (PackageFormat::Apk, TargetOpt::Debug) => Ok("assembleDebug"),
        (PackageFormat::Apk, TargetOpt::Release) => Ok("assembleRelease"),
        (PackageFormat::Aab, TargetOpt::Debug) => Ok("bundleDebug"),
        (PackageFormat::Aab, TargetOpt::Release) => Ok("bundleRelease"),
        _ => anyhow::bail!("Unsupported package format for Gradle runner"),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn generate_app_build_gradle(
    app_pkg: &str,
    compile_api: u32,
    min_api: u32,
    target_api: u32,
    vcode: u32,
    vname: &str,
    jvm_target: &str,
    configured_asset_dirs: &[String],
    dependencies: &[String],
) -> String {
    let esc_pkg = escape_groovy_string(app_pkg);
    let esc_vname = escape_groovy_string(vname);

    let mut dep_directives = String::new();
    for coordinate in dependencies {
        let esc_coord = escape_groovy_string(coordinate);
        dep_directives.push_str(&format!("    implementation '{esc_coord}'\n"));
    }

    let mut asset_source_set = String::new();
    if !configured_asset_dirs.is_empty() {
        asset_source_set
            .push_str("    sourceSets {\n        main {\n            assets.srcDirs += [\n");
        for dir in configured_asset_dirs {
            let esc_dir = escape_groovy_string(dir);
            asset_source_set.push_str(&format!("                '{esc_dir}',\n"));
        }
        asset_source_set.push_str("            ]\n        }\n    }\n");
    }

    let (jvm_version_token, kotlin_target_token) = match jvm_target {
        "17" => ("JavaVersion.VERSION_17", "17"),
        "11" => ("JavaVersion.VERSION_11", "11"),
        "21" => ("JavaVersion.VERSION_21", "21"),
        _ => ("JavaVersion.VERSION_1_8", "1.8"),
    };

    format!(
        "plugins {{\n    id 'com.android.application'\n    id 'org.jetbrains.kotlin.android'\n}}\n\nandroid {{\n    namespace '{esc_pkg}'\n    compileSdk {compile_api}\n\n    defaultConfig {{\n        applicationId '{esc_pkg}'\n        minSdk {min_api}\n        targetSdk {target_api}\n        versionCode {vcode}\n        versionName '{esc_vname}'\n    }}\n\n    compileOptions {{\n        sourceCompatibility {jvm_version_token}\n        targetCompatibility {jvm_version_token}\n    }}\n\n    kotlinOptions {{\n        jvmTarget = '{kotlin_target_token}'\n    }}\n\n    buildFeatures {{\n        buildConfig = true\n    }}\n\n{asset_source_set}}}\n\ndependencies {{\n{dep_directives}}}\n"
    )
}

fn clean_gradle_staging_dirs(dirs: &[&Path]) -> Result<()> {
    for dir in dirs {
        if dir.exists() {
            std::fs::remove_dir_all(dir).with_context(|| {
                format!(
                    "Failed cleaning stale Gradle staging directory `{}`",
                    dir.display()
                )
            })?;
        }
    }
    Ok(())
}

fn resolve_output_artifact(app_dir: &Path, format: PackageFormat, opt: TargetOpt) -> PathBuf {
    let subfolder = match format {
        PackageFormat::Aab => "bundle",
        PackageFormat::Apk => "apk",
        _ => "output",
    };
    let mode_str = match opt {
        TargetOpt::Debug => "debug",
        TargetOpt::Release => "release",
    };
    let file_leaf = match (format, opt) {
        (PackageFormat::Apk, TargetOpt::Debug) => "app-debug.apk",
        (PackageFormat::Apk, TargetOpt::Release) => "app-release-unsigned.apk",
        (PackageFormat::Aab, TargetOpt::Debug) => "app-debug.aab",
        (PackageFormat::Aab, TargetOpt::Release) => "app-release.aab",
        _ => "app.out",
    };

    app_dir
        .join("build")
        .join("outputs")
        .join(subfolder)
        .join(mode_str)
        .join(file_leaf)
}

/// Resolves Gradle `implementation '...'` dependency coordinates from `manifest.toml`
/// dependencies, pinning versions from `crorust-mvn.lock` when present without ever
/// injecting raw lockfile TOML text into `app/build.gradle`.
pub fn resolve_gradle_dependency_coordinates(
    dependencies: &[String],
    project_root: &Path,
) -> Result<Vec<String>> {
    let lock_path = project_root.join(crorust_mvn::MAVEN_LOCKFILE_NAME);
    let Some(lockfile) = crorust_mvn::MavenLockfile::load(&lock_path)? else {
        return Ok(dependencies.to_vec());
    };

    let mut locked_versions: std::collections::HashMap<(&str, &str), &str> =
        std::collections::HashMap::with_capacity(lockfile.artifacts.len());
    for artifact in &lockfile.artifacts {
        locked_versions
            .entry((artifact.group.as_str(), artifact.name.as_str()))
            .or_insert(artifact.version.as_str());
    }

    let mut resolved = Vec::with_capacity(dependencies.len());
    for dep in dependencies {
        let trimmed = dep.trim();
        let mut parts = trimmed.splitn(3, ':');
        match (parts.next(), parts.next(), parts.next()) {
            (Some(group), Some(artifact), Some(version_spec)) => {
                if let Some(locked_ver) = locked_versions.get(&(group, artifact)) {
                    let ext_suffix = version_spec
                        .split_once('@')
                        .map(|(_, ext)| format!("@{ext}"));
                    resolved.push(format!(
                        "{group}:{artifact}:{locked_ver}{}",
                        ext_suffix.as_deref().unwrap_or("")
                    ));
                } else {
                    resolved.push(trimmed.to_string());
                }
            }
            _ => resolved.push(trimmed.to_string()),
        }
    }
    Ok(resolved)
}

fn sign_gradle_aab(
    staged_pkg: &Path,
    signer: Option<&crorust_common::IdentityKeypair>,
) -> Result<()> {
    let effective = signer.unwrap_or_else(|| crorust_common::IdentityKeypair::debug_identity());
    crorust_android::package::jar_sign::inject_v1_jar_signature_with_options(
        staged_pkg,
        effective,
        &crorust_android::package::jar_sign::JarSignOptions::aab_v1_only(),
    )
}

pub fn build(
    env: &SessionExecutionContext,
    libraries: Vec<(AndroidAbi, PathBuf)>,
    destination_package: &Path,
    signing: Option<&crate::core::plan::SigningMaterial>,
) -> Result<()> {
    let root_build_dir = env.target_platform_dir();
    let project_dir = root_build_dir.join("gradle");
    let app_mod_dir = project_dir.join("app");
    let src_main_dir = app_mod_dir.join("src").join("main");
    let kt_dest = src_main_dir.join("kotlin");
    let jni_dest = src_main_dir.join("jniLibs");
    let res_dest = src_main_dir.join("res");
    let assets_dest = src_main_dir.join("assets");

    clean_gradle_staging_dirs(&[&kt_dest, &jni_dest, &res_dest, &assets_dest])?;
    let _ = std::fs::remove_dir_all(project_dir.join("baseAssets"));
    std::fs::create_dir_all(&kt_dest)?;
    let android_cfg = env.manifest_config().android_platform_config();

    std::fs::write(
        project_dir.join("build.gradle"),
        generate_root_build_gradle(android_cfg),
    )?;
    std::fs::write(
        project_dir.join("gradle.properties"),
        generate_gradle_properties(android_cfg.gradle.as_ref()),
    )?;
    std::fs::write(
        project_dir.join("settings.gradle"),
        generate_settings_gradle(android_cfg),
    )?;

    let sdk_loc = env.locate_android_sdk();
    let sdk_clean = dunce::simplified(&sdk_loc);
    let sdk_unix_path = sdk_clean.to_string_lossy().replace('\\', "/");
    std::fs::write(
        project_dir.join("local.properties"),
        format!("sdk.dir={sdk_unix_path}\n"),
    )?;

    let sdk_levels = android_cfg.resolved_sdk_levels();
    let mut app_manifest = android_cfg.manifest.clone();
    let app_pkg = app_manifest.package.take().unwrap_or_default();
    let target_api = app_manifest
        .sdk
        .target_sdk_version
        .take()
        .unwrap_or(sdk_levels.target_sdk);
    let min_api = app_manifest
        .sdk
        .min_sdk_version
        .take()
        .unwrap_or(sdk_levels.min_sdk);
    let vcode = app_manifest.version_code.take().unwrap_or(1);
    let vname = app_manifest
        .version_name
        .take()
        .unwrap_or_else(|| "1.0.0".to_string());
    let compile_api = app_manifest
        .compile_sdk_version
        .take()
        .unwrap_or(sdk_levels.compile_sdk);

    crate::packaging::android::assemble::ensure_release_not_debuggable(env, &app_manifest)?;
    app_manifest.compile_sdk_version = None;
    app_manifest.compile_sdk_version_codename = None;
    app_manifest.platform_build_version_code = None;
    app_manifest.platform_build_version_name = None;
    app_manifest.application.debuggable = None;

    let pkg_res_dir = env.cargo_session().package_root_path().join("res");
    if pkg_res_dir.is_dir() {
        crorust_common::copy_dir_all(&pkg_res_dir, &res_dest)?;
    }
    if app_manifest.application.network_security_config.as_deref()
        == Some("@xml/network_security_config")
    {
        let nsc_dest = res_dest.join("xml").join("network_security_config.xml");
        if !nsc_dest.exists() {
            if let Some(parent) = nsc_dest.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(
                &nsc_dest,
                crorust_android::manifest::manifest_dom::NetworkSecurityConfig::loopback_only(),
            )?;
        }
    }

    let mut configured_asset_dirs = Vec::new();
    for asset_entry in &android_cfg.assets {
        let source_abs = env
            .cargo_session()
            .package_root_path()
            .join(asset_entry.source_path());
        if !source_abs.exists() {
            if asset_entry.is_optional_asset() {
                continue;
            } else {
                anyhow::bail!(
                    "Configured asset path does not exist: `{}`",
                    source_abs.display()
                );
            }
        }

        let custom_target = asset_entry.destination_target();
        if source_abs.is_dir() {
            let is_direct_root = match custom_target {
                Some(t) => t.as_os_str().is_empty() || t == Path::new("."),
                None => source_abs.file_name().is_some_and(|n| n == "assets"),
            };

            if is_direct_root {
                let formatted = source_abs.to_string_lossy().replace('\\', "/");
                configured_asset_dirs.push(formatted);
            } else {
                let leaf = match custom_target {
                    Some(t) => t,
                    None => Path::new(source_abs.file_name().with_context(|| {
                        format!(
                            "Source asset path missing file name: {}",
                            source_abs.display()
                        )
                    })?),
                };
                let target_path = assets_dest.join(leaf);
                crorust_common::safe_symlink_or_copy(&source_abs, &target_path)?;
            }
        } else {
            let destination_leaf = match custom_target {
                Some(t) => {
                    if t.as_os_str().is_empty() || t == Path::new(".") {
                        PathBuf::from(source_abs.file_name().with_context(|| {
                            format!(
                                "Source asset path missing file name: {}",
                                source_abs.display()
                            )
                        })?)
                    } else {
                        t.to_path_buf()
                    }
                }
                None => PathBuf::from(source_abs.file_name().with_context(|| {
                    format!(
                        "Source asset path missing file name: {}",
                        source_abs.display()
                    )
                })?),
            };
            let target_path = assets_dest.join(destination_leaf);
            crorust_common::safe_symlink_or_copy(&source_abs, &target_path)?;
        }
    }

    let effective_deps = resolve_gradle_dependency_coordinates(
        &android_cfg.dependencies,
        env.cargo_session().package_root_path(),
    )?;
    let build_gradle_body = generate_app_build_gradle(
        &app_pkg,
        compile_api,
        min_api,
        target_api,
        vcode,
        &vname,
        android_cfg.jvm_target(),
        &configured_asset_dirs,
        &effective_deps,
    );

    if let Some(icon_asset) = env.app_icon_path() {
        let mut raster = crorust_common::RasterResizer::open(icon_asset)?;
        raster.optimize();
        let anydpi_folder = res_dest.join("mipmap-anydpi-v26");
        std::fs::create_dir_all(&anydpi_folder)?;
        let icon_manifest = generate_adaptive_icon_manifest(
            "ic_launcher_background",
            "ic_launcher_foreground",
            Some("ic_launcher_monochrome"),
        );
        std::fs::write(
            anydpi_folder.join("ic_launcher.xml"),
            icon_manifest.as_bytes(),
        )?;

        let constraints: Vec<crorust_common::TransformConstraint> = ICON_DENSITIES
            .iter()
            .map(|spec| crorust_common::TransformConstraint::new(spec.dimension))
            .collect();
        let rendered = raster.render_batch_parallel(&constraints)?;
        for (spec, (_, png_bytes)) in ICON_DENSITIES.iter().zip(rendered) {
            let target_dir = res_dest.join(format!("mipmap-{}", spec.bucket));
            std::fs::create_dir_all(&target_dir)?;
            for variant_tag in ["background", "foreground", "monochrome"] {
                std::fs::write(
                    target_dir.join(format!("ic_launcher_{variant_tag}.png")),
                    &png_bytes,
                )?;
            }
        }
        app_manifest.application.icon = Some("@mipmap/ic_launcher".into());
    }

    std::fs::write(app_mod_dir.join("build.gradle"), build_gradle_body)?;
    std::fs::write(
        src_main_dir.join("AndroidManifest.xml"),
        app_manifest.to_xml_string()?,
    )?;

    copy_android_kotlin_sources(&env.android_kotlin_source_dirs(), &kt_dest)?;

    for (target_triple, lib_path) in libraries {
        let fname = lib_path.file_name().context("invalid lib leaf")?;
        let abi_folder = jni_dest.join(target_triple.as_str());
        std::fs::create_dir_all(&abi_folder)?;
        std::fs::copy(&lib_path, abi_folder.join(fname))?;
    }

    let build_format = env.build_target().package_format();
    let build_opt = env.build_target().optimization_profile();
    let runner_task = gradle_task_for_target(build_format, build_opt)?;

    let host_os = TargetPlatform::detect_host()?;
    let host_cpu = TargetArch::detect_host()?;

    let jdk_home = if let Some(found) = env.locate_java_jdk() {
        found
    } else if let Some(artifact) =
        crate::toolchain::catalog::ToolCatalog::get_jdk(host_os, host_cpu)
    {
        let manager = crate::toolchain::manager::ToolManager::new(env)?;
        manager.ensure_tool(&artifact)?
    } else {
        anyhow::bail!("Compatible Java Development Kit missing from environment");
    };

    let gradle_cfg = env
        .manifest_config()
        .android_platform_config()
        .gradle
        .as_ref();
    let gradle_version = gradle_cfg
        .map(|g| g.resolved_version())
        .unwrap_or(crate::config::DEFAULT_GRADLE_VERSION);
    let custom_distribution_url = gradle_cfg.and_then(|g| g.distribution_url.as_deref());

    let (gradle_root, gradle_binary) = if let Some(url) = custom_distribution_url {
        let manager = crate::toolchain::manager::ToolManager::new(env)?;
        use sha2::{Digest, Sha256};
        let url_hash = hex::encode(&Sha256::digest(url.as_bytes())[..4]);
        let dest_dir = env
            .cache_directory()
            .join("tools")
            .join("gradle")
            .join(format!("custom-{}-{}", gradle_version, url_hash));
        manager.ensure_dynamic_zip(
            &format!("gradle-{}", gradle_version),
            url,
            &dest_dir,
            gradle_cfg.and_then(|g| g.distribution_sha256.as_deref()),
        )?;
        let bin_name = if cfg!(target_os = "windows") {
            "gradle.bat"
        } else {
            "gradle"
        };
        let direct_bin = dest_dir.join("bin").join(bin_name);
        if direct_bin.is_file() {
            (dest_dir, direct_bin)
        } else {
            let mut nested = None;
            for entry in std::fs::read_dir(&dest_dir)? {
                let p = entry?.path();
                if p.is_dir() && p.join("bin").join(bin_name).is_file() {
                    nested = Some(p);
                    break;
                }
            }
            let nested = nested.with_context(|| {
                format!(
                    "Custom Gradle distribution from `{}` did not contain `bin/{}` under {}",
                    url,
                    bin_name,
                    dest_dir.display()
                )
            })?;
            let bin_path = nested.join("bin").join(bin_name);
            (nested, bin_path)
        }
    } else if let Some(gradle_desc) =
        crate::toolchain::catalog::ToolCatalog::get_gradle(gradle_version)
    {
        let bin_name = if cfg!(target_os = "windows") {
            "gradle.bat"
        } else {
            "gradle"
        };
        let manager = crate::toolchain::manager::ToolManager::new(env)?;
        if let Some(extracted) = manager.find_installed(&gradle_desc) {
            let bin_path = extracted.join("bin").join(bin_name);
            (extracted, bin_path)
        } else if !env.is_offline() {
            let extracted = manager.ensure_tool(&gradle_desc)?;
            let bin_path = extracted.join("bin").join(bin_name);
            (extracted, bin_path)
        } else if let Ok(bin) = which::which("gradle") {
            let real = dunce::canonicalize(&bin).unwrap_or(bin);
            let root = real
                .parent()
                .and_then(|p| p.parent())
                .map(|p| p.to_path_buf())
                .unwrap_or_else(|| real.clone());
            (root, real)
        } else {
            anyhow::bail!(
                "Offline mode enabled: Gradle `{}` is not cached and `gradle` is not on PATH.",
                gradle_version
            );
        }
    } else if let Ok(bin) = which::which("gradle") {
        let real = dunce::canonicalize(&bin).unwrap_or(bin);
        let root = real
            .parent()
            .and_then(|p| p.parent())
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| real.clone());
        (root, real)
    } else {
        anyhow::bail!(
            "Gradle version `{}` is not in the built-in catalog (supported: 8.7, 8.8) and \
             `gradle` was not found on PATH. Set `[android.gradle] distribution_url` to use a \
             custom Gradle archive.",
            gradle_version
        );
    };

    let mut execution = crorust_common::create_platform_command(&gradle_binary);
    if env.is_offline() {
        execution.arg("--offline");
    }
    execution.arg(runner_task);

    let mut synthesizer = crate::toolchain::env::EnvSynthesizer::new();
    synthesizer
        .prepend_path(jdk_home.join("bin"))
        .prepend_path(gradle_root.join("bin"))
        .set_var("JAVA_HOME", &jdk_home)
        .set_var("ANDROID_HOME", &sdk_loc)
        .set_var("ANDROID_SDK_ROOT", &sdk_loc);

    synthesizer.apply(&mut execution)?;
    execution.current_dir(&project_dir);

    task::run(&mut execution)?;

    let compiled_file = resolve_output_artifact(&app_mod_dir, build_format, build_opt);
    let dest_parent = destination_package
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(dest_parent)?;
    let mut staged_guard = crorust_common::TempPathGuard::new(
        crorust_common::unique_temp_path(dest_parent, ".gradle-pkg"),
    );
    let staged_pkg = staged_guard.path().to_path_buf();
    std::fs::copy(&compiled_file, &staged_pkg).with_context(|| {
        format!(
            "Failed staging Gradle output `{}` to `{}`",
            compiled_file.display(),
            staged_pkg.display()
        )
    })?;
    let owned_signing;
    let effective_signing = match signing {
        Some(s) => s,
        None => {
            owned_signing = env.signing_material();
            &owned_signing
        }
    };
    if build_format == PackageFormat::Aab {
        let signing_opts = crate::packaging::android::assemble::resolve_apk_signing_options(
            env,
            min_api,
            effective_signing,
        )?;
        sign_gradle_aab(&staged_pkg, signing_opts.primary_signer.as_ref())?;
    } else if build_opt == TargetOpt::Release {
        let signing_opts = crate::packaging::android::assemble::resolve_apk_signing_options(
            env,
            min_api,
            effective_signing,
        )?;
        crorust_android::sign_apk_with_options(&staged_pkg, &signing_opts)?;
    }
    crorust_common::fs::atomic_replace_file(&staged_pkg, destination_package)?;
    staged_guard.disarm();
    Ok(())
}

fn copy_android_kotlin_sources(source_dirs: &[PathBuf], kt_dest: &Path) -> Result<()> {
    for kt_src_dir in source_dirs {
        if !kt_src_dir.exists() {
            continue;
        }
        for entry_res in walkdir::WalkDir::new(kt_src_dir) {
            let entry = entry_res.with_context(|| {
                format!(
                    "Failed walking Kotlin source directory `{}`",
                    kt_src_dir.display()
                )
            })?;
            if !entry.file_type().is_file() {
                continue;
            }
            let is_jvm_source = entry
                .path()
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|ext| ext == "kt" || ext == "java");
            if !is_jvm_source {
                continue;
            }
            if let Ok(rel) = entry.path().strip_prefix(kt_src_dir) {
                let target = kt_dest.join(rel);
                if let Some(parent) = target.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::copy(entry.path(), &target)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_adaptive_icon_manifest_structure() {
        let xml = generate_adaptive_icon_manifest("bg", "fg", Some("mono"));
        assert!(xml.starts_with("<?xml version=\"1.0\" encoding=\"utf-8\"?>"));
        assert!(xml.contains(
            "<adaptive-icon xmlns:android=\"http://schemas.android.com/apk/res/android\">"
        ));
        assert!(xml.contains("<background android:drawable=\"@mipmap/bg\"/>"));
        assert!(xml.contains("<foreground android:drawable=\"@mipmap/fg\"/>"));
        assert!(xml.contains("<monochrome android:drawable=\"@mipmap/mono\"/>"));
        assert!(xml.ends_with("</adaptive-icon>\n"));

        let xml_no_mono = generate_adaptive_icon_manifest("bg2", "fg2", None);
        assert!(!xml_no_mono.contains("<monochrome"));
    }

    #[test]
    fn test_gradle_task_for_target_selects_exact_variant() {
        assert_eq!(
            gradle_task_for_target(PackageFormat::Apk, TargetOpt::Debug).unwrap(),
            "assembleDebug"
        );
        assert_eq!(
            gradle_task_for_target(PackageFormat::Apk, TargetOpt::Release).unwrap(),
            "assembleRelease"
        );
        assert_eq!(
            gradle_task_for_target(PackageFormat::Aab, TargetOpt::Debug).unwrap(),
            "bundleDebug"
        );
        assert_eq!(
            gradle_task_for_target(PackageFormat::Aab, TargetOpt::Release).unwrap(),
            "bundleRelease"
        );
    }

    #[test]
    fn test_generate_app_build_gradle_escapes_groovy_strings() {
        let gradle = generate_app_build_gradle(
            "com.example.o'reilly",
            34,
            23,
            34,
            7,
            "1.0'beta\\2",
            "17",
            &["C:/user's/assets".to_string()],
            &["com.example:lib'a:1.0.0".to_string()],
        );
        assert!(gradle.contains("namespace 'com.example.o\\'reilly'"));
        assert!(gradle.contains("applicationId 'com.example.o\\'reilly'"));
        assert!(gradle.contains("versionName '1.0\\'beta\\\\2'"));
        assert!(gradle.contains("'C:/user\\'s/assets'"));
        assert!(gradle.contains("implementation 'com.example:lib\\'a:1.0.0'"));
    }

    #[test]
    fn test_clean_gradle_staging_dirs_removes_stale_kotlin_and_jni_files() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let kt = tmp.path().join("kotlin");
        let jni = tmp.path().join("jniLibs").join("x86");
        std::fs::create_dir_all(&kt)?;
        std::fs::create_dir_all(&jni)?;
        std::fs::write(kt.join("Stale.kt"), "class Stale")?;
        std::fs::write(jni.join("libstale.so"), b"ELF")?;

        clean_gradle_staging_dirs(&[&kt, &tmp.path().join("jniLibs")])?;
        assert!(!kt.exists());
        assert!(!tmp.path().join("jniLibs").exists());
        Ok(())
    }

    #[test]
    fn test_copy_android_kotlin_sources_includes_generated_and_skips_pro() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let user_kt = tmp.path().join("kotlin");
        let wry_kt = tmp.path().join("generated_kotlin/app/wry");
        let tauri_kt = tmp.path().join("generated_kotlin/app/tauri");
        let dest = tmp.path().join("src/main/kotlin");

        std::fs::create_dir_all(user_kt.join("dev/dioxus/main"))?;
        std::fs::create_dir_all(&wry_kt)?;
        std::fs::create_dir_all(&tauri_kt)?;

        std::fs::write(
            user_kt.join("dev/dioxus/main/MainActivity.kt"),
            "class MainActivity",
        )?;
        std::fs::write(wry_kt.join("WryActivity.kt"), "abstract class WryActivity")?;
        std::fs::write(wry_kt.join("proguard-wry.pro"), "-keep class *")?;
        std::fs::write(
            tauri_kt.join("TauriActivity.kt"),
            "abstract class TauriActivity",
        )?;

        copy_android_kotlin_sources(&[user_kt, wry_kt, tauri_kt], &dest)?;

        assert!(dest.join("dev/dioxus/main/MainActivity.kt").is_file());
        assert!(dest.join("WryActivity.kt").is_file());
        assert!(dest.join("TauriActivity.kt").is_file());
        assert!(!dest.join("proguard-wry.pro").exists());
        Ok(())
    }
}
