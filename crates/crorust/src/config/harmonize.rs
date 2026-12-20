use super::{GradleConfig, ManifestConfig, DEFAULT_ANDROID_CONFIG_CHANGES};
use crate::cargo::manifest::{CargoPackageManifest, CargoPackageSection, WorkspaceInheritable};
use crate::core::target::TargetOpt;
use anyhow::{Context, Result};
use crorust_android::manifest::{
    ActivityComponentDescriptor, AndroidIntentFilterDescriptor, AndroidMetaDataDescriptor,
};
use crorust_android::AndroidVersionCode;
use std::path::Path;

impl ManifestConfig {
    pub fn harmonize_with_cargo_package(
        &mut self,
        manifest_package: &CargoPackageSection,
        workspace_manifest: Option<&CargoPackageManifest>,
        opt: TargetOpt,
        project_root: &Path,
        workspace_root: Option<&Path>,
    ) -> Result<()> {
        let is_game = self.android.game_activity();

        if is_game && self.android.gradle.is_none() {
            self.android.gradle = Some(GradleConfig::default());
        }
        if is_game {
            let has_games_activity = self
                .android
                .dependencies
                .iter()
                .any(|d| d.starts_with("androidx.games:games-activity"));

            if !has_games_activity {
                let target_ver = if let Some(v) = self.android.explicit_game_activity_version() {
                    v.to_string()
                } else {
                    let detected = crate::android::detect_android_activity_version(
                        project_root,
                        workspace_root,
                    );
                    crate::android::resolve_recommended_games_activity_version(detected.as_deref())
                        .to_string()
                };

                let game_act = format!("androidx.games:games-activity:{}", target_ver);
                self.android.dependencies.push(game_act);
            }

            let has_appcompat = self
                .android
                .dependencies
                .iter()
                .any(|d| d.starts_with("androidx.appcompat:appcompat"));

            if !has_appcompat {
                let appcompat = "androidx.appcompat:appcompat:1.7.0".to_string();
                self.android.dependencies.push(appcompat);
            }
        }

        let pkg_version = match &manifest_package.version {
            WorkspaceInheritable::Value(v) => v.clone(),
            WorkspaceInheritable::Inherited { workspace: true } => {
                let ws_pkg = workspace_manifest
                    .and_then(|m| m.workspace.as_ref())
                    .and_then(|w| w.package.as_ref())
                    .context("Root workspace manifest lacks `[workspace.package]` table")?;
                ws_pkg
                    .version
                    .clone()
                    .context("Missing `workspace.package.version` in root manifest")?
            }
            WorkspaceInheritable::Inherited { workspace: false } => {
                anyhow::bail!("Unscoped workspace inheritance not allowed")
            }
        };

        let pkg_desc = match &manifest_package.description {
            Some(WorkspaceInheritable::Value(d)) => d.clone(),
            Some(WorkspaceInheritable::Inherited { workspace: true }) => {
                let ws_pkg = workspace_manifest
                    .and_then(|m| m.workspace.as_ref())
                    .and_then(|w| w.package.as_ref())
                    .context("Root workspace manifest lacks `[workspace.package]` table")?;
                ws_pkg
                    .description
                    .clone()
                    .context("Missing `workspace.package.description` in root manifest")?
            }
            Some(WorkspaceInheritable::Inherited { workspace: false }) => {
                anyhow::bail!("Unscoped workspace inheritance not allowed")
            }
            None => String::new(),
        };

        let effective_display_name = self
            .name
            .clone()
            .unwrap_or_else(|| manifest_package.name.clone());
        let effective_version = self.version.clone().unwrap_or_else(|| pkg_version.clone());

        self.harmonize_android_manifest(
            manifest_package,
            &effective_display_name,
            &effective_version,
            opt,
            is_game,
        );

        self.harmonize_ios_plist(
            manifest_package,
            &effective_display_name,
            &effective_version,
        );

        self.harmonize_macos_plist(
            manifest_package,
            &effective_display_name,
            &effective_version,
        );

        self.harmonize_windows_manifest(
            manifest_package,
            &effective_display_name,
            &effective_version,
            &pkg_desc,
        );

        Ok(())
    }

    fn harmonize_android_manifest(
        &mut self,
        pkg: &CargoPackageSection,
        display_name: &str,
        version: &str,
        opt: TargetOpt,
        is_game: bool,
    ) {
        let configured_activity_name = self.android.activity.as_ref().and_then(|a| a.name.clone());
        let root_version_code = self.version_code;

        let manifest = &mut self.android.manifest;
        manifest
            .package
            .get_or_insert_with(|| format!("com.example.{}", pkg.name.replace('-', "_")));

        manifest
            .version_name
            .get_or_insert_with(|| version.to_string());
        if manifest.version_code.is_none() {
            if let Some(code) = root_version_code {
                manifest.version_code = Some(code);
            } else if let Ok(parsed_code) = AndroidVersionCode::from_semver(version) {
                manifest.version_code = Some(parsed_code.to_code(1));
            }
        }

        let min_api = self.android.min_sdk.unwrap_or(21);
        let target_api = self.android.target_sdk.unwrap_or(34);
        let compile_api = self.android.compile_sdk.unwrap_or(35.max(target_api));

        manifest.compile_sdk_version.get_or_insert(compile_api);
        manifest
            .platform_build_version_code
            .get_or_insert(compile_api);
        manifest.sdk.target_sdk_version.get_or_insert(target_api);
        manifest.sdk.min_sdk_version.get_or_insert(min_api);

        let app = &mut manifest.application;
        app.label.get_or_insert_with(|| display_name.to_string());
        if is_game {
            app.theme
                .get_or_insert_with(|| "@style/Theme.AppCompat.NoActionBar".into());
        }
        app.debuggable
            .get_or_insert_with(|| opt == TargetOpt::Debug);
        app.has_code.get_or_insert(is_game);

        if app.activities.is_empty() {
            app.activities.push(ActivityComponentDescriptor::default());
        }
        let act = app.activities.get_mut(0).unwrap();
        act.config_changes
            .get_or_insert_with(|| DEFAULT_ANDROID_CONFIG_CHANGES.join("|"));
        act.launch_mode.get_or_insert_with(|| "singleTop".into());
        act.name.get_or_insert_with(|| {
            configured_activity_name.unwrap_or_else(|| {
                if is_game {
                    String::from("com.google.androidgamesdk.GameActivity")
                } else {
                    String::from("android.app.NativeActivity")
                }
            })
        });
        act.window_soft_input_mode
            .get_or_insert_with(|| "adjustResize".into());
        act.hardware_accelerated.get_or_insert(true);
        act.exported.get_or_insert(true);

        if !act
            .meta_data
            .iter()
            .any(|m| m.name.as_deref() == Some("android.app.lib_name"))
        {
            act.meta_data.push(AndroidMetaDataDescriptor {
                name: Some("android.app.lib_name".to_string()),
                value: Some(pkg.name.replace('-', "_")),
                resource: None,
            });
        }
        if act.intent_filters.is_empty() {
            act.intent_filters
                .push(AndroidIntentFilterDescriptor::launcher());
        }
    }

    fn harmonize_ios_plist(
        &mut self,
        pkg: &CargoPackageSection,
        display_name: &str,
        version: &str,
    ) {
        let min_ver = self.ios.minimum_os_version().to_string();
        let info = &mut self.ios.info;
        if info.bundle_identifier.is_none() {
            info.bundle_identifier = Some(
                self.ios
                    .bundle_identifier
                    .clone()
                    .unwrap_or_else(|| pkg.name.clone()),
            );
        }
        if info.bundle_name.is_none() {
            info.bundle_name = Some(display_name.to_string());
        }
        if info.package_type.is_none() {
            info.package_type = Some("APPL".into());
        }
        if info.short_version_string.is_none() {
            info.short_version_string = Some(version.to_string());
        }
        if info.bundle_version.is_none() {
            info.bundle_version = Some(version.to_string());
        }
        if info.supported_platforms.is_empty() {
            info.supported_platforms.push("iPhoneOS".into());
        }

        info.set_default("DTCompiler", "com.apple.compilers.llvm.clang.1_0");
        info.set_default("DTPlatformBuild", "19C51");
        info.set_default("DTPlatformName", "iphoneos");
        info.set_default("DTPlatformVersion", "15.2");
        info.set_default("DTSDKBuild", "19C51");
        info.set_default("DTSDKName", "iphoneos15.2");
        info.set_default("DTXcode", "1321");
        info.set_default("DTXcodeBuild", "13C100");

        if info.requires_ios.is_none() {
            info.requires_ios = Some(true);
        }
        if info.min_ios_version.is_none() {
            info.min_ios_version = Some(min_ver);
        }
        info.set_default(
            "UIDeviceFamily",
            plist::Value::Array(vec![
                plist::Value::Integer(1.into()),
                plist::Value::Integer(2.into()),
            ]),
        );
        info.set_default("UILaunchStoryboardName", "");
        info.set_default(
            "UIRequiredDeviceCapabilities",
            plist::Value::Array(vec![plist::Value::String("arm64".into())]),
        );

        info.set_default(
            "UISupportedInterfaceOrientations~ipad",
            plist::Value::Array(vec![
                plist::Value::String("UIInterfaceOrientationPortrait".into()),
                plist::Value::String("UIInterfaceOrientationPortraitUpsideDown".into()),
                plist::Value::String("UIInterfaceOrientationLandscapeLeft".into()),
                plist::Value::String("UIInterfaceOrientationLandscapeRight".into()),
            ]),
        );
        info.set_default(
            "UISupportedInterfaceOrientations~iphone",
            plist::Value::Array(vec![
                plist::Value::String("UIInterfaceOrientationPortrait".into()),
                plist::Value::String("UIInterfaceOrientationLandscapeLeft".into()),
                plist::Value::String("UIInterfaceOrientationLandscapeRight".into()),
            ]),
        );
    }

    fn harmonize_macos_plist(
        &mut self,
        pkg: &CargoPackageSection,
        display_name: &str,
        version: &str,
    ) {
        let min_ver = self.macos.minimum_system_version().to_string();
        let info = &mut self.macos.info;
        if info.bundle_identifier.is_none() {
            info.bundle_identifier = Some(
                self.macos
                    .bundle_identifier
                    .clone()
                    .unwrap_or_else(|| pkg.name.clone()),
            );
        }
        if info.bundle_name.is_none() {
            info.bundle_name = Some(display_name.to_string());
        }
        if info.short_version_string.is_none() {
            info.short_version_string = Some(version.to_string());
        }
        if info.bundle_version.is_none() {
            info.bundle_version = Some(version.to_string());
        }
        if info.package_type.is_none() {
            info.package_type = Some("APPL".into());
        }
        if info.min_macos_version.is_none() {
            info.min_macos_version = Some(min_ver);
        }
    }

    fn harmonize_windows_manifest(
        &mut self,
        pkg: &CargoPackageSection,
        display_name: &str,
        version: &str,
        description: &str,
    ) {
        let default_identity_name = sanitize_msix_identity_name(
            self.macos
                .bundle_identifier
                .as_deref()
                .or(self.ios.bundle_identifier.as_deref())
                .or(self.android.manifest.package.as_deref())
                .unwrap_or(&pkg.name),
        );

        let publisher_display = self
            .windows
            .publisher
            .as_deref()
            .map(|dn| {
                dn.split(',')
                    .find_map(|part| part.trim().strip_prefix("CN="))
                    .unwrap_or(dn)
                    .trim()
                    .to_string()
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "CroRust".to_string());

        let m = &mut self.windows.manifest;

        m.identity.name.get_or_insert(default_identity_name);
        m.identity
            .version
            .get_or_insert_with(|| normalize_msix_version(version));

        m.properties
            .display_name
            .get_or_insert_with(|| display_name.to_string());
        m.properties
            .publisher_display_name
            .get_or_insert(publisher_display);
        m.properties
            .logo
            .get_or_insert_with(|| "Assets\\StoreLogo.png".to_string());
        if !description.is_empty() {
            m.properties
                .description
                .get_or_insert_with(|| description.to_string());
        }

        if m.resources.resource.is_empty() {
            m.resources
                .resource
                .push(crorust_windows::ManifestResourceLanguage {
                    language: "en-US".to_string(),
                });
        }

        if m.dependencies.target_device_family.is_empty() {
            m.dependencies
                .target_device_family
                .push(crorust_windows::TargetPlatformFamilyConstraint::default());
        }

        let has_full_trust = m.capabilities.iter().any(|c| {
            matches!(
                c,
                crorust_windows::ManifestCapability::Restricted { name } if name == "runFullTrust"
            )
        });
        if !has_full_trust {
            m.capabilities
                .push(crorust_windows::ManifestCapability::Restricted {
                    name: "runFullTrust".to_string(),
                });
        }

        if m.applications.application.is_empty() {
            m.applications
                .application
                .push(crorust_windows::ManifestApplicationEntry::default());
        }
        let app_entry = &mut m.applications.application[0];
        app_entry.id.get_or_insert_with(|| "App".to_string());
        app_entry
            .entry_point
            .get_or_insert_with(|| "Windows.FullTrustApplication".to_string());

        let visual = app_entry
            .visual_elements
            .get_or_insert_with(crorust_windows::ManifestVisualElements::default);
        visual
            .display_name
            .get_or_insert_with(|| display_name.to_string());
        visual.description.get_or_insert_with(|| {
            if description.is_empty() {
                display_name.to_string()
            } else {
                description.to_string()
            }
        });
        visual
            .background_color
            .get_or_insert_with(|| "transparent".to_string());
        visual
            .square_150x150_logo
            .get_or_insert_with(|| "Assets\\Square150x150Logo.png".to_string());
        visual
            .square_44x44_logo
            .get_or_insert_with(|| "Assets\\Square44x44Logo.png".to_string());
    }
}

/// Sanitizes an arbitrary package or bundle identifier into a schema-valid Windows MSIX
/// `Identity/@Name` (`[-.A-Za-z0-9]{3,50}`).
fn sanitize_msix_identity_name(raw: &str) -> String {
    let mut cleaned: String = raw
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '.' || ch == '-' {
                ch
            } else {
                '-'
            }
        })
        .collect();
    cleaned = cleaned.trim_matches(['.', '-']).to_string();
    if cleaned.len() < 3 {
        if cleaned.is_empty() {
            cleaned = "crorust.app".to_string();
        } else {
            cleaned.push_str("-app");
        }
    }
    if cleaned.len() > 50 {
        cleaned.truncate(50);
        cleaned = cleaned.trim_end_matches(['.', '-']).to_string();
    }
    cleaned
}

/// Normalizes a SemVer string (e.g. `"2.3.4"` or `"2.3.4-rc.1"`) into the 4-part
/// `Major.Minor.Build.Revision` format required by Windows MSIX `Identity/@Version`.
fn normalize_msix_version(semver: &str) -> String {
    let core = semver.split(['-', '+']).next().unwrap_or(semver).trim();
    let mut parts: Vec<u16> = core
        .split('.')
        .filter_map(|seg| seg.parse::<u16>().ok())
        .take(4)
        .collect();
    if parts.is_empty() {
        return semver.to_string();
    }
    while parts.len() < 4 {
        parts.push(0);
    }
    format!("{}.{}.{}.{}", parts[0], parts[1], parts[2], parts[3])
}
