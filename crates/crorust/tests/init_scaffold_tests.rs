use crorust::commands::template::{ProjectNames, ScaffoldEngine, TemplateVariant};
use std::fs;
use std::path::Path;
use tempfile::tempdir;

#[test]
fn test_project_names_transformations() {
    let names = ProjectNames::new("my-cool-game").expect("valid name");
    assert_eq!(names.raw, "my-cool-game");
    assert_eq!(names.kebab, "my-cool-game");
    assert_eq!(names.snake, "my_cool_game");
    assert_eq!(names.pascal, "MyCoolGame");
    assert_eq!(names.title, "My Cool Game");
    assert_eq!(names.package_id, "com.example.my_cool_game");
    assert_eq!(names.jni_symbol_prefix, "com_example_my_1cool_1game");
}

#[test]
fn test_invalid_and_reserved_names_rejected() {
    assert!(ProjectNames::new("").is_err());
    assert!(ProjectNames::new("   ").is_err());

    assert!(ProjectNames::new("123app").is_err());

    assert!(ProjectNames::new("app$name").is_err());
    assert!(ProjectNames::new("my app").is_err());

    assert!(ProjectNames::new("fn").is_err());
    assert!(ProjectNames::new("struct").is_err());
    assert!(ProjectNames::new("match").is_err());
    assert!(ProjectNames::new("crate").is_err());
    assert!(ProjectNames::new("super").is_err());

    assert!(ProjectNames::new("con").is_err());
    assert!(ProjectNames::new("prn").is_err());
    assert!(ProjectNames::new("aux").is_err());
    assert!(ProjectNames::new("nul").is_err());
    assert!(ProjectNames::new("com1").is_err());
}

#[test]
fn test_scaffold_generation_from_template() {
    let temp = tempdir().expect("create temp dir");
    let project_dir = temp.path().join("sandbox_app");

    let names = ProjectNames::new("sandbox_app").unwrap();
    ScaffoldEngine::new(&names, &project_dir).execute().unwrap();

    assert!(
        !project_dir.join("template.toml").exists(),
        "template.toml must never leak into scaffolded project"
    );

    let cargo_str = fs::read_to_string(project_dir.join("Cargo.toml")).unwrap();
    let cargo_val: toml::Value = toml::from_str(&cargo_str).expect("Cargo.toml must be valid TOML");
    assert_eq!(
        cargo_val["package"]["name"].as_str().unwrap(),
        "sandbox-app"
    );

    let manifest_str = fs::read_to_string(project_dir.join("manifest.toml")).unwrap();
    let manifest_val: toml::Value =
        toml::from_str(&manifest_str).expect("manifest.toml must be valid TOML");
    assert_eq!(manifest_val["package"].as_str().unwrap(), "sandbox-app");
    assert_eq!(manifest_val["name"].as_str().unwrap(), "sandbox_app");
    assert_eq!(manifest_val["bin"].as_str().unwrap(), "sandbox_app");
    assert_eq!(
        manifest_val["android"]["manifest"]["application"]["label"]
            .as_str()
            .unwrap(),
        "Sandbox App"
    );
    assert_eq!(
        manifest_val["android"]["manifest"]["package"]
            .as_str()
            .unwrap(),
        "com.example.sandbox_app"
    );
    // Invariant 5 comments in manifest.toml must remain untouched
    assert!(
        manifest_str.contains("# name = \"com.example.minimal.MainActivity\""),
        "Commented-out examples in manifest.toml must not be rewritten"
    );

    let kt_str = fs::read_to_string(project_dir.join("kotlin/MainActivity.kt")).unwrap();
    assert!(kt_str.contains("package com.example.sandbox_app"));
    assert!(kt_str.contains("System.loadLibrary(\"sandbox_app\")"));

    let icon_path = project_dir.join("assets/icon.png");
    assert!(icon_path.exists(), "assets/icon.png must exist");
    let png_bytes = fs::read(&icon_path).unwrap();
    assert!(
        png_bytes.len() > 100,
        "assets/icon.png must be non-empty valid image asset"
    );
}

#[test]
fn test_scaffold_preserves_executable_permissions() {
    let temp = tempdir().expect("create temp dir");
    let project_dir = temp.path().join("perm_test_app");

    let names = ProjectNames::new("perm_test_app").unwrap();
    let showcase_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../templates/crorust.ruxt");
    ScaffoldEngine::new_with_variant(&names, &project_dir, TemplateVariant::Showcase)
        .execute_from_dir(&showcase_dir)
        .unwrap();

    let ci_script = project_dir.join("nix/scripts/ci.sh");
    assert!(
        ci_script.exists(),
        "nix/scripts/ci.sh must exist in scaffolded showcase output"
    );

    let snapshot_script = project_dir.join("nix/scripts/check-snapshots.sh");
    assert!(
        snapshot_script.exists(),
        "check-snapshots.sh must exist in scaffolded showcase output"
    );

    let cargo_toml = project_dir.join("Cargo.toml");
    assert!(
        cargo_toml.exists(),
        "Cargo.toml must exist in scaffolded output"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let ci_meta = fs::metadata(&ci_script).unwrap();
        let ci_mode = ci_meta.permissions().mode();
        assert_eq!(
            ci_mode & 0o111,
            0o111,
            "ci.sh should have executable bits set (mode: {:o})",
            ci_mode
        );

        let snap_meta = fs::metadata(&snapshot_script).unwrap();
        let snap_mode = snap_meta.permissions().mode();
        assert_eq!(
            snap_mode & 0o111,
            0o111,
            "check-snapshots.sh should have executable bits set (mode: {:o})",
            snap_mode
        );

        let toml_meta = fs::metadata(&cargo_toml).unwrap();
        let toml_mode = toml_meta.permissions().mode();
        assert_eq!(
            toml_mode & 0o111,
            0,
            "Cargo.toml must not have executable bits set (mode: {:o})",
            toml_mode
        );
    }
}

#[test]
fn test_template_init_entrypoint() {
    let temp = tempdir().expect("create temp dir");
    let minimal_dir = temp.path().join("template_test_app");

    crorust::commands::template::init(
        minimal_dir.to_str().unwrap(),
        TemplateVariant::Minimal,
        true,
    )
    .expect("crorust::commands::template::init (minimal) must succeed");

    for required in [
        "Cargo.toml",
        "Cargo.lock",
        "manifest.toml",
        "src/main.rs",
        "src/lib.rs",
        "kotlin/MainActivity.kt",
        "index.html",
        "assets/icon.png",
        ".gitignore",
        ".vscode/settings.json",
    ] {
        assert!(
            minimal_dir.join(required).exists(),
            "{required} must be generated by minimal init"
        );
    }
}

#[test]
fn test_crlf_line_ending_scaffold_substitution() {
    let temp = tempdir().expect("create temp dir");
    let project_dir = temp.path().join("crlf_app");

    let names = ProjectNames::new("crlf_app").unwrap();

    let minimal_engine =
        ScaffoldEngine::new_with_variant(&names, &project_dir, TemplateVariant::Minimal);
    let mut crlf_minimal =
        "[package]\r\nname = \"crorust-minimal\"\r\nversion = \"0.1.0\"\r\n".to_string();
    minimal_engine.apply_token_substitutions(Path::new("Cargo.toml"), &mut crlf_minimal);
    assert!(
        crlf_minimal.contains("name = \"crlf-app\""),
        "CRLF minimal Cargo.toml must substitute 'name = \"crlf-app\"', got:\n{}",
        crlf_minimal
    );

    let showcase_engine =
        ScaffoldEngine::new_with_variant(&names, &project_dir, TemplateVariant::Showcase);
    let mut crlf_showcase = "[package]\r\nname = \"ruxt\"\r\nversion = \"0.1.0\"\r\n".to_string();
    showcase_engine.apply_token_substitutions(Path::new("Cargo.toml"), &mut crlf_showcase);
    assert!(
        crlf_showcase.contains("name = \"crlf-app\""),
        "CRLF showcase Cargo.toml must substitute 'name = \"crlf-app\"', got:\n{}",
        crlf_showcase
    );
}

fn collect_text_files(root: &Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in fs::read_dir(root).expect("read scaffolded dir").flatten() {
        let path = entry.path();
        let name = entry.file_name();
        if name == ".cache" || name == "target" || name == ".git" {
            continue;
        }
        if path.is_dir() {
            collect_text_files(&path, out);
        } else if path.is_file() {
            out.push(path);
        }
    }
}

#[test]
fn test_all_templates_scaffold_cleanly() {
    use crorust::commands::template::TemplateRegistry;
    use crorust::config::ManifestConfig;

    let variants = [
        TemplateVariant::Minimal,
        TemplateVariant::Showcase,
        TemplateVariant::Bevy,
        TemplateVariant::Slint,
        TemplateVariant::Gpui,
        TemplateVariant::Iced,
        TemplateVariant::Dioxus,
    ];

    for variant in variants {
        let temp = tempdir().expect("create temp dir");
        let dest = temp.path().join("smoke_test_app");

        crorust::commands::template::init(dest.to_str().unwrap(), variant, true)
            .unwrap_or_else(|e| panic!("init failed for {}: {e:#}", variant.display_name()));

        assert!(
            !dest.join("template.toml").exists(),
            "template.toml leaked for {}",
            variant.display_name()
        );

        let manifest_raw = fs::read_to_string(dest.join("manifest.toml")).unwrap();
        let _: ManifestConfig = toml::from_str(&manifest_raw).unwrap_or_else(|e| {
            panic!(
                "manifest.toml failed deny_unknown_fields for {}: {e}",
                variant.display_name()
            )
        });

        let tokens = &TemplateRegistry::get(variant).manifest.tokens;
        let forbidden = [
            tokens.pkg_kebab.as_str(),
            tokens.pkg_snake.as_str(),
            tokens.app_type.as_str(),
            tokens.package_id.as_str(),
        ];

        if variant == TemplateVariant::Showcase {
            let cargo_raw = fs::read_to_string(dest.join("Cargo.toml")).unwrap();
            assert!(
                cargo_raw.contains("name = \"smoke-test-app\""),
                "Showcase Cargo.toml must be rewritten to smoke-test-app"
            );
            assert!(
                manifest_raw.contains("package = \"com.example.smoke_test_app\""),
                "Showcase manifest.toml must be rewritten to com.example.smoke_test_app"
            );
            continue;
        }

        let mut files = Vec::new();
        collect_text_files(&dest, &mut files);
        for file in files {
            if file.file_name().and_then(|n| n.to_str()) == Some("manifest.toml") {
                continue; // Reference comments in minimal/manifest.toml intentionally mention examples
            }
            let Ok(content) = fs::read_to_string(&file) else {
                continue;
            };
            for tok in forbidden {
                assert!(
                    !content.contains(tok),
                    "Leftover token '{tok}' found in '{}' for template '{}'",
                    file.display(),
                    variant.display_name()
                );
            }
        }
    }
}

#[test]
#[ignore = "compiles full upstream framework from scratch; run with --ignored or in scaffolding-smoke-test CI"]
fn test_bevy_clean_template_compiles() {
    let temp = tempdir().expect("create temp dir");
    let dest = temp.path().join("clean_bevy_app");
    crorust::commands::template::init(dest.to_str().unwrap(), TemplateVariant::Bevy, true)
        .expect("bevy init must succeed");

    fs::remove_file(dest.join("src/demo.rs")).expect("remove demo.rs");
    let lib_path = dest.join("src/lib.rs");
    let lib_src = fs::read_to_string(&lib_path).unwrap();
    let cleaned: String = lib_src
        .lines()
        .filter(|l| !l.contains("pub mod demo;") && !l.contains("demo::DemoPlugin"))
        .map(|l| format!("{l}\n"))
        .collect();
    fs::write(&lib_path, cleaned).unwrap();

    let status = std::process::Command::new("cargo")
        .current_dir(&dest)
        .args(["check", "--locked"])
        .status()
        .expect("run cargo check on cleaned bevy app");
    assert!(status.success(), "cleaned bevy template must compile");
}

#[test]
#[ignore = "compiles full upstream framework from scratch; run with --ignored or in scaffolding-smoke-test CI"]
fn test_slint_clean_template_compiles() {
    let temp = tempdir().expect("create temp dir");
    let dest = temp.path().join("clean_slint_app");
    crorust::commands::template::init(dest.to_str().unwrap(), TemplateVariant::Slint, true)
        .expect("slint init must succeed");

    fs::write(
        dest.join("ui/app.slint"),
        "export component AppWindow inherits Window {\n    title: \"Clean Slint App\";\n}\n",
    )
    .unwrap();

    fs::write(
        dest.join("src/lib.rs"),
        "slint::include_modules!();\npub struct CleanSlintApp;\nimpl CleanSlintApp {\n    pub fn run() {\n        let ui = AppWindow::new().unwrap();\n        ui.run().unwrap();\n    }\n}\n",
    )
    .unwrap();

    let status = std::process::Command::new("cargo")
        .current_dir(&dest)
        .args(["check", "--locked"])
        .status()
        .expect("run cargo check on cleaned slint app");
    assert!(status.success(), "cleaned slint template must compile");
}

#[test]
#[ignore = "compiles full upstream framework from scratch; run with --ignored or in scaffolding-smoke-test CI"]
fn test_gpui_clean_template_compiles() {
    let temp = tempdir().expect("create temp dir");
    let dest = temp.path().join("clean_gpui_app");
    crorust::commands::template::init(dest.to_str().unwrap(), TemplateVariant::Gpui, true)
        .expect("gpui init must succeed");

    let status = std::process::Command::new("cargo")
        .current_dir(&dest)
        .args(["check", "--locked"])
        .status()
        .expect("run cargo check on scaffolded gpui app");
    assert!(status.success(), "scaffolded gpui template must compile");
}

#[test]
#[ignore = "compiles full upstream framework from scratch; run with --ignored or in scaffolding-smoke-test CI"]
fn test_iced_clean_template_compiles() {
    let temp = tempdir().expect("create temp dir");
    let dest = temp.path().join("clean_iced_app");
    crorust::commands::template::init(dest.to_str().unwrap(), TemplateVariant::Iced, true)
        .expect("iced init must succeed");

    let status = std::process::Command::new("cargo")
        .current_dir(&dest)
        .args(["check", "--locked"])
        .status()
        .expect("run cargo check on scaffolded iced app");
    assert!(status.success(), "scaffolded iced template must compile");
}

#[test]
#[ignore = "compiles full upstream framework from scratch; run with --ignored or in scaffolding-smoke-test CI"]
fn test_dioxus_clean_template_compiles() {
    let temp = tempdir().expect("create temp dir");
    let dest = temp.path().join("clean_dioxus_app");
    crorust::commands::template::init(dest.to_str().unwrap(), TemplateVariant::Dioxus, true)
        .expect("dioxus init must succeed");

    let manifest = fs::read_to_string(dest.join("manifest.toml")).unwrap();
    assert!(
        manifest.contains("name = \"dev.dioxus.main.MainActivity\""),
        "Dioxus Android manifest must retain dev.dioxus.main.MainActivity"
    );
    assert!(dest
        .join("kotlin/dev/dioxus/main/MainActivity.kt")
        .is_file());

    let status = std::process::Command::new("cargo")
        .current_dir(&dest)
        .args(["check", "--locked"])
        .status()
        .expect("run cargo check on scaffolded dioxus app");
    assert!(status.success(), "scaffolded dioxus template must compile");
}

#[test]
fn test_all_non_embedded_templates_are_packed_in_release_workflow() {
    use crorust::commands::template::TemplateRegistry;

    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let release_yml = fs::read_to_string(repo_root.join(".github/workflows/release.yml"))
        .expect("read release.yml");
    let workspace_toml =
        fs::read_to_string(repo_root.join("Cargo.toml")).expect("read workspace Cargo.toml");

    let uses_dynamic_discovery = release_yml.contains("discover_templates")
        && release_yml.contains("fromJson(needs.verify-release-gate.outputs.template_matrix)");

    for entry in TemplateRegistry::entries() {
        let id = &entry.manifest.template.id;
        assert!(
            workspace_toml.contains(entry.in_tree_rel_dir),
            "Root Cargo.toml [workspace].exclude must include '{}'",
            entry.in_tree_rel_dir
        );
        if !entry.manifest.template.embedded && !uses_dynamic_discovery {
            assert!(
                release_yml.contains(&format!("id: {id}")),
                "release.yml pack-templates matrix is missing non-embedded template '{id}'"
            );
        }
    }
}

#[test]
fn test_scaffold_showcase_preserves_github_template_urls() {
    let temp = tempdir().expect("create temp dir");
    let project_dir = temp.path().join("myapp");

    let names = ProjectNames::new("myapp").unwrap();
    let showcase_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../templates/crorust.ruxt");
    ScaffoldEngine::new_with_variant(&names, &project_dir, TemplateVariant::Showcase)
        .execute_from_dir(&showcase_dir)
        .unwrap();

    let manifest = fs::read_to_string(project_dir.join("manifest.toml")).unwrap();
    assert!(
        manifest.contains("package = \"com.example.myapp\""),
        "Android package_id must be rewritten to com.example.myapp"
    );

    // Every GitHub URL referencing /templates/crorust.ruxt must remain intact.
    let mut found_preserved_url = false;
    for entry in walkdir::WalkDir::new(&project_dir) {
        let entry = entry.unwrap();
        if !entry.file_type().is_file() {
            continue;
        }
        let Ok(content) = fs::read_to_string(entry.path()) else {
            continue;
        };
        assert!(
            !content.contains("templates/com.example.myapp"),
            "GitHub template URL in {} must not be corrupted by package_id replacement",
            entry.path().display()
        );
        if content.contains("/templates/crorust.ruxt") {
            found_preserved_url = true;
        }
    }
    assert!(
        found_preserved_url,
        "expected at least one preserved /templates/crorust.ruxt URL in scaffolded showcase"
    );
}
