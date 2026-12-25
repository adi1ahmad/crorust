use crorust::toolchain::catalog::ToolCatalog;

#[test]
fn test_desugar_catalog_artifacts() {
    let libs = ToolCatalog::get_desugar_jdk_libs("2.1.4")
        .expect("desugar_jdk_libs 2.1.4 artifact must be present in catalog");
    assert_eq!(libs.version, "2.1.4");
    assert_eq!(libs.name, "desugar_jdk_libs");
    assert_eq!(
        libs.sha256,
        "d7604feeef3a771d5d616b68fcc2c42f516243311ea286cfd41e1962829a6d28"
    );
    assert!(libs.url.ends_with("desugar_jdk_libs-2.1.4.jar"));

    let config = ToolCatalog::get_desugar_jdk_libs_config("2.1.4")
        .expect("desugar_jdk_libs_configuration 2.1.4 artifact must be present in catalog");
    assert_eq!(config.version, "2.1.4");
    assert_eq!(config.name, "desugar_jdk_libs_configuration");
    assert_eq!(
        config.sha256,
        "5d770c1ba225c2cdf09086bf662954ae765ee481f901b02cd7b1dc3c8077c3f4"
    );
    assert!(config
        .url
        .ends_with("desugar_jdk_libs_configuration-2.1.4.jar"));

    let all_artifacts = ToolCatalog::all_known_artifacts();
    assert!(
        all_artifacts.iter().any(|a| a.name == "desugar_jdk_libs"),
        "desugar_jdk_libs must be included in all_known_artifacts()"
    );
    assert!(
        all_artifacts
            .iter()
            .any(|a| a.name == "desugar_jdk_libs_configuration"),
        "desugar_jdk_libs_configuration must be included in all_known_artifacts()"
    );

    let expected_libs_hash =
        ToolCatalog::expected_sha256_for_filename("desugar_jdk_libs-2.1.4.jar");
    assert_eq!(
        expected_libs_hash,
        Some("d7604feeef3a771d5d616b68fcc2c42f516243311ea286cfd41e1962829a6d28")
    );
}

#[test]
fn test_r8_catalog_contains_modern_compiler() {
    let r8_artifact = ToolCatalog::get_r8("9.5.26")
        .expect("r8 9.5.26 must be present in catalog for modern desugaring and metadata parsing");
    assert_eq!(r8_artifact.name, "r8");
    assert_eq!(r8_artifact.version, "9.5.26");
    assert!(r8_artifact.url.ends_with("r8-9.5.26.jar"));
}

#[test]
fn test_desugar_configuration_contains_conversion_classes() -> anyhow::Result<()> {
    use sha2::{Digest, Sha256};
    use std::borrow::Cow;
    use std::io::Write;

    let tmp = tempfile::tempdir()?;
    let downloads_dir = tmp.path().join("download");
    std::fs::create_dir_all(&downloads_dir)?;

    let mut config = ToolCatalog::get_desugar_jdk_libs_config("2.1.4")
        .expect("desugar_jdk_libs_configuration 2.1.4 must exist");
    let jar_path = downloads_dir.join(config.archive_filename());

    {
        let file = std::fs::File::create(&jar_path)?;
        let mut zip = zip::ZipWriter::new(file);
        let opts = zip::write::SimpleFileOptions::default();

        zip.start_file("META-INF/desugar/d8/desugar.json", opts)?;
        zip.write_all(br#"{"configuration_format_version":100}"#)?;

        zip.start_file("j$/time/TimeConversions.class", opts)?;
        zip.write_all(b"\xCA\xFE\xBA\xBE\x00\x00\x00\x3D")?;

        zip.finish()?;
    }

    let jar_bytes = std::fs::read(&jar_path)?;
    let sha_hex = hex::encode(Sha256::digest(&jar_bytes));
    config.sha256 = Cow::Owned(sha_hex);

    let mgr = crorust::toolchain::ToolManager::with_cache_dir(
        tmp.path().to_path_buf(),
        "x86_64-unknown-linux-gnu",
        None,
        true,
    )?;
    let extracted_dir = mgr.ensure_tool(&config)?;

    let desugar_json_path = extracted_dir
        .join("META-INF")
        .join("desugar")
        .join("d8")
        .join("desugar.json");
    assert!(
        desugar_json_path.is_file(),
        "desugar.json must be extracted"
    );
    assert_eq!(
        std::fs::read_to_string(&desugar_json_path)?,
        r#"{"configuration_format_version":100}"#
    );

    let conv_class_path = extracted_dir
        .join("j$")
        .join("time")
        .join("TimeConversions.class");
    assert!(
        conv_class_path.is_file(),
        "j$/time/TimeConversions.class must be extracted"
    );
    let class_bytes = std::fs::read(&conv_class_path)?;
    assert!(class_bytes.starts_with(b"\xCA\xFE\xBA\xBE"));

    Ok(())
}
