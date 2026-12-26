use anyhow::Result;
use crorust_mvn::{
    DependencyRequirement, Download, MavenCoordinates, RepositoryClient, SemverVersion,
};
use std::path::Path;
use std::str::FromStr;

struct OfflineFixtureDownloader;

impl Download for OfflineFixtureDownloader {
    fn download(&self, url: &str, _dest: &Path) -> Result<()> {
        anyhow::bail!("Unexpected network call in offline test: {url}")
    }
}

fn write_metadata(dir: &Path, group: &str, artifact: &str, versions: &[&str]) -> Result<()> {
    let latest = versions.last().copied().unwrap_or("1.0.0");
    let vers_xml: String = versions
        .iter()
        .map(|v| format!("<version>{v}</version>"))
        .collect();
    let xml = format!(
        "<metadata><groupId>{group}</groupId><artifactId>{artifact}</artifactId>\
         <versioning><latest>{latest}</latest><release>{latest}</release>\
         <versions>{vers_xml}</versions></versioning></metadata>"
    );
    std::fs::write(dir.join(format!("{group}-{artifact}.metadata.xml")), xml)?;
    Ok(())
}

fn write_pom_and_jar(
    dir: &Path,
    group: &str,
    artifact: &str,
    version: &str,
    deps: &[(&str, &str, &str)],
) -> Result<()> {
    let deps_xml: String = deps
        .iter()
        .map(|(g, a, v)| {
            format!("<dependency><groupId>{g}</groupId><artifactId>{a}</artifactId><version>{v}</version></dependency>")
        })
        .collect();
    let pom = format!(
        "<project><groupId>{group}</groupId><artifactId>{artifact}</artifactId>\
         <version>{version}</version><packaging>jar</packaging>\
         <dependencies>{deps_xml}</dependencies></project>"
    );
    std::fs::write(dir.join(format!("{group}-{artifact}-{version}.pom")), pom)?;
    std::fs::write(
        dir.join(format!("{group}-{artifact}-{version}.jar")),
        b"PK\x03\x04dummy_jar",
    )?;
    Ok(())
}

#[test]
fn test_pubgrub_diamond_dependency_resolution() -> Result<()> {
    let temp_dir = tempfile::tempdir()?;
    let cache = temp_dir.path();

    write_metadata(cache, "com.example", "lib-a", &["1.0.0"])?;
    write_pom_and_jar(
        cache,
        "com.example",
        "lib-a",
        "1.0.0",
        &[("com.example", "common", "[1.0.0,2.0.0)")],
    )?;

    write_metadata(cache, "com.example", "lib-b", &["1.0.0"])?;
    write_pom_and_jar(
        cache,
        "com.example",
        "lib-b",
        "1.0.0",
        &[("com.example", "common", "[1.5.0,1.8.0]")],
    )?;

    write_metadata(
        cache,
        "com.example",
        "common",
        &["1.0.0", "1.5.0", "1.7.0", "1.9.0"],
    )?;
    for ver in ["1.0.0", "1.5.0", "1.7.0", "1.9.0"] {
        write_pom_and_jar(cache, "com.example", "common", ver, &[])?;
    }

    let mut client =
        RepositoryClient::new(cache.to_path_buf(), OfflineFixtureDownloader)?.with_offline(true);
    client.add_default_repositories();

    let pkg_root = MavenCoordinates::new("com.example", "root");
    let v1_0 = SemverVersion::from_str("1.0.0")?;
    client.add_package(
        pkg_root.clone(),
        v1_0.clone(),
        vec![
            DependencyRequirement::from_str("com.example:lib-a:1.0.0")?,
            DependencyRequirement::from_str("com.example:lib-b:1.0.0")?,
        ],
    )?;

    let resolved = client.resolve(pkg_root, v1_0)?;
    let file_names: Vec<String> = resolved
        .iter()
        .filter_map(|p| p.file_name().and_then(|n| n.to_str()).map(String::from))
        .collect();

    assert_eq!(file_names.len(), 3);
    assert!(file_names.contains(&"com.example-lib-a-1.0.0.jar".to_string()));
    assert!(file_names.contains(&"com.example-lib-b-1.0.0.jar".to_string()));
    assert!(file_names.contains(&"com.example-common-1.7.0.jar".to_string()));

    Ok(())
}

fn write_pom_and_aar(
    dir: &Path,
    group: &str,
    artifact: &str,
    version: &str,
    deps: &[(&str, &str, &str)],
    has_classes_jar: bool,
) -> Result<()> {
    let deps_xml: String = deps
        .iter()
        .map(|(g, a, v)| {
            format!("<dependency><groupId>{g}</groupId><artifactId>{a}</artifactId><version>{v}</version></dependency>")
        })
        .collect();
    let pom = format!(
        "<project><groupId>{group}</groupId><artifactId>{artifact}</artifactId>\
         <version>{version}</version><packaging>aar</packaging>\
         <dependencies>{deps_xml}</dependencies></project>"
    );
    std::fs::write(dir.join(format!("{group}-{artifact}-{version}.pom")), pom)?;

    let aar_path = dir.join(format!("{group}-{artifact}-{version}.aar"));
    let mut zip = crorust_common::BoundaryZipArchive::new(&aar_path)?;
    zip.create_file(
        Path::new("AndroidManifest.xml"),
        crorust_common::ArchiveEntryOptions::Unaligned,
        b"<manifest package=\"com.example\" />",
    )?;

    if has_classes_jar {
        zip.create_file(
            Path::new("classes.jar"),
            crorust_common::ArchiveEntryOptions::Unaligned,
            b"PK\x03\x04dummy_classes",
        )?;
    }

    Ok(())
}

#[test]
fn test_aar_resolution_with_and_without_classes_jar() -> Result<()> {
    let temp_dir = tempfile::tempdir()?;
    let cache = temp_dir.path();

    write_metadata(cache, "androidx.appcompat", "appcompat", &["1.6.1"])?;
    write_pom_and_aar(cache, "androidx.appcompat", "appcompat", "1.6.1", &[], true)?;

    write_metadata(
        cache,
        "androidx.lifecycle",
        "lifecycle-runtime-ktx",
        &["2.11.0"],
    )?;
    write_pom_and_aar(
        cache,
        "androidx.lifecycle",
        "lifecycle-runtime-ktx",
        "2.11.0",
        &[],
        false,
    )?;

    let mut client =
        RepositoryClient::new(cache.to_path_buf(), OfflineFixtureDownloader)?.with_offline(true);
    client.add_default_repositories();

    let root_pkg = MavenCoordinates::new("com.example", "app");
    let root_ver = SemverVersion::from_str("1.0.0")?;
    client.add_package(
        root_pkg.clone(),
        root_ver.clone(),
        vec![
            DependencyRequirement::from_str("androidx.appcompat:appcompat:1.6.1")?,
            DependencyRequirement::from_str("androidx.lifecycle:lifecycle-runtime-ktx:2.11.0")?,
        ],
    )?;

    let resolved = client.resolve(root_pkg, root_ver)?;
    let file_names: Vec<String> = resolved
        .iter()
        .filter_map(|p| p.file_name().and_then(|n| n.to_str()).map(String::from))
        .collect();

    assert_eq!(file_names.len(), 2);
    assert!(file_names.contains(&"androidx.appcompat-appcompat-1.6.1.aar".to_string()));
    assert!(file_names.contains(&"androidx.lifecycle-lifecycle-runtime-ktx-2.11.0.aar".to_string()));

    assert!(!cache
        .join("androidx.appcompat-appcompat-1.6.1.jar")
        .exists());

    assert!(!cache
        .join("androidx.lifecycle-lifecycle-runtime-ktx-2.11.0.jar")
        .exists());

    Ok(())
}

struct MockBatchDownloader {
    pub batch_invocations: std::sync::atomic::AtomicUsize,
}

impl Download for MockBatchDownloader {
    fn download(&self, url: &str, dest: &Path) -> Result<()> {
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if url.ends_with(".pom") {
            let pom_xml = "<project><groupId>test</groupId><artifactId>lib</artifactId><version>1.0.0</version><packaging>aar</packaging></project>";
            std::fs::write(dest, pom_xml)?;
        } else if url.ends_with(".aar") {
            let mut zip = crorust_common::BoundaryZipArchive::new(dest)?;
            zip.create_file(
                Path::new("classes.jar"),
                crorust_common::ArchiveEntryOptions::Unaligned,
                b"Mock Dalvik Bytecode",
            )?;
        } else if url.ends_with("maven-metadata.xml") {
            let meta_xml = "<metadata><groupId>test</groupId><artifactId>lib</artifactId><versioning><release>1.0.0</release><versions><version>1.0.0</version></versions></versioning></metadata>";
            std::fs::write(dest, meta_xml)?;
        } else {
            std::fs::write(dest, b"Mock jar bytes")?;
        }
        Ok(())
    }

    fn download_batch(&self, items: &[crorust_mvn::DownloadBatchItem]) -> Result<()> {
        self.batch_invocations
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        for item in items {
            self.download(&item.url, &item.dest)?;
        }
        Ok(())
    }
}

#[test]
fn test_parallel_batch_artifact_download_and_aar_jar_extraction() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let cache_dir = tmp.path().join("cache");
    std::fs::create_dir_all(&cache_dir)?;

    // Write metadata fixture so PubGrub finds version 1.0.0
    let meta_xml = "<metadata><groupId>test</groupId><artifactId>lib</artifactId><versioning><release>1.0.0</release><versions><version>1.0.0</version></versions></versioning></metadata>";
    std::fs::write(cache_dir.join("test-lib.metadata.xml"), meta_xml)?;

    let downloader = MockBatchDownloader {
        batch_invocations: std::sync::atomic::AtomicUsize::new(0),
    };
    let mut client = RepositoryClient::new(cache_dir.clone(), downloader)?;
    client.add_repository("https://repo1.maven.org/maven2");

    let root_pkg = MavenCoordinates::new("test", "root");
    let root_ver = SemverVersion::from_str("1.0.0")?;
    let dep_req = DependencyRequirement::from_str("test:lib:1.0.0")?;
    client.add_package(root_pkg.clone(), root_ver.clone(), vec![dep_req])?;

    // Execute parallel resolution
    let resolved_files = client.resolve(root_pkg, root_ver)?;
    assert!(
        !resolved_files.is_empty(),
        "Must resolve at least one artifact"
    );

    // Verify AAR artifact was retrieved without colliding `<coord>.jar` extraction
    let expected_aar = cache_dir.join("test-lib-1.0.0.aar");
    assert!(
        expected_aar.exists(),
        "AAR file must exist in cache directory"
    );
    let colliding_jar = cache_dir.join("test-lib-1.0.0.jar");
    assert!(
        !colliding_jar.exists(),
        "AAR resolution must not write a colliding `<group>-<name>-<ver>.jar` file"
    );

    Ok(())
}

struct InMemoryMavenRepo {
    files: std::collections::HashMap<String, Vec<u8>>,
}

impl Download for InMemoryMavenRepo {
    fn download(&self, url: &str, dest: &Path) -> Result<()> {
        if let Some(bytes) = self.files.get(url) {
            std::fs::write(dest, bytes)?;
            Ok(())
        } else {
            anyhow::bail!("404 Not Found: {url}")
        }
    }
}

#[test]
fn test_parent_pom_bom_exclusions_scopes_and_kmp_gradle_module() -> Result<()> {
    let base = "https://repo.test/maven2";
    let mut files = std::collections::HashMap::new();

    // Parent POM defining property and importing BOM
    files.insert(
        format!("{base}/com/example/parent/1.0.0/parent-1.0.0.pom"),
        br#"<project>
            <groupId>com.example</groupId>
            <artifactId>parent</artifactId>
            <version>1.0.0</version>
            <packaging>pom</packaging>
            <properties>
                <bom.ver>2.0.0</bom.ver>
            </properties>
            <dependencyManagement>
                <dependencies>
                    <dependency>
                        <groupId>com.example</groupId>
                        <artifactId>my-bom</artifactId>
                        <version>${bom.ver}</version>
                        <type>pom</type>
                        <scope>import</scope>
                    </dependency>
                </dependencies>
            </dependencyManagement>
        </project>"#
            .to_vec(),
    );

    // BOM managing com.example:managed-leaf:3.1.0
    files.insert(
        format!("{base}/com/example/my-bom/2.0.0/my-bom-2.0.0.pom"),
        br#"<project>
            <groupId>com.example</groupId>
            <artifactId>my-bom</artifactId>
            <version>2.0.0</version>
            <packaging>pom</packaging>
            <dependencyManagement>
                <dependencies>
                    <dependency>
                        <groupId>com.example</groupId>
                        <artifactId>managed-leaf</artifactId>
                        <version>3.1.0</version>
                    </dependency>
                </dependencies>
            </dependencyManagement>
        </project>"#
            .to_vec(),
    );

    // Child lib inheriting from parent:
    // - depends on managed-leaf (version omitted -> comes from BOM!)
    // - depends on provided-only (scope=provided -> must NOT propagate transitively!)
    // - depends on excluded-dep (excluded by app -> must NOT resolve!)
    // - depends on kmp-root:1.0.0 (has Gradle .module redirecting to kmp-jvm:1.0.0!)
    files.insert(
        format!("{base}/com/example/child/maven-metadata.xml"),
        b"<metadata><versioning><versions><version>1.0.0</version></versions></versioning></metadata>".to_vec(),
    );
    files.insert(
        format!("{base}/com/example/child/1.0.0/child-1.0.0.pom"),
        br#"<project>
            <parent>
                <groupId>com.example</groupId>
                <artifactId>parent</artifactId>
                <version>1.0.0</version>
            </parent>
            <artifactId>child</artifactId>
            <dependencies>
                <dependency>
                    <groupId>com.example</groupId>
                    <artifactId>managed-leaf</artifactId>
                </dependency>
                <dependency>
                    <groupId>com.example</groupId>
                    <artifactId>provided-only</artifactId>
                    <version>1.0.0</version>
                    <scope>provided</scope>
                </dependency>
                <dependency>
                    <groupId>com.example</groupId>
                    <artifactId>excluded-dep</artifactId>
                    <version>1.0.0</version>
                </dependency>
                <dependency>
                    <groupId>com.example</groupId>
                    <artifactId>kmp-root</artifactId>
                    <version>1.0.0</version>
                </dependency>
            </dependencies>
        </project>"#
            .to_vec(),
    );
    files.insert(
        format!("{base}/com/example/child/1.0.0/child-1.0.0.jar"),
        b"child-jar".to_vec(),
    );

    // managed-leaf:3.1.0
    files.insert(
        format!("{base}/com/example/managed-leaf/maven-metadata.xml"),
        b"<metadata><versioning><versions><version>3.1.0</version></versions></versioning></metadata>".to_vec(),
    );
    files.insert(
        format!("{base}/com/example/managed-leaf/3.1.0/managed-leaf-3.1.0.pom"),
        b"<project><groupId>com.example</groupId><artifactId>managed-leaf</artifactId><version>3.1.0</version></project>".to_vec(),
    );
    files.insert(
        format!("{base}/com/example/managed-leaf/3.1.0/managed-leaf-3.1.0.jar"),
        b"leaf-jar".to_vec(),
    );

    // kmp-root:1.0.0 (packaging=pom + published-with-gradle-metadata + .module redirecting to kmp-jvm)
    files.insert(
        format!("{base}/com/example/kmp-root/maven-metadata.xml"),
        b"<metadata><versioning><versions><version>1.0.0</version></versions></versioning></metadata>".to_vec(),
    );
    files.insert(
        format!("{base}/com/example/kmp-root/1.0.0/kmp-root-1.0.0.pom"),
        b"<!-- do_not_remove: published-with-gradle-metadata --><project><groupId>com.example</groupId><artifactId>kmp-root</artifactId><version>1.0.0</version><packaging>pom</packaging></project>".to_vec(),
    );
    files.insert(
        format!("{base}/com/example/kmp-root/1.0.0/kmp-root-1.0.0.module"),
        br#"{
            "formatVersion": "1.1",
            "variants": [{
                "name": "jvmRuntimeElements-published",
                "attributes": {
                    "org.gradle.category": "library",
                    "org.gradle.usage": "java-runtime",
                    "org.jetbrains.kotlin.platform.type": "jvm"
                },
                "available-at": {
                    "url": "../../kmp-jvm/1.0.0/kmp-jvm-1.0.0.module",
                    "group": "com.example",
                    "module": "kmp-jvm",
                    "version": "1.0.0"
                }
            }]
        }"#
        .to_vec(),
    );

    // kmp-jvm:1.0.0
    files.insert(
        format!("{base}/com/example/kmp-jvm/maven-metadata.xml"),
        b"<metadata><versioning><versions><version>1.0.0</version></versions></versioning></metadata>".to_vec(),
    );
    files.insert(
        format!("{base}/com/example/kmp-jvm/1.0.0/kmp-jvm-1.0.0.pom"),
        b"<project><groupId>com.example</groupId><artifactId>kmp-jvm</artifactId><version>1.0.0</version></project>".to_vec(),
    );
    files.insert(
        format!("{base}/com/example/kmp-jvm/1.0.0/kmp-jvm-1.0.0.jar"),
        b"kmp-jvm-jar".to_vec(),
    );

    let tmp = tempfile::tempdir()?;
    let mut client = RepositoryClient::new(tmp.path().to_path_buf(), InMemoryMavenRepo { files })?;
    client.add_repository(base);

    let root_pkg = MavenCoordinates::new("com.example", "app");
    let root_ver = SemverVersion::from_str("1.0.0")?;
    let mut child_req = DependencyRequirement::from_str("com.example:child:[1.0.0]")?;
    child_req
        .exclusions
        .exclusions
        .push(crorust_mvn::DependencyExclusion {
            group: "com.example".into(),
            name: "excluded-dep".into(),
        });
    client.add_package(root_pkg.clone(), root_ver.clone(), vec![child_req])?;

    let resolved = client.resolve_detailed(root_pkg, root_ver)?;
    let names: Vec<String> = resolved
        .iter()
        .map(|a| format!("{}:{}", a.coordinate, a.version))
        .collect();

    assert!(names.contains(&"com.example:child:1.0.0".to_string()));
    assert!(names.contains(&"com.example:managed-leaf:3.1.0".to_string()));
    assert!(names.contains(&"com.example:kmp-jvm:1.0.0".to_string()));
    assert!(!names.iter().any(|n| n.contains("provided-only")));
    assert!(!names.iter().any(|n| n.contains("excluded-dep")));

    Ok(())
}

struct PanicDownload;

impl Download for PanicDownload {
    fn download(&self, url: &str, _dest: &Path) -> Result<()> {
        panic!("Offline lockfile replay must NOT hit network (tried {url})");
    }
}

#[test]
fn test_lockfile_roundtrip_and_offline_zero_network_replay() -> Result<()> {
    let base = "https://repo.test/maven2";
    let mut files = std::collections::HashMap::new();
    files.insert(
        format!("{base}/com/acme/widget/maven-metadata.xml"),
        b"<metadata><versioning><versions><version>1.2.3</version></versions></versioning></metadata>".to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/widget/1.2.3/widget-1.2.3.pom"),
        b"<project><groupId>com.acme</groupId><artifactId>widget</artifactId><version>1.2.3</version></project>".to_vec(),
    );
    let jar_bytes = b"deterministic-widget-jar-bytes".to_vec();
    files.insert(
        format!("{base}/com/acme/widget/1.2.3/widget-1.2.3.jar"),
        jar_bytes,
    );

    let tmp = tempfile::tempdir()?;
    let cache_dir = tmp.path().join("mvn-cache");
    let lock_path = tmp.path().join(crorust_mvn::MAVEN_LOCKFILE_NAME);

    // 1. Resolve online and save lockfile
    let mut client = RepositoryClient::new(cache_dir.clone(), InMemoryMavenRepo { files })?;
    client.add_repository(base);
    let root_pkg = MavenCoordinates::new("com.acme", "app");
    let root_ver = SemverVersion::from_str("1.0.0")?;
    client.add_package(
        root_pkg.clone(),
        root_ver.clone(),
        vec![DependencyRequirement::from_str("com.acme:widget:1.2.3")?],
    )?;
    let resolved = client.resolve_detailed(root_pkg, root_ver)?;
    assert_eq!(resolved.len(), 1);
    assert!(resolved[0].sha256.as_ref().is_some_and(|h| h.len() == 64));

    let fp = crorust_mvn::MavenLockfile::compute_root_fingerprint(
        &["com.acme:widget:1.2.3".to_string()],
        &[base.to_string()],
        "2.1.0",
    );
    let mut lock = crorust_mvn::MavenLockfile::from_resolved(fp.clone(), &resolved);
    lock.save(&lock_path)?;

    // 2. Reload lockfile and replay offline with PanicDownload -> 0 network calls!
    let loaded = crorust_mvn::MavenLockfile::load(&lock_path)?.expect("lockfile must exist");
    assert_eq!(loaded.root_fingerprint, fp);
    let offline_client = RepositoryClient::new(cache_dir, PanicDownload)?.with_offline(true);
    let replayed = offline_client.materialize_locked(&loaded)?;
    assert_eq!(replayed.len(), 1);
    assert_eq!(replayed[0].sha256, resolved[0].sha256);
    Ok(())
}

#[test]
fn test_checksum_mismatch_rejects_tampered_artifact() -> Result<()> {
    let base = "https://repo.test/maven2";
    let mut files = std::collections::HashMap::new();
    files.insert(
        format!("{base}/com/acme/tampered/maven-metadata.xml"),
        b"<metadata><versioning><versions><version>1.0.0</version></versions></versioning></metadata>".to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/tampered/1.0.0/tampered-1.0.0.pom"),
        b"<project><groupId>com.acme</groupId><artifactId>tampered</artifactId><version>1.0.0</version></project>".to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/tampered/1.0.0/tampered-1.0.0.jar"),
        b"corrupted-payload".to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/tampered/1.0.0/tampered-1.0.0.jar.sha256"),
        b"0000000000000000000000000000000000000000000000000000000000000000  tampered-1.0.0.jar"
            .to_vec(),
    );

    let tmp = tempfile::tempdir()?;
    let mut client = RepositoryClient::new(tmp.path().to_path_buf(), InMemoryMavenRepo { files })?;
    client.add_repository(base);
    let root_pkg = MavenCoordinates::new("com.acme", "app");
    let root_ver = SemverVersion::from_str("1.0.0")?;
    client.add_package(
        root_pkg.clone(),
        root_ver.clone(),
        vec![DependencyRequirement::from_str("com.acme:tampered:1.0.0")?],
    )?;

    let err = client
        .resolve_detailed(root_pkg, root_ver)
        .expect_err("tampered artifact must fail checksum verification");
    assert!(
        format!("{err:#}").contains("SHA-256 mismatch"),
        "expected SHA-256 mismatch error, got: {err:#}"
    );
    Ok(())
}

struct UnauthorizedDownload;

impl Download for UnauthorizedDownload {
    fn download(&self, url: &str, _dest: &Path) -> Result<()> {
        anyhow::bail!("HTTP 401 Unauthorized fetching {url}")
    }
}

#[test]
fn test_auth_error_401_propagates_instead_of_swallowing() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let mut client = RepositoryClient::new(tmp.path().to_path_buf(), UnauthorizedDownload)?;
    client.add_repository("https://private.corp/maven2");
    let root_pkg = MavenCoordinates::new("com.acme", "app");
    let root_ver = SemverVersion::from_str("1.0.0")?;
    client.add_package(
        root_pkg.clone(),
        root_ver.clone(),
        vec![DependencyRequirement::from_str("com.acme:secret:[1.0.0]")?],
    )?;

    let err = client
        .resolve_detailed(root_pkg, root_ver)
        .expect_err("401 Unauthorized must propagate instead of returning empty POM");
    assert!(
        format!("{err:#}").contains("401"),
        "expected 401 error propagation, got: {err:#}"
    );
    Ok(())
}

#[test]
fn test_sibling_isolated_and_multihop_exclusions() -> Result<()> {
    let base = "https://repo.test/maven2";
    let mut files = std::collections::HashMap::new();

    let add_artifact = |files: &mut std::collections::HashMap<String, Vec<u8>>,
                        g: &str,
                        a: &str,
                        v: &str,
                        deps: &[(&str, &str, &str)]| {
        let gp = g.replace('.', "/");
        files.insert(
            format!("{base}/{gp}/{a}/maven-metadata.xml"),
            format!("<metadata><versioning><versions><version>{v}</version></versions></versioning></metadata>").into_bytes(),
        );
        let deps_xml: String = deps
            .iter()
            .map(|(dg, da, dv)| {
                format!("<dependency><groupId>{dg}</groupId><artifactId>{da}</artifactId><version>{dv}</version></dependency>")
            })
            .collect();
        files.insert(
            format!("{base}/{gp}/{a}/{v}/{a}-{v}.pom"),
            format!("<project><groupId>{g}</groupId><artifactId>{a}</artifactId><version>{v}</version><dependencies>{deps_xml}</dependencies></project>").into_bytes(),
        );
        files.insert(
            format!("{base}/{gp}/{a}/{v}/{a}-{v}.jar"),
            format!("{g}:{a}:{v}").into_bytes(),
        );
    };

    // dep-a -> com.mid:mid -> org.x:only-a (should be excluded multi-hop) + org.z:kept-a (kept)
    add_artifact(
        &mut files,
        "com.app",
        "dep-a",
        "1.0.0",
        &[("com.mid", "mid", "[1.0.0]")],
    );
    add_artifact(
        &mut files,
        "com.mid",
        "mid",
        "1.0.0",
        &[
            ("org.x", "only-a", "[1.0.0]"),
            ("org.z", "kept-a", "[1.0.0]"),
        ],
    );
    add_artifact(&mut files, "org.x", "only-a", "1.0.0", &[]);
    add_artifact(&mut files, "org.z", "kept-a", "1.0.0", &[]);

    // dep-b -> org.x:lib -> org.y:trans (must NOT be affected by dep-a's exclusion on org.x:*)
    add_artifact(
        &mut files,
        "com.app",
        "dep-b",
        "1.0.0",
        &[("org.x", "lib", "[1.0.0]")],
    );
    add_artifact(
        &mut files,
        "org.x",
        "lib",
        "1.0.0",
        &[("org.y", "trans", "[1.0.0]")],
    );
    add_artifact(&mut files, "org.y", "trans", "1.0.0", &[]);

    let tmp = tempfile::tempdir()?;
    let mut client = RepositoryClient::new(tmp.path().to_path_buf(), InMemoryMavenRepo { files })?;
    client.add_repository(base);

    let root_pkg = MavenCoordinates::new("com.app", "root");
    let root_ver = SemverVersion::from_str("1.0.0")?;
    let mut dep_a = DependencyRequirement::from_str("com.app:dep-a:[1.0.0]")?;
    dep_a
        .exclusions
        .exclusions
        .push(crorust_mvn::DependencyExclusion {
            group: "org.x".into(),
            name: "*".into(),
        });
    let dep_b = DependencyRequirement::from_str("com.app:dep-b:[1.0.0]")?;
    client.add_package(root_pkg.clone(), root_ver.clone(), vec![dep_a, dep_b])?;

    let resolved = client.resolve_detailed(root_pkg, root_ver)?;
    let coords: Vec<String> = resolved.iter().map(|a| a.coordinate.to_string()).collect();

    assert!(coords.contains(&"com.app:dep-a".to_string()));
    assert!(coords.contains(&"com.mid:mid".to_string()));
    assert!(coords.contains(&"org.z:kept-a".to_string()));
    assert!(
        !coords.contains(&"org.x:only-a".to_string()),
        "multi-hop exclusion on dep-a must exclude org.x:only-a, got: {coords:?}"
    );
    assert!(
        coords.contains(&"org.x:lib".to_string()),
        "sibling dep-b must still receive org.x:lib, got: {coords:?}"
    );
    assert!(
        coords.contains(&"org.y:trans".to_string()),
        "sibling dep-b must still receive transitive org.y:trans, got: {coords:?}"
    );
    Ok(())
}

#[test]
fn test_parent_dependencies_inherited_and_child_bom_overrides_parent_management() -> Result<()> {
    let base = "https://repo.test/maven2";
    let mut files = std::collections::HashMap::new();

    // Parent POM with <dependencies> and <dependencyManagement>
    files.insert(
        format!("{base}/com/example/parent/1.0.0/parent-1.0.0.pom"),
        br#"<project>
            <groupId>com.example</groupId>
            <artifactId>parent</artifactId>
            <version>1.0.0</version>
            <packaging>pom</packaging>
            <dependencyManagement>
                <dependencies>
                    <dependency>
                        <groupId>com.example</groupId>
                        <artifactId>managed-lib</artifactId>
                        <version>[1.0.0]</version>
                    </dependency>
                </dependencies>
            </dependencyManagement>
            <dependencies>
                <dependency>
                    <groupId>com.example</groupId>
                    <artifactId>parent-dep</artifactId>
                    <version>[1.0.0]</version>
                </dependency>
                <dependency>
                    <groupId>com.example</groupId>
                    <artifactId>overridden-dep</artifactId>
                    <version>[1.0.0]</version>
                </dependency>
            </dependencies>
        </project>"#
            .to_vec(),
    );

    // Child BOM managing managed-lib at [2.0.0] (must override parent's [1.0.0])
    files.insert(
        format!("{base}/com/example/child-bom/1.0.0/child-bom-1.0.0.pom"),
        br#"<project>
            <groupId>com.example</groupId>
            <artifactId>child-bom</artifactId>
            <version>1.0.0</version>
            <packaging>pom</packaging>
            <dependencyManagement>
                <dependencies>
                    <dependency>
                        <groupId>com.example</groupId>
                        <artifactId>managed-lib</artifactId>
                        <version>[2.0.0]</version>
                    </dependency>
                </dependencies>
            </dependencyManagement>
        </project>"#
            .to_vec(),
    );

    // Child POM
    files.insert(
        format!("{base}/com/example/child/maven-metadata.xml"),
        b"<metadata><versioning><versions><version>1.0.0</version></versions></versioning></metadata>".to_vec(),
    );
    files.insert(
        format!("{base}/com/example/child/1.0.0/child-1.0.0.pom"),
        br#"<project>
            <parent>
                <groupId>com.example</groupId>
                <artifactId>parent</artifactId>
                <version>1.0.0</version>
            </parent>
            <artifactId>child</artifactId>
            <dependencyManagement>
                <dependencies>
                    <dependency>
                        <groupId>com.example</groupId>
                        <artifactId>child-bom</artifactId>
                        <version>1.0.0</version>
                        <type>pom</type>
                        <scope>import</scope>
                    </dependency>
                </dependencies>
            </dependencyManagement>
            <dependencies>
                <dependency>
                    <groupId>com.example</groupId>
                    <artifactId>managed-lib</artifactId>
                </dependency>
                <dependency>
                    <groupId>com.example</groupId>
                    <artifactId>overridden-dep</artifactId>
                    <version>[2.0.0]</version>
                </dependency>
            </dependencies>
        </project>"#
            .to_vec(),
    );
    files.insert(
        format!("{base}/com/example/child/1.0.0/child-1.0.0.jar"),
        b"child".to_vec(),
    );

    for (name, versions) in [
        ("parent-dep", vec!["1.0.0"]),
        ("overridden-dep", vec!["1.0.0", "2.0.0"]),
        ("managed-lib", vec!["1.0.0", "2.0.0"]),
    ] {
        let vers_xml: String = versions
            .iter()
            .map(|v| format!("<version>{v}</version>"))
            .collect();
        files.insert(
            format!("{base}/com/example/{name}/maven-metadata.xml"),
            format!(
                "<metadata><versioning><versions>{vers_xml}</versions></versioning></metadata>"
            )
            .into_bytes(),
        );
        for v in versions {
            files.insert(
                format!("{base}/com/example/{name}/{v}/{name}-{v}.pom"),
                format!("<project><groupId>com.example</groupId><artifactId>{name}</artifactId><version>{v}</version></project>").into_bytes(),
            );
            files.insert(
                format!("{base}/com/example/{name}/{v}/{name}-{v}.jar"),
                format!("{name}-{v}").into_bytes(),
            );
        }
    }

    let tmp = tempfile::tempdir()?;
    let mut client = RepositoryClient::new(tmp.path().to_path_buf(), InMemoryMavenRepo { files })?;
    client.add_repository(base);

    let root_pkg = MavenCoordinates::new("com.example", "app");
    let root_ver = SemverVersion::from_str("1.0.0")?;
    client.add_package(
        root_pkg.clone(),
        root_ver.clone(),
        vec![DependencyRequirement::from_str(
            "com.example:child:[1.0.0]",
        )?],
    )?;

    let resolved = client.resolve_detailed(root_pkg, root_ver)?;
    let coords: Vec<String> = resolved
        .iter()
        .map(|a| format!("{}:{}", a.coordinate, a.version))
        .collect();

    assert!(
        coords.contains(&"com.example:parent-dep:1.0.0".to_string()),
        "parent <dependencies> must be inherited, got: {coords:?}"
    );
    assert!(
        coords.contains(&"com.example:overridden-dep:2.0.0".to_string()),
        "child dependency must override parent dependency, got: {coords:?}"
    );
    assert!(
        coords.contains(&"com.example:managed-lib:2.0.0".to_string()),
        "child BOM must override parent <dependencyManagement>, got: {coords:?}"
    );
    Ok(())
}

#[test]
fn test_cache_poisoning_two_call_regression() -> Result<()> {
    let base = "https://repo.test/maven2";
    let mut files = std::collections::HashMap::new();
    files.insert(
        format!("{base}/com/acme/tampered/maven-metadata.xml"),
        b"<metadata><versioning><versions><version>1.0.0</version></versions></versioning></metadata>".to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/tampered/1.0.0/tampered-1.0.0.pom"),
        b"<project><groupId>com.acme</groupId><artifactId>tampered</artifactId><version>1.0.0</version></project>".to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/tampered/1.0.0/tampered-1.0.0.jar"),
        b"corrupted-payload".to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/tampered/1.0.0/tampered-1.0.0.jar.sha256"),
        b"0000000000000000000000000000000000000000000000000000000000000000  tampered-1.0.0.jar"
            .to_vec(),
    );

    let tmp = tempfile::tempdir()?;
    let cache_dir = tmp.path().to_path_buf();
    let expected_jar = cache_dir.join("com.acme-tampered-1.0.0.jar");

    for attempt in 1..=2 {
        let mut client = RepositoryClient::new(
            cache_dir.clone(),
            InMemoryMavenRepo {
                files: files.clone(),
            },
        )?;
        client.add_repository(base);
        let root_pkg = MavenCoordinates::new("com.acme", "app");
        let root_ver = SemverVersion::from_str("1.0.0")?;
        client.add_package(
            root_pkg.clone(),
            root_ver.clone(),
            vec![DependencyRequirement::from_str(
                "com.acme:tampered:[1.0.0]",
            )?],
        )?;

        let err = client
            .resolve_detailed(root_pkg, root_ver)
            .expect_err(&format!(
                "attempt {attempt} must fail checksum verification"
            ));
        assert!(
            format!("{err:#}").contains("SHA-256 mismatch"),
            "attempt {attempt}: expected SHA-256 mismatch, got: {err:#}"
        );
        assert!(
            !expected_jar.exists(),
            "attempt {attempt}: tampered jar must be deleted from cache"
        );
    }
    Ok(())
}

struct RecordingErrorDownload {
    status_err: String,
    requested_urls: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
}

impl Download for RecordingErrorDownload {
    fn download(&self, url: &str, _dest: &Path) -> Result<()> {
        self.requested_urls.lock().unwrap().push(url.to_string());
        anyhow::bail!("{} fetching {url}", self.status_err)
    }
}

#[test]
fn test_http_500_and_non_singleton_401_propagate_without_0_lowest() -> Result<()> {
    for (status_err, expected_token, range) in [
        ("HTTP 500 Internal Server Error", "500", "[1.0.0,2.0.0)"),
        ("HTTP 401 Unauthorized", "401", "[1.0.0,2.0.0)"),
        ("HTTP 404 Not Found", "404", "(,2.0.0)"),
    ] {
        let tmp = tempfile::tempdir()?;
        let requested_urls = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut client = RepositoryClient::new(
            tmp.path().to_path_buf(),
            RecordingErrorDownload {
                status_err: status_err.to_string(),
                requested_urls: requested_urls.clone(),
            },
        )?;
        client.add_repository("https://repo.test/maven2");

        let root_pkg = MavenCoordinates::new("com.acme", "app");
        let root_ver = SemverVersion::from_str("1.0.0")?;
        client.add_package(
            root_pkg.clone(),
            root_ver.clone(),
            vec![DependencyRequirement::from_str(&format!(
                "com.acme:lib:{range}"
            ))?],
        )?;

        let err = client
            .resolve_detailed(root_pkg, root_ver)
            .expect_err(&format!("{status_err} on {range} must return Err"));
        let msg = format!("{err:#}");
        assert!(
            msg.contains(expected_token),
            "expected `{expected_token}` in error for {status_err} on {range}, got: {msg}"
        );
        let urls = requested_urls.lock().unwrap();
        assert!(
            !urls.iter().any(|u| u.contains("0-lowest")),
            "must never request sentinel 0-lowest URL, got: {urls:?}"
        );
    }
    Ok(())
}

#[test]
fn test_pom_parent_cycle_returns_explicit_error() -> Result<()> {
    let base = "https://repo.test/maven2";
    let mut files = std::collections::HashMap::new();
    files.insert(
        format!("{base}/com/acme/cyclic/maven-metadata.xml"),
        b"<metadata><versioning><versions><version>1.0.0</version></versions></versioning></metadata>".to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/cyclic/1.0.0/cyclic-1.0.0.pom"),
        br#"<project>
            <parent>
                <groupId>com.acme</groupId>
                <artifactId>cyclic</artifactId>
                <version>1.0.0</version>
            </parent>
            <groupId>com.acme</groupId>
            <artifactId>cyclic</artifactId>
            <version>1.0.0</version>
        </project>"#
            .to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/cyclic/1.0.0/cyclic-1.0.0.jar"),
        b"cyclic-jar".to_vec(),
    );

    let tmp = tempfile::tempdir()?;
    let mut client = RepositoryClient::new(tmp.path().to_path_buf(), InMemoryMavenRepo { files })?;
    client.add_repository(base);

    let root_pkg = MavenCoordinates::new("com.acme", "app");
    let root_ver = SemverVersion::from_str("1.0.0")?;
    client.add_package(
        root_pkg.clone(),
        root_ver.clone(),
        vec![DependencyRequirement::from_str("com.acme:cyclic:[1.0.0]")?],
    )?;

    let err = client
        .resolve_detailed(root_pkg, root_ver)
        .expect_err("self-referencing parent POM must fail with cycle error");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("cycle") && msg.contains("com.acme:cyclic:1.0.0"),
        "expected cycle error with path, got: {msg}"
    );
    Ok(())
}

#[test]
fn test_warm_vs_cold_lockfile_determinism() -> Result<()> {
    let base = "https://repo.test/maven2";
    let mut files = std::collections::HashMap::new();
    files.insert(
        format!("{base}/com/acme/widget/maven-metadata.xml"),
        b"<metadata><versioning><versions><version>1.2.3</version></versions></versioning></metadata>".to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/widget/1.2.3/widget-1.2.3.pom"),
        b"<project><groupId>com.acme</groupId><artifactId>widget</artifactId><version>1.2.3</version></project>".to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/widget/1.2.3/widget-1.2.3.jar"),
        b"deterministic-widget-jar-bytes".to_vec(),
    );

    let tmp = tempfile::tempdir()?;
    let cache_dir = tmp.path().join("mvn-cache");
    let lock_a_path = tmp.path().join("cold.lock");
    let lock_b_path = tmp.path().join("warm.lock");
    let fp = crorust_mvn::MavenLockfile::compute_root_fingerprint(
        &["com.acme:widget:[1.2.3]".to_string()],
        &[base.to_string()],
        "2.1.0",
    );

    // Cold cache resolution
    {
        let mut client = RepositoryClient::new(
            cache_dir.clone(),
            InMemoryMavenRepo {
                files: files.clone(),
            },
        )?;
        client.add_repository(base);
        let root_pkg = MavenCoordinates::new("com.acme", "app");
        let root_ver = SemverVersion::from_str("1.0.0")?;
        client.add_package(
            root_pkg.clone(),
            root_ver.clone(),
            vec![DependencyRequirement::from_str("com.acme:widget:[1.2.3]")?],
        )?;
        let resolved = client.resolve_detailed(root_pkg, root_ver)?;
        assert!(resolved[0].source_url.is_some());
        let mut lock = crorust_mvn::MavenLockfile::from_resolved(fp.clone(), &resolved);
        lock.save(&lock_a_path)?;
    }

    // Warm cache resolution
    {
        let mut client = RepositoryClient::new(cache_dir, InMemoryMavenRepo { files })?;
        client.add_repository(base);
        let root_pkg = MavenCoordinates::new("com.acme", "app");
        let root_ver = SemverVersion::from_str("1.0.0")?;
        client.add_package(
            root_pkg.clone(),
            root_ver.clone(),
            vec![DependencyRequirement::from_str("com.acme:widget:[1.2.3]")?],
        )?;
        let resolved = client.resolve_detailed(root_pkg, root_ver)?;
        assert!(resolved[0].source_url.is_some());
        let mut lock = crorust_mvn::MavenLockfile::from_resolved(fp, &resolved);
        lock.save(&lock_b_path)?;
    }

    let cold_bytes = std::fs::read_to_string(&lock_a_path)?;
    let warm_bytes = std::fs::read_to_string(&lock_b_path)?;
    assert_eq!(
        cold_bytes, warm_bytes,
        "warm and cold caches must produce byte-identical lockfiles"
    );
    assert!(
        cold_bytes.contains("url = "),
        "lockfile must include source url"
    );
    Ok(())
}

#[test]
fn test_sha1_sidecar_verification_and_offline_lockfile_missing_artifact() -> Result<()> {
    let base = "https://repo.test/maven2";
    let jar_bytes = b"verified-sha1-jar-payload".to_vec();
    let expected_sha1 = {
        use sha1::{Digest, Sha1};
        hex::encode(Sha1::digest(&jar_bytes))
    };

    // 1. Valid .sha1 sidecar succeeds
    {
        let mut files = std::collections::HashMap::new();
        files.insert(
            format!("{base}/com/acme/sha1ok/maven-metadata.xml"),
            b"<metadata><versioning><versions><version>1.0.0</version></versions></versioning></metadata>".to_vec(),
        );
        files.insert(
            format!("{base}/com/acme/sha1ok/1.0.0/sha1ok-1.0.0.pom"),
            b"<project><groupId>com.acme</groupId><artifactId>sha1ok</artifactId><version>1.0.0</version></project>".to_vec(),
        );
        files.insert(
            format!("{base}/com/acme/sha1ok/1.0.0/sha1ok-1.0.0.jar"),
            jar_bytes.clone(),
        );
        files.insert(
            format!("{base}/com/acme/sha1ok/1.0.0/sha1ok-1.0.0.jar.sha1"),
            expected_sha1.as_bytes().to_vec(),
        );

        let tmp = tempfile::tempdir()?;
        let mut client =
            RepositoryClient::new(tmp.path().to_path_buf(), InMemoryMavenRepo { files })?;
        client.add_repository(base);
        let root_pkg = MavenCoordinates::new("com.acme", "app");
        let root_ver = SemverVersion::from_str("1.0.0")?;
        client.add_package(
            root_pkg.clone(),
            root_ver.clone(),
            vec![DependencyRequirement::from_str("com.acme:sha1ok:[1.0.0]")?],
        )?;

        let resolved = client.resolve_detailed(root_pkg, root_ver)?;
        assert_eq!(resolved.len(), 1);

        // 3. Offline lockfile replay with missing artifact on disk must fail cleanly
        let lock = crorust_mvn::MavenLockfile::from_resolved("fp".to_string(), &resolved);
        let empty_cache = tempfile::tempdir()?;
        let offline_client =
            RepositoryClient::new(empty_cache.path().to_path_buf(), PanicDownload)?
                .with_offline(true);
        let err = offline_client
            .materialize_locked(&lock)
            .expect_err("offline materialize_locked with missing artifact must fail");
        assert!(
            format!("{err:#}").contains("Offline mode enabled"),
            "expected offline mode error, got: {err:#}"
        );
    }

    // 2. Mismatched .sha1 sidecar fails and deletes tampered file
    {
        let mut files = std::collections::HashMap::new();
        files.insert(
            format!("{base}/com/acme/sha1bad/maven-metadata.xml"),
            b"<metadata><versioning><versions><version>1.0.0</version></versions></versioning></metadata>".to_vec(),
        );
        files.insert(
            format!("{base}/com/acme/sha1bad/1.0.0/sha1bad-1.0.0.pom"),
            b"<project><groupId>com.acme</groupId><artifactId>sha1bad</artifactId><version>1.0.0</version></project>".to_vec(),
        );
        files.insert(
            format!("{base}/com/acme/sha1bad/1.0.0/sha1bad-1.0.0.jar"),
            jar_bytes,
        );
        files.insert(
            format!("{base}/com/acme/sha1bad/1.0.0/sha1bad-1.0.0.jar.sha1"),
            b"0000000000000000000000000000000000000000".to_vec(),
        );

        let tmp = tempfile::tempdir()?;
        let mut client =
            RepositoryClient::new(tmp.path().to_path_buf(), InMemoryMavenRepo { files })?;
        client.add_repository(base);
        let root_pkg = MavenCoordinates::new("com.acme", "app");
        let root_ver = SemverVersion::from_str("1.0.0")?;
        client.add_package(
            root_pkg.clone(),
            root_ver.clone(),
            vec![DependencyRequirement::from_str("com.acme:sha1bad:[1.0.0]")?],
        )?;

        let err = client
            .resolve_detailed(root_pkg, root_ver)
            .expect_err("mismatched SHA-1 sidecar must fail");
        assert!(
            format!("{err:#}").contains("SHA-1 mismatch"),
            "expected SHA-1 mismatch error, got: {err:#}"
        );
        assert!(
            !tmp.path().join("com.acme-sha1bad-1.0.0.jar").exists(),
            "tampered jar failing SHA-1 must be deleted"
        );
    }

    Ok(())
}

#[test]
fn test_diamond_exclusion_preserves_unexcluded_branch_and_dual_scopes() -> Result<()> {
    use crorust_mvn::DependencyScopeKind;
    use std::collections::HashMap;
    let base = "https://repo.example.test/m2";
    let mut files = HashMap::new();

    // Diamond exclusion: Root -> A (excludes X) -> C -> X, and Root -> B -> C -> X.
    // X must survive because B -> C -> X does not exclude X.
    // Also: Root --(provided)--> P --(compile)--> P_dep (both must stay Provided).
    // Also: Root --(provided)--> Common AND Root --(compile)--> B -> Common (Common must be Compile).
    let poms = [
        (
            "a",
            "<project><groupId>com.acme</groupId><artifactId>a</artifactId><version>1.0.0</version><dependencies><dependency><groupId>com.acme</groupId><artifactId>c</artifactId><version>[1.0.0]</version></dependency></dependencies></project>",
        ),
        (
            "b",
            "<project><groupId>com.acme</groupId><artifactId>b</artifactId><version>1.0.0</version><dependencies><dependency><groupId>com.acme</groupId><artifactId>c</artifactId><version>[1.0.0]</version></dependency><dependency><groupId>com.acme</groupId><artifactId>common</artifactId><version>[1.0.0]</version></dependency></dependencies></project>",
        ),
        (
            "c",
            "<project><groupId>com.acme</groupId><artifactId>c</artifactId><version>1.0.0</version><dependencies><dependency><groupId>com.acme</groupId><artifactId>x</artifactId><version>[1.0.0]</version></dependency></dependencies></project>",
        ),
        (
            "x",
            "<project><groupId>com.acme</groupId><artifactId>x</artifactId><version>1.0.0</version></project>",
        ),
        (
            "p",
            "<project><groupId>com.acme</groupId><artifactId>p</artifactId><version>1.0.0</version><dependencies><dependency><groupId>com.acme</groupId><artifactId>p-dep</artifactId><version>[1.0.0]</version></dependency></dependencies></project>",
        ),
        (
            "p-dep",
            "<project><groupId>com.acme</groupId><artifactId>p-dep</artifactId><version>1.0.0</version></project>",
        ),
        (
            "common",
            "<project><groupId>com.acme</groupId><artifactId>common</artifactId><version>1.0.0</version></project>",
        ),
    ];

    for (name, pom_xml) in poms {
        files.insert(
            format!("{base}/com/acme/{name}/1.0.0/{name}-1.0.0.pom"),
            pom_xml.as_bytes().to_vec(),
        );
        files.insert(
            format!("{base}/com/acme/{name}/1.0.0/{name}-1.0.0.jar"),
            format!("jar-{name}").into_bytes(),
        );
    }

    let tmp = tempfile::tempdir()?;
    let mut client = RepositoryClient::new(tmp.path().to_path_buf(), InMemoryMavenRepo { files })?;
    client.add_repository(base);

    let root_pkg = MavenCoordinates::new("com.acme", "app");
    let root_ver = SemverVersion::from_str("1.0.0")?;

    let mut req_a = DependencyRequirement::from_str("com.acme:a:[1.0.0]")?;
    req_a
        .exclusions
        .exclusions
        .push(crorust_mvn::DependencyExclusion {
            group: "com.acme".to_string(),
            name: "x".to_string(),
        });
    let req_b = DependencyRequirement::from_str("com.acme:b:[1.0.0]")?;
    let mut req_p = DependencyRequirement::from_str("com.acme:p:[1.0.0]")?;
    req_p.scope = Some("provided".to_string());
    let mut req_common = DependencyRequirement::from_str("com.acme:common:[1.0.0]")?;
    req_common.scope = Some("provided".to_string());

    client.add_package(
        root_pkg.clone(),
        root_ver.clone(),
        vec![req_a, req_b, req_p, req_common],
    )?;

    let resolved = client.resolve_detailed(root_pkg, root_ver)?;
    let by_name: HashMap<String, DependencyScopeKind> = resolved
        .iter()
        .map(|a| (a.coordinate.artifact_id().to_string(), a.scope))
        .collect();

    assert_eq!(
        by_name.get("x"),
        Some(&DependencyScopeKind::Compile),
        "Diamond exclusion on A must not drop X required via B -> C -> X"
    );
    assert_eq!(
        by_name.get("p"),
        Some(&DependencyScopeKind::Provided),
        "Direct provided dependency P must be Provided"
    );
    assert_eq!(
        by_name.get("p-dep"),
        Some(&DependencyScopeKind::Provided),
        "Transitive of provided dependency P must stay Provided (not leak into Compile)"
    );
    assert_eq!(
        by_name.get("common"),
        Some(&DependencyScopeKind::Compile),
        "Dual-scoped dependency (provided at root, compile via B) must resolve as Compile"
    );

    Ok(())
}

#[test]
fn test_batch_checksum_failure_purges_all_corrupted_artifacts() -> Result<()> {
    use std::collections::HashMap;
    let base = "https://repo.example.test/m2";
    let mut files = HashMap::new();

    for name in ["bad1", "bad2"] {
        files.insert(
            format!("{base}/com/acme/{name}/1.0.0/{name}-1.0.0.pom"),
            format!("<project><groupId>com.acme</groupId><artifactId>{name}</artifactId><version>1.0.0</version></project>").into_bytes(),
        );
        files.insert(
            format!("{base}/com/acme/{name}/1.0.0/{name}-1.0.0.jar"),
            b"tampered".to_vec(),
        );
        files.insert(
            format!("{base}/com/acme/{name}/1.0.0/{name}-1.0.0.jar.sha256"),
            b"0000000000000000000000000000000000000000000000000000000000000000".to_vec(),
        );
    }

    let tmp = tempfile::tempdir()?;
    let mut client = RepositoryClient::new(tmp.path().to_path_buf(), InMemoryMavenRepo { files })?;
    client.add_repository(base);

    let root_pkg = MavenCoordinates::new("com.acme", "app");
    let root_ver = SemverVersion::from_str("1.0.0")?;
    client.add_package(
        root_pkg.clone(),
        root_ver.clone(),
        vec![
            DependencyRequirement::from_str("com.acme:bad1:[1.0.0]")?,
            DependencyRequirement::from_str("com.acme:bad2:[1.0.0]")?,
        ],
    )?;

    let err = client
        .resolve_detailed(root_pkg, root_ver)
        .expect_err("corrupted batch must fail");
    assert!(format!("{err:#}").contains("SHA-256 mismatch"));
    assert!(
        !tmp.path().join("com.acme-bad1-1.0.0.jar").exists(),
        "bad1 must be purged from cache"
    );
    assert!(
        !tmp.path().join("com.acme-bad2-1.0.0.jar").exists(),
        "bad2 must also be purged from cache (not left behind by early return)"
    );
    Ok(())
}

#[test]
fn test_dependency_management_propagates_managed_scope() -> Result<()> {
    use std::collections::HashMap;
    let base = "https://repo.example.test/m2";
    let mut files = HashMap::new();

    // Parent declares dep-test as scope=test in dependencyManagement; child declares dep-test without scope.
    // Because managed scope is test, child must not propagate dep-test transitively!
    files.insert(
        format!("{base}/com/acme/parent/1.0.0/parent-1.0.0.pom"),
        br#"<project>
            <groupId>com.acme</groupId><artifactId>parent</artifactId><version>1.0.0</version>
            <packaging>pom</packaging>
            <dependencyManagement><dependencies>
                <dependency>
                    <groupId>com.acme</groupId><artifactId>managed-test</artifactId>
                    <version>[1.0.0]</version><scope>test</scope>
                </dependency>
            </dependencies></dependencyManagement>
        </project>"#
            .to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/child/1.0.0/child-1.0.0.pom"),
        br#"<project>
            <parent><groupId>com.acme</groupId><artifactId>parent</artifactId><version>1.0.0</version></parent>
            <groupId>com.acme</groupId><artifactId>child</artifactId><version>1.0.0</version>
            <dependencies>
                <dependency><groupId>com.acme</groupId><artifactId>managed-test</artifactId></dependency>
            </dependencies>
        </project>"#.to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/child/1.0.0/child-1.0.0.jar"),
        b"child-jar".to_vec(),
    );

    let tmp = tempfile::tempdir()?;
    let mut client = RepositoryClient::new(tmp.path().to_path_buf(), InMemoryMavenRepo { files })?;
    client.add_repository(base);

    let root_pkg = MavenCoordinates::new("com.acme", "app");
    let root_ver = SemverVersion::from_str("1.0.0")?;
    client.add_package(
        root_pkg.clone(),
        root_ver.clone(),
        vec![DependencyRequirement::from_str("com.acme:child:[1.0.0]")?],
    )?;

    let resolved = client.resolve_detailed(root_pkg, root_ver)?;
    assert_eq!(resolved.len(), 1);
    assert_eq!(resolved[0].coordinate.artifact_id(), "child");
    Ok(())
}

#[test]
fn test_missing_metadata_backtracking_does_not_loop_or_resolve_excluded_bound() -> Result<()> {
    use std::collections::HashMap;
    let base = "https://repo.example.test/m2";
    let mut files = HashMap::new();

    // `com.acme:nometa` has NO maven-metadata.xml (404), and 1.0.0 depends on a missing artifact
    // forcing PubGrub to backtrack and exclude 1.0.0 (>= 1.0.0.bump()).
    files.insert(
        format!("{base}/com/acme/nometa/1.0.0/nometa-1.0.0.pom"),
        br#"<project>
            <groupId>com.acme</groupId><artifactId>nometa</artifactId><version>1.0.0</version>
            <dependencies>
                <dependency><groupId>com.acme</groupId><artifactId>missing</artifactId><version>[9.9.9]</version></dependency>
            </dependencies>
        </project>"#.to_vec(),
    );

    // 1. Backtracking after conflict must terminate immediately with Err (no infinite bump loop).
    {
        let tmp = tempfile::tempdir()?;
        let mut client = RepositoryClient::new(
            tmp.path().to_path_buf(),
            InMemoryMavenRepo {
                files: files.clone(),
            },
        )?;
        client.add_repository(base);
        let root_pkg = MavenCoordinates::new("com.acme", "app");
        let root_ver = SemverVersion::from_str("1.0.0")?;
        client.add_package(
            root_pkg.clone(),
            root_ver.clone(),
            vec![DependencyRequirement::from_str("com.acme:nometa:1.0.0")?],
        )?;
        assert!(
            client.resolve_detailed(root_pkg, root_ver).is_err(),
            "backtracking on 404 metadata must fail cleanly without looping"
        );
    }

    // 2. Exclusive lower bound `(1.0.0, 2.0.0)` with 404 metadata must NOT resolve `1.0.0`.
    {
        let mut files2 = HashMap::new();
        files2.insert(
            format!("{base}/com/acme/excl/1.0.0/excl-1.0.0.pom"),
            b"<project><groupId>com.acme</groupId><artifactId>excl</artifactId><version>1.0.0</version></project>".to_vec(),
        );
        files2.insert(
            format!("{base}/com/acme/excl/1.0.0/excl-1.0.0.jar"),
            b"excl-jar".to_vec(),
        );

        let tmp = tempfile::tempdir()?;
        let mut client = RepositoryClient::new(
            tmp.path().to_path_buf(),
            InMemoryMavenRepo { files: files2 },
        )?;
        client.add_repository(base);
        let root_pkg = MavenCoordinates::new("com.acme", "app");
        let root_ver = SemverVersion::from_str("1.0.0")?;
        client.add_package(
            root_pkg.clone(),
            root_ver.clone(),
            vec![DependencyRequirement::from_str(
                "com.acme:excl:(1.0.0,2.0.0)",
            )?],
        )?;
        assert!(
            client.resolve_detailed(root_pkg, root_ver).is_err(),
            "exclusive lower bound (1.0.0, 2.0.0) must not resolve excluded 1.0.0"
        );
    }

    Ok(())
}

#[test]
fn test_osgi_bundle_packaging_resolves_as_jar() -> Result<()> {
    use std::collections::HashMap;
    let base = "https://repo.example.test/m2";
    let mut files = HashMap::new();

    files.insert(
        format!("{base}/com/acme/osgi-lib/1.0.0/osgi-lib-1.0.0.pom"),
        b"<project><groupId>com.acme</groupId><artifactId>osgi-lib</artifactId><version>1.0.0</version><packaging>bundle</packaging></project>".to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/osgi-lib/1.0.0/osgi-lib-1.0.0.jar"),
        b"osgi-jar-bytes".to_vec(),
    );

    let tmp = tempfile::tempdir()?;
    let mut client = RepositoryClient::new(tmp.path().to_path_buf(), InMemoryMavenRepo { files })?;
    client.add_repository(base);

    let root_pkg = MavenCoordinates::new("com.acme", "app");
    let root_ver = SemverVersion::from_str("1.0.0")?;
    client.add_package(
        root_pkg.clone(),
        root_ver.clone(),
        vec![DependencyRequirement::from_str(
            "com.acme:osgi-lib:[1.0.0]",
        )?],
    )?;

    let resolved = client.resolve_detailed(root_pkg, root_ver)?;
    assert_eq!(resolved.len(), 1);
    assert_eq!(resolved[0].packaging, "jar");
    assert_eq!(std::fs::read(&resolved[0].path)?, b"osgi-jar-bytes");
    Ok(())
}

#[test]
fn test_maven_cache_rejects_path_traversal_in_version_and_lockfile() -> Result<()> {
    // 1. SemverVersion rejects path separators and parent-dir segments
    assert!(SemverVersion::from_str("../../evil").is_err());
    assert!(SemverVersion::from_str("1.0/../../evil").is_err());
    assert!(SemverVersion::from_str("1.0\\evil").is_err());
    assert!(SemverVersion::from_str("C:1.0").is_err());

    // 2. RepositoryClient::materialize_locked rejects traversal in group/name/packaging
    let tmp = tempfile::tempdir()?;
    let client = RepositoryClient::new(
        tmp.path().to_path_buf(),
        InMemoryMavenRepo {
            files: std::collections::HashMap::new(),
        },
    )?;

    let malicious_lock = crorust_mvn::MavenLockfile {
        version: crorust_mvn::MAVEN_LOCKFILE_VERSION,
        root_fingerprint: "fp".to_string(),
        artifacts: vec![crorust_mvn::LockedMavenArtifact {
            group: "../../escape".to_string(),
            name: "pwn".to_string(),
            version: "1.0.0".to_string(),
            packaging: "jar".to_string(),
            classifier: None,
            scope: "compile".to_string(),
            sha256: String::new(),
            url: Some("https://repo.example.test/pwn.jar".to_string()),
            topo_order: None,
        }],
    };
    let err = client
        .materialize_locked(&malicious_lock)
        .expect_err("traversal group in lockfile must be rejected");
    assert!(
        format!("{err:#}").contains("Security Violation"),
        "expected Security Violation error, got: {err:#}"
    );

    let malicious_pkg_lock = crorust_mvn::MavenLockfile {
        version: crorust_mvn::MAVEN_LOCKFILE_VERSION,
        root_fingerprint: "fp".to_string(),
        artifacts: vec![crorust_mvn::LockedMavenArtifact {
            group: "com.acme".to_string(),
            name: "ok".to_string(),
            version: "1.0.0".to_string(),
            packaging: "jar/../../pwn".to_string(),
            classifier: None,
            scope: "compile".to_string(),
            sha256: String::new(),
            url: Some("https://repo.example.test/pwn.jar".to_string()),
            topo_order: None,
        }],
    };
    let err = client
        .materialize_locked(&malicious_pkg_lock)
        .expect_err("traversal packaging in lockfile must be rejected");
    assert!(
        format!("{err:#}").contains("Security Violation"),
        "expected Security Violation error, got: {err:#}"
    );
    Ok(())
}

#[test]
fn test_root_exclusion_cuts_off_missing_transitive_dependency_at_solve_time() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let base = "https://repo.example.test";
    let mut files = std::collections::HashMap::new();
    files.insert(
        format!("{base}/com/acme/lib-a/maven-metadata.xml"),
        br#"<metadata><versioning><versions><version>1.0.0</version></versions></versioning></metadata>"#.to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/lib-a/1.0.0/lib-a-1.0.0.pom"),
        br#"<project>
            <groupId>com.acme</groupId><artifactId>lib-a</artifactId><version>1.0.0</version>
            <dependencies>
                <dependency>
                    <groupId>com.broken</groupId><artifactId>missing</artifactId><version>[9.0.0,10.0.0)</version>
                </dependency>
            </dependencies>
        </project>"#.to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/lib-a/1.0.0/lib-a-1.0.0.jar"),
        b"PK_LIB_A".to_vec(),
    );

    let mut client = RepositoryClient::new(tmp.path().to_path_buf(), InMemoryMavenRepo { files })?
        .with_root_exclusions(vec![crorust_mvn::DependencyExclusion {
            group: "com.broken".to_string(),
            name: "missing".to_string(),
        }]);
    client.add_repository(base);

    let root = MavenCoordinates::new("com.app", "root");
    let root_ver = SemverVersion::from_str("1.0.0")?;
    client.add_package(
        root.clone(),
        root_ver.clone(),
        vec![DependencyRequirement::from_str("com.acme:lib-a:1.0.0")?],
    )?;

    let resolved = client.resolve_detailed(root, root_ver)?;
    assert_eq!(resolved.len(), 1);
    assert_eq!(resolved[0].coordinate.artifact_id(), "lib-a");
    Ok(())
}

#[test]
fn test_classifier_propagation_and_lockfile_roundtrip() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let base = "https://repo.example.test";
    let mut files = std::collections::HashMap::new();
    files.insert(
        format!("{base}/com/acme/native-lib/maven-metadata.xml"),
        br#"<metadata><versioning><versions><version>2.0.0</version></versions></versioning></metadata>"#.to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/native-lib/2.0.0/native-lib-2.0.0.pom"),
        br#"<project>
            <groupId>com.acme</groupId><artifactId>native-lib</artifactId><version>2.0.0</version>
        </project>"#
            .to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/native-lib/2.0.0/native-lib-2.0.0-linux-x86_64.jar"),
        b"PK_LINUX_NATIVE".to_vec(),
    );

    let mut client = RepositoryClient::new(tmp.path().to_path_buf(), InMemoryMavenRepo { files })?;
    client.add_repository(base);

    let root = MavenCoordinates::new("com.app", "root");
    let root_ver = SemverVersion::from_str("1.0.0")?;
    let mut dep = DependencyRequirement::from_str("com.acme:native-lib:2.0.0")?;
    dep.classifier = Some("linux-x86_64".to_string());
    client.add_package(root.clone(), root_ver.clone(), vec![dep])?;

    let resolved = client.resolve_detailed(root, root_ver)?;
    assert_eq!(resolved.len(), 1);
    assert_eq!(resolved[0].classifier.as_deref(), Some("linux-x86_64"));
    assert!(resolved[0]
        .path
        .file_name()
        .unwrap()
        .to_string_lossy()
        .contains("linux-x86_64"));

    // Lockfile round-trip preserves classifier
    let mut lock = crorust_mvn::MavenLockfile::from_resolved("fp".to_string(), &resolved);
    let lock_path = tmp.path().join("crorust-mvn.lock");
    lock.save(&lock_path)?;
    let loaded = crorust_mvn::MavenLockfile::load(&lock_path)?.expect("lockfile loaded");
    assert_eq!(
        loaded.artifacts[0].classifier.as_deref(),
        Some("linux-x86_64")
    );

    let materialized = client.materialize_locked(&loaded)?;
    assert_eq!(materialized.len(), 1);
    assert_eq!(materialized[0].classifier.as_deref(), Some("linux-x86_64"));
    Ok(())
}

#[test]
fn test_metadata_ttl_refreshes_stale_metadata_when_online() -> Result<()> {
    use std::sync::{Arc, Mutex};

    #[derive(Clone)]
    struct MutableRepo {
        files: Arc<Mutex<std::collections::HashMap<String, Vec<u8>>>>,
    }
    impl crorust_mvn::Download for MutableRepo {
        fn download(&self, url: &str, dest: &std::path::Path) -> Result<()> {
            self.download_with_auth(url, dest, None)
        }

        fn download_with_auth(
            &self,
            url: &str,
            dest: &std::path::Path,
            _auth: Option<&crorust_mvn::RepositoryHttpCredentials>,
        ) -> Result<()> {
            let guard = self.files.lock().unwrap();
            let Some(bytes) = guard.get(url) else {
                return Err(crorust_mvn::DownloadError::NotFound {
                    url: url.to_string(),
                }
                .into());
            };
            if let Some(p) = dest.parent() {
                std::fs::create_dir_all(p)?;
            }
            std::fs::write(dest, bytes)?;
            Ok(())
        }
    }

    let tmp = tempfile::tempdir()?;
    let base = "https://repo.example.test";
    let meta_url = format!("{base}/com/acme/ttl-lib/maven-metadata.xml");
    let map = Arc::new(Mutex::new(std::collections::HashMap::from([
        (
            meta_url.clone(),
            br#"<metadata><versioning><versions><version>1.0.0</version></versions></versioning></metadata>"#.to_vec(),
        ),
        (
            format!("{base}/com/acme/ttl-lib/1.0.0/ttl-lib-1.0.0.pom"),
            br#"<project><groupId>com.acme</groupId><artifactId>ttl-lib</artifactId><version>1.0.0</version></project>"#.to_vec(),
        ),
        (
            format!("{base}/com/acme/ttl-lib/1.0.0/ttl-lib-1.0.0.jar"),
            b"V1".to_vec(),
        ),
        (
            format!("{base}/com/acme/ttl-lib/2.0.0/ttl-lib-2.0.0.pom"),
            br#"<project><groupId>com.acme</groupId><artifactId>ttl-lib</artifactId><version>2.0.0</version></project>"#.to_vec(),
        ),
        (
            format!("{base}/com/acme/ttl-lib/2.0.0/ttl-lib-2.0.0.jar"),
            b"V2".to_vec(),
        ),
    ])));

    // First resolve sees 1.0.0
    {
        let mut client =
            RepositoryClient::new(tmp.path().to_path_buf(), MutableRepo { files: map.clone() })?;
        client.add_repository(base);
        let root = MavenCoordinates::new("com.app", "root");
        let root_ver = SemverVersion::from_str("1.0.0")?;
        client.add_package(
            root.clone(),
            root_ver.clone(),
            vec![DependencyRequirement::from_str(
                "com.acme:ttl-lib:[1.0.0,3.0.0)",
            )?],
        )?;
        let res = client.resolve_detailed(root, root_ver)?;
        assert_eq!(res[0].version.as_raw(), "1.0.0");
    }

    // Upstream publishes 2.0.0; refresh_dependencies forces re-fetch of metadata
    map.lock().unwrap().insert(
        meta_url,
        br#"<metadata><versioning><versions><version>1.0.0</version><version>2.0.0</version></versions></versioning></metadata>"#.to_vec(),
    );

    let mut client2 = RepositoryClient::new(tmp.path().to_path_buf(), MutableRepo { files: map })?
        .with_refresh_dependencies(true);
    client2.add_repository(base);
    let root = MavenCoordinates::new("com.app", "root");
    let root_ver = SemverVersion::from_str("1.0.0")?;
    client2.add_package(
        root.clone(),
        root_ver.clone(),
        vec![DependencyRequirement::from_str(
            "com.acme:ttl-lib:[1.0.0,3.0.0)",
        )?],
    )?;
    let res2 = client2.resolve_detailed(root, root_ver)?;
    assert_eq!(res2[0].version.as_raw(), "2.0.0");
    Ok(())
}

#[test]
fn test_prerelease_candidate_fallback_when_stable_conflicts() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let base = "https://repo.example.test";
    let mut files = std::collections::HashMap::new();
    // lib-b has stable 1.0.0 (which depends on lib-c [1.0.0]) and prerelease 2.0.0-alpha01 (which depends on lib-c [2.0.0])
    files.insert(
        format!("{base}/com/acme/lib-b/maven-metadata.xml"),
        br#"<metadata><versioning><versions><version>1.0.0</version><version>2.0.0-alpha01</version></versions></versioning></metadata>"#.to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/lib-b/1.0.0/lib-b-1.0.0.pom"),
        br#"<project><groupId>com.acme</groupId><artifactId>lib-b</artifactId><version>1.0.0</version>
            <dependencies><dependency><groupId>com.acme</groupId><artifactId>lib-c</artifactId><version>[1.0.0]</version></dependency></dependencies>
        </project>"#.to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/lib-b/2.0.0-alpha01/lib-b-2.0.0-alpha01.pom"),
        br#"<project><groupId>com.acme</groupId><artifactId>lib-b</artifactId><version>2.0.0-alpha01</version>
            <dependencies><dependency><groupId>com.acme</groupId><artifactId>lib-c</artifactId><version>[2.0.0]</version></dependency></dependencies>
        </project>"#.to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/lib-b/2.0.0-alpha01/lib-b-2.0.0-alpha01.jar"),
        b"PK_B_ALPHA".to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/lib-c/maven-metadata.xml"),
        br#"<metadata><versioning><versions><version>1.0.0</version><version>2.0.0</version></versions></versioning></metadata>"#.to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/lib-c/2.0.0/lib-c-2.0.0.pom"),
        br#"<project><groupId>com.acme</groupId><artifactId>lib-c</artifactId><version>2.0.0</version></project>"#.to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/lib-c/2.0.0/lib-c-2.0.0.jar"),
        b"PK_C_2".to_vec(),
    );

    let mut client = RepositoryClient::new(tmp.path().to_path_buf(), InMemoryMavenRepo { files })?;
    client.add_repository(base);

    let root = MavenCoordinates::new("com.app", "root");
    let root_ver = SemverVersion::from_str("1.0.0")?;
    // Root requires lib-b [1.0.0,3.0.0) AND lib-c [2.0.0], forcing PubGrub to backtrack from stable 1.0.0 to 2.0.0-alpha01!
    client.add_package(
        root.clone(),
        root_ver.clone(),
        vec![
            DependencyRequirement::from_str("com.acme:lib-b:[1.0.0,3.0.0)")?,
            DependencyRequirement::from_str("com.acme:lib-c:[2.0.0]")?,
        ],
    )?;

    let res = client.resolve_detailed(root, root_ver)?;
    let lib_b = res
        .iter()
        .find(|a| a.coordinate.artifact_id() == "lib-b")
        .expect("lib-b resolved");
    assert_eq!(lib_b.version.as_raw(), "2.0.0-alpha01");
    Ok(())
}

#[test]
fn test_batch_fallback_verifies_winning_repo_checksum() -> Result<()> {
    use sha2::{Digest, Sha256};

    let tmp = tempfile::tempdir()?;
    let repo0 = "https://repo0.example.test";
    let repo1 = "https://repo1.example.test";
    let good_jar = b"PK_REAL_JAR_FROM_REPO1".to_vec();
    let good_sha256 = hex::encode(Sha256::digest(&good_jar));
    let stale_repo0_sha256 = hex::encode(Sha256::digest(b"STALE_REPO0_BYTES"));

    // Repo 0 has the POM and a stale .sha256 sidecar, but returns 404 for the JAR itself.
    // Repo 1 has the actual JAR and its matching .sha256 sidecar.
    let mut files = std::collections::HashMap::new();
    files.insert(
        format!("{repo0}/com/acme/fallback/maven-metadata.xml"),
        br#"<metadata><versioning><versions><version>1.0.0</version></versions></versioning></metadata>"#.to_vec(),
    );
    files.insert(
        format!("{repo0}/com/acme/fallback/1.0.0/fallback-1.0.0.pom"),
        br#"<project><groupId>com.acme</groupId><artifactId>fallback</artifactId><version>1.0.0</version></project>"#.to_vec(),
    );
    files.insert(
        format!("{repo0}/com/acme/fallback/1.0.0/fallback-1.0.0.jar.sha256"),
        stale_repo0_sha256.into_bytes(),
    );
    files.insert(
        format!("{repo1}/com/acme/fallback/1.0.0/fallback-1.0.0.jar"),
        good_jar.clone(),
    );
    files.insert(
        format!("{repo1}/com/acme/fallback/1.0.0/fallback-1.0.0.jar.sha256"),
        good_sha256.clone().into_bytes(),
    );

    let mut client = RepositoryClient::new(
        tmp.path().to_path_buf(),
        InMemoryMavenRepo {
            files: files.clone(),
        },
    )?;
    client.add_repository(repo0);
    client.add_repository(repo1);

    let root = MavenCoordinates::new("com.app", "root");
    let root_ver = SemverVersion::from_str("1.0.0")?;
    client.add_package(
        root.clone(),
        root_ver.clone(),
        vec![DependencyRequirement::from_str(
            "com.acme:fallback:[1.0.0]",
        )?],
    )?;

    let res = client.resolve_detailed(root.clone(), root_ver.clone())?;
    assert_eq!(res.len(), 1);
    assert_eq!(res[0].sha256.as_deref(), Some(good_sha256.as_str()));
    assert_eq!(
        res[0].source_url.as_deref(),
        Some("https://repo1.example.test/com/acme/fallback/1.0.0/fallback-1.0.0.jar")
    );

    // Now corrupt repo 1's sidecar checksum and confirm fallback rejects the mismatch.
    let tmp2 = tempfile::tempdir()?;
    files.insert(
        format!("{repo1}/com/acme/fallback/1.0.0/fallback-1.0.0.jar.sha256"),
        hex::encode(Sha256::digest(b"WRONG_BYTES")).into_bytes(),
    );
    let mut client2 =
        RepositoryClient::new(tmp2.path().to_path_buf(), InMemoryMavenRepo { files })?;
    client2.add_repository(repo0);
    client2.add_repository(repo1);
    client2.add_package(
        root.clone(),
        root_ver.clone(),
        vec![DependencyRequirement::from_str(
            "com.acme:fallback:[1.0.0]",
        )?],
    )?;
    let err = client2.resolve_detailed(root, root_ver).unwrap_err();
    assert!(
        format!("{err:#}").to_ascii_lowercase().contains("sha-256")
            || format!("{err:#}").to_ascii_lowercase().contains("mismatch"),
        "expected winning-repo checksum failure, got: {err:#}"
    );
    Ok(())
}

#[test]
fn test_materialize_locked_falls_back_across_repositories_and_rejects_empty_sha256() -> Result<()> {
    use crorust_mvn::{LockedMavenArtifact, MavenLockfile, MAVEN_LOCKFILE_VERSION};
    use sha2::{Digest, Sha256};

    let tmp = tempfile::tempdir()?;
    let repo0 = "https://repo0.example.test";
    let repo1 = "https://repo1.example.test";
    let bytes_a = b"PK_LOCKED_A".to_vec();
    let bytes_b = b"PK_LOCKED_B".to_vec();
    let sha_a = hex::encode(Sha256::digest(&bytes_a));
    let sha_b = hex::encode(Sha256::digest(&bytes_b));

    let mut files = std::collections::HashMap::new();
    // Both artifacts are missing from repo0 and only served by repo1.
    files.insert(
        format!("{repo1}/com/acme/lib-a/1.0.0/lib-a-1.0.0.jar"),
        bytes_a,
    );
    files.insert(
        format!("{repo1}/com/acme/lib-b/2.0.0/lib-b-2.0.0.jar"),
        bytes_b,
    );

    let mut client = RepositoryClient::new(tmp.path().to_path_buf(), InMemoryMavenRepo { files })?;
    client.add_repository(repo0);
    client.add_repository(repo1);

    let lockfile = crorust_mvn::MavenLockfile {
        version: MAVEN_LOCKFILE_VERSION,
        root_fingerprint: "fp".to_string(),
        artifacts: vec![
            LockedMavenArtifact {
                group: "com.acme".to_string(),
                name: "lib-a".to_string(),
                version: "1.0.0".to_string(),
                packaging: "jar".to_string(),
                classifier: None,
                scope: "compile".to_string(),
                sha256: sha_a.clone(),
                url: Some(format!("{repo0}/com/acme/lib-a/1.0.0/lib-a-1.0.0.jar")),
                topo_order: Some(0),
            },
            LockedMavenArtifact {
                group: "com.acme".to_string(),
                name: "lib-b".to_string(),
                version: "2.0.0".to_string(),
                packaging: "jar".to_string(),
                classifier: None,
                scope: "compile".to_string(),
                sha256: sha_b.clone(),
                url: None,
                topo_order: Some(1),
            },
        ],
    };

    let resolved = client.materialize_locked(&lockfile)?;
    assert_eq!(resolved.len(), 2);
    assert!(resolved[0].path.is_file());
    assert!(resolved[1].path.is_file());
    assert_eq!(
        resolved[0].source_url.as_deref(),
        Some("https://repo1.example.test/com/acme/lib-a/1.0.0/lib-a-1.0.0.jar")
    );
    assert_eq!(
        resolved[1].source_url.as_deref(),
        Some("https://repo1.example.test/com/acme/lib-b/2.0.0/lib-b-2.0.0.jar")
    );

    // Empty sha256 must be rejected before downloading.
    let tmp_empty = tempfile::tempdir()?;
    let mut client_empty = RepositoryClient::new(
        tmp_empty.path().to_path_buf(),
        InMemoryMavenRepo {
            files: Default::default(),
        },
    )?;
    client_empty.add_repository(repo1);
    let bad_lock = MavenLockfile {
        version: MAVEN_LOCKFILE_VERSION,
        root_fingerprint: "fp".to_string(),
        artifacts: vec![LockedMavenArtifact {
            group: "com.acme".to_string(),
            name: "lib-a".to_string(),
            version: "1.0.0".to_string(),
            packaging: "jar".to_string(),
            classifier: None,
            scope: "compile".to_string(),
            sha256: String::new(),
            url: None,
            topo_order: Some(0),
        }],
    };
    let err = client_empty.materialize_locked(&bad_lock).unwrap_err();
    assert!(
        format!("{err:#}").contains("empty sha256"),
        "expected empty sha256 error, got: {err:#}"
    );
    Ok(())
}

#[test]
fn test_relocation_follows_target_and_detects_relocation_cycle() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let base = "https://repo.example.test";
    let mut files = std::collections::HashMap::new();

    // com.old:legacy:1.0.0 has NO jar, only a POM relocating to com.new:modern:2.0.0
    files.insert(
        format!("{base}/com/old/legacy/maven-metadata.xml"),
        br#"<metadata><versioning><versions><version>1.0.0</version></versions></versioning></metadata>"#.to_vec(),
    );
    files.insert(
        format!("{base}/com/old/legacy/1.0.0/legacy-1.0.0.pom"),
        br#"<project>
            <groupId>com.old</groupId><artifactId>legacy</artifactId><version>1.0.0</version>
            <distributionManagement>
                <relocation>
                    <groupId>com.new</groupId>
                    <artifactId>modern</artifactId>
                    <version>2.0.0</version>
                </relocation>
            </distributionManagement>
        </project>"#
            .to_vec(),
    );
    files.insert(
        format!("{base}/com/new/modern/maven-metadata.xml"),
        br#"<metadata><versioning><versions><version>2.0.0</version></versions></versioning></metadata>"#.to_vec(),
    );
    files.insert(
        format!("{base}/com/new/modern/2.0.0/modern-2.0.0.pom"),
        br#"<project><groupId>com.new</groupId><artifactId>modern</artifactId><version>2.0.0</version></project>"#.to_vec(),
    );
    files.insert(
        format!("{base}/com/new/modern/2.0.0/modern-2.0.0.jar"),
        b"PK_MODERN_JAR".to_vec(),
    );

    let mut client = RepositoryClient::new(tmp.path().to_path_buf(), InMemoryMavenRepo { files })?;
    client.add_repository(base);

    let root = MavenCoordinates::new("com.app", "root");
    let root_ver = SemverVersion::from_str("1.0.0")?;
    client.add_package(
        root.clone(),
        root_ver.clone(),
        vec![DependencyRequirement::from_str("com.old:legacy:[1.0.0]")?],
    )?;

    let res = client.resolve_detailed(root.clone(), root_ver.clone())?;
    assert_eq!(res.len(), 1);
    assert_eq!(res[0].coordinate.group_id(), "com.new");
    assert_eq!(res[0].coordinate.artifact_id(), "modern");
    assert_eq!(res[0].version.as_raw(), "2.0.0");

    // Now test a 2-node relocation cycle: cyc-a -> cyc-b -> cyc-a
    let tmp_cyc = tempfile::tempdir()?;
    let mut cyc_files = std::collections::HashMap::new();
    cyc_files.insert(
        format!("{base}/com/cyc/a/maven-metadata.xml"),
        br#"<metadata><versioning><versions><version>1.0.0</version></versions></versioning></metadata>"#.to_vec(),
    );
    cyc_files.insert(
        format!("{base}/com/cyc/a/1.0.0/a-1.0.0.pom"),
        br#"<project>
            <groupId>com.cyc</groupId><artifactId>a</artifactId><version>1.0.0</version>
            <distributionManagement><relocation><artifactId>b</artifactId></relocation></distributionManagement>
        </project>"#.to_vec(),
    );
    cyc_files.insert(
        format!("{base}/com/cyc/b/1.0.0/b-1.0.0.pom"),
        br#"<project>
            <groupId>com.cyc</groupId><artifactId>b</artifactId><version>1.0.0</version>
            <distributionManagement><relocation><artifactId>a</artifactId></relocation></distributionManagement>
        </project>"#.to_vec(),
    );
    let mut cyc_client = RepositoryClient::new(
        tmp_cyc.path().to_path_buf(),
        InMemoryMavenRepo { files: cyc_files },
    )?;
    cyc_client.add_repository(base);
    cyc_client.add_package(
        root.clone(),
        root_ver.clone(),
        vec![DependencyRequirement::from_str("com.cyc:a:[1.0.0]")?],
    )?;
    let err = cyc_client.resolve_detailed(root, root_ver).unwrap_err();
    assert!(
        format!("{err:#}").to_ascii_lowercase().contains("cycle"),
        "expected cycle error, got: {err:#}"
    );
    Ok(())
}

#[test]
fn test_child_dependency_management_overrides_explicit_parent_dependency_version() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let base = "https://repo.example.test";
    let mut files = std::collections::HashMap::new();

    files.insert(
        format!("{base}/com/acme/parent/1.0.0/parent-1.0.0.pom"),
        br#"<project>
            <groupId>com.acme</groupId><artifactId>parent</artifactId><version>1.0.0</version>
            <packaging>pom</packaging>
            <dependencies>
                <dependency>
                    <groupId>com.acme</groupId>
                    <artifactId>shared</artifactId>
                    <version>[1.0.0]</version>
                </dependency>
            </dependencies>
        </project>"#
            .to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/child/maven-metadata.xml"),
        br#"<metadata><versioning><versions><version>1.0.0</version></versions></versioning></metadata>"#.to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/child/1.0.0/child-1.0.0.pom"),
        br#"<project>
            <parent><groupId>com.acme</groupId><artifactId>parent</artifactId><version>1.0.0</version></parent>
            <artifactId>child</artifactId>
            <dependencyManagement>
                <dependencies>
                    <dependency>
                        <groupId>com.acme</groupId>
                        <artifactId>shared</artifactId>
                        <version>[2.0.0]</version>
                    </dependency>
                </dependencies>
            </dependencyManagement>
        </project>"#.to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/child/1.0.0/child-1.0.0.jar"),
        b"PK_CHILD".to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/shared/maven-metadata.xml"),
        br#"<metadata><versioning><versions><version>1.0.0</version><version>2.0.0</version></versions></versioning></metadata>"#.to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/shared/2.0.0/shared-2.0.0.pom"),
        br#"<project><groupId>com.acme</groupId><artifactId>shared</artifactId><version>2.0.0</version></project>"#.to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/shared/2.0.0/shared-2.0.0.jar"),
        b"PK_SHARED_V2".to_vec(),
    );

    let mut client = RepositoryClient::new(tmp.path().to_path_buf(), InMemoryMavenRepo { files })?;
    client.add_repository(base);

    let root = MavenCoordinates::new("com.app", "root");
    let root_ver = SemverVersion::from_str("1.0.0")?;
    client.add_package(
        root.clone(),
        root_ver.clone(),
        vec![DependencyRequirement::from_str("com.acme:child:[1.0.0]")?],
    )?;

    let res = client.resolve_detailed(root, root_ver)?;
    let shared = res
        .iter()
        .find(|a| a.coordinate.artifact_id() == "shared")
        .expect("shared resolved");
    assert_eq!(shared.version.as_raw(), "2.0.0");
    Ok(())
}

#[test]
fn test_per_edge_exclusion_prunes_missing_dep_at_solve_time_and_unifies_diamond() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let base = "https://repo.example.test";
    let mut files = std::collections::HashMap::new();

    // A depends on B [1.0.0,2.0.0] excluding C (which does NOT exist in any repo!)
    files.insert(
        format!("{base}/com/acme/a/maven-metadata.xml"),
        br#"<metadata><versioning><versions><version>1.0.0</version></versions></versioning></metadata>"#.to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/a/1.0.0/a-1.0.0.pom"),
        br#"<project>
            <groupId>com.acme</groupId><artifactId>a</artifactId><version>1.0.0</version>
            <dependencies>
                <dependency>
                    <groupId>com.acme</groupId><artifactId>b</artifactId><version>[1.0.0,2.0.0]</version>
                    <exclusions><exclusion><groupId>com.acme</groupId><artifactId>c-missing</artifactId></exclusion></exclusions>
                </dependency>
            </dependencies>
        </project>"#.to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/a/1.0.0/a-1.0.0.jar"),
        b"PK_A".to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/b/maven-metadata.xml"),
        br#"<metadata><versioning><versions><version>1.5.0</version><version>2.0.0</version></versions></versioning></metadata>"#.to_vec(),
    );
    for v in ["1.5.0", "2.0.0"] {
        files.insert(
            format!("{base}/com/acme/b/{v}/b-{v}.pom"),
            format!(
                r#"<project>
                    <groupId>com.acme</groupId><artifactId>b</artifactId><version>{v}</version>
                    <dependencies>
                        <dependency>
                            <groupId>com.acme</groupId><artifactId>c-missing</artifactId><version>[1.0.0,2.0.0)</version>
                        </dependency>
                    </dependencies>
                </project>"#
            )
            .into_bytes(),
        );
        files.insert(
            format!("{base}/com/acme/b/{v}/b-{v}.jar"),
            format!("PK_B_{v}").into_bytes(),
        );
    }

    // 1. Solving A alone succeeds even though c-missing has no metadata/POM/JAR anywhere!
    let mut client = RepositoryClient::new(
        tmp.path().to_path_buf(),
        InMemoryMavenRepo {
            files: files.clone(),
        },
    )?;
    client.add_repository(base);
    let root = MavenCoordinates::new("com.app", "root");
    let root_ver = SemverVersion::from_str("1.0.0")?;
    client.add_package(
        root.clone(),
        root_ver.clone(),
        vec![DependencyRequirement::from_str("com.acme:a:[1.0.0]")?],
    )?;
    let res = client.resolve_detailed(root.clone(), root_ver.clone())?;
    assert!(res
        .iter()
        .all(|a| a.coordinate.artifact_id() != "c-missing"));
    assert_eq!(
        res.iter()
            .find(|a| a.coordinate.artifact_id() == "b")
            .unwrap()
            .version
            .as_raw(),
        "2.0.0"
    );

    // 2. Diamond: add D -> B [1.0.0,1.5.0] (NO exclusion) and publish c-missing:1.0.0.
    // VersionLock must unify B across Excluded(B, [c-missing]) and Canonical(B) to 1.5.0,
    // and c-missing must be included because D did not exclude it.
    files.insert(
        format!("{base}/com/acme/d/maven-metadata.xml"),
        br#"<metadata><versioning><versions><version>1.0.0</version></versions></versioning></metadata>"#.to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/d/1.0.0/d-1.0.0.pom"),
        br#"<project>
            <groupId>com.acme</groupId><artifactId>d</artifactId><version>1.0.0</version>
            <dependencies>
                <dependency><groupId>com.acme</groupId><artifactId>b</artifactId><version>[1.0.0,1.5.0]</version></dependency>
            </dependencies>
        </project>"#.to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/d/1.0.0/d-1.0.0.jar"),
        b"PK_D".to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/c-missing/maven-metadata.xml"),
        br#"<metadata><versioning><versions><version>1.0.0</version></versions></versioning></metadata>"#.to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/c-missing/1.0.0/c-missing-1.0.0.pom"),
        br#"<project><groupId>com.acme</groupId><artifactId>c-missing</artifactId><version>1.0.0</version></project>"#.to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/c-missing/1.0.0/c-missing-1.0.0.jar"),
        b"PK_C".to_vec(),
    );

    let tmp2 = tempfile::tempdir()?;
    let mut client2 =
        RepositoryClient::new(tmp2.path().to_path_buf(), InMemoryMavenRepo { files })?;
    client2.add_repository(base);
    client2.add_package(
        root.clone(),
        root_ver.clone(),
        vec![
            DependencyRequirement::from_str("com.acme:a:[1.0.0]")?,
            DependencyRequirement::from_str("com.acme:d:[1.0.0]")?,
        ],
    )?;
    let res2 = client2.resolve_detailed(root, root_ver)?;
    assert_eq!(
        res2.iter()
            .find(|a| a.coordinate.artifact_id() == "b")
            .unwrap()
            .version
            .as_raw(),
        "1.5.0"
    );
    assert!(
        res2.iter()
            .any(|a| a.coordinate.artifact_id() == "c-missing"),
        "c-missing must be kept because branch D did not exclude it"
    );
    Ok(())
}

#[test]
fn test_gradle_module_merges_variant_dependencies_and_constraints() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let base = "https://repo.example.test";
    let mut files = std::collections::HashMap::new();

    files.insert(
        format!("{base}/com/acme/kmp/maven-metadata.xml"),
        br#"<metadata><versioning><versions><version>1.0.0</version></versions></versioning></metadata>"#.to_vec(),
    );
    // POM has gradle metadata marker but no <dependencies>
    files.insert(
        format!("{base}/com/acme/kmp/1.0.0/kmp-1.0.0.pom"),
        br#"<!-- do_not_remove: published-with-gradle-metadata -->
        <project><groupId>com.acme</groupId><artifactId>kmp</artifactId><version>1.0.0</version></project>"#.to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/kmp/1.0.0/kmp-1.0.0.jar"),
        b"PK_KMP".to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/kmp/1.0.0/kmp-1.0.0.module"),
        br#"{
            "formatVersion": "1.1",
            "variants": [
                {
                    "name": "runtimeElements",
                    "attributes": {
                        "org.gradle.category": "library",
                        "org.gradle.usage": "java-runtime"
                    },
                    "dependencies": [
                        {
                            "group": "com.acme",
                            "module": "dep-from-module"
                        }
                    ],
                    "dependencyConstraints": [
                        {
                            "group": "com.acme",
                            "module": "dep-from-module",
                            "version": { "strictly": "3.1.0" }
                        }
                    ]
                }
            ]
        }"#
        .to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/dep-from-module/maven-metadata.xml"),
        br#"<metadata><versioning><versions><version>3.0.0</version><version>3.1.0</version><version>3.2.0</version></versions></versioning></metadata>"#.to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/dep-from-module/3.1.0/dep-from-module-3.1.0.pom"),
        br#"<project><groupId>com.acme</groupId><artifactId>dep-from-module</artifactId><version>3.1.0</version></project>"#.to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/dep-from-module/3.1.0/dep-from-module-3.1.0.jar"),
        b"PK_DEP_310".to_vec(),
    );

    let mut client = RepositoryClient::new(tmp.path().to_path_buf(), InMemoryMavenRepo { files })?;
    client.add_repository(base);

    let root = MavenCoordinates::new("com.app", "root");
    let root_ver = SemverVersion::from_str("1.0.0")?;
    client.add_package(
        root.clone(),
        root_ver.clone(),
        vec![DependencyRequirement::from_str("com.acme:kmp:[1.0.0]")?],
    )?;

    let res = client.resolve_detailed(root, root_ver)?;
    let dep = res
        .iter()
        .find(|a| a.coordinate.artifact_id() == "dep-from-module")
        .expect("dep-from-module resolved from .module");
    assert_eq!(dep.version.as_raw(), "3.1.0");
    Ok(())
}

#[test]
fn test_duplicate_coordinates_intersect_ranges_and_filter_self_dependency() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let base = "https://repo.example.test";
    let mut files = std::collections::HashMap::new();

    files.insert(
        format!("{base}/com/acme/dup/maven-metadata.xml"),
        br#"<metadata><versioning><versions><version>1.0.0</version><version>1.5.0</version><version>2.0.0</version><version>3.0.0</version></versions></versioning></metadata>"#.to_vec(),
    );
    // dup:2.0.0 has a bogus self-dependency that must be filtered out
    files.insert(
        format!("{base}/com/acme/dup/2.0.0/dup-2.0.0.pom"),
        br#"<project>
            <groupId>com.acme</groupId><artifactId>dup</artifactId><version>2.0.0</version>
            <dependencies>
                <dependency><groupId>com.acme</groupId><artifactId>dup</artifactId><version>[2.0.0]</version></dependency>
            </dependencies>
        </project>"#.to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/dup/2.0.0/dup-2.0.0.jar"),
        b"PK_DUP_200".to_vec(),
    );

    let mut client = RepositoryClient::new(tmp.path().to_path_buf(), InMemoryMavenRepo { files })?;
    client.add_repository(base);

    let root = MavenCoordinates::new("com.app", "root");
    let root_ver = SemverVersion::from_str("1.0.0")?;
    // Duplicate coordinate with overlapping ranges: [1.0.0, 2.0.0] ∩ [1.5.0, 3.0.0] = [1.5.0, 2.0.0]
    // Must resolve to 2.0.0 (not 3.0.0 from silently overwriting the first range).
    client.add_package(
        root.clone(),
        root_ver.clone(),
        vec![
            DependencyRequirement::from_str("com.acme:dup:[1.0.0,2.0.0]")?,
            DependencyRequirement::from_str("com.acme:dup:[1.5.0,3.0.0]")?,
        ],
    )?;

    let res = client.resolve_detailed(root, root_ver)?;
    assert_eq!(res.len(), 1);
    assert_eq!(res[0].version.as_raw(), "2.0.0");
    Ok(())
}

#[test]
fn test_snapshot_metadata_resolves_timestamped_artifact() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let base = "https://repo.example.test";
    let mut files = std::collections::HashMap::new();

    files.insert(
        format!("{base}/com/acme/snap/maven-metadata.xml"),
        br#"<metadata><versioning><versions><version>1.0.0-SNAPSHOT</version></versions></versioning></metadata>"#.to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/snap/1.0.0-SNAPSHOT/maven-metadata.xml"),
        br#"<metadata>
            <groupId>com.acme</groupId>
            <artifactId>snap</artifactId>
            <version>1.0.0-SNAPSHOT</version>
            <versioning>
                <snapshot>
                    <timestamp>20260101.120000</timestamp>
                    <buildNumber>7</buildNumber>
                </snapshot>
                <snapshotVersions>
                    <snapshotVersion><extension>pom</extension><value>1.0.0-20260101.120000-7</value></snapshotVersion>
                    <snapshotVersion><extension>jar</extension><value>1.0.0-20260101.120000-7</value></snapshotVersion>
                </snapshotVersions>
            </versioning>
        </metadata>"#.to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/snap/1.0.0-SNAPSHOT/snap-1.0.0-20260101.120000-7.pom"),
        br#"<project><groupId>com.acme</groupId><artifactId>snap</artifactId><version>1.0.0-SNAPSHOT</version></project>"#.to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/snap/1.0.0-SNAPSHOT/snap-1.0.0-20260101.120000-7.jar"),
        b"PK_SNAP_TS".to_vec(),
    );

    let mut client = RepositoryClient::new(tmp.path().to_path_buf(), InMemoryMavenRepo { files })?;
    client.add_repository(base);

    let root = MavenCoordinates::new("com.app", "root");
    let root_ver = SemverVersion::from_str("1.0.0")?;
    client.add_package(
        root.clone(),
        root_ver.clone(),
        vec![DependencyRequirement::from_str(
            "com.acme:snap:[1.0.0-SNAPSHOT]",
        )?],
    )?;

    let res = client.resolve_detailed(root, root_ver)?;
    assert_eq!(res.len(), 1);
    assert_eq!(res[0].version.as_raw(), "1.0.0-SNAPSHOT");
    assert_eq!(
        res[0].source_url.as_deref(),
        Some("https://repo.example.test/com/acme/snap/1.0.0-SNAPSHOT/snap-1.0.0-20260101.120000-7.jar")
    );
    assert_eq!(std::fs::read(&res[0].path)?, b"PK_SNAP_TS");
    Ok(())
}

#[test]
fn test_materialize_locked_rejects_unconfigured_repo_url() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let mut client = RepositoryClient::new(
        tmp.path().to_path_buf(),
        InMemoryMavenRepo {
            files: std::collections::HashMap::new(),
        },
    )?;
    client.add_repository("https://trusted.example.test/maven2");

    let lockfile = crorust_mvn::MavenLockfile {
        version: crorust_mvn::MAVEN_LOCKFILE_VERSION,
        root_fingerprint: "fp".to_string(),
        artifacts: vec![crorust_mvn::LockedMavenArtifact {
            group: "com.acme".to_string(),
            name: "lib".to_string(),
            version: "1.0.0".to_string(),
            packaging: "jar".to_string(),
            classifier: None,
            scope: "compile".to_string(),
            sha256: "a".repeat(64),
            url: Some("https://evil.example.net/com/acme/lib/1.0.0/lib-1.0.0.jar".to_string()),
            topo_order: Some(0),
        }],
    };

    let err = client
        .materialize_locked(&lockfile)
        .expect_err("unconfigured lockfile host must be rejected");
    assert!(
        format!("{err:#}").contains("does not match any configured Maven repository"),
        "unexpected error: {err:#}"
    );
    Ok(())
}

#[test]
fn test_snapshot_refresh_overwrites_cached_pom() -> Result<()> {
    use std::sync::{Arc, Mutex};
    struct MutableRepo {
        pom_body: Arc<Mutex<String>>,
    }
    impl Download for MutableRepo {
        fn download(&self, url: &str, dest: &Path) -> Result<()> {
            if let Some(p) = dest.parent() {
                std::fs::create_dir_all(p)?;
            }
            if url.ends_with(".pom") {
                std::fs::write(dest, self.pom_body.lock().unwrap().as_bytes())?;
                Ok(())
            } else if url.ends_with("maven-metadata.xml") {
                std::fs::write(
                    dest,
                    "<metadata><groupId>com.acme</groupId><artifactId>snap</artifactId><versioning><versions><version>1.0.0-SNAPSHOT</version></versions></versioning></metadata>",
                )?;
                Ok(())
            } else if url.ends_with(".jar") {
                std::fs::write(dest, b"PK_SNAP_JAR")?;
                Ok(())
            } else {
                anyhow::bail!("404: {url}")
            }
        }
    }

    let tmp = tempfile::tempdir()?;
    let pom_body = Arc::new(Mutex::new(
        "<project><groupId>com.acme</groupId><artifactId>snap</artifactId><version>1.0.0-SNAPSHOT</version><properties><tag>v1</tag></properties></project>".to_string(),
    ));
    let mut client = RepositoryClient::new(
        tmp.path().to_path_buf(),
        MutableRepo {
            pom_body: pom_body.clone(),
        },
    )?
    .with_refresh_dependencies(true);
    client.add_repository("https://repo.example.test/maven2");

    let coord = MavenCoordinates::new("com.acme", "snap");
    let ver = SemverVersion::from_str("1.0.0-SNAPSHOT")?;
    let root = MavenCoordinates::new("com.app", "root");
    let root_ver = SemverVersion::from_str("1.0.0")?;
    client.add_package(
        root.clone(),
        root_ver.clone(),
        vec![DependencyRequirement::from_str(
            "com.acme:snap:[1.0.0-SNAPSHOT]",
        )?],
    )?;

    let _ = client.resolve_detailed(root.clone(), root_ver.clone())?;
    let cached_pom = tmp.path().join("com.acme-snap-1.0.0-SNAPSHOT.pom");
    assert!(std::fs::read_to_string(&cached_pom)?.contains("<tag>v1</tag>"));

    *pom_body.lock().unwrap() =
        "<project><groupId>com.acme</groupId><artifactId>snap</artifactId><version>1.0.0-SNAPSHOT</version><properties><tag>v2</tag></properties></project>".to_string();
    let mut client2 = RepositoryClient::new(
        tmp.path().to_path_buf(),
        MutableRepo {
            pom_body: pom_body.clone(),
        },
    )?
    .with_refresh_dependencies(true);
    client2.add_repository("https://repo.example.test/maven2");
    client2.add_package(
        root.clone(),
        root_ver.clone(),
        vec![DependencyRequirement::from_str(
            "com.acme:snap:[1.0.0-SNAPSHOT]",
        )?],
    )?;
    let _ = client2.resolve_detailed(root, root_ver)?;
    assert!(std::fs::read_to_string(&cached_pom)?.contains("<tag>v2</tag>"));
    let _ = (coord, ver);
    Ok(())
}

#[test]
fn test_kmp_gradle_module_replaces_fallback_jvm_pom_dependencies() -> Result<()> {
    use std::collections::HashMap;
    let tmp = tempfile::tempdir()?;
    let base = "https://repo.example.test/maven2";
    let mut files: HashMap<String, Vec<u8>> = HashMap::new();

    files.insert(
        format!("{base}/com/acme/kmp-lib/maven-metadata.xml"),
        b"<metadata><versioning><versions><version>1.0.0</version></versions></versioning></metadata>".to_vec(),
    );
    // KMP root POM carries Gradle metadata marker + legacy Maven fallback pointing to `-jvm`.
    files.insert(
        format!("{base}/com/acme/kmp-lib/1.0.0/kmp-lib-1.0.0.pom"),
        br#"<!-- do_not_remove: published-with-gradle-metadata -->
        <project>
            <groupId>com.acme</groupId>
            <artifactId>kmp-lib</artifactId>
            <version>1.0.0</version>
            <packaging>pom</packaging>
            <dependencies>
                <dependency>
                    <groupId>com.acme</groupId>
                    <artifactId>kmp-lib-jvm</artifactId>
                    <version>1.0.0</version>
                </dependency>
            </dependencies>
        </project>"#
            .to_vec(),
    );
    // Gradle `.module` redirects Android builds to `kmp-lib-android`.
    files.insert(
        format!("{base}/com/acme/kmp-lib/1.0.0/kmp-lib-1.0.0.module"),
        br#"{
            "formatVersion": "1.1",
            "variants": [
                {
                    "name": "jvmRuntimeElements",
                    "attributes": {
                        "org.gradle.category": "library",
                        "org.gradle.usage": "java-runtime",
                        "org.jetbrains.kotlin.platform.type": "jvm"
                    },
                    "available-at": {
                        "url": "../../kmp-lib-jvm/1.0.0/kmp-lib-jvm-1.0.0.module",
                        "group": "com.acme",
                        "module": "kmp-lib-jvm",
                        "version": "1.0.0"
                    }
                },
                {
                    "name": "androidRuntimeElements",
                    "attributes": {
                        "org.gradle.category": "library",
                        "org.gradle.usage": "java-runtime",
                        "org.jetbrains.kotlin.platform.type": "androidJvm"
                    },
                    "available-at": {
                        "url": "../../kmp-lib-android/1.0.0/kmp-lib-android-1.0.0.module",
                        "group": "com.acme",
                        "module": "kmp-lib-android",
                        "version": "1.0.0"
                    }
                }
            ]
        }"#
        .to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/kmp-lib-android/maven-metadata.xml"),
        b"<metadata><versioning><versions><version>1.0.0</version></versions></versioning></metadata>".to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/kmp-lib-android/1.0.0/kmp-lib-android-1.0.0.pom"),
        b"<project><groupId>com.acme</groupId><artifactId>kmp-lib-android</artifactId><version>1.0.0</version><packaging>aar</packaging></project>".to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/kmp-lib-android/1.0.0/kmp-lib-android-1.0.0.aar"),
        b"PK_ANDROID_AAR".to_vec(),
    );
    // Also populate `-jvm` so if the bug existed it would silently resolve both!
    files.insert(
        format!("{base}/com/acme/kmp-lib-jvm/maven-metadata.xml"),
        b"<metadata><versioning><versions><version>1.0.0</version></versions></versioning></metadata>".to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/kmp-lib-jvm/1.0.0/kmp-lib-jvm-1.0.0.pom"),
        b"<project><groupId>com.acme</groupId><artifactId>kmp-lib-jvm</artifactId><version>1.0.0</version></project>".to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/kmp-lib-jvm/1.0.0/kmp-lib-jvm-1.0.0.jar"),
        b"PK_JVM_JAR".to_vec(),
    );

    let mut client = RepositoryClient::new(tmp.path().to_path_buf(), InMemoryMavenRepo { files })?;
    client.add_repository(base);

    let root = MavenCoordinates::new("com.app", "root");
    let root_ver = SemverVersion::from_str("1.0.0")?;
    client.add_package(
        root.clone(),
        root_ver.clone(),
        vec![DependencyRequirement::from_str("com.acme:kmp-lib:[1.0.0]")?],
    )?;

    let resolved = client.resolve_detailed(root, root_ver)?;
    let ids: Vec<String> = resolved
        .iter()
        .map(|a| a.coordinate.artifact_id().to_string())
        .collect();
    assert!(
        ids.contains(&"kmp-lib-android".to_string()),
        "expected kmp-lib-android in resolved deps, got: {ids:?}"
    );
    assert!(
        !ids.contains(&"kmp-lib-jvm".to_string()),
        "fallback kmp-lib-jvm must NOT be unioned with kmp-lib-android, got: {ids:?}"
    );
    Ok(())
}

#[test]
fn test_materialize_locked_reversed_topo_order_multi_repo_fallback() -> Result<()> {
    use crorust_mvn::{LockedMavenArtifact, MavenLockfile};
    use sha2::{Digest, Sha256};
    use std::collections::HashMap;

    let tmp = tempfile::tempdir()?;
    let primary_repo = "https://primary.example.test/maven2";
    let fallback_repo = "https://fallback.example.test/maven2";

    let bytes_a = b"PK_ARTIFACT_A_BYTES".to_vec();
    let bytes_b = b"PK_ARTIFACT_B_BYTES".to_vec();
    let sha_a = hex::encode(Sha256::digest(&bytes_a));
    let sha_b = hex::encode(Sha256::digest(&bytes_b));

    let mut files: HashMap<String, Vec<u8>> = HashMap::new();
    // Primary repo intentionally returns 404 for both artifacts, forcing multi-repo fallback.
    files.insert(
        format!("{fallback_repo}/com/acme/alpha/1.0.0/alpha-1.0.0.jar"),
        bytes_a.clone(),
    );
    files.insert(
        format!("{fallback_repo}/com/acme/beta/2.0.0/beta-2.0.0.jar"),
        bytes_b.clone(),
    );

    let mut client = RepositoryClient::new(tmp.path().to_path_buf(), InMemoryMavenRepo { files })?;
    client.add_repository(primary_repo);
    client.add_repository(fallback_repo);

    // Deliberately store artifacts in REVERSED topo_order in the lockfile so `lockfile.artifacts`
    // order differs from `sorted_locked` / `resolved` order.
    let lockfile = MavenLockfile {
        version: crorust_mvn::MAVEN_LOCKFILE_VERSION,
        root_fingerprint: "test-reversed-topo".to_string(),
        artifacts: vec![
            LockedMavenArtifact {
                group: "com.acme".to_string(),
                name: "beta".to_string(),
                version: "2.0.0".to_string(),
                packaging: "jar".to_string(),
                classifier: None,
                scope: "compile".to_string(),
                sha256: sha_b.clone(),
                url: Some(format!("{primary_repo}/com/acme/beta/2.0.0/beta-2.0.0.jar")),
                topo_order: Some(2),
            },
            LockedMavenArtifact {
                group: "com.acme".to_string(),
                name: "alpha".to_string(),
                version: "1.0.0".to_string(),
                packaging: "jar".to_string(),
                classifier: None,
                scope: "compile".to_string(),
                sha256: sha_a.clone(),
                url: Some(format!(
                    "{primary_repo}/com/acme/alpha/1.0.0/alpha-1.0.0.jar"
                )),
                topo_order: Some(1),
            },
        ],
    };

    let materialized = client.materialize_locked(&lockfile)?;
    assert_eq!(materialized.len(), 2);
    assert_eq!(materialized[0].coordinate.artifact_id(), "alpha");
    assert_eq!(materialized[0].sha256.as_deref(), Some(sha_a.as_str()));
    assert_eq!(std::fs::read(&materialized[0].path)?, bytes_a);
    assert_eq!(materialized[1].coordinate.artifact_id(), "beta");
    assert_eq!(materialized[1].sha256.as_deref(), Some(sha_b.as_str()));
    assert_eq!(std::fs::read(&materialized[1].path)?, bytes_b);
    Ok(())
}

#[test]
fn test_missing_pom_404_emits_mvn_pom_not_found_warning() -> Result<()> {
    use std::collections::HashMap;
    let tmp = tempfile::tempdir()?;
    let base = "https://repo.example.test/maven2";
    let mut files: HashMap<String, Vec<u8>> = HashMap::new();

    // Artifact has metadata and JAR, but NO `.pom` (404).
    files.insert(
        format!("{base}/com/acme/no-pom/maven-metadata.xml"),
        b"<metadata><versioning><versions><version>1.0.0</version></versions></versioning></metadata>".to_vec(),
    );
    files.insert(
        format!("{base}/com/acme/no-pom/1.0.0/no-pom-1.0.0.jar"),
        b"PK_NO_POM_JAR".to_vec(),
    );

    let mut client = RepositoryClient::new(tmp.path().to_path_buf(), InMemoryMavenRepo { files })?;
    client.add_repository(base);

    let root = MavenCoordinates::new("com.app", "root");
    let root_ver = SemverVersion::from_str("1.0.0")?;
    client.add_package(
        root.clone(),
        root_ver.clone(),
        vec![DependencyRequirement::from_str("com.acme:no-pom:[1.0.0]")?],
    )?;

    let out = client.resolve_detailed_with_warnings(root, root_ver)?;
    assert_eq!(out.artifacts.len(), 1);
    assert!(
        out.warnings.iter().any(|w| w.code == "MVN_POM_NOT_FOUND"),
        "expected MVN_POM_NOT_FOUND warning on 404 POM, got: {:?}",
        out.warnings
    );
    Ok(())
}
