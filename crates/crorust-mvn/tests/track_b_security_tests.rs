use anyhow::Result;
use crorust_mvn::{
    Download, LockedMavenArtifact, MavenLockfile, MavenMetadataDocument, RepositoryClient,
    RepositoryHttpCredentials, MAVEN_LOCKFILE_VERSION,
};
use std::path::Path;
use std::sync::{Arc, Mutex};
use tempfile::tempdir;

/// Regression test for SEC-07: `<snapshotVersion><value>../../secret</value>` and unsafe
/// `<timestamp>` / `<buildNumber>` tokens must return `None` from `resolve_snapshot_version`.
#[test]
fn test_snapshot_version_rejects_path_traversal() {
    let traversal_xml = r#"
        <metadata>
            <groupId>com.example</groupId>
            <artifactId>demo</artifactId>
            <version>1.0.0-SNAPSHOT</version>
            <versioning>
                <latest>1.0.0-SNAPSHOT</latest>
                <release>1.0.0-SNAPSHOT</release>
                <versions><version>1.0.0-SNAPSHOT</version></versions>
                <snapshotVersions>
                    <snapshotVersion>
                        <extension>jar</extension>
                        <value>../../secret</value>
                    </snapshotVersion>
                </snapshotVersions>
            </versioning>
        </metadata>
    "#;
    let doc: MavenMetadataDocument =
        quick_xml::de::from_str(traversal_xml).expect("parse metadata");
    assert_eq!(
        doc.resolve_snapshot_version("1.0.0-SNAPSHOT", "jar", None),
        None
    );

    let traversal_ts_xml = r#"
        <metadata>
            <groupId>com.example</groupId>
            <artifactId>demo</artifactId>
            <version>1.0.0-SNAPSHOT</version>
            <versioning>
                <latest>1.0.0-SNAPSHOT</latest>
                <release>1.0.0-SNAPSHOT</release>
                <versions><version>1.0.0-SNAPSHOT</version></versions>
                <snapshot>
                    <timestamp>2024/../evil</timestamp>
                    <buildNumber>1</buildNumber>
                </snapshot>
            </versioning>
        </metadata>
    "#;
    let doc2: MavenMetadataDocument =
        quick_xml::de::from_str(traversal_ts_xml).expect("parse metadata");
    assert_eq!(
        doc2.resolve_snapshot_version("1.0.0-SNAPSHOT", "jar", None),
        None
    );
}

/// Regression test for SEC-07: lockfile URLs with traversal segments or percent-encoded dots
/// must be rejected before any repository credentials are attached or sent.
#[test]
fn test_materialize_locked_rejects_credential_traversal_urls() -> Result<()> {
    let saw_auth = Arc::new(Mutex::new(false));
    struct RecordingDownload {
        saw_auth: Arc<Mutex<bool>>,
    }
    impl Download for RecordingDownload {
        fn download(&self, _url: &str, _dest: &Path) -> Result<()> {
            anyhow::bail!("unexpected unauthenticated download")
        }
        fn download_with_auth(
            &self,
            _url: &str,
            _dest: &Path,
            auth: Option<&RepositoryHttpCredentials>,
        ) -> Result<()> {
            if auth.is_some() {
                *self.saw_auth.lock().unwrap() = true;
            }
            anyhow::bail!("404 not found")
        }
    }

    let tmp = tempdir()?;
    let mut client = RepositoryClient::new(
        tmp.path().to_path_buf(),
        RecordingDownload {
            saw_auth: saw_auth.clone(),
        },
    )?;
    client.add_repository_with_auth(
        "https://nexus.corp/maven",
        RepositoryHttpCredentials::Bearer {
            token: "super-secret-token".to_string().into(),
        },
    );

    for bad_url in [
        "https://nexus.corp/maven/../../admin",
        "https://nexus.corp/maven/%2e%2e/admin",
        "https://nexus.corp/maven/%2E%2E%2Fadmin",
        "https://nexus.corp/maven/com/example/other/1.0.0/other-1.0.0.jar",
        "https://nexus.corp/maven/com/example/demo/1.0.0/demo-1.0.0.jar?leak=1",
    ] {
        let lockfile = MavenLockfile {
            version: MAVEN_LOCKFILE_VERSION,
            root_fingerprint: "abc".to_string(),
            artifacts: vec![LockedMavenArtifact {
                group: "com.example".to_string(),
                name: "demo".to_string(),
                version: "1.0.0".to_string(),
                packaging: "jar".to_string(),
                classifier: None,
                scope: "compile".to_string(),
                sha256: "deadbeef".repeat(8),
                url: Some(bad_url.to_string()),
                topo_order: Some(0),
            }],
        };
        let err = client
            .materialize_locked(&lockfile)
            .expect_err("traversal or mismatched coordinate URL must fail");
        assert!(
            !(*saw_auth.lock().unwrap()),
            "credentials were leaked for bad URL `{bad_url}` (err: {err:#})"
        );
    }
    Ok(())
}

/// Regression test for SEC-13: swapping declared repository order must change the lockfile fingerprint.
#[test]
fn test_lockfile_fingerprint_depends_on_repository_order() {
    let deps = vec!["com.example:demo:1.0.0".to_string()];
    let fp_ab = MavenLockfile::compute_root_fingerprint(
        &deps,
        &[
            "https://corp.mirror/maven".to_string(),
            "https://repo1.maven.org/maven2".to_string(),
        ],
        "1.9.22",
    );
    let fp_ba = MavenLockfile::compute_root_fingerprint(
        &deps,
        &[
            "https://repo1.maven.org/maven2".to_string(),
            "https://corp.mirror/maven".to_string(),
        ],
        "1.9.22",
    );
    assert_ne!(
        fp_ab, fp_ba,
        "swapping repository order must invalidate lockfile"
    );
}
