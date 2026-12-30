use anyhow::{bail, ensure, Context, Result};
use quick_xml::events::Event;
use quick_xml::Reader;
use serde::{Deserialize, Serialize};

/// Maximum permitted XML element nesting depth in Maven metadata documents.
pub const MAX_METADATA_XML_DEPTH: usize = 128;

/// Validates XML element nesting depth using a streaming reader before serde deserialization.
fn check_metadata_xml_depth(xml: &str) -> Result<()> {
    let mut reader = Reader::from_str(xml);
    let mut buf = Vec::new();
    let mut depth: usize = 0;
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(_)) => {
                depth = depth.saturating_add(1);
                ensure!(
                    depth <= MAX_METADATA_XML_DEPTH,
                    "Maven metadata XML nesting depth exceeds limit ({MAX_METADATA_XML_DEPTH})"
                );
            }
            Ok(Event::Empty(_)) => {
                ensure!(
                    depth < MAX_METADATA_XML_DEPTH,
                    "Maven metadata XML nesting depth exceeds limit ({MAX_METADATA_XML_DEPTH})"
                );
            }
            Ok(Event::End(_)) => {
                depth = depth.saturating_sub(1);
            }
            Ok(Event::Eof) => break,
            Err(err) => bail!("Malformed XML in Maven metadata: {err}"),
            _ => {}
        }
        buf.clear();
    }
    Ok(())
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename = "metadata")]
pub struct MavenMetadataDocument {
    #[serde(rename = "groupId", default)]
    pub group_id: Option<String>,
    #[serde(rename = "artifactId", default)]
    pub artifact_id: Option<String>,
    pub versioning: ReleaseTimeline,
}

/// Returns `true` if `token` is a safe single-segment Maven filename token
/// (ASCII alphanumeric, `.`, `_`, `-`, non-empty, and free of `..`).
pub(crate) fn is_safe_maven_filename_token(token: &str) -> bool {
    !token.is_empty()
        && !token.contains("..")
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

impl MavenMetadataDocument {
    /// Parses a `maven-metadata.xml` document after enforcing [`MAX_METADATA_XML_DEPTH`].
    pub fn from_xml(xml: &str) -> Result<Self> {
        check_metadata_xml_depth(xml)?;
        quick_xml::de::from_str::<Self>(xml).context("Failed deserializing maven-metadata.xml")
    }

    #[inline]
    pub fn latest(&self) -> &str {
        &self.versioning.latest
    }

    #[inline]
    pub fn release(&self) -> &str {
        &self.versioning.release
    }

    #[inline]
    pub fn versions(&self) -> &[String] {
        &self.versioning.versions.version
    }

    #[inline]
    pub fn last_updated(&self) -> Option<&str> {
        self.versioning.last_updated.as_deref()
    }

    /// Resolves the timestamped artifact filename version (e.g. `1.2.3-20240501.123456-42`)
    /// from a version-level `-SNAPSHOT` `maven-metadata.xml` document.
    /// Returns `None` for `<localCopy>true</localCopy>` or when no snapshot metadata is present.
    pub fn resolve_snapshot_version(
        &self,
        base_snapshot_version: &str,
        extension: &str,
        classifier: Option<&str>,
    ) -> Option<String> {
        if let Some(ref list) = self.versioning.snapshot_versions {
            if let Some(entry) = list.snapshot_version.iter().find(|e| {
                let entry_cls = e
                    .classifier
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                e.extension.trim().eq_ignore_ascii_case(extension)
                    && entry_cls == classifier
                    && !e.value.trim().is_empty()
            }) {
                let val = entry.value.trim();
                if !is_safe_maven_filename_token(val) {
                    return None;
                }
                return Some(val.to_string());
            }
        }
        if let Some(ref snap) = self.versioning.snapshot {
            if snap.local_copy == Some(true) {
                return None;
            }
            if let (Some(ts), Some(bn)) = (snap.timestamp.as_deref(), snap.build_number.as_deref())
            {
                let ts = ts.trim();
                let bn = bn.trim();
                if !ts.is_empty() && !bn.is_empty() {
                    if !is_safe_maven_filename_token(ts) || !is_safe_maven_filename_token(bn) {
                        return None;
                    }
                    let stem = base_snapshot_version
                        .strip_suffix("-SNAPSHOT")
                        .unwrap_or(base_snapshot_version);
                    if !is_safe_maven_filename_token(stem) {
                        return None;
                    }
                    return Some(format!("{stem}-{ts}-{bn}"));
                }
            }
        }
        None
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct SnapshotMetadata {
    #[serde(default)]
    pub timestamp: Option<String>,
    #[serde(rename = "buildNumber", default)]
    pub build_number: Option<String>,
    #[serde(rename = "localCopy", default)]
    pub local_copy: Option<bool>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct SnapshotVersionEntry {
    #[serde(default)]
    pub classifier: Option<String>,
    #[serde(default)]
    pub extension: String,
    #[serde(default)]
    pub value: String,
    #[serde(default)]
    pub updated: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct SnapshotVersionList {
    #[serde(rename = "snapshotVersion", default)]
    pub snapshot_version: Vec<SnapshotVersionEntry>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct ReleaseTimeline {
    #[serde(default)]
    pub latest: String,
    #[serde(default)]
    pub release: String,
    #[serde(default)]
    pub versions: VersionEnumeration,
    #[serde(rename = "lastUpdated", default)]
    pub last_updated: Option<String>,
    #[serde(default)]
    pub snapshot: Option<SnapshotMetadata>,
    #[serde(rename = "snapshotVersions", default)]
    pub snapshot_versions: Option<SnapshotVersionList>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct VersionEnumeration {
    #[serde(default)]
    pub version: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;

    #[test]
    fn test_parse_google_android_metadata_document() -> Result<()> {
        let xml_payload = r#"<?xml version="1.0" encoding="UTF-8"?>
<metadata>
  <groupId>androidx.core</groupId>
  <artifactId>core</artifactId>
  <versioning>
    <latest>1.13.1</latest>
    <release>1.13.1</release>
    <versions>
      <version>1.11.0</version>
      <version>1.12.0</version>
      <version>1.13.0</version>
      <version>1.13.1</version>
    </versions>
    <lastUpdated>20240501120000</lastUpdated>
  </versioning>
</metadata>"#;

        let doc: MavenMetadataDocument = quick_xml::de::from_str(xml_payload)?;
        assert_eq!(doc.latest(), "1.13.1");
        assert_eq!(doc.release(), "1.13.1");
        assert_eq!(doc.versions().len(), 4);
        assert_eq!(doc.versions()[0], "1.11.0");
        assert_eq!(doc.versions()[3], "1.13.1");
        assert_eq!(doc.last_updated(), Some("20240501120000"));
        Ok(())
    }

    #[test]
    fn test_parse_snapshot_metadata_and_resolve_timestamped_version() -> Result<()> {
        let xml_payload = r#"<?xml version="1.0" encoding="UTF-8"?>
<metadata>
  <groupId>com.example</groupId>
  <artifactId>snap-lib</artifactId>
  <version>1.2.3-SNAPSHOT</version>
  <versioning>
    <snapshot>
      <timestamp>20240501.123456</timestamp>
      <buildNumber>42</buildNumber>
    </snapshot>
    <lastUpdated>20240501123456</lastUpdated>
    <snapshotVersions>
      <snapshotVersion>
        <extension>pom</extension>
        <value>1.2.3-20240501.123456-42</value>
      </snapshotVersion>
      <snapshotVersion>
        <classifier>sources</classifier>
        <extension>jar</extension>
        <value>1.2.3-20240501.123456-41</value>
      </snapshotVersion>
      <snapshotVersion>
        <extension>aar</extension>
        <value>1.2.3-20240501.123456-42</value>
      </snapshotVersion>
    </snapshotVersions>
  </versioning>
</metadata>"#;

        let doc: MavenMetadataDocument = quick_xml::de::from_str(xml_payload)?;
        assert_eq!(
            doc.resolve_snapshot_version("1.2.3-SNAPSHOT", "aar", None)
                .as_deref(),
            Some("1.2.3-20240501.123456-42")
        );
        assert_eq!(
            doc.resolve_snapshot_version("1.2.3-SNAPSHOT", "jar", Some("sources"))
                .as_deref(),
            Some("1.2.3-20240501.123456-41")
        );
        // Falls back to <snapshot> timestamp/buildNumber for unlisted extensions.
        assert_eq!(
            doc.resolve_snapshot_version("1.2.3-SNAPSHOT", "jar", None)
                .as_deref(),
            Some("1.2.3-20240501.123456-42")
        );
        Ok(())
    }
}
