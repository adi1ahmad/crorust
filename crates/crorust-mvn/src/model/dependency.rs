use crate::model::coordinate::{MavenCoordinates, SemverVersion};
use anyhow::{Context, Result};
use pubgrub::range::Range;
use serde::{Deserialize, Serialize};
use std::str::FromStr;
use std::sync::Arc;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum DependencyScopeKind {
    Compile,
    Runtime,
    Provided,
    Test,
    System,
    Import,
}

impl DependencyScopeKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Compile => "compile",
            Self::Runtime => "runtime",
            Self::Provided => "provided",
            Self::Test => "test",
            Self::System => "system",
            Self::Import => "import",
        }
    }

    pub fn parse_opt(scope: Option<&str>) -> Self {
        match scope.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            None | Some("") | Some("compile") => Self::Compile,
            Some("runtime") => Self::Runtime,
            Some("provided") => Self::Provided,
            Some("test") => Self::Test,
            Some("system") => Self::System,
            Some("import") => Self::Import,
            _ => Self::Compile,
        }
    }

    pub fn is_compile_only(&self) -> bool {
        matches!(self, Self::Provided | Self::System)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Hash, Deserialize, Serialize)]
pub struct DependencyExclusion {
    #[serde(rename = "groupId")]
    pub group: String,
    #[serde(rename = "artifactId")]
    pub name: String,
}

impl DependencyExclusion {
    pub fn matches(&self, coord: &MavenCoordinates) -> bool {
        let group_ok = self.group == "*" || self.group == coord.group_id();
        let name_ok = self.name == "*" || self.name == coord.artifact_id();
        group_ok && name_ok
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
pub struct ExclusionContainer {
    #[serde(rename = "exclusion", default)]
    pub exclusions: Vec<DependencyExclusion>,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename = "dependency")]
pub struct DependencyRequirement {
    #[serde(rename = "groupId")]
    pub group: Arc<str>,
    #[serde(rename = "artifactId")]
    pub name: Arc<str>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(rename = "type", default)]
    pub artifact_type: Option<String>,
    #[serde(default)]
    pub classifier: Option<String>,
    #[serde(default)]
    pub optional: Option<String>,
    #[serde(default)]
    pub exclusions: ExclusionContainer,
    #[serde(skip)]
    pub rejects: Vec<String>,
}

impl DependencyRequirement {
    pub fn package(&self) -> MavenCoordinates {
        MavenCoordinates {
            group: self.group.clone(),
            name: self.name.clone(),
        }
    }

    pub fn coordinate(&self) -> MavenCoordinates {
        self.package()
    }

    pub fn scope(&self) -> Option<&str> {
        self.scope.as_deref()
    }

    pub fn effective_scope(&self) -> DependencyScopeKind {
        DependencyScopeKind::parse_opt(self.scope.as_deref())
    }

    pub fn is_bom_import(&self) -> bool {
        self.effective_scope() == DependencyScopeKind::Import
            && self
                .artifact_type
                .as_deref()
                .map(|t| t.trim().eq_ignore_ascii_case("pom"))
                .unwrap_or(false)
    }

    pub fn is_optional(&self) -> bool {
        self.optional
            .as_deref()
            .map(|s| s.trim().eq_ignore_ascii_case("true"))
            .unwrap_or(false)
    }

    pub fn version(&self) -> Option<&str> {
        self.version.as_deref()
    }

    pub fn exclusions(&self) -> &[DependencyExclusion] {
        &self.exclusions.exclusions
    }

    pub fn range(&self) -> Result<Range<SemverVersion>> {
        match &self.version {
            Some(v) => crate::interval::parse_version_constraint(v),
            None => Ok(Range::any()),
        }
    }
}

impl FromStr for DependencyRequirement {
    type Err = anyhow::Error;

    fn from_str(dep: &str) -> Result<Self> {
        let (group, rest) = dep.split_once(':').context("invalid dep")?;
        let (name, version) = rest.split_once(':').context("invalid dep")?;
        anyhow::ensure!(
            !group.trim().is_empty() && !name.trim().is_empty() && !version.trim().is_empty(),
            "Dependency coordinate `{dep}` contains an empty group, artifact, or version"
        );
        let parsed = Self {
            group: Arc::from(group.trim()),
            name: Arc::from(name.trim()),
            version: Some(version.trim().into()),
            scope: None,
            artifact_type: None,
            classifier: None,
            optional: None,
            exclusions: ExclusionContainer::default(),
            rejects: Vec::new(),
        };
        let _ = parsed.range()?;
        Ok(parsed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_android_dependency_declaration() -> Result<()> {
        let pom_snippet = r#"
            <dependency>
                <groupId>androidx.activity</groupId>
                <artifactId>activity-ktx</artifactId>
                <version>1.9.0</version>
                <scope>compile</scope>
                <optional> false </optional>
                <exclusions>
                    <exclusion>
                        <groupId>org.jetbrains.kotlin</groupId>
                        <artifactId>kotlin-stdlib-jdk7</artifactId>
                    </exclusion>
                </exclusions>
            </dependency>"#;

        let dep: DependencyRequirement = quick_xml::de::from_str(pom_snippet)?;
        assert_eq!(&*dep.package().group, "androidx.activity");
        assert_eq!(&*dep.package().name, "activity-ktx");
        assert_eq!(dep.version(), Some("1.9.0"));
        assert_eq!(dep.effective_scope(), DependencyScopeKind::Compile);
        assert!(!dep.is_optional());
        assert_eq!(dep.exclusions().len(), 1);
        assert!(dep.exclusions()[0].matches(&MavenCoordinates::new(
            "org.jetbrains.kotlin",
            "kotlin-stdlib-jdk7"
        )));

        let parsed = DependencyRequirement::from_str("androidx.compose.ui:ui:1.6.7")?;
        assert_eq!(&*parsed.package().group, "androidx.compose.ui");
        Ok(())
    }
}
