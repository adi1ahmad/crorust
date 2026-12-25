use crate::model::dependency::{DependencyExclusion, DependencyRequirement};
use anyhow::{Context, Result};
use quick_xml::events::Event;
use quick_xml::Reader;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct ParentReference {
    #[serde(rename = "groupId")]
    pub group: String,
    #[serde(rename = "artifactId")]
    pub name: String,
    pub version: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct RelocationSpec {
    #[serde(rename = "groupId", default)]
    pub group_id: Option<String>,
    #[serde(rename = "artifactId", default)]
    pub artifact_id: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct DistributionManagement {
    #[serde(default)]
    pub relocation: Option<RelocationSpec>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename = "project")]
pub struct ProjectObjectModel {
    #[serde(rename = "groupId", default)]
    pub group_id: Option<String>,
    #[serde(rename = "artifactId", default)]
    pub artifact_id: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub packaging: Option<String>,
    #[serde(default)]
    pub parent: Option<ParentReference>,
    #[serde(default)]
    pub dependencies: DependencyContainer,
    #[serde(rename = "dependencyManagement", default)]
    pub dependency_management: ManagedDependencyCatalog,
    #[serde(rename = "distributionManagement", default)]
    pub distribution_management: Option<DistributionManagement>,
    #[serde(skip)]
    pub properties: HashMap<String, String>,
    #[serde(skip)]
    pub has_gradle_metadata_marker: bool,
}

/// Maps Maven `<packaging>` lifecycle names to their published artifact file extension.
/// OSGi `bundle`, `eclipse-plugin`, and `maven-plugin` artifacts are all published as `.jar`.
pub fn artifact_extension_for_packaging(packaging: &str) -> &str {
    match packaging {
        "bundle" | "eclipse-plugin" | "maven-plugin" | "hk2-jar" | "orbit" => "jar",
        other => other,
    }
}

impl ProjectObjectModel {
    pub fn from_xml(xml: &str) -> Result<Self> {
        let mut pom: Self =
            quick_xml::de::from_str(xml).context("Failed to deserialize POM XML")?;
        pom.properties = parse_pom_properties(xml);
        pom.has_gradle_metadata_marker = xml.contains("published-with-gradle-metadata");
        Ok(pom)
    }

    pub fn packaging(&self) -> &str {
        self.packaging.as_deref().unwrap_or("jar")
    }

    pub fn artifact_extension(&self) -> &str {
        artifact_extension_for_packaging(self.packaging())
    }

    pub fn effective_group_id(&self) -> Option<&str> {
        self.group_id
            .as_deref()
            .or_else(|| self.parent.as_ref().map(|p| p.group.as_str()))
    }

    pub fn effective_version(&self) -> Option<&str> {
        self.version
            .as_deref()
            .or_else(|| self.parent.as_ref().map(|p| p.version.as_str()))
    }

    pub fn build_property_map(&self) -> HashMap<String, String> {
        let mut props = self.properties.clone();
        if let Some(g) = self.effective_group_id() {
            props.insert("project.groupId".to_string(), g.to_string());
            props.insert("pom.groupId".to_string(), g.to_string());
        }
        if let Some(a) = self.artifact_id.as_deref() {
            props.insert("project.artifactId".to_string(), a.to_string());
            props.insert("pom.artifactId".to_string(), a.to_string());
        }
        if let Some(v) = self.effective_version() {
            props.insert("project.version".to_string(), v.to_string());
            props.insert("pom.version".to_string(), v.to_string());
        }
        if let Some(ref parent) = self.parent {
            props.insert("project.parent.groupId".to_string(), parent.group.clone());
            props.insert("project.parent.artifactId".to_string(), parent.name.clone());
            props.insert("project.parent.version".to_string(), parent.version.clone());
        }
        props
    }

    pub fn dependencies(&self) -> Vec<DependencyRequirement> {
        let props = self.build_property_map();
        let mut managed: HashMap<(Arc<str>, Arc<str>), String> = HashMap::new();
        for dep in &self.dependency_management.dependencies.dependencies {
            if let Some(v) = &dep.version {
                let g = interpolate_properties(&dep.group, &props);
                let n = interpolate_properties(&dep.name, &props);
                managed.insert(
                    (Arc::from(g), Arc::from(n)),
                    interpolate_properties(v, &props),
                );
            }
        }

        let mut result = Vec::new();
        for mut dep in self.dependencies.dependencies.clone() {
            if dep.is_optional() {
                continue;
            }
            dep.group = Arc::from(interpolate_properties(&dep.group, &props));
            dep.name = Arc::from(interpolate_properties(&dep.name, &props));
            if dep.version.is_none() {
                if let Some(managed_ver) = managed.get(&(dep.group.clone(), dep.name.clone())) {
                    dep.version = Some(managed_ver.clone());
                }
            } else if let Some(v) = &dep.version {
                dep.version = Some(interpolate_properties(v, &props));
            }
            result.push(dep);
        }
        result
    }
}

/// Fully resolved Effective POM after `<parent>` inheritance, `<properties>` interpolation,
/// and `<dependencyManagement>` BOM expansion.
#[derive(Clone, Debug, Default)]
pub struct ManagedDependencySpec {
    pub version: Option<String>,
    pub scope: Option<String>,
    pub classifier: Option<String>,
    pub exclusions: Vec<DependencyExclusion>,
}

#[derive(Clone, Debug, Default)]
pub struct EffectivePom {
    pub group: String,
    pub name: String,
    pub version: String,
    pub packaging: String,
    pub properties: HashMap<String, String>,
    pub managed_versions: HashMap<(String, String, String, String), ManagedDependencySpec>,
    pub dependencies: Vec<DependencyRequirement>,
    pub has_gradle_metadata_marker: bool,
}

/// Interpolates `${property}` placeholders iteratively (up to 8 passes to resolve chained properties).
pub fn interpolate_properties(input: &str, props: &HashMap<String, String>) -> String {
    let mut current = input.to_string();
    for _ in 0..8 {
        if !current.contains("${") {
            break;
        }
        let mut next = String::with_capacity(current.len());
        let mut rest = current.as_str();
        let mut changed = false;

        while let Some(start) = rest.find("${") {
            next.push_str(&rest[..start]);
            let after_open = &rest[start + 2..];
            if let Some(end) = after_open.find('}') {
                let key = after_open[..end].trim();
                if let Some(val) = props.get(key) {
                    next.push_str(val);
                    changed = true;
                } else {
                    next.push_str("${");
                    next.push_str(&after_open[..=end]);
                }
                rest = &after_open[end + 1..];
            } else {
                next.push_str(&rest[start..]);
                rest = "";
                break;
            }
        }
        next.push_str(rest);
        current = next;
        if !changed {
            break;
        }
    }
    current
}

/// Extracts `<project><properties><key>value</key></properties></project>` using a depth-aware XML reader.
pub fn parse_pom_properties(xml: &str) -> HashMap<String, String> {
    let mut props = HashMap::new();
    let mut reader = Reader::from_str(xml);

    let mut path: Vec<String> = Vec::new();
    let mut current_key: Option<String> = None;
    let mut current_value = String::new();
    let mut buf = Vec::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let name = e.local_name().as_ref().to_string();
                if path.len() == 2 && path[0] == "project" && path[1] == "properties" {
                    current_key = Some(name.clone());
                    current_value.clear();
                }
                path.push(name);
            }
            Ok(Event::Text(t)) => {
                if current_key.is_some() && path.len() == 3 {
                    current_value.push_str(&t.xml10_content());
                }
            }
            Ok(Event::GeneralRef(r)) => {
                if current_key.is_some() && path.len() == 3 {
                    if let Ok(Some(ch)) = r.resolve_char_ref() {
                        current_value.push(ch);
                    } else if let Some(ent) = quick_xml::escape::resolve_predefined_entity(&r) {
                        current_value.push_str(ent);
                    }
                }
            }
            Ok(Event::CData(c)) => {
                if current_key.is_some() && path.len() == 3 {
                    current_value.push_str(c.as_ref());
                }
            }
            Ok(Event::End(_)) => {
                if path.len() == 3 {
                    if let Some(key) = current_key.take() {
                        props.insert(key, current_value.trim().to_string());
                        current_value.clear();
                    }
                }
                path.pop();
            }
            Ok(Event::Eof) => break,
            Err(_) => break,
            _ => {}
        }
        buf.clear();
    }

    props
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename = "dependencyManagement")]
pub struct ManagedDependencyCatalog {
    #[serde(default)]
    pub dependencies: DependencyContainer,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename = "dependencies")]
pub struct DependencyContainer {
    #[serde(rename = "$value")]
    #[serde(default)]
    pub dependencies: Vec<DependencyRequirement>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::dependency::DependencyScopeKind;

    #[test]
    fn test_pom_parses_parent_properties_bom_and_exclusions() -> Result<()> {
        let xml = r#"
        <project>
            <parent>
                <groupId>androidx.parent</groupId>
                <artifactId>parent-pom</artifactId>
                <version>1.0.0</version>
            </parent>
            <artifactId>sample-lib</artifactId>
            <properties>
                <kotlin.version>2.0.21</kotlin.version>
                <compose.bom.version>2024.10.00</compose.bom.version>
            </properties>
            <dependencyManagement>
                <dependencies>
                    <dependency>
                        <groupId>androidx.compose</groupId>
                        <artifactId>compose-bom</artifactId>
                        <version>${compose.bom.version}</version>
                        <type>pom</type>
                        <scope>import</scope>
                    </dependency>
                </dependencies>
            </dependencyManagement>
            <dependencies>
                <dependency>
                    <groupId>org.jetbrains.kotlin</groupId>
                    <artifactId>kotlin-stdlib</artifactId>
                    <version>${kotlin.version}</version>
                    <exclusions>
                        <exclusion>
                            <groupId>org.jetbrains</groupId>
                            <artifactId>annotations</artifactId>
                        </exclusion>
                    </exclusions>
                </dependency>
            </dependencies>
        </project>
        "#;

        let pom = ProjectObjectModel::from_xml(xml)?;
        let parent = pom.parent.as_ref().expect("parent must parse");
        assert_eq!(parent.group, "androidx.parent");
        assert_eq!(parent.version, "1.0.0");
        assert_eq!(pom.effective_group_id(), Some("androidx.parent"));
        assert_eq!(pom.effective_version(), Some("1.0.0"));
        assert_eq!(
            pom.properties.get("kotlin.version").map(String::as_str),
            Some("2.0.21")
        );

        let bom = &pom.dependency_management.dependencies.dependencies[0];
        assert!(bom.is_bom_import());
        assert_eq!(bom.effective_scope(), DependencyScopeKind::Import);

        let deps = pom.dependencies();
        assert_eq!(deps.len(), 1);
        assert_eq!(deps[0].version(), Some("2.0.21"));
        assert_eq!(deps[0].exclusions().len(), 1);
        Ok(())
    }

    #[test]
    fn test_parse_pom_properties_concatenates_split_text_and_cdata() {
        let xml = r#"
        <project>
            <properties>
                <split.ver>1.2<!-- inline comment -->.3</split.ver>
                <entity.val>foo &amp; bar</entity.val>
                <cdata.val><![CDATA[2.0.0-rc1]]></cdata.val>
            </properties>
        </project>
        "#;
        let props = parse_pom_properties(xml);
        assert_eq!(props.get("split.ver").map(String::as_str), Some("1.2.3"));
        assert_eq!(
            props.get("entity.val").map(String::as_str),
            Some("foo & bar")
        );
        assert_eq!(
            props.get("cdata.val").map(String::as_str),
            Some("2.0.0-rc1")
        );
    }

    #[test]
    fn test_pom_parses_distribution_management_relocation() -> Result<()> {
        let xml = r#"
        <project>
            <groupId>com.old</groupId>
            <artifactId>legacy-lib</artifactId>
            <version>1.0.0</version>
            <distributionManagement>
                <relocation>
                    <groupId>com.new</groupId>
                    <artifactId>modern-lib</artifactId>
                    <version>2.0.0</version>
                </relocation>
            </distributionManagement>
        </project>
        "#;
        let pom = ProjectObjectModel::from_xml(xml)?;
        let reloc = pom
            .distribution_management
            .as_ref()
            .and_then(|dm| dm.relocation.as_ref())
            .expect("relocation must parse");
        assert_eq!(reloc.group_id.as_deref(), Some("com.new"));
        assert_eq!(reloc.artifact_id.as_deref(), Some("modern-lib"));
        assert_eq!(reloc.version.as_deref(), Some("2.0.0"));
        Ok(())
    }
}
