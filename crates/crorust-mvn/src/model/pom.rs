use crate::model::dependency::{DependencyExclusion, DependencyRequirement};
use anyhow::{bail, ensure, Context, Result};
use quick_xml::events::Event;
use quick_xml::Reader;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;

pub const MAX_INTERPOLATED_VALUE_BYTES: usize = 64 * 1024;
pub const MAX_POM_PROPERTY_COUNT: usize = 4_096;
pub const MAX_POM_PROPERTY_TOTAL_BYTES: usize = 1024 * 1024;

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

const MAX_POM_XML_BYTES: usize = 16 * 1024 * 1024;
const MAX_POM_XML_DEPTH: usize = 128;

impl ProjectObjectModel {
    pub fn from_xml(xml: &str) -> Result<Self> {
        ensure!(
            xml.len() <= MAX_POM_XML_BYTES,
            "Maven POM XML size ({} bytes) exceeds limit ({MAX_POM_XML_BYTES} bytes)",
            xml.len()
        );
        let properties = try_parse_pom_properties(xml)?;
        let mut pom: Self =
            quick_xml::de::from_str(xml).context("Failed to deserialize POM XML")?;
        pom.properties = properties;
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

/// Interpolates `${property}` placeholders iteratively (up to 8 passes to resolve chained properties),
/// failing closed if the expanded value exceeds [`MAX_INTERPOLATED_VALUE_BYTES`] (64 KiB) to prevent
/// "Billion Laughs"-style quadratic/exponential OOM attacks in untrusted POMs.
pub fn try_interpolate_properties(input: &str, props: &HashMap<String, String>) -> Result<String> {
    ensure!(
        input.len() <= MAX_INTERPOLATED_VALUE_BYTES,
        "Maven POM property input exceeded maximum allowed length ({MAX_INTERPOLATED_VALUE_BYTES} bytes)"
    );
    let mut current = input.to_string();
    for _ in 0..8 {
        if !current.contains("${") {
            break;
        }
        let mut next = String::with_capacity(current.len().min(MAX_INTERPOLATED_VALUE_BYTES));
        let mut rest = current.as_str();
        let mut changed = false;

        let push_bounded = |dst: &mut String, addition: &str| -> Result<()> {
            ensure!(
                dst.len().saturating_add(addition.len()) <= MAX_INTERPOLATED_VALUE_BYTES,
                "Maven POM property interpolation exceeded maximum allowed length ({MAX_INTERPOLATED_VALUE_BYTES} bytes)"
            );
            dst.push_str(addition);
            Ok(())
        };

        while let Some(start) = rest.find("${") {
            push_bounded(&mut next, &rest[..start])?;
            let after_open = &rest[start + 2..];
            if let Some(end) = after_open.find('}') {
                let key = after_open[..end].trim();
                if let Some(val) = props.get(key) {
                    push_bounded(&mut next, val)?;
                    changed = true;
                } else {
                    push_bounded(&mut next, "${")?;
                    push_bounded(&mut next, &after_open[..=end])?;
                }
                rest = &after_open[end + 1..];
            } else {
                push_bounded(&mut next, &rest[start..])?;
                rest = "";
                break;
            }
        }
        push_bounded(&mut next, rest)?;
        current = next;
        if !changed {
            break;
        }
    }
    Ok(current)
}

/// Interpolates `${property}` placeholders iteratively (up to 8 passes to resolve chained properties),
/// capping output at [`MAX_INTERPOLATED_VALUE_BYTES`] (64 KiB).
pub fn interpolate_properties(input: &str, props: &HashMap<String, String>) -> String {
    match try_interpolate_properties(input, props) {
        Ok(expanded) => expanded,
        Err(_) => {
            if input.len() <= MAX_INTERPOLATED_VALUE_BYTES {
                input.to_string()
            } else {
                let mut end = MAX_INTERPOLATED_VALUE_BYTES;
                while end > 0 && !input.is_char_boundary(end) {
                    end -= 1;
                }
                input[..end].to_string()
            }
        }
    }
}

/// Extracts `<project><properties><key>value</key></properties></project>` using a depth-aware XML reader,
/// handling self-closing `<prop/>` elements and enforcing count ([`MAX_POM_PROPERTY_COUNT`]) and
/// cumulative byte ([`MAX_POM_PROPERTY_TOTAL_BYTES`]) limits.
pub fn try_parse_pom_properties(xml: &str) -> Result<HashMap<String, String>> {
    ensure!(
        xml.len() <= MAX_POM_XML_BYTES,
        "Maven POM XML size ({} bytes) exceeds limit ({MAX_POM_XML_BYTES} bytes)",
        xml.len()
    );
    let mut props: HashMap<String, String> = HashMap::new();
    let mut reader = Reader::from_str(xml);

    let mut path: Vec<String> = Vec::new();
    let mut current_key: Option<String> = None;
    let mut current_value = String::new();
    let mut total_bytes: usize = 0;
    let mut buf = Vec::new();

    let insert_prop = |props: &mut HashMap<String, String>,
                       total_bytes: &mut usize,
                       key: String,
                       val: String|
     -> Result<()> {
        let is_new = !props.contains_key(&key);
        if is_new {
            ensure!(
                props.len() < MAX_POM_PROPERTY_COUNT,
                "Maven POM <properties> count exceeded limit ({MAX_POM_PROPERTY_COUNT})"
            );
        }
        let added_bytes = if is_new {
            key.len().saturating_add(val.len())
        } else {
            val.len()
        };
        *total_bytes = total_bytes.saturating_add(added_bytes);
        ensure!(
            *total_bytes <= MAX_POM_PROPERTY_TOTAL_BYTES,
            "Maven POM <properties> total size exceeded limit ({MAX_POM_PROPERTY_TOTAL_BYTES} bytes)"
        );
        props.insert(key, val);
        Ok(())
    };

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                ensure!(
                    path.len() < MAX_POM_XML_DEPTH,
                    "Maven POM XML nesting depth exceeds limit ({MAX_POM_XML_DEPTH})"
                );
                let name = e.local_name().as_ref().to_string();
                if path.len() == 2 && path[0] == "project" && path[1] == "properties" {
                    current_key = Some(name.clone());
                    current_value.clear();
                }
                path.push(name);
            }
            Ok(Event::Empty(e)) => {
                if path.len() == 2 && path[0] == "project" && path[1] == "properties" {
                    let name = e.local_name().as_ref().to_string();
                    insert_prop(&mut props, &mut total_bytes, name, String::new())?;
                }
            }
            Ok(Event::Text(t)) => {
                if current_key.is_some() && path.len() == 3 {
                    let text = t.xml10_content();
                    ensure!(
                        current_value.len().saturating_add(text.len())
                            <= MAX_POM_PROPERTY_TOTAL_BYTES,
                        "Maven POM property value exceeded limit ({MAX_POM_PROPERTY_TOTAL_BYTES} bytes)"
                    );
                    current_value.push_str(&text);
                }
            }
            Ok(Event::GeneralRef(r)) => {
                if current_key.is_some() && path.len() == 3 {
                    if let Ok(Some(ch)) = r.resolve_char_ref() {
                        ensure!(
                            current_value.len().saturating_add(ch.len_utf8())
                                <= MAX_POM_PROPERTY_TOTAL_BYTES,
                            "Maven POM property value exceeded limit ({MAX_POM_PROPERTY_TOTAL_BYTES} bytes)"
                        );
                        current_value.push(ch);
                    } else if let Some(ent) = quick_xml::escape::resolve_predefined_entity(&r) {
                        ensure!(
                            current_value.len().saturating_add(ent.len())
                                <= MAX_POM_PROPERTY_TOTAL_BYTES,
                            "Maven POM property value exceeded limit ({MAX_POM_PROPERTY_TOTAL_BYTES} bytes)"
                        );
                        current_value.push_str(ent);
                    }
                }
            }
            Ok(Event::CData(c)) => {
                if current_key.is_some() && path.len() == 3 {
                    let text = c.as_ref();
                    ensure!(
                        current_value.len().saturating_add(text.len())
                            <= MAX_POM_PROPERTY_TOTAL_BYTES,
                        "Maven POM property value exceeded limit ({MAX_POM_PROPERTY_TOTAL_BYTES} bytes)"
                    );
                    current_value.push_str(text);
                }
            }
            Ok(Event::End(_)) => {
                if path.len() == 3 {
                    if let Some(key) = current_key.take() {
                        let trimmed = current_value.trim().to_string();
                        current_value.clear();
                        insert_prop(&mut props, &mut total_bytes, key, trimmed)?;
                    }
                }
                path.pop();
            }
            Ok(Event::Eof) => break,
            Err(err) => bail!("Malformed XML in Maven POM <properties>: {err}"),
            _ => {}
        }
        buf.clear();
    }

    Ok(props)
}

/// Extracts `<project><properties><key>value</key></properties></project>` using a depth-aware XML reader.
pub fn parse_pom_properties(xml: &str) -> HashMap<String, String> {
    try_parse_pom_properties(xml).unwrap_or_default()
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

    #[test]
    fn test_pom_interpolation_billion_laughs_capped_and_empty_property_parsed() -> Result<()> {
        // 1. Exponential property chain (`${p0}` -> 10x `${p1}` -> ... -> 10^6x payload) must fail
        //    cleanly under MAX_INTERPOLATED_VALUE_BYTES without OOMing.
        let mut props = HashMap::new();
        props.insert("p0".to_string(), "A".repeat(128));
        for i in 1..=6 {
            let prev = format!("${{p{}}}", i - 1);
            props.insert(format!("p{i}"), prev.repeat(10));
        }
        let err = try_interpolate_properties("${p6}", &props)
            .expect_err("exponential POM interpolation must fail closed");
        assert!(
            err.to_string().contains("exceeded maximum allowed length"),
            "unexpected error: {err}"
        );
        let capped = interpolate_properties("${p6}", &props);
        assert!(capped.len() <= MAX_INTERPOLATED_VALUE_BYTES);

        // 2. Self-closing `<empty.prop/>` in `<properties>` is recorded as `""` (MVN-04).
        let xml = r#"
        <project>
            <groupId>com.acme</groupId>
            <artifactId>empty-prop</artifactId>
            <version>1.0.0</version>
            <properties>
                <empty.prop/>
                <non.empty>ok</non.empty>
            </properties>
        </project>
        "#;
        let pom = ProjectObjectModel::from_xml(xml)?;
        assert_eq!(
            pom.properties.get("empty.prop").map(String::as_str),
            Some("")
        );
        assert_eq!(
            pom.properties.get("non.empty").map(String::as_str),
            Some("ok")
        );
        Ok(())
    }
}
