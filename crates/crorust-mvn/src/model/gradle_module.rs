use serde::Deserialize;
use std::collections::HashMap;

/// Minimal representation of Gradle Module Metadata (`.module` JSON format 1.1)
/// used by Kotlin Multiplatform and modern AndroidX artifacts to redirect root
/// multiplatform coordinates (e.g. `androidx.annotation:annotation`) to their
/// platform-specific JVM/Android variant (`androidx.annotation:annotation-jvm`).
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GradleModuleMetadata {
    #[serde(default)]
    pub format_version: String,
    #[serde(default)]
    pub variants: Vec<GradleVariant>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GradleVariant {
    pub name: String,
    #[serde(default)]
    pub attributes: HashMap<String, serde_json::Value>,
    #[serde(rename = "available-at", default)]
    pub available_at: Option<GradleAvailableAt>,
    #[serde(default)]
    pub dependencies: Vec<GradleDependency>,
    #[serde(default)]
    pub dependency_constraints: Vec<GradleDependencyConstraint>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct GradleAvailableAt {
    pub url: String,
    pub group: String,
    pub module: String,
    pub version: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GradleVersionConstraint {
    #[serde(default)]
    pub requires: Option<String>,
    #[serde(default)]
    pub strictly: Option<String>,
    #[serde(default)]
    pub prefers: Option<String>,
    #[serde(default)]
    pub rejects: Vec<String>,
}

impl GradleVersionConstraint {
    /// Translates Gradle's rich version constraint (`strictly`, `requires`, `prefers`) into a
    /// Maven version/range expression. `strictly` maps to an exact bracket range unless it is
    /// already a Maven/Gradle range.
    pub fn to_maven_version(&self) -> Option<String> {
        if let Some(ref s) = self.strictly {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                if trimmed.starts_with('[') || trimmed.starts_with('(') || trimmed.starts_with(']')
                {
                    return Some(trimmed.to_string());
                }
                return Some(format!("[{trimmed}]"));
            }
        }
        if let Some(ref r) = self.requires {
            let trimmed = r.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
        if let Some(ref p) = self.prefers {
            let trimmed = p.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
        None
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GradleExclude {
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub module: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GradleArtifactSelector {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(rename = "type", default)]
    pub artifact_type: Option<String>,
    #[serde(default)]
    pub extension: Option<String>,
    #[serde(default)]
    pub classifier: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GradleThirdPartyCompatibility {
    #[serde(default)]
    pub artifact_selector: Option<GradleArtifactSelector>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GradleDependency {
    pub group: String,
    pub module: String,
    #[serde(default)]
    pub version: Option<GradleVersionConstraint>,
    #[serde(default)]
    pub excludes: Vec<GradleExclude>,
    #[serde(default)]
    pub attributes: HashMap<String, serde_json::Value>,
    #[serde(default)]
    pub third_party_compatibility: Option<GradleThirdPartyCompatibility>,
}

impl GradleDependency {
    pub fn is_platform_bom(&self) -> bool {
        self.attributes
            .get("org.gradle.category")
            .and_then(|v| v.as_str())
            .is_some_and(|c| c == "platform" || c == "enforced-platform")
    }

    pub fn classifier(&self) -> Option<&str> {
        self.third_party_compatibility
            .as_ref()
            .and_then(|t| t.artifact_selector.as_ref())
            .and_then(|s| s.classifier.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GradleDependencyConstraint {
    pub group: String,
    pub module: String,
    #[serde(default)]
    pub version: Option<GradleVersionConstraint>,
}

impl GradleModuleMetadata {
    pub fn from_json(json: &str) -> anyhow::Result<Self> {
        Ok(serde_json::from_str(json)?)
    }

    /// Selects the highest-priority JVM/Android runtime variant from a Gradle `.module` file.
    pub fn select_android_jvm_variant(&self) -> Option<&GradleVariant> {
        let mut best: Option<(u32, &GradleVariant)> = None;

        for variant in &self.variants {
            let usage = variant
                .attributes
                .get("org.gradle.usage")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let platform = variant
                .attributes
                .get("org.jetbrains.kotlin.platform.type")
                .and_then(|v| v.as_str());
            let category = variant
                .attributes
                .get("org.gradle.category")
                .and_then(|v| v.as_str())
                .unwrap_or("library");

            // Skip documentation, platform/BOM, verification, and non-JVM native/js/wasm variants
            if category != "library" {
                continue;
            }
            if let Some(p) = platform {
                if p != "androidJvm" && p != "jvm" {
                    continue;
                }
            }
            if usage != "java-runtime" && usage != "java-api" {
                continue;
            }

            let mut score = 0u32;
            if usage == "java-runtime" {
                score += 100;
            } else {
                score += 50;
            }
            match platform {
                Some("androidJvm") => score += 40,
                Some("jvm") => score += 30,
                None => score += 20,
                _ => {}
            }
            let lower_name = variant.name.to_ascii_lowercase();
            if lower_name.contains("android") && lower_name.contains("runtime") {
                score += 25;
            } else if lower_name.contains("jvm") && lower_name.contains("runtime") {
                score += 15;
            }
            if variant.available_at.is_some() {
                score += 10;
            }
            let build_type = variant
                .attributes
                .get("com.android.build.api.attributes.BuildTypeAttr")
                .and_then(|v| v.as_str())
                .map(|s| s.to_ascii_lowercase());
            if build_type.as_deref() == Some("release") || lower_name.contains("release") {
                score += 12;
            } else if build_type.as_deref() == Some("debug") || lower_name.contains("debug") {
                score = score.saturating_sub(12);
            }

            if best.is_none_or(|(best_score, _)| score > best_score) {
                best = Some((score, variant));
            }
        }

        best.map(|(_, v)| v)
    }

    /// Selects a platform/BOM variant (`org.gradle.category == "platform"` or `"enforced-platform"`)
    /// so Gradle-published BOMs that carry `dependencyConstraints` in `.module` files can populate
    /// managed dependency versions.
    pub fn select_platform_variant(&self) -> Option<&GradleVariant> {
        let mut best: Option<(u32, &GradleVariant)> = None;
        for variant in &self.variants {
            let category = variant
                .attributes
                .get("org.gradle.category")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if category != "platform" && category != "enforced-platform" {
                continue;
            }
            let usage = variant
                .attributes
                .get("org.gradle.usage")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let mut score = 0u32;
            if usage == "java-runtime" || usage.is_empty() {
                score += 100;
            } else if usage == "java-api" {
                score += 50;
            }
            if category == "platform" {
                score += 10;
            }
            if !variant.dependency_constraints.is_empty() {
                score += 20;
            }
            if best.is_none_or(|(best_score, _)| score > best_score) {
                best = Some((score, variant));
            }
        }
        best.map(|(_, v)| v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_select_android_jvm_variant_from_kmp_module() {
        let json = r#"{
            "formatVersion": "1.1",
            "variants": [
                {
                    "name": "iosArm64ApiElements-published",
                    "attributes": {
                        "org.gradle.category": "library",
                        "org.gradle.usage": "kotlin-api",
                        "org.jetbrains.kotlin.platform.type": "native"
                    },
                    "available-at": {
                        "url": "../../annotation-iosarm64/1.9.1/annotation-iosarm64-1.9.1.module",
                        "group": "androidx.annotation",
                        "module": "annotation-iosarm64",
                        "version": "1.9.1"
                    }
                },
                {
                    "name": "jvmRuntimeElements-published",
                    "attributes": {
                        "org.gradle.category": "library",
                        "org.gradle.usage": "java-runtime",
                        "org.jetbrains.kotlin.platform.type": "jvm"
                    },
                    "available-at": {
                        "url": "../../annotation-jvm/1.9.1/annotation-jvm-1.9.1.module",
                        "group": "androidx.annotation",
                        "module": "annotation-jvm",
                        "version": "1.9.1"
                    }
                }
            ]
        }"#;

        let meta = GradleModuleMetadata::from_json(json).expect("valid .module JSON");
        let chosen = meta
            .select_android_jvm_variant()
            .expect("should select jvm runtime variant");
        let avail = chosen.available_at.as_ref().expect("available-at present");
        assert_eq!(avail.group, "androidx.annotation");
        assert_eq!(avail.module, "annotation-jvm");
        assert_eq!(avail.version, "1.9.1");
    }

    #[test]
    fn test_select_android_jvm_variant_prefers_release_over_debug() {
        let json = r#"{
            "variants": [
                {
                    "name": "debugRuntimeElements",
                    "attributes": {
                        "org.gradle.category": "library",
                        "org.gradle.usage": "java-runtime",
                        "org.jetbrains.kotlin.platform.type": "androidJvm",
                        "com.android.build.api.attributes.BuildTypeAttr": "debug"
                    }
                },
                {
                    "name": "releaseRuntimeElements",
                    "attributes": {
                        "org.gradle.category": "library",
                        "org.gradle.usage": "java-runtime",
                        "org.jetbrains.kotlin.platform.type": "androidJvm",
                        "com.android.build.api.attributes.BuildTypeAttr": "release"
                    }
                }
            ]
        }"#;
        let meta = GradleModuleMetadata::from_json(json).unwrap();
        let selected = meta.select_android_jvm_variant().unwrap();
        assert_eq!(selected.name, "releaseRuntimeElements");
    }

    #[test]
    fn test_parse_variant_dependencies_and_constraints() {
        let json = r#"{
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
                            "group": "org.jetbrains.kotlin",
                            "module": "kotlin-stdlib",
                            "version": { "requires": "2.0.21" },
                            "excludes": [
                                { "group": "org.jetbrains", "module": "annotations" }
                            ]
                        },
                        {
                            "group": "com.example",
                            "module": "strict-lib",
                            "version": { "strictly": "1.2.3" },
                            "thirdPartyCompatibility": {
                                "artifactSelector": {
                                    "name": "strict-lib",
                                    "type": "jar",
                                    "extension": "jar",
                                    "classifier": "jvm"
                                }
                            }
                        }
                    ],
                    "dependencyConstraints": [
                        {
                            "group": "androidx.core",
                            "module": "core",
                            "version": { "requires": "1.13.1" }
                        }
                    ]
                }
            ]
        }"#;
        let meta = GradleModuleMetadata::from_json(json).unwrap();
        let variant = meta.select_android_jvm_variant().unwrap();
        assert_eq!(variant.dependencies.len(), 2);
        assert_eq!(
            variant.dependencies[0]
                .version
                .as_ref()
                .and_then(|v| v.to_maven_version())
                .as_deref(),
            Some("2.0.21")
        );
        assert_eq!(variant.dependencies[0].excludes.len(), 1);
        assert_eq!(
            variant.dependencies[1]
                .version
                .as_ref()
                .and_then(|v| v.to_maven_version())
                .as_deref(),
            Some("[1.2.3]")
        );
        assert_eq!(variant.dependencies[1].classifier(), Some("jvm"));
        assert_eq!(variant.dependency_constraints.len(), 1);
        assert_eq!(variant.dependency_constraints[0].group, "androidx.core");
        assert_eq!(
            variant.dependency_constraints[0]
                .version
                .as_ref()
                .and_then(|v| v.to_maven_version())
                .as_deref(),
            Some("1.13.1")
        );
    }
}
