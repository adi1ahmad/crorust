//! Declarative template registry backed by per-template `template.toml` descriptors.
//!
//! Each `template.toml` is staged into `OUT_DIR/template_manifests/` by `build.rs` (from live
//! `templates/*/template.toml` inside the workspace, or from `assets/template_manifests/` when
//! packaged for crates.io) so `TemplateRegistry::entries()` never reaches outside the crate root.

use crate::commands::template::scaffold::TemplateVariant;
use anyhow::{Context, Result};
use serde::Deserialize;
use std::path::Path;
use std::sync::OnceLock;

/// Parsed representation of a template's `template.toml` descriptor.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TemplateManifest {
    pub template: TemplateMeta,
    pub tokens: TemplateTokenSpec,
    #[serde(default)]
    pub scaffold: TemplateScaffoldSpec,
}

/// User-facing metadata and target entry-point layout for a template.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TemplateMeta {
    pub id: String,
    pub display_name: String,
    pub category: String,
    pub tier: String,
    pub summary: String,
    pub rust_toolchain: String,
    pub edition: String,
    pub platforms: Vec<String>,
    #[serde(default)]
    pub embedded: bool,
    pub entry_points: TemplateEntryPoints,
}

/// Cargo target kind a template compiles for a given platform.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum EntryPointKind {
    Bin,
    Cdylib,
    Lib,
}

/// Per-platform crate target types declared in `template.toml`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TemplateEntryPoints {
    pub desktop: EntryPointKind,
    pub android: EntryPointKind,
    pub ios: EntryPointKind,
    pub web: EntryPointKind,
}

/// Exact string substitution applied to template source files during scaffolding.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiteralReplacement {
    #[serde(rename = "match")]
    pub pattern: String,
    pub replace: String,
}

/// Source tokens inside a template that `ScaffoldEngine` rewrites to the new project's names.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TemplateTokenSpec {
    pub pkg_kebab: String,
    pub pkg_snake: String,
    pub bin_name: String,
    pub app_type: String,
    pub package_id: String,
    pub jni_path: String,
    pub jni_prefix: String,
    pub publisher_cn: String,
    pub label: String,
    #[serde(default)]
    pub literal_replacements: Vec<LiteralReplacement>,
}

/// Optional file exclusions and post-init CLI hints declared by a template.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TemplateScaffoldSpec {
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(default)]
    pub post_init_hints: Vec<String>,
}

impl TemplateManifest {
    pub fn from_toml_str(raw: &str, source_label: &str) -> Result<Self> {
        toml::from_str(raw)
            .with_context(|| format!("Failed to parse template descriptor '{source_label}'"))
    }

    pub fn from_dir(dir: &Path) -> Result<Self> {
        let path = dir.join("template.toml");
        let raw = std::fs::read_to_string(&path)
            .with_context(|| format!("Missing template descriptor '{}'", path.display()))?;
        Self::from_toml_str(&raw, &path.display().to_string())
    }
}

/// Registered template variant paired with its workspace path and parsed descriptor.
pub struct TemplateRegistryEntry {
    pub variant: TemplateVariant,
    pub in_tree_rel_dir: &'static str,
    pub manifest: TemplateManifest,
}

/// Static catalog of all built-in application templates.
pub struct TemplateRegistry;

impl TemplateRegistry {
    /// Returns every registered template in display order.
    ///
    /// Keep this list synchronized with `TEMPLATE_MANIFEST_SOURCES` in `build.rs`
    /// and `scripts/verify-template-archive.sh`.
    pub fn entries() -> &'static [TemplateRegistryEntry] {
        static ENTRIES: OnceLock<Vec<TemplateRegistryEntry>> = OnceLock::new();
        ENTRIES.get_or_init(|| {
            let specs: &[(TemplateVariant, &str, &str)] = &[
                (
                    TemplateVariant::Minimal,
                    "templates/minimal",
                    include_str!(concat!(env!("OUT_DIR"), "/template_manifests/minimal.toml")),
                ),
                (
                    TemplateVariant::Showcase,
                    "templates/crorust.ruxt",
                    include_str!(concat!(
                        env!("OUT_DIR"),
                        "/template_manifests/showcase.toml"
                    )),
                ),
                (
                    TemplateVariant::Bevy,
                    "templates/bevy",
                    include_str!(concat!(env!("OUT_DIR"), "/template_manifests/bevy.toml")),
                ),
                (
                    TemplateVariant::Slint,
                    "templates/slint",
                    include_str!(concat!(env!("OUT_DIR"), "/template_manifests/slint.toml")),
                ),
                (
                    TemplateVariant::Gpui,
                    "templates/gpui",
                    include_str!(concat!(env!("OUT_DIR"), "/template_manifests/gpui.toml")),
                ),
                (
                    TemplateVariant::Iced,
                    "templates/iced",
                    include_str!(concat!(env!("OUT_DIR"), "/template_manifests/iced.toml")),
                ),
                (
                    TemplateVariant::Dioxus,
                    "templates/dioxus",
                    include_str!(concat!(env!("OUT_DIR"), "/template_manifests/dioxus.toml")),
                ),
            ];
            specs
                .iter()
                .map(|(variant, rel_dir, raw)| TemplateRegistryEntry {
                    variant: *variant,
                    in_tree_rel_dir: rel_dir,
                    manifest: TemplateManifest::from_toml_str(raw, rel_dir)
                        .expect("Embedded template.toml must be valid"),
                })
                .collect()
        })
    }

    pub fn get(variant: TemplateVariant) -> &'static TemplateRegistryEntry {
        Self::entries()
            .iter()
            .find(|e| e.variant == variant)
            .expect("Every TemplateVariant must be registered in TemplateRegistry")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_parses_all_descriptors() {
        let entries = TemplateRegistry::entries();
        assert!(entries.len() >= 2);
        for entry in entries {
            assert!(!entry.manifest.template.id.is_empty());
            assert!(!entry.manifest.template.platforms.is_empty());
        }
    }
}
