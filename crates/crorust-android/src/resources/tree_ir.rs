use crate::manifest::merger::{extract_strings_from_xml, AarFileResourceMap};
use crate::resources::config_qualifier::ResourceConfig;
use crate::resources::values_parser::{
    strip_android_resource_extension, ResourceTableIr, ResourceValueIr,
};
use anyhow::{Context, Result};
use crorust_common::{normalize_for_containment, ContainedRoot};
use std::collections::BTreeMap;
use std::path::Path;

/// Single-pass immutable intermediate representation of an Android `res/` directory tree.
///
/// Walking each `(package_name, res_dir)` root once captures:
/// - `values_xml_inputs`: `(package_name, ResourceConfig, xml_content)` for `ResourceTableIr`
/// - `file_resources`: `AarFileResourceMap` keyed by `(res_type, qualifier, base_name)`
/// - `table_file_entries`: `(res_type, base_name, ResourceConfig, ResourceValueIr)` for `ResourceTableIr`
/// - `string_values`: `<string>` values extracted from unqualified `values/*.xml`
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ResourceTreeIr {
    pub values_xml_inputs: Vec<(String, ResourceConfig, String)>,
    pub file_resources: AarFileResourceMap,
    pub table_file_entries: Vec<(String, String, ResourceConfig, ResourceValueIr)>,
    pub string_values: BTreeMap<String, String>,
}

impl ResourceTreeIr {
    /// Walks `(package_name, res_dir)` roots once in overlay order (libraries first, app `res/` last).
    pub fn collect_pkg_res_dirs<P: AsRef<Path>>(pkg_res_dirs: &[(String, P)]) -> Result<Self> {
        let mut tree = Self::default();

        for (pkg_name, res_dir_ref) in pkg_res_dirs {
            tree.visit_res_dir(pkg_name, res_dir_ref.as_ref())?;
        }

        Ok(tree)
    }

    /// Walks `res_dir` roots once in overlay order when package names are not needed.
    pub fn collect_res_dirs<P: AsRef<Path>>(res_dirs: &[P]) -> Result<Self> {
        let mut tree = Self::default();

        for res_dir_ref in res_dirs {
            tree.visit_res_dir("", res_dir_ref.as_ref())?;
        }

        Ok(tree)
    }

    /// Walks `res_dir` roots once in overlay order and compiles `ResourceTableIr` from the
    /// collected single-pass inputs without re-reading the filesystem.
    pub fn collect_res_dirs_with_table<P: AsRef<Path>>(
        res_dirs: &[P],
    ) -> Result<(Self, ResourceTableIr)> {
        let tree = Self::collect_res_dirs(res_dirs)?;
        let table = tree.to_resource_table_ir()?;
        Ok((tree, table))
    }

    /// Walks `(package_name, res_dir)` roots once in overlay order and compiles `ResourceTableIr`
    /// from the collected single-pass inputs without re-reading the filesystem.
    pub fn collect_pkg_res_dirs_with_table<P: AsRef<Path>>(
        pkg_res_dirs: &[(String, P)],
    ) -> Result<(Self, ResourceTableIr)> {
        let tree = Self::collect_pkg_res_dirs(pkg_res_dirs)?;
        let table = tree.to_resource_table_ir()?;
        Ok((tree, table))
    }

    fn visit_res_dir(&mut self, pkg_name: &str, res_dir: &Path) -> Result<()> {
        match std::fs::metadata(res_dir) {
            Ok(meta) if !meta.is_dir() => return Ok(()),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("Failed inspecting res dir `{}`", res_dir.display()));
            }
        }

        let canonical_res_dir = std::fs::canonicalize(res_dir)
            .with_context(|| format!("Failed canonicalizing res dir `{}`", res_dir.display()))?;
        let root = ContainedRoot::from_canonical_path(canonical_res_dir);

        let verify_contained = |entry_path: &Path| -> Result<std::fs::Metadata> {
            let sym_meta = std::fs::symlink_metadata(entry_path).with_context(|| {
                format!(
                    "Failed inspecting resource entry `{}`",
                    entry_path.display()
                )
            })?;
            if sym_meta.file_type().is_symlink() {
                let target_canon = std::fs::canonicalize(entry_path).with_context(|| {
                    format!(
                        "Failed resolving symlink `{}` inside res dir `{}`",
                        entry_path.display(),
                        res_dir.display()
                    )
                })?;
                anyhow::ensure!(
                    root.contains(normalize_for_containment(&target_canon).as_ref()),
                    "Resource symlink `{}` escapes res dir `{}` (resolved to `{}`)",
                    entry_path.display(),
                    res_dir.display(),
                    target_canon.display()
                );
                return std::fs::metadata(&target_canon).with_context(|| {
                    format!(
                        "Failed inspecting symlink target `{}`",
                        target_canon.display()
                    )
                });
            }
            Ok(sym_meta)
        };

        let mut subdirs = Vec::new();
        for entry in std::fs::read_dir(res_dir)
            .with_context(|| format!("Failed reading res dir `{}`", res_dir.display()))?
        {
            let entry = entry.with_context(|| {
                format!(
                    "Failed iterating entries in res dir `{}`",
                    res_dir.display()
                )
            })?;
            let meta = verify_contained(&entry.path())?;
            if meta.is_dir() {
                subdirs.push(entry);
            }
        }
        subdirs.sort_by_key(|e| e.file_name());

        for subdir_entry in subdirs {
            let subdir_path = subdir_entry.path();
            let folder_name = subdir_entry.file_name().to_string_lossy().into_owned();
            let (res_type, qualifier) = match folder_name.split_once('-') {
                Some((t, q)) => (t.to_string(), q.to_string()),
                None => (folder_name.clone(), String::new()),
            };

            let parsed_config = match ResourceConfig::parse_qualifier(&qualifier) {
                Ok(c) => Some(c),
                Err(e) => {
                    tracing::debug!(
                        "Skipping unsupported qualifier `{qualifier}` for ResourceTableIr in `{}`: {e}",
                        subdir_path.display()
                    );
                    None
                }
            };

            let mut files = Vec::new();
            for entry in std::fs::read_dir(&subdir_path).with_context(|| {
                format!(
                    "Failed reading resource subfolder `{}`",
                    subdir_path.display()
                )
            })? {
                let entry = entry.with_context(|| {
                    format!(
                        "Failed iterating entries in resource subfolder `{}`",
                        subdir_path.display()
                    )
                })?;
                let meta = verify_contained(&entry.path())?;
                if meta.is_file() {
                    files.push(entry);
                }
            }
            files.sort_by_key(|e| e.file_name());

            if res_type == "values" {
                let is_unqualified_values = qualifier.is_empty();
                if parsed_config.is_none() && !is_unqualified_values {
                    continue;
                }

                for file_entry in files {
                    let path = file_entry.path();
                    if path.extension().is_some_and(|ext| ext == "xml") {
                        let content = std::fs::read_to_string(&path).with_context(|| {
                            format!("Failed reading values XML `{}`", path.display())
                        })?;
                        if is_unqualified_values {
                            extract_strings_from_xml(&content, &mut self.string_values)?;
                        }
                        if let Some(ref config) = parsed_config {
                            self.values_xml_inputs.push((
                                pkg_name.to_string(),
                                config.clone(),
                                content,
                            ));
                        }
                    }
                }
            } else {
                for file_entry in files {
                    let file_path = file_entry.path();
                    let file_name = file_entry.file_name().to_string_lossy().into_owned();
                    let base_name = strip_android_resource_extension(&file_name);
                    let apk_rel_path = format!("res/{folder_name}/{file_name}");

                    self.file_resources.insert(
                        (res_type.clone(), qualifier.clone(), base_name.clone()),
                        (file_path, apk_rel_path.clone()),
                    );

                    if let Some(ref config) = parsed_config {
                        let is_proto_xml = res_type != "raw" && file_name.ends_with(".xml");
                        self.table_file_entries.push((
                            res_type.clone(),
                            base_name,
                            config.clone(),
                            ResourceValueIr::FileRef {
                                relative_path: apk_rel_path,
                                is_proto_xml,
                            },
                        ));
                    }
                }
            }
        }

        Ok(())
    }

    /// Compiles the collected single-pass tree into a `ResourceTableIr`.
    pub fn to_resource_table_ir(&self) -> Result<ResourceTableIr> {
        let mut ir = ResourceTableIr::default();
        for (res_type, base_name, config, value) in &self.table_file_entries {
            ir.insert_entry(
                res_type.clone(),
                base_name.clone(),
                config.clone(),
                value.clone(),
            );
        }
        ir.parse_values_xml_batch(&self.values_xml_inputs)?;
        Ok(ir)
    }
}
