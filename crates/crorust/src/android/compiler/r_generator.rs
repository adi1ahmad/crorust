use super::r_bytecode::RClassBytecodeWriter;
use anyhow::{Context, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Sanitizes an Android resource name for use as a JVM field identifier in `R$<type>.class` / `R.java`.
/// ARSC `key_strings` and `resources.pb` preserve literal `$` and `.`, while JVM fields replace them with `_`.
pub(crate) fn sanitize_jvm_field_name(name: &str) -> String {
    name.replace(['.', '$', '-'], "_")
}

/// Validates a Java package name against the strict ASCII identifier grammar
/// `[A-Za-z_][A-Za-z0-9_]*` per dot-separated segment. This rejects path separators,
/// drive prefixes, traversal tokens, and empty segments before a package name is ever
/// converted into a directory path.
pub(crate) fn validate_java_package_name(pkg: &str) -> Result<Vec<&str>> {
    anyhow::ensure!(!pkg.is_empty(), "AAR Java package name must not be empty");
    let mut segments = Vec::new();
    for seg in pkg.split('.') {
        anyhow::ensure!(
            !seg.is_empty(),
            "Invalid AAR Java package name `{pkg}`: empty segment or leading/trailing dot"
        );
        let mut chars = seg.chars();
        let first = chars.next().unwrap();
        anyhow::ensure!(
            first.is_ascii_alphabetic() || first == '_',
            "Invalid AAR Java package segment `{seg}` in `{pkg}`: must start with ASCII letter or `_`"
        );
        anyhow::ensure!(
            chars.all(|c| c.is_ascii_alphanumeric() || c == '_'),
            "Invalid AAR Java package segment `{seg}` in `{pkg}`: contains disallowed characters"
        );
        segments.push(seg);
    }
    Ok(segments)
}

/// Validates an Android resource type (used as both an `R$<type>` class name and a file
/// name component) against the ASCII identifier grammar `[A-Za-z_][A-Za-z0-9_]*`.
fn validate_resource_type_name(res_type: &str) -> Result<()> {
    anyhow::ensure!(
        !res_type.is_empty(),
        "AAR resource type name must not be empty"
    );
    let mut chars = res_type.chars();
    let first = chars.next().unwrap();
    anyhow::ensure!(
        first.is_ascii_alphabetic() || first == '_',
        "Invalid AAR resource type `{res_type}`: must start with ASCII letter or `_`"
    );
    anyhow::ensure!(
        chars.all(|c| c.is_ascii_alphanumeric() || c == '_'),
        "Invalid AAR resource type `{res_type}`: contains disallowed characters"
    );
    Ok(())
}

/// Resolves `out_dir/<pkg as path>` and verifies the canonical package directory stays
/// contained within the canonical output root (AGENTS.md invariant 24: pre-create the
/// destination before canonicalizing so `/var` -> `/private/var` and Windows `\\?\`
/// prefixes cannot trigger false positives).
fn resolve_contained_pkg_dir(out_dir: &Path, pkg: &str) -> Result<(PathBuf, String)> {
    let segments = validate_java_package_name(pkg)?;
    std::fs::create_dir_all(out_dir)
        .with_context(|| format!("Failed creating R output root `{}`", out_dir.display()))?;
    let canonical_root = dunce::canonicalize(out_dir).with_context(|| {
        format!(
            "Failed canonicalizing R output root `{}`",
            out_dir.display()
        )
    })?;

    let mut pkg_dir = canonical_root.clone();
    for seg in &segments {
        pkg_dir.push(seg);
    }
    std::fs::create_dir_all(&pkg_dir)
        .with_context(|| format!("Failed creating package directory `{}`", pkg_dir.display()))?;
    let canonical_pkg_dir = dunce::canonicalize(&pkg_dir)?;
    anyhow::ensure!(
        canonical_pkg_dir.starts_with(&canonical_root),
        "Refusing to write R outputs outside `{}` (resolved `{}`)",
        canonical_root.display(),
        canonical_pkg_dir.display()
    );
    Ok((canonical_pkg_dir, segments.join("/")))
}

pub struct RClassGenerator {
    all_entries: BTreeMap<String, BTreeSet<String>>,
    pkg_entries: BTreeMap<String, BTreeMap<String, BTreeSet<String>>>,
    /// Per-package styleable arrays: PackageName -> (StyleableName -> ArrayOfAttrIds)
    pub pkg_styleable_arrays: BTreeMap<String, BTreeMap<String, Vec<u32>>>,
    /// Per-package styleable indices: PackageName -> (StyleableName -> (FieldName -> Index))
    pub pkg_styleable_indices: BTreeMap<String, BTreeMap<String, BTreeMap<String, u32>>>,
    /// Root application package styleable arrays (deterministic sorted union)
    pub root_styleable_arrays: BTreeMap<String, Vec<u32>>,
    /// Root application package styleable indices
    pub root_styleable_indices: BTreeMap<String, u32>,
    /// Explicit `<public id="...">` pins preserved across `assign_resource_ids`.
    public_pins: BTreeMap<(String, String), u32>,
}

impl RClassGenerator {
    pub fn parse(r_txt_files: &[(String, PathBuf)]) -> Result<Self> {
        let mut all_entries: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut pkg_entries: BTreeMap<String, BTreeMap<String, BTreeSet<String>>> = BTreeMap::new();
        let mut pkg_styleable_arrays: BTreeMap<String, BTreeMap<String, Vec<u32>>> =
            BTreeMap::new();
        let mut pkg_styleable_indices: BTreeMap<String, BTreeMap<String, BTreeMap<String, u32>>> =
            BTreeMap::new();

        // Pass 1: Parse all resource entries and record all declared styleable array names
        let mut parsed_packages: Vec<(String, Vec<String>, BTreeSet<String>)> = Vec::new();
        let mut all_known_styleables: BTreeSet<String> = BTreeSet::new();

        let mut sorted_r_txt: Vec<&(String, PathBuf)> = r_txt_files.iter().collect();
        sorted_r_txt.sort_by(|(pkg_a, path_a), (pkg_b, path_b)| {
            pkg_a.cmp(pkg_b).then_with(|| path_a.cmp(path_b))
        });

        for (pkg, r_txt_path) in sorted_r_txt {
            let content = std::fs::read_to_string(r_txt_path).with_context(|| {
                format!("Failed reading R.txt at `{}`", r_txt_path.display())
            })?;

            let mut pkg_styleables = BTreeSet::new();
            let mut lines = Vec::new();

            for line in content.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                lines.push(trimmed.to_string());

                if let Some(rest) = trimmed.strip_prefix("int[] styleable ") {
                    if let Some((name, vals_str)) = rest.split_once('{') {
                        let name = name.trim();
                        pkg_styleables.insert(name.to_string());
                        all_known_styleables.insert(name.to_string());

                        let vals_str = vals_str.trim().trim_end_matches('}').trim();
                        let mut values = Vec::new();
                        if !vals_str.is_empty() {
                            for part in vals_str.split(',') {
                                let part = part.trim();
                                if part.is_empty() {
                                    continue;
                                }
                                let val = if let Some(hex) = part.strip_prefix("0x") {
                                    u32::from_str_radix(hex, 16).unwrap_or(0)
                                } else {
                                    part.parse::<u32>().unwrap_or(0)
                                };
                                values.push(val);
                            }
                        }
                        pkg_styleable_arrays
                            .entry(pkg.clone())
                            .or_default()
                            .insert(name.to_string(), values);
                    }
                } else if trimmed.starts_with("int styleable ") {
                    // Handled in Pass 2
                    continue;
                } else if let Some(rest) = trimmed.strip_prefix("int ") {
                    let mut parts = rest.split_whitespace();
                    if let (Some(res_type), Some(name), Some(_val)) =
                        (parts.next(), parts.next(), parts.next())
                    {
                        all_entries
                            .entry(res_type.to_string())
                            .or_default()
                            .insert(name.to_string());
                        pkg_entries
                            .entry(pkg.clone())
                            .or_default()
                            .entry(res_type.to_string())
                            .or_default()
                            .insert(name.to_string());
                    }
                }
            }

            parsed_packages.push((pkg.clone(), lines, pkg_styleables));
        }

        // Pass 2: Parse styleable index constants using longest-prefix matching
        for (pkg, lines, pkg_styleables) in parsed_packages {
            for line in lines {
                if let Some(rest) = line.strip_prefix("int styleable ") {
                    let mut parts = rest.split_whitespace();
                    if let (Some(field_name), Some(idx_str)) = (parts.next(), parts.next()) {
                        let idx = if let Some(hex) = idx_str.strip_prefix("0x") {
                            u32::from_str_radix(hex, 16).unwrap_or(0)
                        } else {
                            idx_str.parse::<u32>().unwrap_or(0)
                        };

                        // Longest-prefix match against package-specific styleables, then global
                        let matched_styleable = pkg_styleables
                            .iter()
                            .chain(all_known_styleables.iter())
                            .filter(|s| {
                                field_name.starts_with(s.as_str())
                                    && field_name[s.len()..].starts_with('_')
                            })
                            .max_by_key(|s| s.len());

                        if let Some(target_styleable) = matched_styleable {
                            pkg_styleable_indices
                                .entry(pkg.clone())
                                .or_default()
                                .entry(target_styleable.clone())
                                .or_default()
                                .insert(field_name.to_string(), idx);
                        } else if let Some((base, _)) = field_name.rsplit_once('_') {
                            pkg_styleable_indices
                                .entry(pkg.clone())
                                .or_default()
                                .entry(base.to_string())
                                .or_default()
                                .insert(field_name.to_string(), idx);
                        }
                    }
                }
            }
        }

        Ok(Self {
            all_entries,
            pkg_entries,
            pkg_styleable_arrays,
            pkg_styleable_indices,
            root_styleable_arrays: BTreeMap::new(),
            root_styleable_indices: BTreeMap::new(),
            public_pins: BTreeMap::new(),
        })
    }

    /// Merges all resource entries, `<attr>` declarations, and `<declare-styleable>` definitions
    /// from a parsed `ResourceTableIr` into this generator so `R.class` and `resources.arsc` share
    /// a single source of truth for IDs (including zero-AAR apps with local `res/`).
    pub fn merge_resource_table_ir(
        &mut self,
        ir: &crorust_android::ResourceTableIr,
        root_package: &str,
    ) {
        for (res_type, entries) in &ir.entries {
            for entry_name in entries.keys() {
                self.all_entries
                    .entry(res_type.clone())
                    .or_default()
                    .insert(entry_name.clone());
                self.pkg_entries
                    .entry(root_package.to_string())
                    .or_default()
                    .entry(res_type.clone())
                    .or_default()
                    .insert(entry_name.clone());
            }
        }
        for attr_name in ir.attrs.keys() {
            self.all_entries
                .entry("attr".to_string())
                .or_default()
                .insert(attr_name.clone());
            self.pkg_entries
                .entry(root_package.to_string())
                .or_default()
                .entry("attr".to_string())
                .or_default()
                .insert(attr_name.clone());
        }
        for ((res_type, entry_name), &pinned_id) in &ir.public_pins {
            self.public_pins
                .insert((res_type.clone(), entry_name.clone()), pinned_id);
            self.all_entries
                .entry(res_type.clone())
                .or_default()
                .insert(entry_name.clone());
            self.pkg_entries
                .entry(root_package.to_string())
                .or_default()
                .entry(res_type.clone())
                .or_default()
                .insert(entry_name.clone());
        }
        for ((pkg, styleable_name), members) in &ir.styleables {
            let clean_styleable = sanitize_jvm_field_name(styleable_name);
            let arr_entry = self
                .pkg_styleable_arrays
                .entry(pkg.clone())
                .or_default()
                .entry(clean_styleable.clone())
                .or_default();
            let idx_entry = self
                .pkg_styleable_indices
                .entry(pkg.clone())
                .or_default()
                .entry(clean_styleable.clone())
                .or_default();
            for member in members {
                let field_suffix = sanitize_jvm_field_name(&member.replace(':', "_"));
                let field_name = format!("{clean_styleable}_{field_suffix}");
                idx_entry.entry(field_name).or_insert_with(|| {
                    let pos = arr_entry.len() as u32;
                    let init_id = if let Some(android_attr) = member.strip_prefix("android:") {
                        crorust_android::lookup_framework_attribute(android_attr).unwrap_or(0)
                    } else {
                        0
                    };
                    arr_entry.push(init_id);
                    pos
                });
            }
        }
    }

    pub fn assign_resource_ids(&self) -> Result<BTreeMap<(String, String), u32>> {
        let mut id_map = BTreeMap::new();

        // Pass 1: Collect pinned type_ids and validate there are no conflicting pins.
        let mut pinned_type_ids: BTreeMap<String, u32> = BTreeMap::new();
        let mut reserved_type_ids: BTreeSet<u32> = BTreeSet::new();
        let mut pinned_entries_by_type: BTreeMap<String, BTreeMap<String, u32>> = BTreeMap::new();

        for ((res_type, name), &pinned_id) in &self.public_pins {
            let pkg_id = (pinned_id >> 24) & 0xFF;
            let type_id = (pinned_id >> 16) & 0xFF;
            let entry_id = pinned_id & 0xFFFF;
            anyhow::ensure!(
                pkg_id == 0x7f && (1..=0xFF).contains(&type_id),
                "Invalid <public> resource ID 0x{pinned_id:08x} for `{res_type}/{name}`"
            );
            if let Some(&existing_type_id) = pinned_type_ids.get(res_type) {
                anyhow::ensure!(
                    existing_type_id == type_id,
                    "Conflicting <public> type IDs (0x{existing_type_id:02x} vs 0x{type_id:02x}) for resource type `{res_type}`"
                );
            } else {
                anyhow::ensure!(
                    reserved_type_ids.insert(type_id),
                    "Two resource types pin the same type ID 0x{type_id:02x} (conflict at `{res_type}`)"
                );
                pinned_type_ids.insert(res_type.clone(), type_id);
            }
            pinned_entries_by_type
                .entry(res_type.clone())
                .or_default()
                .insert(name.clone(), entry_id);
        }

        // Pass 2: Assign type_ids (pinned first, sequential skipping reserved) and entry_ids.
        let mut next_type_id: u32 = 1;
        for (res_type, names) in &self.all_entries {
            let type_idx = if let Some(&pinned) = pinned_type_ids.get(res_type) {
                pinned
            } else {
                while reserved_type_ids.contains(&next_type_id) {
                    next_type_id += 1;
                }
                let chosen = next_type_id;
                next_type_id += 1;
                chosen
            };
            anyhow::ensure!(
                type_idx <= 0xFF,
                "Android resource type_id ({type_idx}) exceeds 0xFF limit for `{res_type}`"
            );

            let mut used_entry_ids: BTreeSet<u32> = BTreeSet::new();
            if let Some(pinned_for_type) = pinned_entries_by_type.get(res_type) {
                for (name, &entry_idx) in pinned_for_type {
                    anyhow::ensure!(
                        used_entry_ids.insert(entry_idx),
                        "Duplicate <public> entry ID 0x{entry_idx:04x} in resource type `{res_type}`"
                    );
                    let id = (0x7f << 24) | (type_idx << 16) | entry_idx;
                    id_map.insert((res_type.clone(), name.clone()), id);
                }
            }

            let mut next_entry_id: u32 = 0;
            for name in names {
                if id_map.contains_key(&(res_type.clone(), name.clone())) {
                    continue;
                }
                while used_entry_ids.contains(&next_entry_id) {
                    next_entry_id += 1;
                }
                anyhow::ensure!(
                    next_entry_id <= 0xFFFF,
                    "Android resource entry_id ({next_entry_id}) exceeds 0xFFFF limit in type `{res_type}`"
                );
                let id = (0x7f << 24) | (type_idx << 16) | next_entry_id;
                id_map.insert((res_type.clone(), name.clone()), id);
                used_entry_ids.insert(next_entry_id);
                next_entry_id += 1;
            }
        }

        Ok(id_map)
    }

    #[cfg(any(test, feature = "unstable-internals"))]
    pub fn export_resource_symbols(&self) -> Result<crorust_android::ResourceSymbols> {
        self.export_resource_symbols_with_ir(None)
    }

    pub fn export_resource_symbols_with_ir(
        &self,
        table_ir: Option<crorust_android::ResourceTableIr>,
    ) -> Result<crorust_android::ResourceSymbols> {
        let types: Vec<String> = self.all_entries.keys().cloned().collect();
        let id_map = self.assign_resource_ids()?;
        Ok(crorust_android::ResourceSymbols {
            types,
            id_map,
            string_values: BTreeMap::new(),
            file_resources: BTreeMap::new(),
            table_ir,
        })
    }

    pub fn resolve_styleables(&mut self, id_map: &BTreeMap<(String, String), u32>) {
        // Step 1: Resolve EVERY non-framework `(id >> 24) != 0x01` attribute (both 0x0 placeholders
        // and stale library-local `0x7f04xxxx` IDs) as well as `android_*` 0x0 placeholders across
        // every package's styleable arrays, then sort strictly ascending and remap indices.
        for (pkg, arrays) in &mut self.pkg_styleable_arrays {
            if let Some(pkg_indices) = self.pkg_styleable_indices.get_mut(pkg) {
                for (styleable_name, values) in arrays.iter_mut() {
                    if let Some(indices) = pkg_indices.get_mut(styleable_name) {
                        let prefix = format!("{}_", styleable_name);
                        for (field_name, idx) in indices.iter() {
                            let idx = *idx as usize;
                            if idx < values.len() {
                                if let Some(suffix) = field_name.strip_prefix(&prefix) {
                                    if let Some(android_attr) = suffix.strip_prefix("android_") {
                                        if values[idx] == 0 {
                                            if let Some(fw_id) =
                                                crorust_android::lookup_framework_attribute(
                                                    android_attr,
                                                )
                                            {
                                                values[idx] = fw_id;
                                            }
                                        }
                                    } else if (values[idx] >> 24) != 0x01 {
                                        if let Some(attr_id) =
                                            id_map.get(&("attr".to_string(), suffix.to_string()))
                                        {
                                            values[idx] = *attr_id;
                                        }
                                    }
                                }
                            }
                        }

                        if values.len() > 1 {
                            let mut order: Vec<usize> = (0..values.len()).collect();
                            order.sort_by_key(|&old_idx| (values[old_idx], old_idx));
                            let mut old_to_new = vec![0usize; values.len()];
                            let mut sorted_values = Vec::with_capacity(values.len());
                            for (new_idx, old_idx) in order.into_iter().enumerate() {
                                old_to_new[old_idx] = new_idx;
                                sorted_values.push(values[old_idx]);
                            }
                            *values = sorted_values;
                            for idx in indices.values_mut() {
                                let old = *idx as usize;
                                if old < old_to_new.len() {
                                    *idx = old_to_new[old] as u32;
                                }
                            }
                        }
                    }
                }
            }
        }

        // Step 2: Synthesize deterministic root package styleable arrays and indices
        let mut root_arrays = BTreeMap::new();
        let mut root_indices = BTreeMap::new();

        let mut all_styleable_names = BTreeSet::new();
        for arrays in self.pkg_styleable_arrays.values() {
            for name in arrays.keys() {
                all_styleable_names.insert(name.clone());
            }
        }

        for styleable_name in all_styleable_names {
            let mut attr_entries: Vec<(String, u32)> = Vec::new();

            for (pkg, arrays) in &self.pkg_styleable_arrays {
                if let Some(values) = arrays.get(&styleable_name) {
                    if let Some(pkg_indices) = self.pkg_styleable_indices.get(pkg) {
                        if let Some(indices) = pkg_indices.get(&styleable_name) {
                            for (field_name, idx) in indices {
                                let idx = *idx as usize;
                                if idx < values.len() {
                                    let id = values[idx];
                                    if id != 0 {
                                        attr_entries.push((field_name.clone(), id));
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if attr_entries.is_empty() {
                let mut longest_vec = Vec::new();
                for arrays in self.pkg_styleable_arrays.values() {
                    if let Some(v) = arrays.get(&styleable_name) {
                        if v.len() > longest_vec.len() {
                            longest_vec = v.clone();
                        }
                    }
                }
                root_arrays.insert(styleable_name.clone(), longest_vec);
                continue;
            }

            // Deduplicate and sort IDs in strictly ascending numerical order (AAPT2 invariant)
            let mut unique_ids: Vec<u32> = attr_entries.iter().map(|(_, id)| *id).collect();
            unique_ids.sort_unstable();
            unique_ids.dedup();

            for (field_name, id) in attr_entries {
                if let Some(pos) = unique_ids.iter().position(|&x| x == id) {
                    root_indices.insert(field_name, pos as u32);
                }
            }

            root_arrays.insert(styleable_name, unique_ids);
        }

        self.root_styleable_arrays = root_arrays;
        self.root_styleable_indices = root_indices;
    }

    #[cfg(any(test, feature = "unstable-internals"))]
    pub fn write_sources(&mut self, out_dir: &Path, root_package: &str) -> Result<Vec<PathBuf>> {
        let id_map = self.assign_resource_ids()?;
        self.resolve_styleables(&id_map);

        let mut java_files = Vec::new();

        let empty_types: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let all_pkgs: BTreeSet<&String> = self
            .pkg_entries
            .keys()
            .chain(self.pkg_styleable_arrays.keys())
            .chain(self.pkg_styleable_indices.keys())
            .collect();
        for pkg in all_pkgs {
            if pkg == root_package {
                continue;
            }
            let types = self.pkg_entries.get(pkg).unwrap_or(&empty_types);
            let pkg_arrays = self.pkg_styleable_arrays.get(pkg);
            let mut flattened_indices = BTreeMap::new();
            if let Some(styleables) = self.pkg_styleable_indices.get(pkg) {
                for indices in styleables.values() {
                    for (k, v) in indices {
                        flattened_indices.insert(k.clone(), *v);
                    }
                }
            }

            let file_path = self.write_single_r_java(
                out_dir,
                pkg,
                types,
                pkg_arrays,
                Some(&flattened_indices),
                &id_map,
            )?;
            java_files.push(file_path);
        }

        // Always emit the root package R.java from the merged union of all entries and
        // styleables so app code can reference AAR resources even when local resources exist.
        let file_path = self.write_single_r_java(
            out_dir,
            root_package,
            &self.all_entries,
            Some(&self.root_styleable_arrays),
            Some(&self.root_styleable_indices),
            &id_map,
        )?;
        java_files.push(file_path);

        Ok(java_files)
    }

    #[cfg(any(test, feature = "unstable-internals"))]
    fn write_single_r_java(
        &self,
        out_dir: &Path,
        pkg: &str,
        types: &BTreeMap<String, BTreeSet<String>>,
        styleable_arrays: Option<&BTreeMap<String, Vec<u32>>>,
        styleable_indices: Option<&BTreeMap<String, u32>>,
        id_map: &BTreeMap<(String, String), u32>,
    ) -> Result<PathBuf> {
        let (pkg_dir, _pkg_rel) = resolve_contained_pkg_dir(out_dir, pkg)?;
        let r_file = pkg_dir.join("R.java");

        let mut s = String::new();
        s.push_str(&format!("package {};\n\n", pkg));
        s.push_str("public final class R {\n");

        for (res_type, names) in types {
            validate_resource_type_name(res_type)?;
            s.push_str(&format!("    public static final class {} {{\n", res_type));
            let mut emitted_fields = BTreeSet::new();
            for name in names {
                let jvm_name = sanitize_jvm_field_name(name);
                if !emitted_fields.insert(jvm_name.clone()) {
                    continue;
                }
                let id = id_map
                    .get(&(res_type.clone(), name.clone()))
                    .copied()
                    .unwrap_or(0);
                s.push_str(&format!(
                    "        public static int {} = 0x{:08x};\n",
                    jvm_name, id
                ));
            }
            s.push_str("    }\n");
        }

        let has_arrays = styleable_arrays.is_some_and(|a| !a.is_empty());
        let has_indices = styleable_indices.is_some_and(|i| !i.is_empty());

        if has_arrays || has_indices {
            s.push_str("    public static final class styleable {\n");
            let mut emitted_arrays = BTreeSet::new();
            if let Some(arrays) = styleable_arrays {
                for (name, values) in arrays {
                    let jvm_name = sanitize_jvm_field_name(name);
                    if !emitted_arrays.insert(jvm_name.clone()) {
                        continue;
                    }
                    let vals_joined = values
                        .iter()
                        .map(|v| format!("0x{:08x}", v))
                        .collect::<Vec<_>>()
                        .join(", ");
                    s.push_str(&format!(
                        "        public static int[] {} = {{ {} }};\n",
                        jvm_name, vals_joined
                    ));
                }
            }
            let mut emitted_indices = BTreeSet::new();
            if let Some(indices) = styleable_indices {
                for (field_name, idx) in indices {
                    let jvm_name = sanitize_jvm_field_name(field_name);
                    if !emitted_indices.insert(jvm_name.clone()) {
                        continue;
                    }
                    s.push_str(&format!(
                        "        public static int {} = {};\n",
                        jvm_name, idx
                    ));
                }
            }
            s.push_str("    }\n");
        }

        s.push_str("}\n");

        std::fs::write(&r_file, s)?;
        Ok(r_file)
    }

    pub fn emit_bytecode(&mut self, out_classes_dir: &Path, root_package: &str) -> Result<()> {
        let id_map = self.assign_resource_ids()?;
        self.resolve_styleables(&id_map);

        let empty_types: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let all_pkgs: BTreeSet<&String> = self
            .pkg_entries
            .keys()
            .chain(self.pkg_styleable_arrays.keys())
            .chain(self.pkg_styleable_indices.keys())
            .collect();
        for pkg in all_pkgs {
            if pkg == root_package {
                continue;
            }
            let types = self.pkg_entries.get(pkg).unwrap_or(&empty_types);
            let pkg_arrays = self.pkg_styleable_arrays.get(pkg);
            let mut flattened_indices = BTreeMap::new();
            if let Some(styleables) = self.pkg_styleable_indices.get(pkg) {
                for indices in styleables.values() {
                    for (k, v) in indices {
                        flattened_indices.insert(k.clone(), *v);
                    }
                }
            }

            self.emit_single_package_bytecode(
                out_classes_dir,
                pkg,
                types,
                pkg_arrays,
                Some(&flattened_indices),
                &id_map,
            )?;
        }

        // Always emit root package R.class from the full merged union across app + AARs.
        self.emit_single_package_bytecode(
            out_classes_dir,
            root_package,
            &self.all_entries,
            Some(&self.root_styleable_arrays),
            Some(&self.root_styleable_indices),
            &id_map,
        )?;

        Ok(())
    }

    fn emit_single_package_bytecode(
        &self,
        out_classes_dir: &Path,
        pkg: &str,
        types: &BTreeMap<String, BTreeSet<String>>,
        styleable_arrays: Option<&BTreeMap<String, Vec<u32>>>,
        styleable_indices: Option<&BTreeMap<String, u32>>,
        id_map: &BTreeMap<(String, String), u32>,
    ) -> Result<()> {
        let (pkg_dir, pkg_rel) = resolve_contained_pkg_dir(out_classes_dir, pkg)?;

        // Validate every resource type before it is used in a class name or file name.
        for res_type in types.keys() {
            validate_resource_type_name(res_type)?;
        }

        let r_class_name = format!("{}/R", pkg_rel);
        let has_arrays = styleable_arrays.is_some_and(|a| !a.is_empty());
        let has_indices = styleable_indices.is_some_and(|i| !i.is_empty());
        let has_styleable = has_arrays || has_indices;

        let mut inner_class_names: Vec<(String, String)> = types
            .keys()
            .map(|res_type| (format!("{}/R${}", pkg_rel, res_type), res_type.clone()))
            .collect();
        if has_styleable {
            inner_class_names.push((format!("{}/R$styleable", pkg_rel), "styleable".to_string()));
        }
        let all_inner_entries: Vec<super::r_bytecode::InnerClassEntry<'_>> = inner_class_names
            .iter()
            .map(|(inner, name)| super::r_bytecode::InnerClassEntry {
                inner_class: inner.as_str(),
                outer_class: r_class_name.as_str(),
                inner_name: name.as_str(),
                access_flags: 0x0019, // ACC_PUBLIC | ACC_STATIC | ACC_FINAL
            })
            .collect();

        let r_bytes = RClassBytecodeWriter::emit_empty_class(&r_class_name, &all_inner_entries)?;
        std::fs::write(pkg_dir.join("R.class"), r_bytes)?;

        for (res_type, names) in types {
            validate_resource_type_name(res_type)?;
            let inner_class_name = format!("{}/R${}", pkg_rel, res_type);
            let mut fields = Vec::with_capacity(names.len());
            let mut emitted_fields = BTreeSet::new();
            for name in names {
                let jvm_name = sanitize_jvm_field_name(name);
                if !emitted_fields.insert(jvm_name.clone()) {
                    continue;
                }
                let id = id_map
                    .get(&(res_type.clone(), name.clone()))
                    .copied()
                    .unwrap_or(0);
                fields.push((jvm_name, id));
            }
            let inner_entry = super::r_bytecode::InnerClassEntry {
                inner_class: inner_class_name.as_str(),
                outer_class: r_class_name.as_str(),
                inner_name: res_type.as_str(),
                access_flags: 0x0019,
            };
            let bytes = RClassBytecodeWriter::emit_int_fields_class(
                &inner_class_name,
                &fields,
                std::slice::from_ref(&inner_entry),
            )?;
            std::fs::write(pkg_dir.join(format!("R${}.class", res_type)), bytes)?;
        }

        if has_styleable {
            let inner_class_name = format!("{}/R$styleable", pkg_rel);
            let mut int_fields = Vec::new();
            let mut emitted_indices = BTreeSet::new();
            if let Some(indices) = styleable_indices {
                for (field_name, idx) in indices {
                    let jvm_name = sanitize_jvm_field_name(field_name);
                    if !emitted_indices.insert(jvm_name.clone()) {
                        continue;
                    }
                    int_fields.push((jvm_name, *idx));
                }
            }

            let mut array_fields = Vec::new();
            let mut emitted_arrays = BTreeSet::new();
            if let Some(arrays) = styleable_arrays {
                for (name, values) in arrays {
                    let jvm_name = sanitize_jvm_field_name(name);
                    if !emitted_arrays.insert(jvm_name.clone()) {
                        continue;
                    }
                    array_fields.push((jvm_name, values.clone()));
                }
            }

            let inner_entry = super::r_bytecode::InnerClassEntry {
                inner_class: inner_class_name.as_str(),
                outer_class: r_class_name.as_str(),
                inner_name: "styleable",
                access_flags: 0x0019,
            };
            let bytes = RClassBytecodeWriter::emit_styleable_class(
                &inner_class_name,
                &int_fields,
                &array_fields,
                std::slice::from_ref(&inner_entry),
            )?;
            std::fs::write(pkg_dir.join("R$styleable.class"), bytes)?;
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::android::compiler::quote_jvm_argfile_token;

    #[test]
    fn rejects_malicious_aar_package_and_resource_type_names() {
        let tmp = tempfile::tempdir().unwrap();
        let bad_pkgs = [
            "",
            "../escape",
            "com..escape",
            "com/evil/pkg",
            "com\\evil\\pkg",
            "/tmp/pwn",
            "C:\\Windows\\System32",
            ".leading.dot",
            "trailing.dot.",
            "com.123numeric",
        ];
        for pkg in bad_pkgs {
            assert!(
                resolve_contained_pkg_dir(tmp.path(), pkg).is_err(),
                "expected package `{pkg}` to be rejected"
            );
        }

        let bad_types = [
            "",
            "../evil",
            "string/../../x",
            "a\\b",
            "1bad",
            "layout.xml",
        ];
        for rt in bad_types {
            assert!(
                validate_resource_type_name(rt).is_err(),
                "expected resource type `{rt}` to be rejected"
            );
        }

        let (dir, rel) = resolve_contained_pkg_dir(tmp.path(), "com.example.my_lib").unwrap();
        assert_eq!(rel, "com/example/my_lib");
        assert!(dir.ends_with(Path::new("com").join("example").join("my_lib")));
    }

    #[test]
    fn test_r_class_generator_parsing() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let r_txt_path = tmp.path().join("R.txt");
        let r_txt_content = r#"
int anim abc_fade_in 0x0
int attr actionBarSize 0x0
int drawable abc_btn_check_material 0x0
int[] styleable ActionBar { 0x10100da, 0x0 }
int styleable ActionBar_android_focusable 0
int styleable ActionBar_actionBarSize 1
"#;
        std::fs::write(&r_txt_path, r_txt_content)?;

        let r_txt_files = vec![("androidx.appcompat".to_string(), r_txt_path)];
        let mut generator = RClassGenerator::parse(&r_txt_files)?;

        let id_map = generator.assign_resource_ids()?;
        assert!(id_map.contains_key(&("anim".to_string(), "abc_fade_in".to_string())));
        assert!(id_map.contains_key(&("attr".to_string(), "actionBarSize".to_string())));
        assert!(
            id_map.contains_key(&("drawable".to_string(), "abc_btn_check_material".to_string()))
        );

        generator.resolve_styleables(&id_map);
        let action_bar_values = generator.root_styleable_arrays.get("ActionBar").unwrap();
        assert_eq!(action_bar_values[0], 0x10100da);

        let pkg_action_bar = generator
            .pkg_styleable_arrays
            .get("androidx.appcompat")
            .unwrap()
            .get("ActionBar")
            .unwrap();
        assert_eq!(pkg_action_bar[0], 0x10100da);

        let attr_id = *id_map
            .get(&("attr".to_string(), "actionBarSize".to_string()))
            .unwrap();
        assert_eq!(action_bar_values[1], attr_id);

        let out_dir = tmp.path().join("r_src");
        let files = generator.write_sources(&out_dir, "com.example.app")?;
        assert_eq!(files.len(), 2);

        let appcompat_r = std::fs::read_to_string(out_dir.join("androidx/appcompat/R.java"))?;
        assert!(appcompat_r.contains("package androidx.appcompat;"));
        assert!(appcompat_r.contains("public static final class drawable"));
        assert!(appcompat_r.contains("public static int abc_btn_check_material"));

        Ok(())
    }

    #[test]
    fn test_r_class_bytecode_synthesis() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let r_txt_path = tmp.path().join("R.txt");
        let r_txt_content = r#"
int anim abc_fade_in 0x0
int attr actionBarSize 0x0
int drawable abc_btn_check_material 0x0
int[] styleable ActionBar { 0x10100da, 0x0 }
int styleable ActionBar_android_focusable 0
int styleable ActionBar_actionBarSize 1
"#;
        std::fs::write(&r_txt_path, r_txt_content)?;

        let r_txt_files = vec![("androidx.appcompat".to_string(), r_txt_path)];
        let mut generator = RClassGenerator::parse(&r_txt_files)?;

        let classes_dir = tmp.path().join("classes");
        generator.emit_bytecode(&classes_dir, "com.example.app")?;

        let app_r = classes_dir.join("com/example/app/R.class");
        let app_r_drawable = classes_dir.join("com/example/app/R$drawable.class");
        let app_r_styleable = classes_dir.join("com/example/app/R$styleable.class");
        assert!(app_r.is_file());
        assert!(app_r_drawable.is_file());
        assert!(app_r_styleable.is_file());

        let compat_r = classes_dir.join("androidx/appcompat/R.class");
        let compat_r_anim = classes_dir.join("androidx/appcompat/R$anim.class");
        assert!(compat_r.is_file());
        assert!(compat_r_anim.is_file());

        for class_path in [
            &app_r,
            &app_r_drawable,
            &app_r_styleable,
            &compat_r,
            &compat_r_anim,
        ] {
            let bytes = std::fs::read(class_path)?;
            assert!(bytes.len() >= 10);
            assert_eq!(&bytes[0..4], &[0xCA, 0xFE, 0xBA, 0xBE]);
            assert_eq!(&bytes[4..8], &[0x00, 0x00, 0x00, 0x34]);
        }

        // Parse R$drawable.class constant pool + field table and assert ACC_PUBLIC|ACC_STATIC|ACC_FINAL (0x0019).
        let drawable_bytes = std::fs::read(&app_r_drawable)?;
        let cp_count = u16::from_be_bytes([drawable_bytes[8], drawable_bytes[9]]);
        let mut pos = 10usize;
        for _ in 1..cp_count {
            let tag = drawable_bytes[pos];
            pos += 1;
            match tag {
                1 => {
                    let len =
                        u16::from_be_bytes([drawable_bytes[pos], drawable_bytes[pos + 1]]) as usize;
                    pos += 2 + len;
                }
                7 => pos += 2,
                3 | 9 | 10 | 12 => pos += 4,
                other => panic!("unexpected constant pool tag {other}"),
            }
        }
        // access_flags(2) + this_class(2) + super_class(2) + interfaces_count(2)
        pos += 8;
        let fields_count = u16::from_be_bytes([drawable_bytes[pos], drawable_bytes[pos + 1]]);
        pos += 2;
        assert!(
            fields_count >= 1,
            "expected at least one field in R$drawable"
        );
        for _ in 0..fields_count {
            let access_flags = u16::from_be_bytes([drawable_bytes[pos], drawable_bytes[pos + 1]]);
            assert_eq!(
                access_flags, 0x0019,
                "JVM Spec §4.7.2 requires ACC_PUBLIC|ACC_STATIC|ACC_FINAL (0x0019) on ConstantValue fields"
            );
            pos += 6; // access_flags + name_index + descriptor_index
            let attrs_count = u16::from_be_bytes([drawable_bytes[pos], drawable_bytes[pos + 1]]);
            pos += 2;
            assert_eq!(attrs_count, 1);
            let attr_len = u32::from_be_bytes([
                drawable_bytes[pos + 2],
                drawable_bytes[pos + 3],
                drawable_bytes[pos + 4],
                drawable_bytes[pos + 5],
            ]) as usize;
            pos += 6 + attr_len;
        }

        // Skip methods (1 method: <init>) and verify trailing InnerClasses class attribute
        let methods_count = u16::from_be_bytes([drawable_bytes[pos], drawable_bytes[pos + 1]]);
        pos += 2;
        assert_eq!(methods_count, 1);
        for _ in 0..methods_count {
            pos += 6; // access_flags + name_index + descriptor_index
            let m_attrs = u16::from_be_bytes([drawable_bytes[pos], drawable_bytes[pos + 1]]);
            pos += 2;
            for _ in 0..m_attrs {
                let m_attr_len = u32::from_be_bytes([
                    drawable_bytes[pos + 2],
                    drawable_bytes[pos + 3],
                    drawable_bytes[pos + 4],
                    drawable_bytes[pos + 5],
                ]) as usize;
                pos += 6 + m_attr_len;
            }
        }
        let class_attrs_count = u16::from_be_bytes([drawable_bytes[pos], drawable_bytes[pos + 1]]);
        pos += 2;
        assert_eq!(
            class_attrs_count, 1,
            "R$drawable.class must emit 1 class attribute (InnerClasses, JVMS §4.7.6)"
        );
        let attr_len = u32::from_be_bytes([
            drawable_bytes[pos + 2],
            drawable_bytes[pos + 3],
            drawable_bytes[pos + 4],
            drawable_bytes[pos + 5],
        ]);
        let num_inner = u16::from_be_bytes([drawable_bytes[pos + 6], drawable_bytes[pos + 7]]);
        let inner_flags = u16::from_be_bytes([drawable_bytes[pos + 14], drawable_bytes[pos + 15]]);
        assert_eq!(attr_len, 10);
        assert_eq!(num_inner, 1);
        assert_eq!(inner_flags, 0x0019);

        Ok(())
    }

    #[test]
    fn test_r_class_bytecode_writer_returns_err_on_constant_pool_overflow() {
        // Each unique field adds 2 constant pool entries (Utf8 + Integer), so 33,000 fields exceed 65,534.
        let huge_fields: Vec<(String, u32)> = (0..33_000u32)
            .map(|i| (format!("field_{i}"), 0x7f01_0000 + i))
            .collect();
        let res =
            RClassBytecodeWriter::emit_int_fields_class("com/example/R$big", &huge_fields, &[]);
        assert!(
            res.is_err(),
            "expected Err on constant pool overflow instead of panic"
        );
    }

    #[test]
    fn test_quote_jvm_argfile_token_handles_spaces_and_backslashes() {
        assert_eq!(
            quote_jvm_argfile_token(r#"C:\Users\Jane Doe\foo "bar"\a.jar"#),
            r#""C:\\Users\\Jane Doe\\foo \"bar\"\\a.jar""#
        );
        assert_eq!(
            quote_jvm_argfile_token("/tmp/my project/classes"),
            "\"/tmp/my project/classes\""
        );
    }

    #[test]
    fn test_resolve_styleables_sorts_per_package_arrays_and_remaps_indices() {
        let mut gen = RClassGenerator::parse(&[]).unwrap();
        let pkg = "com.example.lib".to_string();
        // Unsorted after 0x0 resolves to 0x7f01_0005 (> 0x0101_0001)
        gen.pkg_styleable_arrays
            .entry(pkg.clone())
            .or_default()
            .insert("MyView".to_string(), vec![0, 0x0101_0001, 0]);
        let mut idx_map = BTreeMap::new();
        idx_map.insert("MyView_customHigh".to_string(), 0);
        idx_map.insert("MyView_android_id".to_string(), 1);
        idx_map.insert("MyView_customLow".to_string(), 2);
        gen.pkg_styleable_indices
            .entry(pkg.clone())
            .or_default()
            .insert("MyView".to_string(), idx_map);

        let mut id_map = BTreeMap::new();
        id_map.insert(("attr".to_string(), "customHigh".to_string()), 0x7f01_0005);
        id_map.insert(("attr".to_string(), "customLow".to_string()), 0x7f01_0002);

        gen.resolve_styleables(&id_map);

        let sorted = &gen.pkg_styleable_arrays[&pkg]["MyView"];
        assert_eq!(
            sorted,
            &vec![0x0101_0001, 0x7f01_0002, 0x7f01_0005],
            "per-package styleable array must be strictly ascending"
        );
        let remapped = &gen.pkg_styleable_indices[&pkg]["MyView"];
        assert_eq!(remapped["MyView_android_id"], 0);
        assert_eq!(remapped["MyView_customLow"], 1);
        assert_eq!(remapped["MyView_customHigh"], 2);
    }

    #[test]
    fn test_resolve_styleables_remaps_stale_library_ids_and_android_zero_placeholders() {
        let mut gen = RClassGenerator::parse(&[]).unwrap();
        let pkg = "androidx.appcompat".to_string();
        // Stale library-local ID 0x7f04_0099 and android_* 0x0 placeholder
        gen.pkg_styleable_arrays
            .entry(pkg.clone())
            .or_default()
            .insert("ActionBar".to_string(), vec![0x7f04_0099, 0]);
        let mut idx_map = BTreeMap::new();
        idx_map.insert("ActionBar_customElevation".to_string(), 0);
        idx_map.insert("ActionBar_android_enabled".to_string(), 1);
        gen.pkg_styleable_indices
            .entry(pkg.clone())
            .or_default()
            .insert("ActionBar".to_string(), idx_map);

        let mut id_map = BTreeMap::new();
        id_map.insert(
            ("attr".to_string(), "customElevation".to_string()),
            0x7f01_0000,
        );

        gen.resolve_styleables(&id_map);

        let expected_android_enabled =
            crorust_android::lookup_framework_attribute("enabled").unwrap();
        let pkg_arr = &gen.pkg_styleable_arrays[&pkg]["ActionBar"];
        assert_eq!(pkg_arr, &vec![expected_android_enabled, 0x7f01_0000]);
        assert_eq!(
            gen.pkg_styleable_indices[&pkg]["ActionBar"]["ActionBar_android_enabled"],
            0
        );
        assert_eq!(
            gen.pkg_styleable_indices[&pkg]["ActionBar"]["ActionBar_customElevation"],
            1
        );
        assert_eq!(
            gen.root_styleable_arrays["ActionBar"],
            vec![expected_android_enabled, 0x7f01_0000]
        );
    }

    #[test]
    fn test_zero_aar_local_res_generates_0_based_ids_and_sanitizes_jvm_field_names() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let app_res = tmp.path().join("res");
        std::fs::create_dir_all(app_res.join("values"))?;
        std::fs::create_dir_all(app_res.join("drawable"))?;
        std::fs::write(
            app_res.join("values/values.xml"),
            r#"<resources>
                <string name="app_name">LocalApp</string>
                <style name="Theme.Material3.DayNight"/>
                <declare-styleable name="FancyBox">
                    <attr name="boxRadius" format="dimension"/>
                    <attr name="android:enabled"/>
                </declare-styleable>
            </resources>"#,
        )?;
        std::fs::write(
            app_res.join("drawable/$avd_icon__0.xml"),
            r#"<vector xmlns:android="http://schemas.android.com/apk/res/android" android:width="24dp" android:height="24dp"/>"#,
        )?;

        let artifacts = crate::android::mvn::ResolvedArtifacts::default();
        let symbols = crate::android::compiler::build_resource_symbols(
            &artifacts,
            &app_res,
            "com.example.local",
        )?;

        // 0-based entry IDs (first entry in a type has entry_id == 0)
        let style_id = symbols
            .get_resource_id("style", "Theme.Material3.DayNight")
            .expect("dotted style in id_map");
        assert_eq!(style_id & 0xffff, 0);
        assert!(symbols.table_ir.is_some());

        // Emit R.java / R.class and verify `$` and `.` are sanitized to `_` in JVM identifiers
        let mut gen = RClassGenerator::parse(&[])?;
        gen.merge_resource_table_ir(symbols.table_ir.as_ref().unwrap(), "com.example.local");
        let src_dir = tmp.path().join("r_src");
        gen.write_sources(&src_dir, "com.example.local")?;
        let r_java = std::fs::read_to_string(src_dir.join("com/example/local/R.java"))?;
        assert!(r_java.contains("Theme_Material3_DayNight"));
        assert!(r_java.contains("_avd_icon__0"));

        let classes_dir = tmp.path().join("classes");
        gen.emit_bytecode(&classes_dir, "com.example.local")?;
        assert!(classes_dir
            .join("com/example/local/R$style.class")
            .is_file());
        assert!(classes_dir
            .join("com/example/local/R$styleable.class")
            .is_file());
        Ok(())
    }

    #[test]
    fn test_large_styleable_class_chunks_clinit_below_65535_bytes() -> Result<()> {
        // 500 styleable arrays x 25 elements = 12,500 elements (> 10,000, would exceed 65,535 bytes in monolithic <clinit>)
        let mut array_fields = Vec::with_capacity(500);
        for s in 0..500u32 {
            let vals: Vec<u32> = (0..25u32).map(|i| 0x7f01_0000 + (s * 25 + i)).collect();
            array_fields.push((format!("Styleable_{s}"), vals));
        }
        let bytes = RClassBytecodeWriter::emit_styleable_class(
            "com/example/R$styleable",
            &[],
            &array_fields,
            &[],
        )?;
        assert_eq!(&bytes[0..4], &[0xCA, 0xFE, 0xBA, 0xBE]);
        // Verify helper method names appear in constant pool
        let lossy = String::from_utf8_lossy(&bytes);
        assert!(lossy.contains("initStyleables0"));
        assert!(lossy.contains("initStyleables1"));
        assert!(lossy.contains("()[[I"));
        Ok(())
    }

    #[test]
    fn test_styleable_helper_max_stack_is_7() -> Result<()> {
        // 200 styleables x 20 elements = 4,000 elements (> 3,500 threshold that triggers helper chunking)
        let mut array_fields = Vec::with_capacity(200);
        for s in 0..200u32 {
            let vals: Vec<u32> = (0..20u32).map(|i| 0x7f01_0000 + (s * 20 + i)).collect();
            array_fields.push((format!("Styleable_{s}"), vals));
        }
        let bytes = RClassBytecodeWriter::emit_styleable_class(
            "com/example/R$styleable",
            &[],
            &array_fields,
            &[],
        )?;

        // Parse the JVM classfile constant pool + method table to read exact Code.max_stack.
        let mut pos = 8usize; // skip magic (4) + minor (2) + major (2)
        let read_u16 = |b: &[u8], p: &mut usize| -> u16 {
            let v = u16::from_be_bytes([b[*p], b[*p + 1]]);
            *p += 2;
            v
        };
        let read_u32 = |b: &[u8], p: &mut usize| -> u32 {
            let v = u32::from_be_bytes([b[*p], b[*p + 1], b[*p + 2], b[*p + 3]]);
            *p += 4;
            v
        };

        let cp_count = read_u16(&bytes, &mut pos);
        let mut utf8_cp: BTreeMap<u16, String> = BTreeMap::new();
        let mut idx = 1u16;
        while idx < cp_count {
            let tag = bytes[pos];
            pos += 1;
            match tag {
                1 => {
                    let len = read_u16(&bytes, &mut pos) as usize;
                    let s = String::from_utf8(bytes[pos..pos + len].to_vec())?;
                    pos += len;
                    utf8_cp.insert(idx, s);
                }
                3 | 4 | 9 | 10 | 11 | 12 | 17 | 18 => pos += 4,
                5 | 6 => {
                    pos += 8;
                    idx += 1; // long/double occupy 2 CP slots
                }
                7 | 8 | 16 | 19 | 20 => pos += 2,
                15 => pos += 3,
                other => anyhow::bail!("Unexpected constant pool tag {other}"),
            }
            idx += 1;
        }

        pos += 6; // access_flags + this_class + super_class
        let interfaces_count = read_u16(&bytes, &mut pos);
        pos += interfaces_count as usize * 2;
        let fields_count = read_u16(&bytes, &mut pos);
        for _ in 0..fields_count {
            pos += 6; // access + name + desc
            let attrs = read_u16(&bytes, &mut pos);
            for _ in 0..attrs {
                pos += 2;
                let alen = read_u32(&bytes, &mut pos) as usize;
                pos += alen;
            }
        }

        let methods_count = read_u16(&bytes, &mut pos);
        let mut checked_helpers = 0usize;
        for _ in 0..methods_count {
            let _access = read_u16(&bytes, &mut pos);
            let name_idx = read_u16(&bytes, &mut pos);
            let _desc_idx = read_u16(&bytes, &mut pos);
            let mname = utf8_cp.get(&name_idx).map(String::as_str).unwrap_or("");
            let attrs = read_u16(&bytes, &mut pos);
            for _ in 0..attrs {
                let attr_name_idx = read_u16(&bytes, &mut pos);
                let alen = read_u32(&bytes, &mut pos) as usize;
                let attr_name = utf8_cp
                    .get(&attr_name_idx)
                    .map(String::as_str)
                    .unwrap_or("");
                if attr_name == "Code" && mname.starts_with("initStyleables") {
                    let max_stack = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]);
                    assert_eq!(
                        max_stack, 7,
                        "Helper method {mname} must declare max_stack = 7"
                    );
                    checked_helpers += 1;
                }
                pos += alen;
            }
        }
        assert!(
            checked_helpers >= 1,
            "Expected at least one initStyleables helper method"
        );
        Ok(())
    }

    #[test]
    fn test_root_r_class_emits_aar_union_when_table_ir_present() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let aar_r_txt = tmp.path().join("appcompat_R.txt");
        std::fs::write(
            &aar_r_txt,
            "int string abc_action_bar_home_description 0x0\nint attr colorPrimary 0x0\nint[] styleable ActionBar { 0x0 }\nint styleable ActionBar_colorPrimary 0\n",
        )?;

        let app_res = tmp.path().join("app_res");
        std::fs::create_dir_all(app_res.join("values"))?;
        std::fs::write(
            app_res.join("values/strings.xml"),
            r#"<resources><string name="app_name">Demo</string></resources>"#,
        )?;

        let artifacts = crate::android::mvn::ResolvedArtifacts::default();
        let symbols = crate::android::compiler::build_resource_symbols(
            &artifacts,
            &app_res,
            "com.example.app",
        )?;
        let ir = symbols.table_ir.as_ref().expect("table_ir");

        let mut gen = RClassGenerator::parse(&[("androidx.appcompat".to_string(), aar_r_txt)])?;
        // Merging table_ir registers `com.example.app` in `pkg_entries`; root R must still
        // emit the full union including AAR entries (`abc_action_bar_home_description`).
        gen.merge_resource_table_ir(ir, "com.example.app");

        let src_dir = tmp.path().join("r_src");
        gen.write_sources(&src_dir, "com.example.app")?;
        let root_r_java = std::fs::read_to_string(src_dir.join("com/example/app/R.java"))?;
        assert!(
            root_r_java.contains("app_name"),
            "Root R.java must include local app resources"
        );
        assert!(
            root_r_java.contains("abc_action_bar_home_description"),
            "Root R.java must include AAR union resources when table_ir is present"
        );
        assert!(
            root_r_java.contains("ActionBar_colorPrimary"),
            "Root R.java must include AAR styleable indices"
        );

        let classes_dir = tmp.path().join("classes");
        gen.emit_bytecode(&classes_dir, "com.example.app")?;
        let r_string_bytes = std::fs::read(classes_dir.join("com/example/app/R$string.class"))?;
        let r_string_lossy = String::from_utf8_lossy(&r_string_bytes);
        assert!(r_string_lossy.contains("app_name"));
        assert!(r_string_lossy.contains("abc_action_bar_home_description"));
        Ok(())
    }

    #[test]
    fn public_pins_reserved_and_styleable_only_package_emitted_with_sanitized_fields() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let mut ir = crorust_android::ResourceTableIr::default();
        ir.entries
            .entry("string".to_string())
            .or_default()
            .insert("app_name".to_string(), Default::default());
        ir.entries
            .entry("string".to_string())
            .or_default()
            .insert("pinned_str".to_string(), Default::default());
        ir.public_pins
            .insert(("string".to_string(), "pinned_str".to_string()), 0x7f05_0007);
        ir.styleables.insert(
            ("com.example.styleonly".to_string(), "My.Widget-View".to_string()),
            vec!["android:textColor".to_string(), "custom-attr.val".to_string()],
        );

        let mut gen = RClassGenerator::parse(&[])?;
        gen.merge_resource_table_ir(&ir, "com.example.app");
        let id_map = gen.assign_resource_ids()?;
        assert_eq!(
            id_map.get(&("string".to_string(), "pinned_str".to_string())),
            Some(&0x7f05_0007)
        );
        let app_name_id = *id_map.get(&("string".to_string(), "app_name".to_string())).unwrap();
        assert_eq!((app_name_id >> 16) & 0xFF, 0x05, "same type must share pinned type_id");
        assert_ne!(
            app_name_id, 0x7f05_0007,
            "unpinned entry must not collide with pinned entry"
        );

        gen.emit_bytecode(tmp.path(), "com.example.app")?;
        assert!(tmp.path().join("com/example/styleonly/R.class").is_file());
        assert!(tmp.path().join("com/example/styleonly/R$styleable.class").is_file());
        Ok(())
    }
}
