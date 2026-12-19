use super::r_bytecode::RClassBytecodeWriter;
use anyhow::Result;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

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

        for (pkg, r_txt_path) in r_txt_files {
            let content = match std::fs::read_to_string(r_txt_path) {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!("Failed reading R.txt at `{}`: {}", r_txt_path.display(), e);
                    continue;
                }
            };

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
        })
    }

    pub fn assign_resource_ids(&self) -> BTreeMap<(String, String), u32> {
        let mut id_map = BTreeMap::new();

        for (type_idx, (res_type, names)) in (1_u32..).zip(self.all_entries.iter()) {
            for (entry_idx, name) in (1_u32..).zip(names.iter()) {
                let id = (0x7f << 24) | (type_idx << 16) | entry_idx;
                id_map.insert((res_type.clone(), name.clone()), id);
            }
        }

        id_map
    }

    pub fn export_resource_symbols(&self) -> crorust_android::ResourceSymbols {
        let types: Vec<String> = self.all_entries.keys().cloned().collect();
        let id_map = self.assign_resource_ids();
        crorust_android::ResourceSymbols {
            types,
            id_map,
            string_values: BTreeMap::new(),
            file_resources: BTreeMap::new(),
        }
    }

    pub fn resolve_styleables(&mut self, id_map: &BTreeMap<(String, String), u32>) {
        // Step 1: Resolve placeholder 0x0 values in every package's isolated arrays and
        // re-sort each array in strictly ascending numerical order (required by Android
        // AssetManager2::ResolveAttrs / obtainStyledAttributes), remapping indices.
        for (pkg, arrays) in &mut self.pkg_styleable_arrays {
            if let Some(pkg_indices) = self.pkg_styleable_indices.get_mut(pkg) {
                for (styleable_name, values) in arrays.iter_mut() {
                    if let Some(indices) = pkg_indices.get_mut(styleable_name) {
                        let prefix = format!("{}_", styleable_name);
                        for (field_name, idx) in indices.iter() {
                            let idx = *idx as usize;
                            if idx < values.len() && values[idx] == 0 {
                                if let Some(suffix) = field_name.strip_prefix(&prefix) {
                                    if !suffix.starts_with("android_") {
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

    pub fn write_sources(&mut self, out_dir: &Path, root_package: &str) -> Result<Vec<PathBuf>> {
        let id_map = self.assign_resource_ids();
        self.resolve_styleables(&id_map);

        let mut java_files = Vec::new();

        for (pkg, types) in &self.pkg_entries {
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

        if !self.pkg_entries.contains_key(root_package) {
            let file_path = self.write_single_r_java(
                out_dir,
                root_package,
                &self.all_entries,
                Some(&self.root_styleable_arrays),
                Some(&self.root_styleable_indices),
                &id_map,
            )?;
            java_files.push(file_path);
        }

        Ok(java_files)
    }

    fn write_single_r_java(
        &self,
        out_dir: &Path,
        pkg: &str,
        types: &BTreeMap<String, BTreeSet<String>>,
        styleable_arrays: Option<&BTreeMap<String, Vec<u32>>>,
        styleable_indices: Option<&BTreeMap<String, u32>>,
        id_map: &BTreeMap<(String, String), u32>,
    ) -> Result<PathBuf> {
        let pkg_rel = pkg.replace('.', "/");
        let pkg_dir = out_dir.join(&pkg_rel);
        std::fs::create_dir_all(&pkg_dir)?;
        let r_file = pkg_dir.join("R.java");

        let mut s = String::new();
        s.push_str(&format!("package {};\n\n", pkg));
        s.push_str("public final class R {\n");

        for (res_type, names) in types {
            s.push_str(&format!("    public static final class {} {{\n", res_type));
            for name in names {
                let id = id_map
                    .get(&(res_type.clone(), name.clone()))
                    .copied()
                    .unwrap_or(0);
                s.push_str(&format!(
                    "        public static int {} = 0x{:08x};\n",
                    name, id
                ));
            }
            s.push_str("    }\n");
        }

        let has_arrays = styleable_arrays.is_some_and(|a| !a.is_empty());
        let has_indices = styleable_indices.is_some_and(|i| !i.is_empty());

        if has_arrays || has_indices {
            s.push_str("    public static final class styleable {\n");
            if let Some(arrays) = styleable_arrays {
                for (name, values) in arrays {
                    let vals_joined = values
                        .iter()
                        .map(|v| format!("0x{:08x}", v))
                        .collect::<Vec<_>>()
                        .join(", ");
                    s.push_str(&format!(
                        "        public static int[] {} = {{ {} }};\n",
                        name, vals_joined
                    ));
                }
            }
            if let Some(indices) = styleable_indices {
                for (field_name, idx) in indices {
                    s.push_str(&format!(
                        "        public static int {} = {};\n",
                        field_name, idx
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
        let id_map = self.assign_resource_ids();
        self.resolve_styleables(&id_map);

        for (pkg, types) in &self.pkg_entries {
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

        if !self.pkg_entries.contains_key(root_package) {
            self.emit_single_package_bytecode(
                out_classes_dir,
                root_package,
                &self.all_entries,
                Some(&self.root_styleable_arrays),
                Some(&self.root_styleable_indices),
                &id_map,
            )?;
        }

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
        let pkg_rel = pkg.replace('.', "/");
        let pkg_dir = out_classes_dir.join(&pkg_rel);
        std::fs::create_dir_all(&pkg_dir)?;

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
            let inner_class_name = format!("{}/R${}", pkg_rel, res_type);
            let mut fields = Vec::with_capacity(names.len());
            for name in names {
                let id = id_map
                    .get(&(res_type.clone(), name.clone()))
                    .copied()
                    .unwrap_or(0);
                fields.push((name.clone(), id));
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
            if let Some(indices) = styleable_indices {
                for (field_name, idx) in indices {
                    int_fields.push((field_name.clone(), *idx));
                }
            }

            let mut array_fields = Vec::new();
            if let Some(arrays) = styleable_arrays {
                for (name, values) in arrays {
                    array_fields.push((name.clone(), values.clone()));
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

        let id_map = generator.assign_resource_ids();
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
}
