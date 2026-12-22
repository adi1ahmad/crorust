use anyhow::{bail, Context, Result};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use tar::Archive;

const TEMPLATE_ARCHIVE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/template.tar.zst"));

/// Returns the deterministic `.tar.zst` bytes for `templates/minimal` embedded at build time.
pub fn embedded_minimal_template_archive() -> &'static [u8] {
    TEMPLATE_ARCHIVE
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum TemplateVariant {
    #[default]
    Minimal,
    Showcase,
}

impl TemplateVariant {
    pub fn display_name(self) -> &'static str {
        match self {
            Self::Minimal => "minimal",
            Self::Showcase => "showcase",
        }
    }

    pub fn in_tree_rel_dir(self) -> &'static str {
        match self {
            Self::Minimal => "templates/minimal",
            Self::Showcase => "templates/crorust.ruxt",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TemplateTokens {
    pub pkg_kebab: &'static str,
    pub pkg_snake: &'static str,
    pub bin_name: &'static str,
    pub app_type: &'static str,
    pub package_id: &'static str,
    pub jni_path: &'static str,
    pub jni_prefix: &'static str,
    pub publisher_cn: &'static str,
    pub label: &'static str,
}

impl TemplateTokens {
    pub const fn for_variant(variant: TemplateVariant) -> Self {
        match variant {
            TemplateVariant::Minimal => Self {
                pkg_kebab: "crorust-minimal",
                pkg_snake: "crorust_minimal",
                bin_name: "crorust-minimal-app",
                app_type: "MinimalApp",
                package_id: "com.example.minimal",
                jni_path: "com/example/minimal",
                jni_prefix: "Java_com_example_minimal_",
                publisher_cn: "CN=Example",
                label: "Minimal",
            },
            TemplateVariant::Showcase => Self {
                pkg_kebab: "ruxt",
                pkg_snake: "ruxt",
                bin_name: "ruxt-app",
                app_type: "RuxtApp",
                package_id: "crorust.ruxt",
                jni_path: "crorust/ruxt",
                jni_prefix: "Java_crorust_ruxt_",
                publisher_cn: "CN=crorust",
                label: "ruxt",
            },
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProjectNames {
    pub raw: String,
    pub kebab: String,
    pub snake: String,
    pub pascal: String,
    pub title: String,
    pub package_id: String,
    pub jni_path: String,
    pub jni_symbol_prefix: String,
}

impl ProjectNames {
    pub fn new(input: &str) -> Result<Self> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            bail!("Project name cannot be empty");
        }

        for c in trimmed.chars() {
            if !c.is_ascii_alphanumeric() && c != '-' && c != '_' {
                bail!(
                    "Invalid character '{}' in project name '{}'. Use only ASCII letters, digits, hyphens, and underscores.",
                    c,
                    trimmed
                );
            }
        }

        let first_char = trimmed.chars().next().unwrap();
        if first_char.is_ascii_digit() {
            bail!("Project name '{}' cannot start with a digit", trimmed);
        }
        if first_char == '-' {
            bail!("Project name '{}' cannot start with a hyphen", trimmed);
        }
        if !trimmed.chars().any(|c| c.is_ascii_alphanumeric()) {
            bail!(
                "Project name '{}' must contain at least one ASCII letter or digit",
                trimmed
            );
        }

        let snake = trimmed.to_ascii_lowercase().replace('-', "_");
        let kebab = trimmed.to_ascii_lowercase().replace('_', "-");

        Self::check_reserved_keywords(&snake)?;
        Self::check_windows_reserved(&snake)?;

        let mut pascal = String::new();
        let mut title = String::new();

        for word in snake.split('_') {
            if word.is_empty() {
                continue;
            }
            let mut chars = word.chars();
            let first = chars.next().unwrap().to_ascii_uppercase();
            let rest: String = chars.collect();

            pascal.push(first);
            pascal.push_str(&rest);

            if !title.is_empty() {
                title.push(' ');
            }
            title.push(first);
            title.push_str(&rest);
        }

        let package_id = format!("com.example.{}", snake);
        let jni_path = format!("com/example/{}", snake);

        let mangled_snake = snake.replace('_', "_1");
        let jni_symbol_prefix = format!("com_example_{}", mangled_snake);

        Ok(Self {
            raw: trimmed.to_string(),
            kebab,
            snake,
            pascal,
            title,
            package_id,
            jni_path,
            jni_symbol_prefix,
        })
    }

    fn check_reserved_keywords(ident: &str) -> Result<()> {
        let reserved: HashSet<&'static str> = [
            "as", "break", "const", "continue", "crate", "else", "enum", "extern", "false", "fn",
            "for", "if", "impl", "in", "let", "loop", "match", "mod", "move", "mut", "pub", "ref",
            "return", "self", "Self", "static", "struct", "super", "trait", "true", "type",
            "unsafe", "use", "where", "while", "async", "await", "dyn", "abstract", "become",
            "box", "do", "final", "macro", "override", "priv", "typeof", "unsized", "virtual",
            "yield", "try",
        ]
        .into_iter()
        .collect();

        if reserved.contains(ident) {
            bail!(
                "Project identifier '{}' is a reserved Rust keyword and cannot be used as a package name.",
                ident
            );
        }
        Ok(())
    }

    fn check_windows_reserved(ident: &str) -> Result<()> {
        let reserved: HashSet<&'static str> = [
            "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7",
            "com8", "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
        ]
        .into_iter()
        .collect();

        if reserved.contains(ident) {
            bail!(
                "Project identifier '{}' is a reserved device name on Windows and cannot be used.",
                ident
            );
        }
        Ok(())
    }
}

pub fn extract_raw_template_archive(dest_dir: &Path) -> Result<()> {
    if TEMPLATE_ARCHIVE.is_empty() {
        bail!("Embedded template archive is empty. Ensure templates/minimal was present during crorust build.");
    }
    let limits = crorust_common::ArchiveExtractionLimits::TEMPLATE_ARCHIVE;
    // Cap the decompressed zstd stream so zero-block / PAX metadata bombs cannot exhaust CPU or memory.
    let stream_cap = limits
        .max_total_bytes
        .saturating_mul(2)
        .max(16 * 1024 * 1024);
    let zstd_reader = zstd::stream::Decoder::new(TEMPLATE_ARCHIVE)?.take(stream_cap);
    let mut archive = Archive::new(zstd_reader);
    crorust_common::tar_archive::unpack_tar_archive_with_limits(
        &mut archive,
        dest_dir,
        0,
        crorust_common::tar_archive::ExtractionPolicy::strict_no_links(),
        limits,
    )
}

pub fn extract_zst_archive_file(archive_path: &Path, dest_dir: &Path) -> Result<()> {
    let file = File::open(archive_path).with_context(|| {
        format!(
            "Failed to open template archive '{}'",
            archive_path.display()
        )
    })?;
    let limits = crorust_common::ArchiveExtractionLimits::TEMPLATE_ARCHIVE;
    let stream_cap = limits
        .max_total_bytes
        .saturating_mul(2)
        .max(16 * 1024 * 1024);
    let zstd_reader = zstd::stream::Decoder::new(file)?.take(stream_cap);
    let mut archive = Archive::new(zstd_reader);
    crorust_common::tar_archive::unpack_tar_archive_with_limits(
        &mut archive,
        dest_dir,
        0,
        crorust_common::tar_archive::ExtractionPolicy::strict_no_links(),
        limits,
    )
}

pub fn init(path_or_name: &str, variant: TemplateVariant, offline: bool) -> Result<()> {
    let target_dir = PathBuf::from(path_or_name);
    let project_name = target_dir
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| anyhow::anyhow!("Invalid project path: missing directory name"))?;

    let names = ProjectNames::new(project_name)?;

    if target_dir.exists() {
        bail!(
            "Target directory '{}' already exists. Aborting to prevent overwriting existing files.",
            target_dir.display()
        );
    }

    println!(
        "Scaffolding cross-platform application '{}' from template '{}' ({})...",
        names.title,
        variant.display_name(),
        variant.in_tree_rel_dir()
    );
    fs::create_dir_all(&target_dir)
        .with_context(|| format!("Failed to create directory '{}'", target_dir.display()))?;

    let engine = ScaffoldEngine::new_with_variant(&names, &target_dir, variant);
    match variant {
        TemplateVariant::Minimal => engine.execute()?,
        TemplateVariant::Showcase => {
            let source = super::resolve_showcase_source(offline)?;
            match source {
                super::ShowcaseSource::Directory(dir) => engine.execute_from_dir(&dir)?,
                super::ShowcaseSource::Archive(archive_path) => {
                    engine.execute_from_archive_file(&archive_path)?
                }
            }
        }
    }

    println!(
        "\nProject created successfully at: {}",
        target_dir.display()
    );
    println!("To start development:");
    println!("  cd {}", path_or_name);
    println!("  crorust build                        # Build native desktop app for this host");
    println!("  crorust run                          # Run on host or connected device");
    println!(
        "  crorust i --fix --platform android   # Install Android toolchains (NDK, JDK 17, ADB)"
    );
    println!("  crorust build -p android             # Build signed Android APK");
    if variant == TemplateVariant::Showcase {
        println!(
            "  nix develop                       # Enter hermetic development shell (optional)"
        );
    }

    Ok(())
}

pub struct ScaffoldEngine<'a> {
    pub names: &'a ProjectNames,
    pub root: &'a Path,
    pub is_in_tree: bool,
    pub variant: TemplateVariant,
    pub tokens: TemplateTokens,
}

impl<'a> ScaffoldEngine<'a> {
    pub fn new(names: &'a ProjectNames, root: &'a Path) -> Self {
        Self::new_with_variant(names, root, TemplateVariant::Minimal)
    }

    pub fn new_with_variant(
        names: &'a ProjectNames,
        root: &'a Path,
        variant: TemplateVariant,
    ) -> Self {
        let is_in_tree = Self::detect_in_tree_workspace(root);
        Self {
            names,
            root,
            is_in_tree,
            variant,
            tokens: TemplateTokens::for_variant(variant),
        }
    }

    fn detect_in_tree_workspace(start_dir: &Path) -> bool {
        let mut cur = start_dir.parent();
        while let Some(dir) = cur {
            if dir.join("Cargo.toml").is_file() && dir.join("crates").join("crorust").is_dir() {
                return true;
            }
            cur = dir.parent();
        }
        false
    }

    pub fn execute(&self) -> Result<()> {
        if TEMPLATE_ARCHIVE.is_empty() {
            bail!(
                "Embedded template archive is empty. Ensure {} was present during crorust build.",
                self.variant.in_tree_rel_dir()
            );
        }

        let zstd_reader = zstd::stream::Decoder::new(TEMPLATE_ARCHIVE)?;
        self.execute_from_tar_reader(zstd_reader)
    }

    pub fn execute_from_archive_file(&self, archive_path: &Path) -> Result<()> {
        let file = File::open(archive_path).with_context(|| {
            format!(
                "Failed to open template archive '{}' for variant '{}'",
                archive_path.display(),
                self.variant.display_name()
            )
        })?;
        let zstd_reader = zstd::stream::Decoder::new(file)?;
        self.execute_from_tar_reader(zstd_reader)
    }

    fn execute_from_tar_reader<R: Read>(&self, reader: R) -> Result<()> {
        crorust_common::tar_archive::for_each_safe_tar_entry(
            reader,
            crorust_common::ArchiveExtractionLimits::TEMPLATE_ARCHIVE,
            |clean_rel_path, content_bytes, mode| {
                self.process_template_entry(clean_rel_path, content_bytes, mode)
            },
        )?;

        scaffold_project_hygiene(self.root)?;
        Ok(())
    }

    pub fn execute_from_dir(&self, source_dir: &Path) -> Result<()> {
        self.walk_source_dir(source_dir, source_dir)?;
        scaffold_project_hygiene(self.root)?;
        Ok(())
    }

    fn walk_source_dir(&self, base_dir: &Path, current_dir: &Path) -> Result<()> {
        let mut entries: Vec<_> = fs::read_dir(current_dir)?.filter_map(Result::ok).collect();
        entries.sort_by_key(|e| e.file_name());

        for entry in entries {
            let path = entry.path();
            let file_name = entry.file_name();
            let name = file_name.to_string_lossy();
            let ft = entry.file_type()?;

            if ft.is_symlink() {
                continue;
            } else if ft.is_dir() {
                if name == "target"
                    || name == ".cache"
                    || name == ".direnv"
                    || name == ".git"
                    || name.starts_with("result")
                {
                    continue;
                }
                self.walk_source_dir(base_dir, &path)?;
            } else if ft.is_file() {
                if name == "flake.lock"
                    || name.ends_with(".part")
                    || name.ends_with(".log")
                    || name == "crorust.log"
                {
                    continue;
                }
                let rel_path = path.strip_prefix(base_dir)?;
                let bytes = fs::read(&path)?;
                let mode = Self::file_mode(&path)?;
                self.process_template_entry(rel_path, bytes, mode)?;
            }
        }
        Ok(())
    }

    fn file_mode(path: &Path) -> Result<u32> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            Ok(fs::metadata(path)?.permissions().mode())
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            Ok(0o644)
        }
    }

    pub fn is_binary_asset(path: &Path, bytes: &[u8]) -> bool {
        let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
        match ext.to_ascii_lowercase().as_str() {
            "png" | "jpg" | "jpeg" | "webp" | "ico" | "icns" | "jar" | "aar" | "so" | "dylib"
            | "dll" | "exe" | "tar" | "zip" | "zst" => true,
            _ => std::str::from_utf8(bytes).is_err(),
        }
    }

    fn process_template_entry(&self, rel_path: &Path, bytes: Vec<u8>, mode: u32) -> Result<()> {
        let clean_rel = crorust_common::tar_archive::validate_safe_relative_tar_path(rel_path)?;
        let dest_path = self.root.join(&clean_rel);

        if let Some(parent) = dest_path.parent() {
            fs::create_dir_all(parent)?;
        }

        if Self::is_binary_asset(&clean_rel, &bytes) {
            fs::write(&dest_path, bytes)?;
            self.apply_entry_permissions(&dest_path, mode)?;
            return Ok(());
        }

        let mut text = String::from_utf8(bytes).with_context(|| {
            format!("Failed to read UTF-8 string for '{}'", clean_rel.display())
        })?;

        self.apply_token_substitutions(&clean_rel, &mut text);

        fs::write(&dest_path, text.as_bytes())?;
        self.apply_entry_permissions(&dest_path, mode)?;
        Ok(())
    }

    fn apply_entry_permissions(&self, path: &Path, mode: u32) -> Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if mode & 0o111 != 0 {
                fs::set_permissions(path, fs::Permissions::from_mode(0o755)).with_context(
                    || {
                        format!(
                            "Failed to set executable permissions on '{}'",
                            path.display()
                        )
                    },
                )?;
            }
        }
        let _ = path;
        let _ = mode;
        Ok(())
    }

    fn substitute_manifest_line(&self, line: &str) -> String {
        let t = &self.tokens;
        let mut s = line.to_string();
        s = s.replace(
            &format!("package = \"{}\"", t.pkg_kebab),
            &format!("package = \"{}\"", self.names.kebab),
        );
        s = s.replace(
            &format!("name = \"{}\"", t.pkg_snake),
            &format!("name = \"{}\"", self.names.snake),
        );
        s = s.replace(
            &format!("bin = \"{}\"", t.bin_name),
            &format!("bin = \"{}\"", self.names.snake),
        );
        s = s.replace(
            &format!("bin = \"{}\"", t.pkg_kebab),
            &format!("bin = \"{}\"", self.names.snake),
        );
        s = s.replace(
            &format!("label = \"{}\"", t.label),
            &format!("label = \"{}\"", self.names.title),
        );
        s = s.replace(t.package_id, &self.names.package_id);
        s = s.replace(t.publisher_cn, &format!("CN={}", self.names.pascal));
        s
    }

    pub fn apply_token_substitutions(&self, rel_path: &Path, text: &mut String) {
        if text.contains("\r\n") {
            *text = text.replace("\r\n", "\n");
        }

        let file_name = rel_path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let t = &self.tokens;

        if file_name == "manifest.toml" {
            let mut out = String::with_capacity(text.len());
            for line in text.split_inclusive('\n') {
                if line.trim_start().starts_with('#') {
                    out.push_str(line);
                } else {
                    out.push_str(&self.substitute_manifest_line(line));
                }
            }
            *text = out;
            return;
        }

        if file_name == "Cargo.toml" {
            *text = text.replace(
                &format!("[package]\nname = \"{}\"", t.pkg_kebab),
                &format!("[package]\nname = \"{}\"", self.names.kebab),
            );
            *text = text.replace(
                &format!("[lib]\nname = \"{}\"", t.pkg_snake),
                &format!("[lib]\nname = \"{}\"", self.names.snake),
            );
            *text = text.replace(
                &format!("[[bin]]\nname = \"{}\"", t.bin_name),
                &format!("[[bin]]\nname = \"{}\"", self.names.snake),
            );
            *text = text.replace(
                &format!("[[bin]]\nname = \"{}\"", t.pkg_kebab),
                &format!("[[bin]]\nname = \"{}\"", self.names.snake),
            );
            *text = text.replace(
                &format!("default-run = \"{}\"", t.bin_name),
                &format!("default-run = \"{}\"", self.names.snake),
            );
            *text = text.replace(
                &format!("default-run = \"{}\"", t.pkg_kebab),
                &format!("default-run = \"{}\"", self.names.snake),
            );
        } else if file_name == "Cargo.lock" {
            *text = text.replace(
                &format!("[[package]]\nname = \"{}\"", t.pkg_kebab),
                &format!("[[package]]\nname = \"{}\"", self.names.kebab),
            );
        } else {
            *text = text.replace(
                &format!("package = \"{}\"", t.pkg_kebab),
                &format!("package = \"{}\"", self.names.kebab),
            );
            *text = text.replace(
                &format!("bin = \"{}\"", t.bin_name),
                &format!("bin = \"{}\"", self.names.snake),
            );
            *text = text.replace(
                &format!("bin = \"{}\"", t.pkg_kebab),
                &format!("bin = \"{}\"", self.names.snake),
            );
            *text = text.replace(
                &format!("data-bin=\"{}\"", t.bin_name),
                &format!("data-bin=\"{}\"", self.names.snake),
            );
            *text = text.replace(
                &format!("data-bin=\"{}\"", t.pkg_kebab),
                &format!("data-bin=\"{}\"", self.names.snake),
            );
            *text = text.replace(
                &format!("System.loadLibrary(\"{}\")", t.pkg_snake),
                &format!("System.loadLibrary(\"{}\")", self.names.snake),
            );
        }

        if file_name.ends_with(".rs") {
            *text = text.replace(
                &format!("{}::", t.pkg_snake),
                &format!("{}::", self.names.snake),
            );
        }

        if file_name == "main.rs" {
            *text = text.replace(
                &format!(".with_title(\"{}\")", t.package_id),
                &format!(".with_title(\"{}\")", self.names.title),
            );
            *text = text.replace(
                &format!(".with_title(\"{}\")", t.pkg_kebab),
                &format!(".with_title(\"{}\")", self.names.title),
            );
            *text = text.replace(
                &format!("\"{}\",\n        options", t.pkg_kebab),
                &format!("\"{}\",\n        options", self.names.title),
            );
        }

        if file_name == "lib.rs" {
            *text = text.replace(
                &format!("ui.heading(\"{}\")", t.pkg_kebab),
                &format!("ui.heading(\"{}\")", self.names.title),
            );
        }

        if file_name == "index.html" {
            *text = text.replace(
                &format!("<title>{}</title>", t.pkg_kebab),
                &format!("<title>{}</title>", self.names.title),
            );
        }

        *text = text.replace(t.package_id, &self.names.package_id);
        *text = text.replace(t.jni_path, &self.names.jni_path);
        *text = text.replace(
            t.jni_prefix,
            &format!("Java_{}_", self.names.jni_symbol_prefix),
        );

        let app_type_name = if self.names.pascal.ends_with("App") {
            self.names.pascal.clone()
        } else {
            format!("{}App", self.names.pascal)
        };
        *text = text.replace(t.app_type, &app_type_name);
        *text = text.replace(t.publisher_cn, &format!("CN={}", self.names.pascal));
        *text = text.replace(
            "crorust.ruxt — cross-platform egui application",
            &format!("{} — cross-platform application", self.names.title),
        );
        *text = text.replace(
            "crorust.ruxt — ruxt app by crorust",
            &format!("{} application", self.names.title),
        );

        if file_name == "flake.nix" && !self.is_in_tree {
            *text = text.replace(
                "url = \"path:../..\";",
                "url = \"github:adi1ahmad/crorust\"; # Official CroRust upstream repository",
            );
        }
    }
}

pub fn scaffold_project_hygiene(project_root: &Path) -> Result<()> {
    let gitignore_path = project_root.join(".gitignore");
    let mut gitignore_content = if gitignore_path.exists() {
        std::fs::read_to_string(&gitignore_path)?
    } else {
        String::new()
    };

    let mut modified = false;
    let has_cache_ignore = gitignore_content.lines().any(|line| {
        let trimmed = line.trim();
        trimmed == "/.cache/"
            || trimmed == "/.cache"
            || trimmed == ".cache"
            || trimmed == ".cache/"
            || trimmed == "/.cache/*"
    });

    if !has_cache_ignore {
        if !gitignore_content.is_empty() && !gitignore_content.ends_with('\n') {
            gitignore_content.push('\n');
        }
        gitignore_content.push_str(
            "\n# crorust project-local toolchain & sysroot cache\n/.cache/*\n!/.cache/.gitkeep\n",
        );
        modified = true;
    }

    let has_target_ignore = gitignore_content.lines().any(|line| {
        let trimmed = line.trim();
        trimmed == "/target/" || trimmed == "/target" || trimmed == "target" || trimmed == "target/"
    });

    if !has_target_ignore {
        if !gitignore_content.is_empty() && !gitignore_content.ends_with('\n') {
            gitignore_content.push('\n');
        }
        gitignore_content.push_str("\n# Rust build artifacts\n/target/\n");
        modified = true;
    }

    let has_dist_ignore = gitignore_content.lines().any(|line| {
        let trimmed = line.trim();
        trimmed == "/dist/" || trimmed == "/dist" || trimmed == "dist" || trimmed == "dist/"
    });

    if !has_dist_ignore {
        if !gitignore_content.is_empty() && !gitignore_content.ends_with('\n') {
            gitignore_content.push('\n');
        }
        gitignore_content.push_str("\n# Web distribution output fallback\n/dist/\n");
        modified = true;
    }

    if modified {
        std::fs::write(&gitignore_path, gitignore_content)?;
    }

    // Ensure .cache directory exists so Trunk canonicalization never fails on fresh projects
    let cache_dir = project_root.join(".cache");
    std::fs::create_dir_all(&cache_dir)?;
    let gitkeep_path = cache_dir.join(".gitkeep");
    if !gitkeep_path.exists() {
        let _ = std::fs::write(&gitkeep_path, b"");
    }

    let vscode_dir = project_root.join(".vscode");
    std::fs::create_dir_all(&vscode_dir)?;
    let settings_path = vscode_dir.join("settings.json");

    if !settings_path.exists() {
        const VSCODE_SETTINGS_CONTENT: &str = r#"{
  "files.watcherExclude": {
    "**/.cache/**": true,
    "**/target/**": true
  },
  "search.exclude": {
    "**/.cache": true,
    "**/target": true
  },
  "rust-analyzer.files.excludeDirs": [
    ".cache",
    "target"
  ]
}
"#;
        std::fs::write(&settings_path, VSCODE_SETTINGS_CONTENT)?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_scaffold_project_hygiene_idempotent() {
        let temp = tempdir().unwrap();
        let root = temp.path();

        let initial_gitignore = "# Custom user ignore\n*.log\n";
        std::fs::write(root.join(".gitignore"), initial_gitignore).unwrap();

        scaffold_project_hygiene(root).unwrap();

        let content = std::fs::read_to_string(root.join(".gitignore")).unwrap();
        assert!(content.contains("*.log"));
        assert!(content.contains("/.cache/"));
        assert!(content.contains("/target/"));
        assert!(content.contains("/dist/"));

        let settings = std::fs::read_to_string(root.join(".vscode").join("settings.json")).unwrap();
        assert!(settings.contains("\"**/.cache/**\": true"));
        assert!(settings.contains("\"**/target/**\": true"));

        scaffold_project_hygiene(root).unwrap();
        let content_second = std::fs::read_to_string(root.join(".gitignore")).unwrap();
        assert_eq!(content, content_second);
    }

    #[test]
    fn test_cargo_lock_token_substitution_minimal_and_showcase() {
        let names = ProjectNames::new("smoke_test_app").unwrap();

        // Minimal variant
        let minimal_engine =
            ScaffoldEngine::new_with_variant(&names, Path::new("/dummy"), TemplateVariant::Minimal);
        let mut minimal_lock = String::from(
            "version = 4\n\n[[package]]\nname = \"crorust-minimal\"\nversion = \"0.1.0\"\ndependencies = []\n",
        );
        minimal_engine.apply_token_substitutions(Path::new("Cargo.lock"), &mut minimal_lock);
        assert!(
            minimal_lock.contains("[[package]]\nname = \"smoke-test-app\""),
            "Minimal Cargo.lock package name must be renamed to kebab-case: {minimal_lock}"
        );
        assert!(!minimal_lock.contains("name = \"crorust-minimal\""));

        // Showcase variant
        let showcase_engine = ScaffoldEngine::new_with_variant(
            &names,
            Path::new("/dummy"),
            TemplateVariant::Showcase,
        );
        let mut showcase_lock = String::from(
            "version = 4\n\n[[package]]\nname = \"ruxt\"\nversion = \"0.1.0\"\ndependencies = []\n",
        );
        showcase_engine.apply_token_substitutions(Path::new("Cargo.lock"), &mut showcase_lock);
        assert!(
            showcase_lock.contains("[[package]]\nname = \"smoke-test-app\""),
            "Showcase Cargo.lock package name must be renamed to kebab-case: {showcase_lock}"
        );
        assert!(!showcase_lock.contains("name = \"ruxt\""));
    }

    #[test]
    fn test_manifest_toml_comment_lines_are_preserved() {
        let names = ProjectNames::new("rocket_launch").unwrap();
        let engine =
            ScaffoldEngine::new_with_variant(&names, Path::new("/dummy"), TemplateVariant::Minimal);

        let mut manifest = String::from(
            r#"# Canonical comment referencing com.example.minimal and CN=Example
package = "crorust-minimal"
name = "crorust_minimal"
bin = "crorust-minimal-app"
[android.manifest]
package = "com.example.minimal"
# [android.activity]
# name = "com.example.minimal.MainActivity"
[windows]
publisher = "CN=Example"
# publisher = "CN=Example"
"#,
        );

        engine.apply_token_substitutions(Path::new("manifest.toml"), &mut manifest);

        // Active lines must be substituted
        assert!(manifest.contains("package = \"rocket-launch\""));
        assert!(manifest.contains("name = \"rocket_launch\""));
        assert!(manifest.contains("bin = \"rocket_launch\""));
        assert!(manifest.contains("package = \"com.example.rocket_launch\""));
        assert!(manifest.contains("\npublisher = \"CN=RocketLaunch\"\n"));

        // Commented-out documentation lines must remain completely untouched
        assert!(
            manifest.contains("# Canonical comment referencing com.example.minimal and CN=Example")
        );
        assert!(manifest.contains("# name = \"com.example.minimal.MainActivity\""));
        assert!(manifest.contains("# publisher = \"CN=Example\""));
    }

    fn build_raw_tar_bytes(
        name: &[u8],
        entry_type: tar::EntryType,
        link_name: Option<&[u8]>,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut header = tar::Header::new_old();
        let name_dst = &mut header.as_old_mut().name;
        name_dst[..name.len()].copy_from_slice(name);
        if let Some(link) = link_name {
            let link_dst = &mut header.as_old_mut().linkname;
            link_dst[..link.len()].copy_from_slice(link);
        }
        header.set_entry_type(entry_type);
        header.set_size(payload.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();

        let mut out = Vec::new();
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(payload);
        let rem = payload.len() % 512;
        if rem != 0 {
            out.resize(out.len() + (512 - rem), 0);
        }
        // Standard TAR end-of-archive marker: two 512-byte zero blocks.
        out.resize(out.len() + 1024, 0);
        out
    }

    #[test]
    fn test_scaffold_tar_rejects_path_traversal() {
        let parent = tempdir().unwrap();
        let project_root = parent.path().join("my_app");
        fs::create_dir_all(&project_root).unwrap();

        let names = ProjectNames::new("my_app").unwrap();
        let engine =
            ScaffoldEngine::new_with_variant(&names, &project_root, TemplateVariant::Minimal);

        let malicious_tar =
            build_raw_tar_bytes(b"../evil.txt", tar::EntryType::Regular, None, b"pwned");
        let err = engine
            .execute_from_tar_reader(malicious_tar.as_slice())
            .expect_err("TAR containing ../evil.txt must be rejected");
        assert!(
            err.to_string().contains("escapes destination root"),
            "unexpected error: {err:#}"
        );
        assert!(
            !parent.path().join("evil.txt").exists(),
            "traversal payload must never be written outside project root"
        );

        // Also verify direct process_template_entry callers cannot bypass traversal validation.
        let direct_err = engine
            .process_template_entry(Path::new("../direct_evil.txt"), b"pwned".to_vec(), 0o644)
            .expect_err("process_template_entry must reject traversal paths");
        assert!(
            direct_err.to_string().contains("escapes destination root"),
            "unexpected direct error: {direct_err:#}"
        );
        assert!(!parent.path().join("direct_evil.txt").exists());
    }

    #[test]
    fn test_scaffold_tar_rejects_symlink_entry() {
        let temp = tempdir().unwrap();
        let project_root = temp.path().join("my_app");
        fs::create_dir_all(&project_root).unwrap();

        let names = ProjectNames::new("my_app").unwrap();
        let engine =
            ScaffoldEngine::new_with_variant(&names, &project_root, TemplateVariant::Minimal);

        let symlink_tar = build_raw_tar_bytes(
            b"link.txt",
            tar::EntryType::Symlink,
            Some(b"/etc/passwd"),
            b"",
        );
        let err = engine
            .execute_from_tar_reader(symlink_tar.as_slice())
            .expect_err("TAR containing a symlink entry must be rejected");
        assert!(
            err.to_string().contains("unsupported non-file entry type"),
            "unexpected error: {err:#}"
        );
        assert!(fs::symlink_metadata(project_root.join("link.txt")).is_err());

        // Also verify extract_zst_archive_file rejects symlinks under strict_no_links().
        let zst_path = temp.path().join("malicious.tar.zst");
        let compressed = zstd::stream::encode_all(symlink_tar.as_slice(), 1).unwrap();
        fs::write(&zst_path, compressed).unwrap();

        let extract_dest = temp.path().join("extracted");
        let extract_err = extract_zst_archive_file(&zst_path, &extract_dest)
            .expect_err("extract_zst_archive_file must reject symlink entries");
        assert!(
            extract_err.to_string().contains("disallowed link entry"),
            "unexpected extract error: {extract_err:#}"
        );
    }

    #[test]
    fn test_project_names_rejects_separator_only_and_leading_hyphen() {
        for invalid in ["---", "___", "-_-", "_", "-", "-my-app", "-foo_bar"] {
            assert!(
                ProjectNames::new(invalid).is_err(),
                "ProjectNames::new({invalid:?}) must be rejected"
            );
        }

        let valid = ProjectNames::new("my-app_2").unwrap();
        assert_eq!(valid.kebab, "my-app-2");
        assert_eq!(valid.snake, "my_app_2");
        assert_eq!(valid.pascal, "MyApp2");
        assert_eq!(valid.title, "My App 2");
    }
}
