use clap::Parser;
use crorust::cli::CliArguments;
use crorust::commands::i::UNIVERSAL_TARGET_TRIPLES;
use crorust::core::target::TargetPlatform;
use crorust::toolchain::catalog::ToolCatalog;
use std::path::{Path, PathBuf};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .to_path_buf()
}

fn split_shell_words(cmd: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = cmd.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '\\' if !in_single => {
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            }
            '#' if !in_single && !in_double && current.is_empty() => break,
            c if c.is_whitespace() && !in_single && !in_double => {
                if !current.is_empty() {
                    words.push(std::mem::take(&mut current));
                }
            }
            c => current.push(c),
        }
    }
    if !current.is_empty() {
        words.push(current);
    }
    words
}

fn extract_fenced_crorust_commands(markdown: &str) -> Vec<(usize, String)> {
    let mut results = Vec::new();
    let mut in_shell_fence = false;
    let mut buf = String::new();
    let mut start_line = 0;

    for (idx, raw_line) in markdown.lines().enumerate() {
        let lineno = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.starts_with("```") {
            if !in_shell_fence {
                let lang = trimmed.trim_start_matches('`').trim().to_ascii_lowercase();
                if matches!(lang.as_str(), "sh" | "bash" | "shell" | "console") {
                    in_shell_fence = true;
                    buf.clear();
                    start_line = lineno;
                }
            } else {
                if !buf.trim().is_empty() {
                    let cmd = buf.trim().to_string();
                    if cmd.starts_with("crorust ") || cmd == "crorust" {
                        results.push((start_line, cmd));
                    }
                }
                buf.clear();
                in_shell_fence = false;
            }
            continue;
        }

        if !in_shell_fence {
            continue;
        }

        let line = trimmed.strip_prefix("$ ").unwrap_or(trimmed);
        if line.is_empty() || line.starts_with('#') {
            if !buf.trim().is_empty() {
                let cmd = buf.trim().to_string();
                if cmd.starts_with("crorust ") || cmd == "crorust" {
                    results.push((start_line, cmd));
                }
                buf.clear();
            }
            continue;
        }

        if buf.is_empty() {
            start_line = lineno;
        }
        if let Some(cont) = line.strip_suffix('\\') {
            buf.push_str(cont.trim_end());
            buf.push(' ');
        } else {
            buf.push_str(line);
            let cmd = buf.trim().to_string();
            if cmd.starts_with("crorust ") || cmd == "crorust" {
                results.push((start_line, cmd));
            }
            buf.clear();
        }
    }

    results
}

fn collect_markdown_files_recursive(dir: &std::path::Path, out: &mut Vec<PathBuf>) {
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                let is_excluded = path.parent().is_some_and(|p| p.ends_with("docs"))
                    && matches!(
                        path.file_name().and_then(|n| n.to_str()),
                        Some("plan" | "review")
                    );
                if !is_excluded {
                    collect_markdown_files_recursive(&path, out);
                }
            } else if path.extension().and_then(|e| e.to_str()) == Some("md") {
                out.push(path);
            }
        }
    }
}

#[test]
fn test_doc_fenced_crorust_commands_parse() {
    let root = workspace_root();
    let mut doc_files = vec![root.join("README.md")];
    collect_markdown_files_recursive(&root.join("docs"), &mut doc_files);
    if let Ok(entries) = std::fs::read_dir(root.join("crates")) {
        for entry in entries.flatten() {
            let readme = entry.path().join("README.md");
            if readme.is_file() {
                doc_files.push(readme);
            }
        }
    }
    doc_files.sort();

    let mut total_checked = 0usize;
    let mut failures = Vec::new();

    for path in &doc_files {
        let content = std::fs::read_to_string(path).expect("read doc file");
        let rel = path.strip_prefix(&root).unwrap_or(path);
        for (lineno, cmd) in extract_fenced_crorust_commands(&content) {
            let tokens = split_shell_words(&cmd);
            if tokens.is_empty() {
                continue;
            }
            // Skip schematic placeholders like `<platform>`, `...`, `a|b`, or bare synopsis lines
            if tokens.iter().any(|t| {
                t == "..."
                    || t.contains('|')
                    || (t.starts_with('<') && t.ends_with('>'))
                    || (t.starts_with('[') && t.ends_with(']'))
            }) {
                continue;
            }
            for sub_tokens in tokens.split(|t| t == "&&" || t == "||" || t == ";") {
                if sub_tokens.first().map(String::as_str) != Some("crorust") {
                    continue;
                }
                total_checked += 1;
                if let Err(err) = CliArguments::try_parse_from(sub_tokens) {
                    failures.push(format!(
                        "{}:{}: `{}` -> {}",
                        rel.display(),
                        lineno,
                        cmd,
                        err
                    ));
                }
            }
        }
    }

    assert!(
        total_checked >= 15,
        "Expected at least 15 fenced crorust CLI commands across README.md and docs/*.md, found {total_checked}"
    );
    assert!(
        failures.is_empty(),
        "Fenced CLI commands failed CliArguments::try_parse_from:\n{}",
        failures.join("\n")
    );
}

#[test]
fn test_doc_fact_tables_match_catalog_and_binaries() {
    let root = workspace_root();
    let readme = std::fs::read_to_string(root.join("README.md")).expect("read README.md");

    // 1. Rustup triple count matches UNIVERSAL_TARGET_TRIPLES
    let expected_triples_text = format!(
        "Rustup targets ({} triples)",
        UNIVERSAL_TARGET_TRIPLES.len()
    );
    assert!(
        readme.contains(&expected_triples_text),
        "README.md must document `{expected_triples_text}`"
    );

    // 2. Documented tool versions match ToolCatalog
    assert!(ToolCatalog::get_jdk(
        TargetPlatform::Linux,
        crorust::core::target::TargetArch::X64
    )
    .is_some());
    assert!(readme.contains("Adoptium OpenJDK 17"));

    let kotlinc = ToolCatalog::get_kotlinc("2.1.0").expect("kotlinc 2.1.0 in ToolCatalog");
    assert!(readme.contains(&format!("Kotlin compiler {}", kotlinc.version)));

    let r8 = ToolCatalog::get_r8("9.5.26").expect("R8 9.5.26 in ToolCatalog");
    assert!(readme.contains(&format!("Android D8/R8 {}", r8.version)));

    let desugar = ToolCatalog::get_desugar_jdk_libs("2.1.4").expect("desugar 2.1.4 in ToolCatalog");
    assert!(readme.contains(&format!("Desugar JDK Libs {}", desugar.version)));

    assert!(ToolCatalog::get_gradle("8.7").is_some());
    assert!(ToolCatalog::get_gradle("8.8").is_some());
    assert!(readme.contains("Gradle 8.7 / 8.8"));

    let pt = ToolCatalog::get_platform_tools(TargetPlatform::Linux)
        .expect("platform-tools in ToolCatalog");
    assert!(readme.contains(&format!("Android platform-tools {}", pt.version)));

    let ndk = ToolCatalog::get_ndk();
    assert!(ndk.version.starts_with("30."));
    assert!(readme.contains("Android NDK r30"));

    // 3. Checked-in crorust-linux runtime stubs exist and have expected static-PIE sizes
    for stub in ["runtime-x86_64", "runtime-aarch64"] {
        let stub_path = root.join("crates/crorust-linux/assets").join(stub);
        let meta = std::fs::metadata(&stub_path)
            .unwrap_or_else(|e| panic!("missing runtime stub {}: {}", stub_path.display(), e));
        assert!(
            meta.len() > 100_000 && meta.len() < 2_000_000,
            "unexpected size {} bytes for {}",
            meta.len(),
            stub_path.display()
        );
    }
}
