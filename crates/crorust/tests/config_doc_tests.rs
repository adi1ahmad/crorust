use crorust::config::ManifestConfig;

#[test]
fn configuration_guide_toml_blocks_parse_against_manifest_config() {
    let doc_path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/configuration-guide.md");
    let content = std::fs::read_to_string(&doc_path)
        .unwrap_or_else(|e| panic!("Failed reading {}: {e}", doc_path.display()));

    let mut in_toml = false;
    let mut current_block = String::new();
    let mut block_index = 0usize;
    let mut validated_blocks = 0usize;

    for line in content.lines() {
        let trimmed = line.trim();
        if !in_toml && trimmed == "```toml" {
            in_toml = true;
            current_block.clear();
            continue;
        }
        if in_toml && trimmed == "```" {
            in_toml = false;
            block_index += 1;
            // Cargo.toml snippets are deserialized from the nested
            // [package.metadata.crorust] table, not as a standalone manifest.
            if current_block.contains("[package.metadata.crorust]") {
                continue;
            }
            let parsed: Result<ManifestConfig, _> = toml::from_str(&current_block);
            assert!(
                parsed.is_ok(),
                "TOML block #{block_index} in docs/configuration-guide.md failed ManifestConfig parsing:\n{}\nError: {:?}",
                current_block,
                parsed.err()
            );
            validated_blocks += 1;
            continue;
        }
        if in_toml {
            current_block.push_str(line);
            current_block.push('\n');
        }
    }

    assert!(
        !in_toml,
        "Unterminated ```toml fence in docs/configuration-guide.md"
    );
    assert!(
        block_index > 0,
        "Expected at least one ```toml block in docs/configuration-guide.md"
    );
    assert!(
        validated_blocks > 0,
        "Expected at least one manifest.toml block (excluding Cargo.toml metadata) in docs/configuration-guide.md"
    );
}
