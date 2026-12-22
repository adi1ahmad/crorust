use std::io::Read;

#[test]
fn test_checked_in_fallback_template_archive_integrity() {
    let archive_path =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("assets/template.tar.zst");
    assert!(
        archive_path.is_file(),
        "Fallback archive missing: {}",
        archive_path.display()
    );
    let file = std::fs::File::open(&archive_path).unwrap();
    let decoder = zstd::stream::read::Decoder::new(file).unwrap();
    let mut archive = tar::Archive::new(decoder);

    let mut found = std::collections::HashSet::new();
    let mut cargo_toml_contents = String::new();
    const PNG_MAGIC: [u8; 8] = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];

    for entry in archive.entries().unwrap() {
        let mut entry = entry.unwrap();
        let path = entry.path().unwrap().to_string_lossy().replace('\\', "/");
        if path.ends_with(".png") {
            let mut magic = [0u8; 8];
            entry.read_exact(&mut magic).unwrap();
            assert_eq!(
                magic, PNG_MAGIC,
                "Corrupted PNG magic in fallback archive: {path}"
            );
        } else if path == "Cargo.toml" {
            entry.read_to_string(&mut cargo_toml_contents).unwrap();
        }
        found.insert(path);
    }

    for required in [
        "Cargo.toml",
        "Cargo.lock",
        "manifest.toml",
        "src/lib.rs",
        "src/main.rs",
        "kotlin/MainActivity.kt",
        "index.html",
        "assets/icon.png",
    ] {
        assert!(
            found.contains(required),
            "Fallback archive missing {required}"
        );
    }

    assert!(
        cargo_toml_contents.contains("name = \"crorust-minimal\""),
        "Embedded fallback archive must contain templates/minimal (crorust-minimal), got:\n{cargo_toml_contents}"
    );
}

#[test]
fn test_committed_template_archive_matches_minimal_template() {
    let archive_path =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("assets/template.tar.zst");
    let committed = std::fs::read(&archive_path).unwrap_or_else(|e| {
        panic!(
            "Failed to read committed template archive '{}': {e}",
            archive_path.display()
        )
    });
    let built = crorust::commands::template::scaffold::embedded_minimal_template_archive();

    assert_eq!(
        committed, built,
        "crates/crorust/assets/template.tar.zst is out of sync with templates/minimal/.\n\
         Run: CRORUST_REFRESH_TEMPLATE_ARCHIVE=1 cargo build -p crorust --lib"
    );
}
