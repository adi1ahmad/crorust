//! Canonical Apple `_CodeSignature/CodeResources` XML Property List builder.
//!
//! Emits exact Apple v1 (`files` + `rules`) and v2 (`files2` + `rules2`) dictionaries
//! matching `libsecurity_codesigning`:
//! - Never emits a custom `^CodeResources$` omit rule (which triggers `resource envelope is obsolete`).
//! - Seals regular resources with SHA-1 + SHA-256 (`files` / `files2`).
//! - Seals relative symlinks with `<key>symlink</key><string>target</string>` without dereferencing.
//! - Seals nested code (`.framework`, `.appex`, `.dylib`, helper executables) with
//!   `<key>cdhash</key><data>20B</data>` and `<key>requirement</key><string>...</string>`
//!   (never `hash2`).

use anyhow::{Context, Result};
use rayon::prelude::*;
use sha1::{Digest as _, Sha1};
use sha2::Sha256;
use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use unicode_normalization::UnicodeNormalization;
use walkdir::WalkDir;

const RESOURCE_HASH_BUF_SIZE: usize = 64 * 1024;

/// Streams `path` in 64 KiB chunks, updating both SHA-1 and SHA-256 in a single pass
/// so peak RAM stays flat even for multi-hundred-MiB bundle assets.
pub(crate) fn hash_file_sha1_and_sha256(path: &Path) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut file = File::open(path)
        .with_context(|| format!("Failed opening bundle resource {}", path.display()))?;
    let mut sha1 = Sha1::new();
    let mut sha256 = Sha256::new();
    let mut buf = vec![0u8; RESOURCE_HASH_BUF_SIZE];
    loop {
        let n = file
            .read(&mut buf)
            .with_context(|| format!("Failed reading bundle resource {}", path.display()))?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        sha1.update(chunk);
        sha256.update(chunk);
    }
    Ok((sha1.finalize().to_vec(), sha256.finalize().to_vec()))
}

/// Metadata for an already-signed nested code item (`.framework`, `.appex`, `.dylib`, or helper)
/// sealed into `files2` with `cdhash` + `requirement`.
#[non_exhaustive]
#[derive(Clone, Debug)]
pub struct NestedCodeSeal {
    /// Relative path from the resource root (`Contents/` on macOS, bundle root on iOS),
    /// using forward slashes (e.g. `Frameworks/libfoo.dylib` or `Frameworks/Foo.framework`).
    pub relative_path: String,
    /// 20-byte truncated SHA-256 CDHash of the nested signed code item.
    pub cdhash_20: [u8; 20],
    /// Designated requirement string recorded in `CodeResources`.
    pub requirement: String,
    /// True if this nested item is a directory bundle (e.g. `.framework`, `.appex`),
    /// whose interior files are sealed by the nested bundle's own signature.
    pub is_directory: bool,
}

impl NestedCodeSeal {
    /// Creates a new `NestedCodeSeal` entry for `_CodeSignature/CodeResources`.
    pub fn new(
        relative_path: impl Into<String>,
        cdhash_20: [u8; 20],
        requirement: impl Into<String>,
        is_directory: bool,
    ) -> Self {
        Self {
            relative_path: relative_path.into(),
            cdhash_20,
            requirement: requirement.into(),
            is_directory,
        }
    }
}

/// Builds the `_CodeSignature/CodeResources` XML plist bytes for a macOS, versioned
/// `.framework`, or iOS bundle.
///
/// `resource_root` is `<App>.app/Contents` on macOS, canonicalized `<Fw>.framework/Versions/A`
/// for versioned frameworks, or `<App>.app` on iOS.
/// `main_executable_rel` is e.g. `MacOS/my_app` on macOS or `my_app` on iOS/frameworks.
/// `plist_rel` is `Info.plist` for macOS/iOS bundles or `Resources/Info.plist` for versioned frameworks.
pub fn build_code_resources_xml(
    resource_root: &Path,
    is_macos: bool,
    main_executable_rel: &str,
    plist_rel: &str,
    nested_seals: &[NestedCodeSeal],
) -> Result<Vec<u8>> {
    let canonical_root = crorust_common::ContainedRoot::from_canonical_path(
        dunce::canonicalize(resource_root).with_context(|| {
            format!(
                "Failed canonicalizing bundle resource root {}",
                resource_root.display()
            )
        })?,
    );
    let mut files_v1 = plist::Dictionary::new();
    let mut files_v2 = plist::Dictionary::new();
    let has_resources_dir = is_macos || resource_root.join("Resources").is_dir();

    // Index nested code entries for fast lookup and directory prefix exclusion.
    let mut nested_by_path: BTreeMap<&str, &NestedCodeSeal> = BTreeMap::new();
    let mut nested_dirs: Vec<String> = Vec::new();
    for seal in nested_seals {
        nested_by_path.insert(seal.relative_path.as_str(), seal);
        if seal.is_directory {
            nested_dirs.push(format!("{}/", seal.relative_path.trim_end_matches('/')));
        }
    }

    // Collect all entries deterministically in sorted order without following symlinks.
    let mut entries: Vec<(String, PathBuf, std::fs::FileType)> = Vec::new();
    let mut seen_nfd: HashMap<String, String> = HashMap::new();
    for entry in WalkDir::new(resource_root)
        .follow_links(false)
        .sort_by_file_name()
    {
        let entry = entry.with_context(|| {
            format!(
                "Failed walking bundle resource directory {}",
                resource_root.display()
            )
        })?;
        let path = entry.path();
        if path == resource_root {
            continue;
        }
        let rel_path = path.strip_prefix(resource_root).unwrap_or(path);
        let rel_str = rel_path.to_str().with_context(|| {
            format!(
                "Bundle resource path is not valid UTF-8: {}",
                rel_path.display()
            )
        })?;
        let rel = rel_str.replace('\\', "/");

        // Skip _CodeSignature/ itself, pre-existing stapled Contents/CodeResources, .DS_Store,
        // Info.plist (bound in special slot -1), PkgInfo, and the main executable.
        if rel == "_CodeSignature"
            || rel.starts_with("_CodeSignature/")
            || (is_macos && rel == "CodeResources")
            || rel == plist_rel
            || rel == "PkgInfo"
            || rel == main_executable_rel
            || rel.ends_with("/.DS_Store")
            || rel == ".DS_Store"
        {
            continue;
        }

        // Skip interior files of already-sealed nested directory bundles (e.g. Foo.framework/*).
        if nested_dirs.iter().any(|prefix| rel.starts_with(prefix)) {
            continue;
        }

        if !entry.file_type().is_dir() || nested_by_path.contains_key(rel.as_str()) {
            let nfd_key: String = rel.nfd().collect();
            if let Some(existing) = seen_nfd.insert(nfd_key, rel.clone()) {
                anyhow::bail!(
                    "Bundle contains NFD-colliding sibling resource names: `{existing}` and `{rel}`"
                );
            }
        }

        entries.push((rel, path.to_path_buf(), entry.file_type()));
    }

    entries.sort_by(|a, b| a.0.cmp(&b.0));

    // Hash all regular resource files in parallel into a deterministic BTreeMap before
    // assembling the plist dictionaries in sorted `entries` order.
    let mut file_hashes: BTreeMap<String, (Vec<u8>, Vec<u8>)> = entries
        .par_iter()
        .filter(|(rel, _, file_type)| {
            !nested_by_path.contains_key(rel.as_str())
                && !file_type.is_symlink()
                && file_type.is_file()
        })
        .map(|(rel, path, _)| {
            let hashes = hash_file_sha1_and_sha256(path)?;
            Ok((rel.clone(), hashes))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;

    for (rel, path, file_type) in entries {
        // 1. Nested signed code (directory bundle or standalone Mach-O dylib/helper)
        if let Some(seal) = nested_by_path.get(rel.as_str()) {
            let mut entry_dict = plist::Dictionary::new();
            entry_dict.insert(
                "cdhash".to_string(),
                plist::Value::Data(seal.cdhash_20.to_vec()),
            );
            entry_dict.insert(
                "requirement".to_string(),
                plist::Value::String(seal.requirement.clone()),
            );
            files_v2.insert(rel, plist::Value::Dictionary(entry_dict));
            continue;
        }

        // 2. Relative symlinks -> validate containment inside bundle root, then seal
        //    as `{ symlink: target }` without dereferencing.
        if file_type.is_symlink() {
            let target = std::fs::read_link(&path).with_context(|| {
                format!("Failed reading bundle symlink target at {}", path.display())
            })?;
            anyhow::ensure!(
                !target.is_absolute(),
                "Bundle symlink `{}` must not use an absolute target `{}`",
                path.display(),
                target.display()
            );
            crorust_common::boundary_archive::validate_contained_symlink_target(
                canonical_root.as_path(),
                &path,
                &target,
            )
            .with_context(|| {
                format!(
                    "Bundle symlink `{}` -> `{}` escapes bundle root {}",
                    path.display(),
                    target.display(),
                    canonical_root.as_path().display()
                )
            })?;
            let target_str = target.to_string_lossy().replace('\\', "/");
            let mut sym_dict = plist::Dictionary::new();
            sym_dict.insert("symlink".to_string(), plist::Value::String(target_str));
            files_v2.insert(rel, plist::Value::Dictionary(sym_dict));
            continue;
        }

        // 3. Regular files -> consume precomputed SHA-1 + SHA-256 digests in sorted order.
        if file_type.is_file() {
            let (sha1_hash, sha256_hash) = file_hashes
                .remove(&rel)
                .with_context(|| format!("Missing precomputed hash for `{rel}`"))?;

            // v1 `files` records Resources/ entries (and version.plist) with SHA-1 when
            // the bundle has a Resources/ directory, matching canonical_rules_v1_for_bundle.
            if let Some(v1_key) = v1_resource_key(&rel, has_resources_dir) {
                if is_optional_lproj(&rel) {
                    let mut d = plist::Dictionary::new();
                    d.insert("hash".to_string(), plist::Value::Data(sha1_hash.clone()));
                    d.insert("optional".to_string(), plist::Value::Boolean(true));
                    files_v1.insert(v1_key, plist::Value::Dictionary(d));
                } else {
                    files_v1.insert(v1_key, plist::Value::Data(sha1_hash.clone()));
                }
            }

            // Omit locversion.plist per Apple's canonical rules2.
            if rel.ends_with("/locversion.plist") && rel.contains(".lproj/") {
                continue;
            }

            let mut v2_dict = plist::Dictionary::new();
            v2_dict.insert("hash".to_string(), plist::Value::Data(sha1_hash));
            v2_dict.insert("hash2".to_string(), plist::Value::Data(sha256_hash));
            if is_optional_lproj(&rel) {
                v2_dict.insert("optional".to_string(), plist::Value::Boolean(true));
            }
            files_v2.insert(rel, plist::Value::Dictionary(v2_dict));
        }
    }

    let mut root = plist::Dictionary::new();
    root.insert("files".to_string(), plist::Value::Dictionary(files_v1));
    root.insert("files2".to_string(), plist::Value::Dictionary(files_v2));
    root.insert(
        "rules".to_string(),
        plist::Value::Dictionary(canonical_rules_v1_for_bundle(has_resources_dir)),
    );
    root.insert(
        "rules2".to_string(),
        plist::Value::Dictionary(canonical_rules_v2_for_bundle(has_resources_dir)),
    );

    let mut xml = Vec::new();
    plist::to_writer_xml(&mut xml, &plist::Value::Dictionary(root))
        .context("Failed serializing _CodeSignature/CodeResources XML plist")?;
    if !xml.ends_with(b"\n") {
        xml.push(b'\n');
    }
    Ok(xml)
}

fn v1_resource_key(rel: &str, has_resources_dir: bool) -> Option<String> {
    if has_resources_dir {
        if let Some(stripped) = rel.strip_prefix("Resources/") {
            if stripped.ends_with("/locversion.plist") && stripped.contains(".lproj/") {
                return None;
            }
            return Some(stripped.to_string());
        }
        if rel == "version.plist" {
            return Some(rel.to_string());
        }
        None
    } else {
        if rel.ends_with("/locversion.plist") && rel.contains(".lproj/") {
            return None;
        }
        Some(rel.to_string())
    }
}

fn is_optional_lproj(rel: &str) -> bool {
    rel.contains(".lproj/") && !rel.contains("Base.lproj/")
}

/// Canonical Apple v1 `rules` dictionary matching `libsecurity_codesigning`
/// for deep macOS bundles (with `Resources/`).
pub fn canonical_rules_v1() -> plist::Dictionary {
    canonical_rules_v1_for_bundle(true)
}

/// Canonical Apple v1 `rules` dictionary matching `libsecurity_codesigning`.
///
/// - `has_resources_dir = true`: deep bundle layout (`Contents/Resources/`).
/// - `has_resources_dir = false`: shallow/flat bundle layout (iOS `.app`).
pub fn canonical_rules_v1_for_bundle(has_resources_dir: bool) -> plist::Dictionary {
    let mut rules = plist::Dictionary::new();
    if has_resources_dir {
        rules.insert("^Resources/".to_string(), plist::Value::Boolean(true));

        let mut lproj = plist::Dictionary::new();
        lproj.insert("optional".to_string(), plist::Value::Boolean(true));
        lproj.insert("weight".to_string(), plist::Value::Real(1000.0));
        rules.insert(
            "^Resources/.*\\.lproj/".to_string(),
            plist::Value::Dictionary(lproj),
        );

        let mut locver = plist::Dictionary::new();
        locver.insert("omit".to_string(), plist::Value::Boolean(true));
        locver.insert("weight".to_string(), plist::Value::Real(1100.0));
        rules.insert(
            "^Resources/.*\\.lproj/locversion.plist$".to_string(),
            plist::Value::Dictionary(locver),
        );

        let mut base_lproj = plist::Dictionary::new();
        base_lproj.insert("weight".to_string(), plist::Value::Real(1010.0));
        rules.insert(
            "^Resources/Base\\.lproj/".to_string(),
            plist::Value::Dictionary(base_lproj),
        );
    } else {
        rules.insert("^.*".to_string(), plist::Value::Boolean(true));

        let mut lproj = plist::Dictionary::new();
        lproj.insert("optional".to_string(), plist::Value::Boolean(true));
        lproj.insert("weight".to_string(), plist::Value::Real(1000.0));
        rules.insert("^.*\\.lproj/".to_string(), plist::Value::Dictionary(lproj));

        let mut locver = plist::Dictionary::new();
        locver.insert("omit".to_string(), plist::Value::Boolean(true));
        locver.insert("weight".to_string(), plist::Value::Real(1100.0));
        rules.insert(
            "^.*\\.lproj/locversion.plist$".to_string(),
            plist::Value::Dictionary(locver),
        );

        let mut base_lproj = plist::Dictionary::new();
        base_lproj.insert("weight".to_string(), plist::Value::Real(1010.0));
        rules.insert(
            "^Base\\.lproj/".to_string(),
            plist::Value::Dictionary(base_lproj),
        );
    }

    rules.insert("^version.plist$".to_string(), plist::Value::Boolean(true));
    rules
}

/// Canonical Apple v2 `rules2` dictionary matching `libsecurity_codesigning`
/// for deep macOS bundles (with `Resources/`).
pub fn canonical_rules_v2() -> plist::Dictionary {
    canonical_rules_v2_for_bundle(true)
}

/// Canonical Apple v2 `rules2` dictionary matching `libsecurity_codesigning`.
///
/// Emits Apple's exact `default_resources_rules` (`has_resources_dir = true`) or
/// `default_no_resources_rules` (`has_resources_dir = false`, used by flat iOS `.app`
/// bundles) so `codesign --verify --strict` never flags
/// `resource envelope is obsolete (custom omit rules)`.
pub fn canonical_rules_v2_for_bundle(has_resources_dir: bool) -> plist::Dictionary {
    let mut rules = plist::Dictionary::new();

    let mut dsym = plist::Dictionary::new();
    dsym.insert("weight".to_string(), plist::Value::Real(11.0));
    rules.insert(".*\\.dSYM($|/)".to_string(), plist::Value::Dictionary(dsym));

    let mut ds_store = plist::Dictionary::new();
    ds_store.insert("omit".to_string(), plist::Value::Boolean(true));
    ds_store.insert("weight".to_string(), plist::Value::Real(2000.0));
    rules.insert(
        "^(.*/)?\\.DS_Store$".to_string(),
        plist::Value::Dictionary(ds_store),
    );

    rules.insert("^.*".to_string(), plist::Value::Boolean(true));

    let mut info_omit = plist::Dictionary::new();
    info_omit.insert("omit".to_string(), plist::Value::Boolean(true));
    info_omit.insert("weight".to_string(), plist::Value::Real(20.0));
    rules.insert(
        "^Info\\.plist$".to_string(),
        plist::Value::Dictionary(info_omit.clone()),
    );
    rules.insert("^PkgInfo$".to_string(), plist::Value::Dictionary(info_omit));

    let mut w20 = plist::Dictionary::new();
    w20.insert("weight".to_string(), plist::Value::Real(20.0));

    let mut lproj = plist::Dictionary::new();
    lproj.insert("optional".to_string(), plist::Value::Boolean(true));
    lproj.insert("weight".to_string(), plist::Value::Real(1000.0));

    let mut locver = plist::Dictionary::new();
    locver.insert("omit".to_string(), plist::Value::Boolean(true));
    locver.insert("weight".to_string(), plist::Value::Real(1100.0));

    let mut base_lproj = plist::Dictionary::new();
    base_lproj.insert("weight".to_string(), plist::Value::Real(1010.0));

    if has_resources_dir {
        let mut nested = plist::Dictionary::new();
        nested.insert("nested".to_string(), plist::Value::Boolean(true));
        nested.insert("weight".to_string(), plist::Value::Real(10.0));
        rules.insert(
            "^(Frameworks|SharedFrameworks|PlugIns|Plug-ins|XPCServices|Helpers|MacOS|Library/(Automator|Spotlight|LoginItems))/".to_string(),
            plist::Value::Dictionary(nested.clone()),
        );
        rules.insert("^[^/]+$".to_string(), plist::Value::Dictionary(nested));
        rules.insert(
            "^Resources/".to_string(),
            plist::Value::Dictionary(w20.clone()),
        );
        rules.insert(
            "^Resources/.*\\.lproj/".to_string(),
            plist::Value::Dictionary(lproj),
        );
        rules.insert(
            "^Resources/.*\\.lproj/locversion.plist$".to_string(),
            plist::Value::Dictionary(locver),
        );
        rules.insert(
            "^Resources/Base\\.lproj/".to_string(),
            plist::Value::Dictionary(base_lproj),
        );
    } else {
        rules.insert("^.*\\.lproj/".to_string(), plist::Value::Dictionary(lproj));
        rules.insert(
            "^.*\\.lproj/locversion.plist$".to_string(),
            plist::Value::Dictionary(locver),
        );
        rules.insert(
            "^Base\\.lproj/".to_string(),
            plist::Value::Dictionary(base_lproj),
        );
    }

    rules.insert(
        "^embedded\\.provisionprofile$".to_string(),
        plist::Value::Dictionary(w20.clone()),
    );
    rules.insert(
        "^version\\.plist$".to_string(),
        plist::Value::Dictionary(w20),
    );

    rules
}

#[cfg(test)]
mod tests {
    use super::*;

    fn expected_digests(data: &[u8]) -> (Vec<u8>, Vec<u8>) {
        (Sha1::digest(data).to_vec(), Sha256::digest(data).to_vec())
    }

    #[test]
    fn test_streaming_resource_hashes_match_one_shot_digests() -> Result<()> {
        let dir = tempfile::tempdir()?;
        for (name, len) in [
            ("empty.bin", 0usize),
            ("one.bin", 1),
            ("exact_chunk.bin", RESOURCE_HASH_BUF_SIZE),
            ("multi_chunk.bin", 150_000),
        ] {
            let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let path = dir.path().join(name);
            std::fs::write(&path, &data)?;
            let streamed = hash_file_sha1_and_sha256(&path)?;
            assert_eq!(
                streamed,
                expected_digests(&data),
                "digest mismatch for {name} ({len} bytes)"
            );
        }
        Ok(())
    }
}
