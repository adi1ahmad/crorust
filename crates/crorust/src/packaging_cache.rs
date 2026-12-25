use anyhow::{Context, Result};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IncrementalDecision {
    SkipAll,

    FastPathBinaryOnly,

    FullRebuild,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMetadataStamp {
    pub size: u64,
    pub mtime_nanos: u64,
    pub sha256: String,
}

impl FileMetadataStamp {
    pub fn from_metadata_and_hash(meta: &std::fs::Metadata, hash: String) -> Self {
        let size = meta.len();
        let mtime_nanos = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos().min(u64::MAX as u128) as u64)
            .unwrap_or(0);
        Self {
            size,
            mtime_nanos,
            sha256: hash,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackagingStamp {
    pub config_hash: String,

    pub icon_hash: Option<String>,

    #[serde(default)]
    pub icon: Option<FileMetadataStamp>,

    pub assets: BTreeMap<String, FileMetadataStamp>,

    pub binaries: BTreeMap<String, FileMetadataStamp>,

    pub android_dex_hash: Option<String>,
}

impl PackagingStamp {
    pub fn compute(
        config_bytes: &[u8],
        icon_path: Option<&Path>,
        asset_roots: &[PathBuf],
        binary_paths: &[PathBuf],
        android_dex_hash: Option<String>,
    ) -> Result<Self> {
        Self::compute_incremental(
            config_bytes,
            icon_path,
            asset_roots,
            binary_paths,
            android_dex_hash,
            None,
        )
    }

    pub fn compute_incremental(
        config_bytes: &[u8],
        icon_path: Option<&Path>,
        asset_roots: &[PathBuf],
        binary_paths: &[PathBuf],
        android_dex_hash: Option<String>,
        previous_stamp: Option<&PackagingStamp>,
    ) -> Result<Self> {
        let config_hash = hex::encode(Sha256::digest(config_bytes));
        let (icon_hash, icon) = match icon_path {
            Some(p) if p.is_file() => {
                let prev_meta = previous_stamp.and_then(|s| s.icon_meta());
                let stamp = hash_file_entry(p, prev_meta)?;
                (Some(stamp.sha256.clone()), Some(stamp))
            }
            _ => (None, None),
        };

        let mut candidate_entries = Vec::new();
        let mut visited_dirs = std::collections::HashSet::new();
        for root in asset_roots {
            collect_candidate_files(root, root, &mut candidate_entries, &mut visited_dirs);
        }

        let hashed_assets: Vec<Result<(String, FileMetadataStamp)>> = candidate_entries
            .into_par_iter()
            .map(|(key, path)| {
                let prev = previous_stamp.and_then(|s| s.assets.get(&key));
                let stamp = hash_file_entry(&path, prev)?;
                Ok((key, stamp))
            })
            .collect();

        let mut assets = BTreeMap::new();
        for res in hashed_assets {
            let (key, stamp) = res?;
            assets.insert(key, stamp);
        }

        let mut binaries = BTreeMap::new();
        for bin in binary_paths {
            if bin.is_file() {
                let key = bin.to_string_lossy().to_string();
                let prev_meta = previous_stamp.and_then(|s| s.binaries.get(&key));
                let stamp = hash_file_entry(bin, prev_meta)?;
                binaries.insert(key, stamp);
            }
        }

        Ok(Self {
            config_hash,
            icon_hash,
            icon,
            assets,
            binaries,
            android_dex_hash,
        })
    }

    pub fn icon_meta(&self) -> Option<&FileMetadataStamp> {
        self.icon.as_ref()
    }

    pub const FILE_NAME: &'static str = ".packaging_stamp.toml";

    pub fn file_name_for_format(format: impl std::fmt::Display) -> String {
        format!(".packaging_stamp.{format}.toml")
    }

    pub fn load(stamp_path: &Path) -> Option<Self> {
        if stamp_path.exists() {
            if let Ok(content) = std::fs::read_to_string(stamp_path) {
                if let Ok(stamp) = toml::from_str(&content) {
                    return Some(stamp);
                }
            }
        }

        None
    }

    pub fn save(&self, stamp_path: &Path) -> Result<()> {
        let parent = stamp_path.parent().unwrap_or(Path::new("."));
        std::fs::create_dir_all(parent)?;
        let toml_str = toml::to_string_pretty(self)?;
        let tmp_path = crorust_common::unique_temp_path(parent, "stamp");
        std::fs::write(&tmp_path, toml_str.as_bytes())?;
        if let Err(err) = crorust_common::atomic_replace_file(&tmp_path, stamp_path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err);
        }
        Ok(())
    }

    pub fn evaluate(&self, previous: Option<&Self>, output_artifact: &Path) -> IncrementalDecision {
        if !output_artifact.exists() {
            return IncrementalDecision::FullRebuild;
        }
        let Some(prev) = previous else {
            return IncrementalDecision::FullRebuild;
        };

        let non_binary_equal = self.config_hash == prev.config_hash
            && self.icon_hash == prev.icon_hash
            && self.android_dex_hash == prev.android_dex_hash
            && self.assets.len() == prev.assets.len()
            && self.assets.iter().all(|(k, v)| {
                prev.assets
                    .get(k)
                    .map(|pv| pv.sha256 == v.sha256)
                    .unwrap_or(false)
            });

        if !non_binary_equal {
            return IncrementalDecision::FullRebuild;
        }

        let binaries_equal = self.binaries.len() == prev.binaries.len()
            && self.binaries.iter().all(|(k, v)| {
                prev.binaries
                    .get(k)
                    .map(|pv| pv.sha256 == v.sha256)
                    .unwrap_or(false)
            });

        if binaries_equal {
            IncrementalDecision::SkipAll
        } else {
            IncrementalDecision::FastPathBinaryOnly
        }
    }
}

/// Inputs for a cacheable packaging step managed by [`PackagingCache`].
pub struct PackagingRecipe<'a> {
    /// Path to the persisted `.packaging_stamp*.toml` file.
    pub stamp_path: &'a Path,
    /// Serialized configuration bytes included in `PackagingStamp::config_hash`.
    pub config_bytes: &'a [u8],
    /// Optional application icon path.
    pub icon_path: Option<&'a Path>,
    /// Asset directories or files tracked by the stamp.
    pub asset_roots: &'a [PathBuf],
    /// Compiled binary or library paths tracked by the stamp.
    pub binary_paths: &'a [PathBuf],
    /// Optional Android DEX hash.
    pub android_dex_hash: Option<String>,
    /// Final output artifact or directory whose existence is required for cache reuse.
    pub output_artifact: &'a Path,
    /// Optional `(staging_dir, sentinel_file_name)` pair (e.g. `(appdir, ".appdir.complete")`).
    /// When present, `FastPathBinaryOnly` is downgraded to `FullRebuild` if the sentinel is missing,
    /// and the sentinel file is written after a successful build.
    pub staging_sentinel: Option<(&'a Path, &'a str)>,
}

/// Outcome returned by [`PackagingCache::execute_or_reuse`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackagingExecutionResult {
    pub decision: IncrementalDecision,
    pub stamp: PackagingStamp,
    pub reused_cache: bool,
}

/// Centralized incremental packaging cache and atomic artifact promotion manager.
///
/// Lock ordering invariant: whenever a code path holds both toolchain locks and
/// packaging locks, it must always acquire toolchain locks before packaging locks.
#[derive(Clone, Debug)]
pub struct PackagingCache {
    root_dir: PathBuf,
}

impl PackagingCache {
    pub fn new(root_dir: PathBuf) -> Self {
        Self { root_dir }
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    /// Evaluates incremental state for `recipe`, skips `build_fn` on `SkipAll`,
    /// otherwise runs `build_fn`, atomically promotes `staging_output` (if provided)
    /// to `recipe.output_artifact`, writes any configured staging sentinel, and saves the stamp.
    pub fn execute_or_reuse<F>(
        &self,
        recipe: &PackagingRecipe<'_>,
        staging_output: Option<&Path>,
        build_fn: F,
    ) -> Result<PackagingExecutionResult>
    where
        F: FnOnce(IncrementalDecision, &PackagingStamp) -> Result<()>,
    {
        let prev_stamp = PackagingStamp::load(recipe.stamp_path);
        let current_stamp = PackagingStamp::compute_incremental(
            recipe.config_bytes,
            recipe.icon_path,
            recipe.asset_roots,
            recipe.binary_paths,
            recipe.android_dex_hash.clone(),
            prev_stamp.as_ref(),
        )?;

        let mut decision = current_stamp.evaluate(prev_stamp.as_ref(), recipe.output_artifact);
        if decision == IncrementalDecision::FastPathBinaryOnly {
            if let Some((staging_dir, sentinel_name)) = recipe.staging_sentinel {
                if !staging_dir.join(sentinel_name).is_file() {
                    decision = IncrementalDecision::FullRebuild;
                }
            }
        }

        if decision == IncrementalDecision::SkipAll {
            return Ok(PackagingExecutionResult {
                decision,
                stamp: current_stamp,
                reused_cache: true,
            });
        }

        build_fn(decision, &current_stamp)?;

        if let Some(staged) = staging_output {
            if staged != recipe.output_artifact {
                crate::download::atomic::atomic_rename_with_backoff(staged, recipe.output_artifact)
                    .with_context(|| {
                        format!(
                            "Failed promoting staged artifact {} -> {}",
                            staged.display(),
                            recipe.output_artifact.display()
                        )
                    })?;
            }
        }

        if let Some((staging_dir, sentinel_name)) = recipe.staging_sentinel {
            if staging_dir.is_dir() {
                std::fs::write(staging_dir.join(sentinel_name), b"complete\n").with_context(
                    || {
                        format!(
                            "Failed writing staging sentinel {}",
                            staging_dir.join(sentinel_name).display()
                        )
                    },
                )?;
            }
        }

        current_stamp.save(recipe.stamp_path)?;

        Ok(PackagingExecutionResult {
            decision,
            stamp: current_stamp,
            reused_cache: false,
        })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AndroidBytecodeStamp {
    pub sources: BTreeMap<String, String>,
    pub maven_deps: Vec<String>,
    pub r_symbols_hash: String,
    pub min_sdk: u32,
    pub compile_sdk: u32,
    #[serde(default)]
    pub desugar_enabled: bool,
    #[serde(default)]
    pub desugar_rules_hash: Option<String>,
    #[serde(default)]
    pub root_package: String,
    #[serde(default)]
    pub jvm_target: String,
    #[serde(default)]
    pub kotlin_version: String,
}

impl AndroidBytecodeStamp {
    #[allow(clippy::too_many_arguments)]
    pub fn compute(
        source_dirs: &[PathBuf],
        maven_deps: &[String],
        r_symbols_text: &str,
        min_sdk: u32,
        compile_sdk: u32,
        desugar_enabled: bool,
        desugar_rules_hash: Option<String>,
        root_package: &str,
        jvm_target: &str,
        kotlin_version: &str,
    ) -> Result<Self> {
        let mut sources = BTreeMap::new();
        let mut visited_dirs = std::collections::HashSet::new();
        for dir in source_dirs {
            if dir.exists() {
                collect_tree_digests(dir, dir, &mut sources, &mut visited_dirs)?;
            }
        }
        let mut deps = maven_deps.to_vec();
        deps.sort();
        let r_symbols_hash = hex::encode(Sha256::digest(r_symbols_text.as_bytes()));
        Ok(Self {
            sources,
            maven_deps: deps,
            r_symbols_hash,
            min_sdk,
            compile_sdk,
            desugar_enabled,
            desugar_rules_hash,
            root_package: root_package.to_string(),
            jvm_target: jvm_target.to_string(),
            kotlin_version: kotlin_version.to_string(),
        })
    }

    pub fn fingerprint(&self) -> Result<String> {
        let serialized = toml::to_string(self)
            .context("Failed to serialize AndroidBytecodeStamp for cache fingerprint")?;
        let digest = Sha256::digest(serialized.as_bytes());
        Ok(hex::encode(digest))
    }
}

pub fn hash_file(path: &Path) -> Result<String> {
    Ok(crorust_common::hash_file_streaming(path)?.0)
}

pub fn hash_file_entry(path: &Path, prev: Option<&FileMetadataStamp>) -> Result<FileMetadataStamp> {
    let sym_meta = std::fs::symlink_metadata(path)
        .with_context(|| format!("Failed to stat {}", path.display()))?;
    let link_target = if sym_meta.file_type().is_symlink() {
        Some(
            std::fs::read_link(path)
                .with_context(|| format!("Failed to read symlink {}", path.display()))?,
        )
    } else {
        None
    };
    // Always stat the resolved target (fails cleanly on dangling symlinks and tracks target edits)
    let meta = std::fs::metadata(path)
        .with_context(|| format!("Failed to resolve target metadata for {}", path.display()))?;
    let size = meta.len();
    let mtime_nanos = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos().min(u64::MAX as u128) as u64)
        .unwrap_or(0);

    if link_target.is_none() {
        if let Some(prev) = prev {
            if prev.size == size && prev.mtime_nanos == mtime_nanos && !prev.sha256.is_empty() {
                return Ok(FileMetadataStamp {
                    size,
                    mtime_nanos,
                    sha256: prev.sha256.clone(),
                });
            }
        }
    }

    let mut hash = hash_file(path)?;
    if let Some(target) = link_target {
        let mut hasher = Sha256::new();
        hasher.update(hash.as_bytes());
        hasher.update(b":symlink:");
        hasher.update(target.to_string_lossy().as_bytes());
        hash = hex::encode(hasher.finalize());
    }
    Ok(FileMetadataStamp {
        size,
        mtime_nanos,
        sha256: hash,
    })
}

fn collect_candidate_files(
    base: &Path,
    current: &Path,
    candidates: &mut Vec<(String, PathBuf)>,
    visited_dirs: &mut std::collections::HashSet<PathBuf>,
) {
    if !current.exists() {
        return;
    }
    if current.is_file() {
        let key = current.to_string_lossy().to_string();
        candidates.push((key, current.to_path_buf()));
        return;
    }
    if current.is_dir() {
        let Ok(canon) = dunce::canonicalize(current) else {
            return;
        };
        if !visited_dirs.insert(canon) {
            return;
        }
        if let Ok(entries) = std::fs::read_dir(current) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    collect_candidate_files(base, &path, candidates, visited_dirs);
                } else if path.is_file() {
                    let rel = path
                        .strip_prefix(base)
                        .unwrap_or(&path)
                        .to_string_lossy()
                        .replace('\\', "/");
                    let key = format!("{}:{rel}", base.display());
                    candidates.push((key, path));
                }
            }
        }
    }
}

fn collect_tree_digests(
    base: &Path,
    current: &Path,
    out: &mut BTreeMap<String, String>,
    visited_dirs: &mut std::collections::HashSet<PathBuf>,
) -> Result<()> {
    if !current.exists() {
        return Ok(());
    }
    if current.is_file() {
        let key = current.to_string_lossy().to_string();
        out.insert(key, hash_file(current)?);
        return Ok(());
    }
    if current.is_dir() {
        let canon = dunce::canonicalize(current)
            .with_context(|| format!("Failed to canonicalize directory {}", current.display()))?;
        if !visited_dirs.insert(canon) {
            return Ok(());
        }
        for entry in std::fs::read_dir(current)? {
            let entry = entry?;
            let ft = entry.file_type()?;
            let path = entry.path();
            if ft.is_symlink() {
                if path.is_file() {
                    let rel = path
                        .strip_prefix(base)
                        .unwrap_or(&path)
                        .to_string_lossy()
                        .replace('\\', "/");
                    let key = format!("{}:{rel}", base.display());
                    out.insert(key, hash_file(&path)?);
                }
                continue;
            }
            if ft.is_dir() {
                collect_tree_digests(base, &path, out, visited_dirs)?;
            } else if ft.is_file() {
                let rel = path
                    .strip_prefix(base)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                let key = format!("{}:{rel}", base.display());
                out.insert(key, hash_file(&path)?);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_packaging_stamp_skip_fastpath_and_full_rebuild_decisions() {
        let temp = TempDir::new().unwrap();
        let icon = temp.path().join("icon.png");
        let asset_dir = temp.path().join("assets");
        let bin = temp.path().join("libapp.so");
        let output_apk = temp.path().join("app.apk");

        std::fs::create_dir_all(&asset_dir).unwrap();
        std::fs::write(&icon, b"icon-v1").unwrap();
        std::fs::write(asset_dir.join("data.txt"), b"asset-v1").unwrap();
        std::fs::write(&bin, b"binary-v1").unwrap();

        let stamp1 = PackagingStamp::compute(
            b"manifest-v1",
            Some(&icon),
            std::slice::from_ref(&asset_dir),
            std::slice::from_ref(&bin),
            Some("dex-v1".into()),
        )
        .unwrap();

        assert_eq!(
            stamp1.evaluate(Some(&stamp1), &output_apk),
            IncrementalDecision::FullRebuild
        );

        std::fs::write(&output_apk, b"packaged-apk").unwrap();

        assert_eq!(
            stamp1.evaluate(Some(&stamp1), &output_apk),
            IncrementalDecision::SkipAll
        );

        std::fs::write(&bin, b"binary-v2-recompiled").unwrap();
        let stamp2 = PackagingStamp::compute(
            b"manifest-v1",
            Some(&icon),
            std::slice::from_ref(&asset_dir),
            std::slice::from_ref(&bin),
            Some("dex-v1".into()),
        )
        .unwrap();
        assert_eq!(
            stamp2.evaluate(Some(&stamp1), &output_apk),
            IncrementalDecision::FastPathBinaryOnly
        );

        std::fs::write(asset_dir.join("data.txt"), b"asset-v2-modified").unwrap();
        let stamp3 = PackagingStamp::compute(
            b"manifest-v1",
            Some(&icon),
            std::slice::from_ref(&asset_dir),
            std::slice::from_ref(&bin),
            Some("dex-v1".into()),
        )
        .unwrap();
        assert_eq!(
            stamp3.evaluate(Some(&stamp2), &output_apk),
            IncrementalDecision::FullRebuild
        );
    }

    #[test]
    fn test_two_tier_stat_caching_reuses_hash() {
        let temp = TempDir::new().unwrap();
        let file_path = temp.path().join("asset.dat");
        std::fs::write(&file_path, b"initial payload").unwrap();

        let initial_stamp = hash_file_entry(&file_path, None).unwrap();
        assert_eq!(initial_stamp.size, 15);
        assert!(!initial_stamp.sha256.is_empty());

        let cached_stamp = hash_file_entry(&file_path, Some(&initial_stamp)).unwrap();
        assert_eq!(cached_stamp, initial_stamp);

        std::fs::write(&file_path, b"initial payload extended").unwrap();
        let updated_stamp = hash_file_entry(&file_path, Some(&initial_stamp)).unwrap();
        assert_ne!(updated_stamp.size, initial_stamp.size);
        assert_ne!(updated_stamp.sha256, initial_stamp.sha256);
    }

    #[test]
    fn test_packaging_stamp_toml_roundtrip() {
        let temp = TempDir::new().unwrap();
        let stamp_path = temp.path().join(PackagingStamp::FILE_NAME);

        let mut stamp = PackagingStamp {
            config_hash: "test_config_hash_12345".to_string(),
            icon_hash: Some("test_icon_hash_67890".to_string()),
            ..Default::default()
        };
        stamp.binaries.insert(
            "libtest.so".to_string(),
            FileMetadataStamp {
                size: 1024,
                mtime_nanos: 1713456789000,
                sha256: "hash1".to_string(),
            },
        );

        // Test TOML save & load
        stamp.save(&stamp_path).unwrap();
        assert!(stamp_path.exists());
        let content = std::fs::read_to_string(&stamp_path).unwrap();
        assert!(content.contains("test_config_hash_12345"));

        let loaded = PackagingStamp::load(&stamp_path).expect("Should load TOML stamp");
        assert_eq!(loaded, stamp);
    }

    #[test]
    fn test_hash_file_across_sizes() {
        let temp = TempDir::new().unwrap();

        // Test 0 bytes
        let empty_file = temp.path().join("empty.bin");
        std::fs::write(&empty_file, b"").unwrap();
        assert_eq!(
            hash_file(&empty_file).unwrap(),
            hex::encode(Sha256::digest(b""))
        );

        // Test 1 KiB
        let small_file = temp.path().join("small.bin");
        let small_data = vec![0xABu8; 1024];
        std::fs::write(&small_file, &small_data).unwrap();
        assert_eq!(
            hash_file(&small_file).unwrap(),
            hex::encode(Sha256::digest(&small_data))
        );

        // Test exactly 128 KiB (matching single buffer boundary)
        let exact_file = temp.path().join("exact.bin");
        let exact_data = vec![0x55u8; 131072];
        std::fs::write(&exact_file, &exact_data).unwrap();
        assert_eq!(
            hash_file(&exact_file).unwrap(),
            hex::encode(Sha256::digest(&exact_data))
        );

        // Test multi-buffer boundary (300 KiB)
        let large_file = temp.path().join("large.bin");
        let large_data = vec![0xEFu8; 300 * 1024];
        std::fs::write(&large_file, &large_data).unwrap();
        assert_eq!(
            hash_file(&large_file).unwrap(),
            hex::encode(Sha256::digest(&large_data))
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_collect_candidate_files_breaks_symlink_cycle() {
        let temp = TempDir::new().unwrap();
        let dir = temp.path().join("assets");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("hello.txt"), b"hello").unwrap();
        std::os::unix::fs::symlink(&dir, dir.join("loop")).unwrap();

        let mut candidates = Vec::new();
        let mut visited = std::collections::HashSet::new();
        collect_candidate_files(&dir, &dir, &mut candidates, &mut visited);
        assert_eq!(candidates.len(), 1);
        assert!(candidates[0].1.ends_with("hello.txt"));
    }

    #[test]
    fn test_icon_stamp_persists_and_invalidates() {
        let temp = TempDir::new().unwrap();
        let icon = temp.path().join("icon.png");
        let output_apk = temp.path().join("app.apk");
        std::fs::write(&output_apk, b"apk").unwrap();
        std::fs::write(&icon, b"icon-bytes-v1").unwrap();

        let stamp1 =
            PackagingStamp::compute_incremental(b"cfg", Some(&icon), &[], &[], None, None).unwrap();
        let meta1 = stamp1.icon_meta().expect("icon_meta must be populated");
        assert_eq!(Some(meta1.sha256.clone()), stamp1.icon_hash);

        let stamp2 =
            PackagingStamp::compute_incremental(b"cfg", Some(&icon), &[], &[], None, Some(&stamp1))
                .unwrap();
        assert_eq!(stamp2.icon_meta(), Some(meta1));
        assert_eq!(
            stamp2.evaluate(Some(&stamp1), &output_apk),
            IncrementalDecision::SkipAll
        );

        std::fs::write(&icon, b"icon-bytes-v2-changed").unwrap();
        let stamp3 =
            PackagingStamp::compute_incremental(b"cfg", Some(&icon), &[], &[], None, Some(&stamp2))
                .unwrap();
        assert_eq!(
            stamp3.evaluate(Some(&stamp2), &output_apk),
            IncrementalDecision::FullRebuild
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_symlink_target_edit_invalidates_hash_file_entry() {
        let temp = TempDir::new().unwrap();
        let target = temp.path().join("target.txt");
        let link = temp.path().join("link.txt");
        std::fs::write(&target, b"original target content").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let stamp1 = hash_file_entry(&link, None).unwrap();
        std::fs::write(&target, b"modified target content!").unwrap();
        let stamp2 = hash_file_entry(&link, Some(&stamp1)).unwrap();

        assert_ne!(
            stamp1.sha256, stamp2.sha256,
            "editing symlink target in place must invalidate hash_file_entry"
        );
    }

    #[test]
    fn test_packaging_cache_execute_or_reuse_promotes_and_respects_sentinel() {
        let temp = TempDir::new().unwrap();
        let cache = PackagingCache::new(temp.path().to_path_buf());
        let stamp_path = temp.path().join(".packaging_stamp.appimage.toml");
        let bin = temp.path().join("app");
        let staging_dir = temp.path().join("app.AppDir");
        let staged_file = temp.path().join("app.AppImage.part");
        let output_file = temp.path().join("app.AppImage");
        std::fs::create_dir_all(&staging_dir).unwrap();
        std::fs::write(&bin, b"binary-v1").unwrap();

        let recipe = PackagingRecipe {
            stamp_path: &stamp_path,
            config_bytes: b"cfg-v1",
            icon_path: None,
            asset_roots: &[],
            binary_paths: std::slice::from_ref(&bin),
            android_dex_hash: None,
            output_artifact: &output_file,
            staging_sentinel: Some((&staging_dir, ".appdir.complete")),
        };

        let mut build_calls = 0usize;
        let res1 = cache
            .execute_or_reuse(&recipe, Some(&staged_file), |decision, _| {
                build_calls += 1;
                assert_eq!(decision, IncrementalDecision::FullRebuild);
                std::fs::write(&staged_file, b"appimage-v1")?;
                Ok(())
            })
            .unwrap();
        assert!(!res1.reused_cache);
        assert_eq!(build_calls, 1);
        assert!(output_file.is_file());
        assert!(!staged_file.exists());
        assert!(staging_dir.join(".appdir.complete").is_file());

        // Second run with unchanged inputs must reuse cache and skip build_fn.
        let res2 = cache
            .execute_or_reuse(&recipe, Some(&staged_file), |_, _| {
                build_calls += 1;
                Ok(())
            })
            .unwrap();
        assert!(res2.reused_cache);
        assert_eq!(res2.decision, IncrementalDecision::SkipAll);
        assert_eq!(build_calls, 1);

        // Removing the staging sentinel downgrades FastPathBinaryOnly to FullRebuild.
        std::fs::write(&bin, b"binary-v2").unwrap();
        std::fs::remove_file(staging_dir.join(".appdir.complete")).unwrap();
        let res3 = cache
            .execute_or_reuse(&recipe, Some(&staged_file), |decision, _| {
                build_calls += 1;
                assert_eq!(decision, IncrementalDecision::FullRebuild);
                std::fs::write(&staged_file, b"appimage-v2")?;
                Ok(())
            })
            .unwrap();
        assert!(!res3.reused_cache);
        assert_eq!(build_calls, 2);
        assert_eq!(std::fs::read(&output_file).unwrap(), b"appimage-v2");
        assert!(staging_dir.join(".appdir.complete").is_file());
    }
}
