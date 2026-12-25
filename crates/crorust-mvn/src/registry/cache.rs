use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PersistentMavenCache {
    pub metadata_cache: BTreeMap<String, CachedMetadataEntry>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CachedMetadataEntry {
    pub fetched_timestamp_utc: i64,
    pub xml_payload: String,
}

impl PersistentMavenCache {
    pub const FILE_NAME: &'static str = "cache.toml";

    pub fn load_or_create(cache_path: &Path) -> Self {
        match std::fs::read_to_string(cache_path) {
            Ok(content) => match toml::from_str(&content) {
                Ok(cache) => return cache,
                Err(err) => {
                    tracing::warn!(
                        "Failed parsing Maven metadata cache `{}` (rebuilding): {err}",
                        cache_path.display()
                    );
                }
            },
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                tracing::warn!(
                    "Failed reading Maven metadata cache `{}` (rebuilding): {err}",
                    cache_path.display()
                );
            }
        }

        Self::default()
    }

    /// Saves under a cross-process lock after folding in whatever another process wrote since
    /// we loaded, keeping the newer entry per key so concurrent builds don't drop each other's
    /// metadata (a plain save is last-writer-wins).
    pub fn save_merged(&self, cache_path: &Path) -> Result<()> {
        let parent = cache_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let name = cache_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(Self::FILE_NAME);
        crorust_common::with_file_lock(parent, name, || {
            let mut merged = Self::load_or_create(cache_path);
            for (key, entry) in &self.metadata_cache {
                let newer = merged
                    .metadata_cache
                    .get(key)
                    .is_none_or(|disk| entry.fetched_timestamp_utc >= disk.fetched_timestamp_utc);
                if newer {
                    merged.metadata_cache.insert(key.clone(), entry.clone());
                }
            }
            merged.save(cache_path)
        })
    }

    pub fn save(&self, cache_path: &Path) -> Result<()> {
        if let Some(parent) = cache_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).with_context(|| {
                    format!(
                        "Failed creating Maven cache parent directory `{}`",
                        parent.display()
                    )
                })?;
            }
        }
        let toml_str = toml::to_string_pretty(self)
            .context("Failed serializing PersistentMavenCache to TOML")?;
        let parent = cache_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let tmp = crorust_common::unique_temp_path(parent, ".cache-toml-tmp");
        let mut tmp_guard = crorust_common::TempPathGuard::new(tmp.clone());
        std::fs::write(&tmp, toml_str)
            .with_context(|| format!("Failed writing temp Maven cache `{}`", tmp.display()))?;
        crorust_common::atomic_replace_file(&tmp, cache_path)
            .with_context(|| format!("Failed finalizing Maven cache `{}`", cache_path.display()))?;
        tmp_guard.disarm();
        Ok(())
    }
}
