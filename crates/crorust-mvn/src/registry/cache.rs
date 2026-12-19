use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

static CACHE_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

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
        if let Ok(content) = std::fs::read_to_string(cache_path) {
            if let Ok(cache) = toml::from_str(&content) {
                return cache;
            }
        }

        Self::default()
    }

    pub fn save(&self, cache_path: &Path) -> Result<()> {
        if let Some(parent) = cache_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let toml_str = toml::to_string_pretty(self)
            .context("Failed serializing PersistentMavenCache to TOML")?;
        let seq = CACHE_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp = cache_path.with_extension(format!("toml.tmp-{}-{seq}", std::process::id()));
        std::fs::write(&tmp, toml_str)
            .with_context(|| format!("Failed writing temp Maven cache `{}`", tmp.display()))?;
        if let Err(err) = crorust_common::atomic_replace_file(&tmp, cache_path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(err).with_context(|| {
                format!("Failed finalizing Maven cache `{}`", cache_path.display())
            });
        }
        Ok(())
    }
}
