use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, Weak};

use crate::path::normalize_for_containment;

static IN_PROCESS_LOCKS: OnceLock<Mutex<HashMap<PathBuf, Weak<Mutex<()>>>>> = OnceLock::new();

/// Returns a process-wide mutex keyed by containment-normalized canonical path.
/// Dead `Weak` entries are pruned on every insertion.
pub fn in_process_lock_for(path: &Path) -> Arc<Mutex<()>> {
    let canonical_key = normalize_for_containment(path).into_owned();
    let map_mutex = IN_PROCESS_LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut map = map_mutex.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(existing) = map.get(&canonical_key).and_then(Weak::upgrade) {
        return existing;
    }
    map.retain(|_, v| v.strong_count() > 0);
    let arc = Arc::new(Mutex::new(()));
    map.insert(canonical_key, Arc::downgrade(&arc));
    arc
}

/// Acquires both an in-process per-path `Mutex` (protecting concurrent threads inside one process)
/// and an OS-level `fd-lock` exclusive lock (protecting separate processes) on
/// `<lock_dir>/<sha256(lock_name)>.lock`. Never unlinks the `.lock` sidecar on drop.
pub fn with_file_lock<F, R>(lock_dir: &Path, lock_name: &str, f: F) -> Result<R>
where
    F: FnOnce() -> Result<R>,
{
    std::fs::create_dir_all(lock_dir)
        .with_context(|| format!("Failed creating lock directory {}", lock_dir.display()))?;
    let canonical_dir = dunce::canonicalize(lock_dir).unwrap_or_else(|_| lock_dir.to_path_buf());
    let lock_hash = hex::encode(Sha256::digest(lock_name.as_bytes()));
    let lock_file_path = canonical_dir.join(format!("{lock_hash}.lock"));

    let in_proc_arc = in_process_lock_for(&lock_file_path);
    let _in_proc_guard = in_proc_arc.lock().unwrap_or_else(|e| e.into_inner());

    let lock_file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(&lock_file_path)
        .with_context(|| format!("Failed to open lockfile at {}", lock_file_path.display()))?;
    let mut fd_rw = fd_lock::RwLock::new(lock_file);
    let _fd_guard = fd_rw.write().map_err(|e| {
        anyhow::anyhow!(
            "Failed to acquire exclusive lock on {}: {e}",
            lock_file_path.display()
        )
    })?;

    f()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_with_file_lock_distinct_hashed_lockfiles() -> Result<()> {
        let dir = tempfile::tempdir()?;
        with_file_lock(dir.path(), "a/b", || Ok(()))?;
        with_file_lock(dir.path(), "a-b", || Ok(()))?;

        let hash_slash = hex::encode(Sha256::digest(b"a/b"));
        let hash_dash = hex::encode(Sha256::digest(b"a-b"));
        assert_ne!(hash_slash, hash_dash);
        assert!(dir.path().join(format!("{hash_slash}.lock")).exists());
        assert!(dir.path().join(format!("{hash_dash}.lock")).exists());
        Ok(())
    }

    #[test]
    fn test_in_process_lock_prunes_dropped_entries() {
        let dir = tempfile::tempdir().unwrap();
        for i in 0..50 {
            let p = dir.path().join(format!("ephemeral-{i}.lock"));
            let guard_arc = in_process_lock_for(&p);
            drop(guard_arc);
        }

        // Trigger one final insert so any prior dead entries are pruned.
        let final_arc = in_process_lock_for(&dir.path().join("final.lock"));
        let map = IN_PROCESS_LOCKS
            .get()
            .unwrap()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dead_count = map.values().filter(|v| v.strong_count() == 0).count();
        assert_eq!(dead_count, 0, "dead Weak entries must be pruned on insert");
        drop(final_arc);
    }
}
