use anyhow::{Context, Result};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use crate::path::normalize_for_containment;

fn in_process_lock_for(path: &Path) -> Arc<Mutex<()>> {
    static LOCKS: OnceLock<Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>> = OnceLock::new();
    let canonical_key = normalize_for_containment(path).into_owned();
    let map_mutex = LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut map = map_mutex.lock().unwrap_or_else(|e| e.into_inner());
    Arc::clone(
        map.entry(canonical_key)
            .or_insert_with(|| Arc::new(Mutex::new(()))),
    )
}

/// Acquires both an in-process per-path `Mutex` (protecting concurrent threads inside one process)
/// and an OS-level `fd-lock` exclusive lock (protecting separate processes) on
/// `<lock_dir>/<sanitized>.lock`. Never unlinks the `.lock` sidecar on drop.
pub fn with_file_lock<F, R>(lock_dir: &Path, lock_name: &str, f: F) -> Result<R>
where
    F: FnOnce() -> Result<R>,
{
    std::fs::create_dir_all(lock_dir)
        .with_context(|| format!("Failed creating lock directory {}", lock_dir.display()))?;
    let canonical_dir = dunce::canonicalize(lock_dir).unwrap_or_else(|_| lock_dir.to_path_buf());
    let sanitized = lock_name.replace(['/', '\\', ':'], "-");
    let lock_file_path = canonical_dir.join(format!("{sanitized}.lock"));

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
