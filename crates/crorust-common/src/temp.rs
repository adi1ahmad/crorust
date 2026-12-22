use std::io::ErrorKind;
use std::path::{Path, PathBuf};

/// RAII guard that removes a temporary file, symlink, or directory on drop unless disarmed.
#[derive(Debug)]
pub struct TempPathGuard {
    path: PathBuf,
    armed: bool,
}

impl TempPathGuard {
    pub fn new<P: Into<PathBuf>>(path: P) -> Self {
        Self {
            path: path.into(),
            armed: true,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn disarm(&mut self) {
        self.armed = false;
    }

    pub fn remove_now(&mut self) -> std::io::Result<()> {
        if !self.armed {
            return Ok(());
        }
        self.armed = false;
        remove_temp_path(&self.path)
    }
}

impl Drop for TempPathGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = remove_temp_path(&self.path);
        }
    }
}

fn remove_temp_path(path: &Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            // Only recursively delete real directories; symlinks (including directory symlinks
            // and Windows junctions) must be unlinked without touching the target directory.
            if meta.file_type().is_dir() {
                std::fs::remove_dir_all(path)
            } else {
                #[cfg(windows)]
                {
                    // Windows directory symlinks and NTFS junctions fail remove_file with EACCES
                    // and require non-recursive remove_dir to unlink the reparse point safely.
                    std::fs::remove_file(path).or_else(|_| std::fs::remove_dir(path))
                }
                #[cfg(not(windows))]
                {
                    std::fs::remove_file(path)
                }
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn guard_removes_file_on_drop() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("artifact.tmp");
        std::fs::write(&file, b"payload").unwrap();
        {
            let _guard = TempPathGuard::new(file.clone());
            assert!(file.exists());
        }
        assert!(!file.exists());
    }

    #[test]
    fn guard_removes_nested_directory_on_drop() {
        let dir = tempdir().unwrap();
        let staging = dir.path().join(".tmp-appdir-123");
        std::fs::create_dir_all(staging.join("usr/bin")).unwrap();
        std::fs::write(staging.join("usr/bin/app"), b"elf").unwrap();
        {
            let _guard = TempPathGuard::new(staging.clone());
            assert!(staging.is_dir());
        }
        assert!(!staging.exists());
    }

    #[test]
    fn guard_disarm_preserves_path() {
        let dir = tempdir().unwrap();
        let staging = dir.path().join("kept-dir");
        std::fs::create_dir_all(&staging).unwrap();
        {
            let mut guard = TempPathGuard::new(staging.clone());
            guard.disarm();
        }
        assert!(staging.is_dir());
    }

    #[cfg(unix)]
    #[test]
    fn guard_unlinks_directory_symlink_without_deleting_target() {
        use std::os::unix::fs::symlink;
        let dir = tempdir().unwrap();
        let real_target = dir.path().join("important_target");
        std::fs::create_dir_all(&real_target).unwrap();
        let sentinel = real_target.join("keep.txt");
        std::fs::write(&sentinel, b"do not delete").unwrap();

        let link_path = dir.path().join("link_to_target");
        symlink(&real_target, &link_path).unwrap();
        {
            let _guard = TempPathGuard::new(link_path.clone());
        }
        assert!(std::fs::symlink_metadata(&link_path).is_err());
        assert!(sentinel.exists(), "symlink target must not be deleted");
    }
}
