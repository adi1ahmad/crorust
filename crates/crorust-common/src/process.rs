use std::path::Path;
use std::process::Command;

/// Creates a cross-platform `Command` that resolves extensionless Windows batch wrappers
/// (`.cmd` / `.bat`) and passes `.bat`/`.cmd` paths directly to `Command::new` so Rust std's
/// built-in CVE-2024-24576 ("BatBadBut") escaping applies safely.
pub fn create_platform_command<P: AsRef<Path>>(binary_path: P) -> Command {
    let path = binary_path.as_ref();
    #[cfg(windows)]
    {
        if path.extension().is_none() {
            for ext in ["cmd", "bat"] {
                let candidate = path.with_extension(ext);
                if candidate.is_file() {
                    return Command::new(candidate);
                }
            }
        }
    }
    Command::new(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_create_platform_command_batch_detection() {
        let cmd = create_platform_command(Path::new("test.bat"));
        // Always delegate `.bat` directly to `Command::new` so Rust std's CVE-2024-24576
        // escaping runs on Windows rather than bypassing it via manual `cmd /C`.
        assert_eq!(cmd.get_program(), "test.bat");
    }

    #[test]
    fn test_create_platform_command_bat_resolution_and_args() {
        let dir = tempfile::tempdir().unwrap();
        let bat = dir.path().join("tool.cmd");
        std::fs::write(&bat, "@echo off\r\necho %*\r\n").unwrap();

        let mut cmd = create_platform_command(dir.path().join("tool"));
        cmd.arg("hello & world | \"quoted\"");

        if cfg!(windows) {
            assert_eq!(cmd.get_program(), bat.as_os_str());
        } else {
            assert_eq!(cmd.get_program(), dir.path().join("tool").as_os_str());
        }
        let args: Vec<_> = cmd.get_args().collect();
        assert_eq!(args, vec!["hello & world | \"quoted\""]);
    }

    #[test]
    fn test_create_platform_command_binary_passthrough() {
        let cmd = create_platform_command(Path::new("test.exe"));
        assert_eq!(cmd.get_program(), "test.exe");
    }
}
