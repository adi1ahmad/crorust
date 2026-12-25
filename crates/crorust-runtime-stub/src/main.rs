#![allow(missing_docs)]

use std::env;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};

/// Little-endian SquashFS v4 superblock magic (`0x73717368` = "hsqs").
pub const SQUASHFS_MAGIC: [u8; 4] = *b"hsqs";

#[cfg(unix)]
mod signals {
    use std::sync::atomic::{AtomicI32, Ordering};

    static CHILD_PID: AtomicI32 = AtomicI32::new(0);
    static RECEIVED_SIGNAL: AtomicI32 = AtomicI32::new(0);

    #[cfg(any(target_os = "linux", target_os = "android"))]
    unsafe fn errno_ptr() -> *mut libc::c_int {
        libc::__errno_location()
    }

    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
    unsafe fn errno_ptr() -> *mut libc::c_int {
        libc::__error()
    }

    pub fn set_child_pid(pid: u32) {
        CHILD_PID.store(pid as i32, Ordering::SeqCst);
    }

    pub fn clear_child_pid() {
        CHILD_PID.store(0, Ordering::SeqCst);
    }

    pub fn is_interrupted() -> bool {
        RECEIVED_SIGNAL.load(Ordering::SeqCst) != 0
    }

    pub fn forward_received_signal_to_child() {
        let pid = CHILD_PID.load(Ordering::SeqCst);
        if pid > 0 {
            let sig = RECEIVED_SIGNAL.load(Ordering::SeqCst);
            let sig = if sig > 0 { sig } else { libc::SIGTERM };
            unsafe {
                libc::kill(pid, sig);
            }
        }
    }

    extern "C" fn forward_signal(sig: libc::c_int) {
        let saved_errno = unsafe { *errno_ptr() };
        RECEIVED_SIGNAL.store(sig, Ordering::SeqCst);
        let pid = CHILD_PID.load(Ordering::SeqCst);
        if pid > 0 {
            unsafe {
                libc::kill(pid, sig);
            }
        }
        unsafe {
            *errno_ptr() = saved_errno;
        }
    }

    pub fn install_handlers() {
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = forward_signal as *const () as usize;
            libc::sigemptyset(&mut sa.sa_mask);
            sa.sa_flags = 0;
            libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
            libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
            libc::sigaction(libc::SIGHUP, &sa, std::ptr::null_mut());
        }
    }
}

const MAX_ENTRIES: usize = 100_000;
const MAX_ENTRY_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const MAX_TOTAL_BYTES: u64 = 4 * 1024 * 1024 * 1024;

fn make_tree_writable_and_remove_dir_all(root: &Path) {
    #[cfg(unix)]
    {
        fn make_dirs_writable(dir: &Path) {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = fs::symlink_metadata(dir) {
                if meta.is_dir() && !meta.file_type().is_symlink() {
                    let mode = meta.permissions().mode();
                    let _ = fs::set_permissions(
                        dir,
                        fs::Permissions::from_mode((mode & 0o7777) | 0o700),
                    );
                    if let Ok(entries) = fs::read_dir(dir) {
                        for entry in entries.flatten() {
                            let p = entry.path();
                            if let Ok(m) = fs::symlink_metadata(&p) {
                                if m.is_dir() && !m.file_type().is_symlink() {
                                    make_dirs_writable(&p);
                                }
                            }
                        }
                    }
                }
            }
        }
        make_dirs_writable(root);
    }
    let _ = fs::remove_dir_all(root);
}

struct TempMountGuard(PathBuf);

impl Drop for TempMountGuard {
    fn drop(&mut self) {
        make_tree_writable_and_remove_dir_all(&self.0);
    }
}

struct CleanupOnDrop {
    path: PathBuf,
    armed: bool,
}

impl Drop for CleanupOnDrop {
    fn drop(&mut self) {
        if self.armed {
            make_tree_writable_and_remove_dir_all(&self.path);
        }
    }
}

fn exit_code_from_status(status: ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return 128 + sig;
        }
    }
    1
}

fn main() {
    let code = match run() {
        Ok(status) => exit_code_from_status(status),
        Err(err) => {
            eprintln!("crorust-appimage-runtime: error: {err}");
            1
        }
    };
    std::process::exit(code);
}

fn run() -> Result<ExitStatus, Box<dyn std::error::Error>> {
    // Install signal handlers up front so both `--appimage-extract` and normal
    // execution unwind cleanly through their Drop guards on SIGINT/SIGTERM/SIGHUP.
    #[cfg(unix)]
    signals::install_handlers();

    let self_exe = env::current_exe()?;
    let args: Vec<OsString> = env::args_os().collect();

    // Per AppImage Type 2 spec, only inspect argv[1] for runtime flags so
    // application arguments like `myapp --print --appimage-version` pass through.
    match args.get(1).and_then(|s| s.to_str()) {
        Some("--appimage-version") => {
            println!(
                "CroRust Clean-Room AppImage Runtime v{}",
                env!("CARGO_PKG_VERSION")
            );
            return Ok(ExitStatus::default());
        }
        Some("--appimage-offset") => {
            let offset = locate_squashfs_offset(&self_exe)?;
            println!("{offset}");
            return Ok(ExitStatus::default());
        }
        Some("--appimage-signature") => {
            let sig = read_elf64_section_trimmed(&self_exe, ".sha256_sig")?;
            io::stdout().write_all(&sig)?;
            return Ok(ExitStatus::default());
        }
        Some("--appimage-extract") => {
            let offset = locate_squashfs_offset(&self_exe)?;
            let dest = PathBuf::from("squashfs-root");
            let existed_before = fs::symlink_metadata(&dest).is_ok();
            println!("Extracting embedded SquashFS archive to {}", dest.display());
            let mut guard = CleanupOnDrop {
                path: dest.clone(),
                armed: !existed_before,
            };
            extract_squashfs(&self_exe, offset, &dest)?;
            guard.armed = false;
            return Ok(ExitStatus::default());
        }
        _ => {}
    }

    let squashfs_offset = locate_squashfs_offset(&self_exe)?;

    let temp_dir = create_exclusive_mount_dir()?;
    let _mount_guard = TempMountGuard(temp_dir.clone());

    extract_squashfs(&self_exe, squashfs_offset, &temp_dir)?;

    let apprun_path = temp_dir.join("AppRun");
    if !apprun_path.exists() {
        return Err(format!(
            "AppRun executable not found in AppDir at {}",
            apprun_path.display()
        )
        .into());
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::symlink_metadata(&apprun_path) {
            if !meta.file_type().is_symlink() {
                let _ = fs::set_permissions(&apprun_path, fs::Permissions::from_mode(0o755));
            }
        }
    }

    #[cfg(unix)]
    if signals::is_interrupted() {
        return Err("Interrupted before launching AppRun".into());
    }

    // Standard AppImage flag `--appimage-extract-and-run` is handled implicitly by
    // this FUSE-free runtime, so strip it instead of forwarding it to AppRun.
    let skip_count = if args
        .get(1)
        .is_some_and(|a| a == "--appimage-extract-and-run")
    {
        2
    } else {
        1
    };
    let app_args = args.get(skip_count..).unwrap_or(&[]);
    let mut cmd = Command::new(&apprun_path);
    cmd.args(app_args)
        .env("APPDIR", &temp_dir)
        .env("APPIMAGE", &self_exe);
    if let Some(a0) = args.first() {
        cmd.env("ARGV0", a0);
    }
    if let Ok(cwd) = env::current_dir() {
        cmd.env("OWD", cwd);
    }
    let mut child = cmd.spawn()?;

    #[cfg(unix)]
    {
        signals::set_child_pid(child.id());
        // Close the race window if a signal arrived between spawn() and set_child_pid().
        if signals::is_interrupted() {
            signals::forward_received_signal_to_child();
        }
    }

    let status = child.wait()?;

    #[cfg(unix)]
    signals::clear_child_pid();

    Ok(status)
}

fn random_mount_nonce() -> u64 {
    let mut buf = [0u8; 8];
    if let Ok(mut f) = File::open("/dev/urandom") {
        if f.read_exact(&mut buf).is_ok() {
            return u64::from_ne_bytes(buf);
        }
    }
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
}

fn create_exclusive_mount_dir() -> Result<PathBuf, Box<dyn std::error::Error>> {
    let base = env::temp_dir();
    let pid = std::process::id();
    let nonce = random_mount_nonce();

    for attempt in 0u32..64 {
        let candidate = base.join(format!(".mount_{pid}_{nonce:016x}_{attempt}"));
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err("Failed to create exclusive temporary AppImage mount directory".into())
}

/// Computes the exact byte size of an ELF64 executable from its section and
/// program headers so we never scan inside the stub's own `.rodata` or `.text`.
fn elf64_image_size(file: &mut File) -> Result<u64, Box<dyn std::error::Error>> {
    file.seek(SeekFrom::Start(0))?;
    let mut ehdr = [0u8; 64];
    file.read_exact(&mut ehdr)?;

    if &ehdr[0..4] != b"\x7fELF" {
        return Err("Runtime binary is not a valid ELF executable".into());
    }
    if ehdr[4] != 2 || ehdr[5] != 1 {
        return Err("Runtime binary must be a little-endian 64-bit ELF".into());
    }

    let e_phoff = u64::from_le_bytes(ehdr[32..40].try_into()?);
    let e_shoff = u64::from_le_bytes(ehdr[40..48].try_into()?);
    let e_phentsize = u16::from_le_bytes(ehdr[54..56].try_into()?) as u64;
    let e_phnum = u16::from_le_bytes(ehdr[56..58].try_into()?) as u64;
    let e_shentsize = u16::from_le_bytes(ehdr[58..60].try_into()?) as u64;
    let e_shnum = u16::from_le_bytes(ehdr[60..62].try_into()?) as u64;

    let mut max_end: u64 = 64;

    if e_shoff > 0 && e_shnum > 0 {
        if e_shentsize < 64 {
            return Err("ELF64 section header entry size is smaller than 64 bytes".into());
        }
        let sh_table_bytes = e_shentsize
            .checked_mul(e_shnum)
            .ok_or("ELF64 section header table size overflow")?;
        let sh_table_end = e_shoff
            .checked_add(sh_table_bytes)
            .ok_or("ELF64 section header table end overflow")?;
        max_end = max_end.max(sh_table_end);

        for i in 0..e_shnum {
            let sh_off = e_shoff
                .checked_add(
                    i.checked_mul(e_shentsize)
                        .ok_or("ELF64 shdr offset overflow")?,
                )
                .ok_or("ELF64 shdr offset overflow")?;
            file.seek(SeekFrom::Start(sh_off))?;
            let mut shdr = [0u8; 64];
            file.read_exact(&mut shdr)?;
            let sh_type = u32::from_le_bytes(shdr[4..8].try_into()?);
            if sh_type != 8 {
                // Non-SHT_NOBITS sections occupy file space (including non-ALLOC .sha256_sig / .sig_key)
                let sh_offset = u64::from_le_bytes(shdr[24..32].try_into()?);
                let sh_size = u64::from_le_bytes(shdr[32..40].try_into()?);
                let sec_end = sh_offset
                    .checked_add(sh_size)
                    .ok_or("ELF64 section end offset overflow")?;
                max_end = max_end.max(sec_end);
            }
        }
    }

    if e_phoff > 0 && e_phnum > 0 {
        if e_phentsize < 56 {
            return Err("ELF64 program header entry size is smaller than 56 bytes".into());
        }
        let ph_table_bytes = e_phentsize
            .checked_mul(e_phnum)
            .ok_or("ELF64 program header table size overflow")?;
        let ph_table_end = e_phoff
            .checked_add(ph_table_bytes)
            .ok_or("ELF64 program header table end overflow")?;
        max_end = max_end.max(ph_table_end);

        for i in 0..e_phnum {
            let ph_off = e_phoff
                .checked_add(
                    i.checked_mul(e_phentsize)
                        .ok_or("ELF64 phdr offset overflow")?,
                )
                .ok_or("ELF64 phdr offset overflow")?;
            file.seek(SeekFrom::Start(ph_off))?;
            let mut phdr = [0u8; 56];
            file.read_exact(&mut phdr)?;
            let p_offset = u64::from_le_bytes(phdr[8..16].try_into()?);
            let p_filesz = u64::from_le_bytes(phdr[32..40].try_into()?);
            let seg_end = p_offset
                .checked_add(p_filesz)
                .ok_or("ELF64 program segment end offset overflow")?;
            max_end = max_end.max(seg_end);
        }
    }

    Ok(max_end)
}

fn read_elf64_section_trimmed(
    exe_path: &Path,
    target_name: &str,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut file = File::open(exe_path)?;
    let mut ehdr = [0u8; 64];
    file.read_exact(&mut ehdr)?;
    if &ehdr[0..4] != b"\x7fELF" || ehdr[4] != 2 || ehdr[5] != 1 {
        return Err("Runtime binary is not a valid little-endian ELF64 executable".into());
    }
    let e_shoff = u64::from_le_bytes(ehdr[40..48].try_into()?);
    let e_shentsize = u16::from_le_bytes(ehdr[58..60].try_into()?) as u64;
    let e_shnum = u16::from_le_bytes(ehdr[60..62].try_into()?) as u64;
    let e_shstrndx = u16::from_le_bytes(ehdr[62..64].try_into()?) as u64;

    if e_shoff == 0 || e_shnum == 0 || e_shentsize < 64 || e_shstrndx >= e_shnum {
        return Ok(Vec::new());
    }

    let strtab_sh_off = e_shoff
        .checked_add(
            e_shstrndx
                .checked_mul(e_shentsize)
                .ok_or("ELF64 shstrtab offset overflow")?,
        )
        .ok_or("ELF64 shstrtab offset overflow")?;
    file.seek(SeekFrom::Start(strtab_sh_off))?;
    let mut strtab_shdr = [0u8; 64];
    file.read_exact(&mut strtab_shdr)?;
    let strtab_offset = u64::from_le_bytes(strtab_shdr[24..32].try_into()?);
    let strtab_size = u64::from_le_bytes(strtab_shdr[32..40].try_into()?);
    if strtab_size > 1024 * 1024 {
        return Err("ELF64 .shstrtab exceeds 1 MiB safety limit".into());
    }
    file.seek(SeekFrom::Start(strtab_offset))?;
    let mut strtab = vec![0u8; strtab_size as usize];
    file.read_exact(&mut strtab)?;

    for i in 0..e_shnum {
        let sh_off = e_shoff
            .checked_add(
                i.checked_mul(e_shentsize)
                    .ok_or("ELF64 shdr offset overflow")?,
            )
            .ok_or("ELF64 shdr offset overflow")?;
        file.seek(SeekFrom::Start(sh_off))?;
        let mut shdr = [0u8; 64];
        file.read_exact(&mut shdr)?;
        let sh_name = u32::from_le_bytes(shdr[0..4].try_into()?) as usize;
        let sh_type = u32::from_le_bytes(shdr[4..8].try_into()?);
        if sh_type == 8 || sh_name >= strtab.len() {
            continue;
        }
        let end = strtab[sh_name..]
            .iter()
            .position(|&b| b == 0)
            .map(|p| sh_name + p)
            .unwrap_or(strtab.len());
        if let Ok(sec_name) = std::str::from_utf8(&strtab[sh_name..end]) {
            if sec_name == target_name {
                let sh_offset = u64::from_le_bytes(shdr[24..32].try_into()?);
                let sh_size = u64::from_le_bytes(shdr[32..40].try_into()?);
                if sh_size > 1024 * 1024 {
                    return Err("ELF64 signature section exceeds 1 MiB safety limit".into());
                }
                file.seek(SeekFrom::Start(sh_offset))?;
                let mut data = vec![0u8; sh_size as usize];
                file.read_exact(&mut data)?;
                while data.last() == Some(&0) {
                    data.pop();
                }
                return Ok(data);
            }
        }
    }

    Ok(Vec::new())
}

const SQUASHFS_SUPERBLOCK_SIZE: u64 = 96;

fn is_valid_squashfs_superblock(
    file: &mut File,
    offset: u64,
    file_len: u64,
) -> Result<bool, Box<dyn std::error::Error>> {
    if offset
        .checked_add(SQUASHFS_SUPERBLOCK_SIZE)
        .is_none_or(|end| end > file_len)
    {
        return Ok(false);
    }
    file.seek(SeekFrom::Start(offset))?;
    let mut sb = [0u8; 96];
    file.read_exact(&mut sb)?;
    if sb[0..4] != SQUASHFS_MAGIC {
        return Ok(false);
    }
    let block_size = u32::from_le_bytes(sb[12..16].try_into()?);
    let version_major = u16::from_le_bytes(sb[28..30].try_into()?);
    let version_minor = u16::from_le_bytes(sb[30..32].try_into()?);
    Ok(version_major == 4
        && version_minor == 0
        && block_size.is_power_of_two()
        && (4096..=1_048_576).contains(&block_size))
}

fn locate_squashfs_offset(exe_path: &Path) -> Result<u64, Box<dyn std::error::Error>> {
    let mut file = File::open(exe_path)?;
    let file_len = file.metadata()?.len();
    let elf_end = elf64_image_size(&mut file)?;

    if elf_end
        .checked_add(SQUASHFS_SUPERBLOCK_SIZE)
        .is_none_or(|end| end > file_len)
    {
        return Err("SquashFS filesystem superblock not found in container".into());
    }

    // Fast path: SquashFS is immediately concatenated at `elf_end`.
    if is_valid_squashfs_superblock(&mut file, elf_end, file_len)? {
        return Ok(elf_end);
    }

    // Fallback: scan strictly AFTER `elf_end` in case padding/signature precedes SquashFS.
    let mut buffer = [0u8; 4096];
    let mut current_offset = elf_end;
    while current_offset
        .checked_add(SQUASHFS_SUPERBLOCK_SIZE)
        .is_some_and(|end| end <= file_len)
    {
        file.seek(SeekFrom::Start(current_offset))?;
        let bytes_read = file.read(&mut buffer)?;
        if bytes_read < 4 {
            break;
        }
        for i in 0..=bytes_read - 4 {
            if buffer[i..i + 4] == SQUASHFS_MAGIC {
                let candidate = current_offset + i as u64;
                if is_valid_squashfs_superblock(&mut file, candidate, file_len)? {
                    return Ok(candidate);
                }
            }
        }
        current_offset += (bytes_read - 3) as u64;
    }

    Err("SquashFS filesystem superblock not found in container".into())
}

fn sanitize_relative_path(raw: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    crorust_path_policy::sanitize_relative_path(raw).map_err(|e| {
        format!(
            "Security violation: {e} (in SquashFS entry `{}`)",
            raw.display()
        )
        .into()
    })
}

#[cfg(all(test, unix))]
fn write_extracted_file<R: Read>(
    full_path: &Path,
    reader: &mut R,
    permissions: u32,
) -> Result<(), Box<dyn std::error::Error>> {
    write_extracted_file_with_limit(full_path, reader, permissions, MAX_ENTRY_BYTES).map(|_| ())
}

fn write_extracted_file_with_limit<R: Read>(
    full_path: &Path,
    reader: &mut R,
    #[allow(unused_variables)] permissions: u32,
    max_bytes: u64,
) -> Result<u64, Box<dyn std::error::Error>> {
    if let Ok(meta) = fs::symlink_metadata(full_path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "Security violation: refusing to write file through existing symlink `{}`",
                full_path.display()
            )
            .into());
        }
        fs::remove_file(full_path)?;
    }
    let out_file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(full_path)?;
    let mut writer = io::BufWriter::with_capacity(64 * 1024, out_file);
    let mut limited = reader.take(max_bytes.saturating_add(1));
    let written = io::copy(&mut limited, &mut writer)?;
    if written > max_bytes {
        drop(writer);
        let _ = fs::remove_file(full_path);
        return Err(format!(
            "Security violation: SquashFS entry `{}` exceeds maximum allowed size ({max_bytes} bytes)",
            full_path.display()
        )
        .into());
    }
    #[cfg(unix)]
    {
        let out_file = writer.into_inner()?;
        use std::os::unix::fs::PermissionsExt;
        // Strip SUID/SGID/sticky bits (0o7000) via fchmod on the open FD to prevent
        // privilege escalation and path-based TOCTOU races in /tmp/.mount_*.
        let _ = out_file.set_permissions(fs::Permissions::from_mode(permissions & 0o0777));
    }
    #[cfg(not(unix))]
    {
        writer.into_inner()?;
    }
    Ok(written)
}

#[cfg(unix)]
fn ensure_dir_writable_and_defer(
    dir: &Path,
    deferred_dir_perms: &mut std::collections::HashMap<PathBuf, u32>,
) -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.is_dir() && !meta.file_type().is_symlink() {
            let mode = meta.permissions().mode() & 0o0777;
            if (mode & 0o700) != 0o700 {
                deferred_dir_perms.entry(dir.to_path_buf()).or_insert(mode);
                fs::set_permissions(dir, fs::Permissions::from_mode(mode | 0o700))?;
            }
        }
    }
    Ok(())
}

fn extract_squashfs(
    exe_path: &Path,
    offset: u64,
    out_dir: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Ok(meta) = fs::symlink_metadata(out_dir) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "Security violation: refusing to extract into symlinked directory `{}`",
                out_dir.display()
            )
            .into());
        }
    }
    fs::create_dir_all(out_dir)?;
    let post_meta = fs::symlink_metadata(out_dir)?;
    if post_meta.file_type().is_symlink() || !post_meta.is_dir() {
        return Err(format!(
            "Security violation: `{}` is not a real directory",
            out_dir.display()
        )
        .into());
    }
    let canonical_out = fs::canonicalize(out_dir)?;

    let file = File::open(exe_path)?;
    let reader = BufReader::with_capacity(128 * 1024, file);
    let filesystem = backhand::FilesystemReader::from_reader_with_offset(reader, offset)?;

    let mut verified_parents: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();
    verified_parents.insert(canonical_out.clone());
    let mut pending_symlinks: Vec<(PathBuf, PathBuf)> = Vec::new();
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut deferred_dir_perms: std::collections::HashMap<PathBuf, u32> =
        std::collections::HashMap::new();
    #[cfg(unix)]
    ensure_dir_writable_and_defer(&canonical_out, &mut deferred_dir_perms)?;
    let mut entry_count: usize = 0;
    let mut total_bytes: u64 = 0;

    for node in filesystem.files() {
        #[cfg(unix)]
        if signals::is_interrupted() {
            return Err("AppImage extraction interrupted by signal".into());
        }

        entry_count += 1;
        if entry_count > MAX_ENTRIES {
            return Err(format!(
                "Security violation: SquashFS archive exceeds maximum entry limit ({MAX_ENTRIES})"
            )
            .into());
        }

        let rel = sanitize_relative_path(&node.fullpath)?;
        if rel.as_os_str().is_empty() {
            continue;
        }
        let full_path = canonical_out.join(&rel);

        if let Some(parent) = full_path.parent() {
            if !verified_parents.contains(parent) {
                // Verify the deepest existing ancestor is contained BEFORE create_dir_all
                // so --appimage-extract into a pre-existing directory cannot follow a symlink outside root.
                let mut existing = parent;
                while fs::symlink_metadata(existing).is_err() {
                    match existing.parent() {
                        Some(p) if !p.as_os_str().is_empty() => existing = p,
                        _ => break,
                    }
                }
                if let Ok(meta) = fs::symlink_metadata(existing) {
                    if meta.file_type().is_symlink() {
                        return Err(format!(
                            "Security violation: SquashFS parent traverses pre-existing symlink `{}`",
                            existing.display()
                        )
                        .into());
                    }
                    let canon_existing = fs::canonicalize(existing)?;
                    if !crorust_path_policy::is_path_contained(&canon_existing, &canonical_out) {
                        return Err(format!(
                            "Security violation: SquashFS entry escapes mount root via ancestor: `{}`",
                            node.fullpath.display()
                        )
                        .into());
                    }
                    #[cfg(unix)]
                    {
                        let mut cur = canon_existing.as_path();
                        loop {
                            ensure_dir_writable_and_defer(cur, &mut deferred_dir_perms)?;
                            if cur == canonical_out {
                                break;
                            }
                            match cur.parent() {
                                Some(p)
                                    if crorust_path_policy::is_path_contained(
                                        p,
                                        &canonical_out,
                                    ) =>
                                {
                                    cur = p
                                }
                                _ => break,
                            }
                        }
                    }
                }
                fs::create_dir_all(parent)?;
                let canon_parent = fs::canonicalize(parent)?;
                if !crorust_path_policy::is_path_contained(&canon_parent, &canonical_out) {
                    return Err(format!(
                        "Security violation: SquashFS entry escapes mount root: `{}`",
                        node.fullpath.display()
                    )
                    .into());
                }
                verified_parents.insert(parent.to_path_buf());
            }
        }

        match &node.inner {
            backhand::InnerNode::File(sqfs_file) => {
                let mut file_reader = filesystem.file(sqfs_file).reader();
                let remaining_total = MAX_TOTAL_BYTES.saturating_sub(total_bytes);
                let cap = MAX_ENTRY_BYTES.min(remaining_total);
                let written = write_extracted_file_with_limit(
                    &full_path,
                    &mut file_reader,
                    node.header.permissions as u32,
                    cap,
                )?;
                total_bytes = total_bytes.saturating_add(written);
            }
            backhand::InnerNode::Dir(_) => {
                if let Ok(meta) = fs::symlink_metadata(&full_path) {
                    if meta.file_type().is_symlink() {
                        return Err(format!(
                            "Security violation: SquashFS directory collides with existing symlink `{}`",
                            full_path.display()
                        )
                        .into());
                    }
                }
                #[cfg(unix)]
                ensure_dir_writable_and_defer(&full_path, &mut deferred_dir_perms)?;
                fs::create_dir_all(&full_path)?;
                // Archive's explicit directory mode overrides any pre-existing on-disk mode.
                deferred_dir_perms.insert(full_path, node.header.permissions as u32);
            }
            backhand::InnerNode::Symlink(link) => {
                pending_symlinks.push((full_path, link.link.clone()));
            }
            _ => {}
        }
    }

    materialize_and_validate_symlinks(&canonical_out, &pending_symlinks)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Apply directory modes deepest-first after all files and symlinks are written
        // so read-only (e.g. 0o555) directories do not block child extraction.
        let mut sorted_dirs: Vec<(PathBuf, u32)> = deferred_dir_perms.into_iter().collect();
        sorted_dirs.sort_by_key(|a| std::cmp::Reverse(a.0.components().count()));
        for (dir_path, mode) in sorted_dirs {
            let _ = fs::set_permissions(&dir_path, fs::Permissions::from_mode(mode & 0o0777));
        }
    }

    Ok(())
}

struct SymlinkRollbackGuard<'a> {
    created: Vec<&'a Path>,
    armed: bool,
}

impl Drop for SymlinkRollbackGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            for created in &self.created {
                let _ = fs::remove_file(created);
            }
        }
    }
}

fn materialize_and_validate_symlinks(
    canonical_out: &Path,
    pending_symlinks: &[(PathBuf, PathBuf)],
) -> Result<(), Box<dyn std::error::Error>> {
    let mut rollback = SymlinkRollbackGuard {
        created: Vec::with_capacity(pending_symlinks.len()),
        armed: true,
    };

    for (link_path, target) in pending_symlinks {
        validate_contained_symlink(canonical_out, link_path, target)?;
        #[cfg(unix)]
        {
            if let Ok(meta) = fs::symlink_metadata(link_path) {
                if meta.is_dir() && !meta.file_type().is_symlink() {
                    return Err(format!(
                        "Security violation: SquashFS symlink `{}` collides with existing directory",
                        link_path.display()
                    )
                    .into());
                }
                let _ = fs::remove_file(link_path);
            }
            std::os::unix::fs::symlink(target, link_path)?;
            rollback.created.push(link_path.as_path());
        }
    }

    // Second pass catches reverse-order chained symlinks (where a referencing
    // symlink was created before an intermediate directory symlink).
    for (link_path, target) in pending_symlinks {
        validate_contained_symlink(canonical_out, link_path, target)?;
    }

    rollback.armed = false;
    Ok(())
}

fn validate_contained_symlink(
    canonical_root: &Path,
    link_path: &Path,
    raw_target: &Path,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    if raw_target.is_absolute() {
        return Err(format!(
            "Security violation: absolute symlink in SquashFS: `{}` -> `{}`",
            link_path.display(),
            raw_target.display()
        )
        .into());
    }

    let parent = link_path.parent().unwrap_or(canonical_root);
    let start_dir = if parent.exists() {
        fs::canonicalize(parent)?
    } else {
        parent.to_path_buf()
    };
    if !crorust_path_policy::is_path_contained(&start_dir, canonical_root) {
        return Err(format!(
            "Security violation: symlink parent escapes mount root: `{}`",
            start_dir.display()
        )
        .into());
    }

    let mut hops = 0usize;
    crorust_path_policy::resolve_contained_path(canonical_root, &start_dir, raw_target, &mut hops)
        .map_err(|err| match err {
            crorust_path_policy::PathPolicyError::EscapesRoot { .. } => format!(
                "Security violation: escaping symlink in SquashFS: `{}` -> `{}`",
                link_path.display(),
                raw_target.display()
            )
            .into(),
            crorust_path_policy::PathPolicyError::NonRelativeLinkTarget { target } => format!(
                "Security violation: non-relative symlink target `{}`",
                target.display()
            )
            .into(),
            crorust_path_policy::PathPolicyError::AbsoluteChainedSymlink { link, target } => {
                format!(
                    "Security violation: chained absolute symlink at `{}` -> `{}`",
                    link.display(),
                    target.display()
                )
                .into()
            }
            crorust_path_policy::PathPolicyError::SymlinkLoop { path, max_hops } => format!(
                "Security violation: symlink loop (> {max_hops} hops) detected in SquashFS at `{}`",
                path.display()
            )
            .into(),
            crorust_path_policy::PathPolicyError::Io { source, .. } => {
                Box::new(source) as Box<dyn std::error::Error>
            }
            other => format!("Security violation: {other}").into(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_elf64_image_size_parses_valid_header_and_rejects_truncated() {
        let dir = create_exclusive_mount_dir().expect("temp dir");
        let _guard = TempMountGuard(dir.clone());

        // Minimal valid little-endian ELF64 header with 1 program header at offset 64
        // covering bytes [0..512) and section header table at offset 512 (2 * 64 = 128 bytes -> end 640).
        let valid_path = dir.join("valid.elf");
        let mut buf = vec![0u8; 640];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELFCLASS64
        buf[5] = 1; // ELFDATA2LSB
        buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        buf[40..48].copy_from_slice(&512u64.to_le_bytes()); // e_shoff
        buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        buf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
        buf[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
        buf[60..62].copy_from_slice(&2u16.to_le_bytes()); // e_shnum
                                                          // Program header 0 at offset 64: p_offset = 128, p_filesz = 384 (end = 512)
        buf[64 + 8..64 + 16].copy_from_slice(&128u64.to_le_bytes());
        buf[64 + 32..64 + 40].copy_from_slice(&384u64.to_le_bytes());
        fs::write(&valid_path, &buf).expect("write valid elf");

        let mut f = File::open(&valid_path).expect("open valid elf");
        let size = elf64_image_size(&mut f).expect("parse valid elf64");
        assert_eq!(size, 640);

        // Truncated file (< 64 bytes) must be rejected
        let trunc_path = dir.join("truncated.elf");
        fs::write(&trunc_path, b"\x7fELF\x02\x01").expect("write truncated elf");
        let mut tf = File::open(&trunc_path).expect("open truncated elf");
        assert!(elf64_image_size(&mut tf).is_err());

        // Non-ELF magic must be rejected
        let bad_magic = dir.join("bad.bin");
        fs::write(&bad_magic, vec![0u8; 128]).expect("write bad bin");
        let mut bf = File::open(&bad_magic).expect("open bad bin");
        assert!(elf64_image_size(&mut bf).is_err());
    }

    #[test]
    fn test_sanitize_relative_path_rejects_parent_dir_and_root() {
        assert_eq!(
            sanitize_relative_path(Path::new("/usr/bin/app")).unwrap(),
            PathBuf::from("usr/bin/app")
        );
        assert_eq!(
            sanitize_relative_path(Path::new("/")).unwrap(),
            PathBuf::new()
        );
        assert!(sanitize_relative_path(Path::new("../etc/passwd")).is_err());
        assert!(sanitize_relative_path(Path::new("/usr/../../etc/passwd")).is_err());
    }

    #[test]
    fn test_create_exclusive_mount_dir_sets_0700_mode() {
        let dir = create_exclusive_mount_dir().expect("create exclusive mount dir");
        let _guard = TempMountGuard(dir.clone());
        assert!(dir.is_dir());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&dir).expect("metadata").permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "mount dir must be 0o700, got {:o}", mode);
        }
    }

    #[cfg(unix)]
    #[test]
    fn test_extract_rejects_file_overwriting_symlink() {
        let dir = create_exclusive_mount_dir().expect("temp dir");
        let _guard = TempMountGuard(dir.clone());

        let victim = dir.join("victim.txt");
        fs::write(&victim, b"original-victim-data").expect("write victim");

        let link_path = dir.join("payload.txt");
        std::os::unix::fs::symlink(&victim, &link_path).expect("create symlink");

        let mut attacker_data: &[u8] = b"overwritten";
        let err = write_extracted_file(&link_path, &mut attacker_data, 0o644)
            .expect_err("must reject writing through existing symlink");
        assert!(
            err.to_string().contains("Security violation"),
            "unexpected error: {err}"
        );
        assert_eq!(
            fs::read(&victim).expect("read victim"),
            b"original-victim-data",
            "victim file must remain untouched"
        );

        // Sanity check: regular file writes still succeed cleanly
        let normal_path = dir.join("normal.txt");
        let mut normal_data: &[u8] = b"safe-content";
        write_extracted_file(&normal_path, &mut normal_data, 0o644).expect("normal write");
        let mut f = File::open(&normal_path).expect("open normal");
        let mut content = String::new();
        f.read_to_string(&mut content).expect("read normal");
        assert_eq!(content, "safe-content");
    }

    #[cfg(unix)]
    #[test]
    fn test_chained_symlink_escape_and_loop_rejected() {
        let dir = create_exclusive_mount_dir().expect("temp dir");
        let _guard = TempMountGuard(dir.clone());
        let root = fs::canonicalize(&dir).expect("canonical root");

        fs::create_dir_all(root.join("a/b")).expect("create a/b");
        std::os::unix::fs::symlink("../..", root.join("a/b/link1")).expect("link1");

        // Chained symlink escape: AppRun -> a/b/link1/../../etc/passwd
        let err = validate_contained_symlink(
            &root,
            &root.join("AppRun"),
            Path::new("a/b/link1/../../etc/passwd"),
        )
        .expect_err("must reject chained symlink escape");
        assert!(
            err.to_string().contains("Security violation"),
            "unexpected error: {err}"
        );

        // Symlink loop: loop_a -> loop_b, loop_b -> loop_a
        std::os::unix::fs::symlink("loop_b", root.join("loop_a")).expect("loop_a");
        std::os::unix::fs::symlink("loop_a", root.join("loop_b")).expect("loop_b");
        let loop_err = validate_contained_symlink(&root, &root.join("entry"), Path::new("loop_a"))
            .expect_err("must reject symlink loop");
        assert!(
            loop_err.to_string().contains("symlink loop"),
            "unexpected loop error: {loop_err}"
        );

        // Valid relative symlink stays inside root
        fs::create_dir_all(root.join("usr/bin")).expect("usr/bin");
        fs::write(root.join("usr/bin/app"), b"bin").expect("write app");
        let ok = validate_contained_symlink(&root, &root.join("AppRun"), Path::new("usr/bin/app"))
            .expect("valid symlink must pass");
        assert!(ok.starts_with(&root));
    }

    #[cfg(unix)]
    #[test]
    fn test_reverse_order_chained_symlink_escape_is_unlinked_on_error() {
        let dir = create_exclusive_mount_dir().expect("temp dir");
        let _guard = TempMountGuard(dir.clone());
        let root = fs::canonicalize(&dir).expect("canonical root");
        fs::create_dir_all(root.join("a/b")).expect("create a/b");

        // Reverse order: `escape` references `a/b/pivot/../../outside` before `pivot -> ../..`
        // exists on disk. Pass 1 allows both; Pass 2 catches the escape and must unlink them.
        let escape_link = root.join("escape");
        let pivot_link = root.join("a/b/pivot");
        let pending = vec![
            (
                escape_link.clone(),
                PathBuf::from("a/b/pivot/../../outside"),
            ),
            (pivot_link.clone(), PathBuf::from("../..")),
        ];

        let err = materialize_and_validate_symlinks(&root, &pending)
            .expect_err("reverse-order chained escape must fail");
        assert!(
            err.to_string().contains("Security violation"),
            "unexpected error: {err}"
        );
        assert!(
            fs::symlink_metadata(&escape_link).is_err(),
            "escaping symlink must be unlinked on pass-2 failure"
        );
        assert!(
            fs::symlink_metadata(&pivot_link).is_err(),
            "pivot symlink must be unlinked on pass-2 failure"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_materialize_symlinks_rolls_back_on_mid_loop_io_error() {
        let dir = create_exclusive_mount_dir().expect("temp dir");
        let _guard = TempMountGuard(dir.clone());
        let root = fs::canonicalize(&dir).expect("canonical root");
        fs::write(root.join("target.txt"), b"ok").expect("write target");

        let first_link = root.join("first_link");
        // Missing parent directory forces `std::os::unix::fs::symlink` to fail with ENOENT mid-loop.
        let failing_link = root.join("nonexistent_parent/second_link");
        let pending = vec![
            (first_link.clone(), PathBuf::from("target.txt")),
            (failing_link, PathBuf::from("../target.txt")),
        ];

        assert!(
            materialize_and_validate_symlinks(&root, &pending).is_err(),
            "missing parent must fail symlink creation"
        );
        assert!(
            fs::symlink_metadata(&first_link).is_err(),
            "earlier created symlink must be unlinked when a later symlink fails with I/O error"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_extract_squashfs_rejects_symlinked_out_dir() {
        let dir = create_exclusive_mount_dir().expect("temp dir");
        let _guard = TempMountGuard(dir.clone());

        let target_dir = dir.join("real_target");
        fs::create_dir_all(&target_dir).expect("create real target");

        let symlink_out = dir.join("squashfs-root");
        std::os::unix::fs::symlink(&target_dir, &symlink_out).expect("create symlink");

        let dummy_exe = dir.join("dummy.appimage");
        fs::write(&dummy_exe, b"not-even-read").expect("write dummy");

        let err = extract_squashfs(&dummy_exe, 0, &symlink_out)
            .expect_err("extract_squashfs must refuse symlinked output directory");
        assert!(
            err.to_string().contains("Security violation"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_locate_squashfs_offset_skips_false_magic_without_v4_superblock() {
        let dir = create_exclusive_mount_dir().expect("temp dir");
        let _guard = TempMountGuard(dir.clone());

        // Build minimal ELF64 header ending at byte 64, followed by stray "hsqs" with
        // invalid version/block_size, followed by a valid 96-byte SquashFS v4 superblock.
        let mut buf = vec![0u8; 64 + 128 + 96];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2;
        buf[5] = 1;

        // False positive at offset 64: magic matches, version is 0.0 and block_size is 0.
        buf[64..68].copy_from_slice(&SQUASHFS_MAGIC);

        // Valid SquashFS v4.0 superblock at offset 192 (block_size = 131072).
        let sb_off = 64 + 128;
        buf[sb_off..sb_off + 4].copy_from_slice(&SQUASHFS_MAGIC);
        buf[sb_off + 12..sb_off + 16].copy_from_slice(&131072u32.to_le_bytes());
        buf[sb_off + 28..sb_off + 30].copy_from_slice(&4u16.to_le_bytes());
        buf[sb_off + 30..sb_off + 32].copy_from_slice(&0u16.to_le_bytes());

        let path = dir.join("fake.appimage");
        fs::write(&path, &buf).expect("write fake appimage");

        let found = locate_squashfs_offset(&path).expect("locate valid superblock");
        assert_eq!(found, sb_off as u64);
    }

    #[test]
    fn test_write_extracted_file_with_limit_rejects_oversized_stream() {
        let dir = create_exclusive_mount_dir().expect("temp dir");
        let _guard = TempMountGuard(dir.clone());

        let out_path = dir.join("oversized.bin");
        let payload = vec![0xAAu8; 128];
        let mut reader: &[u8] = &payload;

        let err = write_extracted_file_with_limit(&out_path, &mut reader, 0o644, 64)
            .expect_err("must reject stream exceeding cap");
        assert!(
            err.to_string().contains("exceeds maximum allowed size"),
            "unexpected error: {err}"
        );
        assert!(
            !out_path.exists(),
            "partial oversized file must be removed on error"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_extract_squashfs_preserves_0555_dir_and_temp_mount_guard_cleans_up() {
        use backhand::compression::Compressor;
        use backhand::{FilesystemCompressor, FilesystemWriter, NodeHeader};
        use std::os::unix::fs::PermissionsExt;

        let outer = tempfile::tempdir().expect("outer tempdir");
        let sqfs_path = outer.path().join("readonly_dir.sqfs");

        let mut writer = FilesystemWriter::default();
        writer.set_compressor(
            FilesystemCompressor::new(Compressor::Gzip, None).expect("gzip compressor"),
        );
        writer
            .push_dir(
                Path::new("ro_dir"),
                NodeHeader {
                    permissions: 0o555,
                    uid: 0,
                    gid: 0,
                    mtime: 0,
                },
            )
            .expect("push ro_dir");
        let data: &[u8] = b"inside readonly dir";
        writer
            .push_file(
                std::io::Cursor::new(data),
                Path::new("ro_dir/hello.txt"),
                NodeHeader {
                    permissions: 0o444,
                    uid: 0,
                    gid: 0,
                    mtime: 0,
                },
            )
            .expect("push hello.txt");

        let mut sqfs_file = File::create(&sqfs_path).expect("create sqfs");
        writer.write(&mut sqfs_file).expect("write sqfs");
        drop(sqfs_file);

        let mount_dir = create_exclusive_mount_dir().expect("mount dir");
        {
            let _guard = TempMountGuard(mount_dir.clone());
            extract_squashfs(&sqfs_path, 0, &mount_dir).expect("extract squashfs");

            let ro_dir = mount_dir.join("ro_dir");
            let mode = fs::metadata(&ro_dir)
                .expect("ro_dir metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o555, "ro_dir mode must be 0o555, got {mode:o}");
            assert_eq!(
                fs::read(ro_dir.join("hello.txt")).expect("read hello.txt"),
                b"inside readonly dir"
            );
        }

        assert!(
            !mount_dir.exists(),
            "TempMountGuard::drop must remove mount dir containing 0o555 subdir cleanly"
        );
    }

    #[test]
    fn test_elf64_image_size_rejects_small_phentsize() {
        let dir = create_exclusive_mount_dir().expect("temp dir");
        let _guard = TempMountGuard(dir.clone());
        let bad_path = dir.join("bad_phentsize.elf");
        let mut buf = vec![0u8; 128];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2;
        buf[5] = 1;
        buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        buf[54..56].copy_from_slice(&32u16.to_le_bytes()); // e_phentsize < 56
        buf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum = 1
        fs::write(&bad_path, &buf).expect("write bad elf");
        let mut f = File::open(&bad_path).expect("open bad elf");
        let err = elf64_image_size(&mut f).expect_err("e_phentsize < 56 must fail");
        assert!(
            err.to_string().contains("56 bytes"),
            "unexpected error: {err}"
        );
    }
}
