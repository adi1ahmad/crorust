#![allow(missing_docs)]

use std::env;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};

use crorust_path_policy::elf_squashfs;

/// Little-endian SquashFS v4 superblock magic (`0x73717368` = "hsqs").
pub const SQUASHFS_MAGIC: [u8; 4] = *b"hsqs";

#[cfg(unix)]
mod signals {
    use std::sync::atomic::{AtomicI32, Ordering};

    static CHILD_PID: AtomicI32 = AtomicI32::new(0);
    static RECEIVED_SIGNAL: AtomicI32 = AtomicI32::new(0);

    #[cfg(any(target_os = "linux", target_os = "android", target_os = "emscripten"))]
    unsafe fn errno_ptr() -> *mut libc::c_int {
        libc::__errno_location()
    }

    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly"
    ))]
    unsafe fn errno_ptr() -> *mut libc::c_int {
        libc::__error()
    }

    #[cfg(any(target_os = "netbsd", target_os = "openbsd"))]
    unsafe fn errno_ptr() -> *mut libc::c_int {
        libc::__errno()
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "emscripten",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd"
    )))]
    unsafe fn errno_ptr() -> *mut libc::c_int {
        std::ptr::null_mut()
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

    pub fn received_signal() -> Option<i32> {
        let sig = RECEIVED_SIGNAL.load(Ordering::SeqCst);
        (sig > 0).then_some(sig)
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
        let ep = unsafe { errno_ptr() };
        let saved_errno = if !ep.is_null() { unsafe { *ep } } else { 0 };
        RECEIVED_SIGNAL.store(sig, Ordering::SeqCst);
        let pid = CHILD_PID.load(Ordering::SeqCst);
        if pid > 0 {
            unsafe {
                libc::kill(pid, sig);
            }
        }
        if !ep.is_null() {
            unsafe {
                *ep = saved_errno;
            }
        }
    }

    /// Waits for `child` to exit while keeping `SIGINT`/`SIGTERM`/`SIGHUP` unblocked so signals
    /// are forwarded immediately, then blocks those signals around `clear_child_pid()` + reaping
    /// so a late signal can never be sent to a recycled PID.
    pub fn wait_and_clear_child(
        child: &mut std::process::Child,
    ) -> std::io::Result<std::process::ExitStatus> {
        #[cfg(not(target_os = "openbsd"))]
        {
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            loop {
                let rc = unsafe {
                    libc::waitid(
                        libc::P_PID,
                        child.id() as libc::id_t,
                        &mut info,
                        libc::WEXITED | libc::WNOWAIT,
                    )
                };
                if rc == 0 {
                    break;
                }
                let err = std::io::Error::last_os_error();
                if err.kind() != std::io::ErrorKind::Interrupted {
                    break;
                }
            }
        }

        let mut mask: libc::sigset_t = unsafe { std::mem::zeroed() };
        let mut old_mask: libc::sigset_t = unsafe { std::mem::zeroed() };
        unsafe {
            libc::sigemptyset(&mut mask);
            libc::sigaddset(&mut mask, libc::SIGINT);
            libc::sigaddset(&mut mask, libc::SIGTERM);
            libc::sigaddset(&mut mask, libc::SIGHUP);
            libc::sigprocmask(libc::SIG_BLOCK, &mask, &mut old_mask);
        }
        clear_child_pid();
        let status = child.wait();
        unsafe {
            libc::sigprocmask(libc::SIG_SETMASK, &old_mask, std::ptr::null_mut());
        }
        status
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
            #[cfg(unix)]
            if let Some(sig) = signals::received_signal() {
                std::process::exit(128 + sig);
            }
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
                match fs::set_permissions(&apprun_path, fs::Permissions::from_mode(0o755)) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e.into()),
                }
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

    #[cfg(unix)]
    let status = signals::wait_and_clear_child(&mut child)?;
    #[cfg(not(unix))]
    let status = child.wait()?;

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

fn elf64_image_size(file: &mut File) -> Result<u64, Box<dyn std::error::Error>> {
    let file_len = file.metadata()?.len();
    let layout = elf_squashfs::scan_elf64_appimage_layout(file, file_len, false)
        .map_err(|e| format!("ELF64 layout error: {e}"))?;
    Ok(layout.image_end)
}

fn read_elf64_section_trimmed(
    exe_path: &Path,
    target_name: &str,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut file = File::open(exe_path)?;
    let file_len = file.metadata()?.len();
    match elf_squashfs::read_elf64_section_trimmed(&mut file, file_len, target_name) {
        Ok(bytes) => Ok(bytes),
        Err(msg) if msg.ends_with("not found") => Ok(Vec::new()),
        Err(e) => Err(format!("ELF64 section `{target_name}` error: {e}").into()),
    }
}

fn locate_squashfs_offset(exe_path: &Path) -> Result<u64, Box<dyn std::error::Error>> {
    let mut file = File::open(exe_path)?;
    let file_len = file.metadata()?.len();
    let elf_end = elf64_image_size(&mut file)?;
    elf_squashfs::locate_squashfs_v4_offset(&mut file, elf_end, file_len)
        .map_err(|e| format!("SquashFS offset error: {e}").into())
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
        match out_file.set_permissions(fs::Permissions::from_mode(permissions & 0o0777)) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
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
    let contained_root =
        crorust_path_policy::ContainedRoot::from_canonical_path(canonical_out.clone());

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
                    if !contained_root.contains(&canon_existing) {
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
                                Some(p) if contained_root.contains(p) => cur = p,
                                _ => break,
                            }
                        }
                    }
                }
                fs::create_dir_all(parent)?;
                let canon_parent = fs::canonicalize(parent)?;
                if !contained_root.contains(&canon_parent) {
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
            match fs::set_permissions(&dir_path, fs::Permissions::from_mode(mode & 0o0777)) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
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
    let mut virtual_links = std::collections::HashMap::with_capacity(pending_symlinks.len());
    for (link_path, target) in pending_symlinks {
        let key = crorust_path_policy::normalize_for_containment(link_path).into_owned();
        if virtual_links.insert(key, target.clone()).is_some() {
            return Err(format!(
                "Security violation: Duplicate symlink entry in SquashFS image at `{}`",
                link_path.display()
            )
            .into());
        }
    }

    // Pre-validate every symlink against the full virtual link graph before mutating the filesystem.
    for (link_path, target) in pending_symlinks {
        validate_contained_symlink_with_virtual_links(
            canonical_out,
            link_path,
            target,
            &virtual_links,
        )?;
    }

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
                match fs::remove_file(link_path) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e.into()),
                }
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
    let empty_links = std::collections::HashMap::new();
    validate_contained_symlink_with_virtual_links(
        canonical_root,
        link_path,
        raw_target,
        &empty_links,
    )
}

fn validate_contained_symlink_with_virtual_links(
    canonical_root: &Path,
    link_path: &Path,
    raw_target: &Path,
    virtual_links: &std::collections::HashMap<PathBuf, PathBuf>,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let root =
        crorust_path_policy::ContainedRoot::from_canonical_path(canonical_root.to_path_buf());
    if raw_target.is_absolute() {
        return Err(format!(
            "Security violation: absolute symlink in SquashFS: `{}` -> `{}`",
            link_path.display(),
            raw_target.display()
        )
        .into());
    }

    let map_policy_err = |err: crorust_path_policy::PathPolicyError| -> Box<dyn std::error::Error> {
        match err {
            crorust_path_policy::PathPolicyError::EscapesRoot { .. } => format!(
                "Security violation: escaping symlink in SquashFS: `{}` -> `{}`",
                link_path.display(),
                raw_target.display()
            )
            .into(),
            crorust_path_policy::PathPolicyError::EmptyPath { .. } => format!(
                "Security violation: empty symlink target in SquashFS at `{}`",
                link_path.display()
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
                "Security violation: symlink loop detected at `{}` after {} hops",
                path.display(),
                max_hops
            )
            .into(),
            crorust_path_policy::PathPolicyError::Io { source, .. } => {
                Box::new(source) as Box<dyn std::error::Error>
            }
            other => format!("Security violation: {other}").into(),
        }
    };

    let parent = link_path.parent().unwrap_or(canonical_root);
    let start_dir = if let Ok(rel_parent) = parent.strip_prefix(canonical_root) {
        if rel_parent.as_os_str().is_empty() {
            canonical_root.to_path_buf()
        } else {
            let mut parent_hops = 0usize;
            root.resolve_contained_path_with_virtual_links(
                canonical_root,
                rel_parent,
                &mut parent_hops,
                virtual_links,
            )
            .map_err(map_policy_err)?
        }
    } else if parent.exists() {
        fs::canonicalize(parent)?
    } else {
        parent.to_path_buf()
    };
    if !root.contains(&start_dir) {
        return Err(format!(
            "Security violation: symlink parent escapes mount root: `{}`",
            start_dir.display()
        )
        .into());
    }

    let mut hops = 0usize;
    root.resolve_contained_path_with_virtual_links(&start_dir, raw_target, &mut hops, virtual_links)
        .map_err(map_policy_err)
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
            err.to_string().contains("e_phentsize"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_validate_contained_symlink_rejects_empty_backslash_and_drive_targets() {
        let dir = create_exclusive_mount_dir().expect("temp dir");
        let _guard = TempMountGuard(dir.clone());
        let root = fs::canonicalize(&dir).expect("canonical root");
        let link = root.join("sub/link");
        fs::create_dir_all(root.join("sub")).expect("create sub");

        for bad_target in ["", r"..\..\etc\passwd", r"C:\evil", "ok\0evil"] {
            let err = validate_contained_symlink(&root, &link, Path::new(bad_target))
                .expect_err(&format!("must reject dangerous target `{bad_target:?}`"));
            assert!(
                err.to_string().contains("Security violation"),
                "unexpected error for `{bad_target:?}`: {err}"
            );
        }
    }

    #[test]
    fn test_runtime_stub_prevalidates_chained_escape_before_unlink() {
        let dir = create_exclusive_mount_dir().expect("temp dir");
        let _guard = TempMountGuard(dir.clone());
        let root = fs::canonicalize(&dir).expect("canonical root");

        let sentinel = root.join("sentinel.txt");
        fs::write(&sentinel, b"must-not-be-unlinked").expect("write sentinel");

        // Reverse-order chained escape: `sentinel.txt` -> `hop/../../outside`, `hop` -> `sub`
        let pending = vec![
            (sentinel.clone(), PathBuf::from("hop/../../outside")),
            (root.join("hop"), PathBuf::from("sub")),
        ];
        let err = materialize_and_validate_symlinks(&root, &pending)
            .expect_err("chained escaping symlink must fail");
        assert!(
            err.to_string().contains("Security violation"),
            "unexpected error: {err}"
        );
        assert!(
            sentinel.exists(),
            "pre-existing sentinel file must not be deleted when pre-validation fails"
        );
    }

    #[test]
    fn test_materialize_symlinks_rejects_duplicate_entries() {
        let dir = create_exclusive_mount_dir().expect("temp dir");
        let _guard = TempMountGuard(dir.clone());
        let root = fs::canonicalize(&dir).expect("canonical root");
        fs::write(root.join("a.txt"), b"a").expect("write a");
        fs::write(root.join("b.txt"), b"b").expect("write b");

        let dup = root.join("link");
        let pending = vec![
            (dup.clone(), PathBuf::from("a.txt")),
            (dup.clone(), PathBuf::from("b.txt")),
        ];
        let err = materialize_and_validate_symlinks(&root, &pending)
            .expect_err("duplicate symlink entries must be rejected");
        assert!(
            err.to_string().contains("Duplicate symlink"),
            "unexpected error: {err}"
        );
    }
}
