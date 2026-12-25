use crorust_common::boundary_archive::{
    ensure_no_symlink_ancestors, validate_contained_symlink_target, ArchiveExtractionLimits,
};
use crorust_common::tar_archive::{
    for_each_safe_tar_entry, unpack_tar_archive_with_limits, ExtractionPolicy,
};
use crorust_common::{with_file_lock, ArchiveSecurityError};
use std::io::Cursor;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

fn is_archive_security_error(err: &anyhow::Error) -> bool {
    err.chain()
        .any(|c| c.downcast_ref::<ArchiveSecurityError>().is_some())
}

fn build_tar_with_raw_header(entry_path: &str, data: &[u8], mode: u32) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut out);
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(mode);
        header.set_cksum();
        // Write raw bytes directly to the header path field so traversal paths like `../evil.txt`
        // bypass `tar::Builder::append_data`'s client-side path check.
        let path_bytes = entry_path.as_bytes();
        let raw = header.as_gnu_mut().unwrap();
        raw.name[..path_bytes.len()].copy_from_slice(path_bytes);
        raw.name[path_bytes.len()] = 0;
        header.set_cksum();
        builder.append(&header, data).unwrap();
        builder.finish().unwrap();
    }
    out
}

fn build_tar_with_link(link_name: &str, target: &str, entry_type: tar::EntryType) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut out);
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(entry_type);
        header.set_size(0);
        header.set_mode(0o777);
        builder.append_link(&mut header, link_name, target).unwrap();
        builder.finish().unwrap();
    }
    out
}

#[test]
fn test_with_file_lock_serializes_relative_and_absolute_paths() {
    let tmp = tempfile::tempdir().unwrap();
    let abs_dir = dunce::canonicalize(tmp.path()).unwrap();
    // Construct an equivalent path with redundant `.` / `sub/..` segments to prove
    // `with_file_lock` canonicalizes before keying its in-process mutex map.
    let sub = abs_dir.join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    let non_canonical_dir = sub.join("..");

    let active_holders = Arc::new(AtomicUsize::new(0));
    let max_concurrent = Arc::new(AtomicUsize::new(0));
    let completed = Arc::new(AtomicUsize::new(0));

    let mut handles = Vec::new();
    for i in 0..4 {
        let dir = if i % 2 == 0 {
            abs_dir.clone()
        } else {
            non_canonical_dir.clone()
        };
        let active = Arc::clone(&active_holders);
        let max_c = Arc::clone(&max_concurrent);
        let done = Arc::clone(&completed);
        handles.push(std::thread::spawn(move || {
            for _ in 0..5 {
                with_file_lock(&dir, "shared:tool/lock", || {
                    let prev = active.fetch_add(1, Ordering::SeqCst);
                    let cur = prev + 1;
                    max_c.fetch_max(cur, Ordering::SeqCst);
                    std::thread::sleep(std::time::Duration::from_millis(5));
                    active.fetch_sub(1, Ordering::SeqCst);
                    done.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                })
                .unwrap();
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }

    assert_eq!(completed.load(Ordering::SeqCst), 20);
    assert_eq!(
        max_concurrent.load(Ordering::SeqCst),
        1,
        "with_file_lock must strictly serialize threads even with non-canonical lock_dir paths"
    );
    let has_lock_file = std::fs::read_dir(&abs_dir)
        .unwrap()
        .filter_map(Result::ok)
        .any(|e| e.path().extension().and_then(|s| s.to_str()) == Some("lock"));
    assert!(
        has_lock_file,
        "lock sidecar file must not be unlinked on drop"
    );
}

#[test]
fn test_for_each_safe_tar_entry_rejects_traversal_symlinks_and_bombs() {
    // 1. Traversal (`../escape.txt`)
    let traversal_tar = build_tar_with_raw_header("../escape.txt", b"pwned", 0o644);
    let err = for_each_safe_tar_entry(
        Cursor::new(&traversal_tar),
        ArchiveExtractionLimits::TEMPLATE_ARCHIVE,
        |_, _, _| Ok(()),
    )
    .expect_err("traversal entry must be rejected");
    assert!(
        is_archive_security_error(&err),
        "expected ArchiveSecurityError, got: {err:#}"
    );

    // 2. Symlink entry
    let symlink_tar = build_tar_with_link("bad_link", "/etc/passwd", tar::EntryType::Symlink);
    let err = for_each_safe_tar_entry(
        Cursor::new(&symlink_tar),
        ArchiveExtractionLimits::TEMPLATE_ARCHIVE,
        |_, _, _| Ok(()),
    )
    .expect_err("symlink entry must be rejected");
    assert!(
        is_archive_security_error(&err),
        "expected ArchiveSecurityError, got: {err:#}"
    );

    // 3. Entry exceeding max_entry_bytes
    let tight_limits = ArchiveExtractionLimits {
        max_entry_bytes: 16,
        max_total_bytes: 32,
        max_entries: 10,
    };
    let bomb_tar = build_tar_with_raw_header("big.bin", &[0xAAu8; 64], 0o644);
    let err = for_each_safe_tar_entry(Cursor::new(&bomb_tar), tight_limits, |_, _, _| Ok(()))
        .expect_err("oversized entry must be rejected");
    assert!(
        is_archive_security_error(&err),
        "expected ArchiveSecurityError, got: {err:#}"
    );

    // 4. Mode 0 (Windows-created TAR) falls back to 0o644
    let zero_mode_tar = build_tar_with_raw_header("src/main.rs", b"fn main() {}", 0);
    let mut seen = Vec::new();
    for_each_safe_tar_entry(
        Cursor::new(&zero_mode_tar),
        ArchiveExtractionLimits::TEMPLATE_ARCHIVE,
        |rel, bytes, mode| {
            seen.push((rel.to_path_buf(), bytes, mode));
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].0, Path::new("src/main.rs"));
    assert_eq!(seen[0].1, b"fn main() {}");
    assert_eq!(seen[0].2, 0o644);
}

#[test]
fn test_unpack_tar_archive_strict_no_links_rejects_symlink_and_hardlink() {
    let dir = tempfile::tempdir().unwrap();

    for (label, etype) in [
        ("symlink", tar::EntryType::Symlink),
        ("hardlink", tar::EntryType::Link),
    ] {
        let tar_bytes = build_tar_with_link("link_entry", "target.txt", etype);
        let mut archive = tar::Archive::new(Cursor::new(&tar_bytes));
        let err = unpack_tar_archive_with_limits(
            &mut archive,
            &dir.path().join(label),
            0,
            ExtractionPolicy::strict_no_links(),
            ArchiveExtractionLimits::TEMPLATE_ARCHIVE,
        )
        .expect_err("strict_no_links must reject link entries");
        assert!(
            is_archive_security_error(&err),
            "{label}: expected ArchiveSecurityError, got: {err:#}"
        );
    }
}

#[test]
fn test_boundary_archive_security_errors_are_typed() {
    let dir = tempfile::tempdir().unwrap();
    let root = dunce::canonicalize(dir.path()).unwrap();

    let err = validate_contained_symlink_target(&root, &root.join("a"), Path::new("/etc/passwd"))
        .expect_err("absolute symlink target must be rejected");
    assert!(is_archive_security_error(&err));

    let err = ensure_no_symlink_ancestors(&root, Path::new("/unrelated/outside/root"))
        .expect_err("path outside staging root must be rejected");
    assert!(is_archive_security_error(&err));
}

#[cfg(unix)]
#[test]
fn test_ingest_directory_recursive_with_opts_rejects_escaping_symlink() {
    use crorust_common::boundary_archive::{AlignedArchiveSink, ArchiveEntryOptions};

    let tmp = tempfile::tempdir().unwrap();
    let outside_secret = tmp.path().join("outside_secret.txt");
    std::fs::write(&outside_secret, b"top-secret").unwrap();

    let source_dir = tmp.path().join("src_tree");
    std::fs::create_dir_all(&source_dir).unwrap();
    std::fs::write(source_dir.join("good.txt"), b"ok").unwrap();
    std::os::unix::fs::symlink(&outside_secret, source_dir.join("escape.txt")).unwrap();

    let mut sink = AlignedArchiveSink::new(Cursor::new(Vec::new()));
    let err = sink
        .ingest_directory_recursive_with_opts(
            "assets",
            &source_dir,
            ArchiveEntryOptions::Aligned(4),
        )
        .expect_err("escaping symlink must be rejected by ingest_directory_recursive_with_opts");
    assert!(
        is_archive_security_error(&err),
        "expected ArchiveSecurityError, got: {err:#}"
    );
}

fn build_tar_with_raw_hardlink(entry_path: &str, raw_target: &str) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut out);
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Link);
        header.set_size(0);
        header.set_mode(0o644);
        let raw = header.as_gnu_mut().unwrap();
        let name_b = entry_path.as_bytes();
        raw.name[..name_b.len()].copy_from_slice(name_b);
        raw.name[name_b.len()] = 0;
        let link_b = raw_target.as_bytes();
        raw.linkname[..link_b.len()].copy_from_slice(link_b);
        raw.linkname[link_b.len()] = 0;
        header.set_cksum();
        builder.append(&header, std::io::empty()).unwrap();
        builder.finish().unwrap();
    }
    out
}

#[test]
fn test_tar_strip_rejects_leading_parent_and_root_and_handles_dot_prefix() {
    use crorust_common::tar_archive::unpack_tar_reader_with_strip;

    let tmp = tempfile::tempdir().unwrap();

    // 1. `../evil.txt` with strip=1 must be rejected BEFORE stripping
    let parent_tar = build_tar_with_raw_header("../evil.txt", b"escape", 0o644);
    let err = unpack_tar_reader_with_strip(
        Cursor::new(&parent_tar),
        &tmp.path().join("out_parent"),
        1,
        ExtractionPolicy::default(),
    )
    .expect_err("../evil.txt with strip=1 must fail");
    assert!(is_archive_security_error(&err), "got: {err:#}");

    // 2. `/etc/passwd` with strip=1 must be rejected BEFORE stripping
    let abs_tar = build_tar_with_raw_header("/etc/passwd", b"escape", 0o644);
    let err = unpack_tar_reader_with_strip(
        Cursor::new(&abs_tar),
        &tmp.path().join("out_abs"),
        1,
        ExtractionPolicy::default(),
    )
    .expect_err("/etc/passwd with strip=1 must fail");
    assert!(is_archive_security_error(&err), "got: {err:#}");

    // 3. Hardlink target `../evil.txt` with strip=1 must be rejected BEFORE stripping
    let hl_tar = build_tar_with_raw_hardlink("root/link.txt", "../evil.txt");
    let err = unpack_tar_reader_with_strip(
        Cursor::new(&hl_tar),
        &tmp.path().join("out_hl"),
        1,
        ExtractionPolicy::default(),
    )
    .expect_err("hardlink ../evil.txt with strip=1 must fail");
    assert!(is_archive_security_error(&err), "got: {err:#}");

    // 4. `./root_dir/sub/hello.txt` with strip=1 must normalize `./` first and extract `sub/hello.txt`
    let dot_tar = build_tar_with_raw_header("./root_dir/sub/hello.txt", b"hello-tar", 0o644);
    let dot_out = tmp.path().join("out_dot");
    unpack_tar_reader_with_strip(
        Cursor::new(&dot_tar),
        &dot_out,
        1,
        ExtractionPolicy::default(),
    )
    .expect("./root_dir/sub/hello.txt with strip=1 must succeed");
    assert_eq!(
        std::fs::read(dot_out.join("sub/hello.txt")).unwrap(),
        b"hello-tar"
    );
}
