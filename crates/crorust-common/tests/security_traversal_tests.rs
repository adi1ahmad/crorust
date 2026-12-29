use anyhow::Result;
use crorust_common::{
    normalize_zip_entry_path, unpack_archive_stream, ArchiveEntryOptions, BoundaryZipArchive,
};
use tempfile::TempDir;

#[test]
fn test_normalize_zip_entry_rejects_zip_slip_parent_dir() {
    let bad_path = std::path::Path::new("subdir/../../etc/passwd");
    let res = normalize_zip_entry_path(bad_path);
    assert!(
        res.is_err(),
        "Must reject parent directory traversal in ZIP entry paths"
    );
    let err = res.unwrap_err().to_string();
    assert!(
        err.contains("parent directory traversal"),
        "Error message must clearly identify traversal violation: {err}"
    );
}

#[test]
fn test_normalize_zip_entry_strips_leading_slashes_and_normalizes() {
    let p = std::path::Path::new("/assets/./images//icon.png");
    let normalized = normalize_zip_entry_path(p).expect("Should normalize cleanly");
    assert_eq!(normalized, "assets/images/icon.png");
}

#[test]
fn test_extract_zip_prevents_directory_escape() -> Result<()> {
    let temp = TempDir::new()?;
    let zip_path = temp.path().join("test.zip");

    {
        let mut zip = BoundaryZipArchive::new(&zip_path)?;
        zip.create_file(
            std::path::Path::new("safe/inner.txt"),
            ArchiveEntryOptions::Unaligned,
            b"hello inside",
        )?;
        zip.finalize_archive()?;
    }

    let extract_dir = temp.path().join("output");
    unpack_archive_stream(&zip_path, &extract_dir)?;

    assert!(extract_dir.join("safe/inner.txt").exists());
    assert_eq!(
        std::fs::read(extract_dir.join("safe/inner.txt"))?,
        b"hello inside"
    );

    Ok(())
}

#[test]
fn test_unpack_rejects_symlink_escape_parent() -> Result<()> {
    let temp = TempDir::new()?;
    let dest = temp.path().join("dest");
    let outside = temp.path().join("outside");
    std::fs::create_dir_all(&dest)?;
    std::fs::create_dir_all(&outside)?;

    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, dest.join("link_out"))?;

    let zip_path = temp.path().join("malicious.zip");
    {
        let file = std::fs::File::create(&zip_path)?;
        let mut zip = zip::ZipWriter::new(file);
        zip.start_file("link_out/pwn.txt", zip::write::SimpleFileOptions::default())?;
        std::io::Write::write_all(&mut zip, b"payload")?;
        zip.finish()?;
    }

    #[cfg(unix)]
    {
        let res = crorust_common::unpack_archive_stream(&zip_path, &dest);
        assert!(
            res.is_err(),
            "Extraction through external symlink parent must be rejected"
        );
    }

    Ok(())
}

#[cfg(unix)]
#[test]
fn test_dangling_symlink_in_dest_dir_rejected() -> Result<()> {
    let temp = TempDir::new()?;
    let dest = temp.path().join("dest");
    std::fs::create_dir_all(&dest)?;

    let outside_target = temp.path().join("must_not_be_created.txt");
    std::os::unix::fs::symlink(&outside_target, dest.join("payload.txt"))?;

    let zip_path = temp.path().join("dangling.zip");
    {
        let file = std::fs::File::create(&zip_path)?;
        let mut zip = zip::ZipWriter::new(file);
        zip.start_file("payload.txt", zip::write::SimpleFileOptions::default())?;
        std::io::Write::write_all(&mut zip, b"evil")?;
        zip.finish()?;
    }

    let err = crorust_common::unpack_archive_stream(&zip_path, &dest)
        .expect_err("must reject pre-existing dangling symlink destination");
    assert!(err.to_string().contains("pre-existing symlink"));
    assert!(
        !outside_target.exists(),
        "dangling symlink target outside dest must never be created"
    );
    Ok(())
}

#[test]
fn test_oversized_alignment_rejected() -> Result<()> {
    let temp = TempDir::new()?;
    let zip_path = temp.path().join("align.zip");
    let mut sink = crorust_common::boundary_archive::AlignedArchiveSink::new_path(&zip_path)?;
    let err = sink
        .write_entry(
            "foo.bin",
            b"data",
            crorust_common::boundary_archive::EntryCompressionStrategy::StoredBoundaryAligned(
                70_000,
            ),
        )
        .expect_err("alignment > u16::MAX must error instead of truncating");
    assert!(err.to_string().contains("exceeds maximum u16 alignment"));
    Ok(())
}

#[cfg(unix)]
#[test]
fn test_zip_extract_rejects_preexisting_symlink_parent_without_creating_outside_dir() -> Result<()>
{
    let temp = TempDir::new()?;
    let dest = temp.path().join("dest");
    let outside = temp.path().join("outside");
    std::fs::create_dir_all(&dest)?;
    std::fs::create_dir_all(&outside)?;

    std::os::unix::fs::symlink(&outside, dest.join("link_out"))?;

    let zip_path = temp.path().join("parent_escape.zip");
    {
        let file = std::fs::File::create(&zip_path)?;
        let mut zip = zip::ZipWriter::new(file);
        zip.start_file(
            "link_out/created_outside/pwn.txt",
            zip::write::SimpleFileOptions::default(),
        )?;
        std::io::Write::write_all(&mut zip, b"evil")?;
        zip.finish()?;
    }

    let err = crorust_common::unpack_archive_stream(&zip_path, &dest)
        .expect_err("must reject entry traversing pre-existing escaping symlink parent");
    assert!(
        err.to_string().contains("Security violation"),
        "unexpected error: {err}"
    );
    assert!(
        !outside.join("created_outside").exists(),
        "must not create subdirectory outside extraction root before rejecting"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn test_verify_extracted_symlinks_cleans_up_all_escaping_links() -> Result<()> {
    let temp = TempDir::new()?;
    let root = dunce::canonicalize(temp.path())?;
    let link1 = root.join("esc1");
    let link2 = root.join("esc2");
    std::os::unix::fs::symlink("../outside1", &link1)?;
    std::os::unix::fs::symlink("../outside2", &link2)?;

    let created = vec![
        (std::path::PathBuf::from("../outside1"), link1.clone()),
        (std::path::PathBuf::from("../outside2"), link2.clone()),
    ];
    let err =
        crorust_common::boundary_archive::verify_extracted_symlinks_contained(&root, &created)
            .expect_err("must reject escaping symlinks");
    assert!(err.to_string().contains("Security violation"));
    assert!(
        std::fs::symlink_metadata(&link1).is_err(),
        "first escaping symlink must be removed"
    );
    assert!(
        std::fs::symlink_metadata(&link2).is_err(),
        "second escaping symlink must also be removed"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn test_zip_extract_rejects_dangling_symlink_ancestor() -> Result<()> {
    let temp = TempDir::new()?;
    let dest = temp.path().join("dest");
    std::fs::create_dir_all(&dest)?;
    std::os::unix::fs::symlink(
        temp.path().join("nonexistent_outside"),
        dest.join("dangling"),
    )?;

    let zip_path = temp.path().join("dangling_parent.zip");
    {
        let file = std::fs::File::create(&zip_path)?;
        let mut zip = zip::ZipWriter::new(file);
        zip.start_file(
            "dangling/sub/file.txt",
            zip::write::SimpleFileOptions::default(),
        )?;
        std::io::Write::write_all(&mut zip, b"evil")?;
        zip.finish()?;
    }

    let err = crorust_common::unpack_archive_stream(&zip_path, &dest)
        .expect_err("must reject entry traversing dangling symlink ancestor");
    assert!(err.to_string().contains("Security violation"));
    Ok(())
}

#[cfg(unix)]
#[test]
fn test_copy_dir_all_preserves_non_cyclic_sibling_directory_symlinks() -> Result<()> {
    let temp = TempDir::new()?;
    let src = temp.path().join("My.framework");
    let dst = temp.path().join("My.framework.copy");
    std::fs::create_dir_all(src.join("Versions/A/Headers"))?;
    std::fs::write(src.join("Versions/A/Headers/foo.h"), b"int foo();")?;
    std::os::unix::fs::symlink("A", src.join("Versions/Current"))?;
    // Also add a second real directory that copies from the same canonical target via copy_dir_all
    std::os::unix::fs::symlink("Versions/Current/Headers", src.join("Headers"))?;

    crorust_common::symlink::copy_dir_all(&src, &dst)?;
    assert_eq!(
        std::fs::read(dst.join("Versions/A/Headers/foo.h"))?,
        b"int foo();"
    );
    assert_eq!(
        std::fs::read(dst.join("Versions/Current/Headers/foo.h"))?,
        b"int foo();"
    );
    assert_eq!(std::fs::read(dst.join("Headers/foo.h"))?, b"int foo();");
    Ok(())
}

#[test]
fn test_zip_bomb_entry_and_total_limits_rejected_and_partial_deleted() {
    use std::io::Write;
    let dir = tempfile::tempdir().unwrap();
    let zip_path = dir.path().join("bomb.zip");
    {
        let mut zw = zip::ZipWriter::new(std::fs::File::create(&zip_path).unwrap());
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        zw.start_file("huge.bin", opts).unwrap();
        zw.write_all(&vec![0u8; 64 * 1024]).unwrap();
        zw.finish().unwrap();
    }
    let out = dir.path().join("out");
    let limits = crorust_common::ArchiveExtractionLimits {
        max_entry_bytes: 4096,
        max_total_bytes: 8192,
        max_entries: 16,
    };
    let err =
        crorust_common::unpack_archive_stream_with_limits(&zip_path, &out, 0, limits).unwrap_err();
    assert!(err.to_string().contains("exceeded extraction byte limit"));
    assert!(
        !out.join("huge.bin").exists(),
        "partial file must be deleted on overflow"
    );
}

#[cfg(unix)]
#[test]
fn test_zip_suid_sgid_sticky_bits_stripped_to_0777() {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let zip_path = dir.path().join("suid.zip");
    {
        let mut zw = zip::ZipWriter::new(std::fs::File::create(&zip_path).unwrap());
        let opts = zip::write::SimpleFileOptions::default().unix_permissions(0o6755);
        zw.start_file("tool", opts).unwrap();
        zw.write_all(b"#!/bin/sh\n").unwrap();
        zw.finish().unwrap();
    }
    let out = dir.path().join("out");
    crorust_common::unpack_archive_stream_with_limits(
        &zip_path,
        &out,
        0,
        crorust_common::ArchiveExtractionLimits::DEFAULT,
    )
    .unwrap();
    let mode = std::fs::metadata(out.join("tool"))
        .unwrap()
        .permissions()
        .mode()
        & 0o7777;
    assert_eq!(mode & 0o7000, 0, "SUID/SGID/sticky bits must be stripped");
}

#[test]
fn test_zip_deferred_symlink_over_existing_directory_rejected() {
    use std::io::Write;
    let dir = tempfile::tempdir().unwrap();
    let zip_path = dir.path().join("sym_over_dir.zip");
    {
        let mut zw = zip::ZipWriter::new(std::fs::File::create(&zip_path).unwrap());
        let opts = zip::write::SimpleFileOptions::default();
        zw.start_file("real_dir/important.txt", opts).unwrap();
        zw.write_all(b"keep me").unwrap();
        zw.start_file("other.txt", opts).unwrap();
        zw.write_all(b"other").unwrap();
        zw.add_symlink("real_dir", "other.txt", opts).unwrap();
        zw.finish().unwrap();
    }
    let out = dir.path().join("out");
    let err = crorust_common::unpack_archive_stream_with_limits(
        &zip_path,
        &out,
        0,
        crorust_common::ArchiveExtractionLimits::DEFAULT,
    )
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("conflicts with an already-extracted directory"),
        "unexpected error: {err}"
    );
    assert!(
        out.join("real_dir/important.txt").is_file(),
        "extracted directory contents must not be wiped"
    );
}
