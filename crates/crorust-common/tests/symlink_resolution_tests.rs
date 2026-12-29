use anyhow::Result;
use crorust_common::{
    copy_symlink_entry, unpack_archive_stream, ArchiveEntryOptions, BoundaryZipArchive,
};
use std::fs::{self, File};
use std::path::Path;
use zip::ZipArchive;

#[test]
#[cfg(unix)]
fn test_copy_dir_all_relative_symlinks_preservation() -> Result<()> {
    use crorust_common::copy_dir_all;
    use std::io::Write;

    let temp = tempfile::tempdir()?;
    let src = temp.path().join("src");
    let dst = temp.path().join("dst");

    let src_lib = src.join("lib");
    let src_sub = src_lib.join("sub");
    fs::create_dir_all(&src_sub)?;

    let real_file = src_lib.join("libfoo.so.1.0");
    let mut f = File::create(&real_file)?;
    f.write_all(b"ELF_BINARY_DATA_TEST_PAYLOAD")?;

    std::os::unix::fs::symlink(Path::new("libfoo.so.1.0"), src_lib.join("libfoo.so"))?;

    std::os::unix::fs::symlink(Path::new("../libfoo.so.1.0"), src_sub.join("libbar.so"))?;

    copy_dir_all(&src, &dst)?;

    let dst_real = dst.join("lib").join("libfoo.so.1.0");
    let dst_sibling_link = dst.join("lib").join("libfoo.so");
    let dst_nested_link = dst.join("lib").join("sub").join("libbar.so");

    assert!(dst_real.exists(), "Real file was not copied");
    assert!(
        dst_sibling_link.is_symlink(),
        "Sibling link is not a symlink"
    );
    assert!(dst_nested_link.is_symlink(), "Nested link is not a symlink");

    let target_sibling = fs::read_link(&dst_sibling_link)?;
    let target_nested = fs::read_link(&dst_nested_link)?;

    assert_eq!(target_sibling, Path::new("libfoo.so.1.0"));
    assert_eq!(target_nested, Path::new("../libfoo.so.1.0"));

    let sibling_content = fs::read(&dst_sibling_link)?;
    let nested_content = fs::read(&dst_nested_link)?;
    assert_eq!(sibling_content, b"ELF_BINARY_DATA_TEST_PAYLOAD");
    assert_eq!(nested_content, b"ELF_BINARY_DATA_TEST_PAYLOAD");

    Ok(())
}

#[test]
fn test_copy_symlink_entry_relative_link_creation() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let src = temp.path().join("src");
    let dst = temp.path().join("dst");
    fs::create_dir_all(&src)?;
    fs::create_dir_all(&dst)?;

    let target_file = src.join("original.txt");
    fs::write(&target_file, b"HELLO_SYMLINK")?;

    fs::copy(&target_file, dst.join("original.txt"))?;

    let raw_target = Path::new("original.txt");
    let resolved_src = src.join(raw_target);
    let dst_link = dst.join("copied_link.txt");

    copy_symlink_entry(raw_target, &resolved_src, &dst_link)?;

    #[cfg(unix)]
    {
        assert!(dst_link.is_symlink());
        assert_eq!(fs::read_link(&dst_link)?, raw_target);
    }
    let content = fs::read(&dst_link)?;
    assert_eq!(content, b"HELLO_SYMLINK");

    Ok(())
}

#[test]
fn test_zip_add_directory_follows_contained_symlinks_deterministically() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let src = temp.path().join("src_assets");
    fs::create_dir_all(&src)?;

    fs::write(src.join("z.txt"), b"ZZZ")?;
    fs::write(src.join("m.txt"), b"MMM")?;
    fs::write(src.join("a.txt"), b"AAA")?;

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(Path::new("a.txt"), src.join("sym_internal.txt"))?;
    }

    let zip_file = temp.path().join("out.zip");
    {
        let mut zip = BoundaryZipArchive::new(&zip_file)?;
        zip.add_directory(&src, Path::new("assets"), ArchiveEntryOptions::Unaligned)?;
        zip.finalize_archive()?;
    }

    let mut archive = ZipArchive::new(File::open(&zip_file)?)?;
    let mut names = Vec::new();
    for i in 0..archive.len() {
        names.push(archive.by_index(i)?.name()?.into_owned());
    }

    let mut sorted_names = names.clone();
    sorted_names.sort();
    assert_eq!(
        names, sorted_names,
        "ZIP entries must be deterministically sorted"
    );

    let extract_dir = temp.path().join("extracted");
    unpack_archive_stream(&zip_file, &extract_dir)?;
    assert_eq!(fs::read(extract_dir.join("assets").join("a.txt"))?, b"AAA");
    #[cfg(unix)]
    {
        assert_eq!(
            fs::read(extract_dir.join("assets").join("sym_internal.txt"))?,
            b"AAA"
        );

        // Escaping symlinks pointing outside `src_assets` must be rejected (H3).
        let external_target = temp.path().join("external.txt");
        fs::write(&external_target, b"EXTERNAL_TARGET")?;
        std::os::unix::fs::symlink(&external_target, src.join("sym_ext.txt"))?;
        let zip_escape = temp.path().join("escape.zip");
        let mut zip = BoundaryZipArchive::new(&zip_escape)?;
        let err = zip
            .add_directory(&src, Path::new("assets"), ArchiveEntryOptions::Unaligned)
            .expect_err("escaping symlink must be rejected");
        assert!(
            err.to_string().contains("escapes source directory"),
            "unexpected error: {err:#}"
        );
    }

    Ok(())
}

#[test]
fn test_copy_dir_all_cycle_termination() -> Result<()> {
    // Create self-referential directory symlink on Unix
    #[cfg(unix)]
    {
        let tmp = tempfile::tempdir()?;
        let src = tmp.path().join("source");
        let dst = tmp.path().join("dest");
        std::fs::create_dir_all(&src)?;
        std::os::unix::fs::symlink(&src, src.join("self_loop"))?;
        let res = crorust_common::copy_dir_all(&src, &dst);
        assert!(
            res.is_ok(),
            "Directory walk with self-referential loop must not hang or crash"
        );
    }

    Ok(())
}

#[cfg(unix)]
#[test]
fn test_diamond_dag_copy_fallback_hits_budget_limit() -> Result<()> {
    use crorust_common::boundary_archive::{
        copy_dir_all_with_budget, ArchiveExtractionLimits, ExtractionLimitTracker,
    };

    let tmp = tempfile::tempdir()?;
    let root = dunce::canonicalize(tmp.path())?;
    let src = root.join("src");
    let dst = root.join("dst");
    let leaf_dir = src.join("d10");
    std::fs::create_dir_all(&leaf_dir)?;
    std::fs::write(leaf_dir.join("blob.bin"), vec![0x42u8; 4096])?;

    // Build a depth-10 diamond DAG: each level has two symlinks pointing to the next level (2^10 = 1024x).
    for level in (1..10).rev() {
        let dir = src.join(format!("d{level}"));
        std::fs::create_dir_all(&dir)?;
        let next = format!("../d{}", level + 1);
        std::os::unix::fs::symlink(&next, dir.join("a"))?;
        std::os::unix::fs::symlink(&next, dir.join("b"))?;
    }

    let limits = ArchiveExtractionLimits {
        max_entries: 500,
        max_entry_bytes: 1024 * 1024,
        max_total_bytes: 256 * 1024,
    };
    let mut tracker = ExtractionLimitTracker::new(limits);
    let err = copy_dir_all_with_budget(&root, &src.join("d1"), &dst, &mut tracker, "test-dag")
        .expect_err("diamond DAG copy fallback must hit extraction budget");
    assert!(
        err.chain().any(|c| c
            .downcast_ref::<crorust_common::ArchiveSecurityError>()
            .is_some()),
        "expected ArchiveSecurityError, got: {err:#}"
    );
    Ok(())
}

#[test]
fn test_zip64_eocd_roundtrip_and_duplicate_symlink_rejected() -> Result<()> {
    use crorust_common::boundary_archive::{AlignedArchiveSink, EntryCompressionStrategy};
    let mut sink = AlignedArchiveSink::in_memory().with_zip64(true);
    sink.write_entry(
        "hello.txt",
        b"zip64-payload",
        EntryCompressionStrategy::CompressedDeflate,
    )?;
    let bytes = sink.finalize_archive_bytes()?;
    let mut archive = ZipArchive::new(std::io::Cursor::new(&bytes))?;
    assert_eq!(archive.len(), 1);
    let mut out = Vec::new();
    std::io::Read::read_to_end(&mut archive.by_name("hello.txt")?, &mut out)?;
    assert_eq!(out, b"zip64-payload");

    // Verify duplicate symlink entries in a ZIP are rejected by unpack_archive_stream.
    #[cfg(unix)]
    {
        let tmp = tempfile::tempdir()?;
        let dup_zip = tmp.path().join("dup.zip");
        let f = File::create(&dup_zip)?;
        let mut zw = zip::ZipWriter::new(f);
        zw.start_file("target.txt", zip::write::SimpleFileOptions::default())?;
        std::io::Write::write_all(&mut zw, b"ok")?;
        zw.add_symlink(
            "link",
            "target.txt",
            zip::write::SimpleFileOptions::default(),
        )?;
        zw.add_symlink(
            "./link",
            "target.txt",
            zip::write::SimpleFileOptions::default(),
        )?;
        zw.finish()?;
        let out_dir = tmp.path().join("out");
        let err = unpack_archive_stream(&dup_zip, &out_dir)
            .expect_err("duplicate symlink entry must be rejected");
        assert!(
            err.to_string().to_ascii_lowercase().contains("duplicate"),
            "unexpected error: {err:#}"
        );
    }
    Ok(())
}
