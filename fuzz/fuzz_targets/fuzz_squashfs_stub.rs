#![no_main]

use backhand::{FilesystemReader, InnerNode};
use crorust_path_policy::elf_squashfs::{
    locate_squashfs_v4_offset, read_elf64_section_trimmed, scan_elf64_appimage_layout,
};
use crorust_path_policy::{
    normalize_for_containment, normalize_zip_entry_path, sanitize_relative_path,
    validate_safe_relative_tar_path, ContainedRoot,
};
use libfuzzer_sys::fuzz_target;
use std::collections::HashMap;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};

fuzz_target!(|data: &[u8]| {
    let mut elf_cursor = Cursor::new(data);
    let file_len = data.len() as u64;
    if let Ok(layout) = scan_elf64_appimage_layout(&mut elf_cursor, file_len, false) {
        let _ = locate_squashfs_v4_offset(&mut elf_cursor, layout.image_end, file_len);
    }
    let _ = scan_elf64_appimage_layout(&mut Cursor::new(data), file_len, true);
    let _ = read_elf64_section_trimmed(&mut Cursor::new(data), file_len, ".sha256_sig");
    let _ = read_elf64_section_trimmed(&mut Cursor::new(data), file_len, ".sig_key");

    let cursor = Cursor::new(data);
    if let Ok(reader) = FilesystemReader::from_reader_with_offset(cursor, 0) {
        let virtual_root = PathBuf::from("/fuzz-appdir");
        let contained = ContainedRoot::from_canonical_path(virtual_root.clone());
        let mut symlinks: Vec<(PathBuf, PathBuf)> = Vec::new();
        let mut virtual_links: HashMap<PathBuf, PathBuf> = HashMap::new();
        let mut count = 0usize;

        for node in reader.files() {
            count += 1;
            if count > 512 {
                break;
            }
            if let Ok(rel) = sanitize_relative_path(&node.fullpath) {
                match &node.inner {
                    InnerNode::File(sqfs_file) => {
                        let mut limited = reader.file(sqfs_file).reader().take(64 * 1024);
                        let _ = std::io::copy(&mut limited, &mut std::io::sink());
                    }
                    InnerNode::Symlink(link) => {
                        let full = virtual_root.join(&rel);
                        let key = normalize_for_containment(&full).into_owned();
                        virtual_links.insert(key, link.link.clone());
                        symlinks.push((full, link.link.clone()));
                    }
                    _ => {}
                }
            }
        }

        for (link_path, target) in &symlinks {
            let start_dir = link_path.parent().unwrap_or(&virtual_root);
            let mut hops = 0usize;
            let _ = contained.resolve_contained_path_with_virtual_links(
                start_dir,
                target,
                &mut hops,
                &virtual_links,
            );
        }
    }

    #[cfg(unix)]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let raw_path = Path::new(OsStr::from_bytes(data));
        let _ = validate_safe_relative_tar_path(raw_path);
        let _ = sanitize_relative_path(raw_path);
        let _ = normalize_zip_entry_path(raw_path);
    }

    if let Ok(s) = std::str::from_utf8(data) {
        let p = Path::new(s);
        let _ = validate_safe_relative_tar_path(p);
        let _ = sanitize_relative_path(p);
        let _ = normalize_zip_entry_path(p);
    }
});
