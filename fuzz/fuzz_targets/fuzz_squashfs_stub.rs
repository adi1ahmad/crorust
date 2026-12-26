#![no_main]

use backhand::FilesystemReader;
use crorust_path_policy::elf_squashfs::{
    locate_squashfs_v4_offset, read_elf64_section_trimmed, scan_elf64_appimage_layout,
};
use crorust_path_policy::{
    normalize_zip_entry_path, sanitize_relative_path, validate_safe_relative_tar_path,
};
use libfuzzer_sys::fuzz_target;
use std::io::Cursor;
use std::path::Path;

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
        for node in reader.files() {
            let _ = node.fullpath.as_os_str();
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
