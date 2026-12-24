#![no_main]

use backhand::FilesystemReader;
use crorust_path_policy::{
    normalize_zip_entry_path, sanitize_relative_path, validate_safe_relative_tar_path,
};
use libfuzzer_sys::fuzz_target;
use std::io::Cursor;
use std::path::Path;

fuzz_target!(|data: &[u8]| {
    let cursor = Cursor::new(data);
    if let Ok(reader) = FilesystemReader::from_reader_with_offset(cursor, 0) {
        for node in reader.files() {
            let _ = node.fullpath.as_os_str();
        }
    }

    if let Ok(s) = std::str::from_utf8(data) {
        let p = Path::new(s);
        let _ = validate_safe_relative_tar_path(p);
        let _ = sanitize_relative_path(p);
        let _ = normalize_zip_entry_path(p);
    }
});
