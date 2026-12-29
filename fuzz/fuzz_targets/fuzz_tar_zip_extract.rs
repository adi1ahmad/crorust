#![no_main]

use crorust_common::archive_directory::locate_central_directory_anchor;
use crorust_common::boundary_archive::ArchiveExtractionLimits;
use crorust_common::raster_transform::decode_image_bounded;
use crorust_common::tar_archive::for_each_safe_tar_entry;
use crorust_path_policy::{
    normalize_zip_entry_path, sanitize_relative_path, validate_safe_relative_tar_path,
};
use libfuzzer_sys::fuzz_target;
use std::io::Cursor;
use std::path::Path;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let p = Path::new(s);
        let _ = sanitize_relative_path(p);
        let _ = normalize_zip_entry_path(p);
        let _ = validate_safe_relative_tar_path(p);
    }

    let _ = locate_central_directory_anchor(&mut Cursor::new(data));
    let _ = decode_image_bounded(data, 1024, 1024);

    let limits = ArchiveExtractionLimits {
        max_entry_bytes: 256 * 1024,
        max_total_bytes: 512 * 1024,
        max_entries: 64,
    };
    let _ = for_each_safe_tar_entry(Cursor::new(data), limits, |_rel, _bytes, _mode| Ok(()));
});
