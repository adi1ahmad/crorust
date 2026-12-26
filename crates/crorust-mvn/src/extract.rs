use anyhow::{Context, Result};
use rayon::prelude::*;
use std::path::{Path, PathBuf};

pub struct ParallelAarUnpacker;

impl ParallelAarUnpacker {
    pub fn unpack_all_parallel(aar_archive_paths: &[(PathBuf, PathBuf)]) -> Result<()> {
        aar_archive_paths
            .par_iter()
            .try_for_each(|(source_aar, dest_dir)| {
                Self::unpack_single_aar(source_aar, dest_dir).with_context(|| {
                    format!("Failed parallel extraction of `{}`", source_aar.display())
                })
            })
    }

    pub fn unpack_single_aar(source_aar: &Path, dest_dir: &Path) -> Result<()> {
        crorust_common::boundary_archive::unpack_archive_stream_with_limits(
            source_aar,
            dest_dir,
            0,
            crorust_common::boundary_archive::ArchiveExtractionLimits::AAR_DEPENDENCY,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::io::Write;
    use tempfile::tempdir;

    #[test]
    fn test_parallel_aar_unpacking() -> Result<()> {
        let tmp = tempdir()?;
        let mut test_aars = Vec::new();

        for i in 0..3 {
            let aar_path = tmp.path().join(format!("test_{i}.aar"));
            let out_dir = tmp.path().join(format!("unpacked_{i}"));

            let file = File::create(&aar_path)?;
            let mut zip = zip::ZipWriter::new(file);
            let options = zip::write::SimpleFileOptions::default();
            zip.start_file("classes.jar", options)?;
            zip.write_all(b"fake jar bytecode")?;
            zip.start_file("res/values/strings.xml", options)?;
            zip.write_all(b"<resources/>")?;
            zip.finish()?;

            test_aars.push((aar_path, out_dir));
        }

        ParallelAarUnpacker::unpack_all_parallel(&test_aars)?;

        for (_, out_dir) in &test_aars {
            assert!(out_dir.join("classes.jar").exists());
            assert!(out_dir.join("res/values/strings.xml").exists());
            let jar_bytes = std::fs::read(out_dir.join("classes.jar"))?;
            assert_eq!(jar_bytes, b"fake jar bytecode");
        }

        Ok(())
    }
}
