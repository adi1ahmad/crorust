use backhand::{FilesystemReader, InnerNode};
use criterion::{criterion_group, criterion_main, Criterion};
use crorust_linux::{
    AppImageContainerBuilder, AppImageOptions, SquashfsBackend, SquashfsCompression, RUNTIME_X86_64,
};
use std::fs::File;
use std::hint::black_box;
use std::io::{BufReader, BufWriter};
use std::path::Path;
use std::str::FromStr;

fn build_fixture_appimage(dir: &Path) -> std::path::PathBuf {
    let app = AppImageContainerBuilder::new(dir, "BenchApp".to_string(), "x86_64".to_string())
        .expect("builder");
    app.configure_apprun_entrypoint().expect("apprun");
    app.generate_desktop_file().expect("desktop");

    let icon = dir.join("icon.png");
    std::fs::write(&icon, vec![0x89u8; 4096]).expect("write icon");
    app.install_icon(&icon).expect("install icon");

    let bin = dir.join("bench_bin");
    std::fs::write(&bin, vec![0x7fu8; 256 * 1024]).expect("write bin");
    app.install_file(&bin, Path::new("BenchApp"))
        .expect("install bin");

    for i in 0..24 {
        let asset = dir.join(format!("asset_{i}.dat"));
        std::fs::write(&asset, vec![(i as u8).wrapping_mul(31); 8192]).expect("write asset");
        app.install_file(&asset, Path::new(&format!("usr/share/bench/asset_{i}.dat")))
            .expect("install asset");
    }

    let out = dir.join("BenchApp.AppImage");
    let options = AppImageOptions {
        backend: SquashfsBackend::from_str("pure-rust").expect("backend"),
        compression: SquashfsCompression::from_str("gzip").expect("compression"),
        ..Default::default()
    };
    app.build_with_options(&out, None, &options)
        .expect("build appimage");
    out
}

fn bench_squashfs_extraction(c: &mut Criterion) {
    let fixture_dir = tempfile::tempdir().expect("tempdir");
    let appimage_path = build_fixture_appimage(fixture_dir.path());
    let offset = RUNTIME_X86_64.len() as u64;

    c.bench_function("squashfs_buffered_extract", |b| {
        b.iter(|| {
            let out_dir = tempfile::tempdir().expect("extract tempdir");
            let file = File::open(&appimage_path).expect("open appimage");
            let reader = BufReader::with_capacity(128 * 1024, file);
            let sqfs = FilesystemReader::from_reader_with_offset(reader, offset).expect("sqfs");

            let mut total_bytes = 0u64;
            for node in sqfs.files() {
                if let InnerNode::File(ref file_node) = node.inner {
                    let rel = node.fullpath.strip_prefix("/").unwrap_or(&node.fullpath);
                    let dest = out_dir.path().join(rel);
                    if let Some(parent) = dest.parent() {
                        std::fs::create_dir_all(parent).expect("create_dir_all");
                    }
                    let out_file = File::create(&dest).expect("create");
                    let mut writer = BufWriter::with_capacity(64 * 1024, out_file);
                    let mut r = sqfs.file(file_node).reader();
                    total_bytes += std::io::copy(&mut r, &mut writer).expect("copy");
                    let _ = writer.into_inner().expect("flush");
                }
            }
            black_box(total_bytes);
        });
    });
}

criterion_group!(benches, bench_squashfs_extraction);
criterion_main!(benches);
