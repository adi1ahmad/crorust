use criterion::{criterion_group, criterion_main, Criterion};
use crorust::android::mvn::AndroidMvnResolver;
use crorust::packaging::web::precompress_distribution_directory;
use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;

fn write_synthetic_jar(path: &std::path::Path, classes: &[(&str, &[u8])]) {
    let file = std::fs::File::create(path).unwrap();
    let mut writer = zip::ZipWriter::new(file);
    let opts = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    for (name, bytes) in classes {
        writer.start_file(*name, opts).unwrap();
        writer.write_all(bytes).unwrap();
    }
    writer.finish().unwrap();
}

fn bench_maven_jar_dedup(c: &mut Criterion) {
    let dir = tempfile::tempdir().unwrap();
    let mut jars: Vec<PathBuf> = Vec::new();
    for i in 0..10 {
        let jar_path = dir.path().join(format!("dep_{i}.jar"));
        let unique = format!("com/example/Unique{i}.class");
        let shared = "com/example/Shared.class";
        let payload = vec![(i as u8).wrapping_add(1); 1024];
        write_synthetic_jar(
            &jar_path,
            &[(shared, b"shared-bytecode"), (&unique, &payload)],
        );
        jars.push(jar_path);
    }

    c.bench_function("maven_jar_dedup_10_jars", |b| {
        b.iter(|| {
            let out_dir = tempfile::tempdir().unwrap();
            let mut seen = HashMap::new();
            for jar in &jars {
                let _ = AndroidMvnResolver::filter_and_register_jar(jar, out_dir.path(), &mut seen)
                    .unwrap();
            }
        });
    });
}

fn bench_web_precompression(c: &mut Criterion) {
    let dir = tempfile::tempdir().unwrap();
    let dist = dir.path().join("dist");
    std::fs::create_dir_all(&dist).unwrap();
    let wasm_payload = vec![0x42u8; 64 * 1024];
    std::fs::write(dist.join("app.wasm"), &wasm_payload).unwrap();
    std::fs::write(
        dist.join("index.html"),
        b"<!doctype html><html><body>crorust</body></html>",
    )
    .unwrap();
    std::fs::write(dist.join("app.js"), "console.log('crorust');\n".repeat(200)).unwrap();

    c.bench_function("web_precompress_incremental_warm", |b| {
        precompress_distribution_directory(&dist).unwrap();
        b.iter(|| {
            precompress_distribution_directory(&dist).unwrap();
        });
    });
}

criterion_group!(benches, bench_maven_jar_dedup, bench_web_precompression);
criterion_main!(benches);
