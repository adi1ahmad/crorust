use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion};
use crorust_common::identity_keypair::{IdentityKeypair, DEFAULT_DEBUG_PEM as BENCH_DEBUG_PEM};
use crorust_windows::package::msix_packager::{
    assemble_windows_package_with_options, WindowsPackageOptions, WindowsPackageSpec,
    WindowsPayloadEntry,
};
use crorust_windows::package::{PackageIdentityDescriptor, WindowsPackageManifestDocument};
use std::io::Write;
use tempfile::TempDir;

fn make_manifest(name: &str) -> WindowsPackageManifestDocument {
    WindowsPackageManifestDocument {
        identity: PackageIdentityDescriptor {
            name: Some(name.into()),
            publisher: None,
            version: Some("1.0.0.0".into()),
            processor_architecture: Some("x64".into()),
        },
        ..Default::default()
    }
}

fn bench_msix_small_rolling(c: &mut Criterion) {
    let dir = TempDir::new().expect("tempdir");
    let signer = IdentityKeypair::new(BENCH_DEBUG_PEM).expect("debug signer");
    let manifest = make_manifest("Bench.SmallRolling");
    let payload = vec![
        WindowsPayloadEntry {
            relative_path: "app.exe".to_string(),
            data: vec![0x5Au8; 512 * 1024],
        },
        WindowsPayloadEntry {
            relative_path: "Assets/data.bin".to_string(),
            data: vec![0xA5u8; 256 * 1024],
        },
    ];
    let out_path = dir.path().join("small_rolling.msix");

    c.bench_function("msix_assemble_small_rolling_axpc", |b| {
        b.iter(|| {
            let spec = WindowsPackageSpec {
                manifest: &manifest,
                payload_files: &payload,
                resource_index: None,
                signing_identity: &signer,
                output_path: &out_path,
            };
            let desc = assemble_windows_package_with_options(
                &spec,
                &WindowsPackageOptions::default(),
                None,
            )
            .expect("assemble small msix");
            criterion::black_box(desc);
        });
    });
}

fn bench_msix_streamed_spill_fallback(c: &mut Criterion) {
    let dir = TempDir::new().expect("tempdir");
    let signer = IdentityKeypair::new(BENCH_DEBUG_PEM).expect("debug signer");
    let manifest = make_manifest("Bench.StreamedSpill");
    let large_src = dir.path().join("large_asset.bin");
    {
        let mut f = std::fs::File::create(&large_src).expect("create large fixture");
        // 5 MiB of pseudo-random/incompressible-ish bytes so compressed payload > 4 MiB
        // and triggers the spilled disk-backed AXPC fallback.
        let mut block = vec![0u8; 64 * 1024];
        let mut state: u32 = 0x1234_5678;
        for _ in 0..80 {
            for b in &mut block {
                state = state.wrapping_mul(1664525).wrapping_add(1013904223);
                *b = (state >> 24) as u8;
            }
            f.write_all(&block).expect("write fixture");
        }
    }
    let out_path = dir.path().join("streamed_spill.msix");
    let streaming = [(large_src.as_path(), "Assets/large_asset.bin".to_string())];

    c.bench_with_input(
        BenchmarkId::new("msix_assemble_streamed_spill", "5MiB"),
        &streaming,
        |b, streaming_files| {
            b.iter(|| {
                let spec = WindowsPackageSpec {
                    manifest: &manifest,
                    payload_files: &[],
                    resource_index: None,
                    signing_identity: &signer,
                    output_path: &out_path,
                };
                let opts = WindowsPackageOptions {
                    streaming_files,
                    ..Default::default()
                };
                let desc =
                    assemble_windows_package_with_options(&spec, &opts, None).expect("assemble");
                criterion::black_box(desc);
            });
        },
    );
}

criterion_group!(
    benches,
    bench_msix_small_rolling,
    bench_msix_streamed_spill_fallback
);
criterion_main!(benches);
