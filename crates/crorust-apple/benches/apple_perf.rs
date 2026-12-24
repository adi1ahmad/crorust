use criterion::{criterion_group, criterion_main, Criterion, Throughput};
use crorust_apple::codesign::{sign_macho_file, verify_macho_file, MachoSignOptions};

const MH_MAGIC_64: u32 = 0xFEED_FACF;
const CPU_TYPE_ARM64: u32 = 0x0100_000C;
const MH_EXECUTE: u32 = 2;
use crorust_apple::create_disk_image;

const LC_SEGMENT_64: u32 = 0x19;

fn build_synthetic_macho64(total_size: usize) -> Vec<u8> {
    let text_size = (total_size / 2) & !0x3FFF;
    let linkedit_off = text_size;
    let linkedit_size = total_size - linkedit_off;

    let mut buf = vec![0xA5u8; total_size];
    // Zero header page so load commands + padding are clean
    buf[..4096].fill(0);

    let sizeofcmds: u32 = 72 + 72; // __TEXT + __LINKEDIT
    buf[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
    buf[4..8].copy_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
    buf[8..12].copy_from_slice(&0u32.to_le_bytes());
    buf[12..16].copy_from_slice(&MH_EXECUTE.to_le_bytes());
    buf[16..20].copy_from_slice(&2u32.to_le_bytes());
    buf[20..24].copy_from_slice(&sizeofcmds.to_le_bytes());

    // __TEXT LC_SEGMENT_64 at offset 32
    let mut off = 32usize;
    buf[off..off + 4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
    buf[off + 4..off + 8].copy_from_slice(&72u32.to_le_bytes());
    buf[off + 8..off + 14].copy_from_slice(b"__TEXT");
    buf[off + 24..off + 32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
    buf[off + 32..off + 40].copy_from_slice(&(text_size as u64).to_le_bytes());
    buf[off + 40..off + 48].copy_from_slice(&0u64.to_le_bytes());
    buf[off + 48..off + 56].copy_from_slice(&(text_size as u64).to_le_bytes());

    // __LINKEDIT LC_SEGMENT_64 at offset 104
    off += 72;
    buf[off..off + 4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
    buf[off + 4..off + 8].copy_from_slice(&72u32.to_le_bytes());
    buf[off + 8..off + 18].copy_from_slice(b"__LINKEDIT");
    buf[off + 24..off + 32]
        .copy_from_slice(&(0x1_0000_0000u64 + linkedit_off as u64).to_le_bytes());
    buf[off + 32..off + 40].copy_from_slice(&(linkedit_size as u64).to_le_bytes());
    buf[off + 40..off + 48].copy_from_slice(&(linkedit_off as u64).to_le_bytes());
    buf[off + 48..off + 56].copy_from_slice(&(linkedit_size as u64).to_le_bytes());

    buf
}

fn bench_macho_stream_sign_and_verify(c: &mut Criterion) {
    let payload_size = 4 * 1024 * 1024;
    let raw_macho = build_synthetic_macho64(payload_size);
    let tmp = tempfile::tempdir().expect("tempdir");
    let macho_path = tmp.path().join("BenchApp");

    let opts = MachoSignOptions {
        identifier: "com.crorust.bench.macho",
        signer: None,
        hardened_runtime: false,
        info_plist_bytes: None,
        code_resources_bytes: None,
        entitlements: None,
    };

    let mut group = c.benchmark_group("apple_macho_stream");
    group.throughput(Throughput::Bytes(payload_size as u64));

    group.bench_function("sign_macho_file_4mib", |b| {
        b.iter(|| {
            std::fs::write(&macho_path, &raw_macho).expect("write macho");
            sign_macho_file(&macho_path, &opts, None).expect("sign macho");
        });
    });

    std::fs::write(&macho_path, &raw_macho).expect("write macho");
    sign_macho_file(&macho_path, &opts, None).expect("sign macho");

    group.bench_function("verify_macho_file_4mib", |b| {
        b.iter(|| {
            verify_macho_file(&macho_path).expect("verify macho");
        });
    });

    group.finish();
}

fn bench_udzo_dmg_parallel(c: &mut Criterion) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let app_dir = tmp.path().join("BenchApp.app");
    let res_dir = app_dir.join("Contents/Resources");
    std::fs::create_dir_all(&res_dir).expect("mkdir");
    // 4 MiB deterministic payload (mix of repeating patterns for zlib compression)
    let mut payload = vec![0u8; 4 * 1024 * 1024];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = ((i / 64) ^ (i % 31)) as u8;
    }
    std::fs::write(res_dir.join("assets.bin"), &payload).expect("write asset");
    let dmg_path = tmp.path().join("BenchApp.dmg");

    let mut group = c.benchmark_group("apple_udzo_dmg");
    group.throughput(Throughput::Bytes(payload.len() as u64));

    group.bench_function("create_disk_image_4mib", |b| {
        b.iter(|| {
            create_disk_image(&app_dir, &dmg_path, "BenchApp").expect("create dmg");
        });
    });

    group.finish();
}

criterion_group!(
    benches,
    bench_macho_stream_sign_and_verify,
    bench_udzo_dmg_parallel
);
criterion_main!(benches);
