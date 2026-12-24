use crorust::android::mvn::AndroidMvnResolver;
use crorust_apple::codesign::macho::{sign_macho_file, MachoSignOptions};
use crorust_common::identity_keypair::IdentityKeypair;
use crorust_windows::{
    assemble_windows_package_with_options, PackageIdentityDescriptor,
    WindowsPackageManifestDocument, WindowsPackageOptions, WindowsPackageSpec,
};
use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::HashMap;
use std::io::{BufWriter, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

struct CountingAllocator;

static CURRENT: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
static ALLOC_LOCK: Mutex<()> = Mutex::new(());

#[global_allocator]
static GLOBAL: CountingAllocator = CountingAllocator;

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = System.alloc(layout);
        if !ptr.is_null() {
            let cur = CURRENT.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK.fetch_max(cur, Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout);
        CURRENT.fetch_sub(layout.size(), Ordering::Relaxed);
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new_ptr = System.realloc(ptr, layout, new_size);
        if !new_ptr.is_null() {
            if new_size >= layout.size() {
                let delta = new_size - layout.size();
                let cur = CURRENT.fetch_add(delta, Ordering::Relaxed) + delta;
                PEAK.fetch_max(cur, Ordering::Relaxed);
            } else {
                CURRENT.fetch_sub(layout.size() - new_size, Ordering::Relaxed);
            }
        }
        new_ptr
    }
}

fn reset_peak() {
    let cur = CURRENT.load(Ordering::SeqCst);
    PEAK.store(cur, Ordering::SeqCst);
}

fn peak_delta_bytes() -> usize {
    let cur = CURRENT.load(Ordering::SeqCst);
    let peak = PEAK.load(Ordering::SeqCst);
    peak.saturating_sub(cur)
}

fn peak_bytes() -> usize {
    PEAK.load(Ordering::SeqCst)
}

fn write_synthetic_thin_macho64(path: &std::path::Path, total_size: u64) -> anyhow::Result<()> {
    const MH_MAGIC_64: u32 = 0xfeedfacf;
    const CPU_TYPE_ARM64: u32 = 0x0100_000c;
    const MH_EXECUTE: u32 = 2;
    const LC_SEGMENT_64: u32 = 0x19;
    const HEADER_SIZE: u32 = 32;
    const SEG_SIZE: u32 = 72;
    let sizeofcmds: u32 = SEG_SIZE * 2;
    let text_size = total_size - 4096;

    let mut header = vec![0u8; 4096];
    header[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
    header[4..8].copy_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
    header[8..12].copy_from_slice(&0u32.to_le_bytes());
    header[12..16].copy_from_slice(&MH_EXECUTE.to_le_bytes());
    header[16..20].copy_from_slice(&2u32.to_le_bytes());
    header[20..24].copy_from_slice(&sizeofcmds.to_le_bytes());
    header[24..28].copy_from_slice(&0u32.to_le_bytes());
    header[28..32].copy_from_slice(&0u32.to_le_bytes());

    // __TEXT segment
    let off = HEADER_SIZE as usize;
    header[off..off + 4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
    header[off + 4..off + 8].copy_from_slice(&SEG_SIZE.to_le_bytes());
    header[off + 8..off + 14].copy_from_slice(b"__TEXT");
    header[off + 24..off + 32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
    header[off + 32..off + 40].copy_from_slice(&text_size.to_le_bytes());
    header[off + 40..off + 48].copy_from_slice(&0u64.to_le_bytes());
    header[off + 48..off + 56].copy_from_slice(&text_size.to_le_bytes());
    header[off + 56..off + 60].copy_from_slice(&5u32.to_le_bytes());
    header[off + 60..off + 64].copy_from_slice(&5u32.to_le_bytes());

    // __LINKEDIT segment
    let off2 = off + SEG_SIZE as usize;
    header[off2..off2 + 4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
    header[off2 + 4..off2 + 8].copy_from_slice(&SEG_SIZE.to_le_bytes());
    header[off2 + 8..off2 + 18].copy_from_slice(b"__LINKEDIT");
    header[off2 + 24..off2 + 32].copy_from_slice(&(0x1_0000_0000u64 + text_size).to_le_bytes());
    header[off2 + 32..off2 + 40].copy_from_slice(&4096u64.to_le_bytes());
    header[off2 + 40..off2 + 48].copy_from_slice(&text_size.to_le_bytes());
    header[off2 + 48..off2 + 56].copy_from_slice(&4096u64.to_le_bytes());
    header[off2 + 56..off2 + 60].copy_from_slice(&1u32.to_le_bytes());
    header[off2 + 60..off2 + 64].copy_from_slice(&1u32.to_le_bytes());

    let file = std::fs::File::create(path)?;
    let mut writer = BufWriter::with_capacity(64 * 1024, file);
    writer.write_all(&header)?;
    let chunk = vec![0x90u8; 64 * 1024];
    let mut remaining = total_size - 4096;
    while remaining > 0 {
        let to_write = (remaining as usize).min(chunk.len());
        writer.write_all(&chunk[..to_write])?;
        remaining -= to_write as u64;
    }
    writer.flush()?;
    Ok(())
}

#[test]
fn test_macho_128mib_peak_heap_under_16mib() {
    let _guard = ALLOC_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().unwrap();
    let macho_path = dir.path().join("large_macho");
    write_synthetic_thin_macho64(&macho_path, 128 * 1024 * 1024).unwrap();

    let opts = MachoSignOptions {
        identifier: "com.example.membound",
        signer: None,
        hardened_runtime: false,
        info_plist_bytes: None,
        code_resources_bytes: None,
        entitlements: None,
    };

    let baseline = CURRENT.load(Ordering::SeqCst);
    reset_peak();
    sign_macho_file(&macho_path, &opts, None).unwrap();
    let delta = peak_bytes().saturating_sub(baseline);
    let _ = peak_delta_bytes();
    assert!(
        delta < 16 * 1024 * 1024,
        "128 MiB Mach-O signing peak heap delta {} bytes exceeded 16 MiB",
        delta
    );
}

#[test]
fn test_msix_100mib_peak_heap_under_16mib() {
    let _guard = ALLOC_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().unwrap();
    let payload_path = dir.path().join("large_asset.bin");
    {
        let f = std::fs::File::create(&payload_path).unwrap();
        let mut w = BufWriter::with_capacity(64 * 1024, f);
        let buf = vec![0x5Au8; 64 * 1024];
        for _ in 0..((100 * 1024 * 1024) / buf.len()) {
            w.write_all(&buf).unwrap();
        }
        w.flush().unwrap();
    }

    let manifest = WindowsPackageManifestDocument {
        identity: PackageIdentityDescriptor {
            name: Some("com.example.msixmem".into()),
            publisher: None,
            version: Some("1.0.0.0".into()),
            processor_architecture: Some("x64".into()),
        },
        ..Default::default()
    };

    let out_msix = dir.path().join("out.msix");
    let exe_stub = vec![b'M', b'Z', 0x90, 0x00];
    let payload_files = [crorust_windows::WindowsPayloadEntry {
        relative_path: "app.exe".into(),
        data: exe_stub,
    }];
    let spec = WindowsPackageSpec {
        manifest: &manifest,
        payload_files: &payload_files,
        resource_index: None,
        signing_identity: IdentityKeypair::debug_identity(),
        output_path: &out_msix,
    };
    let streaming = [(payload_path.as_path(), "Assets/large_asset.bin".to_string())];
    let opts = WindowsPackageOptions {
        streaming_files: &streaming,
        ..Default::default()
    };

    let baseline = CURRENT.load(Ordering::SeqCst);
    reset_peak();
    assemble_windows_package_with_options(&spec, &opts, None).unwrap();
    let delta = peak_bytes().saturating_sub(baseline);
    assert!(
        delta < 16 * 1024 * 1024,
        "100 MiB MSIX packaging peak heap delta {} bytes exceeded 16 MiB",
        delta
    );
}

#[test]
fn test_maven_jar_dedup_peak_heap_under_8mib() {
    let _guard = ALLOC_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().unwrap();
    let filtered_dir = dir.path().join("filtered");
    let mut jars: Vec<PathBuf> = Vec::new();
    let shared_bytes = vec![0xCAu8; 4096];
    for i in 0..50 {
        let jar_path = dir.path().join(format!("lib_{i}.jar"));
        let file = std::fs::File::create(&jar_path).unwrap();
        let mut writer = zip::ZipWriter::new(file);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        writer.start_file("com/example/Shared.class", opts).unwrap();
        writer.write_all(&shared_bytes).unwrap();
        let unique = format!("com/example/Unique{i}.class");
        writer.start_file(&unique, opts).unwrap();
        writer.write_all(&shared_bytes).unwrap();
        writer.finish().unwrap();
        jars.push(jar_path);
    }

    let baseline = CURRENT.load(Ordering::SeqCst);
    reset_peak();
    let mut seen = HashMap::new();
    for jar in &jars {
        let _ = AndroidMvnResolver::filter_and_register_jar(jar, &filtered_dir, &mut seen).unwrap();
    }
    let delta = peak_bytes().saturating_sub(baseline);
    assert!(
        delta < 8 * 1024 * 1024,
        "50-JAR Maven dedup peak heap delta {} bytes exceeded 8 MiB",
        delta
    );
}
