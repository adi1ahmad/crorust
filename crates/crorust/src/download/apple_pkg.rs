//! Unpacks Apple flat packages (.pkg / XAR archives) and inflates
//! the internal CPIO Payload into a macOS SDK sysroot layout.

use anyhow::{bail, Context, Result};
use flate2::read::ZlibDecoder;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::Command;

pub struct ApplePkgExtractor;

impl ApplePkgExtractor {
    /// Extracts an Apple .pkg into the target destination directory.
    pub fn extract_pkg(pkg_path: &Path, destination: &Path) -> Result<()> {
        let staging = destination.with_extension("pkg_staging");
        if staging.exists() {
            let _ = std::fs::remove_dir_all(&staging);
        }
        std::fs::create_dir_all(&staging)?;

        let res = Self::extract_pkg_internal(pkg_path, &staging);
        if let Err(e) = res {
            let _ = std::fs::remove_dir_all(&staging);
            return Err(e);
        }

        // Locate MacOSX.sdk or MacOSX*.sdk inside staging
        let raw_sdk_source = Self::find_sdk_directory(&staging)
            .context("Failed to locate MacOSX.sdk inside extracted Apple package")?;

        let canonical_staging = dunce::canonicalize(&staging).unwrap_or_else(|_| staging.clone());

        // Critical: If raw_sdk_source is a symbolic link (e.g. MacOSX.sdk -> MacOSX14.5.sdk),
        // resolve it to the canonical backing directory. Calling fs::rename on a symlink moves
        // only the symlink pointer, leaving the target directory inside staging to be destroyed by remove_dir_all!
        let sdk_source = if raw_sdk_source.is_symlink() {
            let canon = dunce::canonicalize(&raw_sdk_source).with_context(|| {
                format!(
                    "Failed to resolve SDK symbolic link target for `{}`",
                    raw_sdk_source.display()
                )
            })?;

            // Security guard: ensure symlink target does not escape staging root
            if !crorust_common::boundary_archive::is_path_contained(&canon, &canonical_staging) {
                bail!(
                    "Malicious or invalid SDK symlink target outside staging: `{}` -> `{}`",
                    raw_sdk_source.display(),
                    canon.display()
                );
            }
            canon
        } else {
            raw_sdk_source
        };

        if destination.exists() {
            let _ = std::fs::remove_dir_all(destination);
        }
        if let Some(parent) = destination.parent() {
            std::fs::create_dir_all(parent)?;
        }

        std::fs::rename(&sdk_source, destination)
            .or_else(|_| crorust_common::copy_dir_all(&sdk_source, destination))
            .with_context(|| {
                format!(
                    "Failed moving extracted SDK from `{}` to `{}`",
                    sdk_source.display(),
                    destination.display()
                )
            })?;

        let _ = std::fs::remove_dir_all(&staging);

        // Validate sysroot contains minimal required linking files
        let has_linking_stubs = destination.join("usr/lib").exists()
            || destination.join("System/Library/Frameworks").exists()
            || destination.join("SDKSettings.plist").exists()
            || destination.join("SDKSettings.json").exists();
        if !has_linking_stubs {
            let _ = std::fs::remove_dir_all(destination);
            bail!(
                "Extracted macOS SDK at `{}` is incomplete: missing required framework or library structures",
                destination.display()
            );
        }

        Ok(())
    }

    fn is_security_error(err: &anyhow::Error) -> bool {
        err.chain().any(|cause| {
            let s = cause.to_string();
            s.contains("Security violation")
                || s.contains("Zip slip")
                || s.contains("escapes destination")
                || s.contains("exceeds safety limit")
                || s.contains("exceeds maximum allowed")
                || s.contains("offset overflow")
                || s.contains("Symlink")
        })
    }

    fn extract_pkg_internal(pkg_path: &Path, staging: &Path) -> Result<()> {
        // Primary cross-platform path: Parse XAR TOC, decompress pbzx payload chunks via xz2,
        // and inflate via in-tree Pure-Rust CpioExtractor or YaaExtractor.
        let primary_err = match Self::extract_xar_pbzx(pkg_path, staging) {
            Ok(()) => return Ok(()),
            Err(e) if Self::is_security_error(&e) => return Err(e),
            Err(e) => e,
        };

        // Fallback: bsdtar (supports XAR and CPIO out-of-the-box on macOS / some Linux distros)
        if which::which("bsdtar").is_ok() {
            let xar_dir = staging.join("xar");
            let _ = std::fs::create_dir_all(&xar_dir);

            if let Ok(status) = Command::new("bsdtar")
                .arg("-xf")
                .arg(pkg_path)
                .arg("-C")
                .arg(&xar_dir)
                .status()
            {
                if status.success() {
                    let payload = if xar_dir.join("Payload").exists() {
                        xar_dir.join("Payload")
                    } else {
                        xar_dir.join("Content")
                    };
                    if payload.exists() {
                        let unpacked = staging.join("unpacked");
                        let _ = std::fs::create_dir_all(&unpacked);
                        if let Ok(status2) = Command::new("bsdtar")
                            .arg("-xf")
                            .arg(&payload)
                            .arg("-C")
                            .arg(&unpacked)
                            .status()
                        {
                            if status2.success() {
                                return Ok(());
                            }
                        }
                    }
                }
            }
        }

        Err(primary_err)
    }

    fn extract_xar_pbzx(pkg_path: &Path, staging: &Path) -> Result<()> {
        let mut file = File::open(pkg_path)?;

        let mut magic = [0u8; 4];
        file.read_exact(&mut magic)?;
        if &magic != b"xar!" {
            bail!("Invalid Apple package format: missing 'xar!' magic bytes");
        }

        const MAX_XAR_TOC_COMPRESSED_BYTES: u64 = 64 * 1024 * 1024;
        const MAX_XAR_TOC_UNCOMPRESSED_BYTES: u64 = 128 * 1024 * 1024;

        let mut header_buf = [0u8; 24];
        file.read_exact(&mut header_buf)?;
        let header_size = u16::from_be_bytes([header_buf[0], header_buf[1]]) as u64;
        let toc_compressed_len = u64::from_be_bytes(header_buf[4..12].try_into().unwrap());
        anyhow::ensure!(
            toc_compressed_len <= MAX_XAR_TOC_COMPRESSED_BYTES,
            "XAR TOC compressed size ({toc_compressed_len} bytes) exceeds safety limit"
        );

        file.seek(SeekFrom::Start(header_size))?;
        let mut toc_compressed = vec![0u8; toc_compressed_len as usize];
        file.read_exact(&mut toc_compressed)?;

        let decoder = ZlibDecoder::new(&toc_compressed[..]);
        let mut toc_xml = String::new();
        decoder
            .take(MAX_XAR_TOC_UNCOMPRESSED_BYTES + 1)
            .read_to_string(&mut toc_xml)
            .context("Failed to decompress XAR Table of Contents")?;
        anyhow::ensure!(
            (toc_xml.len() as u64) <= MAX_XAR_TOC_UNCOMPRESSED_BYTES,
            "Decompressed XAR TOC exceeds safety limit"
        );

        let heap_offset = header_size
            .checked_add(toc_compressed_len)
            .context("XAR header + TOC offset overflow")?;
        let payload_info = Self::parse_payload_location_from_toc(&toc_xml)
            .context("Failed to locate Payload metadata in XAR TOC")?;

        let payload_seek = heap_offset
            .checked_add(payload_info.offset)
            .context("XAR heap + payload offset overflow")?;
        file.seek(SeekFrom::Start(payload_seek))?;

        let unpacked = staging.join("unpacked");
        std::fs::create_dir_all(&unpacked)?;

        // Bound all reads strictly to `payload_info.length` so trailing XAR heap entries
        // (such as `Metadata` XML in `.xip` archives) are never misinterpreted as pbzx chunks.
        let mut payload_reader = (&mut file).take(payload_info.length);

        // Check if payload starts with pbzx stream
        let mut p_magic = [0u8; 4];
        payload_reader.read_exact(&mut p_magic)?;

        if &p_magic == b"pbzx" {
            // pbzx stream format:
            // 4 bytes: 'pbzx'
            // 8 bytes: flags (big-endian u64)
            // Sequence of chunks:
            //   8 bytes: uncompressed length (be u64)
            //   8 bytes: compressed length (be u64)
            //   compressed bytes
            const MAX_PBZX_CHUNK_BYTES: u64 = 256 * 1024 * 1024;
            const MAX_PBZX_UNCOMPRESSED_CHUNK_BYTES: u64 = 512 * 1024 * 1024;
            const MAX_PBZX_TOTAL_UNCOMPRESSED_BYTES: u64 = 48 * 1024 * 1024 * 1024;
            let mut flags_buf = [0u8; 8];
            payload_reader.read_exact(&mut flags_buf)?;

            let cpio_path = staging.join("payload.cpio");
            {
                let mut cpio_out = std::io::BufWriter::new(File::create(&cpio_path)?);
                let mut chunk_hdr = [0u8; 16];
                let mut total_uncompressed: u64 = 0;

                while payload_reader.read_exact(&mut chunk_hdr).is_ok() {
                    let uncompressed_len = u64::from_be_bytes(chunk_hdr[0..8].try_into().unwrap());
                    let compressed_len = u64::from_be_bytes(chunk_hdr[8..16].try_into().unwrap());
                    anyhow::ensure!(
                        compressed_len <= MAX_PBZX_CHUNK_BYTES,
                        "Security violation: pbzx chunk compressed length ({compressed_len} bytes) exceeds maximum allowed ({MAX_PBZX_CHUNK_BYTES} bytes)"
                    );
                    anyhow::ensure!(
                        uncompressed_len <= MAX_PBZX_UNCOMPRESSED_CHUNK_BYTES,
                        "Security violation: pbzx chunk uncompressed length ({uncompressed_len} bytes) exceeds maximum allowed ({MAX_PBZX_UNCOMPRESSED_CHUNK_BYTES} bytes)"
                    );

                    let mut chunk_buf = vec![0u8; compressed_len as usize];
                    payload_reader.read_exact(&mut chunk_buf)?;

                    // Check if chunk is XZ compressed
                    let written = if chunk_buf.starts_with(b"\xfd7zX") {
                        let chunk_cap = if uncompressed_len > 0 {
                            uncompressed_len
                        } else {
                            MAX_PBZX_UNCOMPRESSED_CHUNK_BYTES
                        };
                        let decompressor = xz2::read::XzDecoder::new(&chunk_buf[..]);
                        let mut limited = decompressor.take(chunk_cap.saturating_add(1));
                        let n = std::io::copy(&mut limited, &mut cpio_out)
                            .context("Failed decompressing XZ chunk in pbzx payload")?;
                        anyhow::ensure!(
                            n <= chunk_cap,
                            "Security violation: pbzx XZ chunk decompressed size exceeds limit ({chunk_cap} bytes)"
                        );
                        n
                    } else {
                        use std::io::Write;
                        cpio_out.write_all(&chunk_buf)?;
                        chunk_buf.len() as u64
                    };

                    total_uncompressed =
                        total_uncompressed.checked_add(written).ok_or_else(|| {
                            anyhow::anyhow!(
                                "Security violation: pbzx total decompressed size overflow"
                            )
                        })?;
                    anyhow::ensure!(
                        total_uncompressed <= MAX_PBZX_TOTAL_UNCOMPRESSED_BYTES,
                        "Security violation: pbzx total decompressed size exceeds limit ({MAX_PBZX_TOTAL_UNCOMPRESSED_BYTES} bytes)"
                    );
                }
            }

            // Inflate CPIO or Apple Archive (YAA1/AA01) into `unpacked` directory
            Self::unpack_payload_archive(&cpio_path, &unpacked)?;
            let _ = std::fs::remove_file(&cpio_path);
            Ok(())
        } else {
            // Raw uncompressed or gzip-compressed payload
            let _ = payload_reader;
            let payload_seek = heap_offset
                .checked_add(payload_info.offset)
                .context("XAR heap + payload offset overflow")?;
            file.seek(SeekFrom::Start(payload_seek))?;
            let raw_path = staging.join("payload.raw");
            {
                let mut raw_out = std::io::BufWriter::new(File::create(&raw_path)?);
                let mut take_reader = (&mut file).take(payload_info.length);
                std::io::copy(&mut take_reader, &mut raw_out)?;
            }
            Self::unpack_payload_archive(&raw_path, &unpacked)?;
            let _ = std::fs::remove_file(&raw_path);
            Ok(())
        }
    }

    fn unpack_payload_archive(payload_path: &Path, destination: &Path) -> Result<()> {
        let mut magic = [0u8; 4];
        if let Ok(mut f) = File::open(payload_path) {
            if f.read_exact(&mut magic).is_ok() && (&magic == b"YAA1" || &magic == b"AA01") {
                return Self::unpack_yaa_archive(payload_path, destination);
            }
        }
        Self::unpack_cpio_archive(payload_path, destination)
    }

    /// Extracts Apple Archive (`YAA1` / `AA01`) payloads found inside modern Xcode `.xip` files.
    /// Prefers macOS `/usr/bin/aa` when present, with a cross-platform pure-Rust `YAA1` reader
    /// fallback that extracts SDK entries safely on Linux and Windows.
    fn unpack_yaa_archive(yaa_path: &Path, destination: &Path) -> Result<()> {
        std::fs::create_dir_all(destination)?;
        #[cfg(target_os = "macos")]
        if let Ok(aa_bin) = which::which("aa") {
            if let Ok(status) = Command::new(aa_bin)
                .args([
                    "extract",
                    "-i",
                    &yaa_path.to_string_lossy(),
                    "-d",
                    &destination.to_string_lossy(),
                ])
                .status()
            {
                if status.success() {
                    return Ok(());
                }
            }
        }
        YaaExtractor::extract(yaa_path, destination)
    }

    fn unpack_cpio_archive(cpio_path: &Path, destination: &Path) -> Result<()> {
        // Fast primary path: Pure-Rust in-tree CPIO extraction with Windows symlink resolution
        if let Ok(file) = File::open(cpio_path) {
            let reader = std::io::BufReader::new(file);
            match CpioExtractor::extract(reader, destination) {
                Ok(()) => {
                    if let Ok(mut entries) = std::fs::read_dir(destination) {
                        if entries.next().is_some() {
                            return Ok(());
                        }
                    }
                }
                Err(e) if Self::is_security_error(&e) => {
                    let _ = std::fs::remove_dir_all(destination);
                    return Err(e);
                }
                Err(e) => {
                    eprintln!(
                        "[crorust] Pure-Rust CpioExtractor failed: {e:#}; attempting system toolchain fallbacks"
                    );
                    let _ = std::fs::remove_dir_all(destination);
                    let _ = std::fs::create_dir_all(destination);
                }
            }
        }

        // Secondary fallback 1: system bsdtar
        if which::which("bsdtar").is_ok() {
            let status = Command::new("bsdtar")
                .arg("-xf")
                .arg(cpio_path)
                .arg("-C")
                .arg(destination)
                .status();
            if let Ok(s) = status {
                if s.success() {
                    return Ok(());
                }
            }
        }

        // Secondary fallback 2: system cpio
        if which::which("cpio").is_ok() {
            let cpio_file = File::open(cpio_path)?;
            let mut child = Command::new("cpio")
                .arg("-idm")
                .current_dir(destination)
                .stdin(cpio_file)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .context("Failed to spawn cpio")?;

            let status = child.wait()?;
            if status.success() {
                return Ok(());
            }
        }

        // Note: 7-Zip is intentionally excluded as a CPIO fallback because 7-Zip on Windows
        // does not handle POSIX symlinks and writes symlink targets as raw text files,
        // which corrupts .tbd library stubs for the linker.
        bail!(
            "Could not extract CPIO payload archive. In-tree CPIO extractor failed and system `bsdtar` or `cpio` were unavailable."
        );
    }

    fn find_sdk_directory(root: &Path) -> Option<PathBuf> {
        Self::find_named_sdk_directory(root, "MacOSX")
    }

    pub fn find_named_sdk_directory(root: &Path, sdk_prefix: &str) -> Option<PathBuf> {
        let exact_name = format!("{sdk_prefix}.sdk");
        let mut exact_match: Option<PathBuf> = None;
        let mut versioned_matches: Vec<PathBuf> = Vec::new();

        for entry in walkdir::WalkDir::new(root)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            let name = entry.file_name().to_string_lossy();

            // Fast filter: 99.99% of files in an SDK do not end with ".sdk".
            // Checking name first avoids running stat() syscalls on 50,000+ files!
            if !name.ends_with(".sdk") {
                continue;
            }

            let is_exact = name == exact_name;
            let is_versioned = name.starts_with(sdk_prefix);

            if !is_exact && !is_versioned {
                continue;
            }

            // Inspect file type: true if direct directory, or if symlink pointing to directory
            let is_dir = entry.file_type().is_dir()
                || (entry.file_type().is_symlink() && entry.path().is_dir());

            if is_dir {
                let sdk_structures_exist = entry
                    .path()
                    .join("System")
                    .join("Library")
                    .join("Frameworks")
                    .exists()
                    || entry.path().join("usr").join("lib").exists()
                    || entry.path().join("SDKSettings.plist").exists()
                    || entry.path().join("SDKSettings.json").exists();

                if sdk_structures_exist {
                    if is_exact {
                        exact_match = Some(entry.path().to_path_buf());
                        break;
                    } else {
                        versioned_matches.push(entry.path().to_path_buf());
                    }
                }
            }
        }

        // Return exact match first (MacOSX.sdk), otherwise latest versioned match (e.g. MacOSX15.5.sdk)
        if let Some(exact) = exact_match {
            return Some(exact);
        }

        // Sort versioned matches by semantic version descending (e.g. MacOSX15.5 > MacOSX14.5),
        // falling back to path string descending for 100% deterministic tie-breaking.
        versioned_matches.sort_by(|a, b| {
            let ver_a = Self::extract_sdk_version(
                &a.file_name().unwrap_or_default().to_string_lossy(),
                sdk_prefix,
            );
            let ver_b = Self::extract_sdk_version(
                &b.file_name().unwrap_or_default().to_string_lossy(),
                sdk_prefix,
            );
            ver_b.cmp(&ver_a).then_with(|| b.cmp(a))
        });

        versioned_matches.into_iter().next()
    }

    /// Extracts numeric `(major, minor)` from SDK folder names like `MacOSX15.5.sdk` or `MacOSX14.sdk`.
    pub fn extract_sdk_version(dirname: &str, prefix: &str) -> Option<(u32, u32)> {
        let rest = dirname.strip_prefix(prefix)?.strip_suffix(".sdk")?;
        let mut parts = rest.split('.');
        let major = parts.next()?.parse::<u32>().ok()?;
        let minor = parts
            .next()
            .and_then(|m| m.parse::<u32>().ok())
            .unwrap_or(0);
        Some((major, minor))
    }

    /// Imports Apple SDKs from an Xcode installation directory (.app) or archive (.xip / .pkg)
    /// into the provided cache sysroots directory.
    pub fn import_xcode_sdks(
        xcode_path: &Path,
        sysroots_cache_dir: &Path,
    ) -> Result<Vec<(String, PathBuf)>> {
        let mut imported = Vec::new();
        std::fs::create_dir_all(sysroots_cache_dir)?;

        if xcode_path.is_dir() {
            for (prefix, target_name) in [
                ("iPhoneOS", "iPhoneOS.sdk"),
                ("iPhoneSimulator", "iPhoneSimulator.sdk"),
                ("MacOSX", "MacOSX.sdk"),
            ] {
                if let Some(sdk_src) = Self::find_named_sdk_directory(xcode_path, prefix) {
                    let dest = sysroots_cache_dir.join(target_name);
                    if dest.exists() {
                        let _ = std::fs::remove_dir_all(&dest);
                    }
                    crorust_common::copy_dir_all(&sdk_src, &dest)?;
                    std::fs::write(dest.join(".complete"), b"ok\n")?;
                    imported.push((target_name.to_string(), dest));
                }
            }
        } else if xcode_path.is_file() {
            let staging = sysroots_cache_dir.join(".xcode_import_staging");
            if staging.exists() {
                let _ = std::fs::remove_dir_all(&staging);
            }
            std::fs::create_dir_all(&staging)?;

            let res = Self::extract_pkg_internal(xcode_path, &staging);
            if let Err(e) = res {
                let _ = std::fs::remove_dir_all(&staging);
                return Err(e).context("Failed extracting Xcode archive");
            }

            for (prefix, target_name) in [
                ("iPhoneOS", "iPhoneOS.sdk"),
                ("iPhoneSimulator", "iPhoneSimulator.sdk"),
                ("MacOSX", "MacOSX.sdk"),
            ] {
                if let Some(sdk_src) = Self::find_named_sdk_directory(&staging, prefix) {
                    let canonical_staging = dunce::canonicalize(&staging)?;
                    let real_sdk_src = dunce::canonicalize(&sdk_src)?;
                    anyhow::ensure!(
                        crorust_common::boundary_archive::is_path_contained(
                            &real_sdk_src,
                            &canonical_staging
                        ),
                        "Security violation: extracted SDK `{}` resolves outside staging root `{}`",
                        real_sdk_src.display(),
                        canonical_staging.display()
                    );
                    let dest = sysroots_cache_dir.join(target_name);
                    if dest.exists() {
                        let _ = std::fs::remove_dir_all(&dest);
                    }
                    std::fs::rename(&real_sdk_src, &dest)
                        .or_else(|_| crorust_common::copy_dir_all(&real_sdk_src, &dest))?;
                    std::fs::write(dest.join(".complete"), b"ok\n")?;
                    imported.push((target_name.to_string(), dest));
                }
            }

            let _ = std::fs::remove_dir_all(&staging);
        } else {
            bail!(
                "Specified Xcode path does not exist: {}",
                xcode_path.display()
            );
        }

        Ok(imported)
    }

    fn parse_payload_location_from_toc(xml: &str) -> Option<PayloadLocation> {
        // Apple .pkg installers store `<name>Payload</name>`; Xcode .xip archives store `<name>Content</name>`.
        for target_name in ["<name>Payload</name>", "<name>Content</name>"] {
            for file_block in xml.split("<file") {
                if !file_block.contains(target_name) {
                    continue;
                }
                let Some(data_start) = file_block.find("<data>") else {
                    continue;
                };
                let Some(data_rel_end) = file_block[data_start..].find("</data>") else {
                    continue;
                };
                let data_block = &file_block[data_start..data_start + data_rel_end];

                let Some(offset_rel) = data_block.find("<offset>") else {
                    continue;
                };
                let offset_start = offset_rel + "<offset>".len();
                let Some(offset_end_rel) = data_block[offset_start..].find("</offset>") else {
                    continue;
                };
                let Ok(offset) = data_block[offset_start..offset_start + offset_end_rel]
                    .trim()
                    .parse::<u64>()
                else {
                    continue;
                };

                let Some(len_rel) = data_block.find("<length>") else {
                    continue;
                };
                let len_start = len_rel + "<length>".len();
                let Some(len_end_rel) = data_block[len_start..].find("</length>") else {
                    continue;
                };
                let Ok(length) = data_block[len_start..len_start + len_end_rel]
                    .trim()
                    .parse::<u64>()
                else {
                    continue;
                };

                return Some(PayloadLocation { offset, length });
            }
        }
        None
    }
}

struct PayloadLocation {
    offset: u64,
    length: u64,
}

struct CpioHeaderMeta {
    ino: u64,
    mode: u32,
    filesize: u64,
    namesize: usize,
    pad_name_boundary: Option<usize>,
    pad_data: bool,
}

pub struct CpioExtractor;

impl CpioExtractor {
    pub fn extract<R: Read>(mut reader: R, destination: &Path) -> Result<()> {
        std::fs::create_dir_all(destination)?;
        let canonical_dest =
            dunce::canonicalize(destination).unwrap_or_else(|_| destination.to_path_buf());

        let mut deferred_symlinks: Vec<(PathBuf, PathBuf)> = Vec::new();
        let mut seen_inodes: std::collections::HashMap<u64, PathBuf> =
            std::collections::HashMap::new();
        let mut magic = [0u8; 6];

        loop {
            match reader.read_exact(&mut magic) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(e).context("Error reading CPIO magic"),
            }

            let meta = if &magic == b"070707" {
                // POSIX odc format (76 bytes total header): read remaining 70 bytes
                let mut rest = [0u8; 70];
                reader
                    .read_exact(&mut rest)
                    .context("Truncated CPIO odc header")?;

                let ino_str =
                    std::str::from_utf8(&rest[6..12]).context("Malformed CPIO odc ino")?;
                let ino = u64::from_str_radix(ino_str.trim(), 8)
                    .context("Failed parsing CPIO odc ino")?;

                let mode_str =
                    std::str::from_utf8(&rest[12..18]).context("Malformed CPIO odc mode")?;
                let mode = u32::from_str_radix(mode_str.trim(), 8)
                    .context("Failed parsing CPIO odc mode")?;

                let namesize_str =
                    std::str::from_utf8(&rest[53..59]).context("Malformed CPIO odc namesize")?;
                let namesize = usize::from_str_radix(namesize_str.trim(), 8)
                    .context("Failed parsing CPIO odc namesize")?;

                let filesize_str =
                    std::str::from_utf8(&rest[59..70]).context("Malformed CPIO odc filesize")?;
                let filesize = u64::from_str_radix(filesize_str.trim(), 8)
                    .context("Failed parsing CPIO odc filesize")?;

                CpioHeaderMeta {
                    ino,
                    mode,
                    filesize,
                    namesize,
                    pad_name_boundary: None,
                    pad_data: false,
                }
            } else if &magic == b"070701" || &magic == b"070702" {
                // SVR4 newc / crc format (110 bytes total header): read remaining 104 bytes
                let mut rest = [0u8; 104];
                reader
                    .read_exact(&mut rest)
                    .context("Truncated CPIO newc header")?;

                let ino_str =
                    std::str::from_utf8(&rest[0..8]).context("Malformed CPIO newc ino")?;
                let ino = u64::from_str_radix(ino_str.trim(), 16)
                    .context("Failed parsing CPIO newc ino")?;

                let mode_str =
                    std::str::from_utf8(&rest[8..16]).context("Malformed CPIO newc mode")?;
                let mode = u32::from_str_radix(mode_str.trim(), 16)
                    .context("Failed parsing CPIO newc mode")?;

                let filesize_str =
                    std::str::from_utf8(&rest[48..56]).context("Malformed CPIO newc filesize")?;
                let filesize = u64::from_str_radix(filesize_str.trim(), 16)
                    .context("Failed parsing CPIO newc filesize")?;

                let namesize_str =
                    std::str::from_utf8(&rest[88..96]).context("Malformed CPIO newc namesize")?;
                let namesize = usize::from_str_radix(namesize_str.trim(), 16)
                    .context("Failed parsing CPIO newc namesize")?;

                CpioHeaderMeta {
                    ino,
                    mode,
                    filesize,
                    namesize,
                    pad_name_boundary: Some(110),
                    pad_data: true,
                }
            } else {
                bail!("Invalid CPIO magic: {:?}", String::from_utf8_lossy(&magic));
            };

            const MAX_CPIO_NAME_BYTES: usize = 65_536;
            anyhow::ensure!(
                meta.namesize <= MAX_CPIO_NAME_BYTES,
                "CPIO entry name length ({}) exceeds safety limit",
                meta.namesize
            );
            let mut name_buf = vec![0u8; meta.namesize];
            reader.read_exact(&mut name_buf)?;

            if let Some(header_len) = meta.pad_name_boundary {
                let header_plus_name = header_len + meta.namesize;
                let name_pad = ((header_plus_name + 3) & !3) - header_plus_name;
                if name_pad > 0 {
                    let mut pad = [0u8; 4];
                    reader.read_exact(&mut pad[..name_pad])?;
                }
            }

            let raw_name = String::from_utf8_lossy(&name_buf)
                .trim_matches('\0')
                .to_string();

            if raw_name == "TRAILER!!!" {
                break;
            }

            let normalized = raw_name.replace('\\', "/");
            let mut clean = normalized.as_str();
            while let Some(stripped) = clean.strip_prefix("./") {
                clean = stripped;
            }
            while let Some(stripped) = clean.strip_prefix('/') {
                clean = stripped;
            }

            if clean.is_empty() || clean == "." {
                if meta.pad_data {
                    Self::skip_payload_padding(&mut reader, meta.filesize)?;
                }
                continue;
            }

            let has_parent_dir = Path::new(clean)
                .components()
                .any(|c| c == std::path::Component::ParentDir);
            if has_parent_dir {
                bail!("Zip slip attempt detected in CPIO entry: {clean}");
            }

            let file_type = meta.mode & 0o170000;

            // Prune unneeded documentation / manual pages that are never used by compilers or linkers
            // and skip entries with Windows-illegal filename characters (such as Perl manpages with `::`).
            if Self::is_skippable_sdk_entry(clean)
                || (cfg!(windows) && Self::has_invalid_windows_filename_chars(clean))
            {
                Self::skip_entry_payload(&mut reader, meta.filesize, file_type, meta.pad_data)?;
                continue;
            }

            // Convert to native OS path separators to prevent Win32 \\?\ path syntax errors (os error 123)
            #[cfg(windows)]
            let clean_native = clean.replace('/', "\\");
            #[cfg(not(windows))]
            let clean_native = clean.to_string();

            let target_path = canonical_dest.join(&clean_native);

            if file_type == 0o040000 {
                std::fs::create_dir_all(&target_path)?;
                if meta.pad_data {
                    Self::skip_payload_padding(&mut reader, meta.filesize)?;
                }
            } else if file_type == 0o120000 {
                const MAX_CPIO_SYMLINK_BYTES: u64 = 65_536;
                anyhow::ensure!(
                    meta.filesize <= MAX_CPIO_SYMLINK_BYTES,
                    "CPIO symlink target length ({}) exceeds safety limit",
                    meta.filesize
                );
                let mut link_target_buf = vec![0u8; meta.filesize as usize];
                reader.read_exact(&mut link_target_buf)?;
                if meta.pad_data {
                    Self::skip_payload_padding(&mut reader, meta.filesize)?;
                }

                let link_target_str = String::from_utf8_lossy(&link_target_buf)
                    .trim_matches('\0')
                    .to_string();
                deferred_symlinks.push((target_path, PathBuf::from(link_target_str)));
            } else {
                // Hardlink optimization: in CPIO, repeated inodes emit filesize == 0
                if meta.filesize == 0 && meta.ino != 0 && seen_inodes.contains_key(&meta.ino) {
                    let src = &seen_inodes[&meta.ino];
                    if let Some(parent) = target_path.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    std::fs::copy(src, &target_path).with_context(|| {
                        format!(
                            "Failed hard linking `{}` to `{}`",
                            target_path.display(),
                            src.display()
                        )
                    })?;
                    if meta.pad_data {
                        Self::skip_payload_padding(&mut reader, meta.filesize)?;
                    }
                    continue;
                }

                if let Some(parent) = target_path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                let mut out_file = std::fs::File::create(&target_path).with_context(|| {
                    format!("Failed creating extracted file `{}`", target_path.display())
                })?;

                let mut take = (&mut reader).take(meta.filesize);
                std::io::copy(&mut take, &mut out_file)?;
                if meta.pad_data {
                    Self::skip_payload_padding(&mut reader, meta.filesize)?;
                }

                if meta.filesize > 0 && meta.ino != 0 {
                    seen_inodes.insert(meta.ino, target_path.clone());
                }

                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let perms = std::fs::Permissions::from_mode(meta.mode & 0o777);
                    let _ = std::fs::set_permissions(&target_path, perms);
                }
            }
        }

        Self::resolve_symlinks(&canonical_dest, deferred_symlinks)?;
        Ok(())
    }

    /// Check if path belongs to SDK documentation or manual pages that are not needed for compiling or linking.
    pub fn is_skippable_sdk_entry(clean: &str) -> bool {
        let p = clean.to_ascii_lowercase();
        p.contains("/share/man/")
            || p.starts_with("share/man/")
            || p.starts_with("usr/share/man/")
            || p.contains("/share/doc/")
            || p.starts_with("share/doc/")
            || p.starts_with("usr/share/doc/")
            || p.contains("/share/info/")
            || p.starts_with("share/info/")
            || p.starts_with("usr/share/info/")
    }

    /// Checks if any segment of the relative entry path contains Windows-reserved characters:
    /// `:`, `<`, `>`, `"`, `|`, `?`, `*`.
    pub fn has_invalid_windows_filename_chars(clean: &str) -> bool {
        clean.split(['/', '\\']).any(|segment| {
            segment
                .chars()
                .any(|c| matches!(c, ':' | '<' | '>' | '"' | '|' | '?' | '*'))
        })
    }

    /// Consumes and discards payload data and padding for skipped archive entries.
    fn skip_entry_payload<R: Read>(
        reader: &mut R,
        filesize: u64,
        file_type: u32,
        pad_data: bool,
    ) -> Result<()> {
        if file_type == 0o040000 {
            // Directory: no payload
            if pad_data {
                Self::skip_payload_padding(reader, filesize)?;
            }
        } else {
            // File or symlink: consume exact payload bytes
            if filesize > 0 {
                let mut take = reader.take(filesize);
                std::io::copy(&mut take, &mut std::io::sink())?;
            }
            if pad_data {
                Self::skip_payload_padding(reader, filesize)?;
            }
        }
        Ok(())
    }

    fn skip_payload_padding<R: Read>(reader: &mut R, filesize: u64) -> Result<()> {
        let pad = ((filesize + 3) & !3) - filesize;
        if pad > 0 {
            let mut pad_buf = [0u8; 4];
            reader.read_exact(&mut pad_buf[..pad as usize])?;
        }
        Ok(())
    }

    fn resolve_symlinks(
        canonical_dest: &Path,
        mut deferred: Vec<(PathBuf, PathBuf)>,
    ) -> Result<()> {
        let mut created_links: Vec<(PathBuf, PathBuf)> = Vec::new();
        let max_passes = 12;
        for _ in 0..max_passes {
            if deferred.is_empty() {
                break;
            }
            let mut remaining = Vec::new();

            let prev_len = deferred.len();
            for (link_path, target_rel) in deferred {
                let validated_src =
                    crorust_common::boundary_archive::validate_contained_symlink_target(
                        canonical_dest,
                        &link_path,
                        &target_rel,
                    )?;

                if let Some(parent) = link_path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }

                let base_parent = link_path.parent().unwrap_or(Path::new("."));
                #[cfg(windows)]
                let target_clean = PathBuf::from(target_rel.to_string_lossy().replace('/', "\\"));
                #[cfg(not(windows))]
                let target_clean = PathBuf::from(target_rel.to_string_lossy().replace('\\', "/"));

                let resolved = if validated_src.exists() {
                    Some(validated_src.clone())
                } else {
                    crorust_common::case_fold_lookup(base_parent, &target_clean).filter(|p| {
                        dunce::canonicalize(p)
                            .map(|c| {
                                crorust_common::boundary_archive::is_path_contained(
                                    &c,
                                    canonical_dest,
                                )
                            })
                            .unwrap_or(false)
                    })
                };

                let native_ok = {
                    #[cfg(unix)]
                    {
                        if link_path.exists() || link_path.is_symlink() {
                            let _ = std::fs::remove_file(&link_path);
                            let _ = std::fs::remove_dir_all(&link_path);
                        }
                        std::os::unix::fs::symlink(&target_rel, &link_path).is_ok()
                    }
                    #[cfg(windows)]
                    {
                        if let Some(ref target) = resolved {
                            if link_path.exists() || link_path.is_symlink() {
                                let _ = std::fs::remove_file(&link_path);
                                let _ = std::fs::remove_dir_all(&link_path);
                            }
                            if target.is_dir() {
                                std::os::windows::fs::symlink_dir(&target_clean, &link_path).is_ok()
                            } else {
                                // For files on Windows (especially .tbd library stubs), materialize by copying
                                // rather than relying on unprivileged NTFS symlinks which may not resolve across toolchains.
                                false
                            }
                        } else {
                            // Target does not exist on disk yet; defer to next pass
                            false
                        }
                    }
                    #[cfg(not(any(unix, windows)))]
                    {
                        false
                    }
                };

                if native_ok {
                    created_links.push((target_rel, link_path));
                    continue;
                }

                if let Some(target) = resolved {
                    if link_path.exists() || link_path.is_symlink() {
                        let _ = std::fs::remove_file(&link_path);
                        let _ = std::fs::remove_dir_all(&link_path);
                    }
                    if target.is_dir() {
                        // Guard 1: Prevent copying an ancestor directory into its own descendant
                        // (e.g. `Ruby.framework/Versions/2.6/Headers/ruby/ruby -> .`), which would
                        // create a self-referential directory cycle when symlinks are materialized as copies.
                        if let (Ok(canon_parent), Ok(canon_target)) = (
                            dunce::canonicalize(base_parent),
                            dunce::canonicalize(&target),
                        ) {
                            if crorust_common::boundary_archive::is_path_contained(
                                &canon_parent,
                                &canon_target,
                            ) {
                                continue;
                            }
                        }

                        // Guard 2: Skip duplicating top-level `.sdk` directory aliases on Windows
                        // (e.g. `MacOSX14.sdk -> MacOSX14.5.sdk`), since `find_named_sdk_directory`
                        // locates the primary `MacOSX*.sdk` directory directly.
                        let is_sdk_alias = link_path
                            .file_name()
                            .map(|n| n.to_string_lossy().ends_with(".sdk"))
                            .unwrap_or(false)
                            && target
                                .file_name()
                                .map(|n| n.to_string_lossy().ends_with(".sdk"))
                                .unwrap_or(false);
                        if is_sdk_alias {
                            continue;
                        }

                        crorust_common::copy_dir_all(&target, &link_path)?;
                    } else {
                        std::fs::copy(&target, &link_path).with_context(|| {
                            format!(
                                "Failed copying resolved symlink `{}` to `{}`",
                                target.display(),
                                link_path.display()
                            )
                        })?;
                    }
                } else {
                    remaining.push((link_path, target_rel));
                }
            }

            if remaining.len() == prev_len {
                for (link_path, target_rel) in remaining {
                    tracing::warn!(
                        "Dangling symlink in Apple package: `{}` -> `{}`",
                        link_path.display(),
                        target_rel.display()
                    );
                }
                break;
            }
            deferred = remaining;
        }

        crorust_common::boundary_archive::verify_extracted_symlinks_contained(
            canonical_dest,
            &created_links,
        )?;
        Ok(())
    }
}

/// Minimal pure-Rust reader for Apple Archive (`YAA1` / `AA01`) payloads found inside
/// Xcode `.xip` archives. Parses 6-byte header (`magic[4] + header_size: u16 LE`) and
/// field tags (`TYP1`, `PATP`, `LNKP`, `DATA`/`DATB`, `MOD1`/`MOD2`) while enforcing
/// destination path containment.
struct YaaExtractor;

impl YaaExtractor {
    fn extract(yaa_path: &Path, destination: &Path) -> Result<()> {
        std::fs::create_dir_all(destination)?;
        let canonical_dest = dunce::canonicalize(destination)?;
        let mut reader = std::io::BufReader::new(File::open(yaa_path)?);
        let mut hdr_prefix = [0u8; 6];
        let mut pending_symlinks: Vec<(PathBuf, PathBuf)> = Vec::new();

        loop {
            match reader.read_exact(&mut hdr_prefix) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(e.into()),
            }
            if &hdr_prefix[0..4] != b"YAA1" && &hdr_prefix[0..4] != b"AA01" {
                break;
            }
            let total_hdr_len = u16::from_le_bytes([hdr_prefix[4], hdr_prefix[5]]) as usize;
            if total_hdr_len < 6 {
                bail!("Invalid Apple Archive header length: {total_hdr_len}");
            }
            let mut body = vec![0u8; total_hdr_len - 6];
            reader.read_exact(&mut body)?;

            let mut entry_type: u8 = b'F';
            let mut rel_path: Option<String> = None;
            let mut link_target: Option<String> = None;
            let mut file_mode: Option<u32> = None;
            let mut data_blobs: Vec<([u8; 3], u64)> = Vec::new();

            let mut pos = 0usize;
            while pos + 4 <= body.len() {
                let tag = &body[pos..pos + 4];
                pos += 4;
                let key: [u8; 3] = [tag[0], tag[1], tag[2]];
                let kind = tag[3];

                match kind {
                    b'Z' => {
                        // Zero-length flag field; no value bytes follow.
                    }
                    b'1' => {
                        if pos + 1 > body.len() {
                            bail!(
                                "Truncated YAA1 '1' field for key {:?}",
                                std::str::from_utf8(&key)
                            );
                        }
                        let v = body[pos];
                        pos += 1;
                        if &key == b"TYP" {
                            entry_type = v;
                        } else if &key == b"MOD" {
                            file_mode = Some(v as u32);
                        }
                    }
                    b'2' => {
                        if pos + 2 > body.len() {
                            bail!(
                                "Truncated YAA1 '2' field for key {:?}",
                                std::str::from_utf8(&key)
                            );
                        }
                        let v = u16::from_le_bytes([body[pos], body[pos + 1]]);
                        pos += 2;
                        if &key == b"MOD" {
                            file_mode = Some(v as u32);
                        }
                    }
                    b'4' => {
                        if pos + 4 > body.len() {
                            bail!(
                                "Truncated YAA1 '4' field for key {:?}",
                                std::str::from_utf8(&key)
                            );
                        }
                        let v = u32::from_le_bytes([
                            body[pos],
                            body[pos + 1],
                            body[pos + 2],
                            body[pos + 3],
                        ]);
                        pos += 4;
                        if &key == b"MOD" {
                            file_mode = Some(v);
                        }
                    }
                    b'8' => {
                        if pos + 8 > body.len() {
                            bail!(
                                "Truncated YAA1 '8' field for key {:?}",
                                std::str::from_utf8(&key)
                            );
                        }
                        pos += 8;
                    }
                    b'P' => {
                        if pos + 2 > body.len() {
                            bail!(
                                "Truncated YAA1 'P' length for key {:?}",
                                std::str::from_utf8(&key)
                            );
                        }
                        let slen = u16::from_le_bytes([body[pos], body[pos + 1]]) as usize;
                        pos += 2;
                        if pos + slen > body.len() {
                            bail!(
                                "Truncated YAA1 'P' string for key {:?}",
                                std::str::from_utf8(&key)
                            );
                        }
                        let s = String::from_utf8_lossy(&body[pos..pos + slen]).to_string();
                        pos += slen;
                        if &key == b"PAT" {
                            rel_path = Some(s);
                        } else if &key == b"LNK" {
                            link_target = Some(s);
                        }
                    }
                    b'A' => {
                        if pos + 2 > body.len() {
                            bail!(
                                "Truncated YAA1 'A' blob length for key {:?}",
                                std::str::from_utf8(&key)
                            );
                        }
                        let blen = u16::from_le_bytes([body[pos], body[pos + 1]]) as u64;
                        pos += 2;
                        data_blobs.push((key, blen));
                    }
                    b'B' => {
                        if pos + 4 > body.len() {
                            bail!(
                                "Truncated YAA1 'B' blob length for key {:?}",
                                std::str::from_utf8(&key)
                            );
                        }
                        let blen = u32::from_le_bytes([
                            body[pos],
                            body[pos + 1],
                            body[pos + 2],
                            body[pos + 3],
                        ]) as u64;
                        pos += 4;
                        data_blobs.push((key, blen));
                    }
                    b'C' => {
                        if pos + 8 > body.len() {
                            bail!(
                                "Truncated YAA1 'C' blob length for key {:?}",
                                std::str::from_utf8(&key)
                            );
                        }
                        let blen = u64::from_le_bytes(body[pos..pos + 8].try_into().unwrap());
                        pos += 8;
                        data_blobs.push((key, blen));
                    }
                    b'F' | b'G' | b'H' | b'I' | b'J' => {
                        let skip = match kind {
                            b'F' => 4,
                            b'G' => 8,
                            b'H' => 16,
                            b'I' => 32,
                            b'J' => 64,
                            _ => 0,
                        };
                        if pos + skip > body.len() {
                            bail!(
                                "Truncated YAA1 '{}' hash field for key {:?}",
                                kind as char,
                                std::str::from_utf8(&key)
                            );
                        }
                        pos += skip;
                    }
                    b'S' | b'T' => {
                        let skip = if kind == b'S' { 8 } else { 12 };
                        if pos + skip > body.len() {
                            bail!(
                                "Truncated YAA1 '{}' timestamp field for key {:?}",
                                kind as char,
                                std::str::from_utf8(&key)
                            );
                        }
                        pos += skip;
                    }
                    _ => {
                        bail!(
                            "Unsupported YAA1 field kind '{}' for key {:?}",
                            kind as char,
                            std::str::from_utf8(&key)
                        );
                    }
                }
            }

            let sanitized_target = rel_path.as_deref().and_then(|raw| {
                let clean = raw.trim_start_matches("./").trim_start_matches('/');
                if clean.is_empty()
                    || Path::new(clean)
                        .components()
                        .any(|c| matches!(c, std::path::Component::ParentDir))
                {
                    return None;
                }
                let full = canonical_dest.join(clean);
                if crorust_common::boundary_archive::is_path_contained(&full, &canonical_dest) {
                    Some(full)
                } else {
                    None
                }
            });

            if let Some(target_path) = sanitized_target {
                match entry_type {
                    b'D' => {
                        let _ = std::fs::create_dir_all(&target_path);
                        for (_, blen) in data_blobs {
                            std::io::copy(&mut (&mut reader).take(blen), &mut std::io::sink())?;
                        }
                    }
                    b'F' => {
                        if let Some(parent) = target_path.parent() {
                            std::fs::create_dir_all(parent)?;
                            let canon_parent = dunce::canonicalize(parent)?;
                            anyhow::ensure!(
                                crorust_common::boundary_archive::is_path_contained(
                                    &canon_parent,
                                    &canonical_dest
                                ),
                                "Security violation: YAA1 entry escapes extraction root via parent `{}`",
                                canon_parent.display()
                            );
                        }
                        if let Ok(meta) = std::fs::symlink_metadata(&target_path) {
                            if meta.file_type().is_symlink() {
                                bail!(
                                    "Security violation: YAA1 file destination `{}` is a symlink",
                                    target_path.display()
                                );
                            }
                        }
                        {
                            let mut out = File::create(&target_path)?;
                            for (blob_key, blen) in data_blobs {
                                if blob_key == *b"DAT" {
                                    std::io::copy(&mut (&mut reader).take(blen), &mut out)?;
                                } else {
                                    std::io::copy(
                                        &mut (&mut reader).take(blen),
                                        &mut std::io::sink(),
                                    )?;
                                }
                            }
                        }
                        #[cfg(unix)]
                        if let Some(mode) = file_mode {
                            use std::os::unix::fs::PermissionsExt;
                            let _ = std::fs::set_permissions(
                                &target_path,
                                std::fs::Permissions::from_mode(mode & 0o777),
                            );
                        }
                        #[cfg(not(unix))]
                        let _ = file_mode;
                    }
                    b'L' => {
                        if let Some(lnk) = link_target {
                            pending_symlinks.push((target_path, PathBuf::from(lnk)));
                        }
                        for (_, blen) in data_blobs {
                            std::io::copy(&mut (&mut reader).take(blen), &mut std::io::sink())?;
                        }
                    }
                    _ => {
                        for (_, blen) in data_blobs {
                            std::io::copy(&mut (&mut reader).take(blen), &mut std::io::sink())?;
                        }
                    }
                }
            } else {
                for (_, blen) in data_blobs {
                    std::io::copy(&mut (&mut reader).take(blen), &mut std::io::sink())?;
                }
            }
        }

        let mut created_links: Vec<(PathBuf, PathBuf)> = Vec::new();
        let mut remaining: Vec<(PathBuf, PathBuf)> = pending_symlinks;
        for _pass in 0..12 {
            if remaining.is_empty() {
                break;
            }
            let mut next_remaining = Vec::new();
            let mut made_progress = false;
            for (link_path, lnk_target) in remaining {
                let resolved_src =
                    crorust_common::boundary_archive::validate_contained_symlink_target(
                        &canonical_dest,
                        &link_path,
                        &lnk_target,
                    )?;
                if let Some(parent) = link_path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                match crorust_common::symlink::copy_symlink_entry(
                    &lnk_target,
                    &resolved_src,
                    &link_path,
                ) {
                    Ok(()) => {
                        created_links.push((lnk_target, link_path));
                        made_progress = true;
                    }
                    Err(_) => {
                        next_remaining.push((link_path, lnk_target));
                    }
                }
            }
            remaining = next_remaining;
            if !made_progress {
                break;
            }
        }
        if !remaining.is_empty() {
            tracing::warn!(
                count = remaining.len(),
                "Skipped {} unresolved/dangling YAA1 symlink(s) during extraction",
                remaining.len()
            );
        }
        crorust_common::boundary_archive::verify_extracted_symlinks_contained(
            &canonical_dest,
            &created_links,
        )?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_xar_toc_supports_payload_and_content() {
        let pkg_toc = r#"<xar><toc><file id="1"><name>Payload</name><data><offset>128</offset><length>4096</length></data></file></toc></xar>"#;
        let loc1 = ApplePkgExtractor::parse_payload_location_from_toc(pkg_toc)
            .expect("should parse .pkg Payload");
        assert_eq!(loc1.offset, 128);
        assert_eq!(loc1.length, 4096);

        let xip_toc = r#"<xar><toc><file id="1"><name>Metadata</name><data><offset>0</offset><length>64</length></data></file><file id="2"><name>Content</name><data><offset>64</offset><length>8192</length></data></file></toc></xar>"#;
        let loc2 = ApplePkgExtractor::parse_payload_location_from_toc(xip_toc)
            .expect("should parse .xip Content");
        assert_eq!(loc2.offset, 64);
        assert_eq!(loc2.length, 8192);
    }

    #[test]
    fn test_yaa1_minimal_sdk_extraction() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let yaa_file = tmp.path().join("content.yaa");
        let out_dir = tmp.path().join("out");

        let path_str = "MacOSX15.0.sdk/SDKSettings.json";
        let payload = br#"{"Version":"15.0"}"#;

        let mut body = Vec::new();
        body.extend_from_slice(b"TYP1");
        body.push(b'F');
        body.extend_from_slice(b"PATP");
        body.extend_from_slice(&(path_str.len() as u16).to_le_bytes());
        body.extend_from_slice(path_str.as_bytes());
        body.extend_from_slice(b"DATA");
        body.extend_from_slice(&(payload.len() as u16).to_le_bytes());

        let mut archive = Vec::new();
        archive.extend_from_slice(b"YAA1");
        archive.extend_from_slice(&((6 + body.len()) as u16).to_le_bytes());
        archive.extend_from_slice(&body);
        archive.extend_from_slice(payload);

        std::fs::write(&yaa_file, &archive)?;
        YaaExtractor::extract(&yaa_file, &out_dir)?;

        let extracted = out_dir.join(path_str);
        assert!(extracted.is_file());
        assert_eq!(std::fs::read(&extracted)?, payload);
        Ok(())
    }

    fn build_yaa_entry(body: &[u8], blobs: &[&[u8]]) -> Vec<u8> {
        let mut entry = Vec::new();
        entry.extend_from_slice(b"YAA1");
        entry.extend_from_slice(&((6 + body.len()) as u16).to_le_bytes());
        entry.extend_from_slice(body);
        for blob in blobs {
            entry.extend_from_slice(blob);
        }
        entry
    }

    #[test]
    fn test_yaa1_xata_before_data_writes_only_dat_and_applies_mod() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let yaa_file = tmp.path().join("xata_then_data.yaa");
        let out_dir = tmp.path().join("out");

        let path_str = "usr/bin/tool";
        let xattr_blob = b"com.apple.quarantine\x000081;deadbeef";
        let data_blob = b"#!/bin/sh\necho ok\n";

        let mut body = Vec::new();
        body.extend_from_slice(b"TYP1");
        body.push(b'F');
        body.extend_from_slice(b"PATP");
        body.extend_from_slice(&(path_str.len() as u16).to_le_bytes());
        body.extend_from_slice(path_str.as_bytes());
        body.extend_from_slice(b"MOD2");
        body.extend_from_slice(&(0o755u16).to_le_bytes());
        // XATA declared BEFORE DATA — must be sunk, not written as file contents.
        body.extend_from_slice(b"XATA");
        body.extend_from_slice(&(xattr_blob.len() as u16).to_le_bytes());
        body.extend_from_slice(b"DATA");
        body.extend_from_slice(&(data_blob.len() as u16).to_le_bytes());

        let archive = build_yaa_entry(&body, &[xattr_blob, data_blob]);
        std::fs::write(&yaa_file, &archive)?;
        YaaExtractor::extract(&yaa_file, &out_dir)?;

        let extracted = out_dir.join(path_str);
        assert!(extracted.is_file());
        assert_eq!(std::fs::read(&extracted)?, data_blob);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&extracted)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o755, "expected executable mode 0o755");
        }
        Ok(())
    }

    #[test]
    fn test_yaa1_z_flag_and_unknown_field_kind_rejection() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let out_dir = tmp.path().join("out");

        // 1. Entry with 'Z' zero-length flag followed by a second entry must not desync.
        let mut body1 = Vec::new();
        body1.extend_from_slice(b"TYP1");
        body1.push(b'F');
        body1.extend_from_slice(b"FLGZ"); // 0-byte flag
        body1.extend_from_slice(b"PATP");
        body1.extend_from_slice(&(5u16).to_le_bytes());
        body1.extend_from_slice(b"a.txt");
        body1.extend_from_slice(b"DATA");
        body1.extend_from_slice(&(5u16).to_le_bytes());

        let mut body2 = Vec::new();
        body2.extend_from_slice(b"TYP1");
        body2.push(b'F');
        body2.extend_from_slice(b"PATP");
        body2.extend_from_slice(&(5u16).to_le_bytes());
        body2.extend_from_slice(b"b.txt");
        body2.extend_from_slice(b"DATA");
        body2.extend_from_slice(&(5u16).to_le_bytes());

        let mut archive = build_yaa_entry(&body1, &[b"hello"]);
        archive.extend_from_slice(&build_yaa_entry(&body2, &[b"world"]));
        let z_file = tmp.path().join("z_flag.yaa");
        std::fs::write(&z_file, &archive)?;
        YaaExtractor::extract(&z_file, &out_dir)?;
        assert_eq!(std::fs::read(out_dir.join("a.txt"))?, b"hello");
        assert_eq!(std::fs::read(out_dir.join("b.txt"))?, b"world");

        // 2. Entry with an unknown field kind ('Q') must return Err instead of silently desyncing.
        let mut bad_body = Vec::new();
        bad_body.extend_from_slice(b"TYP1");
        bad_body.push(b'F');
        bad_body.extend_from_slice(b"UNKQ");
        let bad_archive = build_yaa_entry(&bad_body, &[]);
        let bad_file = tmp.path().join("bad_kind.yaa");
        std::fs::write(&bad_file, &bad_archive)?;
        let err = YaaExtractor::extract(&bad_file, &out_dir).unwrap_err();
        assert!(
            err.to_string().contains("Unsupported YAA1 field kind"),
            "unexpected error: {err}"
        );
        Ok(())
    }

    #[test]
    fn test_yaa1_rejects_path_traversal_and_escaping_symlink() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let out_dir = tmp.path().join("out");
        let escaped_file = tmp.path().join("escaped.txt");

        // 1. Path traversal entry `../escaped.txt` must be skipped (and its blob consumed cleanly).
        let mut trav_body = Vec::new();
        trav_body.extend_from_slice(b"TYP1");
        trav_body.push(b'F');
        trav_body.extend_from_slice(b"PATP");
        let trav_path = b"../escaped.txt";
        trav_body.extend_from_slice(&(trav_path.len() as u16).to_le_bytes());
        trav_body.extend_from_slice(trav_path);
        trav_body.extend_from_slice(b"DATA");
        trav_body.extend_from_slice(&(4u16).to_le_bytes());

        // 2. Escaping symlink `link -> ../../etc/passwd` must not be created.
        let mut sym_body = Vec::new();
        sym_body.extend_from_slice(b"TYP1");
        sym_body.push(b'L');
        sym_body.extend_from_slice(b"PATP");
        sym_body.extend_from_slice(&(4u16).to_le_bytes());
        sym_body.extend_from_slice(b"link");
        sym_body.extend_from_slice(b"LNKP");
        let sym_target = b"../../etc/passwd";
        sym_body.extend_from_slice(&(sym_target.len() as u16).to_le_bytes());
        sym_body.extend_from_slice(sym_target);

        let mut archive = build_yaa_entry(&trav_body, &[b"evil"]);
        archive.extend_from_slice(&build_yaa_entry(&sym_body, &[]));
        let yaa_file = tmp.path().join("traversal.yaa");
        std::fs::write(&yaa_file, &archive)?;
        let err = YaaExtractor::extract(&yaa_file, &out_dir)
            .expect_err("escaping symlink in YAA1 archive must fail extraction");
        assert!(
            err.to_string().contains("Security violation"),
            "unexpected error: {err}"
        );

        assert!(
            !escaped_file.exists(),
            "path traversal wrote outside destination"
        );
        assert!(
            std::fs::symlink_metadata(out_dir.join("link")).is_err(),
            "escaping symlink should not be created"
        );
        Ok(())
    }

    #[test]
    fn test_pbzx_stops_at_payload_length_ignoring_trailing_xar_metadata() -> Result<()> {
        use flate2::write::ZlibEncoder;
        use flate2::Compression;
        use std::io::Write;

        let tmp = tempfile::tempdir()?;
        let xip_path = tmp.path().join("synthetic.xip");
        let staging = tmp.path().join("staging");
        std::fs::create_dir_all(&staging)?;

        // Build a valid YAA1 payload inside a single uncompressed pbzx chunk.
        let mut yaa_body = Vec::new();
        yaa_body.extend_from_slice(b"TYP1");
        yaa_body.push(b'F');
        yaa_body.extend_from_slice(b"PATP");
        yaa_body.extend_from_slice(&(8u16).to_le_bytes());
        yaa_body.extend_from_slice(b"info.txt");
        yaa_body.extend_from_slice(b"DATA");
        yaa_body.extend_from_slice(&(2u16).to_le_bytes());
        let yaa_bytes = build_yaa_entry(&yaa_body, &[b"ok"]);

        let mut pbzx = Vec::new();
        pbzx.extend_from_slice(b"pbzx");
        pbzx.extend_from_slice(&0u64.to_be_bytes()); // flags
        pbzx.extend_from_slice(&(yaa_bytes.len() as u64).to_be_bytes()); // uncompressed_len
        pbzx.extend_from_slice(&(yaa_bytes.len() as u64).to_be_bytes()); // compressed_len (raw)
        pbzx.extend_from_slice(&yaa_bytes);

        // Trailing XAR heap entry (simulating Xcode `Metadata` XML): if read as a pbzx chunk
        // header, its big-endian bytes would decode as a multi-exabyte compressed_len and OOM!
        let trailing_metadata =
            b"<?xml version=\"1.0\"?><plist><dict><key>Version</key><string>16.0</string></dict></plist>";

        let toc_xml = format!(
            r#"<xar><toc><file id="1"><name>Content</name><data><offset>0</offset><length>{}</length></data></file><file id="2"><name>Metadata</name><data><offset>{}</offset><length>{}</length></data></file></toc></xar>"#,
            pbzx.len(),
            pbzx.len(),
            trailing_metadata.len()
        );
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(toc_xml.as_bytes())?;
        let toc_compressed = enc.finish()?;

        // Assemble minimal 28-byte XAR header + compressed TOC + heap (pbzx + trailing metadata)
        let mut xar = Vec::new();
        xar.extend_from_slice(b"xar!");
        xar.extend_from_slice(&28u16.to_be_bytes()); // header_size
        xar.extend_from_slice(&1u16.to_be_bytes()); // version
        xar.extend_from_slice(&(toc_compressed.len() as u64).to_be_bytes()); // toc_compressed_len
        xar.extend_from_slice(&(toc_xml.len() as u64).to_be_bytes()); // toc_uncompressed_len
        xar.extend_from_slice(&0u32.to_be_bytes()); // checksum algo
        xar.extend_from_slice(&toc_compressed);
        xar.extend_from_slice(&pbzx);
        xar.extend_from_slice(trailing_metadata);

        std::fs::write(&xip_path, &xar)?;
        ApplePkgExtractor::extract_xar_pbzx(&xip_path, &staging)?;

        let extracted = staging.join("unpacked").join("info.txt");
        assert!(extracted.is_file());
        assert_eq!(std::fs::read(&extracted)?, b"ok");
        Ok(())
    }

    #[test]
    fn test_cpio_rejects_escaping_symlink() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let dest = dir.path().join("out");

        // Build a minimal ODC ("070707") CPIO archive with a symlink `escape -> ../../etc/passwd`
        let name = b"escape\0";
        let target = b"../../etc/passwd";
        let trailer = b"TRAILER!!!\0";

        let mut cpio = Vec::new();
        cpio.extend_from_slice(
            format!(
                "070707000000000001{:06o}00000000000000000100000000000000000{:06o}{:011o}",
                0o120777u32,
                name.len(),
                target.len()
            )
            .as_bytes(),
        );
        cpio.extend_from_slice(name);
        cpio.extend_from_slice(target);
        cpio.extend_from_slice(
            format!(
                "07070700000000000000000000000000000000000100000000000000000{:06o}00000000000",
                trailer.len()
            )
            .as_bytes(),
        );
        cpio.extend_from_slice(trailer);

        let err = CpioExtractor::extract(std::io::Cursor::new(&cpio), &dest)
            .expect_err("CPIO extraction must reject escaping symlink");
        assert!(
            err.to_string().contains("Security violation")
                || err.to_string().contains("escapes")
                || err.to_string().contains("Symlink"),
            "unexpected error: {err}"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn test_yaa_rejects_chained_symlink_escape() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let yaa_path = dir.path().join("chained.yaa");
        let dest = dir.path().join("out");

        let mut stream = Vec::new();
        // Entry 1: symlink `a/b/link1 -> ../..`
        let mut b1 = Vec::new();
        b1.extend_from_slice(b"TYP1");
        b1.push(b'L');
        b1.extend_from_slice(b"PATP");
        b1.extend_from_slice(&(9u16.to_le_bytes()));
        b1.extend_from_slice(b"a/b/link1");
        b1.extend_from_slice(b"LNKP");
        b1.extend_from_slice(&(5u16.to_le_bytes()));
        b1.extend_from_slice(b"../..");
        stream.extend_from_slice(&build_yaa_entry(&b1, &[]));

        // Entry 2: symlink `evil -> a/b/link1/../../etc/passwd`
        let mut b2 = Vec::new();
        b2.extend_from_slice(b"TYP1");
        b2.push(b'L');
        b2.extend_from_slice(b"PATP");
        b2.extend_from_slice(&(4u16.to_le_bytes()));
        b2.extend_from_slice(b"evil");
        b2.extend_from_slice(b"LNKP");
        b2.extend_from_slice(&(26u16.to_le_bytes()));
        b2.extend_from_slice(b"a/b/link1/../../etc/passwd");
        stream.extend_from_slice(&build_yaa_entry(&b2, &[]));

        std::fs::write(&yaa_path, &stream)?;
        let err = YaaExtractor::extract(&yaa_path, &dest)
            .expect_err("YAA1 extraction must reject chained symlink escape");
        assert!(
            err.to_string().contains("Security violation")
                || err.to_string().contains("escapes")
                || err.to_string().contains("Symlink"),
            "unexpected error: {err}"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn test_unpack_cpio_does_not_fallback_on_security_violation() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cpio_path = dir.path().join("evil.cpio");
        let dest = dir.path().join("out");
        std::fs::create_dir_all(&dest)?;

        // Build an ODC CPIO archive containing an escaping symlink `escape -> /etc/passwd`
        let mut archive = Vec::new();
        let name = b"escape\0";
        let target = b"/etc/passwd";
        let hdr = format!(
            "07070700000000000112077700000000000000000100000000000000000{:06o}{:011o}",
            name.len(),
            target.len()
        );
        archive.extend_from_slice(hdr.as_bytes());
        archive.extend_from_slice(name);
        archive.extend_from_slice(target);
        let trailer_name = b"TRAILER!!!\0";
        let trailer_hdr = format!(
            "07070700000000000000000000000000000000000100000000000000000{:06o}{:011o}",
            trailer_name.len(),
            0
        );
        archive.extend_from_slice(trailer_hdr.as_bytes());
        archive.extend_from_slice(trailer_name);
        std::fs::write(&cpio_path, &archive)?;

        let err = ApplePkgExtractor::unpack_cpio_archive(&cpio_path, &dest).expect_err(
            "unpack_cpio_archive must never fall back to bsdtar/cpio on security violation",
        );
        assert!(
            ApplePkgExtractor::is_security_error(&err),
            "expected security error without fallback, got: {err:#}"
        );
        Ok(())
    }

    #[test]
    fn test_parse_payload_location_skips_directory_and_ea_offsets() {
        let toc = r#"<xar><toc>
            <file id="1"><type>directory</type><name>Payload</name></file>
            <file id="2">
                <type>file</type>
                <name>Payload</name>
                <ea><offset>10</offset><length>5</length></ea>
                <data><offset>512</offset><length>4096</length></data>
            </file>
        </toc></xar>"#;
        let loc = ApplePkgExtractor::parse_payload_location_from_toc(toc)
            .expect("must find <data> offset/length after skipping directory and <ea>");
        assert_eq!(loc.offset, 512);
        assert_eq!(loc.length, 4096);
    }

    #[test]
    fn test_extract_xar_pbzx_rejects_xz_chunk_exceeding_declared_uncompressed_len() -> Result<()> {
        use std::io::Write;

        // Compress 64 bytes with XZ, but declare uncompressed_len = 16 in the pbzx chunk header.
        let mut xz_enc = xz2::write::XzEncoder::new(Vec::new(), 1);
        xz_enc.write_all(&[0x41u8; 64])?;
        let xz_bytes = xz_enc.finish()?;

        let mut pbzx = Vec::new();
        pbzx.extend_from_slice(b"pbzx");
        pbzx.extend_from_slice(&0u64.to_be_bytes()); // flags
        pbzx.extend_from_slice(&16u64.to_be_bytes()); // declared uncompressed_len = 16 (< 64 actual)
        pbzx.extend_from_slice(&(xz_bytes.len() as u64).to_be_bytes());
        pbzx.extend_from_slice(&xz_bytes);

        let toc_xml = format!(
            r#"<xar><toc><file id="1"><type>file</type><name>Payload</name><data><offset>0</offset><length>{}</length></data></file></toc></xar>"#,
            pbzx.len()
        );
        let mut zlib_enc =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        zlib_enc.write_all(toc_xml.as_bytes())?;
        let toc_compressed = zlib_enc.finish()?;

        let mut xar = Vec::new();
        xar.extend_from_slice(b"xar!");
        xar.extend_from_slice(&28u16.to_be_bytes()); // header_size
        xar.extend_from_slice(&1u16.to_be_bytes()); // version
        xar.extend_from_slice(&(toc_compressed.len() as u64).to_be_bytes());
        xar.extend_from_slice(&(toc_xml.len() as u64).to_be_bytes());
        xar.extend_from_slice(&1u32.to_be_bytes()); // cksum_alg
        xar.extend_from_slice(&toc_compressed);
        xar.extend_from_slice(&pbzx);

        let dir = tempfile::tempdir()?;
        let pkg_path = dir.path().join("bomb.pkg");
        let staging = dir.path().join("staging");
        std::fs::write(&pkg_path, &xar)?;

        let err = ApplePkgExtractor::extract_xar_pbzx(&pkg_path, &staging)
            .expect_err("must reject XZ chunk exceeding declared uncompressed_len");
        assert!(
            ApplePkgExtractor::is_security_error(&err),
            "expected security error, got: {err:#}"
        );
        Ok(())
    }
}
