use crorust::toolchain::apple_pkg::CpioExtractor;
use std::fs;
use tempfile::tempdir;

fn make_cpio_entry(name: &str, mode: u32, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let namesize = name.len() + 1;
    let filesize = data.len();
    let hdr = format!(
        "070701{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
        0, mode, 0, 0, 1, 0, filesize, 0, 0, 0, 0, namesize, 0
    );
    out.extend_from_slice(hdr.as_bytes());
    out.extend_from_slice(name.as_bytes());
    out.push(0); // null terminator

    let header_plus_name = 110 + namesize;
    let name_pad = ((header_plus_name + 3) & !3) - header_plus_name;
    out.resize(out.len() + name_pad, 0);

    out.extend_from_slice(data);
    let data_pad = ((filesize + 3) & !3) - filesize;
    out.resize(out.len() + data_pad, 0);

    out
}

fn make_trailer() -> Vec<u8> {
    make_cpio_entry("TRAILER!!!", 0, &[])
}

#[test]
fn test_cpio_extraction_files_and_directories() {
    let mut archive = Vec::new();
    archive.extend(make_cpio_entry("usr", 0o040755, &[]));
    archive.extend(make_cpio_entry("usr/lib", 0o040755, &[]));
    archive.extend(make_cpio_entry(
        "usr/lib/libSystem.tbd",
        0o100644,
        b"--- !tapi-tbd\n",
    ));
    archive.extend(make_trailer());

    let dir = tempdir().unwrap();
    CpioExtractor::extract(&archive[..], dir.path()).expect("Extraction must succeed");

    let extracted_file = dir.path().join("usr/lib/libSystem.tbd");
    assert!(extracted_file.is_file());
    assert_eq!(
        fs::read_to_string(&extracted_file).unwrap(),
        "--- !tapi-tbd\n"
    );
}

#[test]
fn test_cpio_extraction_with_chained_symlinks() {
    let mut archive = Vec::new();
    // Simulate macOS framework structure
    // Framework.framework/Versions/A/Framework.tbd
    // Framework.framework/Versions/Current -> A
    // Framework.framework/Framework.tbd -> Versions/Current/Framework.tbd
    archive.extend(make_cpio_entry(
        "System/Library/Frameworks/Test.framework/Versions/A",
        0o040755,
        &[],
    ));
    archive.extend(make_cpio_entry(
        "System/Library/Frameworks/Test.framework/Versions/A/Test.tbd",
        0o100644,
        b"--- !tapi-tbd-v4\narchs: [arm64]\n",
    ));
    archive.extend(make_cpio_entry(
        "System/Library/Frameworks/Test.framework/Versions/Current",
        0o120777,
        b"A\0",
    ));
    archive.extend(make_cpio_entry(
        "System/Library/Frameworks/Test.framework/Test.tbd",
        0o120777,
        b"Versions/Current/Test.tbd\0",
    ));
    archive.extend(make_cpio_entry(
        "usr/lib/libc.tbd",
        0o120777,
        b"libSystem.tbd\0",
    ));
    archive.extend(make_cpio_entry(
        "usr/lib/libSystem.tbd",
        0o100644,
        b"--- !tapi-tbd\n",
    ));
    archive.extend(make_trailer());

    let dir = tempdir().unwrap();
    CpioExtractor::extract(&archive[..], dir.path()).expect("Extraction must succeed");

    // Verify framework symlink copied or linked correctly
    let top_tbd = dir
        .path()
        .join("System/Library/Frameworks/Test.framework/Test.tbd");
    assert!(top_tbd.exists(), "Test.tbd must exist on disk");
    let content = fs::read_to_string(&top_tbd).unwrap();
    assert_eq!(content, "--- !tapi-tbd-v4\narchs: [arm64]\n");

    // Verify libc.tbd resolved to libSystem.tbd
    let libc = dir.path().join("usr/lib/libc.tbd");
    assert!(libc.exists(), "libc.tbd must exist on disk");
    assert_eq!(fs::read_to_string(&libc).unwrap(), "--- !tapi-tbd\n");
}

#[test]
fn test_cpio_zip_slip_rejection() {
    let mut archive = Vec::new();
    archive.extend(make_cpio_entry(
        "../../../etc/evil.txt",
        0o100644,
        b"malicious",
    ));
    archive.extend(make_trailer());

    let dir = tempdir().unwrap();
    let res = CpioExtractor::extract(&archive[..], dir.path());
    assert!(res.is_err(), "Zip slip path must be rejected");
}

#[test]
fn test_cpio_skips_man_pages_and_docs() {
    let mut archive = Vec::new();
    // Valid SDK header
    archive.extend(make_cpio_entry(
        "usr/include/stdio.h",
        0o100644,
        b"#pragma once\n",
    ));
    // Man page that should be skipped
    archive.extend(make_cpio_entry(
        "usr/share/man/man1/clang.1",
        0o100644,
        b".TH CLANG 1\n",
    ));
    // Doc file that should be skipped
    archive.extend(make_cpio_entry(
        "usr/share/doc/clang/README.txt",
        0o100644,
        b"Documentation\n",
    ));
    archive.extend(make_trailer());

    let dir = tempdir().unwrap();
    CpioExtractor::extract(&archive[..], dir.path()).expect("Extraction must succeed");

    assert!(
        dir.path().join("usr/include/stdio.h").exists(),
        "SDK header must be extracted"
    );
    assert!(
        !dir.path().join("usr/share/man/man1/clang.1").exists(),
        "Man page must not be extracted"
    );
    assert!(
        !dir.path().join("usr/share/doc/clang/README.txt").exists(),
        "Doc file must not be extracted"
    );
}

#[test]
fn test_cpio_skips_windows_illegal_characters() {
    let mut archive = Vec::new();
    // Valid SDK file
    archive.extend(make_cpio_entry(
        "usr/lib/libtest.tbd",
        0o100644,
        b"--- !tapi-tbd\n",
    ));
    // Entry with colon ':' such as Perl manpage that causes os error 123 on Windows
    archive.extend(make_cpio_entry(
        "usr/share/man/man3/Mail::DKIM::TextWrap5.30.3pm",
        0o100644,
        b".TH MAIL 3pm\n",
    ));
    // Entry outside man/doc but with colon in filename
    archive.extend(make_cpio_entry(
        "usr/bin/tool:invalid",
        0o100644,
        b"invalid\n",
    ));
    archive.extend(make_trailer());

    let dir = tempdir().unwrap();
    CpioExtractor::extract(&archive[..], dir.path()).expect("Extraction must succeed");

    assert!(
        dir.path().join("usr/lib/libtest.tbd").exists(),
        "Valid file must be extracted"
    );
    #[cfg(windows)]
    assert!(
        !dir.path().join("usr/bin/tool:invalid").exists(),
        "Illegal colon entry must be skipped on Windows"
    );
}

fn make_odc_entry(name: &str, mode: u32, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let namesize = name.len() + 1;
    let filesize = data.len();

    // 76 bytes POSIX odc header:
    // [0..6]   c_magic    "070707"
    // [6..12]  c_dev      6 octal digits
    // [12..18] c_ino      6 octal digits
    // [18..24] c_mode     6 octal digits
    // [24..30] c_uid      6 octal digits
    // [30..36] c_gid      6 octal digits
    // [36..42] c_nlink    6 octal digits
    // [42..48] c_rdev     6 octal digits
    // [48..59] c_mtime    11 octal digits
    // [59..65] c_namesize 6 octal digits
    // [65..76] c_filesize 11 octal digits
    let hdr = format!(
        "070707{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:011o}{:06o}{:011o}",
        0, 0, mode, 0, 0, 1, 0, 0, namesize, filesize
    );
    assert_eq!(hdr.len(), 76);
    out.extend_from_slice(hdr.as_bytes());
    out.extend_from_slice(name.as_bytes());
    out.push(0); // null terminator

    // POSIX odc format has no alignment padding
    out.extend_from_slice(data);
    out
}

fn make_odc_trailer() -> Vec<u8> {
    make_odc_entry("TRAILER!!!", 0, &[])
}

#[test]
fn test_cpio_odc_extraction_files_and_directories() {
    let mut archive = Vec::new();
    archive.extend(make_odc_entry("usr", 0o040755, &[]));
    archive.extend(make_odc_entry("usr/lib", 0o040755, &[]));
    archive.extend(make_odc_entry(
        "usr/lib/libSystem.tbd",
        0o100644,
        b"--- !tapi-tbd\n",
    ));
    archive.extend(make_odc_trailer());

    let dir = tempdir().unwrap();
    CpioExtractor::extract(&archive[..], dir.path()).expect("ODC Extraction must succeed");

    let extracted_file = dir.path().join("usr/lib/libSystem.tbd");
    assert!(extracted_file.is_file());
    assert_eq!(
        fs::read_to_string(&extracted_file).unwrap(),
        "--- !tapi-tbd\n"
    );
}

#[test]
fn test_cpio_odc_extraction_with_chained_symlinks() {
    let mut archive = Vec::new();
    // Simulate macOS framework structure under ODC:
    // Framework.framework/Versions/A/Framework.tbd
    // Framework.framework/Versions/Current -> A
    // Framework.framework/Framework.tbd -> Versions/Current/Framework.tbd
    archive.extend(make_odc_entry(
        "System/Library/Frameworks/ApplicationServices.framework/Versions/A",
        0o040755,
        &[],
    ));
    archive.extend(make_odc_entry(
        "System/Library/Frameworks/ApplicationServices.framework/Versions/A/ApplicationServices.tbd",
        0o100644,
        b"--- !tapi-tbd-v4\narchs: [arm64]\n",
    ));
    archive.extend(make_odc_entry(
        "System/Library/Frameworks/ApplicationServices.framework/Versions/Current",
        0o120777,
        b"A\0",
    ));
    archive.extend(make_odc_entry(
        "System/Library/Frameworks/ApplicationServices.framework/ApplicationServices.tbd",
        0o120777,
        b"Versions/Current/ApplicationServices.tbd\0",
    ));
    archive.extend(make_odc_entry(
        "usr/lib/libc.tbd",
        0o120777,
        b"libSystem.tbd\0",
    ));
    archive.extend(make_odc_entry(
        "usr/lib/libSystem.tbd",
        0o100644,
        b"--- !tapi-tbd\n",
    ));
    archive.extend(make_odc_trailer());

    let dir = tempdir().unwrap();
    CpioExtractor::extract(&archive[..], dir.path()).expect("ODC Extraction must succeed");

    // Verify framework symlink copied or linked correctly
    let top_tbd = dir
        .path()
        .join("System/Library/Frameworks/ApplicationServices.framework/ApplicationServices.tbd");
    assert!(
        top_tbd.exists(),
        "ApplicationServices.tbd must exist on disk"
    );
    let content = fs::read_to_string(&top_tbd).unwrap();
    assert_eq!(content, "--- !tapi-tbd-v4\narchs: [arm64]\n");

    // Verify libc.tbd resolved to libSystem.tbd
    let libc = dir.path().join("usr/lib/libc.tbd");
    assert!(libc.exists(), "libc.tbd must exist on disk");
    assert_eq!(fs::read_to_string(&libc).unwrap(), "--- !tapi-tbd\n");
}

#[test]
fn test_cpio_odc_zip_slip_rejection() {
    let mut archive = Vec::new();
    archive.extend(make_odc_entry(
        "../../../etc/evil.txt",
        0o100644,
        b"malicious",
    ));
    archive.extend(make_odc_trailer());

    let dir = tempdir().unwrap();
    let res = CpioExtractor::extract(&archive[..], dir.path());
    assert!(res.is_err(), "Zip slip path in ODC must be rejected");
}

fn make_odc_entry_with_ino(name: &str, ino: u64, mode: u32, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let namesize = name.len() + 1;
    let filesize = data.len();

    let hdr = format!(
        "070707{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:011o}{:06o}{:011o}",
        0, ino, mode, 0, 0, 1, 0, 0, namesize, filesize
    );
    assert_eq!(hdr.len(), 76);
    out.extend_from_slice(hdr.as_bytes());
    out.extend_from_slice(name.as_bytes());
    out.push(0); // null terminator

    out.extend_from_slice(data);
    out
}

#[test]
fn test_cpio_windows_backslash_paths() {
    let mut archive = Vec::new();
    archive.extend(make_odc_entry(
        r".\usr\bin\clang",
        0o100755,
        b"#!/bin/sh\necho clang",
    ));
    archive.extend(make_odc_trailer());

    let dir = tempdir().unwrap();
    CpioExtractor::extract(&archive[..], dir.path()).expect("ODC Extraction must succeed");

    let extracted_file = dir.path().join("usr").join("bin").join("clang");
    assert!(extracted_file.is_file());
    assert_eq!(
        fs::read_to_string(&extracted_file).unwrap(),
        "#!/bin/sh\necho clang"
    );
}

#[test]
fn test_cpio_hardlink_extraction() {
    let mut archive = Vec::new();
    // First entry has content and non-zero ino
    archive.extend(make_odc_entry_with_ino(
        "usr/lib/libSystem.B.dylib",
        12345,
        0o100755,
        b"libSystem-payload-binary-bytes",
    ));
    // Hard link entry has filesize == 0 and matching ino
    archive.extend(make_odc_entry_with_ino(
        "usr/lib/libSystem.dylib",
        12345,
        0o100755,
        &[],
    ));
    archive.extend(make_odc_trailer());

    let dir = tempdir().unwrap();
    CpioExtractor::extract(&archive[..], dir.path()).expect("Hard link extraction must succeed");

    let hardlink = dir.path().join("usr/lib/libSystem.dylib");
    assert!(hardlink.is_file(), "Hard link file must exist on disk");
    assert_eq!(
        fs::read(&hardlink).unwrap(),
        b"libSystem-payload-binary-bytes"
    );
}

#[test]
fn test_cpio_framework_tbd_materialization() {
    let mut archive = Vec::new();

    // Directory: System/Library/Frameworks/CoreGraphics.framework/Versions/A
    archive.extend(make_odc_entry(
        "System/Library/Frameworks/CoreGraphics.framework/Versions/A",
        0o040755,
        &[],
    ));

    // File: System/Library/Frameworks/CoreGraphics.framework/Versions/A/CoreGraphics.tbd
    let tbd_content = b"--- !tapi-tbd\ntbd-version: 4\ntargets: [arm64-macos]\ninstall-name: '/System/Library/Frameworks/CoreGraphics.framework/Versions/A/CoreGraphics'\n";
    archive.extend(make_odc_entry(
        "System/Library/Frameworks/CoreGraphics.framework/Versions/A/CoreGraphics.tbd",
        0o100644,
        tbd_content,
    ));

    // Symlink: System/Library/Frameworks/CoreGraphics.framework/Versions/Current -> A
    archive.extend(make_odc_entry(
        "System/Library/Frameworks/CoreGraphics.framework/Versions/Current",
        0o120777,
        b"A\0",
    ));

    // Symlink: System/Library/Frameworks/CoreGraphics.framework/CoreGraphics.tbd -> Versions/Current/CoreGraphics.tbd
    archive.extend(make_odc_entry(
        "System/Library/Frameworks/CoreGraphics.framework/CoreGraphics.tbd",
        0o120777,
        b"Versions/Current/CoreGraphics.tbd\0",
    ));

    archive.extend(make_odc_trailer());

    let dir = tempdir().unwrap();
    CpioExtractor::extract(&archive[..], dir.path()).expect("Extraction must succeed");

    let top_tbd = dir
        .path()
        .join("System/Library/Frameworks/CoreGraphics.framework/CoreGraphics.tbd");
    assert!(top_tbd.exists(), "CoreGraphics.tbd must exist on disk");

    let content = fs::read(&top_tbd).unwrap();
    assert_eq!(
        content, tbd_content,
        "CoreGraphics.tbd must contain actual TBD content, not a symlink path string"
    );
}

#[test]
fn test_cpio_self_referential_directory_symlink_does_not_overflow_stack() {
    let mut archive = Vec::new();
    // Reproduces Ruby.framework/Versions/2.6/Headers/ruby/ruby -> . in MacOSX14.5.sdk
    archive.extend(make_odc_entry(
        "System/Library/Frameworks/Ruby.framework/Versions/2.6/Headers/ruby",
        0o040755,
        &[],
    ));
    archive.extend(make_odc_entry(
        "System/Library/Frameworks/Ruby.framework/Versions/2.6/Headers/ruby/ruby.h",
        0o100644,
        b"#define RUBY_H 1\n",
    ));
    archive.extend(make_odc_entry(
        "System/Library/Frameworks/Ruby.framework/Versions/2.6/Headers/ruby/ruby",
        0o120777,
        b".\0",
    ));
    archive.extend(make_odc_trailer());

    let dir = tempdir().unwrap();
    CpioExtractor::extract(&archive[..], dir.path())
        .expect("Self-referential symlink extraction must not overflow stack");

    let header = dir
        .path()
        .join("System/Library/Frameworks/Ruby.framework/Versions/2.6/Headers/ruby/ruby.h");
    assert!(header.is_file());
}

#[test]
fn test_find_named_sdk_directory_prefers_exact_match() {
    let dir = tempdir().unwrap();
    let root = dir.path();

    // Create MacOSX14.5.sdk
    let v_sdk = root.join("MacOSX14.5.sdk");
    fs::create_dir_all(v_sdk.join("usr/lib")).unwrap();

    // Create MacOSX.sdk
    let exact_sdk = root.join("MacOSX.sdk");
    fs::create_dir_all(exact_sdk.join("usr/lib")).unwrap();

    let found =
        crorust::toolchain::apple_pkg::ApplePkgExtractor::find_named_sdk_directory(root, "MacOSX")
            .expect("Must find SDK directory");

    assert_eq!(found, exact_sdk, "Exact MacOSX.sdk match must be preferred");
}

#[test]
fn test_find_named_sdk_directory_resolves_versioned_sdk() {
    let dir = tempdir().unwrap();
    let root = dir.path();

    let v_sdk = root.join("MacOSX15.5.sdk");
    fs::create_dir_all(v_sdk.join("usr/lib")).unwrap();

    let found =
        crorust::toolchain::apple_pkg::ApplePkgExtractor::find_named_sdk_directory(root, "MacOSX")
            .expect("Must find versioned SDK directory");

    assert_eq!(found, v_sdk);
}

#[test]
fn test_extract_sdk_version_parses_semantic_tuples() {
    use crorust::toolchain::apple_pkg::ApplePkgExtractor;

    assert_eq!(
        ApplePkgExtractor::extract_sdk_version("MacOSX15.5.sdk", "MacOSX"),
        Some((15, 5))
    );
    assert_eq!(
        ApplePkgExtractor::extract_sdk_version("MacOSX14.0.sdk", "MacOSX"),
        Some((14, 0))
    );
    assert_eq!(
        ApplePkgExtractor::extract_sdk_version("MacOSX14.sdk", "MacOSX"),
        Some((14, 0))
    );
    assert_eq!(
        ApplePkgExtractor::extract_sdk_version("MacOSX9.0.sdk", "MacOSX"),
        Some((9, 0))
    );
    assert_eq!(
        ApplePkgExtractor::extract_sdk_version("NotAnSdk", "MacOSX"),
        None
    );
}

#[test]
fn test_find_named_sdk_directory_orders_versioned_sdks_semantically() {
    let dir = tempdir().unwrap();
    let root = dir.path();

    // Create MacOSX9.0.sdk, MacOSX14.5.sdk, MacOSX15.5.sdk
    let sdk9 = root.join("MacOSX9.0.sdk");
    fs::create_dir_all(sdk9.join("usr/lib")).unwrap();

    let sdk14 = root.join("MacOSX14.5.sdk");
    fs::create_dir_all(sdk14.join("usr/lib")).unwrap();

    let sdk15 = root.join("MacOSX15.5.sdk");
    fs::create_dir_all(sdk15.join("usr/lib")).unwrap();

    let found =
        crorust::toolchain::apple_pkg::ApplePkgExtractor::find_named_sdk_directory(root, "MacOSX")
            .expect("Must find versioned SDK directory");

    assert_eq!(found, sdk15, "15.5 must be selected over 14.5 and 9.0");
}

#[cfg(unix)]
#[test]
fn test_extract_sdk_canonicalizes_symlinked_source_properly() {
    let dir = tempdir().unwrap();
    let staging = dir.path().join("staging");
    let dest = dir.path().join("dest");

    // Construct realistic Apple package directory tree
    let sdks_dir = staging.join("Library/Developer/CommandLineTools/SDKs");
    let real_sdk = sdks_dir.join("MacOSX15.5.sdk");
    fs::create_dir_all(real_sdk.join("usr/lib")).unwrap();
    fs::create_dir_all(real_sdk.join("System/Library/Frameworks")).unwrap();
    fs::write(real_sdk.join("SDKSettings.plist"), b"<plist></plist>").unwrap();
    fs::write(real_sdk.join("usr/lib/libSystem.tbd"), b"archs: [arm64]\n").unwrap();

    // Create relative symlink MacOSX.sdk -> MacOSX15.5.sdk as found in Apple CLT packages
    let symlink_sdk = sdks_dir.join("MacOSX.sdk");
    std::os::unix::fs::symlink("MacOSX15.5.sdk", &symlink_sdk).unwrap();

    // Run find_named_sdk_directory: should find MacOSX.sdk
    let found = crorust::toolchain::apple_pkg::ApplePkgExtractor::find_named_sdk_directory(
        &staging, "MacOSX",
    )
    .expect("Must find SDK directory");

    assert_eq!(found, symlink_sdk);
    assert!(found.is_symlink());

    // Canonicalize found SDK source
    let canonical = dunce::canonicalize(&found).expect("Canonicalization must succeed");
    assert_eq!(canonical, dunce::canonicalize(&real_sdk).unwrap());

    // Move canonical directory to dest and clean up staging
    fs::rename(&canonical, &dest).unwrap();
    fs::remove_dir_all(&staging).unwrap();

    // Verify destination contains genuine files and is not broken
    assert!(dest.join("usr/lib/libSystem.tbd").is_file());
    assert!(dest.join("SDKSettings.plist").is_file());
    assert!(!dest.is_symlink());
}

fn make_xar_pkg(payload_bytes: &[u8]) -> Vec<u8> {
    use flate2::write::ZlibEncoder;
    use flate2::Compression;
    use sha1::{Digest as _, Sha1};
    use std::io::Write;

    let payload_sha1 = hex::encode(Sha1::digest(payload_bytes));
    let toc_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><xar><toc><checksum style="sha1"><offset>0</offset><size>20</size></checksum><file id="1"><name>Payload</name><data><offset>20</offset><length>{}</length><archived-checksum style="sha1">{}</archived-checksum></data></file></toc></xar>"#,
        payload_bytes.len(),
        payload_sha1
    );
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(toc_xml.as_bytes()).unwrap();
    let toc_compressed = enc.finish().unwrap();
    let toc_sha1 = Sha1::digest(&toc_compressed);

    let mut out = Vec::new();
    out.extend_from_slice(b"xar!");
    out.extend_from_slice(&28u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&(toc_compressed.len() as u64).to_be_bytes());
    out.extend_from_slice(&(toc_xml.len() as u64).to_be_bytes());
    out.extend_from_slice(&1u32.to_be_bytes()); // XAR_CKSUM_SHA1
    out.extend_from_slice(&toc_compressed);
    out.extend_from_slice(&toc_sha1);
    out.extend_from_slice(payload_bytes);
    out
}

fn make_yaa_file_entry(path: &str, data: &[u8]) -> Vec<u8> {
    // YAA1 entry: "YAA1" (4) + total_hdr_len (2 LE) + fields:
    // TYP1 (4) + 'F' (1) = 5
    // PATP (4) + path_len (2 LE) + path_bytes
    // DATB (4) + data_len (4 LE) + data_bytes (follows header)
    let mut body = Vec::new();
    body.extend_from_slice(b"TYP1F");
    body.extend_from_slice(b"PATP");
    body.extend_from_slice(&(path.len() as u16).to_le_bytes());
    body.extend_from_slice(path.as_bytes());
    body.extend_from_slice(b"DATB");
    body.extend_from_slice(&(data.len() as u32).to_le_bytes());

    let total_hdr_len = (6 + body.len()) as u16;
    let mut out = Vec::new();
    out.extend_from_slice(b"YAA1");
    out.extend_from_slice(&total_hdr_len.to_le_bytes());
    out.extend_from_slice(&body);
    out.extend_from_slice(data);
    out
}

#[test]
fn test_cpio_truncation_and_missing_trailer_rejected() {
    let mut archive = Vec::new();
    archive.extend(make_cpio_entry("usr/lib", 0o040755, &[]));
    archive.extend(make_cpio_entry(
        "usr/lib/libSystem.tbd",
        0o100644,
        b"--- !tapi-tbd\n",
    ));
    let before_trailer = archive.len();
    archive.extend(make_trailer());

    // 1. Missing TRAILER!!!
    let dir1 = tempdir().unwrap();
    let err = CpioExtractor::extract(&archive[..before_trailer], dir1.path())
        .expect_err("CPIO missing TRAILER!!! must fail");
    assert!(
        err.to_string().contains("TRAILER!!!"),
        "unexpected error: {err}"
    );

    // 2. Truncated mid-file
    let dir2 = tempdir().unwrap();
    let err = CpioExtractor::extract(&archive[..before_trailer - 6], dir2.path())
        .expect_err("CPIO truncated mid-file must fail");
    assert!(
        err.to_string().contains("Truncated"),
        "unexpected error: {err}"
    );

    // 3. Truncated mid-skipped-file (usr/share/man/... is skipped by is_skippable_sdk_entry)
    let mut skipped_archive = Vec::new();
    skipped_archive.extend(make_cpio_entry(
        "usr/share/man/man1/foo.1",
        0o100644,
        b"0123456789abcdef",
    ));
    let mid_skipped = skipped_archive.len() - 8;
    let dir3 = tempdir().unwrap();
    assert!(
        CpioExtractor::extract(&skipped_archive[..mid_skipped], dir3.path()).is_err(),
        "CPIO truncated mid-skipped-file must fail"
    );
}

#[test]
fn test_yaa_truncated_dat_and_corrupt_magic_rejected() {
    let valid_yaa = make_yaa_file_entry("usr/lib/test.tbd", b"hello-yaa-world");

    // 1. Truncated mid-DAT
    let truncated_yaa = &valid_yaa[..valid_yaa.len() - 5];
    let dir1 = tempdir().unwrap();
    let pkg1 = dir1.path().join("trunc_yaa.pkg");
    fs::write(&pkg1, make_xar_pkg(truncated_yaa)).unwrap();
    assert!(
        crorust::toolchain::ApplePkgExtractor::extract_pkg(&pkg1, &dir1.path().join("out"))
            .is_err(),
        "Truncated YAA DAT must fail"
    );

    // 2. Corrupt magic after first valid entry
    let mut corrupt_yaa = valid_yaa;
    corrupt_yaa.extend_from_slice(b"BAD!00");
    let dir2 = tempdir().unwrap();
    let pkg2 = dir2.path().join("corrupt_yaa.pkg");
    fs::write(&pkg2, make_xar_pkg(&corrupt_yaa)).unwrap();
    assert!(
        crorust::toolchain::ApplePkgExtractor::extract_pkg(&pkg2, &dir2.path().join("out"))
            .is_err(),
        "Corrupt YAA magic must fail"
    );
}

#[test]
fn test_pbzx_trailing_partial_header_and_corrupt_pkg_rejected() {
    let mut cpio = Vec::new();
    cpio.extend(make_cpio_entry("usr/lib/ok.tbd", 0o100644, b"ok"));
    cpio.extend(make_trailer());

    let mut pbzx = Vec::new();
    pbzx.extend_from_slice(b"pbzx");
    pbzx.extend_from_slice(&0u64.to_be_bytes()); // flags
    pbzx.extend_from_slice(&(cpio.len() as u64).to_be_bytes()); // uncompressed_len
    pbzx.extend_from_slice(&(cpio.len() as u64).to_be_bytes()); // compressed_len (raw)
    pbzx.extend_from_slice(&cpio);
    pbzx.extend_from_slice(&[1, 2, 3, 4, 5]); // 5 trailing bytes of truncated next chunk header

    let dir = tempdir().unwrap();
    let pkg_path = dir.path().join("trailing_pbzx.pkg");
    fs::write(&pkg_path, make_xar_pkg(&pbzx)).unwrap();
    let err =
        crorust::toolchain::ApplePkgExtractor::extract_pkg(&pkg_path, &dir.path().join("out"))
            .expect_err("PBZX with 5 trailing bytes must fail");
    assert!(
        err.to_string().contains("Truncated pbzx chunk header"),
        "unexpected error: {err}"
    );

    // CR-32: traversal inside .pkg fails directly without spawning external bsdtar/cpio
    let mut evil_cpio = Vec::new();
    evil_cpio.extend(make_cpio_entry("../../../etc/evil", 0o100644, b"bad"));
    evil_cpio.extend(make_trailer());
    let mut evil_pbzx = Vec::new();
    evil_pbzx.extend_from_slice(b"pbzx");
    evil_pbzx.extend_from_slice(&0u64.to_be_bytes());
    evil_pbzx.extend_from_slice(&(evil_cpio.len() as u64).to_be_bytes());
    evil_pbzx.extend_from_slice(&(evil_cpio.len() as u64).to_be_bytes());
    evil_pbzx.extend_from_slice(&evil_cpio);
    let evil_pkg = dir.path().join("evil.pkg");
    fs::write(&evil_pkg, make_xar_pkg(&evil_pbzx)).unwrap();
    assert!(
        crorust::toolchain::ApplePkgExtractor::extract_pkg(&evil_pkg, &dir.path().join("out2"))
            .is_err(),
        "Traversal .pkg must fail directly"
    );
}

#[test]
fn test_xar_tampered_toc_and_tampered_payload_rejected() {
    let mut cpio = Vec::new();
    cpio.extend(make_cpio_entry(
        "Library/Developer/CommandLineTools/SDKs/MacOSX.sdk",
        0o040755,
        &[],
    ));
    cpio.extend(make_cpio_entry(
        "Library/Developer/CommandLineTools/SDKs/MacOSX.sdk/SDKSettings.plist",
        0o100644,
        b"<plist/>",
    ));
    cpio.extend(make_trailer());

    let mut pbzx = Vec::new();
    pbzx.extend_from_slice(b"pbzx");
    pbzx.extend_from_slice(&0u64.to_be_bytes());
    pbzx.extend_from_slice(&(cpio.len() as u64).to_be_bytes());
    pbzx.extend_from_slice(&(cpio.len() as u64).to_be_bytes());
    pbzx.extend_from_slice(&cpio);

    let valid_xar = make_xar_pkg(&pbzx);
    let dir = tempdir().unwrap();

    // 1. Valid XAR extracts cleanly.
    let valid_pkg = dir.path().join("valid.pkg");
    fs::write(&valid_pkg, &valid_xar).unwrap();
    let out_valid = dir.path().join("out_valid");
    crorust::toolchain::ApplePkgExtractor::extract_pkg(&valid_pkg, &out_valid)
        .expect("valid XAR pkg must extract");
    assert!(out_valid.join("SDKSettings.plist").is_file());

    // 2. Tamper 1 byte in XAR TOC checksum in heap (simulating TOC tamper) -> rejected.
    let toc_len = u64::from_be_bytes(valid_xar[8..16].try_into().unwrap()) as usize;
    let heap_offset = 28 + toc_len;
    let mut bad_toc = valid_xar.clone();
    bad_toc[heap_offset] ^= 0x01;
    let bad_toc_pkg = dir.path().join("bad_toc.pkg");
    fs::write(&bad_toc_pkg, &bad_toc).unwrap();
    let err_toc = crorust::toolchain::ApplePkgExtractor::extract_pkg(
        &bad_toc_pkg,
        &dir.path().join("out_toc"),
    )
    .expect_err("tampered XAR TOC checksum must be rejected");
    assert!(
        err_toc.to_string().contains("TOC checksum mismatch"),
        "unexpected error: {err_toc:#}"
    );

    // 3. Tamper 1 byte in XAR heap Payload while leaving TOC and TOC checksum untouched -> rejected.
    let mut bad_payload = valid_xar;
    let last = bad_payload.len() - 1;
    bad_payload[last] ^= 0x01;
    let bad_payload_pkg = dir.path().join("bad_payload.pkg");
    fs::write(&bad_payload_pkg, &bad_payload).unwrap();
    let err_payload = crorust::toolchain::ApplePkgExtractor::extract_pkg(
        &bad_payload_pkg,
        &dir.path().join("out_payload"),
    )
    .expect_err("tampered XAR Payload must be rejected via archived-checksum");
    assert!(
        err_payload.to_string().contains("archived-checksum"),
        "unexpected error: {err_payload:#}"
    );
}

#[test]
fn test_yaa_rejects_parent_traversal_and_ancestor_symlink_copy() {
    // 1. Parent traversal `../escape` must return Err, never silently skip.
    let dir1 = tempdir().unwrap();
    let trav_yaa = make_yaa_file_entry("../escape", b"evil");
    let pkg1 = dir1.path().join("trav.pkg");
    fs::write(&pkg1, make_xar_pkg(&trav_yaa)).unwrap();
    let out1 = dir1.path().join("out1");
    let err1 = crorust::toolchain::ApplePkgExtractor::extract_pkg(&pkg1, &out1)
        .expect_err("YAA ../escape must be rejected");
    assert!(
        !dir1.path().join("escape").exists(),
        "../escape must never be written outside destination: {err1:#}"
    );

    // 2. Ancestor symlink `sub -> ..` followed by `sub/escape.txt` must return Err.
    let dir2 = tempdir().unwrap();
    let mut sym_body = Vec::new();
    sym_body.extend_from_slice(b"TYP1L");
    sym_body.extend_from_slice(b"PATP");
    sym_body.extend_from_slice(&(3u16).to_le_bytes());
    sym_body.extend_from_slice(b"sub");
    sym_body.extend_from_slice(b"LNKP");
    sym_body.extend_from_slice(&(2u16).to_le_bytes());
    sym_body.extend_from_slice(b"..");
    let sym_hdr_len = (6 + sym_body.len()) as u16;
    let mut yaa_stream = Vec::new();
    yaa_stream.extend_from_slice(b"YAA1");
    yaa_stream.extend_from_slice(&sym_hdr_len.to_le_bytes());
    yaa_stream.extend_from_slice(&sym_body);
    yaa_stream.extend_from_slice(&make_yaa_file_entry("sub/escape.txt", b"evil"));

    let pkg2 = dir2.path().join("sym_anc.pkg");
    fs::write(&pkg2, make_xar_pkg(&yaa_stream)).unwrap();
    let out2 = dir2.path().join("out2");
    let err2 = crorust::toolchain::ApplePkgExtractor::extract_pkg(&pkg2, &out2)
        .expect_err("YAA write through escaping symlink ancestor must be rejected");
    assert!(
        !dir2.path().join("escape.txt").exists(),
        "symlink ancestor write must never escape destination: {err2:#}"
    );
}

#[test]
fn test_yaa_skips_perl_manpage_and_cpio_rejects_orphaned_hardlink_and_oversized_symlink() {
    // 1. YAA skips `MacOSX.sdk/usr/share/man/man3/B::Xref.3pm` cleanly without failing path-policy.
    let dir = tempdir().unwrap();
    let mut yaa = Vec::new();
    yaa.extend_from_slice(&make_yaa_file_entry(
        "MacOSX.sdk/usr/share/man/man3/B::Xref.3pm",
        b"manpage",
    ));
    yaa.extend_from_slice(&make_yaa_file_entry("MacOSX.sdk/usr/lib/ok.txt", b"ok"));
    let pkg = dir.path().join("man.pkg");
    fs::write(&pkg, make_xar_pkg(&yaa)).unwrap();
    let out = dir.path().join("out");
    crorust::toolchain::ApplePkgExtractor::extract_pkg(&pkg, &out)
        .expect("YAA must skip skippable Perl manpages cleanly");
    assert_eq!(fs::read(out.join("usr/lib/ok.txt")).unwrap(), b"ok");
    assert!(!out.join("usr/share/man/man3/B::Xref.3pm").exists());

    // 2. Orphaned CPIO deferred hardlink (nlink=2, filesize=0, no matching payload) fails closed.
    let mut orphan = Vec::new();
    let name = "missing_target.txt";
    let namesize = name.len() + 1;
    let hdr = format!(
        "070701{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
        42, 0o100644, 0, 0, 2, 0, 0, 0, 0, 0, 0, namesize, 0
    );
    orphan.extend_from_slice(hdr.as_bytes());
    orphan.extend_from_slice(name.as_bytes());
    orphan.push(0);
    let pad = ((110 + namesize + 3) & !3) - (110 + namesize);
    orphan.resize(orphan.len() + pad, 0);
    orphan.extend(make_trailer());
    let orphan_err = CpioExtractor::extract(&orphan[..], tempdir().unwrap().path())
        .expect_err("orphaned deferred hardlink must fail closed at TRAILER!!!");
    assert!(
        orphan_err
            .to_string()
            .contains("unresolved deferred hardlink"),
        "unexpected error: {orphan_err:#}"
    );

    // 3. CPIO symlink target > 4096 bytes rejected.
    let mut big_sym = Vec::new();
    big_sym.extend(make_cpio_entry("link", 0o120777, &vec![b'a'; 5000]));
    big_sym.extend(make_trailer());
    let sym_err = CpioExtractor::extract(&big_sym[..], tempdir().unwrap().path())
        .expect_err("symlink target > 4096 bytes must be rejected");
    assert!(
        sym_err.to_string().contains("maximum length"),
        "unexpected error: {sym_err:#}"
    );
}

#[test]
fn test_sec12_xar_toc_rejects_invalid_base64_cert() {
    let xml = r#"<xar><toc><signature style="CMS"><KeyInfo><X509Data><X509Certificate>!!!not_base64!!!</X509Certificate></X509Data></KeyInfo></signature></toc></xar>"#;
    assert!(
        crorust::parse_toc_metadata_for_fuzz(xml).is_err(),
        "invalid base64 X509Certificate must fail closed"
    );
}

#[test]
fn test_cpio_rejects_leading_unc_path_matching_skip_list() {
    let mut archive = Vec::new();
    archive.extend(make_cpio_entry(
        r"\\server\share\share\man\foo.1",
        0o100644,
        b"unc",
    ));
    archive.extend(make_trailer());
    let err = CpioExtractor::extract(&archive[..], tempdir().unwrap().path())
        .expect_err("leading UNC path matching skip list must fail closed");
    assert!(
        err.to_string().contains("UNC/device prefix"),
        "unexpected error: {err:#}"
    );
}
