//! Unpacks Apple flat packages (.pkg / XAR archives) and inflates
//! the internal CPIO or YAA1 Payload into a macOS/iOS SDK sysroot layout.

mod cpio;
pub(crate) mod xar_pbzx;
mod yaa;

pub use cpio::CpioExtractor;
pub use yaa::YaaExtractor;

use anyhow::{bail, Context, Result};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

/// Typed security error for Apple `.pkg` / `.xip` / CPIO / YAA1 extraction boundaries so
/// `ApplePkgExtractor::is_security_error` never falls through to external `bsdtar`/`cpio`
/// due to fragile substring matching.
#[derive(Debug)]
pub(crate) struct PkgSecurityError(pub(crate) String);

impl std::fmt::Display for PkgSecurityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Security violation: {}", self.0)
    }
}

impl std::error::Error for PkgSecurityError {}

pub struct ApplePkgExtractor;

pub(crate) fn copy_exact<R: std::io::Read, W: std::io::Write>(
    reader: &mut R,
    writer: &mut W,
    expected: u64,
    label: &str,
) -> Result<()> {
    let copied = std::io::copy(&mut reader.take(expected), writer)?;
    anyhow::ensure!(
        copied == expected,
        "Truncated archive entry '{label}': expected {expected} bytes, got {copied}"
    );
    Ok(())
}

/// Computes the byte count that copying `path` (file or directory tree) would materialize,
/// aborting early with [`PkgSecurityError`] if the total exceeds `remaining_budget`.
pub(crate) fn measure_copy_bytes_within_budget(
    path: &Path,
    remaining_budget: u64,
    label: &str,
) -> Result<u64> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_file() {
        let len = meta.len();
        if len > remaining_budget {
            return Err(anyhow::Error::new(PkgSecurityError(format!(
                "{label} for '{}' ({len} bytes) exceeds remaining byte budget ({remaining_budget} bytes)",
                path.display()
            ))));
        }
        return Ok(len);
    }
    if meta.file_type().is_dir() {
        let mut total: u64 = 0;
        for entry in walkdir::WalkDir::new(path).follow_links(false) {
            let entry = entry.with_context(|| {
                format!(
                    "Failed traversing `{}` while measuring {label}",
                    path.display()
                )
            })?;
            if entry.file_type().is_file() {
                let len = entry.metadata()?.len();
                total = total.checked_add(len).ok_or_else(|| {
                    anyhow::Error::new(PkgSecurityError(format!("{label} byte count overflow")))
                })?;
                if total > remaining_budget {
                    return Err(anyhow::Error::new(PkgSecurityError(format!(
                        "{label} for '{}' exceeds remaining byte budget ({remaining_budget} bytes)",
                        path.display()
                    ))));
                }
            }
        }
        return Ok(total);
    }
    Ok(0)
}

impl ApplePkgExtractor {
    /// Extracts an Apple .pkg into the target destination directory.
    pub fn extract_pkg(pkg_path: &Path, destination: &Path) -> Result<()> {
        let staging_parent = destination.parent().unwrap_or(Path::new("."));
        std::fs::create_dir_all(staging_parent)?;
        let staging = crorust_common::unique_temp_path(staging_parent, "pkg_staging");
        std::fs::create_dir_all(&staging)?;
        let _staging_guard = crorust_common::TempPathGuard::new(staging.clone());

        Self::extract_pkg_internal(pkg_path, &staging)?;

        // Locate MacOSX.sdk or MacOSX*.sdk inside staging
        let raw_sdk_source = Self::try_find_named_sdk_directory(&staging, "MacOSX")?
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
                return Err(anyhow::Error::new(PkgSecurityError(format!(
                    "Malicious or invalid SDK symlink target outside staging: `{}` -> `{}`",
                    raw_sdk_source.display(),
                    canon.display()
                ))));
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

    #[cfg(test)]
    pub(crate) fn is_security_error(err: &anyhow::Error) -> bool {
        err.chain().any(|c| {
            c.downcast_ref::<PkgSecurityError>().is_some()
                || c.downcast_ref::<crorust_common::ArchiveSecurityError>()
                    .is_some()
        })
    }

    fn extract_pkg_internal(pkg_path: &Path, staging: &Path) -> Result<()> {
        // Pure-Rust cross-platform path: parse XAR TOC, decompress pbzx payload chunks via xz2,
        // and inflate via in-tree Pure-Rust CpioExtractor or YaaExtractor.
        xar_pbzx::extract_xar_pbzx(pkg_path, staging)
    }

    pub(crate) fn unpack_payload_archive(payload_path: &Path, destination: &Path) -> Result<()> {
        let file = File::open(payload_path)?;
        let reader = std::io::BufReader::new(file);
        Self::unpack_payload_reader(reader, destination)
    }

    pub(crate) fn unpack_payload_reader<R: Read>(mut reader: R, destination: &Path) -> Result<()> {
        let mut magic = [0u8; 4];
        let mut filled = 0usize;
        while filled < magic.len() {
            let n = reader.read(&mut magic[filled..])?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        let prefix = std::io::Cursor::new(magic[..filled].to_vec());
        let chained = prefix.chain(reader);
        if filled == 4 && (&magic == b"YAA1" || &magic == b"AA01") {
            std::fs::create_dir_all(destination)?;
            return YaaExtractor::extract_reader(chained, destination);
        }
        if let Err(e) = CpioExtractor::extract(chained, destination) {
            let _ = std::fs::remove_dir_all(destination);
            return Err(e);
        }
        Ok(())
    }

    /// Rejects structurally unsafe raw SDK entry paths (NUL bytes, `..` traversal across `/` or
    /// `\`, and leading Windows drive prefixes such as `C:`) before checking skip rules, without
    /// rejecting POSIX filenames like Perl manpages (`B::Xref.3pm`) inside nested directories or
    /// valid backslash-separated relative paths matching `crorust-path-policy`.
    pub(crate) fn prevalidate_raw_sdk_path(raw_name: &str, format: &str) -> Result<String> {
        if raw_name.contains('\0') {
            return Err(anyhow::Error::new(PkgSecurityError(format!(
                "Unsafe {format} entry path `{raw_name}`: contains NUL byte"
            ))));
        }

        let mut segments = Vec::new();
        for seg in raw_name.split(['/', '\\']) {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                return Err(anyhow::Error::new(PkgSecurityError(format!(
                    "Unsafe {format} entry path `{raw_name}`: parent directory traversal ('..') is prohibited"
                ))));
            }
            segments.push(seg);
        }

        if let Some(first) = segments.first() {
            let b = first.as_bytes();
            if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
                return Err(anyhow::Error::new(PkgSecurityError(format!(
                    "Unsafe {format} entry path `{raw_name}`: Windows drive prefix is prohibited"
                ))));
            }
        }

        Ok(segments.join("/"))
    }

    /// Check if path belongs to SDK documentation or manual pages that are not needed for compiling or linking.
    pub(crate) fn is_skippable_sdk_entry(clean: &str) -> bool {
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
    pub(crate) fn has_invalid_windows_filename_chars(clean: &str) -> bool {
        clean.split(['/', '\\']).any(|segment| {
            segment
                .chars()
                .any(|c| matches!(c, ':' | '<' | '>' | '"' | '|' | '?' | '*'))
        })
    }

    #[cfg(feature = "unstable-internals")]
    pub fn find_named_sdk_directory(root: &Path, sdk_prefix: &str) -> Option<PathBuf> {
        match Self::try_find_named_sdk_directory(root, sdk_prefix) {
            Ok(found) => found,
            Err(err) => {
                tracing::warn!(
                    root = %root.display(),
                    sdk_prefix,
                    error = %err,
                    "Error scanning directory for Apple SDK"
                );
                None
            }
        }
    }

    pub(crate) fn try_find_named_sdk_directory(
        root: &Path,
        sdk_prefix: &str,
    ) -> Result<Option<PathBuf>> {
        let exact_name = format!("{sdk_prefix}.sdk");
        let mut exact_match: Option<PathBuf> = None;
        let mut versioned_matches: Vec<PathBuf> = Vec::new();

        for entry in walkdir::WalkDir::new(root) {
            let entry = entry.with_context(|| {
                format!(
                    "Failed traversing `{}` while searching for `{sdk_prefix}.sdk`",
                    root.display()
                )
            })?;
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
            return Ok(Some(exact));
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

        Ok(versioned_matches.into_iter().next())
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
        let lock_dir = sysroots_cache_dir
            .parent()
            .unwrap_or(sysroots_cache_dir)
            .join("locks");

        let install_sdk_atomically =
            |sdk_src: &Path, target_name: &str, prefer_rename: bool| -> Result<PathBuf> {
                let dest = sysroots_cache_dir.join(target_name);
                crorust_common::with_file_lock(
                    &lock_dir,
                    &format!("xcode-import-{target_name}"),
                    || {
                        let staged_sdk = crorust_common::unique_temp_path(
                            sysroots_cache_dir,
                            &format!("xcode_sdk_stage_{target_name}"),
                        );
                        let mut staged_guard =
                            crorust_common::TempPathGuard::new(staged_sdk.clone());
                        if prefer_rename {
                            std::fs::rename(sdk_src, &staged_sdk)
                                .or_else(|_| crorust_common::copy_dir_all(sdk_src, &staged_sdk))?;
                        } else {
                            crorust_common::copy_dir_all(sdk_src, &staged_sdk)?;
                        }

                        if dest.exists() {
                            std::fs::remove_dir_all(&dest).with_context(|| {
                                format!(
                                    "Failed removing prior SDK directory `{}` before replacement",
                                    dest.display()
                                )
                            })?;
                        }
                        if std::fs::rename(&staged_sdk, &dest).is_ok() {
                            staged_guard.disarm();
                        } else {
                            crorust_common::copy_dir_all(&staged_sdk, &dest)?;
                        }
                        // Stamp `.complete` atomically ONLY after the SDK tree is fully in place.
                        let complete_path = dest.join(".complete");
                        let complete_tmp = crorust_common::unique_temp_path(&dest, ".complete.tmp");
                        let mut complete_guard =
                            crorust_common::TempPathGuard::new(complete_tmp.clone());
                        std::fs::write(&complete_tmp, b"ok\n").with_context(|| {
                            format!("Failed writing staging stamp `{}`", complete_tmp.display())
                        })?;
                        crorust_common::fs::atomic_replace_file(&complete_tmp, &complete_path)?;
                        complete_guard.disarm();
                        Ok(())
                    },
                )?;
                Ok(dest)
            };

        if xcode_path.is_dir() {
            for (prefix, target_name) in [
                ("iPhoneOS", "iPhoneOS.sdk"),
                ("iPhoneSimulator", "iPhoneSimulator.sdk"),
                ("MacOSX", "MacOSX.sdk"),
            ] {
                if let Some(sdk_src) = Self::try_find_named_sdk_directory(xcode_path, prefix)? {
                    let dest = install_sdk_atomically(&sdk_src, target_name, false)?;
                    imported.push((target_name.to_string(), dest));
                }
            }
        } else if xcode_path.is_file() {
            let staging =
                crorust_common::unique_temp_path(sysroots_cache_dir, "xcode_import_staging");
            std::fs::create_dir_all(&staging)?;
            let _staging_guard = crorust_common::TempPathGuard::new(staging.clone());

            Self::extract_pkg_internal(xcode_path, &staging)
                .context("Failed extracting Xcode archive")?;

            for (prefix, target_name) in [
                ("iPhoneOS", "iPhoneOS.sdk"),
                ("iPhoneSimulator", "iPhoneSimulator.sdk"),
                ("MacOSX", "MacOSX.sdk"),
            ] {
                if let Some(sdk_src) = Self::try_find_named_sdk_directory(&staging, prefix)? {
                    let canonical_staging = dunce::canonicalize(&staging)?;
                    let real_sdk_src = dunce::canonicalize(&sdk_src)?;
                    if !crorust_common::boundary_archive::is_path_contained(
                        &real_sdk_src,
                        &canonical_staging,
                    ) {
                        return Err(anyhow::Error::new(PkgSecurityError(format!(
                            "extracted SDK `{}` resolves outside staging root `{}`",
                            real_sdk_src.display(),
                            canonical_staging.display()
                        ))));
                    }
                    let dest = install_sdk_atomically(&real_sdk_src, target_name, true)?;
                    imported.push((target_name.to_string(), dest));
                }
            }
        } else {
            bail!(
                "Specified Xcode path does not exist: {}",
                xcode_path.display()
            );
        }

        Ok(imported)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_xar_toc_supports_payload_and_content() {
        let pkg_toc = r#"<xar><toc><file id="1"><name>Payload</name><data><offset>128</offset><length>4096</length></data></file></toc></xar>"#;
        let loc1 =
            xar_pbzx::parse_payload_location_from_toc(pkg_toc).expect("should parse .pkg Payload");
        assert_eq!(loc1.offset, 128);
        assert_eq!(loc1.length, 4096);

        let xip_toc = r#"<xar><toc><file id="1"><name>Metadata</name><data><offset>0</offset><length>64</length></data></file><file id="2"><name>Content</name><data><offset>64</offset><length>8192</length></data></file></toc></xar>"#;
        let loc2 =
            xar_pbzx::parse_payload_location_from_toc(xip_toc).expect("should parse .xip Content");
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

        let pbzx_digest = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&pbzx));
        let toc_xml = format!(
            r#"<xar><toc><checksum style="sha256"><offset>0</offset><size>32</size></checksum><file id="1"><name>Content</name><data><offset>32</offset><length>{}</length><archived-checksum style="sha256">{}</archived-checksum></data></file><file id="2"><name>Metadata</name><data><offset>{}</offset><length>{}</length></data></file></toc></xar>"#,
            pbzx.len(),
            pbzx_digest,
            32 + pbzx.len(),
            trailing_metadata.len()
        );
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(toc_xml.as_bytes())?;
        let toc_compressed = enc.finish()?;
        let toc_digest = <sha2::Sha256 as sha2::Digest>::digest(&toc_compressed);

        // Assemble minimal 28-byte XAR header + compressed TOC + heap (toc_digest + pbzx + trailing metadata)
        let mut xar = Vec::new();
        xar.extend_from_slice(b"xar!");
        xar.extend_from_slice(&28u16.to_be_bytes()); // header_size
        xar.extend_from_slice(&1u16.to_be_bytes()); // version
        xar.extend_from_slice(&(toc_compressed.len() as u64).to_be_bytes()); // toc_compressed_len
        xar.extend_from_slice(&(toc_xml.len() as u64).to_be_bytes()); // toc_uncompressed_len
        xar.extend_from_slice(&3u32.to_be_bytes()); // SHA-256 checksum algo
        xar.extend_from_slice(&toc_compressed);
        xar.extend_from_slice(&toc_digest);
        xar.extend_from_slice(&pbzx);
        xar.extend_from_slice(trailing_metadata);

        std::fs::write(&xip_path, &xar)?;
        xar_pbzx::extract_xar_pbzx(&xip_path, &staging)?;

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

        let err = ApplePkgExtractor::unpack_payload_archive(&cpio_path, &dest).expect_err(
            "unpack_payload_archive must never fall back to bsdtar/cpio on security violation",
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
        let loc = xar_pbzx::parse_payload_location_from_toc(toc)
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

        let err = xar_pbzx::extract_xar_pbzx(&pkg_path, &staging)
            .expect_err("must reject XZ chunk exceeding declared uncompressed_len");
        assert!(
            ApplePkgExtractor::is_security_error(&err),
            "expected security error, got: {err:#}"
        );
        Ok(())
    }

    fn push_odc_entry(buf: &mut Vec<u8>, ino: u64, mode: u32, name: &str, data: &[u8]) {
        let name_nul_len = name.len() + 1;
        let hdr = format!(
            "070707000000{:06o}{:06o}00000000000000000100000000000000000{:06o}{:011o}",
            ino,
            mode,
            name_nul_len,
            data.len()
        );
        buf.extend_from_slice(hdr.as_bytes());
        buf.extend_from_slice(name.as_bytes());
        buf.push(0);
        buf.extend_from_slice(data);
    }

    #[test]
    fn test_cpio_bomb_returns_pkg_security_error_without_bsdtar_fallback() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cpio_path = dir.path().join("bomb.cpio");
        let dest = dir.path().join("out");
        std::fs::create_dir_all(&dest)?;

        // Declare a 5 GiB regular file in the ODC header (exceeds SDK_ARCHIVE.max_entry_bytes = 4 GiB)
        // without needing 5 GiB of payload bytes on disk.
        let five_gib: u64 = 5 * 1024 * 1024 * 1024;
        let name = b"huge.bin\0";
        let hdr = format!(
            "07070700000000000110064400000000000000000100000000000000000{:06o}{:011o}",
            name.len(),
            five_gib
        );
        let mut archive = Vec::new();
        archive.extend_from_slice(hdr.as_bytes());
        archive.extend_from_slice(name);
        std::fs::write(&cpio_path, &archive)?;

        let err = ApplePkgExtractor::unpack_payload_archive(&cpio_path, &dest)
            .expect_err("oversized CPIO entry must fail without falling back to bsdtar/cpio");
        assert!(
            ApplePkgExtractor::is_security_error(&err),
            "expected typed security error, got: {err:#}"
        );
        assert!(
            err.chain()
                .any(|c| c.downcast_ref::<PkgSecurityError>().is_some()),
            "expected PkgSecurityError in error chain, got: {err:#}"
        );
        Ok(())
    }

    #[test]
    fn test_cpio_hardlink_copy_enforces_max_total_bytes() -> Result<()> {
        let payload = [0x41u8; 64];
        let mut archive = Vec::new();
        push_odc_entry(&mut archive, 42, 0o100644, "a.bin", &payload);
        push_odc_entry(&mut archive, 42, 0o100644, "b.bin", &[]);
        push_odc_entry(&mut archive, 42, 0o100644, "c.bin", &[]);
        push_odc_entry(&mut archive, 0, 0, "TRAILER!!!", &[]);

        // With max_total_bytes = 100 and OS hardlinks disabled (forcing copy fallback),
        // extracting a.bin (64 B) + copying b.bin (64 B) = 128 B > 100 B must fail with PkgSecurityError.
        let dir_fail = tempfile::tempdir()?;
        let tight_limits = crorust_common::ArchiveExtractionLimits {
            max_entry_bytes: 100,
            max_total_bytes: 100,
            max_entries: 10,
        };
        let err = CpioExtractor::extract_with_limits_for_test(
            std::io::Cursor::new(&archive),
            dir_fail.path(),
            tight_limits,
            false,
        )
        .expect_err("hardlink copy fallback exceeding max_total_bytes must fail");
        assert!(
            ApplePkgExtractor::is_security_error(&err),
            "expected PkgSecurityError, got: {err:#}"
        );

        // With max_total_bytes = 192 (3 * 64), all three copies must succeed.
        let dir_ok = tempfile::tempdir()?;
        let sufficient_limits = crorust_common::ArchiveExtractionLimits {
            max_entry_bytes: 100,
            max_total_bytes: 192,
            max_entries: 10,
        };
        CpioExtractor::extract_with_limits_for_test(
            std::io::Cursor::new(&archive),
            dir_ok.path(),
            sufficient_limits,
            false,
        )?;
        assert_eq!(std::fs::read(dir_ok.path().join("a.bin"))?, payload);
        assert_eq!(std::fs::read(dir_ok.path().join("b.bin"))?, payload);
        assert_eq!(std::fs::read(dir_ok.path().join("c.bin"))?, payload);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn test_cpio_and_yaa1_zero_mode_keep_readable_permissions() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        // 1. CPIO ODC entry with regular-file type (0o100000) and 0o000 permission bits.
        let dir = tempfile::tempdir()?;
        let cpio_out = dir.path().join("cpio_out");
        let name = b"zero_cpio.txt\0";
        let payload = b"cpio-zero-mode";
        let trailer = b"TRAILER!!!\0";
        let mut cpio = Vec::new();
        cpio.extend_from_slice(
            format!(
                "070707000000000001{:06o}00000000000000000100000000000000000{:06o}{:011o}",
                0o100000u32,
                name.len(),
                payload.len()
            )
            .as_bytes(),
        );
        cpio.extend_from_slice(name);
        cpio.extend_from_slice(payload);
        cpio.extend_from_slice(
            format!(
                "07070700000000000000000000000000000000000100000000000000000{:06o}00000000000",
                trailer.len()
            )
            .as_bytes(),
        );
        cpio.extend_from_slice(trailer);

        CpioExtractor::extract(std::io::Cursor::new(&cpio), &cpio_out)?;
        let cpio_file = cpio_out.join("zero_cpio.txt");
        let cpio_mode = std::fs::metadata(&cpio_file)?.permissions().mode() & 0o777;
        assert_ne!(cpio_mode, 0, "CPIO mode 0 must not create a 0000 file");
        assert_eq!(std::fs::read(&cpio_file)?, payload);

        // 2. YAA1 entry with MOD2 = 0x0000.
        let yaa_file = dir.path().join("zero_mode.yaa");
        let yaa_out = dir.path().join("yaa_out");
        let path_str = "zero_yaa.txt";
        let yaa_payload = b"yaa-zero-mode";
        let mut body = Vec::new();
        body.extend_from_slice(b"TYP1");
        body.push(b'F');
        body.extend_from_slice(b"PATP");
        body.extend_from_slice(&(path_str.len() as u16).to_le_bytes());
        body.extend_from_slice(path_str.as_bytes());
        body.extend_from_slice(b"MOD2");
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(b"DATA");
        body.extend_from_slice(&(yaa_payload.len() as u16).to_le_bytes());

        let yaa_bytes = build_yaa_entry(&body, &[yaa_payload]);
        std::fs::write(&yaa_file, &yaa_bytes)?;
        YaaExtractor::extract(&yaa_file, &yaa_out)?;
        let yaa_extracted = yaa_out.join(path_str);
        let yaa_mode = std::fs::metadata(&yaa_extracted)?.permissions().mode() & 0o777;
        assert_ne!(yaa_mode, 0, "YAA1 mode 0 must not create a 0000 file");
        assert_eq!(std::fs::read(&yaa_extracted)?, yaa_payload);

        Ok(())
    }
}
