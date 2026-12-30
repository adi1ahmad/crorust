use anyhow::{Context, Result};
use std::fs::File;
use std::io::{Cursor, Read, Seek, Write};
use std::path::{Path, PathBuf};
use zip::read::ZipArchive;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, System, ZipWriter};

pub use crate::path::{is_path_contained, normalize_for_containment};

/// Typed security error emitted by archive boundary checks (traversal, symlink escapes,
/// entry limits, or disallowed entry types) so callers can reliably distinguish security
/// violations from transient I/O or format errors via `anyhow::Error::chain()`.
#[derive(Debug)]
pub struct ArchiveSecurityError(pub String);

impl std::fmt::Display for ArchiveSecurityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Security violation: {}", self.0)
    }
}

impl std::error::Error for ArchiveSecurityError {}

impl From<crorust_path_policy::PathPolicyError> for ArchiveSecurityError {
    fn from(err: crorust_path_policy::PathPolicyError) -> Self {
        Self(err.to_string())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EntryCompressionStrategy {
    CompressedDeflate,
    StoredBoundaryAligned(u32),
}

impl EntryCompressionStrategy {
    pub fn boundary_alignment(self) -> u32 {
        match self {
            Self::CompressedDeflate => 1,
            Self::StoredBoundaryAligned(align) => align,
        }
    }

    pub fn is_stored(self) -> bool {
        matches!(self, Self::StoredBoundaryAligned(_))
    }

    pub fn resolved_compression_method(self) -> CompressionMethod {
        match self {
            Self::CompressedDeflate => CompressionMethod::Deflated,
            Self::StoredBoundaryAligned(_) => CompressionMethod::Stored,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArchiveEntryOptions {
    Unaligned,
    Aligned(u16),
    Compressed,
}

impl ArchiveEntryOptions {
    pub fn boundary_alignment(&self) -> u16 {
        match self {
            Self::Aligned(boundary) => *boundary,
            _ => 1,
        }
    }
}

impl From<ArchiveEntryOptions> for EntryCompressionStrategy {
    fn from(opts: ArchiveEntryOptions) -> Self {
        match opts {
            ArchiveEntryOptions::Compressed => EntryCompressionStrategy::CompressedDeflate,
            ArchiveEntryOptions::Aligned(align) => {
                EntryCompressionStrategy::StoredBoundaryAligned(align as u32)
            }
            ArchiveEntryOptions::Unaligned => EntryCompressionStrategy::StoredBoundaryAligned(1),
        }
    }
}

/// Maximum multi-pass convergence iterations for deferred symlink materialization.
pub const MAX_SYMLINK_PASSES: usize = 16;

#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveExtractionLimits {
    pub max_entry_bytes: u64,
    pub max_total_bytes: u64,
    pub max_entries: usize,
}

impl ArchiveExtractionLimits {
    /// Creates custom archive extraction limits.
    pub const fn new(max_entry_bytes: u64, max_total_bytes: u64, max_entries: usize) -> Self {
        Self {
            max_entry_bytes,
            max_total_bytes,
            max_entries,
        }
    }

    /// Default limits suitable for AARs, JARs, APKs, and normal packages.
    pub const DEFAULT: Self = Self {
        max_entry_bytes: 512 * 1024 * 1024,      // 512 MiB per entry
        max_total_bytes: 2 * 1024 * 1024 * 1024, // 2 GiB total
        max_entries: 100_000,
    };

    /// Generous limits for multi-GB SDK archives (Android NDK, Xcode SDKs, JDKs).
    pub const SDK_ARCHIVE: Self = Self {
        max_entry_bytes: 4 * 1024 * 1024 * 1024,  // 4 GiB per entry
        max_total_bytes: 16 * 1024 * 1024 * 1024, // 16 GiB total
        max_entries: 500_000,
    };

    /// Tight limits for embedded or local project template archives.
    pub const TEMPLATE_ARCHIVE: Self = Self {
        max_entry_bytes: 16 * 1024 * 1024, // 16 MiB per entry
        max_total_bytes: 64 * 1024 * 1024, // 64 MiB total
        max_entries: 1_000,
    };

    /// Tight limits for Maven AAR/JAR dependencies whose entries are rewritten in memory
    /// (classpath deduplication and filtered-JAR synthesis). Bounds RAM growth from zip
    /// bombs while still covering large legitimate Android library archives.
    pub const AAR_DEPENDENCY: Self = Self {
        max_entry_bytes: 64 * 1024 * 1024,  // 64 MiB per entry
        max_total_bytes: 256 * 1024 * 1024, // 256 MiB total
        max_entries: 50_000,
    };
}

impl Default for ArchiveExtractionLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Stateful budget tracker enforcing `ArchiveExtractionLimits` (entry count, per-entry
/// byte cap, and cumulative extracted byte cap) across ZIP, TAR, CPIO, and YAA extractors.
#[derive(Debug, Clone)]
pub struct ExtractionLimitTracker {
    limits: ArchiveExtractionLimits,
    entry_count: usize,
    total_extracted: u64,
}

impl ExtractionLimitTracker {
    pub const fn new(limits: ArchiveExtractionLimits) -> Self {
        Self {
            limits,
            entry_count: 0,
            total_extracted: 0,
        }
    }

    pub const fn limits(&self) -> ArchiveExtractionLimits {
        self.limits
    }

    pub const fn entry_count(&self) -> usize {
        self.entry_count
    }

    pub const fn total_extracted(&self) -> u64 {
        self.total_extracted
    }

    /// Checks a preflight total entry count (e.g. from a ZIP central directory) without
    /// mutating the internal counter.
    pub fn check_entry_count(
        &self,
        count: usize,
        context: &str,
    ) -> std::result::Result<(), ArchiveSecurityError> {
        if count > self.limits.max_entries {
            return Err(ArchiveSecurityError(format!(
                "{context} entry count {count} exceeds limit {}",
                self.limits.max_entries
            )));
        }
        Ok(())
    }

    /// Increments the entry counter by one and returns `ArchiveSecurityError` if `max_entries`
    /// is exceeded.
    pub fn record_entry(&mut self, context: &str) -> std::result::Result<(), ArchiveSecurityError> {
        let next = self.entry_count.saturating_add(1);
        self.check_entry_count(next, context)?;
        self.entry_count = next;
        Ok(())
    }

    /// Returns the remaining cumulative byte budget before `max_total_bytes` is exceeded.
    pub fn remaining_total_bytes(
        &self,
        context: &str,
    ) -> std::result::Result<u64, ArchiveSecurityError> {
        self.limits
            .max_total_bytes
            .checked_sub(self.total_extracted)
            .ok_or_else(|| {
                ArchiveSecurityError(format!(
                    "{context} total extracted bytes exceeded limit {}",
                    self.limits.max_total_bytes
                ))
            })
    }

    /// Returns the effective byte cap for a single entry (`min(max_entry_bytes, remaining_total)`).
    pub fn remaining_entry_cap(
        &self,
        context: &str,
    ) -> std::result::Result<u64, ArchiveSecurityError> {
        self.remaining_entry_cap_with_written(context, 0)
    }

    /// Returns the effective byte cap for the next chunk of an entry that has already written
    /// `already_written` bytes (`min(max_entry_bytes - already_written, remaining_total)`).
    pub fn remaining_entry_cap_with_written(
        &self,
        context: &str,
        already_written: u64,
    ) -> std::result::Result<u64, ArchiveSecurityError> {
        let remaining_total = self.remaining_total_bytes(context)?;
        let remaining_entry = self.limits.max_entry_bytes.saturating_sub(already_written);
        Ok(remaining_entry.min(remaining_total))
    }

    /// Verifies that adding `additional_bytes` will not overflow or exceed `max_total_bytes`,
    /// without mutating `total_extracted` (useful before a fallible copy).
    pub fn check_additional_total_bytes(
        &self,
        additional_bytes: u64,
        context: &str,
    ) -> std::result::Result<(), ArchiveSecurityError> {
        let new_total = self
            .total_extracted
            .checked_add(additional_bytes)
            .ok_or_else(|| ArchiveSecurityError(format!("{context} total byte count overflow")))?;
        if new_total > self.limits.max_total_bytes {
            return Err(ArchiveSecurityError(format!(
                "{context} total extracted bytes exceeded limit {}",
                self.limits.max_total_bytes
            )));
        }
        Ok(())
    }

    /// Records `bytes` into `total_extracted`, returning `ArchiveSecurityError` on overflow
    /// or if `max_total_bytes` is exceeded.
    pub fn record_bytes(
        &mut self,
        bytes: u64,
        context: &str,
    ) -> std::result::Result<(), ArchiveSecurityError> {
        self.check_additional_total_bytes(bytes, context)?;
        self.total_extracted += bytes;
        Ok(())
    }
}

/// Ensures no existing ancestor component between `root` and `target_dir` is a symlink.
pub fn ensure_no_symlink_ancestors(root: &Path, target_dir: &Path) -> Result<()> {
    let rel: PathBuf = match target_dir.strip_prefix(root) {
        Ok(r) => r.to_path_buf(),
        Err(_) => {
            let norm_root = crorust_path_policy::normalize_for_containment(root);
            let norm_target = crorust_path_policy::normalize_for_containment(target_dir);
            norm_target
                .strip_prefix(norm_root.as_ref())
                .map(Path::to_path_buf)
                .map_err(|_| {
                    anyhow::Error::new(ArchiveSecurityError(format!(
                        "Target '{}' escapes staging root '{}'",
                        target_dir.display(),
                        root.display()
                    )))
                })?
        }
    };
    let mut cursor = root.to_path_buf();
    for comp in rel.components() {
        if matches!(comp, std::path::Component::ParentDir) {
            return Err(anyhow::Error::new(ArchiveSecurityError(format!(
                "Target '{}' contains parent directory traversal component",
                target_dir.display()
            ))));
        }
        cursor.push(comp);
        if let Ok(meta) = std::fs::symlink_metadata(&cursor) {
            if meta.file_type().is_symlink() {
                return Err(anyhow::Error::new(ArchiveSecurityError(format!(
                    "ancestor '{}' is a symlink",
                    cursor.display()
                ))));
            }
        }
    }
    Ok(())
}

/// Maximum single-entry or archive byte offset representable in standard ZIP32.
pub const ZIP32_MAX_BYTES: u64 = u32::MAX as u64;
/// Maximum entry count representable in standard ZIP32 EOCD.
pub const ZIP32_MAX_ENTRIES: usize = u16::MAX as usize;

/// Fixed DOS epoch timestamp (`1980-01-01 00:00:00`) pinned on every ZIP entry so
/// cross-host builds remain byte-reproducible even if `zip`'s `time` feature is unified
/// into the dependency graph.
#[inline]
pub(crate) fn deterministic_zip_mtime() -> zip::DateTime {
    zip::DateTime::from_date_and_time(1980, 1, 1, 0, 0, 0).expect("1980-01-01 00:00:00 is valid")
}

pub struct AlignedArchiveSink<W: Write + Seek> {
    archive_writer: ZipWriter<W>,
    entry_count: usize,
    /// Conservative cumulative byte counter (local headers + payloads written so far)
    /// used to enforce the ZIP32 4 GiB pre-flight guard without peeking into `ZipWriter`.
    cumulative_bytes: u64,
    allow_zip64: bool,
    max_zip32_bytes: u64,
    max_zip32_entries: usize,
}

impl AlignedArchiveSink<File> {
    pub fn new_path(destination: &Path) -> Result<Self> {
        let handle = File::create(destination).with_context(|| {
            format!(
                "failed creating zip archive target at {}",
                destination.display()
            )
        })?;
        Ok(Self::new(handle))
    }

    pub fn write_file_entry(
        &mut self,
        source: &Path,
        dest: &Path,
        opts: ArchiveEntryOptions,
    ) -> Result<()> {
        let normalized = normalize_zip_entry_path(dest)?;
        let mut handle = File::open(source)
            .with_context(|| format!("failed opening entry source file {}", source.display()))?;
        self.write_entry_reader(&normalized, &mut handle, opts.into())?;
        Ok(())
    }

    pub fn write_directory_entry(
        &mut self,
        source: &Path,
        dest: &Path,
        opts: ArchiveEntryOptions,
    ) -> Result<()> {
        let normalized_prefix = normalize_zip_entry_path(dest)?;
        self.ingest_directory_recursive_with_opts(&normalized_prefix, source, opts)
    }

    /// Recursively archives `source_dir` under `prefix` WITHOUT following symlinks,
    /// preserving `.framework` symlinks (as ZIP `0o120000` symlink entries) and Unix
    /// executable permissions (`0o755` for executables and Mach-O binaries, `0o644` otherwise).
    pub fn ingest_directory_preserving_unix_metadata(
        &mut self,
        prefix: &str,
        source_dir: &Path,
        opts: ArchiveEntryOptions,
        executable_relpaths: &[&str],
    ) -> Result<()> {
        if !source_dir.is_dir() {
            return Ok(());
        }
        let canonical_root = dunce::canonicalize(source_dir)
            .with_context(|| format!("Failed to canonicalize {}", source_dir.display()))?;
        let clean_prefix = prefix.trim_matches('/');
        let mut entries: Vec<(String, PathBuf, std::fs::FileType)> = Vec::new();
        for item in walkdir::WalkDir::new(&canonical_root).follow_links(false) {
            let item = item?;
            let disk_path = item.path().to_path_buf();
            if disk_path == canonical_root {
                continue;
            }
            let ftype = item.file_type();
            if ftype.is_symlink() || ftype.is_file() {
                let rel_path = disk_path.strip_prefix(&canonical_root)?;
                let relative_name = normalize_zip_entry_path(rel_path)?;
                let qualified_name = if clean_prefix.is_empty() {
                    relative_name
                } else {
                    format!("{clean_prefix}/{relative_name}")
                };
                entries.push((qualified_name, disk_path, ftype));
            }
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        let method = EntryCompressionStrategy::from(opts).resolved_compression_method();
        for (name, path, ftype) in entries {
            if ftype.is_symlink() {
                let target = std::fs::read_link(&path).with_context(|| {
                    format!("failed reading symlink target at {}", path.display())
                })?;
                validate_contained_symlink_target(&canonical_root, &path, &target).with_context(
                    || {
                        format!(
                            "Refusing to archive escaping symlink {} -> {}",
                            path.display(),
                            target.display()
                        )
                    },
                )?;
                let target_str = target
                    .to_str()
                    .with_context(|| format!("Non-UTF-8 symlink target for {}", path.display()))?
                    .replace('\\', "/");
                let target_len = target_str.len() as u64;
                self.preflight_zip32_guard(&name, Some(target_len))?;
                // Tag entries as System::Unix so Windows hosts don't emit System::Dos,
                // which causes readers (and iOS/macOS unzippers) to ignore Unix mode bits.
                let sym_opts = self
                    .base_file_options(CompressionMethod::Stored)
                    .system(System::Unix);
                self.archive_writer
                    .add_symlink(&name, target_str, sym_opts)
                    .with_context(|| format!("failed adding symlink entry '{name}' to archive"))?;
                self.record_written_entry(&name, target_len)?;
            } else {
                let rel_in_dir = path
                    .strip_prefix(&canonical_root)?
                    .to_string_lossy()
                    .replace('\\', "/");
                let is_explicit_exec = executable_relpaths
                    .iter()
                    .any(|&e| rel_in_dir == e || rel_in_dir.ends_with(&format!("/{e}")));
                let unix_mode = detect_unix_mode_for_bundle_file(&path, is_explicit_exec);
                let file_len = std::fs::metadata(&path)
                    .with_context(|| format!("failed reading metadata for {}", path.display()))?
                    .len();
                let align_val = if let ArchiveEntryOptions::Aligned(align) = opts {
                    u64::from(align)
                } else {
                    0
                };
                self.start_entry_accounting(&name, align_val, Some(file_len))?;
                let mut file_opts = self
                    .base_file_options(method)
                    .system(System::Unix)
                    .unix_permissions(unix_mode);
                if let ArchiveEntryOptions::Aligned(align) = opts {
                    file_opts = file_opts.with_alignment(align);
                }
                self.archive_writer
                    .start_file(&name, file_opts)
                    .with_context(|| format!("failed creating zip entry '{name}'"))?;
                let mut handle = File::open(&path).with_context(|| {
                    format!("failed opening file payload at {}", path.display())
                })?;
                std::io::copy(&mut handle, self)
                    .with_context(|| format!("failed streaming payload for '{name}'"))?;
            }
        }
        Ok(())
    }

    pub fn finalize_archive(self) -> Result<()> {
        self.finalize()?;
        Ok(())
    }
}

impl AlignedArchiveSink<Cursor<Vec<u8>>> {
    pub fn in_memory() -> Self {
        Self::new(Cursor::new(Vec::new()))
    }

    pub fn finalize_archive_bytes(self) -> Result<Vec<u8>> {
        let inner_cursor = self.finalize()?;
        Ok(inner_cursor.into_inner())
    }
}

impl<W: Write + Seek> Write for AlignedArchiveSink<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.archive_writer.write(buf)?;
        self.cumulative_bytes = self.cumulative_bytes.saturating_add(n as u64);
        if !self.allow_zip64 && self.cumulative_bytes > self.max_zip32_bytes {
            return Err(std::io::Error::other(format!(
                "ZIP32 4 GiB size limit ({} bytes) exceeded while streaming entry",
                self.max_zip32_bytes
            )));
        }
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.archive_writer.flush()
    }
}

impl<W: Write + Seek> AlignedArchiveSink<W> {
    pub fn new(writer: W) -> Self {
        Self {
            archive_writer: ZipWriter::new(writer),
            entry_count: 0,
            cumulative_bytes: 0,
            allow_zip64: false,
            max_zip32_bytes: ZIP32_MAX_BYTES,
            max_zip32_entries: ZIP32_MAX_ENTRIES,
        }
    }

    /// Explicitly opts into ZIP64 (`large_file(true)`) for generic archive formats that
    /// support ZIP64. Do NOT enable on Android APKs (`apksigner` / `libziparchive` reject ZIP64).
    pub fn with_zip64(mut self, allow: bool) -> Self {
        self.allow_zip64 = allow;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_zip32_limits_for_test(mut self, max_bytes: u64, max_entries: usize) -> Self {
        self.max_zip32_bytes = max_bytes;
        self.max_zip32_entries = max_entries;
        self
    }

    fn base_file_options(&self, method: CompressionMethod) -> SimpleFileOptions {
        SimpleFileOptions::default()
            .compression_method(method)
            .last_modified_time(deterministic_zip_mtime())
            .large_file(self.allow_zip64)
    }

    fn preflight_zip32_guard(&self, entry_name: &str, additional_bytes: Option<u64>) -> Result<()> {
        if self.allow_zip64 {
            return Ok(());
        }
        anyhow::ensure!(
            self.entry_count < self.max_zip32_entries,
            "ZIP32 entry-count limit ({}) exceeded before adding '{entry_name}'. \
             Standard APK/ZIP32 containers cannot hold more than 65,535 entries; \
             for large Android apps, package with `--format aab` / Play Asset Delivery, \
             or opt into ZIP64 (`AlignedArchiveSink::with_zip64(true)`) for generic archives.",
            self.max_zip32_entries
        );
        let projected = self
            .cumulative_bytes
            .saturating_add(30)
            .saturating_add(entry_name.len() as u64)
            .saturating_add(additional_bytes.unwrap_or(0));
        anyhow::ensure!(
            projected <= self.max_zip32_bytes,
            "ZIP32 4 GiB size limit ({} bytes) exceeded before adding entry '{entry_name}' \
             (projected {projected} bytes). For Android apps exceeding 4 GiB, use Android App \
             Bundle (`--format aab`) with Play Asset Delivery rather than a monolithic APK, \
             or opt into ZIP64 (`AlignedArchiveSink::with_zip64(true)`) for generic archives.",
            self.max_zip32_bytes
        );
        Ok(())
    }

    fn record_written_entry(&mut self, entry_name: &str, written: u64) -> Result<()> {
        self.entry_count += 1;
        // Account for both the 30-byte Local File Header + filename AND the 46-byte Central
        // Directory Header + filename so cumulative_bytes matches start_entry_accounting (`[PERF-17]`).
        let header_overhead = 30u64
            .saturating_add(46)
            .saturating_add((entry_name.len() as u64).saturating_mul(2));
        self.cumulative_bytes = self
            .cumulative_bytes
            .saturating_add(header_overhead)
            .saturating_add(written);
        if !self.allow_zip64 {
            anyhow::ensure!(
                self.cumulative_bytes <= self.max_zip32_bytes,
                "ZIP32 4 GiB size limit ({} bytes) exceeded while writing '{entry_name}' \
                 ({written} bytes written). Use `--format aab` / Play Asset Delivery for large \
                 Android apps, or opt into ZIP64 for generic archives.",
                self.max_zip32_bytes
            );
        }
        Ok(())
    }

    fn start_entry_accounting(
        &mut self,
        entry_name: &str,
        alignment: u64,
        additional_bytes: Option<u64>,
    ) -> Result<()> {
        self.preflight_zip32_guard(entry_name, additional_bytes)?;
        self.entry_count += 1;
        let overhead = 30u64
            .saturating_add(46)
            .saturating_add((entry_name.len() as u64).saturating_mul(2))
            .saturating_add(alignment);
        self.cumulative_bytes = self.cumulative_bytes.saturating_add(overhead);
        if !self.allow_zip64 {
            anyhow::ensure!(
                self.cumulative_bytes <= self.max_zip32_bytes,
                "ZIP32 4 GiB size limit ({} bytes) exceeded before streaming '{entry_name}'",
                self.max_zip32_bytes
            );
        }
        Ok(())
    }

    pub fn write_entry_reader<R: Read>(
        &mut self,
        name: &str,
        reader: &mut R,
        strategy: EntryCompressionStrategy,
    ) -> Result<u64> {
        let align_val = strategy.boundary_alignment();
        let method_kind = strategy.resolved_compression_method();
        self.start_entry_accounting(name, u64::from(align_val), None)?;
        let entry_opts = self.base_file_options(method_kind);

        if align_val > 1 {
            let align_u16 = u16::try_from(align_val).with_context(|| {
                format!(
                    "ZIP entry '{name}' alignment {align_val} exceeds maximum u16 alignment (65535)"
                )
            })?;
            let entry_opts = entry_opts.with_alignment(align_u16);
            self.archive_writer
                .start_file(name, entry_opts)
                .with_context(|| {
                    format!("failed creating aligned zip item '{name}' boundary={align_val}")
                })?;
        } else {
            self.archive_writer
                .start_file(name, entry_opts)
                .with_context(|| format!("failed creating zip entry '{name}'"))?;
        }

        let written = std::io::copy(reader, self).map_err(|err| {
            if err.to_string().contains("ZIP32 4 GiB") {
                anyhow::Error::new(err)
            } else {
                anyhow::Error::new(err).context(format!("failed streaming payload for '{name}'"))
            }
        })?;
        Ok(written)
    }

    pub fn write_entry(
        &mut self,
        name: &str,
        data: &[u8],
        strategy: EntryCompressionStrategy,
    ) -> Result<()> {
        let mut cursor = std::io::Cursor::new(data);
        self.write_entry_reader(name, &mut cursor, strategy)?;
        Ok(())
    }

    pub fn ingest_directory_recursive_with_opts(
        &mut self,
        prefix: &str,
        source_dir: &Path,
        opts: ArchiveEntryOptions,
    ) -> Result<()> {
        if !source_dir.is_dir() {
            return Ok(());
        }
        let canonical_root = dunce::canonicalize(source_dir)?;
        let clean_prefix = prefix.trim_matches('/');
        let mut collected: Vec<(String, PathBuf)> = Vec::new();

        for dent in walkdir::WalkDir::new(&canonical_root).follow_links(false) {
            let dent = dent?;
            let ft = dent.file_type();
            let (is_file, resolved_path) = if ft.is_symlink() {
                let target = dunce::canonicalize(dent.path()).with_context(|| {
                    format!(
                        "Broken or unreadable symlink in archive source: {}",
                        dent.path().display()
                    )
                })?;
                if !is_path_contained(&target, &canonical_root) {
                    return Err(anyhow::Error::new(ArchiveSecurityError(format!(
                        "symlink '{}' escapes source directory",
                        dent.path().display()
                    ))));
                }
                (target.is_file(), target)
            } else {
                (ft.is_file(), dent.path().to_path_buf())
            };
            if is_file {
                let rel_path = dent.path().strip_prefix(&canonical_root)?;
                let relative_name = normalize_zip_entry_path(rel_path)?;
                let qualified_name = if clean_prefix.is_empty() {
                    relative_name
                } else {
                    format!("{clean_prefix}/{relative_name}")
                };
                collected.push((qualified_name, resolved_path));
            }
        }
        collected.sort_by(|x, y| x.0.cmp(&y.0));
        for (name, path) in collected {
            let mut handle = File::open(&path).with_context(|| {
                format!(
                    "failed opening archive source payload at {}",
                    path.display()
                )
            })?;
            self.write_entry_reader(&name, &mut handle, opts.into())?;
        }
        Ok(())
    }

    pub fn ingest_directory_recursive(&mut self, prefix: &str, source_dir: &Path) -> Result<()> {
        self.ingest_directory_recursive_with_opts(
            prefix,
            source_dir,
            ArchiveEntryOptions::Compressed,
        )
    }

    pub fn finalize(self) -> Result<W> {
        if !self.allow_zip64 {
            anyhow::ensure!(
                self.cumulative_bytes.saturating_add(22) <= self.max_zip32_bytes,
                "ZIP32 4 GiB size limit ({} bytes) exceeded at EOCD finalization",
                self.max_zip32_bytes
            );
        }
        Ok(self.archive_writer.finish()?)
    }
}

/// Extracts all entries from a ZIP archive into `destination_dir`, stripping `strip_components`
/// leading path components from each entry while enforcing Zip Slip protection, Zip Bomb limits,
/// Unix permission sanitization (`0o0777`), and safe symlink replication.
pub fn unpack_archive_stream_with_strip(
    archive_path: &Path,
    destination_dir: &Path,
    strip_components: usize,
) -> Result<()> {
    unpack_archive_stream_with_limits(
        archive_path,
        destination_dir,
        strip_components,
        ArchiveExtractionLimits::SDK_ARCHIVE,
    )
}

/// Extracts all entries from a ZIP archive into `destination_dir` under explicit `limits`.
pub fn unpack_archive_stream_with_limits(
    archive_path: &Path,
    destination_dir: &Path,
    strip_components: usize,
    limits: ArchiveExtractionLimits,
) -> Result<()> {
    let archive_file = File::open(archive_path)
        .with_context(|| format!("Failed opening ZIP archive `{}`", archive_path.display()))?;
    let mut zip_reader = ZipArchive::new(archive_file)
        .with_context(|| format!("Failed parsing ZIP archive `{}`", archive_path.display()))?;
    let mut tracker = ExtractionLimitTracker::new(limits);
    tracker.check_entry_count(zip_reader.len(), "Archive")?;
    std::fs::create_dir_all(destination_dir).with_context(|| {
        format!(
            "Failed creating destination directory `{}`",
            destination_dir.display()
        )
    })?;
    let canonical_dest = dunce::canonicalize(destination_dir).with_context(|| {
        format!(
            "Failed to canonicalize destination directory `{}`",
            destination_dir.display()
        )
    })?;
    let mut pending_symlinks: Vec<(PathBuf, PathBuf)> = Vec::new();

    let entry_count = zip_reader.len();
    for entry_idx in 0..entry_count {
        let mut entry_file = zip_reader.by_index(entry_idx)?;
        let name_string = entry_file.name()?.into_owned();
        let sanitized = crorust_path_policy::sanitize_relative_path(Path::new(&name_string))
            .map_err(|err| anyhow::Error::new(ArchiveSecurityError::from(err)))?;
        let stripped: PathBuf = sanitized.components().skip(strip_components).collect();
        if stripped.as_os_str().is_empty() {
            continue;
        }

        let output_destination = canonical_dest.join(&stripped);
        if !is_path_contained(&output_destination, &canonical_dest) {
            return Err(anyhow::Error::new(ArchiveSecurityError(format!(
                "Zip Slip path traversal detected for '{name_string}'"
            ))));
        }

        // Security: Verify existing ancestor directories are strictly contained BEFORE
        // create_dir_all so a pre-existing escaping symlink cannot create directories outside root.
        if let Some(parent) = output_destination.parent() {
            ensure_no_symlink_ancestors(&canonical_dest, parent)?;
            std::fs::create_dir_all(parent).with_context(|| {
                format!(
                    "Failed creating parent directory `{}` during extraction",
                    parent.display()
                )
            })?;
            let canon_parent = dunce::canonicalize(parent).with_context(|| {
                format!(
                    "Failed to canonicalize parent directory `{}` during extraction",
                    parent.display()
                )
            })?;
            if !is_path_contained(&canon_parent, &canonical_dest) {
                return Err(anyhow::Error::new(ArchiveSecurityError(format!(
                    "Zip Slip path traversal detected for '{name_string}' via parent directory `{}`",
                    canon_parent.display()
                ))));
            }
        }

        // Security: Reject pre-existing symlinks (including dangling ones) so File::create
        // cannot follow a dangling symlink outside canonical_dest.
        if let Ok(meta) = std::fs::symlink_metadata(&output_destination) {
            if meta.file_type().is_symlink() {
                return Err(anyhow::Error::new(ArchiveSecurityError(format!(
                    "destination `{}` is a pre-existing symlink",
                    output_destination.display()
                ))));
            }
        }
        if let Ok(canon_path) = dunce::canonicalize(&output_destination) {
            if !is_path_contained(&canon_path, &canonical_dest) {
                return Err(anyhow::Error::new(ArchiveSecurityError(format!(
                    "Zip Slip path traversal detected for '{name_string}' escaping to `{}`",
                    canon_path.display()
                ))));
            }
        }

        if entry_file.is_dir() || name_string.ends_with('/') {
            std::fs::create_dir_all(&output_destination)?;
            continue;
        }

        if let Some(unix_mode) = entry_file.unix_mode() {
            if (unix_mode & 0o170000) == 0o120000 {
                const MAX_SYMLINK_TARGET_BYTES: u64 = 4096;
                let mut link_target = Vec::new();
                entry_file
                    .take(MAX_SYMLINK_TARGET_BYTES + 1)
                    .read_to_end(&mut link_target)?;
                if link_target.len() as u64 > MAX_SYMLINK_TARGET_BYTES {
                    return Err(anyhow::Error::new(ArchiveSecurityError(format!(
                        "symlink target in '{name_string}' exceeds {MAX_SYMLINK_TARGET_BYTES} bytes"
                    ))));
                }
                let link_str = std::str::from_utf8(&link_target)?;
                pending_symlinks.push((PathBuf::from(link_str), output_destination));
                continue;
            }
        }

        let effective_cap = tracker.remaining_entry_cap("Archive")?;

        let mut out_file = crate::fs::create_file_nofollow(&output_destination)?;
        let mut limited_reader = (&mut entry_file).take(effective_cap.saturating_add(1));
        let copied = std::io::copy(&mut limited_reader, &mut out_file)?;
        if copied > effective_cap {
            drop(out_file);
            let _ = std::fs::remove_file(&output_destination);
            return Err(anyhow::Error::new(ArchiveSecurityError(format!(
                "Archive entry '{}' exceeded extraction byte limit ({} > {} bytes)",
                name_string, copied, effective_cap
            ))));
        }
        tracker.record_bytes(copied, "Archive")?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Some(unix_mode) = entry_file.unix_mode() {
                if (unix_mode & 0o170000) != 0o120000 {
                    // Strictly mask out SUID (0o4000), SGID (0o2000), and sticky (0o1000) bits.
                    // Skip mode 0 (common in Windows-created ZIPs) so files keep their OS umask default.
                    let safe_mode = unix_mode & 0o0777;
                    if safe_mode != 0 {
                        out_file
                            .set_permissions(std::fs::Permissions::from_mode(safe_mode))
                            .with_context(|| {
                                format!(
                                    "Failed setting permissions {safe_mode:#o} on extracted ZIP entry '{}'",
                                    output_destination.display()
                                )
                            })?;
                    }
                }
            }
        }
    }

    materialize_deferred_symlinks(
        &canonical_dest,
        &pending_symlinks,
        &mut tracker,
        "ZIP symlink copy",
    )?;

    Ok(())
}

/// Materializes deferred archive symlinks `(target_path, link_path)` inside `canonical_root`:
/// 1. Pre-registers all pending links in `virtual_links` so chained targets validate upfront.
/// 2. Attempts native OS symlink creation first on both Unix and Windows (charging 0 copy bytes).
/// 3. For any links requiring unprivileged copy fallback, runs a bounded multi-pass convergence
///    loop (up to `MAX_SYMLINK_HOPS` passes) with `case_fold_lookup` support so forward-referenced
///    chains (e.g. Apple `.framework` `Headers -> Versions/Current/Headers` before
///    `Versions/Current -> A`) materialize cleanly.
pub(crate) fn materialize_deferred_symlinks(
    canonical_root: &Path,
    pending_symlinks: &[(PathBuf, PathBuf)],
    tracker: &mut ExtractionLimitTracker,
    label: &str,
) -> Result<()> {
    materialize_deferred_symlinks_inner(canonical_root, pending_symlinks, tracker, label, true)
}

fn materialize_deferred_symlinks_inner(
    canonical_root: &Path,
    pending_symlinks: &[(PathBuf, PathBuf)],
    tracker: &mut ExtractionLimitTracker,
    label: &str,
    allow_native: bool,
) -> Result<()> {
    if pending_symlinks.is_empty() {
        return Ok(());
    }

    let mut virtual_links = std::collections::HashMap::with_capacity(pending_symlinks.len());
    for (target, link_path) in pending_symlinks {
        let key = if let (Some(parent), Some(name)) = (link_path.parent(), link_path.file_name()) {
            let canon_parent = dunce::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
            canon_parent.join(name)
        } else {
            link_path.clone()
        };
        let normalized_key = crorust_path_policy::normalize_for_containment(&key).into_owned();
        if virtual_links
            .insert(normalized_key, target.clone())
            .is_some()
        {
            return Err(anyhow::Error::new(ArchiveSecurityError(format!(
                "Duplicate symlink entry `{}` in {label}",
                link_path.display()
            ))));
        }
    }

    // Pre-validate every deferred symlink before unlinking or modifying any file on disk.
    for (target_path, link_path) in pending_symlinks {
        validate_contained_symlink_target_with_virtual_links(
            canonical_root,
            link_path,
            target_path,
            &virtual_links,
        )?;
    }

    let mut rollback = crate::symlink::SymlinkRollbackGuard::new();
    let mut unresolved: Vec<(PathBuf, PathBuf)> = Vec::new();

    for (target_path, link_path) in pending_symlinks {
        match std::fs::symlink_metadata(link_path) {
            Ok(existing_meta) => {
                if existing_meta.file_type().is_dir() {
                    return Err(anyhow::Error::new(ArchiveSecurityError(format!(
                        "archive symlink '{}' conflicts with an already-extracted directory",
                        link_path.display()
                    ))));
                }
                if let Err(err) = std::fs::remove_file(link_path) {
                    if err.kind() != std::io::ErrorKind::NotFound {
                        std::fs::remove_dir(link_path).with_context(|| {
                            format!(
                                "Failed removing existing file `{}` before creating symlink ({err})",
                                link_path.display()
                            )
                        })?;
                    }
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "Failed inspecting existing path `{}` before creating symlink",
                        link_path.display()
                    )
                });
            }
        }

        let resolved_src = validate_contained_symlink_target_with_virtual_links(
            canonical_root,
            link_path,
            target_path,
            &virtual_links,
        )?;

        if let Some(parent) = link_path.parent() {
            ensure_no_symlink_ancestors(canonical_root, parent)?;
            std::fs::create_dir_all(parent).with_context(|| {
                format!(
                    "Failed creating symlink parent directory `{}`",
                    parent.display()
                )
            })?;
        }

        let native_ok = if allow_native {
            #[cfg(unix)]
            {
                let _ = &resolved_src;
                std::os::unix::fs::symlink(target_path, link_path).is_ok()
            }
            #[cfg(windows)]
            {
                let normalized_rel = PathBuf::from(
                    target_path
                        .to_string_lossy()
                        .replace('/', std::path::MAIN_SEPARATOR_STR),
                );
                if resolved_src.is_dir() {
                    std::os::windows::fs::symlink_dir(&normalized_rel, link_path).is_ok()
                } else {
                    std::os::windows::fs::symlink_file(&normalized_rel, link_path).is_ok()
                }
            }
            #[cfg(not(any(unix, windows)))]
            {
                let _ = &resolved_src;
                false
            }
        } else {
            let _ = &resolved_src;
            false
        };

        if native_ok {
            rollback.record(link_path.clone());
        } else {
            unresolved.push((target_path.clone(), link_path.clone()));
        }
    }

    for _pass in 0..crorust_path_policy::MAX_SYMLINK_HOPS {
        if unresolved.is_empty() {
            break;
        }
        let mut next_unresolved = Vec::new();
        let mut made_progress = false;

        for (target_path, link_path) in unresolved {
            let resolved_src = validate_contained_symlink_target_with_virtual_links(
                canonical_root,
                &link_path,
                &target_path,
                &virtual_links,
            )?;

            let normalized_rel = if cfg!(windows) {
                PathBuf::from(
                    target_path
                        .to_string_lossy()
                        .replace('/', std::path::MAIN_SEPARATOR_STR),
                )
            } else {
                target_path.clone()
            };
            let base_parent = link_path.parent().unwrap_or(canonical_root);
            let existing_src = if resolved_src.exists() {
                Some(resolved_src)
            } else {
                crate::fs::case_fold_lookup(base_parent, &normalized_rel).filter(|p| {
                    dunce::canonicalize(p)
                        .map(|c| is_path_contained(&c, canonical_root))
                        .unwrap_or(false)
                })
            };

            if let Some(src) = existing_src {
                tracing::debug!(
                    "Symlink unprivileged fallback ({label}): copying `{}` to `{}`",
                    src.display(),
                    link_path.display()
                );
                if src.is_dir() && crate::symlink::is_descendant_of_source(&src, &link_path)? {
                    return Err(anyhow::Error::new(ArchiveSecurityError(format!(
                        "Refusing ancestor-into-descendant {label} directory copy `{}` -> `{}`",
                        src.display(),
                        link_path.display()
                    ))));
                }
                let remaining = tracker.remaining_total_bytes(label)?;
                let remaining_entries = tracker
                    .limits()
                    .max_entries
                    .saturating_sub(tracker.entry_count());
                let _copy_bytes = measure_copy_bytes_within_budget(
                    canonical_root,
                    &src,
                    remaining,
                    remaining_entries,
                )?;
                if src.is_dir() {
                    copy_dir_all_with_budget(canonical_root, &src, &link_path, tracker, label)?;
                } else {
                    let meta = std::fs::symlink_metadata(&src)
                        .with_context(|| format!("Failed to stat `{}`", src.display()))?;
                    let remaining_now = tracker.remaining_total_bytes(label)?;
                    anyhow::ensure!(
                        meta.len() <= remaining_now,
                        ArchiveSecurityError(format!(
                            "Archive link copy fallback for '{}' exceeds remaining byte budget ({remaining_now} bytes)",
                            src.display()
                        ))
                    );
                    let reader = std::fs::File::open(&src)
                        .with_context(|| format!("Failed opening `{}`", src.display()))?;
                    let mut writer = std::fs::File::create(&link_path)
                        .with_context(|| format!("Failed creating `{}`", link_path.display()))?;
                    let copied = std::io::copy(&mut reader.take(remaining_now + 1), &mut writer)
                        .with_context(|| {
                            format!(
                                "Failed copying symlink target `{}` to `{}`",
                                src.display(),
                                link_path.display()
                            )
                        })?;
                    if copied > remaining_now {
                        return Err(anyhow::Error::new(ArchiveSecurityError(format!(
                            "Archive link copy fallback for '{}' exceeded remaining byte budget ({remaining_now} bytes)",
                            src.display()
                        ))));
                    }
                    tracker.record_bytes(copied, label)?;
                }
                rollback.record(link_path.clone());
                made_progress = true;
            } else {
                next_unresolved.push((target_path, link_path));
            }
        }

        unresolved = next_unresolved;
        if !made_progress {
            break;
        }
    }

    for (target_path, link_path) in &unresolved {
        tracing::warn!(
            "Dangling symlink in archive ({label}): `{}` -> `{}` (skipped)",
            link_path.display(),
            target_path.display()
        );
    }

    verify_extracted_symlinks_contained(canonical_root, pending_symlinks)?;
    rollback.commit();
    Ok(())
}

/// Recursively copies `source` into `dest` while charging every copied file's
/// bytes and entry count against `tracker` (prevents diamond-DAG copy bombs).
pub fn copy_dir_all_with_budget(
    canonical_root: &Path,
    source: &Path,
    dest: &Path,
    tracker: &mut ExtractionLimitTracker,
    label: &str,
) -> Result<()> {
    let mut active_sources = std::collections::HashSet::new();
    let mut blocked_dests = std::collections::HashSet::new();
    if let Ok(canon_dest) = dunce::canonicalize(dest) {
        blocked_dests
            .insert(crorust_path_policy::normalize_for_containment(&canon_dest).into_owned());
    }
    copy_dir_all_budgeted_inner(
        canonical_root,
        source,
        dest,
        tracker,
        label,
        &mut active_sources,
        &mut blocked_dests,
    )
}

fn copy_dir_all_budgeted_inner(
    canonical_root: &Path,
    source: &Path,
    dest: &Path,
    tracker: &mut ExtractionLimitTracker,
    label: &str,
    active_sources: &mut std::collections::HashSet<PathBuf>,
    blocked_dests: &mut std::collections::HashSet<PathBuf>,
) -> Result<()> {
    let canon_source = dunce::canonicalize(source)
        .with_context(|| format!("Failed canonicalizing `{}`", source.display()))?;
    if !is_path_contained(&canon_source, canonical_root) {
        return Err(anyhow::Error::new(ArchiveSecurityError(format!(
            "Symlink copy source `{}` escapes extraction root `{}`",
            canon_source.display(),
            canonical_root.display()
        ))));
    }
    let norm_source = crorust_path_policy::normalize_for_containment(&canon_source).into_owned();
    if blocked_dests.contains(&norm_source) {
        return Err(anyhow::Error::new(ArchiveSecurityError(format!(
            "Destination-reentry cycle detected in {label} copy at `{}`",
            source.display()
        ))));
    }
    if !active_sources.insert(norm_source.clone()) {
        return Err(anyhow::Error::new(ArchiveSecurityError(format!(
            "Cyclic directory traversal detected in {label} copy at `{}`",
            source.display()
        ))));
    }

    let result = (|| -> Result<()> {
        if crate::symlink::is_descendant_of_source(source, dest)? {
            return Err(anyhow::Error::new(ArchiveSecurityError(format!(
                "Refusing ancestor-into-descendant {label} directory copy `{}` -> `{}`",
                source.display(),
                dest.display()
            ))));
        }

        let entries: Vec<std::fs::DirEntry> = std::fs::read_dir(source)
            .with_context(|| format!("Failed reading directory `{}`", source.display()))?
            .collect::<std::io::Result<Vec<_>>>()
            .with_context(|| format!("Failed iterating directory `{}`", source.display()))?;

        std::fs::create_dir_all(dest)
            .with_context(|| format!("Failed creating directory `{}`", dest.display()))?;
        if let Ok(canon_dest) = dunce::canonicalize(dest) {
            blocked_dests
                .insert(crorust_path_policy::normalize_for_containment(&canon_dest).into_owned());
        }

        for entry in entries {
            let file_name = entry.file_name();
            let src_child = source.join(&file_name);
            let dst_child = dest.join(&file_name);
            let file_type = entry.file_type().with_context(|| {
                format!("Failed reading file type for `{}`", src_child.display())
            })?;
            tracker.record_entry(label)?;

            if file_type.is_dir() {
                copy_dir_all_budgeted_inner(
                    canonical_root,
                    &src_child,
                    &dst_child,
                    tracker,
                    label,
                    active_sources,
                    blocked_dests,
                )?;
            } else if file_type.is_file() {
                let meta = entry.metadata().with_context(|| {
                    format!("Failed reading metadata for `{}`", src_child.display())
                })?;
                let remaining = tracker.remaining_total_bytes(label)?;
                if meta.len() > remaining {
                    return Err(anyhow::Error::new(ArchiveSecurityError(format!(
                        "Archive link copy fallback for '{}' exceeds remaining byte budget ({remaining} bytes)",
                        src_child.display()
                    ))));
                }
                let reader = std::fs::File::open(&src_child)
                    .with_context(|| format!("Failed opening `{}`", src_child.display()))?;
                let mut writer = std::fs::File::create(&dst_child)
                    .with_context(|| format!("Failed creating `{}`", dst_child.display()))?;
                let copied = std::io::copy(&mut reader.take(remaining + 1), &mut writer)
                    .with_context(|| {
                        format!(
                            "Failed copying `{}` to `{}`",
                            src_child.display(),
                            dst_child.display()
                        )
                    })?;
                if copied > remaining {
                    return Err(anyhow::Error::new(ArchiveSecurityError(format!(
                        "Archive link copy fallback for '{}' exceeded remaining byte budget ({remaining} bytes)",
                        src_child.display()
                    ))));
                }
                tracker.record_bytes(copied, label)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(
                        &dst_child,
                        std::fs::Permissions::from_mode(meta.permissions().mode() & 0o0777),
                    )
                    .with_context(|| {
                        format!("Failed setting permissions on `{}`", dst_child.display())
                    })?;
                }
            } else if file_type.is_symlink() {
                let raw_target = std::fs::read_link(&src_child).with_context(|| {
                    format!(
                        "Failed to read symlink target for `{}`",
                        src_child.display()
                    )
                })?;
                let resolved_src =
                    validate_contained_symlink_target(canonical_root, &src_child, &raw_target)?;
                if resolved_src.is_dir() {
                    copy_dir_all_budgeted_inner(
                        canonical_root,
                        &resolved_src,
                        &dst_child,
                        tracker,
                        label,
                        active_sources,
                        blocked_dests,
                    )?;
                } else {
                    let meta = std::fs::symlink_metadata(&resolved_src).with_context(|| {
                        format!("Failed reading metadata for `{}`", resolved_src.display())
                    })?;
                    let remaining = tracker.remaining_total_bytes(label)?;
                    if meta.len() > remaining {
                        return Err(anyhow::Error::new(ArchiveSecurityError(format!(
                            "Archive link copy fallback for '{}' exceeds remaining byte budget ({remaining} bytes)",
                            resolved_src.display()
                        ))));
                    }
                    let reader = std::fs::File::open(&resolved_src)
                        .with_context(|| format!("Failed opening `{}`", resolved_src.display()))?;
                    let mut writer = std::fs::File::create(&dst_child)
                        .with_context(|| format!("Failed creating `{}`", dst_child.display()))?;
                    let copied = std::io::copy(&mut reader.take(remaining + 1), &mut writer)
                        .with_context(|| {
                            format!(
                                "Failed copying symlink target `{}` to `{}`",
                                resolved_src.display(),
                                dst_child.display()
                            )
                        })?;
                    if copied > remaining {
                        return Err(anyhow::Error::new(ArchiveSecurityError(format!(
                            "Archive link copy fallback for '{}' exceeded remaining byte budget ({remaining} bytes)",
                            resolved_src.display()
                        ))));
                    }
                    tracker.record_bytes(copied, label)?;
                }
            }
        }
        Ok(())
    })();

    active_sources.remove(&norm_source);
    result
}

/// Sums regular file sizes under `path` (following contained internal symlinks with an
/// active-ancestor cycle guard so DAG expansions are measured faithfully), stopping early with
/// `ArchiveSecurityError` if either `remaining_budget` bytes or `remaining_entries` visits is
/// exceeded (preventing 0-byte diamond-DAG CPU bombs).
pub(crate) fn measure_copy_bytes_within_budget(
    canonical_root: &Path,
    path: &Path,
    remaining_budget: u64,
    remaining_entries: usize,
) -> Result<u64> {
    #[allow(clippy::too_many_arguments)]
    fn dfs(
        canonical_root: &Path,
        current: &Path,
        remaining_budget: u64,
        remaining_entries: usize,
        total: &mut u64,
        visited_entries: &mut usize,
        active_dirs: &mut std::collections::HashSet<PathBuf>,
        root_label: &Path,
    ) -> Result<()> {
        *visited_entries = visited_entries.saturating_add(1);
        if *visited_entries > remaining_entries {
            return Err(anyhow::Error::new(ArchiveSecurityError(format!(
                "Archive link copy fallback for '{}' exceeds remaining entry budget ({remaining_entries} entries)",
                root_label.display()
            ))));
        }
        let meta = std::fs::symlink_metadata(current)
            .with_context(|| format!("Failed to stat {}", current.display()))?;
        if meta.file_type().is_symlink() {
            let target = std::fs::read_link(current)
                .with_context(|| format!("Failed to read symlink {}", current.display()))?;
            let resolved = validate_contained_symlink_target(canonical_root, current, &target)?;
            return dfs(
                canonical_root,
                &resolved,
                remaining_budget,
                remaining_entries,
                total,
                visited_entries,
                active_dirs,
                root_label,
            );
        }
        if meta.file_type().is_file() {
            *total = total.checked_add(meta.len()).ok_or_else(|| {
                anyhow::Error::new(ArchiveSecurityError(
                    "Archive link copy fallback byte count overflow".into(),
                ))
            })?;
            if *total > remaining_budget {
                return Err(anyhow::Error::new(ArchiveSecurityError(format!(
                    "Archive link copy fallback for '{}' exceeds remaining byte budget ({remaining_budget} bytes)",
                    root_label.display()
                ))));
            }
            return Ok(());
        }
        if meta.file_type().is_dir() {
            let canon_dir = dunce::canonicalize(current)?;
            let norm_dir = crorust_path_policy::normalize_for_containment(&canon_dir).into_owned();
            if !active_dirs.insert(norm_dir.clone()) {
                return Err(anyhow::Error::new(ArchiveSecurityError(format!(
                    "Cyclic directory symlink detected while measuring '{}'",
                    current.display()
                ))));
            }
            let res = (|| -> Result<()> {
                for child in std::fs::read_dir(current)? {
                    let child = child?;
                    dfs(
                        canonical_root,
                        &child.path(),
                        remaining_budget,
                        remaining_entries,
                        total,
                        visited_entries,
                        active_dirs,
                        root_label,
                    )?;
                }
                Ok(())
            })();
            active_dirs.remove(&norm_dir);
            return res;
        }
        Ok(())
    }

    let mut total: u64 = 0;
    let mut visited_entries: usize = 0;
    let mut active_dirs: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();
    dfs(
        canonical_root,
        path,
        remaining_budget,
        remaining_entries,
        &mut total,
        &mut visited_entries,
        &mut active_dirs,
        path,
    )?;
    Ok(total)
}

/// Resolves `start_dir` + `rel_target` step by step, following both virtual
/// links and any existing symlinks on disk (up to `MAX_SYMLINK_HOPS`) before
/// applying `..` so chained symlinks cannot bypass lexical containment.
fn resolve_contained_path_with_virtual_links(
    canonical_root: &Path,
    start_dir: &Path,
    rel_target: &Path,
    hops: &mut usize,
    virtual_links: &std::collections::HashMap<PathBuf, PathBuf>,
) -> Result<PathBuf> {
    crorust_path_policy::resolve_contained_path_with_virtual_links(
        canonical_root,
        start_dir,
        rel_target,
        hops,
        virtual_links,
    )
    .map_err(|err| match err {
        crorust_path_policy::PathPolicyError::Io { source, .. } => anyhow::Error::new(source),
        other => anyhow::Error::new(ArchiveSecurityError::from(other)),
    })
}

/// Validates that a symlink or hardlink at `link_path` pointing to `target`
/// remains strictly inside `canonical_root` both lexically and after resolving
/// any existing on-disk symlinks.
pub fn validate_contained_symlink_target(
    canonical_root: &Path,
    link_path: &Path,
    target: &Path,
) -> Result<PathBuf> {
    let empty = std::collections::HashMap::new();
    validate_contained_symlink_target_with_virtual_links(canonical_root, link_path, target, &empty)
}

fn validate_contained_symlink_target_with_virtual_links(
    canonical_root: &Path,
    link_path: &Path,
    target: &Path,
    virtual_links: &std::collections::HashMap<PathBuf, PathBuf>,
) -> Result<PathBuf> {
    if target.is_absolute() {
        return Err(anyhow::Error::new(ArchiveSecurityError(format!(
            "absolute link target `{}` is prohibited in archive extraction",
            target.display()
        ))));
    }

    let link_parent = link_path.parent().unwrap_or(canonical_root);
    let mut hops = 0usize;
    let resolved_parent = if !virtual_links.is_empty() {
        let rel_parent = link_parent
            .strip_prefix(canonical_root)
            .map(Path::to_path_buf)
            .or_else(|_| {
                let norm_parent = crorust_path_policy::normalize_for_containment(link_parent);
                let norm_root = crorust_path_policy::normalize_for_containment(canonical_root);
                norm_parent
                    .strip_prefix(norm_root.as_ref())
                    .map(Path::to_path_buf)
            })
            .map_err(|_| {
                anyhow::Error::new(ArchiveSecurityError(format!(
                    "link parent `{}` escapes extraction root `{}`",
                    link_parent.display(),
                    canonical_root.display()
                )))
            })?;
        if rel_parent.as_os_str().is_empty() {
            canonical_root.to_path_buf()
        } else {
            resolve_contained_path_with_virtual_links(
                canonical_root,
                canonical_root,
                &rel_parent,
                &mut hops,
                virtual_links,
            )?
        }
    } else {
        let canon = match dunce::canonicalize(link_parent) {
            Ok(p) => p,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => link_parent.to_path_buf(),
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "Failed canonicalizing link parent `{}`",
                        link_parent.display()
                    )
                });
            }
        };
        if !is_path_contained(&canon, canonical_root) {
            return Err(anyhow::Error::new(ArchiveSecurityError(format!(
                "link parent `{}` escapes extraction root `{}`",
                canon.display(),
                canonical_root.display()
            ))));
        }
        canon
    };

    let resolved = resolve_contained_path_with_virtual_links(
        canonical_root,
        &resolved_parent,
        target,
        &mut hops,
        virtual_links,
    )?;

    if let Ok(canon_resolved) = dunce::canonicalize(&resolved) {
        if !is_path_contained(&canon_resolved, canonical_root) {
            return Err(anyhow::Error::new(ArchiveSecurityError(format!(
                "canonical link target `{}` escapes extraction root `{}`",
                canon_resolved.display(),
                canonical_root.display()
            ))));
        }
        return Ok(canon_resolved);
    }

    Ok(resolved)
}

/// Post-extraction pass over all created symlinks to catch reverse-order
/// symlink chains (`escape` created before `link1`) and symlink loops even
/// when symlinks were not materialized on disk (e.g. Windows fallback).
pub fn verify_extracted_symlinks_contained(
    canonical_root: &Path,
    created_links: &[(PathBuf, PathBuf)], // (target, link_path)
) -> Result<()> {
    let mut virtual_links = std::collections::HashMap::with_capacity(created_links.len());
    for (target, link_path) in created_links {
        let key = if let (Some(parent), Some(name)) = (link_path.parent(), link_path.file_name()) {
            let canon_parent = dunce::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
            canon_parent.join(name)
        } else {
            link_path.clone()
        };
        let normalized_key = crorust_path_policy::normalize_for_containment(&key).into_owned();
        virtual_links.insert(normalized_key, target.clone());
    }

    let mut first_err: Option<anyhow::Error> = None;
    for (target, link_path) in created_links {
        if let Err(err) = validate_contained_symlink_target_with_virtual_links(
            canonical_root,
            link_path,
            target,
            &virtual_links,
        ) {
            if let Ok(meta) = std::fs::symlink_metadata(link_path) {
                if meta.file_type().is_dir() {
                    let _ = std::fs::remove_dir_all(link_path);
                } else if std::fs::remove_file(link_path).is_err() {
                    let _ = std::fs::remove_dir(link_path);
                }
            }
            if first_err.is_none() {
                first_err = Some(err);
            }
        }
    }
    if let Some(err) = first_err {
        return Err(err);
    }
    Ok(())
}

/// Unpacks a ZIP archive without stripping leading components.
pub fn unpack_archive_stream(archive_path: &Path, destination_dir: &Path) -> Result<()> {
    unpack_archive_stream_with_strip(archive_path, destination_dir, 0)
}

pub fn unpack_single_entry_secure(archive_path: &Path, entry_name: &str) -> Result<Vec<u8>> {
    anyhow::ensure!(
        !entry_name.starts_with('/') && !entry_name.starts_with('\\'),
        ArchiveSecurityError(format!(
            "Rejected unsafe archive entry path: '{entry_name}'"
        ))
    );
    let _normalized = normalize_zip_entry_path(Path::new(entry_name))?;
    let archive_file = File::open(archive_path)
        .with_context(|| format!("Failed opening archive `{}`", archive_path.display()))?;
    let mut reader = ZipArchive::new(archive_file)
        .with_context(|| format!("Failed parsing ZIP archive `{}`", archive_path.display()))?;
    let mut entry = reader.by_name(entry_name).with_context(|| {
        format!(
            "entry '{entry_name}' not found in archive {}",
            archive_path.display()
        )
    })?;
    let is_symlink = entry
        .unix_mode()
        .is_some_and(|mode| (mode & 0o170000) == 0o120000);
    anyhow::ensure!(
        entry.is_file() && !is_symlink,
        ArchiveSecurityError(format!(
            "Archive entry '{entry_name}' is not a regular file"
        ))
    );
    let cap = ArchiveExtractionLimits::DEFAULT.max_entry_bytes;
    let mut buffer = Vec::new();
    (&mut entry)
        .take(cap.saturating_add(1))
        .read_to_end(&mut buffer)?;
    anyhow::ensure!(
        (buffer.len() as u64) <= cap,
        ArchiveSecurityError(format!(
            "Archive entry '{entry_name}' exceeded max_entry_bytes ({cap})"
        ))
    );
    Ok(buffer)
}

/// Extracts a single named entry from a ZIP archive directly to `dest_path` atomically via a
/// sibling temporary file while enforcing Zip Slip path validation and a strict `max_bytes`
/// decompression budget.
pub fn unpack_single_entry_to_file_secure(
    archive_path: &Path,
    entry_name: &str,
    dest_path: &Path,
    max_bytes: u64,
) -> Result<u64> {
    anyhow::ensure!(
        !entry_name.starts_with('/') && !entry_name.starts_with('\\'),
        ArchiveSecurityError(format!(
            "Rejected unsafe archive entry path: '{entry_name}'"
        ))
    );
    let _normalized = normalize_zip_entry_path(Path::new(entry_name))?;
    if let Ok(meta) = std::fs::symlink_metadata(dest_path) {
        anyhow::ensure!(
            !meta.file_type().is_dir() && !meta.file_type().is_symlink(),
            ArchiveSecurityError(format!(
                "Refusing to overwrite existing directory or symlink at `{}`",
                dest_path.display()
            ))
        );
    }
    let file = File::open(archive_path)
        .with_context(|| format!("Failed opening archive `{}`", archive_path.display()))?;
    let mut archive = ZipArchive::new(file)?;
    let entry = archive.by_name(entry_name).with_context(|| {
        format!(
            "Entry `{entry_name}` not found in `{}`",
            archive_path.display()
        )
    })?;
    let is_symlink = entry
        .unix_mode()
        .is_some_and(|mode| (mode & 0o170000) == 0o120000);
    anyhow::ensure!(
        entry.is_file() && !is_symlink,
        ArchiveSecurityError(format!(
            "Archive entry `{entry_name}` is not a regular file"
        ))
    );
    let parent = dest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)
        .with_context(|| format!("Failed creating parent directory `{}`", parent.display()))?;

    let (mut tmp_file, tmp_path) = crate::fs::create_temp_file_nofollow(parent, ".extract-tmp-")?;
    let mut guard = crate::TempPathGuard::new(tmp_path.clone());
    let mut limited = entry.take(max_bytes.saturating_add(1));
    let copied = std::io::copy(&mut limited, &mut tmp_file).with_context(|| {
        format!(
            "Failed extracting `{entry_name}` to staging `{}`",
            tmp_path.display()
        )
    })?;
    if copied > max_bytes {
        drop(tmp_file);
        return Err(anyhow::Error::new(ArchiveSecurityError(format!(
            "Archive entry `{entry_name}` exceeds max_bytes budget ({max_bytes} bytes)"
        ))));
    }
    tmp_file.sync_all()?;
    drop(tmp_file);
    crate::fs::atomic_replace_file(&tmp_path, dest_path)?;
    guard.disarm();
    Ok(copied)
}

pub fn normalize_zip_entry_path(dest: &Path) -> Result<String> {
    crorust_path_policy::normalize_zip_entry_path(dest)
        .map_err(|err| anyhow::Error::new(ArchiveSecurityError::from(err)))
}

pub struct BoundaryZipArchive(pub AlignedArchiveSink<std::fs::File>);

impl BoundaryZipArchive {
    pub fn new(path: &Path) -> Result<Self> {
        let sink = AlignedArchiveSink::new_path(path)?;
        Ok(Self(sink))
    }

    pub fn from_file(file: File) -> Self {
        Self(AlignedArchiveSink::new(file))
    }

    pub fn append_file(mut file: File) -> Result<Self> {
        let existing_bytes = file
            .metadata()
            .with_context(|| "Failed reading ZIP archive metadata for append")?
            .len();
        let existing_entries = ZipArchive::new(&mut file)
            .with_context(|| "Failed reading existing ZIP directory entries for append")?
            .len();
        file.seek(std::io::SeekFrom::Start(0))?;
        Ok(Self(AlignedArchiveSink {
            archive_writer: ZipWriter::new_append(file)?,
            entry_count: existing_entries,
            cumulative_bytes: existing_bytes,
            allow_zip64: false,
            max_zip32_bytes: ZIP32_MAX_BYTES,
            max_zip32_entries: ZIP32_MAX_ENTRIES,
        }))
    }

    pub fn append(path: &Path) -> Result<Self> {
        let handle = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .with_context(|| {
                format!("Failed opening ZIP archive `{}` for append", path.display())
            })?;
        Self::append_file(handle)
    }

    pub fn add_zip_file<R: Read>(&mut self, file: zip::read::ZipFile<'_, R>) -> Result<()> {
        // Preserve raw-copy behavior for archives whose entry names are not decodeable as UTF-8:
        // never fail solely on name decoding when the caller asked for a raw entry copy.
        let entry_name = file
            .name()
            .map(|name| name.into_owned())
            .unwrap_or_else(|_| "<unnamed>".to_string());
        let payload_len = file.compressed_size();
        self.0
            .preflight_zip32_guard(&entry_name, Some(payload_len))?;
        self.0.archive_writer.raw_copy_file(file)?;
        self.0.record_written_entry(&entry_name, payload_len)?;
        Ok(())
    }

    pub fn start_file(&mut self, dest: &Path, opts: ArchiveEntryOptions) -> Result<()> {
        let normalized = normalize_zip_entry_path(dest)?;
        let align = opts.boundary_alignment();
        self.0
            .start_entry_accounting(&normalized, u64::from(align), None)?;
        let method = match opts {
            ArchiveEntryOptions::Compressed => CompressionMethod::Deflated,
            _ => CompressionMethod::Stored,
        };
        let file_opts = self.0.base_file_options(method);
        if align > 1 {
            let file_opts = file_opts.with_alignment(align);
            self.0.archive_writer.start_file(&normalized, file_opts)?;
        } else {
            self.0.archive_writer.start_file(&normalized, file_opts)?;
        }
        Ok(())
    }

    pub fn create_file(
        &mut self,
        dest: &Path,
        opts: ArchiveEntryOptions,
        data: &[u8],
    ) -> Result<()> {
        let normalized = normalize_zip_entry_path(dest)?;
        self.0.write_entry(&normalized, data, opts.into())
    }

    pub fn add_directory(
        &mut self,
        source: &Path,
        dest: &Path,
        opts: ArchiveEntryOptions,
    ) -> Result<()> {
        self.0.write_directory_entry(source, dest, opts)
    }

    pub fn write_file_entry(
        &mut self,
        source: &Path,
        dest: &Path,
        opts: ArchiveEntryOptions,
    ) -> Result<()> {
        self.0.write_file_entry(source, dest, opts)
    }

    pub fn add_directory_preserving_unix_metadata(
        &mut self,
        source: &Path,
        dest: &Path,
        opts: ArchiveEntryOptions,
        executable_relpaths: &[&str],
    ) -> Result<()> {
        let normalized_prefix = normalize_zip_entry_path(dest)?;
        self.0.ingest_directory_preserving_unix_metadata(
            &normalized_prefix,
            source,
            opts,
            executable_relpaths,
        )
    }

    pub fn finalize_archive(self) -> Result<()> {
        self.0.finalize_archive()
    }
}

impl Write for BoundaryZipArchive {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

fn detect_unix_mode_for_bundle_file(path: &Path, is_explicit_exec: bool) -> u32 {
    if is_explicit_exec {
        return 0o755;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(path) {
            let mode = meta.permissions().mode() & 0o777;
            if mode != 0 {
                return mode;
            }
        }
    }
    // Host-agnostic Mach-O / universal binary detection so Windows hosts also set 0o755
    if let Ok(mut f) = File::open(path) {
        let mut header = [0u8; 8];
        if f.read_exact(&mut header).is_ok() {
            let magic = [header[0], header[1], header[2], header[3]];
            let is_macho = match magic {
                [0xcf, 0xfa, 0xed, 0xfe]
                | [0xfe, 0xed, 0xfa, 0xcf]
                | [0xce, 0xfa, 0xed, 0xfe]
                | [0xbe, 0xba, 0xfe, 0xca] => true,
                // 0xCAFEBABE is shared by Mach-O universal fat headers (nfat_arch < 32)
                // and Java .class files (major version >= 45 in bytes 6..8).
                [0xca, 0xfe, 0xba, 0xbe] => {
                    let nfat_arch =
                        u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
                    nfat_arch > 0 && nfat_arch < 32
                }
                _ => false,
            };
            if is_macho {
                return 0o755;
            }
        }
    }
    0o644
}

#[cfg(test)]
mod security_tests {
    use super::*;

    fn write_symlink_zip(zip_path: &Path, entries: &[(&str, bool, &[u8])]) -> Result<()> {
        let f = File::create(zip_path)?;
        let mut w = ZipWriter::new(f);
        for &(name, is_symlink, content) in entries {
            if is_symlink {
                let opts = SimpleFileOptions::default()
                    .compression_method(CompressionMethod::Stored)
                    .system(System::Unix);
                w.add_symlink(name, std::str::from_utf8(content)?, opts)?;
            } else {
                let opts = SimpleFileOptions::default()
                    .compression_method(CompressionMethod::Stored)
                    .system(System::Unix)
                    .unix_permissions(0o644);
                w.start_file(name, opts)?;
                w.write_all(content)?;
            }
        }
        w.finish()?;
        Ok(())
    }

    #[test]
    fn test_zip_rejects_absolute_and_parent_escaping_symlinks() -> Result<()> {
        let dir = tempfile::tempdir()?;

        let abs_zip = dir.path().join("abs.zip");
        write_symlink_zip(&abs_zip, &[("evil_abs", true, b"/etc/passwd")])?;
        let out_abs = dir.path().join("out_abs");
        let err = unpack_archive_stream_with_strip(&abs_zip, &out_abs, 0).unwrap_err();
        assert!(
            err.to_string().contains("Security violation"),
            "unexpected error: {err}"
        );
        assert!(!out_abs.join("evil_abs").exists());

        let rel_zip = dir.path().join("rel.zip");
        write_symlink_zip(&rel_zip, &[("sub/evil_rel", true, b"../../../outside.txt")])?;
        let out_rel = dir.path().join("out_rel");
        let err = unpack_archive_stream_with_strip(&rel_zip, &out_rel, 0).unwrap_err();
        assert!(
            err.to_string().contains("Security violation"),
            "unexpected error: {err}"
        );
        assert!(!out_rel.join("sub/evil_rel").exists());

        Ok(())
    }

    #[test]
    fn test_zip_allows_valid_internal_relative_symlink() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let ok_zip = dir.path().join("ok.zip");
        write_symlink_zip(
            &ok_zip,
            &[
                ("dir/target.txt", false, b"ok-content"),
                ("dir/link.txt", true, b"target.txt"),
                ("dir/sub/up.txt", true, b"../target.txt"),
            ],
        )?;
        let out = dir.path().join("out_ok");
        unpack_archive_stream_with_strip(&ok_zip, &out, 0)?;

        assert_eq!(
            std::fs::read_to_string(out.join("dir/link.txt"))?,
            "ok-content"
        );
        assert_eq!(
            std::fs::read_to_string(out.join("dir/sub/up.txt"))?,
            "ok-content"
        );
        Ok(())
    }

    #[test]
    fn test_zip_rejects_chained_symlink_escape_forward_order() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let zip_path = dir.path().join("chained_forward.zip");
        write_symlink_zip(
            &zip_path,
            &[
                ("a/b/c/d/link1", true, b"../../../.."),
                ("escape", true, b"a/b/c/d/link1/../../../../etc/passwd"),
            ],
        )?;
        let out = dir.path().join("out_forward");
        let err = unpack_archive_stream_with_strip(&zip_path, &out, 0).unwrap_err();
        assert!(
            err.to_string().contains("Security violation"),
            "expected security violation, got: {err}"
        );
        assert!(std::fs::symlink_metadata(out.join("escape")).is_err());
        Ok(())
    }

    #[test]
    fn test_zip_rejects_chained_symlink_escape_reverse_order() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let zip_path = dir.path().join("chained_reverse.zip");
        write_symlink_zip(
            &zip_path,
            &[
                ("escape", true, b"a/b/c/d/link1/../../../../etc/passwd"),
                ("a/b/c/d/link1", true, b"../../../.."),
            ],
        )?;
        let out = dir.path().join("out_reverse");
        let err = unpack_archive_stream_with_strip(&zip_path, &out, 0).unwrap_err();
        assert!(
            err.to_string().contains("Security violation"),
            "expected security violation, got: {err}"
        );
        assert!(
            std::fs::symlink_metadata(out.join("escape")).is_err(),
            "escaping symlink must be removed after post-extraction check fails"
        );
        Ok(())
    }

    #[test]
    fn test_zip_rejects_symlink_loop_without_overflow() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let zip_path = dir.path().join("loop.zip");
        write_symlink_zip(&zip_path, &[("a", true, b"b"), ("b", true, b"a")])?;
        let out = dir.path().join("out_loop");
        let err = unpack_archive_stream_with_strip(&zip_path, &out, 0).unwrap_err();
        assert!(
            err.to_string().contains("symlink loop"),
            "expected symlink loop error, got: {err}"
        );
        Ok(())
    }

    #[test]
    fn test_verify_extracted_symlinks_contained_detects_virtual_loop_without_disk_symlinks(
    ) -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dunce::canonicalize(dir.path())?;
        // Simulate platforms (e.g. Windows) where symlinks in `pending_symlinks`
        // were not materialized as OS symlinks on disk.
        let created = vec![
            (PathBuf::from("b"), root.join("a")),
            (PathBuf::from("a"), root.join("b")),
        ];
        let err = verify_extracted_symlinks_contained(&root, &created).unwrap_err();
        assert!(
            err.to_string().contains("symlink loop"),
            "expected symlink loop error, got: {err}"
        );
        Ok(())
    }

    #[test]
    fn test_write_file_entry_streaming_alignment() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let dex_src = dir.path().join("classes.dex");
        let so_src = dir.path().join("libapp.so");
        std::fs::write(&dex_src, b"dex\n035\0payload-for-4-byte-alignment")?;
        std::fs::write(&so_src, vec![0x7f; 2048])?;

        let apk_path = dir.path().join("aligned.apk");
        let mut sink = AlignedArchiveSink::new_path(&apk_path)?;
        sink.write_entry(
            "AndroidManifest.xml",
            b"small-unaligned-prefix",
            EntryCompressionStrategy::CompressedDeflate,
        )?;
        sink.write_file_entry(
            &dex_src,
            Path::new("classes.dex"),
            ArchiveEntryOptions::Aligned(4),
        )?;
        sink.write_file_entry(
            &so_src,
            Path::new("lib/arm64-v8a/libapp.so"),
            ArchiveEntryOptions::Aligned(16384),
        )?;
        sink.finalize_archive()?;

        let mut reader = ZipArchive::new(File::open(&apk_path)?)?;
        let dex_entry = reader.by_name("classes.dex")?;
        assert_eq!(dex_entry.compression(), CompressionMethod::Stored);
        assert_eq!(
            dex_entry.data_start().expect("dex data_start") % 4,
            0,
            "DEX entry must be 4-byte aligned"
        );
        drop(dex_entry);

        let so_entry = reader.by_name("lib/arm64-v8a/libapp.so")?;
        assert_eq!(so_entry.compression(), CompressionMethod::Stored);
        assert_eq!(
            so_entry.data_start().expect("so data_start") % 16384,
            0,
            "Native .so entry must be 16 KiB page-aligned"
        );
        Ok(())
    }

    #[test]
    fn test_normalize_for_containment_strips_windows_verbatim_prefixes() {
        assert_eq!(
            normalize_for_containment(Path::new(r"\\?\D:\a\b\c")).as_ref(),
            Path::new(r"D:\a\b\c")
        );
        assert_eq!(
            normalize_for_containment(Path::new(r"\\?\UNC\server\share\dir")).as_ref(),
            Path::new(r"\\server\share\dir")
        );
        assert_eq!(
            normalize_for_containment(Path::new("/tmp/sdk/unpacked")).as_ref(),
            Path::new("/tmp/sdk/unpacked")
        );
    }

    #[test]
    fn test_is_path_contained_handles_verbatim_prefix_asymmetry() {
        // Long canonical child (verbatim \\?\ prefix preserved by dunce) inside short root
        assert!(is_path_contained(
            Path::new(r"\\?\D:/a/crorust/staging/unpacked/SDKs/libLAPACK.tbd"),
            Path::new("D:/a/crorust/staging/unpacked"),
        ));
        // Reverse asymmetry (verbatim root, non-verbatim child)
        assert!(is_path_contained(
            Path::new("D:/a/crorust/staging/unpacked/sub"),
            Path::new(r"\\?\D:/a/crorust/staging/unpacked"),
        ));
        // Sibling directory with shared string prefix must NOT pass
        assert!(!is_path_contained(
            Path::new(r"\\?\D:/a/crorust/staging/unpacked_evil/file"),
            Path::new("D:/a/crorust/staging/unpacked"),
        ));
        // Parent escape must NOT pass
        assert!(!is_path_contained(
            Path::new(r"\\?\D:/a/crorust/staging/outside"),
            Path::new("D:/a/crorust/staging/unpacked"),
        ));
    }

    #[test]
    fn test_validate_contained_symlink_target_deep_path_over_max_path() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dunce::canonicalize(dir.path())?;
        // Build a nested directory path well past Windows MAX_PATH (260 chars)
        let mut deep_dir = root.clone();
        for i in 0..10 {
            deep_dir.push(format!("FrameworkLevel{i}_LongDirectorySegmentName"));
        }
        std::fs::create_dir_all(&deep_dir)?;
        let target_file = deep_dir.join("libLAPACK.tbd");
        std::fs::write(&target_file, b"tbd")?;
        assert!(
            target_file.to_string_lossy().len() > 260,
            "expected test path > 260 chars, got {}",
            target_file.to_string_lossy().len()
        );

        let link_path = deep_dir.join("libLAPACK_alias.tbd");
        let resolved =
            validate_contained_symlink_target(&root, &link_path, Path::new("libLAPACK.tbd"))?;
        assert!(is_path_contained(&resolved, &root));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn test_zip_zero_unix_mode_keeps_readable_permissions() -> Result<()> {
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir()?;
        let zip_path = dir.path().join("win_mode_zero.zip");
        {
            let file = std::fs::File::create(&zip_path)?;
            let mut zip = zip::ZipWriter::new(file);
            // Windows-created ZIPs frequently carry Unix mode 0 (permission bits all zero).
            let opts = zip::write::SimpleFileOptions::default().unix_permissions(0o100000);
            zip.start_file("hello.txt", opts)?;
            zip.write_all(b"readable-payload")?;
            zip.finish()?;
        }

        let out_dir = dir.path().join("extracted");
        unpack_archive_stream_with_strip(&zip_path, &out_dir, 0)?;

        let extracted = out_dir.join("hello.txt");
        let mode = std::fs::metadata(&extracted)?.permissions().mode() & 0o777;
        assert_ne!(mode, 0, "mode 0 ZIP entry must not produce a 0000 file");
        assert_eq!(std::fs::read(&extracted)?, b"readable-payload");
        Ok(())
    }

    #[test]
    fn test_zip32_entry_count_preflight_guard_rejects_overflow_and_zip64_allows() -> Result<()> {
        let mut sink = AlignedArchiveSink::in_memory().with_zip32_limits_for_test(1024 * 1024, 3);
        for i in 0..3 {
            sink.write_entry(
                &format!("entry-{i}.txt"),
                b"payload",
                EntryCompressionStrategy::CompressedDeflate,
            )?;
        }
        let err = sink
            .write_entry(
                "entry-3.txt",
                b"payload",
                EntryCompressionStrategy::CompressedDeflate,
            )
            .expect_err("fourth entry must be rejected by the ZIP32 entry-count guard");
        let message = err.to_string();
        assert!(
            message.contains("ZIP32 entry-count limit"),
            "unexpected error: {message}"
        );
        assert!(
            message.to_lowercase().contains("aab"),
            "diagnostic must mention AAB remediation: {message}"
        );
        // The rejected entry must not corrupt the archive; the three valid entries still finalize.
        let bytes = sink.finalize_archive_bytes()?;
        assert_eq!(ZipArchive::new(Cursor::new(bytes))?.len(), 3);

        let mut zip64 = AlignedArchiveSink::in_memory()
            .with_zip32_limits_for_test(1024 * 1024, 3)
            .with_zip64(true);
        for i in 0..4 {
            zip64.write_entry(
                &format!("entry-{i}.txt"),
                b"payload",
                EntryCompressionStrategy::CompressedDeflate,
            )?;
        }
        assert!(!zip64.finalize_archive_bytes()?.is_empty());
        Ok(())
    }

    #[test]
    fn test_zip32_byte_size_preflight_guard_rejects_overflow() -> Result<()> {
        let mut sink = AlignedArchiveSink::in_memory().with_zip32_limits_for_test(256, 100);
        let payload = vec![0u8; 300];
        let err = sink
            .write_entry(
                "big.bin",
                &payload,
                EntryCompressionStrategy::CompressedDeflate,
            )
            .expect_err("entry exceeding the ZIP32 byte limit must be rejected upfront");
        assert!(
            err.to_string().contains("ZIP32 4 GiB"),
            "unexpected error: {err}"
        );
        Ok(())
    }

    #[test]
    fn test_aligned_archive_pins_deterministic_dos_epoch_timestamp() -> Result<()> {
        let mut first = AlignedArchiveSink::in_memory();
        first.write_entry(
            "a.txt",
            b"alpha",
            EntryCompressionStrategy::CompressedDeflate,
        )?;
        first.write_entry(
            "b.bin",
            &[0u8; 4096],
            EntryCompressionStrategy::StoredBoundaryAligned(4096),
        )?;
        let bytes1 = first.finalize_archive_bytes()?;

        let mut second = AlignedArchiveSink::in_memory();
        second.write_entry(
            "a.txt",
            b"alpha",
            EntryCompressionStrategy::CompressedDeflate,
        )?;
        second.write_entry(
            "b.bin",
            &[0u8; 4096],
            EntryCompressionStrategy::StoredBoundaryAligned(4096),
        )?;
        let bytes2 = second.finalize_archive_bytes()?;

        assert_eq!(
            bytes1, bytes2,
            "identical entries must produce identical ZIP bytes"
        );
        let mut archive = ZipArchive::new(Cursor::new(bytes1))?;
        let entry = archive.by_index(0)?;
        assert_eq!(entry.last_modified(), Some(deterministic_zip_mtime()));
        Ok(())
    }

    #[test]
    fn test_unpack_archive_returns_typed_archive_security_error() -> Result<()> {
        let dir = tempfile::tempdir()?;

        // 1. Zip Slip (`../evil.txt`)
        let zip_slip_path = dir.path().join("slip.zip");
        {
            let f = File::create(&zip_slip_path)?;
            let mut writer = ZipWriter::new(f);
            writer.start_file("../evil.txt", SimpleFileOptions::default())?;
            writer.write_all(b"pwned")?;
            writer.finish()?;
        }
        let err = unpack_archive_stream_with_limits(
            &zip_slip_path,
            &dir.path().join("out_slip"),
            0,
            ArchiveExtractionLimits::DEFAULT,
        )
        .expect_err("Zip Slip must fail");
        assert!(
            err.downcast_ref::<ArchiveSecurityError>().is_some(),
            "expected ArchiveSecurityError, got: {err:#}"
        );

        // 2. Entry byte limit violation
        let bomb_zip_path = dir.path().join("bomb.zip");
        {
            let f = File::create(&bomb_zip_path)?;
            let mut writer = ZipWriter::new(f);
            writer.start_file("big.bin", SimpleFileOptions::default())?;
            writer.write_all(&[0x41u8; 128])?;
            writer.finish()?;
        }
        let tight_limits = ArchiveExtractionLimits {
            max_entry_bytes: 16,
            max_total_bytes: 64,
            max_entries: 10,
        };
        let err = unpack_archive_stream_with_limits(
            &bomb_zip_path,
            &dir.path().join("out_bomb"),
            0,
            tight_limits,
        )
        .expect_err("oversized entry must fail");
        assert!(
            err.downcast_ref::<ArchiveSecurityError>().is_some(),
            "expected ArchiveSecurityError, got: {err:#}"
        );

        // 3. Pre-existing symlink destination on Unix
        #[cfg(unix)]
        {
            let normal_zip_path = dir.path().join("normal.zip");
            {
                let f = File::create(&normal_zip_path)?;
                let mut writer = ZipWriter::new(f);
                writer.start_file("payload.txt", SimpleFileOptions::default())?;
                writer.write_all(b"data")?;
                writer.finish()?;
            }
            let out_sym = dir.path().join("out_sym");
            std::fs::create_dir_all(&out_sym)?;
            let outside = dir.path().join("outside.txt");
            std::fs::write(&outside, b"keep")?;
            std::os::unix::fs::symlink(&outside, out_sym.join("payload.txt"))?;

            let err = unpack_archive_stream_with_limits(
                &normal_zip_path,
                &out_sym,
                0,
                ArchiveExtractionLimits::DEFAULT,
            )
            .expect_err("pre-existing symlink destination must fail");
            assert!(
                err.downcast_ref::<ArchiveSecurityError>().is_some(),
                "expected ArchiveSecurityError, got: {err:#}"
            );
            assert_eq!(std::fs::read(&outside)?, b"keep");
        }

        Ok(())
    }

    #[test]
    fn streaming_zip32_guard_rejects_oversized_uncompressed_reader() -> Result<()> {
        let mut sink = AlignedArchiveSink::in_memory().with_zip32_limits_for_test(256, 100);
        let payload = vec![0xAAu8; 300];
        let mut reader = Cursor::new(payload);
        let err = sink
            .write_entry_reader(
                "streamed.bin",
                &mut reader,
                EntryCompressionStrategy::StoredBoundaryAligned(1),
            )
            .expect_err("streaming reader exceeding ZIP32 byte budget must fail mid-stream");
        assert!(
            err.to_string().contains("ZIP32") || err.to_string().contains("failed streaming"),
            "unexpected error: {err:#}"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn extract_into_symlinked_destination_dir_uses_canonical_root() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let zip_path = dir.path().join("sample.zip");
        {
            let f = File::create(&zip_path)?;
            let mut writer = ZipWriter::new(f);
            writer.start_file("sub/hello.txt", SimpleFileOptions::default())?;
            writer.write_all(b"hello-canon")?;
            writer.finish()?;
        }
        let real_dest = dir.path().join("real_dest");
        std::fs::create_dir_all(&real_dest)?;
        let symlink_dest = dir.path().join("link_dest");
        std::os::unix::fs::symlink(&real_dest, &symlink_dest)?;

        unpack_archive_stream_with_limits(
            &zip_path,
            &symlink_dest,
            0,
            ArchiveExtractionLimits::DEFAULT,
        )?;
        assert_eq!(
            std::fs::read(real_dest.join("sub/hello.txt"))?,
            b"hello-canon"
        );
        Ok(())
    }

    #[test]
    fn test_unpack_single_entry_to_file_removes_partial_on_overflow_and_rejects_symlink(
    ) -> Result<()> {
        let dir = tempfile::tempdir()?;
        let zip_path = dir.path().join("single.zip");
        {
            let f = File::create(&zip_path)?;
            let mut writer = ZipWriter::new(f);
            writer.start_file("big.bin", SimpleFileOptions::default())?;
            writer.write_all(&[0x42; 256])?;
            #[cfg(unix)]
            {
                let sym_opts = SimpleFileOptions::default().system(System::Unix);
                writer.add_symlink("link.txt", "/etc/passwd", sym_opts)?;
            }
            writer.finish()?;
        }

        let out_big = dir.path().join("out_big.bin");
        let err = unpack_single_entry_to_file_secure(&zip_path, "big.bin", &out_big, 64)
            .expect_err("overflowing entry must fail");
        assert!(err.to_string().contains("exceeds max_bytes budget"));
        assert!(
            !out_big.exists(),
            "partial output file must be rolled back on overflow"
        );

        #[cfg(unix)]
        {
            let out_sym = dir.path().join("out_sym.txt");
            let sym_err = unpack_single_entry_to_file_secure(&zip_path, "link.txt", &out_sym, 1024)
                .expect_err("ZIP symlink entry must be rejected");
            assert!(sym_err.to_string().contains("not a regular file"));
            assert!(!out_sym.exists());
        }
        Ok(())
    }

    #[test]
    fn test_f01_unpack_single_entry_preserves_existing_dir_and_existing_file_on_error() -> Result<()>
    {
        let dir = tempfile::tempdir()?;
        let zip_path = dir.path().join("single.zip");
        {
            let f = File::create(&zip_path)?;
            let mut writer = ZipWriter::new(f);
            writer.start_file("big.bin", SimpleFileOptions::default())?;
            writer.write_all(&[0x55; 256])?;
            writer.finish()?;
        }

        // 1. Targeting an existing non-empty directory must fail WITHOUT deleting it!
        let existing_dir = dir.path().join("precious_dir");
        std::fs::create_dir_all(&existing_dir)?;
        let marker = existing_dir.join("keep.txt");
        std::fs::write(&marker, b"do-not-delete")?;

        let dir_err = unpack_single_entry_to_file_secure(&zip_path, "big.bin", &existing_dir, 1024)
            .expect_err("extracting onto existing directory must fail");
        assert!(dir_err.downcast_ref::<ArchiveSecurityError>().is_some());
        assert!(existing_dir.is_dir(), "existing directory must survive");
        assert_eq!(std::fs::read(&marker)?, b"do-not-delete");

        // 2. Exceeding max_bytes against an existing file must preserve the original file intact!
        let existing_file = dir.path().join("existing.bin");
        std::fs::write(&existing_file, b"original-contents")?;
        let cap_err = unpack_single_entry_to_file_secure(&zip_path, "big.bin", &existing_file, 64)
            .expect_err("exceeding max_bytes must fail");
        assert!(cap_err.downcast_ref::<ArchiveSecurityError>().is_some());
        assert_eq!(std::fs::read(&existing_file)?, b"original-contents");
        Ok(())
    }

    #[test]
    fn test_f02_zip_strip_components_rejects_nested_parent_traversal() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let zip_path = dir.path().join("strip_slip.zip");
        {
            let f = File::create(&zip_path)?;
            let mut writer = ZipWriter::new(f);
            writer.start_file("a/b/../../outside/evil.txt", SimpleFileOptions::default())?;
            writer.write_all(b"escaped")?;
            writer.finish()?;
        }

        let staging = dir.path().join("nested").join("staging");
        let err = unpack_archive_stream_with_limits(
            &zip_path,
            &staging,
            2,
            ArchiveExtractionLimits::DEFAULT,
        )
        .expect_err("a/b/../../outside/evil.txt with strip_components=2 must fail");
        assert!(
            err.downcast_ref::<ArchiveSecurityError>().is_some(),
            "expected ArchiveSecurityError, got: {err:#}"
        );
        assert!(
            !dir.path().join("outside").exists(),
            "outside/ directory must never be created"
        );
        assert!(
            !dir.path().join("nested").join("outside").exists(),
            "nested/outside/ directory must never be created"
        );
        Ok(())
    }

    #[test]
    fn test_f03_virtual_symlink_parent_escape_detected_without_os_symlinks() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dunce::canonicalize(dir.path())?;
        // Simulate unprivileged Windows copy fallback: `d1/d2/s` was copied as a real directory
        // at depth 3 while logically pointing to `../../other` (depth 1). Then `d1/d2/s/escape`
        // points to `../../outside` — safe from depth 3, but escapes root from depth 1!
        std::fs::create_dir_all(root.join("other"))?;
        std::fs::create_dir_all(root.join("d1/d2/s"))?;
        let created = vec![
            (PathBuf::from("../../other"), root.join("d1/d2/s")),
            (PathBuf::from("../../outside"), root.join("d1/d2/s/escape")),
        ];
        let err = verify_extracted_symlinks_contained(&root, &created)
            .expect_err("virtual symlink parent escape must be rejected");
        assert!(
            err.downcast_ref::<ArchiveSecurityError>().is_some(),
            "expected ArchiveSecurityError, got: {err:#}"
        );
        Ok(())
    }

    #[test]
    fn test_f13_multipass_framework_forward_referenced_symlinks_in_copy_fallback() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dunce::canonicalize(dir.path())?;
        let fw = root.join("Foo.framework");
        std::fs::create_dir_all(fw.join("Versions/A/Headers"))?;
        std::fs::write(fw.join("Versions/A/Headers/foo.h"), b"// header")?;

        // Alphabetical order matching real Apple SDK archives:
        // `Headers -> Versions/Current/Headers` appears BEFORE `Versions/Current -> A`.
        let pending = vec![
            (
                PathBuf::from("Versions/Current/Headers"),
                fw.join("Headers"),
            ),
            (PathBuf::from("A"), fw.join("Versions/Current")),
        ];
        let mut tracker = ExtractionLimitTracker::new(ArchiveExtractionLimits::DEFAULT);
        materialize_deferred_symlinks_inner(
            &root,
            &pending,
            &mut tracker,
            "test copy fallback",
            false, // Force copy-fallback mode on all platforms
        )?;

        assert_eq!(
            std::fs::read(fw.join("Headers/foo.h"))?,
            b"// header",
            "forward-referenced framework Headers symlink must materialize in copy fallback"
        );
        assert_eq!(
            std::fs::read(fw.join("Versions/Current/Headers/foo.h"))?,
            b"// header"
        );
        Ok(())
    }

    #[test]
    fn test_sec04_prevalidates_deferred_symlinks_before_remove_file() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dunce::canonicalize(dir.path())?;
        let existing_file = root.join("keep_me.txt");
        std::fs::write(&existing_file, b"important data")?;

        let pending = vec![
            // Escaping symlink targeting existing_file path
            (PathBuf::from("../../outside"), existing_file.clone()),
        ];
        let mut tracker = ExtractionLimitTracker::new(ArchiveExtractionLimits::DEFAULT);
        let res =
            materialize_deferred_symlinks_inner(&root, &pending, &mut tracker, "sec04 test", false);
        assert!(res.is_err(), "escaping deferred symlink must fail");
        assert_eq!(
            std::fs::read(&existing_file)?,
            b"important data",
            "existing file must not be deleted when deferred symlink pre-validation fails"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn test_sec09_measure_copy_bytes_follows_contained_internal_symlink() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dunce::canonicalize(dir.path())?;
        let sub = root.join("sub");
        std::fs::create_dir_all(&sub)?;
        let big = root.join("big.bin");
        std::fs::write(&big, vec![0xABu8; 2048])?;
        std::os::unix::fs::symlink("../big.bin", sub.join("link_to_big.bin"))?;

        let err = measure_copy_bytes_within_budget(&root, &sub, 1024, 1000)
            .expect_err("internal symlink to oversized file must exceed remaining budget");
        assert!(
            err.downcast_ref::<ArchiveSecurityError>().is_some(),
            "expected ArchiveSecurityError, got: {err:#}"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn test_zero_byte_diamond_dag_stopped_by_entry_budget() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dunce::canonicalize(dir.path())?;
        // Build a 10-level diamond DAG pointing to an empty 0-byte directory.
        // Without an entry cap, DFS visits > 2^10 paths even though total bytes == 0.
        let mut prev = root.join("lvl0");
        std::fs::create_dir_all(&prev)?;
        std::fs::write(prev.join("empty"), b"")?;
        for i in 1..=10 {
            let cur = root.join(format!("lvl{i}"));
            std::fs::create_dir_all(&cur)?;
            std::os::unix::fs::symlink(format!("../lvl{}", i - 1), cur.join("a"))?;
            std::os::unix::fs::symlink(format!("../lvl{}", i - 1), cur.join("b"))?;
            prev = cur;
        }
        let err = measure_copy_bytes_within_budget(&root, &prev, u64::MAX, 64)
            .expect_err("0-byte diamond DAG must trip remaining_entries budget");
        assert!(
            err.downcast_ref::<ArchiveSecurityError>().is_some()
                && err.to_string().contains("entry budget"),
            "expected entry-budget ArchiveSecurityError, got: {err:#}"
        );
        Ok(())
    }
}
