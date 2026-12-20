use anyhow::{Context, Result};
use std::fs::File;
use std::io::{Cursor, Read, Seek, Write};
use std::path::{Path, PathBuf};
use zip::read::ZipArchive;
use zip::write::FileOptions;
use zip::{CompressionMethod, ZipWriter};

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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveEntryOffset {
    pub header_offset: u64,
    pub data_offset: u64,
    pub uncompressed_size: u64,
    pub compressed_size: u64,
    pub crc32: u32,
    pub alignment_boundary: u32,
    pub is_stored: bool,
    pub is_directory: bool,
    pub entry_name: String,
}

pub struct AlignedArchiveSink<W: Write + Seek> {
    archive_writer: ZipWriter<W>,
}

impl AlignedArchiveSink<File> {
    pub fn create_target(destination: &Path) -> Result<Self> {
        Self::new_path(destination, false)
    }

    pub fn new_path(destination: &Path, _compress: bool) -> Result<Self> {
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

    pub fn ingest_directory_recursive_with_opts(
        &mut self,
        prefix: &str,
        source_dir: &Path,
        opts: ArchiveEntryOptions,
    ) -> Result<()> {
        if !source_dir.is_dir() {
            return Ok(());
        }
        let mut collected = Vec::new();
        for item in walkdir::WalkDir::new(source_dir).follow_links(true) {
            let item = item?;
            let disk_path = item.path().to_path_buf();
            if disk_path.is_file() {
                let relative_name = disk_path
                    .strip_prefix(source_dir)?
                    .to_string_lossy()
                    .replace('\\', "/");
                let qualified_name = if prefix.is_empty() {
                    relative_name
                } else {
                    format!("{prefix}/{relative_name}")
                };
                collected.push((qualified_name, disk_path));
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
        let mut entries: Vec<(String, PathBuf, std::fs::FileType)> = Vec::new();
        for item in walkdir::WalkDir::new(source_dir).follow_links(false) {
            let item = item?;
            let disk_path = item.path().to_path_buf();
            if disk_path == source_dir {
                continue;
            }
            let ftype = item.file_type();
            if ftype.is_symlink() || ftype.is_file() {
                let relative_name = disk_path
                    .strip_prefix(source_dir)?
                    .to_string_lossy()
                    .replace('\\', "/");
                let qualified_name = if prefix.is_empty() {
                    relative_name
                } else {
                    format!("{prefix}/{relative_name}")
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
                let target_str = target.to_string_lossy().replace('\\', "/");
                let sym_opts = FileOptions::default().compression_method(CompressionMethod::Stored);
                self.archive_writer
                    .add_symlink(&name, target_str, sym_opts)
                    .with_context(|| format!("failed adding symlink entry '{name}' to archive"))?;
            } else {
                let rel_in_dir = path
                    .strip_prefix(source_dir)?
                    .to_string_lossy()
                    .replace('\\', "/");
                let is_explicit_exec = executable_relpaths
                    .iter()
                    .any(|&e| rel_in_dir == e || rel_in_dir.ends_with(&format!("/{e}")));
                let unix_mode = detect_unix_mode_for_bundle_file(&path, is_explicit_exec);
                let file_opts = FileOptions::default()
                    .compression_method(method)
                    .unix_permissions(unix_mode);
                self.archive_writer
                    .start_file(&name, file_opts)
                    .with_context(|| format!("failed creating zip entry '{name}'"))?;
                let mut handle = File::open(&path).with_context(|| {
                    format!("failed opening file payload at {}", path.display())
                })?;
                std::io::copy(&mut handle, &mut self.archive_writer)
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

    pub fn finalize_archive_bytes(mut self) -> Result<Vec<u8>> {
        let inner_cursor = self.archive_writer.finish()?;
        Ok(inner_cursor.into_inner())
    }
}

impl<W: Write + Seek> Write for AlignedArchiveSink<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.archive_writer.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.archive_writer.flush()
    }
}

impl<W: Write + Seek> AlignedArchiveSink<W> {
    pub fn new(writer: W) -> Self {
        Self {
            archive_writer: ZipWriter::new(writer),
        }
    }

    pub fn write_entry_reader<R: Read>(
        &mut self,
        name: &str,
        reader: &mut R,
        strategy: EntryCompressionStrategy,
    ) -> Result<u64> {
        let align_val = strategy.boundary_alignment();
        let method_kind = strategy.resolved_compression_method();
        let entry_opts = FileOptions::default().compression_method(method_kind);

        if align_val > 1 {
            let align_u16 = u16::try_from(align_val).with_context(|| {
                format!(
                    "ZIP entry '{name}' alignment {align_val} exceeds maximum u16 alignment (65535)"
                )
            })?;
            self.archive_writer
                .start_file_aligned(name, entry_opts, align_u16)
                .with_context(|| {
                    format!("failed creating aligned zip item '{name}' boundary={align_val}")
                })?;
        } else {
            self.archive_writer
                .start_file(name, entry_opts)
                .with_context(|| format!("failed creating zip entry '{name}'"))?;
        }

        let written = std::io::copy(reader, &mut self.archive_writer)
            .with_context(|| format!("failed streaming payload for '{name}'"))?;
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

    pub fn ingest_directory_recursive(&mut self, prefix: &str, source_dir: &Path) -> Result<()> {
        if !source_dir.is_dir() {
            return Ok(());
        }
        for item in walkdir::WalkDir::new(source_dir).follow_links(true) {
            let item = item?;
            let current = item.path();
            if current.is_file() {
                let rel = current
                    .strip_prefix(source_dir)?
                    .to_string_lossy()
                    .replace('\\', "/");
                let qualified = if prefix.is_empty() {
                    rel
                } else {
                    format!("{prefix}/{rel}")
                };
                let mut handle = File::open(current).with_context(|| {
                    format!("failed opening file payload at {}", current.display())
                })?;
                self.write_entry_reader(
                    &qualified,
                    &mut handle,
                    EntryCompressionStrategy::CompressedDeflate,
                )?;
            }
        }
        Ok(())
    }

    pub fn finalize(mut self) -> Result<W> {
        Ok(self.archive_writer.finish()?)
    }
}

/// Extracts all entries from a ZIP archive into `destination_dir`, stripping `strip_components`
/// leading path components from each entry while enforcing Zip Slip protection, Unix permission
/// restoration, and safe symlink replication.
pub fn unpack_archive_stream_with_strip(
    archive_path: &Path,
    destination_dir: &Path,
    strip_components: usize,
) -> Result<()> {
    let mut zip_reader = ZipArchive::new(File::open(archive_path)?)?;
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
        let name_string = entry_file.name().to_string();
        let raw_enclosed = entry_file
            .enclosed_name()
            .context("Invalid zip entry path")?;

        let stripped: PathBuf = raw_enclosed.components().skip(strip_components).collect();
        if stripped.as_os_str().is_empty() {
            continue;
        }

        let output_destination = destination_dir.join(&stripped);

        // Security: Verify existing ancestor directories are strictly contained BEFORE
        // create_dir_all so a pre-existing escaping symlink cannot create directories outside root.
        if let Some(parent) = output_destination.parent() {
            let mut existing = parent;
            while std::fs::symlink_metadata(existing).is_err() {
                match existing.parent() {
                    Some(p) if !p.as_os_str().is_empty() => existing = p,
                    _ => break,
                }
            }
            if let Ok(meta) = std::fs::symlink_metadata(existing) {
                if meta.file_type().is_symlink() {
                    anyhow::bail!(
                        "Security violation: Zip Slip path traversal detected for '{name_string}' via pre-existing symlink ancestor `{}`",
                        existing.display()
                    );
                }
                let canon_existing = dunce::canonicalize(existing).with_context(|| {
                    format!(
                        "Failed to canonicalize existing ancestor `{}` during extraction",
                        existing.display()
                    )
                })?;
                if !is_path_contained(&canon_existing, &canonical_dest) {
                    anyhow::bail!(
                        "Security violation: Zip Slip path traversal detected for '{name_string}' via pre-existing symlink ancestor `{}`",
                        canon_existing.display()
                    );
                }
            }
            std::fs::create_dir_all(parent)?;
            let canon_parent = dunce::canonicalize(parent).with_context(|| {
                format!(
                    "Failed to canonicalize parent directory `{}` during extraction",
                    parent.display()
                )
            })?;
            if !is_path_contained(&canon_parent, &canonical_dest) {
                anyhow::bail!(
                    "Security violation: Zip Slip path traversal detected for '{name_string}' via parent directory `{}`",
                    canon_parent.display()
                );
            }
        }

        // Security: Reject pre-existing symlinks (including dangling ones) so File::create
        // cannot follow a dangling symlink outside canonical_dest.
        if let Ok(meta) = std::fs::symlink_metadata(&output_destination) {
            if meta.file_type().is_symlink() {
                anyhow::bail!(
                    "Security violation: destination `{}` is a pre-existing symlink",
                    output_destination.display()
                );
            }
        }
        if let Ok(canon_path) = dunce::canonicalize(&output_destination) {
            if !is_path_contained(&canon_path, &canonical_dest) {
                anyhow::bail!(
                    "Security violation: Zip Slip path traversal detected for '{name_string}' escaping to `{}`",
                    canon_path.display()
                );
            }
        }

        if entry_file.is_dir() || entry_file.name().ends_with('/') {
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
                    anyhow::bail!(
                        "Security violation: symlink target in '{name_string}' exceeds {MAX_SYMLINK_TARGET_BYTES} bytes"
                    );
                }
                let link_str = std::str::from_utf8(&link_target)?;
                pending_symlinks.push((PathBuf::from(link_str), output_destination));
                continue;
            }
        }

        let mut out_file = File::create(&output_destination)?;
        std::io::copy(&mut entry_file, &mut out_file)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Some(unix_mode) = entry_file.unix_mode() {
                if (unix_mode & 0o170000) != 0o120000 && output_destination.exists() {
                    let _ = std::fs::set_permissions(
                        &output_destination,
                        std::fs::Permissions::from_mode(unix_mode & 0o7777),
                    );
                }
            }
        }
    }

    for (target_path, link_path) in &pending_symlinks {
        let resolved_src =
            validate_contained_symlink_target(&canonical_dest, link_path, target_path)?;
        crate::symlink::copy_symlink_entry(target_path, &resolved_src, link_path)?;
    }

    verify_extracted_symlinks_contained(&canonical_dest, &pending_symlinks)?;

    Ok(())
}

const MAX_SYMLINK_HOPS: usize = 40;

/// Strips Windows verbatim prefixes (`\\?\` and `\\?\UNC\`) for path
/// containment comparisons so a long canonical path (`>= 260` chars, where
/// `dunce::canonicalize` preserves `\\?\`) matches a short canonical root
/// (where `dunce::canonicalize` stripped `\\?\`).
///
/// Only use the normalized path for prefix checks; keep the original path
/// for filesystem I/O so long-path syscalls continue to work on Windows.
pub fn normalize_for_containment(path: &Path) -> std::borrow::Cow<'_, Path> {
    if let Some(s) = path.to_str() {
        if let Some(unc_rest) = s.strip_prefix(r"\\?\UNC\") {
            return std::borrow::Cow::Owned(PathBuf::from(format!(r"\\{unc_rest}")));
        }
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            return std::borrow::Cow::Borrowed(Path::new(rest));
        }
    }
    std::borrow::Cow::Borrowed(path)
}

/// Returns `true` if `candidate` is equal to or strictly inside `root`,
/// tolerating Windows `\\?\` / `\\?\UNC\` verbatim-prefix asymmetry between
/// short (`< 260` chars) and long (`>= 260` chars) canonical paths.
pub fn is_path_contained(candidate: &Path, root: &Path) -> bool {
    normalize_for_containment(candidate).starts_with(normalize_for_containment(root))
}

/// Resolves `start_dir` + `rel_target` step by step, following any existing
/// symlinks on disk (up to `MAX_SYMLINK_HOPS`) before applying `..` so
/// chained symlinks cannot bypass lexical containment.
fn resolve_contained_path(
    canonical_root: &Path,
    start_dir: &Path,
    rel_target: &Path,
    hops: &mut usize,
) -> Result<PathBuf> {
    use std::path::Component;

    let mut current = start_dir.to_path_buf();
    for comp in rel_target.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => {
                current.push(seg);
                if let Ok(meta) = std::fs::symlink_metadata(&current) {
                    if meta.file_type().is_symlink() {
                        *hops += 1;
                        anyhow::ensure!(
                            *hops <= MAX_SYMLINK_HOPS,
                            "Security violation: symlink loop exceeded {MAX_SYMLINK_HOPS} hops at `{}`",
                            current.display()
                        );
                        let link_dest = std::fs::read_link(&current)?;
                        anyhow::ensure!(
                            !link_dest.is_absolute(),
                            "Security violation: chained symlink `{}` points to absolute path `{}`",
                            current.display(),
                            link_dest.display()
                        );
                        let parent = current.parent().unwrap_or(canonical_root).to_path_buf();
                        current =
                            resolve_contained_path(canonical_root, &parent, &link_dest, hops)?;
                    }
                }
            }
            Component::ParentDir => {
                let popped = current.pop();
                anyhow::ensure!(
                    popped && is_path_contained(&current, canonical_root),
                    "Security violation: link target `{}` escapes extraction root `{}`",
                    rel_target.display(),
                    canonical_root.display()
                );
            }
            Component::RootDir | Component::Prefix(_) => {
                anyhow::bail!(
                    "Security violation: non-relative link target `{}` is prohibited",
                    rel_target.display()
                );
            }
        }
    }

    anyhow::ensure!(
        is_path_contained(&current, canonical_root),
        "Security violation: resolved link target `{}` escapes extraction root `{}`",
        current.display(),
        canonical_root.display()
    );
    Ok(current)
}

/// Validates that a symlink or hardlink at `link_path` pointing to `target`
/// remains strictly inside `canonical_root` both lexically and after resolving
/// any existing on-disk symlinks.
pub fn validate_contained_symlink_target(
    canonical_root: &Path,
    link_path: &Path,
    target: &Path,
) -> Result<PathBuf> {
    anyhow::ensure!(
        !target.is_absolute(),
        "Security violation: absolute link target `{}` is prohibited in archive extraction",
        target.display()
    );

    let link_parent = link_path.parent().unwrap_or(canonical_root);
    let canon_parent =
        dunce::canonicalize(link_parent).unwrap_or_else(|_| link_parent.to_path_buf());
    anyhow::ensure!(
        is_path_contained(&canon_parent, canonical_root),
        "Security violation: link parent `{}` escapes extraction root `{}`",
        canon_parent.display(),
        canonical_root.display()
    );

    let mut hops = 0usize;
    let resolved = resolve_contained_path(canonical_root, &canon_parent, target, &mut hops)?;

    if let Ok(canon_resolved) = dunce::canonicalize(&resolved) {
        anyhow::ensure!(
            is_path_contained(&canon_resolved, canonical_root),
            "Security violation: canonical link target `{}` escapes extraction root `{}`",
            canon_resolved.display(),
            canonical_root.display()
        );
        return Ok(canon_resolved);
    }

    Ok(resolved)
}

/// Post-extraction pass over all created symlinks to catch reverse-order
/// symlink chains (`escape` created before `link1`).
pub fn verify_extracted_symlinks_contained(
    canonical_root: &Path,
    created_links: &[(PathBuf, PathBuf)], // (target, link_path)
) -> Result<()> {
    let mut first_err: Option<anyhow::Error> = None;
    for (target, link_path) in created_links {
        if let Err(err) = validate_contained_symlink_target(canonical_root, link_path, target) {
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
    let mut reader = ZipArchive::new(File::open(archive_path)?)?;
    let mut entry = reader.by_name(entry_name).with_context(|| {
        format!(
            "entry '{entry_name}' not found in archive {}",
            archive_path.display()
        )
    })?;
    const MAX_PREALLOC_BYTES: usize = 16 * 1024 * 1024;
    let initial_cap = usize::try_from(entry.size())
        .unwrap_or(MAX_PREALLOC_BYTES)
        .min(MAX_PREALLOC_BYTES);
    let mut buffer = Vec::with_capacity(initial_cap);
    entry.read_to_end(&mut buffer)?;
    Ok(buffer)
}

pub fn normalize_zip_entry_path(dest: &Path) -> Result<String> {
    use std::path::Component;

    let mut path_components = Vec::new();

    for comp in dest.components() {
        match comp {
            Component::Prefix(prefix) => {
                anyhow::bail!(
                    "Invalid ZIP entry path `{}`: filesystem prefix `{}` is not allowed in archive entries",
                    dest.display(),
                    prefix.as_os_str().to_string_lossy()
                );
            }
            Component::RootDir | Component::CurDir => continue,
            Component::ParentDir => {
                anyhow::bail!(
                    "Security violation in ZIP entry path `{}`: parent directory traversal ('..') is strictly prohibited",
                    dest.display()
                );
            }
            Component::Normal(segment) => match segment.to_str() {
                Some(valid_str) => path_components.push(valid_str),
                None => {
                    #[cfg(unix)]
                    {
                        use std::os::unix::ffi::OsStrExt;
                        let raw_bytes = segment.as_bytes();
                        let hex_repr: String =
                            raw_bytes.iter().map(|b| format!("\\x{:02x}", b)).collect();
                        anyhow::bail!(
                            "Invalid non-UTF-8 path segment in ZIP entry `{}`: segment contains raw bytes `{}`. \
                             All entry paths in APK, MSIX, and IPA packages must be valid UTF-8.",
                            dest.display(),
                            hex_repr
                        );
                    }
                    #[cfg(not(unix))]
                    {
                        anyhow::bail!(
                            "Invalid non-UTF-8 path segment in ZIP entry `{}`: `{}` contains invalid Unicode or unpaired surrogates. \
                             All entry paths in APK, MSIX, and IPA packages must be valid UTF-8.",
                            dest.display(),
                            segment.to_string_lossy()
                        );
                    }
                }
            },
        }
    }

    anyhow::ensure!(
        !path_components.is_empty(),
        "ZIP entry path cannot be empty: `{}`",
        dest.display()
    );

    Ok(path_components.join("/"))
}

pub struct StreamArchiveWriter<W: Write + Seek> {
    archive_writer: ZipWriter<W>,
}

impl<W: Write + Seek> StreamArchiveWriter<W> {
    pub fn new(sink: W) -> Self {
        Self {
            archive_writer: ZipWriter::new(sink),
        }
    }

    pub fn stream_entry(
        &mut self,
        entry_name: &str,
        payload: &mut impl Read,
        policy: ArchiveEntryOptions,
    ) -> Result<u64> {
        let (method, alignment) = match policy {
            ArchiveEntryOptions::Compressed => (CompressionMethod::Deflated, 1),
            ArchiveEntryOptions::Aligned(align) => (CompressionMethod::Stored, align),
            ArchiveEntryOptions::Unaligned => (CompressionMethod::Stored, 1),
        };

        let options = FileOptions::default().compression_method(method);

        if alignment > 1 {
            self.archive_writer
                .start_file_aligned(entry_name, options, alignment)?;
        } else {
            self.archive_writer.start_file(entry_name, options)?;
        }

        let bytes_copied = std::io::copy(payload, &mut self.archive_writer)
            .with_context(|| format!("Failed streaming payload for entry `{entry_name}`"))?;

        Ok(bytes_copied)
    }

    pub fn finalize_archive(mut self) -> Result<W> {
        Ok(self.archive_writer.finish()?)
    }
}

pub struct BoundaryZipArchive(pub AlignedArchiveSink<std::fs::File>);

impl BoundaryZipArchive {
    pub fn open_or_create(path: &Path, compress: bool) -> Result<Self> {
        let sink = AlignedArchiveSink::new_path(path, compress)?;
        Ok(Self(sink))
    }

    pub fn new(path: &Path, compress: bool) -> Result<Self> {
        Self::open_or_create(path, compress)
    }

    pub fn from_file(file: File, _compress: bool) -> Self {
        Self(AlignedArchiveSink::new(file))
    }

    pub fn append_file(file: File, _compress: bool) -> Result<Self> {
        Ok(Self(AlignedArchiveSink {
            archive_writer: ZipWriter::new_append(file)?,
        }))
    }

    pub fn append(path: &Path, compress: bool) -> Result<Self> {
        let handle = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)?;
        Self::append_file(handle, compress)
    }

    pub fn add_file(
        &mut self,
        source: &Path,
        dest: &Path,
        opts: ArchiveEntryOptions,
    ) -> Result<()> {
        self.write_file_entry(source, dest, opts)
    }

    pub fn add_zip_file(&mut self, file: zip::read::ZipFile<'_>) -> Result<()> {
        self.0.archive_writer.raw_copy_file(file)?;
        Ok(())
    }

    pub fn start_file(&mut self, dest: &Path, opts: ArchiveEntryOptions) -> Result<()> {
        let normalized = normalize_zip_entry_path(dest)?;
        let align = opts.boundary_alignment();
        let method = match opts {
            ArchiveEntryOptions::Compressed => CompressionMethod::Deflated,
            _ => CompressionMethod::Stored,
        };
        let file_opts = FileOptions::default().compression_method(method);
        if align > 1 {
            self.0
                .archive_writer
                .start_file_aligned(&normalized, file_opts, align)?;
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
        self.write_directory_entry(source, dest, opts)
    }

    pub fn write_file_entry(
        &mut self,
        source: &Path,
        dest: &Path,
        opts: ArchiveEntryOptions,
    ) -> Result<()> {
        self.0.write_file_entry(source, dest, opts)
    }

    pub fn write_directory_entry(
        &mut self,
        source: &Path,
        dest: &Path,
        opts: ArchiveEntryOptions,
    ) -> Result<()> {
        self.0.write_directory_entry(source, dest, opts)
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

    pub fn finish(self) -> Result<()> {
        self.finalize_archive()
    }

    pub fn finish_into_inner(self) -> Result<File> {
        self.0.finalize()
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
                let opts = FileOptions::default().compression_method(CompressionMethod::Stored);
                w.add_symlink(name, std::str::from_utf8(content)?, opts)?;
            } else {
                let opts = FileOptions::default()
                    .compression_method(CompressionMethod::Stored)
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
    fn test_write_file_entry_streaming_alignment() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let dex_src = dir.path().join("classes.dex");
        let so_src = dir.path().join("libapp.so");
        std::fs::write(&dex_src, b"dex\n035\0payload-for-4-byte-alignment")?;
        std::fs::write(&so_src, vec![0x7f; 2048])?;

        let apk_path = dir.path().join("aligned.apk");
        let mut sink = AlignedArchiveSink::create_target(&apk_path)?;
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
            dex_entry.data_start() % 4,
            0,
            "DEX entry must be 4-byte aligned"
        );
        drop(dex_entry);

        let so_entry = reader.by_name("lib/arm64-v8a/libapp.so")?;
        assert_eq!(so_entry.compression(), CompressionMethod::Stored);
        assert_eq!(
            so_entry.data_start() % 16384,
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
}
