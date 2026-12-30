use anyhow::{bail, Context, Result};
use std::collections::{HashSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::io::{BufReader, Cursor, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

const MAX_RPATH_BYTES: usize = 4096;
const MAX_RPATH_ENTRIES: usize = 64;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DynamicLibraryResolution {
    pub resolved_paths: HashSet<PathBuf>,
    pub requires_ndk_cxx_runtime: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AvailableDynamicLibraryResolution {
    pub resolved_paths: HashSet<PathBuf>,
    pub unresolved_sonames: HashSet<String>,
    pub requires_ndk_cxx_runtime: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ElfIdentity {
    class: ElfClass,
    little_endian: bool,
    machine: u16,
}

#[derive(Debug, Default)]
struct ElfDynamicInfo {
    identity: Option<ElfIdentity>,
    needed: HashSet<String>,
    rpath: Option<String>,
    runpath: Option<String>,
}

fn expand_origin_search_paths(
    artifact: &Path,
    raw: &str,
    search_directories: &[&Path],
) -> Vec<PathBuf> {
    if raw.len() > MAX_RPATH_BYTES {
        return Vec::new();
    }
    let origin = dunce::canonicalize(artifact)
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .or_else(|| artifact.parent().map(Path::to_path_buf));
    let Some(origin) = origin else {
        return Vec::new();
    };
    let origin_str = origin.to_string_lossy();
    let canon_roots: Vec<PathBuf> = search_directories
        .iter()
        .filter_map(|d| dunce::canonicalize(d).ok())
        .collect();
    raw.split(':')
        .take(MAX_RPATH_ENTRIES)
        .filter(|entry| !entry.is_empty())
        .filter_map(|entry| {
            let had_origin = entry.contains("${ORIGIN}") || entry.contains("$ORIGIN");
            let expanded = entry
                .replace("${ORIGIN}", &origin_str)
                .replace("$ORIGIN", &origin_str);
            if expanded.contains('$') {
                return None;
            }
            let candidate = PathBuf::from(&expanded);
            if !candidate.is_absolute() {
                return None;
            }
            if had_origin {
                // Keep $ORIGIN expansions only if they don't escape via `..` traversal.
                let canon = dunce::canonicalize(&candidate).ok()?;
                if candidate
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
                    && !crate::path::is_path_contained(&canon, &origin)
                    && !canon_roots
                        .iter()
                        .any(|r| crate::path::is_path_contained(&canon, r))
                {
                    return None;
                }
                return Some(canon);
            }
            let canon = dunce::canonicalize(&candidate).ok()?;
            if canon_roots
                .iter()
                .any(|r| crate::path::is_path_contained(&canon, r))
            {
                Some(canon)
            } else {
                None
            }
        })
        .collect()
}

pub fn trace_dynamic_dependencies(
    target_binary: &Path,
    search_directories: &[&Path],
    system_provided: &HashSet<OsString>,
) -> Result<DynamicLibraryResolution> {
    let (resolved_paths, _unresolved, requires_ndk_cxx_runtime) =
        trace_dynamic_dependencies_inner(target_binary, search_directories, system_provided, true)?;
    Ok(DynamicLibraryResolution {
        resolved_paths,
        requires_ndk_cxx_runtime,
    })
}

pub fn trace_available_dynamic_dependencies(
    target_binary: &Path,
    search_directories: &[&Path],
    system_provided: &HashSet<OsString>,
) -> Result<AvailableDynamicLibraryResolution> {
    let (resolved_paths, unresolved_sonames, requires_ndk_cxx_runtime) =
        trace_dynamic_dependencies_inner(
            target_binary,
            search_directories,
            system_provided,
            false,
        )?;
    Ok(AvailableDynamicLibraryResolution {
        resolved_paths,
        unresolved_sonames,
        requires_ndk_cxx_runtime,
    })
}

fn trace_dynamic_dependencies_inner(
    target_binary: &Path,
    search_directories: &[&Path],
    system_provided: &HashSet<OsString>,
    fail_on_missing: bool,
) -> Result<(HashSet<PathBuf>, HashSet<String>, bool)> {
    let mut resolved_paths = HashSet::new();
    let mut unresolved_sonames = HashSet::new();
    let mut traversed_paths = HashSet::new();
    let mut requires_ndk_cxx_runtime = false;

    if let Ok(canonical_target) = dunce::canonicalize(target_binary) {
        traversed_paths.insert(canonical_target);
    }

    let mut pending_queue = VecDeque::new();
    pending_queue.push_back(target_binary.to_path_buf());
    let mut target_identity: Option<ElfIdentity> = None;

    while let Some(current_artifact) = pending_queue.pop_front() {
        let info = query_elf_dynamic_info(&current_artifact).with_context(|| {
            format!(
                "Failed inspecting dynamic dependencies for ELF binary: {}",
                current_artifact.display()
            )
        })?;
        if target_identity.is_none() {
            target_identity = info.identity;
        }

        // Per ld.so(8), DT_RUNPATH takes precedence over DT_RPATH when both are present.
        let origin_dirs = info
            .runpath
            .as_deref()
            .or(info.rpath.as_deref())
            .map(|raw| expand_origin_search_paths(&current_artifact, raw, search_directories))
            .unwrap_or_default();
        // Caller-supplied sysroots always take precedence over embedded RUNPATH/RPATH.
        let mut effective_dirs: Vec<&Path> = search_directories.to_vec();
        effective_dirs.extend(origin_dirs.iter().map(PathBuf::as_path));

        let mut sorted_needed: Vec<String> = info.needed.into_iter().collect();
        sorted_needed.sort();

        for soname in sorted_needed {
            if soname == "libc++_shared.so" {
                requires_ndk_cxx_runtime = true;
            } else if !system_provided.contains(OsStr::new(&soname)) {
                let resolved_path =
                    locate_shared_object_matching(&effective_dirs, &soname, target_identity)
                        .with_context(|| {
                            format!(
                                "Failed scanning search directories for shared library: {soname}"
                            )
                        })?;

                match resolved_path {
                    Some(full_path) => {
                        resolved_paths.insert(full_path.clone());
                        if traversed_paths.insert(full_path.clone()) {
                            pending_queue.push_back(full_path);
                        }
                    }
                    None => {
                        if fail_on_missing {
                            bail!(
                                "Required shared library `{soname}` was not found in sysroot search paths"
                            );
                        }
                        unresolved_sonames.insert(soname);
                    }
                }
            }
        }
    }

    Ok((resolved_paths, unresolved_sonames, requires_ndk_cxx_runtime))
}

fn query_elf_identity_from_reader<R: Read>(reader: &mut R) -> Result<ElfIdentity> {
    let mut header = [0u8; 20];
    reader
        .read_exact(&mut header)
        .context("Failed reading ELF identification header")?;

    if &header[0..4] != b"\x7fELF" {
        bail!("Not an ELF binary: invalid magic signature");
    }

    let class = match header[4] {
        1 => ElfClass::Elf32,
        2 => ElfClass::Elf64,
        other => bail!("Unsupported ELF class: {}", other),
    };

    let little_endian = match header[5] {
        1 => true,
        2 => false,
        other => bail!("Unsupported ELF data encoding: {}", other),
    };

    let machine = decode_u16(&header[18..20], little_endian);
    Ok(ElfIdentity {
        class,
        little_endian,
        machine,
    })
}

fn query_elf_dynamic_info(library_path: &Path) -> Result<ElfDynamicInfo> {
    let file = std::fs::File::open(library_path)
        .with_context(|| format!("Failed opening ELF library at {}", library_path.display()))?;
    let mut reader = BufReader::new(file);
    let identity = query_elf_identity_from_reader(&mut reader)?;
    let mut info = parse_elf_dynamic_info(&mut reader, identity.class, identity.little_endian)?;
    info.identity = Some(identity);
    Ok(info)
}

pub fn query_dt_needed_entries(library_path: &Path) -> Result<HashSet<String>> {
    let file = std::fs::File::open(library_path)
        .with_context(|| format!("Failed opening ELF library at {}", library_path.display()))?;
    let mut reader = BufReader::new(file);
    read_elf_dt_needed_stream(&mut reader)
}

pub fn read_elf_dt_needed_direct(elf_bytes: &[u8]) -> Option<HashSet<String>> {
    read_elf_dt_needed_stream(Cursor::new(elf_bytes)).ok()
}

pub fn read_elf_dt_needed_stream<R: Read + Seek>(mut reader: R) -> Result<HashSet<String>> {
    let identity = query_elf_identity_from_reader(&mut reader)?;
    parse_elf_stream(&mut reader, identity.class, identity.little_endian)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ElfClass {
    Elf32,
    Elf64,
}

impl ElfClass {
    const fn min_phentsize(self) -> usize {
        match self {
            Self::Elf32 => 32,
            Self::Elf64 => 56,
        }
    }

    const fn dyn_entry_size(self) -> u64 {
        match self {
            Self::Elf32 => 8,
            Self::Elf64 => 16,
        }
    }

    const fn phoff_offset(self) -> u64 {
        match self {
            Self::Elf32 => 28,
            Self::Elf64 => 32,
        }
    }

    const fn ph_counts_offset(self) -> u64 {
        match self {
            Self::Elf32 => 42,
            Self::Elf64 => 54,
        }
    }
}

const MAX_DYN_ENTRIES: u64 = 65_536;
const MAX_SONAME_BYTES: usize = 1024;

#[inline]
fn decode_u16(bytes: &[u8], le: bool) -> u16 {
    let arr: [u8; 2] = [bytes[0], bytes[1]];
    if le {
        u16::from_le_bytes(arr)
    } else {
        u16::from_be_bytes(arr)
    }
}

#[inline]
fn decode_u32(bytes: &[u8], le: bool) -> u32 {
    let arr: [u8; 4] = [bytes[0], bytes[1], bytes[2], bytes[3]];
    if le {
        u32::from_le_bytes(arr)
    } else {
        u32::from_be_bytes(arr)
    }
}

#[inline]
fn decode_i32(bytes: &[u8], le: bool) -> i32 {
    let arr: [u8; 4] = [bytes[0], bytes[1], bytes[2], bytes[3]];
    if le {
        i32::from_le_bytes(arr)
    } else {
        i32::from_be_bytes(arr)
    }
}

#[inline]
fn decode_u64(bytes: &[u8], le: bool) -> u64 {
    let arr: [u8; 8] = [
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ];
    if le {
        u64::from_le_bytes(arr)
    } else {
        u64::from_be_bytes(arr)
    }
}

#[inline]
fn decode_i64(bytes: &[u8], le: bool) -> i64 {
    let arr: [u8; 8] = [
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ];
    if le {
        i64::from_le_bytes(arr)
    } else {
        i64::from_be_bytes(arr)
    }
}

#[derive(Clone, Copy, Debug)]
struct LoadSegment {
    vaddr: u64,
    offset: u64,
    filesz: u64,
}

fn parse_elf_stream<R: Read + Seek>(
    reader: &mut R,
    class: ElfClass,
    le: bool,
) -> Result<HashSet<String>> {
    Ok(parse_elf_dynamic_info(reader, class, le)?.needed)
}

fn parse_elf_dynamic_info<R: Read + Seek>(
    reader: &mut R,
    class: ElfClass,
    le: bool,
) -> Result<ElfDynamicInfo> {
    let file_len = reader.seek(SeekFrom::End(0))?;

    reader.seek(SeekFrom::Start(class.phoff_offset()))?;
    let phoff = match class {
        ElfClass::Elf32 => {
            let mut b = [0u8; 4];
            reader.read_exact(&mut b)?;
            u64::from(decode_u32(&b, le))
        }
        ElfClass::Elf64 => {
            let mut b = [0u8; 8];
            reader.read_exact(&mut b)?;
            decode_u64(&b, le)
        }
    };

    reader.seek(SeekFrom::Start(class.ph_counts_offset()))?;
    let mut ph_counts = [0u8; 4];
    reader.read_exact(&mut ph_counts)?;
    let phentsize = usize::from(decode_u16(&ph_counts[0..2], le));
    let phnum = usize::from(decode_u16(&ph_counts[2..4], le));

    if phnum == 0 {
        return Ok(ElfDynamicInfo::default());
    }

    anyhow::ensure!(
        phentsize >= class.min_phentsize(),
        "Invalid ELF program header entry size {} (minimum {})",
        phentsize,
        class.min_phentsize()
    );
    let ph_table_bytes = (phnum as u64)
        .checked_mul(phentsize as u64)
        .context("ELF program header table size overflow")?;
    let ph_table_end = phoff
        .checked_add(ph_table_bytes)
        .context("ELF program header table end offset overflow")?;
    anyhow::ensure!(
        ph_table_end <= file_len,
        "ELF program header table ({phoff}..{ph_table_end}) exceeds file length {file_len}"
    );

    let mut dynamic_segment: Option<(u64, u64)> = None;
    let mut load_segments: Vec<LoadSegment> = Vec::new();

    for idx in 0..phnum {
        let idx_offset = (idx as u64)
            .checked_mul(phentsize as u64)
            .context("ELF program header index offset overflow")?;
        let seg_start = phoff
            .checked_add(idx_offset)
            .context("ELF program header offset overflow")?;
        reader.seek(SeekFrom::Start(seg_start))?;

        let (p_type, p_offset, p_vaddr, p_filesz) = match class {
            ElfClass::Elf32 => {
                let mut ph = [0u8; 32];
                reader.read_exact(&mut ph)?;
                (
                    decode_u32(&ph[0..4], le),
                    u64::from(decode_u32(&ph[4..8], le)),
                    u64::from(decode_u32(&ph[8..12], le)),
                    u64::from(decode_u32(&ph[16..20], le)),
                )
            }
            ElfClass::Elf64 => {
                let mut ph = [0u8; 56];
                reader.read_exact(&mut ph)?;
                (
                    decode_u32(&ph[0..4], le),
                    decode_u64(&ph[8..16], le),
                    decode_u64(&ph[16..24], le),
                    decode_u64(&ph[32..40], le),
                )
            }
        };

        if p_type == 1 {
            load_segments.push(LoadSegment {
                vaddr: p_vaddr,
                offset: p_offset,
                filesz: p_filesz,
            });
        } else if p_type == 2 {
            dynamic_segment = Some((p_offset, p_filesz));
        }
    }

    let Some((dyn_offset, dyn_filesz)) = dynamic_segment else {
        return Ok(ElfDynamicInfo::default());
    };
    let dyn_end = dyn_offset
        .checked_add(dyn_filesz)
        .context("PT_DYNAMIC offset + filesz overflow")?;
    anyhow::ensure!(
        dyn_end <= file_len,
        "PT_DYNAMIC segment ({dyn_offset}..{dyn_end}) exceeds file length {file_len}"
    );
    reader.seek(SeekFrom::Start(dyn_offset))?;

    let mut strtab_vaddr: Option<u64> = None;
    let mut strtab_size: Option<u64> = None;
    let mut rpath_offset: Option<u64> = None;
    let mut runpath_offset: Option<u64> = None;
    let mut needed_offsets: Vec<u64> = Vec::new();
    let mut seen_offsets: HashSet<u64> = HashSet::new();
    let max_entries = (dyn_filesz / class.dyn_entry_size()).min(MAX_DYN_ENTRIES);

    for _ in 0..max_entries {
        let (d_tag, d_val) = match class {
            ElfClass::Elf32 => {
                let mut entry = [0u8; 8];
                reader.read_exact(&mut entry)?;
                (
                    i64::from(decode_i32(&entry[0..4], le)),
                    u64::from(decode_u32(&entry[4..8], le)),
                )
            }
            ElfClass::Elf64 => {
                let mut entry = [0u8; 16];
                reader.read_exact(&mut entry)?;
                (decode_i64(&entry[0..8], le), decode_u64(&entry[8..16], le))
            }
        };

        match d_tag {
            0 => break, // DT_NULL
            1 => {
                if seen_offsets.insert(d_val) {
                    needed_offsets.push(d_val);
                }
            }
            5 => strtab_vaddr = Some(d_val),
            10 => strtab_size = Some(d_val),
            15 => rpath_offset = Some(d_val),
            29 => runpath_offset = Some(d_val),
            _ => {}
        }
    }

    if needed_offsets.is_empty() && rpath_offset.is_none() && runpath_offset.is_none() {
        return Ok(ElfDynamicInfo::default());
    }

    let strtab_address = strtab_vaddr.context("Missing DT_STRTAB in ELF dynamic section")?;
    let containing_seg = load_segments
        .iter()
        .find(|seg| {
            seg.vaddr
                .checked_add(seg.filesz)
                .is_some_and(|seg_end| strtab_address >= seg.vaddr && strtab_address < seg_end)
        })
        .context("DT_STRTAB virtual address does not fall within any PT_LOAD p_filesz range")?;

    let seg_vaddr_end = containing_seg
        .vaddr
        .checked_add(containing_seg.filesz)
        .context("PT_LOAD vaddr + filesz overflow")?;
    let rel_in_seg = strtab_address
        .checked_sub(containing_seg.vaddr)
        .context("DT_STRTAB offset underflow")?;
    let table_start = containing_seg
        .offset
        .checked_add(rel_in_seg)
        .context("DT_STRTAB file offset overflow")?;
    let seg_file_end = containing_seg
        .offset
        .checked_add(containing_seg.filesz)
        .context("PT_LOAD file offset + filesz overflow")?;
    anyhow::ensure!(
        seg_file_end <= file_len,
        "PT_LOAD containing DT_STRTAB exceeds file length {file_len}"
    );

    let max_strtab_bytes = if let Some(strsz) = strtab_size {
        let strtab_vaddr_end = strtab_address
            .checked_add(strsz)
            .context("DT_STRTAB + DT_STRSZ overflow")?;
        anyhow::ensure!(
            strtab_vaddr_end <= seg_vaddr_end,
            "DT_STRTAB + DT_STRSZ ({strtab_vaddr_end}) exceeds PT_LOAD p_filesz end ({seg_vaddr_end})"
        );
        strsz
    } else {
        seg_vaddr_end - strtab_address
    };

    let mut sonames = HashSet::new();

    for string_off in needed_offsets {
        anyhow::ensure!(
            string_off < max_strtab_bytes,
            "DT_NEEDED string offset {string_off} exceeds DT_STRTAB bounds ({max_strtab_bytes})"
        );
        let str_file_off = table_start
            .checked_add(string_off)
            .context("DT_NEEDED file offset overflow")?;
        reader.seek(SeekFrom::Start(str_file_off))?;

        let remaining_in_strtab = max_strtab_bytes - string_off;
        let read_cap = usize::try_from(remaining_in_strtab)
            .unwrap_or(usize::MAX)
            .min(MAX_SONAME_BYTES + 1);

        let mut buf = [0u8; MAX_SONAME_BYTES + 1];
        reader.read_exact(&mut buf[..read_cap])?;
        let nul_pos = buf[..read_cap]
            .iter()
            .position(|&b| b == 0)
            .with_context(|| {
                format!(
                    "ELF DT_NEEDED library name at offset {string_off} exceeded {MAX_SONAME_BYTES} bytes or missed NUL terminator"
                )
            })?;
        anyhow::ensure!(
            nul_pos <= MAX_SONAME_BYTES,
            "ELF DT_NEEDED library name exceeded {MAX_SONAME_BYTES} bytes"
        );
        let soname_str = String::from_utf8(buf[..nul_pos].to_vec())
            .context("ELF DT_NEEDED library name is not valid UTF-8")?;
        sonames.insert(soname_str);
    }

    let read_rpath_str = |reader: &mut R, offset: u64, label: &str| -> Result<Option<String>> {
        if offset >= max_strtab_bytes {
            return Ok(None);
        }
        let str_file_off = table_start
            .checked_add(offset)
            .with_context(|| format!("{label} file offset overflow"))?;
        reader.seek(SeekFrom::Start(str_file_off))?;
        let remaining_in_strtab = max_strtab_bytes - offset;
        let read_cap = usize::try_from(remaining_in_strtab)
            .unwrap_or(usize::MAX)
            .min(MAX_RPATH_BYTES + 1);
        let mut buf = vec![0u8; read_cap];
        reader.read_exact(&mut buf)?;
        let Some(nul_pos) = buf.iter().position(|&b| b == 0) else {
            return Ok(None);
        };
        if nul_pos > MAX_RPATH_BYTES {
            return Ok(None);
        }
        Ok(String::from_utf8(buf[..nul_pos].to_vec()).ok())
    };

    let rpath = match rpath_offset {
        Some(off) => read_rpath_str(reader, off, "DT_RPATH")?,
        None => None,
    };
    let runpath = match runpath_offset {
        Some(off) => read_rpath_str(reader, off, "DT_RUNPATH")?,
        None => None,
    };

    Ok(ElfDynamicInfo {
        identity: None,
        needed: sonames,
        rpath,
        runpath,
    })
}

pub fn scan_directory_for_libraries(directory: &Path) -> Result<HashSet<OsString>> {
    let mut library_names = HashSet::new();
    let dir_reader = std::fs::read_dir(directory)
        .with_context(|| format!("Failed reading library directory `{}`", directory.display()))?;

    for entry in dir_reader {
        let item = entry?;
        let full = item.path();
        if !full.is_dir() {
            let filename = item.file_name();
            let lossy = filename.to_string_lossy();
            if full.extension() == Some(OsStr::new("so")) || lossy.contains(".so.") {
                library_names.insert(filename);
            }
        }
    }

    Ok(library_names)
}

pub fn locate_shared_object(directories: &[&Path], soname: &str) -> Result<Option<PathBuf>> {
    locate_shared_object_matching(directories, soname, None)
}

fn locate_shared_object_matching(
    directories: &[&Path],
    soname: &str,
    expected_identity: Option<ElfIdentity>,
) -> Result<Option<PathBuf>> {
    anyhow::ensure!(
        !soname.is_empty()
            && !soname.contains('/')
            && !soname.contains('\\')
            && !soname.contains(':')
            && soname != "."
            && soname != ".."
            && !soname.contains('\0'),
        "Rejected unsafe DT_NEEDED library name: '{soname}'"
    );
    for base in directories {
        let candidate = base.join(soname);
        if candidate.is_file() {
            let canon = dunce::canonicalize(candidate)?;
            if let Some(expected) = expected_identity {
                let Ok(mut file) = std::fs::File::open(&canon) else {
                    continue;
                };
                match query_elf_identity_from_reader(&mut file) {
                    Ok(actual) if actual == expected => return Ok(Some(canon)),
                    Ok(actual) => {
                        tracing::debug!(
                            path = %canon.display(),
                            expected_machine = expected.machine,
                            actual_machine = actual.machine,
                            "Skipping ELF shared library with mismatched architecture/class/endianness"
                        );
                        continue;
                    }
                    Err(err) => {
                        tracing::debug!(
                            path = %canon.display(),
                            error = %err,
                            "Skipping unreadable or non-ELF shared library candidate"
                        );
                        continue;
                    }
                }
            }
            return Ok(Some(canon));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_read_elf_dt_needed_stream_synthetic_elf64() {
        let mut elf = vec![0u8; 512];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // 64-bit
        elf[5] = 1; // little endian
        elf[6] = 1; // version

        // e_phoff at 32: 64
        elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        // e_phentsize at 54: 56
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        // e_phnum at 56: 2
        elf[56..58].copy_from_slice(&2u16.to_le_bytes());

        // Phdr 0: PT_LOAD at 64
        elf[64..68].copy_from_slice(&1u32.to_le_bytes());
        elf[72..80].copy_from_slice(&0u64.to_le_bytes());
        elf[80..88].copy_from_slice(&0x1000u64.to_le_bytes());
        elf[96..104].copy_from_slice(&512u64.to_le_bytes());

        // Phdr 1: PT_DYNAMIC at 120
        elf[120..124].copy_from_slice(&2u32.to_le_bytes());
        elf[128..136].copy_from_slice(&200u64.to_le_bytes());
        elf[136..144].copy_from_slice(&0x10c8u64.to_le_bytes());
        elf[152..160].copy_from_slice(&64u64.to_le_bytes());

        // Dynamic entries at 200:
        // DT_STRTAB (5) -> vaddr 0x1130 (offset 304)
        elf[200..208].copy_from_slice(&5i64.to_le_bytes());
        elf[208..216].copy_from_slice(&0x1130u64.to_le_bytes());

        // DT_NEEDED (1) -> string offset 1 ("libtest.so")
        elf[216..224].copy_from_slice(&1i64.to_le_bytes());
        elf[224..232].copy_from_slice(&1u64.to_le_bytes());

        // DT_NEEDED (1) -> string offset 12 ("libmath.so")
        elf[232..240].copy_from_slice(&1i64.to_le_bytes());
        elf[240..248].copy_from_slice(&12u64.to_le_bytes());

        // DT_NULL (0)
        elf[248..256].copy_from_slice(&0i64.to_le_bytes());
        elf[256..264].copy_from_slice(&0u64.to_le_bytes());

        // String table at 304:
        let strtab = b"\0libtest.so\0libmath.so\0";
        elf[304..304 + strtab.len()].copy_from_slice(strtab);

        let parsed = read_elf_dt_needed_direct(&elf).expect("parsed synthetic ELF64");
        assert_eq!(parsed.len(), 2);
        assert!(parsed.contains("libtest.so"));
        assert!(parsed.contains("libmath.so"));
    }

    #[test]
    fn test_elf_locate_shared_object_rejects_traversal() {
        let dir = tempfile::tempdir().unwrap();
        assert!(locate_shared_object(&[dir.path()], "../etc/passwd").is_err());
        assert!(locate_shared_object(&[dir.path()], "sub/libfoo.so").is_err());
        assert!(locate_shared_object(&[dir.path()], "..").is_err());
    }

    #[test]
    fn test_elf_phentsize_zero_and_overflow_rejected() {
        let mut elf = vec![0u8; 128];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // 64-bit
        elf[5] = 1; // little endian
        elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        elf[54..56].copy_from_slice(&0u16.to_le_bytes()); // phentsize = 0
        elf[56..58].copy_from_slice(&2u16.to_le_bytes());
        assert!(read_elf_dt_needed_stream(Cursor::new(&elf)).is_err());

        // Overflowing phoff
        elf[32..40].copy_from_slice(&u64::MAX.to_le_bytes());
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        assert!(read_elf_dt_needed_stream(Cursor::new(&elf)).is_err());
    }

    #[test]
    fn static_et_exec_elf_with_zero_phnum_returns_empty_needed() {
        let mut elf = vec![0u8; 64];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // 64-bit
        elf[5] = 1; // little-endian
        elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
                                                          // e_phentsize = 0, e_phnum = 0
        let needed = read_elf_dt_needed_direct(&elf).expect("static ELF with phnum=0 must succeed");
        assert!(needed.is_empty());
    }

    fn build_synthetic_elf64_with_needed(machine: u16, needed_soname: Option<&str>) -> Vec<u8> {
        let mut elf = vec![0u8; 512];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // ELF64
        elf[5] = 1; // LE
        elf[6] = 1; // version
        elf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        elf[18..20].copy_from_slice(&machine.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        elf[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum

        // PT_LOAD
        elf[64..68].copy_from_slice(&1u32.to_le_bytes());
        elf[72..80].copy_from_slice(&0u64.to_le_bytes());
        elf[80..88].copy_from_slice(&0x1000u64.to_le_bytes());
        elf[96..104].copy_from_slice(&512u64.to_le_bytes());

        // PT_DYNAMIC
        elf[120..124].copy_from_slice(&2u32.to_le_bytes());
        elf[128..136].copy_from_slice(&200u64.to_le_bytes());
        elf[136..144].copy_from_slice(&0x10c8u64.to_le_bytes());
        elf[152..160].copy_from_slice(&64u64.to_le_bytes());

        // DT_STRTAB -> 0x1130 (offset 304)
        elf[200..208].copy_from_slice(&5i64.to_le_bytes());
        elf[208..216].copy_from_slice(&0x1130u64.to_le_bytes());
        if let Some(name) = needed_soname {
            elf[216..224].copy_from_slice(&1i64.to_le_bytes()); // DT_NEEDED
            elf[224..232].copy_from_slice(&1u64.to_le_bytes());
            let mut strtab = vec![0u8];
            strtab.extend_from_slice(name.as_bytes());
            strtab.push(0);
            elf[304..304 + strtab.len()].copy_from_slice(&strtab);
        }
        elf
    }

    #[test]
    fn trace_dynamic_deps_skips_mismatched_arch_shared_object() {
        const EM_X86_64: u16 = 62;
        const EM_AARCH64: u16 = 183;
        let dir_host = tempfile::tempdir().unwrap();
        let dir_sysroot = tempfile::tempdir().unwrap();
        let bin_path = dir_sysroot.path().join("app");
        let wrong_so = dir_host.path().join("libfoo.so");
        let right_so = dir_sysroot.path().join("libfoo.so");

        std::fs::write(
            &bin_path,
            build_synthetic_elf64_with_needed(EM_AARCH64, Some("libfoo.so")),
        )
        .unwrap();
        std::fs::write(
            &wrong_so,
            build_synthetic_elf64_with_needed(EM_X86_64, None),
        )
        .unwrap();
        std::fs::write(
            &right_so,
            build_synthetic_elf64_with_needed(EM_AARCH64, None),
        )
        .unwrap();

        let res = trace_dynamic_dependencies(
            &bin_path,
            &[dir_host.path(), dir_sysroot.path()],
            &HashSet::new(),
        )
        .expect("should skip EM_X86_64 candidate and pick EM_AARCH64");
        assert!(res
            .resolved_paths
            .contains(&dunce::canonicalize(&right_so).unwrap()));
        assert!(!res
            .resolved_paths
            .contains(&dunce::canonicalize(&wrong_so).unwrap()));
    }

    #[test]
    fn expand_origin_search_paths_ignores_relative_and_external_rpath() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let bin = dir.path().join("app");
        std::fs::write(&bin, b"").unwrap();
        let raw = format!(".:../lib:{}:$ORIGIN", outside.path().display());
        let expanded = expand_origin_search_paths(&bin, &raw, &[dir.path()]);
        assert_eq!(expanded, vec![dunce::canonicalize(dir.path()).unwrap()]);
    }
}
