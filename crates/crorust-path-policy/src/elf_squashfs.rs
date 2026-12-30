//! Dependency-free ELF64/ELF32 layout parser for locating embedded SquashFS v4 payloads and
//! AppImage Type-2 signature sections (`.sha256_sig`, `.sig_key`, `.digest_md5`).
//!
//! # Security Invariants
//! - Caps program/section header counts at [`MAX_ELF_PHDRS`] / [`MAX_ELF_SHDRS`] (4096) and
//!   signature sections at [`MAX_SIG_SECTION_BYTES`] (1 MiB).
//! - Rejects overlapping signature spans, `SHF_ALLOC` signature sections, and post-ELF padding
//!   beyond [`MAX_POST_ELF_PADDING`] (64 KiB) before any SquashFS offset is trusted.

use std::io::{Read, Seek, SeekFrom};

/// ELF section flag marking loadable/allocated sections.
pub const SHF_ALLOC: u64 = 0x2;
/// ELF section type for program-defined data.
pub const SHT_PROGBITS: u32 = 1;
/// ELF section type occupying no file bytes.
pub const SHT_NOBITS: u32 = 8;
/// ELF program header type for loadable segments.
pub const PT_LOAD: u32 = 1;
/// Maximum allowed size of an AppImage signature section or `.shstrtab` (1 MiB).
pub const MAX_SIG_SECTION_BYTES: u64 = 1024 * 1024;
/// Maximum allowed gap between ELF `image_end` and embedded SquashFS superblock (64 KiB).
pub const MAX_POST_ELF_PADDING: u64 = 64 * 1024;
/// Maximum allowed ELF64 program header count.
pub const MAX_ELF_PHDRS: u64 = 4096;
/// Maximum allowed ELF64 section header count.
pub const MAX_ELF_SHDRS: u64 = 4096;
/// Size in bytes of a SquashFS v4.0 superblock.
pub const SQUASHFS_SUPERBLOCK_SIZE: u64 = 96;
/// SquashFS v4.0 little-endian magic bytes (`hsqs`).
pub const SQUASHFS_MAGIC: [u8; 4] = *b"hsqs";

/// Byte range of a single ELF64 section inside the image file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ElfSectionSpan {
    /// Starting file offset in bytes.
    pub offset: u64,
    /// Section size in bytes.
    pub size: u64,
}

/// Validated layout summary of an ELF64 AppImage runtime binary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElfAppImageLayout {
    /// Highest file offset covered by ELF headers, segments, or sections.
    pub image_end: u64,
    /// ELF `e_machine` architecture identifier.
    pub machine: u16,
    /// Span of the optional `.sha256_sig` section.
    pub sha256_sig: Option<ElfSectionSpan>,
    /// Span of the optional `.sig_key` section.
    pub sig_key: Option<ElfSectionSpan>,
    /// Span of the optional `.digest_md5` section.
    pub digest_md5: Option<ElfSectionSpan>,
}

fn spans_overlap(a: ElfSectionSpan, b: ElfSectionSpan) -> bool {
    if a.size == 0 || b.size == 0 {
        return false;
    }
    let a_end = a.offset.saturating_add(a.size);
    let b_end = b.offset.saturating_add(b.size);
    a.offset < b_end && b.offset < a_end
}

fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}
fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}
fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(buf[off..off + 8].try_into().unwrap())
}

/// Scans an ELF64 little-endian AppImage runtime header, bounds-checking EVERY program header,
/// section header, `.shstrtab`, and section span against `file_len` (`[SEC-18]`).
/// When `require_sig_sections` is true, validates `.sha256_sig`, `.sig_key`, and optional
/// `.digest_md5` are `SHT_PROGBITS`, non-`SHF_ALLOC`, `<= 1 MiB`, unique, and disjoint from all
/// headers, `PT_LOAD` segments, and other sections.
pub fn scan_elf64_appimage_layout<R: Read + Seek>(
    reader: &mut R,
    file_len: u64,
    require_sig_sections: bool,
) -> Result<ElfAppImageLayout, String> {
    if file_len < 64 {
        return Err("file too small to contain an ELF64 header".into());
    }
    reader.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    let mut ehdr = [0u8; 64];
    reader.read_exact(&mut ehdr).map_err(|e| e.to_string())?;
    if &ehdr[0..4] != b"\x7fELF" || ehdr[4] != 2 || ehdr[5] != 1 {
        return Err("not a valid ELF64 little-endian binary".into());
    }
    let machine = read_u16_le(&ehdr, 18);
    let e_phoff = read_u64_le(&ehdr, 32);
    let e_shoff = read_u64_le(&ehdr, 40);
    let e_phentsize = read_u16_le(&ehdr, 54) as u64;
    let e_phnum = read_u16_le(&ehdr, 56) as u64;
    let e_shentsize = read_u16_le(&ehdr, 58) as u64;
    let e_shnum = read_u16_le(&ehdr, 60) as u64;
    let e_shstrndx = read_u16_le(&ehdr, 62) as u64;

    if (e_shoff != 0 && e_shnum == 0) || e_phnum == 0xFFFF || e_shstrndx == 0xFFFF {
        return Err("extended ELF64 section/program numbering is not supported".into());
    }

    let mut image_end: u64 = 64;
    let mut pt_load_spans = Vec::new();
    let mut ph_table_span = ElfSectionSpan { offset: 0, size: 0 };

    if e_phoff != 0 && e_phnum != 0 {
        if e_phnum > MAX_ELF_PHDRS {
            return Err(format!(
                "ELF64 e_phnum ({e_phnum}) exceeds maximum ({MAX_ELF_PHDRS})"
            ));
        }
        if e_phentsize < 56 {
            return Err(format!("invalid ELF64 e_phentsize: {e_phentsize}"));
        }
        let ph_total = e_phnum
            .checked_mul(e_phentsize)
            .ok_or("ph table overflow")?;
        let ph_end = e_phoff.checked_add(ph_total).ok_or("ph end overflow")?;
        if ph_end > file_len {
            return Err("ELF64 program header table exceeds file length".into());
        }
        ph_table_span = ElfSectionSpan {
            offset: e_phoff,
            size: ph_total,
        };
        image_end = image_end.max(ph_end);

        if e_phentsize == 56 {
            reader
                .seek(SeekFrom::Start(e_phoff))
                .map_err(|e| e.to_string())?;
            const BATCH: usize = 64;
            let mut batch_buf = vec![0u8; 56 * BATCH];
            let mut remaining = e_phnum as usize;
            while remaining > 0 {
                let take = remaining.min(BATCH);
                let slice = &mut batch_buf[..take * 56];
                reader.read_exact(slice).map_err(|e| e.to_string())?;
                for ph_buf in slice.as_chunks::<56>().0 {
                    let p_type = read_u32_le(ph_buf, 0);
                    let p_offset = read_u64_le(ph_buf, 8);
                    let p_filesz = read_u64_le(ph_buf, 32);
                    let seg_end = p_offset
                        .checked_add(p_filesz)
                        .ok_or("PT segment overflow")?;
                    if p_filesz > 0 {
                        if seg_end > file_len {
                            return Err("ELF64 program segment exceeds file length".into());
                        }
                        image_end = image_end.max(seg_end);
                        if p_type == PT_LOAD {
                            pt_load_spans.push(ElfSectionSpan {
                                offset: p_offset,
                                size: p_filesz,
                            });
                        }
                    }
                }
                remaining -= take;
            }
        } else {
            let mut ph_buf = [0u8; 56];
            for i in 0..e_phnum {
                let off = e_phoff + i * e_phentsize;
                reader
                    .seek(SeekFrom::Start(off))
                    .map_err(|e| e.to_string())?;
                reader.read_exact(&mut ph_buf).map_err(|e| e.to_string())?;
                let p_type = read_u32_le(&ph_buf, 0);
                let p_offset = read_u64_le(&ph_buf, 8);
                let p_filesz = read_u64_le(&ph_buf, 32);
                let seg_end = p_offset
                    .checked_add(p_filesz)
                    .ok_or("PT segment overflow")?;
                if p_filesz > 0 {
                    if seg_end > file_len {
                        return Err("ELF64 program segment exceeds file length".into());
                    }
                    image_end = image_end.max(seg_end);
                    if p_type == PT_LOAD {
                        pt_load_spans.push(ElfSectionSpan {
                            offset: p_offset,
                            size: p_filesz,
                        });
                    }
                }
            }
        }
    }

    let mut sha256_sig = None;
    let mut sig_key = None;
    let mut digest_md5 = None;
    let mut shdr_span = ElfSectionSpan { offset: 0, size: 0 };
    let mut strtab_span = ElfSectionSpan { offset: 0, size: 0 };
    let mut non_sig_spans = Vec::new();

    if e_shoff != 0 && e_shnum != 0 {
        if e_shnum > MAX_ELF_SHDRS {
            return Err(format!(
                "ELF64 e_shnum ({e_shnum}) exceeds maximum ({MAX_ELF_SHDRS})"
            ));
        }
        if e_shentsize < 64 {
            return Err(format!("invalid ELF64 e_shentsize: {e_shentsize}"));
        }
        let sh_total = e_shnum
            .checked_mul(e_shentsize)
            .ok_or("sh table overflow")?;
        let sh_end = e_shoff.checked_add(sh_total).ok_or("sh end overflow")?;
        if sh_end > file_len {
            return Err("ELF64 section header table exceeds file length".into());
        }
        shdr_span = ElfSectionSpan {
            offset: e_shoff,
            size: sh_total,
        };
        image_end = image_end.max(sh_end);

        // Read .shstrtab if valid and bounded
        let strtab: Vec<u8> = if e_shstrndx < e_shnum {
            let str_hdr_off = e_shoff + e_shstrndx * e_shentsize;
            reader
                .seek(SeekFrom::Start(str_hdr_off))
                .map_err(|e| e.to_string())?;
            let mut sh = [0u8; 64];
            reader.read_exact(&mut sh).map_err(|e| e.to_string())?;
            let st_type = read_u32_le(&sh, 4);
            let st_off = read_u64_le(&sh, 24);
            let st_size = read_u64_le(&sh, 32);
            if st_type == SHT_NOBITS {
                return Err("ELF64 .shstrtab cannot be SHT_NOBITS".into());
            }
            let st_end = st_off.checked_add(st_size).ok_or(".shstrtab overflow")?;
            if st_end > file_len || st_size > MAX_SIG_SECTION_BYTES {
                return Err("ELF64 .shstrtab out of bounds or exceeds 1 MiB cap".into());
            }
            strtab_span = ElfSectionSpan {
                offset: st_off,
                size: st_size,
            };
            let mut buf = vec![0u8; st_size as usize];
            reader
                .seek(SeekFrom::Start(st_off))
                .map_err(|e| e.to_string())?;
            reader.read_exact(&mut buf).map_err(|e| e.to_string())?;
            buf
        } else if require_sig_sections {
            return Err("ELF64 e_shstrndx out of bounds".into());
        } else {
            Vec::new()
        };

        let mut process_shdr = |idx: u64, sh: &[u8]| -> Result<(), String> {
            let sh_name = read_u32_le(sh, 0) as usize;
            let sh_type = read_u32_le(sh, 4);
            let sh_flags = read_u64_le(sh, 8);
            let sh_offset = read_u64_le(sh, 24);
            let sh_size = read_u64_le(sh, 32);

            if sh_type != SHT_NOBITS {
                let sec_end = sh_offset.checked_add(sh_size).ok_or("section overflow")?;
                if sh_offset > file_len || sec_end > file_len {
                    return Err(format!("ELF64 section {idx} exceeds file length"));
                }
                if sh_size > 0 {
                    image_end = image_end.max(sec_end);
                }
            }

            let name_opt = strtab.get(sh_name..).and_then(|tail| {
                let nul = tail.iter().position(|&b| b == 0)?;
                std::str::from_utf8(&tail[..nul]).ok()
            });

            if let Some(name @ (".sha256_sig" | ".sig_key" | ".digest_md5")) = name_opt {
                if sh_type != SHT_PROGBITS {
                    return Err(format!("ELF64 section {name} must be SHT_PROGBITS"));
                }
                if (sh_flags & SHF_ALLOC) != 0 {
                    return Err(format!("ELF64 section {name} must not have SHF_ALLOC set"));
                }
                if sh_size > MAX_SIG_SECTION_BYTES {
                    return Err(format!("ELF64 section {name} exceeds 1 MiB cap"));
                }
                let span = ElfSectionSpan {
                    offset: sh_offset,
                    size: sh_size,
                };
                let slot = match name {
                    ".sha256_sig" => &mut sha256_sig,
                    ".sig_key" => &mut sig_key,
                    _ => &mut digest_md5,
                };
                if slot.is_some() {
                    return Err(format!("duplicate ELF64 section {name}"));
                }
                *slot = Some(span);
            } else if sh_type != SHT_NOBITS && sh_size > 0 {
                non_sig_spans.push(ElfSectionSpan {
                    offset: sh_offset,
                    size: sh_size,
                });
            }
            Ok(())
        };

        if e_shentsize == 64 {
            reader
                .seek(SeekFrom::Start(e_shoff))
                .map_err(|e| e.to_string())?;
            const BATCH: usize = 64;
            let mut batch_buf = vec![0u8; 64 * BATCH];
            let mut idx: u64 = 0;
            let mut remaining = e_shnum as usize;
            while remaining > 0 {
                let take = remaining.min(BATCH);
                let slice = &mut batch_buf[..take * 64];
                reader.read_exact(slice).map_err(|e| e.to_string())?;
                for sh in slice.as_chunks::<64>().0 {
                    process_shdr(idx, sh)?;
                    idx += 1;
                }
                remaining -= take;
            }
        } else {
            let mut sh = [0u8; 64];
            for idx in 0..e_shnum {
                let hdr_off = e_shoff + idx * e_shentsize;
                reader
                    .seek(SeekFrom::Start(hdr_off))
                    .map_err(|e| e.to_string())?;
                reader.read_exact(&mut sh).map_err(|e| e.to_string())?;
                process_shdr(idx, &sh)?;
            }
        }
    }

    if require_sig_sections {
        let s_sig = sha256_sig.ok_or("missing ELF64 .sha256_sig section")?;
        let s_key = sig_key.ok_or("missing ELF64 .sig_key section")?;
        if s_sig.size == 0 {
            return Err("ELF64 .sha256_sig section must have non-zero size".into());
        }
        if s_key.size == 0 {
            return Err("ELF64 .sig_key section must have non-zero size".into());
        }
        let mut sig_spans = vec![s_sig, s_key];
        if let Some(s_md5) = digest_md5 {
            if s_md5.size == 0 {
                return Err("ELF64 .digest_md5 section must have non-zero size".into());
            }
            sig_spans.push(s_md5);
        }
        let ehdr_span = ElfSectionSpan {
            offset: 0,
            size: 64,
        };
        for (i, &a) in sig_spans.iter().enumerate() {
            if a.offset > image_end
                || a.offset
                    .checked_add(a.size)
                    .is_none_or(|end| end > image_end)
            {
                return Err("ELF64 signature section extends beyond ELF image_end".into());
            }
            for &b in sig_spans.iter().skip(i + 1) {
                if spans_overlap(a, b) {
                    return Err("ELF64 signature sections overlap each other".into());
                }
            }
            for &forbidden in &[ehdr_span, ph_table_span, shdr_span, strtab_span] {
                if spans_overlap(a, forbidden) {
                    return Err("ELF64 signature section overlaps ELF metadata table".into());
                }
            }
            for &seg in &pt_load_spans {
                if spans_overlap(a, seg) {
                    return Err("ELF64 signature section overlaps PT_LOAD segment".into());
                }
            }
            for &other in &non_sig_spans {
                if spans_overlap(a, other) {
                    return Err("ELF64 signature section overlaps non-signature section".into());
                }
            }
        }
    }

    Ok(ElfAppImageLayout {
        image_end,
        machine,
        sha256_sig,
        sig_key,
        digest_md5,
    })
}

/// Reads a single named non-`SHF_ALLOC` section from an ELF64 reader with full bounds checks
/// and strips trailing NUL padding bytes (`[SEC-18]`).
///
/// Returns `Ok(None)` when the queried signature section is absent, `Ok(Some(bytes))` when
/// present, and `Err(msg)` on malformed ELF data, unsupported section names, or I/O failure.
pub fn read_elf64_section_trimmed<R: Read + Seek>(
    reader: &mut R,
    file_len: u64,
    target_name: &str,
) -> Result<Option<Vec<u8>>, String> {
    let layout = scan_elf64_appimage_layout(reader, file_len, false)?;
    let span = match target_name {
        ".sha256_sig" => layout.sha256_sig,
        ".sig_key" => layout.sig_key,
        ".digest_md5" => layout.digest_md5,
        _ => return Err(format!("unsupported ELF64 section query `{target_name}`")),
    };
    let Some(span) = span else {
        return Ok(None);
    };
    let mut data = vec![0u8; span.size as usize];
    reader
        .seek(SeekFrom::Start(span.offset))
        .map_err(|e| e.to_string())?;
    reader.read_exact(&mut data).map_err(|e| e.to_string())?;
    while data.last() == Some(&0) {
        data.pop();
    }
    Ok(Some(data))
}

/// Validates a 96-byte SquashFS v4.0 superblock (magic `hsqs`, version 4.0, power-of-2 block size 4K..1M).
pub fn is_valid_squashfs_v4_superblock(sb: &[u8; 96]) -> bool {
    if sb[0..4] != SQUASHFS_MAGIC {
        return false;
    }
    let block_size = read_u32_le(sb, 12);
    let major = read_u16_le(sb, 28);
    let minor = read_u16_le(sb, 30);
    major == 4
        && minor == 0
        && block_size.is_power_of_two()
        && (4096..=1_048_576).contains(&block_size)
}

/// Locates SquashFS v4.0 payload at `elf_end` or within a bounded 64 KiB post-ELF padding window
/// using a single sequential read (zero redundant seeks, `[PERF-16]`).
pub fn locate_squashfs_v4_offset<R: Read + Seek>(
    reader: &mut R,
    elf_end: u64,
    file_len: u64,
) -> Result<u64, String> {
    if elf_end
        .checked_add(SQUASHFS_SUPERBLOCK_SIZE)
        .is_none_or(|e| e > file_len)
    {
        return Err("no room for SquashFS v4 superblock after ELF64 image".into());
    }
    let scan_end = file_len.min(
        elf_end
            .saturating_add(MAX_POST_ELF_PADDING)
            .saturating_add(SQUASHFS_SUPERBLOCK_SIZE),
    );
    let scan_len = (scan_end - elf_end) as usize;
    reader
        .seek(SeekFrom::Start(elf_end))
        .map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; scan_len];
    reader.read_exact(&mut buf).map_err(|e| e.to_string())?;
    for rel in 0..=buf.len().saturating_sub(96) {
        if buf[rel..rel + 4] == SQUASHFS_MAGIC {
            let sb: &[u8; 96] = buf[rel..rel + 96].try_into().unwrap();
            if is_valid_squashfs_v4_superblock(sb) {
                return Ok(elf_end + rel as u64);
            }
        }
    }
    Err("SquashFS v4 superblock not found within 64 KiB post-ELF window".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn build_minimal_elf_with_sig_sections(
        sig_offset: u64,
        sig_size: u64,
        key_offset: u64,
        key_size: u64,
    ) -> Vec<u8> {
        // Layout:
        //   0..64: ELF64 header
        //   64..128: .shstrtab ("\0.shstrtab\0.sha256_sig\0.sig_key\0")
        //   128..160: signature payload bytes
        //   160..416: 4 section headers (null, .shstrtab, .sha256_sig, .sig_key)
        let shstrtab = b"\0.shstrtab\0.sha256_sig\0.sig_key\0";
        let shoff: u64 = 160;
        let mut buf = vec![0u8; 416];

        // ELF64 LE header
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELFCLASS64
        buf[5] = 1; // ELFDATA2LSB
        buf[6] = 1; // EV_CURRENT
        buf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        buf[40..48].copy_from_slice(&shoff.to_le_bytes());
        buf[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
        buf[60..62].copy_from_slice(&4u16.to_le_bytes()); // e_shnum
        buf[62..64].copy_from_slice(&1u16.to_le_bytes()); // e_shstrndx

        buf[64..64 + shstrtab.len()].copy_from_slice(shstrtab);

        let write_shdr = |buf: &mut [u8],
                          idx: usize,
                          name: u32,
                          sh_type: u32,
                          flags: u64,
                          offset: u64,
                          size: u64| {
            let base = shoff as usize + idx * 64;
            buf[base..base + 4].copy_from_slice(&name.to_le_bytes());
            buf[base + 4..base + 8].copy_from_slice(&sh_type.to_le_bytes());
            buf[base + 8..base + 16].copy_from_slice(&flags.to_le_bytes());
            buf[base + 24..base + 32].copy_from_slice(&offset.to_le_bytes());
            buf[base + 32..base + 40].copy_from_slice(&size.to_le_bytes());
        };

        // idx 1: .shstrtab (offset 1 in shstrtab)
        write_shdr(&mut buf, 1, 1, 3, 0, 64, shstrtab.len() as u64);
        // idx 2: .sha256_sig (offset 11 in shstrtab)
        write_shdr(&mut buf, 2, 11, SHT_PROGBITS, 0, sig_offset, sig_size);
        // idx 3: .sig_key (offset 23 in shstrtab)
        write_shdr(&mut buf, 3, 23, SHT_PROGBITS, 0, key_offset, key_size);

        buf
    }

    #[test]
    fn elf64_scanner_rejects_zero_size_sig_and_oob_zero_size_section() {
        // Valid non-zero disjoint sig sections pass
        let valid = build_minimal_elf_with_sig_sections(128, 16, 144, 16);
        let layout = scan_elf64_appimage_layout(&mut Cursor::new(&valid), valid.len() as u64, true)
            .expect("valid sig sections should pass");
        assert_eq!(layout.sha256_sig.unwrap().size, 16);
        assert_eq!(layout.sig_key.unwrap().size, 16);

        // Zero-sized .sha256_sig must be rejected when require_sig_sections = true
        let zero_sig = build_minimal_elf_with_sig_sections(128, 0, 144, 16);
        assert!(scan_elf64_appimage_layout(
            &mut Cursor::new(&zero_sig),
            zero_sig.len() as u64,
            true
        )
        .is_err());

        // Out-of-bounds sh_offset with sh_size == 0 must be rejected unconditionally
        let oob_zero = build_minimal_elf_with_sig_sections(9999, 0, 144, 16);
        assert!(scan_elf64_appimage_layout(
            &mut Cursor::new(&oob_zero),
            oob_zero.len() as u64,
            false
        )
        .is_err());
    }
}
