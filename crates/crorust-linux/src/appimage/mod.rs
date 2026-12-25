use anyhow::{bail, ensure, Context, Result};
use crorust_common::IdentityKeypair;
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

pub static RUNTIME_X86_64: &[u8] = include_bytes!("../../assets/runtime-x86_64");
pub static RUNTIME_AARCH64: &[u8] = include_bytes!("../../assets/runtime-aarch64");

pub mod openpgp;
pub mod pipeline;
pub use openpgp::{
    appimage_has_embedded_signature, verify_appimage_authenticity, verify_appimage_integrity,
    verify_appimage_signature, VerifiedAppImageSignature,
};
pub use pipeline::{
    assemble_linux_package, assemble_linux_package_with_options, LinuxPackageOptions,
    LinuxPackageSpec, PackageOutputDescriptor,
};

/// Verifies that `path` is a structurally valid AppImage assembled by concatenating an ELF64
/// runtime stub with a SquashFS v4 payload:
///
/// 1. The file starts with a little-endian ELF64 header.
/// 2. The exact end of the ELF image is derived from the section header table (including
///    non-ALLOC signature sections such as `.sha256_sig` / `.sig_key`) and the program header
///    table (`p_offset + p_filesz` for every segment).
/// 3. The SquashFS v4 superblock magic (`hsqs`) begins exactly at that ELF image end.
///
/// The runtime stub and the SquashFS payload are concatenated without padding, so this
/// catches truncated/corrupted images and payloads that are not anchored to the runtime stub.
const MAX_SIG_SECTION_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, Copy)]
pub(crate) struct ElfSectionSpan {
    pub offset: u64,
    pub size: u64,
}

pub(crate) struct ElfAppImageLayout {
    pub image_end: u64,
    pub sha256_sig: Option<ElfSectionSpan>,
    pub sig_key: Option<ElfSectionSpan>,
    pub digest_md5: Option<ElfSectionSpan>,
}

fn spans_overlap(a: ElfSectionSpan, b: ElfSectionSpan) -> bool {
    let a_end = a.offset.saturating_add(a.size);
    let b_end = b.offset.saturating_add(b.size);
    a.offset < b_end && b.offset < a_end
}

pub(crate) fn scan_elf64_appimage_layout<R: Read + Seek>(
    file: &mut R,
    file_len: u64,
    require_sig_sections: bool,
) -> Result<ElfAppImageLayout> {
    ensure!(
        file_len >= 64,
        "AppImage is truncated (fewer than 64 bytes)"
    );

    file.seek(SeekFrom::Start(0))?;
    let mut ehdr = [0u8; 64];
    file.read_exact(&mut ehdr)
        .context("Failed reading ELF64 header")?;
    ensure!(
        &ehdr[0..4] == b"\x7fELF",
        "AppImage does not start with ELF magic"
    );
    ensure!(
        ehdr[4] == 2 && ehdr[5] == 1,
        "AppImage runtime stub must be a little-endian 64-bit ELF"
    );

    let e_phoff = u64::from_le_bytes(ehdr[32..40].try_into().unwrap());
    let e_shoff = u64::from_le_bytes(ehdr[40..48].try_into().unwrap());
    let e_phentsize = u16::from_le_bytes(ehdr[54..56].try_into().unwrap()) as u64;
    let e_phnum = u16::from_le_bytes(ehdr[56..58].try_into().unwrap()) as u64;
    let e_shentsize = u16::from_le_bytes(ehdr[58..60].try_into().unwrap()) as u64;
    let e_shnum = u16::from_le_bytes(ehdr[60..62].try_into().unwrap()) as u64;
    let e_shstrndx = u16::from_le_bytes(ehdr[62..64].try_into().unwrap()) as u64;

    ensure!(
        !(e_shoff != 0 && e_shnum == 0),
        "AppImage uses unsupported ELF extended section numbering"
    );
    ensure!(
        e_phnum != 0xFFFF,
        "AppImage uses unsupported ELF extended program header numbering"
    );

    let mut image_end: u64 = 64;
    let mut pt_load_spans: Vec<ElfSectionSpan> = Vec::new();
    let ph_table_span = if e_phoff > 0 && e_phnum > 0 {
        ensure!(
            e_phentsize >= 56,
            "ELF64 program header entry size ({e_phentsize}) is smaller than 56 bytes"
        );
        let ph_table_bytes = e_phentsize
            .checked_mul(e_phnum)
            .context("ELF64 program header table size overflow")?;
        let ph_table_end = e_phoff
            .checked_add(ph_table_bytes)
            .context("ELF64 program header table end overflow")?;
        ensure!(
            ph_table_end <= file_len,
            "ELF64 program header table exceeds file bounds"
        );
        image_end = image_end.max(ph_table_end);

        for ph_index in 0..e_phnum {
            let ph_offset = e_phoff
                .checked_add(
                    ph_index
                        .checked_mul(e_phentsize)
                        .context("ELF64 program header offset overflow")?,
                )
                .context("ELF64 program header offset overflow")?;
            file.seek(SeekFrom::Start(ph_offset))?;
            let mut phdr = [0u8; 56];
            file.read_exact(&mut phdr)?;
            let p_type = u32::from_le_bytes(phdr[0..4].try_into().unwrap());
            let segment_offset = u64::from_le_bytes(phdr[8..16].try_into().unwrap());
            let segment_filesz = u64::from_le_bytes(phdr[32..40].try_into().unwrap());
            let segment_end = segment_offset
                .checked_add(segment_filesz)
                .context("ELF64 program segment end offset overflow")?;
            ensure!(
                segment_end <= file_len,
                "ELF64 program segment {ph_index} exceeds file bounds"
            );
            if p_type == 1 && segment_filesz > 0 {
                pt_load_spans.push(ElfSectionSpan {
                    offset: segment_offset,
                    size: segment_filesz,
                });
            }
            image_end = image_end.max(segment_end);
        }

        Some(ElfSectionSpan {
            offset: e_phoff,
            size: ph_table_bytes,
        })
    } else {
        None
    };

    let mut sha256_sig = None;
    let mut sig_key = None;
    let mut digest_md5 = None;

    if require_sig_sections {
        ensure!(
            e_shoff > 0 && e_shnum > 0 && e_shentsize >= 64 && e_shstrndx < e_shnum,
            "AppImage runtime stub has no ELF64 section header table (cannot locate .sha256_sig / .sig_key)"
        );
    }

    if e_shoff > 0 && e_shnum > 0 {
        ensure!(
            e_shentsize >= 64,
            "ELF64 section header entry size ({e_shentsize}) is smaller than 64 bytes"
        );
        let sh_table_bytes = e_shentsize
            .checked_mul(e_shnum)
            .context("ELF64 section header table size overflow")?;
        let sh_table_end = e_shoff
            .checked_add(sh_table_bytes)
            .context("ELF64 section header table end overflow")?;
        ensure!(
            sh_table_end <= file_len,
            "ELF64 section header table exceeds file bounds"
        );
        image_end = image_end.max(sh_table_end);

        let mut strtab_span = None;
        let strtab = if e_shstrndx < e_shnum {
            let strtab_sh_off = e_shoff
                .checked_add(
                    e_shstrndx
                        .checked_mul(e_shentsize)
                        .context("ELF64 shstrtab offset overflow")?,
                )
                .context("ELF64 shstrtab offset overflow")?;
            file.seek(SeekFrom::Start(strtab_sh_off))?;
            let mut strtab_shdr = [0u8; 64];
            file.read_exact(&mut strtab_shdr)?;
            let strtab_off = u64::from_le_bytes(strtab_shdr[24..32].try_into().unwrap());
            let strtab_size = u64::from_le_bytes(strtab_shdr[32..40].try_into().unwrap());
            if require_sig_sections {
                ensure!(
                    strtab_off
                        .checked_add(strtab_size)
                        .is_some_and(|e| e <= file_len)
                        && strtab_size <= MAX_SIG_SECTION_BYTES,
                    "Invalid ELF64 .shstrtab bounds"
                );
            }
            if strtab_off
                .checked_add(strtab_size)
                .is_some_and(|e| e <= file_len)
                && strtab_size <= MAX_SIG_SECTION_BYTES
            {
                file.seek(SeekFrom::Start(strtab_off))?;
                let mut buf = vec![0u8; strtab_size as usize];
                file.read_exact(&mut buf)?;
                strtab_span = Some(ElfSectionSpan {
                    offset: strtab_off,
                    size: strtab_size,
                });
                Some(buf)
            } else {
                None
            }
        } else {
            None
        };

        let mut non_sig_section_spans: Vec<ElfSectionSpan> = Vec::new();
        for section_index in 0..e_shnum {
            let sh_offset = e_shoff
                .checked_add(
                    section_index
                        .checked_mul(e_shentsize)
                        .context("ELF64 section header offset overflow")?,
                )
                .context("ELF64 section header offset overflow")?;
            file.seek(SeekFrom::Start(sh_offset))?;
            let mut shdr = [0u8; 64];
            file.read_exact(&mut shdr)?;
            let sh_name = u32::from_le_bytes(shdr[0..4].try_into().unwrap()) as usize;
            let sh_type = u32::from_le_bytes(shdr[4..8].try_into().unwrap());
            let sh_flags = u64::from_le_bytes(shdr[8..16].try_into().unwrap());
            let section_offset = u64::from_le_bytes(shdr[24..32].try_into().unwrap());
            let section_size = u64::from_le_bytes(shdr[32..40].try_into().unwrap());

            if sh_type != 8 {
                let section_end = section_offset
                    .checked_add(section_size)
                    .context("ELF64 section end offset overflow")?;
                ensure!(
                    section_end <= file_len,
                    "ELF64 section {section_index} exceeds file bounds"
                );
                image_end = image_end.max(section_end);
            }

            if require_sig_sections {
                let name_opt = strtab.as_ref().and_then(|st| {
                    if sh_name < st.len() {
                        let end = st[sh_name..]
                            .iter()
                            .position(|&b| b == 0)
                            .map(|p| sh_name + p)
                            .unwrap_or(st.len());
                        std::str::from_utf8(&st[sh_name..end]).ok()
                    } else {
                        None
                    }
                });
                if let Some(name) =
                    name_opt.filter(|&n| matches!(n, ".sha256_sig" | ".sig_key" | ".digest_md5"))
                {
                    ensure!(
                        sh_type == 1,
                        "AppImage ELF section `{name}` must be SHT_PROGBITS (1), got {sh_type}"
                    );
                    ensure!(
                        (sh_flags & 0x2) == 0,
                        "AppImage ELF section `{name}` must not have SHF_ALLOC flag"
                    );
                    ensure!(
                        section_size <= MAX_SIG_SECTION_BYTES,
                        "AppImage ELF section `{name}` ({section_size} bytes) exceeds {MAX_SIG_SECTION_BYTES}-byte safety limit"
                    );
                    let span = ElfSectionSpan {
                        offset: section_offset,
                        size: section_size,
                    };
                    match name {
                        ".sha256_sig" => {
                            ensure!(
                                sha256_sig.is_none(),
                                "Duplicate `.sha256_sig` ELF section in AppImage"
                            );
                            sha256_sig = Some(span);
                        }
                        ".sig_key" => {
                            ensure!(
                                sig_key.is_none(),
                                "Duplicate `.sig_key` ELF section in AppImage"
                            );
                            sig_key = Some(span);
                        }
                        ".digest_md5" => {
                            ensure!(
                                digest_md5.is_none(),
                                "Duplicate `.digest_md5` ELF section in AppImage"
                            );
                            digest_md5 = Some(span);
                        }
                        _ => {}
                    }
                } else if sh_type != 8 && section_size > 0 {
                    non_sig_section_spans.push(ElfSectionSpan {
                        offset: section_offset,
                        size: section_size,
                    });
                }
            }
        }

        if require_sig_sections {
            let s_sig =
                sha256_sig.context("AppImage runtime stub is missing `.sha256_sig` section")?;
            let s_key = sig_key.context("AppImage runtime stub is missing `.sig_key` section")?;
            let ehdr_span = ElfSectionSpan {
                offset: 0,
                size: 64,
            };
            let shdr_span = ElfSectionSpan {
                offset: e_shoff,
                size: sh_table_bytes,
            };
            let mut present = vec![(".sha256_sig", s_sig), (".sig_key", s_key)];
            if let Some(md5) = digest_md5 {
                present.push((".digest_md5", md5));
            }
            for (idx, &(name_a, span_a)) in present.iter().enumerate() {
                let span_a_end = span_a
                    .offset
                    .checked_add(span_a.size)
                    .with_context(|| format!("ELF64 `{name_a}` end overflow"))?;
                ensure!(
                    span_a_end <= image_end,
                    "AppImage ELF section `{name_a}` end ({span_a_end}) exceeds SquashFS offset ({image_end})"
                );
                ensure!(
                    !spans_overlap(span_a, ehdr_span),
                    "AppImage ELF section `{name_a}` overlaps ELF64 header"
                );
                if let Some(ph_span) = ph_table_span {
                    ensure!(
                        !spans_overlap(span_a, ph_span),
                        "AppImage ELF section `{name_a}` overlaps ELF64 program header table"
                    );
                }
                ensure!(
                    !spans_overlap(span_a, shdr_span),
                    "AppImage ELF section `{name_a}` overlaps ELF64 section header table"
                );
                if let Some(st_span) = strtab_span {
                    ensure!(
                        !spans_overlap(span_a, st_span),
                        "AppImage ELF section `{name_a}` overlaps ELF64 `.shstrtab`"
                    );
                }
                for &load_span in &pt_load_spans {
                    ensure!(
                        !spans_overlap(span_a, load_span),
                        "AppImage ELF section `{name_a}` overlaps PT_LOAD segment [{}..{})",
                        load_span.offset,
                        load_span.offset.saturating_add(load_span.size)
                    );
                }
                for &other_sec in &non_sig_section_spans {
                    ensure!(
                        !spans_overlap(span_a, other_sec),
                        "AppImage ELF section `{name_a}` overlaps non-signature ELF section [{}..{})",
                        other_sec.offset,
                        other_sec.offset.saturating_add(other_sec.size)
                    );
                }
                for &(name_b, span_b) in &present[idx + 1..] {
                    ensure!(
                        !spans_overlap(span_a, span_b),
                        "AppImage ELF sections `{name_a}` and `{name_b}` overlap"
                    );
                }
            }
        }
    }

    ensure!(
        image_end <= file_len,
        "AppImage ELF image end ({image_end}) exceeds file length {file_len}"
    );
    Ok(ElfAppImageLayout {
        image_end,
        sha256_sig,
        sig_key,
        digest_md5,
    })
}

pub(crate) fn verify_appimage_structure_reader<R: Read + Seek>(
    file: &mut R,
    file_len: u64,
    label: &str,
) -> Result<()> {
    let image_end = scan_elf64_appimage_layout(file, file_len, false)?.image_end;
    ensure!(
        file_len.saturating_sub(image_end) >= 96,
        "AppImage `{label}` is missing a 96-byte SquashFS v4.0 superblock at ELF image end offset {image_end}"
    );
    file.seek(SeekFrom::Start(image_end))?;
    let mut superblock = [0u8; 96];
    file.read_exact(&mut superblock).with_context(|| {
        format!("Failed reading SquashFS superblock from AppImage `{label}` at offset {image_end}")
    })?;
    ensure!(
        &superblock[0..4] == b"hsqs",
        "AppImage `{label}` SquashFS payload is missing 'hsqs' magic at ELF image end offset {image_end}"
    );
    let block_size = u32::from_le_bytes(superblock[12..16].try_into().unwrap());
    let squashfs_major = u16::from_le_bytes(superblock[28..30].try_into().unwrap());
    let squashfs_minor = u16::from_le_bytes(superblock[30..32].try_into().unwrap());
    ensure!(
        squashfs_major == 4 && squashfs_minor == 0,
        "AppImage `{label}` SquashFS payload is not version 4.0 (got {squashfs_major}.{squashfs_minor})"
    );
    ensure!(
        block_size.is_power_of_two() && (4096..=1_048_576).contains(&block_size),
        "AppImage `{label}` SquashFS superblock has invalid block_size ({block_size})"
    );
    Ok(())
}

pub fn verify_appimage_structure(path: &Path) -> Result<()> {
    let mut file = File::open(path)
        .with_context(|| format!("Failed opening AppImage `{}`", path.display()))?;
    let file_len = file.metadata()?.len();
    verify_appimage_structure_reader(&mut file, file_len, &path.display().to_string())
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SquashfsBackend {
    #[default]
    Auto,

    System,

    #[serde(rename = "pure-rust")]
    PureRust,
}

impl std::str::FromStr for SquashfsBackend {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "auto" => Ok(Self::Auto),
            "system" => Ok(Self::System),
            "pure-rust" => Ok(Self::PureRust),
            other => bail!(
                "Invalid squashfs backend `{other}`, expected `auto`, `system`, or `pure-rust`"
            ),
        }
    }
}

impl std::fmt::Display for SquashfsBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Auto => write!(f, "auto"),
            Self::System => write!(f, "system"),
            Self::PureRust => write!(f, "pure-rust"),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SquashfsCompression {
    #[default]
    Gzip,

    Xz,
}

impl std::str::FromStr for SquashfsCompression {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "gzip" => Ok(Self::Gzip),
            "xz" => Ok(Self::Xz),
            other => bail!("Invalid squashfs compression `{other}`, expected `gzip` or `xz`"),
        }
    }
}

impl std::fmt::Display for SquashfsCompression {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Gzip => write!(f, "gzip"),
            Self::Xz => write!(f, "xz"),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
pub struct AppImageOptions {
    pub backend: SquashfsBackend,
    pub compression: SquashfsCompression,
}

/// Escapes a Freedesktop Desktop Entry `string` value (backslashes, newlines, tabs, CR).
fn escape_desktop_string(val: &str) -> String {
    let mut out = String::with_capacity(val.len());
    for ch in val.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ => out.push(ch),
        }
    }
    out
}

/// Escapes an executable path/argument for a Freedesktop `Exec=` line.
/// Quotes the token if it contains whitespace or reserved shell/desktop characters.
fn escape_desktop_exec_token(token: &str) -> String {
    let needs_quote = token.is_empty()
        || token.chars().any(|c| {
            c.is_whitespace()
                || matches!(
                    c,
                    '"' | '\''
                        | '\\'
                        | '>'
                        | '<'
                        | '~'
                        | '|'
                        | '&'
                        | ';'
                        | '$'
                        | '*'
                        | '?'
                        | '#'
                        | '('
                        | ')'
                        | '`'
                )
        });
    if !needs_quote {
        return escape_desktop_string(token);
    }
    let mut out = String::with_capacity(token.len() + 2);
    out.push('"');
    for ch in token.chars() {
        match ch {
            '"' | '`' | '$' | '\\' => {
                out.push('\\');
                out.push(ch);
            }
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

#[derive(Clone, Debug)]
pub struct DesktopEntrySpec {
    pub application_name: String,
    pub binary_entrypoint: String,
    pub icon_name: String,
    pub spec_version: String,
    pub categories: String,
    pub terminal: bool,
}

impl DesktopEntrySpec {
    pub fn for_app(name: &str) -> Self {
        Self {
            application_name: name.to_string(),
            binary_entrypoint: format!("{} %u", escape_desktop_exec_token(name)),
            icon_name: name.to_string(),
            spec_version: "1.0".to_string(),
            categories: "Utility;".to_string(),
            terminal: false,
        }
    }

    pub fn serialize_to_string(&self) -> String {
        format!(
            "[Desktop Entry]\n\
             Version={ver}\n\
             Type=Application\n\
             Terminal={term}\n\
             Name={name}\n\
             Exec={exec}\n\
             Icon={icon}\n\
             Categories={cat}\n",
            ver = escape_desktop_string(&self.spec_version),
            term = self.terminal,
            name = escape_desktop_string(&self.application_name),
            exec = escape_desktop_string(&self.binary_entrypoint),
            icon = escape_desktop_string(&self.icon_name),
            cat = escape_desktop_string(&self.categories),
        )
    }
}

pub struct AppImageContainerBuilder {
    build_root: PathBuf,
    bundle_directory: PathBuf,
    final_appdir: PathBuf,
    is_staged: bool,
    app_identifier: String,
    architecture_target: String,
}

impl Drop for AppImageContainerBuilder {
    fn drop(&mut self) {
        if self.is_staged {
            let _ = std::fs::remove_dir_all(&self.bundle_directory);
        }
    }
}

fn validate_single_identifier(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name != "."
            && name != ".."
            && !name.contains('/')
            && !name.contains('\\')
            && !name.contains('\0'),
        "Invalid AppImage binary identifier: `{name}`"
    );
    Ok(())
}

fn validate_relative_dest(relative_dest: &Path, require_non_empty: bool) -> Result<()> {
    let mut normal_components = 0usize;
    for comp in relative_dest.components() {
        match comp {
            Component::Normal(_) => normal_components += 1,
            Component::CurDir => {}
            Component::RootDir | Component::Prefix(_) | Component::ParentDir => {
                bail!(
                    "Invalid AppImage destination path `{}`: must be a relative path without parent traversal",
                    relative_dest.display()
                );
            }
        }
    }
    if require_non_empty {
        ensure!(
            normal_components > 0,
            "Invalid AppImage destination path `{}`: must name a file inside the AppDir",
            relative_dest.display()
        );
    }
    Ok(())
}

/// Deferred file reader that opens its underlying `File` on the first `read()` call
/// and closes it immediately upon EOF. Passed to `backhand::FilesystemWriter::push_file`
/// so AppDirs with >1,024 files never exhaust `RLIMIT_NOFILE` (`EMFILE`).
struct LazyFile {
    path: PathBuf,
    file: Option<File>,
    eof: bool,
}

impl LazyFile {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            file: None,
            eof: false,
        }
    }
}

impl Read for LazyFile {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.eof {
            return Ok(0);
        }
        if self.file.is_none() {
            self.file = Some(File::open(&self.path)?);
        }
        let n = self.file.as_mut().expect("opened above").read(buf)?;
        if n == 0 {
            self.file = None;
            self.eof = true;
        }
        Ok(n)
    }
}

impl AppImageContainerBuilder {
    pub fn new(build_root: &Path, name: String, arch: String) -> Result<Self> {
        validate_single_identifier(&name)?;
        std::fs::create_dir_all(build_root).with_context(|| {
            format!(
                "Failed creating AppImage build root at {}",
                build_root.display()
            )
        })?;
        let final_appdir = build_root.join(format!("{name}.AppDir"));
        let staging_dir = crorust_common::unique_temp_path(build_root, ".appdir-stage");
        std::fs::create_dir_all(&staging_dir).with_context(|| {
            format!(
                "Failed creating AppDir staging directory at {}",
                staging_dir.display()
            )
        })?;
        Ok(Self {
            build_root: build_root.to_path_buf(),
            bundle_directory: staging_dir,
            final_appdir,
            is_staged: true,
            app_identifier: name,
            architecture_target: arch,
        })
    }

    pub fn open_or_new(build_root: &Path, name: String, arch: String) -> Result<Self> {
        validate_single_identifier(&name)?;
        let appdir = build_root.join(format!("{name}.AppDir"));
        std::fs::create_dir_all(&appdir).with_context(|| {
            format!("Failed creating or opening AppDir at {}", appdir.display())
        })?;
        Ok(Self {
            build_root: build_root.to_path_buf(),
            bundle_directory: appdir.clone(),
            final_appdir: appdir,
            is_staged: false,
            app_identifier: name,
            architecture_target: arch,
        })
    }

    /// Atomically swaps the staged AppDir into `<build_root>/<name>.AppDir` under an in-process
    /// per-path mutex so concurrent builders never observe or overwrite a half-populated AppDir.
    /// Cross-process callers should also wrap this in `crorust_common::with_file_lock`.
    pub fn commit_staged(&mut self) -> Result<()> {
        if !self.is_staged {
            return Ok(());
        }
        use std::collections::HashMap;
        use std::sync::{Arc, Mutex, OnceLock};

        static APPDIR_LOCKS: OnceLock<Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>> = OnceLock::new();
        let canon_parent = self
            .final_appdir
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .and_then(|p| std::fs::canonicalize(p).ok())
            .unwrap_or_else(|| self.build_root.clone());
        let lock_key = match self.final_appdir.file_name() {
            Some(name) => canon_parent.join(name),
            None => self.final_appdir.clone(),
        };
        let lock_map = APPDIR_LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
        let per_path_lock = {
            let mut map = lock_map.lock().unwrap_or_else(|e| e.into_inner());
            Arc::clone(
                map.entry(lock_key)
                    .or_insert_with(|| Arc::new(Mutex::new(()))),
            )
        };
        let _guard = per_path_lock.lock().unwrap_or_else(|e| e.into_inner());

        let staged_dir = &self.bundle_directory;
        let final_appdir = &self.final_appdir;
        let build_root = &self.build_root;

        if std::fs::symlink_metadata(final_appdir).is_ok() {
            let backup = crorust_common::unique_temp_path(build_root, ".appdir-old");
            std::fs::rename(final_appdir, &backup).with_context(|| {
                format!(
                    "Failed moving existing AppDir `{}` to backup `{}`",
                    final_appdir.display(),
                    backup.display()
                )
            })?;
            if let Err(err) = std::fs::rename(staged_dir, final_appdir) {
                let _ = std::fs::rename(&backup, final_appdir);
                return Err(err).with_context(|| {
                    format!(
                        "Failed renaming staged AppDir `{}` into `{}`",
                        staged_dir.display(),
                        final_appdir.display()
                    )
                });
            }
            let _ = std::fs::remove_dir_all(&backup);
        } else {
            std::fs::rename(staged_dir, final_appdir).with_context(|| {
                format!(
                    "Failed renaming staged AppDir `{}` into `{}`",
                    staged_dir.display(),
                    final_appdir.display()
                )
            })?;
        }

        self.bundle_directory = self.final_appdir.clone();
        self.is_staged = false;
        Ok(())
    }

    #[inline]
    pub fn bundle_appdir(&self) -> &Path {
        &self.bundle_directory
    }

    #[inline]
    pub fn bundle_name(&self) -> &str {
        &self.app_identifier
    }

    #[inline]
    pub fn bundle_arch(&self) -> &str {
        &self.architecture_target
    }

    pub fn configure_apprun_entrypoint(&self) -> Result<()> {
        let link_target = self.bundle_directory.join("AppRun");
        let expected_target = Path::new(&self.app_identifier);

        if let Ok(existing) = std::fs::read_link(&link_target) {
            if existing == expected_target {
                return Ok(());
            }
        }
        if link_target.exists() || link_target.is_symlink() {
            let _ = std::fs::remove_file(&link_target);
        }

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(expected_target, &link_target)?;
        }
        #[cfg(windows)]
        {
            if std::os::windows::fs::symlink_file(expected_target, &link_target).is_err() {
                // Unprivileged Windows hosts reject symlink_file with ERROR_PRIVILEGE_NOT_HELD;
                // emit a tiny POSIX AppRun wrapper script instead of duplicating the full ELF binary.
                self.configure_apprun_wrapper()?;
            }
        }
        Ok(())
    }

    pub fn configure_apprun_wrapper(&self) -> Result<()> {
        validate_single_identifier(&self.app_identifier)?;
        let apprun_path = self.bundle_directory.join("AppRun");
        if apprun_path.exists() || apprun_path.is_symlink() {
            let _ = std::fs::remove_file(&apprun_path);
        }
        let escaped_bin = format!("'{}'", self.app_identifier.replace('\'', "'\\''"));
        let script = format!(
            "#!/bin/sh\n\
             HERE=\"$(dirname \"$(readlink -f \"$0\")\")\"\n\
             export LD_LIBRARY_PATH=\"$HERE/usr/lib:$HERE/lib${{LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}}\"\n\
             exec \"$HERE\"/{escaped_bin} \"$@\"\n",
        );
        std::fs::write(&apprun_path, script).with_context(|| {
            format!("Failed writing AppRun wrapper at {}", apprun_path.display())
        })?;
        #[cfg(unix)]
        std::fs::set_permissions(&apprun_path, std::fs::Permissions::from_mode(0o755))?;
        Ok(())
    }

    pub fn generate_desktop_file(&self) -> Result<()> {
        let entry = DesktopEntrySpec::for_app(&self.app_identifier);
        let path = self
            .bundle_directory
            .join(format!("{}.desktop", self.app_identifier));
        std::fs::write(&path, entry.serialize_to_string())
            .with_context(|| format!("Failed writing desktop entry to {}", path.display()))?;
        Ok(())
    }

    pub fn install_icon(&self, source_icon: &Path) -> Result<()> {
        let ext = source_icon
            .extension()
            .and_then(|e| e.to_str())
            .context("Missing or invalid icon file extension")?;
        let icon_filename = format!("{}.{}", self.app_identifier, ext);
        self.install_file(source_icon, Path::new(&icon_filename))?;

        let diricon_path = self.bundle_directory.join(".DirIcon");
        let staged_icon = self.bundle_directory.join(&icon_filename);
        crorust_common::copy_symlink_entry(Path::new(&icon_filename), &staged_icon, &diricon_path)?;
        Ok(())
    }

    pub fn install_file(&self, source: &Path, relative_dest: &Path) -> Result<()> {
        validate_relative_dest(relative_dest, true)?;
        let destination = self.bundle_directory.join(relative_dest);
        if let Some(parent_dir) = destination.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent_dir)?;
        }
        std::fs::copy(source, &destination).with_context(|| {
            format!(
                "Failed copying {} -> {}",
                source.display(),
                destination.display()
            )
        })?;

        #[cfg(unix)]
        {
            let is_primary_or_apprun = relative_dest == Path::new(&self.app_identifier)
                || relative_dest == Path::new("AppRun");
            if is_primary_or_apprun {
                std::fs::set_permissions(&destination, std::fs::Permissions::from_mode(0o755))?;
            }
        }

        if relative_dest == Path::new(&self.app_identifier)
            && std::fs::symlink_metadata(self.bundle_directory.join("AppRun")).is_err()
        {
            // Idempotent: creates the symlink once on Unix, or writes the tiny POSIX
            // wrapper on unprivileged Windows without ever duplicating the main binary.
            self.configure_apprun_entrypoint()?;
        }
        Ok(())
    }

    pub fn install_directory(&self, source_dir: &Path, relative_dest: &Path) -> Result<()> {
        validate_relative_dest(relative_dest, false)?;
        let destination = self.bundle_directory.join(relative_dest);
        std::fs::create_dir_all(&destination)?;
        crorust_common::copy_dir_all(source_dir, &destination)?;
        Ok(())
    }

    pub fn runtime_stub(&self) -> Result<&'static [u8]> {
        match self.architecture_target.as_str() {
            "x86_64" | "x64" => Ok(RUNTIME_X86_64),
            "aarch64" | "arm64" => Ok(RUNTIME_AARCH64),
            unsupported => {
                bail!("Unsupported architecture for Linux AppImage runtime stub: {unsupported}")
            }
        }
    }

    pub fn build_with_options(
        self,
        output_appimage: &Path,
        signing_identity: Option<IdentityKeypair>,
        options: &AppImageOptions,
    ) -> Result<()> {
        if matches!(options.compression, SquashfsCompression::Xz) {
            bail!(
                "SquashFS XZ compression is incompatible with the embedded CroRust Gzip runtime stub. \
                 Set `linux.compression = \"gzip\"` in manifest.toml."
            );
        }

        let execute_system_tool = match options.backend {
            SquashfsBackend::System => {
                ensure!(
                    which::which("mksquashfs").is_ok(),
                    "System mksquashfs requested, but 'mksquashfs' executable was not found on PATH."
                );
                true
            }
            SquashfsBackend::PureRust => false,
            SquashfsBackend::Auto => which::which("mksquashfs").is_ok(),
        };

        let parent = output_appimage
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(parent).with_context(|| {
            format!(
                "Failed creating output directory for AppImage at {}",
                parent.display()
            )
        })?;
        let staging_path = crorust_common::unique_temp_path(parent, ".appimage-staging");
        let mut staging_guard = crorust_common::TempPathGuard::new(staging_path.clone());

        if execute_system_tool {
            if let Err(err) =
                self.assemble_with_system_mksquashfs(&staging_path, options.compression)
            {
                if matches!(options.backend, SquashfsBackend::Auto) {
                    eprintln!(
                        "Warning: system mksquashfs failed ({err:#}); falling back to pure-Rust SquashFS builder"
                    );
                    self.assemble_with_purerust_backhand(&staging_path, options.compression)?;
                } else {
                    return Err(err);
                }
            }
        } else {
            self.assemble_with_purerust_backhand(&staging_path, options.compression)?;
        }

        if let Some(ref signer) = signing_identity {
            openpgp::sign_appimage_in_place(&staging_path, signer)
                .context("Failed embedding OpenPGP v4 signature into AppImage ELF sections")?;
        }

        crorust_common::atomic_replace_file(&staging_path, output_appimage)?;
        staging_guard.disarm();

        Ok(())
    }

    pub fn build(
        self,
        output_appimage: &Path,
        signing_identity: Option<IdentityKeypair>,
    ) -> Result<()> {
        self.build_with_options(
            output_appimage,
            signing_identity,
            &AppImageOptions::default(),
        )
    }

    fn assemble_with_system_mksquashfs(
        &self,
        output_appimage: &Path,
        compression: SquashfsCompression,
    ) -> Result<()> {
        let staging_parent = self
            .bundle_directory
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .context("AppDir has no valid parent folder")?;

        let intermediate_squashfs =
            crorust_common::unique_temp_path(staging_parent, ".appimage-squashfs");
        let mut cleanup_guard = crorust_common::TempPathGuard::new(intermediate_squashfs);

        if std::env::var("CRORUST_PRESERVE_SQUASHFS").is_ok() {
            cleanup_guard.disarm();
        }

        let comp_flag = match compression {
            SquashfsCompression::Gzip => "gzip",
            SquashfsCompression::Xz => {
                bail!(
                    "SquashFS XZ compression is incompatible with the embedded CroRust Gzip runtime stub. \
                     Set `linux.compression = \"gzip\"` in manifest.toml."
                );
            }
        };

        let mksquashfs_exe = which::which("mksquashfs")
            .context("Failed locating 'mksquashfs' executable on PATH")?;
        // mksquashfs rejects `SOURCE_DATE_EPOCH` when combined with explicit timestamp flags
        // ("SOURCE_DATE_EPOCH and command line options can't be used at the same time").
        // Clear any ambient value from the build environment and pin every timestamp via
        // the command-line options so `SquashfsBackend::System` deterministically matches
        // `SquashfsBackend::PureRust`'s `mtime: 0`.
        let execution = crorust_common::create_platform_command(&mksquashfs_exe)
            .env_remove("SOURCE_DATE_EPOCH")
            .arg(&self.bundle_directory)
            .arg(cleanup_guard.path())
            .arg("-comp")
            .arg(comp_flag)
            .arg("-root-owned")
            .arg("-mkfs-time")
            .arg("0")
            .arg("-all-time")
            .arg("0")
            .arg("-noappend")
            .arg("-quiet")
            .status()
            .context("Failed executing host mksquashfs command")?;

        ensure!(
            execution.success(),
            "mksquashfs execution returned non-zero status: {:?}",
            execution
        );

        self.concatenate_runtime_and_payload(cleanup_guard.path(), output_appimage)?;
        let _ = cleanup_guard.remove_now();
        Ok(())
    }

    fn assemble_with_purerust_backhand(
        &self,
        output_appimage: &Path,
        compression: SquashfsCompression,
    ) -> Result<()> {
        use backhand::compression::Compressor;
        use backhand::{FilesystemCompressor, FilesystemWriter, NodeHeader};
        use walkdir::WalkDir;

        let mut squash_writer = FilesystemWriter::default();

        match compression {
            SquashfsCompression::Gzip => {
                let comp = FilesystemCompressor::new(Compressor::Gzip, None)
                    .context("Failed instantiating pure-Rust Gzip compressor")?;
                squash_writer.set_compressor(comp);
            }
            SquashfsCompression::Xz => {
                bail!(
                    "SquashFS XZ compression is incompatible with the embedded CroRust Gzip runtime stub. \
                     Set `linux.compression = \"gzip\"` in manifest.toml."
                );
            }
        }

        for entry_res in WalkDir::new(&self.bundle_directory)
            .min_depth(1)
            .sort_by_file_name()
        {
            let disk_node = entry_res.with_context(|| {
                format!(
                    "Failed traversing AppDir filesystem at {}",
                    self.bundle_directory.display()
                )
            })?;

            let internal_relpath = disk_node.path().strip_prefix(&self.bundle_directory)?;
            let kind = disk_node.file_type();

            let header = NodeHeader {
                permissions: if kind.is_symlink() {
                    0o777
                } else if kind.is_dir()
                    || (kind.is_file()
                        && evaluate_entry_executability(&disk_node, &self.app_identifier))
                {
                    0o755
                } else {
                    0o644
                },
                uid: 0,
                gid: 0,
                mtime: 0,
            };

            if kind.is_dir() {
                squash_writer.push_dir(internal_relpath, header)?;
            } else if kind.is_symlink() {
                let symlink_dest = PathBuf::from(
                    std::fs::read_link(disk_node.path())?
                        .to_string_lossy()
                        .replace('\\', "/"),
                );
                squash_writer.push_symlink(symlink_dest, internal_relpath, header)?;
            } else if kind.is_file() {
                let lazy_reader = LazyFile::new(disk_node.path().to_path_buf());
                squash_writer.push_file(lazy_reader, internal_relpath, header)?;
            }
        }

        if let Some(parent) = output_appimage
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
        {
            std::fs::create_dir_all(parent)?;
        }

        let mut destination_file = File::create(output_appimage).with_context(|| {
            format!("Failed creating AppImage at {}", output_appimage.display())
        })?;

        #[cfg(unix)]
        destination_file.set_permissions(std::fs::Permissions::from_mode(0o755))?;

        let runtime_bytes = self.runtime_stub()?;
        let runtime_size = runtime_bytes.len() as u64;

        let mut buffered_sink = BufWriter::new(&mut destination_file);
        buffered_sink.write_all(runtime_bytes)?;
        buffered_sink.flush()?;

        squash_writer
            .write_with_offset(&mut buffered_sink, runtime_size)
            .context("Failed writing pure-Rust SquashFS image bytes to stream")?;

        buffered_sink.flush()?;
        Ok(())
    }

    fn concatenate_runtime_and_payload(
        &self,
        squashfs_payload: &Path,
        final_dest: &Path,
    ) -> Result<()> {
        if let Some(parent) = final_dest.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }

        let source_handle = File::open(squashfs_payload)?;
        let mut payload_reader = BufReader::new(source_handle);

        let mut target_file = File::create(final_dest)?;
        #[cfg(unix)]
        target_file.set_permissions(std::fs::Permissions::from_mode(0o755))?;

        let mut target_writer = BufWriter::new(&mut target_file);
        let stub = self.runtime_stub()?;
        target_writer.write_all(stub)?;
        std::io::copy(&mut payload_reader, &mut target_writer)?;
        target_writer.flush()?;
        Ok(())
    }
}

fn evaluate_entry_executability(entry: &walkdir::DirEntry, main_app_name: &str) -> bool {
    if let Some(name) = entry.path().file_name().and_then(|n| n.to_str()) {
        if name == "AppRun" || name == main_app_name {
            return true;
        }
    }
    #[cfg(unix)]
    if let Ok(m) = entry.metadata() {
        if (m.permissions().mode() & 0o111) != 0 {
            return true;
        }
    }
    sniff_executability_from_content(entry.path())
}

/// Cross-platform fallback for non-Unix hosts where Unix mode bits are unavailable:
/// sniffs ELF magic (`\x7fELF`) or POSIX shebang (`#!`), while excluding Rust inner
/// attributes (`#![...`) and `.rs` source files.
pub(crate) fn sniff_executability_from_content(path: &Path) -> bool {
    if path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("rs"))
    {
        return false;
    }
    if let Ok(mut f) = File::open(path) {
        let mut magic = [0u8; 4];
        if let Ok(n) = f.read(&mut magic) {
            let is_elf = n >= 4 && &magic[..4] == b"\x7fELF";
            let is_shebang = n >= 2 && &magic[..2] == b"#!" && !(n >= 3 && &magic[..3] == b"#![");
            if is_elf || is_shebang {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_evaluate_executability_ignores_rust_inner_attr() {
        let tmp = tempfile::tempdir().expect("tempdir");

        // Rust inner attribute `#![allow(dead_code)]` without `.rs` extension must NOT be executable.
        let inner_attr_no_ext = tmp.path().join("snippet");
        std::fs::write(&inner_attr_no_ext, b"#![allow(dead_code)]\nfn main() {}\n")
            .expect("write snippet");
        assert!(!sniff_executability_from_content(&inner_attr_no_ext));

        // `.rs` file even with `#!` header must NOT be executable.
        let rs_file = tmp.path().join("script.rs");
        std::fs::write(&rs_file, b"#!/usr/bin/env rust-script\nfn main() {}\n").expect("write rs");
        assert!(!sniff_executability_from_content(&rs_file));

        // Genuine POSIX shebang script MUST be detected as executable.
        let sh_file = tmp.path().join("launch.sh");
        std::fs::write(&sh_file, b"#!/bin/sh\necho hi\n").expect("write sh");
        assert!(sniff_executability_from_content(&sh_file));

        // Genuine ELF binary MUST be detected as executable.
        let elf_file = tmp.path().join("bin");
        std::fs::write(&elf_file, b"\x7fELF\x02\x01\x01\x00").expect("write elf");
        assert!(sniff_executability_from_content(&elf_file));
    }

    #[test]
    fn test_purerust_backhand_packs_over_1200_files_without_emfile() -> Result<()> {
        let temp_dir = tempfile::tempdir()?;
        let app = AppImageContainerBuilder::new(
            temp_dir.path(),
            "ManyFilesApp".to_string(),
            "x86_64".to_string(),
        )?;
        let dummy_bin = temp_dir.path().join("many_files_bin");
        std::fs::write(&dummy_bin, b"#!/bin/sh\necho many\n")?;
        app.install_file(&dummy_bin, Path::new("ManyFilesApp"))?;

        let assets_dir = app.bundle_appdir().join("assets");
        std::fs::create_dir_all(&assets_dir)?;
        for i in 0..1250 {
            std::fs::write(
                assets_dir.join(format!("file_{i:04}.txt")),
                format!("payload {i}"),
            )?;
        }

        let out = temp_dir.path().join("ManyFilesApp.AppImage");
        app.build_with_options(
            &out,
            None,
            &AppImageOptions {
                backend: SquashfsBackend::PureRust,
                compression: SquashfsCompression::Gzip,
            },
        )?;

        let bytes = std::fs::read(&out)?;
        let runtime_len = RUNTIME_X86_64.len();
        assert!(bytes.len() > runtime_len + 4);
        assert_eq!(
            &bytes[runtime_len..runtime_len + 4],
            b"hsqs",
            "AppImage must contain SquashFS v4 magic at the runtime offset"
        );
        verify_appimage_structure(&out)?;
        Ok(())
    }

    #[test]
    fn test_verify_appimage_structure_accepts_valid_and_rejects_corruption_or_truncation(
    ) -> Result<()> {
        let temp = tempfile::tempdir()?;
        let runtime_len = RUNTIME_X86_64.len();
        let mut bytes = RUNTIME_X86_64.to_vec();
        // Append a valid 96-byte SquashFS v4.0 superblock.
        let mut superblock = [0u8; 96];
        superblock[0..4].copy_from_slice(b"hsqs");
        superblock[12..16].copy_from_slice(&131_072u32.to_le_bytes());
        superblock[28..30].copy_from_slice(&4u16.to_le_bytes());
        superblock[30..32].copy_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&superblock);

        let valid = temp.path().join("valid.AppImage");
        std::fs::write(&valid, &bytes)?;
        verify_appimage_structure(&valid)?;

        // Corrupted SquashFS magic at the ELF image end.
        let bad_magic = temp.path().join("bad-magic.AppImage");
        let mut corrupted = bytes.clone();
        corrupted[runtime_len] = b'x';
        std::fs::write(&bad_magic, &corrupted)?;
        assert!(verify_appimage_structure(&bad_magic).is_err());

        // Truncated payload: fewer than 32 bytes of superblock remain.
        let truncated = temp.path().join("truncated.AppImage");
        std::fs::write(&truncated, &bytes[..runtime_len + 4])?;
        assert!(verify_appimage_structure(&truncated).is_err());

        // Corrupted ELF runtime stub magic.
        let bad_elf = temp.path().join("bad-elf.AppImage");
        let mut not_elf = bytes.clone();
        not_elf[0] = 0;
        std::fs::write(&bad_elf, &not_elf)?;
        assert!(verify_appimage_structure(&bad_elf).is_err());
        Ok(())
    }

    #[test]
    fn test_desktop_entry_escapes_newlines_and_spaces() {
        let spec = DesktopEntrySpec::for_app("My App\nExec=evil");
        let rendered = spec.serialize_to_string();

        assert!(
            !rendered.contains("\nExec=evil"),
            "newline in application name must not inject a desktop entry key line: {rendered}"
        );
        let exec_lines: Vec<&str> = rendered
            .lines()
            .filter(|line| line.starts_with("Exec="))
            .collect();
        assert_eq!(
            exec_lines.len(),
            1,
            "must emit exactly one Exec= line: {rendered}"
        );
        assert!(
            exec_lines[0].starts_with("Exec=\"My App"),
            "Exec token containing whitespace must be quoted: {}",
            exec_lines[0]
        );
        assert!(
            rendered.contains("Name=My App\\nExec=evil"),
            "Name newline must be escaped as a literal \\n: {rendered}"
        );
        assert!(
            rendered.contains("Exec=\"My App\\\\nExec=evil\" %u"),
            "Exec newline must be escaped and the token quoted: {rendered}"
        );
    }

    #[test]
    fn test_mksquashfs_backend_is_reproducible() -> Result<()> {
        if which::which("mksquashfs").is_err() {
            eprintln!(
                "skipping test_mksquashfs_backend_is_reproducible: mksquashfs not found on PATH"
            );
            return Ok(());
        }

        let temp_dir = tempfile::tempdir()?;
        let mut app = AppImageContainerBuilder::new(
            temp_dir.path(),
            "ReproApp".to_string(),
            "x86_64".to_string(),
        )?;
        let dummy_bin = temp_dir.path().join("repro_bin");
        std::fs::write(&dummy_bin, b"#!/bin/sh\necho reproducible\n")?;
        app.install_file(&dummy_bin, Path::new("ReproApp"))?;
        app.commit_staged()?;

        let first_out = temp_dir.path().join("first.AppImage");
        app.build_with_options(
            &first_out,
            None,
            &AppImageOptions {
                backend: SquashfsBackend::System,
                compression: SquashfsCompression::Gzip,
            },
        )?;

        // Change a packaged file's mtime between builds to prove timestamps are pinned.
        let installed = temp_dir.path().join("ReproApp.AppDir").join("ReproApp");
        let installed_file = std::fs::File::options().write(true).open(&installed)?;
        installed_file.set_modified(
            std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000),
        )?;
        drop(installed_file);

        let app_again = AppImageContainerBuilder::open_or_new(
            temp_dir.path(),
            "ReproApp".to_string(),
            "x86_64".to_string(),
        )?;
        let second_out = temp_dir.path().join("second.AppImage");
        app_again.build_with_options(
            &second_out,
            None,
            &AppImageOptions {
                backend: SquashfsBackend::System,
                compression: SquashfsCompression::Gzip,
            },
        )?;

        let (first_hash, _) = crorust_common::hash_file_streaming(&first_out)?;
        let (second_hash, _) = crorust_common::hash_file_streaming(&second_out)?;
        assert_eq!(
            first_hash, second_hash,
            "System mksquashfs backend output must be reproducible across file mtimes"
        );
        Ok(())
    }

    #[test]
    fn test_parallel_appdir_staging_is_atomic_and_race_free() -> Result<()> {
        let temp_dir = tempfile::tempdir()?;
        let build_root = temp_dir.path().to_path_buf();
        let bin_path = build_root.join("SharedAppBin");
        std::fs::write(&bin_path, b"#!/bin/sh\necho ok\n")?;

        let mut handles = Vec::new();
        for idx in 0..2 {
            let root = build_root.clone();
            let bin = bin_path.clone();
            handles.push(std::thread::spawn(move || -> Result<()> {
                let mut builder = AppImageContainerBuilder::new(
                    &root,
                    "ParallelApp".to_string(),
                    "x86_64".to_string(),
                )?;
                builder.configure_apprun_entrypoint()?;
                builder.generate_desktop_file()?;
                builder.install_file(&bin, Path::new("ParallelApp"))?;
                let marker = format!("thread-{idx}");
                std::fs::write(
                    builder.bundle_appdir().join("marker.txt"),
                    marker.as_bytes(),
                )?;
                builder.commit_staged()?;
                Ok(())
            }));
        }

        for h in handles {
            h.join().expect("thread must not panic")?;
        }

        let final_appdir = build_root.join("ParallelApp.AppDir");
        assert!(final_appdir.is_dir());
        assert!(final_appdir.join("AppRun").exists());
        assert!(final_appdir.join("ParallelApp.desktop").is_file());
        assert!(final_appdir.join("ParallelApp").is_file());
        let marker = std::fs::read_to_string(final_appdir.join("marker.txt"))?;
        assert!(marker == "thread-0" || marker == "thread-1");
        Ok(())
    }

    #[test]
    fn bare_filename_appimage_packaging_succeeds() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let bin = temp.path().join("bare_bin");
        std::fs::write(&bin, b"#!/bin/sh\necho bare\n")?;
        let builder = AppImageContainerBuilder::new(
            temp.path(),
            "BareApp".to_string(),
            "x86_64".to_string(),
        )?;
        builder.configure_apprun_entrypoint()?;
        builder.generate_desktop_file()?;
        builder.install_file(&bin, Path::new("BareApp"))?;

        let out = temp.path().join("bare.AppImage");
        builder.build_with_options(
            &out,
            None,
            &AppImageOptions {
                backend: SquashfsBackend::PureRust,
                compression: SquashfsCompression::Gzip,
            },
        )?;
        verify_appimage_structure(&out)?;
        Ok(())
    }
}
