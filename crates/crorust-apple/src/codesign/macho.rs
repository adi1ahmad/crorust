//! Pure-Rust Mach-O (thin 64-bit LE/BE & Universal/Fat 32/64) parser, `LC_CODE_SIGNATURE`
//! surgeon with Page-0 circular-hash safety, and code-signature verifier.

use crate::codesign::blobs::{
    encode_blob_wrapper, encode_code_directory, encode_plist_der_entitlements_blob,
    encode_superblob, encode_xml_entitlements_blob, entitlement_exec_seg_flags,
    find_sha256_codedirectory, hash_code_pages_sha256, parse_code_directory, parse_superblob,
    CodeDirectoryParams, ParsedCodeDirectory, SpecialSlotDigests, CSMAGIC_BLOBWRAPPER,
    CSSLOT_ALTERNATE_CODEDIRECTORIES_END, CSSLOT_ALTERNATE_CODEDIRECTORIES_START,
    CSSLOT_APPLICATION, CSSLOT_CODEDIRECTORY, CSSLOT_DER_ENTITLEMENTS, CSSLOT_ENTITLEMENTS,
    CSSLOT_INFOSLOT, CSSLOT_REPSPECIFIC, CSSLOT_REQUIREMENTS, CSSLOT_RESOURCEDIR,
    CSSLOT_SIGNATURESLOT, CSSLOT_TICKETSLOT, CS_ADHOC, CS_EXECSEG_MAIN_BINARY, CS_HASHTYPE_SHA1,
    CS_HASHTYPE_SHA256, CS_HASHTYPE_SHA256_TRUNCATED, CS_HASHTYPE_SHA384, CS_LINKER_SIGNED,
    CS_RUNTIME, CS_SUPPORTS_EXECSEG, CS_SUPPORTS_RUNTIME, MACHO_PAGE_SIZE, MACHO_PAGE_SIZE_SHIFT,
};
use crate::codesign::cms::{
    evaluate_apple_cms_trust, make_verification_report, sign_code_directory_cms,
};
use crate::codesign::requirements::{build_designated_requirement, extract_team_id_from_signer};
use anyhow::{bail, Context, Result};
use crorust_common::crypto::cms::TsaTransportCallback;
use crorust_common::crypto::trust::{
    TrustPolicy, TrustStatus, VerificationReport, VerifiedSigner, VerifiedTimestamp,
};
use crorust_common::IdentityKeypair;
use rayon::prelude::*;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384};
use std::collections::HashSet;
use std::fs::File;
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

/// Native-endian 64-bit Mach-O header magic (`0xfeedfacf`).
pub const MH_MAGIC_64: u32 = 0xfeed_facf;
/// Byte-swapped 64-bit Mach-O header magic (`0xcffaedfe`).
pub const MH_CIGAM_64: u32 = 0xcffa_edfe;
/// Big-endian 32-bit Universal/Fat Mach-O header magic (`0xcafebabe`).
pub const FAT_MAGIC: u32 = 0xcafe_babe;
/// Big-endian 64-bit Universal/Fat Mach-O header magic (`0xcafebabf`).
pub const FAT_MAGIC_64: u32 = 0xcafe_babf;

/// Mach-O CPU type constant for x86_64 (`0x01000007`).
pub const CPU_TYPE_X86_64: u32 = 0x0100_0007;
/// Mach-O CPU type constant for ARM64 (`0x0100000c`).
pub const CPU_TYPE_ARM64: u32 = 0x0100_000c;
/// Mach-O CPU type constant for ARM64_32 (`0x0200000c`).
pub const CPU_TYPE_ARM64_32: u32 = 0x0200_000c;

/// Mach-O file type constant for a demand-paged executable (`2`).
pub const MH_EXECUTE: u32 = 2;

const LC_SYMTAB: u32 = 0x02;
const LC_DYSYMTAB: u32 = 0x0b;
const LC_SEGMENT_64: u32 = 0x19;
const LC_CODE_SIGNATURE: u32 = 0x1d;
const LC_SEGMENT_SPLIT_INFO: u32 = 0x1e;
const LC_DYLD_INFO: u32 = 0x22;
const LC_DYLD_INFO_ONLY: u32 = 0x8000_0022;
const LC_VERSION_MIN_MACOSX: u32 = 0x24;
const LC_VERSION_MIN_IPHONEOS: u32 = 0x25;
const LC_FUNCTION_STARTS: u32 = 0x26;
const LC_DATA_IN_CODE: u32 = 0x29;
const LC_LINKER_OPTIMIZATION_HINT: u32 = 0x2e;
const LC_VERSION_MIN_TVOS: u32 = 0x2f;
const LC_VERSION_MIN_WATCHOS: u32 = 0x30;
const LC_BUILD_VERSION: u32 = 0x32;
const LC_ATOM_INFO: u32 = 0x36;
const LC_DYLD_EXPORTS_TRIE: u32 = 0x8000_0033;
const LC_DYLD_CHAINED_FIXUPS: u32 = 0x8000_0034;

/// Fallback SDK version (macOS 14.0 = 0x000e0000) when binary omits SDK version or sets 0.
const DEFAULT_RUNTIME_SDK_VERSION: u32 = 0x000e_0000;
/// Reserved CMS `CS_BlobWrapper` headroom for Page-0 circular-hash safety (16 KiB).
const CMS_RESERVED_HEADROOM: usize = 16 * 1024;
/// Maximum permitted Universal/Fat Mach-O slice alignment exponent (`2^16 = 64 KiB`, matching XNU/lipo).
const MAX_FAT_ALIGN_SHIFT: u32 = 16;
/// Maximum number of Universal/Fat Mach-O architecture slices permitted.
const MAX_FAT_ARCH_SLICES: usize = 64;
/// Maximum permitted Mach-O load commands table size (4 MiB).
const MAX_MACHO_LOAD_COMMANDS_SIZE: usize = 4 * 1024 * 1024;
/// Maximum permitted `LC_CODE_SIGNATURE` SuperBlob allocation size (64 MiB).
const MAX_MACHO_SUPERBLOB_SIZE: usize = 64 * 1024 * 1024;
/// Number of 4 KiB Mach-O pages hashed per Rayon batch during streaming signing/verification (2 MiB).
const STREAM_BATCH_PAGES: usize = 512;

#[derive(Clone, Copy, Debug)]
pub(crate) struct FatArchEntry {
    pub cputype: u32,
    pub cpusubtype: u32,
    pub offset: u64,
    pub size: u64,
    pub align: u32,
}

/// Options controlling how a Mach-O executable or dylib is signed.
#[non_exhaustive]
#[derive(Clone, Debug)]
pub struct MachoSignOptions<'a> {
    /// Signing identifier embedded in `CS_CodeDirectory`.
    pub identifier: &'a str,
    /// Optional code-signing identity (uses ad-hoc signing when `None`).
    pub signer: Option<&'a IdentityKeypair>,
    /// Enables the macOS hardened runtime (`CS_RUNTIME`) flag when signing with an identity.
    pub hardened_runtime: bool,
    /// Optional raw `Info.plist` bytes hashed into special slot `-1`.
    pub info_plist_bytes: Option<&'a [u8]>,
    /// Optional raw `_CodeSignature/CodeResources` bytes hashed into special slot `-3`.
    pub code_resources_bytes: Option<&'a [u8]>,
    /// Optional entitlements plist embedded in slots `-5` and `-7`.
    pub entitlements: Option<&'a plist::Value>,
}

impl<'a> MachoSignOptions<'a> {
    /// Creates default ad-hoc `MachoSignOptions` with the given signing identifier.
    pub fn new(identifier: &'a str) -> Self {
        Self {
            identifier,
            signer: None,
            hardened_runtime: false,
            info_plist_bytes: None,
            code_resources_bytes: None,
            entitlements: None,
        }
    }

    /// Sets the code-signing identity.
    pub fn with_signer(mut self, signer: Option<&'a IdentityKeypair>) -> Self {
        self.signer = signer;
        self
    }

    /// Enables or disables the hardened runtime flag.
    pub fn with_hardened_runtime(mut self, hardened_runtime: bool) -> Self {
        self.hardened_runtime = hardened_runtime;
        self
    }

    /// Supplies raw `Info.plist` bytes for special slot `-1`.
    pub fn with_info_plist_bytes(mut self, info_plist_bytes: Option<&'a [u8]>) -> Self {
        self.info_plist_bytes = info_plist_bytes;
        self
    }

    /// Supplies raw `_CodeSignature/CodeResources` bytes for special slot `-3`.
    pub fn with_code_resources_bytes(mut self, code_resources_bytes: Option<&'a [u8]>) -> Self {
        self.code_resources_bytes = code_resources_bytes;
        self
    }

    /// Supplies entitlements plist data for special slots `-5` and `-7`.
    pub fn with_entitlements(mut self, entitlements: Option<&'a plist::Value>) -> Self {
        self.entitlements = entitlements;
        self
    }
}

/// Summary returned after signing a Mach-O binary (primary slice).
#[derive(Clone, Debug)]
pub struct SignedMachoInfo {
    /// 20-byte truncated SHA-256 CDHash of the primary slice.
    pub cdhash_20: [u8; 20],
    /// Human-readable Designated Requirement string (suitable for `CodeResources`).
    pub requirement: String,
}

/// Lightweight parsed view of a thin or Universal Mach-O binary.
#[derive(Clone, Debug)]
pub struct MachFile<'a> {
    slices: Vec<MachSlice<'a>>,
}

/// A single thin 64-bit architecture slice inside a [`MachFile`].
#[derive(Clone, Debug)]
pub struct MachSlice<'a> {
    /// Mach-O CPU type (e.g. [`CPU_TYPE_ARM64`], [`CPU_TYPE_X86_64`]).
    pub cputype: u32,
    /// Mach-O CPU subtype.
    pub cpusubtype: u32,
    /// Raw slice bytes starting at `mach_header_64`.
    pub data: &'a [u8],
}

impl<'a> MachFile<'a> {
    /// Parses a thin 64-bit or Universal/Fat Mach-O binary from raw bytes.
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        anyhow::ensure!(bytes.len() >= 4, "Mach-O binary is shorter than 4 bytes");
        let magic_be = u32::from_be_bytes(bytes[0..4].try_into().unwrap());
        let magic_le = u32::from_le_bytes(bytes[0..4].try_into().unwrap());

        if magic_be == FAT_MAGIC || magic_be == FAT_MAGIC_64 {
            let entries = parse_fat_arch_table(magic_be, bytes, bytes.len() as u64)?;
            let mut slices = Vec::with_capacity(entries.len());
            for entry in entries {
                let start = usize::try_from(entry.offset)
                    .context("Mach-O fat slice offset exceeds platform address space")?;
                let size = usize::try_from(entry.size)
                    .context("Mach-O fat slice size exceeds platform address space")?;
                let end = start
                    .checked_add(size)
                    .context("Mach-O fat slice end overflow")?;
                slices.push(MachSlice {
                    cputype: entry.cputype,
                    cpusubtype: entry.cpusubtype,
                    data: &bytes[start..end],
                });
            }
            return Ok(Self { slices });
        }

        if magic_le == MH_MAGIC_64 || magic_be == MH_MAGIC_64 {
            let is_le = magic_le == MH_MAGIC_64;
            anyhow::ensure!(bytes.len() >= 32, "Truncated mach_header_64");
            let cputype = read_u32(bytes, 4, is_le);
            let cpusubtype = read_u32(bytes, 8, is_le);
            return Ok(Self {
                slices: vec![MachSlice {
                    cputype,
                    cpusubtype,
                    data: bytes,
                }],
            });
        }

        bail!("Unrecognized Mach-O magic: 0x{magic_le:08x}")
    }

    /// Returns all architecture slices present in this Mach-O binary.
    pub fn slices(&self) -> &[MachSlice<'a>] {
        &self.slices
    }
}

impl<'a> MachSlice<'a> {
    /// Extracts the `dataoff` and raw `LC_CODE_SIGNATURE` payload from this thin 64-bit Mach-O slice.
    pub fn code_signature_dataoff_and_bytes(&self) -> Result<Option<(usize, &'a [u8])>> {
        let meta = parse_thin_macho64_metadata(self.data)?;
        let Some(cs) = meta.code_sig else {
            return Ok(None);
        };
        let end = cs
            .dataoff
            .checked_add(cs.datasize)
            .context("LC_CODE_SIGNATURE range overflow")?;
        anyhow::ensure!(
            end <= self.data.len(),
            "LC_CODE_SIGNATURE range ({}..{end}) exceeds slice length {}",
            cs.dataoff,
            self.data.len()
        );
        Ok(Some((cs.dataoff, &self.data[cs.dataoff..end])))
    }

    /// Extracts the raw `LC_CODE_SIGNATURE` payload from this thin 64-bit Mach-O slice, if present.
    pub fn code_signature_bytes(&self) -> Result<Option<&'a [u8]>> {
        Ok(self.code_signature_dataoff_and_bytes()?.map(|(_, b)| b))
    }

    /// Parses the primary SHA-256 `CS_CodeDirectory` from this slice, if signed.
    pub fn parsed_code_directory(&self) -> Result<Option<ParsedCodeDirectory>> {
        let Some(sig_bytes) = self.code_signature_bytes()? else {
            return Ok(None);
        };
        let entries = parse_superblob(sig_bytes)?;
        let Some(cd_blob) = find_sha256_codedirectory(&entries) else {
            return Ok(None);
        };
        Ok(Some(parse_code_directory(cd_blob)?))
    }
}

pub(crate) fn select_primary_slice_index(slices: &[FatArchEntry]) -> usize {
    slices
        .iter()
        .position(|e| e.cputype == CPU_TYPE_ARM64 && (e.cpusubtype & 0x00ff_ffff) == 0)
        .or_else(|| slices.iter().position(|e| e.cputype == CPU_TYPE_ARM64))
        .unwrap_or(0)
}

fn validate_fat_slices(slices: &[FatArchEntry], header_end: u64, total_len: u64) -> Result<()> {
    anyhow::ensure!(
        (1..=MAX_FAT_ARCH_SLICES).contains(&slices.len()),
        "Universal Mach-O slice count {} outside supported range 1..={MAX_FAT_ARCH_SLICES}",
        slices.len()
    );
    let mut intervals: Vec<(u64, u64)> = Vec::with_capacity(slices.len());
    let mut seen_archs = std::collections::HashSet::with_capacity(slices.len());
    for (i, entry) in slices.iter().enumerate() {
        anyhow::ensure!(
            entry.align <= MAX_FAT_ALIGN_SHIFT,
            "Universal Mach-O slice {i} alignment shift {} exceeds maximum {MAX_FAT_ALIGN_SHIFT}",
            entry.align
        );
        let align_bytes = 1u64 << entry.align;
        anyhow::ensure!(
            entry.offset % align_bytes == 0,
            "Universal Mach-O slice {i} offset ({}) is not aligned to 2^{} ({align_bytes} bytes)",
            entry.offset,
            entry.align
        );
        anyhow::ensure!(
            entry.offset >= header_end,
            "Universal Mach-O slice {i} offset ({}) overlaps arch table header ({header_end})",
            entry.offset
        );
        anyhow::ensure!(
            entry.size >= 32,
            "Universal Mach-O slice {i} size ({}) is smaller than 32-byte mach_header_64",
            entry.size
        );
        let slice_end = entry
            .offset
            .checked_add(entry.size)
            .filter(|&e| e <= total_len)
            .with_context(|| {
                format!(
                    "Universal Mach-O slice {i} ({}..+{}) out of bounds",
                    entry.offset, entry.size
                )
            })?;
        anyhow::ensure!(
            seen_archs.insert((entry.cputype, entry.cpusubtype)),
            "Universal Mach-O contains duplicate architecture slice (0x{:08x}, 0x{:08x})",
            entry.cputype,
            entry.cpusubtype
        );
        intervals.push((entry.offset, slice_end));
    }
    intervals.sort_unstable_by_key(|&(start, _)| start);
    for w in intervals.windows(2) {
        anyhow::ensure!(
            w[0].1 <= w[1].0,
            "Universal Mach-O slices overlap ({}..{} and {}..{})",
            w[0].0,
            w[0].1,
            w[1].0,
            w[1].1
        );
    }
    Ok(())
}

/// Single canonical Universal Mach-O fat arch table parser.
/// Validates every slice against `file_len` and calls `validate_fat_slices` before returning,
/// preventing out-of-bounds slice indexing panics on 32-bit `0xCAFEBABE`.
fn parse_fat_arch_table(
    magic: u32,
    header_and_table: &[u8],
    file_len: u64,
) -> Result<Vec<FatArchEntry>> {
    anyhow::ensure!(header_and_table.len() >= 8, "Truncated Mach-O fat header");
    let nfat = u32::from_be_bytes(header_and_table[4..8].try_into().unwrap()) as usize;
    anyhow::ensure!(
        nfat > 0 && nfat <= MAX_FAT_ARCH_SLICES,
        "Invalid nfat_arch count: {nfat}"
    );

    let (entry_size, is_64) = match magic {
        FAT_MAGIC => (20usize, false),
        FAT_MAGIC_64 => (32usize, true),
        other => bail!("Unexpected fat magic 0x{other:08x}"),
    };
    let header_end = 8usize
        .checked_add(
            nfat.checked_mul(entry_size)
                .context("fat header overflow")?,
        )
        .context("fat header end overflow")?;
    anyhow::ensure!(
        header_and_table.len() >= header_end && (header_end as u64) <= file_len,
        "Mach-O fat arch table exceeds input length"
    );

    let mut entries = Vec::with_capacity(nfat);
    for i in 0..nfat {
        let base = 8 + i * entry_size;
        let cputype = u32::from_be_bytes(header_and_table[base..base + 4].try_into().unwrap());
        let cpusubtype =
            u32::from_be_bytes(header_and_table[base + 4..base + 8].try_into().unwrap());
        let (offset, size, align) = if is_64 {
            let off = u64::from_be_bytes(header_and_table[base + 8..base + 16].try_into().unwrap());
            let sz = u64::from_be_bytes(header_and_table[base + 16..base + 24].try_into().unwrap());
            let al = u32::from_be_bytes(header_and_table[base + 24..base + 28].try_into().unwrap());
            (off, sz, al)
        } else {
            let off = u32::from_be_bytes(header_and_table[base + 8..base + 12].try_into().unwrap())
                as u64;
            let sz = u32::from_be_bytes(header_and_table[base + 12..base + 16].try_into().unwrap())
                as u64;
            let al = u32::from_be_bytes(header_and_table[base + 16..base + 20].try_into().unwrap());
            (off, sz, al)
        };
        let end = offset
            .checked_add(size)
            .context("Mach-O fat slice offset+size overflow")?;
        anyhow::ensure!(
            end <= file_len,
            "Mach-O fat slice {i} ({offset}..{end}) exceeds file length {file_len}"
        );
        entries.push(FatArchEntry {
            cputype,
            cpusubtype,
            offset,
            size,
            align,
        });
    }
    validate_fat_slices(&entries, header_end as u64, file_len)?;
    Ok(entries)
}

/// Returns `true` if `bytes` begins with a thin 64-bit or valid Universal/Fat Mach-O header.
pub fn is_macho_bytes(bytes: &[u8]) -> bool {
    if bytes.len() < 4 {
        return false;
    }
    let magic_be = u32::from_be_bytes(bytes[0..4].try_into().unwrap());
    let magic_le = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
    if magic_be == MH_MAGIC_64 || magic_le == MH_MAGIC_64 {
        return true;
    }
    if magic_be == FAT_MAGIC || magic_be == FAT_MAGIC_64 {
        return parse_fat_arch_table(magic_be, bytes, bytes.len() as u64).is_ok();
    }
    false
}

/// Returns `true` if the file at `path` begins with a recognized Mach-O header.
pub fn is_macho_file(path: &Path) -> bool {
    use std::io::Read;
    let Ok(mut f) = std::fs::File::open(path) else {
        return false;
    };
    let Ok(meta) = f.metadata() else {
        return false;
    };
    let file_len = meta.len();
    if file_len < 4 {
        return false;
    }
    let mut magic = [0u8; 4];
    if f.read_exact(&mut magic).is_err() {
        return false;
    }
    let magic_be = u32::from_be_bytes(magic);
    let magic_le = u32::from_le_bytes(magic);
    if magic_be == MH_MAGIC_64 || magic_le == MH_MAGIC_64 {
        return true;
    }
    if magic_be == FAT_MAGIC || magic_be == FAT_MAGIC_64 {
        return read_macho_slice_bounds(&mut f, file_len).is_ok();
    }
    false
}

/// Signs a thin 64-bit or Universal/Fat Mach-O binary in memory, returning `(signed_bytes, info)`.
pub fn sign_macho_bytes(
    bytes: &[u8],
    opts: &MachoSignOptions<'_>,
    mut tsa_client: Option<TsaTransportCallback<'_>>,
) -> Result<(Vec<u8>, SignedMachoInfo)> {
    anyhow::ensure!(bytes.len() >= 4, "Mach-O binary is shorter than 4 bytes");
    let magic_be = u32::from_be_bytes(bytes[0..4].try_into().unwrap());
    let magic_le = u32::from_le_bytes(bytes[0..4].try_into().unwrap());

    if magic_be == FAT_MAGIC || magic_be == FAT_MAGIC_64 {
        let is_fat64 = magic_be == FAT_MAGIC_64;
        return sign_fat_macho(bytes, is_fat64, opts, &mut tsa_client);
    }

    if magic_le == MH_MAGIC_64 || magic_be == MH_MAGIC_64 {
        return sign_thin_macho64(bytes, opts, &mut tsa_client);
    }

    bail!("Unsupported Mach-O format magic: 0x{magic_le:08x}")
}

/// Signs a Mach-O file on disk in place using streaming 2 MiB Rayon-batched hashing and atomic
/// file replacement, preserving Unix permissions.
pub fn sign_macho_file(
    path: &Path,
    opts: &MachoSignOptions<'_>,
    mut tsa_client: Option<TsaTransportCallback<'_>>,
) -> Result<SignedMachoInfo> {
    let mut src = File::open(path)
        .with_context(|| format!("Failed opening Mach-O binary at {}", path.display()))?;
    let meta = src.metadata()?;
    let file_len = meta.len();
    let perms = meta.permissions();
    anyhow::ensure!(file_len >= 4, "Mach-O binary is shorter than 4 bytes");

    let mut magic_buf = [0u8; 4];
    src.read_exact(&mut magic_buf)?;
    let magic_be = u32::from_be_bytes(magic_buf);
    let magic_le = u32::from_le_bytes(magic_buf);

    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let tmp = crorust_common::unique_temp_path(parent, ".macho-sign.tmp");
    let mut guard = crorust_common::TempPathGuard::new(tmp.clone());

    let info = {
        let out_file = File::create(&tmp)?;
        let mut writer = BufWriter::with_capacity(256 * 1024, out_file);
        let info = if magic_be == FAT_MAGIC || magic_be == FAT_MAGIC_64 {
            let is_fat64 = magic_be == FAT_MAGIC_64;
            sign_fat_macho_stream(
                &mut src,
                file_len,
                is_fat64,
                opts,
                &mut tsa_client,
                &mut writer,
            )
            .with_context(|| format!("Failed signing Universal Mach-O at {}", path.display()))?
        } else if magic_le == MH_MAGIC_64 || magic_be == MH_MAGIC_64 {
            let (_, info) =
                sign_thin_macho64_stream(&mut src, 0, file_len, opts, &mut tsa_client, &mut writer)
                    .with_context(|| {
                        format!("Failed signing Mach-O binary at {}", path.display())
                    })?;
            info
        } else {
            bail!("Unsupported Mach-O format magic: 0x{magic_le:08x}");
        };
        let out_file = writer.into_inner()?;
        out_file.sync_all()?;
        info
    };

    drop(src);
    std::fs::set_permissions(&tmp, perms)?;
    crorust_common::atomic_replace_file(&tmp, path)?;
    guard.disarm();

    Ok(info)
}

/// Combines 1 or more thin 64-bit Mach-O slices into a FAT32 (`FAT_MAGIC`)
/// or FAT64 (`FAT_MAGIC_64`, when any offset/size > `u32::MAX`) Universal binary.
/// Aligns `arm64`/`arm64_32` slices to 16 KiB (`2^14`) and `x86_64` (and others) to 4 KiB (`2^12`).
pub fn create_universal_macho_file(slices: &[&Path], out_path: &Path) -> Result<()> {
    anyhow::ensure!(
        !slices.is_empty() && slices.len() <= MAX_FAT_ARCH_SLICES,
        "Universal Mach-O requires 1..={MAX_FAT_ARCH_SLICES} slices, got {}",
        slices.len()
    );

    struct InputSlice<'a> {
        path: &'a Path,
        cputype: u32,
        cpusubtype: u32,
        size: u64,
        align: u32,
    }

    let mut inputs = Vec::with_capacity(slices.len());
    let mut seen_archs = HashSet::with_capacity(slices.len());
    for &slice_path in slices {
        let mut f = File::open(slice_path)
            .with_context(|| format!("Failed opening Mach-O slice at {}", slice_path.display()))?;
        let file_len = f
            .metadata()
            .with_context(|| format!("Failed reading metadata for {}", slice_path.display()))?
            .len();
        anyhow::ensure!(
            file_len >= 32,
            "Mach-O slice `{}` is smaller than 32-byte mach_header_64",
            slice_path.display()
        );
        let (_, meta) =
            read_thin_macho64_header_and_meta(&mut f, 0, file_len).with_context(|| {
                format!(
                    "Universal Mach-O input `{}` must be a thin 64-bit Mach-O binary",
                    slice_path.display()
                )
            })?;
        anyhow::ensure!(
            seen_archs.insert((meta.cputype, meta.cpusubtype)),
            "Universal Mach-O contains duplicate architecture slice (0x{:08x}, 0x{:08x})",
            meta.cputype,
            meta.cpusubtype
        );
        let align = if meta.cputype == CPU_TYPE_ARM64 || meta.cputype == CPU_TYPE_ARM64_32 {
            14 // 16 KiB
        } else {
            12 // 4 KiB
        };
        inputs.push(InputSlice {
            path: slice_path,
            cputype: meta.cputype,
            cpusubtype: meta.cpusubtype,
            size: file_len,
            align,
        });
    }

    let compute_layout = |is_fat64: bool| -> Result<(usize, Vec<u64>, bool)> {
        let entry_size = if is_fat64 { 32usize } else { 20usize };
        let header_size = 8usize + inputs.len() * entry_size;
        let mut cursor = header_size as u64;
        let mut offsets = Vec::with_capacity(inputs.len());
        let mut needs_64 = false;
        for s in &inputs {
            let aligned = align_up_u64(cursor, 1u64 << s.align)?;
            if aligned > u64::from(u32::MAX) || s.size > u64::from(u32::MAX) {
                needs_64 = true;
            }
            offsets.push(aligned);
            cursor = aligned
                .checked_add(s.size)
                .context("Universal Mach-O total size overflow")?;
        }
        Ok((header_size, offsets, needs_64))
    };

    let (mut header_size, mut offsets, needs_64) = compute_layout(false)?;
    let is_fat64 = needs_64;
    if is_fat64 {
        let (h64, off64, _) = compute_layout(true)?;
        header_size = h64;
        offsets = off64;
    }

    let parent = out_path.parent().unwrap_or_else(|| Path::new("."));
    let tmp_dir = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        std::fs::create_dir_all(parent).with_context(|| {
            format!(
                "Failed creating output directory for Universal Mach-O: {}",
                parent.display()
            )
        })?;
        parent
    };
    let tmp = crorust_common::unique_temp_path(tmp_dir, ".universal-macho.tmp");
    let mut guard = crorust_common::TempPathGuard::new(tmp.clone());

    {
        let out_file = File::create(&tmp).with_context(|| {
            format!(
                "Failed creating temporary Universal Mach-O {}",
                tmp.display()
            )
        })?;
        let mut writer = BufWriter::with_capacity(256 * 1024, out_file);
        writer.write_all(&vec![0u8; header_size])?;

        let mut cursor = header_size as u64;
        let mut copy_buf = vec![0u8; 128 * 1024];
        for (input, &slice_off) in inputs.iter().zip(offsets.iter()) {
            if slice_off > cursor {
                let mut pad_rem = slice_off - cursor;
                let zeros = vec![0u8; 16 * 1024];
                while pad_rem > 0 {
                    let n = pad_rem.min(zeros.len() as u64) as usize;
                    writer.write_all(&zeros[..n])?;
                    pad_rem -= n as u64;
                }
                cursor = slice_off;
            }
            let mut src = File::open(input.path).with_context(|| {
                format!("Failed reopening Mach-O slice {}", input.path.display())
            })?;
            let mut copied = 0u64;
            loop {
                let n = src.read(&mut copy_buf)?;
                if n == 0 {
                    break;
                }
                writer.write_all(&copy_buf[..n])?;
                copied += n as u64;
            }
            anyhow::ensure!(
                copied == input.size,
                "Mach-O slice `{}` changed size while assembling Universal binary ({copied} vs {})",
                input.path.display(),
                input.size
            );
            cursor += copied;
        }

        writer.flush()?;
        let mut inner = writer.into_inner()?;
        inner.seek(SeekFrom::Start(0))?;

        let entry_size = if is_fat64 { 32usize } else { 20usize };
        let magic = if is_fat64 { FAT_MAGIC_64 } else { FAT_MAGIC };
        let mut header = vec![0u8; header_size];
        header[0..4].copy_from_slice(&magic.to_be_bytes());
        header[4..8].copy_from_slice(&(inputs.len() as u32).to_be_bytes());
        for (i, (input, &slice_off)) in inputs.iter().zip(offsets.iter()).enumerate() {
            let base = 8 + i * entry_size;
            header[base..base + 4].copy_from_slice(&input.cputype.to_be_bytes());
            header[base + 4..base + 8].copy_from_slice(&input.cpusubtype.to_be_bytes());
            if is_fat64 {
                header[base + 8..base + 16].copy_from_slice(&slice_off.to_be_bytes());
                header[base + 16..base + 24].copy_from_slice(&input.size.to_be_bytes());
                header[base + 24..base + 28].copy_from_slice(&input.align.to_be_bytes());
            } else {
                let off32 = u32::try_from(slice_off).context("FAT32 slice offset overflow")?;
                let sz32 = u32::try_from(input.size).context("FAT32 slice size overflow")?;
                header[base + 8..base + 12].copy_from_slice(&off32.to_be_bytes());
                header[base + 12..base + 16].copy_from_slice(&sz32.to_be_bytes());
                header[base + 16..base + 20].copy_from_slice(&input.align.to_be_bytes());
            }
        }
        inner.write_all(&header)?;
        inner.flush()?;
        inner.sync_all()?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))
            .with_context(|| format!("Failed setting mode 0o755 on {}", tmp.display()))?;
    }

    crorust_common::atomic_replace_file(&tmp, out_path).with_context(|| {
        format!(
            "Failed atomically replacing Universal Mach-O at {}",
            out_path.display()
        )
    })?;
    guard.disarm();
    Ok(())
}

/// Extracts the raw `LC_CODE_SIGNATURE` SuperBlob bytes from every architecture slice in a thin
/// or Universal Mach-O binary without reading the entire binary into memory.
pub(crate) fn extract_all_superblobs_from_macho_file(path: &Path) -> Result<Vec<Vec<u8>>> {
    let mut file = File::open(path)
        .with_context(|| format!("Failed opening Mach-O artifact: {}", path.display()))?;
    let file_len = file.metadata()?.len();
    let slices = read_macho_slice_bounds(&mut file, file_len)?;
    anyhow::ensure!(
        !slices.is_empty(),
        "Mach-O binary contains no architecture slices"
    );
    let mut out = Vec::with_capacity(slices.len());
    for slice in &slices {
        let (_, meta) = read_thin_macho64_header_and_meta(&mut file, slice.offset, slice.size)?;
        let cs = meta
            .code_sig
            .context("Mach-O slice has no LC_CODE_SIGNATURE load command")?;
        let mut sig = vec![0u8; cs.datasize];
        file.seek(SeekFrom::Start(slice.offset + cs.dataoff as u64))?;
        file.read_exact(&mut sig)?;
        out.push(sig);
    }
    Ok(out)
}

/// Extracts the raw `LC_CODE_SIGNATURE` SuperBlob bytes from the primary slice
/// (`CPU_TYPE_ARM64` preferred for Universal Mach-O binaries, otherwise slice 0)
/// without reading the entire binary into memory.
pub fn extract_superblob_from_macho_file(path: &Path) -> Result<Vec<u8>> {
    let mut file = File::open(path)
        .with_context(|| format!("Failed opening Mach-O artifact: {}", path.display()))?;
    let file_len = file.metadata()?.len();
    let slices = read_macho_slice_bounds(&mut file, file_len)?;
    anyhow::ensure!(
        !slices.is_empty(),
        "Mach-O binary contains no architecture slices"
    );
    let primary_idx = select_primary_slice_index(&slices);
    let slice = &slices[primary_idx];
    let (_, meta) = read_thin_macho64_header_and_meta(&mut file, slice.offset, slice.size)?;
    let cs = meta
        .code_sig
        .context("Mach-O binary has no LC_CODE_SIGNATURE load command")?;
    let mut sig = vec![0u8; cs.datasize];
    file.seek(SeekFrom::Start(slice.offset + cs.dataoff as u64))?;
    file.read_exact(&mut sig)?;
    Ok(sig)
}

// ── Thin 64-bit Mach-O Surgery ────────────────────────────────────────────────

struct LinkeditSegmentInfo {
    cmd_offset: usize,
    fileoff: u64,
}

struct CodeSigCmdInfo {
    cmd_offset: usize,
    dataoff: usize,
    datasize: usize,
}

struct ThinMacho64Metadata {
    is_le: bool,
    cputype: u32,
    cpusubtype: u32,
    filetype: u32,
    ncmds: u32,
    sizeofcmds: u32,
    text_fileoff: u64,
    text_filesize: u64,
    sdk_version: u32,
    min_section_fileoff: usize,
    linkedit: Option<LinkeditSegmentInfo>,
    linkedit_is_last: bool,
    code_sig: Option<CodeSigCmdInfo>,
    max_other_linkedit_end: usize,
}

fn parse_thin_macho64_metadata(bytes: &[u8]) -> Result<ThinMacho64Metadata> {
    parse_thin_macho64_metadata_header(bytes, bytes.len())
}

fn parse_thin_macho64_metadata_header(
    bytes: &[u8],
    total_len: usize,
) -> Result<ThinMacho64Metadata> {
    anyhow::ensure!(bytes.len() >= 32, "Truncated mach_header_64");
    let magic_le = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
    let magic_be = u32::from_be_bytes(bytes[0..4].try_into().unwrap());
    let is_le = if magic_le == MH_MAGIC_64 {
        true
    } else if magic_be == MH_MAGIC_64 {
        false
    } else {
        bail!("Expected 64-bit Mach-O magic (0xfeedfacf), got 0x{magic_le:08x}");
    };

    let cputype = read_u32(bytes, 4, is_le);
    let cpusubtype = read_u32(bytes, 8, is_le);
    let filetype = read_u32(bytes, 12, is_le);
    let ncmds = read_u32(bytes, 16, is_le);
    let sizeofcmds_u32 = read_u32(bytes, 20, is_le);
    let sizeofcmds = sizeofcmds_u32 as usize;
    anyhow::ensure!(
        sizeofcmds <= MAX_MACHO_LOAD_COMMANDS_SIZE,
        "Mach-O sizeofcmds ({sizeofcmds}) exceeds 4 MiB safety cap"
    );
    let cmds_end = 32usize
        .checked_add(sizeofcmds)
        .context("Mach-O sizeofcmds overflow")?;
    anyhow::ensure!(
        cmds_end <= bytes.len() && cmds_end <= total_len,
        "Mach-O load commands end ({cmds_end}) exceeds file length ({total_len})"
    );

    let mut text_fileoff = 0u64;
    let mut text_filesize = 0u64;
    let mut sdk_version = 0u32;
    let mut min_section_fileoff = total_len;
    let mut linkedit = None;
    let mut linkedit_is_last = false;
    let mut code_sig = None;
    let mut max_other_linkedit_end = 0usize;

    let mut offset = 32usize;
    for _ in 0..ncmds {
        anyhow::ensure!(offset + 8 <= cmds_end, "Truncated Mach-O load command");
        let cmd = read_u32(bytes, offset, is_le);
        let cmdsize = read_u32(bytes, offset + 4, is_le) as usize;
        anyhow::ensure!(
            cmdsize >= 8 && offset + cmdsize <= cmds_end,
            "Invalid Mach-O load command size {cmdsize} at offset {offset}"
        );

        match cmd {
            LC_SEGMENT_64 => {
                anyhow::ensure!(cmdsize >= 72, "Truncated LC_SEGMENT_64");
                let segname = &bytes[offset + 8..offset + 24];
                let fileoff = read_u64(bytes, offset + 40, is_le);
                let filesize = read_u64(bytes, offset + 48, is_le);
                let nsects = read_u32(bytes, offset + 64, is_le) as usize;
                let sects_bytes = nsects
                    .checked_mul(80)
                    .and_then(|b| b.checked_add(72))
                    .context("LC_SEGMENT_64 section table size overflow")?;
                anyhow::ensure!(
                    sects_bytes <= cmdsize,
                    "LC_SEGMENT_64 section table ({sects_bytes} bytes) exceeds cmdsize ({cmdsize})"
                );

                let is_linkedit = segname_eq(segname, b"__LINKEDIT");
                linkedit_is_last = is_linkedit;
                if segname_eq(segname, b"__TEXT") {
                    text_fileoff = fileoff;
                    text_filesize = filesize;
                } else {
                    if is_linkedit {
                        anyhow::ensure!(
                            linkedit.is_none(),
                            "Mach-O binary contains duplicate __LINKEDIT LC_SEGMENT_64"
                        );
                        linkedit = Some(LinkeditSegmentInfo {
                            cmd_offset: offset,
                            fileoff,
                        });
                    }
                    // Sectionless non-__TEXT segments (such as __LINKEDIT) also bound available headerpad.
                    if fileoff > 0 && filesize > 0 {
                        if let Ok(seg_off) = usize::try_from(fileoff) {
                            min_section_fileoff = min_section_fileoff.min(seg_off);
                        }
                    }
                }

                // Scan ALL sections of ALL LC_SEGMENT_64 segments for minimum non-zero file offset.
                let mut sect_off = offset + 72;
                for _ in 0..nsects {
                    let s_fileoff = read_u32(bytes, sect_off + 48, is_le) as usize;
                    if s_fileoff > 0 && s_fileoff < min_section_fileoff {
                        min_section_fileoff = s_fileoff;
                    }
                    sect_off += 80;
                }
            }
            LC_CODE_SIGNATURE => {
                anyhow::ensure!(cmdsize >= 16, "Truncated LC_CODE_SIGNATURE");
                anyhow::ensure!(
                    code_sig.is_none(),
                    "Mach-O binary contains duplicate LC_CODE_SIGNATURE load command"
                );
                let dataoff = read_u32(bytes, offset + 8, is_le) as usize;
                let datasize = read_u32(bytes, offset + 12, is_le) as usize;
                anyhow::ensure!(
                    datasize <= MAX_MACHO_SUPERBLOB_SIZE,
                    "LC_CODE_SIGNATURE datasize ({datasize}) exceeds 64 MiB safety cap"
                );
                let sig_end = dataoff
                    .checked_add(datasize)
                    .context("LC_CODE_SIGNATURE dataoff + datasize overflow")?;
                anyhow::ensure!(
                    dataoff <= total_len && sig_end <= total_len,
                    "LC_CODE_SIGNATURE ({dataoff}..{sig_end}) exceeds Mach-O file length ({total_len})"
                );
                code_sig = Some(CodeSigCmdInfo {
                    cmd_offset: offset,
                    dataoff,
                    datasize,
                });
            }
            LC_SYMTAB => {
                if cmdsize >= 24 {
                    let symoff = read_u32(bytes, offset + 8, is_le) as usize;
                    let nsyms = read_u32(bytes, offset + 12, is_le) as usize;
                    let stroff = read_u32(bytes, offset + 16, is_le) as usize;
                    let strsize = read_u32(bytes, offset + 20, is_le) as usize;
                    if symoff > 0 && nsyms > 0 {
                        min_section_fileoff = min_section_fileoff.min(symoff);
                        max_other_linkedit_end = max_other_linkedit_end
                            .max(symoff.saturating_add(nsyms.saturating_mul(16)));
                    }
                    if stroff > 0 && strsize > 0 {
                        min_section_fileoff = min_section_fileoff.min(stroff);
                        max_other_linkedit_end =
                            max_other_linkedit_end.max(stroff.saturating_add(strsize));
                    }
                }
            }
            LC_DYSYMTAB => {
                if cmdsize >= 80 {
                    let pairs = [
                        (32, 36, 8usize), // toc
                        (40, 44, 56),     // modtab64
                        (48, 52, 4),      // extrefsym
                        (56, 60, 4),      // indirectsym
                        (64, 68, 8),      // extrel
                        (72, 76, 8),      // locrel
                    ];
                    for (off_pos, cnt_pos, elem_size) in pairs {
                        let o = read_u32(bytes, offset + off_pos, is_le) as usize;
                        let c = read_u32(bytes, offset + cnt_pos, is_le) as usize;
                        if o > 0 && c > 0 {
                            min_section_fileoff = min_section_fileoff.min(o);
                            max_other_linkedit_end = max_other_linkedit_end
                                .max(o.saturating_add(c.saturating_mul(elem_size)));
                        }
                    }
                }
            }
            LC_DYLD_INFO | LC_DYLD_INFO_ONLY => {
                if cmdsize >= 48 {
                    for pair_pos in [8usize, 16, 24, 32, 40] {
                        let o = read_u32(bytes, offset + pair_pos, is_le) as usize;
                        let s = read_u32(bytes, offset + pair_pos + 4, is_le) as usize;
                        if o > 0 && s > 0 {
                            min_section_fileoff = min_section_fileoff.min(o);
                            max_other_linkedit_end =
                                max_other_linkedit_end.max(o.saturating_add(s));
                        }
                    }
                }
            }
            LC_SEGMENT_SPLIT_INFO
            | LC_FUNCTION_STARTS
            | LC_DATA_IN_CODE
            | LC_LINKER_OPTIMIZATION_HINT
            | LC_ATOM_INFO
            | LC_DYLD_EXPORTS_TRIE
            | LC_DYLD_CHAINED_FIXUPS => {
                if cmdsize >= 16 {
                    let o = read_u32(bytes, offset + 8, is_le) as usize;
                    let s = read_u32(bytes, offset + 12, is_le) as usize;
                    if o > 0 && s > 0 {
                        min_section_fileoff = min_section_fileoff.min(o);
                        max_other_linkedit_end = max_other_linkedit_end.max(o.saturating_add(s));
                    }
                }
            }
            LC_BUILD_VERSION => {
                if cmdsize >= 20 {
                    let sdk = read_u32(bytes, offset + 16, is_le);
                    if sdk != 0 {
                        sdk_version = sdk;
                    }
                }
            }
            LC_VERSION_MIN_MACOSX
            | LC_VERSION_MIN_IPHONEOS
            | LC_VERSION_MIN_TVOS
            | LC_VERSION_MIN_WATCHOS
                if cmdsize >= 16 && sdk_version == 0 =>
            {
                let sdk = read_u32(bytes, offset + 12, is_le);
                if sdk != 0 {
                    sdk_version = sdk;
                }
            }
            _ => {}
        }

        offset += cmdsize;
    }

    anyhow::ensure!(
        offset == cmds_end,
        "Mach-O load commands ended at offset {offset}, expected sizeofcmds end {cmds_end}"
    );

    Ok(ThinMacho64Metadata {
        is_le,
        cputype,
        cpusubtype,
        filetype,
        ncmds,
        sizeofcmds: sizeofcmds_u32,
        text_fileoff,
        text_filesize,
        sdk_version,
        min_section_fileoff,
        linkedit,
        linkedit_is_last,
        code_sig,
        max_other_linkedit_end,
    })
}

struct PreparedThinSigning<'a> {
    meta: ThinMacho64Metadata,
    cmds_end: usize,
    pre_sig_eof: usize,
    dataoff: usize,
    dataoff_u32: u32,
    reserved_superblob_len: usize,
    reserved_len_u32: u32,
    req_blob: Vec<u8>,
    human_dr_opt: Option<String>,
    xml_ent_blob: Option<Vec<u8>>,
    der_ent_blob: Option<Vec<u8>>,
    cd_params: CodeDirectoryParams<'a>,
    special_slots: SpecialSlotDigests,
    team_id: Option<String>,
    n_code_slots: u32,
}

fn read_thin_macho64_header_and_meta<R: Read + Seek>(
    src: &mut R,
    slice_offset: u64,
    slice_len: u64,
) -> Result<(usize, ThinMacho64Metadata)> {
    anyhow::ensure!(slice_len >= 32, "Truncated mach_header_64");
    src.seek(SeekFrom::Start(slice_offset))?;
    let mut hdr = [0u8; 32];
    src.read_exact(&mut hdr)?;
    let magic_le = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
    let magic_be = u32::from_be_bytes(hdr[0..4].try_into().unwrap());
    let is_le = if magic_le == MH_MAGIC_64 {
        true
    } else if magic_be == MH_MAGIC_64 {
        false
    } else {
        bail!("Expected 64-bit Mach-O magic (0xfeedfacf), got 0x{magic_le:08x}");
    };
    let sizeofcmds = read_u32(&hdr, 20, is_le) as usize;
    anyhow::ensure!(
        sizeofcmds <= MAX_MACHO_LOAD_COMMANDS_SIZE,
        "Mach-O sizeofcmds ({sizeofcmds}) exceeds 4 MiB safety cap"
    );
    let cmds_end = 32usize
        .checked_add(sizeofcmds)
        .context("Mach-O sizeofcmds overflow")?;
    let slice_len_usize =
        usize::try_from(slice_len).context("Mach-O slice size exceeds platform address space")?;
    anyhow::ensure!(
        cmds_end <= slice_len_usize,
        "Mach-O load commands end ({cmds_end}) exceeds file length ({slice_len_usize})"
    );
    src.seek(SeekFrom::Start(slice_offset))?;
    let mut header_cmds = vec![0u8; cmds_end];
    src.read_exact(&mut header_cmds)?;
    let meta = parse_thin_macho64_metadata_header(&header_cmds, slice_len_usize)?;
    Ok((cmds_end, meta))
}

fn read_macho_slice_bounds<R: Read + Seek>(
    src: &mut R,
    file_len: u64,
) -> Result<Vec<FatArchEntry>> {
    anyhow::ensure!(file_len >= 4, "Mach-O binary is shorter than 4 bytes");
    src.seek(SeekFrom::Start(0))?;
    let mut magic_buf = [0u8; 4];
    src.read_exact(&mut magic_buf)?;
    let magic_be = u32::from_be_bytes(magic_buf);
    let magic_le = u32::from_le_bytes(magic_buf);

    if magic_be == FAT_MAGIC || magic_be == FAT_MAGIC_64 {
        let is_fat64 = magic_be == FAT_MAGIC_64;
        anyhow::ensure!(file_len >= 8, "Truncated Universal Mach-O header");
        let mut nfat_buf = [0u8; 4];
        src.read_exact(&mut nfat_buf)?;
        let nfat = u32::from_be_bytes(nfat_buf) as usize;
        anyhow::ensure!(
            nfat > 0 && nfat <= MAX_FAT_ARCH_SLICES,
            "Invalid nfat_arch count: {nfat}"
        );
        let arch_entry_size = if is_fat64 { 32usize } else { 20usize };
        let table_len = nfat
            .checked_mul(arch_entry_size)
            .context("Universal Mach-O arch table size overflow")?;
        let header_end = table_len
            .checked_add(8)
            .context("Universal Mach-O header size overflow")?;
        anyhow::ensure!(
            file_len >= header_end as u64,
            "Truncated Universal Mach-O arch table"
        );
        let mut header_and_table = vec![0u8; header_end];
        header_and_table[0..4].copy_from_slice(&magic_buf);
        header_and_table[4..8].copy_from_slice(&nfat_buf);
        src.read_exact(&mut header_and_table[8..])?;
        return parse_fat_arch_table(magic_be, &header_and_table, file_len);
    }

    if magic_le == MH_MAGIC_64 || magic_be == MH_MAGIC_64 {
        return Ok(vec![FatArchEntry {
            cputype: 0,
            cpusubtype: 0,
            offset: 0,
            size: file_len,
            align: 0,
        }]);
    }

    bail!("Unrecognized Mach-O magic: 0x{magic_le:08x}")
}

fn prepare_thin_macho64_signing<'a>(
    meta: ThinMacho64Metadata,
    slice_len: usize,
    opts: &'a MachoSignOptions<'a>,
) -> Result<PreparedThinSigning<'a>> {
    let linkedit = meta
        .linkedit
        .as_ref()
        .context("Mach-O binary is missing a __LINKEDIT LC_SEGMENT_64")?;
    anyhow::ensure!(
        meta.linkedit_is_last,
        "Mach-O __LINKEDIT must be the final LC_SEGMENT_64 load command"
    );

    let cmds_end = 32usize
        .checked_add(meta.sizeofcmds as usize)
        .context("Mach-O sizeofcmds overflow")?;

    // 1. Determine pre-signature EOF, verifying no other __LINKEDIT data extends past an existing signature.
    let pre_sig_eof = if let Some(cs) = &meta.code_sig {
        anyhow::ensure!(
            cs.dataoff >= cmds_end,
            "Existing LC_CODE_SIGNATURE dataoff ({}) overlaps Mach-O header/load commands (end {})",
            cs.dataoff,
            cmds_end
        );
        anyhow::ensure!(
            cs.cmd_offset
                .checked_add(16)
                .is_some_and(|end| end <= cmds_end && end <= slice_len),
            "Existing LC_CODE_SIGNATURE command offset ({}) is out of bounds",
            cs.cmd_offset
        );
        anyhow::ensure!(
            meta.max_other_linkedit_end <= cs.dataoff,
            "Existing LC_CODE_SIGNATURE at {} is not trailing in __LINKEDIT (other data ends at {})",
            cs.dataoff,
            meta.max_other_linkedit_end
        );
        cs.dataoff
    } else {
        let new_cmds_end = cmds_end
            .checked_add(16)
            .context("Mach-O load command size overflow")?;
        anyhow::ensure!(
            new_cmds_end <= meta.min_section_fileoff,
            "Insufficient Mach-O header padding to insert LC_CODE_SIGNATURE (need {new_cmds_end} bytes, earliest section starts at {}). Re-link with -Wl,-headerpad,0x1000.",
            meta.min_section_fileoff
        );
        slice_len
    };

    anyhow::ensure!(
        pre_sig_eof as u64 >= linkedit.fileoff,
        "Mach-O pre-signature EOF ({pre_sig_eof}) precedes __LINKEDIT fileoff ({})",
        linkedit.fileoff
    );

    // 2. Align code signature start (`dataoff`) to 16-byte boundary.
    let dataoff = align_up(pre_sig_eof, 16)?;
    let dataoff_u32 = u32::try_from(dataoff).map_err(|_| {
        anyhow::anyhow!("Mach-O exceeds 4 GiB LC_CODE_SIGNATURE dataoff limit ({dataoff} bytes)")
    })?;

    // 3. Build static sub-blobs (Requirements, XML Entitlements, DER Entitlements).
    let (req_blob, human_dr_opt) = build_designated_requirement(opts.identifier, opts.signer)?;
    let (xml_ent_blob, der_ent_blob) = if let Some(ent) = opts.entitlements {
        let mut xml = Vec::new();
        ent.to_writer_xml(&mut xml)?;
        let xml_blob = encode_xml_entitlements_blob(&xml)?;
        let der_blob = encode_plist_der_entitlements_blob(ent)?;
        (Some(xml_blob), Some(der_blob))
    } else {
        (None, None)
    };

    // 4. Compute CodeDirectory flags, version, team_id, execSegFlags, and special slot digests.
    let is_adhoc = opts.signer.is_none();
    let mut cd_flags = 0u32;
    if is_adhoc {
        cd_flags |= CS_ADHOC;
    } else if opts.hardened_runtime {
        cd_flags |= CS_RUNTIME;
    }
    cd_flags &= !CS_LINKER_SIGNED;

    let cd_version = if (cd_flags & CS_RUNTIME) != 0 {
        CS_SUPPORTS_RUNTIME
    } else {
        CS_SUPPORTS_EXECSEG
    };
    let runtime_version = if cd_version >= CS_SUPPORTS_RUNTIME {
        if meta.sdk_version != 0 {
            meta.sdk_version
        } else {
            DEFAULT_RUNTIME_SDK_VERSION
        }
    } else {
        0
    };

    let team_id = opts.signer.and_then(extract_team_id_from_signer);
    let mut exec_seg_flags = if meta.filetype == MH_EXECUTE {
        CS_EXECSEG_MAIN_BINARY
    } else {
        0
    };
    if let Some(ent) = opts.entitlements {
        exec_seg_flags |= entitlement_exec_seg_flags(ent);
    }

    let special_slots = SpecialSlotDigests::new()
        .with_info_plist(opts.info_plist_bytes.map(sha256_array))
        .with_requirements(Some(sha256_array(&req_blob)))
        .with_code_resources(opts.code_resources_bytes.map(sha256_array))
        .with_entitlements(xml_ent_blob.as_deref().map(sha256_array))
        .with_der_entitlements(der_ent_blob.as_deref().map(sha256_array));

    let n_code_slots = u32::try_from(dataoff.div_ceil(MACHO_PAGE_SIZE))
        .map_err(|_| anyhow::anyhow!("Mach-O code slot count exceeds u32::MAX"))?;
    let cd_params = CodeDirectoryParams::new(cd_version, cd_flags, opts.identifier, dataoff as u64)
        .with_page_size_shift(MACHO_PAGE_SIZE_SHIFT)
        .with_exec_seg(meta.text_fileoff, meta.text_filesize, exec_seg_flags)
        .with_runtime_version(runtime_version);

    // Compute serialized size with actual team_id & special_slots before returning.
    let mut sizing_params = cd_params.clone();
    sizing_params.team_id = team_id.as_deref();
    sizing_params.special_slots = special_slots.clone();
    let cd_exact_len = sizing_params.serialized_size(n_code_slots);

    let sub_blob_count =
        3usize + usize::from(xml_ent_blob.is_some()) + usize::from(der_ent_blob.is_some());
    let superblob_header_len = 12 + sub_blob_count * 8;
    let cms_headroom = if is_adhoc { 0 } else { CMS_RESERVED_HEADROOM };
    let reserved_superblob_len = align_up(
        superblob_header_len
            + cd_exact_len
            + req_blob.len()
            + xml_ent_blob.as_ref().map_or(0, Vec::len)
            + der_ent_blob.as_ref().map_or(0, Vec::len)
            + 8
            + cms_headroom,
        16,
    )?;
    let reserved_len_u32 = u32::try_from(reserved_superblob_len).map_err(|_| {
        anyhow::anyhow!(
            "Mach-O code signature superblob exceeds u32::MAX ({reserved_superblob_len} bytes)"
        )
    })?;

    Ok(PreparedThinSigning {
        meta,
        cmds_end,
        pre_sig_eof,
        dataoff,
        dataoff_u32,
        reserved_superblob_len,
        reserved_len_u32,
        req_blob,
        human_dr_opt,
        xml_ent_blob,
        der_ent_blob,
        cd_params,
        special_slots,
        team_id,
        n_code_slots,
    })
}

fn patch_thin_macho64_header(buf: &mut [u8], prep: &PreparedThinSigning<'_>) -> Result<()> {
    let linkedit = prep
        .meta
        .linkedit
        .as_ref()
        .context("Mach-O binary is missing a __LINKEDIT LC_SEGMENT_64")?;
    if let Some(cs) = &prep.meta.code_sig {
        write_u32(buf, cs.cmd_offset + 8, prep.dataoff_u32, prep.meta.is_le)?;
        write_u32(
            buf,
            cs.cmd_offset + 12,
            prep.reserved_len_u32,
            prep.meta.is_le,
        )?;
    } else {
        let insert_off = prep.cmds_end;
        let new_ncmds = prep
            .meta
            .ncmds
            .checked_add(1)
            .context("Mach-O load command count overflow")?;
        let new_sizeofcmds = prep
            .meta
            .sizeofcmds
            .checked_add(16)
            .context("Mach-O sizeofcmds overflow")?;
        write_u32(buf, 16, new_ncmds, prep.meta.is_le)?;
        write_u32(buf, 20, new_sizeofcmds, prep.meta.is_le)?;
        write_u32(buf, insert_off, LC_CODE_SIGNATURE, prep.meta.is_le)?;
        write_u32(buf, insert_off + 4, 16, prep.meta.is_le)?;
        write_u32(buf, insert_off + 8, prep.dataoff_u32, prep.meta.is_le)?;
        write_u32(buf, insert_off + 12, prep.reserved_len_u32, prep.meta.is_le)?;
    }

    let page_size: u64 =
        if prep.meta.cputype == CPU_TYPE_ARM64 || prep.meta.cputype == CPU_TYPE_ARM64_32 {
            16_384
        } else {
            4_096
        };
    let new_linkedit_filesize =
        (prep.dataoff as u64 + prep.reserved_superblob_len as u64) - linkedit.fileoff;
    let new_linkedit_vmsize = align_up_u64(new_linkedit_filesize, page_size)?;
    write_u64(
        buf,
        linkedit.cmd_offset + 32,
        new_linkedit_vmsize,
        prep.meta.is_le,
    )?;
    write_u64(
        buf,
        linkedit.cmd_offset + 48,
        new_linkedit_filesize,
        prep.meta.is_le,
    )?;
    Ok(())
}

fn finalize_thin_macho64_superblob(
    prep: PreparedThinSigning<'_>,
    code_slots: &[[u8; 32]],
    opts: &MachoSignOptions<'_>,
    tsa_client: &mut Option<TsaTransportCallback<'_>>,
) -> Result<(Vec<u8>, SignedMachoInfo)> {
    anyhow::ensure!(
        code_slots.len() == prep.n_code_slots as usize,
        "Internal error: code slot count {} != expected {}",
        code_slots.len(),
        prep.n_code_slots
    );
    let mut cd_params = prep.cd_params;
    cd_params.team_id = prep.team_id.as_deref();
    cd_params.special_slots = prep.special_slots;
    let cd_blob = encode_code_directory(&cd_params, code_slots)?;

    let cdhash_full = sha256_array(&cd_blob);
    let mut cdhash_20 = [0u8; 20];
    cdhash_20.copy_from_slice(&cdhash_full[..20]);

    let sig_wrapper = if let Some(signer) = opts.signer {
        let cms_der = match tsa_client.as_mut() {
            Some(cb) => {
                let mut forward = |req: &[u8]| cb(req);
                sign_code_directory_cms(&cd_blob, signer, Some(&mut forward))?
            }
            None => sign_code_directory_cms(&cd_blob, signer, None)?,
        };
        anyhow::ensure!(
            cms_der.len() <= CMS_RESERVED_HEADROOM,
            "CMS SignedData ({} bytes) exceeded reserved 16 KiB Page-0 headroom",
            cms_der.len()
        );
        encode_blob_wrapper(&cms_der)?
    } else {
        encode_blob_wrapper(&[])?
    };

    let mut entries = vec![
        (CSSLOT_CODEDIRECTORY, cd_blob),
        (CSSLOT_REQUIREMENTS, prep.req_blob),
        (CSSLOT_SIGNATURESLOT, sig_wrapper),
    ];
    if let Some(ent) = prep.xml_ent_blob {
        entries.push((CSSLOT_ENTITLEMENTS, ent));
    }
    if let Some(der_ent) = prep.der_ent_blob {
        entries.push((CSSLOT_DER_ENTITLEMENTS, der_ent));
    }
    let mut superblob = encode_superblob(entries)?;
    anyhow::ensure!(
        superblob.len() <= prep.reserved_superblob_len,
        "Assembled CS_SuperBlob ({} bytes) exceeded reserved space ({} bytes)",
        superblob.len(),
        prep.reserved_superblob_len
    );
    superblob.resize(prep.reserved_superblob_len, 0u8);

    let requirement = prep
        .human_dr_opt
        .unwrap_or_else(|| format!("cdhash H\"{}\"", hex::encode(cdhash_20)));
    Ok((
        superblob,
        SignedMachoInfo {
            cdhash_20,
            requirement,
        },
    ))
}

fn sign_thin_macho64(
    original: &[u8],
    opts: &MachoSignOptions<'_>,
    tsa_client: &mut Option<TsaTransportCallback<'_>>,
) -> Result<(Vec<u8>, SignedMachoInfo)> {
    let meta = parse_thin_macho64_metadata(original)?;
    let prep = prepare_thin_macho64_signing(meta, original.len(), opts)?;

    let mut buf = Vec::with_capacity(prep.dataoff + prep.reserved_superblob_len);
    buf.extend_from_slice(&original[..prep.pre_sig_eof]);
    buf.resize(prep.dataoff, 0u8);
    patch_thin_macho64_header(&mut buf, &prep)?;

    let code_slots = hash_code_pages_sha256(&buf[..prep.dataoff]);
    let (superblob, info) = finalize_thin_macho64_superblob(prep, &code_slots, opts, tsa_client)?;
    buf.extend_from_slice(&superblob);
    Ok((buf, info))
}

fn sign_thin_macho64_stream<R: Read + Seek, W: Write>(
    src: &mut R,
    slice_offset: u64,
    slice_len: u64,
    opts: &MachoSignOptions<'_>,
    tsa_client: &mut Option<TsaTransportCallback<'_>>,
    dst: &mut W,
) -> Result<(u64, SignedMachoInfo)> {
    let (_, meta) = read_thin_macho64_header_and_meta(src, slice_offset, slice_len)?;
    let slice_len_usize =
        usize::try_from(slice_len).context("Mach-O slice size exceeds platform address space")?;
    let prep = prepare_thin_macho64_signing(meta, slice_len_usize, opts)?;

    // Read only the page-aligned header prefix into RAM, patch Mach-O headers in RAM,
    // hash Page 0..header_prefix_len, and stream the remainder in 2 MiB Rayon batches.
    let header_prefix_len = align_up(prep.cmds_end + 16, MACHO_PAGE_SIZE)?.min(prep.pre_sig_eof);
    let mut code_slots = Vec::with_capacity(prep.n_code_slots as usize);

    src.seek(SeekFrom::Start(slice_offset))?;
    if header_prefix_len == prep.pre_sig_eof {
        let mut header_buf = vec![0u8; prep.dataoff];
        src.read_exact(&mut header_buf[..prep.pre_sig_eof])?;
        patch_thin_macho64_header(&mut header_buf, &prep)?;
        code_slots.extend(hash_code_pages_sha256(&header_buf));
        dst.write_all(&header_buf)?;
    } else {
        let mut header_buf = vec![0u8; header_prefix_len];
        src.read_exact(&mut header_buf)?;
        patch_thin_macho64_header(&mut header_buf, &prep)?;
        code_slots.extend(hash_code_pages_sha256(&header_buf));
        dst.write_all(&header_buf)?;

        let total_stream_bytes = prep.dataoff - header_prefix_len;
        let mut file_remaining = prep.pre_sig_eof - header_prefix_len;
        let mut streamed_so_far = 0usize;
        let mut batch_buf =
            vec![0u8; (STREAM_BATCH_PAGES * MACHO_PAGE_SIZE).min(total_stream_bytes)];

        while streamed_so_far < total_stream_bytes {
            let batch_total = batch_buf.len().min(total_stream_bytes - streamed_so_far);
            let to_read = batch_total.min(file_remaining);
            if to_read > 0 {
                src.read_exact(&mut batch_buf[..to_read])?;
            }
            if batch_total > to_read {
                batch_buf[to_read..batch_total].fill(0);
            }
            let active = &batch_buf[..batch_total];
            let batch_hashes: Vec<[u8; 32]> = active
                .par_chunks(MACHO_PAGE_SIZE)
                .map(sha256_array)
                .collect();
            code_slots.extend(batch_hashes);
            dst.write_all(active)?;
            file_remaining -= to_read;
            streamed_so_far += batch_total;
        }
    }

    let signed_len = prep.dataoff as u64 + prep.reserved_superblob_len as u64;
    let (superblob, info) = finalize_thin_macho64_superblob(prep, &code_slots, opts, tsa_client)?;
    dst.write_all(&superblob)?;
    Ok((signed_len, info))
}

// ── Universal / Fat Mach-O Reassembly ─────────────────────────────────────────

fn sign_fat_macho(
    original: &[u8],
    is_fat64: bool,
    opts: &MachoSignOptions<'_>,
    tsa_client: &mut Option<TsaTransportCallback<'_>>,
) -> Result<(Vec<u8>, SignedMachoInfo)> {
    let magic = if is_fat64 { FAT_MAGIC_64 } else { FAT_MAGIC };
    let raw_slices = parse_fat_arch_table(magic, original, original.len() as u64)?;
    let nfat = raw_slices.len();
    let arch_entry_size = if is_fat64 { 32usize } else { 20usize };
    let header_end = 8 + nfat * arch_entry_size;

    struct FatArchSigned {
        cputype: u32,
        cpusubtype: u32,
        align: u32,
        signed_slice: Vec<u8>,
    }

    let primary_idx = select_primary_slice_index(&raw_slices);

    let mut signed_slices = Vec::with_capacity(nfat);
    let mut primary_info: Option<SignedMachoInfo> = None;

    for (i, entry) in raw_slices.iter().enumerate() {
        let cputype = entry.cputype;
        let cpusubtype = entry.cpusubtype;
        let slice_off_u64 = entry.offset;
        let slice_size_u64 = entry.size;
        let align = entry.align;
        let slice_off = usize::try_from(slice_off_u64)
            .context("FAT Mach-O slice offset exceeds platform address space")?;
        let slice_size = usize::try_from(slice_size_u64)
            .context("FAT Mach-O slice size exceeds platform address space")?;

        let (signed_slice, info) = sign_thin_macho64(
            &original[slice_off..slice_off + slice_size],
            opts,
            tsa_client,
        )?;
        if i == primary_idx {
            primary_info = Some(info);
        }

        let min_align = if cputype == CPU_TYPE_ARM64 || cputype == CPU_TYPE_ARM64_32 {
            14 // 16 KiB
        } else {
            12 // 4 KiB
        };
        signed_slices.push(FatArchSigned {
            cputype,
            cpusubtype,
            align: align.max(min_align),
            signed_slice,
        });
    }

    // Reassemble Universal header + aligned slices
    let mut out = vec![0u8; header_end];
    let magic = if is_fat64 { FAT_MAGIC_64 } else { FAT_MAGIC };
    out[0..4].copy_from_slice(&magic.to_be_bytes());
    out[4..8].copy_from_slice(&(nfat as u32).to_be_bytes());

    let mut cursor = header_end;
    for (i, arch) in signed_slices.iter().enumerate() {
        let align_bytes = 1usize
            .checked_shl(arch.align)
            .context("Universal Mach-O slice alignment shift overflow")?;
        cursor = align_up(cursor, align_bytes)?;
        out.resize(cursor, 0u8);
        let slice_start = cursor;
        out.extend_from_slice(&arch.signed_slice);
        cursor += arch.signed_slice.len();

        let off = 8 + i * arch_entry_size;
        out[off..off + 4].copy_from_slice(&arch.cputype.to_be_bytes());
        out[off + 4..off + 8].copy_from_slice(&arch.cpusubtype.to_be_bytes());
        if is_fat64 {
            out[off + 8..off + 16].copy_from_slice(&(slice_start as u64).to_be_bytes());
            out[off + 16..off + 24]
                .copy_from_slice(&(arch.signed_slice.len() as u64).to_be_bytes());
            out[off + 24..off + 28].copy_from_slice(&arch.align.to_be_bytes());
            out[off + 28..off + 32].copy_from_slice(&0u32.to_be_bytes());
        } else {
            let start_u32 =
                u32::try_from(slice_start).context("FAT32 slice offset exceeds u32 (use FAT64)")?;
            let size_u32 = u32::try_from(arch.signed_slice.len())
                .context("FAT32 slice size exceeds u32 (use FAT64)")?;
            out[off + 8..off + 12].copy_from_slice(&start_u32.to_be_bytes());
            out[off + 12..off + 16].copy_from_slice(&size_u32.to_be_bytes());
            out[off + 16..off + 20].copy_from_slice(&arch.align.to_be_bytes());
        }
    }

    Ok((out, primary_info.context("Universal Mach-O had no slices")?))
}

fn sign_fat_macho_stream<R: Read + Seek, W: Write + Seek>(
    src: &mut R,
    file_len: u64,
    is_fat64: bool,
    opts: &MachoSignOptions<'_>,
    tsa_client: &mut Option<TsaTransportCallback<'_>>,
    dst: &mut W,
) -> Result<SignedMachoInfo> {
    let slices = read_macho_slice_bounds(src, file_len)?;
    let nfat = slices.len();
    let arch_entry_size = if is_fat64 { 32usize } else { 20usize };
    let header_end = nfat
        .checked_mul(arch_entry_size)
        .and_then(|n| n.checked_add(8))
        .context("Universal Mach-O arch table size overflow")?;

    // Write placeholder header at offset 0, then stream each aligned slice sequentially.
    let mut header_buf = vec![0u8; header_end];
    let magic = if is_fat64 { FAT_MAGIC_64 } else { FAT_MAGIC };
    header_buf[0..4].copy_from_slice(&magic.to_be_bytes());
    header_buf[4..8].copy_from_slice(&(nfat as u32).to_be_bytes());
    dst.write_all(&header_buf)?;

    let primary_idx = select_primary_slice_index(&slices);
    let mut cursor = header_end as u64;
    let mut primary_info: Option<SignedMachoInfo> = None;

    for (i, entry) in slices.iter().enumerate() {
        let cputype = entry.cputype;
        let cpusubtype = entry.cpusubtype;
        let slice_off = entry.offset;
        let slice_size = entry.size;
        let align = entry.align;
        let min_align = if cputype == CPU_TYPE_ARM64 || cputype == CPU_TYPE_ARM64_32 {
            14 // 16 KiB
        } else {
            12 // 4 KiB
        };
        let final_align = align.max(min_align);
        let align_bytes = 1u64
            .checked_shl(final_align)
            .context("Universal Mach-O slice alignment shift overflow")?;
        let aligned_cursor = align_up_u64(cursor, align_bytes)?;
        if aligned_cursor > cursor {
            let pad = (aligned_cursor - cursor) as usize;
            let zeros = vec![0u8; pad];
            dst.write_all(&zeros)?;
            cursor = aligned_cursor;
        }

        let slice_start = cursor;
        let (signed_len, info) =
            sign_thin_macho64_stream(src, slice_off, slice_size, opts, tsa_client, dst)?;
        cursor += signed_len;

        if i == primary_idx {
            primary_info = Some(info);
        }

        let off = 8 + i * arch_entry_size;
        header_buf[off..off + 4].copy_from_slice(&cputype.to_be_bytes());
        header_buf[off + 4..off + 8].copy_from_slice(&cpusubtype.to_be_bytes());
        if is_fat64 {
            header_buf[off + 8..off + 16].copy_from_slice(&slice_start.to_be_bytes());
            header_buf[off + 16..off + 24].copy_from_slice(&signed_len.to_be_bytes());
            header_buf[off + 24..off + 28].copy_from_slice(&final_align.to_be_bytes());
            header_buf[off + 28..off + 32].copy_from_slice(&0u32.to_be_bytes());
        } else {
            let start_u32 =
                u32::try_from(slice_start).context("FAT32 slice offset exceeds u32 (use FAT64)")?;
            let size_u32 =
                u32::try_from(signed_len).context("FAT32 slice size exceeds u32 (use FAT64)")?;
            header_buf[off + 8..off + 12].copy_from_slice(&start_u32.to_be_bytes());
            header_buf[off + 12..off + 16].copy_from_slice(&size_u32.to_be_bytes());
            header_buf[off + 16..off + 20].copy_from_slice(&final_align.to_be_bytes());
        }
    }

    dst.flush()?;
    dst.seek(SeekFrom::Start(0))?;
    dst.write_all(&header_buf)?;
    dst.flush()?;

    primary_info.context("Universal Mach-O had no slices")
}

// ── Offline Mach-O Signature Verifier ─────────────────────────────────────────

/// Verifies every architecture slice of a signed Mach-O binary:
/// 1. Validates `LC_CODE_SIGNATURE` and `CS_SuperBlob` framing.
/// 2. Re-hashes every 4 KiB page (`0..codeLimit`, including Page 0!) and verifies 100% equality
///    against `CS_CodeDirectory` code slots.
/// 3. Verifies special slots `-2` (Requirements), `-5` (XML Entitlements), and `-7` (DER Entitlements)
///    when present in the SuperBlob.
/// 4. For non-ad-hoc signatures, cryptographically verifies the detached CMS `SignedData` over
///    the `CS_CodeDirectory` blob.
pub fn verify_macho_signature(bytes: &[u8]) -> Result<Vec<ParsedCodeDirectory>> {
    let (cds, _, _) = verify_macho_bytes_authenticity_with_cds(
        bytes,
        Path::new("<memory>"),
        &TrustPolicy::IntegrityOnly,
    )?;
    Ok(cds)
}

/// Verifies Mach-O signature integrity from disk using streaming 2 MiB Rayon-batched hashing.
pub fn verify_macho_file(path: &Path) -> Result<Vec<ParsedCodeDirectory>> {
    let (cds, _, _) = verify_macho_file_authenticity_with_cds(path, &TrustPolicy::IntegrityOnly)?;
    Ok(cds)
}

/// Verifies Mach-O signature integrity and evaluates signer authenticity against `policy`
/// using streaming 2 MiB Rayon-batched hashing.
pub fn verify_macho_authenticity(path: &Path, policy: &TrustPolicy) -> Result<VerificationReport> {
    let (_, _, report) = verify_macho_file_authenticity_with_cds(path, policy)?;
    Ok(report)
}

pub(crate) fn verify_macho_file_authenticity_with_cds(
    path: &Path,
    policy: &TrustPolicy,
) -> Result<(Vec<ParsedCodeDirectory>, Vec<[u8; 20]>, VerificationReport)> {
    let mut file = File::open(path)
        .with_context(|| format!("Failed opening Mach-O binary {}", path.display()))?;
    let file_len = file.metadata()?.len();
    let slices = read_macho_slice_bounds(&mut file, file_len)?;

    let mut results = Vec::with_capacity(slices.len());
    let mut cdhashes = Vec::with_capacity(slices.len());
    let mut overall_trust: Option<TrustStatus> = None;
    let mut slice_signers: Vec<Option<VerifiedSigner>> = Vec::with_capacity(slices.len());
    let mut slice_timestamps: Vec<Option<VerifiedTimestamp>> = Vec::with_capacity(slices.len());
    let mut all_diagnostics: Vec<String> = Vec::new();
    let mut first_identity: Option<(String, Option<String>, Option<String>)> = None;

    for slice in &slices {
        let slice_off = slice.offset;
        let slice_len = slice.size;
        let (_, meta) = read_thin_macho64_header_and_meta(&mut file, slice_off, slice_len)?;
        let cs = meta
            .code_sig
            .context("Mach-O slice is missing LC_CODE_SIGNATURE")?;
        anyhow::ensure!(
            (cs.dataoff as u64).checked_add(cs.datasize as u64) == Some(slice_len),
            "LC_CODE_SIGNATURE ({}..+{}) does not reach end of Mach-O slice ({slice_len})",
            cs.dataoff,
            cs.datasize
        );
        let mut sig_bytes = vec![0u8; cs.datasize];
        file.seek(SeekFrom::Start(slice_off + cs.dataoff as u64))?;
        file.read_exact(&mut sig_bytes)?;

        let entries = parse_superblob(&sig_bytes)?;
        let superblob_total_len = u32::from_be_bytes(sig_bytes[4..8].try_into().unwrap()) as usize;
        anyhow::ensure!(
            sig_bytes[superblob_total_len..].iter().all(|&b| b == 0),
            "LC_CODE_SIGNATURE contains non-zero trailing slack bytes past CS_SuperBlob"
        );
        let cd_blob = find_sha256_codedirectory(&entries)
            .context("Mach-O CS_SuperBlob is missing SHA-256 CS_CodeDirectory")?;
        let cd = parse_code_directory(cd_blob)?;

        let cdhash_full = Sha256::digest(cd_blob);
        let mut cdhash_20 = [0u8; 20];
        cdhash_20.copy_from_slice(&cdhash_full[..20]);
        cdhashes.push(cdhash_20);

        verify_macho_cd_code_slots_reader(&mut file, slice_off, cs.dataoff as u64, &cd, "primary")?;
        let alt_cds = collect_alternate_cds(&entries)?;
        for (idx, (alt_cd, _)) in alt_cds.iter().enumerate() {
            verify_macho_cd_code_slots_reader(
                &mut file,
                slice_off,
                cs.dataoff as u64,
                alt_cd,
                &format!("alternate[{idx}]"),
            )?;
        }

        let alt_cd_refs: Vec<(&ParsedCodeDirectory, &[u8])> =
            alt_cds.iter().map(|(c, b)| (c, *b)).collect();
        let (slice_signer, slice_ts) = verify_slice_superblob_and_cms(
            &entries,
            cd_blob,
            &cd,
            &alt_cd_refs,
            policy,
            &mut overall_trust,
            &mut all_diagnostics,
        )?;
        let slice_fp = slice_signer.as_ref().map(|s| s.fingerprint_sha256.clone());
        match &first_identity {
            None => {
                first_identity = Some((cd.identifier.clone(), cd.team_id.clone(), slice_fp));
            }
            Some((first_id, first_team, first_fp)) => {
                anyhow::ensure!(
                    &cd.identifier == first_id
                        && &cd.team_id == first_team
                        && &slice_fp == first_fp,
                    "Universal Mach-O slices have inconsistent signing identities"
                );
            }
        }
        slice_signers.push(slice_signer);
        slice_timestamps.push(slice_ts);
        results.push(cd);
    }

    let primary_idx = select_primary_slice_index(&slices);
    let primary_signer = slice_signers.get(primary_idx).cloned().flatten();
    let primary_timestamp = slice_timestamps.get(primary_idx).cloned().flatten();
    let final_trust = overall_trust.unwrap_or(TrustStatus::IntegrityOnly);
    let report = make_verification_report(
        path,
        true,
        final_trust,
        primary_signer,
        primary_timestamp,
        all_diagnostics,
    );
    Ok((results, cdhashes, report))
}

/// Verifies in-memory Mach-O signature integrity and evaluates signer authenticity against `policy`.
pub fn verify_macho_bytes_authenticity(
    bytes: &[u8],
    artifact_path: &Path,
    policy: &TrustPolicy,
) -> Result<VerificationReport> {
    let (_, _, report) = verify_macho_bytes_authenticity_with_cds(bytes, artifact_path, policy)?;
    Ok(report)
}

pub(crate) fn verify_macho_bytes_authenticity_with_cds(
    bytes: &[u8],
    artifact_path: &Path,
    policy: &TrustPolicy,
) -> Result<(Vec<ParsedCodeDirectory>, Vec<[u8; 20]>, VerificationReport)> {
    let mach = MachFile::parse(bytes)?;
    let mut results = Vec::with_capacity(mach.slices().len());
    let mut cdhashes = Vec::with_capacity(mach.slices().len());
    let mut overall_trust: Option<TrustStatus> = None;
    let mut slice_signers: Vec<Option<VerifiedSigner>> = Vec::with_capacity(mach.slices().len());
    let mut slice_timestamps: Vec<Option<VerifiedTimestamp>> =
        Vec::with_capacity(mach.slices().len());
    let mut all_diagnostics: Vec<String> = Vec::new();
    let mut first_identity: Option<(String, Option<String>, Option<String>)> = None;

    for slice in mach.slices() {
        let (dataoff, sig_bytes) = slice
            .code_signature_dataoff_and_bytes()?
            .context("Mach-O slice is missing LC_CODE_SIGNATURE")?;
        anyhow::ensure!(
            dataoff.checked_add(sig_bytes.len()) == Some(slice.data.len()),
            "LC_CODE_SIGNATURE ({dataoff}..+{}) does not reach end of Mach-O slice ({})",
            sig_bytes.len(),
            slice.data.len()
        );
        let entries = parse_superblob(sig_bytes)?;
        let superblob_total_len = u32::from_be_bytes(sig_bytes[4..8].try_into().unwrap()) as usize;
        anyhow::ensure!(
            sig_bytes[superblob_total_len..].iter().all(|&b| b == 0),
            "LC_CODE_SIGNATURE contains non-zero trailing slack bytes past CS_SuperBlob"
        );
        let cd_blob = find_sha256_codedirectory(&entries)
            .context("Mach-O CS_SuperBlob is missing SHA-256 CS_CodeDirectory")?;
        let cd = parse_code_directory(cd_blob)?;

        let cdhash_full = Sha256::digest(cd_blob);
        let mut cdhash_20 = [0u8; 20];
        cdhash_20.copy_from_slice(&cdhash_full[..20]);
        cdhashes.push(cdhash_20);

        let mut cursor = std::io::Cursor::new(slice.data);
        verify_macho_cd_code_slots_reader(&mut cursor, 0, dataoff as u64, &cd, "primary")?;
        let alt_cds = collect_alternate_cds(&entries)?;
        for (idx, (alt_cd, _)) in alt_cds.iter().enumerate() {
            verify_macho_cd_code_slots_reader(
                &mut cursor,
                0,
                dataoff as u64,
                alt_cd,
                &format!("alternate[{idx}]"),
            )?;
        }

        let alt_cd_refs: Vec<(&ParsedCodeDirectory, &[u8])> =
            alt_cds.iter().map(|(c, b)| (c, *b)).collect();
        let (slice_signer, slice_ts) = verify_slice_superblob_and_cms(
            &entries,
            cd_blob,
            &cd,
            &alt_cd_refs,
            policy,
            &mut overall_trust,
            &mut all_diagnostics,
        )?;
        let slice_fp = slice_signer.as_ref().map(|s| s.fingerprint_sha256.clone());
        match &first_identity {
            None => {
                first_identity = Some((cd.identifier.clone(), cd.team_id.clone(), slice_fp));
            }
            Some((first_id, first_team, first_fp)) => {
                anyhow::ensure!(
                    &cd.identifier == first_id
                        && &cd.team_id == first_team
                        && &slice_fp == first_fp,
                    "Universal Mach-O slices have inconsistent signing identities"
                );
            }
        }
        slice_signers.push(slice_signer);
        slice_timestamps.push(slice_ts);

        results.push(cd);
    }

    let fat_entries: Vec<FatArchEntry> = mach
        .slices()
        .iter()
        .map(|s| FatArchEntry {
            cputype: s.cputype,
            cpusubtype: s.cpusubtype,
            offset: 0,
            size: s.data.len() as u64,
            align: 0,
        })
        .collect();
    let primary_idx = select_primary_slice_index(&fat_entries);
    let primary_signer = slice_signers.get(primary_idx).cloned().flatten();
    let primary_timestamp = slice_timestamps.get(primary_idx).cloned().flatten();
    let final_trust = overall_trust.unwrap_or(TrustStatus::IntegrityOnly);
    let report = make_verification_report(
        artifact_path,
        true,
        final_trust,
        primary_signer,
        primary_timestamp,
        all_diagnostics,
    );
    Ok((results, cdhashes, report))
}

fn collect_alternate_cds(entries: &[(u32, Vec<u8>)]) -> Result<Vec<(ParsedCodeDirectory, &[u8])>> {
    let mut alt_cds = Vec::new();
    for (slot, blob) in entries {
        if (CSSLOT_ALTERNATE_CODEDIRECTORIES_START..=CSSLOT_ALTERNATE_CODEDIRECTORIES_END)
            .contains(slot)
        {
            let alt_cd = parse_code_directory(blob).with_context(|| {
                format!("Invalid alternate Mach-O CS_CodeDirectory in slot 0x{slot:08x}")
            })?;
            alt_cds.push((alt_cd, blob.as_slice()));
        }
    }
    Ok(alt_cds)
}

fn hash_bytes_for_cd_type(data: &[u8], hash_type: u8) -> Result<Vec<u8>> {
    match hash_type {
        CS_HASHTYPE_SHA1 => Ok(Sha1::digest(data).to_vec()),
        CS_HASHTYPE_SHA256 => Ok(Sha256::digest(data).to_vec()),
        CS_HASHTYPE_SHA256_TRUNCATED => Ok(Sha256::digest(data)[..20].to_vec()),
        CS_HASHTYPE_SHA384 => Ok(Sha384::digest(data).to_vec()),
        other => bail!("Unsupported CS_CodeDirectory hashType {other}"),
    }
}

fn verify_macho_cd_code_slots_reader<R: Read + Seek>(
    reader: &mut R,
    slice_off: u64,
    expected_code_limit: u64,
    cd: &ParsedCodeDirectory,
    label: &str,
) -> Result<()> {
    let code_limit = cd.code_limit;
    anyhow::ensure!(
        code_limit == expected_code_limit,
        "{label} CS_CodeDirectory codeLimit ({code_limit}) does not equal LC_CODE_SIGNATURE dataoff ({expected_code_limit})"
    );
    if code_limit == 0 {
        anyhow::ensure!(
            cd.n_code_slots == 0,
            "{label} CS_CodeDirectory records {} code slots for empty codeLimit",
            cd.n_code_slots
        );
        return Ok(());
    }
    if cd.page_size_shift == 0 {
        anyhow::ensure!(
            cd.n_code_slots == 1,
            "{label} unpaged CS_CodeDirectory must record 1 code slot, got {}",
            cd.n_code_slots
        );
        reader.seek(SeekFrom::Start(slice_off))?;
        let mut buf = vec![0u8; 64 * 1024];
        let mut rem = code_limit as usize;
        let expected = match cd.hash_type {
            CS_HASHTYPE_SHA1 => {
                let mut h = Sha1::new();
                while rem > 0 {
                    let n = rem.min(buf.len());
                    reader.read_exact(&mut buf[..n])?;
                    h.update(&buf[..n]);
                    rem -= n;
                }
                h.finalize().to_vec()
            }
            CS_HASHTYPE_SHA256 => {
                let mut h = Sha256::new();
                while rem > 0 {
                    let n = rem.min(buf.len());
                    reader.read_exact(&mut buf[..n])?;
                    h.update(&buf[..n]);
                    rem -= n;
                }
                h.finalize().to_vec()
            }
            CS_HASHTYPE_SHA256_TRUNCATED => {
                let mut h = Sha256::new();
                while rem > 0 {
                    let n = rem.min(buf.len());
                    reader.read_exact(&mut buf[..n])?;
                    h.update(&buf[..n]);
                    rem -= n;
                }
                h.finalize()[..20].to_vec()
            }
            CS_HASHTYPE_SHA384 => {
                let mut h = Sha384::new();
                while rem > 0 {
                    let n = rem.min(buf.len());
                    reader.read_exact(&mut buf[..n])?;
                    h.update(&buf[..n]);
                    rem -= n;
                }
                h.finalize().to_vec()
            }
            other => bail!("Unsupported CS_CodeDirectory hashType {other}"),
        };
        anyhow::ensure!(
            cd.code_slot_hash(0) == Some(expected.as_slice()),
            "{label} code page 0 hash mismatch (unpaged binary tampering detected)"
        );
        return Ok(());
    }
    anyhow::ensure!(
        (10..=24).contains(&cd.page_size_shift),
        "Unsupported {label} CS_CodeDirectory pageSizeShift {}",
        cd.page_size_shift
    );
    let page_size = 1usize << cd.page_size_shift;
    let expected_slot_count = (code_limit as usize).div_ceil(page_size);
    anyhow::ensure!(
        expected_slot_count == cd.n_code_slots as usize,
        "{label} code slot count mismatch: expected {expected_slot_count}, got {}",
        cd.n_code_slots
    );

    let batch_bytes = (STREAM_BATCH_PAGES * MACHO_PAGE_SIZE)
        .max(page_size)
        .min(code_limit as usize);
    let batch_aligned = ((batch_bytes / page_size).max(1) * page_size).min(code_limit as usize);
    let mut batch_buf = vec![0u8; batch_aligned];
    reader.seek(SeekFrom::Start(slice_off))?;

    let hash_type = cd.hash_type;
    let mut remaining = code_limit as usize;
    let mut page_idx = 0usize;
    while remaining > 0 {
        let to_read = batch_buf.len().min(remaining);
        let active = &mut batch_buf[..to_read];
        reader.read_exact(active)?;
        let batch_hashes: Result<Vec<Vec<u8>>> = active
            .par_chunks(page_size)
            .map(|chunk| hash_bytes_for_cd_type(chunk, hash_type))
            .collect();
        for expected in batch_hashes? {
            let actual = cd
                .code_slot_hash(page_idx)
                .context("Code page slot out of bounds")?;
            anyhow::ensure!(
                actual == expected.as_slice(),
                "{label} code page {page_idx} hash mismatch (Page-0 or binary tampering detected)"
            );
            page_idx += 1;
        }
        remaining -= to_read;
    }
    Ok(())
}

fn verify_slice_superblob_and_cms(
    entries: &[(u32, Vec<u8>)],
    cd_blob: &[u8],
    cd: &ParsedCodeDirectory,
    alt_cds: &[(&ParsedCodeDirectory, &[u8])],
    policy: &TrustPolicy,
    overall_trust: &mut Option<TrustStatus>,
    all_diagnostics: &mut Vec<String>,
) -> Result<(Option<VerifiedSigner>, Option<VerifiedTimestamp>)> {
    const ALLOWED_MACHO_SLOTS: &[u32] = &[
        CSSLOT_CODEDIRECTORY,
        CSSLOT_INFOSLOT,
        CSSLOT_REQUIREMENTS,
        CSSLOT_RESOURCEDIR,
        CSSLOT_APPLICATION,
        CSSLOT_ENTITLEMENTS,
        CSSLOT_REPSPECIFIC,
        CSSLOT_DER_ENTITLEMENTS,
        0x1000,
        0x1001,
        0x1002,
        0x1003,
        0x1004,
        0x1005,
        CSSLOT_SIGNATURESLOT,
        CSSLOT_TICKETSLOT,
    ];

    for (slot_id, _) in entries {
        anyhow::ensure!(
            ALLOWED_MACHO_SLOTS.contains(slot_id),
            "Mach-O CS_SuperBlob contains unexpected unauthenticated slot 0x{slot_id:08x}"
        );
    }

    // Bind every present embedded sub-blob in slots 1..=7 to its matching special slot -1..-7
    // in `CS_CodeDirectory`, and reject stripped sub-blobs for embedded-only slots (2, 5, 7).
    for (slot_id, neg_idx, must_be_embedded_if_nonzero) in [
        (CSSLOT_INFOSLOT, 1u32, false),
        (CSSLOT_REQUIREMENTS, 2u32, true),
        (CSSLOT_RESOURCEDIR, 3u32, false),
        (CSSLOT_APPLICATION, 4u32, false),
        (CSSLOT_ENTITLEMENTS, 5u32, true),
        (CSSLOT_REPSPECIFIC, 6u32, false),
        (CSSLOT_DER_ENTITLEMENTS, 7u32, true),
    ] {
        let sub_blob_opt = entries
            .iter()
            .find(|(s, _)| *s == slot_id)
            .map(|(_, b)| b.as_slice());
        let cd_slot_opt = cd.special_slot(neg_idx);
        match (sub_blob_opt, cd_slot_opt) {
            (Some(sub_blob), Some(actual)) => {
                let expected = sha256_array(sub_blob);
                anyhow::ensure!(
                    actual == expected.as_slice(),
                    "Special slot -{neg_idx} SHA-256 mismatch"
                );
            }
            (Some(_), None) => {
                bail!(
                    "CS_CodeDirectory missing special slot -{neg_idx} for SuperBlob slot {slot_id}"
                );
            }
            (None, Some(declared))
                if must_be_embedded_if_nonzero && declared.iter().any(|&b| b != 0) =>
            {
                bail!(
                    "CS_CodeDirectory declares non-zero special slot -{neg_idx} but SuperBlob slot {slot_id} was stripped"
                );
            }
            _ => {}
        }
    }

    // Verify CMS SignedData when not ad-hoc, or report TrustStatus::AdHoc.
    let (signer_opt, ts_opt) = if (cd.flags & CS_ADHOC) != 0 {
        if let Some((_, sig_blob)) = entries.iter().find(|(s, _)| *s == CSSLOT_SIGNATURESLOT) {
            anyhow::ensure!(
                sig_blob.len() == 8
                    && u32::from_be_bytes(sig_blob[0..4].try_into().unwrap())
                        == CSMAGIC_BLOBWRAPPER
                    && u32::from_be_bytes(sig_blob[4..8].try_into().unwrap()) == 8,
                "Ad-hoc Mach-O must not contain non-empty CSSLOT_SIGNATURESLOT ({} bytes)",
                sig_blob.len()
            );
        }
        for (idx, (alt_cd, _)) in alt_cds.iter().enumerate() {
            anyhow::ensure!(
                alt_cd.identifier == cd.identifier,
                "Ad-hoc Mach-O alternate CS_CodeDirectory[{idx}] identifier ({}) does not match primary ({})",
                alt_cd.identifier,
                cd.identifier
            );
            anyhow::ensure!(
                alt_cd.team_id == cd.team_id,
                "Ad-hoc Mach-O alternate CS_CodeDirectory[{idx}] team_id ({:?}) does not match primary ({:?})",
                alt_cd.team_id,
                cd.team_id
            );
            anyhow::ensure!(
                (alt_cd.flags & CS_ADHOC) == (cd.flags & CS_ADHOC),
                "Ad-hoc Mach-O alternate CS_CodeDirectory[{idx}] flags (0x{:08x}) do not preserve CS_ADHOC parity with primary (0x{:08x})",
                alt_cd.flags,
                cd.flags
            );
        }
        let slice_trust = TrustStatus::AdHoc;
        *overall_trust = Some(match overall_trust.take() {
            Some(prev) => prev.combine(slice_trust),
            None => slice_trust,
        });
        if !matches!(policy, TrustPolicy::IntegrityOnly) {
            all_diagnostics
                .push("Mach-O slice is ad-hoc signed (CS_ADHOC) without a CMS certificate".into());
        }
        (None, None)
    } else {
        let (_, wrapper) = entries
            .iter()
            .find(|(s, _)| *s == CSSLOT_SIGNATURESLOT)
            .context("Non-ad-hoc Mach-O missing CSSLOT_SIGNATURESLOT")?;
        anyhow::ensure!(
            wrapper.len() >= 8
                && u32::from_be_bytes(wrapper[0..4].try_into().unwrap()) == CSMAGIC_BLOBWRAPPER,
            "Invalid CS_BlobWrapper magic"
        );
        let wrapper_len = u32::from_be_bytes(wrapper[4..8].try_into().unwrap()) as usize;
        anyhow::ensure!(
            wrapper_len == wrapper.len(),
            "CS_BlobWrapper length mismatch"
        );
        let slot0_cd_blob = entries
            .iter()
            .find(|(s, _)| *s == CSSLOT_CODEDIRECTORY)
            .map(|(_, b)| b.as_slice())
            .unwrap_or(cd_blob);
        let cms_der = &wrapper[8..];
        let (slice_trust, signer_opt, ts_opt, mut diags) =
            evaluate_apple_cms_trust(cms_der, slot0_cd_blob, cd_blob, alt_cds, policy)?;
        *overall_trust = Some(match overall_trust.take() {
            Some(prev) => prev.combine(slice_trust),
            None => slice_trust,
        });
        all_diagnostics.append(&mut diags);
        (signer_opt, ts_opt)
    };

    // Validate optional stapled CloudKit notarization ticket in CSSLOT_TICKETSLOT (0x10002).
    if let Some((_, ticket_blob)) = entries.iter().find(|(s, _)| *s == CSSLOT_TICKETSLOT) {
        anyhow::ensure!(
            ticket_blob.len() > 8
                && u32::from_be_bytes(ticket_blob[0..4].try_into().unwrap()) == CSMAGIC_BLOBWRAPPER
                && u32::from_be_bytes(ticket_blob[4..8].try_into().unwrap()) as usize
                    == ticket_blob.len(),
            "Invalid CS_BlobWrapper header in Mach-O CSSLOT_TICKETSLOT"
        );
        let cdhash_20 = cd.cdhash_20();
        let ticket_report = crate::codesign::staple::validate_cloudkit_cms_ticket_with_policy(
            &ticket_blob[8..],
            Some(&cdhash_20),
            policy,
        )?;
        if matches!(policy, TrustPolicy::X509TrustStore { .. }) {
            *overall_trust = Some(match overall_trust.take() {
                Some(prev) => prev.combine(ticket_report.trust_status),
                None => ticket_report.trust_status,
            });
        }
        for diag in ticket_report.diagnostics {
            all_diagnostics.push(format!("[cloudkit-ticket] {diag}"));
        }
    }

    Ok((signer_opt, ts_opt))
}

// ── Helpers ───────────────────────────────────────────────────────────────────

fn segname_eq(raw: &[u8], expected: &[u8]) -> bool {
    let trimmed = raw
        .iter()
        .position(|&b| b == 0)
        .map_or(raw, |nul| &raw[..nul]);
    trimmed == expected
}

fn sha256_array(data: &[u8]) -> [u8; 32] {
    let d = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

fn align_up(value: usize, align: usize) -> Result<usize> {
    anyhow::ensure!(
        align.is_power_of_two(),
        "align_up alignment ({align}) must be a power of two"
    );
    value
        .checked_add(align - 1)
        .map(|v| v & !(align - 1))
        .with_context(|| format!("align_up usize overflow (value={value}, align={align})"))
}

fn align_up_u64(value: u64, align: u64) -> Result<u64> {
    anyhow::ensure!(
        align.is_power_of_two(),
        "align_up_u64 alignment ({align}) must be a power of two"
    );
    value
        .checked_add(align - 1)
        .map(|v| v & !(align - 1))
        .with_context(|| format!("align_up_u64 overflow (value={value}, align={align})"))
}

fn read_u32(buf: &[u8], off: usize, is_le: bool) -> u32 {
    let arr: [u8; 4] = buf[off..off + 4].try_into().unwrap();
    if is_le {
        u32::from_le_bytes(arr)
    } else {
        u32::from_be_bytes(arr)
    }
}

fn read_u64(buf: &[u8], off: usize, is_le: bool) -> u64 {
    let arr: [u8; 8] = buf[off..off + 8].try_into().unwrap();
    if is_le {
        u64::from_le_bytes(arr)
    } else {
        u64::from_be_bytes(arr)
    }
}

fn write_u32(buf: &mut [u8], off: usize, val: u32, is_le: bool) -> Result<()> {
    let bytes = if is_le {
        val.to_le_bytes()
    } else {
        val.to_be_bytes()
    };
    let end = off
        .checked_add(4)
        .context("Mach-O u32 write offset overflow")?;
    let len = buf.len();
    let slot = buf.get_mut(off..end).with_context(|| {
        format!("Mach-O u32 write at offset {off} is out of bounds (buffer length {len})")
    })?;
    slot.copy_from_slice(&bytes);
    Ok(())
}

fn write_u64(buf: &mut [u8], off: usize, val: u64, is_le: bool) -> Result<()> {
    let bytes = if is_le {
        val.to_le_bytes()
    } else {
        val.to_be_bytes()
    };
    let end = off
        .checked_add(8)
        .context("Mach-O u64 write offset overflow")?;
    let len = buf.len();
    let slot = buf.get_mut(off..end).with_context(|| {
        format!("Mach-O u64 write at offset {off} is out of bounds (buffer length {len})")
    })?;
    slot.copy_from_slice(&bytes);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codesign::blobs::{CS_SUPPORTS_SCATTER, CS_SUPPORTS_TEAMID};

    #[test]
    fn test_codedirectory_serialized_size_parity_empty_team_and_pre_teamid_version() -> Result<()> {
        let dummy_slots = vec![[0xAAu8; 32]; 2];
        for &(version, team_id) in &[
            (CS_SUPPORTS_EXECSEG, Some("")),
            (CS_SUPPORTS_TEAMID, Some("")),
            (CS_SUPPORTS_SCATTER, Some("TEAM123456")),
            (CS_SUPPORTS_EXECSEG, Some("TEAM123456")),
            (CS_SUPPORTS_EXECSEG, None),
        ] {
            let params = CodeDirectoryParams::new(version, CS_ADHOC, "com.example.parity", 8192)
                .with_team_id(team_id)
                .with_page_size_shift(12)
                .with_exec_seg(0, 4096, 0);
            let encoded = encode_code_directory(&params, &dummy_slots)?;
            assert_eq!(
                params.serialized_size(dummy_slots.len() as u32),
                encoded.len(),
                "serialized_size mismatch for version=0x{version:x}, team_id={team_id:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn test_fat_macho_rejects_excessive_align_and_nfat_overflow() {
        // 1. Huge nfat that would overflow 8 + nfat * 20 on 32-bit or exceed buffer cleanly
        let mut huge_nfat = Vec::new();
        huge_nfat.extend_from_slice(&FAT_MAGIC.to_be_bytes());
        huge_nfat.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(MachFile::parse(&huge_nfat).is_err());

        // 2. align = 30 (1 GiB padding OOM DoS) must be rejected in both parse and sign
        let mut bad_align = Vec::new();
        bad_align.extend_from_slice(&FAT_MAGIC.to_be_bytes());
        bad_align.extend_from_slice(&1u32.to_be_bytes()); // nfat = 1
        bad_align.extend_from_slice(&CPU_TYPE_ARM64.to_be_bytes());
        bad_align.extend_from_slice(&0u32.to_be_bytes()); // cpusubtype
        bad_align.extend_from_slice(&28u32.to_be_bytes()); // offset
        bad_align.extend_from_slice(&0u32.to_be_bytes()); // size
        bad_align.extend_from_slice(&30u32.to_be_bytes()); // align = 30 > 16
        let err = MachFile::parse(&bad_align).expect_err("align > 16 must be rejected");
        assert!(err.to_string().contains("alignment shift"));
    }

    #[test]
    fn test_headerpad_check_respects_sectionless_linkedit_and_symtab() -> Result<()> {
        // Minimal 64-bit LE Mach-O with __TEXT (no sections) + __LINKEDIT starting right after
        // load commands (zero headerpad), so inserting LC_CODE_SIGNATURE must be rejected.
        let mut bin = vec![0u8; 256];
        let ncmds = 3u32;
        let sizeofcmds = 72u32 + 72 + 24; // __TEXT + __LINKEDIT + LC_SYMTAB = 168 bytes
        let cmds_end = 32 + sizeofcmds as usize; // 200 bytes

        write_u32(&mut bin, 0, MH_MAGIC_64, true)?;
        write_u32(&mut bin, 4, CPU_TYPE_ARM64, true)?;
        write_u32(&mut bin, 12, MH_EXECUTE, true)?;
        write_u32(&mut bin, 16, ncmds, true)?;
        write_u32(&mut bin, 20, sizeofcmds, true)?;

        // LC_SEGMENT_64 __TEXT (nsects = 0, fileoff = 0, filesize = 200)
        let mut off = 32usize;
        write_u32(&mut bin, off, LC_SEGMENT_64, true)?;
        write_u32(&mut bin, off + 4, 72, true)?;
        bin[off + 8..off + 14].copy_from_slice(b"__TEXT");
        write_u64(&mut bin, off + 40, 0, true)?;
        write_u64(&mut bin, off + 48, cmds_end as u64, true)?;
        off += 72;

        // LC_SEGMENT_64 __LINKEDIT (nsects = 0, fileoff = 208, filesize = 48) -> only 8 bytes pad (< 16)
        write_u32(&mut bin, off, LC_SEGMENT_64, true)?;
        write_u32(&mut bin, off + 4, 72, true)?;
        bin[off + 8..off + 18].copy_from_slice(b"__LINKEDIT");
        write_u64(&mut bin, off + 40, 208, true)?;
        write_u64(&mut bin, off + 48, 48, true)?;
        off += 72;

        // LC_SYMTAB (symoff = 208, nsyms = 1, stroff = 224, strsize = 16)
        write_u32(&mut bin, off, LC_SYMTAB, true)?;
        write_u32(&mut bin, off + 4, 24, true)?;
        write_u32(&mut bin, off + 8, 208, true)?;
        write_u32(&mut bin, off + 12, 1, true)?;
        write_u32(&mut bin, off + 16, 224, true)?;
        write_u32(&mut bin, off + 20, 16, true)?;

        let opts = MachoSignOptions {
            identifier: "com.example.nopad",
            signer: None,
            hardened_runtime: false,
            info_plist_bytes: None,
            code_resources_bytes: None,
            entitlements: None,
        };
        let err = sign_macho_bytes(&bin, &opts, None)
            .expect_err("insufficient headerpad before sectionless __LINKEDIT must error");
        assert!(
            err.to_string()
                .contains("Insufficient Mach-O header padding"),
            "Unexpected error: {err}"
        );
        Ok(())
    }

    #[test]
    fn test_existing_code_signature_overlapping_header_is_rejected() -> Result<()> {
        // Minimal 64-bit LE Mach-O: mach_header_64 + __TEXT + __LINKEDIT(fileoff = 0)
        // + LC_CODE_SIGNATURE whose dataoff (16) points inside the Mach-O header.
        let mut bin = vec![0u8; 256];
        let ncmds = 3u32;
        let sizeofcmds = 72u32 + 72 + 16; // __TEXT + __LINKEDIT + LC_CODE_SIGNATURE

        write_u32(&mut bin, 0, MH_MAGIC_64, true)?;
        write_u32(&mut bin, 4, CPU_TYPE_ARM64, true)?;
        write_u32(&mut bin, 12, MH_EXECUTE, true)?;
        write_u32(&mut bin, 16, ncmds, true)?;
        write_u32(&mut bin, 20, sizeofcmds, true)?;

        let mut off = 32usize;
        // LC_SEGMENT_64 __TEXT
        write_u32(&mut bin, off, LC_SEGMENT_64, true)?;
        write_u32(&mut bin, off + 4, 72, true)?;
        bin[off + 8..off + 14].copy_from_slice(b"__TEXT");
        write_u64(&mut bin, off + 40, 0, true)?;
        let bin_len = bin.len() as u64;
        write_u64(&mut bin, off + 48, bin_len, true)?;
        off += 72;

        // LC_SEGMENT_64 __LINKEDIT with fileoff = 0 (fake trailing segment)
        write_u32(&mut bin, off, LC_SEGMENT_64, true)?;
        write_u32(&mut bin, off + 4, 72, true)?;
        bin[off + 8..off + 18].copy_from_slice(b"__LINKEDIT");
        write_u64(&mut bin, off + 40, 0, true)?;
        write_u64(&mut bin, off + 48, 0, true)?;
        off += 72;

        // LC_CODE_SIGNATURE with dataoff = 16 (inside the header) and datasize = 8.
        write_u32(&mut bin, off, LC_CODE_SIGNATURE, true)?;
        write_u32(&mut bin, off + 4, 16, true)?;
        write_u32(&mut bin, off + 8, 16, true)?;
        write_u32(&mut bin, off + 12, 8, true)?;

        let opts = MachoSignOptions {
            identifier: "com.example.overlap",
            signer: None,
            hardened_runtime: false,
            info_plist_bytes: None,
            code_resources_bytes: None,
            entitlements: None,
        };
        let err = sign_macho_bytes(&bin, &opts, None)
            .expect_err("LC_CODE_SIGNATURE overlapping the Mach-O header must be rejected");
        assert!(
            err.to_string()
                .contains("overlaps Mach-O header/load commands"),
            "unexpected error: {err}"
        );
        Ok(())
    }

    #[test]
    fn test_is_macho_rejects_java_class_and_accepts_universal_macho() -> Result<()> {
        // Java .class file: 0xCAFEBABE followed by minor=0, major=61 (0x003D) -> nfat_arch = 61
        // without 61 * 20 bytes of fat_arch table.
        let java_class = [0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x3D, 0x00, 0x10];
        assert!(!is_macho_bytes(&java_class));

        let dir = tempfile::tempdir()?;
        let class_path = dir.path().join("Hello.class");
        std::fs::write(&class_path, java_class)?;
        assert!(!is_macho_file(&class_path));

        // Valid Universal Mach-O with 1 slice inside bounds.
        let mut fat = vec![0u8; 64];
        fat[0..4].copy_from_slice(&FAT_MAGIC.to_be_bytes());
        fat[4..8].copy_from_slice(&1u32.to_be_bytes());
        fat[8..12].copy_from_slice(&CPU_TYPE_ARM64.to_be_bytes());
        // offset = 32, size = 32 (32 + 32 == 64 <= fat.len())
        fat[16..20].copy_from_slice(&32u32.to_be_bytes());
        fat[20..24].copy_from_slice(&32u32.to_be_bytes());
        fat[32..36].copy_from_slice(&MH_MAGIC_64.to_le_bytes());

        assert!(is_macho_bytes(&fat));
        let fat_path = dir.path().join("universal_bin");
        std::fs::write(&fat_path, &fat)?;
        assert!(is_macho_file(&fat_path));
        Ok(())
    }

    #[test]
    fn test_create_universal_macho_file_aligns_signs_and_verifies() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let make_thin = |cputype: u32, cpusubtype: u32| -> Result<Vec<u8>> {
            let mut buf = vec![0u8; 4096];
            write_u32(&mut buf, 0, MH_MAGIC_64, true)?;
            write_u32(&mut buf, 4, cputype, true)?;
            write_u32(&mut buf, 8, cpusubtype, true)?;
            write_u32(&mut buf, 12, MH_EXECUTE, true)?;
            write_u32(&mut buf, 16, 2, true)?;
            write_u32(&mut buf, 20, 144, true)?;
            // LC_SEGMENT_64 __TEXT
            write_u32(&mut buf, 32, LC_SEGMENT_64, true)?;
            write_u32(&mut buf, 36, 72, true)?;
            buf[40..46].copy_from_slice(b"__TEXT");
            write_u64(&mut buf, 56, 0x1_0000_0000, true)?;
            write_u64(&mut buf, 64, 4096, true)?;
            write_u64(&mut buf, 72, 0, true)?;
            write_u64(&mut buf, 80, 4096, true)?;
            write_u32(&mut buf, 88, 5, true)?;
            write_u32(&mut buf, 92, 5, true)?;
            // LC_SEGMENT_64 __LINKEDIT
            write_u32(&mut buf, 104, LC_SEGMENT_64, true)?;
            write_u32(&mut buf, 108, 72, true)?;
            buf[112..122].copy_from_slice(b"__LINKEDIT");
            write_u64(&mut buf, 128, 0x1_0000_1000, true)?;
            write_u64(&mut buf, 136, 4096, true)?;
            write_u64(&mut buf, 144, 4096, true)?;
            write_u64(&mut buf, 152, 0, true)?;
            write_u32(&mut buf, 160, 1, true)?;
            write_u32(&mut buf, 164, 1, true)?;
            Ok(buf)
        };

        let arm_path = dir.path().join("app_arm64");
        let x86_path = dir.path().join("app_x86_64");
        std::fs::write(&arm_path, make_thin(CPU_TYPE_ARM64, 0)?)?;
        std::fs::write(&x86_path, make_thin(CPU_TYPE_X86_64, 3)?)?;

        let out_path = dir.path().join("app_universal");
        create_universal_macho_file(&[arm_path.as_path(), x86_path.as_path()], &out_path)?;

        let fat_bytes = std::fs::read(&out_path)?;
        let entries = parse_fat_arch_table(FAT_MAGIC, &fat_bytes, fat_bytes.len() as u64)?;
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].cputype, CPU_TYPE_ARM64);
        assert_eq!(entries[0].align, 14);
        assert_eq!(
            entries[0].offset, 0x4000,
            "arm64 slice must align to 16 KiB"
        );
        assert_eq!(entries[1].cputype, CPU_TYPE_X86_64);
        assert_eq!(entries[1].align, 12);
        assert_eq!(
            entries[1].offset % 0x1000,
            0,
            "x86_64 slice must align to 4 KiB"
        );

        // Duplicate arch must be rejected.
        let dup_out = dir.path().join("dup_universal");
        assert!(
            create_universal_macho_file(&[arm_path.as_path(), arm_path.as_path()], &dup_out)
                .is_err()
        );

        // Sign and verify the Universal binary.
        let signer = IdentityKeypair::debug_identity();
        let sign_opts = MachoSignOptions::new("com.example.universal")
            .with_signer(Some(signer))
            .with_hardened_runtime(true);
        sign_macho_file(&out_path, &sign_opts, None)?;
        let report = verify_macho_authenticity(&out_path, &TrustPolicy::IntegrityOnly)?;
        assert!(report.verified_integrity);
        Ok(())
    }
}
