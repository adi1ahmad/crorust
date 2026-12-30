//! Pure-Rust encoders and parsers for Apple Code Signing binary blobs
//! (`CS_SuperBlob`, `CS_CodeDirectory`, `CS_BlobWrapper`, XML & CoreEntitlements DER).
//!
//! All integers inside Apple Code Signing blobs are big-endian (network byte order),
//! regardless of the host or Mach-O endianness.

use anyhow::{bail, Context, Result};
use crorust_common::crypto::cms::encode_der_tlv;
use rayon::prelude::*;
use sha2::{Digest, Sha256};

// ── Blob Magic Constants (XNU kern/cs_blobs.h) ────────────────────────────────

/// `CS_SuperBlob` container magic (`0xfade0cc0`).
pub const CSMAGIC_EMBEDDED_SIGNATURE: u32 = 0xfade_0cc0;
/// `CS_CodeDirectory` blob magic (`0xfade0c02`).
pub const CSMAGIC_CODEDIRECTORY: u32 = 0xfade_0c02;
/// `CS_RequirementsSet` blob magic (`0xfade0c01`).
pub const CSMAGIC_REQUIREMENTS: u32 = 0xfade_0c01;
/// Individual `CS_Requirement` blob magic (`0xfade0c00`).
pub const CSMAGIC_REQUIREMENT: u32 = 0xfade_0c00;
/// XML property list entitlements blob magic (`0xfade7171`).
pub const CSMAGIC_ENTITLEMENTS: u32 = 0xfade_7171;
/// CoreEntitlements DER entitlements blob magic (`0xfade7172`).
pub const CSMAGIC_DER_ENTITLEMENTS: u32 = 0xfade_7172;
/// `CS_BlobWrapper` CMS/ticket wrapper magic (`0xfade0b01`).
pub const CSMAGIC_BLOBWRAPPER: u32 = 0xfade_0b01;

// ── SuperBlob Slot Constants ──────────────────────────────────────────────────

/// Primary `CS_CodeDirectory` slot (`0`).
pub const CSSLOT_CODEDIRECTORY: u32 = 0x0000_0000;
/// `Info.plist` slot (`1`, special slot `-1`).
pub const CSSLOT_INFOSLOT: u32 = 0x0000_0001;
/// `CS_RequirementsSet` slot (`2`, special slot `-2`).
pub const CSSLOT_REQUIREMENTS: u32 = 0x0000_0002;
/// `_CodeSignature/CodeResources` slot (`3`, special slot `-3`).
pub const CSSLOT_RESOURCEDIR: u32 = 0x0000_0003;
/// Application-specific slot (`4`, special slot `-4`).
pub const CSSLOT_APPLICATION: u32 = 0x0000_0004;
/// XML entitlements slot (`5`, special slot `-5`).
pub const CSSLOT_ENTITLEMENTS: u32 = 0x0000_0005;
/// Representation-specific slot (`6`, special slot `-6`, DMG `koly` hash).
pub const CSSLOT_REPSPECIFIC: u32 = 0x0000_0006;
/// CoreEntitlements DER entitlements slot (`7`, special slot `-7`).
pub const CSSLOT_DER_ENTITLEMENTS: u32 = 0x0000_0007;
/// First alternate `CS_CodeDirectory` slot (`0x1000`).
pub const CSSLOT_ALTERNATE_CODEDIRECTORIES_START: u32 = 0x0000_1000;
/// Last alternate `CS_CodeDirectory` slot (`0x1005`).
pub const CSSLOT_ALTERNATE_CODEDIRECTORIES_END: u32 = 0x0000_1005;
/// Detached CMS `SignedData` signature slot (`0x10000`).
pub const CSSLOT_SIGNATURESLOT: u32 = 0x0001_0000;
/// Stapled CloudKit notarization ticket slot (`0x10002`).
pub const CSSLOT_TICKETSLOT: u32 = 0x0001_0002;

// ── CodeDirectory Versions & Flags ────────────────────────────────────────────

/// CodeDirectory version supporting scatter vectors (`0x20100`).
pub const CS_SUPPORTS_SCATTER: u32 = 0x0002_0100;
/// CodeDirectory version supporting `teamOffset` (`0x20200`).
pub const CS_SUPPORTS_TEAMID: u32 = 0x0002_0200;
/// CodeDirectory version supporting 64-bit `codeLimit64` (`0x20300`).
pub const CS_SUPPORTS_CODELIMIT64: u32 = 0x0002_0300;
/// CodeDirectory version supporting `__TEXT` executable segment fields (`0x20400`).
pub const CS_SUPPORTS_EXECSEG: u32 = 0x0002_0400;
/// CodeDirectory version supporting hardened runtime SDK version (`0x20500`).
pub const CS_SUPPORTS_RUNTIME: u32 = 0x0002_0500;
/// CodeDirectory version supporting linkage hash metadata (`0x20600`).
pub const CS_SUPPORTS_LINKAGE: u32 = 0x0002_0600;

/// CodeDirectory flag marking an ad-hoc signature without a CMS certificate.
pub const CS_ADHOC: u32 = 0x0000_0002;
/// CodeDirectory flag enabling macOS hardened runtime.
pub const CS_RUNTIME: u32 = 0x0001_0000;
/// CodeDirectory flag marking a linker-generated ad-hoc signature.
pub const CS_LINKER_SIGNED: u32 = 0x0002_0000;

/// Exec-segment flag identifying a main executable (`MH_EXECUTE`).
pub const CS_EXECSEG_MAIN_BINARY: u64 = 0x0000_0001;
/// Exec-segment flag permitting unsigned executable memory.
pub const CS_EXECSEG_ALLOW_UNSIGNED: u64 = 0x0000_0010;
/// Exec-segment flag permitting debugger attachment (`get-task-allow`).
pub const CS_EXECSEG_DEBUGGER: u64 = 0x0000_0020;
/// Exec-segment flag permitting JIT execution.
pub const CS_EXECSEG_JIT: u64 = 0x0000_0040;
/// Exec-segment flag disabling library validation.
pub const CS_EXECSEG_SKIP_LV: u64 = 0x0000_0080;

/// CodeDirectory hash type ID for SHA-1 (20 bytes).
pub const CS_HASHTYPE_SHA1: u8 = 1;
/// CodeDirectory hash type ID for SHA-256 (32 bytes).
pub const CS_HASHTYPE_SHA256: u8 = 2;
/// CodeDirectory hash type ID for truncated SHA-256 (20 bytes).
pub const CS_HASHTYPE_SHA256_TRUNCATED: u8 = 3;
/// CodeDirectory hash type ID for SHA-384 (48 bytes).
pub const CS_HASHTYPE_SHA384: u8 = 4;

/// Default Mach-O code-signing page size shift (`12` = 4 KiB).
pub const MACHO_PAGE_SIZE_SHIFT: u8 = 12; // 2^12 = 4096 bytes
/// Default Mach-O code-signing page size in bytes (4 KiB).
pub const MACHO_PAGE_SIZE: usize = 1 << MACHO_PAGE_SIZE_SHIFT;

// ── SuperBlob & Wrapper Encoders / Parsers ────────────────────────────────────

/// Wraps `(slot, sub_blob_bytes)` entries into a big-endian `CS_SuperBlob` (`0xfade0cc0`),
/// sorted by ascending slot number.
///
/// The `CSSLOT_SIGNATURESLOT` sub-blob must carry exact length `8 + cms_der.len()` with
/// no interior zero padding; any Page-0 pre-allocation headroom is placed *after* this blob.
pub fn encode_superblob(mut entries: Vec<(u32, Vec<u8>)>) -> Result<Vec<u8>> {
    entries.sort_by_key(|(slot, _)| *slot);
    let header_len = 12 + entries.len() * 8;
    let total_len = header_len + entries.iter().map(|(_, b)| b.len()).sum::<usize>();
    let total_len_u32 =
        u32::try_from(total_len).context("CS_SuperBlob exceeds u32 maximum length")?;
    let count_u32 = u32::try_from(entries.len()).context("CS_SuperBlob entry count exceeds u32")?;

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&CSMAGIC_EMBEDDED_SIGNATURE.to_be_bytes());
    out.extend_from_slice(&total_len_u32.to_be_bytes());
    out.extend_from_slice(&count_u32.to_be_bytes());

    let mut cursor = header_len as u32;
    for (slot, blob) in &entries {
        out.extend_from_slice(&slot.to_be_bytes());
        out.extend_from_slice(&cursor.to_be_bytes());
        cursor = cursor
            .checked_add(
                u32::try_from(blob.len()).context("CS_SuperBlob sub-blob exceeds u32 length")?,
            )
            .context("CS_SuperBlob offset overflow")?;
    }
    for (_, blob) in entries {
        out.extend_from_slice(&blob);
    }
    Ok(out)
}

/// Parses a `CS_SuperBlob` (`0xfade0cc0`) into `(slot, sub_blob_bytes)` pairs.
pub fn parse_superblob(bytes: &[u8]) -> Result<Vec<(u32, Vec<u8>)>> {
    parse_superblob_inner(bytes, false)
}

/// Parses a `CS_SuperBlob` (`0xfade0cc0`) and rejects any trailing bytes after `total_len`.
pub fn parse_superblob_exact(bytes: &[u8]) -> Result<Vec<(u32, Vec<u8>)>> {
    parse_superblob_inner(bytes, true)
}

fn parse_superblob_inner(bytes: &[u8], require_exact_len: bool) -> Result<Vec<(u32, Vec<u8>)>> {
    anyhow::ensure!(bytes.len() >= 12, "CS_SuperBlob is shorter than 12 bytes");
    let magic = u32::from_be_bytes(bytes[0..4].try_into().unwrap());
    anyhow::ensure!(
        magic == CSMAGIC_EMBEDDED_SIGNATURE,
        "Expected CS_SuperBlob magic 0x{CSMAGIC_EMBEDDED_SIGNATURE:08x}, found 0x{magic:08x}"
    );
    let total_len = u32::from_be_bytes(bytes[4..8].try_into().unwrap()) as usize;
    anyhow::ensure!(
        total_len >= 12 && total_len <= bytes.len(),
        "CS_SuperBlob length {total_len} out of bounds (buffer len {})",
        bytes.len()
    );
    if require_exact_len {
        anyhow::ensure!(
            total_len == bytes.len(),
            "CS_SuperBlob length {total_len} does not match container size {} (trailing unauthenticated bytes)",
            bytes.len()
        );
    }
    let count = u32::from_be_bytes(bytes[8..12].try_into().unwrap()) as usize;
    let index_end = 12usize
        .checked_add(
            count
                .checked_mul(8)
                .context("CS_SuperBlob count overflow")?,
        )
        .context("CS_SuperBlob index overflow")?;
    anyhow::ensure!(
        index_end <= total_len,
        "CS_SuperBlob index ({index_end} bytes) exceeds total length {total_len}"
    );

    let mut raw_entries = Vec::with_capacity(count);
    let mut spans = Vec::with_capacity(count);
    let mut seen_slots = std::collections::HashSet::with_capacity(count);
    for i in 0..count {
        let pos = 12 + i * 8;
        let slot = u32::from_be_bytes(bytes[pos..pos + 4].try_into().unwrap());
        anyhow::ensure!(
            seen_slots.insert(slot),
            "CS_SuperBlob contains duplicate slot 0x{slot:08x}"
        );
        let off = u32::from_be_bytes(bytes[pos + 4..pos + 8].try_into().unwrap()) as usize;
        anyhow::ensure!(
            off >= index_end,
            "CS_SuperBlob entry {i} offset {off} overlaps index table (end {index_end})"
        );
        let hdr_end = off
            .checked_add(8)
            .context("CS_SuperBlob entry header offset overflow")?;
        anyhow::ensure!(
            hdr_end <= total_len,
            "CS_SuperBlob entry {i} header at offset {off} out of bounds"
        );
        let blob_len = u32::from_be_bytes(bytes[off + 4..off + 8].try_into().unwrap()) as usize;
        let blob_end = off
            .checked_add(blob_len)
            .context("CS_SuperBlob entry length overflow")?;
        anyhow::ensure!(
            blob_len >= 8 && blob_end <= total_len,
            "CS_SuperBlob entry {i} length {blob_len} at offset {off} out of bounds"
        );
        spans.push((off, blob_end));
        raw_entries.push((slot, off, blob_end));
    }

    spans.sort_unstable_by_key(|&(start, _)| start);
    for pair in spans.windows(2) {
        anyhow::ensure!(
            pair[0].1 <= pair[1].0,
            "CS_SuperBlob contains overlapping sub-blob ranges ({}..{} overlaps {}..{})",
            pair[0].0,
            pair[0].1,
            pair[1].0,
            pair[1].1
        );
    }

    let entries = raw_entries
        .into_iter()
        .map(|(slot, off, blob_end)| (slot, bytes[off..blob_end].to_vec()))
        .collect();
    Ok(entries)
}

/// Encodes a `CS_BlobWrapper` (`0xfade0b01`) with exact payload length (`8 + payload.len()`).
pub fn encode_blob_wrapper(payload: &[u8]) -> Result<Vec<u8>> {
    let len = u32::try_from(8 + payload.len()).context("CS_BlobWrapper exceeds u32 length")?;
    let mut out = Vec::with_capacity(len as usize);
    out.extend_from_slice(&CSMAGIC_BLOBWRAPPER.to_be_bytes());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Encodes an XML Entitlements blob (`0xfade7171`).
pub fn encode_xml_entitlements_blob(xml_bytes: &[u8]) -> Result<Vec<u8>> {
    let len = u32::try_from(8 + xml_bytes.len()).context("XML entitlements exceed u32 length")?;
    let mut out = Vec::with_capacity(len as usize);
    out.extend_from_slice(&CSMAGIC_ENTITLEMENTS.to_be_bytes());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(xml_bytes);
    Ok(out)
}

// ── CoreEntitlements ASN.1 DER Encoder (0xfade7172) ───────────────────────────

/// Typed value inside Apple's CoreEntitlements ASN.1 DER dictionary (`0xfade7172`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DerEntitlementValue {
    /// Boolean entitlement value.
    Bool(bool),
    /// Signed 64-bit integer entitlement value.
    Integer(i64),
    /// UTF-8 string entitlement value.
    String(String),
    /// Raw byte-string entitlement value.
    Data(Vec<u8>),
    /// Ordered array of entitlement values.
    Array(Vec<DerEntitlementValue>),
    /// Key-value dictionary of entitlement entries.
    Dict(Vec<(String, DerEntitlementValue)>),
}

impl DerEntitlementValue {
    /// Converts a `plist::Value` into a typed CoreEntitlements DER value.
    pub fn from_plist(val: &plist::Value) -> Result<Self> {
        match val {
            plist::Value::Boolean(b) => Ok(Self::Bool(*b)),
            plist::Value::Integer(i) => {
                let n = i
                    .as_signed()
                    .context("CoreEntitlements DER integer exceeds i64 range")?;
                Ok(Self::Integer(n))
            }
            plist::Value::String(s) => Ok(Self::String(s.clone())),
            plist::Value::Data(d) => Ok(Self::Data(d.clone())),
            plist::Value::Array(arr) => {
                let mut items = Vec::with_capacity(arr.len());
                for item in arr {
                    items.push(Self::from_plist(item)?);
                }
                Ok(Self::Array(items))
            }
            plist::Value::Dictionary(dict) => {
                let mut pairs = Vec::with_capacity(dict.len());
                for (k, v) in dict {
                    pairs.push((k.clone(), Self::from_plist(v)?));
                }
                Ok(Self::Dict(pairs))
            }
            other => {
                bail!("Unsupported plist value type in CoreEntitlements DER encoding: {other:?}")
            }
        }
    }

    /// Encodes this value into canonical X.690 ASN.1 DER bytes.
    pub fn to_der(&self) -> Vec<u8> {
        match self {
            Self::Bool(b) => {
                // X.690 DER BOOLEAN: TRUE MUST be 0xFF (never 0x01), FALSE is 0x00.
                vec![0x01, 0x01, if *b { 0xFF } else { 0x00 }]
            }
            Self::Integer(n) => encode_signed_i64_der(*n),
            Self::String(s) => encode_der_tlv(0x0C, s.as_bytes()),
            Self::Data(d) => encode_der_tlv(0x04, d),
            Self::Array(items) => {
                let mut body = Vec::new();
                for item in items {
                    body.extend_from_slice(&item.to_der());
                }
                encode_der_tlv(0x30, &body)
            }
            Self::Dict(entries) => encode_der_dict_body(entries),
        }
    }
}

fn encode_signed_i64_der(val: i64) -> Vec<u8> {
    let bytes = val.to_be_bytes();
    let mut start = 0usize;
    while start < 7 {
        let curr = bytes[start];
        let next = bytes[start + 1];
        if (curr == 0x00 && (next & 0x80) == 0) || (curr == 0xFF && (next & 0x80) != 0) {
            start += 1;
        } else {
            break;
        }
    }
    encode_der_tlv(0x02, &bytes[start..])
}

/// Encodes a `[CONTEXT 16]` (`0xB0`) CoreEntitlements dictionary sorted strictly by
/// raw UTF-8 key bytes (never by DER TLV length prefix!).
fn encode_der_dict_body(entries: &[(String, DerEntitlementValue)]) -> Vec<u8> {
    let mut sorted: Vec<(&str, &DerEntitlementValue)> =
        entries.iter().map(|(k, v)| (k.as_str(), v)).collect();
    sorted.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));

    let mut dict_body = Vec::new();
    for (k, v) in sorted {
        let mut pair = encode_der_tlv(0x0C, k.as_bytes());
        pair.extend_from_slice(&v.to_der());
        dict_body.extend_from_slice(&encode_der_tlv(0x30, &pair));
    }
    encode_der_tlv(0xB0, &dict_body)
}

/// Encodes a CoreEntitlements DER blob (`0xfade7172`), sorting keys strictly by raw UTF-8
/// bytes and encoding `BOOLEAN true` as `0xFF` per XNU `CoreEntitlements`.
pub fn encode_der_entitlements_blob(entries: &[(String, DerEntitlementValue)]) -> Result<Vec<u8>> {
    let mut outer_body = vec![0x02, 0x01, 0x01]; // INTEGER 1 (CoreEntitlements version)
    outer_body.extend_from_slice(&encode_der_dict_body(entries));
    let der = encode_der_tlv(0x70, &outer_body); // [APPLICATION 16] CONSTRUCTED

    let total_len =
        u32::try_from(8 + der.len()).context("CoreEntitlements DER blob exceeds u32 length")?;
    let mut blob = Vec::with_capacity(total_len as usize);
    blob.extend_from_slice(&CSMAGIC_DER_ENTITLEMENTS.to_be_bytes());
    blob.extend_from_slice(&total_len.to_be_bytes());
    blob.extend_from_slice(&der);
    Ok(blob)
}

/// Converts a `plist::Value` dictionary into a CoreEntitlements DER blob (`0xfade7172`).
pub fn encode_plist_der_entitlements_blob(entitlements: &plist::Value) -> Result<Vec<u8>> {
    let dict = entitlements
        .as_dictionary()
        .context("Entitlements root plist value must be a dictionary")?;
    let mut entries = Vec::with_capacity(dict.len());
    for (k, v) in dict {
        entries.push((k.clone(), DerEntitlementValue::from_plist(v)?));
    }
    encode_der_entitlements_blob(&entries)
}

/// Computes entitlement-derived `CS_EXECSEG_*` flags per XNU `kern/cs_blobs.h`.
pub fn entitlement_exec_seg_flags(entitlements: &plist::Value) -> u64 {
    let Some(dict) = entitlements.as_dictionary() else {
        return 0;
    };
    let is_true = |key: &str| dict.get(key).and_then(|v| v.as_boolean()).unwrap_or(false);

    let mut flags = 0u64;
    if is_true("get-task-allow")
        || is_true("com.apple.security.get-task-allow")
        || is_true("run-unsigned-code")
    {
        flags |= CS_EXECSEG_ALLOW_UNSIGNED;
    }
    if is_true("com.apple.private.cs.debugger") {
        flags |= CS_EXECSEG_DEBUGGER;
    }
    if is_true("dynamic-codesigning") {
        flags |= CS_EXECSEG_JIT;
    }
    if is_true("com.apple.private.skip-library-validation") {
        flags |= CS_EXECSEG_SKIP_LV;
    }
    flags
}

// ── CS_CodeDirectory Builder & Parser ─────────────────────────────────────────

/// Special slot digests (negative indices `-1` through `-7`).
#[non_exhaustive]
#[derive(Clone, Debug, Default)]
pub struct SpecialSlotDigests {
    /// `-1` (`CSSLOT_INFOSLOT`): `SHA-256(Info.plist raw bytes)`.
    pub info_plist: Option<[u8; 32]>,
    /// `-2` (`CSSLOT_REQUIREMENTS`): `SHA-256(CS_RequirementsSet blob bytes)`.
    pub requirements: Option<[u8; 32]>,
    /// `-3` (`CSSLOT_RESOURCEDIR`): `SHA-256(_CodeSignature/CodeResources raw bytes)`.
    pub code_resources: Option<[u8; 32]>,
    /// `-5` (`CSSLOT_ENTITLEMENTS`): `SHA-256(0xfade7171 blob incl. 8B header)`.
    pub entitlements: Option<[u8; 32]>,
    /// `-6` (`CSSLOT_REPSPECIFIC`): `SHA-256(DMG koly copy with sig_size = 0)`.
    pub rep_specific: Option<[u8; 32]>,
    /// `-7` (`CSSLOT_DER_ENTITLEMENTS`): `SHA-256(0xfade7172 blob incl. 8B header)`.
    pub der_entitlements: Option<[u8; 32]>,
}

impl SpecialSlotDigests {
    /// Creates an empty `SpecialSlotDigests` with all slots unset.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets special slot `-1` (`Info.plist`).
    pub fn with_info_plist(mut self, digest: Option<[u8; 32]>) -> Self {
        self.info_plist = digest;
        self
    }

    /// Sets special slot `-2` (`CS_RequirementsSet`).
    pub fn with_requirements(mut self, digest: Option<[u8; 32]>) -> Self {
        self.requirements = digest;
        self
    }

    /// Sets special slot `-3` (`_CodeSignature/CodeResources`).
    pub fn with_code_resources(mut self, digest: Option<[u8; 32]>) -> Self {
        self.code_resources = digest;
        self
    }

    /// Sets special slot `-5` (XML entitlements).
    pub fn with_entitlements(mut self, digest: Option<[u8; 32]>) -> Self {
        self.entitlements = digest;
        self
    }

    /// Sets special slot `-6` (representation-specific DMG `koly` digest).
    pub fn with_rep_specific(mut self, digest: Option<[u8; 32]>) -> Self {
        self.rep_specific = digest;
        self
    }

    /// Sets special slot `-7` (DER entitlements).
    pub fn with_der_entitlements(mut self, digest: Option<[u8; 32]>) -> Self {
        self.der_entitlements = digest;
        self
    }

    /// Highest occupied negative slot index (`0..=7`).
    pub fn n_special_slots(&self) -> u32 {
        if self.der_entitlements.is_some() {
            7
        } else if self.rep_specific.is_some() {
            6
        } else if self.entitlements.is_some() {
            5
        } else if self.code_resources.is_some() {
            3
        } else if self.requirements.is_some() {
            2
        } else if self.info_plist.is_some() {
            1
        } else {
            0
        }
    }

    fn slot_hash(&self, neg_index: u32) -> [u8; 32] {
        match neg_index {
            1 => self.info_plist.unwrap_or([0u8; 32]),
            2 => self.requirements.unwrap_or([0u8; 32]),
            3 => self.code_resources.unwrap_or([0u8; 32]),
            5 => self.entitlements.unwrap_or([0u8; 32]),
            6 => self.rep_specific.unwrap_or([0u8; 32]),
            7 => self.der_entitlements.unwrap_or([0u8; 32]),
            _ => [0u8; 32],
        }
    }
}

/// Parameters for encoding a SHA-256 `CS_CodeDirectory` blob (`0xfade0c02`).
#[non_exhaustive]
#[derive(Clone, Debug)]
pub struct CodeDirectoryParams<'a> {
    /// `CS_CodeDirectory` format version (e.g. `0x20400` or `0x20500`).
    pub version: u32,
    /// `CS_CodeDirectory` bitflags (e.g. `CS_ADHOC`, `CS_RUNTIME`).
    pub flags: u32,
    /// Reverse-DNS bundle or binary identifier string.
    pub identifier: &'a str,
    /// Optional Apple Team ID (`subject.OU`).
    pub team_id: Option<&'a str>,
    /// Number of bytes covered by the code page hashes.
    pub code_limit: u64,
    /// `12` for 4 KiB paged Mach-O hashing, `0` for unpaged single-digest DMG hashing.
    pub page_size_shift: u8,
    /// File offset of the executable `__TEXT` segment.
    pub exec_seg_base: u64,
    /// Byte size of the executable `__TEXT` segment.
    pub exec_seg_limit: u64,
    /// Executable segment bitflags (`CS_EXECSEG_*`).
    pub exec_seg_flags: u64,
    /// Encoded macOS SDK version for `v0x20500` (`CS_RUNTIME`).
    pub runtime_version: u32,
    /// Digests for special slots `-1` through `-7`.
    pub special_slots: SpecialSlotDigests,
}

impl<'a> CodeDirectoryParams<'a> {
    /// Creates `CodeDirectoryParams` with required header fields and zeroed optional fields.
    pub fn new(version: u32, flags: u32, identifier: &'a str, code_limit: u64) -> Self {
        Self {
            version,
            flags,
            identifier,
            team_id: None,
            code_limit,
            page_size_shift: MACHO_PAGE_SIZE_SHIFT,
            exec_seg_base: 0,
            exec_seg_limit: 0,
            exec_seg_flags: 0,
            runtime_version: 0,
            special_slots: SpecialSlotDigests::default(),
        }
    }

    /// Sets the optional Team ID string.
    pub fn with_team_id(mut self, team_id: Option<&'a str>) -> Self {
        self.team_id = team_id;
        self
    }

    /// Sets the page size shift (`0` for unpaged DMG hashing, `12` for 4 KiB pages).
    pub fn with_page_size_shift(mut self, page_size_shift: u8) -> Self {
        self.page_size_shift = page_size_shift;
        self
    }

    /// Sets the `__TEXT` executable segment bounds and flags.
    pub fn with_exec_seg(mut self, base: u64, limit: u64, flags: u64) -> Self {
        self.exec_seg_base = base;
        self.exec_seg_limit = limit;
        self.exec_seg_flags = flags;
        self
    }

    /// Sets the encoded SDK runtime version (`v0x20500` / `CS_RUNTIME`).
    pub fn with_runtime_version(mut self, runtime_version: u32) -> Self {
        self.runtime_version = runtime_version;
        self
    }

    /// Sets the special slot digests (`-1` through `-7`).
    pub fn with_special_slots(mut self, special_slots: SpecialSlotDigests) -> Self {
        self.special_slots = special_slots;
        self
    }

    /// Returns the fixed header size in bytes for `self.version`.
    pub fn header_size(&self) -> usize {
        if self.version >= CS_SUPPORTS_LINKAGE {
            108
        } else if self.version >= CS_SUPPORTS_RUNTIME {
            96
        } else if self.version >= CS_SUPPORTS_EXECSEG {
            88
        } else if self.version >= CS_SUPPORTS_CODELIMIT64 {
            64
        } else if self.version >= CS_SUPPORTS_TEAMID {
            52
        } else if self.version >= CS_SUPPORTS_SCATTER {
            48
        } else {
            44
        }
    }

    /// Computes the exact serialized byte length of the `CS_CodeDirectory` blob
    /// without needing the code page hashes yet (used for Page-0 pre-allocation!).
    pub fn serialized_size(&self, n_code_slots: u32) -> usize {
        let header = self.header_size();
        let ident_len = self.identifier.len() + 1;
        let team_len = if self.version >= CS_SUPPORTS_TEAMID {
            self.team_id
                .filter(|t| !t.is_empty())
                .map_or(0, |t| t.len() + 1)
        } else {
            0
        };
        let n_special = self.special_slots.n_special_slots() as usize;
        header + ident_len + team_len + (n_special + n_code_slots as usize) * 32
    }
}

/// Computes SHA-256 code page hashes over `code_bytes` using the given `page_size_shift`
/// (`0` = unpaged single digest, `12` = 4 KiB pages, `14` = 16 KiB pages, etc.).
pub fn hash_code_pages_sha256_with_shift(
    code_bytes: &[u8],
    page_size_shift: u8,
) -> Result<Vec<[u8; 32]>> {
    if code_bytes.is_empty() {
        return Ok(Vec::new());
    }
    if page_size_shift == 0 {
        let d = Sha256::digest(code_bytes);
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&d);
        return Ok(vec![arr]);
    }
    anyhow::ensure!(
        (10..=24).contains(&page_size_shift),
        "Unsupported CodeDirectory pageSize shift {page_size_shift} (must be 0 or 10..=24)"
    );
    let page_size = 1usize << page_size_shift;
    Ok(code_bytes
        .par_chunks(page_size)
        .map(|chunk| {
            let d = Sha256::digest(chunk);
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&d);
            arr
        })
        .collect())
}

/// Computes 4 KiB (`MACHO_PAGE_SIZE`) SHA-256 code page hashes over `code_bytes` in parallel via Rayon.
pub fn hash_code_pages_sha256(code_bytes: &[u8]) -> Vec<[u8; 32]> {
    hash_code_pages_sha256_with_shift(code_bytes, MACHO_PAGE_SIZE_SHIFT)
        .expect("MACHO_PAGE_SIZE_SHIFT (12) is always valid")
}

/// Serializes a SHA-256 `CS_CodeDirectory` blob (`0xfade0c02`) from pre-computed `code_slots`.
pub fn encode_code_directory(
    params: &CodeDirectoryParams<'_>,
    code_slots: &[[u8; 32]],
) -> Result<Vec<u8>> {
    let header_len = params.header_size();
    let n_special = params.special_slots.n_special_slots();
    let n_code =
        u32::try_from(code_slots.len()).context("CodeDirectory code slot count exceeds u32")?;

    let ident_offset = header_len as u32;
    let ident_bytes = params.identifier.as_bytes();
    let mut cursor = header_len + ident_bytes.len() + 1;

    let team_offset = if let Some(team) = params.team_id {
        if !team.is_empty() && params.version >= CS_SUPPORTS_TEAMID {
            let off = cursor as u32;
            cursor += team.len() + 1;
            off
        } else {
            0
        }
    } else {
        0
    };

    // Special slot -k is stored at hashOffset - k*32, so slot 0 starts at cursor + n_special*32.
    let hash_offset = u32::try_from(cursor + (n_special as usize) * 32)
        .context("CodeDirectory hashOffset exceeds u32")?;
    let total_len = cursor + (n_special as usize + code_slots.len()) * 32;
    let total_len_u32 =
        u32::try_from(total_len).context("CodeDirectory total length exceeds u32")?;

    // Per XNU cs_blobs.h / Apple codedirectory.h: if code_limit > u32::MAX, codeLimit MUST be 0
    // (never u32::MAX) and codeLimit64 carries the 64-bit limit (version >= 0x20300).
    let (code_limit_32, code_limit_64) = if params.code_limit > u64::from(u32::MAX) {
        anyhow::ensure!(
            params.version >= CS_SUPPORTS_CODELIMIT64,
            "CodeDirectory codeLimit {} > u32::MAX requires version >= 0x20300",
            params.code_limit
        );
        (0u32, params.code_limit)
    } else {
        (params.code_limit as u32, 0u64)
    };

    let mut out = vec![0u8; total_len];
    out[0..4].copy_from_slice(&CSMAGIC_CODEDIRECTORY.to_be_bytes());
    out[4..8].copy_from_slice(&total_len_u32.to_be_bytes());
    out[8..12].copy_from_slice(&params.version.to_be_bytes());
    out[12..16].copy_from_slice(&params.flags.to_be_bytes());
    out[16..20].copy_from_slice(&hash_offset.to_be_bytes());
    out[20..24].copy_from_slice(&ident_offset.to_be_bytes());
    out[24..28].copy_from_slice(&n_special.to_be_bytes());
    out[28..32].copy_from_slice(&n_code.to_be_bytes());
    out[32..36].copy_from_slice(&code_limit_32.to_be_bytes());
    out[36] = 32; // hashSize = 32 (SHA-256)
    out[37] = CS_HASHTYPE_SHA256;
    out[38] = 0; // platform
    out[39] = params.page_size_shift;
    // 40..44 spare2 = 0

    if params.version >= CS_SUPPORTS_TEAMID {
        // 44..48 scatterOffset = 0
        out[48..52].copy_from_slice(&team_offset.to_be_bytes());
    }
    if params.version >= CS_SUPPORTS_CODELIMIT64 {
        // 52..56 spare3 = 0
        out[56..64].copy_from_slice(&code_limit_64.to_be_bytes());
    }
    if params.version >= CS_SUPPORTS_EXECSEG {
        out[64..72].copy_from_slice(&params.exec_seg_base.to_be_bytes());
        out[72..80].copy_from_slice(&params.exec_seg_limit.to_be_bytes());
        out[80..88].copy_from_slice(&params.exec_seg_flags.to_be_bytes());
    }
    if params.version >= CS_SUPPORTS_RUNTIME {
        out[88..92].copy_from_slice(&params.runtime_version.to_be_bytes());
        // 92..96 preEncryptOffset = 0
    }

    // Write identifier NUL-terminated string
    let id_start = ident_offset as usize;
    out[id_start..id_start + ident_bytes.len()].copy_from_slice(ident_bytes);
    out[id_start + ident_bytes.len()] = 0;

    // Write team_id NUL-terminated string if present
    if team_offset != 0 {
        if let Some(team) = params.team_id {
            let t_start = team_offset as usize;
            out[t_start..t_start + team.len()].copy_from_slice(team.as_bytes());
            out[t_start + team.len()] = 0;
        }
    }

    // Write special slots backwards from hashOffset: slot -k goes at hashOffset - k*32
    let hash_base = hash_offset as usize;
    for k in 1..=n_special {
        let pos = hash_base - (k as usize) * 32;
        out[pos..pos + 32].copy_from_slice(&params.special_slots.slot_hash(k));
    }

    // Write code page slots starting at hashOffset
    for (i, slot) in code_slots.iter().enumerate() {
        let pos = hash_base + i * 32;
        out[pos..pos + 32].copy_from_slice(slot);
    }

    Ok(out)
}

/// Parsed view of a `CS_CodeDirectory` (`v0x20001` through `v0x20600`).
#[non_exhaustive]
#[derive(Clone, Debug)]
pub struct ParsedCodeDirectory {
    /// `CS_CodeDirectory` format version.
    pub version: u32,
    /// `CS_CodeDirectory` bitflags.
    pub flags: u32,
    /// Embedded signing identifier string.
    pub identifier: String,
    /// Optional embedded Apple Team ID string.
    pub team_id: Option<String>,
    /// Count of occupied negative special slots.
    pub n_special_slots: u32,
    /// Count of code page hash slots.
    pub n_code_slots: u32,
    /// Effective 64-bit code limit covered by page hashes.
    pub code_limit: u64,
    /// Byte width of each digest slot.
    pub hash_size: u8,
    /// Hash algorithm identifier (`CS_HASHTYPE_*`).
    pub hash_type: u8,
    /// Log2 page size shift (`0` when unpaged).
    pub page_size_shift: u8,
    /// File offset of the executable segment (`v0x20400+`).
    pub exec_seg_base: u64,
    /// Byte size of the executable segment (`v0x20400+`).
    pub exec_seg_limit: u64,
    /// Executable segment bitflags (`v0x20400+`).
    pub exec_seg_flags: u64,
    /// Encoded SDK runtime version (`v0x20500+`).
    pub runtime_version: u32,
    /// Byte offset where code slot 0 starts inside `raw_bytes`.
    pub hash_offset: usize,
    /// Complete raw serialized `CS_CodeDirectory` bytes.
    pub raw_bytes: Vec<u8>,
}

impl ParsedCodeDirectory {
    /// Returns the full 32-byte SHA-256 CDHash over `raw_bytes`.
    pub fn cdhash_sha256(&self) -> [u8; 32] {
        let d = Sha256::digest(&self.raw_bytes);
        let mut out = [0u8; 32];
        out.copy_from_slice(&d);
        out
    }

    /// Returns the truncated 20-byte SHA-256 CDHash used by Apple APIs and requirements.
    pub fn cdhash_20(&self) -> [u8; 20] {
        let full = self.cdhash_sha256();
        let mut out = [0u8; 20];
        out.copy_from_slice(&full[..20]);
        out
    }

    /// Returns the hash slice for special slot `-(idx + 1)` (`idx = 0` is slot `-1`).
    pub fn special_slot_hash(&self, idx: usize) -> Option<&[u8]> {
        if idx >= self.n_special_slots as usize {
            return None;
        }
        let hs = self.hash_size as usize;
        let pos = self.hash_offset.checked_sub((idx + 1).checked_mul(hs)?)?;
        self.raw_bytes.get(pos..pos + hs)
    }

    /// Returns the hash slice for code page slot `idx`.
    pub fn code_slot_hash(&self, idx: usize) -> Option<&[u8]> {
        if idx >= self.n_code_slots as usize {
            return None;
        }
        let hs = self.hash_size as usize;
        let pos = self.hash_offset.checked_add(idx.checked_mul(hs)?)?;
        self.raw_bytes.get(pos..pos + hs)
    }

    /// Iterates over all code page hash slices without allocating.
    pub fn code_slot_hashes(&self) -> impl ExactSizeIterator<Item = &[u8]> + '_ {
        (0..self.n_code_slots as usize).map(move |i| {
            let hs = self.hash_size as usize;
            let pos = self.hash_offset + i * hs;
            &self.raw_bytes[pos..pos + hs]
        })
    }

    /// Returns the hash slice for negative special slot `neg_index` (`1` = slot `-1`, `0` returns `None`).
    pub fn special_slot(&self, neg_index: u32) -> Option<&[u8]> {
        if neg_index == 0 {
            return None;
        }
        self.special_slot_hash((neg_index - 1) as usize)
    }
}

fn min_code_directory_header_len(version: u32) -> usize {
    match version {
        0..=0x20001 => 44,
        0x20002..=0x20100 => 48,
        0x20101..=0x20200 => 52,
        0x20201..=0x20300 => 64,
        0x20301..=0x20400 => 88,
        0x20401..=0x20500 => 96,
        _ => 108, // v0x20600 and future versions capped at known v0x20600 header size
    }
}

/// Parses a `CS_CodeDirectory` blob (`v0x20001` .. `v0x20600+`), indexing `identOffset`,
/// `teamOffset`, and `hashOffset` dynamically so `v0x20600` (108-byte macOS 15 Sequoia)
/// headers are handled cleanly.
pub fn parse_code_directory(blob: &[u8]) -> Result<ParsedCodeDirectory> {
    anyhow::ensure!(
        blob.len() >= 44,
        "CS_CodeDirectory is shorter than 44 bytes"
    );
    let magic = u32::from_be_bytes(blob[0..4].try_into().unwrap());
    anyhow::ensure!(
        magic == CSMAGIC_CODEDIRECTORY,
        "Expected CS_CodeDirectory magic 0x{CSMAGIC_CODEDIRECTORY:08x}, found 0x{magic:08x}"
    );
    let length = u32::from_be_bytes(blob[4..8].try_into().unwrap()) as usize;
    anyhow::ensure!(
        length >= 44 && length <= blob.len(),
        "CS_CodeDirectory length {length} out of bounds (buffer {})",
        blob.len()
    );
    let data = &blob[..length];
    let version = u32::from_be_bytes(data[8..12].try_into().unwrap());
    let flags = u32::from_be_bytes(data[12..16].try_into().unwrap());
    let hash_offset = u32::from_be_bytes(data[16..20].try_into().unwrap()) as usize;
    let ident_offset = u32::from_be_bytes(data[20..24].try_into().unwrap()) as usize;
    let n_special_slots = u32::from_be_bytes(data[24..28].try_into().unwrap());
    let n_code_slots = u32::from_be_bytes(data[28..32].try_into().unwrap());
    let code_limit_32 = u32::from_be_bytes(data[32..36].try_into().unwrap());
    let hash_size = data[36];
    let hash_type = data[37];
    let page_size_shift = data[39];

    anyhow::ensure!(
        matches!(
            (hash_type, hash_size),
            (CS_HASHTYPE_SHA1, 20)
                | (CS_HASHTYPE_SHA256, 32)
                | (CS_HASHTYPE_SHA256_TRUNCATED, 20)
                | (CS_HASHTYPE_SHA384, 48)
        ),
        "Unsupported or mismatched CS_CodeDirectory (hashType={hash_type}, hashSize={hash_size})"
    );

    let min_hdr = min_code_directory_header_len(version);
    anyhow::ensure!(
        data.len() >= min_hdr,
        "CS_CodeDirectory v{version:#x} truncated ({} < {min_hdr} bytes)",
        data.len()
    );
    anyhow::ensure!(
        ident_offset >= min_hdr,
        "CS_CodeDirectory identOffset {ident_offset} overlaps header (< {min_hdr})"
    );

    let team_offset = if version >= CS_SUPPORTS_TEAMID && data.len() >= 52 {
        u32::from_be_bytes(data[48..52].try_into().unwrap()) as usize
    } else {
        0
    };
    anyhow::ensure!(
        team_offset == 0 || team_offset >= min_hdr,
        "CS_CodeDirectory teamOffset {team_offset} overlaps header (< {min_hdr})"
    );

    let code_limit = if version >= CS_SUPPORTS_CODELIMIT64 && data.len() >= 64 {
        let cl64 = u64::from_be_bytes(data[56..64].try_into().unwrap());
        if cl64 != 0 {
            cl64
        } else {
            u64::from(code_limit_32)
        }
    } else {
        u64::from(code_limit_32)
    };

    let (exec_seg_base, exec_seg_limit, exec_seg_flags) =
        if version >= CS_SUPPORTS_EXECSEG && data.len() >= 88 {
            (
                u64::from_be_bytes(data[64..72].try_into().unwrap()),
                u64::from_be_bytes(data[72..80].try_into().unwrap()),
                u64::from_be_bytes(data[80..88].try_into().unwrap()),
            )
        } else {
            (0, 0, 0)
        };

    let runtime_version = if version >= CS_SUPPORTS_RUNTIME && data.len() >= 96 {
        u32::from_be_bytes(data[88..92].try_into().unwrap())
    } else {
        0
    };

    let identifier = read_c_string(data, ident_offset)
        .context("Failed reading CS_CodeDirectory identifier string")?;
    let team_id = if team_offset != 0 {
        Some(
            read_c_string(data, team_offset)
                .context("Failed reading CS_CodeDirectory team_id string")?,
        )
    } else {
        None
    };

    let hs = hash_size as usize;
    let special_bytes = (n_special_slots as usize)
        .checked_mul(hs)
        .context("CS_CodeDirectory special slots overflow")?;
    let special_start = hash_offset.checked_sub(special_bytes).with_context(|| {
        format!(
            "CS_CodeDirectory hashOffset {hash_offset} precedes special slots ({special_bytes} bytes)"
        )
    })?;
    anyhow::ensure!(
        special_start >= min_hdr,
        "CS_CodeDirectory special slots start at {special_start}, overlapping {min_hdr}-byte fixed header"
    );
    let code_end = hash_offset
        .checked_add(
            (n_code_slots as usize)
                .checked_mul(hs)
                .context("CS_CodeDirectory code slots overflow")?,
        )
        .context("CS_CodeDirectory code slots end overflow")?;
    anyhow::ensure!(
        code_end <= data.len(),
        "CS_CodeDirectory code slots end {code_end} exceeds length {}",
        data.len()
    );

    Ok(ParsedCodeDirectory {
        version,
        flags,
        identifier,
        team_id,
        n_special_slots,
        n_code_slots,
        code_limit,
        hash_size,
        hash_type,
        page_size_shift,
        exec_seg_base,
        exec_seg_limit,
        exec_seg_flags,
        runtime_version,
        hash_offset,
        raw_bytes: data.to_vec(),
    })
}

fn read_c_string(data: &[u8], offset: usize) -> Result<String> {
    anyhow::ensure!(
        offset < data.len(),
        "C-string offset {offset} out of bounds (len {})",
        data.len()
    );
    let nul_pos = data[offset..]
        .iter()
        .position(|&b| b == 0)
        .context("Missing NUL terminator in CS_CodeDirectory string")?;
    let s = std::str::from_utf8(&data[offset..offset + nul_pos])
        .context("Invalid UTF-8 in CS_CodeDirectory string")?;
    Ok(s.to_string())
}

/// Finds the primary SHA-256 `CS_CodeDirectory` in a parsed `CS_SuperBlob` entry list,
/// falling back to alternate code directory slots (`0x1000..=0x1005`).
pub fn find_sha256_codedirectory(entries: &[(u32, Vec<u8>)]) -> Option<&[u8]> {
    let is_sha256_cd = |blob: &[u8]| -> bool {
        blob.len() >= 40
            && u32::from_be_bytes(blob[0..4].try_into().unwrap()) == CSMAGIC_CODEDIRECTORY
            && blob[36] == 32
            && blob[37] == CS_HASHTYPE_SHA256
    };

    if let Some((_, blob)) = entries
        .iter()
        .find(|(slot, blob)| *slot == CSSLOT_CODEDIRECTORY && is_sha256_cd(blob))
    {
        return Some(blob.as_slice());
    }

    entries
        .iter()
        .find(|(slot, blob)| {
            (*slot >= CSSLOT_ALTERNATE_CODEDIRECTORIES_START
                && *slot <= CSSLOT_ALTERNATE_CODEDIRECTORIES_END)
                && is_sha256_cd(blob)
        })
        .map(|(_, blob)| blob.as_slice())
}

/// Validates the SHA-256-only `CS_CodeDirectory` deployment floor:
/// macOS >= 10.15 and iOS >= 11.0.
pub fn ensure_sha256_deployment_floor(
    min_macos_version: Option<&str>,
    min_ios_version: Option<&str>,
) -> Result<()> {
    if let Some(ver) = min_macos_version {
        let (major, minor) = parse_major_minor(ver).with_context(|| {
            format!("Invalid macOS deployment target version '{ver}': expected numeric MAJOR or MAJOR.MINOR")
        })?;
        anyhow::ensure!(
            (major, minor) >= (10, 15),
            "macOS deployment target {ver} is below the minimum supported 10.15 for SHA-256-only code signatures"
        );
    }
    if let Some(ver) = min_ios_version {
        let (major, minor) = parse_major_minor(ver).with_context(|| {
            format!("Invalid iOS deployment target version '{ver}': expected numeric MAJOR or MAJOR.MINOR")
        })?;
        anyhow::ensure!(
            (major, minor) >= (11, 0),
            "iOS deployment target {ver} is below the minimum supported 11.0 for SHA-256-only code signatures"
        );
    }
    Ok(())
}

fn parse_major_minor(ver: &str) -> Option<(u32, u32)> {
    let trimmed = ver.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut parts = trimmed.split('.');
    let major: u32 = parts.next()?.parse().ok()?;
    let minor: u32 = match parts.next() {
        Some(s) => s.parse().ok()?,
        None => 0,
    };
    if let Some(patch) = parts.next() {
        let _: u32 = patch.parse().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_core_entitlements_der_utf8_sorting_and_bool_ff() {
        let blob = encode_der_entitlements_blob(&[
            ("z.key".into(), DerEntitlementValue::Bool(true)),
            ("a.much.longer.key".into(), DerEntitlementValue::Bool(false)),
        ])
        .unwrap();
        assert_eq!(&blob[0..4], &CSMAGIC_DER_ENTITLEMENTS.to_be_bytes());
        let body = &blob[8..];
        assert_eq!(body[0], 0x70, "outer tag must be [APPLICATION 16]");
        let pos_a = body
            .windows(17)
            .position(|w| w == b"a.much.longer.key")
            .unwrap();
        let pos_z = body.windows(5).position(|w| w == b"z.key").unwrap();
        assert!(
            pos_a < pos_z,
            "keys must sort by raw UTF-8 bytes, not TLV length"
        );
        assert!(
            body.windows(3).any(|w| w == [0x01, 0x01, 0xFF]),
            "DER TRUE must be 0xFF"
        );
        assert!(
            body.windows(3).any(|w| w == [0x01, 0x01, 0x00]),
            "DER FALSE must be 0x00"
        );
    }

    #[test]
    fn test_superblob_exact_blobwrapper_len() {
        let cms_der = vec![0x30, 0x03, 0x02, 0x01, 0x01];
        let wrapper = encode_blob_wrapper(&cms_der).unwrap();
        assert_eq!(
            u32::from_be_bytes(wrapper[4..8].try_into().unwrap()) as usize,
            8 + cms_der.len()
        );
        let sb = encode_superblob(vec![(CSSLOT_SIGNATURESLOT, wrapper)]).unwrap();
        assert_eq!(
            u32::from_be_bytes(sb[4..8].try_into().unwrap()) as usize,
            sb.len()
        );
        let parsed = parse_superblob(&sb).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].0, CSSLOT_SIGNATURESLOT);
        assert_eq!(&parsed[0].1[8..], cms_der.as_slice());
    }

    #[test]
    fn test_code_directory_v0x20500_v0x20400_and_v0x20600_parse() {
        let code = vec![0xABu8; 5000];
        let slots = hash_code_pages_sha256(&code);
        assert_eq!(slots.len(), 2);

        let params = CodeDirectoryParams {
            version: CS_SUPPORTS_RUNTIME,
            flags: CS_RUNTIME,
            identifier: "com.example.demo",
            team_id: Some("ABCDE12345"),
            code_limit: code.len() as u64,
            page_size_shift: MACHO_PAGE_SIZE_SHIFT,
            exec_seg_base: 0,
            exec_seg_limit: 0x4000,
            exec_seg_flags: CS_EXECSEG_MAIN_BINARY,
            runtime_version: 0x000e_0000,
            special_slots: SpecialSlotDigests {
                info_plist: Some([0x11; 32]),
                requirements: Some([0x22; 32]),
                der_entitlements: Some([0x77; 32]),
                ..Default::default()
            },
        };
        let cd = encode_code_directory(&params, &slots).unwrap();
        assert_eq!(cd.len(), params.serialized_size(slots.len() as u32));

        let parsed = parse_code_directory(&cd).unwrap();
        assert_eq!(parsed.version, CS_SUPPORTS_RUNTIME);
        assert_eq!(parsed.identifier, "com.example.demo");
        assert_eq!(parsed.team_id.as_deref(), Some("ABCDE12345"));
        assert_eq!(parsed.n_special_slots, 7);
        assert_eq!(parsed.special_slot(1), Some([0x11; 32].as_slice()));
        assert_eq!(parsed.special_slot(2), Some([0x22; 32].as_slice()));
        assert_eq!(parsed.special_slot(4), Some([0x00; 32].as_slice()));
        assert_eq!(parsed.special_slot(7), Some([0x77; 32].as_slice()));
        assert_eq!(parsed.code_slot_hashes().len(), 2);
        assert_eq!(parsed.runtime_version, 0x000e_0000);

        // Synthesize a v0x20600 (108-byte macOS 15 Sequoia) CodeDirectory and verify dynamic parsing.
        let mut cd6 = vec![0u8; 108 + b"seq.app\0".len() + 32];
        let total = cd6.len() as u32;
        cd6[0..4].copy_from_slice(&CSMAGIC_CODEDIRECTORY.to_be_bytes());
        cd6[4..8].copy_from_slice(&total.to_be_bytes());
        cd6[8..12].copy_from_slice(&CS_SUPPORTS_LINKAGE.to_be_bytes());
        let ident_off = 108u32;
        let hash_off = (108 + b"seq.app\0".len()) as u32;
        cd6[16..20].copy_from_slice(&hash_off.to_be_bytes());
        cd6[20..24].copy_from_slice(&ident_off.to_be_bytes());
        cd6[28..32].copy_from_slice(&1u32.to_be_bytes());
        cd6[32..36].copy_from_slice(&4096u32.to_be_bytes());
        cd6[36] = 32;
        cd6[37] = CS_HASHTYPE_SHA256;
        cd6[39] = 12;
        cd6[108..108 + 8].copy_from_slice(b"seq.app\0");
        cd6[hash_off as usize..hash_off as usize + 32].fill(0x55);

        let parsed6 = parse_code_directory(&cd6).unwrap();
        assert_eq!(parsed6.version, CS_SUPPORTS_LINKAGE);
        assert_eq!(parsed6.identifier, "seq.app");
        assert_eq!(parsed6.code_slot_hash(0), Some([0x55; 32].as_slice()));
    }

    #[test]
    fn test_deployment_floor_guard() {
        assert!(ensure_sha256_deployment_floor(Some("11.0"), None).is_ok());
        assert!(ensure_sha256_deployment_floor(Some("10.15"), None).is_ok());
        assert!(ensure_sha256_deployment_floor(Some("10.14"), None).is_err());
        assert!(ensure_sha256_deployment_floor(None, Some("11.0")).is_ok());
        assert!(ensure_sha256_deployment_floor(None, Some("10.3")).is_err());
        assert!(ensure_sha256_deployment_floor(Some("10.foo"), None).is_err());
        assert!(ensure_sha256_deployment_floor(Some("abc"), None).is_err());
        assert!(ensure_sha256_deployment_floor(Some(""), None).is_err());
        assert!(ensure_sha256_deployment_floor(None, Some("11.bar")).is_err());
    }
}
