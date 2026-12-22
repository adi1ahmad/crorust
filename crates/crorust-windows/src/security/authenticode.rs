//! Windows MSIX Authenticode signature construction and verification.
//!
//! Verification in `v0.0.3` establishes **structural integrity and embedded-signer
//! self-consistency**: the CMS `SignedData` cryptographically verifies against the
//! certificate carried inside `AppxSignature.p7x`, and the declared `AXPC`/`AXCD`/`AXCT`/
//! `AXBM`/`AXCI` digests match the actual ZIP archive contents. It does **not** validate the
//! signer's X.509 chain against a trust store or compare the publisher DN against an expected
//! identity; that authenticity policy (`TrustPolicy`) is deferred to `v0.0.4`.

use crate::package::block_map::MsixDigestAlgorithm;
use anyhow::{bail, ensure, Context, Result};
use crorust_common::crypto::cms::{
    strip_der_tlv_header as cms_strip_der_tlv_header, verify_cms_signed_data, CmsContentMode,
    CmsSignedDataBuilder, RsaCmsSigOidMode, TsaTransportCallback,
};
use crorust_common::crypto::identity_keypair::IdentityKeypair;
use crorust_common::crypto::tsa::TimestampAttrOid;
use rasn::prelude::*;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use zip::ZipArchive;

pub const P7X_MAGIC_HEADER: u32 = 0x504b4358;
pub const SPC_INDIRECT_DATA_OID_ARCS: &[u32] = &[1, 3, 6, 1, 4, 1, 311, 2, 1, 4];
pub const SPC_INDIRECT_DATA_OID: &Oid = Oid::const_new(SPC_INDIRECT_DATA_OID_ARCS);
pub const SPC_SIPINFO_OID: &Oid = Oid::const_new(&[1, 3, 6, 1, 4, 1, 311, 2, 1, 30]);
pub const SPC_STATEMENT_TYPE_OID: &Oid = Oid::const_new(&[1, 3, 6, 1, 4, 1, 311, 2, 1, 11]);
pub const SPC_INDIVIDUAL_SP_KEY_PURPOSE_OID: &Oid =
    Oid::const_new(&[1, 3, 6, 1, 4, 1, 311, 2, 1, 21]);
const SHA256_OID: &Oid =
    Oid::JOINT_ISO_ITU_T_COUNTRY_US_ORGANIZATION_GOV_CSOR_NIST_ALGORITHMS_HASH_SHA256;
const SHA384_OID: &Oid =
    Oid::JOINT_ISO_ITU_T_COUNTRY_US_ORGANIZATION_GOV_CSOR_NIST_ALGORITHMS_HASH_SHA384;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AuthenticodeDigests {
    pub algorithm: MsixDigestAlgorithm,
    pub axci: Option<Vec<u8>>,
    pub axbm: Vec<u8>,
    pub axct: Vec<u8>,
    pub axcd: Vec<u8>,
    pub axpc: Vec<u8>,
}

impl AuthenticodeDigests {
    pub fn read_from_spc(r: &mut impl Read) -> Result<Self> {
        Self::read_from_spc_with_algorithm(r, MsixDigestAlgorithm::Sha256)
    }

    pub fn read_from_spc_with_algorithm(
        r: &mut impl Read,
        algorithm: MsixDigestAlgorithm,
    ) -> Result<Self> {
        let mut magic = [0u8; 4];
        r.read_exact(&mut magic)?;
        ensure!(&magic == b"APPX", "Invalid SpcIndirectData payload magic");

        let dlen = algorithm.digest_len();
        let mut axpc: Option<Vec<u8>> = None;
        let mut axcd: Option<Vec<u8>> = None;
        let mut axct: Option<Vec<u8>> = None;
        let mut axbm: Option<Vec<u8>> = None;
        let mut axci: Option<Vec<u8>> = None;

        let mut tag = [0u8; 4];
        for _ in 0..5 {
            let mut filled = 0;
            while filled < 4 {
                let n = r.read(&mut tag[filled..])?;
                if n == 0 {
                    break;
                }
                filled += n;
            }
            if filled == 0 {
                break;
            }
            ensure!(
                filled == 4,
                "Truncated APPX digest tag in SpcIndirectData ({filled} bytes)"
            );
            let mut buf = vec![0u8; dlen];
            match &tag {
                b"AXPC" => {
                    ensure!(axpc.is_none(), "Duplicate AXPC digest in SpcIndirectData");
                    r.read_exact(&mut buf)?;
                    axpc = Some(buf);
                }
                b"AXCD" => {
                    ensure!(axcd.is_none(), "Duplicate AXCD digest in SpcIndirectData");
                    r.read_exact(&mut buf)?;
                    axcd = Some(buf);
                }
                b"AXCT" => {
                    ensure!(axct.is_none(), "Duplicate AXCT digest in SpcIndirectData");
                    r.read_exact(&mut buf)?;
                    axct = Some(buf);
                }
                b"AXBM" => {
                    ensure!(axbm.is_none(), "Duplicate AXBM digest in SpcIndirectData");
                    r.read_exact(&mut buf)?;
                    axbm = Some(buf);
                }
                b"AXCI" => {
                    ensure!(axci.is_none(), "Duplicate AXCI digest in SpcIndirectData");
                    r.read_exact(&mut buf)?;
                    axci = Some(buf);
                }
                _ => bail!("Unknown APPX digest tag in SpcIndirectData: {:?}", tag),
            }
        }

        let mut trailing = [0u8; 1];
        ensure!(
            r.read(&mut trailing)? == 0,
            "Unexpected trailing bytes in SpcIndirectData payload"
        );

        Ok(Self {
            algorithm,
            axci,
            axbm: axbm.context("Missing mandatory AXBM digest in SpcIndirectData")?,
            axct: axct.context("Missing mandatory AXCT digest in SpcIndirectData")?,
            axcd: axcd.context("Missing mandatory AXCD digest in SpcIndirectData")?,
            axpc: axpc.context("Missing mandatory AXPC digest in SpcIndirectData")?,
        })
    }

    pub fn encode_spc_payload(&self) -> Result<Vec<u8>> {
        let expected_len = self.algorithm.digest_len();
        ensure!(
            self.axpc.len() == expected_len
                && self.axcd.len() == expected_len
                && self.axct.len() == expected_len
                && self.axbm.len() == expected_len
                && self
                    .axci
                    .as_ref()
                    .is_none_or(|d| d.len() == expected_len),
            "AuthenticodeDigests length mismatch for {:?} (expected {expected_len} bytes per digest)",
            self.algorithm
        );
        let count = if self.axci.is_some() { 5 } else { 4 };
        let mut out = Vec::with_capacity(4 + count * (4 + expected_len));
        out.extend_from_slice(b"APPX");
        out.extend_from_slice(b"AXPC");
        out.extend_from_slice(&self.axpc);
        out.extend_from_slice(b"AXCD");
        out.extend_from_slice(&self.axcd);
        out.extend_from_slice(b"AXCT");
        out.extend_from_slice(&self.axct);
        out.extend_from_slice(b"AXBM");
        out.extend_from_slice(&self.axbm);
        // AXCI is only present when AppxMetadata/CodeIntegrity.cat is bundled.
        if let Some(axci) = &self.axci {
            out.extend_from_slice(b"AXCI");
            out.extend_from_slice(axci);
        }
        Ok(out)
    }
}

#[derive(AsnType, Clone, Debug, Eq, Decode, Encode, PartialEq)]
struct MsixSubjectInterfacePackageContent {
    format_version: u32,
    sip_guid: OctetString,
    reserved_word_1: u32,
    reserved_word_2: u32,
    reserved_word_3: u32,
    reserved_word_4: u32,
    reserved_word_5: u32,
}

impl Default for MsixSubjectInterfacePackageContent {
    fn default() -> Self {
        Self {
            format_version: 0x0101_0000,
            sip_guid: OctetString::from(vec![
                0x4b, 0xdf, 0xc5, 0x0a, 0x07, 0xce, 0xe2, 0x4d, 0xb7, 0x6e, 0x23, 0xc8, 0x39, 0xa0,
                0x9f, 0xd1,
            ]),
            reserved_word_1: 0,
            reserved_word_2: 0,
            reserved_word_3: 0,
            reserved_word_4: 0,
            reserved_word_5: 0,
        }
    }
}

#[derive(AsnType, Clone, Debug, Eq, Decode, Encode, PartialEq)]
struct MsixSubjectInterfacePackage {
    oid: ObjectIdentifier,
    data: MsixSubjectInterfacePackageContent,
}

impl Default for MsixSubjectInterfacePackage {
    fn default() -> Self {
        Self {
            oid: SPC_SIPINFO_OID.into(),
            data: Default::default(),
        }
    }
}

#[derive(AsnType, Clone, Debug, Eq, Decode, Encode, PartialEq)]
struct MsixIndirectDataEnvelopeContent {
    oid: Vec<Open>,
    payload: OctetString,
}

impl MsixIndirectDataEnvelopeContent {
    fn new(algorithm: MsixDigestAlgorithm, raw_bytes: Vec<u8>) -> Self {
        let hash_oid = match algorithm {
            MsixDigestAlgorithm::Sha256 => SHA256_OID.into(),
            MsixDigestAlgorithm::Sha384 => SHA384_OID.into(),
        };
        Self {
            oid: vec![Open::ObjectIdentifier(hash_oid), Open::Null],
            payload: OctetString::from(raw_bytes),
        }
    }

    fn detect_algorithm(&self) -> Result<MsixDigestAlgorithm> {
        let Some(Open::ObjectIdentifier(oid)) = self.oid.first() else {
            bail!("SpcIndirectDataContent DigestInfo missing hash algorithm OID");
        };
        if oid == SHA256_OID {
            Ok(MsixDigestAlgorithm::Sha256)
        } else if oid == SHA384_OID {
            Ok(MsixDigestAlgorithm::Sha384)
        } else {
            bail!("Unsupported SpcIndirectDataContent hash algorithm OID: {oid:?}");
        }
    }
}

#[derive(AsnType, Clone, Debug, Eq, Decode, Encode, PartialEq)]
struct MsixIndirectDataEnvelope {
    sip_info: MsixSubjectInterfacePackage,
    content: MsixIndirectDataEnvelopeContent,
}

/// Strips the single outer ASN.1 DER `SEQUENCE` (tag `0x30`) Tag-Length header from a
/// DER-encoded TLV, returning the exact value octets while enforcing minimal DER length encoding.
pub fn strip_der_tlv_header(der: &[u8]) -> Result<&[u8]> {
    ensure!(
        !der.is_empty() && der[0] == 0x30,
        "Expected DER SEQUENCE tag 0x30, got 0x{:02x}",
        der.first().copied().unwrap_or(0)
    );
    ensure!(der.len() >= 2, "DER TLV payload is too short");
    let body = cms_strip_der_tlv_header(der)?;
    if (der[1] & 0x80) != 0 {
        ensure!(
            der.len() >= 3 && der[2] != 0x00,
            "Non-minimal DER length encoding (leading zero byte)"
        );
        ensure!(
            body.len() >= 128,
            "Non-minimal DER length encoding (length {} fits in short form)",
            body.len()
        );
    }
    Ok(body)
}

pub fn compute_authenticode_envelope(
    signer: &IdentityKeypair,
    digests: &AuthenticodeDigests,
) -> Result<Vec<u8>> {
    compute_authenticode_envelope_with_tsa(signer, digests, None)
}

pub fn compute_authenticode_envelope_with_tsa(
    signer: &IdentityKeypair,
    digests: &AuthenticodeDigests,
    tsa_client: Option<TsaTransportCallback<'_>>,
) -> Result<Vec<u8>> {
    let cms_alg = digests.algorithm.cms_signing_algorithm(signer)?;
    let spc_payload = digests.encode_spc_payload()?;
    let indirect_data = MsixIndirectDataEnvelope {
        sip_info: Default::default(),
        content: MsixIndirectDataEnvelopeContent::new(digests.algorithm, spc_payload),
    };
    let payload_der = rasn::der::encode(&indirect_data)
        .map_err(|e| anyhow::anyhow!("Failed encoding SpcIndirectDataContent: {e}"))?;
    let digest_body = strip_der_tlv_header(&payload_der)?;

    let stmt_type_attr_der = encode_spc_statement_type_attr()?;

    let builder = CmsSignedDataBuilder {
        signer,
        algorithm: cms_alg,
        content_type_oid: SPC_INDIRECT_DATA_OID_ARCS,
        content_mode: CmsContentMode::AttachedPkcs7RawAny {
            full_tlv: &payload_der,
            digest_body,
        },
        rsa_oid_mode: RsaCmsSigOidMode::RsaEncryption,
        extra_signed_attrs: Vec::new(),
        timestamp_attr_oid: tsa_client
            .as_ref()
            .map(|_| TimestampAttrOid::MicrosoftRfc3161CounterSign),
    };

    let cms_der = builder.build_der_with_extras(tsa_client, &[stmt_type_attr_der], &[])?;

    let mut output_p7x = Vec::with_capacity(4 + cms_der.len());
    output_p7x.extend_from_slice(&P7X_MAGIC_HEADER.to_be_bytes());
    output_p7x.extend_from_slice(&cms_der);
    Ok(output_p7x)
}

fn split_next_der_tlv(input: &[u8]) -> Result<(&[u8], &[u8])> {
    ensure!(input.len() >= 2, "Truncated DER TLV");
    let len_byte = input[1];
    let (hdr_len, val_len) = if (len_byte & 0x80) == 0 {
        (2usize, len_byte as usize)
    } else {
        let n = (len_byte & 0x7f) as usize;
        ensure!(
            n > 0 && n <= 4 && input.len() >= 2 + n,
            "Invalid DER length"
        );
        let mut l = 0usize;
        for &b in &input[2..2 + n] {
            l = (l << 8) | (b as usize);
        }
        (2 + n, l)
    };
    let total = hdr_len
        .checked_add(val_len)
        .context("DER TLV length overflow")?;
    ensure!(total <= input.len(), "DER TLV extends past input");
    Ok((&input[..total], &input[total..]))
}

/// Extracts the raw DER-encoded `SpcIndirectDataContent` TLV from a CMS `ContentInfo(SignedData)`
/// structure without requiring `rasn-cms`.
fn extract_spc_indirect_data_der(cms_der: &[u8]) -> Result<&[u8]> {
    let ci_body = cms_strip_der_tlv_header(cms_der)?;
    let (_ci_oid, ci_rest) = split_next_der_tlv(ci_body)?;
    let (explicit_0, _) = split_next_der_tlv(ci_rest)?;
    ensure!(
        explicit_0.first() == Some(&0xA0),
        "AppxSignature.p7x ContentInfo missing [0] EXPLICIT SignedData"
    );
    let sd_tlv = cms_strip_der_tlv_header(explicit_0)?;
    let sd_body = cms_strip_der_tlv_header(sd_tlv)?;
    let (_version, rest) = split_next_der_tlv(sd_body)?;
    let (_digest_algs, rest) = split_next_der_tlv(rest)?;
    let (encap_ci_tlv, _) = split_next_der_tlv(rest)?;

    let encap_body = cms_strip_der_tlv_header(encap_ci_tlv)?;
    let (encap_oid_tlv, encap_rest) = split_next_der_tlv(encap_body)?;
    let decoded_oid: ObjectIdentifier = rasn::der::decode(encap_oid_tlv)
        .map_err(|e| anyhow::anyhow!("Failed decoding EncapsulatedContentInfo OID: {e}"))?;
    ensure!(
        decoded_oid == SPC_INDIRECT_DATA_OID,
        "Unexpected EncapsulatedContentInfo OID in AppxSignature.p7x: {decoded_oid:?}"
    );
    let (econtent_0, _) = split_next_der_tlv(encap_rest)?;
    ensure!(
        econtent_0.first() == Some(&0xA0),
        "AppxSignature.p7x encapContentInfo content must be [0] EXPLICIT"
    );
    cms_strip_der_tlv_header(econtent_0)
}

/// Parses an `AppxSignature.p7x` blob and verifies the embedded CMS `SignedData` signature over
/// its `SpcIndirectDataContent`, returning the declared MSIX digests.
///
/// This checks **structural integrity and embedded-signer self-consistency** (the signature is
/// verified using the certificate embedded in the CMS envelope). It does not validate that the
/// certificate chains to a trusted root, that it was issued to the expected publisher DN, or
/// that a timestamp chains to a trusted TSA; those authenticity checks land in `v0.0.4`.
pub fn parse_authenticode_signature(signature_data: &[u8]) -> Result<AuthenticodeDigests> {
    ensure!(
        signature_data.len() > 4 && signature_data[..4] == P7X_MAGIC_HEADER.to_be_bytes(),
        "Invalid AppxSignature.p7x magic header"
    );

    let cms_der = &signature_data[4..];
    verify_cms_signed_data(cms_der, None)
        .context("AppxSignature.p7x CMS signature verification failed")?;

    let encap_bytes = extract_spc_indirect_data_der(cms_der)?;
    let payload: MsixIndirectDataEnvelope = rasn::der::decode(encap_bytes)
        .map_err(|e| anyhow::anyhow!("Failed decoding SpcIndirectDataContent: {e}"))?;

    let algorithm = payload.content.detect_algorithm()?;
    let mut spc_slice = payload.content.payload.as_ref();
    AuthenticodeDigests::read_from_spc_with_algorithm(&mut spc_slice, algorithm)
}

const MAX_P7X_BYTES: u64 = 16 * 1024 * 1024;
const MAX_XML_PART_BYTES: u64 = 64 * 1024 * 1024;
const MAX_CD_BYTES: u64 = 64 * 1024 * 1024;
const MAX_ZIP64_EOCD_BYTES: u64 = 1024 * 1024;
const ZIP64_LOCATOR_LEN: u64 = 20;

/// Resolves a Central Directory Header's Local File Header offset, supporting ZIP64
/// `0x0001` extra fields when the 32-bit offset field holds the `0xFFFF_FFFF` sentinel.
fn resolve_cdh_lfh_offset(
    cd_bytes: &[u8],
    pos: usize,
    name_len: usize,
    extra_len: usize,
) -> Result<u64> {
    let lfh_offset_32 = u32::from_le_bytes(cd_bytes[pos + 42..pos + 46].try_into()?);
    if lfh_offset_32 != u32::MAX {
        return Ok(u64::from(lfh_offset_32));
    }

    let comp_size_32 = u32::from_le_bytes(cd_bytes[pos + 20..pos + 24].try_into()?);
    let uncomp_size_32 = u32::from_le_bytes(cd_bytes[pos + 24..pos + 28].try_into()?);
    let extra_start = pos + 46 + name_len;
    let extra = &cd_bytes[extra_start..extra_start + extra_len];

    let mut cur = 0usize;
    while cur + 4 <= extra.len() {
        let header_id = u16::from_le_bytes(extra[cur..cur + 2].try_into()?);
        let data_size = u16::from_le_bytes(extra[cur + 2..cur + 4].try_into()?) as usize;
        cur += 4;
        ensure!(
            cur + data_size <= extra.len(),
            "Truncated extra field in MSIX Central Directory Header"
        );
        if header_id == 0x0001 {
            let field = &extra[cur..cur + data_size];
            let mut fpos = 0usize;
            if uncomp_size_32 == u32::MAX {
                fpos += 8;
            }
            if comp_size_32 == u32::MAX {
                fpos += 8;
            }
            ensure!(
                fpos + 8 <= field.len(),
                "ZIP64 extra field missing 64-bit Local File Header offset"
            );
            return Ok(u64::from_le_bytes(field[fpos..fpos + 8].try_into()?));
        }
        cur += data_size;
    }

    bail!("Central Directory Header uses ZIP64 LFH offset sentinel without 0x0001 extra field")
}

fn hash_reader_with_algorithm(
    reader: &mut impl Read,
    algorithm: MsixDigestAlgorithm,
) -> Result<Vec<u8>> {
    use sha2::{Digest, Sha256, Sha384};
    match algorithm {
        MsixDigestAlgorithm::Sha256 => {
            let mut hasher = Sha256::new();
            std::io::copy(reader, &mut hasher)?;
            Ok(hasher.finalize().to_vec())
        }
        MsixDigestAlgorithm::Sha384 => {
            let mut hasher = Sha384::new();
            std::io::copy(reader, &mut hasher)?;
            Ok(hasher.finalize().to_vec())
        }
    }
}

/// Cross-checks parsed `AuthenticodeDigests` (`AXPC`, `AXCD`, `AXCT`, `AXBM`, and optional
/// `AXCI`) against the actual ZIP archive contents at `path`.
///
/// Together with [`parse_authenticode_signature`], this proves structural integrity and
/// embedded-signer self-consistency: the archive bytes match the digests bound by the envelope's
/// own signer certificate. It intentionally does not establish publisher authenticity (X.509
/// trust-store validation and expected-publisher-DN matching are deferred to `v0.0.4`).
pub fn verify_authenticode_digests_against_archive(
    path: &Path,
    digests: &AuthenticodeDigests,
) -> Result<()> {
    use std::io::{Seek, SeekFrom};

    let alg = digests.algorithm;

    // 1. Verify AXBM (AppxBlockMap.xml), AXCT ([Content_Types].xml), and optional AXCI.
    {
        let f = File::open(path)?;
        let mut zip = ZipArchive::new(f)?;

        let mut bm_entry = zip
            .by_name("AppxBlockMap.xml")
            .context("MSIX archive missing AppxBlockMap.xml")?;
        let mut bm_limited = (&mut bm_entry).take(MAX_XML_PART_BYTES + 1);
        let mut bm_bytes = Vec::new();
        bm_limited.read_to_end(&mut bm_bytes)?;
        ensure!(
            bm_bytes.len() as u64 <= MAX_XML_PART_BYTES,
            "AppxBlockMap.xml exceeds maximum allowed size"
        );
        let actual_axbm = alg.hash_bytes(&bm_bytes);
        ensure!(
            actual_axbm == digests.axbm,
            "MSIX AXBM digest mismatch: AppxBlockMap.xml does not match AppxSignature.p7x"
        );
        drop(bm_entry);

        let mut ct_entry = zip
            .by_name("[Content_Types].xml")
            .context("MSIX archive missing [Content_Types].xml")?;
        let mut ct_limited = (&mut ct_entry).take(MAX_XML_PART_BYTES + 1);
        let mut ct_bytes = Vec::new();
        ct_limited.read_to_end(&mut ct_bytes)?;
        ensure!(
            ct_bytes.len() as u64 <= MAX_XML_PART_BYTES,
            "[Content_Types].xml exceeds maximum allowed size"
        );
        let actual_axct = alg.hash_bytes(&ct_bytes);
        ensure!(
            actual_axct == digests.axct,
            "MSIX AXCT digest mismatch: [Content_Types].xml does not match AppxSignature.p7x"
        );
        drop(ct_entry);

        if let Some(expected_axci) = &digests.axci {
            let mut ci_entry = zip.by_name("AppxMetadata/CodeIntegrity.cat").context(
                "MSIX signature declares AXCI but AppxMetadata/CodeIntegrity.cat is missing",
            )?;
            let actual_axci = hash_reader_with_algorithm(&mut ci_entry, alg)?;
            ensure!(
                &actual_axci == expected_axci,
                "MSIX AXCI digest mismatch: AppxMetadata/CodeIntegrity.cat does not match AppxSignature.p7x"
            );
        }
    }

    // 2. Verify AXPC (all Local File Headers + Payloads before AppxSignature.p7x) and
    //    AXCD (pre-signature Central Directory + pre-signature ZIP64/ZIP32 EOCD tail).
    let mut f = File::open(path)?;
    let file_len = f.seek(SeekFrom::End(0))?;
    let loc = crorust_common::CentralDirectoryLocator::new(&mut f)
        .context("Failed locating ZIP Central Directory in MSIX archive")?;
    ensure!(
        loc.cd_size <= MAX_CD_BYTES,
        "MSIX Central Directory exceeds maximum allowed size ({MAX_CD_BYTES} bytes)"
    );
    let cd_end = loc
        .cd_start
        .checked_add(loc.cd_size)
        .context("MSIX Central Directory end offset overflow")?;

    let cd_len = usize::try_from(loc.cd_size).context("MSIX Central Directory size overflow")?;
    f.seek(SeekFrom::Start(loc.cd_start))?;
    let mut cd_bytes = vec![0u8; cd_len];
    f.read_exact(&mut cd_bytes)?;

    // Walk CDH entries to locate the final record (which must be AppxSignature.p7x).
    let mut pos = 0usize;
    let mut last_rec_start = 0usize;
    let mut last_name = String::new();
    let mut last_lfh_offset = 0u64;
    let mut seen_entries = 0u64;
    while pos < cd_bytes.len() {
        ensure!(
            pos + 46 <= cd_bytes.len() && &cd_bytes[pos..pos + 4] == b"PK\x01\x02",
            "Malformed Central Directory Header in MSIX archive"
        );
        let name_len = u16::from_le_bytes(cd_bytes[pos + 28..pos + 30].try_into()?) as usize;
        let extra_len = u16::from_le_bytes(cd_bytes[pos + 30..pos + 32].try_into()?) as usize;
        let comment_len = u16::from_le_bytes(cd_bytes[pos + 32..pos + 34].try_into()?) as usize;
        let rec_end = pos
            .checked_add(46)
            .and_then(|v| v.checked_add(name_len))
            .and_then(|v| v.checked_add(extra_len))
            .and_then(|v| v.checked_add(comment_len))
            .context("Central Directory Header length overflow")?;
        ensure!(
            rec_end <= cd_bytes.len(),
            "Central Directory Header extends past Central Directory end"
        );
        let lfh_offset = resolve_cdh_lfh_offset(&cd_bytes, pos, name_len, extra_len)?;
        last_rec_start = pos;
        last_name = String::from_utf8_lossy(&cd_bytes[pos + 46..pos + 46 + name_len]).into_owned();
        last_lfh_offset = lfh_offset;
        seen_entries = seen_entries
            .checked_add(1)
            .context("Central Directory entry count overflow")?;
        pos = rec_end;
    }

    ensure!(
        seen_entries >= 1,
        "MSIX archive Central Directory has zero entries"
    );
    ensure!(
        last_name == "AppxSignature.p7x",
        "AppxSignature.p7x must be the final ZIP entry in MSIX archive, found `{last_name}`"
    );
    ensure!(
        last_lfh_offset <= loc.cd_start,
        "AppxSignature.p7x LFH offset ({last_lfh_offset}) exceeds Central Directory start ({})",
        loc.cd_start
    );

    let pre_sig_cd = &cd_bytes[..last_rec_start];
    let pre_sig_cd_size = pre_sig_cd.len() as u64;

    // Read EOCD (including any ZIP comment) and ensure no trailing bytes follow it.
    let eocd_len = usize::try_from(
        file_len
            .checked_sub(loc.cde_start)
            .context("MSIX EOCD offset exceeds file length")?,
    )
    .context("MSIX EOCD length overflow")?;
    ensure!(eocd_len >= 22, "Truncated ZIP EOCD in MSIX archive");
    f.seek(SeekFrom::Start(loc.cde_start))?;
    let mut eocd = vec![0u8; eocd_len];
    f.read_exact(&mut eocd)?;
    let comment_len = u16::from_le_bytes(eocd[20..22].try_into()?) as usize;
    ensure!(
        22 + comment_len == eocd.len(),
        "Unexpected trailing bytes after MSIX ZIP EOCD"
    );

    let mut axcd_input = Vec::new();
    if loc.is_zip64 {
        let z64_start = loc
            .zip64_eocd_start
            .context("ZIP64 MSIX archive missing ZIP64 EOCD offset")?;
        ensure!(
            cd_end == z64_start,
            "Unexpected gap between MSIX Central Directory ({cd_end}) and ZIP64 EOCD ({z64_start})"
        );
        ensure!(
            loc.cde_start >= ZIP64_LOCATOR_LEN,
            "Malformed ZIP64 EOCD Locator offset in MSIX archive"
        );
        let locator_pos = loc.cde_start - ZIP64_LOCATOR_LEN;
        let z64_len_u64 = locator_pos
            .checked_sub(z64_start)
            .context("ZIP64 EOCD Record overlaps ZIP64 Locator")?;
        ensure!(
            (56..=MAX_ZIP64_EOCD_BYTES).contains(&z64_len_u64),
            "Invalid ZIP64 EOCD Record length ({z64_len_u64} bytes)"
        );
        let mut z64_eocd = vec![0u8; z64_len_u64 as usize];
        f.seek(SeekFrom::Start(z64_start))?;
        f.read_exact(&mut z64_eocd)?;
        let declared_z64_rem = u64::from_le_bytes(z64_eocd[4..12].try_into()?);
        ensure!(
            12u64.checked_add(declared_z64_rem) == Some(z64_len_u64),
            "Unexpected gap between ZIP64 EOCD Record and ZIP64 EOCD Locator"
        );
        let entries_on_disk = u64::from_le_bytes(z64_eocd[24..32].try_into()?);
        let total_entries = u64::from_le_bytes(z64_eocd[32..40].try_into()?);
        ensure!(
            entries_on_disk == total_entries && seen_entries == total_entries,
            "MSIX ZIP64 Central Directory entry count mismatch (seen={seen_entries}, disk={entries_on_disk}, total={total_entries})"
        );

        let mut z64_locator = [0u8; 20];
        f.seek(SeekFrom::Start(locator_pos))?;
        f.read_exact(&mut z64_locator)?;

        let pre_sig_entries = total_entries - 1;
        let pre_z64_offset = last_lfh_offset
            .checked_add(pre_sig_cd_size)
            .context("MSIX pre-signature ZIP64 EOCD offset overflow")?;
        z64_eocd[24..32].copy_from_slice(&pre_sig_entries.to_le_bytes());
        z64_eocd[32..40].copy_from_slice(&pre_sig_entries.to_le_bytes());
        z64_eocd[40..48].copy_from_slice(&pre_sig_cd_size.to_le_bytes());
        z64_eocd[48..56].copy_from_slice(&last_lfh_offset.to_le_bytes());
        z64_locator[8..16].copy_from_slice(&pre_z64_offset.to_le_bytes());

        axcd_input.reserve(pre_sig_cd.len() + z64_eocd.len() + z64_locator.len() + eocd.len());
        axcd_input.extend_from_slice(pre_sig_cd);
        axcd_input.extend_from_slice(&z64_eocd);
        axcd_input.extend_from_slice(&z64_locator);
        axcd_input.extend_from_slice(&eocd);
    } else {
        ensure!(
            cd_end == loc.cde_start,
            "Unexpected gap between MSIX Central Directory ({cd_end}) and EOCD ({})",
            loc.cde_start
        );
        let total_entries = u16::from_le_bytes(eocd[10..12].try_into()?);
        ensure!(
            seen_entries == u64::from(total_entries),
            "MSIX Central Directory entry count mismatch ({seen_entries} != {total_entries})"
        );
        let pre_sig_entries = total_entries - 1;
        let pre_sig_cd_size_32 = u32::try_from(pre_sig_cd.len())
            .context("MSIX pre-signature Central Directory size exceeds ZIP32")?;
        let last_lfh_offset_32 =
            u32::try_from(last_lfh_offset).context("MSIX signature LFH offset exceeds ZIP32")?;
        let mut pre_sig_eocd = eocd;
        pre_sig_eocd[8..10].copy_from_slice(&pre_sig_entries.to_le_bytes());
        pre_sig_eocd[10..12].copy_from_slice(&pre_sig_entries.to_le_bytes());
        pre_sig_eocd[12..16].copy_from_slice(&pre_sig_cd_size_32.to_le_bytes());
        pre_sig_eocd[16..20].copy_from_slice(&last_lfh_offset_32.to_le_bytes());

        axcd_input.reserve(pre_sig_cd.len() + pre_sig_eocd.len());
        axcd_input.extend_from_slice(pre_sig_cd);
        axcd_input.extend_from_slice(&pre_sig_eocd);
    }

    let actual_axcd = alg.hash_bytes(&axcd_input);
    ensure!(
        actual_axcd == digests.axcd,
        "MSIX AXCD digest mismatch: ZIP Central Directory does not match AppxSignature.p7x"
    );

    f.seek(SeekFrom::Start(0))?;
    let mut axpc_reader = (&mut f).take(last_lfh_offset);
    let actual_axpc = hash_reader_with_algorithm(&mut axpc_reader, alg)?;
    ensure!(
        actual_axpc == digests.axpc,
        "MSIX AXPC digest mismatch: ZIP payload records do not match AppxSignature.p7x"
    );

    Ok(())
}

/// Reads `AppxSignature.p7x` from an MSIX archive, verifies its embedded CMS signature, and
/// cross-checks the declared digests against the package contents.
///
/// This validates **structural integrity and embedded-signer self-consistency** only; it does
/// not prove the embedded certificate is trusted or belongs to the expected publisher (X.509
/// trust-store / publisher DN authenticity verification is planned for `v0.0.4`).
pub fn read_p7x_from_archive(path: &Path) -> Result<AuthenticodeDigests> {
    let f = File::open(path)?;
    let mut zip = ZipArchive::new(f)?;
    let mut r = zip.by_name("AppxSignature.p7x")?;
    let mut bytes = Vec::new();
    (&mut r).take(MAX_P7X_BYTES + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_P7X_BYTES,
        "AppxSignature.p7x exceeds maximum allowed size ({MAX_P7X_BYTES} bytes)"
    );
    drop(r);
    drop(zip);

    let digests = parse_authenticode_signature(&bytes)?;
    verify_authenticode_digests_against_archive(path, &digests)?;
    Ok(digests)
}

/// Encodes the standard Authenticode `SPC_STATEMENT_TYPE_OBJID` signed attribute:
/// `SEQUENCE { OID(1.3.6.1.4.1.311.2.1.11), SET { SEQUENCE { OID(1.3.6.1.4.1.311.2.1.21) } } }`.
fn encode_spc_statement_type_attr() -> Result<Vec<u8>> {
    let attr_oid = rasn::der::encode(&ObjectIdentifier::from(SPC_STATEMENT_TYPE_OID))
        .map_err(|e| anyhow::anyhow!("Failed encoding SPC_STATEMENT_TYPE_OID: {e}"))?;
    let purpose_seq = rasn::der::encode(&vec![ObjectIdentifier::from(
        SPC_INDIVIDUAL_SP_KEY_PURPOSE_OID,
    )])
    .map_err(|e| anyhow::anyhow!("Failed encoding SpcStatementType sequence: {e}"))?;
    let mut set_tlv = Vec::with_capacity(2 + purpose_seq.len());
    set_tlv.push(0x31);
    set_tlv.push(u8::try_from(purpose_seq.len()).context("SpcStatementType SET too large")?);
    set_tlv.extend_from_slice(&purpose_seq);

    let body_len = attr_oid.len() + set_tlv.len();
    let mut attr_tlv = Vec::with_capacity(2 + body_len);
    attr_tlv.push(0x30);
    attr_tlv.push(u8::try_from(body_len).context("SpcStatementType Attribute too large")?);
    attr_tlv.extend_from_slice(&attr_oid);
    attr_tlv.extend_from_slice(&set_tlv);
    Ok(attr_tlv)
}
