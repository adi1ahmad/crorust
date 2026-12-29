//! Windows MSIX Authenticode signature construction and verification.
//!
//! Verification establishes **structural integrity and embedded-signer self-consistency**:
//! the CMS `SignedData` cryptographically verifies against the certificate carried inside
//! `AppxSignature.p7x`, and the declared `AXPC`/`AXCD`/`AXCT`/`AXBM`/`AXCI` digests match the
//! actual ZIP archive contents. For full X.509 chain and `Identity/@Publisher` authenticity
//! validation under a [`TrustPolicy`], use [`verify_msix_authenticity`].

use crate::package::block_map::{
    read_full_chunk, MsixBlockMapDescriptor, MsixDigestAlgorithm, BLOCK_SIZE,
};
use crate::package::{extract_appx_manifest_publisher, read_bounded_zip_entry};
use anyhow::{bail, ensure, Context, Result};
use base64::prelude::*;
use crorust_common::crypto::cms::{
    split_der_tlv, strip_der_tlv_header as cms_strip_der_tlv_header, verify_cms_signed_data,
    verify_cms_signed_data_detailed, CmsContentMode, CmsSignedDataBuilder, RsaCmsSigOidMode,
    TsaTransportCallback,
};
use crorust_common::crypto::identity_keypair::{
    extract_x509_name_rdns, rdns_match_windows_publisher, IdentityKeypair,
};
use crorust_common::crypto::trust::{
    evaluate_x509_trust_policy, TrustPolicy, TrustStatus, VerificationReport, VerifiedSigner,
    OID_EKU_CODE_SIGNING,
};
use crorust_common::crypto::tsa::{verify_tsa_token, TimestampAttrOid};
use crorust_common::{ArchiveExtractionLimits, ExtractionLimitTracker};
use rasn::prelude::*;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::time::{Duration, UNIX_EPOCH};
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
        ensure!(
            self.oid.len() == 1 || (self.oid.len() == 2 && matches!(self.oid[1], Open::Null)),
            "SpcIndirectDataContent DigestInfo has invalid algorithm parameters"
        );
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
    cms_strip_der_tlv_header(der)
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

/// Extracts the raw DER-encoded `SpcIndirectDataContent` TLV from a CMS `ContentInfo(SignedData)`
/// structure without requiring `rasn-cms`.
fn extract_spc_indirect_data_der(cms_der: &[u8]) -> Result<&[u8]> {
    let ci_body = cms_strip_der_tlv_header(cms_der)?;
    let (_ci_oid, ci_rest) = split_der_tlv(ci_body)?;
    let (explicit_0, _) = split_der_tlv(ci_rest)?;
    ensure!(
        explicit_0.first() == Some(&0xA0),
        "AppxSignature.p7x ContentInfo missing [0] EXPLICIT SignedData"
    );
    let sd_tlv = cms_strip_der_tlv_header(explicit_0)?;
    let sd_body = cms_strip_der_tlv_header(sd_tlv)?;
    let (_version, rest) = split_der_tlv(sd_body)?;
    let (_digest_algs, rest) = split_der_tlv(rest)?;
    let (encap_ci_tlv, _) = split_der_tlv(rest)?;

    let encap_body = cms_strip_der_tlv_header(encap_ci_tlv)?;
    let (encap_oid_tlv, encap_rest) = split_der_tlv(encap_body)?;
    let decoded_oid: ObjectIdentifier = rasn::der::decode(encap_oid_tlv)
        .map_err(|e| anyhow::anyhow!("Failed decoding EncapsulatedContentInfo OID: {e}"))?;
    ensure!(
        decoded_oid == SPC_INDIRECT_DATA_OID,
        "Unexpected EncapsulatedContentInfo OID in AppxSignature.p7x: {decoded_oid:?}"
    );
    let (econtent_0, _) = split_der_tlv(encap_rest)?;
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
/// verified using the certificate embedded in the CMS envelope). For full X.509 trust-store,
/// timestamp, and `Identity/@Publisher` DN validation, use [`verify_msix_authenticity`].
pub fn parse_authenticode_signature(signature_data: &[u8]) -> Result<AuthenticodeDigests> {
    ensure!(
        signature_data.len() > 4 && signature_data[..4] == P7X_MAGIC_HEADER.to_be_bytes(),
        "Invalid AppxSignature.p7x magic header"
    );

    let cms_der = &signature_data[4..];
    verify_cms_signed_data(cms_der, None)
        .context("AppxSignature.p7x CMS signature verification failed")?;

    parse_authenticode_digests_from_cms(cms_der)
}

fn parse_authenticode_digests_from_cms(cms_der: &[u8]) -> Result<AuthenticodeDigests> {
    let encap_bytes = extract_spc_indirect_data_der(cms_der)?;
    let payload: MsixIndirectDataEnvelope = rasn::der::decode(encap_bytes)
        .map_err(|e| anyhow::anyhow!("Failed decoding SpcIndirectDataContent: {e}"))?;

    let expected_sip_guid: [u8; 16] = [
        0x4b, 0xdf, 0xc5, 0x0a, 0x07, 0xce, 0xe2, 0x4d, 0xb7, 0x6e, 0x23, 0xc8, 0x39, 0xa0, 0x9f,
        0xd1,
    ];
    ensure!(
        payload.sip_info.oid == SPC_SIPINFO_OID,
        "Unexpected SpcIndirectDataContent type OID: {:?}",
        payload.sip_info.oid
    );
    ensure!(
        payload.sip_info.data.format_version == 0x0101_0000,
        "Unexpected SPC_SIPINFO format_version: 0x{:08x}",
        payload.sip_info.data.format_version
    );
    ensure!(
        payload.sip_info.data.sip_guid.as_ref() == expected_sip_guid.as_slice(),
        "Unexpected SPC_SIPINFO sip_guid"
    );

    let algorithm = payload.content.detect_algorithm()?;
    let mut spc_slice = payload.content.payload.as_ref();
    AuthenticodeDigests::read_from_spc_with_algorithm(&mut spc_slice, algorithm)
}

const MAX_P7X_BYTES: u64 = 16 * 1024 * 1024;
const MAX_XML_PART_BYTES: u64 = 64 * 1024 * 1024;
const MAX_CODE_INTEGRITY_BYTES: u64 = 64 * 1024 * 1024;
const MAX_CD_BYTES: u64 = 64 * 1024 * 1024;
const MAX_ZIP64_EOCD_BYTES: u64 = 1024 * 1024;
const ZIP64_LOCATOR_LEN: u64 = 20;

/// Validates an MSIX ZIP or `AppxBlockMap.xml` entry path via `normalize_zip_entry_path`,
/// rejecting `../`, `./`, leading `/` or `\`, NUL bytes, drive prefixes, and empty paths.
fn validate_and_normalize_msix_path(raw: &str) -> Result<String> {
    ensure!(
        !raw.starts_with('/') && !raw.starts_with('\\'),
        "Invalid MSIX entry path `{raw}`: leading path separator is prohibited"
    );
    ensure!(
        !raw.split(['/', '\\']).any(|seg| seg == "."),
        "Invalid MSIX entry path `{raw}`: '.' path segment is prohibited"
    );
    crorust_common::normalize_zip_entry_path(Path::new(raw))
}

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

fn hash_reader_digest<D: sha2::Digest>(reader: &mut impl Read) -> Result<Vec<u8>> {
    let mut hasher = D::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().to_vec())
}

fn hash_reader_with_algorithm(
    reader: &mut impl Read,
    algorithm: MsixDigestAlgorithm,
) -> Result<Vec<u8>> {
    use sha2::{Sha256, Sha384};
    match algorithm {
        MsixDigestAlgorithm::Sha256 => hash_reader_digest::<Sha256>(reader),
        MsixDigestAlgorithm::Sha384 => hash_reader_digest::<Sha384>(reader),
    }
}

/// Cross-checks parsed `AuthenticodeDigests` (`AXPC`, `AXCD`, `AXCT`, `AXBM`, and optional
/// `AXCI`) against the actual ZIP archive contents at `path`.
///
/// Together with [`parse_authenticode_signature`], this proves structural integrity and
/// embedded-signer self-consistency: the archive bytes match the digests bound by the envelope's
/// own signer certificate. For full X.509 trust-store and `Identity/@Publisher` DN validation,
/// use [`verify_msix_authenticity`].
pub fn verify_authenticode_digests_against_archive(
    path: &Path,
    digests: &AuthenticodeDigests,
) -> Result<()> {
    let f = File::open(path)?;
    verify_authenticode_digests_against_reader(f, digests)
}

pub fn verify_authenticode_digests_against_reader<R: Read + Seek>(
    mut f: R,
    digests: &AuthenticodeDigests,
) -> Result<()> {
    f.seek(SeekFrom::Start(0))?;
    let (sig_end_from_zip, block_map) = {
        let mut zip = ZipArchive::new(&mut f)?;
        verify_zip_metadata_parts(&mut zip, digests)?
    };
    verify_axcd_and_axpc(&mut f, digests, sig_end_from_zip)?;
    f.seek(SeekFrom::Start(0))?;
    let mut zip = ZipArchive::new(&mut f)?;
    let _ = verify_zip_block_map(&mut zip, digests, &block_map)?;
    Ok(())
}

fn hash_bounded_reader_with_algorithm(
    reader: &mut impl Read,
    part_name: &str,
    max_bytes: u64,
    algorithm: MsixDigestAlgorithm,
) -> Result<(Vec<u8>, u64)> {
    use sha2::{Digest, Sha256, Sha384};
    let mut limited = reader.take(max_bytes.saturating_add(1));
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    let digest = match algorithm {
        MsixDigestAlgorithm::Sha256 => {
            let mut hasher = Sha256::new();
            loop {
                let n = limited.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                total = total.saturating_add(n as u64);
                ensure!(
                    total <= max_bytes,
                    "{part_name} exceeds maximum allowed size ({max_bytes} bytes)"
                );
                hasher.update(&buf[..n]);
            }
            hasher.finalize().to_vec()
        }
        MsixDigestAlgorithm::Sha384 => {
            let mut hasher = Sha384::new();
            loop {
                let n = limited.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                total = total.saturating_add(n as u64);
                ensure!(
                    total <= max_bytes,
                    "{part_name} exceeds maximum allowed size ({max_bytes} bytes)"
                );
                hasher.update(&buf[..n]);
            }
            hasher.finalize().to_vec()
        }
    };
    Ok((digest, total))
}

fn verify_zip_metadata_parts<R: Read + Seek>(
    zip: &mut ZipArchive<R>,
    digests: &AuthenticodeDigests,
) -> Result<(Option<u64>, MsixBlockMapDescriptor)> {
    let alg = digests.algorithm;
    let mut tracker = ExtractionLimitTracker::new(ArchiveExtractionLimits::DEFAULT);
    tracker.check_entry_count(zip.len(), "MSIX archive")?;

    // 1. Verify AXBM (AppxBlockMap.xml), AXCT ([Content_Types].xml), optional AXCI, and
    //    reject unauthenticated AppxMetadata/CodeIntegrity.cat.
    let bm_bytes = read_bounded_zip_entry(zip, "AppxBlockMap.xml", MAX_XML_PART_BYTES)?;
    tracker.record_entry("AppxBlockMap.xml")?;
    tracker.record_bytes(bm_bytes.len() as u64, "AppxBlockMap.xml")?;
    let actual_axbm = alg.hash_bytes(&bm_bytes);
    ensure!(
        actual_axbm == digests.axbm,
        "MSIX AXBM digest mismatch: AppxBlockMap.xml does not match AppxSignature.p7x"
    );
    let block_map = MsixBlockMapDescriptor::from_xml(&bm_bytes)?;
    ensure!(
        block_map.hash_method == alg.hash_method_uri(),
        "MSIX AppxBlockMap.xml HashMethod `{}` does not match AppxSignature.p7x algorithm `{}`",
        block_map.hash_method,
        alg.hash_method_uri()
    );

    let ct_bytes = read_bounded_zip_entry(zip, "[Content_Types].xml", MAX_XML_PART_BYTES)?;
    tracker.record_entry("[Content_Types].xml")?;
    tracker.record_bytes(ct_bytes.len() as u64, "[Content_Types].xml")?;
    let actual_axct = alg.hash_bytes(&ct_bytes);
    ensure!(
        actual_axct == digests.axct,
        "MSIX AXCT digest mismatch: [Content_Types].xml does not match AppxSignature.p7x"
    );
    let ct_xml =
        std::str::from_utf8(&ct_bytes).context("MSIX [Content_Types].xml is not valid UTF-8")?;
    let ct_manifest: crate::package::opc::OpcContentTypesManifest = quick_xml::de::from_str(ct_xml)
        .context("Failed to parse MSIX [Content_Types].xml as OPC ContentTypes manifest")?;
    for required_part in [
        "/AppxManifest.xml",
        "/AppxBlockMap.xml",
        "/AppxSignature.p7x",
    ] {
        ensure!(
            ct_manifest
                .overrides
                .iter()
                .any(|ov| ov.part_name.eq_ignore_ascii_case(required_part)),
            "MSIX [Content_Types].xml is missing mandatory <Override> for `{required_part}`"
        );
    }

    if let Some(expected_axci) = &digests.axci {
        let mut ci_entry = zip.by_name("AppxMetadata/CodeIntegrity.cat").context(
            "MSIX signature declares AXCI but AppxMetadata/CodeIntegrity.cat is missing",
        )?;
        tracker.record_entry("AppxMetadata/CodeIntegrity.cat")?;
        let (actual_axci, ci_len) = hash_bounded_reader_with_algorithm(
            &mut ci_entry,
            "AppxMetadata/CodeIntegrity.cat",
            MAX_CODE_INTEGRITY_BYTES,
            alg,
        )?;
        tracker.record_bytes(ci_len, "AppxMetadata/CodeIntegrity.cat")?;
        ensure!(
            &actual_axci == expected_axci,
            "MSIX AXCI digest mismatch: AppxMetadata/CodeIntegrity.cat does not match AppxSignature.p7x"
        );
    } else {
        for idx in 0..zip.len() {
            let entry = zip.by_index_raw(idx)?;
            let raw_name = entry.name()?;
            let norm = validate_and_normalize_msix_path(&raw_name)?.to_ascii_lowercase();
            if entry.is_dir() {
                ensure!(
                    entry.size() == 0 && entry.compressed_size() == 0,
                    "MSIX ZIP directory entry `{raw_name}` must be empty"
                );
                continue;
            }
            ensure!(
                norm != "appxmetadata/codeintegrity.cat",
                "MSIX archive contains unauthenticated AppxMetadata/CodeIntegrity.cat without AXCI digest"
            );
        }
    }

    let sig_end_from_zip = if let Ok(sig_entry) = zip.by_name("AppxSignature.p7x") {
        Some(
            sig_entry
                .data_start()
                .context("AppxSignature.p7x missing data_start")?
                .checked_add(sig_entry.compressed_size())
                .context("AppxSignature.p7x ZIP entry end overflow")?,
        )
    } else {
        None
    };

    Ok((sig_end_from_zip, block_map))
}

fn verify_zip_block_map<R: Read + Seek>(
    zip: &mut ZipArchive<R>,
    digests: &AuthenticodeDigests,
    block_map: &MsixBlockMapDescriptor,
) -> Result<Vec<u8>> {
    let alg = digests.algorithm;
    let mut tracker = ExtractionLimitTracker::new(ArchiveExtractionLimits::DEFAULT);
    tracker.check_entry_count(zip.len(), "MSIX archive")?;

    // 2. Verify 1-to-1 AppxBlockMap.xml <File> / <Block> integrity against ZIP payload entries
    //    (including per-block Deflate boundary verification) and require AppxManifest.xml.
    let mut bm_files = HashMap::with_capacity(block_map.files.len());
    for bm_file in &block_map.files {
        let norm = validate_and_normalize_msix_path(&bm_file.name)?.to_ascii_lowercase();
        ensure!(
            bm_files.insert(norm, bm_file).is_none(),
            "AppxBlockMap.xml contains duplicate <File> entry"
        );
    }

    let mut saw_appx_manifest = false;
    let mut manifest_bytes = Vec::new();
    let mut chunk_buf = vec![0u8; BLOCK_SIZE + 1];
    let mut comp_buf = Vec::new();

    // Check for duplicate or case-colliding ZIP entry names before validating block-map metadata.
    let mut seen_zip_names = HashSet::with_capacity(zip.len());
    for idx in 0..zip.len() {
        let raw_entry = zip.by_index_raw(idx)?;
        let raw_name = raw_entry.name()?.into_owned();
        let norm = validate_and_normalize_msix_path(&raw_name)?.to_ascii_lowercase();
        if raw_entry.is_dir() {
            ensure!(
                raw_entry.size() == 0 && raw_entry.compressed_size() == 0,
                "MSIX ZIP directory entry `{raw_name}` must be empty"
            );
            continue;
        }
        ensure!(
            seen_zip_names.insert(norm),
            "MSIX archive contains duplicate ZIP entry `{raw_name}`"
        );
    }

    for idx in 0..zip.len() {
        let (raw_name, is_dir, compression, entry_size, compressed_size, actual_lfh_size) = {
            let entry = zip.by_index(idx)?;
            let actual_lfh_size = u32::try_from(
                entry
                    .data_start()
                    .context("ZIP entry missing data_start")?
                    .checked_sub(entry.header_start())
                    .context("ZIP entry data_start precedes header_start")?,
            )
            .context("ZIP entry LFH size exceeds u32")?;
            (
                entry.name()?.into_owned(),
                entry.is_dir(),
                entry.compression(),
                entry.size(),
                entry.compressed_size(),
                actual_lfh_size,
            )
        };
        if is_dir {
            continue;
        }
        let norm = validate_and_normalize_msix_path(&raw_name)?.to_ascii_lowercase();
        if norm == "appxsignature.p7x"
            || norm == "appxmetadata/codeintegrity.cat"
            || norm == "appxblockmap.xml"
            || norm == "[content_types].xml"
        {
            continue;
        }

        let is_manifest = norm == "appxmanifest.xml";
        if is_manifest {
            saw_appx_manifest = true;
            ensure!(
                entry_size <= MAX_XML_PART_BYTES,
                "AppxManifest.xml exceeds maximum allowed size ({MAX_XML_PART_BYTES} bytes)"
            );
        }

        let bm_file = bm_files.remove(&norm).with_context(|| {
            format!("MSIX payload entry `{raw_name}` is missing from AppxBlockMap.xml")
        })?;
        tracker.record_entry(&bm_file.name)?;
        ensure!(
            bm_file.size == entry_size,
            "AppxBlockMap.xml @Size mismatch for `{}`: expected {}, got {}",
            bm_file.name,
            entry_size,
            bm_file.size
        );
        ensure!(
            bm_file.lfh_size == actual_lfh_size,
            "AppxBlockMap.xml @LfhSize mismatch for `{}`: expected {actual_lfh_size}, got {}",
            bm_file.name,
            bm_file.lfh_size
        );

        if entry_size == 0 {
            ensure!(
                bm_file.blocks.is_empty(),
                "0-byte file `{}` must not declare <Block> entries in AppxBlockMap.xml",
                bm_file.name
            );
            continue;
        }

        match compression {
            zip::CompressionMethod::Stored => {
                for block in &bm_file.blocks {
                    ensure!(
                        block.size.is_none(),
                        "Stored file `{}` must not declare @Size on <Block> in AppxBlockMap.xml",
                        bm_file.name
                    );
                }
                let mut entry = zip.by_index(idx)?;
                let mut block_idx = 0usize;
                loop {
                    let n = read_full_chunk(&mut entry, &mut chunk_buf[..BLOCK_SIZE])?;
                    if n == 0 {
                        break;
                    }
                    tracker.record_bytes(n as u64, &bm_file.name)?;
                    let block = bm_file.blocks.get(block_idx).with_context(|| {
                        format!(
                            "AppxBlockMap.xml has too few <Block> entries for `{}`",
                            bm_file.name
                        )
                    })?;
                    let actual_hash = BASE64_STANDARD.encode(alg.hash_bytes(&chunk_buf[..n]));
                    ensure!(
                        actual_hash == block.hash,
                        "AppxBlockMap.xml <Block> {block_idx} hash mismatch for `{}`",
                        bm_file.name
                    );
                    if is_manifest {
                        manifest_bytes.extend_from_slice(&chunk_buf[..n]);
                    }
                    block_idx += 1;
                }
                ensure!(
                    block_idx == bm_file.blocks.len(),
                    "AppxBlockMap.xml has {} <Block> entries for `{}`, expected {block_idx}",
                    bm_file.blocks.len(),
                    bm_file.name
                );
            }
            zip::CompressionMethod::Deflated => {
                let mut sum_comp = 0u64;
                for block in &bm_file.blocks {
                    let bsize = block.size.with_context(|| {
                        format!(
                            "Deflated file `{}` missing @Size on <Block> in AppxBlockMap.xml",
                            bm_file.name
                        )
                    })?;
                    ensure!(
                        bsize > 0,
                        "Deflated file `{}` has zero-size <Block> in AppxBlockMap.xml",
                        bm_file.name
                    );
                    sum_comp = sum_comp
                        .checked_add(bsize)
                        .context("AppxBlockMap.xml compressed block size sum overflow")?;
                }
                ensure!(
                    sum_comp == compressed_size,
                    "AppxBlockMap.xml compressed block size sum ({sum_comp}) != ZIP compressed size ({compressed_size}) for `{}`",
                    bm_file.name
                );

                let mut raw_entry = zip.by_index_raw(idx)?;
                let mut total_inflated: u64 = 0;

                for (block_idx, block) in bm_file.blocks.iter().enumerate() {
                    let mut decompressor = flate2::Decompress::new(false);
                    let comp_len = usize::try_from(block.size.unwrap())
                        .context("AppxBlockMap.xml compressed block size exceeds usize")?;
                    comp_buf.resize(comp_len, 0);
                    raw_entry.read_exact(&mut comp_buf).with_context(|| {
                        format!(
                            "Truncated compressed <Block> {block_idx} in `{}`",
                            bm_file.name
                        )
                    })?;

                    let mut in_off = 0usize;
                    let mut out_off = 0usize;
                    while in_off < comp_buf.len() {
                        let before_in = decompressor.total_in();
                        let before_out = decompressor.total_out();
                        let status = decompressor
                            .decompress(
                                &comp_buf[in_off..],
                                &mut chunk_buf[out_off..],
                                flate2::FlushDecompress::Sync,
                            )
                            .with_context(|| {
                                format!(
                                    "Deflate boundary error in <Block> {block_idx} of `{}`",
                                    bm_file.name
                                )
                            })?;
                        let consumed = (decompressor.total_in() - before_in) as usize;
                        let produced = (decompressor.total_out() - before_out) as usize;
                        in_off += consumed;
                        out_off += produced;
                        ensure!(
                            out_off <= BLOCK_SIZE,
                            "Deflated <Block> {block_idx} in `{}` exceeds 64 KiB uncompressed limit",
                            bm_file.name
                        );

                        match status {
                            flate2::Status::StreamEnd => {
                                ensure!(
                                    in_off == comp_buf.len(),
                                    "Deflate stream ended early in <Block> {block_idx} of `{}`",
                                    bm_file.name
                                );
                                break;
                            }
                            flate2::Status::Ok => {
                                if consumed == 0 && produced == 0 {
                                    bail!(
                                        "Deflated <Block> {block_idx} of `{}` stalled during inflation",
                                        bm_file.name
                                    );
                                }
                            }
                            flate2::Status::BufError => {
                                break;
                            }
                        }
                    }

                    ensure!(
                        in_off == comp_buf.len(),
                        "Unconsumed compressed bytes in <Block> {block_idx} of `{}`",
                        bm_file.name
                    );
                    tracker.record_bytes(out_off as u64, &bm_file.name)?;
                    total_inflated = total_inflated
                        .checked_add(out_off as u64)
                        .context("MSIX inflated size overflow")?;

                    let actual_hash = BASE64_STANDARD.encode(alg.hash_bytes(&chunk_buf[..out_off]));
                    ensure!(
                        actual_hash == block.hash,
                        "AppxBlockMap.xml <Block> {block_idx} hash mismatch for `{}`",
                        bm_file.name
                    );
                    if is_manifest {
                        manifest_bytes.extend_from_slice(&chunk_buf[..out_off]);
                    }
                }

                ensure!(
                    total_inflated == entry_size,
                    "Inflated size ({total_inflated}) != ZIP entry size ({entry_size}) for `{}`",
                    bm_file.name
                );
                let mut trailing = [0u8; 1];
                ensure!(
                    raw_entry.read(&mut trailing)? == 0,
                    "Unexpected trailing compressed bytes after final <Block> in `{}`",
                    bm_file.name
                );
            }
            other => {
                bail!(
                    "Unsupported ZIP compression method {:?} for MSIX entry `{}`; only Stored and Deflated are permitted",
                    other,
                    bm_file.name
                );
            }
        }
    }

    ensure!(
        saw_appx_manifest,
        "MSIX package is missing required AppxManifest.xml"
    );
    ensure!(
        bm_files.is_empty(),
        "AppxBlockMap.xml lists {} <File> entries missing from MSIX ZIP archive",
        bm_files.len()
    );
    let _publisher = extract_appx_manifest_publisher(&manifest_bytes)?;

    Ok(manifest_bytes)
}

fn verify_axcd_and_axpc<R: Read + Seek>(
    mut f: &mut R,
    digests: &AuthenticodeDigests,
    sig_end_from_zip: Option<u64>,
) -> Result<()> {
    let alg = digests.algorithm;

    // Verify AXPC (all Local File Headers + Payloads before AppxSignature.p7x) and
    // AXCD (pre-signature Central Directory + pre-signature ZIP64/ZIP32 EOCD tail).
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
    let mut seen_names = HashSet::new();
    let mut lfh_records: Vec<(u64, u64, String)> = Vec::new();
    while pos < cd_bytes.len() {
        ensure!(
            pos + 46 <= cd_bytes.len() && &cd_bytes[pos..pos + 4] == b"PK\x01\x02",
            "Malformed Central Directory Header in MSIX archive"
        );
        let comp_size_32 = u32::from_le_bytes(cd_bytes[pos + 20..pos + 24].try_into()?);
        let uncomp_size_32 = u32::from_le_bytes(cd_bytes[pos + 24..pos + 28].try_into()?);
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
        let entry_name = std::str::from_utf8(&cd_bytes[pos + 46..pos + 46 + name_len])
            .context("MSIX ZIP Central Directory entry name is not valid UTF-8")?
            .to_string();
        let norm_name = validate_and_normalize_msix_path(&entry_name)?.to_ascii_lowercase();
        if entry_name.ends_with('/') || entry_name.ends_with('\\') {
            ensure!(
                comp_size_32 == 0 && uncomp_size_32 == 0,
                "MSIX ZIP directory entry `{entry_name}` must be empty"
            );
        } else {
            ensure!(
                seen_names.insert(norm_name),
                "MSIX archive contains duplicate ZIP entry `{entry_name}`"
            );
        }
        lfh_records.push((lfh_offset, u64::from(comp_size_32), entry_name.clone()));
        last_rec_start = pos;
        last_name = entry_name;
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
    if let Some(sig_end) = sig_end_from_zip {
        ensure!(
            sig_end == loc.cd_start,
            "Unexpected gap or overlap between AppxSignature.p7x ({sig_end}) and Central Directory ({})",
            loc.cd_start
        );
    }
    lfh_records.pop();
    for (lfh_off, comp_size_hint, name) in &lfh_records {
        ensure!(
            *lfh_off < last_lfh_offset,
            "Out-of-order MSIX ZIP Local File Header ({lfh_off} >= {last_lfh_offset}) for `{name}`"
        );
        let mut lfh_hdr = [0u8; 30];
        f.seek(SeekFrom::Start(*lfh_off))?;
        f.read_exact(&mut lfh_hdr)?;
        ensure!(
            &lfh_hdr[0..4] == b"PK\x03\x04",
            "Malformed Local File Header at {lfh_off} for `{name}`"
        );
        let lfh_name_len = u16::from_le_bytes(lfh_hdr[26..28].try_into()?) as u64;
        let lfh_extra_len = u16::from_le_bytes(lfh_hdr[28..30].try_into()?) as u64;
        let lfh_comp_32 = u32::from_le_bytes(lfh_hdr[18..22].try_into()?);
        let min_comp = if lfh_comp_32 != u32::MAX {
            u64::from(lfh_comp_32)
        } else if *comp_size_hint != u64::from(u32::MAX) {
            *comp_size_hint
        } else {
            0
        };
        let local_end = lfh_off
            .checked_add(30)
            .and_then(|v| v.checked_add(lfh_name_len))
            .and_then(|v| v.checked_add(lfh_extra_len))
            .and_then(|v| v.checked_add(min_comp))
            .context("Local File Header end offset overflow")?;
        ensure!(
            local_end <= last_lfh_offset,
            "MSIX ZIP Local File Header for `{name}` ({lfh_off}..{local_end}) overlaps or exceeds AppxSignature.p7x ({last_lfh_offset})"
        );
    }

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
/// not prove the embedded certificate is trusted or belongs to the expected publisher. Use
/// [`verify_msix_authenticity`] for full X.509 trust-store and publisher DN verification.
pub fn verify_msix_integrity(path: &Path) -> Result<AuthenticodeDigests> {
    let f = File::open(path)?;
    verify_msix_integrity_reader(f)
}

/// Reader-backed variant of [`verify_msix_integrity`].
pub fn verify_msix_integrity_reader<R: Read + Seek>(mut reader: R) -> Result<AuthenticodeDigests> {
    reader.seek(SeekFrom::Start(0))?;
    let (digests, sig_end_from_zip, block_map) = {
        let mut zip = ZipArchive::new(&mut reader)?;
        let bytes = read_bounded_zip_entry(&mut zip, "AppxSignature.p7x", MAX_P7X_BYTES)?;
        let digests = parse_authenticode_signature(&bytes)?;
        let (sig_end_from_zip, block_map) = verify_zip_metadata_parts(&mut zip, &digests)?;
        (digests, sig_end_from_zip, block_map)
    };
    verify_axcd_and_axpc(&mut reader, &digests, sig_end_from_zip)?;
    reader.seek(SeekFrom::Start(0))?;
    let mut zip = ZipArchive::new(&mut reader)?;
    let _ = verify_zip_block_map(&mut zip, &digests, &block_map)?;
    Ok(digests)
}

/// Alias for [`verify_msix_integrity`].
pub fn read_p7x_from_archive(path: &Path) -> Result<AuthenticodeDigests> {
    verify_msix_integrity(path)
}

/// Verifies an MSIX package's structural integrity, embedded Authenticode CMS signature,
/// optional RFC 3161 timestamp token, X.509 certificate chain (`id-kp-codeSigning` EKU), and
/// `AppxManifest.xml` `Identity/@Publisher` DN against `policy`.
pub fn verify_msix_authenticity(path: &Path, policy: &TrustPolicy) -> Result<VerificationReport> {
    let f = File::open(path)?;
    let mut report = verify_msix_authenticity_reader(f, policy)?;
    report.artifact_path = path.to_path_buf();
    Ok(report)
}

/// Reader-backed variant of [`verify_msix_authenticity`].
pub fn verify_msix_authenticity_reader<R: Read + Seek>(
    mut reader: R,
    policy: &TrustPolicy,
) -> Result<VerificationReport> {
    reader.seek(SeekFrom::Start(0))?;
    let (signer, sig_end_from_zip, block_map, digests) = {
        let mut zip = ZipArchive::new(&mut reader)?;
        let p7x_bytes = read_bounded_zip_entry(&mut zip, "AppxSignature.p7x", MAX_P7X_BYTES)?;
        ensure!(
            p7x_bytes.len() > 4 && p7x_bytes[..4] == P7X_MAGIC_HEADER.to_be_bytes(),
            "Invalid AppxSignature.p7x magic header"
        );
        let cms_der = &p7x_bytes[4..];
        let signer = verify_cms_signed_data_detailed(cms_der, None, false)
            .context("AppxSignature.p7x CMS signature verification failed")?;

        let digests = parse_authenticode_digests_from_cms(cms_der)?;
        let (sig_end_from_zip, block_map) = verify_zip_metadata_parts(&mut zip, &digests)?;
        (signer, sig_end_from_zip, block_map, digests)
    };
    verify_axcd_and_axpc(&mut reader, &digests, sig_end_from_zip)?;
    reader.seek(SeekFrom::Start(0))?;
    let manifest_bytes = {
        let mut zip = ZipArchive::new(&mut reader)?;
        verify_zip_block_map(&mut zip, &digests, &block_map)?
    };

    let mut diagnostics = Vec::new();
    let timestamp = if let Some(ts_der) = signer.timestamp_token_der.as_deref() {
        let ts = verify_tsa_token(ts_der, &signer.signature_bytes, None, policy)
            .context("MSIX Authenticode RFC 3161 timestamp verification failed")?;
        if !ts.tsa_trusted && !matches!(policy, TrustPolicy::IntegrityOnly) {
            diagnostics.push(format!(
                "MSIX RFC 3161 timestamp TSA `{}` is not trusted under TrustPolicy",
                ts.tsa_subject
            ));
        }
        Some(ts)
    } else {
        None
    };

    let leaf_cert = rasn::der::decode::<rasn_pkix::Certificate>(&signer.cert_der)
        .map_err(|e| anyhow::anyhow!("Failed decoding MSIX signer X.509 certificate: {e}"))?;
    let leaf_fp = sha256_lower_hex(&signer.cert_der);
    let key_algorithm = format_spki_key_algorithm(
        leaf_cert
            .tbs_certificate
            .subject_public_key_info
            .algorithm
            .algorithm
            .as_ref(),
    );

    let check_publisher_match = |diagnostics: &mut Vec<String>,
                                 subject_dn: &str|
     -> Result<TrustStatus> {
        let publisher_dn = extract_appx_manifest_publisher(&manifest_bytes)?;
        let leaf_rdns = extract_x509_name_rdns(&leaf_cert.tbs_certificate.subject);
        match rdns_match_windows_publisher(&leaf_rdns, &publisher_dn) {
            Ok(true) => Ok(TrustStatus::Trusted),
            Ok(false) => {
                diagnostics.push(format!(
                        "MSIX publisher mismatch: AppxManifest.xml Identity/@Publisher is `{publisher_dn}`, \
                         but signing certificate Subject DN is `{subject_dn}`"
                    ));
                Ok(TrustStatus::Untrusted)
            }
            Err(err) => {
                diagnostics.push(format!(
                        "Failed parsing AppxManifest.xml Identity/@Publisher DN `{publisher_dn}`: {err:#}"
                    ));
                Ok(TrustStatus::Untrusted)
            }
        }
    };

    let intermediates: Vec<Vec<u8>> = signer
        .chain_der
        .iter()
        .filter(|c| c.as_slice() != signer.cert_der.as_slice())
        .cloned()
        .collect();
    let effective_check_time = match &timestamp {
        Some(ts) if ts.tsa_trusted => {
            let secs = u64::try_from(ts.gen_time_unix)
                .context("MSIX timestamp gen_time_unix is negative")?;
            Some(UNIX_EPOCH + Duration::from_secs(secs))
        }
        _ => None,
    };
    let required_ekus = [OID_EKU_CODE_SIGNING];
    let base_status = evaluate_x509_trust_policy(
        &signer.cert_der,
        &intermediates,
        policy,
        Some(&required_ekus),
        effective_check_time,
        false,
        false,
        &mut diagnostics,
    );
    let trust_status = match (base_status, policy) {
        (TrustStatus::Trusted, TrustPolicy::PinnedFingerprints(_)) => {
            check_publisher_match(&mut diagnostics, &signer.subject_dn)?
        }
        (
            TrustStatus::Trusted,
            TrustPolicy::X509TrustStore {
                require_publisher_match: true,
                ..
            },
        ) => check_publisher_match(&mut diagnostics, &signer.subject_dn)?,
        (status, _) => status,
    };

    Ok(VerificationReport {
        artifact_path: std::path::PathBuf::from("<reader>"),
        verified_integrity: true,
        trust_status,
        signer: Some(VerifiedSigner {
            subject_dn: signer.subject_dn,
            fingerprint_sha256: leaf_fp,
            key_algorithm,
        }),
        timestamp,
        diagnostics,
    })
}

fn sha256_lower_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn format_spki_key_algorithm(oid: &[u32]) -> String {
    const OID_RSA_ENCRYPTION: &[u32] = &[1, 2, 840, 113549, 1, 1, 1];
    const OID_EC_PUBLIC_KEY: &[u32] = &[1, 2, 840, 10045, 2, 1];
    if oid == OID_RSA_ENCRYPTION {
        "RSA".to_string()
    } else if oid == OID_EC_PUBLIC_KEY {
        "ECDSA".to_string()
    } else {
        oid.iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(".")
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
    use base64::Engine;
    use crorust_common::crypto::cms::encode_der_tlv;
    use crorust_common::crypto::identity_keypair::SigningKeyAlgorithm;
    use rasn_pkix::{
        AlgorithmIdentifier, AttributeTypeAndValue, Certificate, Extension, Name,
        RelativeDistinguishedName, SubjectPublicKeyInfo, TbsCertificate, Time, Validity, Version,
    };
    use std::io::{Cursor, Seek, SeekFrom, Write};
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    fn pem_block(label: &str, der: &[u8]) -> String {
        let b64 = BASE64_STANDARD.encode(der);
        let mut out = format!("-----BEGIN {label}-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(chunk).expect("base64 ascii"));
            out.push('\n');
        }
        out.push_str(&format!("-----END {label}-----\n"));
        out
    }

    fn build_x509_name(attrs: &[(&[u32], &str)]) -> Result<Name> {
        let mut rdns = Vec::with_capacity(attrs.len());
        for (oid, val) in attrs {
            let oid_obj = ObjectIdentifier::from(
                Oid::new(oid).ok_or_else(|| anyhow::anyhow!("Invalid OID"))?,
            );
            let val_der = rasn::der::encode(&rasn::types::Utf8String::from(*val))
                .map_err(|e| anyhow::anyhow!("Failed encoding X.509 RDN value: {e}"))?;
            let atv = AttributeTypeAndValue {
                r#type: oid_obj,
                value: Any::new(val_der),
            };
            let mut set = rasn::types::SetOf::new();
            set.insert(atv);
            rdns.push(RelativeDistinguishedName::from(set));
        }
        Ok(Name::RdnSequence(rdns))
    }

    fn build_utc_time(yy_mm_dd_hh_mm_ss_z: &[u8]) -> Result<Time> {
        let s = std::str::from_utf8(yy_mm_dd_hh_mm_ss_z)?;
        let der = encode_der_tlv(0x17, s.as_bytes());
        rasn::der::decode::<Time>(&der)
            .map_err(|e| anyhow::anyhow!("Failed decoding UTCTime `{s}`: {e}"))
    }

    fn build_ext(oid: &[u32], critical: bool, value_der: &[u8]) -> Result<Extension> {
        Ok(Extension {
            extn_id: ObjectIdentifier::from(
                Oid::new(oid).ok_or_else(|| anyhow::anyhow!("Invalid ext OID"))?,
            ),
            critical,
            extn_value: OctetString::from(value_der.to_vec()),
        })
    }

    fn sign_cert_with_rsa_ca(
        serial: u64,
        issuer: &Name,
        subject: &Name,
        spki_der: &[u8],
        extensions: Vec<Extension>,
        ca_kp: &IdentityKeypair,
    ) -> Result<Vec<u8>> {
        let sha256_rsa_alg = AlgorithmIdentifier {
            algorithm: ObjectIdentifier::from(Oid::const_new(&[1, 2, 840, 113549, 1, 1, 11])),
            parameters: Some(Any::new(vec![0x05, 0x00])),
        };
        let spki: SubjectPublicKeyInfo = rasn::der::decode(spki_der)
            .map_err(|e| anyhow::anyhow!("Failed decoding SPKI: {e}"))?;
        let tbs = TbsCertificate {
            version: Version::V3,
            serial_number: rasn::types::Integer::from(serial),
            signature: sha256_rsa_alg.clone(),
            issuer: issuer.clone(),
            validity: Validity {
                not_before: build_utc_time(b"240101000000Z")?,
                not_after: build_utc_time(b"350101000000Z")?,
            },
            subject: subject.clone(),
            subject_public_key_info: spki,
            issuer_unique_id: None,
            subject_unique_id: None,
            extensions: Some(extensions.into()),
        };
        let tbs_der =
            rasn::der::encode(&tbs).map_err(|e| anyhow::anyhow!("Failed encoding TBS: {e}"))?;
        let sig = ca_kp.sign_with_algorithm(SigningKeyAlgorithm::RsaPkcs1v15Sha256, &tbs_der)?;
        let cert = Certificate {
            tbs_certificate: tbs,
            signature_algorithm: sha256_rsa_alg,
            signature_value: rasn::types::BitString::from_slice(&sig),
        };
        rasn::der::encode(&cert).map_err(|e| anyhow::anyhow!("Failed encoding Certificate: {e}"))
    }

    fn build_ca_and_code_signing_leaf(
        leaf_attrs: &[(&[u32], &str)],
    ) -> Result<(Vec<u8>, IdentityKeypair)> {
        let ca_kp = IdentityKeypair::debug_identity();
        let leaf_base = IdentityKeypair::test_ecdsa_p256_identity();

        let ca_name =
            build_x509_name(&[(&[2, 5, 4, 6], "US"), (&[2, 5, 4, 3], "CroRust Test CA")])?;
        let leaf_name = build_x509_name(leaf_attrs)?;

        let ca_exts = vec![
            build_ext(&[2, 5, 29, 19], true, &[0x30, 0x03, 0x01, 0x01, 0xFF])?,
            build_ext(&[2, 5, 29, 15], true, &[0x03, 0x02, 0x02, 0x04])?,
        ];
        let ca_der =
            sign_cert_with_rsa_ca(1, &ca_name, &ca_name, ca_kp.spki_der(), ca_exts, ca_kp)?;
        let ca_pem = pem_block("CERTIFICATE", &ca_der).into_bytes();

        let eku_oid = rasn::der::encode(&ObjectIdentifier::from(
            Oid::new(OID_EKU_CODE_SIGNING).expect("codeSigning OID"),
        ))
        .map_err(|e| anyhow::anyhow!("Failed encoding EKU OID: {e}"))?;
        let eku_seq = encode_der_tlv(0x30, &eku_oid);
        let leaf_exts = vec![
            build_ext(&[2, 5, 29, 15], true, &[0x03, 0x02, 0x07, 0x80])?,
            build_ext(&[2, 5, 29, 37], false, &eku_seq)?,
        ];
        let leaf_der = sign_cert_with_rsa_ca(
            2,
            &ca_name,
            &leaf_name,
            leaf_base.spki_der(),
            leaf_exts,
            ca_kp,
        )?;

        let bundle = format!(
            "{}{}",
            pem_block("CERTIFICATE", &leaf_der),
            pem_block("PRIVATE KEY", leaf_base.private_key_pkcs8_der()),
        );
        let leaf_kp = IdentityKeypair::new(&bundle)?;
        Ok((ca_pem, leaf_kp))
    }

    fn build_signed_fixture_msix(
        path: &Path,
        manifest_publisher: &str,
        blockmap_hash_method: &str,
        signer: &IdentityKeypair,
    ) -> Result<()> {
        let escaped_publisher = manifest_publisher
            .replace('&', "&amp;")
            .replace('"', "&quot;");
        let manifest_xml = format!(
            r#"<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10">
  <Identity Name="CroRust.TestApp" Publisher="{escaped_publisher}" Version="1.0.0.0" ProcessorArchitecture="x64" />
  <Properties><DisplayName>TestApp</DisplayName><PublisherDisplayName>Acme</PublisherDisplayName><Logo>Assets\StoreLogo.png</Logo></Properties>
</Package>"#
        );
        let ct_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="xml" ContentType="application/xml" />
  <Override PartName="/AppxManifest.xml" ContentType="application/vnd.ms-appx.manifest+xml" />
  <Override PartName="/AppxBlockMap.xml" ContentType="application/vnd.ms-appx.blockmap+xml" />
  <Override PartName="/AppxSignature.p7x" ContentType="application/vnd.ms-appx.signature" />
</Types>"#;
        let alg = MsixDigestAlgorithm::from_signer(signer);
        let payload_bytes = b"hello-msix";
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);

        // Measure exact LFH sizes for AppxManifest.xml and payload_1234.bin using a temporary ZIP.
        let mut probe_buf = Cursor::new(Vec::<u8>::new());
        {
            let mut zw = ZipWriter::new(&mut probe_buf);
            zw.start_file("AppxManifest.xml", opts)?;
            zw.write_all(manifest_xml.as_bytes())?;
            zw.start_file("payload_1234.bin", opts)?;
            zw.write_all(payload_bytes)?;
            zw.finish()?;
        }
        probe_buf.seek(SeekFrom::Start(0))?;
        let mut probe_zip = ZipArchive::new(probe_buf)?;
        let manifest_lfh = {
            let e = probe_zip.by_name("AppxManifest.xml")?;
            u32::try_from(e.data_start().unwrap() - e.header_start())?
        };
        let payload_lfh = {
            let e = probe_zip.by_name("payload_1234.bin")?;
            u32::try_from(e.data_start().unwrap() - e.header_start())?
        };

        let mut bm_builder =
            crate::package::block_map::MsixBlockMapBuilder::new_with_algorithm(alg);
        bm_builder.add_stored_entry(
            Path::new("AppxManifest.xml"),
            manifest_xml.as_bytes(),
            manifest_lfh,
        );
        bm_builder.add_stored_entry(Path::new("payload_1234.bin"), payload_bytes, payload_lfh);
        let mut bm_desc = bm_builder.finish();
        bm_desc.hash_method = blockmap_hash_method.to_string();
        let bm_xml = bm_desc.to_xml_string()?;

        let mut buf = Cursor::new(Vec::<u8>::new());
        {
            let mut zw = ZipWriter::new(&mut buf);
            zw.start_file("AppxManifest.xml", opts)?;
            zw.write_all(manifest_xml.as_bytes())?;
            zw.start_file("payload_1234.bin", opts)?;
            zw.write_all(payload_bytes)?;
            zw.start_file("AppxBlockMap.xml", opts)?;
            zw.write_all(bm_xml.as_bytes())?;
            zw.start_file("[Content_Types].xml", opts)?;
            zw.write_all(ct_xml.as_bytes())?;
            zw.finish()?;
        }

        buf.seek(SeekFrom::Start(0))?;
        let loc = crorust_common::CentralDirectoryLocator::new(&mut buf)?;
        let raw_pre_sig = buf.into_inner();
        let cd_start = loc.cd_start as usize;

        let digests = AuthenticodeDigests {
            algorithm: alg,
            axci: None,
            axbm: alg.hash_bytes(bm_xml.as_bytes()),
            axct: alg.hash_bytes(ct_xml.as_bytes()),
            axcd: alg.hash_bytes(&raw_pre_sig[cd_start..]),
            axpc: alg.hash_bytes(&raw_pre_sig[..cd_start]),
        };
        let p7x = compute_authenticode_envelope(signer, &digests)?;

        let mut out_cursor = Cursor::new(raw_pre_sig);
        {
            let mut zw = ZipWriter::new_append(&mut out_cursor)?;
            zw.start_file("AppxSignature.p7x", opts)?;
            zw.write_all(&p7x)?;
            zw.finish()?;
        }
        std::fs::write(path, out_cursor.into_inner())?;
        Ok(())
    }

    #[test]
    fn test_msix_authenticity_valid_publisher_and_ca() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let msix_path = dir.path().join("valid.msix");
        let publisher = r#"CN=Test, O="Acme, Inc.", ST=WA, C=US"#;
        let (ca_pem, leaf_kp) = build_ca_and_code_signing_leaf(&[
            (&[2, 5, 4, 6], "US"),
            (&[2, 5, 4, 8], "WA"),
            (&[2, 5, 4, 10], "Acme, Inc."),
            (&[2, 5, 4, 3], "Test"),
        ])?;

        build_signed_fixture_msix(
            &msix_path,
            publisher,
            MsixDigestAlgorithm::Sha256.hash_method_uri(),
            &leaf_kp,
        )?;

        let digests = verify_msix_integrity(&msix_path)?;
        assert_eq!(digests.algorithm, MsixDigestAlgorithm::Sha256);

        let policy = TrustPolicy::X509TrustStore {
            roots_pem: vec![ca_pem],
            check_time: Some(UNIX_EPOCH + Duration::from_secs(1_767_225_600)),
            clock_skew: Duration::from_secs(60),
            require_publisher_match: true,
        };
        let report = verify_msix_authenticity(&msix_path, &policy)?;
        assert!(report.verified_integrity);
        assert_eq!(report.trust_status, TrustStatus::Trusted);
        assert_eq!(
            report.signer.as_ref().map(|s| s.key_algorithm.as_str()),
            Some("ECDSA")
        );
        Ok(())
    }

    #[test]
    fn test_msix_authenticity_rejects_mismatched_publisher() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let msix_path = dir.path().join("mismatch_pub.msix");
        let (ca_pem, leaf_kp) = build_ca_and_code_signing_leaf(&[
            (&[2, 5, 4, 6], "US"),
            (&[2, 5, 4, 8], "WA"),
            (&[2, 5, 4, 10], "Acme, Inc."),
            (&[2, 5, 4, 3], "Test"),
        ])?;

        build_signed_fixture_msix(
            &msix_path,
            r#"CN=Evil, O="Other Corp", ST=CA, C=US"#,
            MsixDigestAlgorithm::Sha256.hash_method_uri(),
            &leaf_kp,
        )?;

        let policy = TrustPolicy::X509TrustStore {
            roots_pem: vec![ca_pem],
            check_time: Some(UNIX_EPOCH + Duration::from_secs(1_767_225_600)),
            clock_skew: Duration::from_secs(60),
            require_publisher_match: true,
        };
        let report = verify_msix_authenticity(&msix_path, &policy)?;
        assert!(report.verified_integrity);
        assert_eq!(report.trust_status, TrustStatus::Untrusted);
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.contains("publisher mismatch")),
            "expected publisher mismatch diagnostic, got: {:?}",
            report.diagnostics
        );
        Ok(())
    }

    #[test]
    fn test_msix_authenticity_rejects_untrusted_ca() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let msix_path = dir.path().join("untrusted_ca.msix");
        let publisher = r#"CN=Test, O="Acme, Inc.", ST=WA, C=US"#;
        let (_ca_pem, leaf_kp) = build_ca_and_code_signing_leaf(&[
            (&[2, 5, 4, 6], "US"),
            (&[2, 5, 4, 8], "WA"),
            (&[2, 5, 4, 10], "Acme, Inc."),
            (&[2, 5, 4, 3], "Test"),
        ])?;

        build_signed_fixture_msix(
            &msix_path,
            publisher,
            MsixDigestAlgorithm::Sha256.hash_method_uri(),
            &leaf_kp,
        )?;

        // Trust store contains an unrelated cert, not the signing CA.
        let unrelated_root = pem_block(
            "CERTIFICATE",
            IdentityKeypair::test_ecdsa_p384_identity().leaf_certificate_der(),
        )
        .into_bytes();
        let policy = TrustPolicy::X509TrustStore {
            roots_pem: vec![unrelated_root],
            check_time: Some(UNIX_EPOCH + Duration::from_secs(1_767_225_600)),
            clock_skew: Duration::from_secs(60),
            require_publisher_match: true,
        };
        let report = verify_msix_authenticity(&msix_path, &policy)?;
        assert!(report.verified_integrity);
        assert_eq!(report.trust_status, TrustStatus::Untrusted);
        assert!(!report.diagnostics.is_empty());
        Ok(())
    }

    #[test]
    fn test_msix_integrity_rejects_duplicate_zip_entry() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let msix_path = dir.path().join("dup_entry.msix");
        let publisher = r#"CN=Test, O="Acme, Inc.", ST=WA, C=US"#;
        let (ca_pem, leaf_kp) = build_ca_and_code_signing_leaf(&[
            (&[2, 5, 4, 6], "US"),
            (&[2, 5, 4, 8], "WA"),
            (&[2, 5, 4, 10], "Acme, Inc."),
            (&[2, 5, 4, 3], "Test"),
        ])?;

        build_signed_fixture_msix(
            &msix_path,
            publisher,
            MsixDigestAlgorithm::Sha256.hash_method_uri(),
            &leaf_kp,
        )?;

        // Rename `payload_1234.bin` (16 bytes) in the Central Directory to `AppxManifest.xml` (16 bytes)
        // so the Central Directory contains a duplicate entry name.
        let mut raw = std::fs::read(&msix_path)?;
        let mut cursor = Cursor::new(&raw);
        let loc = crorust_common::CentralDirectoryLocator::new(&mut cursor)?;
        let cd_start = loc.cd_start as usize;
        let cd_end = cd_start + loc.cd_size as usize;
        let needle = b"payload_1234.bin";
        let rel_idx = raw[cd_start..cd_end]
            .windows(needle.len())
            .position(|w| w == needle)
            .expect("payload_1234.bin in Central Directory");
        raw[cd_start + rel_idx..cd_start + rel_idx + needle.len()]
            .copy_from_slice(b"AppxManifest.xml");
        std::fs::write(&msix_path, &raw)?;

        let err = verify_msix_integrity(&msix_path).unwrap_err();
        assert!(
            format!("{err:#}").contains("duplicate ZIP entry"),
            "unexpected error: {err:#}"
        );

        let policy = TrustPolicy::X509TrustStore {
            roots_pem: vec![ca_pem],
            check_time: Some(UNIX_EPOCH + Duration::from_secs(1_767_225_600)),
            clock_skew: Duration::from_secs(60),
            require_publisher_match: true,
        };
        assert!(verify_msix_authenticity(&msix_path, &policy).is_err());
        Ok(())
    }

    #[test]
    fn test_msix_integrity_rejects_blockmap_hash_method_mismatch() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let msix_path = dir.path().join("hash_method_mismatch.msix");
        let publisher = r#"CN=Test, O="Acme, Inc.", ST=WA, C=US"#;
        let (ca_pem, leaf_kp) = build_ca_and_code_signing_leaf(&[
            (&[2, 5, 4, 6], "US"),
            (&[2, 5, 4, 8], "WA"),
            (&[2, 5, 4, 10], "Acme, Inc."),
            (&[2, 5, 4, 3], "Test"),
        ])?;

        // Sign with SHA-256 while AppxBlockMap.xml declares SHA-384 HashMethod.
        build_signed_fixture_msix(
            &msix_path,
            publisher,
            MsixDigestAlgorithm::Sha384.hash_method_uri(),
            &leaf_kp,
        )?;

        let err = verify_msix_integrity(&msix_path).unwrap_err();
        assert!(
            format!("{err:#}").contains("HashMethod"),
            "unexpected error: {err:#}"
        );

        let policy = TrustPolicy::X509TrustStore {
            roots_pem: vec![ca_pem],
            check_time: Some(UNIX_EPOCH + Duration::from_secs(1_767_225_600)),
            clock_skew: Duration::from_secs(60),
            require_publisher_match: true,
        };
        assert!(verify_msix_authenticity(&msix_path, &policy).is_err());
        Ok(())
    }

    #[test]
    fn verify_msix_authenticity_accepts_sha384_p384_blockmap() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let msix_path = dir.path().join("p384_sha384.msix");
        let p384_kp = IdentityKeypair::test_ecdsa_p384_identity();
        let publisher = crate::package::format_windows_x500_dn(
            &p384_kp.x509_certificate().tbs_certificate.subject,
        );

        build_signed_fixture_msix(
            &msix_path,
            &publisher,
            MsixDigestAlgorithm::Sha384.hash_method_uri(),
            &p384_kp,
        )?;

        let digests = verify_msix_integrity(&msix_path)?;
        assert_eq!(digests.algorithm, MsixDigestAlgorithm::Sha384);

        let fp = sha256_lower_hex(&p384_kp.certificate_chain_der()[0]);
        let report =
            verify_msix_authenticity(&msix_path, &TrustPolicy::PinnedFingerprints(vec![fp]))?;
        assert!(report.verified_integrity);
        assert_eq!(report.trust_status, TrustStatus::Trusted);
        Ok(())
    }

    #[test]
    fn verify_msix_rejects_corrupted_block_hash_wrong_size_or_missing_file() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let signer = IdentityKeypair::debug_identity();
        let publisher = "CN=CroRust Debug";

        // 1. Corrupt <Block Hash="..."> and re-sign with valid AXBM/AXCD/AXPC.
        let msix_bad_hash = dir.path().join("bad_hash.msix");
        let manifest_xml = format!(
            r#"<?xml version="1.0" encoding="utf-8"?><Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10"><Identity Name="CroRust.TestApp" Publisher="{publisher}" Version="1.0.0.0" ProcessorArchitecture="x64" /></Package>"#
        );
        let ct_xml = r#"<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="xml" ContentType="application/xml" /><Override PartName="/AppxManifest.xml" ContentType="application/vnd.ms-appx.manifest+xml" /><Override PartName="/AppxBlockMap.xml" ContentType="application/vnd.ms-appx.blockmap+xml" /><Override PartName="/AppxSignature.p7x" ContentType="application/vnd.ms-appx.signature" /></Types>"#;
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        let payload = b"hello-msix";

        let mut probe = Cursor::new(Vec::<u8>::new());
        {
            let mut zw = ZipWriter::new(&mut probe);
            zw.start_file("AppxManifest.xml", opts)?;
            zw.write_all(manifest_xml.as_bytes())?;
            zw.start_file("payload_1234.bin", opts)?;
            zw.write_all(payload)?;
            zw.finish()?;
        }
        probe.seek(SeekFrom::Start(0))?;
        let mut pz = ZipArchive::new(probe)?;
        let m_lfh = {
            let e = pz.by_name("AppxManifest.xml")?;
            u32::try_from(e.data_start().unwrap() - e.header_start())?
        };
        let p_lfh = {
            let e = pz.by_name("payload_1234.bin")?;
            u32::try_from(e.data_start().unwrap() - e.header_start())?
        };

        let alg = MsixDigestAlgorithm::Sha256;
        let mut bm_builder =
            crate::package::block_map::MsixBlockMapBuilder::new_with_algorithm(alg);
        bm_builder.add_stored_entry(
            Path::new("AppxManifest.xml"),
            manifest_xml.as_bytes(),
            m_lfh,
        );
        bm_builder.add_stored_entry(Path::new("payload_1234.bin"), payload, p_lfh);
        let mut bm_desc = bm_builder.finish();
        bm_desc.files[1].blocks[0].hash = BASE64_STANDARD.encode([0u8; 32]);
        let bm_xml = bm_desc.to_xml_string()?;

        let mut buf = Cursor::new(Vec::<u8>::new());
        {
            let mut zw = ZipWriter::new(&mut buf);
            zw.start_file("AppxManifest.xml", opts)?;
            zw.write_all(manifest_xml.as_bytes())?;
            zw.start_file("payload_1234.bin", opts)?;
            zw.write_all(payload)?;
            zw.start_file("AppxBlockMap.xml", opts)?;
            zw.write_all(bm_xml.as_bytes())?;
            zw.start_file("[Content_Types].xml", opts)?;
            zw.write_all(ct_xml.as_bytes())?;
            zw.finish()?;
        }
        buf.seek(SeekFrom::Start(0))?;
        let loc = crorust_common::CentralDirectoryLocator::new(&mut buf)?;
        let raw_pre_sig = buf.into_inner();
        let cd_start = loc.cd_start as usize;
        let digests = AuthenticodeDigests {
            algorithm: alg,
            axci: None,
            axbm: alg.hash_bytes(bm_xml.as_bytes()),
            axct: alg.hash_bytes(ct_xml.as_bytes()),
            axcd: alg.hash_bytes(&raw_pre_sig[cd_start..]),
            axpc: alg.hash_bytes(&raw_pre_sig[..cd_start]),
        };
        let p7x = compute_authenticode_envelope(signer, &digests)?;
        let mut out_cursor = Cursor::new(raw_pre_sig);
        {
            let mut zw = ZipWriter::new_append(&mut out_cursor)?;
            zw.start_file("AppxSignature.p7x", opts)?;
            zw.write_all(&p7x)?;
            zw.finish()?;
        }
        std::fs::write(&msix_bad_hash, out_cursor.into_inner())?;
        let err = verify_msix_integrity(&msix_bad_hash).unwrap_err();
        assert!(format!("{err:#}").contains("hash mismatch"), "{err:#}");

        // 2. Empty <BlockMap/> when payload_1234.bin is in ZIP -> Err (missing from AppxBlockMap.xml).
        let msix_empty_bm = dir.path().join("empty_bm.msix");
        let empty_bm = r#"<?xml version="1.0" encoding="UTF-8"?><BlockMap xmlns="http://schemas.microsoft.com/appx/2010/blockmap" HashMethod="http://www.w3.org/2001/04/xmlenc#sha256"></BlockMap>"#;
        let mut buf2 = Cursor::new(Vec::<u8>::new());
        {
            let mut zw = ZipWriter::new(&mut buf2);
            zw.start_file("AppxManifest.xml", opts)?;
            zw.write_all(manifest_xml.as_bytes())?;
            zw.start_file("payload_1234.bin", opts)?;
            zw.write_all(payload)?;
            zw.start_file("AppxBlockMap.xml", opts)?;
            zw.write_all(empty_bm.as_bytes())?;
            zw.start_file("[Content_Types].xml", opts)?;
            zw.write_all(ct_xml.as_bytes())?;
            zw.finish()?;
        }
        buf2.seek(SeekFrom::Start(0))?;
        let loc2 = crorust_common::CentralDirectoryLocator::new(&mut buf2)?;
        let raw2 = buf2.into_inner();
        let cd2 = loc2.cd_start as usize;
        let digests2 = AuthenticodeDigests {
            algorithm: alg,
            axci: None,
            axbm: alg.hash_bytes(empty_bm.as_bytes()),
            axct: alg.hash_bytes(ct_xml.as_bytes()),
            axcd: alg.hash_bytes(&raw2[cd2..]),
            axpc: alg.hash_bytes(&raw2[..cd2]),
        };
        let p7x2 = compute_authenticode_envelope(signer, &digests2)?;
        let mut out2 = Cursor::new(raw2);
        {
            let mut zw = ZipWriter::new_append(&mut out2)?;
            zw.start_file("AppxSignature.p7x", opts)?;
            zw.write_all(&p7x2)?;
            zw.finish()?;
        }
        std::fs::write(&msix_empty_bm, out2.into_inner())?;
        let err2 = verify_msix_integrity(&msix_empty_bm).unwrap_err();
        assert!(
            format!("{err2:#}").contains("missing from AppxBlockMap.xml"),
            "{err2:#}"
        );
        Ok(())
    }

    #[test]
    fn verify_msix_rejects_out_of_order_lfh_after_signature() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let msix_path = dir.path().join("ooo_lfh.msix");
        let signer = IdentityKeypair::debug_identity();
        build_signed_fixture_msix(
            &msix_path,
            "CN=CroRust Debug",
            MsixDigestAlgorithm::Sha256.hash_method_uri(),
            signer,
        )?;

        // Point payload_1234.bin's CDH LFH offset to >= AppxSignature.p7x's LFH offset.
        let mut raw = std::fs::read(&msix_path)?;
        let mut cursor = Cursor::new(&raw);
        let loc = crorust_common::CentralDirectoryLocator::new(&mut cursor)?;
        let cd_start = loc.cd_start as usize;
        let cd_end = cd_start + loc.cd_size as usize;
        let needle = b"payload_1234.bin";
        let name_pos = cd_start
            + raw[cd_start..cd_end]
                .windows(needle.len())
                .position(|w| w == needle)
                .unwrap();
        let cdh_start = name_pos - 46;
        // Overwrite LFH offset (cdh_start + 42..46) with loc.cd_start as u32 (after AppxSignature.p7x).
        raw[cdh_start + 42..cdh_start + 46].copy_from_slice(&(loc.cd_start as u32).to_le_bytes());
        std::fs::write(&msix_path, &raw)?;

        assert!(verify_msix_integrity(&msix_path).is_err());
        Ok(())
    }

    #[test]
    fn verify_msix_rejects_case_colliding_zip_entries() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let msix_path = dir.path().join("case_collide.msix");
        let signer = IdentityKeypair::debug_identity();
        build_signed_fixture_msix(
            &msix_path,
            "CN=CroRust Debug",
            MsixDigestAlgorithm::Sha256.hash_method_uri(),
            signer,
        )?;

        // Rename `payload_1234.bin` (16 bytes) in CD to `appxmanifest.xml` (16 bytes, case-colliding).
        let mut raw = std::fs::read(&msix_path)?;
        let mut cursor = Cursor::new(&raw);
        let loc = crorust_common::CentralDirectoryLocator::new(&mut cursor)?;
        let cd_start = loc.cd_start as usize;
        let cd_end = cd_start + loc.cd_size as usize;
        let needle = b"payload_1234.bin";
        let rel_idx = raw[cd_start..cd_end]
            .windows(needle.len())
            .position(|w| w == needle)
            .unwrap();
        raw[cd_start + rel_idx..cd_start + rel_idx + needle.len()]
            .copy_from_slice(b"appxmanifest.xml");
        std::fs::write(&msix_path, &raw)?;

        let err = verify_msix_integrity(&msix_path).unwrap_err();
        assert!(
            format!("{err:#}").contains("duplicate ZIP entry"),
            "{err:#}"
        );
        Ok(())
    }

    #[test]
    fn verify_msix_rejects_unauthenticated_code_integrity_cat() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let msix_path = dir.path().join("unauth_ci.msix");
        let signer = IdentityKeypair::debug_identity();
        let publisher = "CN=CroRust Debug";
        let manifest_xml = format!(
            r#"<?xml version="1.0" encoding="utf-8"?><Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10"><Identity Name="CroRust.TestApp" Publisher="{publisher}" Version="1.0.0.0" ProcessorArchitecture="x64" /></Package>"#
        );
        let ct_xml = r#"<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="xml" ContentType="application/xml" /><Override PartName="/AppxManifest.xml" ContentType="application/vnd.ms-appx.manifest+xml" /><Override PartName="/AppxBlockMap.xml" ContentType="application/vnd.ms-appx.blockmap+xml" /><Override PartName="/AppxSignature.p7x" ContentType="application/vnd.ms-appx.signature" /></Types>"#;
        let bm_xml = r#"<?xml version="1.0" encoding="UTF-8"?><BlockMap xmlns="http://schemas.microsoft.com/appx/2010/blockmap" HashMethod="http://www.w3.org/2001/04/xmlenc#sha256"></BlockMap>"#;

        let alg = MsixDigestAlgorithm::Sha256;
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        let mut buf = Cursor::new(Vec::<u8>::new());
        {
            let mut zw = ZipWriter::new(&mut buf);
            zw.start_file("AppxManifest.xml", opts)?;
            zw.write_all(manifest_xml.as_bytes())?;
            zw.start_file("AppxMetadata/CodeIntegrity.cat", opts)?;
            zw.write_all(b"unauthenticated-cat")?;
            zw.start_file("AppxBlockMap.xml", opts)?;
            zw.write_all(bm_xml.as_bytes())?;
            zw.start_file("[Content_Types].xml", opts)?;
            zw.write_all(ct_xml.as_bytes())?;
            zw.finish()?;
        }
        buf.seek(SeekFrom::Start(0))?;
        let loc = crorust_common::CentralDirectoryLocator::new(&mut buf)?;
        let raw_pre_sig = buf.into_inner();
        let cd_start = loc.cd_start as usize;
        let digests = AuthenticodeDigests {
            algorithm: alg,
            axci: None, // Omit AXCI even though CodeIntegrity.cat is in the ZIP!
            axbm: alg.hash_bytes(bm_xml.as_bytes()),
            axct: alg.hash_bytes(ct_xml.as_bytes()),
            axcd: alg.hash_bytes(&raw_pre_sig[cd_start..]),
            axpc: alg.hash_bytes(&raw_pre_sig[..cd_start]),
        };
        let p7x = compute_authenticode_envelope(signer, &digests)?;
        let mut out_cursor = Cursor::new(raw_pre_sig);
        {
            let mut zw = ZipWriter::new_append(&mut out_cursor)?;
            zw.start_file("AppxSignature.p7x", opts)?;
            zw.write_all(&p7x)?;
            zw.finish()?;
        }
        std::fs::write(&msix_path, out_cursor.into_inner())?;

        let err = verify_msix_integrity(&msix_path).unwrap_err();
        assert!(
            format!("{err:#}").contains("unauthenticated AppxMetadata/CodeIntegrity.cat"),
            "{err:#}"
        );
        Ok(())
    }

    #[test]
    fn test_msix_expired_cert_untrusted_tsa_yields_untrusted() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let msix_path = dir.path().join("expired_untrusted_tsa.msix");
        let (ca_pem, leaf_kp) = build_ca_and_code_signing_leaf(&[
            (&[2, 5, 4, 6], "US"),
            (&[2, 5, 4, 8], "WA"),
            (&[2, 5, 4, 10], "Acme, Inc."),
            (&[2, 5, 4, 3], "Test"),
        ])?;

        // Build an MSIX signed with a self-signed TSA token (not in `ca_pem`).
        let mut manifest = crate::package::WindowsPackageManifestDocument::default();
        manifest.identity.name = Some("CroRust.ExpiredTsaTest".into());
        manifest.identity.version = Some("1.0.0.0".into());
        let mut container =
            crate::package::WindowsPackageContainer::new(msix_path.clone(), manifest, true)?;
        container.add_data(
            Path::new("app.exe"),
            b"MZ\x90\x00",
            crorust_common::ArchiveEntryOptions::Compressed,
        )?;

        let tsa_base = IdentityKeypair::debug_identity();
        let tsa_name = build_x509_name(&[(&[2, 5, 4, 3], "Untrusted Mock TSA")])?;
        let eku_ts_oid = rasn::der::encode(&ObjectIdentifier::from(
            Oid::new(&[1, 3, 6, 1, 5, 5, 7, 3, 8]).expect("timeStamping OID"),
        ))
        .map_err(|e| anyhow::anyhow!("Failed encoding TSA EKU OID: {e}"))?;
        let tsa_exts = vec![
            build_ext(&[2, 5, 29, 15], true, &[0x03, 0x02, 0x07, 0x80])?,
            build_ext(&[2, 5, 29, 37], true, &encode_der_tlv(0x30, &eku_ts_oid))?,
        ];
        let tsa_cert_der = sign_cert_with_rsa_ca(
            99,
            &tsa_name,
            &tsa_name,
            tsa_base.spki_der(),
            tsa_exts,
            tsa_base,
        )?;
        let tsa_bundle = format!(
            "{}{}",
            pem_block("CERTIFICATE", &tsa_cert_der),
            pem_block("PRIVATE KEY", tsa_base.private_key_pkcs8_der()),
        );
        let tsa_kp = IdentityKeypair::new(&tsa_bundle)?;
        let mut tsa_cb = |tsq_der: &[u8]| -> Result<Vec<u8>> {
            fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
                let mut out = vec![tag];
                if body.len() < 128 {
                    out.push(body.len() as u8);
                } else if body.len() < 256 {
                    out.push(0x81);
                    out.push(body.len() as u8);
                } else {
                    out.push(0x82);
                    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
                }
                out.extend_from_slice(body);
                out
            }
            fn split_tlv(input: &[u8]) -> (&[u8], &[u8]) {
                let lb = input[1];
                let (h, v) = if lb & 0x80 == 0 {
                    (2, lb as usize)
                } else {
                    let n = (lb & 0x7f) as usize;
                    let mut l = 0usize;
                    for &b in &input[2..2 + n] {
                        l = (l << 8) | (b as usize);
                    }
                    (2 + n, l)
                };
                (&input[..h + v], &input[h + v..])
            }
            let req_body = cms_strip_der_tlv_header(tsq_der)?;
            let (_ver, rest) = split_tlv(req_body);
            let (msg_imprint_tlv, rest) = split_tlv(rest);
            let (nonce_tlv, _rest) = split_tlv(rest);
            let mut tst_info_body = Vec::new();
            tst_info_body.extend_from_slice(&[0x02, 0x01, 0x01]);
            tst_info_body.extend_from_slice(&[0x06, 0x03, 0x2a, 0x03, 0x04]);
            tst_info_body.extend_from_slice(msg_imprint_tlv);
            tst_info_body.extend_from_slice(&[0x02, 0x01, 0x01]);
            tst_info_body.extend_from_slice(&der_tlv(0x18, b"20260101000000Z"));
            tst_info_body.extend_from_slice(nonce_tlv);
            let tst_info_der = der_tlv(0x30, &tst_info_body);
            // id-aa-signingCertificateV2 (1.2.840.113549.1.9.16.2.47)
            let tsa_cert_hash = Sha256::digest(tsa_kp.certificate_der());
            let ess_cert_id_v2 = der_tlv(0x30, &der_tlv(0x04, &tsa_cert_hash));
            let signing_cert_v2 = der_tlv(0x30, &der_tlv(0x30, &ess_cert_id_v2));
            let mut attr_body = der_tlv(
                0x06,
                &[
                    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x02, 0x2f,
                ],
            );
            attr_body.extend_from_slice(&der_tlv(0x31, &signing_cert_v2));
            let signing_cert_v2_attr = der_tlv(0x30, &attr_body);
            let tst_cms = CmsSignedDataBuilder {
                signer: &tsa_kp,
                algorithm: crorust_common::crypto::identity_keypair::SigningKeyAlgorithm::RsaPkcs1v15Sha256,
                content_type_oid: &[1, 2, 840, 113549, 1, 9, 16, 1, 4],
                content_mode: CmsContentMode::AttachedRfc5652OctetString { data: &tst_info_der },
                rsa_oid_mode: RsaCmsSigOidMode::Sha256WithRsa,
                extra_signed_attrs: Vec::new(),
                timestamp_attr_oid: None,
            }
            .build_der_with_extras(None, &[signing_cert_v2_attr], &[])?;
            let mut resp_body = Vec::new();
            resp_body.extend_from_slice(&der_tlv(0x30, &[0x02, 0x01, 0x00]));
            resp_body.extend_from_slice(&tst_cms);
            Ok(der_tlv(0x30, &resp_body))
        };
        container.finalize_package_with_tsa(Some(leaf_kp), Some(&mut tsa_cb))?;

        // Check at year ~2096 (past leaf cert's notAfter) with only `ca_pem` trusted;
        // because TSA is untrusted, effective_check_time must stay at 2096 and yield Untrusted.
        let policy = TrustPolicy::X509TrustStore {
            roots_pem: vec![ca_pem],
            check_time: Some(UNIX_EPOCH + Duration::from_secs(4_000_000_000)),
            clock_skew: Duration::from_secs(60),
            require_publisher_match: true,
        };
        let report = verify_msix_authenticity(&msix_path, &policy)?;
        assert_eq!(report.trust_status, TrustStatus::Untrusted);
        assert!(
            report.timestamp.as_ref().is_some_and(|ts| !ts.tsa_trusted),
            "expected untrusted TSA timestamp"
        );
        Ok(())
    }

    #[test]
    fn test_msix_pinned_fingerprints_rejects_publisher_mismatch() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let msix_path = dir.path().join("pinned_mismatch.msix");
        let (_ca_pem, leaf_kp) = build_ca_and_code_signing_leaf(&[
            (&[2, 5, 4, 6], "US"),
            (&[2, 5, 4, 8], "WA"),
            (&[2, 5, 4, 10], "Acme, Inc."),
            (&[2, 5, 4, 3], "Test"),
        ])?;

        build_signed_fixture_msix(
            &msix_path,
            "CN=Evil, O=Evil Corp, C=US",
            MsixDigestAlgorithm::Sha256.hash_method_uri(),
            &leaf_kp,
        )?;

        let fp = sha256_lower_hex(leaf_kp.certificate_der());
        let policy = TrustPolicy::PinnedFingerprints(vec![fp]);
        let report = verify_msix_authenticity(&msix_path, &policy)?;
        assert_eq!(report.trust_status, TrustStatus::Untrusted);
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.contains("publisher mismatch")),
            "expected publisher mismatch diagnostic, got: {:?}",
            report.diagnostics
        );
        Ok(())
    }

    #[test]
    fn test_msix_skewed_block_size_fails_per_block_deflate_check() -> Result<()> {
        use zip::CompressionMethod;

        let dir = tempfile::tempdir()?;
        let msix_path = dir.path().join("skewed_blocks.msix");
        let signer = IdentityKeypair::debug_identity();

        // Create a compressible 130 KiB payload (3 blocks: 64 KiB, 64 KiB, 2 KiB).
        let mut payload = Vec::with_capacity(130 * 1024);
        for i in 0..(130 * 1024) {
            payload.push(((i * 7 + (i >> 8)) & 0xFF) as u8);
        }

        let mut manifest = crate::package::WindowsPackageManifestDocument::default();
        manifest.identity.name = Some("CroRust.SkewTest".into());
        manifest.identity.version = Some("1.0.0.0".into());
        let mut container =
            crate::package::WindowsPackageContainer::new(msix_path.clone(), manifest, true)?;
        container.add_data(
            Path::new("big.bin"),
            &payload,
            crorust_common::ArchiveEntryOptions::Compressed,
        )?;
        container.finalize_package(Some(signer.clone()))?;

        // Extract entries and skew block 0 / block 1 @Size by +2 / -2 while keeping sum identical.
        let mut in_zip = ZipArchive::new(File::open(&msix_path)?)?;
        let mut bm_bytes = Vec::new();
        in_zip
            .by_name("AppxBlockMap.xml")?
            .read_to_end(&mut bm_bytes)?;
        let mut bm_desc = MsixBlockMapDescriptor::from_xml(&bm_bytes)?;
        let big_file = bm_desc
            .files
            .iter_mut()
            .find(|f| f.name == "big.bin")
            .expect("big.bin in block map");
        assert!(big_file.blocks.len() >= 2);
        let b0 = big_file.blocks[0].size.unwrap();
        let b1 = big_file.blocks[1].size.unwrap();
        assert!(b1 > 2);
        big_file.blocks[0].size = Some(b0 + 2);
        big_file.blocks[1].size = Some(b1 - 2);
        let skewed_bm_xml = bm_desc.to_xml_string()?;

        let mut ct_bytes = Vec::new();
        in_zip
            .by_name("[Content_Types].xml")?
            .read_to_end(&mut ct_bytes)?;
        let mut manifest_bytes = Vec::new();
        in_zip
            .by_name("AppxManifest.xml")?
            .read_to_end(&mut manifest_bytes)?;
        drop(in_zip);

        // Re-pack using raw compressed big.bin + skewed AppxBlockMap.xml and valid AXBM/AXCT/AXCD/AXPC.
        let skewed_path = dir.path().join("skewed_blocks_out.msix");
        let mut raw_zip = ZipArchive::new(File::open(&msix_path)?)?;
        let mut writer = crate::package::msix_zip::MsixZipWriter::create(&skewed_path)?;
        let alg = MsixDigestAlgorithm::Sha256;
        for idx in 0..raw_zip.len() {
            let mut e = raw_zip.by_index_raw(idx)?;
            let name = e.name()?.to_string();
            if name == "AppxSignature.p7x"
                || name == "AppxBlockMap.xml"
                || name == "[Content_Types].xml"
            {
                continue;
            }
            let method = match e.compression() {
                CompressionMethod::Stored => crate::package::msix_zip::ZIP_METHOD_STORED,
                CompressionMethod::Deflated => crate::package::msix_zip::ZIP_METHOD_DEFLATED,
                _ => unreachable!(),
            };
            let crc = e.crc32();
            let uncomp = e.size() as u32;
            let mut raw_payload = Vec::new();
            e.read_to_end(&mut raw_payload)?;
            writer.write_raw_entry(&name, method, crc, uncomp, &raw_payload)?;
        }
        drop(raw_zip);

        let mut crc_bm = flate2::Crc::new();
        crc_bm.update(skewed_bm_xml.as_bytes());
        writer.write_raw_entry(
            "AppxBlockMap.xml",
            crate::package::msix_zip::ZIP_METHOD_STORED,
            crc_bm.sum(),
            skewed_bm_xml.len() as u32,
            skewed_bm_xml.as_bytes(),
        )?;
        let mut crc_ct = flate2::Crc::new();
        crc_ct.update(&ct_bytes);
        writer.write_raw_entry(
            "[Content_Types].xml",
            crate::package::msix_zip::ZIP_METHOD_STORED,
            crc_ct.sum(),
            ct_bytes.len() as u32,
            &ct_bytes,
        )?;

        let (axpc, axcd) = writer.compute_axpc_axcd_with_algorithm(alg)?;
        let digests = AuthenticodeDigests {
            algorithm: alg,
            axci: None,
            axbm: alg.hash_bytes(skewed_bm_xml.as_bytes()),
            axct: alg.hash_bytes(&ct_bytes),
            axcd,
            axpc,
        };
        let p7x = compute_authenticode_envelope(signer, &digests)?;
        let mut crc_p7x = flate2::Crc::new();
        crc_p7x.update(&p7x);
        writer.write_raw_entry(
            "AppxSignature.p7x",
            crate::package::msix_zip::ZIP_METHOD_STORED,
            crc_p7x.sum(),
            p7x.len() as u32,
            &p7x,
        )?;
        let _ = writer.finish_into_file()?;
        let _ = manifest_bytes.len();

        let err = verify_msix_integrity(&skewed_path)
            .expect_err("skewed block boundary must fail per-block deflate verification");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("Deflate")
                || msg.contains("hash mismatch")
                || msg.contains("exceeds 64 KiB"),
            "unexpected error: {msg}"
        );
        Ok(())
    }

    #[test]
    fn test_debug_key_publisher_mismatch_and_reversed_rdn_yield_untrusted() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let signer = IdentityKeypair::debug_identity();
        let debug_fp = sha256_lower_hex(signer.certificate_der());
        let policy = TrustPolicy::PinnedFingerprints(vec![debug_fp]);

        // 1. Mismatched Publisher on a debug-signed MSIX must yield Untrusted, never DebugKey.
        let wrong_pub_path = dir.path().join("debug_wrong_pub.msix");
        build_signed_fixture_msix(
            &wrong_pub_path,
            "CN=Wrong",
            MsixDigestAlgorithm::Sha256.hash_method_uri(),
            signer,
        )?;
        let report = verify_msix_authenticity_reader(File::open(&wrong_pub_path)?, &policy)?;
        assert!(report.verified_integrity);
        assert_eq!(
            report.trust_status,
            TrustStatus::Untrusted,
            "publisher mismatch on debug-signed MSIX must never be masked as DebugKey"
        );
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.contains("publisher mismatch")),
            "expected publisher mismatch diagnostic, got: {:?}",
            report.diagnostics
        );

        // 2. Reversed RDN order must also be rejected as Untrusted (Windows 0x80073CF0).
        let reversed_pub_path = dir.path().join("debug_reversed_pub.msix");
        build_signed_fixture_msix(
            &reversed_pub_path,
            "C=US, O=CroRust Development, CN=CroRust Debug Certificate",
            MsixDigestAlgorithm::Sha256.hash_method_uri(),
            signer,
        )?;
        let report_rev = verify_msix_authenticity_reader(File::open(&reversed_pub_path)?, &policy)?;
        assert!(report_rev.verified_integrity);
        assert_eq!(
            report_rev.trust_status,
            TrustStatus::Untrusted,
            "reversed RDN Publisher must be rejected as Untrusted"
        );

        // 3. Canonical leaf-to-root RDN order matches and yields Trusted when pinned.
        let valid_pub_path = dir.path().join("debug_valid_pub.msix");
        build_signed_fixture_msix(
            &valid_pub_path,
            "CN=CroRust Debug Certificate, O=CroRust Development, C=US",
            MsixDigestAlgorithm::Sha256.hash_method_uri(),
            signer,
        )?;
        let report_ok = verify_msix_authenticity_reader(File::open(&valid_pub_path)?, &policy)?;
        assert_eq!(report_ok.trust_status, TrustStatus::Trusted);
        Ok(())
    }

    #[test]
    fn test_msix_integrity_rejects_malformed_manifest_and_unsafe_paths() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let signer = IdentityKeypair::debug_identity();
        let alg = MsixDigestAlgorithm::Sha256;
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        let ct_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="xml" ContentType="application/xml" />
  <Override PartName="/AppxManifest.xml" ContentType="application/vnd.ms-appx.manifest+xml" />
  <Override PartName="/AppxBlockMap.xml" ContentType="application/vnd.ms-appx.blockmap+xml" />
  <Override PartName="/AppxSignature.p7x" ContentType="application/vnd.ms-appx.signature" />
</Types>"#;

        let craft_custom_msix =
            |manifest_xml: &str, payload_name: &str, bm_name: &str| -> Result<Vec<u8>> {
                let payload = b"hello";
                let mut probe = Cursor::new(Vec::<u8>::new());
                {
                    let mut zw = ZipWriter::new(&mut probe);
                    zw.start_file("AppxManifest.xml", opts)?;
                    zw.write_all(manifest_xml.as_bytes())?;
                    zw.start_file(payload_name, opts)?;
                    zw.write_all(payload)?;
                    zw.finish()?;
                }
                probe.seek(SeekFrom::Start(0))?;
                let mut pz = ZipArchive::new(probe)?;
                let m_lfh = {
                    let e = pz.by_name("AppxManifest.xml")?;
                    u32::try_from(e.data_start().unwrap() - e.header_start())?
                };
                let p_lfh = {
                    let e = pz.by_name(payload_name)?;
                    u32::try_from(e.data_start().unwrap() - e.header_start())?
                };

                let mut bm_builder =
                    crate::package::block_map::MsixBlockMapBuilder::new_with_algorithm(alg);
                bm_builder.add_stored_entry(
                    Path::new("AppxManifest.xml"),
                    manifest_xml.as_bytes(),
                    m_lfh,
                );
                bm_builder.add_stored_entry(Path::new(payload_name), payload, p_lfh);
                let mut bm_desc = bm_builder.finish();
                bm_desc.files[1].name = bm_name.to_string();
                let bm_xml = bm_desc.to_xml_string()?;

                let mut buf = Cursor::new(Vec::<u8>::new());
                {
                    let mut zw = ZipWriter::new(&mut buf);
                    zw.start_file("AppxManifest.xml", opts)?;
                    zw.write_all(manifest_xml.as_bytes())?;
                    zw.start_file(payload_name, opts)?;
                    zw.write_all(payload)?;
                    zw.start_file("AppxBlockMap.xml", opts)?;
                    zw.write_all(bm_xml.as_bytes())?;
                    zw.start_file("[Content_Types].xml", opts)?;
                    zw.write_all(ct_xml.as_bytes())?;
                    zw.finish()?;
                }
                buf.seek(SeekFrom::Start(0))?;
                let loc = crorust_common::CentralDirectoryLocator::new(&mut buf)?;
                let raw_pre_sig = buf.into_inner();
                let cd_start = loc.cd_start as usize;
                let digests = AuthenticodeDigests {
                    algorithm: alg,
                    axci: None,
                    axbm: alg.hash_bytes(bm_xml.as_bytes()),
                    axct: alg.hash_bytes(ct_xml.as_bytes()),
                    axcd: alg.hash_bytes(&raw_pre_sig[cd_start..]),
                    axpc: alg.hash_bytes(&raw_pre_sig[..cd_start]),
                };
                let p7x = compute_authenticode_envelope(signer, &digests)?;
                let mut out_cursor = Cursor::new(raw_pre_sig);
                {
                    let mut zw = ZipWriter::new_append(&mut out_cursor)?;
                    zw.start_file("AppxSignature.p7x", opts)?;
                    zw.write_all(&p7x)?;
                    zw.finish()?;
                }
                Ok(out_cursor.into_inner())
            };

        // 1. AppxManifest.xml missing <Identity Publisher="..."/> must fail both integrity and IntegrityOnly.
        let missing_pub_manifest = r#"<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10">
  <Identity Name="CroRust.NoPub" Version="1.0.0.0" />
</Package>"#;
        let bad_manifest_msix = craft_custom_msix(missing_pub_manifest, "app.exe", "app.exe")?;
        let err = verify_msix_integrity_reader(Cursor::new(&bad_manifest_msix))
            .expect_err("missing Identity/@Publisher must fail verify_msix_integrity_reader");
        assert!(
            format!("{err:#}").contains("Identity Publisher"),
            "unexpected error: {err:#}"
        );
        assert!(
            verify_msix_authenticity_reader(
                Cursor::new(&bad_manifest_msix),
                &TrustPolicy::IntegrityOnly,
            )
            .is_err(),
            "TrustPolicy::IntegrityOnly must also reject malformed AppxManifest.xml"
        );

        // 2. Unsafe ZIP / BlockMap paths (`../`, `./`, leading `/`, drive prefix) must fail closed.
        let valid_manifest = r#"<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10">
  <Identity Name="CroRust.PathCheck" Publisher="CN=CroRust Debug Certificate, O=CroRust Development, C=US" Version="1.0.0.0" />
</Package>"#;
        for unsafe_path in [
            "../evil.exe",
            "./app.exe",
            "/app.exe",
            "C:/evil.exe",
            "assets/./a.bin",
        ] {
            let msix_bytes = craft_custom_msix(valid_manifest, unsafe_path, unsafe_path)?;
            let path_file = dir.path().join("unsafe.msix");
            std::fs::write(&path_file, &msix_bytes)?;
            assert!(
                verify_msix_integrity_reader(Cursor::new(&msix_bytes)).is_err(),
                "unsafe MSIX ZIP path `{unsafe_path}` must be rejected"
            );
        }

        // Also reject unsafe path appearing only in AppxBlockMap.xml <File Name="...">
        let unsafe_bm_msix = craft_custom_msix(valid_manifest, "app.exe", "./app.exe")?;
        assert!(
            verify_msix_integrity_reader(Cursor::new(&unsafe_bm_msix)).is_err(),
            "unsafe AppxBlockMap.xml <File Name=\"./app.exe\"> must be rejected"
        );
        Ok(())
    }
}
