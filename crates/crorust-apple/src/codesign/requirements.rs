//! Apple `CS_RequirementsSet` (`0xfade0c01`) / `CS_Requirement` (`0xfade0c00`) binary VM
//! bytecode encoder and pure-Rust X.509 certificate metadata extractor (Team ID / CN / Apple OIDs).

use crate::codesign::blobs::{CSMAGIC_REQUIREMENT, CSMAGIC_REQUIREMENTS};
use anyhow::{Context, Result};
use crorust_common::crypto::cms::{encode_asn1_oid_der, split_der_tlv, strip_der_tlv_header};
use crorust_common::IdentityKeypair;

// ── Apple Code Signing Requirement VM Constants ───────────────────────────────

const K_SEC_DESIGNATED_REQUIREMENT_TYPE: u32 = 3;
const K_EXPR_FORM: u32 = 1;

const OP_IDENT: u32 = 2;
const OP_AND: u32 = 6;
const OP_CERT_FIELD: u32 = 11;
const OP_CERT_GENERIC: u32 = 14;
const OP_APPLE_GENERIC_ANCHOR: u32 = 15;

const MATCH_EXISTS: u32 = 0;
const MATCH_EQUAL: u32 = 1;

// Apple X.509 Certificate Marker OIDs
const OID_APPLE_DEV_ID_APPLICATION: &[u32] = &[1, 2, 840, 113635, 100, 6, 1, 13];
const OID_APPLE_DEV_ID_CA: &[u32] = &[1, 2, 840, 113635, 100, 6, 2, 6];
const OID_APPLE_WWDR_CA: &[u32] = &[1, 2, 840, 113635, 100, 6, 2, 1];
const OID_APPLE_WWDR_LEAF_MARKERS: &[&[u32]] = &[
    &[1, 2, 840, 113635, 100, 6, 1, 2], // iPhone Developer / Apple Development
    &[1, 2, 840, 113635, 100, 6, 1, 4], // iPhone Distribution / Apple Distribution
    &[1, 2, 840, 113635, 100, 6, 1, 7], // Mac App Store Distribution
    &[1, 2, 840, 113635, 100, 6, 1, 9], // Mac Developer
    &[1, 2, 840, 113635, 100, 6, 1, 12], // Mac Development
];

const OID_COMMON_NAME: &[u32] = &[2, 5, 4, 3];
const OID_ORG_UNIT: &[u32] = &[2, 5, 4, 11];
const OID_SUBJECT_KEY_IDENTIFIER: &[u32] = &[2, 5, 29, 14];
const OID_AUTHORITY_KEY_IDENTIFIER: &[u32] = &[2, 5, 29, 35];

/// Metadata extracted directly from a DER-encoded X.509 certificate without external PKIX crates.
#[derive(Clone, Debug, Default)]
pub struct CertSigningInfo {
    /// Subject Common Name (`CN`), if present.
    pub subject_cn: Option<String>,
    /// Subject Organizational Unit (`OU`, used as Apple Team ID), if present.
    pub subject_ou: Option<String>,
    /// Raw DER-encoded subject `Name`.
    pub subject_der: Vec<u8>,
    /// Raw DER-encoded issuer `Name`.
    pub issuer_der: Vec<u8>,
    /// Object identifiers of all X.509v3 extensions on the certificate.
    pub extension_oids: Vec<Vec<u32>>,
    /// Subject Key Identifier (`2.5.29.14`) octet string, if present.
    pub subject_key_id: Option<Vec<u8>>,
    /// Authority Key Identifier (`2.5.29.35`) `keyIdentifier` field, if present.
    pub authority_key_id: Option<Vec<u8>>,
}

impl CertSigningInfo {
    /// Returns `true` if the certificate contains an extension matching `target`.
    pub fn has_extension_oid(&self, target: &[u32]) -> bool {
        self.extension_oids
            .iter()
            .any(|oid| oid.as_slice() == target)
    }

    /// Returns `true` if the certificate carries Apple's Developer ID Application extension OID.
    pub fn is_developer_id_application(&self) -> bool {
        self.has_extension_oid(OID_APPLE_DEV_ID_APPLICATION)
    }

    /// Returns `true` if the certificate carries an Apple WWDR leaf marker extension OID.
    pub fn is_apple_wwdr_leaf(&self) -> bool {
        OID_APPLE_WWDR_LEAF_MARKERS
            .iter()
            .any(|oid| self.has_extension_oid(oid))
    }
}

/// Extracts Subject CN, Subject OU (Apple Team ID), raw Subject/Issuer DER, and Extension OIDs
/// from a DER-encoded X.509 v1/v3 certificate.
pub fn parse_x509_cert_info(cert_der: &[u8]) -> Result<CertSigningInfo> {
    anyhow::ensure!(
        cert_der.first() == Some(&0x30),
        "X.509 certificate must start with DER SEQUENCE (0x30)"
    );
    let cert_body = strip_der_tlv_header(cert_der)?;
    let (tbs_tlv, _) = split_der_tlv(cert_body)?;
    anyhow::ensure!(
        tbs_tlv.first() == Some(&0x30),
        "X.509 TBSCertificate must be a DER SEQUENCE"
    );
    let mut rest = strip_der_tlv_header(tbs_tlv)?;

    // Optional [0] EXPLICIT version
    if rest.first() == Some(&0xA0) {
        let (_, next) = split_der_tlv(rest)?;
        rest = next;
    }
    // serialNumber, signature
    let (_, rest) = split_der_tlv(rest)?;
    let (_, rest) = split_der_tlv(rest)?;
    // issuer
    let (issuer_tlv, rest) = split_der_tlv(rest)?;
    // validity
    let (_, rest) = split_der_tlv(rest)?;
    // subject
    let (subject_tlv, mut rest) = split_der_tlv(rest)?;

    let (subject_cn, subject_ou) = parse_name_cn_ou(subject_tlv)?;

    // Scan remaining fields for [3] EXPLICIT extensions
    let mut extension_oids = Vec::new();
    let mut subject_key_id = None;
    let mut authority_key_id = None;
    while !rest.is_empty() {
        let (tlv, next) = split_der_tlv(rest)?;
        rest = next;
        if tlv.first() == Some(&0xA3) {
            let exts_seq = strip_der_tlv_header(tlv)?;
            if exts_seq.first() == Some(&0x30) {
                let mut ext_cursor = strip_der_tlv_header(exts_seq)?;
                while !ext_cursor.is_empty() {
                    let (ext_tlv, ext_next) = split_der_tlv(ext_cursor)?;
                    ext_cursor = ext_next;
                    if ext_tlv.first() == Some(&0x30) {
                        if let Ok(ext_body) = strip_der_tlv_header(ext_tlv) {
                            if let Ok((oid_tlv, mut ext_rest)) = split_der_tlv(ext_body) {
                                if let Ok(arcs) = decode_oid_der(oid_tlv) {
                                    // Skip optional `critical BOOLEAN` (tag 0x01) before `extnValue OCTET STRING`.
                                    if ext_rest.first() == Some(&0x01) {
                                        if let Ok((_, after_crit)) = split_der_tlv(ext_rest) {
                                            ext_rest = after_crit;
                                        }
                                    }
                                    if ext_rest.first() == Some(&0x04) {
                                        if let Ok((val_tlv, _)) = split_der_tlv(ext_rest) {
                                            if let Ok(extn_value) = strip_der_tlv_header(val_tlv) {
                                                if arcs.as_slice() == OID_SUBJECT_KEY_IDENTIFIER
                                                    && subject_key_id.is_none()
                                                {
                                                    subject_key_id =
                                                        parse_ski_extn_value(extn_value);
                                                } else if arcs.as_slice()
                                                    == OID_AUTHORITY_KEY_IDENTIFIER
                                                    && authority_key_id.is_none()
                                                {
                                                    authority_key_id =
                                                        parse_aki_extn_value(extn_value);
                                                }
                                            }
                                        }
                                    }
                                    extension_oids.push(arcs);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(CertSigningInfo {
        subject_cn,
        subject_ou,
        subject_der: subject_tlv.to_vec(),
        issuer_der: issuer_tlv.to_vec(),
        extension_oids,
        subject_key_id,
        authority_key_id,
    })
}

/// Parses RFC 5280 SubjectKeyIdentifier (`OCTET STRING`).
fn parse_ski_extn_value(extn_value: &[u8]) -> Option<Vec<u8>> {
    if extn_value.first() != Some(&0x04) {
        return None;
    }
    strip_der_tlv_header(extn_value)
        .ok()
        .filter(|b| !b.is_empty())
        .map(|b| b.to_vec())
}

/// Parses RFC 5280 AuthorityKeyIdentifier (`SEQUENCE { [0] IMPLICIT keyIdentifier OPTIONAL, ... }`).
fn parse_aki_extn_value(extn_value: &[u8]) -> Option<Vec<u8>> {
    if extn_value.first() != Some(&0x30) {
        return None;
    }
    let mut seq_body = strip_der_tlv_header(extn_value).ok()?;
    while !seq_body.is_empty() {
        let (field_tlv, next) = split_der_tlv(seq_body).ok()?;
        seq_body = next;
        if field_tlv.first() == Some(&0x80) {
            return strip_der_tlv_header(field_tlv)
                .ok()
                .filter(|b| !b.is_empty())
                .map(|b| b.to_vec());
        }
    }
    None
}

/// Extracts the Apple Team ID (`subject.OU`) from a signing identity's leaf certificate, if present.
pub fn extract_team_id_from_signer(signer: &IdentityKeypair) -> Option<String> {
    parse_x509_cert_info(signer.leaf_certificate_der())
        .ok()
        .and_then(|info| info.subject_ou)
        .filter(|ou| !ou.is_empty())
}

fn parse_name_cn_ou(name_tlv: &[u8]) -> Result<(Option<String>, Option<String>)> {
    let mut cn = None;
    let mut ou = None;
    let mut rdns = strip_der_tlv_header(name_tlv)?;
    while !rdns.is_empty() {
        let (rdn_set, next) = split_der_tlv(rdns)?;
        rdns = next;
        if rdn_set.first() != Some(&0x31) {
            continue;
        }
        let mut atvs = strip_der_tlv_header(rdn_set)?;
        while !atvs.is_empty() {
            let (atv_seq, atv_next) = split_der_tlv(atvs)?;
            atvs = atv_next;
            if atv_seq.first() != Some(&0x30) {
                continue;
            }
            let atv_body = strip_der_tlv_header(atv_seq)?;
            let (oid_tlv, val_rest) = split_der_tlv(atv_body)?;
            let (val_tlv, _) = split_der_tlv(val_rest)?;
            let Ok(oid) = decode_oid_der(oid_tlv) else {
                continue;
            };
            let Ok(val_bytes) = strip_der_tlv_header(val_tlv) else {
                continue;
            };
            let val_str = if val_tlv.first() == Some(&0x1E) && val_bytes.len() % 2 == 0 {
                let u16s: Vec<u16> = val_bytes
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_be_bytes(*c))
                    .collect();
                String::from_utf16_lossy(&u16s)
            } else {
                String::from_utf8_lossy(val_bytes).into_owned()
            };
            if oid.as_slice() == OID_COMMON_NAME && cn.is_none() {
                cn = Some(val_str);
            } else if oid.as_slice() == OID_ORG_UNIT && ou.is_none() {
                ou = Some(val_str);
            }
        }
    }
    Ok((cn, ou))
}

fn decode_oid_der(oid_tlv: &[u8]) -> Result<Vec<u32>> {
    anyhow::ensure!(oid_tlv.first() == Some(&0x06), "Expected ASN.1 OID (0x06)");
    let body = strip_der_tlv_header(oid_tlv)?;
    anyhow::ensure!(!body.is_empty(), "Empty ASN.1 OID");

    // X.690 §8.19: Every subidentifier — including the first, which can be multi-byte
    // for arc 2.x with x >= 48 — is a minimal big-endian base-128 VLQ.
    let mut subids = Vec::new();
    let mut cur = 0u32;
    let mut in_vlq = false;
    for &b in body {
        if !in_vlq && b == 0x80 {
            anyhow::bail!("Non-minimal leading 0x80 octet in ASN.1 OID base-128 VLQ");
        }
        cur = cur
            .checked_mul(128)
            .and_then(|v| v.checked_add(u32::from(b & 0x7F)))
            .context("ASN.1 OID subidentifier overflows u32")?;
        if (b & 0x80) == 0 {
            subids.push(cur);
            cur = 0;
            in_vlq = false;
        } else {
            in_vlq = true;
        }
    }
    anyhow::ensure!(!in_vlq, "Truncated ASN.1 OID base-128 VLQ");

    let first = subids[0];
    let (arc0, arc1) = if first < 40 {
        (0, first)
    } else if first < 80 {
        (1, first - 40)
    } else {
        (2, first - 80)
    };

    let mut arcs = Vec::with_capacity(subids.len() + 1);
    arcs.push(arc0);
    arcs.push(arc1);
    arcs.extend_from_slice(&subids[1..]);
    Ok(arcs)
}

// ── CS_RequirementsSet Binary VM Encoder ──────────────────────────────────────

/// Appends a 4-byte-padded big-endian data operand used by Apple's `CS_Requirements` VM.
pub fn push_req_data(out: &mut Vec<u8>, data: &[u8]) -> Result<()> {
    let len = u32::try_from(data.len()).context("requirement data exceeds u32")?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(data);
    let pad = (4 - (data.len() % 4)) % 4;
    out.extend(std::iter::repeat_n(0u8, pad));
    Ok(())
}

fn encode_op_ident(identifier: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    out.extend_from_slice(&OP_IDENT.to_be_bytes());
    push_req_data(&mut out, identifier.as_bytes())?;
    Ok(out)
}

fn encode_op_and(lhs: &[u8], rhs: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + lhs.len() + rhs.len());
    out.extend_from_slice(&OP_AND.to_be_bytes());
    out.extend_from_slice(lhs);
    out.extend_from_slice(rhs);
    out
}

fn encode_op_cert_field_equal(cert_slot: i32, field_name: &str, expected: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    out.extend_from_slice(&OP_CERT_FIELD.to_be_bytes());
    out.extend_from_slice(&cert_slot.to_be_bytes());
    push_req_data(&mut out, field_name.as_bytes())?;
    out.extend_from_slice(&MATCH_EQUAL.to_be_bytes());
    push_req_data(&mut out, expected.as_bytes())?;
    Ok(out)
}

fn encode_op_cert_generic_exists(cert_slot: i32, oid_arcs: &[u32]) -> Result<Vec<u8>> {
    // Apple's CS_Requirements VM expects raw BER OID value octets (no 0x06 tag or length prefix).
    let oid_tlv = encode_asn1_oid_der(oid_arcs)?;
    let oid_val = strip_der_tlv_header(&oid_tlv)?;
    let mut out = Vec::new();
    out.extend_from_slice(&OP_CERT_GENERIC.to_be_bytes());
    out.extend_from_slice(&cert_slot.to_be_bytes());
    push_req_data(&mut out, oid_val)?;
    out.extend_from_slice(&MATCH_EXISTS.to_be_bytes());
    Ok(out)
}

fn wrap_single_designated_requirement(expr: &[u8]) -> Result<Vec<u8>> {
    // CS_Requirement: magic(4) + length(4) + kind(4) + expr
    let req_len = u32::try_from(12 + expr.len()).context("CS_Requirement exceeds u32 length")?;
    let mut req = Vec::with_capacity(req_len as usize);
    req.extend_from_slice(&CSMAGIC_REQUIREMENT.to_be_bytes());
    req.extend_from_slice(&req_len.to_be_bytes());
    req.extend_from_slice(&K_EXPR_FORM.to_be_bytes());
    req.extend_from_slice(expr);

    // CS_RequirementsSet: magic(4) + length(4) + count(4) + entry(type:4, offset:4) + req
    let set_len = u32::try_from(20 + req.len()).context("CS_RequirementsSet exceeds u32 length")?;
    let mut set = Vec::with_capacity(set_len as usize);
    set.extend_from_slice(&CSMAGIC_REQUIREMENTS.to_be_bytes());
    set.extend_from_slice(&set_len.to_be_bytes());
    set.extend_from_slice(&1u32.to_be_bytes()); // count = 1
    set.extend_from_slice(&K_SEC_DESIGNATED_REQUIREMENT_TYPE.to_be_bytes());
    set.extend_from_slice(&20u32.to_be_bytes()); // offset = 12 + 8
    set.extend_from_slice(&req);
    Ok(set)
}

/// Returns the minimal empty 12-byte `CS_RequirementsSet` (`0xfade0c01`) used for ad-hoc signatures.
pub fn encode_empty_requirements_set() -> Vec<u8> {
    let mut out = Vec::with_capacity(12);
    out.extend_from_slice(&CSMAGIC_REQUIREMENTS.to_be_bytes());
    out.extend_from_slice(&12u32.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out
}

/// Builds the binary `CS_RequirementsSet` (`0xfade0c01`) blob and optional human-readable
/// Designated Requirement string for `identifier` and `signer`.
///
/// Selects the Apple-canonical bytecode expression based on X.509 leaf certificate OIDs:
/// - **Ad-hoc (`None`)**: empty 12-byte `CS_RequirementsSet`.
/// - **Developer ID Application** (`1.2.840.113635.100.6.1.13`): `identifier` + `anchor apple generic`
///   + `certificate 1[field.1.2.840.113635.100.6.2.6]` + `certificate leaf[field.1.2.840.113635.100.6.1.13]`
///   + `certificate leaf[subject.OU] = <TEAM_ID>`.
/// - **Apple WWDR Dev / App Store** (`.1.2`/`.1.4`/`.1.7`/`.1.9`/`.1.12`): `identifier`
///   + `anchor apple generic` + `certificate leaf[subject.CN] = "<CN>"` + `certificate 1[field.1.2.840.113635.100.6.2.1]`.
/// - **Generic / Self-Signed**: `identifier` + `certificate leaf[subject.CN] = "<CN>"`.
pub fn build_designated_requirement(
    identifier: &str,
    signer: Option<&IdentityKeypair>,
) -> Result<(Vec<u8>, Option<String>)> {
    let Some(signer) = signer else {
        return Ok((encode_empty_requirements_set(), None));
    };

    let cert_info = parse_x509_cert_info(signer.leaf_certificate_der())?;
    let ident_expr = encode_op_ident(identifier)?;
    let escaped_id = identifier.replace('\\', "\\\\").replace('"', "\\\"");

    if cert_info.is_developer_id_application() {
        let team_id = cert_info
            .subject_ou
            .as_deref()
            .filter(|s| !s.is_empty())
            .context("Developer ID certificate is missing subject.OU (Team ID)")?;
        let anchor = OP_APPLE_GENERIC_ANCHOR.to_be_bytes();
        let devid_ca = encode_op_cert_generic_exists(1, OID_APPLE_DEV_ID_CA)?;
        let devid_leaf = encode_op_cert_generic_exists(0, OID_APPLE_DEV_ID_APPLICATION)?;
        let ou_match = encode_op_cert_field_equal(0, "subject.OU", team_id)?;

        let rhs = encode_op_and(&devid_leaf, &ou_match);
        let rhs = encode_op_and(&devid_ca, &rhs);
        let rhs = encode_op_and(&anchor, &rhs);
        let expr = encode_op_and(&ident_expr, &rhs);

        let human = format!(
            "identifier \"{escaped_id}\" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ and certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */ and certificate leaf[subject.OU] = {team_id}"
        );
        return Ok((wrap_single_designated_requirement(&expr)?, Some(human)));
    }

    if cert_info.is_apple_wwdr_leaf() {
        if let Some(cn) = cert_info.subject_cn.as_deref().filter(|s| !s.is_empty()) {
            let anchor = OP_APPLE_GENERIC_ANCHOR.to_be_bytes();
            let cn_match = encode_op_cert_field_equal(0, "subject.CN", cn)?;
            let wwdr_ca = encode_op_cert_generic_exists(1, OID_APPLE_WWDR_CA)?;

            let rhs = encode_op_and(&cn_match, &wwdr_ca);
            let rhs = encode_op_and(&anchor, &rhs);
            let expr = encode_op_and(&ident_expr, &rhs);

            let escaped_cn = cn.replace('\\', "\\\\").replace('"', "\\\"");
            let human = format!(
                "identifier \"{escaped_id}\" and anchor apple generic and certificate leaf[subject.CN] = \"{escaped_cn}\" and certificate 1[field.1.2.840.113635.100.6.2.1] /* exists */"
            );
            return Ok((wrap_single_designated_requirement(&expr)?, Some(human)));
        }
    }

    // Generic / self-signed certificate (e.g. local development / test identity).
    if let Some(cn) = cert_info.subject_cn.as_deref().filter(|s| !s.is_empty()) {
        let cn_match = encode_op_cert_field_equal(0, "subject.CN", cn)?;
        let expr = encode_op_and(&ident_expr, &cn_match);
        let escaped_cn = cn.replace('\\', "\\\\").replace('"', "\\\"");
        let human = format!(
            "identifier \"{escaped_id}\" and certificate leaf[subject.CN] = \"{escaped_cn}\""
        );
        Ok((wrap_single_designated_requirement(&expr)?, Some(human)))
    } else {
        let human = format!("identifier \"{escaped_id}\"");
        Ok((
            wrap_single_designated_requirement(&ident_expr)?,
            Some(human),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cs_requirements_vm_4byte_padding() -> Result<()> {
        let mut buf = Vec::new();
        push_req_data(&mut buf, b"abc")?;
        assert_eq!(buf, vec![0, 0, 0, 3, b'a', b'b', b'c', 0]);

        let mut buf4 = Vec::new();
        push_req_data(&mut buf4, b"abcd")?;
        assert_eq!(buf4, vec![0, 0, 0, 4, b'a', b'b', b'c', b'd']);
        Ok(())
    }

    #[test]
    fn test_designated_requirement_adhoc_and_debug_cert() -> Result<()> {
        let (adhoc_blob, adhoc_str) = build_designated_requirement("com.example.app", None)?;
        assert_eq!(adhoc_blob.len(), 12);
        assert_eq!(&adhoc_blob[0..4], &CSMAGIC_REQUIREMENTS.to_be_bytes());
        assert!(adhoc_str.is_none());

        let signer = IdentityKeypair::debug_identity();
        let (signed_blob, signed_str) =
            build_designated_requirement("com.example.app", Some(signer))?;
        assert_eq!(&signed_blob[0..4], &CSMAGIC_REQUIREMENTS.to_be_bytes());
        let len = u32::from_be_bytes(signed_blob[4..8].try_into().unwrap()) as usize;
        assert_eq!(len, signed_blob.len());
        let count = u32::from_be_bytes(signed_blob[8..12].try_into().unwrap());
        assert_eq!(count, 1);
        assert_eq!(
            &signed_blob[20..24],
            &CSMAGIC_REQUIREMENT.to_be_bytes(),
            "first sub-blob must be CS_Requirement"
        );
        assert!(signed_str
            .as_deref()
            .unwrap()
            .contains("identifier \"com.example.app\""));
        Ok(())
    }

    #[test]
    fn test_decode_oid_der_handles_arc2_large_second_and_rejects_malformed() -> Result<()> {
        // 2.5.4.3 (CN): first byte 0x55 = 85 -> 2.5
        assert_eq!(
            decode_oid_der(&[0x06, 0x03, 0x55, 0x04, 0x03])?,
            vec![2, 5, 4, 3]
        );
        // 1.2.840.113635.100.6.1.13 (Apple Developer ID Application)
        let dev_id = encode_asn1_oid_der(OID_APPLE_DEV_ID_APPLICATION)?;
        assert_eq!(decode_oid_der(&dev_id)?, OID_APPLE_DEV_ID_APPLICATION);
        // 2.40.1: first byte 0x78 = 120 -> must decode as 2.40 (NOT 3.0!)
        assert_eq!(decode_oid_der(&[0x06, 0x02, 0x78, 0x01])?, vec![2, 40, 1]);
        // 2.999.3: first subid = 2*40 + 999 = 1079 = (8 << 7) | 55 = [0x88, 0x37]
        assert_eq!(
            decode_oid_der(&[0x06, 0x03, 0x88, 0x37, 0x03])?,
            vec![2, 999, 3]
        );
        // 0.0
        assert_eq!(decode_oid_der(&[0x06, 0x01, 0x00])?, vec![0, 0]);

        // Truncated trailing continuation byte must fail.
        assert!(decode_oid_der(&[0x06, 0x02, 0x55, 0x81]).is_err());
        assert!(decode_oid_der(&[0x06, 0x01, 0x88]).is_err());
        // Overflow past u32::MAX (0x10 << 28 = 2^32) must fail.
        assert!(decode_oid_der(&[0x06, 0x06, 0x55, 0x90, 0x80, 0x80, 0x80, 0x00]).is_err());
        // Non-minimal leading 0x80 octet must fail.
        assert!(decode_oid_der(&[0x06, 0x03, 0x55, 0x80, 0x01]).is_err());
        Ok(())
    }
}
