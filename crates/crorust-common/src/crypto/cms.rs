use crate::crypto::identity_keypair::{
    format_x509_name_rfc4514, parse_x509_time_unix, split_next_der_tlv, IdentityKeypair,
    SigningKeyAlgorithm,
};
use crate::crypto::tsa::{
    encode_oid_der, request_timestamp_token, TimestampAttrOid, OID_SHA256, OID_SHA384, OID_SHA512,
};
use anyhow::{bail, Context, Result};
use rasn_pkix::{Certificate, Time};
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::collections::HashSet;

pub const OID_ID_DATA: &[u32] = &[1, 2, 840, 113549, 1, 7, 1];
pub const OID_SIGNED_DATA: &[u32] = &[1, 2, 840, 113549, 1, 7, 2];
pub const OID_CONTENT_TYPE_ATTR: &[u32] = &[1, 2, 840, 113549, 1, 9, 3];
pub const OID_MESSAGE_DIGEST_ATTR: &[u32] = &[1, 2, 840, 113549, 1, 9, 4];
pub const OID_SIGNING_TIME_ATTR: &[u32] = &[1, 2, 840, 113549, 1, 9, 5];

const OID_SHA1: &[u32] = &[1, 3, 14, 3, 2, 26];
const OID_RSA_ENCRYPTION: &[u32] = &[1, 2, 840, 113549, 1, 1, 1];
const OID_EC_PUBLIC_KEY: &[u32] = &[1, 2, 840, 10045, 2, 1];
const MAX_CMS_CERTS: usize = 64;
const MAX_CMS_SIGNERS: usize = 16;
const OID_SHA1_WITH_RSA: &[u32] = &[1, 2, 840, 113549, 1, 1, 5];
const OID_SHA256_WITH_RSA: &[u32] = &[1, 2, 840, 113549, 1, 1, 11];
const OID_SHA384_WITH_RSA: &[u32] = &[1, 2, 840, 113549, 1, 1, 12];
const OID_SHA512_WITH_RSA: &[u32] = &[1, 2, 840, 113549, 1, 1, 13];
const OID_SUBJECT_KEY_IDENTIFIER: &[u32] = &[2, 5, 29, 14];
const OID_ECDSA_WITH_SHA256: &[u32] = &[1, 2, 840, 10045, 4, 3, 2];
const OID_ECDSA_WITH_SHA384: &[u32] = &[1, 2, 840, 10045, 4, 3, 3];
const OID_ECDSA_WITH_SHA512: &[u32] = &[1, 2, 840, 10045, 4, 3, 4];
const OID_SECP256R1: &[u32] = &[1, 2, 840, 10045, 3, 1, 7];
const OID_SECP384R1: &[u32] = &[1, 3, 132, 0, 34];

pub enum CmsContentMode<'a> {
    /// RFC 5652 detached (`eContent = None`), `messageDigest = Hash(external_data)`.
    Detached { external_data: &'a [u8] },
    /// RFC 5652 attached (`eContent = [0] EXPLICIT OCTET STRING`), `messageDigest = Hash(data)`.
    AttachedRfc5652OctetString { data: &'a [u8] },
    /// PKCS#7 v1.5 (`RFC 2315`) attached (`content = [0] EXPLICIT ANY` containing `full_tlv`
    /// verbatim without an `OCTET STRING` wrapper), `messageDigest = Hash(digest_body)`.
    AttachedPkcs7RawAny {
        full_tlv: &'a [u8],
        digest_body: &'a [u8],
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RsaCmsSigOidMode {
    /// `sha256WithRSAEncryption` (`1.2.840.113549.1.1.11`, RFC 5754 / Apple / Android JAR).
    Sha256WithRsa,
    /// `rsaEncryption` (`1.2.840.113549.1.1.1`, Microsoft Authenticode PKCS#7 v1.5).
    RsaEncryption,
}

/// Pinned public API contract consumed by Track B.4 (`crorust-windows`), Track E
/// (`crorust-android`), and Track F (`crorust-apple`).
pub struct CmsSignedDataBuilder<'a> {
    pub signer: &'a IdentityKeypair,
    pub algorithm: SigningKeyAlgorithm,
    pub content_type_oid: &'static [u32],
    pub content_mode: CmsContentMode<'a>,
    pub rsa_oid_mode: RsaCmsSigOidMode,
    pub extra_signed_attrs: Vec<rasn_cms::Attribute>,
    pub timestamp_attr_oid: Option<TimestampAttrOid>,
}

/// Transport callback for RFC 3161 timestamping (`TimeStampReq` DER -> `TimeStampResp` DER).
pub type TsaTransportCallback<'t> = &'t mut dyn FnMut(&[u8]) -> Result<Vec<u8>>;

impl<'a> CmsSignedDataBuilder<'a> {
    pub fn build_der(&self, tsa_client: Option<TsaTransportCallback<'_>>) -> Result<Vec<u8>> {
        self.build_der_with_extras(tsa_client, &[], &[])
    }

    /// Builds a DER-encoded CMS `SignedData` `ContentInfo`, appending any pre-encoded DER
    /// signed attributes (`extra_signed_attrs_der`) and additional DER X.509 certificates
    /// (`extra_certs_der`, deduplicated against the signer's own chain).
    pub fn build_der_with_extras(
        &self,
        tsa_client: Option<TsaTransportCallback<'_>>,
        extra_signed_attrs_der: &[Vec<u8>],
        extra_certs_der: &[&[u8]],
    ) -> Result<Vec<u8>> {
        let digest_oid = digest_oid_for_algorithm(self.algorithm);
        let payload_to_hash = match self.content_mode {
            CmsContentMode::Detached { external_data } => external_data,
            CmsContentMode::AttachedRfc5652OctetString { data } => data,
            CmsContentMode::AttachedPkcs7RawAny { digest_body, .. } => digest_body,
        };
        let content_digest = compute_digest(self.algorithm, payload_to_hash);

        // 1. Build signedAttrs (contentType + messageDigest + caller extras), DER-encode each,
        //    and sort strictly lexicographically by raw DER bytes per X.690 §11.6 (`SET OF`).
        let mut attrs_der: Vec<Vec<u8>> =
            Vec::with_capacity(2 + self.extra_signed_attrs.len() + extra_signed_attrs_der.len());

        // contentType attribute: SEQUENCE { OID(1.2.840.113549.1.9.3), SET { OID(content_type_oid) } }
        let ct_oid_val = encode_oid_der(self.content_type_oid)?;
        attrs_der.push(encode_cms_attribute(OID_CONTENT_TYPE_ATTR, &ct_oid_val)?);

        // messageDigest attribute: SEQUENCE { OID(1.2.840.113549.1.9.4), SET { OCTET STRING(digest) } }
        let md_val = encode_der_tlv(0x04, &content_digest);
        attrs_der.push(encode_cms_attribute(OID_MESSAGE_DIGEST_ATTR, &md_val)?);

        for extra in &self.extra_signed_attrs {
            let encoded = rasn::der::encode(extra).map_err(|err| {
                anyhow::anyhow!("Failed encoding extra CMS signed attribute: {err}")
            })?;
            attrs_der.push(encoded);
        }
        for extra_der in extra_signed_attrs_der {
            attrs_der.push(extra_der.clone());
        }

        // Strict DER SET OF lexicographical ordering.
        attrs_der.sort();
        let mut sorted_attrs_body = Vec::new();
        for attr in &attrs_der {
            sorted_attrs_body.extend_from_slice(attr);
        }

        // 2. RFC 5652 §5.4: Sign Universal SET OF (0x31), transmit as [0] IMPLICIT (0xA0).
        let signing_input = encode_der_tlv(0x31, &sorted_attrs_body);
        let signature_bytes = self
            .signer
            .sign_with_algorithm(self.algorithm, &signing_input)?;

        // 3. Optional RFC 3161 timestamping into SignerInfo.unsignedAttrs ([1] IMPLICIT 0xA1).
        let unsigned_attrs_tlv = match (tsa_client, self.timestamp_attr_oid) {
            (Some(client), Some(ts_oid)) => {
                let tst_content_info_der = request_timestamp_token(&signature_bytes, client)?;
                let attr = encode_cms_attribute(ts_oid.oid(), &tst_content_info_der)?;
                Some(encode_der_tlv(0xA1, &attr))
            }
            _ => None,
        };

        // 4. AlgorithmIdentifiers with RFC 5758 §3.2 / RFC 5754 §2 strictness:
        //    - RSA signatureAlgorithm: parameters = Some(ASN.1 NULL [0x05, 0x00]).
        //    - ECDSA signatureAlgorithm: parameters = None (strictly omitted!).
        //    - digestAlgorithm: parameters = Some(NULL) for PKCS#7 RawAny compat, None for RFC 5652.
        let legacy_pkcs7_null = matches!(
            self.content_mode,
            CmsContentMode::AttachedPkcs7RawAny { .. }
        );
        let digest_alg_id = encode_algorithm_identifier(digest_oid, legacy_pkcs7_null)?;
        let sig_alg_id = encode_signature_algorithm_identifier(self.algorithm, self.rsa_oid_mode)?;

        // 5. SignerIdentifier: IssuerAndSerialNumber from leaf certificate.
        let leaf_cert = self.signer.x509_certificate();
        let issuer_der = rasn::der::encode(&leaf_cert.tbs_certificate.issuer)
            .map_err(|err| anyhow::anyhow!("Failed encoding certificate issuer DER: {err}"))?;
        let serial_der = rasn::der::encode(&leaf_cert.tbs_certificate.serial_number)
            .map_err(|err| anyhow::anyhow!("Failed encoding certificate serial DER: {err}"))?;
        let mut ias_body = Vec::with_capacity(issuer_der.len() + serial_der.len());
        ias_body.extend_from_slice(&issuer_der);
        ias_body.extend_from_slice(&serial_der);
        let sid_der = encode_der_tlv(0x30, &ias_body);

        // 6. Assemble SignerInfo SEQUENCE:
        //    version(1) | sid | digestAlgorithm | [0] signedAttrs | signatureAlgorithm | signature | [1] unsignedAttrs?
        let mut si_body = Vec::new();
        si_body.extend_from_slice(&[0x02, 0x01, 0x01]); // version = 1
        si_body.extend_from_slice(&sid_der);
        si_body.extend_from_slice(&digest_alg_id);
        si_body.extend_from_slice(&encode_der_tlv(0xA0, &sorted_attrs_body));
        si_body.extend_from_slice(&sig_alg_id);
        si_body.extend_from_slice(&encode_der_tlv(0x04, &signature_bytes));
        if let Some(ref ua) = unsigned_attrs_tlv {
            si_body.extend_from_slice(ua);
        }
        let signer_info_der = encode_der_tlv(0x30, &si_body);

        // 7. Assemble EncapsulatedContentInfo / PKCS#7 ContentInfo:
        let mut eci_body = encode_oid_der(self.content_type_oid)?;
        match self.content_mode {
            CmsContentMode::Detached { .. } => {}
            CmsContentMode::AttachedRfc5652OctetString { data } => {
                let oct = encode_der_tlv(0x04, data);
                eci_body.extend_from_slice(&encode_der_tlv(0xA0, &oct));
            }
            CmsContentMode::AttachedPkcs7RawAny { full_tlv, .. } => {
                // PKCS#7 v1.5 embeds raw TLV directly inside [0] EXPLICIT without OCTET STRING wrapper.
                eci_body.extend_from_slice(&encode_der_tlv(0xA0, full_tlv));
            }
        }
        let encap_ci_der = encode_der_tlv(0x30, &eci_body);

        // 8. Deduplicated certificates [0] IMPLICIT SET OF CertificateChoices:
        let mut seen_certs: HashSet<&[u8]> = HashSet::new();
        let mut certs_body = Vec::new();
        for cert_der in self.signer.certificate_chain_der() {
            if seen_certs.insert(cert_der.as_slice()) {
                certs_body.extend_from_slice(cert_der);
            }
        }
        for cert_der in extra_certs_der {
            if seen_certs.insert(*cert_der) {
                certs_body.extend_from_slice(cert_der);
            }
        }
        let certs_implicit_0 = encode_der_tlv(0xA0, &certs_body);

        // 9. Assemble SignedData:
        let mut sd_body = Vec::new();
        // RFC 5652 §5.1: SignedData.version MUST be 3 when eContentType != id-data.
        // Exception: PKCS#7 v1.5 (RFC 2315, AttachedPkcs7RawAny) used by Windows Authenticode /
        // MSIX AppxSignature.p7x MUST use version 1 (CMSG_SIGNED_DATA_PKCS_1_5_VERSION); Windows
        // Crypt32 / AppxSip.dll / MakeAppx reject version 3 with 0x80092009 (CRYPT_E_NOT_FOUND).
        let version_byte: u8 = if legacy_pkcs7_null || self.content_type_oid == OID_ID_DATA {
            1
        } else {
            3
        };
        sd_body.extend_from_slice(&[0x02, 0x01, version_byte]);
        sd_body.extend_from_slice(&encode_der_tlv(0x31, &digest_alg_id)); // digestAlgorithms SET
        sd_body.extend_from_slice(&encap_ci_der);
        sd_body.extend_from_slice(&certs_implicit_0);
        sd_body.extend_from_slice(&encode_der_tlv(0x31, &signer_info_der)); // signerInfos SET
        let signed_data_der = encode_der_tlv(0x30, &sd_body);

        // 10. Wrap in outer ContentInfo { id-signedData, [0] EXPLICIT SignedData }:
        let mut ci_body = encode_oid_der(OID_SIGNED_DATA)?;
        ci_body.extend_from_slice(&encode_der_tlv(0xA0, &signed_data_der));
        Ok(encode_der_tlv(0x30, &ci_body))
    }
}

#[derive(Debug, Clone)]
pub struct VerifiedCmsSigner {
    pub cert_der: Vec<u8>,
    pub chain_der: Vec<Vec<u8>>,
    pub subject_dn: String,
    pub signing_time: Option<i64>,
    pub content_type_oid: Vec<u32>,
    pub signature_bytes: Vec<u8>,
    pub timestamp_token_der: Option<Vec<u8>>,
    pub signed_attrs_der: Option<Vec<u8>>,
}

/// Verifies a DER-encoded CMS / PKCS#7 `SignedData` envelope and returns detailed signer metadata,
/// including `signing_time`, `content_type_oid`, `signature_bytes`, `signed_attrs_der`, and any
/// RFC 3161 `timestamp_token_der` embedded in `unsignedAttrs`.
pub fn verify_cms_signed_data_detailed(
    cms_der: &[u8],
    detached_data: Option<&[u8]>,
    allow_legacy_sha1: bool,
) -> Result<VerifiedCmsSigner> {
    let (_, detailed) = verify_cms_signed_data_inner(cms_der, detached_data, allow_legacy_sha1)?;
    Ok(detailed)
}

/// Verifies a DER-encoded CMS / PKCS#7 `SignedData` envelope (detached, RFC 5652 attached, or
/// PKCS#7 v1.5 RawAny), checking `messageDigest`, `contentType`, signer certificate lookup, and
/// cryptographic signature over the canonicalized `signedAttrs` (`0xA0 -> 0x31`).
pub fn verify_cms_signed_data(cms_der: &[u8], detached_data: Option<&[u8]>) -> Result<()> {
    verify_cms_signed_data_inner(cms_der, detached_data, false)?;
    Ok(())
}

/// Verifies a DER-encoded CMS `SignedData` envelope while additionally permitting legacy
/// RSA PKCS#1 v1.5 + SHA-1 `SignerInfo` signatures. Used strictly for external RFC 3161
/// `TimeStampToken` envelopes (e.g. Apple's `timestamp.apple.com` TSA, which still signs
/// tokens with `SHA-1` + `rsaEncryption` even when `TSTInfo.messageImprint` uses SHA-256).
pub(crate) fn verify_cms_signed_data_allow_legacy_sha1(
    cms_der: &[u8],
    detached_data: Option<&[u8]>,
) -> Result<()> {
    verify_cms_signed_data_inner(cms_der, detached_data, true)?;
    Ok(())
}

/// Performs the exact same verification as [`verify_cms_signed_data`] and additionally returns
/// the signer certificate selected by each `SignerInfo.sid` (`IssuerAndSerialNumber` or
/// `SubjectKeyIdentifier`) together with its original DER-encoded certificate bytes.
///
/// Every `SignerInfo` in the envelope is cryptographically verified. When an envelope contains
/// multiple `SignerInfo` entries, the certificate and DER bytes of the first successfully
/// verified signer (SET order) are returned; any invalid signer still fails the whole call.
/// Returning the matched signer (rather than the first certificate in the `[0] certificates`
/// bag) prevents a decoy certificate placed ahead of the real signer from being reported.
pub fn verify_cms_signed_data_returning_signer(
    cms_der: &[u8],
    detached_data: Option<&[u8]>,
) -> Result<(Certificate, Vec<u8>)> {
    let (cert, detailed) = verify_cms_signed_data_inner(cms_der, detached_data, false)?;
    Ok((cert, detailed.cert_der))
}

fn verify_cms_signed_data_inner(
    cms_der: &[u8],
    detached_data: Option<&[u8]>,
    allow_legacy_sha1: bool,
) -> Result<(Certificate, VerifiedCmsSigner)> {
    anyhow::ensure!(
        cms_der.first() == Some(&0x30),
        "CMS ContentInfo must be a DER SEQUENCE"
    );
    let (outer_tlv, trailing) = split_next_der_tlv(cms_der)?;
    anyhow::ensure!(
        trailing.is_empty(),
        "Trailing bytes after CMS ContentInfo DER SEQUENCE"
    );
    let ci_body = strip_der_tlv_header(outer_tlv)?;
    let (ci_oid_tlv, ci_rest) = split_next_der_tlv(ci_body)?;
    anyhow::ensure!(
        ci_oid_tlv == encode_oid_der(OID_SIGNED_DATA)?,
        "CMS ContentInfo is not id-signedData"
    );
    let (explicit_0, ci_trailing) = split_next_der_tlv(ci_rest)?;
    anyhow::ensure!(
        ci_trailing.is_empty(),
        "Trailing bytes inside CMS ContentInfo SEQUENCE"
    );
    anyhow::ensure!(
        explicit_0.first() == Some(&0xA0),
        "CMS ContentInfo missing [0] EXPLICIT SignedData"
    );
    let signed_data_tlv = strip_der_tlv_header(explicit_0)?;
    anyhow::ensure!(
        signed_data_tlv.first() == Some(&0x30),
        "CMS SignedData must be a DER SEQUENCE"
    );
    let (sd_tlv, sd_trailing) = split_next_der_tlv(signed_data_tlv)?;
    anyhow::ensure!(
        sd_trailing.is_empty(),
        "Trailing bytes after CMS SignedData DER SEQUENCE"
    );
    let sd_body = strip_der_tlv_header(sd_tlv)?;

    let (version_tlv, sd_rest) = split_next_der_tlv(sd_body)?;
    anyhow::ensure!(
        version_tlv.first() == Some(&0x02),
        "CMS SignedData.version must be INTEGER (0x02)"
    );
    let (digest_algs_tlv, sd_rest) = split_next_der_tlv(sd_rest)?;
    anyhow::ensure!(
        digest_algs_tlv.first() == Some(&0x31),
        "CMS SignedData.digestAlgorithms must be a DER SET"
    );
    let mut signed_data_digest_algs: HashSet<Vec<u32>> = HashSet::new();
    let mut da_cursor = strip_der_tlv_header(digest_algs_tlv)?;
    while !da_cursor.is_empty() {
        let (alg_tlv, next) = split_next_der_tlv(da_cursor)?;
        da_cursor = next;
        signed_data_digest_algs.insert(decode_alg_id_oid(alg_tlv)?);
    }

    let (encap_ci_tlv, mut sd_rest) = split_next_der_tlv(sd_rest)?;

    // Parse encapContentInfo to decode eContentType OID and determine the digest input if attached.
    anyhow::ensure!(
        encap_ci_tlv.first() == Some(&0x30),
        "CMS encapContentInfo must be a DER SEQUENCE"
    );
    let encap_body = strip_der_tlv_header(encap_ci_tlv)?;
    let (encap_oid_tlv, encap_rest) = split_next_der_tlv(encap_body)?;
    let encap_oid_parsed = rasn::der::decode::<rasn::types::ObjectIdentifier>(encap_oid_tlv)
        .map_err(|err| {
            anyhow::anyhow!("Failed decoding encapContentInfo.eContentType OID: {err}")
        })?;
    let encap_oid: Vec<u32> = encap_oid_parsed.as_ref().to_vec();

    let attached_payload: Option<&[u8]> = if encap_rest.is_empty() {
        None
    } else {
        let (econtent_0, encap_trailing) = split_next_der_tlv(encap_rest)?;
        anyhow::ensure!(
            encap_trailing.is_empty(),
            "Trailing bytes inside CMS encapContentInfo"
        );
        anyhow::ensure!(
            econtent_0.first() == Some(&0xA0),
            "CMS encapContentInfo content must be [0] EXPLICIT"
        );
        let inner = strip_der_tlv_header(econtent_0)?;
        // Both RFC 5652 OCTET STRING (0x04) and PKCS#7 v1.5 RawAny (e.g. Authenticode
        // SpcIndirectDataContent) wrap the digested content octets in a single outer TLV header.
        Some(strip_der_tlv_header(inner)?)
    };

    // Parse optional [0] IMPLICIT certificates and [1] IMPLICIT crls, then signerInfos SET.
    // Retain each certificate's original DER TLV alongside its parsed form so the matched
    // signer's exact wire bytes can be returned to callers.
    let mut certs: Vec<(Certificate, Vec<u8>)> = Vec::new();
    let mut signer_infos_tlv: Option<&[u8]> = None;
    let mut seen_certs = false;
    let mut seen_crls = false;

    while !sd_rest.is_empty() {
        let (tlv, next) = split_next_der_tlv(sd_rest)?;
        sd_rest = next;
        match tlv.first().copied() {
            Some(0xA0) => {
                anyhow::ensure!(
                    !seen_certs && !seen_crls,
                    "Duplicate or out-of-order [0] certificates in CMS SignedData"
                );
                seen_certs = true;
                let mut cert_slice = strip_der_tlv_header(tlv)?;
                while !cert_slice.is_empty() {
                    let (cert_tlv, c_next) = split_next_der_tlv(cert_slice)?;
                    cert_slice = c_next;
                    anyhow::ensure!(
                        certs.len() < MAX_CMS_CERTS,
                        "CMS SignedData exceeds maximum certificate count ({MAX_CMS_CERTS})"
                    );
                    if let Ok(parsed) = rasn::der::decode::<Certificate>(cert_tlv) {
                        certs.push((parsed, cert_tlv.to_vec()));
                    }
                }
            }
            Some(0xA1) => {
                anyhow::ensure!(!seen_crls, "Duplicate [1] crls in CMS SignedData");
                seen_crls = true;
            }
            Some(0x31) => {
                signer_infos_tlv = Some(tlv);
                anyhow::ensure!(
                    sd_rest.is_empty(),
                    "Trailing bytes after CMS SignedData.signerInfos SET"
                );
                break;
            }
            Some(other) => bail!("Unexpected tag 0x{other:02x} in CMS SignedData"),
            None => bail!("Empty TLV in CMS SignedData"),
        }
    }

    let signer_infos_set = signer_infos_tlv.context("CMS SignedData missing signerInfos SET")?;
    let mut si_cursor = strip_der_tlv_header(signer_infos_set)?;
    anyhow::ensure!(!si_cursor.is_empty(), "CMS SignedData has zero SignerInfos");

    let digest_input = match (detached_data, attached_payload) {
        (Some(_), Some(_)) => {
            bail!("Detached verification received unexpected attached eContent")
        }
        (Some(ext), None) => ext,
        (None, Some(att)) => att,
        (None, None) => bail!("Detached CMS SignedData requires detached_data for verification"),
    };

    // Precompute (issuer_der, serial_der) once per certificate to avoid O(S * C) re-encoding.
    let cert_ids: Vec<(Vec<u8>, Vec<u8>)> = certs
        .iter()
        .map(|(cert, _)| {
            let issuer = rasn::der::encode(&cert.tbs_certificate.issuer).unwrap_or_default();
            let serial = rasn::der::encode(&cert.tbs_certificate.serial_number).unwrap_or_default();
            (issuer, serial)
        })
        .collect();

    let mut signer_tlvs = Vec::new();
    while !si_cursor.is_empty() {
        let (si_tlv, next) = split_next_der_tlv(si_cursor)?;
        si_cursor = next;
        anyhow::ensure!(
            signer_tlvs.len() < MAX_CMS_SIGNERS,
            "CMS SignedData exceeds maximum SignerInfo count ({MAX_CMS_SIGNERS})"
        );
        signer_tlvs.push(si_tlv);
    }
    anyhow::ensure!(
        signer_tlvs.len() == 1,
        "CMS SignedData with multiple SignerInfos ({}) is not supported by single-signer verifier",
        signer_tlvs.len()
    );

    let outcome = verify_single_signer_info(
        signer_tlvs[0],
        &certs,
        &cert_ids,
        &signed_data_digest_algs,
        &encap_oid,
        digest_input,
        allow_legacy_sha1,
    )?;
    let (cert, cert_der) = &certs[outcome.signer_index];
    let mut chain_der: Vec<Vec<u8>> = Vec::with_capacity(certs.len());
    chain_der.push(cert_der.clone());
    for (idx, (_, der)) in certs.iter().enumerate() {
        if idx != outcome.signer_index {
            chain_der.push(der.clone());
        }
    }
    let subject_dn = format_x509_name_rfc4514(&cert.tbs_certificate.subject);
    Ok((
        cert.clone(),
        VerifiedCmsSigner {
            cert_der: cert_der.clone(),
            chain_der,
            subject_dn,
            signing_time: outcome.signing_time,
            content_type_oid: encap_oid,
            signature_bytes: outcome.signature_bytes,
            timestamp_token_der: outcome.timestamp_token_der,
            signed_attrs_der: outcome.signed_attrs_der,
        },
    ))
}

struct SignerVerifyOutcome {
    signer_index: usize,
    signing_time: Option<i64>,
    signature_bytes: Vec<u8>,
    timestamp_token_der: Option<Vec<u8>>,
    signed_attrs_der: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EcdsaCrossHashKind {
    P256Sha384,
    P384Sha256,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CmsVerifyAlgorithm {
    Modern(SigningKeyAlgorithm),
    EcdsaCrossHash(EcdsaCrossHashKind),
    LegacyRsaPkcs1v15Sha1,
}

fn verify_single_signer_info(
    si_tlv: &[u8],
    certs: &[(Certificate, Vec<u8>)],
    cert_ids: &[(Vec<u8>, Vec<u8>)],
    signed_data_digest_algs: &HashSet<Vec<u32>>,
    encap_oid: &[u32],
    digest_input: &[u8],
    allow_legacy_sha1: bool,
) -> Result<SignerVerifyOutcome> {
    anyhow::ensure!(
        si_tlv.first() == Some(&0x30),
        "CMS SignerInfo must be a DER SEQUENCE"
    );
    let si_body = strip_der_tlv_header(si_tlv)?;
    let (version_tlv, rest) = split_next_der_tlv(si_body)?;
    anyhow::ensure!(
        version_tlv.first() == Some(&0x02),
        "CMS SignerInfo.version must be INTEGER (0x02)"
    );
    let (sid_tlv, rest) = split_next_der_tlv(rest)?;
    let (digest_alg_tlv, mut rest) = split_next_der_tlv(rest)?;

    // Optional [0] IMPLICIT signedAttrs
    let (signed_attrs_tlv, rest_after_sa) = if rest.first() == Some(&0xA0) {
        let (sa, next) = split_next_der_tlv(rest)?;
        (Some(sa), next)
    } else {
        (None, rest)
    };
    rest = rest_after_sa;

    let (sig_alg_tlv, rest) = split_next_der_tlv(rest)?;
    let (sig_octet_tlv, rest_after_sig) = split_next_der_tlv(rest)?;
    anyhow::ensure!(
        sig_octet_tlv.first() == Some(&0x04),
        "SignerInfo.signature must be an OCTET STRING"
    );
    let signature = strip_der_tlv_header(sig_octet_tlv)?;

    // Optional [1] IMPLICIT unsignedAttrs (RFC 3161 timestamp tokens)
    let timestamp_token_der = if rest_after_sig.is_empty() {
        None
    } else {
        anyhow::ensure!(
            rest_after_sig.first() == Some(&0xA1),
            "Unexpected trailing bytes inside CMS SignerInfo"
        );
        let (ua_tlv, ua_trailing) = split_next_der_tlv(rest_after_sig)?;
        anyhow::ensure!(
            ua_trailing.is_empty(),
            "Trailing bytes after CMS SignerInfo.unsignedAttrs"
        );
        extract_timestamp_token_from_unsigned_attrs(strip_der_tlv_header(ua_tlv)?)?
    };

    // Locate the matching certificate via IssuerAndSerialNumber or SubjectKeyIdentifier.
    let signer_index = find_signer_cert_index(sid_tlv, certs, cert_ids)
        .context("No certificate in CMS SignedData matched SignerInfo.sid")?;
    let signer_cert = &certs[signer_index].0;
    let spki_der = rasn::der::encode(&signer_cert.tbs_certificate.subject_public_key_info)
        .map_err(|err| anyhow::anyhow!("Failed encoding signer SPKI DER: {err}"))?;

    let digest_oid = decode_alg_id_oid(digest_alg_tlv)?;
    anyhow::ensure!(
        signed_data_digest_algs.contains(&digest_oid),
        "SignerInfo.digestAlgorithm {digest_oid:?} is not listed in SignedData.digestAlgorithms"
    );
    let sig_oid = decode_alg_id_oid(sig_alg_tlv)?;
    let signer_curve_oid: Option<Vec<u32>> = signer_cert
        .tbs_certificate
        .subject_public_key_info
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| rasn::der::decode::<rasn::types::ObjectIdentifier>(p.as_bytes()).ok())
        .map(|o| o.as_ref().to_vec());
    let verify_alg = map_cms_oids_to_verify_algorithm(
        &digest_oid,
        &sig_oid,
        signer_curve_oid.as_deref(),
        allow_legacy_sha1,
    )?;

    // RFC 5652 §5.3: signedAttrs is mandatory whenever eContentType != id-data.
    if encap_oid != OID_ID_DATA {
        anyhow::ensure!(
            signed_attrs_tlv.is_some(),
            "CMS signedAttrs is mandatory when eContentType != id-data"
        );
    }

    let mut signing_time: Option<i64> = None;
    let signed_payload = if let Some(sa_tlv) = signed_attrs_tlv {
        let sa_body = strip_der_tlv_header(sa_tlv)?;
        let expected_md = compute_verify_digest(verify_alg, digest_input);
        signing_time = validate_signed_attrs(sa_body, encap_oid, &expected_md)?;

        // RFC 5652 §5.4: re-tag 0xA0 -> 0x31 for signature verification
        Some(encode_der_tlv(0x31, sa_body))
    } else {
        None
    };

    let msg = signed_payload.as_deref().unwrap_or(digest_input);
    match verify_alg {
        CmsVerifyAlgorithm::Modern(alg) => {
            IdentityKeypair::verify_with_algorithm(&spki_der, alg, msg, signature)?;
        }
        CmsVerifyAlgorithm::EcdsaCrossHash(kind) => {
            let spki_alg_oid: &[u32] = signer_cert
                .tbs_certificate
                .subject_public_key_info
                .algorithm
                .algorithm
                .as_ref();
            anyhow::ensure!(
                spki_alg_oid == OID_EC_PUBLIC_KEY,
                "CMS ECDSA signer SPKI algorithm OID {spki_alg_oid:?} does not match id-ecPublicKey"
            );
            let ring_alg: &'static dyn ring::signature::VerificationAlgorithm = match kind {
                EcdsaCrossHashKind::P256Sha384 => &ring::signature::ECDSA_P256_SHA384_ASN1,
                EcdsaCrossHashKind::P384Sha256 => &ring::signature::ECDSA_P384_SHA256_ASN1,
            };
            let raw_pub = signer_cert
                .tbs_certificate
                .subject_public_key_info
                .subject_public_key
                .as_raw_slice();
            ring::signature::UnparsedPublicKey::new(ring_alg, raw_pub)
                .verify(msg, signature)
                .map_err(|_| anyhow::anyhow!("ECDSA CMS signature verification failed"))?;
        }
        CmsVerifyAlgorithm::LegacyRsaPkcs1v15Sha1 => {
            let spki_alg_oid: &[u32] = signer_cert
                .tbs_certificate
                .subject_public_key_info
                .algorithm
                .algorithm
                .as_ref();
            anyhow::ensure!(
                spki_alg_oid == OID_RSA_ENCRYPTION,
                "CMS legacy RSA signer SPKI algorithm OID {spki_alg_oid:?} does not match rsaEncryption"
            );
            let raw_pub = signer_cert
                .tbs_certificate
                .subject_public_key_info
                .subject_public_key
                .as_raw_slice();
            ring::signature::UnparsedPublicKey::new(
                &ring::signature::RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY,
                raw_pub,
            )
            .verify(msg, signature)
            .map_err(|_| {
                anyhow::anyhow!("Legacy RSA PKCS#1 v1.5 SHA-1 signature verification failed")
            })?;
        }
    }
    Ok(SignerVerifyOutcome {
        signer_index,
        signing_time,
        signature_bytes: signature.to_vec(),
        timestamp_token_der,
        signed_attrs_der: signed_attrs_tlv.map(|sa| sa.to_vec()),
    })
}

fn cert_matches_signer_id(
    sid_tlv: &[u8],
    cert: &Certificate,
    cert_issuer: &[u8],
    cert_serial: &[u8],
) -> bool {
    match sid_tlv.first().copied() {
        // Choice 1: IssuerAndSerialNumber (SEQUENCE, tag 0x30)
        Some(0x30) => {
            let Ok(ias_body) = strip_der_tlv_header(sid_tlv) else {
                return false;
            };
            let Ok((issuer_tlv, rest)) = split_next_der_tlv(ias_body) else {
                return false;
            };
            let Ok((serial_tlv, trailing)) = split_next_der_tlv(rest) else {
                return false;
            };
            if !trailing.is_empty() {
                return false;
            }
            !cert_issuer.is_empty()
                && !cert_serial.is_empty()
                && cert_issuer == issuer_tlv
                && cert_serial == serial_tlv
        }
        // Choice 2: SubjectKeyIdentifier ([0] IMPLICIT OCTET STRING, tag 0x80)
        Some(0x80) => {
            let Ok(target_ski) = strip_der_tlv_header(sid_tlv) else {
                return false;
            };
            let Some(exts) = &cert.tbs_certificate.extensions else {
                return false;
            };
            for ext in exts.iter() {
                if ext.extn_id.as_ref() == OID_SUBJECT_KEY_IDENTIFIER
                    && ext.extn_value.first() == Some(&0x04)
                {
                    // Extension value is DER-encoded OCTET STRING wrapping the key identifier bytes.
                    if let Ok(ext_ski) = strip_der_tlv_header(ext.extn_value.as_ref()) {
                        if ext_ski == target_ski {
                            return true;
                        }
                    }
                }
            }
            false
        }
        _ => false,
    }
}

#[cfg(test)]
fn find_signer_cert<'a>(sid_tlv: &[u8], certs: &'a [Certificate]) -> Option<&'a Certificate> {
    certs.iter().find(|cert| {
        let issuer = rasn::der::encode(&cert.tbs_certificate.issuer).unwrap_or_default();
        let serial = rasn::der::encode(&cert.tbs_certificate.serial_number).unwrap_or_default();
        cert_matches_signer_id(sid_tlv, cert, &issuer, &serial)
    })
}

fn find_signer_cert_index(
    sid_tlv: &[u8],
    certs: &[(Certificate, Vec<u8>)],
    cert_ids: &[(Vec<u8>, Vec<u8>)],
) -> Option<usize> {
    certs
        .iter()
        .zip(cert_ids.iter())
        .position(|((cert, _), (issuer, serial))| {
            cert_matches_signer_id(sid_tlv, cert, issuer, serial)
        })
}

/// Extracts all raw DER attribute value TLVs for `oid` from a `signedAttrs` TLV (`0xA0` or `0x31`).
pub fn extract_signed_attr_values(signed_attrs_der: &[u8], oid: &[u32]) -> Result<Vec<Vec<u8>>> {
    let target_oid_der = encode_oid_der(oid)?;
    let mut attrs_body = strip_der_tlv_header(signed_attrs_der)?;
    let mut values = Vec::new();
    while !attrs_body.is_empty() {
        let (attr_tlv, next) = split_next_der_tlv(attrs_body)?;
        attrs_body = next;
        let attr_body = strip_der_tlv_header(attr_tlv)?;
        let (oid_tlv, val_rest) = split_next_der_tlv(attr_body)?;
        if oid_tlv == target_oid_der {
            let (set_tlv, _) = split_next_der_tlv(val_rest)?;
            anyhow::ensure!(
                set_tlv.first() == Some(&0x31),
                "CMS Attribute.attrValues must be a DER SET"
            );
            let mut set_body = strip_der_tlv_header(set_tlv)?;
            while !set_body.is_empty() {
                let (val_tlv, s_next) = split_next_der_tlv(set_body)?;
                set_body = s_next;
                values.push(val_tlv.to_vec());
            }
        }
    }
    Ok(values)
}

fn validate_signed_attrs(
    mut attrs_body: &[u8],
    encap_oid: &[u32],
    expected_md: &[u8],
) -> Result<Option<i64>> {
    let ct_oid = encode_oid_der(OID_CONTENT_TYPE_ATTR)?;
    let md_oid = encode_oid_der(OID_MESSAGE_DIGEST_ATTR)?;
    let st_oid = encode_oid_der(OID_SIGNING_TIME_ATTR)?;

    let mut ct_count = 0usize;
    let mut md_count = 0usize;
    let mut st_count = 0usize;
    let mut signing_time: Option<i64> = None;

    while !attrs_body.is_empty() {
        let (attr_tlv, next) = split_next_der_tlv(attrs_body)?;
        attrs_body = next;
        anyhow::ensure!(
            attr_tlv.first() == Some(&0x30),
            "CMS Attribute must be a DER SEQUENCE"
        );
        let attr_body = strip_der_tlv_header(attr_tlv)?;
        let (oid_tlv, val_rest) = split_next_der_tlv(attr_body)?;
        let (set_tlv, attr_trailing) = split_next_der_tlv(val_rest)?;
        anyhow::ensure!(
            attr_trailing.is_empty(),
            "Trailing bytes inside CMS Attribute SEQUENCE"
        );
        anyhow::ensure!(
            set_tlv.first() == Some(&0x31),
            "CMS Attribute.attrValues must be a DER SET"
        );
        let set_body = strip_der_tlv_header(set_tlv)?;

        if oid_tlv == ct_oid {
            ct_count += 1;
            anyhow::ensure!(
                ct_count == 1,
                "Duplicate contentType attribute in CMS signedAttrs"
            );
            let (val_tlv, rem) = split_next_der_tlv(set_body)?;
            anyhow::ensure!(
                rem.is_empty(),
                "CMS contentType signed attribute must contain exactly one value"
            );
            let parsed_ct =
                rasn::der::decode::<rasn::types::ObjectIdentifier>(val_tlv).map_err(|err| {
                    anyhow::anyhow!("Failed decoding contentType attribute OID: {err}")
                })?;
            anyhow::ensure!(
                parsed_ct.as_ref() == encap_oid,
                "CMS signedAttrs contentType {:?} does not match encapContentInfo.eContentType {:?}",
                parsed_ct.as_ref(),
                encap_oid
            );
        } else if oid_tlv == md_oid {
            md_count += 1;
            anyhow::ensure!(
                md_count == 1,
                "Duplicate messageDigest attribute in CMS signedAttrs"
            );
            let (octet_tlv, rem) = split_next_der_tlv(set_body)?;
            anyhow::ensure!(
                rem.is_empty(),
                "CMS messageDigest signed attribute must contain exactly one value"
            );
            anyhow::ensure!(
                octet_tlv.first() == Some(&0x04),
                "messageDigest attribute value must be an OCTET STRING"
            );
            let actual_md = strip_der_tlv_header(octet_tlv)?;
            anyhow::ensure!(
                actual_md == expected_md,
                "CMS signedAttrs messageDigest mismatch"
            );
        } else if oid_tlv == st_oid {
            st_count += 1;
            anyhow::ensure!(
                st_count == 1,
                "Duplicate signingTime attribute in CMS signedAttrs"
            );
            anyhow::ensure!(
                !set_body.is_empty(),
                "CMS signingTime signed attribute must contain exactly one value"
            );
            let (time_tlv, rem) = split_next_der_tlv(set_body)?;
            anyhow::ensure!(
                rem.is_empty(),
                "CMS signingTime signed attribute must contain exactly one value"
            );
            let t = rasn::der::decode::<Time>(time_tlv).map_err(|err| {
                anyhow::anyhow!("Failed decoding CMS signingTime DER Time: {err}")
            })?;
            signing_time = Some(parse_x509_time_unix(&t)?);
        }
    }

    anyhow::ensure!(
        ct_count == 1,
        "CMS signedAttrs missing required contentType attribute"
    );
    anyhow::ensure!(
        md_count == 1,
        "CMS signedAttrs missing required messageDigest attribute"
    );
    Ok(signing_time)
}

fn extract_timestamp_token_from_unsigned_attrs(mut ua_body: &[u8]) -> Result<Option<Vec<u8>>> {
    let ms_oid = encode_oid_der(TimestampAttrOid::MicrosoftRfc3161CounterSign.oid())?;
    let rfc_oid = encode_oid_der(TimestampAttrOid::Rfc3161SignatureTimeStampToken.oid())?;
    let mut found: Option<Vec<u8>> = None;
    while !ua_body.is_empty() {
        let (attr_tlv, next) = split_next_der_tlv(ua_body)?;
        ua_body = next;
        anyhow::ensure!(
            attr_tlv.first() == Some(&0x30),
            "CMS unsignedAttr must be SEQUENCE (0x30)"
        );
        let attr_body = strip_der_tlv_header(attr_tlv)?;
        let (oid_tlv, val_rest) = split_next_der_tlv(attr_body)?;
        let (set_tlv, attr_trailing) = split_next_der_tlv(val_rest)?;
        anyhow::ensure!(
            attr_trailing.is_empty(),
            "Trailing bytes in CMS unsignedAttr SEQUENCE"
        );
        anyhow::ensure!(
            set_tlv.first() == Some(&0x31),
            "CMS unsignedAttr values must be SET (0x31)"
        );
        let set_body = strip_der_tlv_header(set_tlv)?;
        if oid_tlv == ms_oid || oid_tlv == rfc_oid {
            anyhow::ensure!(
                found.is_none(),
                "Duplicate timestamp token attribute in CMS unsignedAttrs"
            );
            anyhow::ensure!(
                !set_body.is_empty(),
                "Empty timestamp token SET in CMS unsignedAttrs"
            );
            let (token_tlv, rem) = split_next_der_tlv(set_body)?;
            anyhow::ensure!(
                rem.is_empty(),
                "Trailing bytes in CMS timestamp token attribute SET"
            );
            found = Some(token_tlv.to_vec());
        }
    }
    Ok(found)
}

fn decode_alg_id_oid(alg_id_tlv: &[u8]) -> Result<Vec<u32>> {
    anyhow::ensure!(
        alg_id_tlv.first() == Some(&0x30),
        "AlgorithmIdentifier must be a DER SEQUENCE (0x30)"
    );
    let body = strip_der_tlv_header(alg_id_tlv)?;
    let (oid_tlv, _) = split_next_der_tlv(body)?;
    let oid = rasn::der::decode::<rasn::types::ObjectIdentifier>(oid_tlv)
        .map_err(|err| anyhow::anyhow!("Failed decoding AlgorithmIdentifier OID: {err}"))?;
    Ok(oid.as_ref().to_vec())
}

fn compute_verify_digest(alg: CmsVerifyAlgorithm, data: &[u8]) -> Vec<u8> {
    match alg {
        CmsVerifyAlgorithm::Modern(signing_alg) => compute_digest(signing_alg, data),
        CmsVerifyAlgorithm::EcdsaCrossHash(EcdsaCrossHashKind::P256Sha384) => {
            compute_digest(SigningKeyAlgorithm::EcdsaP384Sha384, data)
        }
        CmsVerifyAlgorithm::EcdsaCrossHash(EcdsaCrossHashKind::P384Sha256) => {
            compute_digest(SigningKeyAlgorithm::EcdsaP256Sha256, data)
        }
        CmsVerifyAlgorithm::LegacyRsaPkcs1v15Sha1 => {
            ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, data)
                .as_ref()
                .to_vec()
        }
    }
}

fn map_cms_oids_to_verify_algorithm(
    digest_oid: &[u32],
    sig_oid: &[u32],
    signer_curve_oid: Option<&[u32]>,
    allow_legacy_sha1: bool,
) -> Result<CmsVerifyAlgorithm> {
    match (digest_oid, sig_oid) {
        (OID_SHA1, OID_SHA1_WITH_RSA) | (OID_SHA1, OID_RSA_ENCRYPTION) if allow_legacy_sha1 => {
            Ok(CmsVerifyAlgorithm::LegacyRsaPkcs1v15Sha1)
        }
        (OID_SHA256, OID_SHA256_WITH_RSA) | (OID_SHA256, OID_RSA_ENCRYPTION) => Ok(
            CmsVerifyAlgorithm::Modern(SigningKeyAlgorithm::RsaPkcs1v15Sha256),
        ),
        (OID_SHA384, OID_SHA384_WITH_RSA) | (OID_SHA384, OID_RSA_ENCRYPTION) => Ok(
            CmsVerifyAlgorithm::Modern(SigningKeyAlgorithm::RsaPkcs1v15Sha384),
        ),
        (OID_SHA512, OID_SHA512_WITH_RSA) | (OID_SHA512, OID_RSA_ENCRYPTION) => Ok(
            CmsVerifyAlgorithm::Modern(SigningKeyAlgorithm::RsaPkcs1v15Sha512),
        ),
        (OID_SHA256, OID_ECDSA_WITH_SHA256) => match signer_curve_oid {
            Some(OID_SECP384R1) => Ok(CmsVerifyAlgorithm::EcdsaCrossHash(
                EcdsaCrossHashKind::P384Sha256,
            )),
            _ => Ok(CmsVerifyAlgorithm::Modern(
                SigningKeyAlgorithm::EcdsaP256Sha256,
            )),
        },
        (OID_SHA384, OID_ECDSA_WITH_SHA384) => match signer_curve_oid {
            Some(OID_SECP256R1) => Ok(CmsVerifyAlgorithm::EcdsaCrossHash(
                EcdsaCrossHashKind::P256Sha384,
            )),
            _ => Ok(CmsVerifyAlgorithm::Modern(
                SigningKeyAlgorithm::EcdsaP384Sha384,
            )),
        },
        (OID_SHA512, OID_ECDSA_WITH_SHA512) => Ok(CmsVerifyAlgorithm::Modern(
            SigningKeyAlgorithm::EcdsaP384Sha512,
        )),
        _ => bail!(
            "Unsupported CMS digest/signature OID pair: digest={digest_oid:?}, sig={sig_oid:?}"
        ),
    }
}

/// Extracts encapsulated payload bytes from an ASN.1 BER-encoded CMS `SignedData` envelope
/// (including indefinite-length BER `.mobileprovision` / `.provisionprofile` files).
pub fn extract_cms_ber_encapsulated_content(ber_bytes: &[u8]) -> Result<Vec<u8>> {
    let ci: rasn_cms::ContentInfo = rasn::ber::decode(ber_bytes)
        .map_err(|err| anyhow::anyhow!("Failed to decode BER CMS ContentInfo: {err}"))?;
    let sd: rasn_cms::SignedData = rasn::ber::decode(ci.content.as_bytes())
        .map_err(|err| anyhow::anyhow!("Failed to decode BER CMS SignedData: {err}"))?;
    let content = sd
        .encap_content_info
        .content
        .context("BER CMS SignedData has no encapsulated content")?;
    Ok(content.to_vec())
}

fn digest_oid_for_algorithm(alg: SigningKeyAlgorithm) -> &'static [u32] {
    match alg {
        SigningKeyAlgorithm::RsaPkcs1v15Sha256
        | SigningKeyAlgorithm::RsaPssSha256
        | SigningKeyAlgorithm::EcdsaP256Sha256 => OID_SHA256,
        SigningKeyAlgorithm::RsaPkcs1v15Sha384 | SigningKeyAlgorithm::EcdsaP384Sha384 => OID_SHA384,
        SigningKeyAlgorithm::RsaPkcs1v15Sha512
        | SigningKeyAlgorithm::RsaPssSha512
        | SigningKeyAlgorithm::EcdsaP384Sha512 => OID_SHA512,
    }
}

fn compute_digest(alg: SigningKeyAlgorithm, data: &[u8]) -> Vec<u8> {
    match alg {
        SigningKeyAlgorithm::RsaPkcs1v15Sha256
        | SigningKeyAlgorithm::RsaPssSha256
        | SigningKeyAlgorithm::EcdsaP256Sha256 => Sha256::digest(data).to_vec(),
        SigningKeyAlgorithm::RsaPkcs1v15Sha384 | SigningKeyAlgorithm::EcdsaP384Sha384 => {
            Sha384::digest(data).to_vec()
        }
        SigningKeyAlgorithm::RsaPkcs1v15Sha512
        | SigningKeyAlgorithm::RsaPssSha512
        | SigningKeyAlgorithm::EcdsaP384Sha512 => Sha512::digest(data).to_vec(),
    }
}

fn encode_algorithm_identifier(oid: &[u32], include_null: bool) -> Result<Vec<u8>> {
    let mut body = encode_oid_der(oid)?;
    if include_null {
        body.extend_from_slice(&[0x05, 0x00]);
    }
    Ok(encode_der_tlv(0x30, &body))
}

fn encode_signature_algorithm_identifier(
    alg: SigningKeyAlgorithm,
    rsa_oid_mode: RsaCmsSigOidMode,
) -> Result<Vec<u8>> {
    match alg {
        SigningKeyAlgorithm::RsaPkcs1v15Sha256 => {
            let oid = match rsa_oid_mode {
                RsaCmsSigOidMode::Sha256WithRsa => OID_SHA256_WITH_RSA,
                RsaCmsSigOidMode::RsaEncryption => OID_RSA_ENCRYPTION,
            };
            // RFC 4055 / RFC 3370: RSA PKCS#1 v1.5 MUST include ASN.1 NULL parameters.
            encode_algorithm_identifier(oid, true)
        }
        SigningKeyAlgorithm::RsaPkcs1v15Sha384 => {
            let oid = match rsa_oid_mode {
                RsaCmsSigOidMode::Sha256WithRsa => OID_SHA384_WITH_RSA,
                RsaCmsSigOidMode::RsaEncryption => OID_RSA_ENCRYPTION,
            };
            encode_algorithm_identifier(oid, true)
        }
        SigningKeyAlgorithm::RsaPkcs1v15Sha512 => {
            let oid = match rsa_oid_mode {
                RsaCmsSigOidMode::Sha256WithRsa => OID_SHA512_WITH_RSA,
                RsaCmsSigOidMode::RsaEncryption => OID_RSA_ENCRYPTION,
            };
            encode_algorithm_identifier(oid, true)
        }
        // RFC 5758 §3.2: ECDSA signatureAlgorithm parameters MUST be absent (None).
        SigningKeyAlgorithm::EcdsaP256Sha256 => {
            encode_algorithm_identifier(OID_ECDSA_WITH_SHA256, false)
        }
        SigningKeyAlgorithm::EcdsaP384Sha384 => {
            encode_algorithm_identifier(OID_ECDSA_WITH_SHA384, false)
        }
        SigningKeyAlgorithm::EcdsaP384Sha512 => {
            encode_algorithm_identifier(OID_ECDSA_WITH_SHA512, false)
        }
        SigningKeyAlgorithm::RsaPssSha256 | SigningKeyAlgorithm::RsaPssSha512 => {
            bail!(
                "RSA-PSS CMS SignedData is not used by platform profiles; use PKCS#1 v1.5 or ECDSA"
            )
        }
    }
}

/// Encodes a CMS `Attribute ::= SEQUENCE { attrType OID, attrValues SET OF AttributeValue }`
/// with a single pre-encoded DER `value_der` inside the `SET`.
pub fn encode_cms_attribute(oid: &[u32], value_der: &[u8]) -> Result<Vec<u8>> {
    let oid_der = encode_oid_der(oid)?;
    let set_der = encode_der_tlv(0x31, value_der);
    let mut body = Vec::with_capacity(oid_der.len() + set_der.len());
    body.extend_from_slice(&oid_der);
    body.extend_from_slice(&set_der);
    Ok(encode_der_tlv(0x30, &body))
}

/// Encodes an ASN.1 DER `OBJECT IDENTIFIER` TLV from dotted arc integers.
pub fn encode_asn1_oid_der(arcs: &[u32]) -> Result<Vec<u8>> {
    encode_oid_der(arcs)
}

/// Decodes an ASN.1 DER TLV header `(tag, header_len, content_len)`.
/// Rejects indefinite lengths (`0x80`), non-minimal long forms, and overflows.
pub fn parse_der_tlv_header(input: &[u8]) -> Result<(u8, usize, usize)> {
    anyhow::ensure!(input.len() >= 2, "Truncated ASN.1 DER TLV");
    let tag = input[0];
    anyhow::ensure!(
        (tag & 0x1F) != 0x1F,
        "High-tag-number ASN.1 tags are unsupported"
    );
    let first_len = input[1];
    let (header_len, value_len) = if first_len < 0x80 {
        (2usize, first_len as usize)
    } else {
        let num_octets = (first_len & 0x7F) as usize;
        anyhow::ensure!(
            num_octets > 0 && num_octets <= 4 && input.len() >= 2 + num_octets,
            "Invalid ASN.1 DER definite length"
        );
        anyhow::ensure!(
            input[2] != 0x00,
            "Non-minimal DER length encoding (leading zero byte)"
        );
        let mut len = 0usize;
        for &b in &input[2..2 + num_octets] {
            len = (len << 8) | (b as usize);
        }
        anyhow::ensure!(len >= 128, "Non-minimal DER long-form length (< 128)");
        (2 + num_octets, len)
    };
    let _total = header_len
        .checked_add(value_len)
        .context("ASN.1 DER TLV length overflow")?;
    Ok((tag, header_len, value_len))
}

/// Splits the first ASN.1 DER TLV from `input`, returning `(tlv_slice, remaining_slice)`.
pub fn split_der_tlv(input: &[u8]) -> Result<(&[u8], &[u8])> {
    let (_tag, header_len, value_len) = parse_der_tlv_header(input)?;
    let total = header_len
        .checked_add(value_len)
        .context("ASN.1 DER TLV length overflow")?;
    anyhow::ensure!(total <= input.len(), "ASN.1 DER TLV exceeds input buffer");
    Ok((&input[..total], &input[total..]))
}

/// Strips the outer ASN.1 DER tag + length header from a single TLV, returning the value slice.
/// Used by Windows Authenticode (`AttachedPkcs7RawAny`) to hash the inner `SpcIndirectDataContent`
/// SEQUENCE value octets per Microsoft Authenticode PE/MSIX specification.
pub fn strip_der_tlv_header(der: &[u8]) -> Result<&[u8]> {
    let (_tag, header_len, value_len) = parse_der_tlv_header(der)?;
    let total_len = header_len
        .checked_add(value_len)
        .ok_or_else(|| anyhow::anyhow!("DER TLV length overflow ({header_len} + {value_len})"))?;
    anyhow::ensure!(
        total_len == der.len(),
        "DER TLV length mismatch ({} + {} != {})",
        header_len,
        value_len,
        der.len()
    );
    Ok(&der[header_len..])
}

pub fn encode_der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len().saturating_add(6));
    out.push(tag);
    let len = value.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else if len <= 0xFF_FFFF {
        out.push(0x83);
        out.push(((len >> 16) & 0xFF) as u8);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push((len & 0xFF) as u8);
    } else {
        let len_u32 = u32::try_from(len)
            .expect("DER TLV value length exceeds 4 GiB u32 definite-length limit");
        out.push(0x84);
        out.extend_from_slice(&len_u32.to_be_bytes());
    }
    out.extend_from_slice(value);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::tsa::encode_u64_integer_der;

    const OID_DATA: &[u32] = &[1, 2, 840, 113549, 1, 7, 1];
    const OID_SPC_INDIRECT_DATA: &[u32] = &[1, 3, 6, 1, 4, 1, 311, 2, 1, 4];
    const OID_TST_INFO: &[u32] = &[1, 2, 840, 113549, 1, 9, 16, 1, 4];

    fn build_mock_tsa_response(req_der: &[u8], override_nonce: Option<u64>) -> Result<Vec<u8>> {
        // Parse messageImprint and nonce from TimeStampReq
        let req_body = strip_der_tlv_header(req_der)?;
        let (_ver, rest) = split_next_der_tlv(req_body)?;
        let (imprint_tlv, rest) = split_next_der_tlv(rest)?;
        let (nonce_tlv, _) = split_next_der_tlv(rest)?;
        let final_nonce_tlv = match override_nonce {
            Some(n) => encode_u64_integer_der(n),
            None => nonce_tlv.to_vec(),
        };

        // Build minimal TSTInfo SEQUENCE
        let mut tst_body = Vec::new();
        tst_body.extend_from_slice(&[0x02, 0x01, 0x01]); // version = 1
        tst_body.extend_from_slice(&encode_oid_der(&[1, 2, 3, 4])?); // policy
        tst_body.extend_from_slice(imprint_tlv); // messageImprint
        tst_body.extend_from_slice(&[0x02, 0x01, 0x2A]); // serialNumber = 42
        tst_body.extend_from_slice(&encode_der_tlv(0x18, b"20260101000000Z")); // genTime
        tst_body.extend_from_slice(&final_nonce_tlv);
        let tst_info_der = encode_der_tlv(0x30, &tst_body);

        // Wrap TSTInfo in a CMS SignedData ContentInfo
        let signer = IdentityKeypair::debug_identity();
        let token_der = CmsSignedDataBuilder {
            signer,
            algorithm: SigningKeyAlgorithm::RsaPkcs1v15Sha256,
            content_type_oid: OID_TST_INFO,
            content_mode: CmsContentMode::AttachedRfc5652OctetString {
                data: &tst_info_der,
            },
            rsa_oid_mode: RsaCmsSigOidMode::Sha256WithRsa,
            extra_signed_attrs: Vec::new(),
            timestamp_attr_oid: None,
        }
        .build_der(None)?;

        // TimeStampResp ::= SEQUENCE { status PKIStatusInfo { status INTEGER(0) }, timeStampToken }
        let status_info = encode_der_tlv(0x30, &[0x02, 0x01, 0x00]);
        let mut resp_body = Vec::new();
        resp_body.extend_from_slice(&status_info);
        resp_body.extend_from_slice(&token_der);
        Ok(encode_der_tlv(0x30, &resp_body))
    }

    #[test]
    fn test_cms_roundtrip_detached_attached_and_pkcs7_raw_any_rsa_ecdsa_p256_p384() -> Result<()> {
        let rsa = IdentityKeypair::debug_identity().clone();
        let p256 = IdentityKeypair::test_ecdsa_p256_identity();
        let p384 = IdentityKeypair::test_ecdsa_p384_identity();

        let payload = b"canonical CMS payload bytes for multi-algorithm verification";
        let spc_inner = encode_der_tlv(0x04, b"mock-spc-indirect-data");
        let spc_full_tlv = encode_der_tlv(0x30, &spc_inner);
        let spc_digest_body = strip_der_tlv_header(&spc_full_tlv)?;

        for (signer, alg, rsa_mode) in [
            (
                &rsa,
                SigningKeyAlgorithm::RsaPkcs1v15Sha256,
                RsaCmsSigOidMode::Sha256WithRsa,
            ),
            (
                &rsa,
                SigningKeyAlgorithm::RsaPkcs1v15Sha256,
                RsaCmsSigOidMode::RsaEncryption,
            ),
            (
                &p256,
                SigningKeyAlgorithm::EcdsaP256Sha256,
                RsaCmsSigOidMode::Sha256WithRsa,
            ),
            (
                &p384,
                SigningKeyAlgorithm::EcdsaP384Sha384,
                RsaCmsSigOidMode::Sha256WithRsa,
            ),
            (
                &p384,
                SigningKeyAlgorithm::EcdsaP384Sha512,
                RsaCmsSigOidMode::Sha256WithRsa,
            ),
        ] {
            // 1. Detached RFC 5652
            let detached_der = CmsSignedDataBuilder {
                signer,
                algorithm: alg,
                content_type_oid: OID_DATA,
                content_mode: CmsContentMode::Detached {
                    external_data: payload,
                },
                rsa_oid_mode: rsa_mode,
                extra_signed_attrs: Vec::new(),
                timestamp_attr_oid: None,
            }
            .build_der(None)?;
            verify_cms_signed_data(&detached_der, Some(payload))?;
            assert!(verify_cms_signed_data(&detached_der, Some(b"tampered")).is_err());

            // 2. Attached RFC 5652 OCTET STRING
            let attached_der = CmsSignedDataBuilder {
                signer,
                algorithm: alg,
                content_type_oid: OID_DATA,
                content_mode: CmsContentMode::AttachedRfc5652OctetString { data: payload },
                rsa_oid_mode: rsa_mode,
                extra_signed_attrs: Vec::new(),
                timestamp_attr_oid: None,
            }
            .build_der(None)?;
            verify_cms_signed_data(&attached_der, None)?;
            assert_eq!(
                extract_cms_ber_encapsulated_content(&attached_der)?,
                payload
            );

            // 3. PKCS#7 v1.5 RawAny (Authenticode)
            let pkcs7_der = CmsSignedDataBuilder {
                signer,
                algorithm: alg,
                content_type_oid: OID_SPC_INDIRECT_DATA,
                content_mode: CmsContentMode::AttachedPkcs7RawAny {
                    full_tlv: &spc_full_tlv,
                    digest_body: spc_digest_body,
                },
                rsa_oid_mode: rsa_mode,
                extra_signed_attrs: Vec::new(),
                timestamp_attr_oid: None,
            }
            .build_der(None)?;
            verify_cms_signed_data(&pkcs7_der, None)?;
            // PKCS#7 v1.5 Authenticode SignedData.version MUST be 1 for Windows Crypt32 / MakeAppx.
            let ci_body = strip_der_tlv_header(&pkcs7_der)?;
            let (_, ci_rest) = split_next_der_tlv(ci_body)?;
            let (exp0, _) = split_next_der_tlv(ci_rest)?;
            let sd_tlv = strip_der_tlv_header(exp0)?;
            let sd_body = strip_der_tlv_header(sd_tlv)?;
            let (ver_tlv, _) = split_next_der_tlv(sd_body)?;
            assert_eq!(
                ver_tlv,
                &[0x02, 0x01, 0x01],
                "AttachedPkcs7RawAny SignedData.version must be 1 for Windows Authenticode"
            );
        }

        // 4. Verify RFC 5758 §3.2: ECDSA signatureAlgorithm has NO NULL parameter (only OID)
        let ecdsa_sig_alg = encode_signature_algorithm_identifier(
            SigningKeyAlgorithm::EcdsaP256Sha256,
            RsaCmsSigOidMode::Sha256WithRsa,
        )?;
        assert!(
            !ecdsa_sig_alg.ends_with(&[0x05, 0x00]),
            "ECDSA signatureAlgorithm must omit ASN.1 NULL parameters"
        );
        let rsa_sig_alg = encode_signature_algorithm_identifier(
            SigningKeyAlgorithm::RsaPkcs1v15Sha256,
            RsaCmsSigOidMode::Sha256WithRsa,
        )?;
        assert!(
            rsa_sig_alg.ends_with(&[0x05, 0x00]),
            "RSA signatureAlgorithm must include ASN.1 NULL parameters"
        );

        // 5. Mock RFC 3161 TSA attachment (both Microsoft & standard OIDs) + nonce mismatch rejection
        for ts_oid in [
            TimestampAttrOid::MicrosoftRfc3161CounterSign,
            TimestampAttrOid::Rfc3161SignatureTimeStampToken,
        ] {
            let mut mock_ok = |req: &[u8]| build_mock_tsa_response(req, None);
            let ts_der = CmsSignedDataBuilder {
                signer: &rsa,
                algorithm: SigningKeyAlgorithm::RsaPkcs1v15Sha256,
                content_type_oid: OID_DATA,
                content_mode: CmsContentMode::Detached {
                    external_data: payload,
                },
                rsa_oid_mode: RsaCmsSigOidMode::Sha256WithRsa,
                extra_signed_attrs: Vec::new(),
                timestamp_attr_oid: Some(ts_oid),
            }
            .build_der(Some(&mut mock_ok))?;
            verify_cms_signed_data(&ts_der, Some(payload))?;
        }

        let mut mock_bad_nonce = |req: &[u8]| build_mock_tsa_response(req, Some(0xDEAD_BEEF));
        let bad_res = CmsSignedDataBuilder {
            signer: &rsa,
            algorithm: SigningKeyAlgorithm::RsaPkcs1v15Sha256,
            content_type_oid: OID_DATA,
            content_mode: CmsContentMode::Detached {
                external_data: payload,
            },
            rsa_oid_mode: RsaCmsSigOidMode::Sha256WithRsa,
            extra_signed_attrs: Vec::new(),
            timestamp_attr_oid: Some(TimestampAttrOid::Rfc3161SignatureTimeStampToken),
        }
        .build_der(Some(&mut mock_bad_nonce));
        assert!(bad_res.is_err(), "TSA nonce mismatch must be rejected");

        Ok(())
    }

    #[test]
    fn test_find_signer_cert_rejects_mismatched_issuer_serial_and_matches_ski() -> Result<()> {
        let rsa = IdentityKeypair::debug_identity();
        let p256 = IdentityKeypair::test_ecdsa_p256_identity();
        let certs = vec![rsa.x509_certificate().clone()];

        // 1. Matching IssuerAndSerialNumber returns Some
        let rsa_issuer = rasn::der::encode(&rsa.x509_certificate().tbs_certificate.issuer).unwrap();
        let rsa_serial =
            rasn::der::encode(&rsa.x509_certificate().tbs_certificate.serial_number).unwrap();
        let mut matching_ias_body = Vec::new();
        matching_ias_body.extend_from_slice(&rsa_issuer);
        matching_ias_body.extend_from_slice(&rsa_serial);
        let matching_ias = encode_der_tlv(0x30, &matching_ias_body);
        assert!(find_signer_cert(&matching_ias, &certs).is_some());

        // 2. Mismatched IssuerAndSerialNumber MUST return None (no fallback to certs.first())
        let p256_issuer =
            rasn::der::encode(&p256.x509_certificate().tbs_certificate.issuer).unwrap();
        let p256_serial =
            rasn::der::encode(&p256.x509_certificate().tbs_certificate.serial_number).unwrap();
        let mut mismatched_ias_body = Vec::new();
        mismatched_ias_body.extend_from_slice(&p256_issuer);
        mismatched_ias_body.extend_from_slice(&p256_serial);
        let mismatched_ias = encode_der_tlv(0x30, &mismatched_ias_body);
        assert!(
            find_signer_cert(&mismatched_ias, &certs).is_none(),
            "mismatched IssuerAndSerialNumber must not fall back to certs.first()"
        );

        // 3. SubjectKeyIdentifier ([0] IMPLICIT OCTET STRING, tag 0x80) matching & mismatch
        let ski_bytes: [u8; 20] = [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE,
            0xFF, 0x01, 0x02, 0x03, 0x04, 0x05,
        ];
        let mut cert_with_ski = rsa.x509_certificate().clone();
        let ski_ext = rasn_pkix::Extension {
            extn_id: rasn::types::ObjectIdentifier::new_unchecked(
                OID_SUBJECT_KEY_IDENTIFIER.to_vec().into(),
            ),
            critical: false,
            extn_value: rasn::types::OctetString::from(encode_der_tlv(0x04, &ski_bytes)),
        };
        let mut ext_list: Vec<rasn_pkix::Extension> = cert_with_ski
            .tbs_certificate
            .extensions
            .take()
            .map(|e| e.to_vec())
            .unwrap_or_default();
        ext_list.push(ski_ext);
        cert_with_ski.tbs_certificate.extensions = Some(rasn_pkix::Extensions::from(ext_list));
        let certs_with_ski = vec![cert_with_ski];

        let matching_ski = encode_der_tlv(0x80, &ski_bytes);
        assert!(
            find_signer_cert(&matching_ski, &certs_with_ski).is_some(),
            "matching SKI [0] must locate the signer certificate"
        );

        let wrong_ski = encode_der_tlv(0x80, &[0xDE, 0xAD, 0xBE, 0xEF]);
        assert!(
            find_signer_cert(&wrong_ski, &certs_with_ski).is_none(),
            "mismatched SKI [0] must return None"
        );

        // Certificate without SKI extension must also return None for SKI lookup
        assert!(
            find_signer_cert(&matching_ski, &certs).is_none(),
            "SKI lookup must return None when no certificate has a matching SKI extension"
        );

        Ok(())
    }

    fn find_cms_certificates_set_tlv(cms_der: &[u8]) -> Result<&[u8]> {
        let ci_body = strip_der_tlv_header(cms_der)?;
        let (_ci_oid, ci_rest) = split_next_der_tlv(ci_body)?;
        let (explicit_0, _) = split_next_der_tlv(ci_rest)?;
        anyhow::ensure!(
            explicit_0.first() == Some(&0xA0),
            "CMS ContentInfo missing [0] EXPLICIT SignedData"
        );
        let sd_tlv = strip_der_tlv_header(explicit_0)?;
        let sd_body = strip_der_tlv_header(sd_tlv)?;
        let (version_tlv, sd_rest) = split_next_der_tlv(sd_body)?;
        anyhow::ensure!(
            version_tlv.first() == Some(&0x02),
            "CMS SignedData.version must be INTEGER (0x02)"
        );
        let (_digest_algs, sd_rest) = split_next_der_tlv(sd_rest)?;
        let (_encap_ci, mut sd_rest) = split_next_der_tlv(sd_rest)?;
        while !sd_rest.is_empty() {
            let (tlv, next) = split_next_der_tlv(sd_rest)?;
            sd_rest = next;
            if tlv.first() == Some(&0xA0) {
                return Ok(tlv);
            }
            if tlv.first() == Some(&0x31) {
                break;
            }
        }
        anyhow::bail!("CMS SignedData has no [0] certificates set")
    }

    fn put_certificate_first_in_cms(cms_der: &[u8], cert_der: &[u8]) -> Result<Vec<u8>> {
        let certs_tlv = find_cms_certificates_set_tlv(cms_der)?;
        let body = strip_der_tlv_header(certs_tlv)?;
        let mut new_body = Vec::new();
        new_body.extend_from_slice(cert_der);
        let mut cursor = body;
        while !cursor.is_empty() {
            let (tlv, rest) = split_next_der_tlv(cursor)?;
            cursor = rest;
            if tlv != cert_der {
                new_body.extend_from_slice(tlv);
            }
        }
        let new_tlv = encode_der_tlv(0xA0, &new_body);
        let start = certs_tlv.as_ptr() as usize - cms_der.as_ptr() as usize;
        let end = start + certs_tlv.len();
        let mut out = Vec::with_capacity(cms_der.len() - certs_tlv.len() + new_tlv.len());
        out.extend_from_slice(&cms_der[..start]);
        out.extend_from_slice(&new_tlv);
        out.extend_from_slice(&cms_der[end..]);
        Ok(out)
    }

    fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        haystack.windows(needle.len()).position(|w| w == needle)
    }

    #[test]
    fn test_verify_cms_returning_signer_matches_sid_not_first_certificate() -> Result<()> {
        let real = IdentityKeypair::test_ecdsa_p256_identity();
        let decoy = IdentityKeypair::debug_identity();
        let payload = b"decoy-certificate regression payload";
        let real_der = real.leaf_certificate_der().to_vec();
        let decoy_der = decoy.leaf_certificate_der().to_vec();

        let cms_der = CmsSignedDataBuilder {
            signer: &real,
            algorithm: SigningKeyAlgorithm::EcdsaP256Sha256,
            content_type_oid: OID_DATA,
            content_mode: CmsContentMode::Detached {
                external_data: payload,
            },
            rsa_oid_mode: RsaCmsSigOidMode::Sha256WithRsa,
            extra_signed_attrs: Vec::new(),
            timestamp_attr_oid: None,
        }
        .build_der_with_extras(None, &[], &[decoy_der.as_slice()])?;

        // The builder emits the signer certificate before extras; reorder the [0] set so the
        // decoy genuinely precedes the real signer certificate on the wire.
        let reordered = put_certificate_first_in_cms(&cms_der, &decoy_der)?;
        let decoy_pos = find_subslice(&reordered, &decoy_der).expect("decoy cert present");
        let real_pos = find_subslice(&reordered, &real_der).expect("real cert present");
        assert!(
            decoy_pos < real_pos,
            "decoy must precede the real signer cert"
        );

        let (matched_cert, matched_der) =
            verify_cms_signed_data_returning_signer(&reordered, Some(payload))?;
        assert_eq!(matched_der, real_der);
        assert_eq!(&matched_cert, real.x509_certificate());
        assert_ne!(matched_der, decoy_der);

        // The thin wrapper keeps identical behavior, and tampering still fails.
        verify_cms_signed_data(&reordered, Some(payload))?;
        assert!(verify_cms_signed_data_returning_signer(&reordered, Some(b"tampered")).is_err());
        Ok(())
    }

    #[test]
    fn test_sign_and_verify_rsa_pkcs1_sha384() -> Result<()> {
        let rsa = IdentityKeypair::debug_identity();
        let payload = b"RSA PKCS#1 v1.5 SHA-384 payload for CMS and direct verification";

        // Direct sign/verify
        let sig = rsa.sign_with_algorithm(SigningKeyAlgorithm::RsaPkcs1v15Sha384, payload)?;
        IdentityKeypair::verify_with_algorithm(
            rsa.spki_der(),
            SigningKeyAlgorithm::RsaPkcs1v15Sha384,
            payload,
            &sig,
        )?;
        assert!(IdentityKeypair::verify_with_algorithm(
            rsa.spki_der(),
            SigningKeyAlgorithm::RsaPkcs1v15Sha384,
            b"tampered",
            &sig,
        )
        .is_err());

        // CMS SignedData roundtrip with both OID modes
        for rsa_mode in [
            RsaCmsSigOidMode::Sha256WithRsa,
            RsaCmsSigOidMode::RsaEncryption,
        ] {
            let cms_der = CmsSignedDataBuilder {
                signer: rsa,
                algorithm: SigningKeyAlgorithm::RsaPkcs1v15Sha384,
                content_type_oid: OID_DATA,
                content_mode: CmsContentMode::Detached {
                    external_data: payload,
                },
                rsa_oid_mode: rsa_mode,
                extra_signed_attrs: Vec::new(),
                timestamp_attr_oid: None,
            }
            .build_der(None)?;
            verify_cms_signed_data(&cms_der, Some(payload))?;
            assert!(verify_cms_signed_data(&cms_der, Some(b"tampered")).is_err());
        }

        Ok(())
    }

    #[test]
    fn test_der_tlv_bounds_and_checked_add() -> Result<()> {
        // 4-byte definite length 0xFFFFFFFF would overflow 32-bit `header_len + value_len`.
        let overflow_tlv = [0x04u8, 0x84, 0xFF, 0xFF, 0xFF, 0xFF];
        assert!(
            strip_der_tlv_header(&overflow_tlv).is_err(),
            "crafted 4-byte max length must return Err without overflowing"
        );

        // Roundtrip all definite-length encoding tiers supported by encode_der_tlv.
        for len in [0usize, 1, 127, 128, 255, 256, 65_535, 65_536] {
            let payload = vec![0xA5u8; len];
            let encoded = encode_der_tlv(0x04, &payload);
            let stripped = strip_der_tlv_header(&encoded)?;
            assert_eq!(stripped.len(), len);
            assert_eq!(stripped, payload.as_slice());
        }
        Ok(())
    }

    #[test]
    fn test_legacy_sha1_rsa_allowed_only_when_explicitly_enabled() -> Result<()> {
        for sig_oid in [OID_RSA_ENCRYPTION, OID_SHA1_WITH_RSA] {
            let strict_err = map_cms_oids_to_verify_algorithm(OID_SHA1, sig_oid, None, false)
                .expect_err("strict CMS verification must reject SHA-1");
            assert!(
                strict_err
                    .to_string()
                    .contains("Unsupported CMS digest/signature OID pair"),
                "unexpected strict error: {strict_err}"
            );

            let legacy = map_cms_oids_to_verify_algorithm(OID_SHA1, sig_oid, None, true)?;
            assert_eq!(legacy, CmsVerifyAlgorithm::LegacyRsaPkcs1v15Sha1);
        }

        // Verify SHA-1 digest length is 20 bytes and matches ring's legacy SHA-1 output.
        let digest = compute_verify_digest(CmsVerifyAlgorithm::LegacyRsaPkcs1v15Sha1, b"apple-tsa");
        assert_eq!(digest.len(), 20);
        assert_eq!(
            digest,
            ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, b"apple-tsa").as_ref()
        );
        Ok(())
    }

    #[test]
    fn test_cr39_rejects_missing_signed_attrs_when_econtent_type_not_id_data() -> Result<()> {
        let signer = IdentityKeypair::debug_identity();
        let payload = b"non-data payload";
        let payload_digest = Sha256::digest(payload);

        // Build a SignedData with eContentType != id-data and NO signedAttrs (raw signature over payload).
        let sig = signer.sign_with_algorithm(SigningKeyAlgorithm::RsaPkcs1v15Sha256, payload)?;
        let digest_alg_id = encode_algorithm_identifier(OID_SHA256, false)?;
        let sig_alg_id = encode_signature_algorithm_identifier(
            SigningKeyAlgorithm::RsaPkcs1v15Sha256,
            RsaCmsSigOidMode::Sha256WithRsa,
        )?;
        let leaf_cert = signer.x509_certificate();
        let issuer_der = rasn::der::encode(&leaf_cert.tbs_certificate.issuer).unwrap();
        let serial_der = rasn::der::encode(&leaf_cert.tbs_certificate.serial_number).unwrap();
        let mut ias_body = Vec::new();
        ias_body.extend_from_slice(&issuer_der);
        ias_body.extend_from_slice(&serial_der);
        let sid_der = encode_der_tlv(0x30, &ias_body);

        let mut si_body = Vec::new();
        si_body.extend_from_slice(&[0x02, 0x01, 0x01]);
        si_body.extend_from_slice(&sid_der);
        si_body.extend_from_slice(&digest_alg_id);
        // signedAttrs intentionally omitted!
        si_body.extend_from_slice(&sig_alg_id);
        si_body.extend_from_slice(&encode_der_tlv(0x04, &sig));
        let si_der = encode_der_tlv(0x30, &si_body);

        let mut eci_body = encode_oid_der(OID_TST_INFO)?;
        eci_body.extend_from_slice(&encode_der_tlv(0xA0, &encode_der_tlv(0x04, payload)));
        let eci_der = encode_der_tlv(0x30, &eci_body);

        let mut sd_body = Vec::new();
        sd_body.extend_from_slice(&[0x02, 0x01, 0x03]);
        sd_body.extend_from_slice(&encode_der_tlv(0x31, &digest_alg_id));
        sd_body.extend_from_slice(&eci_der);
        sd_body.extend_from_slice(&encode_der_tlv(0xA0, signer.leaf_certificate_der()));
        sd_body.extend_from_slice(&encode_der_tlv(0x31, &si_der));
        let sd_der = encode_der_tlv(0x30, &sd_body);

        let mut ci_body = encode_oid_der(OID_SIGNED_DATA)?;
        ci_body.extend_from_slice(&encode_der_tlv(0xA0, &sd_der));
        let cms_der = encode_der_tlv(0x30, &ci_body);

        let _ = payload_digest;
        let err = verify_cms_signed_data_detailed(&cms_der, None, false)
            .expect_err("must reject missing signedAttrs when eContentType != id-data");
        assert!(err.to_string().contains("signedAttrs is mandatory"));
        Ok(())
    }

    #[test]
    fn test_cr39_rejects_duplicate_and_multivalued_signed_attrs() -> Result<()> {
        let signer = IdentityKeypair::debug_identity();
        let payload = b"attr uniqueness test";
        let md_val = encode_der_tlv(0x04, &Sha256::digest(payload));
        let dup_md_attr = encode_cms_attribute(OID_MESSAGE_DIGEST_ATTR, &md_val)?;

        let mut dup_bytes = Vec::new();
        let err_dup = CmsSignedDataBuilder {
            signer,
            algorithm: SigningKeyAlgorithm::RsaPkcs1v15Sha256,
            content_type_oid: OID_DATA,
            content_mode: CmsContentMode::Detached {
                external_data: payload,
            },
            rsa_oid_mode: RsaCmsSigOidMode::Sha256WithRsa,
            extra_signed_attrs: Vec::new(),
            timestamp_attr_oid: None,
        }
        .build_der_with_extras(None, &[dup_md_attr], &[])?;
        let res = verify_cms_signed_data_detailed(&err_dup, Some(payload), false)
            .expect_err("duplicate messageDigest signedAttr must be rejected");
        assert!(res.to_string().contains("Duplicate messageDigest"));

        // Multi-valued contentType SET
        let ct_oid_val = encode_oid_der(OID_DATA)?;
        let mut two_vals = Vec::new();
        two_vals.extend_from_slice(&ct_oid_val);
        two_vals.extend_from_slice(&ct_oid_val);
        let multi_ct_attr = encode_der_tlv(
            0x30,
            &[
                encode_oid_der(OID_CONTENT_TYPE_ATTR)?,
                encode_der_tlv(0x31, &two_vals),
            ]
            .concat(),
        );
        dup_bytes.extend_from_slice(&multi_ct_attr);
        dup_bytes.extend_from_slice(&encode_cms_attribute(OID_MESSAGE_DIGEST_ATTR, &md_val)?);
        let res_multi = validate_signed_attrs(&dup_bytes, OID_DATA, &Sha256::digest(payload))
            .expect_err("multi-valued contentType SET must be rejected");
        assert!(res_multi.to_string().contains("exactly one value"));
        Ok(())
    }

    #[test]
    fn test_cr39_rejects_digest_alg_missing_from_signed_data_and_dual_attached_detached(
    ) -> Result<()> {
        let signer = IdentityKeypair::debug_identity();
        let payload = b"attached payload";

        // 1. Dual attached + detached rejection
        let attached_cms = CmsSignedDataBuilder {
            signer,
            algorithm: SigningKeyAlgorithm::RsaPkcs1v15Sha256,
            content_type_oid: OID_TST_INFO,
            content_mode: CmsContentMode::AttachedRfc5652OctetString { data: payload },
            rsa_oid_mode: RsaCmsSigOidMode::Sha256WithRsa,
            extra_signed_attrs: Vec::new(),
            timestamp_attr_oid: None,
        }
        .build_der(None)?;
        // Verify SignedData.version == 3 for eContentType != id-data
        let ci_body = strip_der_tlv_header(&attached_cms)?;
        let (_, ci_rest) = split_next_der_tlv(ci_body)?;
        let (exp0, _) = split_next_der_tlv(ci_rest)?;
        let sd_tlv = strip_der_tlv_header(exp0)?;
        let sd_body = strip_der_tlv_header(sd_tlv)?;
        let (ver_tlv, _) = split_next_der_tlv(sd_body)?;
        assert_eq!(ver_tlv, &[0x02, 0x01, 0x03]);

        let err_dual = verify_cms_signed_data_detailed(&attached_cms, Some(payload), false)
            .expect_err("must reject detached_data when attached eContent is present");
        assert!(err_dual
            .to_string()
            .contains("unexpected attached eContent"));

        // 2. Digest algorithm mismatch: SignedData.digestAlgorithms lists SHA-384 only, SignerInfo uses SHA-256
        let sha384_alg_id = encode_algorithm_identifier(OID_SHA384, false)?;
        let sha256_alg_id = encode_algorithm_identifier(OID_SHA256, false)?;
        let swapped = attached_cms
            .windows(sha256_alg_id.len())
            .position(|w| w == sha256_alg_id.as_slice())
            .map(|pos| {
                let mut mutated = attached_cms.clone();
                mutated[pos..pos + sha256_alg_id.len()].copy_from_slice(&sha384_alg_id);
                mutated
            })
            .expect("sha256 alg id present in SignedData.digestAlgorithms");
        let err_da = verify_cms_signed_data_detailed(&swapped, None, false).expect_err(
            "must reject SignerInfo.digestAlgorithm missing from SignedData.digestAlgorithms",
        );
        assert!(err_da
            .to_string()
            .contains("not listed in SignedData.digestAlgorithms"));
        Ok(())
    }

    #[test]
    fn test_cr39_unsigned_attrs_extracts_timestamp_token_and_signature_bytes() -> Result<()> {
        let signer = IdentityKeypair::debug_identity();
        let payload = b"timestamped payload";
        let mut tsa_cb = |req: &[u8]| build_mock_tsa_response(req, None);
        let cms_der = CmsSignedDataBuilder {
            signer,
            algorithm: SigningKeyAlgorithm::RsaPkcs1v15Sha256,
            content_type_oid: OID_DATA,
            content_mode: CmsContentMode::Detached {
                external_data: payload,
            },
            rsa_oid_mode: RsaCmsSigOidMode::Sha256WithRsa,
            extra_signed_attrs: Vec::new(),
            timestamp_attr_oid: Some(TimestampAttrOid::Rfc3161SignatureTimeStampToken),
        }
        .build_der(Some(&mut tsa_cb))?;

        let verified = verify_cms_signed_data_detailed(&cms_der, Some(payload), false)?;
        assert_eq!(verified.content_type_oid, OID_DATA);
        assert!(!verified.signature_bytes.is_empty());
        let tst_der = verified
            .timestamp_token_der
            .expect("unsignedAttrs timestamp token must be extracted");
        assert_eq!(tst_der.first(), Some(&0x30));
        let sa_der = verified
            .signed_attrs_der
            .expect("signedAttrs DER must be captured");
        let md_vals = extract_signed_attr_values(&sa_der, OID_MESSAGE_DIGEST_ATTR)?;
        assert_eq!(md_vals.len(), 1);
        Ok(())
    }

    #[test]
    fn test_non_minimal_der_lengths_rejected() {
        // 0x81 0x05 for length 5 (< 128) is non-minimal BER, forbidden in DER
        let non_min = [0x04, 0x81, 0x05, 1, 2, 3, 4, 5];
        assert!(strip_der_tlv_header(&non_min).is_err());
        assert!(split_der_tlv(&non_min).is_err());

        // Leading zero in long-form length (0x82 0x00 0x80)
        let mut lead_zero = vec![0x04, 0x82, 0x00, 0x80];
        lead_zero.extend(vec![0u8; 128]);
        assert!(strip_der_tlv_header(&lead_zero).is_err());
        assert!(split_der_tlv(&lead_zero).is_err());
    }

    #[test]
    fn test_f06_cms_rejects_trailing_der_bytes_and_malformed_signing_time() -> Result<()> {
        let signer = IdentityKeypair::debug_identity();
        let payload = b"cms-f06-strict-der-test";
        let cms_der = CmsSignedDataBuilder {
            signer,
            algorithm: SigningKeyAlgorithm::RsaPkcs1v15Sha256,
            content_type_oid: OID_DATA,
            content_mode: CmsContentMode::Detached {
                external_data: payload,
            },
            rsa_oid_mode: RsaCmsSigOidMode::Sha256WithRsa,
            extra_signed_attrs: Vec::new(),
            timestamp_attr_oid: None,
        }
        .build_der(None)?;

        // Valid CMS passes
        verify_cms_signed_data(&cms_der, Some(payload))?;

        // Appending trailing garbage after outer ContentInfo SEQUENCE must fail
        let mut with_trailing = cms_der.clone();
        with_trailing.push(0x00);
        let err = verify_cms_signed_data(&with_trailing, Some(payload))
            .expect_err("trailing DER bytes after ContentInfo must be rejected");
        assert!(err.to_string().contains("Trailing bytes"), "got: {err:#}");

        // Malformed signingTime attribute (two values in SET) must be rejected
        let t1 = encode_der_tlv(0x17, b"250101000000Z");
        let two_times = [t1.clone(), t1].concat();
        let mut st_attr_body = encode_oid_der(OID_SIGNING_TIME_ATTR)?;
        st_attr_body.extend_from_slice(&encode_der_tlv(0x31, &two_times));
        let bad_st_attr = encode_der_tlv(0x30, &st_attr_body);

        let cms_bad_st = CmsSignedDataBuilder {
            signer,
            algorithm: SigningKeyAlgorithm::RsaPkcs1v15Sha256,
            content_type_oid: OID_DATA,
            content_mode: CmsContentMode::Detached {
                external_data: payload,
            },
            rsa_oid_mode: RsaCmsSigOidMode::Sha256WithRsa,
            extra_signed_attrs: Vec::new(),
            timestamp_attr_oid: None,
        }
        .build_der_with_extras(None, &[bad_st_attr], &[])?;

        let err_st = verify_cms_signed_data(&cms_bad_st, Some(payload))
            .expect_err("multi-valued signingTime attribute must be rejected");
        assert!(
            err_st.to_string().contains("signingTime"),
            "got: {err_st:#}"
        );
        Ok(())
    }
}
