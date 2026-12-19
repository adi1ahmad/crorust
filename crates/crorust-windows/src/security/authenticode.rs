use anyhow::{ensure, Context, Result};
use crorust_common::identity_keypair::{verify_rsa_pkcs1_sha256, IdentityKeypair};
use rasn::prelude::*;
use rasn_cms::pkcs7_compat::{EncapsulatedContentInfo, SignedData};
use rasn_cms::{
    AlgorithmIdentifier, CertificateChoices, ContentInfo, IssuerAndSerialNumber, SignerIdentifier,
    SignerInfo, CONTENT_SIGNED_DATA,
};
use rasn_pkix::Attribute;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use zip::ZipArchive;

pub const P7X_MAGIC_HEADER: u32 = 0x504b4358;
pub const SPC_INDIRECT_DATA_OID: ConstOid = ConstOid(&[1, 3, 6, 1, 4, 1, 311, 2, 1, 4]);
pub const SPC_SIPINFO_OID: ConstOid = ConstOid(&[1, 3, 6, 1, 4, 1, 311, 2, 1, 30]);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AuthenticodeDigests {
    pub axci: Option<[u8; 32]>,

    pub axbm: [u8; 32],

    pub axct: [u8; 32],

    pub axcd: [u8; 32],

    pub axpc: [u8; 32],
}

impl AuthenticodeDigests {
    pub fn read_from_spc(r: &mut impl Read) -> Result<Self> {
        let mut magic = [0u8; 4];
        r.read_exact(&mut magic)?;
        ensure!(&magic == b"APPX", "Invalid SpcIndirectData payload magic");

        let mut axpc: Option<[u8; 32]> = None;
        let mut axcd: Option<[u8; 32]> = None;
        let mut axct: Option<[u8; 32]> = None;
        let mut axbm: Option<[u8; 32]> = None;
        let mut axci: Option<[u8; 32]> = None;

        let mut tag = [0u8; 4];
        for _ in 0..5 {
            if r.read_exact(&mut tag).is_err() {
                break;
            }
            let mut buf = [0u8; 32];
            match &tag {
                b"AXPC" => {
                    r.read_exact(&mut buf)?;
                    axpc = Some(buf);
                }
                b"AXCD" => {
                    r.read_exact(&mut buf)?;
                    axcd = Some(buf);
                }
                b"AXCT" => {
                    r.read_exact(&mut buf)?;
                    axct = Some(buf);
                }
                b"AXBM" => {
                    r.read_exact(&mut buf)?;
                    axbm = Some(buf);
                }
                b"AXCI" => {
                    r.read_exact(&mut buf)?;
                    axci = Some(buf);
                }
                _ => anyhow::bail!("Unknown APPX digest tag in SpcIndirectData: {:?}", tag),
            }
        }

        Ok(Self {
            axci,
            axbm: axbm.context("Missing mandatory AXBM digest in SpcIndirectData")?,
            axct: axct.context("Missing mandatory AXCT digest in SpcIndirectData")?,
            axcd: axcd.context("Missing mandatory AXCD digest in SpcIndirectData")?,
            axpc: axpc.context("Missing mandatory AXPC digest in SpcIndirectData")?,
        })
    }

    pub fn encode_spc_payload(&self) -> Vec<u8> {
        let cap = if self.axci.is_some() { 184 } else { 148 };
        let mut out = Vec::with_capacity(cap);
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
        out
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
    fn new(raw_bytes: Vec<u8>) -> Self {
        Self {
            oid: vec![
                Open::ObjectIdentifier(
                    Oid::JOINT_ISO_ITU_T_COUNTRY_US_ORGANIZATION_GOV_CSOR_NIST_ALGORITHMS_HASH_SHA256
                        .into(),
                ),
                Open::Null,
            ],
            payload: OctetString::from(raw_bytes),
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
    let len_byte = der[1];
    let (header_len, value_len) = if (len_byte & 0x80) == 0 {
        (2usize, len_byte as usize)
    } else {
        let num_len_bytes = (len_byte & 0x7f) as usize;
        ensure!(
            num_len_bytes > 0 && num_len_bytes <= 4 && der.len() >= 2 + num_len_bytes,
            "Invalid DER indefinite or oversized length"
        );
        ensure!(
            der[2] != 0x00,
            "Non-minimal DER length encoding (leading zero byte)"
        );
        let mut len = 0usize;
        for &b in &der[2..2 + num_len_bytes] {
            len = (len << 8) | (b as usize);
        }
        ensure!(
            len >= 128,
            "Non-minimal DER length encoding (length {len} fits in short form)"
        );
        (2 + num_len_bytes, len)
    };
    ensure!(
        der.len() == header_len + value_len,
        "DER TLV length mismatch: header={header_len} value={value_len} total={}",
        der.len()
    );
    Ok(&der[header_len..])
}

pub fn compute_authenticode_envelope(
    signer: &IdentityKeypair,
    digests: &AuthenticodeDigests,
) -> Result<Vec<u8>> {
    let indirect_data = MsixIndirectDataEnvelope {
        sip_info: Default::default(),
        content: MsixIndirectDataEnvelopeContent::new(digests.encode_spc_payload()),
    };
    let payload_der = rasn::der::encode(&indirect_data)
        .map_err(|e| anyhow::anyhow!("Failed encoding SpcIndirectDataContent: {e}"))?;

    let encapsulated_info = EncapsulatedContentInfo {
        content_type: SPC_INDIRECT_DATA_OID.into(),
        content: Any::new(payload_der),
    };

    let pkcs7_signed_data = build_pkcs7_signed_data(signer, encapsulated_info)?;
    let envelope_info = ContentInfo {
        content_type: CONTENT_SIGNED_DATA.into(),
        content: Any::new(
            rasn::der::encode(&pkcs7_signed_data)
                .map_err(|e| anyhow::anyhow!("Failed encoding PKCS#7 signed data: {e}"))?,
        ),
    };

    let mut output_p7x = Vec::new();
    output_p7x.extend_from_slice(&P7X_MAGIC_HEADER.to_be_bytes());
    output_p7x.extend(
        rasn::der::encode(&envelope_info)
            .map_err(|e| anyhow::anyhow!("Failed encoding PKCS#7 content info: {e}"))?,
    );

    Ok(output_p7x)
}

fn build_pkcs7_signed_data(
    signing_key: &IdentityKeypair,
    encapsulated_info: EncapsulatedContentInfo,
) -> Result<SignedData> {
    let payload_slice = strip_der_tlv_header(encapsulated_info.content.as_bytes())?;
    let content_digest = Sha256::digest(payload_slice);
    let signing_cert = signing_key.x509_certificate();

    let sha256_alg = AlgorithmIdentifier {
        algorithm:
            Oid::JOINT_ISO_ITU_T_COUNTRY_US_ORGANIZATION_GOV_CSOR_NIST_ALGORITHMS_HASH_SHA256.into(),
        parameters: Some(Any::new(vec![5, 0])),
    };

    let spc_oid = ObjectIdentifier::from(SPC_INDIRECT_DATA_OID);
    let mut type_val_set = BTreeSet::default();
    type_val_set.insert(Any::new(rasn::der::encode(&spc_oid).map_err(|e| {
        anyhow::anyhow!("Failed DER-encoding SpcIndirectData OID: {e}")
    })?));

    let digest_octets = OctetString::from(content_digest.to_vec());
    let mut digest_val_set = BTreeSet::default();
    digest_val_set
        .insert(Any::new(rasn::der::encode(&digest_octets).map_err(
            |e| anyhow::anyhow!("Failed DER-encoding MessageDigest: {e}"),
        )?));

    #[allow(clippy::mutable_key_type)]
    let signed_attrs = {
        let mut set = SetOf::default();
        set.insert(Attribute {
            r#type: Oid::ISO_MEMBER_BODY_US_RSADSI_PKCS9_CONTENT_TYPE.into(),
            values: type_val_set,
        });
        set.insert(Attribute {
            r#type: Oid::ISO_MEMBER_BODY_US_RSADSI_PKCS9_MESSAGE_DIGEST.into(),
            values: digest_val_set,
        });
        set
    };

    let der_attrs = rasn::der::encode(&signed_attrs)
        .map_err(|e| anyhow::anyhow!("Failed DER-encoding signed_attrs: {e}"))?;
    let rsa_sig = signing_key
        .sign_payload_digest(&der_attrs)
        .context("Failed signing PKCS#7 signed_attrs for MSIX")?;

    let signer_record = SignerInfo {
        version: 1.into(),
        sid: SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
            issuer: signing_cert.tbs_certificate.issuer.clone(),
            serial_number: signing_cert.tbs_certificate.serial_number.clone(),
        }),
        digest_algorithm: sha256_alg.clone(),
        signed_attrs: Some(signed_attrs),
        signature_algorithm: AlgorithmIdentifier {
            algorithm: Oid::ISO_MEMBER_BODY_US_RSADSI_PKCS1_RSA.into(),
            parameters: Some(Any::new(vec![5, 0])),
        },
        signature: OctetString::from(rsa_sig.to_vec()),
        unsigned_attrs: None,
    };

    #[allow(clippy::mutable_key_type)]
    let digest_algorithms = {
        let mut set = SetOf::default();
        set.insert(sha256_alg);
        set
    };
    #[allow(clippy::mutable_key_type)]
    let certificates = {
        let mut set = SetOf::default();
        set.insert(CertificateChoices::Certificate(Box::new(
            signing_cert.clone(),
        )));
        set
    };
    #[allow(clippy::mutable_key_type)]
    let signer_infos = {
        let mut set = SetOf::default();
        set.insert(signer_record);
        set
    };

    Ok(SignedData {
        version: 1.into(),
        digest_algorithms,
        encap_content_info: encapsulated_info,
        certificates: Some(certificates),
        crls: None,
        signer_infos,
    })
}

pub fn parse_authenticode_signature(signature_data: &[u8]) -> Result<AuthenticodeDigests> {
    ensure!(
        signature_data.len() > 4 && signature_data[..4] == P7X_MAGIC_HEADER.to_be_bytes(),
        "Invalid AppxSignature.p7x magic header"
    );

    let info: ContentInfo = rasn::der::decode(&signature_data[4..])
        .map_err(|e| anyhow::anyhow!("Failed decoding ContentInfo: {e}"))?;
    ensure!(
        CONTENT_SIGNED_DATA == info.content_type,
        "Unexpected ContentInfo OID in AppxSignature.p7x"
    );
    let data: SignedData = rasn::der::decode(info.content.as_bytes())
        .map_err(|e| anyhow::anyhow!("Failed decoding SignedData: {e}"))?;
    ensure!(
        SPC_INDIRECT_DATA_OID == data.encap_content_info.content_type,
        "Unexpected EncapsulatedContentInfo OID in AppxSignature.p7x"
    );

    let signer_info = data
        .signer_infos
        .iter()
        .next()
        .context("AppxSignature.p7x contains no SignerInfo")?;

    let rsa_oid = ObjectIdentifier::from(Oid::ISO_MEMBER_BODY_US_RSADSI_PKCS1_RSA);
    let sha256_rsa_oid = ObjectIdentifier::new_unchecked(vec![1, 2, 840, 113549, 1, 1, 11].into());
    ensure!(
        signer_info.signature_algorithm.algorithm == rsa_oid
            || signer_info.signature_algorithm.algorithm == sha256_rsa_oid,
        "Invalid SignerInfo signatureAlgorithm OID in AppxSignature.p7x: {:?}",
        signer_info.signature_algorithm.algorithm
    );

    let indirect_body = strip_der_tlv_header(data.encap_content_info.content.as_bytes())?;
    let indirect_digest = Sha256::digest(indirect_body);

    let certs = data
        .certificates
        .as_ref()
        .context("AppxSignature.p7x contains no embedded certificates")?;
    let cert = match &signer_info.sid {
        SignerIdentifier::IssuerAndSerialNumber(ias) => certs
            .iter()
            .find_map(|choice| match choice {
                CertificateChoices::Certificate(c)
                    if c.tbs_certificate.issuer == ias.issuer
                        && c.tbs_certificate.serial_number == ias.serial_number =>
                {
                    Some(c)
                }
                _ => None,
            })
            .context(
                "Signer certificate matching IssuerAndSerialNumber not found in AppxSignature.p7x",
            )?,
        _ => match certs
            .iter()
            .next()
            .context("AppxSignature.p7x certificate set is empty")?
        {
            CertificateChoices::Certificate(c) => c,
            _ => anyhow::bail!("Unsupported certificate choice in AppxSignature.p7x"),
        },
    };

    let pubkey_pkcs1 = cert
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .as_raw_slice();

    let message_to_verify: Vec<u8> = if let Some(ref attrs) = signer_info.signed_attrs {
        let content_type_oid =
            ObjectIdentifier::from(Oid::ISO_MEMBER_BODY_US_RSADSI_PKCS9_CONTENT_TYPE);
        let msg_digest_oid =
            ObjectIdentifier::from(Oid::ISO_MEMBER_BODY_US_RSADSI_PKCS9_MESSAGE_DIGEST);
        let spc_oid = ObjectIdentifier::from(SPC_INDIRECT_DATA_OID);
        let mut found_content_type = false;
        let mut found_digest_match = false;
        for attr in attrs.iter() {
            if attr.r#type == content_type_oid {
                if let Some(any_val) = attr.values.iter().next() {
                    let oid: ObjectIdentifier = rasn::der::decode(any_val.as_bytes())
                        .map_err(|e| anyhow::anyhow!("Invalid ContentType attribute DER: {e}"))?;
                    ensure!(
                        oid == spc_oid,
                        "AppxSignature.p7x PKCS#9 ContentType does not match SPC_INDIRECT_DATA_OID"
                    );
                    found_content_type = true;
                }
            } else if attr.r#type == msg_digest_oid {
                if let Some(any_val) = attr.values.iter().next() {
                    let octet: OctetString = rasn::der::decode(any_val.as_bytes())
                        .map_err(|e| anyhow::anyhow!("Invalid MessageDigest attribute DER: {e}"))?;
                    ensure!(
                        octet.as_ref() == indirect_digest.as_slice(),
                        "AppxSignature.p7x PKCS#9 MessageDigest does not match SpcIndirectDataContent digest"
                    );
                    found_digest_match = true;
                }
            }
        }
        ensure!(
            found_content_type,
            "AppxSignature.p7x signed_attrs missing PKCS#9 ContentType attribute"
        );
        ensure!(
            found_digest_match,
            "AppxSignature.p7x signed_attrs missing PKCS#9 MessageDigest attribute"
        );
        rasn::der::encode(attrs)
            .map_err(|e| anyhow::anyhow!("Failed encoding signed_attrs: {e}"))?
    } else {
        indirect_body.to_vec()
    };

    verify_rsa_pkcs1_sha256(
        pubkey_pkcs1,
        &message_to_verify,
        signer_info.signature.as_ref(),
    )
    .context("AppxSignature.p7x RSA signature verification failed")?;

    let payload: MsixIndirectDataEnvelope =
        rasn::der::decode(data.encap_content_info.content.as_bytes())
            .map_err(|e| anyhow::anyhow!("Failed decoding SpcIndirectDataContent: {e}"))?;

    let mut spc_slice = payload.content.payload.as_ref();
    AuthenticodeDigests::read_from_spc(&mut spc_slice)
}

pub fn read_p7x_from_archive(path: &Path) -> Result<AuthenticodeDigests> {
    let f = File::open(path)?;
    let mut zip = ZipArchive::new(f)?;
    let mut r = zip.by_name("AppxSignature.p7x")?;
    let mut bytes = Vec::new();
    r.read_to_end(&mut bytes)?;
    parse_authenticode_signature(&bytes)
}
