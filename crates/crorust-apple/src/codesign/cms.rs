//! Apple-specific detached CMS `SignedData` builder over a `CS_CodeDirectory` blob.
//!
//! Delegates all cryptographic signing, RFC 5652 DER canonicalization, and optional
//! offline-pure RFC 3161 timestamping to `crorust_common::crypto::cms::CmsSignedDataBuilder`.

use crate::codesign::apple_certs::resolve_additional_apple_chain;
use anyhow::Result;
use crorust_common::crypto::cms::{
    encode_asn1_oid_der, encode_cms_attribute, encode_der_tlv, CmsContentMode,
    CmsSignedDataBuilder, RsaCmsSigOidMode, TsaTransportCallback,
};
use crorust_common::crypto::tsa::{TimestampAttrOid, OID_SHA256};
use crorust_common::{IdentityKeypair, SigningKeyAlgorithm};
use sha2::{Digest, Sha256};

const OID_DATA: &[u32] = &[1, 2, 840, 113549, 1, 7, 1];
/// Apple CDHashes XML Plist signed attribute (`1.2.840.113635.100.9.1`).
pub const OID_APPLE_CD_HASHES_PLIST: &[u32] = &[1, 2, 840, 113635, 100, 9, 1];
/// Apple Hash Agility v2 DER signed attribute (`1.2.840.113635.100.9.2`).
pub const OID_APPLE_CD_HASHES_DER: &[u32] = &[1, 2, 840, 113635, 100, 9, 2];

/// Signs `code_directory_blob` into a detached DER-encoded CMS `SignedData` `ContentInfo`
/// carrying Apple's `1.2.840.113635.100.9.1` (CDHashes XML plist with trailing `\n`) and
/// `1.2.840.113635.100.9.2` (Hash Agility v2 SHA-256) signed attributes, plus an optional
/// RFC 3161 `id-aa-timeStampToken` unsigned attribute via `tsa_client`.
pub fn sign_code_directory_cms(
    code_directory_blob: &[u8],
    signer: &IdentityKeypair,
    tsa_client: Option<TsaTransportCallback<'_>>,
) -> Result<Vec<u8>> {
    let cdhash_full = Sha256::digest(code_directory_blob);
    let cdhash_20 = &cdhash_full[..20];

    // 1. Apple 1.2.840.113635.100.9.1: OCTET STRING (0x04) containing UTF-8 XML plist
    //    with 20-byte truncated CDHash AND mandatory trailing '\n'.
    let mut dict = plist::Dictionary::new();
    dict.insert(
        "cdhashes".to_string(),
        plist::Value::Array(vec![plist::Value::Data(cdhash_20.to_vec())]),
    );
    let mut plist_xml = Vec::new();
    plist::to_writer_xml(&mut plist_xml, &plist::Value::Dictionary(dict))?;
    if !plist_xml.ends_with(b"\n") {
        plist_xml.push(b'\n');
    }
    let plist_octet_val = encode_der_tlv(0x04, &plist_xml);
    let attr_cdhashes_plist = encode_cms_attribute(OID_APPLE_CD_HASHES_PLIST, &plist_octet_val)?;

    // 2. Apple 1.2.840.113635.100.9.2: SEQUENCE { OID(id-sha256), OCTET STRING(32B CDHash) }
    let mut agility_body = encode_asn1_oid_der(OID_SHA256)?;
    agility_body.extend_from_slice(&encode_der_tlv(0x04, &cdhash_full));
    let agility_seq = encode_der_tlv(0x30, &agility_body);
    let attr_cdhashes_der = encode_cms_attribute(OID_APPLE_CD_HASHES_DER, &agility_seq)?;

    let extra_certs = resolve_additional_apple_chain(signer.certificate_chain_der());

    let algorithm = match signer.algorithm() {
        SigningKeyAlgorithm::RsaPkcs1v15Sha256 | SigningKeyAlgorithm::RsaPssSha256 => {
            SigningKeyAlgorithm::RsaPkcs1v15Sha256
        }
        SigningKeyAlgorithm::RsaPkcs1v15Sha384 => SigningKeyAlgorithm::RsaPkcs1v15Sha384,
        SigningKeyAlgorithm::RsaPkcs1v15Sha512 | SigningKeyAlgorithm::RsaPssSha512 => {
            SigningKeyAlgorithm::RsaPkcs1v15Sha512
        }
        SigningKeyAlgorithm::EcdsaP256Sha256 => SigningKeyAlgorithm::EcdsaP256Sha256,
        SigningKeyAlgorithm::EcdsaP384Sha384 => SigningKeyAlgorithm::EcdsaP384Sha384,
        SigningKeyAlgorithm::EcdsaP384Sha512 => SigningKeyAlgorithm::EcdsaP384Sha512,
    };

    let builder = CmsSignedDataBuilder {
        signer,
        algorithm,
        content_type_oid: OID_DATA,
        content_mode: CmsContentMode::Detached {
            external_data: code_directory_blob,
        },
        rsa_oid_mode: RsaCmsSigOidMode::Sha256WithRsa,
        extra_signed_attrs: Vec::new(),
        timestamp_attr_oid: Some(TimestampAttrOid::Rfc3161SignatureTimeStampToken),
    };

    builder.build_der_with_extras(
        tsa_client,
        &[attr_cdhashes_plist, attr_cdhashes_der],
        &extra_certs,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crorust_common::crypto::cms::verify_cms_signed_data;

    #[test]
    fn test_apple_cms_signed_data_roundtrip_rsa_and_ecdsa() -> Result<()> {
        let mock_cd = b"mock-code-directory-payload-for-cms-test";

        for signer in [
            IdentityKeypair::debug_identity().clone(),
            IdentityKeypair::test_ecdsa_p256_identity(),
            IdentityKeypair::test_ecdsa_p384_identity(),
        ] {
            let cms_der = sign_code_directory_cms(mock_cd, &signer, None)?;
            verify_cms_signed_data(&cms_der, Some(mock_cd))?;
            assert!(verify_cms_signed_data(&cms_der, Some(b"tampered")).is_err());

            // Verify both Apple CDHash OIDs are present in the DER SignedData.
            let oid1 = encode_asn1_oid_der(OID_APPLE_CD_HASHES_PLIST)?;
            let oid2 = encode_asn1_oid_der(OID_APPLE_CD_HASHES_DER)?;
            assert!(
                cms_der.windows(oid1.len()).any(|w| w == oid1.as_slice()),
                "CMS must contain Apple 1.2.840.113635.100.9.1 CDHashes plist attribute"
            );
            assert!(
                cms_der.windows(oid2.len()).any(|w| w == oid2.as_slice()),
                "CMS must contain Apple 1.2.840.113635.100.9.2 Hash Agility v2 attribute"
            );
            // Verify trailing newline in the embedded XML plist.
            assert!(
                cms_der.windows(9).any(|w| w == b"</plist>\n"),
                "Apple CDHashes XML plist must end with a trailing newline"
            );
        }
        Ok(())
    }
}
