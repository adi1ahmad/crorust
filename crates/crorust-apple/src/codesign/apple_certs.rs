//! Automatic X.509 issuer-chain completion helper for Apple signing certificates.
//!
//! When a user provides a leaf PEM certificate alongside intermediate CAs, `IdentityKeypair`
//! already carries the full chain in `certificate_chain_der()`. When only the leaf certificate
//! is provided, this module automatically completes the intermediate chain against embedded
//! official Apple PKI DER certificates using Issuer DN + AKI/SKI matching.

use crate::codesign::requirements::parse_x509_cert_info;

/// Embedded official Apple Intermediate CA certificates (DER) from
/// `https://www.apple.com/certificateauthority/`.
///
/// Provenance SHA-256 digests:
/// - `DeveloperIDG2CA.cer` (exp. 2031-09-17):
///   `f16cd3c54c7f83cea4bf1a3e6a0819c8aaa8e4a1528fd144715f350643d2df3a`
/// - `AppleWWDRCAG3.cer` (exp. 2030-02-20):
///   `dcf21878c77f4198e4b4614f03d696d89c66c66008d4244e1b99161aac91601f`
/// - `AppleWWDRCAG4.cer` (exp. 2030-12-10):
///   `ea4757885538dd8cb59ff4556f676087d83c85e70902c122e42c0808b5bce14c`
/// - `AppleWWDRCAG6.cer` (exp. 2036-03-19):
///   `bdd4ed6e74691f0c2bfd01be0296197af1379e0418e2d300efa9c3bef642ca30`
const EMBEDDED_APPLE_CA_CERTS_DER: &[&[u8]] = &[
    include_bytes!("../../assets/certs/DeveloperIDG2CA.cer"),
    include_bytes!("../../assets/certs/AppleWWDRCAG3.cer"),
    include_bytes!("../../assets/certs/AppleWWDRCAG4.cer"),
    include_bytes!("../../assets/certs/AppleWWDRCAG6.cer"),
];

/// Walks `existing_chain` from the last certificate upward, appending any matching
/// embedded Apple CA certificates whose `subject_der == current.issuer_der` and
/// whose Subject Key Identifier matches `current.authority_key_id` when both are present
/// (stopping at self-signed roots or when no match is found).
pub fn resolve_additional_apple_chain(existing_chain: &[Vec<u8>]) -> Vec<&'static [u8]> {
    resolve_additional_chain_from_pool(existing_chain, EMBEDDED_APPLE_CA_CERTS_DER)
}

fn resolve_additional_chain_from_pool<'a>(
    existing_chain: &[Vec<u8>],
    pool: &[&'a [u8]],
) -> Vec<&'a [u8]> {
    if pool.is_empty() || existing_chain.is_empty() {
        return Vec::new();
    }

    let mut extra = Vec::new();
    let mut current_der = existing_chain.last().map(Vec::as_slice);

    for _ in 0..4 {
        let Some(der) = current_der else {
            break;
        };
        let Ok(info) = parse_x509_cert_info(der) else {
            break;
        };
        if info.issuer_der == info.subject_der {
            break; // Reached self-signed root
        }

        // Prefer an exact Issuer DN + AKI/SKI match to disambiguate renewed Apple CAs
        // that share an identical Subject DN; fall back to DN-only only when AKI or SKI is absent.
        let mut aki_matched = None;
        let mut dn_fallback = None;

        for &candidate in pool {
            if existing_chain.iter().any(|c| c.as_slice() == candidate)
                || extra.contains(&candidate)
            {
                continue;
            }
            let Ok(cand_info) = parse_x509_cert_info(candidate) else {
                continue;
            };
            if cand_info.subject_der != info.issuer_der {
                continue;
            }

            match (&info.authority_key_id, &cand_info.subject_key_id) {
                (Some(aki), Some(ski)) => {
                    if aki == ski {
                        aki_matched = Some(candidate);
                        break;
                    }
                    // Explicitly skip when both AKI and SKI exist but disagree.
                }
                _ => {
                    if dn_fallback.is_none() {
                        dn_fallback = Some(candidate);
                    }
                }
            }
        }

        match aki_matched.or(dn_fallback) {
            Some(next) => {
                extra.push(next);
                current_der = Some(next);
            }
            None => break,
        }
    }

    extra
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn test_embedded_apple_ca_certs_parse_and_match_pinned_digests() {
        let expected: &[(&str, &str, &str)] = &[
            (
                "f16cd3c54c7f83cea4bf1a3e6a0819c8aaa8e4a1528fd144715f350643d2df3a",
                "Developer ID Certification Authority",
                "G2",
            ),
            (
                "dcf21878c77f4198e4b4614f03d696d89c66c66008d4244e1b99161aac91601f",
                "Apple Worldwide Developer Relations Certification Authority",
                "G3",
            ),
            (
                "ea4757885538dd8cb59ff4556f676087d83c85e70902c122e42c0808b5bce14c",
                "Apple Worldwide Developer Relations Certification Authority",
                "G4",
            ),
            (
                "bdd4ed6e74691f0c2bfd01be0296197af1379e0418e2d300efa9c3bef642ca30",
                "Apple Worldwide Developer Relations Certification Authority",
                "G6",
            ),
        ];

        assert_eq!(EMBEDDED_APPLE_CA_CERTS_DER.len(), expected.len());
        for (cert_der, &(exp_sha256, exp_cn, exp_ou)) in
            EMBEDDED_APPLE_CA_CERTS_DER.iter().zip(expected.iter())
        {
            let actual_sha256 = hex::encode(Sha256::digest(cert_der));
            assert_eq!(actual_sha256, exp_sha256);

            let info = parse_x509_cert_info(cert_der).expect("embedded Apple CA must parse");
            assert_eq!(info.subject_cn.as_deref(), Some(exp_cn));
            assert_eq!(info.subject_ou.as_deref(), Some(exp_ou));
            assert!(
                info.subject_key_id.as_ref().is_some_and(|b| b.len() == 20),
                "Apple CA {exp_ou} must expose 20-byte SKI"
            );
            assert!(
                info.authority_key_id
                    .as_ref()
                    .is_some_and(|b| b.len() == 20),
                "Apple CA {exp_ou} must expose 20-byte AKI"
            );
        }
    }

    fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if body.len() < 0x80 {
            out.push(body.len() as u8);
        } else {
            let len_bytes = (body.len() as u16).to_be_bytes();
            out.push(0x82);
            out.extend_from_slice(&len_bytes);
        }
        out.extend_from_slice(body);
        out
    }

    fn build_minimal_cert(
        issuer_cn: &[u8],
        subject_cn: &[u8],
        ski: Option<&[u8]>,
        aki: Option<&[u8]>,
    ) -> Vec<u8> {
        let make_name = |cn: &[u8]| {
            let oid_cn = der_tlv(0x06, &[0x55, 0x04, 0x03]);
            let val = der_tlv(0x0C, cn);
            let atv = der_tlv(0x30, &[oid_cn, val].concat());
            let rdn = der_tlv(0x31, &atv);
            der_tlv(0x30, &rdn)
        };

        let mut exts = Vec::new();
        if let Some(ski_bytes) = ski {
            let oid = der_tlv(0x06, &[0x55, 0x1D, 0x0E]); // 2.5.29.14
            let inner = der_tlv(0x04, ski_bytes);
            let extn_val = der_tlv(0x04, &inner);
            exts.extend_from_slice(&der_tlv(0x30, &[oid, extn_val].concat()));
        }
        if let Some(aki_bytes) = aki {
            let oid = der_tlv(0x06, &[0x55, 0x1D, 0x23]); // 2.5.29.35
            let key_id = der_tlv(0x80, aki_bytes);
            let seq = der_tlv(0x30, &key_id);
            let extn_val = der_tlv(0x04, &seq);
            exts.extend_from_slice(&der_tlv(0x30, &[oid, extn_val].concat()));
        }

        let mut tbs_body = Vec::new();
        tbs_body.extend_from_slice(&der_tlv(0xA0, &der_tlv(0x02, &[0x02]))); // v3
        tbs_body.extend_from_slice(&der_tlv(0x02, &[0x01])); // serial
        tbs_body.extend_from_slice(&der_tlv(0x30, &[])); // signature alg
        tbs_body.extend_from_slice(&make_name(issuer_cn));
        tbs_body.extend_from_slice(&der_tlv(0x30, &[])); // validity
        tbs_body.extend_from_slice(&make_name(subject_cn));
        tbs_body.extend_from_slice(&der_tlv(0x30, &[])); // spki
        if !exts.is_empty() {
            tbs_body.extend_from_slice(&der_tlv(0xA3, &der_tlv(0x30, &exts)));
        }

        let tbs = der_tlv(0x30, &tbs_body);
        der_tlv(0x30, &tbs)
    }

    #[test]
    fn test_aki_ski_disambiguates_identical_subject_dn_intermediates() {
        let ca_old = build_minimal_cert(b"Root", b"Shared Intermediate", Some(b"OLD_SKI"), None);
        let ca_new = build_minimal_cert(b"Root", b"Shared Intermediate", Some(b"NEW_SKI"), None);
        let leaf = build_minimal_cert(
            b"Shared Intermediate",
            b"Leaf App",
            Some(b"LEAF_SKI"),
            Some(b"NEW_SKI"),
        );

        let pool: [&[u8]; 2] = [&ca_old, &ca_new];
        let resolved = resolve_additional_chain_from_pool(&[leaf], &pool);
        assert_eq!(resolved.len(), 1);
        assert_eq!(
            resolved[0],
            ca_new.as_slice(),
            "AKI/SKI matching must pick ca_new over ca_old despite identical Subject DN"
        );
    }
}
