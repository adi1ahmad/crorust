use crate::crypto::cms::{encode_der_tlv, strip_der_tlv_header};
use anyhow::{bail, Context, Result};
use p384::ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
use p384::pkcs8::DecodePrivateKey;
use rasn_pkix::{Certificate, SubjectPublicKeyInfo, Time};
use ring::rand::SystemRandom;
use ring::signature::{
    EcdsaKeyPair, KeyPair, RsaKeyPair, UnparsedPublicKey, ECDSA_P256_SHA256_ASN1,
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1, ECDSA_P384_SHA384_ASN1_SIGNING,
    RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_2048_8192_SHA384, RSA_PKCS1_2048_8192_SHA512,
    RSA_PKCS1_SHA256, RSA_PKCS1_SHA384, RSA_PKCS1_SHA512, RSA_PSS_2048_8192_SHA256,
    RSA_PSS_2048_8192_SHA512, RSA_PSS_SHA256, RSA_PSS_SHA512,
};
use sha2::{Digest, Sha512};
use std::path::Path;
use std::sync::Arc;
use zeroize::Zeroizing;

pub const OID_RSA_ENCRYPTION: &[u32] = &[1, 2, 840, 113549, 1, 1, 1];
pub const OID_EC_PUBLIC_KEY: &[u32] = &[1, 2, 840, 10045, 2, 1];
pub const OID_SECP256R1: &[u32] = &[1, 2, 840, 10045, 3, 1, 7];
pub const OID_SECP384R1: &[u32] = &[1, 3, 132, 0, 34];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SigningKeyAlgorithm {
    RsaPkcs1v15Sha256,
    RsaPkcs1v15Sha384,
    RsaPkcs1v15Sha512,
    RsaPssSha256,
    RsaPssSha512,
    EcdsaP256Sha256,
    EcdsaP384Sha384,
    EcdsaP384Sha512,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawPublicKeyComponents {
    Rsa {
        modulus_be: Vec<u8>,
        exponent_be: Vec<u8>,
    },
    /// 65 bytes: `0x04 || x || y`.
    EcdsaP256 { uncompressed_point: Vec<u8> },
    /// 97 bytes: `0x04 || x || y`.
    EcdsaP384 { uncompressed_point: Vec<u8> },
}

enum SigningKeyHandle {
    Rsa(RsaKeyPair),
    EcdsaP256(EcdsaKeyPair),
    EcdsaP384 {
        ring_key: EcdsaKeyPair,
        p384_key: p384::ecdsa::SigningKey,
    },
}

#[derive(Clone)]
pub struct IdentityKeypair {
    pub valid_span_utc: (i64, i64),
    pub serial_number_bytes: Vec<u8>,
    pub subject_distinguished_name: String,
    certificate_chain_der: Vec<Vec<u8>>,
    key: Arc<SigningKeyHandle>,
    private_key_pkcs8_der: Arc<Zeroizing<Vec<u8>>>,
    spki_der: Vec<u8>,
    public_key_raw_der: Vec<u8>,
    default_algorithm: SigningKeyAlgorithm,
    cert: Certificate,
}

impl IdentityKeypair {
    pub fn new(pem: &str) -> Result<Self> {
        let pem_blocks = super::decode_pem_blocks(pem)
            .context("failed to parse PEM blocks for identity keypair")?;

        let certificate_chain_der: Vec<Vec<u8>> = pem_blocks
            .iter()
            .filter(|(tag, _)| tag == "CERTIFICATE")
            .map(|(_, contents)| contents.to_vec())
            .collect();
        anyhow::ensure!(
            !certificate_chain_der.is_empty(),
            "no certificate found in PEM payload"
        );

        let cert = rasn::der::decode::<Certificate>(&certificate_chain_der[0])
            .map_err(|err| anyhow::anyhow!("failed to parse X.509 leaf certificate DER: {err}"))?;

        let spki_der = rasn::der::encode(&cert.tbs_certificate.subject_public_key_info)
            .map_err(|err| anyhow::anyhow!("failed to encode certificate SPKI DER: {err}"))?;
        let cert_pubkey_raw = cert
            .tbs_certificate
            .subject_public_key_info
            .subject_public_key
            .as_raw_slice()
            .to_vec();
        let subject_distinguished_name = format_x509_name_rfc4514(&cert.tbs_certificate.subject);
        let serial_number_bytes = extract_serial_bytes(&cert.tbs_certificate.serial_number);
        let valid_span_utc = (
            parse_x509_time_unix(&cert.tbs_certificate.validity.not_before)?,
            parse_x509_time_unix(&cert.tbs_certificate.validity.not_after)?,
        );

        let (key_tag, key_contents) = pem_blocks
            .iter()
            .find(|(tag, _)| {
                matches!(
                    tag.as_str(),
                    "PRIVATE KEY" | "RSA PRIVATE KEY" | "EC PRIVATE KEY"
                )
            })
            .context("no private key found in PEM payload")?;

        let (key_handle, pkcs8_der, default_algorithm) =
            load_private_key(key_tag, key_contents, &cert, &cert_pubkey_raw)?;

        verify_key_matches_certificate(&key_handle, &cert, &cert_pubkey_raw)?;

        Ok(Self {
            valid_span_utc,
            serial_number_bytes,
            subject_distinguished_name,
            certificate_chain_der,
            key: Arc::new(key_handle),
            private_key_pkcs8_der: Arc::new(Zeroizing::new(pkcs8_der)),
            spki_der,
            public_key_raw_der: cert_pubkey_raw,
            default_algorithm,
            cert,
        })
    }

    pub fn algorithm(&self) -> SigningKeyAlgorithm {
        self.default_algorithm
    }

    pub fn leaf_certificate_der(&self) -> &[u8] {
        &self.certificate_chain_der[0]
    }

    /// Backwards-compatible alias for [`Self::leaf_certificate_der`].
    pub fn certificate_der(&self) -> &[u8] {
        self.leaf_certificate_der()
    }

    pub fn certificate_chain_der(&self) -> &[Vec<u8>] {
        &self.certificate_chain_der
    }

    pub fn serial_number_bytes(&self) -> &[u8] {
        &self.serial_number_bytes
    }

    pub fn serial_number_hex(&self) -> String {
        hex::encode(&self.serial_number_bytes)
    }

    pub fn subject_dn(&self) -> &str {
        &self.subject_distinguished_name
    }

    pub fn load_identity_or_default(path: Option<&Path>, default_pem: &str) -> Result<Self> {
        match path {
            Some(p) => Self::load_from_pem_file(p),
            None => Self::new(default_pem),
        }
    }

    pub fn default_debug() -> Result<Self> {
        Self::new(DEFAULT_DEBUG_PEM)
    }

    pub fn debug_identity() -> &'static Self {
        static INSTANCE: std::sync::OnceLock<IdentityKeypair> = std::sync::OnceLock::new();
        INSTANCE.get_or_init(|| {
            Self::default_debug()
                .expect("Built-in CroRust development keypair must parse successfully")
        })
    }

    /// Test-only ECDSA P-256 self-signed identity fixture for cross-crate tests.
    #[cfg(any(test, feature = "test-fixtures"))]
    #[doc(hidden)]
    pub fn test_ecdsa_p256_identity() -> Self {
        Self::new(TEST_ECDSA_P256_PEM)
            .expect("Built-in ECDSA P-256 test identity must parse successfully")
    }

    /// Test-only ECDSA P-384 self-signed identity fixture for cross-crate tests.
    #[cfg(any(test, feature = "test-fixtures"))]
    #[doc(hidden)]
    pub fn test_ecdsa_p384_identity() -> Self {
        Self::new(TEST_ECDSA_P384_PEM)
            .expect("Built-in ECDSA P-384 test identity must parse successfully")
    }

    pub fn load_from_pem_file(path: &Path) -> Result<Self> {
        let content = Zeroizing::new(std::fs::read_to_string(path).with_context(|| {
            format!("failed to read identity keypair PEM at {}", path.display())
        })?);
        Self::new(&content)
    }

    pub fn sign_with_algorithm(&self, alg: SigningKeyAlgorithm, message: &[u8]) -> Result<Vec<u8>> {
        let rng = SystemRandom::new();
        match (&*self.key, alg) {
            (SigningKeyHandle::Rsa(rsa), SigningKeyAlgorithm::RsaPkcs1v15Sha256) => {
                let mut sig = vec![0u8; rsa.public().modulus_len()];
                rsa.sign(&RSA_PKCS1_SHA256, &rng, message, &mut sig)
                    .map_err(|_| anyhow::anyhow!("RSA PKCS#1 v1.5 SHA-256 signing failed"))?;
                Ok(sig)
            }
            (SigningKeyHandle::Rsa(rsa), SigningKeyAlgorithm::RsaPkcs1v15Sha384) => {
                let mut sig = vec![0u8; rsa.public().modulus_len()];
                rsa.sign(&RSA_PKCS1_SHA384, &rng, message, &mut sig)
                    .map_err(|_| anyhow::anyhow!("RSA PKCS#1 v1.5 SHA-384 signing failed"))?;
                Ok(sig)
            }
            (SigningKeyHandle::Rsa(rsa), SigningKeyAlgorithm::RsaPkcs1v15Sha512) => {
                let mut sig = vec![0u8; rsa.public().modulus_len()];
                rsa.sign(&RSA_PKCS1_SHA512, &rng, message, &mut sig)
                    .map_err(|_| anyhow::anyhow!("RSA PKCS#1 v1.5 SHA-512 signing failed"))?;
                Ok(sig)
            }
            (SigningKeyHandle::Rsa(rsa), SigningKeyAlgorithm::RsaPssSha256) => {
                let mut sig = vec![0u8; rsa.public().modulus_len()];
                rsa.sign(&RSA_PSS_SHA256, &rng, message, &mut sig)
                    .map_err(|_| anyhow::anyhow!("RSA-PSS SHA-256 signing failed"))?;
                Ok(sig)
            }
            (SigningKeyHandle::Rsa(rsa), SigningKeyAlgorithm::RsaPssSha512) => {
                let mut sig = vec![0u8; rsa.public().modulus_len()];
                rsa.sign(&RSA_PSS_SHA512, &rng, message, &mut sig)
                    .map_err(|_| anyhow::anyhow!("RSA-PSS SHA-512 signing failed"))?;
                Ok(sig)
            }
            (SigningKeyHandle::EcdsaP256(ec), SigningKeyAlgorithm::EcdsaP256Sha256) => {
                let sig = ec
                    .sign(&rng, message)
                    .map_err(|_| anyhow::anyhow!("ECDSA P-256 SHA-256 signing failed"))?;
                Ok(sig.as_ref().to_vec())
            }
            (
                SigningKeyHandle::EcdsaP384 { ring_key, .. },
                SigningKeyAlgorithm::EcdsaP384Sha384,
            ) => {
                let sig = ring_key
                    .sign(&rng, message)
                    .map_err(|_| anyhow::anyhow!("ECDSA P-384 SHA-384 signing failed"))?;
                Ok(sig.as_ref().to_vec())
            }
            (
                SigningKeyHandle::EcdsaP384 { p384_key, .. },
                SigningKeyAlgorithm::EcdsaP384Sha512,
            ) => {
                // FIPS 186-4 §6.4: truncate SHA-512 digest to leftmost 384 bits (48 bytes) for P-384.
                let digest = Sha512::digest(message);
                let sig: p384::ecdsa::Signature = p384_key
                    .sign_prehash(&digest[..48])
                    .map_err(|err| anyhow::anyhow!("ECDSA P-384 SHA-512 signing failed: {err}"))?;
                Ok(sig.to_der().as_bytes().to_vec())
            }
            _ => bail!(
                "Signing algorithm {:?} is incompatible with loaded key type ({:?})",
                alg,
                self.default_algorithm
            ),
        }
    }

    pub fn verify_with_algorithm(
        spki_der: &[u8],
        alg: SigningKeyAlgorithm,
        message: &[u8],
        signature: &[u8],
    ) -> Result<()> {
        let spki = rasn::der::decode::<SubjectPublicKeyInfo>(spki_der)
            .map_err(|err| anyhow::anyhow!("failed to decode SubjectPublicKeyInfo DER: {err}"))?;
        let spki_alg_oid: &[u32] = spki.algorithm.algorithm.as_ref();
        match alg {
            SigningKeyAlgorithm::RsaPkcs1v15Sha256
            | SigningKeyAlgorithm::RsaPkcs1v15Sha384
            | SigningKeyAlgorithm::RsaPkcs1v15Sha512
            | SigningKeyAlgorithm::RsaPssSha256
            | SigningKeyAlgorithm::RsaPssSha512 => {
                anyhow::ensure!(
                    spki_alg_oid == OID_RSA_ENCRYPTION,
                    "SubjectPublicKeyInfo algorithm OID {spki_alg_oid:?} does not match RSA ({OID_RSA_ENCRYPTION:?})"
                );
            }
            SigningKeyAlgorithm::EcdsaP256Sha256
            | SigningKeyAlgorithm::EcdsaP384Sha384
            | SigningKeyAlgorithm::EcdsaP384Sha512 => {
                anyhow::ensure!(
                    spki_alg_oid == OID_EC_PUBLIC_KEY,
                    "SubjectPublicKeyInfo algorithm OID {spki_alg_oid:?} does not match ECDSA ({OID_EC_PUBLIC_KEY:?})"
                );
                let expected_curve = match alg {
                    SigningKeyAlgorithm::EcdsaP256Sha256 => OID_SECP256R1,
                    SigningKeyAlgorithm::EcdsaP384Sha384 | SigningKeyAlgorithm::EcdsaP384Sha512 => {
                        OID_SECP384R1
                    }
                    _ => unreachable!(),
                };
                let curve_oid = spki
                    .algorithm
                    .parameters
                    .as_ref()
                    .and_then(|p| {
                        rasn::der::decode::<rasn::types::ObjectIdentifier>(p.as_bytes()).ok()
                    })
                    .context("ECDSA SubjectPublicKeyInfo missing curve OID parameter")?;
                anyhow::ensure!(
                    curve_oid.as_ref() == expected_curve,
                    "ECDSA SubjectPublicKeyInfo curve OID {:?} does not match expected {expected_curve:?}",
                    curve_oid.as_ref()
                );
            }
        }
        let raw_pub = spki.subject_public_key.as_raw_slice();

        match alg {
            SigningKeyAlgorithm::RsaPkcs1v15Sha256 => {
                UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, raw_pub)
                    .verify(message, signature)
                    .map_err(|_| {
                        anyhow::anyhow!("RSA PKCS#1 v1.5 SHA-256 signature verification failed")
                    })
            }
            SigningKeyAlgorithm::RsaPkcs1v15Sha384 => {
                UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA384, raw_pub)
                    .verify(message, signature)
                    .map_err(|_| {
                        anyhow::anyhow!("RSA PKCS#1 v1.5 SHA-384 signature verification failed")
                    })
            }
            SigningKeyAlgorithm::RsaPkcs1v15Sha512 => {
                UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA512, raw_pub)
                    .verify(message, signature)
                    .map_err(|_| {
                        anyhow::anyhow!("RSA PKCS#1 v1.5 SHA-512 signature verification failed")
                    })
            }
            SigningKeyAlgorithm::RsaPssSha256 => {
                UnparsedPublicKey::new(&RSA_PSS_2048_8192_SHA256, raw_pub)
                    .verify(message, signature)
                    .map_err(|_| anyhow::anyhow!("RSA-PSS SHA-256 signature verification failed"))
            }
            SigningKeyAlgorithm::RsaPssSha512 => {
                UnparsedPublicKey::new(&RSA_PSS_2048_8192_SHA512, raw_pub)
                    .verify(message, signature)
                    .map_err(|_| anyhow::anyhow!("RSA-PSS SHA-512 signature verification failed"))
            }
            SigningKeyAlgorithm::EcdsaP256Sha256 => {
                UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, raw_pub)
                    .verify(message, signature)
                    .map_err(|_| {
                        anyhow::anyhow!("ECDSA P-256 SHA-256 signature verification failed")
                    })
            }
            SigningKeyAlgorithm::EcdsaP384Sha384 => {
                UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, raw_pub)
                    .verify(message, signature)
                    .map_err(|_| {
                        anyhow::anyhow!("ECDSA P-384 SHA-384 signature verification failed")
                    })
            }
            SigningKeyAlgorithm::EcdsaP384Sha512 => {
                let vk = p384::ecdsa::VerifyingKey::from_sec1_bytes(raw_pub).map_err(|err| {
                    anyhow::anyhow!("Invalid ECDSA P-384 SEC1 public key bytes: {err}")
                })?;
                let sig = p384::ecdsa::Signature::from_der(signature)
                    .map_err(|err| anyhow::anyhow!("Invalid ASN.1 DER ECDSA signature: {err}"))?;
                let digest = Sha512::digest(message);
                vk.verify_prehash(&digest[..48], &sig).map_err(|_| {
                    anyhow::anyhow!("ECDSA P-384 SHA-512 signature verification failed")
                })
            }
        }
    }

    pub fn raw_public_key_components(&self) -> Result<RawPublicKeyComponents> {
        match &*self.key {
            SigningKeyHandle::Rsa(_) => {
                let seq_body = strip_der_tlv_header(&self.public_key_raw_der)
                    .context("Invalid PKCS#1 RSAPublicKey SEQUENCE")?;
                let (modulus_tlv, rest) = split_next_der_tlv(seq_body)?;
                anyhow::ensure!(
                    modulus_tlv.first() == Some(&0x02),
                    "Expected RSA modulus INTEGER"
                );
                let (exp_tlv, _) = split_next_der_tlv(rest)?;
                anyhow::ensure!(
                    exp_tlv.first() == Some(&0x02),
                    "Expected RSA publicExponent INTEGER"
                );
                let modulus_be = strip_leading_zero_byte(strip_der_tlv_header(modulus_tlv)?);
                let exponent_be = strip_leading_zero_byte(strip_der_tlv_header(exp_tlv)?);
                Ok(RawPublicKeyComponents::Rsa {
                    modulus_be,
                    exponent_be,
                })
            }
            SigningKeyHandle::EcdsaP256(_) => {
                anyhow::ensure!(
                    self.public_key_raw_der.len() == 65 && self.public_key_raw_der[0] == 0x04,
                    "Expected 65-byte uncompressed P-256 public point"
                );
                Ok(RawPublicKeyComponents::EcdsaP256 {
                    uncompressed_point: self.public_key_raw_der.clone(),
                })
            }
            SigningKeyHandle::EcdsaP384 { .. } => {
                anyhow::ensure!(
                    self.public_key_raw_der.len() == 97 && self.public_key_raw_der[0] == 0x04,
                    "Expected 97-byte uncompressed P-384 public point"
                );
                Ok(RawPublicKeyComponents::EcdsaP384 {
                    uncompressed_point: self.public_key_raw_der.clone(),
                })
            }
        }
    }

    pub fn sign_payload_digest(&self, bytes: &[u8]) -> Result<Vec<u8>> {
        self.sign_with_algorithm(self.default_algorithm, bytes)
    }

    pub fn verify_payload_signature(&self, bytes: &[u8], signature: &[u8]) -> Result<()> {
        Self::verify_with_algorithm(&self.spki_der, self.default_algorithm, bytes, signature)
    }

    pub fn spki_der(&self) -> &[u8] {
        &self.spki_der
    }

    pub fn private_key_pkcs8_der(&self) -> &[u8] {
        self.private_key_pkcs8_der.as_slice()
    }

    pub fn rsa_pubkey_pkcs1_der(&self) -> &[u8] {
        &self.public_key_raw_der
    }

    pub(crate) fn x509_certificate(&self) -> &Certificate {
        &self.cert
    }
}

/// Hash algorithm for raw RSASSA-PKCS1-v1_5 signature verification against an X.509 certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RsaPkcs1HashAlg {
    /// Legacy SHA-1 (used by Apple XAR `<signature style="RSA">` over compressed TOC).
    Sha1Legacy,
    Sha256,
    Sha384,
}

/// Verifies a raw RSASSA-PKCS1-v1_5 signature over `data` using the RSA public key extracted
/// from DER-encoded X.509 `cert_der`.
pub fn verify_cert_rsa_pkcs1_signature(
    cert_der: &[u8],
    data: &[u8],
    signature: &[u8],
    alg: RsaPkcs1HashAlg,
) -> Result<()> {
    let cert = rasn::der::decode::<Certificate>(cert_der)
        .map_err(|err| anyhow::anyhow!("Failed decoding X.509 certificate DER: {err}"))?;
    let spki = &cert.tbs_certificate.subject_public_key_info;
    let alg_oid: &[u32] = spki.algorithm.algorithm.as_ref();
    anyhow::ensure!(
        alg_oid == OID_RSA_ENCRYPTION,
        "Certificate public key algorithm {alg_oid:?} is not RSA ({OID_RSA_ENCRYPTION:?})"
    );
    let raw_pub = spki.subject_public_key.as_raw_slice();
    let ring_alg: &'static dyn ring::signature::VerificationAlgorithm = match alg {
        RsaPkcs1HashAlg::Sha1Legacy => {
            &ring::signature::RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY
        }
        RsaPkcs1HashAlg::Sha256 => &RSA_PKCS1_2048_8192_SHA256,
        RsaPkcs1HashAlg::Sha384 => &RSA_PKCS1_2048_8192_SHA384,
    };
    UnparsedPublicKey::new(ring_alg, raw_pub)
        .verify(data, signature)
        .map_err(|_| {
            anyhow::anyhow!("RSA PKCS#1 v1.5 ({alg:?}) certificate signature verification failed")
        })
}

/// Verifies an RSASSA-PKCS1-v1_5 SHA-256 signature using raw PKCS#1 RSAPublicKey DER bytes
/// (such as `cert.tbs_certificate.subject_public_key_info.subject_public_key.as_raw_slice()`).
pub fn verify_rsa_pkcs1_sha256(
    rsa_pubkey_pkcs1_der: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<()> {
    let verifier = UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, rsa_pubkey_pkcs1_der);
    verifier
        .verify(message, signature)
        .map_err(|_| anyhow::anyhow!("RSA PKCS#1 v1.5 SHA-256 signature verification failed"))
}

fn load_private_key(
    pem_tag: &str,
    raw_der: &[u8],
    leaf_cert: &Certificate,
    cert_pubkey_raw: &[u8],
) -> Result<(SigningKeyHandle, Vec<u8>, SigningKeyAlgorithm)> {
    let rng = SystemRandom::new();

    if pem_tag == "RSA PRIVATE KEY" {
        let kp = RsaKeyPair::from_der(raw_der)
            .map_err(|err| anyhow::anyhow!("failed to decode PKCS#1 RSA private key: {err}"))?;
        let wrapped = wrap_pkcs1_rsa_in_pkcs8_der(raw_der);
        return Ok((
            SigningKeyHandle::Rsa(kp),
            wrapped.to_vec(),
            SigningKeyAlgorithm::RsaPkcs1v15Sha256,
        ));
    }

    if pem_tag == "EC PRIVATE KEY" {
        let (wrapped_pkcs8, curve_oid) =
            wrap_sec1_ec_in_pkcs8_der(raw_der, leaf_cert, cert_pubkey_raw)?;
        return load_ec_from_pkcs8(&wrapped_pkcs8, curve_oid, &rng);
    }

    // Standard PKCS#8 ("PRIVATE KEY"): detect RSA vs ECDSA P-256 vs ECDSA P-384.
    if let Ok(kp) = RsaKeyPair::from_pkcs8(raw_der) {
        return Ok((
            SigningKeyHandle::Rsa(kp),
            raw_der.to_vec(),
            SigningKeyAlgorithm::RsaPkcs1v15Sha256,
        ));
    }

    if let Ok(kp) = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, raw_der, &rng) {
        return Ok((
            SigningKeyHandle::EcdsaP256(kp),
            raw_der.to_vec(),
            SigningKeyAlgorithm::EcdsaP256Sha256,
        ));
    }

    if let Ok(kp) = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, raw_der, &rng) {
        let p384_key = p384::ecdsa::SigningKey::from_pkcs8_der(raw_der).map_err(|err| {
            anyhow::anyhow!("failed to decode P-384 PKCS#8 private key via p384: {err}")
        })?;
        return Ok((
            SigningKeyHandle::EcdsaP384 {
                ring_key: kp,
                p384_key,
            },
            raw_der.to_vec(),
            SigningKeyAlgorithm::EcdsaP384Sha384,
        ));
    }

    // Handle PKCS#8 EC private keys that omit the optional inner `[1] publicKey BIT STRING`
    // (which `ring::signature::EcdsaKeyPair::from_pkcs8` strictly requires).
    if let Ok((repaired_pkcs8, curve_oid)) =
        repair_pkcs8_ec_missing_public_key(raw_der, leaf_cert, cert_pubkey_raw)
    {
        return load_ec_from_pkcs8(&repaired_pkcs8, curve_oid, &rng);
    }

    // Fallback: some users label PKCS#1 RSA keys with `PRIVATE KEY`.
    if let Ok(kp) = RsaKeyPair::from_der(raw_der) {
        let wrapped = wrap_pkcs1_rsa_in_pkcs8_der(raw_der);
        return Ok((
            SigningKeyHandle::Rsa(kp),
            wrapped.to_vec(),
            SigningKeyAlgorithm::RsaPkcs1v15Sha256,
        ));
    }

    bail!("failed to decode private key as RSA (PKCS#8/PKCS#1) or ECDSA P-256/P-384 (PKCS#8/SEC1)")
}

fn load_ec_from_pkcs8(
    pkcs8_der: &[u8],
    curve_oid: &[u32],
    rng: &SystemRandom,
) -> Result<(SigningKeyHandle, Vec<u8>, SigningKeyAlgorithm)> {
    if curve_oid == OID_SECP256R1 {
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8_der, rng)
            .map_err(|err| anyhow::anyhow!("failed to load ECDSA P-256 PKCS#8 keypair: {err}"))?;
        Ok((
            SigningKeyHandle::EcdsaP256(kp),
            pkcs8_der.to_vec(),
            SigningKeyAlgorithm::EcdsaP256Sha256,
        ))
    } else if curve_oid == OID_SECP384R1 {
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, pkcs8_der, rng)
            .map_err(|err| anyhow::anyhow!("failed to load ECDSA P-384 PKCS#8 keypair: {err}"))?;
        let p384_key = p384::ecdsa::SigningKey::from_pkcs8_der(pkcs8_der)
            .map_err(|err| anyhow::anyhow!("failed to decode P-384 PKCS#8 key via p384: {err}"))?;
        Ok((
            SigningKeyHandle::EcdsaP384 {
                ring_key: kp,
                p384_key,
            },
            pkcs8_der.to_vec(),
            SigningKeyAlgorithm::EcdsaP384Sha384,
        ))
    } else {
        bail!("Unsupported EC curve OID: {curve_oid:?} (supported: P-256, P-384)");
    }
}

/// Wraps a SEC1 `ECPrivateKey` DER blob into a PKCS#8 `PrivateKeyInfo` DER blob.
///
/// Per RFC 5915 + `ring` requirements:
/// 1. Moves the curve OID into the outer PKCS#8 `AlgorithmIdentifier` and strips inner `[0] parameters`.
/// 2. If `[1] publicKey BIT STRING` is absent in the SEC1 key, injects the uncompressed public point
///    from the leaf certificate SPKI so `ring::signature::EcdsaKeyPair::from_pkcs8` succeeds.
fn wrap_sec1_ec_in_pkcs8_der(
    sec1_der: &[u8],
    leaf_cert: &Certificate,
    cert_pubkey_raw: &[u8],
) -> Result<(Zeroizing<Vec<u8>>, &'static [u32])> {
    let seq_body = strip_der_tlv_header(sec1_der).context("Invalid SEC1 ECPrivateKey SEQUENCE")?;
    let (version_tlv, rest) = split_next_der_tlv(seq_body)?;
    anyhow::ensure!(
        version_tlv == [0x02, 0x01, 0x01],
        "SEC1 ECPrivateKey must have version = 1"
    );
    let (priv_key_tlv, mut rest) = split_next_der_tlv(rest)?;
    anyhow::ensure!(
        priv_key_tlv.first() == Some(&0x04),
        "SEC1 ECPrivateKey missing privateKey OCTET STRING"
    );
    let priv_scalar = strip_der_tlv_header(priv_key_tlv)?;

    let mut params_oid: Option<&'static [u32]> = None;
    let mut pub_key_tlv: Option<Vec<u8>> = None;

    while !rest.is_empty() {
        let (tlv, next) = split_next_der_tlv(rest)?;
        rest = next;
        match tlv.first().copied() {
            Some(0xA0) => {
                // [0] EXPLICIT parameters (OBJECT IDENTIFIER)
                let inner_oid = strip_der_tlv_header(tlv)?;
                params_oid = parse_named_curve_oid_tlv(inner_oid);
            }
            Some(0xA1) => {
                // [1] EXPLICIT publicKey (BIT STRING)
                pub_key_tlv = Some(tlv.to_vec());
            }
            _ => {}
        }
    }

    let curve_oid = params_oid
        .or_else(|| extract_cert_ec_curve_oid(leaf_cert))
        .or(match priv_scalar.len() {
            32 => Some(OID_SECP256R1),
            48 => Some(OID_SECP384R1),
            _ => None,
        })
        .context("Unable to determine EC curve OID for SEC1 EC private key")?;

    // Build inner RFC 5915 ECPrivateKey WITHOUT `[0] parameters`, ensuring `[1] publicKey` is present.
    let mut inner_sec1_body = Zeroizing::new(Vec::new());
    inner_sec1_body.extend_from_slice(version_tlv);
    inner_sec1_body.extend_from_slice(priv_key_tlv);
    if let Some(pk) = pub_key_tlv {
        inner_sec1_body.extend_from_slice(&pk);
    } else {
        // Inject `[1] EXPLICIT BIT STRING (0 unused bits || cert_pubkey_raw)`.
        let mut bit_string_val = Vec::with_capacity(1 + cert_pubkey_raw.len());
        bit_string_val.push(0x00);
        bit_string_val.extend_from_slice(cert_pubkey_raw);
        let bit_string_tlv = encode_der_tlv(0x03, &bit_string_val);
        let tagged_pub = encode_der_tlv(0xA1, &bit_string_tlv);
        inner_sec1_body.extend_from_slice(&tagged_pub);
    }
    let clean_sec1 = Zeroizing::new(encode_der_tlv(0x30, &inner_sec1_body));

    let alg_id = encode_ec_pkcs8_alg_id(curve_oid)?;
    let version_0 = [0x02u8, 0x01, 0x00];
    let key_octet = Zeroizing::new(encode_der_tlv(0x04, &clean_sec1));
    let mut pkcs8_body = Zeroizing::new(Vec::with_capacity(
        version_0.len() + alg_id.len() + key_octet.len(),
    ));
    pkcs8_body.extend_from_slice(&version_0);
    pkcs8_body.extend_from_slice(&alg_id);
    pkcs8_body.extend_from_slice(&key_octet);
    Ok((Zeroizing::new(encode_der_tlv(0x30, &pkcs8_body)), curve_oid))
}

fn repair_pkcs8_ec_missing_public_key(
    pkcs8_der: &[u8],
    leaf_cert: &Certificate,
    cert_pubkey_raw: &[u8],
) -> Result<(Zeroizing<Vec<u8>>, &'static [u32])> {
    let seq_body = strip_der_tlv_header(pkcs8_der)?;
    let (_version_tlv, rest) = split_next_der_tlv(seq_body)?;
    let (alg_id_tlv, rest) = split_next_der_tlv(rest)?;
    let (priv_key_octet_tlv, _) = split_next_der_tlv(rest)?;
    anyhow::ensure!(
        priv_key_octet_tlv.first() == Some(&0x04),
        "PKCS#8 PrivateKeyInfo missing privateKey OCTET STRING"
    );
    // Check that AlgorithmIdentifier is id-ecPublicKey with a known curve.
    let alg_body = strip_der_tlv_header(alg_id_tlv)?;
    let (_ec_oid_tlv, alg_rest) = split_next_der_tlv(alg_body)?;
    let curve_from_alg = if !alg_rest.is_empty() {
        let (param_tlv, _) = split_next_der_tlv(alg_rest)?;
        parse_named_curve_oid_tlv(param_tlv)
    } else {
        None
    };

    let inner_sec1 = strip_der_tlv_header(priv_key_octet_tlv)?;
    let (wrapped, detected_curve) =
        wrap_sec1_ec_in_pkcs8_der(inner_sec1, leaf_cert, cert_pubkey_raw)?;
    Ok((wrapped, curve_from_alg.unwrap_or(detected_curve)))
}

fn encode_ec_pkcs8_alg_id(curve_oid: &[u32]) -> Result<Vec<u8>> {
    // OID 1.2.840.10045.2.1 (id-ecPublicKey)
    let ec_pub_oid: [u8; 9] = [0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    let curve_bytes: &[u8] = if curve_oid == OID_SECP256R1 {
        // OID 1.2.840.10045.3.1.7
        &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]
    } else if curve_oid == OID_SECP384R1 {
        // OID 1.3.132.0.34
        &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22]
    } else {
        bail!("Unsupported EC curve OID: {curve_oid:?}");
    };
    let mut inner = Vec::with_capacity(ec_pub_oid.len() + curve_bytes.len());
    inner.extend_from_slice(&ec_pub_oid);
    inner.extend_from_slice(curve_bytes);
    Ok(encode_der_tlv(0x30, &inner))
}

fn parse_named_curve_oid_tlv(oid_tlv: &[u8]) -> Option<&'static [u32]> {
    const P256_OID_DER: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    const P384_OID_DER: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
    if oid_tlv == P256_OID_DER {
        Some(OID_SECP256R1)
    } else if oid_tlv == P384_OID_DER {
        Some(OID_SECP384R1)
    } else {
        None
    }
}

fn extract_cert_ec_curve_oid(cert: &Certificate) -> Option<&'static [u32]> {
    let spki = &cert.tbs_certificate.subject_public_key_info;
    let alg_arcs: &[u32] = spki.algorithm.algorithm.as_ref();
    if alg_arcs != OID_EC_PUBLIC_KEY {
        return None;
    }
    let params = spki.algorithm.parameters.as_ref()?;
    parse_named_curve_oid_tlv(params.as_bytes())
}

fn verify_key_matches_certificate(
    key: &SigningKeyHandle,
    cert: &Certificate,
    cert_pubkey_raw: &[u8],
) -> Result<()> {
    let spki = &cert.tbs_certificate.subject_public_key_info;
    let cert_alg_oid: &[u32] = spki.algorithm.algorithm.as_ref();

    match key {
        SigningKeyHandle::Rsa(rsa) => {
            anyhow::ensure!(
                cert_alg_oid == OID_RSA_ENCRYPTION,
                "Private key is RSA, but leaf certificate SPKI algorithm is {:?}",
                cert_alg_oid
            );
            anyhow::ensure!(
                rsa.public_key().as_ref() == cert_pubkey_raw,
                "RSA private key does not match the leaf certificate's public key"
            );
        }
        SigningKeyHandle::EcdsaP256(ec) => {
            anyhow::ensure!(
                cert_alg_oid == OID_EC_PUBLIC_KEY
                    && extract_cert_ec_curve_oid(cert) == Some(OID_SECP256R1),
                "Private key is ECDSA P-256, but leaf certificate SPKI is not ECDSA P-256"
            );
            anyhow::ensure!(
                ec.public_key().as_ref() == cert_pubkey_raw,
                "ECDSA P-256 private key does not match the leaf certificate's public key"
            );
        }
        SigningKeyHandle::EcdsaP384 { ring_key, .. } => {
            anyhow::ensure!(
                cert_alg_oid == OID_EC_PUBLIC_KEY
                    && extract_cert_ec_curve_oid(cert) == Some(OID_SECP384R1),
                "Private key is ECDSA P-384, but leaf certificate SPKI is not ECDSA P-384"
            );
            anyhow::ensure!(
                ring_key.public_key().as_ref() == cert_pubkey_raw,
                "ECDSA P-384 private key does not match the leaf certificate's public key"
            );
        }
    }
    Ok(())
}

pub(crate) use super::cms::split_der_tlv as split_next_der_tlv;

fn strip_leading_zero_byte(bytes: &[u8]) -> Vec<u8> {
    if bytes.len() > 1 && bytes[0] == 0x00 {
        bytes[1..].to_vec()
    } else {
        bytes.to_vec()
    }
}

pub(crate) fn extract_serial_bytes(serial: &rasn::types::Integer) -> Vec<u8> {
    if let Ok(der) = rasn::der::encode(serial) {
        if let Ok(body) = strip_der_tlv_header(&der) {
            return strip_leading_zero_byte(body);
        }
    }
    Vec::new()
}

pub(crate) fn parse_x509_time_unix(time: &Time) -> Result<i64> {
    match time {
        Time::Utc(dt) => Ok(dt.timestamp()),
        Time::General(dt) => Ok(dt.timestamp()),
    }
}

/// Wraps a PKCS#1 `RSAPrivateKey` DER blob in a PKCS#8 `PrivateKeyInfo` ASN.1 SEQUENCE
/// (`version = 0`, `rsaEncryption` OID `1.2.840.113549.1.1.1` + `NULL`, `OCTET STRING`).
fn wrap_pkcs1_rsa_in_pkcs8_der(pkcs1_der: &[u8]) -> Zeroizing<Vec<u8>> {
    let version = [0x02u8, 0x01, 0x00];
    let alg_id = [
        0x30u8, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    ];
    let key_octet = Zeroizing::new(encode_der_tlv(0x04, pkcs1_der));
    let mut inner = Zeroizing::new(Vec::with_capacity(
        version.len() + alg_id.len() + key_octet.len(),
    ));
    inner.extend_from_slice(&version);
    inner.extend_from_slice(&alg_id);
    inner.extend_from_slice(&key_octet);
    Zeroizing::new(encode_der_tlv(0x30, &inner))
}

impl std::fmt::Debug for IdentityKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentityKeypair")
            .field("algorithm", &self.default_algorithm)
            .field("serial_hex", &self.serial_number_hex())
            .field("subject", &self.subject_distinguished_name)
            .field("chain_len", &self.certificate_chain_der.len())
            .finish_non_exhaustive()
    }
}

pub(crate) fn format_x509_name_rfc4514(name: &rasn_pkix::Name) -> String {
    let rasn_pkix::Name::RdnSequence(rdns) = name;
    let mut parts = Vec::new();
    // RFC 4514 & Windows CertNameToStr list RDNs from most-specific (CN) to least-specific (C).
    for rdn in rdns.iter().rev() {
        let mut rdn_attrs = Vec::new();
        for atv in rdn.to_vec() {
            let oid_arcs: &[u32] = atv.r#type.as_ref();
            let attr_key = match oid_arcs {
                [2, 5, 4, 3] => "CN".to_string(),
                [2, 5, 4, 10] => "O".to_string(),
                [2, 5, 4, 11] => "OU".to_string(),
                [2, 5, 4, 7] => "L".to_string(),
                [2, 5, 4, 8] => "S".to_string(),
                [2, 5, 4, 6] => "C".to_string(),
                [2, 5, 4, 5] => "SERIALNUMBER".to_string(),
                [2, 5, 4, 9] => "STREET".to_string(),
                [0, 9, 2342, 19200300, 100, 1, 25] => "DC".to_string(),
                [1, 2, 840, 113549, 1, 9, 1] => "E".to_string(),
                other => other
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("."),
            };
            let attr_val = decode_x509_directory_string_tlv(atv.value.as_bytes());
            let escaped_val = escape_rfc4514_value(&attr_val);
            rdn_attrs.push(format!("{attr_key}={escaped_val}"));
        }
        if !rdn_attrs.is_empty() {
            parts.push(rdn_attrs.join("+"));
        }
    }
    parts.join(", ")
}

fn escape_rfc4514_value(val: &str) -> String {
    let chars: Vec<char> = val.chars().collect();
    let len = chars.len();
    let mut out = String::with_capacity(val.len());
    for (i, &c) in chars.iter().enumerate() {
        if c == '\0' {
            out.push_str("\\00");
            continue;
        }
        let is_leading_special = i == 0 && (c == ' ' || c == '#');
        let is_trailing_space = i + 1 == len && c == ' ';
        let is_always_escaped = matches!(c, ',' | '+' | '"' | '\\' | '<' | '>' | ';');
        if is_leading_special || is_trailing_space || is_always_escaped {
            out.push('\\');
            out.push(c);
        } else {
            out.push(c);
        }
    }
    out
}

pub(crate) fn extract_x509_name_rdns(name: &rasn_pkix::Name) -> Vec<Vec<(Vec<u32>, String)>> {
    let rasn_pkix::Name::RdnSequence(rdns) = name;
    let mut out = Vec::new();
    for rdn in rdns.iter().rev() {
        let mut attrs = Vec::new();
        for atv in rdn.to_vec() {
            let oid = atv.r#type.as_ref().to_vec();
            let val = decode_x509_directory_string_tlv(atv.value.as_bytes());
            attrs.push((oid, val));
        }
        if !attrs.is_empty() {
            attrs.sort();
            out.push(attrs);
        }
    }
    out
}

pub type X509RdnSequence = Vec<Vec<(Vec<u32>, String)>>;

#[allow(clippy::type_complexity)]
pub fn parse_rfc4514_dn_to_rdns(dn: &str) -> Result<X509RdnSequence> {
    let trimmed = trim_unescaped_dn_whitespace(dn);
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let rdn_strs = split_rfc4514_unescaped(trimmed, ',')?;
    let mut rdns = Vec::with_capacity(rdn_strs.len());
    for rdn_str in rdn_strs {
        let atv_strs = split_rfc4514_unescaped(trim_unescaped_dn_whitespace(rdn_str), '+')?;
        let mut attrs = Vec::with_capacity(atv_strs.len());
        for atv_str in atv_strs {
            let (raw_key, raw_val) = atv_str.split_once('=').with_context(|| {
                format!("Invalid RFC 4514 RDN attribute (missing '='): {atv_str}")
            })?;
            let oid = rfc4514_attr_name_to_oid(raw_key.trim())?;
            let val = unescape_rfc4514_value(trim_unescaped_dn_whitespace(raw_val))?;
            attrs.push((oid, val));
        }
        attrs.sort();
        rdns.push(attrs);
    }
    Ok(rdns)
}

fn trim_unescaped_dn_whitespace(s: &str) -> &str {
    let s = s.trim_start();
    let bytes = s.as_bytes();
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1].is_ascii_whitespace() {
        let mut backslashes = 0usize;
        let mut i = end - 1;
        while i > 0 && bytes[i - 1] == b'\\' {
            backslashes += 1;
            i -= 1;
        }
        if backslashes % 2 == 1 {
            break;
        }
        end -= 1;
    }
    &s[..end]
}

fn split_rfc4514_unescaped(input: &str, delim: char) -> Result<Vec<&str>> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in input.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            continue;
        }
        if !in_quotes && ch == delim {
            parts.push(&input[start..idx]);
            start = idx + ch.len_utf8();
        }
    }
    anyhow::ensure!(!escaped, "Trailing backslash in RFC 4514 DN: {input}");
    anyhow::ensure!(!in_quotes, "Unterminated quote in RFC 4514 DN: {input}");
    parts.push(&input[start..]);
    Ok(parts)
}

fn rfc4514_attr_name_to_oid(name: &str) -> Result<Vec<u32>> {
    match name.to_ascii_uppercase().as_str() {
        "CN" => Ok(vec![2, 5, 4, 3]),
        "O" => Ok(vec![2, 5, 4, 10]),
        "OU" => Ok(vec![2, 5, 4, 11]),
        "L" => Ok(vec![2, 5, 4, 7]),
        "ST" | "S" => Ok(vec![2, 5, 4, 8]),
        "C" => Ok(vec![2, 5, 4, 6]),
        "SERIALNUMBER" => Ok(vec![2, 5, 4, 5]),
        "STREET" => Ok(vec![2, 5, 4, 9]),
        "DC" => Ok(vec![0, 9, 2342, 19200300, 100, 1, 25]),
        "E" | "EMAILADDRESS" => Ok(vec![1, 2, 840, 113549, 1, 9, 1]),
        other => {
            let oid_str = other.strip_prefix("OID.").unwrap_or(other);
            let mut arcs = Vec::new();
            for part in oid_str.split('.') {
                let arc: u32 = part.parse().with_context(|| {
                    format!("Unsupported RFC 4514 attribute name or OID: {name}")
                })?;
                arcs.push(arc);
            }
            anyhow::ensure!(arcs.len() >= 2, "Invalid OID in RFC 4514 DN: {name}");
            Ok(arcs)
        }
    }
}

fn unescape_rfc4514_value(raw: &str) -> Result<String> {
    let is_quoted = raw.starts_with('"') && raw.ends_with('"') && raw.len() >= 2;
    if !is_quoted {
        if let Some(hex_str) = raw.strip_prefix('#') {
            anyhow::ensure!(
                !hex_str.is_empty() && hex_str.len() % 2 == 0,
                "Invalid RFC 4514 hex-encoded attribute value: `{raw}`"
            );
            let der_bytes = hex::decode(hex_str).with_context(|| {
                format!("Invalid RFC 4514 hex-encoded attribute value: `{raw}`")
            })?;
            let (_, rem) = split_next_der_tlv(&der_bytes).with_context(|| {
                format!("Invalid DER TLV in RFC 4514 hex-encoded attribute value: `{raw}`")
            })?;
            anyhow::ensure!(
                rem.is_empty(),
                "Trailing bytes after RFC 4514 #hex DER TLV in `{raw}`"
            );
            return Ok(decode_x509_directory_string_tlv(&der_bytes));
        }
    }
    let inner = if is_quoted {
        &raw[1..raw.len() - 1]
    } else {
        raw
    };
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars().peekable();
    while let Some(c) = chars.next() {
        if is_quoted && c == '"' && chars.peek() == Some(&'"') {
            chars.next();
            out.push('"');
        } else if c == '\\' {
            let next = chars
                .next()
                .context("Trailing backslash in RFC 4514 attribute value")?;
            if next.is_ascii_hexdigit() {
                if let Some(&second) = chars.peek() {
                    if second.is_ascii_hexdigit() {
                        let mut hex_bytes =
                            vec![u8::from_str_radix(&format!("{next}{second}"), 16)?];
                        chars.next();
                        while chars.peek() == Some(&'\\') {
                            let mut lookahead = chars.clone();
                            lookahead.next();
                            if let (Some(h1), Some(h2)) = (lookahead.next(), lookahead.next()) {
                                if h1.is_ascii_hexdigit() && h2.is_ascii_hexdigit() {
                                    chars.next();
                                    chars.next();
                                    chars.next();
                                    hex_bytes.push(u8::from_str_radix(&format!("{h1}{h2}"), 16)?);
                                    continue;
                                }
                            }
                            break;
                        }
                        out.push_str(&String::from_utf8_lossy(&hex_bytes));
                        continue;
                    }
                }
            }
            out.push(next);
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

pub fn rdns_match_windows_publisher(
    cert_subject_rdns: &X509RdnSequence,
    publisher_dn: &str,
) -> Result<bool> {
    let parsed = parse_rfc4514_dn_to_rdns(publisher_dn)?;
    let normalize = |seq: &X509RdnSequence| -> Vec<Vec<(Vec<u32>, String)>> {
        seq.iter()
            .map(|rdn| {
                let mut pairs: Vec<(Vec<u32>, String)> = rdn
                    .iter()
                    .map(|(oid, val)| (oid.clone(), val.trim().to_string()))
                    .collect();
                pairs.sort();
                pairs
            })
            .collect()
    };
    // Both `extract_x509_name_rdns` and `parse_rfc4514_dn_to_rdns` produce leaf-to-root
    // RFC 4514 / Windows order (`CN=..., O=..., C=...`). Reversed order is rejected by
    // Windows AppX (`0x80073CF0`) and must not match here.
    Ok(normalize(cert_subject_rdns) == normalize(&parsed))
}

/// Decodes a DER-encoded X.509 `Certificate` for internal use inside `crorust-common`.
pub(crate) fn decode_x509_certificate_der(cert_der: &[u8]) -> Result<rasn_pkix::Certificate> {
    rasn::der::decode::<rasn_pkix::Certificate>(cert_der)
        .map_err(|err| anyhow::anyhow!("Failed decoding X.509 certificate DER: {err}"))
}

/// Validates that `cert_der` decodes cleanly as a DER-encoded X.509 `Certificate`
/// without leaking `rasn_pkix::Certificate` into downstream crate signatures.
pub fn validate_x509_certificate_der(cert_der: &[u8]) -> Result<()> {
    let _ = decode_x509_certificate_der(cert_der)?;
    Ok(())
}

/// Slices the exact raw DER TLV bytes of `TBSCertificate.subjectPublicKeyInfo`
/// from an X.509 DER certificate without re-encoding (preserves non-canonical DER).
pub fn extract_x509_spki_der(cert_der: &[u8]) -> Result<&[u8]> {
    anyhow::ensure!(
        cert_der.first() == Some(&0x30),
        "X.509 Certificate must be a DER SEQUENCE"
    );
    let cert_body = strip_der_tlv_header(cert_der)?;
    let (tbs_tlv, _rest) = split_next_der_tlv(cert_body)?;
    anyhow::ensure!(
        tbs_tlv.first() == Some(&0x30),
        "X.509 TBSCertificate must be a DER SEQUENCE"
    );
    let mut rest = strip_der_tlv_header(tbs_tlv)?;
    // Skip optional [0] EXPLICIT version.
    if rest.first() == Some(&0xA0) {
        let (_ver, next) = split_next_der_tlv(rest)?;
        rest = next;
    }
    // Skip serialNumber, signature, issuer, validity, subject (5 mandatory fields).
    for field in ["serialNumber", "signature", "issuer", "validity", "subject"] {
        let (_skip, next) = split_next_der_tlv(rest)
            .with_context(|| format!("X.509 TBSCertificate truncated at {field}"))?;
        rest = next;
    }
    let (spki_tlv, _after_spki) =
        split_next_der_tlv(rest).context("X.509 TBSCertificate missing subjectPublicKeyInfo")?;
    anyhow::ensure!(
        spki_tlv.first() == Some(&0x30),
        "X.509 subjectPublicKeyInfo must be a DER SEQUENCE"
    );
    Ok(spki_tlv)
}

/// Decodes an X.509 DirectoryString / Printable / IA5 / UTF8 / BMP / Universal /
/// Teletex string TLV value bytes into a Rust `String`.
pub fn decode_x509_directory_string(tag: u8, value: &[u8]) -> Result<String> {
    let tlv = encode_der_tlv(tag, value);
    match tag {
        0x0C => rasn::der::decode::<rasn::types::Utf8String>(&tlv)
            .map_err(|e| anyhow::anyhow!("Invalid UTF8String: {e}")),
        0x13 => rasn::der::decode::<rasn::types::PrintableString>(&tlv)
            .map(|s| String::from_utf8_lossy(s.as_bytes()).into_owned())
            .map_err(|e| anyhow::anyhow!("Invalid PrintableString: {e}")),
        0x16 => rasn::der::decode::<rasn::types::Ia5String>(&tlv)
            .map(|s| String::from_utf8_lossy(s.as_ref()).into_owned())
            .map_err(|e| anyhow::anyhow!("Invalid IA5String: {e}")),
        0x1E => rasn::der::decode::<rasn::types::BmpString>(&tlv)
            .map(|s| String::from_utf16_lossy(&s))
            .map_err(|e| anyhow::anyhow!("Invalid BMPString: {e}")),
        0x1C => {
            let (chunks, remainder) = value.as_chunks::<4>();
            anyhow::ensure!(remainder.is_empty(), "Invalid UniversalString length");
            Ok(chunks
                .iter()
                .map(|&chunk| {
                    char::from_u32(u32::from_be_bytes(chunk)).unwrap_or(char::REPLACEMENT_CHARACTER)
                })
                .collect())
        }
        0x14 => Ok(String::from_utf8_lossy(value).into_owned()),
        _ => Ok(String::from_utf8_lossy(value).into_owned()),
    }
}

/// Parses a DER-encoded X.509 certificate and returns its Subject RDNs without
/// exposing `rasn_pkix::Name` in downstream public signatures.
#[allow(clippy::type_complexity)]
pub fn extract_x509_name_rdns_from_cert_der(
    cert_der: &[u8],
) -> Result<Vec<Vec<(Vec<u32>, String)>>> {
    let cert = decode_x509_certificate_der(cert_der)?;
    Ok(extract_x509_name_rdns(&cert.tbs_certificate.subject))
}

fn decode_x509_directory_string_tlv(der: &[u8]) -> String {
    if let Ok((tag, header_len, value_len)) = super::cms::parse_der_tlv_header(der) {
        if header_len + value_len == der.len() {
            if let Ok(decoded) = decode_x509_directory_string(tag, &der[header_len..]) {
                return decoded;
            }
        }
    }
    if let Ok(inner) = strip_der_tlv_header(der) {
        return String::from_utf8_lossy(inner).into_owned();
    }
    String::from_utf8_lossy(der).into_owned()
}

pub const DEFAULT_DEBUG_PEM: &str = r#"-----BEGIN CERTIFICATE-----
MIIDPjCCAiagAwIBAgIUIfyO8ywPQi0s8y3/qnbfQavWgikwDQYJKoZIhvcNAQEL
BQAwTzELMAkGA1UEBhMCVVMxHDAaBgNVBAoME0Nyb1J1c3QgRGV2ZWxvcG1lbnQx
IjAgBgNVBAMMGUNyb1J1c3QgRGVidWcgQ2VydGlmaWNhdGUwIBcNMjUwMTAxMDAw
MDAwWhgPMjA1NTAxMDEwMDAwMDBaME8xCzAJBgNVBAYTAlVTMRwwGgYDVQQKDBND
cm9SdXN0IERldmVsb3BtZW50MSIwIAYDVQQDDBlDcm9SdXN0IERlYnVnIENlcnRp
ZmljYXRlMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAx8JH1VlvmLsY
p7RogfCouup1AfABXNhnTp7dhK4T6ENZ+4w/OnaQkuqW8RThT309uDfjbMd5gCJK
h4p1BJV5evDK7tj5nHkgVFJnpj7jAsxkMM9T7LXBn3BiyiB9AOKLE85e2lxg6wNY
7eBUzn3bFIe3Q5Ura0ZMymHn3QuT2ndPLHzLQZyeVLWQ0PI2AN+ShR4drySfmfpS
IIiMmKxdXGK2Nm3rh2uMAgfNGxcs1yqSEqe2Z0KHbeMoVK+l4mYJyDguvyO1zu4n
gXYbmqdKOBSMgm4RLqmLziB3j2niU7rjuD0vid8fgtcewHNJD4lSYrjJX4rJ7xy2
z2yofnfqJQIDAQABoxAwDjAMBgNVHRMBAf8EAjAAMA0GCSqGSIb3DQEBCwUAA4IB
AQA0C3RFs8Q2S2ch5HYq0TgKaIXkyWq9zaSI4MBiXvwBIVqHZgJcaHbG3zaKYEhU
NWKm1oEtAKN2YXYTSrZwCUPPB7alxWVKnFuxFYNJz8faefteoJmjFgkM7xSXcKZs
g7jTJ/M52v0h3eo5JuOKMPcBGM9sKM84kbvKpTGXendf5OuNX/HfQ4h2u554aXk+
TksLNPMF3joOqF2hOZPKjXPRmmZJvG0OXya6mZMOjDex6LVAA9Mt/iu6BmR6P9aG
cQz8lGkQehnNh4rxTZi52oVFPDAKmruRJXfuM46V0lY2Ht6xlh8/H1w1IksGcPcG
j+Ijh7ivu+HU3VwrOaTTeAj7
-----END CERTIFICATE-----

-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDHwkfVWW+Yuxin
tGiB8Ki66nUB8AFc2GdOnt2ErhPoQ1n7jD86dpCS6pbxFOFPfT24N+Nsx3mAIkqH
inUElXl68Mru2PmceSBUUmemPuMCzGQwz1PstcGfcGLKIH0A4osTzl7aXGDrA1jt
4FTOfdsUh7dDlStrRkzKYefdC5Pad08sfMtBnJ5UtZDQ8jYA35KFHh2vJJ+Z+lIg
iIyYrF1cYrY2beuHa4wCB80bFyzXKpISp7ZnQodt4yhUr6XiZgnIOC6/I7XO7ieB
dhuap0o4FIyCbhEuqYvOIHePaeJTuuO4PS+J3x+C1x7Ac0kPiVJiuMlfisnvHLbP
bKh+d+olAgMBAAECggEABzVQakWVs4zCJo6isXTI07JRSwZiG4nOOzJGmWjbI30j
lTe7siN9JPOaJsZBqyCkDYPzN6Ic3EpgfFZJYApNq+mXKRLVFiYqkyd9M1dwtTUk
tNjbv8INgGIJ0h665AhlLwwBJnR6etXeTzOZlLgt6sLZLwFbcfanAyvmJ8xFYD4M
tAkjb0hpVovgwcgzqllB0xoeNRsOjztFplmmyeeu308vTQhbI6gB12dVRotmlaJp
xrW8GsZv8Sa+K63SuF59MJlQOregJz84cSyqqE35lUeKllfwfeQuhi2hzJs50MZl
W2DgDqZjBasCFxjf+5Wh9ys63I/CbqLCkESdYBHusQKBgQDoPPBmnUh1EqaWL+qI
k4pEp9xo7o2K36z5PF3O8UGt9M+qGN8vFIr++xMr4fgYsKMYjh+K6FnVFNO7rd1G
bL9pMlVJkgM43mZWgKGmIX3b6vO/ORLShaGkEGK+Czqe3CURnnTr6IbFfaZItALE
T5tj9lySQo1zMHieHCde4E6MhwKBgQDcMpvMRqw72HeNVT9IHgrPJgHRIDHXz81S
8TuNfpdkghoBaUYRy/mx/gYqO7G+ctJmS8P0yUEepIt7A+rwRxe2YeVOrlJC2NTT
/dK+vOHUVGpg4Vrjxbp/Uyhjx8QlchPhyQzukqWtiRWhnrarC279iifwaYogBgFZ
wXTJtkrK8wKBgQCa8r262UnUwsLfBc1HnpjsQcsvP6q0c5RnHj3AqvsVY3eCl+Gg
+eXbRg1+g+ASKRhIc9rbxTbaknDKkbBHIpt7Rpfc5Ey+DrTdFinEPChLKLHEbgH+
8CXu3vfisH9GKr+Yx85e79+ruK/PZjtKW4rj4SXWeA0EQ9zWMRabmLEP1QKBgAKY
BgXN/1FlJ2Ne0bQDxpTSGctg2bV1GTIU7WKpTxc8ARprJwwmnvZdy6zLrzhTGe9i
jRhhFodJ4Oq+DRJvg/P+Czl2DDoFW9xzbPwaNX7Oz8H8ZZmxRpUhYaRrQgA+68UJ
HUHiMFlu9/ZDbFtvcwtBiV7nn1zpNTLdeIa3wwHJAoGANAK09uilYmWAXElIfAzn
DtxnjIRgAR3k/fb1JoRf3KKL7PRDBbJ2jQo3ciP4liEmGy7kd9yxxoTHMkbs1PiH
LGQtIl5hQKRyYNHMxINWOM1xCUzwfO6r4kfNqiU8uY/xmKyKxhazNeT1XL++Kkdk
gubxDfSt3tMzvhbKR8cI5Fo=
-----END PRIVATE KEY-----
"#;

#[cfg(any(test, feature = "test-fixtures"))]
const TEST_ECDSA_P256_PEM: &str = r#"-----BEGIN CERTIFICATE-----
MIIB1zCCAX2gAwIBAgIUAQIDBAUGBwgJCgsMDQ4PEBESExQwCgYIKoZIzj0EAwIw
QDELMAkGA1UEBhMCVVMxFTATBgNVBAoMDENyb1J1c3QgVGVzdDEaMBgGA1UEAwwR
Q3JvUnVzdCBUZXN0IFAyNTYwIBcNMjYxMjIwMTkwNTMxWhgPMjA1NjEyMTIxOTA1
MzFaMEAxCzAJBgNVBAYTAlVTMRUwEwYDVQQKDAxDcm9SdXN0IFRlc3QxGjAYBgNV
BAMMEUNyb1J1c3QgVGVzdCBQMjU2MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE
tqMpJuE+/LMRRORykQhWpsZjtgTatQcmM2vJyLjwudxd/UQ7wWdttzNgzQybfc0z
Qh5ofDMt2EZJeEeKLhX7E6NTMFEwHQYDVR0OBBYEFF2jyveGeFGezBvkTw124tRc
apncMB8GA1UdIwQYMBaAFF2jyveGeFGezBvkTw124tRcapncMA8GA1UdEwEB/wQF
MAMBAf8wCgYIKoZIzj0EAwIDSAAwRQIgWZX5gkdVLrqXdSX9auMe36m1GAjmd50+
Ev5TcivolFMCIQCfnLCt0+1V6QZ54StGwo488kPQOAQ5kX1LG1cNp2qfVw==
-----END CERTIFICATE-----
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg/H4ryCPEDKDtUCOj
ZPFT/D0QB2CDaCLR7II8MLt9jmmhRANCAAS2oykm4T78sxFE5HKRCFamxmO2BNq1
ByYza8nIuPC53F39RDvBZ223M2DNDJt9zTNCHmh8My3YRkl4R4ouFfsT
-----END PRIVATE KEY-----
"#;

#[cfg(any(test, feature = "test-fixtures"))]
const TEST_ECDSA_P384_PEM: &str = r#"-----BEGIN CERTIFICATE-----
MIICEzCCAZqgAwIBAgIUAQIDBAUGBwgJCgsMDQ4PEBESExQwCgYIKoZIzj0EAwIw
QDELMAkGA1UEBhMCVVMxFTATBgNVBAoMDENyb1J1c3QgVGVzdDEaMBgGA1UEAwwR
Q3JvUnVzdCBUZXN0IFAzODQwIBcNMjYxMjIwMTkwNTMxWhgPMjA1NjEyMTIxOTA1
MzFaMEAxCzAJBgNVBAYTAlVTMRUwEwYDVQQKDAxDcm9SdXN0IFRlc3QxGjAYBgNV
BAMMEUNyb1J1c3QgVGVzdCBQMzg0MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEhO9q
Vqqvs5bwtLyKFw+/+saCAPHVaSMJ4M83BHo/K18KKDIZYFOoEwdsYaNVpuWUHPzq
XnGNuulEdrCaghHOJqD8cJXYoPBWEzixlfYPPeiSnOCAH2kyFu+pnX1m/s/Ao1Mw
UTAdBgNVHQ4EFgQUOY7JFV6R7OiRdTsZSNhSvvBxpCQwHwYDVR0jBBgwFoAUOY7J
FV6R7OiRdTsZSNhSvvBxpCQwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNn
ADBkAjBpByVQvE7o0K5ZZW5nGnaekVGZyBEBca0IfwlHBEZ3De+5x/QpfiW84UvP
PAU04xYCMDr10XoT3hN92fyQaN/gESbllpf8cnYe3TyVgalU+LkFODdQqBD12o3F
2fKQakVsOQ==
-----END CERTIFICATE-----
-----BEGIN PRIVATE KEY-----
MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDAXFyGXhWR/TeoDZZFM
dc+yOxPzywLoR11hScGoa5j6ZuO4K5io9UcvPJbskolGRTmhZANiAASE72pWqq+z
lvC0vIoXD7/6xoIA8dVpIwngzzcEej8rXwooMhlgU6gTB2xho1Wm5ZQc/OpecY26
6UR2sJqCEc4moPxwldig8FYTOLGV9g896JKc4IAfaTIW76mdfWb+z8A=
-----END PRIVATE KEY-----
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_debug_identity_subject_dn_rfc4514() {
        let kp = IdentityKeypair::debug_identity();
        assert_eq!(
            kp.subject_dn(),
            "CN=CroRust Debug Certificate, O=CroRust Development, C=US"
        );
        assert!(kp.valid_span_utc.0 > 0 && kp.valid_span_utc.1 > kp.valid_span_utc.0);
    }

    #[test]
    fn test_identity_keypair_rejects_mismatched_key_and_cert() {
        let rsa_blocks = super::super::decode_pem_blocks(DEFAULT_DEBUG_PEM).unwrap();
        let p256_blocks = super::super::decode_pem_blocks(TEST_ECDSA_P256_PEM).unwrap();
        let rsa_cert = rsa_blocks
            .iter()
            .find(|(tag, _)| tag == "CERTIFICATE")
            .unwrap();
        let p256_key = p256_blocks
            .iter()
            .find(|(tag, _)| tag == "PRIVATE KEY")
            .unwrap();

        let mismatched = format!(
            "{}\n{}",
            super::super::encode_pem_block(&rsa_cert.0, &rsa_cert.1),
            super::super::encode_pem_block(&p256_key.0, &p256_key.1)
        );
        assert!(
            IdentityKeypair::new(&mismatched).is_err(),
            "Mismatched private key and certificate must be rejected"
        );
    }

    #[test]
    fn test_identity_keypair_parses_20_byte_serial_and_preserves_chain() {
        let blocks = super::super::decode_pem_blocks(TEST_ECDSA_P256_PEM).unwrap();
        let cert = blocks.iter().find(|(tag, _)| tag == "CERTIFICATE").unwrap();
        let key = blocks.iter().find(|(tag, _)| tag == "PRIVATE KEY").unwrap();
        // Append a second cert to simulate an intermediate chain
        let chained = format!(
            "{}\n{}\n{}",
            super::super::encode_pem_block(&cert.0, &cert.1),
            super::super::encode_pem_block(&cert.0, &cert.1),
            super::super::encode_pem_block(&key.0, &key.1)
        );
        let kp = IdentityKeypair::new(&chained).unwrap();
        assert_eq!(kp.certificate_chain_der().len(), 2);
        assert_eq!(kp.serial_number_bytes().len(), 20);
        assert_eq!(
            kp.serial_number_hex(),
            "0102030405060708090a0b0c0d0e0f1011121314"
        );
    }

    #[test]
    fn test_identity_keypair_loads_pkcs8_pkcs1_and_sec1_p256_p384_without_public_key_field(
    ) -> Result<()> {
        // 1. PKCS#1 RSA
        let blocks = super::super::decode_pem_blocks(DEFAULT_DEBUG_PEM)?;
        let cert_pem = blocks.iter().find(|(tag, _)| tag == "CERTIFICATE").unwrap();
        let pkcs8_pem = blocks.iter().find(|(tag, _)| tag == "PRIVATE KEY").unwrap();
        let seq_body = strip_der_tlv_header(&pkcs8_pem.1)?;
        let (_, rest) = split_next_der_tlv(seq_body)?;
        let (_, rest) = split_next_der_tlv(rest)?;
        let (priv_octet, _) = split_next_der_tlv(rest)?;
        let pkcs1_der = strip_der_tlv_header(priv_octet)?;
        let pkcs1_bundle = format!(
            "{}\n{}",
            super::super::encode_pem_block(&cert_pem.0, &cert_pem.1),
            super::super::encode_pem_block("RSA PRIVATE KEY", pkcs1_der)
        );
        let rsa_kp = IdentityKeypair::new(&pkcs1_bundle)?;
        for alg in [
            SigningKeyAlgorithm::RsaPkcs1v15Sha256,
            SigningKeyAlgorithm::RsaPkcs1v15Sha512,
            SigningKeyAlgorithm::RsaPssSha256,
            SigningKeyAlgorithm::RsaPssSha512,
        ] {
            let sig = rsa_kp.sign_with_algorithm(alg, b"rsa test")?;
            IdentityKeypair::verify_with_algorithm(rsa_kp.spki_der(), alg, b"rsa test", &sig)?;
        }

        // 2. SEC1 P-256 and P-384 WITHOUT optional `[1] publicKey BIT STRING`
        for (fixture_pem, expected_algs) in [
            (
                TEST_ECDSA_P256_PEM,
                vec![SigningKeyAlgorithm::EcdsaP256Sha256],
            ),
            (
                TEST_ECDSA_P384_PEM,
                vec![
                    SigningKeyAlgorithm::EcdsaP384Sha384,
                    SigningKeyAlgorithm::EcdsaP384Sha512,
                ],
            ),
        ] {
            let blocks = super::super::decode_pem_blocks(fixture_pem)?;
            let cert_pem = blocks.iter().find(|(tag, _)| tag == "CERTIFICATE").unwrap();
            let pkcs8_pem = blocks.iter().find(|(tag, _)| tag == "PRIVATE KEY").unwrap();
            let p8_body = strip_der_tlv_header(&pkcs8_pem.1)?;
            let (_, rest) = split_next_der_tlv(p8_body)?;
            let (_, rest) = split_next_der_tlv(rest)?;
            let (priv_octet, _) = split_next_der_tlv(rest)?;
            let inner_sec1 = strip_der_tlv_header(priv_octet)?;
            // Strip `[1] publicKey` from SEC1 so only version + privateKey scalar remain!
            let sec1_body = strip_der_tlv_header(inner_sec1)?;
            let (ver_tlv, rest) = split_next_der_tlv(sec1_body)?;
            let (scalar_tlv, _) = split_next_der_tlv(rest)?;
            let mut minimal_sec1_body = Vec::new();
            minimal_sec1_body.extend_from_slice(ver_tlv);
            minimal_sec1_body.extend_from_slice(scalar_tlv);
            let minimal_sec1 = encode_der_tlv(0x30, &minimal_sec1_body);

            let sec1_bundle = format!(
                "{}\n{}",
                super::super::encode_pem_block(&cert_pem.0, &cert_pem.1),
                super::super::encode_pem_block("EC PRIVATE KEY", &minimal_sec1)
            );
            let ec_kp = IdentityKeypair::new(&sec1_bundle)?;
            for alg in expected_algs {
                let sig = ec_kp.sign_with_algorithm(alg, b"ecdsa test payload")?;
                IdentityKeypair::verify_with_algorithm(
                    ec_kp.spki_der(),
                    alg,
                    b"ecdsa test payload",
                    &sig,
                )?;
            }
        }
        Ok(())
    }

    #[test]
    fn test_rfc4514_dn_parsing_and_escaping_matches_x509_name_rdns() -> Result<()> {
        use crate::crypto::tsa::encode_oid_der;

        let build_atv = |oid: &[u32], val: &str| -> Result<Vec<u8>> {
            let mut body = encode_oid_der(oid)?;
            body.extend_from_slice(&encode_der_tlv(0x0C, val.as_bytes()));
            Ok(encode_der_tlv(0x31, &encode_der_tlv(0x30, &body)))
        };

        let mut seq_body = Vec::new();
        // Least-specific to most-specific in X.509 DER: C=US, S=WA, O=Acme, Inc., CN=App
        seq_body.extend_from_slice(&build_atv(&[2, 5, 4, 6], "US")?);
        seq_body.extend_from_slice(&build_atv(&[2, 5, 4, 8], "WA")?);
        seq_body.extend_from_slice(&build_atv(&[2, 5, 4, 10], "Acme, Inc.")?);
        seq_body.extend_from_slice(&build_atv(&[2, 5, 4, 3], "App")?);
        let name_der = encode_der_tlv(0x30, &seq_body);

        let name: rasn_pkix::Name = rasn::der::decode(&name_der)
            .map_err(|err| anyhow::anyhow!("Failed decoding test X.509 Name: {err}"))?;

        let formatted = format_x509_name_rfc4514(&name);
        assert_eq!(formatted, "CN=App, O=Acme\\, Inc., S=WA, C=US");

        let extracted = extract_x509_name_rdns(&name);
        let parsed_quoted = parse_rfc4514_dn_to_rdns("CN=App, O=\"Acme, Inc.\", ST=WA, C=US")?;
        let parsed_escaped = parse_rfc4514_dn_to_rdns(&formatted)?;
        assert_eq!(parsed_quoted, extracted);
        assert_eq!(parsed_escaped, extracted);
        Ok(())
    }

    #[test]
    fn test_rfc4514_windows_dn_trailing_space_doubled_quotes_and_oid_prefix() -> Result<()> {
        let rdns = parse_rfc4514_dn_to_rdns(
            r#"CN=Acme\ , O="Acme ""Pro"", Inc.", OID.2.5.4.15=Private Organization"#,
        )?;
        assert_eq!(rdns.len(), 3);
        assert_eq!(rdns[0][0], (vec![2, 5, 4, 3], "Acme ".to_string()));
        assert_eq!(
            rdns[1][0],
            (vec![2, 5, 4, 10], "Acme \"Pro\", Inc.".to_string())
        );
        assert_eq!(
            rdns[2][0],
            (vec![2, 5, 4, 15], "Private Organization".to_string())
        );
        Ok(())
    }

    #[test]
    fn test_rdns_match_windows_publisher_handles_s_and_st_equivalence_and_rejects_reversed(
    ) -> Result<()> {
        let cert_rdns = parse_rfc4514_dn_to_rdns("CN=App, O=Acme, S=WA, C=US")?;
        assert!(rdns_match_windows_publisher(
            &cert_rdns,
            "CN=App, O=Acme, ST=WA, C=US"
        )?);
        assert!(
            !rdns_match_windows_publisher(&cert_rdns, "C=US, ST=WA, O=Acme, CN=App")?,
            "reversed RDN order must be rejected (Windows AppX requires leaf-to-root order)"
        );
        assert!(!rdns_match_windows_publisher(
            &cert_rdns,
            "CN=Other, O=Acme, ST=WA, C=US"
        )?);
        Ok(())
    }

    #[test]
    fn test_universal_string_and_rfc4514_hex_attribute_decoding() -> Result<()> {
        // UniversalString (tag 0x1C): UTF-32BE for "Hi!"
        let mut utf32 = Vec::new();
        for ch in "Hi!".chars() {
            utf32.extend_from_slice(&(ch as u32).to_be_bytes());
        }
        let univ_tlv = encode_der_tlv(0x1C, &utf32);
        assert_eq!(decode_x509_directory_string_tlv(&univ_tlv), "Hi!");

        // RFC 4514 `#<hex>` BER-encoded UTF8String "Abcd" (0x0c 0x04 41 62 63 64)
        let rdns = parse_rfc4514_dn_to_rdns("CN=#0c0441626364, C=US")?;
        assert_eq!(rdns.len(), 2);
        assert_eq!(rdns[0][0], (vec![2, 5, 4, 3], "Abcd".to_string()));
        assert_eq!(rdns[1][0], (vec![2, 5, 4, 6], "US".to_string()));

        // Odd-length or empty hex must error
        assert!(parse_rfc4514_dn_to_rdns("CN=#").is_err());
        assert!(parse_rfc4514_dn_to_rdns("CN=#abc").is_err());
        Ok(())
    }

    #[test]
    fn test_verify_cert_rsa_pkcs1_signature_sha256_and_sha384() -> Result<()> {
        let kp = IdentityKeypair::debug_identity();
        let data = b"apple-xar-compressed-toc-payload";

        let sig256 = kp.sign_with_algorithm(SigningKeyAlgorithm::RsaPkcs1v15Sha256, data)?;
        verify_cert_rsa_pkcs1_signature(
            kp.leaf_certificate_der(),
            data,
            &sig256,
            RsaPkcs1HashAlg::Sha256,
        )?;
        assert!(verify_cert_rsa_pkcs1_signature(
            kp.leaf_certificate_der(),
            b"tampered",
            &sig256,
            RsaPkcs1HashAlg::Sha256,
        )
        .is_err());

        let sig384 = kp.sign_with_algorithm(SigningKeyAlgorithm::RsaPkcs1v15Sha384, data)?;
        verify_cert_rsa_pkcs1_signature(
            kp.leaf_certificate_der(),
            data,
            &sig384,
            RsaPkcs1HashAlg::Sha384,
        )?;

        // ECDSA cert must be rejected as non-RSA
        let ec = IdentityKeypair::test_ecdsa_p256_identity();
        assert!(verify_cert_rsa_pkcs1_signature(
            ec.leaf_certificate_der(),
            data,
            &sig256,
            RsaPkcs1HashAlg::Sha256,
        )
        .is_err());
        Ok(())
    }
}
