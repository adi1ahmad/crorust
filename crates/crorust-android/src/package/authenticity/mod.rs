mod merkle;
mod v2_v3_codec;
mod verify;

pub use merkle::{compute_apk_digest_parallel, compute_apk_digests_parallel, ApkContentDigests};
pub use v2_v3_codec::{
    inspect_signing_block_envelope, read_signed_data_payload, read_v2_signature_block,
    read_v3_signature_block, seal_apk_signing_block_with_options, sign_apk_file,
    sign_apk_with_options, AuxiliarySigningRecord, ParsedSig, ParsedSignedData, ParsedSigner,
    ParsedV2Block, ParsedV3Block, ParsedV3Signer, SigningEnvelopeMetadata,
};
pub(crate) use verify::evaluate_x509_trust_policy;
pub use verify::{
    verify_apk_authenticity, verify_apk_authenticity_reader, verify_apk_signature,
    verify_apk_signature_reader, verify_apk_v1_and_v2,
};

use crate::package::jar_sign::JarSignOptions;
use crate::package::lineage::SigningCertificateLineage;
use anyhow::{bail, Result};
use crorust_common::identity_keypair::{IdentityKeypair, SigningKeyAlgorithm};
use std::io::{Read, Write};

pub const APK_SIGNING_BLOCK_MAGIC: &[u8] = b"APK Sig Block 42";
pub const APK_SIGNING_BLOCK_V2_ID: u32 = 0x7109_871a;
pub const APK_SIGNING_BLOCK_V3_ID: u32 = 0xf053_68c0;
pub const APK_SIGNING_BLOCK_V31_ID: u32 = 0x1b93_ad61;
pub const VERITY_PADDING_BLOCK_ID: u32 = 0x4272_6577;

pub const STRIPPING_PROTECTION_ATTR_ID: u32 = 0xbeef_f00d;
pub const PROOF_OF_ROTATION_ATTR_ID: u32 = 0x3ba0_6f8c;
pub const ROTATION_MIN_SDK_VERSION_ATTR_ID: u32 = 0x559f_8b02;
pub const ROTATION_ON_DEV_RELEASE_ATTR_ID: u32 = 0xc2a6_b3ba;

/// Maximum SDK version encoded in APK Signature Scheme v3/v3.1 (`0x7fff_ffff`).
/// Android's Java verifier reads `maxSdk` via signed `ByteBuffer.getInt()`, so `u32::MAX`
/// would be decoded as `-1` and rejected on every device.
pub const APK_MAX_SDK_SIGNED_INT: u32 = i32::MAX as u32;

pub const RSA_PSS_SHA2_256: u32 = 0x0101;
pub const RSA_PSS_SHA2_512: u32 = 0x0102;
pub const RSA_PKCS1V15_SHA2_256: u32 = 0x0103;
pub const RSA_PKCS1V15_SHA2_512: u32 = 0x0104;
pub const ECDSA_SHA2_256: u32 = 0x0201;
pub const ECDSA_SHA2_512: u32 = 0x0202;

pub const MAX_CHUNK_SIZE: usize = 1024 * 1024;
pub const CHUNK_DIGEST_PREFIX: u8 = 0xa5;
pub const MERKLE_ROOT_PREFIX: u8 = 0x5a;

/// Controls which APK Signature Scheme blocks are emitted when signing an APK.
#[non_exhaustive]
#[derive(Clone, Debug, Copy, Default, PartialEq, Eq)]
pub enum AndroidSigningScheme {
    /// Default: v2 + v3 (adds v1 ONLY when `min_sdk < 24`; adds v3.1 when rotating with `rotation_min_sdk >= 33`).
    #[default]
    Auto,
    /// v2 + v3 (no v1 JAR signing).
    V2V3,
    /// v1 + v2 + v3 (forces v1 JAR signing even when `min_sdk >= 24`).
    V1V2V3,
    /// v3 only (requires `min_sdk >= 28`).
    V3Only,
    /// Legacy v2 only (no v3 block).
    V2Only,
}

/// Full configuration for signing an Android APK with v1, v2, v3, and v3.1 schemes.
#[non_exhaustive]
#[derive(Clone, Debug)]
pub struct ApkSigningOptions {
    /// Primary (current) signing identity. Defaults to the built-in debug identity when `None`.
    pub primary_signer: Option<IdentityKeypair>,
    /// Original pre-rotation ancestor signing identity used to sign v2 (and v1 / v3.0) when rotating keys.
    pub legacy_v2_signer: Option<IdentityKeypair>,
    /// Optional Proof-of-Rotation v1 lineage proving delegation from ancestor key to `primary_signer`.
    pub lineage: Option<SigningCertificateLineage>,
    /// Application `minSdkVersion` (used to decide v1 inclusion under `Auto` and validate v3/rotation guards).
    pub min_sdk: u32,
    /// APK Signature Scheme selection (`Auto`, `V2V3`, `V1V2V3`, `V3Only`, `V2Only`).
    pub scheme: AndroidSigningScheme,
    /// Prefer RSA-PSS (`0x0101` / `0x0102`) over RSA-PKCS#1 v1.5 (`0x0103`) for APK v2/v3 blocks.
    pub rsa_pss: bool,
    /// Minimum Android API level for applying the rotated signer (`28` for v3.0 or `>= 33` for v3.1; default `33`).
    pub rotation_min_sdk: Option<u32>,
    /// Optional explicit algorithm override for the primary signer (e.g. `RsaPssSha512` / `RsaPkcs1v15Sha512`).
    pub explicit_algorithm_override: Option<SigningKeyAlgorithm>,
}

impl Default for ApkSigningOptions {
    fn default() -> Self {
        Self {
            primary_signer: None,
            legacy_v2_signer: None,
            lineage: None,
            min_sdk: 24,
            scheme: AndroidSigningScheme::Auto,
            rsa_pss: false,
            rotation_min_sdk: None,
            explicit_algorithm_override: None,
        }
    }
}

impl ApkSigningOptions {
    /// Creates default APK signing options (`min_sdk = 24`, `AndroidSigningScheme::Auto`).
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the primary signing identity.
    pub fn with_primary_signer(mut self, signer: Option<IdentityKeypair>) -> Self {
        self.primary_signer = signer;
        self
    }

    /// Sets the legacy ancestor signing identity for key rotation.
    pub fn with_legacy_v2_signer(mut self, signer: Option<IdentityKeypair>) -> Self {
        self.legacy_v2_signer = signer;
        self
    }

    /// Sets the Proof-of-Rotation lineage.
    pub fn with_lineage(mut self, lineage: Option<SigningCertificateLineage>) -> Self {
        self.lineage = lineage;
        self
    }

    /// Sets the application `minSdkVersion`.
    pub fn with_min_sdk(mut self, min_sdk: u32) -> Self {
        self.min_sdk = min_sdk;
        self
    }

    /// Sets the APK Signature Scheme selection.
    pub fn with_scheme(mut self, scheme: AndroidSigningScheme) -> Self {
        self.scheme = scheme;
        self
    }

    /// Configures whether RSA-PSS is preferred over RSA-PKCS#1 v1.5 for APK v2/v3 blocks.
    pub fn with_rsa_pss(mut self, rsa_pss: bool) -> Self {
        self.rsa_pss = rsa_pss;
        self
    }

    /// Sets the minimum SDK version at which key rotation applies.
    pub fn with_rotation_min_sdk(mut self, rotation_min_sdk: Option<u32>) -> Self {
        self.rotation_min_sdk = rotation_min_sdk;
        self
    }

    /// Sets an explicit algorithm override for the primary signer.
    pub fn with_explicit_algorithm_override(
        mut self,
        override_alg: Option<SigningKeyAlgorithm>,
    ) -> Self {
        self.explicit_algorithm_override = override_alg;
        self
    }

    pub fn is_v3_only_rotation(&self) -> bool {
        self.lineage.is_some() && self.legacy_v2_signer.is_none()
    }

    pub fn should_sign_v1(&self) -> bool {
        if self.is_v3_only_rotation() {
            return false;
        }
        match self.scheme {
            AndroidSigningScheme::Auto => self.min_sdk < 24,
            AndroidSigningScheme::V1V2V3 => true,
            AndroidSigningScheme::V2V3
            | AndroidSigningScheme::V3Only
            | AndroidSigningScheme::V2Only => false,
        }
    }

    pub fn v1_jar_options(&self) -> JarSignOptions {
        match self.scheme {
            AndroidSigningScheme::V2Only => JarSignOptions::apk_v1_with_v2(),
            _ => JarSignOptions::apk_v1_with_v2_and_v3(),
        }
    }

    pub fn resolved_primary_signer(&self) -> &IdentityKeypair {
        self.primary_signer
            .as_ref()
            .unwrap_or_else(|| IdentityKeypair::debug_identity())
    }

    pub fn resolved_v1_signer(&self) -> &IdentityKeypair {
        if self.lineage.is_some() {
            if let Some(ref legacy) = self.legacy_v2_signer {
                return legacy;
            }
        }
        self.resolved_primary_signer()
    }
}

/// Selects the APK Signature Scheme algorithm ID and `SigningKeyAlgorithm` for `keypair`.
pub fn select_apk_signing_algorithm(
    keypair: &IdentityKeypair,
    rsa_pss: bool,
) -> (u32, SigningKeyAlgorithm) {
    match keypair.algorithm() {
        SigningKeyAlgorithm::RsaPkcs1v15Sha256
        | SigningKeyAlgorithm::RsaPkcs1v15Sha384
        | SigningKeyAlgorithm::RsaPkcs1v15Sha512
        | SigningKeyAlgorithm::RsaPssSha256
        | SigningKeyAlgorithm::RsaPssSha512 => {
            if rsa_pss {
                (RSA_PSS_SHA2_256, SigningKeyAlgorithm::RsaPssSha256)
            } else {
                (
                    RSA_PKCS1V15_SHA2_256,
                    SigningKeyAlgorithm::RsaPkcs1v15Sha256,
                )
            }
        }
        SigningKeyAlgorithm::EcdsaP256Sha256 => {
            (ECDSA_SHA2_256, SigningKeyAlgorithm::EcdsaP256Sha256)
        }
        SigningKeyAlgorithm::EcdsaP384Sha384 | SigningKeyAlgorithm::EcdsaP384Sha512 => {
            (ECDSA_SHA2_512, SigningKeyAlgorithm::EcdsaP384Sha512)
        }
    }
}

/// Maps a `SigningKeyAlgorithm` to its APK Signature Scheme v2/v3 algorithm ID.
pub fn signing_key_to_apk_alg_id(alg: SigningKeyAlgorithm) -> Result<u32> {
    match alg {
        SigningKeyAlgorithm::RsaPssSha256 => Ok(RSA_PSS_SHA2_256),
        SigningKeyAlgorithm::RsaPssSha512 => Ok(RSA_PSS_SHA2_512),
        SigningKeyAlgorithm::RsaPkcs1v15Sha256 => Ok(RSA_PKCS1V15_SHA2_256),
        SigningKeyAlgorithm::RsaPkcs1v15Sha384 => {
            bail!("RSA PKCS#1 v1.5 with SHA-384 is not an APK Signature Scheme v2/v3 algorithm; use RsaPkcs1v15Sha256 (0x0103) or RsaPkcs1v15Sha512 (0x0104)")
        }
        SigningKeyAlgorithm::RsaPkcs1v15Sha512 => Ok(RSA_PKCS1V15_SHA2_512),
        SigningKeyAlgorithm::EcdsaP256Sha256 => Ok(ECDSA_SHA2_256),
        SigningKeyAlgorithm::EcdsaP384Sha512 => Ok(ECDSA_SHA2_512),
        SigningKeyAlgorithm::EcdsaP384Sha384 => {
            bail!("ECDSA P-384 with SHA-384 is not an APK Signature Scheme v2/v3 algorithm; use EcdsaP384Sha512 (0x0202)")
        }
    }
}

/// Maps an APK Signature Scheme v2/v3 algorithm ID to `SigningKeyAlgorithm`, returning `None`
/// for unknown/future algorithm IDs (such as verity IDs `0x0421` / `0x0423`).
pub fn apk_alg_id_to_signing_key(alg_id: u32) -> Option<SigningKeyAlgorithm> {
    match alg_id {
        RSA_PSS_SHA2_256 => Some(SigningKeyAlgorithm::RsaPssSha256),
        RSA_PSS_SHA2_512 => Some(SigningKeyAlgorithm::RsaPssSha512),
        RSA_PKCS1V15_SHA2_256 => Some(SigningKeyAlgorithm::RsaPkcs1v15Sha256),
        RSA_PKCS1V15_SHA2_512 => Some(SigningKeyAlgorithm::RsaPkcs1v15Sha512),
        ECDSA_SHA2_256 => Some(SigningKeyAlgorithm::EcdsaP256Sha256),
        ECDSA_SHA2_512 => Some(SigningKeyAlgorithm::EcdsaP384Sha512),
        _ => None,
    }
}

pub(super) fn apk_alg_uses_sha512(alg_id: u32) -> bool {
    matches!(
        alg_id,
        RSA_PSS_SHA2_512 | RSA_PKCS1V15_SHA2_512 | ECDSA_SHA2_512
    )
}

pub(super) fn apk_alg_strength_rank(alg_id: u32) -> Option<u8> {
    match alg_id {
        ECDSA_SHA2_512 => Some(6),
        RSA_PSS_SHA2_512 => Some(5),
        RSA_PKCS1V15_SHA2_512 => Some(4),
        ECDSA_SHA2_256 => Some(3),
        RSA_PSS_SHA2_256 => Some(2),
        RSA_PKCS1V15_SHA2_256 => Some(1),
        _ => None,
    }
}

#[inline]
pub(super) fn read_u32_le(r: &mut impl Read) -> Result<u32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}

#[inline]
pub(super) fn read_u64_le(r: &mut impl Read) -> Result<u64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    Ok(u64::from_le_bytes(b))
}

#[inline]
pub(super) fn write_u32_le(w: &mut impl Write, val: u32) -> Result<()> {
    w.write_all(&val.to_le_bytes())?;
    Ok(())
}

#[inline]
pub(super) fn write_u64_le(w: &mut impl Write, val: u64) -> Result<()> {
    w.write_all(&val.to_le_bytes())?;
    Ok(())
}
