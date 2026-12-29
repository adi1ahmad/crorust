use crate::package::authenticity::{apk_alg_id_to_signing_key, select_apk_signing_algorithm};
use anyhow::{Context, Result};
use crorust_common::crypto::{decode_x509_certificate_der, extract_x509_spki_der};
use crorust_common::identity_keypair::IdentityKeypair;
use std::collections::HashSet;
use std::path::Path;

/// Magic header for external `apksigner` binary Proof-of-Rotation lineage files (`0x3eff39d1`).
pub const LINEAGE_MAGIC: u32 = 0x3eff_39d1;

/// Wire format version for Proof-of-Rotation v1 (both disk lineage files and embedded `0x3ba06f8c` attributes).
pub const POR_ATTR_VERSION: u32 = 1;

/// Capability flags granted to a rotated signer in a Proof-of-Rotation lineage.
pub const CAPABILITY_INSTALLED_DATA: u32 = 1;
pub const CAPABILITY_SHARED_USER_ID: u32 = 2;
pub const CAPABILITY_PERMISSION: u32 = 4;
pub const CAPABILITY_ROLLBACK: u32 = 8;
pub const CAPABILITY_AUTH: u32 = 16;

/// Default capability mask (`INSTALLED_DATA | SHARED_USER_ID | PERMISSION | ROLLBACK | AUTH`).
pub const DEFAULT_CAPABILITIES: u32 = 0x1f;

/// A single certificate entry (`level`) in an APK Signature Scheme v3 / v3.1 Proof-of-Rotation chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigningCertificateNode {
    /// DER-encoded X.509 certificate for this signer.
    pub cert_der: Vec<u8>,
    /// APK Signature Scheme algorithm ID used by `node[i - 1]` to sign `node[i].signed_data`
    /// (`0` for the root ancestor `i == 0`).
    pub parent_sig_algorithm_id: u32,
    /// Capability bitmask granted to this signer by ancestor signers.
    /// Always serialized on every node (including the terminal node; default `0x1f`).
    pub flags: u32,
    /// APK Signature Scheme algorithm ID that `node[i]` uses to sign `node[i + 1]`
    /// (`0` for the terminal node `i == N - 1`).
    pub sig_algorithm_id: u32,
    /// Signature produced by `node[i - 1]` over the inner bytes of `node[i].signed_data`
    /// (empty for the root ancestor `i == 0`).
    pub signature: Vec<u8>,
}

impl SigningCertificateNode {
    /// Encodes the inner `signed_data` payload: `len_prefixed(cert_der) || u32_le(parent_sig_algorithm_id)`.
    /// This exact byte sequence (without its outer 4-byte length prefix) is what `node[i - 1]` signs.
    pub fn encode_signed_data_inner(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(8 + self.cert_der.len());
        write_len_prefixed(&mut out, &self.cert_der)?;
        out.extend_from_slice(&self.parent_sig_algorithm_id.to_le_bytes());
        Ok(out)
    }

    /// Encodes a single `level` record (without its enclosing list-element length prefix).
    pub fn encode_wire(&self) -> Result<Vec<u8>> {
        let signed_data = self.encode_signed_data_inner()?;
        let mut out = Vec::with_capacity(16 + signed_data.len() + self.signature.len());
        write_len_prefixed(&mut out, &signed_data)?;
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&self.sig_algorithm_id.to_le_bytes());
        write_len_prefixed(&mut out, &self.signature)?;
        Ok(out)
    }

    /// Decodes a single `level` record from its inner wire bytes.
    pub fn decode_wire(mut bytes: &[u8]) -> Result<Self> {
        let mut signed_data = read_len_prefixed(&mut bytes)?;
        let cert_der = read_len_prefixed(&mut signed_data)?.to_vec();
        anyhow::ensure!(
            signed_data.len() == 4,
            "Malformed lineage signed_data: expected 4-byte parent_sig_algorithm_id, got {} bytes",
            signed_data.len()
        );
        let parent_sig_algorithm_id = u32::from_le_bytes(signed_data[0..4].try_into().unwrap());

        anyhow::ensure!(
            bytes.len() >= 8,
            "Truncated lineage node: missing flags or sig_algorithm_id"
        );
        let flags = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
        let sig_algorithm_id = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
        bytes = &bytes[8..];

        let signature = read_len_prefixed(&mut bytes)?.to_vec();
        anyhow::ensure!(
            bytes.is_empty(),
            "Trailing {} bytes in lineage node",
            bytes.len()
        );

        Ok(Self {
            cert_der,
            parent_sig_algorithm_id,
            flags,
            sig_algorithm_id,
            signature,
        })
    }
}

/// Proof-of-Rotation v1 (`POR v1`) signing certificate lineage for APK Signature Scheme v3 and v3.1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigningCertificateLineage {
    pub nodes: Vec<SigningCertificateNode>,
}

fn write_len_prefixed(out: &mut Vec<u8>, data: &[u8]) -> Result<()> {
    let len = u32::try_from(data.len()).context("Lineage field exceeds u32::MAX")?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(data);
    Ok(())
}

fn read_len_prefixed<'a>(cursor: &mut &'a [u8]) -> Result<&'a [u8]> {
    anyhow::ensure!(cursor.len() >= 4, "Truncated length-prefixed lineage field");
    let len = u32::from_le_bytes(cursor[0..4].try_into().unwrap()) as usize;
    *cursor = &cursor[4..];
    anyhow::ensure!(
        cursor.len() >= len,
        "Truncated lineage payload ({} < {})",
        cursor.len(),
        len
    );
    let slice = &cursor[..len];
    *cursor = &cursor[len..];
    Ok(slice)
}

impl SigningCertificateLineage {
    /// Creates a new 2-node Proof-of-Rotation lineage rotating from `old_key` to `new_key`.
    pub fn create_rotation(
        old_key: &IdentityKeypair,
        new_key: &IdentityKeypair,
        flags: Option<u32>,
    ) -> Result<Self> {
        let (old_alg_id, old_alg) = select_apk_signing_algorithm(old_key, false);
        let root = SigningCertificateNode {
            cert_der: old_key.leaf_certificate_der().to_vec(),
            parent_sig_algorithm_id: 0,
            flags: DEFAULT_CAPABILITIES,
            sig_algorithm_id: old_alg_id,
            signature: Vec::new(),
        };

        let mut rotated = SigningCertificateNode {
            cert_der: new_key.leaf_certificate_der().to_vec(),
            parent_sig_algorithm_id: old_alg_id,
            flags: flags.unwrap_or(DEFAULT_CAPABILITIES),
            sig_algorithm_id: 0,
            signature: Vec::new(),
        };
        let signed_data_inner = rotated.encode_signed_data_inner()?;
        rotated.signature = old_key
            .sign_with_algorithm(old_alg, &signed_data_inner)
            .context("Failed signing Proof-of-Rotation handoff from old key to new key")?;

        let lineage = Self {
            nodes: vec![root, rotated],
        };
        lineage.verify_chain()?;
        Ok(lineage)
    }

    /// Extends an existing lineage (`A -> B`) to a new signer (`A -> B -> C`), updating the
    /// previous terminal node's `sig_algorithm_id` from `0` to the algorithm used by `old_key`.
    pub fn extend_rotation(
        &mut self,
        old_key: &IdentityKeypair,
        new_key: &IdentityKeypair,
        flags: Option<u32>,
    ) -> Result<()> {
        let last = self
            .nodes
            .last_mut()
            .context("Cannot extend an empty SigningCertificateLineage")?;
        anyhow::ensure!(
            last.cert_der == old_key.leaf_certificate_der(),
            "old_key certificate does not match the current terminal signer in the lineage"
        );
        let (old_alg_id, old_alg) = select_apk_signing_algorithm(old_key, false);
        last.sig_algorithm_id = old_alg_id;

        let mut next_node = SigningCertificateNode {
            cert_der: new_key.leaf_certificate_der().to_vec(),
            parent_sig_algorithm_id: old_alg_id,
            flags: flags.unwrap_or(DEFAULT_CAPABILITIES),
            sig_algorithm_id: 0,
            signature: Vec::new(),
        };
        let signed_data_inner = next_node.encode_signed_data_inner()?;
        next_node.signature = old_key
            .sign_with_algorithm(old_alg, &signed_data_inner)
            .context("Failed signing Proof-of-Rotation extension handoff")?;
        self.nodes.push(next_node);
        self.verify_chain()?;
        Ok(())
    }

    /// Loads an external `apksigner` binary lineage file from disk.
    pub fn load_from_file(path: &Path) -> Result<Self> {
        use std::io::Read as _;
        const MAX_LINEAGE_FILE_BYTES: u64 = 1024 * 1024;
        let file = std::fs::File::open(path).with_context(|| {
            format!(
                "Failed opening Proof-of-Rotation lineage file `{}`",
                path.display()
            )
        })?;
        let mut bytes = Vec::new();
        file.take(MAX_LINEAGE_FILE_BYTES + 1)
            .read_to_end(&mut bytes)
            .with_context(|| {
                format!(
                    "Failed reading Proof-of-Rotation lineage file `{}`",
                    path.display()
                )
            })?;
        anyhow::ensure!(
            (bytes.len() as u64) <= MAX_LINEAGE_FILE_BYTES,
            "Proof-of-Rotation lineage file `{}` exceeds maximum size ({MAX_LINEAGE_FILE_BYTES} bytes)",
            path.display()
        );
        Self::from_disk_bytes(&bytes)
            .with_context(|| format!("Failed parsing lineage file `{}`", path.display()))
    }

    /// Serializes to the embedded APK Signature Scheme v3 `0x3ba06f8c` attribute framing:
    /// `u32_le(1) || len_prefixed(node_0) || len_prefixed(node_1) || ...` (NO outer list length prefix).
    pub fn to_por_attr_bytes(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        out.extend_from_slice(&POR_ATTR_VERSION.to_le_bytes());
        for node in &self.nodes {
            let encoded_node = node.encode_wire()?;
            write_len_prefixed(&mut out, &encoded_node)?;
        }
        Ok(out)
    }

    /// Serializes to the external `apksigner` disk file framing:
    /// `u32_le(0x3eff39d1) || u32_le(1) || len_prefixed(POR-payload)`, where the
    /// length-prefixed payload is byte-identical to the embedded `0x3ba06f8c` attribute
    /// (`u32_le(1) || len_prefixed(node_0) || len_prefixed(node_1) || ...`).
    pub fn to_disk_bytes(&self) -> Result<Vec<u8>> {
        let payload = self.to_por_attr_bytes()?;
        let mut out = Vec::with_capacity(12 + payload.len());
        out.extend_from_slice(&LINEAGE_MAGIC.to_le_bytes());
        out.extend_from_slice(&POR_ATTR_VERSION.to_le_bytes());
        write_len_prefixed(&mut out, &payload)?;
        Ok(out)
    }

    /// Parses an external `apksigner` disk lineage file.
    pub fn from_disk_bytes(mut bytes: &[u8]) -> Result<Self> {
        anyhow::ensure!(bytes.len() >= 8, "Lineage file too short");
        let magic = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
        let version = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
        anyhow::ensure!(
            magic == LINEAGE_MAGIC,
            "Invalid lineage magic: 0x{magic:08x} (expected 0x{LINEAGE_MAGIC:08x})"
        );
        anyhow::ensure!(
            version == POR_ATTR_VERSION,
            "Unsupported lineage version: {version}"
        );
        bytes = &bytes[8..];
        let payload = read_len_prefixed(&mut bytes)?;
        anyhow::ensure!(
            bytes.is_empty(),
            "Trailing bytes after lineage file payload"
        );
        // The length-prefixed payload starts with its own version word and is byte-identical
        // to the embedded Proof-of-Rotation attribute, matching `apksigner`'s
        // `SigningCertificateLineage.readFromFile`.
        Self::from_por_attr_bytes(payload)
    }

    /// Parses an embedded APK Signature Scheme v3 `0x3ba06f8c` Proof-of-Rotation attribute payload.
    pub fn from_por_attr_bytes(mut bytes: &[u8]) -> Result<Self> {
        anyhow::ensure!(bytes.len() >= 4, "POR attribute too short");
        let version = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
        anyhow::ensure!(
            version == POR_ATTR_VERSION,
            "Unsupported POR attribute version: {version}"
        );
        bytes = &bytes[4..];
        Self::decode_node_stream(&mut bytes)
    }

    fn decode_node_stream(cursor: &mut &[u8]) -> Result<Self> {
        let mut nodes = Vec::new();
        while !cursor.is_empty() {
            let node_bytes = read_len_prefixed(cursor)?;
            nodes.push(SigningCertificateNode::decode_wire(node_bytes)?);
        }
        anyhow::ensure!(
            !nodes.is_empty(),
            "SigningCertificateLineage contains zero signing certificate nodes"
        );
        Ok(Self { nodes })
    }

    /// Returns the original root ancestor certificate DER bytes (`nodes[0]`).
    pub fn root_cert_der(&self) -> Option<&[u8]> {
        self.nodes.first().map(|n| n.cert_der.as_slice())
    }

    /// Returns the current terminal (most-recently rotated) certificate DER bytes (`nodes[N - 1]`).
    pub fn leaf_cert_der(&self) -> Option<&[u8]> {
        self.nodes.last().map(|n| n.cert_der.as_slice())
    }

    /// Cryptographically verifies every link in the Proof-of-Rotation chain, matching AOSP
    /// `ApkSignatureSchemeV3Verifier.verifyProofOfRotationStruct`.
    pub fn verify_chain(&self) -> Result<()> {
        anyhow::ensure!(
            !self.nodes.is_empty(),
            "Proof-of-Rotation lineage cannot be empty"
        );

        let mut seen_certs: HashSet<&[u8]> = HashSet::with_capacity(self.nodes.len());
        let mut prev_spki_der: Option<Vec<u8>> = None;
        let mut last_sig_alg: u32 = 0;

        for (idx, node) in self.nodes.iter().enumerate() {
            let _cert = decode_x509_certificate_der(&node.cert_der).with_context(|| {
                format!("Failed decoding X.509 certificate at lineage node {idx}")
            })?;
            anyhow::ensure!(
                seen_certs.insert(node.cert_der.as_slice()),
                "Duplicate certificate encountered at lineage node {idx}"
            );

            if idx == 0 {
                anyhow::ensure!(
                    node.parent_sig_algorithm_id == 0,
                    "Root lineage node must have parent_sig_algorithm_id == 0 (got 0x{:x})",
                    node.parent_sig_algorithm_id
                );
                anyhow::ensure!(
                    node.signature.is_empty(),
                    "Root lineage node must have an empty signature"
                );
            } else {
                anyhow::ensure!(
                    last_sig_alg != 0,
                    "Lineage node {} declared sig_algorithm_id == 0 before terminal node",
                    idx - 1
                );
                anyhow::ensure!(
                    node.parent_sig_algorithm_id == last_sig_alg,
                    "Signing algorithm ID mismatch at lineage node {idx}: parent declared 0x{last_sig_alg:x}, child signed_data declared 0x{:x}",
                    node.parent_sig_algorithm_id
                );
                let alg = apk_alg_id_to_signing_key(last_sig_alg).with_context(|| {
                    format!(
                        "Unsupported lineage handoff algorithm ID 0x{last_sig_alg:x} at node {idx}"
                    )
                })?;
                let parent_spki = prev_spki_der
                    .as_deref()
                    .context("Missing parent SPKI during lineage verification")?;
                let signed_data_inner = node.encode_signed_data_inner()?;
                IdentityKeypair::verify_with_algorithm(
                    parent_spki,
                    alg,
                    &signed_data_inner,
                    &node.signature,
                )
                .with_context(|| {
                    format!(
                        "Proof-of-Rotation cryptographic verification failed at lineage node {idx}"
                    )
                })?;
            }

            let spki_der = extract_x509_spki_der(&node.cert_der)
                .with_context(|| format!("Failed extracting SPKI DER for lineage node {idx}"))?
                .to_vec();
            prev_spki_der = Some(spki_der);
            last_sig_alg = node.sig_algorithm_id;
        }

        anyhow::ensure!(
            last_sig_alg == 0,
            "Terminal lineage node must have sig_algorithm_id == 0 (got 0x{last_sig_alg:x})"
        );

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_lineage_disk_and_por_framing_roundtrip_and_tamper_rejected() -> Result<()> {
        let old_key = IdentityKeypair::debug_identity().clone();
        let new_key = IdentityKeypair::test_ecdsa_p256_identity();
        let lineage = SigningCertificateLineage::create_rotation(&old_key, &new_key, None)?;
        lineage.verify_chain()?;

        let disk = lineage.to_disk_bytes()?;
        assert_eq!(&disk[0..4], &LINEAGE_MAGIC.to_le_bytes());
        let parsed_disk = SigningCertificateLineage::from_disk_bytes(&disk)?;
        assert_eq!(parsed_disk, lineage);

        let por = lineage.to_por_attr_bytes()?;
        assert_eq!(&por[0..4], &POR_ATTR_VERSION.to_le_bytes());
        let mut tampered = SigningCertificateLineage::from_por_attr_bytes(&por)?;
        assert_eq!(tampered, lineage);
        tampered.nodes[1].signature[0] ^= 0xFF;
        assert!(
            tampered.verify_chain().is_err(),
            "tampered lineage signature must fail verification"
        );
        Ok(())
    }

    #[test]
    fn test_lineage_multi_hop_extend_rotation_and_alg_mismatch_rejected() -> Result<()> {
        let key_a = IdentityKeypair::debug_identity().clone();
        let key_b = IdentityKeypair::test_ecdsa_p256_identity();
        let key_c = IdentityKeypair::test_ecdsa_p384_identity();

        let mut lineage = SigningCertificateLineage::create_rotation(&key_a, &key_b, None)?;
        lineage.extend_rotation(
            &key_b,
            &key_c,
            Some(CAPABILITY_INSTALLED_DATA | CAPABILITY_AUTH),
        )?;
        assert_eq!(lineage.nodes.len(), 3);
        assert_eq!(lineage.nodes[2].sig_algorithm_id, 0);
        assert_eq!(
            lineage.nodes[2].flags,
            CAPABILITY_INSTALLED_DATA | CAPABILITY_AUTH
        );
        lineage.verify_chain()?;

        // Mutating parent/child sig_algorithm_id must be rejected
        let mut bad_alg = lineage.clone();
        bad_alg.nodes[0].sig_algorithm_id = 0;
        assert!(bad_alg.verify_chain().is_err());

        Ok(())
    }
}
