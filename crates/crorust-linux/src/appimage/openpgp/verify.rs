//! OpenPGP v4 signature verification, unified `verify_v4_sig_packet`, and trust-policy evaluation.

use anyhow::{bail, ensure, Context, Result};
use crorust_common::crypto::cms::encode_der_tlv;
use crorust_common::crypto::identity_keypair::{IdentityKeypair, SigningKeyAlgorithm};
use crorust_common::crypto::normalize_hex_fingerprint;
use crorust_common::crypto::pki::sha256_bytes;
use crorust_common::{TrustPolicy, TrustStatus, VerificationReport, VerifiedSigner};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use super::armor::ascii_dearmor;
use super::packets::{
    compute_left16, compute_v4_fingerprint, decode_mpi, decode_packet, encode_der_integer,
    parse_subpackets,
};
use super::sign::zero_ranges_for_sections;
use super::{
    AppImageSigSections, ParsedOpenPgpPubKey, VerifiedAppImageSignature, VerifiedOpenPgpKey,
    MAX_PGP_PACKETS, P256_OID_VALUE, P384_OID_VALUE, PGP_ALG_ECDSA, PGP_ALG_RSA, PGP_HASH_SHA256,
    PGP_HASH_SHA384,
};

/// Reconstructs an X.509 SubjectPublicKeyInfo DER from an OpenPGP v4 Tag 6 Public-Key packet body.
fn spki_der_from_openpgp_pubkey(pubkey_body: &[u8]) -> Result<ParsedOpenPgpPubKey> {
    ensure!(
        pubkey_body.len() >= 6,
        "Truncated OpenPGP Public-Key packet"
    );
    ensure!(
        pubkey_body[0] == 4,
        "Only OpenPGP v4 public keys are supported"
    );
    let pub_alg = pubkey_body[5];
    let rest = &pubkey_body[6..];

    match pub_alg {
        PGP_ALG_RSA => {
            let (n, rest) = decode_mpi(rest)?;
            let (e, tail) = decode_mpi(rest)?;
            ensure!(
                tail.is_empty(),
                "Trailing bytes in OpenPGP RSA public-key packet"
            );
            let mut rsa_pub_body = encode_der_integer(n);
            rsa_pub_body.extend_from_slice(&encode_der_integer(e));
            let rsa_pub_der = encode_der_tlv(0x30, &rsa_pub_body);

            // AlgorithmIdentifier: SEQUENCE { OID(1.2.840.113549.1.1.1), NULL }
            let alg_id = [
                0x30u8, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
                0x05, 0x00,
            ];
            let mut bit_str = Vec::with_capacity(1 + rsa_pub_der.len());
            bit_str.push(0x00);
            bit_str.extend_from_slice(&rsa_pub_der);
            let mut spki_body = alg_id.to_vec();
            spki_body.extend_from_slice(&encode_der_tlv(0x03, &bit_str));
            Ok(ParsedOpenPgpPubKey {
                spki_der: encode_der_tlv(0x30, &spki_body),
                pub_alg,
                rsa_modulus_len: Some(n.len()),
            })
        }
        PGP_ALG_ECDSA => {
            ensure!(!rest.is_empty(), "Truncated OpenPGP ECDSA OID length");
            let oid_len = rest[0] as usize;
            ensure!(rest.len() > oid_len, "Truncated OpenPGP ECDSA OID");
            let oid_val = &rest[1..1 + oid_len];
            let (point, tail) = decode_mpi(&rest[1 + oid_len..])?;
            ensure!(
                tail.is_empty(),
                "Trailing bytes in OpenPGP ECDSA public-key packet"
            );

            let curve_oid_tlv = if oid_val == P256_OID_VALUE {
                ensure!(
                    point.len() == 65 && point[0] == 0x04,
                    "Invalid OpenPGP ECDSA P-256 uncompressed point (len={})",
                    point.len()
                );
                encode_der_tlv(0x06, P256_OID_VALUE)
            } else if oid_val == P384_OID_VALUE {
                ensure!(
                    point.len() == 97 && point[0] == 0x04,
                    "Invalid OpenPGP ECDSA P-384 uncompressed point (len={})",
                    point.len()
                );
                encode_der_tlv(0x06, P384_OID_VALUE)
            } else {
                bail!("Unsupported OpenPGP ECDSA curve OID: {oid_val:02x?}");
            };
            // ecPublicKey OID: 1.2.840.10045.2.1
            let ec_oid_tlv = [0x06u8, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
            let mut alg_body = ec_oid_tlv.to_vec();
            alg_body.extend_from_slice(&curve_oid_tlv);
            let alg_id = encode_der_tlv(0x30, &alg_body);

            let mut bit_str = Vec::with_capacity(1 + point.len());
            bit_str.push(0x00);
            bit_str.extend_from_slice(point);
            let mut spki_body = alg_id;
            spki_body.extend_from_slice(&encode_der_tlv(0x03, &bit_str));
            Ok(ParsedOpenPgpPubKey {
                spki_der: encode_der_tlv(0x30, &spki_body),
                pub_alg,
                rsa_modulus_len: None,
            })
        }
        other => bail!("Unsupported OpenPGP public key algorithm: {other}"),
    }
}

pub(crate) fn pad_rsa_sig_mpi(s_bytes: &[u8], modulus_len: usize) -> Result<Vec<u8>> {
    ensure!(
        s_bytes.len() <= modulus_len,
        "OpenPGP RSA signature MPI ({} bytes) exceeds modulus length ({modulus_len})",
        s_bytes.len()
    );
    let mut padded = vec![0u8; modulus_len];
    padded[modulus_len - s_bytes.len()..].copy_from_slice(s_bytes);
    Ok(padded)
}

fn verify_openpgp_v4_sig_mpis(
    parsed_pubkey: &ParsedOpenPgpPubKey,
    sig_pub_alg: u8,
    hash_alg: u8,
    hash_input: &[u8],
    sig_mpi_slice: &[u8],
) -> Result<&'static str> {
    let (verify_alg, verify_sig_bytes, alg_label) = match (sig_pub_alg, hash_alg) {
        (PGP_ALG_RSA, PGP_HASH_SHA256) => {
            let (s_bytes, mpi_rest) = decode_mpi(sig_mpi_slice)?;
            ensure!(
                mpi_rest.is_empty(),
                "Trailing bytes after OpenPGP RSA signature MPI"
            );
            let modulus_len = parsed_pubkey
                .rsa_modulus_len
                .context("Missing RSA modulus length in OpenPGP public key")?;
            let padded = pad_rsa_sig_mpi(s_bytes, modulus_len)?;
            (SigningKeyAlgorithm::RsaPkcs1v15Sha256, padded, "RSA-SHA256")
        }
        (PGP_ALG_ECDSA, PGP_HASH_SHA256) => {
            let (r, rest) = decode_mpi(sig_mpi_slice)?;
            let (s, mpi_rest) = decode_mpi(rest)?;
            ensure!(
                mpi_rest.is_empty(),
                "Trailing bytes after OpenPGP ECDSA signature MPIs"
            );
            let mut seq = encode_der_integer(r);
            seq.extend_from_slice(&encode_der_integer(s));
            (
                SigningKeyAlgorithm::EcdsaP256Sha256,
                encode_der_tlv(0x30, &seq),
                "ECDSA-P256-SHA256",
            )
        }
        (PGP_ALG_ECDSA, PGP_HASH_SHA384) => {
            let (r, rest) = decode_mpi(sig_mpi_slice)?;
            let (s, mpi_rest) = decode_mpi(rest)?;
            ensure!(
                mpi_rest.is_empty(),
                "Trailing bytes after OpenPGP ECDSA signature MPIs"
            );
            let mut seq = encode_der_integer(r);
            seq.extend_from_slice(&encode_der_integer(s));
            (
                SigningKeyAlgorithm::EcdsaP384Sha384,
                encode_der_tlv(0x30, &seq),
                "ECDSA-P384-SHA384",
            )
        }
        _ => bail!(
            "Unsupported OpenPGP signature algorithm combination (pub_alg={sig_pub_alg}, hash_alg={hash_alg})"
        ),
    };

    IdentityKeypair::verify_with_algorithm(
        &parsed_pubkey.spki_der,
        verify_alg,
        hash_input,
        &verify_sig_bytes,
    )
    .context("OpenPGP cryptographic signature verification failed")?;

    Ok(alg_label)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SelfIssuerMatch {
    Matched,
    Absent,
    Mismatch,
}

fn subpackets_match_self_issuer(
    hashed: &[(u8, bool, &[u8])],
    unhashed: &[(u8, bool, &[u8])],
    fp: &[u8; 20],
) -> SelfIssuerMatch {
    let mut saw_issuer = false;
    for &(sub_type, _, data) in hashed.iter().chain(unhashed.iter()) {
        match sub_type {
            16 => {
                saw_issuer = true;
                if data != &fp[12..20] {
                    return SelfIssuerMatch::Mismatch;
                }
            }
            33 => {
                saw_issuer = true;
                if !(data.len() == 21 && data[0] == 4 && &data[1..21] == fp.as_slice()) {
                    return SelfIssuerMatch::Mismatch;
                }
            }
            _ => {}
        }
    }
    if saw_issuer {
        SelfIssuerMatch::Matched
    } else {
        SelfIssuerMatch::Absent
    }
}

enum SigClass<'a> {
    KeyRevocation,
    DirectKey,
    UserIdCert { uid: &'a [u8] },
    DetachedDoc,
}

impl SigClass<'_> {
    fn label(&self) -> &'static str {
        match self {
            SigClass::KeyRevocation => "0x20 key revocation",
            SigClass::DirectKey => "0x1F direct-key signature",
            SigClass::UserIdCert { .. } => "self-certification",
            SigClass::DetachedDoc => "detached signature",
        }
    }

    fn is_detached(&self) -> bool {
        matches!(self, SigClass::DetachedDoc)
    }

    fn allows_critical_hashed(&self, sub_type: u8) -> bool {
        match self {
            SigClass::KeyRevocation => matches!(sub_type, 2 | 16 | 29 | 33),
            SigClass::DirectKey | SigClass::UserIdCert { .. } => {
                matches!(
                    sub_type,
                    2 | 3 | 9 | 11 | 16 | 21 | 22 | 23 | 25 | 27 | 30 | 33
                )
            }
            SigClass::DetachedDoc => matches!(sub_type, 2 | 3 | 9 | 16 | 27 | 33),
        }
    }
}

struct VerifiedV4SigPacket {
    alg_label: &'static str,
    created: u32,
    sig_expiration: Option<u32>,
    key_expiration: Option<u32>,
    key_flags: Option<u8>,
    sig_expired_at: Option<u64>,
}

#[allow(clippy::too_many_arguments)]
fn verify_v4_sig_packet<F>(
    class: SigClass<'_>,
    sig_body: &[u8],
    pubkey_body: &[u8],
    parsed_pubkey: &ParsedOpenPgpPubKey,
    fp: &[u8; 20],
    key_created: u32,
    now_unix: u64,
    load_doc_bytes: F,
) -> Result<Option<VerifiedV4SigPacket>>
where
    F: FnOnce() -> Result<Vec<u8>>,
{
    let label = class.label();
    ensure!(
        sig_body.len() >= 10,
        "Truncated OpenPGP v4 {label} packet body"
    );
    ensure!(sig_body[0] == 4, "Only OpenPGP v4 signatures are supported");
    let sig_pub_alg = sig_body[2];
    let hash_alg = sig_body[3];
    let hashed_len = u16::from_be_bytes([sig_body[4], sig_body[5]]) as usize;
    let hdr_end = 6 + hashed_len;
    ensure!(
        sig_body.len() >= hdr_end + 2,
        "Truncated hashed subpackets in {label}"
    );
    let v4_sig_hdr = &sig_body[..hdr_end];
    let unhashed_len = u16::from_be_bytes([sig_body[hdr_end], sig_body[hdr_end + 1]]) as usize;
    let left16_off = hdr_end + 2 + unhashed_len;
    ensure!(
        sig_body.len() >= left16_off + 2,
        "Truncated left16 in {label}"
    );

    let hashed_subs = parse_subpackets(&sig_body[6..hdr_end])?;
    let unhashed_subs = parse_subpackets(&sig_body[hdr_end + 2..left16_off])?;

    let issuer_match = if class.is_detached() {
        let mut saw_issuer = false;
        for (is_hashed, subs) in [(true, &hashed_subs), (false, &unhashed_subs)] {
            let scope = if is_hashed { "hashed" } else { "unhashed" };
            for &(sub_type, _, data) in subs {
                match sub_type {
                    16 => {
                        ensure!(
                            data.len() == 8 && data == &fp[12..20],
                            "OpenPGP {scope} Issuer subpacket (16) does not match .sig_key key ID"
                        );
                        saw_issuer = true;
                    }
                    33 => {
                        ensure!(
                            data.len() == 21 && data[0] == 4 && &data[1..21] == fp.as_slice(),
                            "OpenPGP {scope} Issuer Fingerprint subpacket (33) does not match .sig_key v4 fingerprint"
                        );
                        saw_issuer = true;
                    }
                    _ => {}
                }
            }
        }
        ensure!(
            saw_issuer,
            "OpenPGP detached signature in .sha256_sig is missing mandatory Issuer Key ID (16) or Issuer Fingerprint (33) subpacket"
        );
        SelfIssuerMatch::Matched
    } else {
        let m = subpackets_match_self_issuer(&hashed_subs, &unhashed_subs, fp);
        if m == SelfIssuerMatch::Mismatch {
            return Ok(None);
        }
        m
    };

    let skip_if_absent = !class.is_detached() && issuer_match == SelfIssuerMatch::Absent;

    if sig_pub_alg != parsed_pubkey.pub_alg {
        if skip_if_absent {
            return Ok(None);
        }
        bail!(
            "OpenPGP {label} algorithm ({sig_pub_alg}) does not match key algorithm ({})",
            parsed_pubkey.pub_alg
        );
    }

    let mut created: Option<u32> = None;
    let mut sig_exp: Option<u32> = None;
    let mut key_exp: Option<u32> = None;
    let mut key_flags: Option<u8> = None;
    let mut seen_key_flags = false;

    for &(sub_type, critical, data) in &hashed_subs {
        match sub_type {
            2 => {
                ensure!(
                    created.is_none(),
                    "Duplicate creation time subpacket (2) in {label}"
                );
                ensure!(
                    data.len() == 4,
                    "Invalid creation time subpacket (2) in {label}"
                );
                created = Some(u32::from_be_bytes([data[0], data[1], data[2], data[3]]));
            }
            3 if !matches!(class, SigClass::KeyRevocation) => {
                ensure!(
                    sig_exp.is_none(),
                    "Duplicate sig expiration subpacket (3) in {label}"
                );
                ensure!(
                    data.len() == 4,
                    "Invalid sig expiration subpacket (3) in {label}"
                );
                sig_exp = Some(u32::from_be_bytes([data[0], data[1], data[2], data[3]]));
            }
            9 if !matches!(class, SigClass::KeyRevocation) => {
                ensure!(
                    data.len() == 4,
                    "Invalid key expiration subpacket (9) in {label}"
                );
                let exp = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
                if exp != 0 {
                    key_exp = Some(key_exp.map_or(exp, |p| p.min(exp)));
                }
            }
            27 if !matches!(class, SigClass::KeyRevocation) => {
                ensure!(
                    !seen_key_flags,
                    "Duplicate key flags subpacket (27) in {label}"
                );
                seen_key_flags = true;
                key_flags = Some(data.first().copied().unwrap_or(0x00));
            }
            other if critical && !class.allows_critical_hashed(other) => {
                bail!("Unsupported critical OpenPGP {label} subpacket {other}");
            }
            _ => {}
        }
    }
    for &(sub_type, critical, _) in &unhashed_subs {
        if critical && !matches!(sub_type, 16 | 33) {
            bail!("Unsupported critical unhashed OpenPGP {label} subpacket {sub_type}");
        }
    }

    if class.is_detached() {
        if let Some(flags) = key_flags {
            ensure!(
                (flags & 0x02) != 0,
                "OpenPGP detached signature key flags (0x{flags:02x}) do not authorize Sign Data (0x02)"
            );
        }
    }

    let expected_left16 = [sig_body[left16_off], sig_body[left16_off + 1]];
    let sig_mpi_slice = &sig_body[left16_off + 2..];

    let mut hash_input = match class {
        SigClass::KeyRevocation | SigClass::DirectKey => {
            let mut hi = Vec::with_capacity(3 + pubkey_body.len() + v4_sig_hdr.len() + 6);
            hi.push(0x99);
            hi.extend_from_slice(&(pubkey_body.len() as u16).to_be_bytes());
            hi.extend_from_slice(pubkey_body);
            hi
        }
        SigClass::UserIdCert { uid } => {
            let mut hi =
                Vec::with_capacity(3 + pubkey_body.len() + 5 + uid.len() + v4_sig_hdr.len() + 6);
            hi.push(0x99);
            hi.extend_from_slice(&(pubkey_body.len() as u16).to_be_bytes());
            hi.extend_from_slice(pubkey_body);
            hi.push(0xB4);
            hi.extend_from_slice(&(uid.len() as u32).to_be_bytes());
            hi.extend_from_slice(uid);
            hi
        }
        SigClass::DetachedDoc => {
            // Validate mandatory subpacket 2 / key creation monotonicity before hashing the full file.
            let c = created.with_context(|| {
                format!("OpenPGP {label} missing mandatory creation time subpacket (2)")
            })?;
            ensure!(
                c >= key_created,
                "OpenPGP {label} creation time ({c}) precedes signing key creation time ({key_created})"
            );
            let doc_bytes = load_doc_bytes()?;
            let mut hi = Vec::with_capacity(doc_bytes.len() + v4_sig_hdr.len() + 6);
            hi.extend_from_slice(&doc_bytes);
            hi
        }
    };
    hash_input.extend_from_slice(v4_sig_hdr);
    hash_input.extend_from_slice(&[0x04, 0xFF]);
    hash_input.extend_from_slice(&(v4_sig_hdr.len() as u32).to_be_bytes());

    let actual_left16 = match compute_left16(hash_alg, &hash_input) {
        Ok(l16) => l16,
        Err(err) => {
            if skip_if_absent {
                return Ok(None);
            }
            return Err(err).with_context(|| format!("OpenPGP {label} hash computation failed"));
        }
    };
    if actual_left16 != expected_left16 {
        if skip_if_absent {
            return Ok(None);
        }
        bail!("OpenPGP {label} hash prefix (left16) mismatch — payload may be tampered");
    }

    let alg_label = match verify_openpgp_v4_sig_mpis(
        parsed_pubkey,
        sig_pub_alg,
        hash_alg,
        &hash_input,
        sig_mpi_slice,
    ) {
        Ok(lbl) => lbl,
        Err(err) => {
            if skip_if_absent {
                return Ok(None);
            }
            if class.is_detached() {
                return Err(err);
            }
            return Err(err).with_context(|| format!("OpenPGP {label} verification failed"));
        }
    };

    let created = created.with_context(|| {
        format!("OpenPGP {label} signature missing mandatory creation time subpacket (2)")
    })?;
    ensure!(
        created >= key_created,
        "OpenPGP {label} creation time ({created}) precedes key creation time ({key_created})"
    );
    let sig_expired_at = sig_exp
        .filter(|&e| e != 0)
        .map(|se| (created as u64) + (se as u64))
        .filter(|&expires_at| now_unix > expires_at);

    Ok(Some(VerifiedV4SigPacket {
        alg_label,
        created,
        sig_expiration: sig_exp,
        key_expiration: key_exp,
        key_flags,
        sig_expired_at,
    }))
}

/// Returns `true` if `appimage_path` carries non-empty `.sha256_sig` / `.sig_key` ELF sections.
/// Rejects malformed, duplicate, or overlapping signature sections even when unsigned.
pub fn appimage_has_embedded_signature(appimage_path: &Path) -> Result<bool> {
    let mut file = File::open(appimage_path)
        .with_context(|| format!("Failed opening AppImage `{}`", appimage_path.display()))?;
    let file_len = file.metadata()?.len();
    let layout =
        crorust_path_policy::elf_squashfs::scan_elf64_appimage_layout(&mut file, file_len, false)
            .map_err(anyhow::Error::msg)?;
    if layout.sha256_sig.is_none() && layout.sig_key.is_none() {
        return Ok(false);
    }

    // At least one signature section exists: re-validate strictly so malformed/half-signed ELFs error.
    let sections =
        crorust_path_policy::elf_squashfs::scan_elf64_appimage_layout(&mut file, file_len, true)
            .map_err(anyhow::Error::msg)?;
    let sig_span = sections.sha256_sig.context("missing `.sha256_sig`")?;
    let key_span = sections.sig_key.context("missing `.sig_key`")?;

    let mut sig_raw = vec![0u8; sig_span.size as usize];
    file.seek(SeekFrom::Start(sig_span.offset))?;
    file.read_exact(&mut sig_raw)?;
    if sig_raw.iter().any(|&b| b != 0) {
        return Ok(true);
    }

    let mut key_raw = vec![0u8; key_span.size as usize];
    file.seek(SeekFrom::Start(key_span.offset))?;
    file.read_exact(&mut key_raw)?;
    Ok(key_raw.iter().any(|&b| b != 0))
}

pub fn verify_transferable_public_key_packets_raw(
    key_packets: &[u8],
) -> Result<VerifiedOpenPgpKey> {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    verify_transferable_public_key_packets_raw_at(key_packets, now_unix)
}

pub fn verify_transferable_public_key_packets_raw_at(
    key_packets: &[u8],
    now_unix: u64,
) -> Result<VerifiedOpenPgpKey> {
    let (key_tag, pubkey_body, mut key_rest) = decode_packet(key_packets)?;
    ensure!(
        key_tag == 6,
        "Expected OpenPGP Tag 6 Public-Key packet, got Tag {key_tag}"
    );
    ensure!(
        pubkey_body.len() <= u16::MAX as usize,
        "OpenPGP Public-Key packet exceeds v4 16-bit length"
    );
    let parsed_pubkey = spki_der_from_openpgp_pubkey(pubkey_body)?;
    let fp = compute_v4_fingerprint(pubkey_body);
    let key_created = u32::from_be_bytes([
        pubkey_body[1],
        pubkey_body[2],
        pubkey_body[3],
        pubkey_body[4],
    ]);

    struct VerifiedSelfCert<'a> {
        uid_bytes: &'a [u8],
        created: u32,
        key_expiration: Option<u32>,
        key_flags: Option<u8>,
        sig_expired_at: Option<u64>,
    }

    struct VerifiedDirectKeySig {
        created: u32,
        key_expiration: Option<u32>,
        key_flags: Option<u8>,
        sig_expired_at: Option<u64>,
    }

    // Enforce packet count limit before executing any cryptographic verification.
    let mut packets: Vec<(u8, &[u8])> = Vec::new();
    while !key_rest.is_empty() {
        ensure!(
            packets.len() < MAX_PGP_PACKETS,
            "OpenPGP key block exceeds maximum packet limit ({MAX_PGP_PACKETS})"
        );
        let (pkt_tag, pkt_body, next) = decode_packet(key_rest)?;
        packets.push((pkt_tag, pkt_body));
        key_rest = next;
    }

    let mut current_uid: Option<&[u8]> = None;
    let mut self_certs: Vec<VerifiedSelfCert<'_>> = Vec::new();
    let mut direct_key_sigs: Vec<VerifiedDirectKeySig> = Vec::new();
    let mut uid_revocations: Vec<(&[u8], u32)> = Vec::new();
    let mut key_revoked = false;
    let mut policy_diagnostics = Vec::new();

    for (pkt_tag, pkt_body) in packets {
        match pkt_tag {
            6 => bail!("Multiple Tag 6 primary key packets in .sig_key"),
            13 => current_uid = Some(pkt_body),
            14 | 17 => current_uid = None,
            2 => {
                ensure!(
                    pkt_body.len() >= 10,
                    "Truncated OpenPGP v4 Signature packet in public key block"
                );
                if pkt_body[0] != 4 {
                    continue;
                }
                match pkt_body[1] {
                    0x20 => {
                        if verify_v4_sig_packet(
                            SigClass::KeyRevocation,
                            pkt_body,
                            pubkey_body,
                            &parsed_pubkey,
                            &fp,
                            key_created,
                            now_unix,
                            || Ok(Vec::new()),
                        )?
                        .is_some()
                        {
                            key_revoked = true;
                            policy_diagnostics.push(format!(
                                "OpenPGP public key `{}` has been revoked (0x20 key revocation)",
                                hex::encode(fp)
                            ));
                        }
                    }
                    0x1F => {
                        if let Some(v) = verify_v4_sig_packet(
                            SigClass::DirectKey,
                            pkt_body,
                            pubkey_body,
                            &parsed_pubkey,
                            &fp,
                            key_created,
                            now_unix,
                            || Ok(Vec::new()),
                        )? {
                            direct_key_sigs.push(VerifiedDirectKeySig {
                                created: v.created,
                                key_expiration: v.key_expiration,
                                key_flags: v.key_flags,
                                sig_expired_at: v.sig_expired_at,
                            });
                        }
                    }
                    sig_type @ (0x10..=0x13 | 0x30) => {
                        let Some(uid_bytes) = current_uid else {
                            continue;
                        };
                        if let Some(v) = verify_v4_sig_packet(
                            SigClass::UserIdCert { uid: uid_bytes },
                            pkt_body,
                            pubkey_body,
                            &parsed_pubkey,
                            &fp,
                            key_created,
                            now_unix,
                            || Ok(Vec::new()),
                        )? {
                            if sig_type == 0x30 {
                                uid_revocations.push((uid_bytes, v.created));
                            } else {
                                self_certs.push(VerifiedSelfCert {
                                    uid_bytes,
                                    created: v.created,
                                    key_expiration: v.key_expiration,
                                    key_flags: v.key_flags,
                                    sig_expired_at: v.sig_expired_at,
                                });
                            }
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    let active_cert = self_certs
        .into_iter()
        .filter(|cert| {
            !uid_revocations
                .iter()
                .any(|&(rev_uid, rev_time)| rev_uid == cert.uid_bytes && rev_time >= cert.created)
        })
        .max_by_key(|cert| cert.created)
        .context(
            "OpenPGP public key block is missing a valid non-revoked Tag 2 (0x10..=0x13) User ID self-certification",
        )?;

    let latest_direct = direct_key_sigs.into_iter().max_by_key(|d| d.created);
    let effective_flags = active_cert
        .key_flags
        .or_else(|| latest_direct.as_ref().and_then(|d| d.key_flags));
    if let Some(flags) = effective_flags {
        ensure!(
            (flags & 0x02) != 0,
            "OpenPGP public key flags (0x{flags:02x}) do not authorize Sign Data (0x02)"
        );
    }
    if let Some(d_flags) = latest_direct.as_ref().and_then(|d| d.key_flags) {
        ensure!(
            (d_flags & 0x02) != 0,
            "OpenPGP 0x1F direct-key flags (0x{d_flags:02x}) do not authorize Sign Data (0x02)"
        );
    }

    let mut self_cert_expired = if let Some(expires_at) = active_cert.sig_expired_at {
        policy_diagnostics.push(format!(
            "OpenPGP self-certification signature expired at unix timestamp {expires_at}"
        ));
        true
    } else {
        false
    };
    if let Some(expires_at) = latest_direct.as_ref().and_then(|d| d.sig_expired_at) {
        policy_diagnostics.push(format!(
            "OpenPGP 0x1F direct-key signature expired at unix timestamp {expires_at}"
        ));
        self_cert_expired = true;
    }

    let effective_key_expiration = match (
        active_cert.key_expiration,
        latest_direct.as_ref().and_then(|d| d.key_expiration),
    ) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) | (None, Some(a)) => Some(a),
        (None, None) => None,
    };

    let mut key_expired = false;
    if let Some(key_exp) = effective_key_expiration.filter(|&e| e != 0) {
        let expires_at = (key_created as u64) + (key_exp as u64);
        if now_unix > expires_at {
            key_expired = true;
            policy_diagnostics.push(format!(
                "OpenPGP public key `{}` expired at unix timestamp {expires_at}",
                hex::encode(fp)
            ));
        }
    }

    Ok(VerifiedOpenPgpKey {
        fingerprint: fp,
        pub_alg: parsed_pubkey.pub_alg,
        key_created,
        pubkey_body: pubkey_body.to_vec(),
        spki_der: parsed_pubkey.spki_der,
        rsa_modulus_len: parsed_pubkey.rsa_modulus_len,
        uid: String::from_utf8_lossy(active_cert.uid_bytes).into_owned(),
        key_expiration: effective_key_expiration,
        key_revoked,
        self_cert_expired,
        key_expired,
        policy_diagnostics,
    })
}

pub(crate) fn verify_transferable_public_key_packets(
    key_packets: &[u8],
) -> Result<VerifiedOpenPgpKey> {
    let verified = verify_transferable_public_key_packets_raw(key_packets)?;
    ensure!(
        !verified.key_revoked && !verified.self_cert_expired && !verified.key_expired,
        "{}",
        verified.policy_diagnostics.join("; ")
    );
    Ok(verified)
}

pub fn parse_and_verify_openpgp_transferable_key_armor(armor: &str) -> Result<VerifiedOpenPgpKey> {
    let key_packets = ascii_dearmor(armor, "PGP PUBLIC KEY BLOCK")?;
    verify_transferable_public_key_packets(&key_packets)
}

pub fn verify_appimage_integrity(appimage_path: &Path) -> Result<VerifiedAppImageSignature> {
    let file = File::open(appimage_path)
        .with_context(|| format!("Failed opening AppImage `{}`", appimage_path.display()))?;
    let file_len = file.metadata()?.len();
    verify_appimage_integrity_reader(file, file_len)
}

pub fn verify_appimage_integrity_reader<R: Read + Seek>(
    reader: R,
    file_len: u64,
) -> Result<VerifiedAppImageSignature> {
    let verified = verify_appimage_integrity_reader_raw(reader, file_len)?;
    ensure!(
        !verified.key_revoked && !verified.key_expired && !verified.sig_expired,
        "{}",
        verified.policy_diagnostics.join("; ")
    );
    Ok(verified)
}

pub fn verify_appimage_integrity_reader_raw<R: Read + Seek>(
    reader: R,
    file_len: u64,
) -> Result<VerifiedAppImageSignature> {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    verify_appimage_integrity_reader_raw_at(reader, file_len, now_unix)
}

pub fn verify_appimage_integrity_reader_raw_at<R: Read + Seek>(
    mut reader: R,
    file_len: u64,
    now_unix: u64,
) -> Result<VerifiedAppImageSignature> {
    let layout = crate::appimage::scan_elf64_appimage_layout(&mut reader, file_len, true)?;
    crate::appimage::verify_appimage_structure_with_layout(
        &mut reader,
        file_len,
        &layout,
        "<reader>",
    )?;
    let sections = AppImageSigSections {
        sha256_sig: layout
            .sha256_sig
            .context("AppImage runtime stub is missing `.sha256_sig` section")?,
        sig_key: layout
            .sig_key
            .context("AppImage runtime stub is missing `.sig_key` section")?,
        digest_md5: layout.digest_md5,
    };

    if let Some(md5_span) = sections.digest_md5 {
        reader.seek(SeekFrom::Start(md5_span.offset))?;
        let mut remaining = md5_span.size;
        let mut buf = [0u8; 4096];
        while remaining > 0 {
            let chunk_len = (remaining as usize).min(buf.len());
            reader.read_exact(&mut buf[..chunk_len])?;
            ensure!(
                buf[..chunk_len].iter().all(|&b| b == 0),
                "AppImage contains non-zero unauthenticated `.digest_md5` section content"
            );
            remaining -= chunk_len as u64;
        }
    }

    let mut sig_raw = vec![0u8; sections.sha256_sig.size as usize];
    reader.seek(SeekFrom::Start(sections.sha256_sig.offset))?;
    reader.read_exact(&mut sig_raw)?;
    while sig_raw.last() == Some(&0) {
        sig_raw.pop();
    }
    ensure!(
        !sig_raw.is_empty(),
        "AppImage is unsigned (.sha256_sig section is empty)"
    );

    let mut key_raw = vec![0u8; sections.sig_key.size as usize];
    reader.seek(SeekFrom::Start(sections.sig_key.offset))?;
    reader.read_exact(&mut key_raw)?;
    while key_raw.last() == Some(&0) {
        key_raw.pop();
    }
    ensure!(
        !key_raw.is_empty(),
        "AppImage is missing embedded public key (.sig_key section is empty)"
    );

    let sig_str = std::str::from_utf8(&sig_raw).context("Invalid UTF-8 in .sha256_sig")?;
    let key_str = std::str::from_utf8(&key_raw).context("Invalid UTF-8 in .sig_key")?;

    let sig_packets = ascii_dearmor(sig_str, "PGP SIGNATURE")?;
    let key_packets = ascii_dearmor(key_str, "PGP PUBLIC KEY BLOCK")?;

    let verified_key = verify_transferable_public_key_packets_raw_at(&key_packets, now_unix)?;
    let fp = verified_key.fingerprint;
    let key_created = verified_key.key_created;
    let mut key_expiration = verified_key.key_expiration;
    let key_revoked = verified_key.key_revoked;
    let mut key_expired = verified_key.key_expired;
    let mut sig_expired = verified_key.self_cert_expired;
    let mut policy_diagnostics = verified_key.policy_diagnostics.clone();
    let parsed_pubkey = ParsedOpenPgpPubKey {
        spki_der: verified_key.spki_der.clone(),
        pub_alg: verified_key.pub_alg,
        rsa_modulus_len: verified_key.rsa_modulus_len,
    };

    // Extract Tag 2 Detached Signature packet (reject trailing bytes)
    let (sig_tag, sig_body, sig_rest) = decode_packet(&sig_packets)?;
    ensure!(
        sig_rest.is_empty(),
        "Trailing bytes after OpenPGP Tag 2 Signature packet in .sha256_sig"
    );
    ensure!(
        sig_tag == 2,
        "Expected OpenPGP Tag 2 Signature packet in .sha256_sig, got Tag {sig_tag}"
    );
    ensure!(
        sig_body.len() >= 10,
        "Truncated OpenPGP v4 Signature packet"
    );
    ensure!(sig_body[0] == 4, "Only OpenPGP v4 signatures are supported");
    ensure!(
        sig_body.get(1) == Some(&0x00),
        "Expected OpenPGP binary document signature type (0x00), got 0x{:02x}",
        sig_body[1]
    );

    let zero_ranges = zero_ranges_for_sections(&sections);
    let verified_sig = verify_v4_sig_packet(
        SigClass::DetachedDoc,
        sig_body,
        &verified_key.pubkey_body,
        &parsed_pubkey,
        &fp,
        key_created,
        now_unix,
        || {
            reader.seek(SeekFrom::Start(0))?;
            let (sha256_hex, _) = crorust_common::fs::hash_reader_streaming_zeroing_ranges(
                &mut reader,
                &zero_ranges,
            )?;
            Ok(sha256_hex.into_bytes())
        },
    )?
    .context("Detached signature unexpectedly skipped")?;

    if let Some(exp) = verified_sig.key_expiration.filter(|&e| e != 0) {
        key_expiration = Some(key_expiration.map_or(exp, |prev| prev.min(exp)));
    }
    if let Some(sig_exp) = verified_sig.sig_expiration.filter(|&e| e != 0) {
        let expires_at = (verified_sig.created as u64) + (sig_exp as u64);
        if now_unix > expires_at {
            sig_expired = true;
            policy_diagnostics.push(format!(
                "AppImage OpenPGP signature expired at unix timestamp {expires_at}"
            ));
        }
    }
    if let Some(key_exp) = key_expiration.filter(|&e| e != 0) {
        let expires_at = (key_created as u64) + (key_exp as u64);
        if now_unix > expires_at && !key_expired {
            key_expired = true;
            policy_diagnostics.push(format!(
                "AppImage OpenPGP signing key expired at unix timestamp {expires_at}"
            ));
        }
    }

    Ok(VerifiedAppImageSignature {
        fingerprint: fp,
        fingerprint_hex: hex::encode(fp),
        spki_sha256_hex: hex::encode(sha256_bytes(&parsed_pubkey.spki_der)),
        key_algorithm: verified_sig.alg_label.to_string(),
        pubkey_body: verified_key.pubkey_body,
        spki_der: parsed_pubkey.spki_der,
        uid: Some(verified_key.uid),
        key_revoked,
        key_expired,
        sig_expired,
        policy_diagnostics,
    })
}

/// Verifies an AppImage's structural and OpenPGP v4 integrity, returning `()`.
pub fn verify_appimage_signature(appimage_path: &Path) -> Result<()> {
    verify_appimage_integrity(appimage_path).map(|_| ())
}

fn evaluate_pinned_openpgp_policy(
    verified: &VerifiedAppImageSignature,
    is_debug_key: bool,
    armored_pubkeys: &[String],
    allowed_fingerprints: &[String],
    now_unix: u64,
    diagnostics: &mut Vec<String>,
) -> Result<TrustStatus> {
    let mut pinned_rejection: Option<String> = None;
    let key_matched = if armored_pubkeys.is_empty() {
        true
    } else {
        let mut found = false;
        for armored in armored_pubkeys {
            let packets = ascii_dearmor(armored, "PGP PUBLIC KEY BLOCK")?;
            let (tag, body, _) = decode_packet(&packets)?;
            ensure!(
                tag == 6,
                "Pinned OpenPGP key block does not start with Tag 6 Public-Key packet"
            );
            if body == verified.pubkey_body.as_slice() {
                match verify_transferable_public_key_packets_raw_at(&packets, now_unix) {
                    Ok(pinned_verified) => {
                        if pinned_verified.key_revoked
                            || pinned_verified.self_cert_expired
                            || pinned_verified.key_expired
                        {
                            pinned_rejection = Some(format!(
                                "Pinned OpenPGP key `{}` failed lifecycle check: {}",
                                verified.fingerprint_hex,
                                pinned_verified.policy_diagnostics.join("; ")
                            ));
                            break;
                        }
                        found = true;
                        break;
                    }
                    Err(err) => {
                        pinned_rejection = Some(format!(
                            "Pinned OpenPGP key `{}` failed verification/revocation check: {err:#}",
                            verified.fingerprint_hex
                        ));
                        break;
                    }
                }
            }
        }
        found
    };
    let fp_matched = if allowed_fingerprints.is_empty() {
        true
    } else {
        allowed_fingerprints.iter().any(|pin| {
            let norm = normalize_hex_fingerprint(pin);
            norm.eq_ignore_ascii_case(&verified.fingerprint_hex)
                || norm.eq_ignore_ascii_case(&verified.spki_sha256_hex)
        })
    };
    if pinned_rejection.is_none()
        && (!armored_pubkeys.is_empty() || !allowed_fingerprints.is_empty())
        && key_matched
        && fp_matched
    {
        Ok(TrustStatus::Trusted)
    } else if let Some(rejection) = pinned_rejection {
        diagnostics.push(rejection);
        Ok(TrustStatus::Untrusted)
    } else if is_debug_key {
        diagnostics.push(
            "Signed with CroRust built-in debug identity (not in PinnedOpenPgpKeys policy)"
                .to_string(),
        );
        Ok(TrustStatus::DebugKey)
    } else {
        diagnostics.push(format!(
            "Signer OpenPGP key `{}` did not satisfy PinnedOpenPgpKeys policy",
            verified.fingerprint_hex
        ));
        Ok(TrustStatus::Untrusted)
    }
}

/// Verifies an AppImage stream's structural + OpenPGP v4 integrity and evaluates signer
/// authenticity against `policy` (`PinnedOpenPgpKeys` or `PinnedFingerprints`).
pub fn verify_appimage_authenticity_reader<R: Read + Seek>(
    reader: R,
    file_len: u64,
    policy: &TrustPolicy,
) -> Result<VerificationReport> {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    verify_appimage_authenticity_reader_at(reader, file_len, policy, now_unix)
}

pub fn verify_appimage_authenticity_reader_at<R: Read + Seek>(
    reader: R,
    file_len: u64,
    policy: &TrustPolicy,
    now_unix: u64,
) -> Result<VerificationReport> {
    let verified = verify_appimage_integrity_reader_raw_at(reader, file_len, now_unix)?;

    let mut diagnostics = vec![format!(
        "OpenPGP v4 fingerprint: {}",
        verified.fingerprint_hex
    )];
    diagnostics.extend(verified.policy_diagnostics.iter().cloned());
    let subject_dn = verified
        .uid
        .clone()
        .unwrap_or_else(|| format!("OpenPGP v4 key {}", verified.fingerprint_hex));
    let signer = Some(VerifiedSigner::new(
        subject_dn,
        verified.spki_sha256_hex.clone(),
        verified.key_algorithm.clone(),
    ));

    let is_debug_key = verified.spki_der == IdentityKeypair::debug_identity().spki_der();
    let lifecycle_invalid = verified.key_revoked || verified.key_expired || verified.sig_expired;

    let trust_status = if lifecycle_invalid {
        TrustStatus::Untrusted
    } else {
        match policy {
            TrustPolicy::IntegrityOnly => {
                if is_debug_key {
                    diagnostics.push("Signed with CroRust built-in debug identity".to_string());
                    TrustStatus::DebugKey
                } else {
                    TrustStatus::IntegrityOnly
                }
            }
            TrustPolicy::PinnedFingerprints(allowed) => {
                let matched = allowed.iter().any(|pin| {
                    let norm = normalize_hex_fingerprint(pin);
                    norm.eq_ignore_ascii_case(&verified.fingerprint_hex)
                        || norm.eq_ignore_ascii_case(&verified.spki_sha256_hex)
                });
                if matched {
                    TrustStatus::Trusted
                } else if is_debug_key {
                    diagnostics.push(
                        "Signed with CroRust built-in debug identity (not in pinned fingerprints)"
                            .to_string(),
                    );
                    TrustStatus::DebugKey
                } else {
                    diagnostics.push(format!(
                        "Signer fingerprint `{}` (SPKI SHA-256 `{}`) is not in pinned fingerprints",
                        verified.fingerprint_hex, verified.spki_sha256_hex
                    ));
                    TrustStatus::Untrusted
                }
            }
            TrustPolicy::PinnedOpenPgpKeys {
                armored_pubkeys,
                allowed_fingerprints,
            } => evaluate_pinned_openpgp_policy(
                &verified,
                is_debug_key,
                armored_pubkeys,
                allowed_fingerprints,
                now_unix,
                &mut diagnostics,
            )?,
            TrustPolicy::X509TrustStore { .. } => {
                diagnostics.push(
                    "AppImage OpenPGP v4 signatures require PinnedOpenPgpKeys or PinnedFingerprints, not X509TrustStore"
                        .to_string(),
                );
                TrustStatus::Untrusted
            }
            _ => {
                diagnostics.push(
                    "Unsupported trust policy variant for AppImage OpenPGP v4 verification"
                        .to_string(),
                );
                TrustStatus::Untrusted
            }
        }
    };

    Ok(
        VerificationReport::new(PathBuf::new(), true, trust_status, signer, None)
            .with_diagnostics(diagnostics),
    )
}

/// Verifies an AppImage's structural + OpenPGP v4 integrity and evaluates signer authenticity
/// against `policy` (`PinnedOpenPgpKeys` or `PinnedFingerprints`).
pub fn verify_appimage_authenticity(
    appimage_path: &Path,
    policy: &TrustPolicy,
) -> Result<VerificationReport> {
    let file = File::open(appimage_path)
        .with_context(|| format!("Failed opening AppImage `{}`", appimage_path.display()))?;
    let file_len = file.metadata()?.len();
    let mut report = verify_appimage_authenticity_reader(file, file_len, policy)?;
    report.artifact_path = appimage_path.to_path_buf();
    Ok(report)
}
