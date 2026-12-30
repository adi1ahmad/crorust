//! Pure-Rust RFC 4880 / RFC 6637 OpenPGP v4 signer & verifier for AppImage Type-2
//! embedded ELF `.sha256_sig` and `.sig_key` sections.
//!
//! Emits 100% upstream-compatible OpenPGP v4 packets (passing `gpg --import && gpg --verify`
//! and AppImageKit `validate`) across RSA-2048, ECDSA P-256, and ECDSA P-384 keys using
//! `crorust_common::IdentityKeypair` with zero external `gpg` subprocesses.

mod armor;
mod packets;
mod sign;
mod verify;

use crate::appimage::ElfSectionSpan;

pub(crate) const PGP_ALG_RSA: u8 = 1;
pub(crate) const PGP_ALG_ECDSA: u8 = 19;
pub(crate) const PGP_HASH_SHA256: u8 = 8;
pub(crate) const PGP_HASH_SHA384: u8 = 9;

pub(crate) const MAX_ARMOR_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_ARMOR_HEADER_BYTES: usize = 1024;
pub(crate) const MAX_PGP_PACKETS: usize = 256;
pub(crate) const MAX_PGP_SUBPACKETS: usize = 128;

// RFC 6637 §9: raw OID value bytes (without ASN.1 0x06 tag or length prefix)
pub(crate) const P256_OID_VALUE: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
pub(crate) const P384_OID_VALUE: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x22];

#[derive(Clone, Copy, Debug)]
pub(crate) struct AppImageSigSections {
    pub sha256_sig: ElfSectionSpan,
    pub sig_key: ElfSectionSpan,
    pub digest_md5: Option<ElfSectionSpan>,
}

pub(crate) struct ParsedOpenPgpPubKey {
    pub spki_der: Vec<u8>,
    pub pub_alg: u8,
    pub rsa_modulus_len: Option<usize>,
}

/// Metadata extracted from a cryptographically verified AppImage OpenPGP v4 signature.
#[derive(Debug, Clone)]
pub struct VerifiedAppImageSignature {
    pub fingerprint: [u8; 20],
    pub fingerprint_hex: String,
    pub spki_sha256_hex: String,
    pub key_algorithm: String,
    pub pubkey_body: Vec<u8>,
    pub spki_der: Vec<u8>,
    pub uid: Option<String>,
    pub key_revoked: bool,
    pub key_expired: bool,
    pub sig_expired: bool,
    pub policy_diagnostics: Vec<String>,
}

/// Cryptographically verifies an AppImage Type-2 embedded OpenPGP v4 signature, returning the
/// verified signer's OpenPGP v4 fingerprint and key metadata.
///
/// This establishes **structural integrity and embedded-signer self-consistency**: the RFC 4880
/// detached signature in `.sha256_sig` is checked against the public key embedded in `.sig_key`,
/// including issuer fingerprint/key-ID subpackets and key/signature expiration subpackets, and the
/// `left16` hash prefix is recomputed over the AppImage bytes (with the signature sections zeroed).
/// Use [`verify_appimage_authenticity`] to enforce a [`crorust_common::TrustPolicy`].
#[derive(Debug, Clone)]
pub struct VerifiedOpenPgpKey {
    pub fingerprint: [u8; 20],
    pub pub_alg: u8,
    pub key_created: u32,
    pub pubkey_body: Vec<u8>,
    pub spki_der: Vec<u8>,
    pub rsa_modulus_len: Option<usize>,
    pub uid: String,
    pub key_expiration: Option<u32>,
    pub key_revoked: bool,
    pub self_cert_expired: bool,
    pub key_expired: bool,
    pub policy_diagnostics: Vec<String>,
}

#[cfg(test)]
use armor::{ascii_armor, ascii_dearmor, openpgp_crc24};
pub use packets::parse_v4_signature_packet_body;
pub(crate) use sign::sign_appimage_in_place_on_staged_file;
pub use sign::{
    build_openpgp_appimage_signatures, build_openpgp_appimage_signatures_with_timestamp,
    sign_appimage_in_place, sign_appimage_with_timestamp,
};
pub use verify::{
    appimage_has_embedded_signature, parse_and_verify_openpgp_transferable_key_armor,
    verify_appimage_authenticity, verify_appimage_authenticity_reader,
    verify_appimage_authenticity_reader_at, verify_appimage_integrity,
    verify_appimage_integrity_reader, verify_appimage_integrity_reader_raw,
    verify_appimage_integrity_reader_raw_at, verify_appimage_signature,
    verify_transferable_public_key_packets_raw, verify_transferable_public_key_packets_raw_at,
};

#[cfg(test)]
use anyhow::Result;
#[cfg(test)]
use crorust_common::crypto::identity_keypair::{IdentityKeypair, SigningKeyAlgorithm};
#[cfg(test)]
use crorust_common::{TrustPolicy, TrustStatus};
#[cfg(test)]
use packets::{
    compute_left16, compute_v4_fingerprint, decode_mpi, decode_packet, encode_mpi, encode_packet,
    encode_subpacket,
};
#[cfg(test)]
use sign::{
    build_pubkey_body, locate_appimage_sig_sections, sign_openpgp_payload, zero_ranges_for_sections,
};
#[cfg(test)]
use std::fs::{File, OpenOptions};
#[cfg(test)]
use std::io::{Read, Seek, SeekFrom, Write};
#[cfg(test)]
use std::path::Path;
#[cfg(test)]
use std::time::{SystemTime, UNIX_EPOCH};
#[cfg(test)]
use verify::pad_rsa_sig_mpi;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_openpgp_crc24_rfc4880_vector() {
        // Empty input returns CRC24_INIT = 0xB704CE
        assert_eq!(openpgp_crc24(&[]), 0x00B7_04CE);
        // Round-trip ASCII armor preserves payload and CRC-24
        let raw = b"hello-openpgp-v4";
        let armored = ascii_armor("PGP SIGNATURE", raw);
        let decoded = ascii_dearmor(&armored, "PGP SIGNATURE").expect("dearmor");
        assert_eq!(decoded, raw);
    }

    #[test]
    fn test_encode_mpi_zero_is_two_bytes() {
        assert_eq!(encode_mpi(&[]).unwrap(), vec![0, 0]);
        assert_eq!(encode_mpi(&[0]).unwrap(), vec![0, 0]);
        assert_eq!(encode_mpi(&[0, 0, 0]).unwrap(), vec![0, 0]);
        let (decoded, rest) = decode_mpi(&[0, 0]).expect("decode zero MPI");
        assert!(decoded.is_empty());
        assert!(rest.is_empty());
    }

    #[test]
    fn test_openpgp_rsa_mpi_leading_zero_pads_to_modulus_len() {
        // Simulate an RSA-2048 signature whose top 2 bytes are 0x00, 0x00:
        // OpenPGP MPI strips leading zero bytes to 254 bytes, and verifier must
        // left-pad back to the 256-byte modulus length before RSA PKCS#1 verification.
        let mut raw_sig = vec![0xABu8; 256];
        raw_sig[0] = 0x00;
        raw_sig[1] = 0x00;
        raw_sig[2] = 0x0F;

        let mpi = encode_mpi(&raw_sig).unwrap();
        let (decoded, rest) = decode_mpi(&mpi).expect("decode shortened RSA MPI");
        assert!(rest.is_empty());
        assert_eq!(decoded.len(), 254);

        let padded = pad_rsa_sig_mpi(decoded, 256).expect("pad RSA MPI to modulus len");
        assert_eq!(padded.len(), 256);
        assert_eq!(padded, raw_sig);

        // Oversized MPI exceeding modulus length must be rejected.
        let oversized = vec![0xFFu8; 257];
        assert!(pad_rsa_sig_mpi(&oversized, 256).is_err());
    }

    #[test]
    fn test_compute_left16_rejects_unknown_hash_alg() {
        assert!(compute_left16(PGP_HASH_SHA256, b"payload").is_ok());
        assert!(compute_left16(PGP_HASH_SHA384, b"payload").is_ok());
        for bad_alg in [0u8, 1, 2, 10, 11, 255] {
            assert!(
                compute_left16(bad_alg, b"payload").is_err(),
                "expected compute_left16 to reject unsupported hash_alg {bad_alg}"
            );
        }
    }

    fn build_synthetic_appimage(path: &Path, signer: Option<&IdentityKeypair>) -> Result<()> {
        build_synthetic_appimage_with_timestamp(path, signer, None)
    }

    fn build_synthetic_appimage_with_timestamp(
        path: &Path,
        signer: Option<&IdentityKeypair>,
        creation_time: Option<u32>,
    ) -> Result<()> {
        let mut bytes = crate::appimage::RUNTIME_X86_64.to_vec();
        let mut superblock = [0u8; 96];
        superblock[0..4].copy_from_slice(b"hsqs");
        superblock[12..16].copy_from_slice(&131_072u32.to_le_bytes());
        superblock[28..30].copy_from_slice(&4u16.to_le_bytes());
        superblock[30..32].copy_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&superblock);
        std::fs::write(path, &bytes)?;
        if let Some(kp) = signer {
            sign_appimage_with_timestamp(path, kp, creation_time)?;
        }
        Ok(())
    }

    /// Builds a minimal ELF64 + `hsqs` file with custom section headers for testing
    /// `locate_appimage_sig_sections` duplicate and overlap rejection.
    fn write_minimal_elf_with_sections(path: &Path, sections: &[(&str, u64, u64)]) -> Result<()> {
        let mut strtab = vec![0u8];
        let mut name_offsets = Vec::with_capacity(sections.len());
        for (name, _, _) in sections {
            name_offsets.push(strtab.len() as u32);
            strtab.extend_from_slice(name.as_bytes());
            strtab.push(0);
        }
        let shstrtab_name_off = strtab.len() as u32;
        strtab.extend_from_slice(b".shstrtab\0");

        let mut buf = vec![0u8; 64];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELF64
        buf[5] = 1; // Little-endian
        buf[6] = 1; // EV_CURRENT

        // Place section payloads starting at offset 256 (well past ELF header)
        let mut max_end = 256u64;
        for &(_, off, size) in sections {
            max_end = max_end.max(off + size);
        }
        if buf.len() < max_end as usize {
            buf.resize(max_end as usize, 0);
        }

        let strtab_off = buf.len() as u64;
        buf.extend_from_slice(&strtab);

        let shoff = buf.len() as u64;
        let shnum = (1 + sections.len() + 1) as u16; // NULL + sections + .shstrtab
        let shstrndx = shnum - 1;

        // Write e_shoff, e_shentsize, e_shnum, e_shstrndx
        buf[40..48].copy_from_slice(&shoff.to_le_bytes());
        buf[58..60].copy_from_slice(&64u16.to_le_bytes());
        buf[60..62].copy_from_slice(&shnum.to_le_bytes());
        buf[62..64].copy_from_slice(&shstrndx.to_le_bytes());

        // Helper to push a 64-byte Elf64_Shdr
        let push_shdr = |out: &mut Vec<u8>, name: u32, ty: u32, off: u64, size: u64| {
            let mut sh = [0u8; 64];
            sh[0..4].copy_from_slice(&name.to_le_bytes());
            sh[4..8].copy_from_slice(&ty.to_le_bytes());
            sh[24..32].copy_from_slice(&off.to_le_bytes());
            sh[32..40].copy_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&sh);
        };

        // [0] NULL
        push_shdr(&mut buf, 0, 0, 0, 0);
        // [1..] custom sections (SHT_PROGBITS = 1, sh_flags = 0)
        for (i, &(_, off, size)) in sections.iter().enumerate() {
            push_shdr(&mut buf, name_offsets[i], 1, off, size);
        }
        // [shstrndx] .shstrtab (SHT_STRTAB = 3)
        push_shdr(
            &mut buf,
            shstrtab_name_off,
            3,
            strtab_off,
            strtab.len() as u64,
        );

        // Append SquashFS superblock
        let mut superblock = [0u8; 96];
        superblock[0..4].copy_from_slice(b"hsqs");
        superblock[12..16].copy_from_slice(&131_072u32.to_le_bytes());
        superblock[28..30].copy_from_slice(&4u16.to_le_bytes());
        superblock[30..32].copy_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&superblock);

        std::fs::write(path, &buf)?;
        Ok(())
    }

    #[test]
    fn test_appimage_authenticity_pinned_fingerprint_pass_and_wrong_fail() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let appimage = tmp.path().join("signed.AppImage");
        let signer = IdentityKeypair::test_ecdsa_p256_identity();
        build_synthetic_appimage_with_timestamp(&appimage, Some(&signer), Some(1000))?;

        let verified = verify_appimage_integrity(&appimage)?;

        // 1. Pinned OpenPGP v4 SHA-1 fingerprint passes
        let report = verify_appimage_authenticity(
            &appimage,
            &TrustPolicy::PinnedFingerprints(vec![verified.fingerprint_hex.clone()]),
        )?;
        assert!(report.verified_integrity);
        assert_eq!(report.trust_status, TrustStatus::Trusted);

        // 2. Pinned SPKI SHA-256 fingerprint passes
        let report_spki = verify_appimage_authenticity(
            &appimage,
            &TrustPolicy::PinnedFingerprints(vec![verified.spki_sha256_hex.clone()]),
        )?;
        assert!(report_spki.verified_integrity);
        assert_eq!(report_spki.trust_status, TrustStatus::Trusted);

        // 3. PinnedOpenPgpKeys with armored key passes
        let mut f = File::open(&appimage)?;
        let secs = locate_appimage_sig_sections(&mut f)?;
        let mut key_buf = vec![0u8; secs.sig_key.size as usize];
        f.seek(SeekFrom::Start(secs.sig_key.offset))?;
        f.read_exact(&mut key_buf)?;
        while key_buf.last() == Some(&0) {
            key_buf.pop();
        }
        let armored_key = String::from_utf8(key_buf)?;
        let report_pgp = verify_appimage_authenticity(
            &appimage,
            &TrustPolicy::PinnedOpenPgpKeys {
                armored_pubkeys: vec![armored_key],
                allowed_fingerprints: vec![verified.fingerprint_hex.clone()],
            },
        )?;
        assert_eq!(report_pgp.trust_status, TrustStatus::Trusted);

        // 4. Wrong fingerprint fails with Untrusted
        let wrong_report = verify_appimage_authenticity(
            &appimage,
            &TrustPolicy::PinnedFingerprints(vec![
                "0000000000000000000000000000000000000000".into()
            ]),
        )?;
        assert!(wrong_report.verified_integrity);
        assert_eq!(wrong_report.trust_status, TrustStatus::Untrusted);

        Ok(())
    }

    #[test]
    fn test_locate_sig_sections_rejects_duplicate_and_overlapping_digest_md5() -> Result<()> {
        let tmp = tempfile::tempdir()?;

        // Duplicate `.digest_md5`
        let dup_path = tmp.path().join("dup_md5.AppImage");
        write_minimal_elf_with_sections(
            &dup_path,
            &[
                (".sha256_sig", 256, 128),
                (".sig_key", 384, 128),
                (".digest_md5", 512, 32),
                (".digest_md5", 544, 32),
            ],
        )?;
        let mut f = File::open(&dup_path)?;
        let err = locate_appimage_sig_sections(&mut f)
            .expect_err("duplicate .digest_md5 must be rejected");
        assert!(
            err.to_string().to_lowercase().contains("duplicate")
                && err.to_string().contains(".digest_md5"),
            "unexpected error: {err:#}"
        );

        // Overlapping `.digest_md5` with `.sha256_sig`
        let overlap_sig_path = tmp.path().join("overlap_sig.AppImage");
        write_minimal_elf_with_sections(
            &overlap_sig_path,
            &[
                (".sha256_sig", 256, 128),
                (".sig_key", 384, 128),
                (".digest_md5", 300, 32),
            ],
        )?;
        let mut f = File::open(&overlap_sig_path)?;
        let err = locate_appimage_sig_sections(&mut f)
            .expect_err("overlapping .digest_md5 must be rejected");
        assert!(
            err.to_string().contains("overlap"),
            "unexpected error: {err:#}"
        );

        // Overlapping `.digest_md5` with ELF header (0..64)
        let overlap_ehdr_path = tmp.path().join("overlap_ehdr.AppImage");
        write_minimal_elf_with_sections(
            &overlap_ehdr_path,
            &[
                (".sha256_sig", 256, 128),
                (".sig_key", 384, 128),
                (".digest_md5", 32, 32),
            ],
        )?;
        let mut f = File::open(&overlap_ehdr_path)?;
        let err = locate_appimage_sig_sections(&mut f)
            .expect_err(".digest_md5 overlapping ELF header must be rejected");
        assert!(
            err.to_string().contains("overlaps"),
            "unexpected error: {err:#}"
        );

        Ok(())
    }

    #[test]
    fn test_verify_appimage_rejects_trailing_bytes_bad_issuer_and_expired_sig() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let appimage = tmp.path().join("signed.AppImage");
        let signer = IdentityKeypair::test_ecdsa_p256_identity();
        build_synthetic_appimage_with_timestamp(&appimage, Some(&signer), Some(1000))?;

        let mut f = OpenOptions::new().read(true).write(true).open(&appimage)?;
        let secs = locate_appimage_sig_sections(&mut f)?;
        let mut sig_raw = vec![0u8; secs.sha256_sig.size as usize];
        f.seek(SeekFrom::Start(secs.sha256_sig.offset))?;
        f.read_exact(&mut sig_raw)?;
        while sig_raw.last() == Some(&0) {
            sig_raw.pop();
        }
        let sig_str = std::str::from_utf8(&sig_raw)?;
        let orig_packets = ascii_dearmor(sig_str, "PGP SIGNATURE")?;

        // 1. Trailing bytes after Tag 2 packet
        let mut with_trailing_pkt = orig_packets.clone();
        with_trailing_pkt.extend_from_slice(&encode_packet(11, b"extra"));
        let armored_trailing = ascii_armor("PGP SIGNATURE", &with_trailing_pkt);
        let mut patched = vec![0u8; secs.sha256_sig.size as usize];
        patched[..armored_trailing.len()].copy_from_slice(armored_trailing.as_bytes());
        f.seek(SeekFrom::Start(secs.sha256_sig.offset))?;
        f.write_all(&patched)?;
        f.flush()?;
        let err = verify_appimage_integrity(&appimage)
            .expect_err("trailing packet after Tag 2 must be rejected");
        assert!(
            err.to_string().contains("Trailing bytes"),
            "unexpected error: {err:#}"
        );

        // 2. Trailing bytes after ECDSA MPIs
        let (_, sig_body, _) = decode_packet(&orig_packets)?;
        let mut sig_body_trailing_mpi = sig_body.to_vec();
        sig_body_trailing_mpi.push(0x00);
        let armored_mpi = ascii_armor("PGP SIGNATURE", &encode_packet(2, &sig_body_trailing_mpi));
        let mut patched = vec![0u8; secs.sha256_sig.size as usize];
        patched[..armored_mpi.len()].copy_from_slice(armored_mpi.as_bytes());
        f.seek(SeekFrom::Start(secs.sha256_sig.offset))?;
        f.write_all(&patched)?;
        f.flush()?;
        let err = verify_appimage_integrity(&appimage)
            .expect_err("trailing bytes after MPIs must be rejected");
        assert!(
            err.to_string().contains("Trailing bytes"),
            "unexpected error: {err:#}"
        );

        // 3. Mismatched Issuer Fingerprint (subpacket 33)
        let mut sig_body_bad_fp = sig_body.to_vec();
        // Flip a byte inside hashed subpackets where subpacket 33's fingerprint lives (last byte of v4_sig_hdr)
        let hashed_len = u16::from_be_bytes([sig_body_bad_fp[4], sig_body_bad_fp[5]]) as usize;
        sig_body_bad_fp[6 + hashed_len - 1] ^= 0xFF;
        let armored_bad_fp = ascii_armor("PGP SIGNATURE", &encode_packet(2, &sig_body_bad_fp));
        let mut patched = vec![0u8; secs.sha256_sig.size as usize];
        patched[..armored_bad_fp.len()].copy_from_slice(armored_bad_fp.as_bytes());
        f.seek(SeekFrom::Start(secs.sha256_sig.offset))?;
        f.write_all(&patched)?;
        f.flush()?;
        let err = verify_appimage_integrity(&appimage)
            .expect_err("mismatched Issuer Fingerprint must be rejected");
        assert!(
            err.to_string().contains("Issuer Fingerprint"),
            "unexpected error: {err:#}"
        );

        // 4. Expired signature (subpacket 2 = 1000, subpacket 3 = 10, subpacket 33 = key fp)
        let (_, key_pkts_for_fp) = read_sig_key_packets(&appimage)?;
        let (_, pk_body_for_fp, _) = decode_packet(&key_pkts_for_fp)?;
        let key_fp = compute_v4_fingerprint(pk_body_for_fp);
        let mut fp_sub_for_exp = vec![0x04];
        fp_sub_for_exp.extend_from_slice(&key_fp);
        let zero_ranges = zero_ranges_for_sections(&secs);
        let (sha256_hex, _) =
            crorust_common::hash_file_streaming_zeroing_ranges(&appimage, &zero_ranges)?;
        let mut expired_subs = Vec::new();
        expired_subs.extend_from_slice(&encode_subpacket(2, &1000u32.to_be_bytes()));
        expired_subs.extend_from_slice(&encode_subpacket(3, &10u32.to_be_bytes()));
        expired_subs.extend_from_slice(&encode_subpacket(33, &fp_sub_for_exp));
        let mut expired_hdr = vec![4u8, 0x00, sig_body[2], sig_body[3]];
        expired_hdr.extend_from_slice(&(expired_subs.len() as u16).to_be_bytes());
        expired_hdr.extend_from_slice(&expired_subs);
        let mut exp_hash_input = Vec::with_capacity(64 + expired_hdr.len() + 6);
        exp_hash_input.extend_from_slice(sha256_hex.as_bytes());
        exp_hash_input.extend_from_slice(&expired_hdr);
        exp_hash_input.extend_from_slice(&[0x04, 0xFF]);
        exp_hash_input.extend_from_slice(&(expired_hdr.len() as u32).to_be_bytes());
        let exp_left16 = compute_left16(PGP_HASH_SHA256, &exp_hash_input)?;
        let exp_mpis = sign_openpgp_payload(
            &signer,
            PGP_ALG_ECDSA,
            SigningKeyAlgorithm::EcdsaP256Sha256,
            &exp_hash_input,
        )?;
        let mut expired_body = expired_hdr;
        expired_body.extend_from_slice(&0u16.to_be_bytes()); // unhashed_len = 0
        expired_body.extend_from_slice(&exp_left16);
        expired_body.extend_from_slice(&exp_mpis);
        let armored_expired = ascii_armor("PGP SIGNATURE", &encode_packet(2, &expired_body));
        let mut patched = vec![0u8; secs.sha256_sig.size as usize];
        patched[..armored_expired.len()].copy_from_slice(armored_expired.as_bytes());
        f.seek(SeekFrom::Start(secs.sha256_sig.offset))?;
        f.write_all(&patched)?;
        f.flush()?;
        let err = verify_appimage_integrity(&appimage)
            .expect_err("expired OpenPGP signature must be rejected");
        assert!(
            err.to_string().contains("expired"),
            "unexpected error: {err:#}"
        );

        Ok(())
    }

    fn read_sig_key_packets(appimage: &Path) -> Result<(ElfSectionSpan, Vec<u8>)> {
        let mut f = File::open(appimage)?;
        let secs = locate_appimage_sig_sections(&mut f)?;
        let mut key_raw = vec![0u8; secs.sig_key.size as usize];
        f.seek(SeekFrom::Start(secs.sig_key.offset))?;
        f.read_exact(&mut key_raw)?;
        while key_raw.last() == Some(&0) {
            key_raw.pop();
        }
        let key_str = std::str::from_utf8(&key_raw)?;
        Ok((
            secs.sig_key,
            ascii_dearmor(key_str, "PGP PUBLIC KEY BLOCK")?,
        ))
    }

    fn patch_sig_key_packets(
        appimage: &Path,
        span: ElfSectionSpan,
        raw_packets: &[u8],
    ) -> Result<()> {
        let armored = ascii_armor("PGP PUBLIC KEY BLOCK", raw_packets);
        let mut patched = vec![0u8; span.size as usize];
        patched[..armored.len()].copy_from_slice(armored.as_bytes());
        let mut f = OpenOptions::new().read(true).write(true).open(appimage)?;
        f.seek(SeekFrom::Start(span.offset))?;
        f.write_all(&patched)?;
        f.flush()?;
        Ok(())
    }

    #[test]
    fn test_sig_key_tampered_uid_and_prepended_decoy_uid_rejected() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let appimage = tmp.path().join("signed.AppImage");
        let signer = IdentityKeypair::test_ecdsa_p256_identity();
        build_synthetic_appimage_with_timestamp(&appimage, Some(&signer), Some(1000))?;

        let (span, orig_packets) = read_sig_key_packets(&appimage)?;
        let (t1, pk_body, rest) = decode_packet(&orig_packets)?;
        let (t2, uid_body, rest) = decode_packet(rest)?;
        let (t3, self_sig_body, _) = decode_packet(rest)?;
        assert_eq!((t1, t2, t3), (6, 13, 2));

        // 1. Mutate 1 byte of Tag 13 UID without re-signing self-cert -> must fail
        let mut bad_uid = uid_body.to_vec();
        bad_uid[0] ^= 0x01;
        let mut tampered_uid_pkts = Vec::new();
        tampered_uid_pkts.extend_from_slice(&encode_packet(6, pk_body));
        tampered_uid_pkts.extend_from_slice(&encode_packet(13, &bad_uid));
        tampered_uid_pkts.extend_from_slice(&encode_packet(2, self_sig_body));
        patch_sig_key_packets(&appimage, span, &tampered_uid_pkts)?;
        assert!(
            verify_appimage_integrity(&appimage).is_err(),
            "mutated Tag 13 UID must fail self-certification verification"
        );

        // 2. Prepend an unsigned decoy Tag 13 before the real (Tag 13, Tag 2) -> verified UID must remain the signed one
        let mut decoy_pkts = Vec::new();
        decoy_pkts.extend_from_slice(&encode_packet(6, pk_body));
        decoy_pkts.extend_from_slice(&encode_packet(13, b"CN=Spoofed Decoy"));
        decoy_pkts.extend_from_slice(&encode_packet(13, uid_body));
        decoy_pkts.extend_from_slice(&encode_packet(2, self_sig_body));
        patch_sig_key_packets(&appimage, span, &decoy_pkts)?;
        let verified = verify_appimage_integrity(&appimage)?;
        assert_eq!(
            verified.uid.as_deref(),
            Some(std::str::from_utf8(uid_body)?),
            "prepended uncertified Tag 13 must never spoof verified UID"
        );

        Ok(())
    }

    #[test]
    fn test_sig_key_stripped_or_corrupted_self_cert_rejected() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let appimage = tmp.path().join("signed.AppImage");
        let signer = IdentityKeypair::test_ecdsa_p256_identity();
        build_synthetic_appimage_with_timestamp(&appimage, Some(&signer), Some(1000))?;

        let (span, orig_packets) = read_sig_key_packets(&appimage)?;
        let (_, pk_body, rest) = decode_packet(&orig_packets)?;
        let (_, uid_body, rest) = decode_packet(rest)?;
        let (_, self_sig_body, _) = decode_packet(rest)?;

        // 1. Strip Tag 2 self-certification packet completely
        let mut stripped = Vec::new();
        stripped.extend_from_slice(&encode_packet(6, pk_body));
        stripped.extend_from_slice(&encode_packet(13, uid_body));
        patch_sig_key_packets(&appimage, span, &stripped)?;
        assert!(
            verify_appimage_integrity(&appimage).is_err(),
            "stripping Tag 2 self-cert from .sig_key must be rejected"
        );

        // 2. Corrupt 1 byte of Tag 2 self-cert signature MPI
        let mut bad_sig = self_sig_body.to_vec();
        let last = bad_sig.len() - 1;
        bad_sig[last] ^= 0x01;
        let mut corrupted = Vec::new();
        corrupted.extend_from_slice(&encode_packet(6, pk_body));
        corrupted.extend_from_slice(&encode_packet(13, uid_body));
        corrupted.extend_from_slice(&encode_packet(2, &bad_sig));
        patch_sig_key_packets(&appimage, span, &corrupted)?;
        assert!(
            verify_appimage_integrity(&appimage).is_err(),
            "corrupted Tag 2 self-cert MPI must be rejected"
        );

        Ok(())
    }

    #[test]
    fn test_pinned_key_revocation_overrides_old_sig_key() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let appimage = tmp.path().join("signed.AppImage");
        let signer = IdentityKeypair::test_ecdsa_p256_identity();
        build_synthetic_appimage_with_timestamp(&appimage, Some(&signer), Some(1000))?;

        let verified = verify_appimage_integrity(&appimage)?;
        let (_, orig_packets) = read_sig_key_packets(&appimage)?;
        let (_, pk_body, _) = decode_packet(&orig_packets)?;

        // Sign a valid 0x20 Key Revocation packet for `pk_body` and append to the pinned key.
        let now_u32 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        let fp = compute_v4_fingerprint(pk_body);
        let mut fp_sub = vec![0x04];
        fp_sub.extend_from_slice(&fp);
        let mut rev_hashed = Vec::new();
        rev_hashed.extend_from_slice(&encode_subpacket(2, &now_u32.to_be_bytes()));
        rev_hashed.extend_from_slice(&encode_subpacket(33, &fp_sub));

        let mut rev_hdr = vec![4, 0x20, PGP_ALG_ECDSA, PGP_HASH_SHA256];
        rev_hdr.extend_from_slice(&(rev_hashed.len() as u16).to_be_bytes());
        rev_hdr.extend_from_slice(&rev_hashed);

        let mut rev_hash_input = Vec::new();
        rev_hash_input.push(0x99);
        rev_hash_input.extend_from_slice(&(pk_body.len() as u16).to_be_bytes());
        rev_hash_input.extend_from_slice(pk_body);
        rev_hash_input.extend_from_slice(&rev_hdr);
        rev_hash_input.extend_from_slice(&[0x04, 0xFF]);
        rev_hash_input.extend_from_slice(&(rev_hdr.len() as u32).to_be_bytes());

        let rev_left16 = compute_left16(PGP_HASH_SHA256, &rev_hash_input)?;
        let rev_mpis = sign_openpgp_payload(
            &signer,
            PGP_ALG_ECDSA,
            SigningKeyAlgorithm::EcdsaP256Sha256,
            &rev_hash_input,
        )?;
        let mut rev_body = rev_hdr;
        rev_body.extend_from_slice(&0u16.to_be_bytes());
        rev_body.extend_from_slice(&rev_left16);
        rev_body.extend_from_slice(&rev_mpis);

        let mut revoked_pinned_pkts = orig_packets.clone();
        revoked_pinned_pkts.extend_from_slice(&encode_packet(2, &rev_body));
        let revoked_armored = ascii_armor("PGP PUBLIC KEY BLOCK", &revoked_pinned_pkts);

        let report = verify_appimage_authenticity(
            &appimage,
            &TrustPolicy::PinnedOpenPgpKeys {
                armored_pubkeys: vec![revoked_armored],
                allowed_fingerprints: vec![verified.fingerprint_hex],
            },
        )?;
        assert_eq!(
            report.trust_status,
            TrustStatus::Untrusted,
            "revocation packet on pinned OpenPGP key must reject an older unrevoked .sig_key"
        );
        assert!(
            report.diagnostics.iter().any(|d| d.contains("revoked")),
            "expected revocation diagnostic, got: {:?}",
            report.diagnostics
        );
        Ok(())
    }

    #[test]
    fn test_key_flags_without_sign_bit_rejected() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let appimage = tmp.path().join("signed.AppImage");
        let signer = IdentityKeypair::test_ecdsa_p256_identity();
        build_synthetic_appimage_with_timestamp(&appimage, Some(&signer), Some(1000))?;

        let (span, orig_packets) = read_sig_key_packets(&appimage)?;
        let (_, pk_body, rest) = decode_packet(&orig_packets)?;
        let (_, uid_body, _) = decode_packet(rest)?;

        // Re-sign Tag 2 (0x13) self-cert with Key Flags = 0x01 (Certify only, missing 0x02 Sign Data)
        let now_u32 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        let mut hashed = Vec::new();
        hashed.extend_from_slice(&encode_subpacket(2, &now_u32.to_be_bytes()));
        hashed.extend_from_slice(&encode_subpacket(27, &[0x01]));
        let mut hdr = vec![4, 0x13, PGP_ALG_ECDSA, PGP_HASH_SHA256];
        hdr.extend_from_slice(&(hashed.len() as u16).to_be_bytes());
        hdr.extend_from_slice(&hashed);

        let mut hash_input = Vec::new();
        hash_input.push(0x99);
        hash_input.extend_from_slice(&(pk_body.len() as u16).to_be_bytes());
        hash_input.extend_from_slice(pk_body);
        hash_input.push(0xB4);
        hash_input.extend_from_slice(&(uid_body.len() as u32).to_be_bytes());
        hash_input.extend_from_slice(uid_body);
        hash_input.extend_from_slice(&hdr);
        hash_input.extend_from_slice(&[0x04, 0xFF]);
        hash_input.extend_from_slice(&(hdr.len() as u32).to_be_bytes());

        let left16 = compute_left16(PGP_HASH_SHA256, &hash_input)?;
        let mpis = sign_openpgp_payload(
            &signer,
            PGP_ALG_ECDSA,
            SigningKeyAlgorithm::EcdsaP256Sha256,
            &hash_input,
        )?;
        let mut sig_body = hdr;
        sig_body.extend_from_slice(&0u16.to_be_bytes());
        sig_body.extend_from_slice(&left16);
        sig_body.extend_from_slice(&mpis);

        let mut pkts = Vec::new();
        pkts.extend_from_slice(&encode_packet(6, pk_body));
        pkts.extend_from_slice(&encode_packet(13, uid_body));
        pkts.extend_from_slice(&encode_packet(2, &sig_body));
        patch_sig_key_packets(&appimage, span, &pkts)?;

        let err = verify_appimage_integrity(&appimage)
            .expect_err("key without Sign Data flag (0x02) must be rejected");
        assert!(
            err.to_string().contains("Sign Data"),
            "unexpected error: {err:#}"
        );
        Ok(())
    }

    #[test]
    fn test_non_canonical_mpi_and_strict_armor_rejected() {
        // Non-canonical MPI with leading zero byte (bit_len=9 -> 2 bytes, but top byte is 0x00)
        assert!(decode_mpi(&[0x00, 0x09, 0x00, 0x01]).is_err());
        // Non-canonical MPI with wrong top-bit count (bit_len=8 requires top bit 0x80 set)
        assert!(decode_mpi(&[0x00, 0x08, 0x7F]).is_err());

        // Missing CRC-24 footer
        let no_crc = "-----BEGIN PGP SIGNATURE-----\n\nAAAA\n-----END PGP SIGNATURE-----\n";
        assert!(ascii_dearmor(no_crc, "PGP SIGNATURE").is_err());

        // Trailing non-whitespace after END marker
        let mut valid = ascii_armor("PGP SIGNATURE", b"hello");
        valid.push_str("trailing-junk\n");
        assert!(ascii_dearmor(&valid, "PGP SIGNATURE").is_err());
    }

    #[test]
    fn test_sig_section_overlapping_pt_load_rejected() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("pt_load_overlap.AppImage");
        write_minimal_elf_with_sections(
            &path,
            &[(".sha256_sig", 256, 128), (".sig_key", 384, 128)],
        )?;
        // Patch a PT_LOAD program header at offset 64 (unused space before 256) covering [0..512)
        let mut bytes = std::fs::read(&path)?;
        bytes[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff = 64
        bytes[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize = 56
        bytes[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum = 1
        bytes[64..68].copy_from_slice(&1u32.to_le_bytes()); // p_type = PT_LOAD (1)
        bytes[72..80].copy_from_slice(&0u64.to_le_bytes()); // p_offset = 0
        bytes[96..104].copy_from_slice(&512u64.to_le_bytes()); // p_filesz = 512 (overlaps .sha256_sig at 256)
        std::fs::write(&path, &bytes)?;

        let mut f = File::open(&path)?;
        let err = locate_appimage_sig_sections(&mut f)
            .expect_err(".sha256_sig overlapping PT_LOAD must be rejected");
        assert!(
            err.to_string().contains("PT_LOAD"),
            "unexpected error: {err:#}"
        );
        Ok(())
    }

    #[test]
    fn test_verify_appimage_authenticity_expired_and_revoked_return_ok_untrusted() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let signer = IdentityKeypair::test_ecdsa_p256_identity();
        let now_u32 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        // Use distinct creation timestamps for the two synthetic AppImages so their RFC 4880 v4
        // fingerprints always differ, eliminating any hidden 1-second wall-clock race.
        let revoked_ts = now_u32.saturating_sub(120);
        let expired_ts = now_u32.saturating_sub(60);

        // 1. Revoked embedded .sig_key: mathematical integrity passes, TrustStatus::Untrusted.
        let revoked_app = tmp.path().join("revoked.AppImage");
        build_synthetic_appimage_with_timestamp(&revoked_app, Some(&signer), Some(revoked_ts))?;
        let (sig_key_span, orig_packets) = read_sig_key_packets(&revoked_app)?;
        let (_, pk_body, _) = decode_packet(&orig_packets)?;
        let rev_fp = compute_v4_fingerprint(pk_body);
        let mut rev_fp_sub = vec![0x04];
        rev_fp_sub.extend_from_slice(&rev_fp);
        let mut rev_hashed = Vec::new();
        rev_hashed.extend_from_slice(&encode_subpacket(2, &now_u32.to_be_bytes()));
        rev_hashed.extend_from_slice(&encode_subpacket(33, &rev_fp_sub));

        let mut rev_hdr = vec![4, 0x20, PGP_ALG_ECDSA, PGP_HASH_SHA256];
        rev_hdr.extend_from_slice(&(rev_hashed.len() as u16).to_be_bytes());
        rev_hdr.extend_from_slice(&rev_hashed);

        let mut rev_hash_input = Vec::new();
        rev_hash_input.push(0x99);
        rev_hash_input.extend_from_slice(&(pk_body.len() as u16).to_be_bytes());
        rev_hash_input.extend_from_slice(pk_body);
        rev_hash_input.extend_from_slice(&rev_hdr);
        rev_hash_input.extend_from_slice(&[0x04, 0xFF]);
        rev_hash_input.extend_from_slice(&(rev_hdr.len() as u32).to_be_bytes());

        let rev_left16 = compute_left16(PGP_HASH_SHA256, &rev_hash_input)?;
        let rev_mpis = sign_openpgp_payload(
            &signer,
            PGP_ALG_ECDSA,
            SigningKeyAlgorithm::EcdsaP256Sha256,
            &rev_hash_input,
        )?;
        let mut rev_body = rev_hdr;
        rev_body.extend_from_slice(&0u16.to_be_bytes());
        rev_body.extend_from_slice(&rev_left16);
        rev_body.extend_from_slice(&rev_mpis);

        let mut revoked_pkts = orig_packets.clone();
        revoked_pkts.extend_from_slice(&encode_packet(2, &rev_body));
        let revoked_armored = ascii_armor("PGP PUBLIC KEY BLOCK", &revoked_pkts);
        let mut key_patch = vec![0u8; sig_key_span.size as usize];
        key_patch[..revoked_armored.len()].copy_from_slice(revoked_armored.as_bytes());
        {
            let mut f = OpenOptions::new().write(true).open(&revoked_app)?;
            f.seek(SeekFrom::Start(sig_key_span.offset))?;
            f.write_all(&key_patch)?;
        }

        let rev_report = verify_appimage_authenticity(&revoked_app, &TrustPolicy::IntegrityOnly)?;
        assert!(rev_report.verified_integrity);
        assert_eq!(rev_report.trust_status, TrustStatus::Untrusted);
        assert!(
            rev_report.diagnostics.iter().any(|d| d.contains("revoked")),
            "expected revocation diagnostic, got: {:?}",
            rev_report.diagnostics
        );

        // 2. Cryptographically valid but expired detached signature: TrustStatus::Untrusted.
        let expired_app = tmp.path().join("expired.AppImage");
        build_synthetic_appimage_with_timestamp(&expired_app, Some(&signer), Some(expired_ts))?;
        let (_, exp_key_packets) = read_sig_key_packets(&expired_app)?;
        let (_, exp_pk_body, _) = decode_packet(&exp_key_packets)?;
        let exp_fp = compute_v4_fingerprint(exp_pk_body);
        assert_ne!(
            exp_fp, rev_fp,
            "distinct key creation timestamps must yield distinct v4 fingerprints"
        );
        let mut exp_fp_sub = vec![0x04];
        exp_fp_sub.extend_from_slice(&exp_fp);

        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&expired_app)?;
        let secs = locate_appimage_sig_sections(&mut f)?;
        let zero_ranges = zero_ranges_for_sections(&secs);
        let (sha256_hex, _) =
            crorust_common::hash_file_streaming_zeroing_ranges(&expired_app, &zero_ranges)?;

        let write_expired_sig = |f: &mut File, fp_sub: &[u8]| -> Result<()> {
            let mut exp_hashed = Vec::new();
            exp_hashed.extend_from_slice(&encode_subpacket(2, &expired_ts.to_be_bytes()));
            exp_hashed.extend_from_slice(&encode_subpacket(3, &10u32.to_be_bytes()));
            exp_hashed.extend_from_slice(&encode_subpacket(33, fp_sub));

            let mut exp_hdr = vec![4u8, 0x00, PGP_ALG_ECDSA, PGP_HASH_SHA256];
            exp_hdr.extend_from_slice(&(exp_hashed.len() as u16).to_be_bytes());
            exp_hdr.extend_from_slice(&exp_hashed);

            let mut exp_hash_input = Vec::with_capacity(64 + exp_hdr.len() + 6);
            exp_hash_input.extend_from_slice(sha256_hex.as_bytes());
            exp_hash_input.extend_from_slice(&exp_hdr);
            exp_hash_input.extend_from_slice(&[0x04, 0xFF]);
            exp_hash_input.extend_from_slice(&(exp_hdr.len() as u32).to_be_bytes());

            let exp_left16 = compute_left16(PGP_HASH_SHA256, &exp_hash_input)?;
            let exp_mpis = sign_openpgp_payload(
                &signer,
                PGP_ALG_ECDSA,
                SigningKeyAlgorithm::EcdsaP256Sha256,
                &exp_hash_input,
            )?;
            let mut exp_body = exp_hdr;
            exp_body.extend_from_slice(&0u16.to_be_bytes());
            exp_body.extend_from_slice(&exp_left16);
            exp_body.extend_from_slice(&exp_mpis);

            let exp_armored = ascii_armor("PGP SIGNATURE", &encode_packet(2, &exp_body));
            let mut sig_patch = vec![0u8; secs.sha256_sig.size as usize];
            sig_patch[..exp_armored.len()].copy_from_slice(exp_armored.as_bytes());
            f.seek(SeekFrom::Start(secs.sha256_sig.offset))?;
            f.write_all(&sig_patch)?;
            f.flush()?;
            Ok(())
        };

        // Regression check: a signature bearing another timestamp's fingerprint must be rejected.
        write_expired_sig(&mut f, &rev_fp_sub)?;
        let mismatch_err = verify_appimage_authenticity(&expired_app, &TrustPolicy::IntegrityOnly)
            .expect_err("signature with mismatched timestamp fingerprint must fail integrity");
        assert!(
            mismatch_err.to_string().contains("Issuer Fingerprint"),
            "unexpected error: {mismatch_err:#}"
        );

        // Now write the expired signature with `expired_app`'s own fingerprint.
        write_expired_sig(&mut f, &exp_fp_sub)?;
        let exp_report = verify_appimage_authenticity(&expired_app, &TrustPolicy::IntegrityOnly)?;
        assert!(exp_report.verified_integrity);
        assert_eq!(exp_report.trust_status, TrustStatus::Untrusted);
        assert!(
            exp_report.diagnostics.iter().any(|d| d.contains("expired")),
            "expected expiration diagnostic, got: {:?}",
            exp_report.diagnostics
        );
        Ok(())
    }

    #[test]
    fn test_verify_appimage_authenticity_detects_debug_key() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let appimage = tmp.path().join("debug.AppImage");
        let debug_signer = IdentityKeypair::debug_identity();
        build_synthetic_appimage(&appimage, Some(debug_signer))?;

        let report = verify_appimage_authenticity(&appimage, &TrustPolicy::IntegrityOnly)?;
        assert!(report.verified_integrity);
        assert_eq!(report.trust_status, TrustStatus::DebugKey);
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.contains("debug identity")),
            "expected debug identity diagnostic, got: {:?}",
            report.diagnostics
        );
        Ok(())
    }

    #[test]
    fn test_signed_appimage_reproducible_with_explicit_timestamp() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let app_a = tmp.path().join("repro-a.AppImage");
        let app_b = tmp.path().join("repro-b.AppImage");
        build_synthetic_appimage(&app_a, None)?;
        std::fs::copy(&app_a, &app_b)?;

        let signer = IdentityKeypair::debug_identity();
        sign_appimage_with_timestamp(&app_a, signer, Some(1_700_000_000))?;
        sign_appimage_with_timestamp(&app_b, signer, Some(1_700_000_000))?;

        let (hash_a, _) = crorust_common::hash_file_streaming(&app_a)?;
        let (hash_b, _) = crorust_common::hash_file_streaming(&app_b)?;
        assert_eq!(
            hash_a, hash_b,
            "AppImages signed with identical explicit timestamps must be byte-for-byte reproducible"
        );
        verify_appimage_signature(&app_a)?;
        Ok(())
    }

    #[test]
    fn test_pinned_debug_key_returns_trusted_via_authenticity_reader() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let appimage = tmp.path().join("debug-pinned.AppImage");
        let debug_signer = IdentityKeypair::debug_identity();
        build_synthetic_appimage(&appimage, Some(debug_signer))?;

        let raw_bytes = std::fs::read(&appimage)?;
        let verified = verify_appimage_integrity_reader(
            std::io::Cursor::new(&raw_bytes),
            raw_bytes.len() as u64,
        )?;

        // Pinning the debug key's OpenPGP fingerprint must return Trusted (not DebugKey).
        let report_fp = verify_appimage_authenticity_reader(
            std::io::Cursor::new(&raw_bytes),
            raw_bytes.len() as u64,
            &TrustPolicy::PinnedFingerprints(vec![verified.fingerprint_hex.clone()]),
        )?;
        assert!(report_fp.verified_integrity);
        assert_eq!(report_fp.trust_status, TrustStatus::Trusted);

        // Pinning the debug key via PinnedOpenPgpKeys must also return Trusted.
        let (_, key_packets) = read_sig_key_packets(&appimage)?;
        let armored_debug_key = ascii_armor("PGP PUBLIC KEY BLOCK", &key_packets);
        let report_pgp = verify_appimage_authenticity_reader(
            std::io::Cursor::new(&raw_bytes),
            raw_bytes.len() as u64,
            &TrustPolicy::PinnedOpenPgpKeys {
                armored_pubkeys: vec![armored_debug_key],
                allowed_fingerprints: vec![verified.fingerprint_hex.clone()],
            },
        )?;
        assert_eq!(report_pgp.trust_status, TrustStatus::Trusted);

        // Unpinned debug key under PinnedFingerprints falls back to DebugKey.
        let report_unpinned = verify_appimage_authenticity_reader(
            std::io::Cursor::new(&raw_bytes),
            raw_bytes.len() as u64,
            &TrustPolicy::PinnedFingerprints(vec![
                "0000000000000000000000000000000000000000".into()
            ]),
        )?;
        assert_eq!(report_unpinned.trust_status, TrustStatus::DebugKey);

        Ok(())
    }

    #[test]
    fn test_openpgp_packet_and_subpacket_strictness_lin02() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let appimage = tmp.path().join("strict.AppImage");
        let signer = IdentityKeypair::test_ecdsa_p256_identity();
        build_synthetic_appimage_with_timestamp(&appimage, Some(&signer), Some(1000))?;

        let (sig_key_span, orig_key_packets) = read_sig_key_packets(&appimage)?;
        let (_, pk_body, rest) = decode_packet(&orig_key_packets)?;
        let (_, uid_body, rest) = decode_packet(rest)?;
        let (_, self_sig_body, _) = decode_packet(rest)?;

        // 1. Multiple Tag 6 primary key packets in `.sig_key` must be rejected.
        let mut dup_tag6 = orig_key_packets.clone();
        dup_tag6.extend_from_slice(&encode_packet(6, pk_body));
        let err = verify_transferable_public_key_packets_raw(&dup_tag6)
            .expect_err("duplicate Tag 6 primary key must be rejected");
        assert!(
            err.to_string().contains("Multiple Tag 6"),
            "unexpected error: {err:#}"
        );

        // 2. Tag 14 (subkey) or Tag 17 (user attribute) clears `current_uid` so a trailing
        // Tag 2 certification cannot attach to an earlier Tag 13 UID.
        for clearing_tag in [14u8, 17u8] {
            let mut cleared = Vec::new();
            cleared.extend_from_slice(&encode_packet(6, pk_body));
            cleared.extend_from_slice(&encode_packet(13, uid_body));
            cleared.extend_from_slice(&encode_packet(clearing_tag, b"dummy-body"));
            cleared.extend_from_slice(&encode_packet(2, self_sig_body));
            assert!(
                verify_transferable_public_key_packets_raw(&cleared).is_err(),
                "Tag {clearing_tag} must clear current_uid before Tag 2 self-cert"
            );
        }

        // 3. 0x20 key revocation missing creation time subpacket (2) must be rejected.
        let fp = compute_v4_fingerprint(pk_body);
        let mut fp_sub = vec![0x04];
        fp_sub.extend_from_slice(&fp);
        let rev_hashed_no_time = encode_subpacket(33, &fp_sub);
        let mut rev_hdr = vec![4, 0x20, PGP_ALG_ECDSA, PGP_HASH_SHA256];
        rev_hdr.extend_from_slice(&(rev_hashed_no_time.len() as u16).to_be_bytes());
        rev_hdr.extend_from_slice(&rev_hashed_no_time);
        let mut rev_hash_input = Vec::new();
        rev_hash_input.push(0x99);
        rev_hash_input.extend_from_slice(&(pk_body.len() as u16).to_be_bytes());
        rev_hash_input.extend_from_slice(pk_body);
        rev_hash_input.extend_from_slice(&rev_hdr);
        rev_hash_input.extend_from_slice(&[0x04, 0xFF]);
        rev_hash_input.extend_from_slice(&(rev_hdr.len() as u32).to_be_bytes());
        let rev_left16 = compute_left16(PGP_HASH_SHA256, &rev_hash_input)?;
        let rev_mpis = sign_openpgp_payload(
            &signer,
            PGP_ALG_ECDSA,
            SigningKeyAlgorithm::EcdsaP256Sha256,
            &rev_hash_input,
        )?;
        let mut rev_body = rev_hdr;
        rev_body.extend_from_slice(&0u16.to_be_bytes());
        rev_body.extend_from_slice(&rev_left16);
        rev_body.extend_from_slice(&rev_mpis);
        let mut rev_no_time_pkts = orig_key_packets.clone();
        rev_no_time_pkts.extend_from_slice(&encode_packet(2, &rev_body));
        let err = verify_transferable_public_key_packets_raw(&rev_no_time_pkts)
            .expect_err("0x20 revocation without creation time subpacket (2) must be rejected");
        assert!(
            err.to_string().contains("creation time subpacket (2)"),
            "unexpected error: {err:#}"
        );

        // 4. 0x20 key revocation carrying unknown critical hashed subpacket (0x80 | 42) must be rejected.
        let mut rev_hashed_crit = Vec::new();
        rev_hashed_crit.extend_from_slice(&encode_subpacket(2, &1_700_000_000u32.to_be_bytes()));
        rev_hashed_crit.extend_from_slice(&encode_subpacket(0x80 | 42, b"crit"));
        let mut rev_crit_body = vec![4, 0x20, PGP_ALG_ECDSA, PGP_HASH_SHA256];
        rev_crit_body.extend_from_slice(&(rev_hashed_crit.len() as u16).to_be_bytes());
        rev_crit_body.extend_from_slice(&rev_hashed_crit);
        rev_crit_body.extend_from_slice(&0u16.to_be_bytes());
        rev_crit_body.extend_from_slice(&[0u8, 0u8]);
        let mut rev_crit_pkts = orig_key_packets.clone();
        rev_crit_pkts.extend_from_slice(&encode_packet(2, &rev_crit_body));
        let err = verify_transferable_public_key_packets_raw(&rev_crit_pkts)
            .expect_err("0x20 revocation with unknown critical subpacket must be rejected");
        assert!(
            err.to_string().contains("critical"),
            "unexpected error: {err:#}"
        );

        // Restore valid key section and test detached `.sha256_sig` rules.
        patch_sig_key_packets(&appimage, sig_key_span, &orig_key_packets)?;
        let mut f = OpenOptions::new().read(true).write(true).open(&appimage)?;
        let secs = locate_appimage_sig_sections(&mut f)?;
        let zero_ranges = zero_ranges_for_sections(&secs);
        let (sha256_hex, _) =
            crorust_common::hash_file_streaming_zeroing_ranges(&appimage, &zero_ranges)?;

        let write_sig_packet = |f: &mut File, sig_body: &[u8]| -> Result<()> {
            let armored = ascii_armor("PGP SIGNATURE", &encode_packet(2, sig_body));
            let mut patched = vec![0u8; secs.sha256_sig.size as usize];
            patched[..armored.len()].copy_from_slice(armored.as_bytes());
            f.seek(SeekFrom::Start(secs.sha256_sig.offset))?;
            f.write_all(&patched)?;
            f.flush()?;
            Ok(())
        };

        // 5. `.sha256_sig` omitting both subpacket 16 (Issuer) and 33 (Issuer Fingerprint) -> rejected.
        let now_u32 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        let hashed_no_issuer = encode_subpacket(2, &now_u32.to_be_bytes());
        let mut no_issuer_hdr = vec![4, 0x00, PGP_ALG_ECDSA, PGP_HASH_SHA256];
        no_issuer_hdr.extend_from_slice(&(hashed_no_issuer.len() as u16).to_be_bytes());
        no_issuer_hdr.extend_from_slice(&hashed_no_issuer);
        let mut hash_input = Vec::with_capacity(64 + no_issuer_hdr.len() + 6);
        hash_input.extend_from_slice(sha256_hex.as_bytes());
        hash_input.extend_from_slice(&no_issuer_hdr);
        hash_input.extend_from_slice(&[0x04, 0xFF]);
        hash_input.extend_from_slice(&(no_issuer_hdr.len() as u32).to_be_bytes());
        let left16 = compute_left16(PGP_HASH_SHA256, &hash_input)?;
        let mpis = sign_openpgp_payload(
            &signer,
            PGP_ALG_ECDSA,
            SigningKeyAlgorithm::EcdsaP256Sha256,
            &hash_input,
        )?;
        let mut no_issuer_body = no_issuer_hdr.clone();
        no_issuer_body.extend_from_slice(&0u16.to_be_bytes());
        no_issuer_body.extend_from_slice(&left16);
        no_issuer_body.extend_from_slice(&mpis);
        write_sig_packet(&mut f, &no_issuer_body)?;
        let err = verify_appimage_integrity(&appimage)
            .expect_err(".sha256_sig missing both subpacket 16 and 33 must be rejected");
        assert!(
            err.to_string().contains("Issuer Key ID (16)"),
            "unexpected error: {err:#}"
        );

        // 6. `.sha256_sig` with unknown critical unhashed subpacket (0x80 | 42) -> rejected.
        let mut unhashed_crit = encode_subpacket(16, &fp[12..20]);
        unhashed_crit.extend_from_slice(&encode_subpacket(0x80 | 42, b"crit"));
        let mut crit_unhashed_body = no_issuer_hdr;
        crit_unhashed_body.extend_from_slice(&(unhashed_crit.len() as u16).to_be_bytes());
        crit_unhashed_body.extend_from_slice(&unhashed_crit);
        crit_unhashed_body.extend_from_slice(&left16);
        crit_unhashed_body.extend_from_slice(&mpis);
        write_sig_packet(&mut f, &crit_unhashed_body)?;
        let err = verify_appimage_integrity(&appimage)
            .expect_err(".sha256_sig with unknown critical unhashed subpacket must be rejected");
        assert!(
            err.to_string().contains("critical unhashed"),
            "unexpected error: {err:#}"
        );

        Ok(())
    }

    #[test]
    fn test_build_with_options_signs_staged_appimage_in_place_cleanly() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let out_dir = tmp.path().join("out");
        let app = crate::appimage::AppImageContainerBuilder::new(
            tmp.path(),
            "SignedApp".to_string(),
            "x86_64".to_string(),
        )?;
        let bin = tmp.path().join("bin");
        std::fs::write(&bin, b"#!/bin/sh\necho signed\n")?;
        app.install_file(&bin, Path::new("SignedApp"))?;
        app.configure_apprun_entrypoint()?;

        let signer = IdentityKeypair::test_ecdsa_p256_identity();
        let out_path = out_dir.join("SignedApp.AppImage");
        app.build_with_options(
            &out_path,
            Some(signer),
            &crate::appimage::AppImageOptions {
                backend: crate::appimage::SquashfsBackend::PureRust,
                compression: crate::appimage::SquashfsCompression::Gzip,
                signing_timestamp: Some(1_700_000_000),
                ..Default::default()
            },
        )?;

        let report = verify_appimage_authenticity(&out_path, &TrustPolicy::IntegrityOnly)?;
        assert!(report.verified_integrity);
        assert_eq!(report.trust_status, TrustStatus::IntegrityOnly);

        // Verify no leftover `.appimage-staging` or `.appimage-sign-staging` files remain.
        let entries: Vec<_> = std::fs::read_dir(&out_dir)?.collect::<std::io::Result<Vec<_>>>()?;
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].file_name(), "SignedApp.AppImage");

        Ok(())
    }

    #[test]
    fn test_appimage_has_embedded_signature_unsigned_elf_returns_false() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let elf_path = tmp.path().join("unsigned.elf");
        let mut elf = vec![0u8; 128];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // ELFCLASS64
        elf[5] = 1; // ELFDATA2LSB
        elf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        elf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        elf[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
        elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        std::fs::write(&elf_path, &elf)?;

        let has_sig = appimage_has_embedded_signature(&elf_path)?;
        assert!(
            !has_sig,
            "unsigned ELF64 without signature sections must return Ok(false)"
        );
        Ok(())
    }

    #[test]
    fn test_openpgp_0x20_sha512_revocation_fails_closed() -> Result<()> {
        let signer = IdentityKeypair::test_ecdsa_p256_identity();
        let created: u32 = 1_700_000_000;
        let (pubkey_body, _, _, _) = build_pubkey_body(&signer, created)?;
        let fp = compute_v4_fingerprint(&pubkey_body);
        let mut packets = encode_packet(6, &pubkey_body);

        let uid = b"Test Signer <test@example.com>";
        packets.extend_from_slice(&encode_packet(13, uid));

        // Valid 0x13 self-certification
        let mut cert_hashed = encode_subpacket(2, &created.to_be_bytes());
        cert_hashed.extend_from_slice(&encode_subpacket(33, &{
            let mut v = vec![4u8];
            v.extend_from_slice(&fp);
            v
        }));
        let mut cert_hdr = vec![4, 0x13, PGP_ALG_ECDSA, PGP_HASH_SHA256];
        cert_hdr.extend_from_slice(&(cert_hashed.len() as u16).to_be_bytes());
        cert_hdr.extend_from_slice(&cert_hashed);
        let mut cert_hash_in = Vec::new();
        cert_hash_in.push(0x99);
        cert_hash_in.extend_from_slice(&(pubkey_body.len() as u16).to_be_bytes());
        cert_hash_in.extend_from_slice(&pubkey_body);
        cert_hash_in.push(0xB4);
        cert_hash_in.extend_from_slice(&(uid.len() as u32).to_be_bytes());
        cert_hash_in.extend_from_slice(uid);
        cert_hash_in.extend_from_slice(&cert_hdr);
        cert_hash_in.extend_from_slice(&[0x04, 0xFF]);
        cert_hash_in.extend_from_slice(&(cert_hdr.len() as u32).to_be_bytes());
        let cert_l16 = compute_left16(PGP_HASH_SHA256, &cert_hash_in)?;
        let cert_mpis = sign_openpgp_payload(
            &signer,
            PGP_ALG_ECDSA,
            SigningKeyAlgorithm::EcdsaP256Sha256,
            &cert_hash_in,
        )?;
        let mut cert_body = cert_hdr;
        cert_body.extend_from_slice(&0u16.to_be_bytes());
        cert_body.extend_from_slice(&cert_l16);
        cert_body.extend_from_slice(&cert_mpis);
        packets.extend_from_slice(&encode_packet(2, &cert_body));

        // 0x20 key revocation with SelfIssuerMatch::Matched and hash_alg = 10 (SHA-512)
        let mut rev_hashed = encode_subpacket(2, &(created + 10).to_be_bytes());
        rev_hashed.extend_from_slice(&encode_subpacket(16, &fp[12..20]));
        let mut rev_body = vec![4, 0x20, PGP_ALG_ECDSA, 10];
        rev_body.extend_from_slice(&(rev_hashed.len() as u16).to_be_bytes());
        rev_body.extend_from_slice(&rev_hashed);
        rev_body.extend_from_slice(&0u16.to_be_bytes());
        rev_body.extend_from_slice(&[0xAA, 0xBB]);
        rev_body.extend_from_slice(&[0x00, 0x08, 0x01]);
        packets.extend_from_slice(&encode_packet(2, &rev_body));

        let err = verify_transferable_public_key_packets_raw_at(&packets, (created + 100) as u64)
            .expect_err("0x20 revocation with SHA-512 must fail closed");
        assert!(
            err.to_string().contains("revocation") || err.to_string().contains("Unsupported"),
            "unexpected error: {err:#}"
        );
        Ok(())
    }

    #[test]
    fn test_openpgp_empty_subpacket_27_and_duplicate_exp_rejected() -> Result<()> {
        let signer = IdentityKeypair::test_ecdsa_p256_identity();
        let created: u32 = 1_700_000_000;
        let (pubkey_body, _, _, _) = build_pubkey_body(&signer, created)?;
        let fp = compute_v4_fingerprint(&pubkey_body);
        let uid = b"Test Signer <test@example.com>";

        let sign_cert = |hashed: &[u8]| -> Result<Vec<u8>> {
            let mut pkts = encode_packet(6, &pubkey_body);
            pkts.extend_from_slice(&encode_packet(13, uid));
            let mut hdr = vec![4, 0x13, PGP_ALG_ECDSA, PGP_HASH_SHA256];
            hdr.extend_from_slice(&(hashed.len() as u16).to_be_bytes());
            hdr.extend_from_slice(hashed);
            let mut hi = Vec::new();
            hi.push(0x99);
            hi.extend_from_slice(&(pubkey_body.len() as u16).to_be_bytes());
            hi.extend_from_slice(&pubkey_body);
            hi.push(0xB4);
            hi.extend_from_slice(&(uid.len() as u32).to_be_bytes());
            hi.extend_from_slice(uid);
            hi.extend_from_slice(&hdr);
            hi.extend_from_slice(&[0x04, 0xFF]);
            hi.extend_from_slice(&(hdr.len() as u32).to_be_bytes());
            let l16 = compute_left16(PGP_HASH_SHA256, &hi)?;
            let mpis = sign_openpgp_payload(
                &signer,
                PGP_ALG_ECDSA,
                SigningKeyAlgorithm::EcdsaP256Sha256,
                &hi,
            )?;
            let mut body = hdr;
            body.extend_from_slice(&0u16.to_be_bytes());
            body.extend_from_slice(&l16);
            body.extend_from_slice(&mpis);
            pkts.extend_from_slice(&encode_packet(2, &body));
            Ok(pkts)
        };

        let mut fp_sub = vec![4u8];
        fp_sub.extend_from_slice(&fp);

        // 1. Empty Key Flags (27) -> 0x00 -> cannot sign
        let mut hashed_empty_27 = encode_subpacket(2, &created.to_be_bytes());
        hashed_empty_27.extend_from_slice(&encode_subpacket(33, &fp_sub));
        hashed_empty_27.extend_from_slice(&encode_subpacket(27, &[]));
        let pkts_empty_27 = sign_cert(&hashed_empty_27)?;
        let err =
            verify_transferable_public_key_packets_raw_at(&pkts_empty_27, (created + 10) as u64)
                .expect_err("empty subpacket 27 must fail");
        assert!(
            err.to_string().contains("0x00"),
            "unexpected error: {err:#}"
        );

        // 2. Duplicate subpacket 3 ([100, 0]) -> rejected
        let mut hashed_dup_3 = encode_subpacket(2, &created.to_be_bytes());
        hashed_dup_3.extend_from_slice(&encode_subpacket(33, &fp_sub));
        hashed_dup_3.extend_from_slice(&encode_subpacket(3, &100u32.to_be_bytes()));
        hashed_dup_3.extend_from_slice(&encode_subpacket(3, &0u32.to_be_bytes()));
        let pkts_dup_3 = sign_cert(&hashed_dup_3)?;
        let err = verify_transferable_public_key_packets_raw_at(&pkts_dup_3, (created + 10) as u64)
            .expect_err("duplicate subpacket 3 must fail");
        assert!(
            err.to_string().contains("Duplicate sig expiration"),
            "unexpected error: {err:#}"
        );

        // 3. sig_creation_time < key_created -> rejected
        let mut hashed_early = encode_subpacket(2, &(created - 1).to_be_bytes());
        hashed_early.extend_from_slice(&encode_subpacket(33, &fp_sub));
        let pkts_early = sign_cert(&hashed_early)?;
        let err = verify_transferable_public_key_packets_raw_at(&pkts_early, (created + 10) as u64)
            .expect_err("sig creation before key creation must fail");
        assert!(
            err.to_string().contains("precedes key creation time"),
            "unexpected error: {err:#}"
        );

        Ok(())
    }

    #[test]
    fn test_openpgp_0x1f_direct_key_expiration_enforced() -> Result<()> {
        let signer = IdentityKeypair::test_ecdsa_p256_identity();
        let created: u32 = 1_700_000_000;
        let (pubkey_body, _, _, _) = build_pubkey_body(&signer, created)?;
        let fp = compute_v4_fingerprint(&pubkey_body);
        let mut packets = encode_packet(6, &pubkey_body);

        let mut fp_sub = vec![4u8];
        fp_sub.extend_from_slice(&fp);

        // 0x1F direct-key signature with key expiration = 50s
        let mut dk_hashed = encode_subpacket(2, &created.to_be_bytes());
        dk_hashed.extend_from_slice(&encode_subpacket(33, &fp_sub));
        dk_hashed.extend_from_slice(&encode_subpacket(9, &50u32.to_be_bytes()));
        let mut dk_hdr = vec![4, 0x1F, PGP_ALG_ECDSA, PGP_HASH_SHA256];
        dk_hdr.extend_from_slice(&(dk_hashed.len() as u16).to_be_bytes());
        dk_hdr.extend_from_slice(&dk_hashed);
        let mut dk_hi = Vec::new();
        dk_hi.push(0x99);
        dk_hi.extend_from_slice(&(pubkey_body.len() as u16).to_be_bytes());
        dk_hi.extend_from_slice(&pubkey_body);
        dk_hi.extend_from_slice(&dk_hdr);
        dk_hi.extend_from_slice(&[0x04, 0xFF]);
        dk_hi.extend_from_slice(&(dk_hdr.len() as u32).to_be_bytes());
        let dk_l16 = compute_left16(PGP_HASH_SHA256, &dk_hi)?;
        let dk_mpis = sign_openpgp_payload(
            &signer,
            PGP_ALG_ECDSA,
            SigningKeyAlgorithm::EcdsaP256Sha256,
            &dk_hi,
        )?;
        let mut dk_body = dk_hdr;
        dk_body.extend_from_slice(&0u16.to_be_bytes());
        dk_body.extend_from_slice(&dk_l16);
        dk_body.extend_from_slice(&dk_mpis);
        packets.extend_from_slice(&encode_packet(2, &dk_body));

        // Standard UID + 0x13 self-cert with NO key expiration
        let uid = b"Test Signer <test@example.com>";
        packets.extend_from_slice(&encode_packet(13, uid));
        let mut cert_hashed = encode_subpacket(2, &created.to_be_bytes());
        cert_hashed.extend_from_slice(&encode_subpacket(33, &fp_sub));
        let mut cert_hdr = vec![4, 0x13, PGP_ALG_ECDSA, PGP_HASH_SHA256];
        cert_hdr.extend_from_slice(&(cert_hashed.len() as u16).to_be_bytes());
        cert_hdr.extend_from_slice(&cert_hashed);
        let mut cert_hi = Vec::new();
        cert_hi.push(0x99);
        cert_hi.extend_from_slice(&(pubkey_body.len() as u16).to_be_bytes());
        cert_hi.extend_from_slice(&pubkey_body);
        cert_hi.push(0xB4);
        cert_hi.extend_from_slice(&(uid.len() as u32).to_be_bytes());
        cert_hi.extend_from_slice(uid);
        cert_hi.extend_from_slice(&cert_hdr);
        cert_hi.extend_from_slice(&[0x04, 0xFF]);
        cert_hi.extend_from_slice(&(cert_hdr.len() as u32).to_be_bytes());
        let cert_l16 = compute_left16(PGP_HASH_SHA256, &cert_hi)?;
        let cert_mpis = sign_openpgp_payload(
            &signer,
            PGP_ALG_ECDSA,
            SigningKeyAlgorithm::EcdsaP256Sha256,
            &cert_hi,
        )?;
        let mut cert_body = cert_hdr;
        cert_body.extend_from_slice(&0u16.to_be_bytes());
        cert_body.extend_from_slice(&cert_l16);
        cert_body.extend_from_slice(&cert_mpis);
        packets.extend_from_slice(&encode_packet(2, &cert_body));

        let verified =
            verify_transferable_public_key_packets_raw_at(&packets, (created + 100) as u64)?;
        assert!(
            verified.key_expired,
            "0x1F direct-key expiration must mark key_expired = true"
        );
        Ok(())
    }

    #[test]
    fn test_verify_appimage_authenticity_reader_at_ignores_wall_clock() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let appimage = tmp.path().join("clock.AppImage");
        let signer = IdentityKeypair::test_ecdsa_p256_identity();
        let key_created: u32 = 1_000;
        let key_exp: u32 = 500;
        build_synthetic_appimage_with_timestamp(&appimage, Some(&signer), Some(key_created))?;

        let (sig_key_span, orig_key_packets) = read_sig_key_packets(&appimage)?;
        let (_, pk_body, rest) = decode_packet(&orig_key_packets)?;
        let (_, uid_body, _) = decode_packet(rest)?;
        let fp = compute_v4_fingerprint(pk_body);
        let mut fp_sub = vec![4u8];
        fp_sub.extend_from_slice(&fp);

        // Rebuild .sig_key with a 500-second key expiration so it is valid at t=1200 and expired at t=1600
        // (and expired relative to wall clock in 2026).
        let mut cert_hashed = encode_subpacket(2, &key_created.to_be_bytes());
        cert_hashed.extend_from_slice(&encode_subpacket(9, &key_exp.to_be_bytes()));
        cert_hashed.extend_from_slice(&encode_subpacket(27, &[0x03]));
        cert_hashed.extend_from_slice(&encode_subpacket(33, &fp_sub));
        let mut cert_hdr = vec![4, 0x13, PGP_ALG_ECDSA, PGP_HASH_SHA256];
        cert_hdr.extend_from_slice(&(cert_hashed.len() as u16).to_be_bytes());
        cert_hdr.extend_from_slice(&cert_hashed);
        let mut hi = Vec::new();
        hi.push(0x99);
        hi.extend_from_slice(&(pk_body.len() as u16).to_be_bytes());
        hi.extend_from_slice(pk_body);
        hi.push(0xB4);
        hi.extend_from_slice(&(uid_body.len() as u32).to_be_bytes());
        hi.extend_from_slice(uid_body);
        hi.extend_from_slice(&cert_hdr);
        hi.extend_from_slice(&[0x04, 0xFF]);
        hi.extend_from_slice(&(cert_hdr.len() as u32).to_be_bytes());
        let l16 = compute_left16(PGP_HASH_SHA256, &hi)?;
        let mpis = sign_openpgp_payload(
            &signer,
            PGP_ALG_ECDSA,
            SigningKeyAlgorithm::EcdsaP256Sha256,
            &hi,
        )?;
        let mut cert_body = cert_hdr;
        cert_body.extend_from_slice(&0u16.to_be_bytes());
        cert_body.extend_from_slice(&l16);
        cert_body.extend_from_slice(&mpis);

        let mut pinned_pkts = encode_packet(6, pk_body);
        pinned_pkts.extend_from_slice(&encode_packet(13, uid_body));
        pinned_pkts.extend_from_slice(&encode_packet(2, &cert_body));
        patch_sig_key_packets(&appimage, sig_key_span, &pinned_pkts)?;

        // Re-sign detached signature over the updated .sig_key (zeroed during hashing, so actually unchanged)
        let bytes = std::fs::read(&appimage)?;
        let policy = TrustPolicy::PinnedOpenPgpKeys {
            armored_pubkeys: vec![ascii_armor("PGP PUBLIC KEY BLOCK", &pinned_pkts)],
            allowed_fingerprints: vec![hex::encode(fp)],
        };

        let report_valid = verify_appimage_authenticity_reader_at(
            std::io::Cursor::new(&bytes),
            bytes.len() as u64,
            &policy,
            1_200,
        )?;
        assert_eq!(
            report_valid.trust_status,
            TrustStatus::Trusted,
            "pinned key must be Trusted at t=1200 regardless of wall clock: {:?}",
            report_valid.diagnostics
        );

        let report_expired = verify_appimage_authenticity_reader_at(
            std::io::Cursor::new(&bytes),
            bytes.len() as u64,
            &policy,
            1_600,
        )?;
        assert_eq!(
            report_expired.trust_status,
            TrustStatus::Untrusted,
            "pinned key must be Untrusted at t=1600 once expired"
        );
        assert!(
            report_expired
                .diagnostics
                .iter()
                .any(|d| d.contains("expired")),
            "expected expiration diagnostic at t=1600, got: {:?}",
            report_expired.diagnostics
        );
        Ok(())
    }

    #[test]
    fn test_openpgp_duplicate_subpacket_27_rejected_on_0x1f_and_0x13() -> Result<()> {
        let signer = IdentityKeypair::test_ecdsa_p256_identity();
        let created: u32 = 1_700_000_000;
        let (pk_body, _, _, _) = build_pubkey_body(&signer, created)?;
        let fp = compute_v4_fingerprint(&pk_body);
        let mut fp_sub = vec![4u8];
        fp_sub.extend_from_slice(&fp);
        let uid = b"Test Signer <test@example.com>";

        let sign_sig = |sig_type: u8, hashed: &[u8]| -> Result<Vec<u8>> {
            let mut hdr = vec![4, sig_type, PGP_ALG_ECDSA, PGP_HASH_SHA256];
            hdr.extend_from_slice(&(hashed.len() as u16).to_be_bytes());
            hdr.extend_from_slice(hashed);
            let mut hi = Vec::new();
            hi.push(0x99);
            hi.extend_from_slice(&(pk_body.len() as u16).to_be_bytes());
            hi.extend_from_slice(&pk_body);
            if sig_type == 0x13 {
                hi.push(0xB4);
                hi.extend_from_slice(&(uid.len() as u32).to_be_bytes());
                hi.extend_from_slice(uid);
            }
            hi.extend_from_slice(&hdr);
            hi.extend_from_slice(&[0x04, 0xFF]);
            hi.extend_from_slice(&(hdr.len() as u32).to_be_bytes());
            let l16 = compute_left16(PGP_HASH_SHA256, &hi)?;
            let mpis = sign_openpgp_payload(
                &signer,
                PGP_ALG_ECDSA,
                SigningKeyAlgorithm::EcdsaP256Sha256,
                &hi,
            )?;
            let mut body = hdr;
            body.extend_from_slice(&0u16.to_be_bytes());
            body.extend_from_slice(&l16);
            body.extend_from_slice(&mpis);
            Ok(body)
        };

        let mut dup_27_hashed = encode_subpacket(2, &created.to_be_bytes());
        dup_27_hashed.extend_from_slice(&encode_subpacket(33, &fp_sub));
        dup_27_hashed.extend_from_slice(&encode_subpacket(27, &[0x03]));
        dup_27_hashed.extend_from_slice(&encode_subpacket(27, &[0x03]));

        // 1. Duplicate subpacket 27 on 0x13 self-certification
        let mut pkts_13 = encode_packet(6, &pk_body);
        pkts_13.extend_from_slice(&encode_packet(13, uid));
        pkts_13.extend_from_slice(&encode_packet(2, &sign_sig(0x13, &dup_27_hashed)?));
        let err_13 = verify_transferable_public_key_packets_raw_at(&pkts_13, (created + 10) as u64)
            .expect_err("duplicate subpacket 27 on 0x13 must be rejected");
        assert!(
            err_13
                .to_string()
                .contains("Duplicate key flags subpacket (27)"),
            "unexpected 0x13 error: {err_13:#}"
        );

        // 2. Duplicate subpacket 27 on 0x1F direct-key signature
        let mut valid_hashed = encode_subpacket(2, &created.to_be_bytes());
        valid_hashed.extend_from_slice(&encode_subpacket(33, &fp_sub));
        valid_hashed.extend_from_slice(&encode_subpacket(27, &[0x03]));

        let mut pkts_1f = encode_packet(6, &pk_body);
        pkts_1f.extend_from_slice(&encode_packet(2, &sign_sig(0x1F, &dup_27_hashed)?));
        pkts_1f.extend_from_slice(&encode_packet(13, uid));
        pkts_1f.extend_from_slice(&encode_packet(2, &sign_sig(0x13, &valid_hashed)?));
        let err_1f = verify_transferable_public_key_packets_raw_at(&pkts_1f, (created + 10) as u64)
            .expect_err("duplicate subpacket 27 on 0x1F must be rejected");
        assert!(
            err_1f
                .to_string()
                .contains("Duplicate key flags subpacket (27)"),
            "unexpected 0x1F error: {err_1f:#}"
        );
        Ok(())
    }

    #[test]
    fn test_openpgp_third_party_sha512_cert_without_issuer_skipped() -> Result<()> {
        let signer = IdentityKeypair::test_ecdsa_p256_identity();
        let created: u32 = 1_700_000_000;
        let (pk_body, _, _, _) = build_pubkey_body(&signer, created)?;
        let fp = compute_v4_fingerprint(&pk_body);
        let mut fp_sub = vec![4u8];
        fp_sub.extend_from_slice(&fp);
        let uid = b"Test Signer <test@example.com>";

        // Valid 0x13 self-certification
        let mut cert_hashed = encode_subpacket(2, &created.to_be_bytes());
        cert_hashed.extend_from_slice(&encode_subpacket(33, &fp_sub));
        cert_hashed.extend_from_slice(&encode_subpacket(27, &[0x03]));
        let mut cert_hdr = vec![4, 0x13, PGP_ALG_ECDSA, PGP_HASH_SHA256];
        cert_hdr.extend_from_slice(&(cert_hashed.len() as u16).to_be_bytes());
        cert_hdr.extend_from_slice(&cert_hashed);
        let mut hi = Vec::new();
        hi.push(0x99);
        hi.extend_from_slice(&(pk_body.len() as u16).to_be_bytes());
        hi.extend_from_slice(&pk_body);
        hi.push(0xB4);
        hi.extend_from_slice(&(uid.len() as u32).to_be_bytes());
        hi.extend_from_slice(uid);
        hi.extend_from_slice(&cert_hdr);
        hi.extend_from_slice(&[0x04, 0xFF]);
        hi.extend_from_slice(&(cert_hdr.len() as u32).to_be_bytes());
        let l16 = compute_left16(PGP_HASH_SHA256, &hi)?;
        let mpis = sign_openpgp_payload(
            &signer,
            PGP_ALG_ECDSA,
            SigningKeyAlgorithm::EcdsaP256Sha256,
            &hi,
        )?;
        let mut cert_body = cert_hdr;
        cert_body.extend_from_slice(&0u16.to_be_bytes());
        cert_body.extend_from_slice(&l16);
        cert_body.extend_from_slice(&mpis);

        // Third-party 0x10 certification with SHA-512 (hash_alg=10) and NO issuer subpacket
        let tp_hashed = encode_subpacket(2, &(created + 5).to_be_bytes());
        let mut tp_body = vec![4, 0x10, PGP_ALG_ECDSA, 10];
        tp_body.extend_from_slice(&(tp_hashed.len() as u16).to_be_bytes());
        tp_body.extend_from_slice(&tp_hashed);
        tp_body.extend_from_slice(&0u16.to_be_bytes());
        tp_body.extend_from_slice(&[0x12, 0x34]);
        tp_body.extend_from_slice(&[0x00, 0x08, 0x01]);

        let mut pkts = encode_packet(6, &pk_body);
        pkts.extend_from_slice(&encode_packet(13, uid));
        pkts.extend_from_slice(&encode_packet(2, &cert_body));
        pkts.extend_from_slice(&encode_packet(2, &tp_body));

        let verified = verify_transferable_public_key_packets_raw_at(&pkts, (created + 10) as u64)?;
        assert_eq!(verified.fingerprint, fp);
        Ok(())
    }

    #[test]
    fn test_openpgp_0x20_revocation_before_key_creation_rejected() -> Result<()> {
        let signer = IdentityKeypair::test_ecdsa_p256_identity();
        let created: u32 = 1_700_000_000;
        let (pk_body, _, _, _) = build_pubkey_body(&signer, created)?;
        let fp = compute_v4_fingerprint(&pk_body);
        let mut fp_sub = vec![4u8];
        fp_sub.extend_from_slice(&fp);
        let uid = b"Test Signer <test@example.com>";

        // Valid 0x13 self-certification
        let mut cert_hashed = encode_subpacket(2, &created.to_be_bytes());
        cert_hashed.extend_from_slice(&encode_subpacket(33, &fp_sub));
        let mut cert_hdr = vec![4, 0x13, PGP_ALG_ECDSA, PGP_HASH_SHA256];
        cert_hdr.extend_from_slice(&(cert_hashed.len() as u16).to_be_bytes());
        cert_hdr.extend_from_slice(&cert_hashed);
        let mut cert_hi = Vec::new();
        cert_hi.push(0x99);
        cert_hi.extend_from_slice(&(pk_body.len() as u16).to_be_bytes());
        cert_hi.extend_from_slice(&pk_body);
        cert_hi.push(0xB4);
        cert_hi.extend_from_slice(&(uid.len() as u32).to_be_bytes());
        cert_hi.extend_from_slice(uid);
        cert_hi.extend_from_slice(&cert_hdr);
        cert_hi.extend_from_slice(&[0x04, 0xFF]);
        cert_hi.extend_from_slice(&(cert_hdr.len() as u32).to_be_bytes());
        let cert_l16 = compute_left16(PGP_HASH_SHA256, &cert_hi)?;
        let cert_mpis = sign_openpgp_payload(
            &signer,
            PGP_ALG_ECDSA,
            SigningKeyAlgorithm::EcdsaP256Sha256,
            &cert_hi,
        )?;
        let mut cert_body = cert_hdr;
        cert_body.extend_from_slice(&0u16.to_be_bytes());
        cert_body.extend_from_slice(&cert_l16);
        cert_body.extend_from_slice(&cert_mpis);

        // 0x20 key revocation with rev_created = created - 1
        let mut rev_hashed = encode_subpacket(2, &(created - 1).to_be_bytes());
        rev_hashed.extend_from_slice(&encode_subpacket(33, &fp_sub));
        let mut rev_hdr = vec![4, 0x20, PGP_ALG_ECDSA, PGP_HASH_SHA256];
        rev_hdr.extend_from_slice(&(rev_hashed.len() as u16).to_be_bytes());
        rev_hdr.extend_from_slice(&rev_hashed);
        let mut rev_hi = Vec::new();
        rev_hi.push(0x99);
        rev_hi.extend_from_slice(&(pk_body.len() as u16).to_be_bytes());
        rev_hi.extend_from_slice(&pk_body);
        rev_hi.extend_from_slice(&rev_hdr);
        rev_hi.extend_from_slice(&[0x04, 0xFF]);
        rev_hi.extend_from_slice(&(rev_hdr.len() as u32).to_be_bytes());
        let rev_l16 = compute_left16(PGP_HASH_SHA256, &rev_hi)?;
        let rev_mpis = sign_openpgp_payload(
            &signer,
            PGP_ALG_ECDSA,
            SigningKeyAlgorithm::EcdsaP256Sha256,
            &rev_hi,
        )?;
        let mut rev_body = rev_hdr;
        rev_body.extend_from_slice(&0u16.to_be_bytes());
        rev_body.extend_from_slice(&rev_l16);
        rev_body.extend_from_slice(&rev_mpis);

        let mut pkts = encode_packet(6, &pk_body);
        pkts.extend_from_slice(&encode_packet(13, uid));
        pkts.extend_from_slice(&encode_packet(2, &cert_body));
        pkts.extend_from_slice(&encode_packet(2, &rev_body));

        let err = verify_transferable_public_key_packets_raw_at(&pkts, (created + 10) as u64)
            .expect_err("0x20 revocation preceding key creation time must be rejected");
        assert!(
            err.to_string().contains("precedes key creation time"),
            "unexpected error: {err:#}"
        );
        Ok(())
    }

    #[test]
    fn test_ascii_dearmor_rejects_non_key_value_armor_header() {
        let valid_header = ascii_armor("PGP SIGNATURE", b"hello").replacen(
            "\n\n",
            "\nVersion: CroRust Test\nComment: ok\n\n",
            1,
        );
        assert_eq!(
            ascii_dearmor(&valid_header, "PGP SIGNATURE").expect("valid RFC 4880 header"),
            b"hello"
        );

        let smuggled = ascii_armor("PGP SIGNATURE", b"hello").replacen(
            "\n\n",
            "\narbitrary smuggled line\n\n",
            1,
        );
        let err = ascii_dearmor(&smuggled, "PGP SIGNATURE")
            .expect_err("non Key: Value armor header must be rejected");
        assert!(
            err.to_string()
                .contains("Invalid RFC 4880 ASCII armor header"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn test_encode_subpacket_5byte_and_mpi_overflow_guard() {
        let big_payload = vec![0x42u8; 9000];
        let encoded = encode_subpacket(11, &big_payload);
        assert_eq!(encoded[0], 0xFF);
        let len = u32::from_be_bytes([encoded[1], encoded[2], encoded[3], encoded[4]]) as usize;
        assert_eq!(len, 1 + big_payload.len());
        assert_eq!(encoded[5], 11);

        let too_big_mpi = vec![0xFFu8; 8192];
        assert!(
            encode_mpi(&too_big_mpi).is_err(),
            "MPI > 8191 bytes must fail closed instead of overflowing u16 bit length"
        );
    }
}
