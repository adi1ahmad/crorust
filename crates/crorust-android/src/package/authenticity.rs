use anyhow::{Context, Result};
use crorust_common::archive_directory::CentralDirectoryLocator;
use crorust_common::identity_keypair::{verify_rsa_pkcs1_sha256, IdentityKeypair};
use rasn_pkix::{Certificate, SubjectPublicKeyInfo};
use rayon::prelude::*;
use sha2::{Digest as _, Sha256};
use std::fs::File;
use std::io::{BufReader, Cursor, Read, Seek, SeekFrom, Write};
use std::path::Path;

pub const APK_SIGNING_BLOCK_MAGIC: &[u8] = b"APK Sig Block 42";
pub const APK_SIGNING_BLOCK_V2_ID: u32 = 0x7109871a;
pub const APK_SIGNING_BLOCK_V3_ID: u32 = 0xf05368c0;
pub const APK_SIGNING_BLOCK_V4_ID: u32 = 0x42726577;
pub const RSA_PKCS1V15_SHA2_256: u32 = 0x0103;
pub const MAX_CHUNK_SIZE: usize = 1024 * 1024;
pub const CHUNK_DIGEST_PREFIX: u8 = 0xa5;
pub const MERKLE_ROOT_PREFIX: u8 = 0x5a;

#[inline]
fn read_u32_le(r: &mut impl Read) -> Result<u32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}

#[inline]
fn read_u64_le(r: &mut impl Read) -> Result<u64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    Ok(u64::from_le_bytes(b))
}

#[inline]
fn write_u32_le(w: &mut impl Write, val: u32) -> Result<()> {
    w.write_all(&val.to_le_bytes())?;
    Ok(())
}

#[inline]
fn write_u64_le(w: &mut impl Write, val: u64) -> Result<()> {
    w.write_all(&val.to_le_bytes())?;
    Ok(())
}

const STREAM_BATCH_CHUNKS: usize = 16;

#[inline]
fn hash_single_chunk(chunk_data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([CHUNK_DIGEST_PREFIX]);
    let size_le = (chunk_data.len() as u32).to_le_bytes();
    hasher.update(size_le);
    hasher.update(chunk_data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&hasher.finalize());
    out
}

fn hash_section_streaming<R: Read + Seek>(
    r: &mut R,
    start_offset: u64,
    total_length: u64,
    digests: &mut Vec<[u8; 32]>,
) -> Result<()> {
    r.seek(SeekFrom::Start(start_offset))?;
    let mut remaining = total_length;

    while remaining > 0 {
        let batch_size = ((STREAM_BATCH_CHUNKS * MAX_CHUNK_SIZE) as u64).min(remaining) as usize;
        let mut batch_buffer = vec![0u8; batch_size];
        r.read_exact(&mut batch_buffer)?;
        remaining -= batch_size as u64;

        let batch_slices: Vec<&[u8]> = batch_buffer.chunks(MAX_CHUNK_SIZE).collect();
        let batch_digests: Vec<[u8; 32]> = batch_slices
            .par_iter()
            .map(|chunk| hash_single_chunk(chunk))
            .collect();
        digests.extend(batch_digests);
    }

    Ok(())
}

pub fn compute_apk_digest_parallel<R: Read + Seek>(
    r: &mut R,
    signing_block_start: u64,
    central_directory_start: u64,
    end_of_central_dir_start: u64,
) -> Result<[u8; 32]> {
    let mut chunk_digests: Vec<[u8; 32]> = Vec::new();

    // 1. Process Section 1: 0 .. signing_block_start
    hash_section_streaming(r, 0, signing_block_start, &mut chunk_digests)?;

    // 2. Process Section 2: central_directory_start .. end_of_central_dir_start
    let cd_length = end_of_central_dir_start
        .checked_sub(central_directory_start)
        .context("Invalid central directory bounds")?;
    hash_section_streaming(r, central_directory_start, cd_length, &mut chunk_digests)?;

    // 3. Process Section 3: End of Central Directory record with patched CD offset
    r.seek(SeekFrom::Start(end_of_central_dir_start))?;
    let mut eocd_record = Vec::new();
    r.read_to_end(&mut eocd_record)?;
    if eocd_record.len() >= 20 {
        let mut eocd_cursor = Cursor::new(&mut eocd_record);
        eocd_cursor.seek(SeekFrom::Start(16))?;
        let sb_start_u32 = u32::try_from(signing_block_start)
            .context("APK exceeds ZIP32 4 GiB limit (signing_block_start > u32::MAX)")?;
        write_u32_le(&mut eocd_cursor, sb_start_u32)?;
    }

    for chunk in eocd_record.chunks(MAX_CHUNK_SIZE) {
        chunk_digests.push(hash_single_chunk(chunk));
    }

    // 4. Compute Top-Level Merkle Root
    let mut root_hasher = Sha256::new();
    root_hasher.update([MERKLE_ROOT_PREFIX]);
    let count_le = (chunk_digests.len() as u32).to_le_bytes();
    root_hasher.update(count_le);
    for sub_digest in &chunk_digests {
        root_hasher.update(sub_digest);
    }

    let mut merkle_root = [0u8; 32];
    merkle_root.copy_from_slice(&root_hasher.finalize());
    Ok(merkle_root)
}

/// Signs an APK with **both** v1 (JAR signing in `META-INF/` with `X-Android-APK-Signed: 2`)
/// and v2 (APK Signature Scheme v2 in `APK Sig Block 42`), supporting Android 5.0 (API 21)
/// through Android 15+ (API 35+).
pub fn sign_apk_file(target_path: &Path, identity: Option<&IdentityKeypair>) -> Result<()> {
    let keypair = identity.unwrap_or_else(|| IdentityKeypair::debug_identity());
    crate::package::jar_sign::inject_v1_jar_signature(target_path, keypair, true)?;
    sign_apk_v2_only(target_path, Some(keypair))
}

/// Applies APK Signature Scheme v2 (`APK Sig Block 42`) to an already-finalized APK archive.
/// Callers that already wrote v1 `META-INF/*` entries (such as `finalize_apk` and `repackage_libs`)
/// call this directly to avoid rewriting the ZIP archive a second time.
pub fn sign_apk_v2_only(target_path: &Path, identity: Option<&IdentityKeypair>) -> Result<()> {
    let keypair = identity.unwrap_or_else(|| IdentityKeypair::debug_identity());

    let mut apk_reader = BufReader::new(File::open(target_path).with_context(|| {
        format!(
            "Failed to open APK for signing: `{}`",
            target_path.display()
        )
    })?);
    let envelope = inspect_signing_block_envelope(&mut apk_reader)?;
    let file_digest = compute_apk_digest_parallel(
        &mut apk_reader,
        envelope.sb_start,
        envelope.cd_start,
        envelope.cde_start,
    )?;

    let mut signing_block_buffer = Vec::new();
    let mut block_cursor = Cursor::new(&mut signing_block_buffer);
    emit_signing_block(&mut block_cursor, file_digest, keypair)?;

    let parent_dir = target_path.parent().unwrap_or_else(|| Path::new("."));
    let temp_apk_path = parent_dir.join(format!(
        ".tmp-sealed-{}-{}",
        std::process::id(),
        target_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("app.apk")
    ));

    let stream_job: Result<()> = (|| {
        let mut sink = std::io::BufWriter::new(File::create(&temp_apk_path)?);

        apk_reader.seek(SeekFrom::Start(0))?;
        let mut p1 = (&mut apk_reader).take(envelope.sb_start);
        std::io::copy(&mut p1, &mut sink)?;

        sink.write_all(&signing_block_buffer)?;

        let new_cd_offset = sink.stream_position()?;
        apk_reader.seek(SeekFrom::Start(envelope.cd_start))?;
        let cd_total_size = envelope
            .cde_start
            .checked_sub(envelope.cd_start)
            .context("Malformed ZIP: cde_start precedes cd_start")?;
        let mut p2 = (&mut apk_reader).take(cd_total_size);
        std::io::copy(&mut p2, &mut sink)?;

        let new_cde_offset = sink.stream_position()?;
        apk_reader.seek(SeekFrom::Start(envelope.cde_start))?;
        std::io::copy(&mut apk_reader, &mut sink)?;

        sink.seek(SeekFrom::Start(new_cde_offset + 16))?;
        let new_cd_u32 = u32::try_from(new_cd_offset)
            .context("Signed APK exceeds ZIP32 4 GiB limit (new_cd_offset > u32::MAX)")?;
        write_u32_le(&mut sink, new_cd_u32)?;
        sink.flush()?;
        Ok(())
    })();

    if let Err(err) = stream_job {
        let _ = std::fs::remove_file(&temp_apk_path);
        return Err(err).context("Failed streaming signed APK contents");
    }

    if let Err(err) = crorust_common::fs::atomic_replace_file(&temp_apk_path, target_path) {
        let _ = std::fs::remove_file(&temp_apk_path);
        return Err(err).context("Failed atomic replacement of signed APK");
    }

    Ok(())
}

pub fn verify_apk_signature(path: &Path) -> Result<Vec<Certificate>> {
    let mut reader = BufReader::new(File::open(path)?);
    let env_meta = inspect_signing_block_envelope(&mut reader)?;
    let mut found_v2 = None;
    for rec in &env_meta.blocks {
        if rec.id == APK_SIGNING_BLOCK_V2_ID {
            found_v2 = Some(*rec);
            break;
        }
    }
    let target_v2 = if let Some(rec) = found_v2 {
        reader.seek(SeekFrom::Start(rec.start))?;
        read_v2_signature_block(&mut reader)?
    } else {
        anyhow::bail!("no APK v2 signing block found in package");
    };

    let expected_hash = compute_apk_digest_parallel(
        &mut reader,
        env_meta.sb_start,
        env_meta.cd_start,
        env_meta.cde_start,
    )?;
    anyhow::ensure!(
        !target_v2.signers.is_empty(),
        "APK v2 signature block contains zero signers"
    );

    let mut certs = Vec::new();

    for signer_item in &target_v2.signers {
        anyhow::ensure!(
            !signer_item.signatures.is_empty(),
            "found no signatures in APK v2 signer"
        );
        for sig_item in &signer_item.signatures {
            anyhow::ensure!(
                sig_item.algorithm == RSA_PKCS1V15_SHA2_256,
                "unsupported signature algorithm 0x{:x}",
                sig_item.algorithm
            );
            let spki: SubjectPublicKeyInfo = rasn::der::decode(&signer_item.public_key)
                .map_err(|e| anyhow::anyhow!("failed decoding APK v2 signer SPKI: {e}"))?;
            verify_rsa_pkcs1_sha256(
                spki.subject_public_key.as_raw_slice(),
                &signer_item.signed_data,
                &sig_item.signature,
            )?;
        }

        let mut data_slice = Cursor::new(&signer_item.signed_data[..]);
        let parsed_data = read_signed_data_payload(&mut data_slice)?;
        anyhow::ensure!(
            !parsed_data.digests.is_empty(),
            "found no digests in APK v2 signed data"
        );
        for (algo_id, d_bytes) in &parsed_data.digests {
            anyhow::ensure!(
                *algo_id == RSA_PKCS1V15_SHA2_256,
                "unsupported digest algorithm 0x{:x}",
                algo_id
            );
            anyhow::ensure!(
                d_bytes.as_slice() == expected_hash,
                "APK v2 signature hash mismatch"
            );
        }
        anyhow::ensure!(
            !parsed_data.certificates.is_empty(),
            "found no X.509 certificates in APK v2 signed data"
        );
        for (idx, der) in parsed_data.certificates.iter().enumerate() {
            let c = rasn::der::decode::<Certificate>(der)
                .map_err(|e| anyhow::anyhow!("failed decoding X.509 certificate: {e}"))?;
            if idx == 0 {
                let cert_spki_der =
                    rasn::der::encode(&c.tbs_certificate.subject_public_key_info)
                        .map_err(|e| anyhow::anyhow!("failed encoding certificate SPKI: {e}"))?;
                anyhow::ensure!(
                    cert_spki_der == signer_item.public_key,
                    "APK v2 security violation: first certificate SPKI does not match signer public key"
                );
            }
            certs.push(c);
        }
    }

    // If v1 JAR signature metadata is present, verify its integrity and signer consistency
    // alongside v2 so stale or tampered META-INF entries cannot go undetected.
    let has_v1 = File::open(path)
        .ok()
        .and_then(|f| zip::ZipArchive::new(f).ok())
        .map(|mut a| a.by_name("META-INF/MANIFEST.MF").is_ok())
        .unwrap_or(false);
    if has_v1 {
        verify_v1_matches_v2(path, &certs)?;
    }

    Ok(certs)
}

/// Strictly verifies that an APK carries **both** a valid v1 JAR signature (with
/// `X-Android-APK-Signed: 2` downgrade protection) and a valid v2 APK Signing Block,
/// signed by the exact same X.509 certificate.
pub fn verify_apk_v1_and_v2(path: &Path) -> Result<Vec<Certificate>> {
    let v2_certs = verify_apk_signature(path)?;
    verify_v1_matches_v2(path, &v2_certs)?;
    Ok(v2_certs)
}

fn verify_v1_matches_v2(path: &Path, v2_certs: &[Certificate]) -> Result<()> {
    let v1 = crate::package::jar_sign::verify_jar_signature_archive(path)?;
    anyhow::ensure!(
        v1.x_android_apk_signed.contains(&2),
        "APK v1 CERT.SF missing `X-Android-APK-Signed: 2` downgrade protection header"
    );
    let first_v2_der = v2_certs
        .first()
        .map(|c| {
            rasn::der::encode(c)
                .map_err(|e| anyhow::anyhow!("failed DER-encoding v2 certificate: {e}"))
        })
        .transpose()?
        .context("APK v2 signature contains no certificates")?;
    anyhow::ensure!(
        v1.certificate_der == first_v2_der,
        "APK v1 signer certificate does not match APK v2 signer certificate"
    );
    Ok(())
}

#[derive(Debug, Default)]
pub struct SigningEnvelopeMetadata {
    pub blocks: Vec<AuxiliarySigningRecord>,
    pub sb_start: u64,
    pub cd_start: u64,
    pub cde_start: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct AuxiliarySigningRecord {
    pub id: u32,
    pub start: u64,
}

pub fn inspect_signing_block_envelope<R: Read + Seek>(
    r: &mut R,
) -> Result<SigningEnvelopeMetadata> {
    let zip_loc = CentralDirectoryLocator::new(r)?;
    let mut meta = SigningEnvelopeMetadata {
        cde_start: zip_loc.cde_start,
        cd_start: zip_loc.cd_start,
        ..Default::default()
    };
    if meta.cd_start < 24 {
        meta.sb_start = meta.cd_start;
        return Ok(meta);
    }
    r.seek(SeekFrom::Start(meta.cd_start - 24))?;
    let mut block_size_remaining = read_u64_le(r)?;
    let mut magic_token = [0u8; 16];
    r.read_exact(&mut magic_token)?;
    if magic_token != APK_SIGNING_BLOCK_MAGIC {
        meta.sb_start = meta.cd_start;
        return Ok(meta);
    }
    anyhow::ensure!(
        block_size_remaining >= 24 && block_size_remaining <= meta.cd_start,
        "Malformed APK Signing Block: size {} out of range (cd_start={})",
        block_size_remaining,
        meta.cd_start
    );
    let block_payload_start = meta.cd_start - block_size_remaining;
    meta.sb_start = block_payload_start
        .checked_sub(8)
        .context("Malformed APK Signing Block: start offset underflow")?;

    // Verify leading uint64 size_of_block matches trailing uint64 size_of_block (APK v2 spec)
    r.seek(SeekFrom::Start(meta.sb_start))?;
    let leading_block_size = read_u64_le(r)?;
    anyhow::ensure!(
        leading_block_size == block_size_remaining,
        "Malformed APK Signing Block: leading size ({leading_block_size}) != trailing size ({block_size_remaining})"
    );

    let mut current_offset = block_payload_start;
    while block_size_remaining > 24 {
        let entry_length = read_u64_le(r)?;
        anyhow::ensure!(
            entry_length >= 4,
            "Malformed APK Signing Block: pair length ({entry_length}) < 4"
        );
        let pair_total = entry_length
            .checked_add(8)
            .context("Malformed APK Signing Block: pair length overflow")?;
        let next_remaining = block_size_remaining
            .checked_sub(pair_total)
            .context("Malformed APK Signing Block: pair length exceeds remaining_size")?;
        anyhow::ensure!(
            next_remaining >= 24,
            "Malformed APK Signing Block: pair overruns 24-byte footer"
        );
        let next_offset = current_offset
            .checked_add(pair_total)
            .context("Malformed APK Signing Block: pair seek offset overflow")?;

        let entry_id = read_u32_le(r)?;
        meta.blocks.push(AuxiliarySigningRecord {
            id: entry_id,
            start: current_offset + 12,
        });
        current_offset = r.seek(SeekFrom::Start(next_offset))?;
        block_size_remaining = next_remaining;
    }
    anyhow::ensure!(
        block_size_remaining == 24,
        "Malformed APK Signing Block: trailing bytes mismatch ({block_size_remaining})"
    );
    Ok(meta)
}

pub fn emit_signing_block<W: Write + Seek>(
    w: &mut W,
    hash: [u8; 32],
    keypair: &IdentityKeypair,
) -> Result<()> {
    let mut payload = Vec::new();
    build_apk_v2_signature_block(hash, keypair, &mut payload)?;
    let total_size = payload.len() as u64 + 36;
    write_u64_le(w, total_size)?;
    write_u64_le(w, payload.len() as u64 + 4)?;
    write_u32_le(w, APK_SIGNING_BLOCK_V2_ID)?;
    w.write_all(&payload)?;
    write_u64_le(w, total_size)?;
    w.write_all(APK_SIGNING_BLOCK_MAGIC)?;
    Ok(())
}

struct ParsedSignedData {
    pub certificates: Vec<Vec<u8>>,
    pub digests: Vec<(u32, Vec<u8>)>,
}

struct ParsedSigner {
    pub signed_data: Vec<u8>,
    pub signatures: Vec<ParsedSig>,
    pub public_key: Vec<u8>,
}

struct ParsedSig {
    pub algorithm: u32,
    pub signature: Vec<u8>,
}

struct ParsedV2Block {
    pub signers: Vec<ParsedSigner>,
}

const MAX_APK_V2_FIELD_BYTES: usize = 16 * 1024 * 1024;

fn read_bounded_bytes<R: Read>(
    r: &mut R,
    len: u32,
    max_allowed: usize,
    label: &str,
) -> Result<Vec<u8>> {
    let n = len as usize;
    anyhow::ensure!(
        n <= max_allowed && n <= MAX_APK_V2_FIELD_BYTES,
        "Malformed APK v2 {label}: length {n} exceeds bound {max_allowed}"
    );
    let mut buf = vec![0u8; n];
    r.read_exact(&mut buf)?;
    Ok(buf)
}

fn read_v2_signature_block<R: Read>(r: &mut R) -> Result<ParsedV2Block> {
    let mut signers = Vec::new();
    let mut remaining = read_u32_le(r)? as u64;
    while remaining > 0 {
        let signer_length = read_u32_le(r)?;
        remaining = remaining
            .checked_sub((signer_length as u64).saturating_add(4))
            .context("Malformed APK v2 block: signer_size exceeds remaining_size")?;
        let mut signer_rem = signer_length as usize;

        let data_len = read_u32_le(r)?;
        signer_rem = signer_rem
            .checked_sub(4)
            .context("Malformed APK v2 block: truncated signed_data length")?;
        let signed_data = read_bounded_bytes(r, data_len, signer_rem, "signed_data")?;
        signer_rem -= signed_data.len();

        let mut signatures = Vec::new();
        let mut sigs_remaining = read_u32_le(r)?;
        signer_rem = signer_rem
            .checked_sub(4)
            .and_then(|rem| rem.checked_sub(sigs_remaining as usize))
            .context("Malformed APK v2 block: signatures sequence exceeds signer_size")?;
        while sigs_remaining > 0 {
            let single_sig_len = read_u32_le(r)?;
            sigs_remaining = sigs_remaining
                .checked_sub(single_sig_len.saturating_add(4))
                .context("Malformed APK v2 block: sig_size exceeds remaining_sig_size")?;
            let algorithm = read_u32_le(r)?;
            let raw_sig_len = read_u32_le(r)?;
            let max_sig = (single_sig_len as usize)
                .checked_sub(8)
                .context("Malformed APK v2 block: single_sig_len < 8")?;
            anyhow::ensure!(
                raw_sig_len as usize == max_sig,
                "Malformed APK v2 block: signature length ({raw_sig_len}) != enclosing record ({max_sig})"
            );
            let signature = read_bounded_bytes(r, raw_sig_len, max_sig, "signature")?;
            signatures.push(ParsedSig {
                algorithm,
                signature,
            });
        }

        let key_len = read_u32_le(r)?;
        signer_rem = signer_rem
            .checked_sub(4)
            .context("Malformed APK v2 block: truncated public_key length")?;
        anyhow::ensure!(
            key_len as usize == signer_rem,
            "Malformed APK v2 block: public_key length ({key_len}) != remaining signer bytes ({signer_rem})"
        );
        let public_key = read_bounded_bytes(r, key_len, signer_rem, "public_key")?;

        signers.push(ParsedSigner {
            signed_data,
            signatures,
            public_key,
        });
    }
    Ok(ParsedV2Block { signers })
}

fn read_signed_data_payload<R: Read>(r: &mut R) -> Result<ParsedSignedData> {
    let mut digests = Vec::new();
    let mut certificates = Vec::new();

    let mut remaining_digests = read_u32_le(r)?;
    while remaining_digests > 0 {
        let entry_len = read_u32_le(r)?;
        remaining_digests = remaining_digests
            .checked_sub(entry_len.saturating_add(4))
            .context("Malformed APK v2 SignedData: digest length overflow")?;
        let algorithm = read_u32_le(r)?;
        let digest_len = read_u32_le(r)?;
        let max_digest = (entry_len as usize)
            .checked_sub(8)
            .context("Malformed APK v2 SignedData: digest entry_len < 8")?;
        anyhow::ensure!(
            digest_len as usize == max_digest,
            "Malformed APK v2 SignedData: digest length ({digest_len}) != enclosing record ({max_digest})"
        );
        let digest = read_bounded_bytes(r, digest_len, max_digest, "digest")?;
        digests.push((algorithm, digest));
    }

    let mut remaining_certs = read_u32_le(r)?;
    while remaining_certs > 0 {
        let cert_entry_len = read_u32_le(r)?;
        let max_cert = remaining_certs as usize;
        remaining_certs = remaining_certs
            .checked_sub(cert_entry_len.saturating_add(4))
            .context("Malformed APK v2 SignedData: cert length overflow")?;
        let cert = read_bounded_bytes(r, cert_entry_len, max_cert, "certificate")?;
        certificates.push(cert);
    }

    Ok(ParsedSignedData {
        certificates,
        digests,
    })
}

fn build_apk_v2_signature_block(
    hash: [u8; 32],
    keypair: &IdentityKeypair,
    destination: &mut Vec<u8>,
) -> Result<()> {
    let cert_der = &keypair.certificate_chain_der;

    let mut signed_data = Vec::new();
    let digest_entry_size = 4 + 4 + 32;
    write_u32_le(&mut signed_data, digest_entry_size + 4)?;
    write_u32_le(&mut signed_data, digest_entry_size)?;
    write_u32_le(&mut signed_data, RSA_PKCS1V15_SHA2_256)?;
    write_u32_le(&mut signed_data, 32)?;
    signed_data.write_all(&hash)?;

    write_u32_le(&mut signed_data, (cert_der.len() + 4) as u32)?;
    write_u32_le(&mut signed_data, cert_der.len() as u32)?;
    signed_data.write_all(cert_der)?;

    write_u32_le(&mut signed_data, 0)?;

    let signature = keypair
        .sign_payload_digest(&signed_data)
        .context("failed to compute RSA signature over APK signed data")?;
    let pubkey_der = keypair.spki_der();

    let mut signer_bytes = Vec::new();
    write_u32_le(&mut signer_bytes, signed_data.len() as u32)?;
    signer_bytes.write_all(&signed_data)?;

    let sig_entry_size = 4 + 4 + signature.len() as u32;
    write_u32_le(&mut signer_bytes, sig_entry_size + 4)?;
    write_u32_le(&mut signer_bytes, sig_entry_size)?;
    write_u32_le(&mut signer_bytes, RSA_PKCS1V15_SHA2_256)?;
    write_u32_le(&mut signer_bytes, signature.len() as u32)?;
    signer_bytes.write_all(&signature)?;

    write_u32_le(&mut signer_bytes, pubkey_der.len() as u32)?;
    signer_bytes.write_all(pubkey_der)?;

    write_u32_le(destination, signer_bytes.len() as u32 + 4)?;
    write_u32_le(destination, signer_bytes.len() as u32)?;
    destination.write_all(&signer_bytes)?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_read_v2_signature_block_rejects_oversized_length_prefix() {
        // Construct a signer sequence where `data_len` is 0x7FFF_FFFF (far larger than signer_length = 16).
        let mut buf = Vec::new();
        write_u32_le(&mut buf, 20).unwrap(); // remaining = 20
        write_u32_le(&mut buf, 16).unwrap(); // signer_length = 16
        write_u32_le(&mut buf, 0x7FFF_FFFF).unwrap(); // bogus data_len
        buf.extend_from_slice(&[0u8; 12]);

        let err = read_v2_signature_block(&mut Cursor::new(&buf))
            .err()
            .expect("must reject oversized data_len without OOM");
        assert!(
            err.to_string().contains("exceeds bound"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_apk_v2_rejects_mismatched_certificate_spki() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let raw_apk = dir.path().join("raw.apk");
        {
            let file = std::fs::File::create(&raw_apk)?;
            let mut zip = zip::ZipWriter::new(file);
            zip.start_file("AndroidManifest.xml", zip::write::FileOptions::default())?;
            zip.write_all(b"manifest")?;
            zip.finish()?;
        }

        let key_a = IdentityKeypair::default_debug()?;
        let signed_apk = dir.path().join("signed.apk");
        std::fs::copy(&raw_apk, &signed_apk)?;
        sign_apk_file(&signed_apk, Some(&key_a))?;

        // Sanity check: valid APK verifies cleanly
        let certs = verify_apk_signature(&signed_apk)?;
        assert_eq!(certs.len(), 1);

        // Clone the certificate and mutate its SPKI bitstring so its SPKI differs from key_a
        let mut spoofed_cert = key_a.x509_certificate().clone();
        let mut spk_bytes = spoofed_cert
            .tbs_certificate
            .subject_public_key_info
            .subject_public_key
            .as_raw_slice()
            .to_vec();
        spk_bytes[0] ^= 0xFF;
        spoofed_cert
            .tbs_certificate
            .subject_public_key_info
            .subject_public_key = rasn::types::BitString::from_vec(spk_bytes);
        let cert_b_der = rasn::der::encode(&spoofed_cert)
            .map_err(|e| anyhow::anyhow!("encode spoofed cert: {e}"))?;

        let apk_bytes = std::fs::read(&raw_apk)?;
        let mut cursor = Cursor::new(&apk_bytes);
        let meta = inspect_signing_block_envelope(&mut cursor)?;
        let hash =
            compute_apk_digest_parallel(&mut cursor, meta.sb_start, meta.cd_start, meta.cde_start)?;

        // Build forged v2 payload: spoofed cert inside signed_data, signed by key_a, public_key = key_a
        let mut signed_data = Vec::new();
        write_u32_le(&mut signed_data, 44)?;
        write_u32_le(&mut signed_data, 40)?;
        write_u32_le(&mut signed_data, RSA_PKCS1V15_SHA2_256)?;
        write_u32_le(&mut signed_data, 32)?;
        signed_data.write_all(&hash)?;
        write_u32_le(&mut signed_data, (cert_b_der.len() + 4) as u32)?;
        write_u32_le(&mut signed_data, cert_b_der.len() as u32)?;
        signed_data.write_all(&cert_b_der)?;
        write_u32_le(&mut signed_data, 0)?;

        let sig = key_a.sign_payload_digest(&signed_data)?;
        let pub_a = key_a.spki_der();
        let mut signer_bytes = Vec::new();
        write_u32_le(&mut signer_bytes, signed_data.len() as u32)?;
        signer_bytes.write_all(&signed_data)?;
        let sig_entry_size = 8 + sig.len() as u32;
        write_u32_le(&mut signer_bytes, sig_entry_size + 4)?;
        write_u32_le(&mut signer_bytes, sig_entry_size)?;
        write_u32_le(&mut signer_bytes, RSA_PKCS1V15_SHA2_256)?;
        write_u32_le(&mut signer_bytes, sig.len() as u32)?;
        signer_bytes.write_all(&sig)?;
        write_u32_le(&mut signer_bytes, pub_a.len() as u32)?;
        signer_bytes.write_all(pub_a)?;

        let mut payload = Vec::new();
        write_u32_le(&mut payload, signer_bytes.len() as u32 + 4)?;
        write_u32_le(&mut payload, signer_bytes.len() as u32)?;
        payload.write_all(&signer_bytes)?;

        let mut forged = Vec::new();
        forged.extend_from_slice(&apk_bytes[..meta.cd_start as usize]);
        let total_size = payload.len() as u64 + 36;
        write_u64_le(&mut forged, total_size)?;
        write_u64_le(&mut forged, payload.len() as u64 + 4)?;
        write_u32_le(&mut forged, APK_SIGNING_BLOCK_V2_ID)?;
        forged.write_all(&payload)?;
        write_u64_le(&mut forged, total_size)?;
        forged.write_all(APK_SIGNING_BLOCK_MAGIC)?;

        let new_cd_start = forged.len() as u32;
        forged.extend_from_slice(&apk_bytes[meta.cd_start as usize..]);
        let new_eocd_pos = forged.len() - (apk_bytes.len() - meta.cde_start as usize);
        forged[new_eocd_pos + 16..new_eocd_pos + 20].copy_from_slice(&new_cd_start.to_le_bytes());

        let forged_path = dir.path().join("forged.apk");
        std::fs::write(&forged_path, &forged)?;

        let err = verify_apk_signature(&forged_path)
            .expect_err("must reject APK v2 where certificates[0] SPKI != signer public_key");
        assert!(err.to_string().contains("SPKI"), "unexpected error: {err}");
        Ok(())
    }

    #[test]
    fn test_verify_apk_signature_rejects_zero_signers_and_mismatched_envelope() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let base_apk = dir.path().join("base.apk");
        {
            let file = File::create(&base_apk)?;
            let mut zip = zip::ZipWriter::new(file);
            zip.start_file("AndroidManifest.xml", zip::write::FileOptions::default())?;
            zip.write_all(b"dummy")?;
            zip.finish()?;
        }
        let apk_bytes = std::fs::read(&base_apk)?;
        let meta = inspect_signing_block_envelope(&mut Cursor::new(&apk_bytes))?;

        // 1. Empty signers sequence (len = 0) must be rejected
        let payload = 0u32.to_le_bytes();
        let mut zero_signers = Vec::new();
        zero_signers.extend_from_slice(&apk_bytes[..meta.cd_start as usize]);
        let total_size = payload.len() as u64 + 36;
        write_u64_le(&mut zero_signers, total_size)?;
        write_u64_le(&mut zero_signers, payload.len() as u64 + 4)?;
        write_u32_le(&mut zero_signers, APK_SIGNING_BLOCK_V2_ID)?;
        zero_signers.write_all(&payload)?;
        write_u64_le(&mut zero_signers, total_size)?;
        zero_signers.write_all(APK_SIGNING_BLOCK_MAGIC)?;
        let new_cd_start = zero_signers.len() as u32;
        zero_signers.extend_from_slice(&apk_bytes[meta.cd_start as usize..]);
        let new_eocd_pos = zero_signers.len() - (apk_bytes.len() - meta.cde_start as usize);
        zero_signers[new_eocd_pos + 16..new_eocd_pos + 20]
            .copy_from_slice(&new_cd_start.to_le_bytes());

        let zero_path = dir.path().join("zero_signers.apk");
        std::fs::write(&zero_path, &zero_signers)?;
        let err = verify_apk_signature(&zero_path)
            .expect_err("APK v2 block with zero signers must be rejected");
        assert!(
            err.to_string().contains("zero signers"),
            "unexpected error: {err}"
        );

        // 2. Leading size != trailing size must be rejected
        let mut bad_leading = zero_signers.clone();
        let sb_start = meta.cd_start as usize;
        bad_leading[sb_start..sb_start + 8].copy_from_slice(&(total_size + 8).to_le_bytes());
        let err = inspect_signing_block_envelope(&mut Cursor::new(&bad_leading))
            .expect_err("mismatched leading vs trailing block size must fail");
        assert!(
            err.to_string().contains("leading size"),
            "unexpected error: {err}"
        );

        // 3. Pair length overflow (u64::MAX - 4) must fail cleanly without panic
        let mut bad_pair = zero_signers;
        bad_pair[sb_start + 8..sb_start + 16].copy_from_slice(&(u64::MAX - 4).to_le_bytes());
        let err = inspect_signing_block_envelope(&mut Cursor::new(&bad_pair))
            .expect_err("overflowing pair length must fail cleanly");
        assert!(
            err.to_string().contains("overflow"),
            "unexpected error: {err}"
        );

        Ok(())
    }
}
