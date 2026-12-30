use super::merkle::{compute_apk_digests_parallel, ApkContentDigests};
use super::{
    apk_alg_uses_sha512, read_u32_le, read_u64_le, select_apk_signing_algorithm,
    signing_key_to_apk_alg_id, write_u32_le, write_u64_le, AndroidSigningScheme, ApkSigningOptions,
    APK_MAX_SDK_SIGNED_INT, APK_SIGNING_BLOCK_MAGIC, APK_SIGNING_BLOCK_V2_ID,
    APK_SIGNING_BLOCK_V31_ID, APK_SIGNING_BLOCK_V3_ID, PROOF_OF_ROTATION_ATTR_ID,
    ROTATION_MIN_SDK_VERSION_ATTR_ID, STRIPPING_PROTECTION_ATTR_ID, VERITY_PADDING_BLOCK_ID,
};
use anyhow::{bail, Context, Result};
use crorust_common::archive_directory::CentralDirectoryLocator;
use crorust_common::identity_keypair::{IdentityKeypair, SigningKeyAlgorithm};
use crorust_common::ParseBudget;
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::path::Path;

/// Signs an APK with v1 (JAR signing in `META-INF/` with `X-Android-APK-Signed: 2, 3`),
/// v2 (`0x7109871a`), and v3 (`0xf05368c0`), supporting Android 5.0 (API 21) through Android 15+.
pub fn sign_apk_file(target_path: &Path, identity: Option<&IdentityKeypair>) -> Result<()> {
    let opts = ApkSigningOptions {
        primary_signer: identity.cloned(),
        min_sdk: 21,
        scheme: AndroidSigningScheme::V1V2V3,
        ..Default::default()
    };
    sign_apk_with_options(target_path, &opts)
}

/// Signs an APK according to `ApkSigningOptions`, injecting v1 JAR signatures when required
/// and writing the APK Signing Block (v2, v3.0, v3.1, and 4 KiB verity alignment padding).
pub fn sign_apk_with_options(target_path: &Path, opts: &ApkSigningOptions) -> Result<()> {
    validate_signing_options(opts)?;
    // Fail fast on ZIP64 containers (>4 GiB or >=65,535 entries) before any v1 ZIP rewrite.
    {
        let mut reader = BufReader::new(File::open(target_path).with_context(|| {
            format!(
                "Failed to open APK for signing: `{}`",
                target_path.display()
            )
        })?);
        inspect_signing_block_envelope(&mut reader)?;
    }
    if opts.should_sign_v1() {
        let v1_signer = opts.resolved_v1_signer();
        let jar_opts = opts.v1_jar_options();
        crate::package::jar_sign::inject_v1_jar_signature_with_options(
            target_path,
            v1_signer,
            &jar_opts,
        )?;
    } else {
        crate::package::jar_sign::strip_v1_jar_signature_files(target_path)?;
    }
    seal_apk_signing_block_with_options(target_path, opts)
}

/// Applies the APK Signing Block (v2, v3.0, and/or v3.1) to an already-finalized APK archive
/// without touching ZIP entries (used by `finalize_apk_with_options` and `repackage_libs_with_options`).
pub fn seal_apk_signing_block_with_options(
    target_path: &Path,
    opts: &ApkSigningOptions,
) -> Result<()> {
    validate_signing_options(opts)?;

    let mut apk_reader = BufReader::new(File::open(target_path).with_context(|| {
        format!(
            "Failed to open APK for signing: `{}`",
            target_path.display()
        )
    })?);
    let envelope = inspect_signing_block_envelope(&mut apk_reader)?;

    let primary = opts.resolved_primary_signer();
    let (primary_alg_id, primary_alg) =
        resolve_signer_alg(primary, opts.rsa_pss, opts.explicit_algorithm_override)?;

    let legacy_alg_pair = opts
        .legacy_v2_signer
        .as_ref()
        .map(|legacy| select_apk_signing_algorithm(legacy, opts.rsa_pss));

    let need_sha256 = !apk_alg_uses_sha512(primary_alg_id)
        || legacy_alg_pair.is_some_and(|(id, _)| !apk_alg_uses_sha512(id));
    let need_sha512 = apk_alg_uses_sha512(primary_alg_id)
        || legacy_alg_pair.is_some_and(|(id, _)| apk_alg_uses_sha512(id));

    let digests = compute_apk_digests_parallel(
        &mut apk_reader,
        envelope.sb_start,
        envelope.cd_start,
        envelope.cde_start,
        need_sha256,
        need_sha512,
    )?;

    let signing_block_buffer = build_complete_signing_block(
        &digests,
        opts,
        primary,
        (primary_alg_id, primary_alg),
        legacy_alg_pair,
    )?;

    let parent_dir = target_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut temp_guard = crorust_common::TempPathGuard::new(crorust_common::unique_temp_path(
        parent_dir,
        ".tmp-sealed-apk",
    ));
    let temp_apk_path = temp_guard.path().to_path_buf();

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
        return Err(err).context("Failed streaming signed APK contents");
    }

    crorust_common::fs::atomic_replace_file(&temp_apk_path, target_path)
        .context("Failed atomic replacement of signed APK")?;
    temp_guard.disarm();

    Ok(())
}

fn resolve_signer_alg(
    signer: &IdentityKeypair,
    rsa_pss: bool,
    explicit_override: Option<SigningKeyAlgorithm>,
) -> Result<(u32, SigningKeyAlgorithm)> {
    if let Some(alg) = explicit_override {
        let id = signing_key_to_apk_alg_id(alg)?;
        return Ok((id, alg));
    }
    Ok(select_apk_signing_algorithm(signer, rsa_pss))
}

pub(super) fn validate_signing_options(opts: &ApkSigningOptions) -> Result<()> {
    if opts.scheme == AndroidSigningScheme::V3Only {
        anyhow::ensure!(
            opts.min_sdk >= 28,
            "APK Signature Scheme v3-only requires min_sdk >= 28 (got {})",
            opts.min_sdk
        );
    }
    if opts.scheme == AndroidSigningScheme::V2Only && opts.lineage.is_some() {
        bail!(
            "Proof-of-Rotation key rotation lineage requires APK Signature Scheme v3/v3.1 and cannot be used with signing_scheme = \"v2-only\""
        );
    }
    if opts.scheme == AndroidSigningScheme::V1V2V3 && opts.is_v3_only_rotation() {
        bail!(
            "APK Signature Scheme v1+v2+v3 with key rotation lineage requires `legacy_v2_signer` so v1/v2 can be signed with the lineage root ancestor"
        );
    }

    let effective_rotation_min_sdk = opts.rotation_min_sdk.unwrap_or(33);
    if opts.rotation_min_sdk.is_some() || opts.lineage.is_some() {
        anyhow::ensure!(
            effective_rotation_min_sdk == 28 || effective_rotation_min_sdk >= 33,
            "rotation_min_sdk must be 28 for v3.0 rotation or >= 33 for v3.1 Android 13+ rotation; intermediate API levels 29..=32 are unsupported by APK Signature Scheme v3.1 (got {effective_rotation_min_sdk})"
        );
    }

    if let Some(ref lineage) = opts.lineage {
        lineage
            .verify_chain()
            .context("Configured Proof-of-Rotation lineage failed verification")?;

        let primary = opts.resolved_primary_signer();
        anyhow::ensure!(
            lineage.leaf_cert_der() == Some(primary.leaf_certificate_der()),
            "Primary signing key certificate does not match the terminal (newest) certificate in the Proof-of-Rotation lineage"
        );

        if let Some(ref legacy) = opts.legacy_v2_signer {
            anyhow::ensure!(
                lineage.root_cert_der() == Some(legacy.leaf_certificate_der()),
                "Legacy v2 signing key certificate does not match the root ancestor certificate in the Proof-of-Rotation lineage"
            );
        }

        if opts.min_sdk < effective_rotation_min_sdk && opts.legacy_v2_signer.is_none() {
            bail!(
                "Key rotation lineage is configured with min_sdk={} < rotation_min_sdk={} without a legacy ancestor key. \
                 Pre-rotation Android devices require the original key to verify v2/v3.0 blocks. \
                 Either provide `legacy_v2_key_path` / `--legacy-v2-signer`, lower `rotation_min_sdk = 28` (if min_sdk >= 28), \
                 or raise `min_sdk >= {}`.",
                opts.min_sdk,
                effective_rotation_min_sdk,
                effective_rotation_min_sdk
            );
        }
    }

    Ok(())
}

fn build_complete_signing_block(
    digests: &ApkContentDigests,
    opts: &ApkSigningOptions,
    primary: &IdentityKeypair,
    primary_alg: (u32, SigningKeyAlgorithm),
    legacy_alg: Option<(u32, SigningKeyAlgorithm)>,
) -> Result<Vec<u8>> {
    let emit_v2 = opts.scheme != AndroidSigningScheme::V3Only;
    let emit_v3 = opts.scheme != AndroidSigningScheme::V2Only;
    let effective_rotation_min_sdk = opts.rotation_min_sdk.unwrap_or(33);

    let mut pairs: Vec<(u32, Vec<u8>)> = Vec::new();

    match (&opts.lineage, &opts.legacy_v2_signer) {
        (None, _) => {
            if emit_v2 {
                let attrs = if emit_v3 {
                    vec![(STRIPPING_PROTECTION_ATTR_ID, 3u32.to_le_bytes().to_vec())]
                } else {
                    Vec::new()
                };
                let mut v2_payload = Vec::new();
                build_apk_v2_signature_block_multi(
                    digests,
                    primary,
                    primary_alg.0,
                    primary_alg.1,
                    &attrs,
                    &mut v2_payload,
                )?;
                pairs.push((APK_SIGNING_BLOCK_V2_ID, v2_payload));
            }
            if emit_v3 {
                let v3_min_sdk = if emit_v2 { 28 } else { opts.min_sdk.max(28) };
                let mut v3_payload = Vec::new();
                build_apk_v3_signature_block(
                    digests,
                    primary,
                    primary_alg.0,
                    primary_alg.1,
                    v3_min_sdk,
                    APK_MAX_SDK_SIGNED_INT,
                    &[],
                    &mut v3_payload,
                )?;
                pairs.push((APK_SIGNING_BLOCK_V3_ID, v3_payload));
            }
        }
        (Some(lineage), None) => {
            // min_sdk >= effective_rotation_min_sdk (>= 28) is guaranteed by validate_signing_options.
            // Without legacy_v2_signer we cannot sign v2 with the lineage root ancestor, so emit
            // v3.0-only with Proof-of-Rotation (never emit standalone v3.1 without v3.0).
            let por_bytes = lineage.to_por_attr_bytes()?;
            let mut v3_payload = Vec::new();
            build_apk_v3_signature_block(
                digests,
                primary,
                primary_alg.0,
                primary_alg.1,
                opts.min_sdk.max(28),
                APK_MAX_SDK_SIGNED_INT,
                &[(PROOF_OF_ROTATION_ATTR_ID, por_bytes)],
                &mut v3_payload,
            )?;
            pairs.push((APK_SIGNING_BLOCK_V3_ID, v3_payload));
        }
        (Some(lineage), Some(legacy)) => {
            let (leg_alg_id, leg_alg) =
                legacy_alg.expect("legacy_alg must be populated when legacy_v2_signer is Some");
            let por_bytes = lineage.to_por_attr_bytes()?;

            if emit_v2 {
                let attrs = vec![(STRIPPING_PROTECTION_ATTR_ID, 3u32.to_le_bytes().to_vec())];
                let mut v2_payload = Vec::new();
                build_apk_v2_signature_block_multi(
                    digests,
                    legacy,
                    leg_alg_id,
                    leg_alg,
                    &attrs,
                    &mut v2_payload,
                )?;
                pairs.push((APK_SIGNING_BLOCK_V2_ID, v2_payload));
            }

            if effective_rotation_min_sdk >= 33 {
                // v3.0 carries the unrotated ancestor signer with max_sdk = 0x7fff_ffff (NEVER capped at 32!)
                // and ROTATION_MIN_SDK_VERSION_ATTR_ID = 0x559f8b02 to prevent v3.1 stripping.
                let mut v30_payload = Vec::new();
                build_apk_v3_signature_block(
                    digests,
                    legacy,
                    leg_alg_id,
                    leg_alg,
                    28,
                    APK_MAX_SDK_SIGNED_INT,
                    &[(
                        ROTATION_MIN_SDK_VERSION_ATTR_ID,
                        effective_rotation_min_sdk.to_le_bytes().to_vec(),
                    )],
                    &mut v30_payload,
                )?;
                pairs.push((APK_SIGNING_BLOCK_V3_ID, v30_payload));

                // v3.1 carries the rotated signer + Proof-of-Rotation lineage targeting Android 13+ (API >= 33).
                let mut v31_payload = Vec::new();
                build_apk_v3_signature_block(
                    digests,
                    primary,
                    primary_alg.0,
                    primary_alg.1,
                    effective_rotation_min_sdk,
                    APK_MAX_SDK_SIGNED_INT,
                    &[(PROOF_OF_ROTATION_ATTR_ID, por_bytes)],
                    &mut v31_payload,
                )?;
                pairs.push((APK_SIGNING_BLOCK_V31_ID, v31_payload));
            } else {
                // effective_rotation_min_sdk == 28: apply rotation directly in v3.0.
                let mut v30_payload = Vec::new();
                build_apk_v3_signature_block(
                    digests,
                    primary,
                    primary_alg.0,
                    primary_alg.1,
                    28,
                    APK_MAX_SDK_SIGNED_INT,
                    &[(PROOF_OF_ROTATION_ATTR_ID, por_bytes)],
                    &mut v30_payload,
                )?;
                pairs.push((APK_SIGNING_BLOCK_V3_ID, v30_payload));
            }
        }
    }

    assemble_signing_block_pairs(&pairs, true)
}

/// Encodes ID-value pairs into an `APK Sig Block 42` envelope, optionally appending
/// `VERITY_PADDING_BLOCK_ID` (`0x42726577`) so the total on-disk block size is 4,096-byte aligned.
pub(super) fn assemble_signing_block_pairs(
    pairs: &[(u32, Vec<u8>)],
    align_4k: bool,
) -> Result<Vec<u8>> {
    let mut pairs_bytes: usize = 0;
    for (_, val) in pairs {
        pairs_bytes += 8 + 4 + val.len();
    }

    let mut pad_payload_len: Option<usize> = None;
    if align_4k {
        let unpadded_on_disk = 8 + pairs_bytes + 24;
        let rem = unpadded_on_disk % 4096;
        if rem != 0 {
            let mut needed = 4096 - rem;
            if needed < 12 {
                needed += 4096;
            }
            pad_payload_len = Some(needed - 12);
            pairs_bytes += needed;
        }
    }

    let total_size = (pairs_bytes + 24) as u64;
    let mut out = Vec::with_capacity(8 + total_size as usize);
    write_u64_le(&mut out, total_size)?;
    for (id, val) in pairs {
        write_u64_le(&mut out, val.len() as u64 + 4)?;
        write_u32_le(&mut out, *id)?;
        out.write_all(val)?;
    }
    if let Some(pad_len) = pad_payload_len {
        write_u64_le(&mut out, pad_len as u64 + 4)?;
        write_u32_le(&mut out, VERITY_PADDING_BLOCK_ID)?;
        out.resize(out.len() + pad_len, 0u8);
    }
    write_u64_le(&mut out, total_size)?;
    out.write_all(APK_SIGNING_BLOCK_MAGIC)?;
    Ok(out)
}

const MAX_APK_SIGNING_BLOCK_PAIRS: usize = 256;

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
    pub length: u64,
}

pub fn inspect_signing_block_envelope<R: Read + Seek>(
    r: &mut R,
) -> Result<SigningEnvelopeMetadata> {
    let zip_loc = CentralDirectoryLocator::new(r)?;
    anyhow::ensure!(
        !zip_loc.is_zip64,
        "Android APK Signature Scheme v2/v3 does not support ZIP64 APK containers (>4 GiB or >=65,535 entries). Build an Android App Bundle instead with `--format aab`."
    );
    anyhow::ensure!(
        zip_loc.cd_start.checked_add(zip_loc.cd_size) == Some(zip_loc.cde_start),
        "Malformed ZIP: Central Directory end ({} + {}) != EOCD offset ({})",
        zip_loc.cd_start,
        zip_loc.cd_size,
        zip_loc.cde_start
    );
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
        anyhow::ensure!(
            meta.blocks.len() < MAX_APK_SIGNING_BLOCK_PAIRS,
            "Malformed APK Signing Block: pair count exceeds limit ({MAX_APK_SIGNING_BLOCK_PAIRS})"
        );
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
            length: entry_length - 4,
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

pub struct ParsedSignedData {
    pub certificates: Vec<Vec<u8>>,
    pub digests: Vec<(u32, Vec<u8>)>,
    pub min_sdk: Option<u32>,
    pub max_sdk: Option<u32>,
    pub additional_attributes: Vec<(u32, Vec<u8>)>,
}

pub struct ParsedSigner {
    pub signed_data: Vec<u8>,
    pub signatures: Vec<ParsedSig>,
    pub public_key: Vec<u8>,
}

pub struct ParsedV3Signer {
    pub signed_data: Vec<u8>,
    pub min_sdk: u32,
    pub max_sdk: u32,
    pub signatures: Vec<ParsedSig>,
    pub public_key: Vec<u8>,
}

pub struct ParsedSig {
    pub algorithm: u32,
    pub signature: Vec<u8>,
}

pub struct ParsedV2Block {
    pub signers: Vec<ParsedSigner>,
}

pub struct ParsedV3Block {
    pub signers: Vec<ParsedV3Signer>,
}

const MAX_APK_V2_FIELD_BYTES: usize = 16 * 1024 * 1024;
const MAX_APK_SIG_BLOCK_BUDGET_BYTES: usize = 64 * 1024 * 1024;
const MAX_SIGNERS: usize = 16;
const MAX_CERTS_PER_SIGNER: usize = 64;
const MAX_DIGESTS_PER_SIGNER: usize = 32;
const MAX_ATTRS_PER_SIGNER: usize = 64;
const MAX_SIGS_PER_SIGNER: usize = 32;

fn read_bounded_bytes<R: Read>(
    r: &mut R,
    len: u32,
    max_allowed: usize,
    label: &str,
    budget: &mut ParseBudget,
) -> Result<Vec<u8>> {
    let n = len as usize;
    anyhow::ensure!(
        n <= max_allowed && n <= MAX_APK_V2_FIELD_BYTES,
        "Malformed APK {label}: length {n} exceeds bound {max_allowed}"
    );
    budget.charge(n, 0, label)?;
    let mut buf = Vec::with_capacity(n.min(64 * 1024));
    let read = r.take(n as u64).read_to_end(&mut buf)?;
    anyhow::ensure!(
        read == n,
        "Truncated APK {label}: expected {n} bytes, got {read}"
    );
    Ok(buf)
}

fn read_signatures_list<R: Read>(
    r: &mut R,
    sigs_len: u32,
    label: &str,
    budget: &mut ParseBudget,
) -> Result<Vec<ParsedSig>> {
    let mut signatures = Vec::new();
    let mut sigs_remaining = sigs_len;
    while sigs_remaining > 0 {
        anyhow::ensure!(
            signatures.len() < MAX_SIGS_PER_SIGNER,
            "Malformed APK {label} block: signature count exceeds limit ({MAX_SIGS_PER_SIGNER})"
        );
        let single_sig_len = read_u32_le(r)?;
        let entry_total = single_sig_len
            .checked_add(4)
            .with_context(|| format!("Malformed APK {label} block: sig_size + 4 overflow"))?;
        sigs_remaining = sigs_remaining.checked_sub(entry_total).with_context(|| {
            format!("Malformed APK {label} block: sig_size exceeds remaining_sig_size")
        })?;
        let algorithm = read_u32_le(r)?;
        let raw_sig_len = read_u32_le(r)?;
        let max_sig = (single_sig_len as usize)
            .checked_sub(8)
            .with_context(|| format!("Malformed APK {label} block: single_sig_len < 8"))?;
        anyhow::ensure!(
            raw_sig_len as usize == max_sig,
            "Malformed APK {label} block: signature length ({raw_sig_len}) != enclosing record ({max_sig})"
        );
        let signature = read_bounded_bytes(r, raw_sig_len, max_sig, "signature", budget)?;
        signatures.push(ParsedSig {
            algorithm,
            signature,
        });
    }
    Ok(signatures)
}

struct RawParsedSigner {
    signed_data: Vec<u8>,
    sdk_bounds: Option<(u32, u32)>,
    signatures: Vec<ParsedSig>,
    public_key: Vec<u8>,
}

fn read_signature_block_signers<R: Read>(
    r: &mut R,
    pair_value_len: u64,
    label: &str,
    has_sdk_bounds: bool,
    budget: &mut ParseBudget,
) -> Result<Vec<RawParsedSigner>> {
    let mut signers = Vec::new();
    anyhow::ensure!(
        pair_value_len >= 4,
        "Malformed APK {label} block: pair value length ({pair_value_len}) < 4"
    );
    let mut remaining = read_u32_le(r)? as u64;
    anyhow::ensure!(
        remaining == pair_value_len - 4,
        "Malformed APK {label} block: signers length ({remaining}) != pair value length ({})",
        pair_value_len - 4
    );
    while remaining > 0 {
        anyhow::ensure!(
            signers.len() < MAX_SIGNERS,
            "Malformed APK {label} block: signer count exceeds limit ({MAX_SIGNERS})"
        );
        let signer_length = read_u32_le(r)?;
        let signer_total = (signer_length as u64)
            .checked_add(4)
            .with_context(|| format!("Malformed APK {label} block: signer_size + 4 overflow"))?;
        remaining = remaining.checked_sub(signer_total).with_context(|| {
            format!("Malformed APK {label} block: signer_size exceeds remaining_size")
        })?;
        let mut signer_rem = signer_length as usize;

        let data_len = read_u32_le(r)?;
        signer_rem = signer_rem.checked_sub(4).with_context(|| {
            format!("Malformed APK {label} block: truncated signed_data length")
        })?;
        let signed_data = read_bounded_bytes(r, data_len, signer_rem, "signed_data", budget)?;
        signer_rem -= signed_data.len();

        let sdk_bounds = if has_sdk_bounds {
            signer_rem = signer_rem.checked_sub(8).with_context(|| {
                format!("Malformed APK {label} block: truncated min_sdk/max_sdk")
            })?;
            let min_sdk = read_u32_le(r)?;
            let max_sdk = read_u32_le(r)?;
            Some((min_sdk, max_sdk))
        } else {
            None
        };

        let sigs_len = read_u32_le(r)?;
        signer_rem = signer_rem
            .checked_sub(4)
            .and_then(|rem| rem.checked_sub(sigs_len as usize))
            .with_context(|| {
                format!("Malformed APK {label} block: signatures sequence exceeds signer_size")
            })?;
        let signatures = read_signatures_list(r, sigs_len, label, budget)?;

        let key_len = read_u32_le(r)?;
        signer_rem = signer_rem
            .checked_sub(4)
            .with_context(|| format!("Malformed APK {label} block: truncated public_key length"))?;
        anyhow::ensure!(
            key_len as usize == signer_rem,
            "Malformed APK {label} block: public_key length ({key_len}) != remaining signer bytes ({signer_rem})"
        );
        let public_key = read_bounded_bytes(r, key_len, signer_rem, "public_key", budget)?;

        signers.push(RawParsedSigner {
            signed_data,
            sdk_bounds,
            signatures,
            public_key,
        });
    }
    Ok(signers)
}

pub fn read_v2_signature_block<R: Read>(r: &mut R, pair_value_len: u64) -> Result<ParsedV2Block> {
    let mut budget = ParseBudget::new(MAX_APK_SIG_BLOCK_BUDGET_BYTES, 8);
    read_v2_signature_block_with_budget(r, pair_value_len, &mut budget)
}

pub(crate) fn read_v2_signature_block_with_budget<R: Read>(
    r: &mut R,
    pair_value_len: u64,
    budget: &mut ParseBudget,
) -> Result<ParsedV2Block> {
    let raw = read_signature_block_signers(r, pair_value_len, "v2", false, budget)?;
    let signers = raw
        .into_iter()
        .map(|s| ParsedSigner {
            signed_data: s.signed_data,
            signatures: s.signatures,
            public_key: s.public_key,
        })
        .collect();
    Ok(ParsedV2Block { signers })
}

pub fn read_v3_signature_block<R: Read>(r: &mut R, pair_value_len: u64) -> Result<ParsedV3Block> {
    let mut budget = ParseBudget::new(MAX_APK_SIG_BLOCK_BUDGET_BYTES, 8);
    read_v3_signature_block_with_budget(r, pair_value_len, &mut budget)
}

pub(crate) fn read_v3_signature_block_with_budget<R: Read>(
    r: &mut R,
    pair_value_len: u64,
    budget: &mut ParseBudget,
) -> Result<ParsedV3Block> {
    let raw = read_signature_block_signers(r, pair_value_len, "v3", true, budget)?;
    let signers = raw
        .into_iter()
        .map(|s| {
            let (min_sdk, max_sdk) = s.sdk_bounds.unwrap_or((0, 0));
            ParsedV3Signer {
                signed_data: s.signed_data,
                min_sdk,
                max_sdk,
                signatures: s.signatures,
                public_key: s.public_key,
            }
        })
        .collect();
    Ok(ParsedV3Block { signers })
}

pub fn read_signed_data_payload<R: Read>(r: &mut R, is_v3: bool) -> Result<ParsedSignedData> {
    let mut budget = ParseBudget::new(MAX_APK_SIG_BLOCK_BUDGET_BYTES, 8);
    read_signed_data_payload_with_budget(r, is_v3, &mut budget)
}

pub(crate) fn read_signed_data_payload_with_budget<R: Read>(
    r: &mut R,
    is_v3: bool,
    budget: &mut ParseBudget,
) -> Result<ParsedSignedData> {
    let mut digests = Vec::new();
    let mut certificates = Vec::new();
    let mut additional_attributes = Vec::new();

    let mut remaining_digests = read_u32_le(r)?;
    while remaining_digests > 0 {
        anyhow::ensure!(
            digests.len() < MAX_DIGESTS_PER_SIGNER,
            "Malformed APK SignedData: digest count exceeds limit ({MAX_DIGESTS_PER_SIGNER})"
        );
        let entry_len = read_u32_le(r)?;
        let entry_total = entry_len
            .checked_add(4)
            .context("Malformed APK SignedData: digest entry_len + 4 overflow")?;
        remaining_digests = remaining_digests
            .checked_sub(entry_total)
            .context("Malformed APK SignedData: digest length overflow")?;
        let algorithm = read_u32_le(r)?;
        let digest_len = read_u32_le(r)?;
        let max_digest = (entry_len as usize)
            .checked_sub(8)
            .context("Malformed APK SignedData: digest entry_len < 8")?;
        anyhow::ensure!(
            digest_len as usize == max_digest,
            "Malformed APK SignedData: digest length ({digest_len}) != enclosing record ({max_digest})"
        );
        let digest = read_bounded_bytes(r, digest_len, max_digest, "digest", budget)?;
        digests.push((algorithm, digest));
    }

    let mut remaining_certs = read_u32_le(r)?;
    while remaining_certs > 0 {
        anyhow::ensure!(
            certificates.len() < MAX_CERTS_PER_SIGNER,
            "Malformed APK SignedData: certificate count exceeds limit ({MAX_CERTS_PER_SIGNER})"
        );
        let cert_entry_len = read_u32_le(r)?;
        let max_cert = remaining_certs as usize;
        let entry_total = cert_entry_len
            .checked_add(4)
            .context("Malformed APK SignedData: cert entry_len + 4 overflow")?;
        remaining_certs = remaining_certs
            .checked_sub(entry_total)
            .context("Malformed APK SignedData: cert length overflow")?;
        let cert = read_bounded_bytes(r, cert_entry_len, max_cert, "certificate", budget)?;
        certificates.push(cert);
    }

    let (min_sdk, max_sdk) = if is_v3 {
        let min_s = read_u32_le(r)?;
        let max_s = read_u32_le(r)?;
        (Some(min_s), Some(max_s))
    } else {
        (None, None)
    };

    let mut remaining_attrs = read_u32_le(r)?;
    while remaining_attrs > 0 {
        anyhow::ensure!(
            additional_attributes.len() < MAX_ATTRS_PER_SIGNER,
            "Malformed APK SignedData: attribute count exceeds limit ({MAX_ATTRS_PER_SIGNER})"
        );
        let attr_len = read_u32_le(r)?;
        let entry_total = attr_len
            .checked_add(4)
            .context("Malformed APK SignedData: attribute entry_len + 4 overflow")?;
        remaining_attrs = remaining_attrs
            .checked_sub(entry_total)
            .context("Malformed APK SignedData: additional_attributes length overflow")?;
        let val_len = (attr_len as usize)
            .checked_sub(4)
            .context("Malformed APK SignedData: attribute entry_len < 4")?;
        let attr_id = read_u32_le(r)?;
        let attr_val = read_bounded_bytes(
            r,
            u32::try_from(val_len).context("APK SignedData attribute length exceeds u32::MAX")?,
            val_len,
            "additional_attribute",
            budget,
        )?;
        additional_attributes.push((attr_id, attr_val));
    }

    Ok(ParsedSignedData {
        certificates,
        digests,
        min_sdk,
        max_sdk,
        additional_attributes,
    })
}

fn write_len_u32(out: &mut Vec<u8>, len: usize, label: &str) -> Result<u32> {
    let len_u32 = u32::try_from(len)
        .with_context(|| format!("APK {label} length ({len}) exceeds u32::MAX"))?;
    write_u32_le(out, len_u32)?;
    Ok(len_u32)
}

fn write_additional_attributes(out: &mut Vec<u8>, attrs: &[(u32, Vec<u8>)]) -> Result<()> {
    let mut attrs_buf = Vec::new();
    for (id, val) in attrs {
        let entry_len = u32::try_from(
            4usize
                .checked_add(val.len())
                .context("APK additional_attribute size overflow")?,
        )
        .context("APK additional_attribute length exceeds u32::MAX")?;
        write_u32_le(&mut attrs_buf, entry_len)?;
        write_u32_le(&mut attrs_buf, *id)?;
        attrs_buf.write_all(val)?;
    }
    write_len_u32(out, attrs_buf.len(), "additional_attributes")?;
    out.write_all(&attrs_buf)?;
    Ok(())
}

fn build_apk_signature_block_entry(
    digests: &ApkContentDigests,
    keypair: &IdentityKeypair,
    alg_id: u32,
    alg: SigningKeyAlgorithm,
    sdk_bounds: Option<(u32, u32)>,
    additional_attributes: &[(u32, Vec<u8>)],
    destination: &mut Vec<u8>,
) -> Result<()> {
    let scheme_label = if sdk_bounds.is_some() { "v3" } else { "v2" };
    let digest_bytes = digests.digest_for_alg(alg_id)?;
    let chain = keypair.certificate_chain_der();
    let certs: Vec<&[u8]> = if chain.is_empty() {
        vec![keypair.leaf_certificate_der()]
    } else {
        chain.iter().map(|c| c.as_slice()).collect()
    };
    let mut certs_total_len: usize = 0;
    for cert_der in &certs {
        certs_total_len = certs_total_len
            .checked_add(4)
            .and_then(|n| n.checked_add(cert_der.len()))
            .context("APK certificate chain length overflow")?;
    }

    let mut signed_data = Vec::new();
    let digest_len_u32 =
        u32::try_from(digest_bytes.len()).context("APK digest length exceeds u32::MAX")?;
    let digest_entry_size = 8u32
        .checked_add(digest_len_u32)
        .context("APK digest entry size overflow")?;
    let digests_seq_size = digest_entry_size
        .checked_add(4)
        .context("APK digests sequence size overflow")?;
    write_u32_le(&mut signed_data, digests_seq_size)?;
    write_u32_le(&mut signed_data, digest_entry_size)?;
    write_u32_le(&mut signed_data, alg_id)?;
    write_u32_le(&mut signed_data, digest_len_u32)?;
    signed_data.write_all(digest_bytes)?;

    write_len_u32(&mut signed_data, certs_total_len, "certificates")?;
    for cert_der in certs {
        write_len_u32(&mut signed_data, cert_der.len(), "certificate")?;
        signed_data.write_all(cert_der)?;
    }

    if let Some((min_sdk, max_sdk)) = sdk_bounds {
        write_u32_le(&mut signed_data, min_sdk)?;
        write_u32_le(&mut signed_data, max_sdk)?;
    }

    write_additional_attributes(&mut signed_data, additional_attributes)?;

    let signature = keypair
        .sign_with_algorithm(alg, &signed_data)
        .with_context(|| {
            format!("failed computing APK {scheme_label} signature (alg 0x{alg_id:x})")
        })?;
    let pubkey_der = keypair.spki_der();

    let mut signer_bytes = Vec::new();
    write_len_u32(&mut signer_bytes, signed_data.len(), "signed_data")?;
    signer_bytes.write_all(&signed_data)?;
    if let Some((min_sdk, max_sdk)) = sdk_bounds {
        write_u32_le(&mut signer_bytes, min_sdk)?;
        write_u32_le(&mut signer_bytes, max_sdk)?;
    }

    let sig_len_u32 =
        u32::try_from(signature.len()).context("APK signature length exceeds u32::MAX")?;
    let sig_entry_size = 8u32
        .checked_add(sig_len_u32)
        .context("APK signature entry size overflow")?;
    let sigs_seq_size = sig_entry_size
        .checked_add(4)
        .context("APK signatures sequence size overflow")?;
    write_u32_le(&mut signer_bytes, sigs_seq_size)?;
    write_u32_le(&mut signer_bytes, sig_entry_size)?;
    write_u32_le(&mut signer_bytes, alg_id)?;
    write_u32_le(&mut signer_bytes, sig_len_u32)?;
    signer_bytes.write_all(&signature)?;

    write_len_u32(&mut signer_bytes, pubkey_der.len(), "public_key")?;
    signer_bytes.write_all(pubkey_der)?;

    let signer_len_u32 =
        u32::try_from(signer_bytes.len()).context("APK signer block exceeds u32::MAX")?;
    let signer_seq_size = signer_len_u32
        .checked_add(4)
        .context("APK signers sequence size overflow")?;
    write_u32_le(destination, signer_seq_size)?;
    write_u32_le(destination, signer_len_u32)?;
    destination.write_all(&signer_bytes)?;

    Ok(())
}

fn build_apk_v2_signature_block_multi(
    digests: &ApkContentDigests,
    keypair: &IdentityKeypair,
    alg_id: u32,
    alg: SigningKeyAlgorithm,
    additional_attributes: &[(u32, Vec<u8>)],
    destination: &mut Vec<u8>,
) -> Result<()> {
    build_apk_signature_block_entry(
        digests,
        keypair,
        alg_id,
        alg,
        None,
        additional_attributes,
        destination,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_apk_v3_signature_block(
    digests: &ApkContentDigests,
    keypair: &IdentityKeypair,
    alg_id: u32,
    alg: SigningKeyAlgorithm,
    min_sdk: u32,
    max_sdk: u32,
    additional_attributes: &[(u32, Vec<u8>)],
    destination: &mut Vec<u8>,
) -> Result<()> {
    build_apk_signature_block_entry(
        digests,
        keypair,
        alg_id,
        alg,
        Some((min_sdk, max_sdk)),
        additional_attributes,
        destination,
    )
}
