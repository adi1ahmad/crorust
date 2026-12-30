use super::merkle::{compute_apk_digests_parallel, ApkContentDigests};
use super::v2_v3_codec::{
    inspect_signing_block_envelope, read_signed_data_payload_with_budget,
    read_v2_signature_block_with_budget, read_v3_signature_block_with_budget, ParsedSig,
    ParsedSignedData, ParsedV2Block, ParsedV3Block,
};
use super::{
    apk_alg_id_to_signing_key, apk_alg_strength_rank, apk_alg_uses_sha512, APK_MAX_SDK_SIGNED_INT,
    APK_SIGNING_BLOCK_V2_ID, APK_SIGNING_BLOCK_V31_ID, APK_SIGNING_BLOCK_V3_ID,
    PROOF_OF_ROTATION_ATTR_ID, ROTATION_MIN_SDK_VERSION_ATTR_ID, ROTATION_ON_DEV_RELEASE_ATTR_ID,
    STRIPPING_PROTECTION_ATTR_ID,
};
use crate::package::lineage::SigningCertificateLineage;
use anyhow::{bail, Context, Result};
use crorust_common::crypto::{
    extract_x509_spki_der, parse_x509_certificate_summaries, validate_x509_certificate_der,
    TrustPolicy, TrustStatus, VerificationReport, VerifiedSigner,
};
use crorust_common::identity_keypair::IdentityKeypair;
use std::collections::HashSet;
use std::fs::File;
use std::io::{BufReader, Cursor, Read, Seek, SeekFrom};
use std::path::Path;

pub(crate) type SignerCertChainDer = Vec<Vec<u8>>;

struct VerifiedSignerInfo {
    leaf_cert_der: Vec<u8>,
    cert_chain_der: Vec<Vec<u8>>,
    stripping_protection_scheme: Option<u32>,
    rotation_min_sdk_attr: Option<u32>,
    lineage: Option<SigningCertificateLineage>,
    min_sdk: Option<u32>,
}

struct VerifiedSchemeResult {
    certs: Vec<Vec<u8>>,
    signers: Vec<VerifiedSignerInfo>,
}

/// Verifies all present APK Signature Scheme blocks (v2, v3.0, v3.1) and v1 JAR signature (if present),
/// enforcing cross-scheme downgrade/stripping protection, AOSP algorithm-list parity, SDK range
/// invariants, and Proof-of-Rotation cryptographic chains. Returns DER-encoded X.509 certificates.
pub fn verify_apk_signature(path: &Path) -> Result<Vec<Vec<u8>>> {
    let file =
        File::open(path).with_context(|| format!("Failed opening APK `{}`", path.display()))?;
    verify_apk_signature_reader(file)
}

/// Verifies all present APK Signature Scheme blocks (v2, v3.0, v3.1) and v1 JAR signature
/// (if present) from an arbitrary seekable reader. Returns DER-encoded X.509 certificates.
pub fn verify_apk_signature_reader<R: Read + Seek>(mut reader: R) -> Result<Vec<Vec<u8>>> {
    let (certs, _) = verify_apk_signature_detailed_reader(&mut reader)?;
    Ok(certs)
}

/// Verifies an APK's cryptographic signatures and evaluates its active signer(s) against `policy`.
pub fn verify_apk_authenticity(path: &Path, policy: &TrustPolicy) -> Result<VerificationReport> {
    let mut file =
        File::open(path).with_context(|| format!("Failed opening APK `{}`", path.display()))?;
    let (_certs, signer_chains) = verify_apk_signature_detailed_reader(&mut file)?;
    evaluate_x509_trust_policy(path, &signer_chains, policy)
}

/// Verifies an APK's cryptographic signatures from any seekable reader and evaluates its active
/// signer(s) against `policy`.
pub fn verify_apk_authenticity_reader<R: Read + Seek>(
    mut reader: R,
    policy: &TrustPolicy,
) -> Result<VerificationReport> {
    let (_certs, signer_chains) = verify_apk_signature_detailed_reader(&mut reader)?;
    evaluate_x509_trust_policy(Path::new("<reader>"), &signer_chains, policy)
}

/// Evaluates one or more verified X.509 signer certificate chains against `policy` and produces a
/// structured [`VerificationReport`].
pub(crate) fn evaluate_x509_trust_policy(
    artifact_path: &Path,
    signer_chains: &[SignerCertChainDer],
    policy: &TrustPolicy,
) -> Result<VerificationReport> {
    anyhow::ensure!(
        !signer_chains.is_empty(),
        "No verified signer certificates present in `{}`",
        artifact_path.display()
    );

    let mut diagnostics = Vec::new();
    let mut primary_signer: Option<VerifiedSigner> = None;
    let mut overall_status: Option<TrustStatus> = None;

    for chain in signer_chains {
        let leaf_der = chain.first().context("Signer certificate chain is empty")?;
        let intermediates_der = &chain[1..];
        let summaries = parse_x509_certificate_summaries(leaf_der)?;
        let summary = summaries
            .into_iter()
            .next()
            .context("Failed summarizing leaf X.509 certificate")?;

        let signer_info = VerifiedSigner::new(
            summary.subject,
            summary.sha256_fingerprint,
            summary.key_algorithm,
        );
        if primary_signer.is_none() {
            primary_signer = Some(signer_info);
        }

        let status = crorust_common::evaluate_x509_trust_policy(
            leaf_der,
            intermediates_der,
            policy,
            None,
            None,
            false,
            true,
            &mut diagnostics,
        );
        overall_status = Some(match overall_status {
            None => status,
            Some(prev) => prev.combine(status),
        });
    }

    Ok(VerificationReport::new(
        artifact_path.to_path_buf(),
        true,
        overall_status.unwrap_or(TrustStatus::Untrusted),
        primary_signer,
        None,
    )
    .with_diagnostics(diagnostics))
}

fn verify_apk_signature_detailed_reader<R: Read + Seek>(
    raw_reader: &mut R,
) -> Result<(Vec<Vec<u8>>, Vec<SignerCertChainDer>)> {
    let mut reader = BufReader::new(raw_reader);
    let env_meta = inspect_signing_block_envelope(&mut reader)?;

    let find_unique_block =
        |id: u32, label: &str| -> Result<Option<super::AuxiliarySigningRecord>> {
            let mut matches = env_meta.blocks.iter().filter(|r| r.id == id).copied();
            let first = matches.next();
            anyhow::ensure!(
                matches.next().is_none(),
                "Malformed APK Signing Block: duplicate {label} block ID 0x{id:08x}"
            );
            Ok(first)
        };
    let v2_rec = find_unique_block(APK_SIGNING_BLOCK_V2_ID, "v2")?;
    let v30_rec = find_unique_block(APK_SIGNING_BLOCK_V3_ID, "v3.0")?;
    let v31_rec = find_unique_block(APK_SIGNING_BLOCK_V31_ID, "v3.1")?;

    anyhow::ensure!(
        v2_rec.is_some() || v30_rec.is_some() || v31_rec.is_some(),
        "no APK v2/v3 signing block found in package"
    );
    if v31_rec.is_some() && v30_rec.is_none() {
        bail!("APK contains a standalone v3.1 signing block (0x1b93ad61) without a companion v3.0 block (0xf05368c0)");
    }

    let mut block_budget = crorust_common::ParseBudget::new(64 * 1024 * 1024, 8);
    let parsed_v2 = match v2_rec {
        Some(rec) => {
            reader.seek(SeekFrom::Start(rec.start))?;
            Some(read_v2_signature_block_with_budget(
                &mut reader,
                rec.length,
                &mut block_budget,
            )?)
        }
        None => None,
    };
    let parsed_v30 = match v30_rec {
        Some(rec) => {
            reader.seek(SeekFrom::Start(rec.start))?;
            Some(read_v3_signature_block_with_budget(
                &mut reader,
                rec.length,
                &mut block_budget,
            )?)
        }
        None => None,
    };
    let parsed_v31 = match v31_rec {
        Some(rec) => {
            reader.seek(SeekFrom::Start(rec.start))?;
            Some(read_v3_signature_block_with_budget(
                &mut reader,
                rec.length,
                &mut block_budget,
            )?)
        }
        None => None,
    };

    // Determine which content digests (SHA-256 and/or SHA-512) are needed across all blocks.
    let mut need_sha256 = false;
    let mut need_sha512 = false;
    let collect_alg_needs = |sigs: &[ParsedSig], n256: &mut bool, n512: &mut bool| {
        for s in sigs {
            if apk_alg_id_to_signing_key(s.algorithm).is_some() {
                if apk_alg_uses_sha512(s.algorithm) {
                    *n512 = true;
                } else {
                    *n256 = true;
                }
            }
        }
    };
    if let Some(ref b) = parsed_v2 {
        for s in &b.signers {
            collect_alg_needs(&s.signatures, &mut need_sha256, &mut need_sha512);
        }
    }
    if let Some(ref b) = parsed_v30 {
        for s in &b.signers {
            collect_alg_needs(&s.signatures, &mut need_sha256, &mut need_sha512);
        }
    }
    if let Some(ref b) = parsed_v31 {
        for s in &b.signers {
            collect_alg_needs(&s.signatures, &mut need_sha256, &mut need_sha512);
        }
    }

    let expected_digests = compute_apk_digests_parallel(
        &mut reader,
        env_meta.sb_start,
        env_meta.cd_start,
        env_meta.cde_start,
        need_sha256,
        need_sha512,
    )?;

    let v2_res = match parsed_v2 {
        Some(ref b) => Some(verify_v2_block(b, &expected_digests)?),
        None => None,
    };
    let v30_res = match parsed_v30 {
        Some(ref b) => Some(verify_v3_block(b, &expected_digests, "v3.0", 28)?),
        None => None,
    };
    let v31_res = match parsed_v31 {
        Some(ref b) => Some(verify_v3_block(b, &expected_digests, "v3.1", 33)?),
        None => None,
    };

    // 1. Enforce v2 -> v3 downgrade/stripping protection (0xbeeff00d) per signer
    if let Some(ref v2) = v2_res {
        for signer in &v2.signers {
            if let Some(protected_scheme) = signer.stripping_protection_scheme {
                if protected_scheme >= 3 {
                    anyhow::ensure!(
                        v30_res.is_some(),
                        "APK v2 downgrade protection (0xbeeff00d = {protected_scheme}) violated: required v3 block (0xf05368c0) was stripped"
                    );
                }
            }
        }
    }

    // 2. Enforce v3.0 -> v3.1 rotation stripping protection (0x559f8b02) per signer
    if let Some(ref v30) = v30_res {
        for signer in &v30.signers {
            if let Some(rot_min_sdk) = signer.rotation_min_sdk_attr {
                let v31 = v31_res.as_ref().with_context(|| {
                    format!(
                        "APK v3.0 rotation stripping protection (0x559f8b02 = {rot_min_sdk}) violated: required v3.1 block (0x1b93ad61) was stripped"
                    )
                })?;
                anyhow::ensure!(
                    v31.signers.iter().any(|s| s.min_sdk == Some(rot_min_sdk)),
                    "APK v3.1 min_sdk ({:?}) does not match v3.0 ROTATION_MIN_SDK_VERSION_ATTR_ID ({rot_min_sdk})",
                    v31.signers.iter().map(|s| s.min_sdk).collect::<Vec<_>>()
                );
            }
        }
    }
    if let (Some(ref v30), Some(ref v31)) = (&v30_res, &v31_res) {
        let v30_rot_mins: Vec<u32> = v30
            .signers
            .iter()
            .filter_map(|s| s.rotation_min_sdk_attr)
            .collect();
        anyhow::ensure!(
            !v30_rot_mins.is_empty(),
            "APK contains v3.1 block (0x1b93ad61) without matching v3.0 ROTATION_MIN_SDK_VERSION_ATTR_ID (0x559f8b02)"
        );
        for v31_signer in &v31.signers {
            let v31_min = v31_signer.min_sdk.context("Missing v3.1 signer min_sdk")?;
            anyhow::ensure!(
                v30_rot_mins.contains(&v31_min),
                "APK v3.1 signer min_sdk ({v31_min}) is not declared by any v3.0 ROTATION_MIN_SDK_VERSION_ATTR_ID ({v30_rot_mins:?})"
            );
        }
    }

    // 3. Enforce per-signer certificate identity continuity across v2, v3.0, and v3.1
    if let (Some(ref v2), Some(ref v30)) = (&v2_res, &v30_res) {
        for v30_signer in &v30.signers {
            if let Some(ref lin) = v30_signer.lineage {
                let root = lin.root_cert_der();
                anyhow::ensure!(
                    v2.signers
                        .iter()
                        .any(|s| root == Some(s.leaf_cert_der.as_slice())),
                    "APK v2 signer certificate does not match root ancestor of v3.0 Proof-of-Rotation lineage"
                );
            } else {
                anyhow::ensure!(
                    v2.signers
                        .iter()
                        .any(|s| s.leaf_cert_der == v30_signer.leaf_cert_der),
                    "APK v2 signer certificate does not match APK v3.0 signer certificate (no rotation lineage present)"
                );
            }
        }
        for v2_signer in &v2.signers {
            let accounted = v30.signers.iter().any(|v30_s| {
                let root = v30_s
                    .lineage
                    .as_ref()
                    .and_then(|l| l.root_cert_der())
                    .unwrap_or(v30_s.leaf_cert_der.as_slice());
                root == v2_signer.leaf_cert_der.as_slice()
            });
            anyhow::ensure!(
                accounted,
                "APK contains an extra v2 signer certificate not accounted for in APK v3.0 continuity"
            );
        }
    }
    if let (Some(ref v30), Some(ref v31)) = (&v30_res, &v31_res) {
        verify_v30_v31_continuity(v30, v31)?;
    }

    // 4. Reject duplicate ZIP Central Directory entries unconditionally on every APK,
    //    and if v1 JAR signature metadata is present, verify its integrity,
    //    X-Android-APK-Signed downgrade protection, and signer identity continuity.
    let raw_reader = reader.into_inner();
    raw_reader.seek(SeekFrom::Start(0))?;
    crate::package::jar_sign::reject_duplicate_zip_cd_entries(&mut *raw_reader)?;
    raw_reader.seek(SeekFrom::Start(0))?;
    let archive = zip::ZipArchive::new(&mut *raw_reader)
        .context("Failed parsing APK ZIP while checking v1 JAR signatures")?;
    let has_v1 = archive
        .file_names()
        .any(|name| name.is_ok_and(|n| crate::package::jar_sign::is_jar_signature_file(&n)));
    if has_v1 {
        raw_reader.seek(SeekFrom::Start(0))?;
        verify_v1_continuity_reader(raw_reader, v2_res.as_ref(), v30_res.as_ref())?;
    }

    // Return the active (highest-scheme) verified certificate list and signer chains.
    let active = if let Some(v31) = v31_res {
        v31
    } else if let Some(v30) = v30_res {
        v30
    } else {
        v2_res.unwrap()
    };
    let chains = active
        .signers
        .into_iter()
        .map(|s| s.cert_chain_der)
        .collect();
    Ok((active.certs, chains))
}

/// Strictly verifies that an APK carries **both** a valid v1 JAR signature (with
/// `X-Android-APK-Signed` downgrade protection declaring scheme `2`) and valid v2/v3
/// APK Signing Block(s), signed by consistent X.509 certificates.
pub fn verify_apk_v1_and_v2(path: &Path) -> Result<Vec<Vec<u8>>> {
    let certs = verify_apk_signature(path)?;
    let all_v1 = crate::package::jar_sign::verify_jar_signature_archive_all(path)?;
    anyhow::ensure!(
        all_v1.iter().all(|v1| v1.x_android_apk_signed.contains(&2)),
        "APK v1 CERT.SF missing `X-Android-APK-Signed: 2` downgrade protection header"
    );
    Ok(certs)
}

fn verify_v1_continuity_reader<R: Read + Seek>(
    reader: R,
    v2_res: Option<&VerifiedSchemeResult>,
    v30_res: Option<&VerifiedSchemeResult>,
) -> Result<()> {
    let all_v1 = crate::package::jar_sign::verify_jar_signature_archive_all_reader(reader)?;
    for v1 in &all_v1 {
        for &declared_scheme in &v1.x_android_apk_signed {
            match declared_scheme {
                2 => anyhow::ensure!(
                    v2_res.is_some(),
                    "APK v1 CERT.SF declares `X-Android-APK-Signed: 2`, but v2 block is missing"
                ),
                3 => anyhow::ensure!(
                    v30_res.is_some(),
                    "APK v1 CERT.SF declares `X-Android-APK-Signed: 3`, but v3 block is missing"
                ),
                _ => {}
            }
        }

        let matches_ancestor = if let Some(v2) = v2_res {
            v2.signers
                .iter()
                .any(|s| s.leaf_cert_der.as_slice() == v1.certificate_der.as_slice())
        } else if let Some(v30) = v30_res {
            v30.signers.iter().any(|s| {
                let root = s
                    .lineage
                    .as_ref()
                    .and_then(|l| l.root_cert_der())
                    .unwrap_or(s.leaf_cert_der.as_slice());
                root == v1.certificate_der.as_slice()
            })
        } else {
            bail!("No v2 or v3 signer certificate available to compare against v1");
        };

        anyhow::ensure!(
            matches_ancestor,
            "APK v1 signer certificate does not match APK v2/v3 ancestor signer certificate"
        );
    }
    if let Some(v2) = v2_res {
        for v2_signer in &v2.signers {
            anyhow::ensure!(
                all_v1
                    .iter()
                    .any(|v1| v1.certificate_der.as_slice() == v2_signer.leaf_cert_der.as_slice()),
                "APK v2 signer certificate is not represented in v1 JAR signers"
            );
        }
    } else if let Some(v30) = v30_res {
        for v30_signer in &v30.signers {
            let root = v30_signer
                .lineage
                .as_ref()
                .and_then(|l| l.root_cert_der())
                .unwrap_or(v30_signer.leaf_cert_der.as_slice());
            anyhow::ensure!(
                all_v1
                    .iter()
                    .any(|v1| v1.certificate_der.as_slice() == root),
                "APK v3.0 ancestor signer certificate is not represented in v1 JAR signers"
            );
        }
    }
    Ok(())
}

fn verify_signer_signatures_and_digests(
    signer_signed_data: &[u8],
    signatures: &[ParsedSig],
    public_key_spki: &[u8],
    digests: &[(u32, Vec<u8>)],
    expected_digests: &ApkContentDigests,
    label: &str,
) -> Result<()> {
    anyhow::ensure!(
        !signatures.is_empty(),
        "found no signatures in APK {label} signer"
    );
    anyhow::ensure!(
        !digests.is_empty(),
        "found no digests in APK {label} signed data"
    );

    // AOSP parity check: signatures algorithm ID list must match digests algorithm ID list 1-to-1
    // with no duplicates to prevent algorithm-substitution attacks.
    let mut sig_alg_ids = Vec::with_capacity(signatures.len());
    let mut seen_sig_algs = HashSet::with_capacity(signatures.len());
    for s in signatures {
        anyhow::ensure!(
            seen_sig_algs.insert(s.algorithm),
            "APK {label} signer contains duplicate signature algorithm ID 0x{:x}",
            s.algorithm
        );
        sig_alg_ids.push(s.algorithm);
    }

    let mut digest_alg_ids = Vec::with_capacity(digests.len());
    let mut seen_digest_algs = HashSet::with_capacity(digests.len());
    for (alg_id, _) in digests {
        anyhow::ensure!(
            seen_digest_algs.insert(*alg_id),
            "APK {label} signed_data contains duplicate digest algorithm ID 0x{:x}",
            alg_id
        );
        digest_alg_ids.push(*alg_id);
    }

    anyhow::ensure!(
        sig_alg_ids == digest_alg_ids,
        "APK {label} security violation: signer.signatures algorithm IDs ({sig_alg_ids:x?}) do not match signed_data.digests algorithm IDs ({digest_alg_ids:x?})"
    );

    // Select the strongest supported signature algorithm, ignoring unknown future IDs (e.g. 0x0421/0x0423).
    let best_sig = signatures
        .iter()
        .filter_map(|s| apk_alg_strength_rank(s.algorithm).map(|rank| (rank, s)))
        .max_by_key(|(rank, _)| *rank)
        .map(|(_, s)| s)
        .with_context(|| format!("No supported signature algorithm found in APK {label} signer"))?;

    let alg = apk_alg_id_to_signing_key(best_sig.algorithm)
        .context("Internal error mapping selected signature algorithm")?;
    IdentityKeypair::verify_with_algorithm(
        public_key_spki,
        alg,
        signer_signed_data,
        &best_sig.signature,
    )
    .with_context(|| {
        format!(
            "APK {label} cryptographic signature verification failed for algorithm 0x{:x}",
            best_sig.algorithm
        )
    })?;

    // Verify all supported digests in signed_data against the computed APK content digests.
    for (alg_id, digest_bytes) in digests {
        if apk_alg_id_to_signing_key(*alg_id).is_some() {
            let expected = expected_digests.digest_for_alg(*alg_id)?;
            anyhow::ensure!(
                digest_bytes.as_slice() == expected,
                "APK {label} signature content digest mismatch for algorithm 0x{alg_id:x}"
            );
        }
    }

    Ok(())
}

fn verify_parsed_signer_certs(
    signed_data: &[u8],
    parsed_data: &ParsedSignedData,
    signatures: &[ParsedSig],
    public_key: &[u8],
    expected_digests: &ApkContentDigests,
    label: &str,
    certs_out: &mut Vec<Vec<u8>>,
) -> Result<Vec<u8>> {
    verify_signer_signatures_and_digests(
        signed_data,
        signatures,
        public_key,
        &parsed_data.digests,
        expected_digests,
        label,
    )?;

    anyhow::ensure!(
        !parsed_data.certificates.is_empty(),
        "found no X.509 certificates in APK {label} signed data"
    );
    let mut signer_leaf_der = Vec::new();
    for (idx, der) in parsed_data.certificates.iter().enumerate() {
        validate_x509_certificate_der(der).context("failed decoding X.509 certificate")?;
        if idx == 0 {
            let cert_spki_der =
                extract_x509_spki_der(der).context("failed extracting certificate SPKI")?;
            anyhow::ensure!(
                cert_spki_der == public_key,
                "APK {label} security violation: first certificate SPKI does not match signer public key"
            );
            signer_leaf_der = der.clone();
        }
        certs_out.push(der.clone());
    }
    let mut seen_attr_ids = HashSet::with_capacity(parsed_data.additional_attributes.len());
    for (attr_id, _) in &parsed_data.additional_attributes {
        anyhow::ensure!(
            seen_attr_ids.insert(*attr_id),
            "APK {label} signed_data contains duplicate additional attribute ID 0x{attr_id:08x}"
        );
    }
    Ok(signer_leaf_der)
}

#[allow(clippy::too_many_arguments)]
fn parse_and_verify_signer_certs(
    signed_data: &[u8],
    signatures: &[ParsedSig],
    public_key: &[u8],
    is_v3: bool,
    expected_digests: &ApkContentDigests,
    label: &str,
    certs_out: &mut Vec<Vec<u8>>,
    budget: &mut crorust_common::ParseBudget,
) -> Result<(ParsedSignedData, Vec<u8>)> {
    let mut data_slice = Cursor::new(signed_data);
    let parsed_data = read_signed_data_payload_with_budget(&mut data_slice, is_v3, budget)?;
    anyhow::ensure!(
        data_slice.position() as usize == signed_data.len(),
        "Malformed APK SignedData: {} trailing unparsed bytes",
        signed_data
            .len()
            .saturating_sub(data_slice.position() as usize)
    );
    let signer_leaf_der = verify_parsed_signer_certs(
        signed_data,
        &parsed_data,
        signatures,
        public_key,
        expected_digests,
        label,
        certs_out,
    )?;
    Ok((parsed_data, signer_leaf_der))
}

fn verify_v2_block(
    block: &ParsedV2Block,
    expected_digests: &ApkContentDigests,
) -> Result<VerifiedSchemeResult> {
    anyhow::ensure!(
        !block.signers.is_empty(),
        "APK v2 signature block contains zero signers"
    );

    let mut certs = Vec::new();
    let mut signers = Vec::with_capacity(block.signers.len());
    let mut budget = crorust_common::ParseBudget::new(64 * 1024 * 1024, 8);

    for signer_item in &block.signers {
        let (parsed_data, signer_leaf_der) = parse_and_verify_signer_certs(
            &signer_item.signed_data,
            &signer_item.signatures,
            &signer_item.public_key,
            false,
            expected_digests,
            "v2",
            &mut certs,
            &mut budget,
        )?;

        let mut stripping_protection_scheme = None;
        for (attr_id, attr_val) in &parsed_data.additional_attributes {
            if *attr_id == STRIPPING_PROTECTION_ATTR_ID {
                anyhow::ensure!(
                    attr_val.len() == 4,
                    "Malformed v2 STRIPPING_PROTECTION_ATTR_ID attribute length ({})",
                    attr_val.len()
                );
                stripping_protection_scheme =
                    Some(u32::from_le_bytes(attr_val[0..4].try_into().unwrap()));
            }
        }

        signers.push(VerifiedSignerInfo {
            leaf_cert_der: signer_leaf_der,
            cert_chain_der: parsed_data.certificates.clone(),
            stripping_protection_scheme,
            rotation_min_sdk_attr: None,
            lineage: None,
            min_sdk: None,
        });
    }

    Ok(VerifiedSchemeResult { certs, signers })
}

fn verify_v3_block(
    block: &ParsedV3Block,
    expected_digests: &ApkContentDigests,
    label: &str,
    min_allowed_sdk: u32,
) -> Result<VerifiedSchemeResult> {
    anyhow::ensure!(
        !block.signers.is_empty(),
        "APK {label} signature block contains zero signers"
    );

    let mut certs = Vec::new();
    let mut signers = Vec::with_capacity(block.signers.len());
    let mut sdk_ranges: Vec<(u32, u32)> = Vec::with_capacity(block.signers.len());
    let mut budget = crorust_common::ParseBudget::new(64 * 1024 * 1024, 8);

    for signer_item in &block.signers {
        let mut data_slice = Cursor::new(&signer_item.signed_data[..]);
        let parsed_data = read_signed_data_payload_with_budget(&mut data_slice, true, &mut budget)?;
        anyhow::ensure!(
            data_slice.position() as usize == signer_item.signed_data.len(),
            "Malformed APK SignedData: {} trailing unparsed bytes",
            signer_item
                .signed_data
                .len()
                .saturating_sub(data_slice.position() as usize)
        );
        let inner_min = parsed_data
            .min_sdk
            .context("Missing inner min_sdk in v3 signed_data")?;
        let inner_max = parsed_data
            .max_sdk
            .context("Missing inner max_sdk in v3 signed_data")?;

        anyhow::ensure!(
            signer_item.min_sdk == inner_min && signer_item.max_sdk == inner_max,
            "APK {label} security violation: outer SDK range [{}..={}] != inner signed_data SDK range [{}..={}]",
            signer_item.min_sdk,
            signer_item.max_sdk,
            inner_min,
            inner_max
        );
        anyhow::ensure!(
            inner_min >= min_allowed_sdk,
            "APK {label} signer min_sdk ({inner_min}) is below minimum allowed SDK ({min_allowed_sdk})"
        );
        anyhow::ensure!(
            inner_max <= APK_MAX_SDK_SIGNED_INT,
            "APK {label} invalid max_sdk 0x{inner_max:08x} (> i32::MAX)"
        );
        anyhow::ensure!(
            inner_min <= inner_max,
            "APK {label} invalid SDK range: min_sdk ({inner_min}) > max_sdk ({inner_max})"
        );
        for &(prev_min, prev_max) in &sdk_ranges {
            let overlaps = inner_min <= prev_max && prev_min <= inner_max;
            anyhow::ensure!(
                !overlaps,
                "APK {label} signers have overlapping SDK ranges [{prev_min}..={prev_max}] and [{inner_min}..={inner_max}]"
            );
        }
        sdk_ranges.push((inner_min, inner_max));

        let signer_leaf_der = verify_parsed_signer_certs(
            &signer_item.signed_data,
            &parsed_data,
            &signer_item.signatures,
            &signer_item.public_key,
            expected_digests,
            label,
            &mut certs,
        )?;

        let mut rotation_min_sdk_attr = None;
        let mut lineage: Option<SigningCertificateLineage> = None;
        for (attr_id, attr_val) in &parsed_data.additional_attributes {
            match *attr_id {
                PROOF_OF_ROTATION_ATTR_ID => {
                    let parsed_lineage = SigningCertificateLineage::from_por_attr_bytes(attr_val)
                        .with_context(|| {
                        format!("Failed parsing APK {label} Proof-of-Rotation attribute")
                    })?;
                    parsed_lineage.verify_chain().with_context(|| {
                        format!("APK {label} Proof-of-Rotation chain verification failed")
                    })?;
                    anyhow::ensure!(
                        parsed_lineage.leaf_cert_der() == Some(signer_leaf_der.as_slice()),
                        "APK {label} Proof-of-Rotation terminal certificate does not match signer leaf certificate"
                    );
                    lineage = Some(parsed_lineage);
                }
                ROTATION_MIN_SDK_VERSION_ATTR_ID => {
                    anyhow::ensure!(
                        attr_val.len() == 4,
                        "Malformed APK {label} ROTATION_MIN_SDK_VERSION_ATTR_ID length ({})",
                        attr_val.len()
                    );
                    rotation_min_sdk_attr =
                        Some(u32::from_le_bytes(attr_val[0..4].try_into().unwrap()));
                }
                ROTATION_ON_DEV_RELEASE_ATTR_ID => {
                    // Tolerate empty-value dev-release rotation marker in v3.1 blocks.
                }
                _ => {}
            }
        }

        signers.push(VerifiedSignerInfo {
            leaf_cert_der: signer_leaf_der,
            cert_chain_der: parsed_data.certificates.clone(),
            stripping_protection_scheme: None,
            rotation_min_sdk_attr,
            lineage,
            min_sdk: Some(inner_min),
        });
    }

    Ok(VerifiedSchemeResult { certs, signers })
}

fn verify_v30_v31_continuity(v30: &VerifiedSchemeResult, v31: &VerifiedSchemeResult) -> Result<()> {
    for v31_signer in &v31.signers {
        if let Some(ref v31_lin) = v31_signer.lineage {
            let Some(matched_v30) = v30.signers.iter().find(|s30| {
                v31_lin
                    .nodes
                    .iter()
                    .any(|node| node.cert_der == s30.leaf_cert_der)
            }) else {
                anyhow::bail!(
                    "APK v3.1 signer lineage does not contain any v3.0 signer certificate"
                );
            };
            if let Some(v30_lin) = matched_v30.lineage.as_ref() {
                let prefix_matches = v31_lin.nodes.len() >= v30_lin.nodes.len()
                    && v30_lin
                        .nodes
                        .iter()
                        .zip(v31_lin.nodes.iter())
                        .all(|(a, b)| a.cert_der == b.cert_der && a.flags == b.flags);
                anyhow::ensure!(
                    prefix_matches,
                    "APK v3.0 signing lineage is not a valid prefix of v3.1 lineage"
                );
            }
        } else {
            anyhow::ensure!(
                v30.signers
                    .iter()
                    .any(|s| s.leaf_cert_der == v31_signer.leaf_cert_der),
                "APK v3.0 signer certificate does not match APK v3.1 signer certificate"
            );
        }
    }
    for v30_signer in &v30.signers {
        let accounted = v31.signers.iter().any(|v31_s| {
            v31_s.leaf_cert_der == v30_signer.leaf_cert_der
                || v31_s.lineage.as_ref().is_some_and(|lin| {
                    lin.nodes
                        .iter()
                        .any(|node| node.cert_der == v30_signer.leaf_cert_der)
                })
        });
        anyhow::ensure!(
            accounted,
            "APK contains an extra v3.0 signer certificate not accounted for in APK v3.1 continuity"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::merkle::{compute_apk_digest_parallel, compute_apk_digests_parallel};
    use super::super::v2_v3_codec::{
        assemble_signing_block_pairs, build_apk_v3_signature_block, inspect_signing_block_envelope,
        read_v2_signature_block, seal_apk_signing_block_with_options, sign_apk_file,
        sign_apk_with_options, validate_signing_options, SigningEnvelopeMetadata,
    };
    use super::super::{
        write_u32_le, AndroidSigningScheme, ApkSigningOptions, APK_MAX_SDK_SIGNED_INT,
        APK_SIGNING_BLOCK_V2_ID, APK_SIGNING_BLOCK_V31_ID, APK_SIGNING_BLOCK_V3_ID,
        RSA_PKCS1V15_SHA2_256,
    };
    use super::*;
    use crorust_common::identity_keypair::SigningKeyAlgorithm;
    use sha2::{Digest, Sha256};
    use std::io::Write;

    fn make_dummy_apk(path: &Path) -> Result<()> {
        let file = File::create(path)?;
        let mut zip = zip::ZipWriter::new(file);
        zip.start_file(
            "AndroidManifest.xml",
            zip::write::SimpleFileOptions::default(),
        )?;
        zip.write_all(b"manifest-payload-bytes")?;
        zip.finish()?;
        Ok(())
    }

    #[test]
    fn test_read_v2_signature_block_rejects_oversized_length_prefix() {
        let mut buf = Vec::new();
        write_u32_le(&mut buf, 20).unwrap();
        write_u32_le(&mut buf, 16).unwrap();
        write_u32_le(&mut buf, 0x7FFF_FFFF).unwrap();
        buf.extend_from_slice(&[0u8; 12]);

        let err = read_v2_signature_block(&mut Cursor::new(&buf), buf.len() as u64)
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
        make_dummy_apk(&raw_apk)?;

        let key_a = IdentityKeypair::default_debug()?;
        let signed_apk = dir.path().join("signed.apk");
        std::fs::copy(&raw_apk, &signed_apk)?;
        sign_apk_file(&signed_apk, Some(&key_a))?;

        let certs = verify_apk_signature(&signed_apk)?;
        assert_eq!(certs.len(), 1);

        let orig_der = key_a.leaf_certificate_der().to_vec();
        let orig_spki = extract_x509_spki_der(&orig_der)?;
        let spki_len = orig_spki.len();
        let spki_offset = orig_der
            .windows(spki_len)
            .position(|w| w == orig_spki)
            .context("locate SPKI inside leaf cert DER")?;
        let mut cert_b_der = orig_der;
        let last_idx = spki_offset + spki_len - 1;
        cert_b_der[last_idx] ^= 0xFF;

        let apk_bytes = std::fs::read(&raw_apk)?;
        let mut cursor = Cursor::new(&apk_bytes);
        let meta = inspect_signing_block_envelope(&mut cursor)?;
        let hash =
            compute_apk_digest_parallel(&mut cursor, meta.sb_start, meta.cd_start, meta.cde_start)?;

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

        let block = assemble_signing_block_pairs(&[(APK_SIGNING_BLOCK_V2_ID, payload)], false)?;
        let forged_path = dir.path().join("forged.apk");
        write_apk_with_raw_signing_block(&apk_bytes, &meta, &block, &forged_path)?;

        let err = verify_apk_signature(&forged_path)
            .expect_err("must reject APK v2 where certificates[0] SPKI != signer public_key");
        assert!(err.to_string().contains("SPKI"), "unexpected error: {err}");
        Ok(())
    }

    #[test]
    fn test_verify_apk_signature_rejects_zero_signers_and_mismatched_envelope() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let base_apk = dir.path().join("base.apk");
        make_dummy_apk(&base_apk)?;
        let apk_bytes = std::fs::read(&base_apk)?;
        let meta = inspect_signing_block_envelope(&mut Cursor::new(&apk_bytes))?;

        // 1. Empty signers sequence (len = 0) must be rejected
        let empty_v2_payload = 0u32.to_le_bytes().to_vec();
        let empty_block =
            assemble_signing_block_pairs(&[(APK_SIGNING_BLOCK_V2_ID, empty_v2_payload)], false)?;
        let zero_signers_path = dir.path().join("zero_signers.apk");
        write_apk_with_raw_signing_block(&apk_bytes, &meta, &empty_block, &zero_signers_path)?;
        let err = verify_apk_signature(&zero_signers_path)
            .expect_err("zero signers in v2 block must fail");
        assert!(
            err.to_string().contains("zero signers"),
            "unexpected error: {err}"
        );

        // 2. Mismatched leading vs trailing signing block size must be rejected
        let mut bad_block = empty_block.clone();
        bad_block[0] ^= 0x01;
        let bad_env_path = dir.path().join("bad_envelope.apk");
        write_apk_with_raw_signing_block(&apk_bytes, &meta, &bad_block, &bad_env_path)?;
        let err = verify_apk_signature(&bad_env_path)
            .expect_err("mismatched leading/trailing signing block size must fail");
        assert!(
            err.to_string().contains("leading size"),
            "unexpected error: {err}"
        );
        Ok(())
    }

    fn write_apk_with_raw_signing_block(
        apk_bytes: &[u8],
        meta: &SigningEnvelopeMetadata,
        block: &[u8],
        dest: &Path,
    ) -> Result<()> {
        let mut out = Vec::new();
        out.extend_from_slice(&apk_bytes[..meta.sb_start as usize]);
        out.extend_from_slice(block);
        let new_cd_start = out.len() as u32;
        out.extend_from_slice(&apk_bytes[meta.cd_start as usize..]);
        let new_eocd_pos = out.len() - (apk_bytes.len() - meta.cde_start as usize);
        out[new_eocd_pos + 16..new_eocd_pos + 20].copy_from_slice(&new_cd_start.to_le_bytes());
        std::fs::write(dest, &out)?;
        Ok(())
    }

    #[test]
    fn test_multi_algorithm_dual_v2_v3_signing_and_verification() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let rsa = IdentityKeypair::debug_identity().clone();
        let p256 = IdentityKeypair::test_ecdsa_p256_identity();
        let p384 = IdentityKeypair::test_ecdsa_p384_identity();

        let cases = [
            ("rsa_pkcs1_256", rsa.clone(), false, None),
            ("rsa_pss_256", rsa.clone(), true, None),
            (
                "rsa_pss_512",
                rsa,
                true,
                Some(SigningKeyAlgorithm::RsaPssSha512),
            ),
            ("ecdsa_p256", p256, false, None),
            ("ecdsa_p384", p384, false, None),
        ];

        for (name, key, rsa_pss, explicit_alg) in cases {
            let apk_path = dir.path().join(format!("{name}.apk"));
            make_dummy_apk(&apk_path)?;
            let opts = ApkSigningOptions {
                primary_signer: Some(key.clone()),
                min_sdk: 24,
                scheme: AndroidSigningScheme::Auto,
                rsa_pss,
                explicit_algorithm_override: explicit_alg,
                ..Default::default()
            };
            sign_apk_with_options(&apk_path, &opts)?;

            // Verify both v2 and v3 blocks exist and verify cleanly
            let mut f = File::open(&apk_path)?;
            let env = inspect_signing_block_envelope(&mut f)?;
            assert!(env.blocks.iter().any(|b| b.id == APK_SIGNING_BLOCK_V2_ID));
            assert!(env.blocks.iter().any(|b| b.id == APK_SIGNING_BLOCK_V3_ID));
            assert_eq!(
                (env.cd_start - env.sb_start) % 4096,
                0,
                "APK Signing Block should be 4096-byte aligned with VERITY_PADDING_BLOCK_ID"
            );

            // min_sdk = 24 under Auto must skip v1 JAR signing
            let mut zip = zip::ZipArchive::new(File::open(&apk_path)?)?;
            assert!(zip.by_name("META-INF/MANIFEST.MF").is_err());

            let certs = verify_apk_signature(&apk_path)?;
            assert_eq!(certs.len(), 1);
        }
        Ok(())
    }

    #[test]
    fn test_mixed_digest_key_rotation_v2_v30_v31_and_stripping_protection() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let apk_path = dir.path().join("rotated.apk");
        make_dummy_apk(&apk_path)?;

        // Key A: RSA-2048 SHA-256 -> Key B: ECDSA P-384 SHA-512
        let key_a = IdentityKeypair::debug_identity().clone();
        let key_b = IdentityKeypair::test_ecdsa_p384_identity();
        let lineage = SigningCertificateLineage::create_rotation(&key_a, &key_b, None)?;

        let opts = ApkSigningOptions {
            primary_signer: Some(key_b.clone()),
            legacy_v2_signer: Some(key_a.clone()),
            lineage: Some(lineage),
            min_sdk: 21,
            scheme: AndroidSigningScheme::Auto,
            rsa_pss: false,
            rotation_min_sdk: Some(33),
            explicit_algorithm_override: None,
        };
        sign_apk_with_options(&apk_path, &opts)?;

        // Verify v1 + v2 + v3.0 + v3.1 all pass
        let certs = verify_apk_v1_and_v2(&apk_path)?;
        assert_eq!(certs.len(), 1);

        let apk_bytes = std::fs::read(&apk_path)?;
        let env = inspect_signing_block_envelope(&mut Cursor::new(&apk_bytes))?;
        assert!(env.blocks.iter().any(|b| b.id == APK_SIGNING_BLOCK_V2_ID));
        assert!(env.blocks.iter().any(|b| b.id == APK_SIGNING_BLOCK_V3_ID));
        assert!(env.blocks.iter().any(|b| b.id == APK_SIGNING_BLOCK_V31_ID));

        // Read raw block payloads so we can test stripping attacks
        let v2_rec = env
            .blocks
            .iter()
            .find(|b| b.id == APK_SIGNING_BLOCK_V2_ID)
            .unwrap();
        let v30_rec = env
            .blocks
            .iter()
            .find(|b| b.id == APK_SIGNING_BLOCK_V3_ID)
            .unwrap();
        let v2_raw =
            apk_bytes[v2_rec.start as usize..(v2_rec.start + v2_rec.length) as usize].to_vec();
        let v30_raw =
            apk_bytes[v30_rec.start as usize..(v30_rec.start + v30_rec.length) as usize].to_vec();

        // Negative test 1: stripping v3.1 while leaving 0x559f8b02 in v3.0 MUST fail
        let stripped_v31_block = assemble_signing_block_pairs(
            &[
                (APK_SIGNING_BLOCK_V2_ID, v2_raw.clone()),
                (APK_SIGNING_BLOCK_V3_ID, v30_raw),
            ],
            false,
        )?;
        let stripped_v31_path = dir.path().join("stripped_v31.apk");
        write_apk_with_raw_signing_block(
            &apk_bytes,
            &env,
            &stripped_v31_block,
            &stripped_v31_path,
        )?;
        let err = verify_apk_signature(&stripped_v31_path)
            .expect_err("stripping v3.1 with 0x559f8b02 in v3.0 must fail");
        assert!(
            err.to_string().contains("0x559f8b02") || err.to_string().contains("v3.1"),
            "unexpected error: {err}"
        );

        // Negative test 2: stripping v3.0+v3.1 while leaving 0xbeeff00d in v2 MUST fail
        let stripped_v3_block =
            assemble_signing_block_pairs(&[(APK_SIGNING_BLOCK_V2_ID, v2_raw)], false)?;
        let stripped_v3_path = dir.path().join("stripped_v3.apk");
        write_apk_with_raw_signing_block(&apk_bytes, &env, &stripped_v3_block, &stripped_v3_path)?;
        let err = verify_apk_signature(&stripped_v3_path)
            .expect_err("stripping v3 with 0xbeeff00d in v2 must fail");
        assert!(
            err.to_string().contains("0xbeeff00d"),
            "unexpected error: {err}"
        );

        Ok(())
    }

    #[test]
    fn test_negative_security_outer_inner_sdk_mismatch_and_alg_parity() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let raw_apk = dir.path().join("raw.apk");
        make_dummy_apk(&raw_apk)?;
        let apk_bytes = std::fs::read(&raw_apk)?;
        let meta = inspect_signing_block_envelope(&mut Cursor::new(&apk_bytes))?;
        let digests = compute_apk_digests_parallel(
            &mut Cursor::new(&apk_bytes),
            meta.sb_start,
            meta.cd_start,
            meta.cde_start,
            true,
            false,
        )?;
        let key = IdentityKeypair::debug_identity();

        // 1. Outer vs inner min_sdk mismatch in v3 block must fail
        let mut v3_payload = Vec::new();
        build_apk_v3_signature_block(
            &digests,
            key,
            RSA_PKCS1V15_SHA2_256,
            SigningKeyAlgorithm::RsaPkcs1v15Sha256,
            28,
            APK_MAX_SDK_SIGNED_INT,
            &[],
            &mut v3_payload,
        )?;
        // Patch outer min_sdk right after signers_len(4) + signer_len(4) + sd_len(4) + sd_bytes
        let sd_len = u32::from_le_bytes(v3_payload[8..12].try_into().unwrap()) as usize;
        let outer_min_offset = 12 + sd_len;
        v3_payload[outer_min_offset..outer_min_offset + 4].copy_from_slice(&29u32.to_le_bytes());

        let bad_sdk_block =
            assemble_signing_block_pairs(&[(APK_SIGNING_BLOCK_V3_ID, v3_payload)], false)?;
        let bad_sdk_path = dir.path().join("bad_sdk.apk");
        write_apk_with_raw_signing_block(&apk_bytes, &meta, &bad_sdk_block, &bad_sdk_path)?;
        let err = verify_apk_signature(&bad_sdk_path)
            .expect_err("outer vs inner min_sdk mismatch must fail");
        assert!(
            err.to_string().contains("outer SDK range"),
            "unexpected error: {err}"
        );

        // 2. Unknown future algorithm ID (0x0421) alongside valid 0x0103 MUST succeed
        let digest_256 = digests.sha256.unwrap();
        let cert_der = key.leaf_certificate_der();
        let mut signed_data = Vec::new();
        let d1_len = 4 + 4 + 32u32;
        let d2_len = 4 + 4 + 32u32;
        write_u32_le(&mut signed_data, (d1_len + 4) + (d2_len + 4))?;
        write_u32_le(&mut signed_data, d1_len)?;
        write_u32_le(&mut signed_data, 0x0421)?; // unknown verity alg
        write_u32_le(&mut signed_data, 32)?;
        signed_data.write_all(&[0xAA; 32])?;
        write_u32_le(&mut signed_data, d2_len)?;
        write_u32_le(&mut signed_data, RSA_PKCS1V15_SHA2_256)?;
        write_u32_le(&mut signed_data, 32)?;
        signed_data.write_all(&digest_256)?;
        write_u32_le(&mut signed_data, (cert_der.len() + 4) as u32)?;
        write_u32_le(&mut signed_data, cert_der.len() as u32)?;
        signed_data.write_all(cert_der)?;
        write_u32_le(&mut signed_data, 0)?;

        let sig_valid =
            key.sign_with_algorithm(SigningKeyAlgorithm::RsaPkcs1v15Sha256, &signed_data)?;
        let fake_future_sig = vec![0xBB; 16];
        let mut signer_bytes = Vec::new();
        write_u32_le(&mut signer_bytes, signed_data.len() as u32)?;
        signer_bytes.write_all(&signed_data)?;
        let s1_len = 4 + 4 + fake_future_sig.len() as u32;
        let s2_len = 4 + 4 + sig_valid.len() as u32;
        write_u32_le(&mut signer_bytes, (s1_len + 4) + (s2_len + 4))?;
        write_u32_le(&mut signer_bytes, s1_len)?;
        write_u32_le(&mut signer_bytes, 0x0421)?;
        write_u32_le(&mut signer_bytes, fake_future_sig.len() as u32)?;
        signer_bytes.write_all(&fake_future_sig)?;
        write_u32_le(&mut signer_bytes, s2_len)?;
        write_u32_le(&mut signer_bytes, RSA_PKCS1V15_SHA2_256)?;
        write_u32_le(&mut signer_bytes, sig_valid.len() as u32)?;
        signer_bytes.write_all(&sig_valid)?;
        write_u32_le(&mut signer_bytes, key.spki_der().len() as u32)?;
        signer_bytes.write_all(key.spki_der())?;

        let mut ok_payload = Vec::new();
        write_u32_le(&mut ok_payload, signer_bytes.len() as u32 + 4)?;
        write_u32_le(&mut ok_payload, signer_bytes.len() as u32)?;
        ok_payload.write_all(&signer_bytes)?;
        let ok_block =
            assemble_signing_block_pairs(&[(APK_SIGNING_BLOCK_V2_ID, ok_payload)], false)?;
        let ok_path = dir.path().join("unknown_alg_ok.apk");
        write_apk_with_raw_signing_block(&apk_bytes, &meta, &ok_block, &ok_path)?;
        verify_apk_signature(&ok_path)?;

        // 3. Mismatched signatures vs digests algorithm IDs MUST fail
        let mut bad_signer_bytes = Vec::new();
        write_u32_le(&mut bad_signer_bytes, signed_data.len() as u32)?;
        bad_signer_bytes.write_all(&signed_data)?;
        write_u32_le(&mut bad_signer_bytes, s2_len + 4)?; // only 0x0103 in signatures, missing 0x0421!
        write_u32_le(&mut bad_signer_bytes, s2_len)?;
        write_u32_le(&mut bad_signer_bytes, RSA_PKCS1V15_SHA2_256)?;
        write_u32_le(&mut bad_signer_bytes, sig_valid.len() as u32)?;
        bad_signer_bytes.write_all(&sig_valid)?;
        write_u32_le(&mut bad_signer_bytes, key.spki_der().len() as u32)?;
        bad_signer_bytes.write_all(key.spki_der())?;

        let mut bad_payload = Vec::new();
        write_u32_le(&mut bad_payload, bad_signer_bytes.len() as u32 + 4)?;
        write_u32_le(&mut bad_payload, bad_signer_bytes.len() as u32)?;
        bad_payload.write_all(&bad_signer_bytes)?;
        let bad_block =
            assemble_signing_block_pairs(&[(APK_SIGNING_BLOCK_V2_ID, bad_payload)], false)?;
        let bad_path = dir.path().join("alg_mismatch.apk");
        write_apk_with_raw_signing_block(&apk_bytes, &meta, &bad_block, &bad_path)?;
        let err = verify_apk_signature(&bad_path)
            .expect_err("mismatched signatures vs digests algorithm IDs must fail");
        assert!(
            err.to_string().contains("do not match"),
            "unexpected error: {err}"
        );

        Ok(())
    }

    #[test]
    fn test_preflight_validation_guards() {
        let key_a = IdentityKeypair::debug_identity().clone();
        let key_b = IdentityKeypair::test_ecdsa_p256_identity();
        let lineage = SigningCertificateLineage::create_rotation(&key_a, &key_b, None).unwrap();

        // Intermediate rotation_min_sdk in 29..=32 rejected
        let opts = ApkSigningOptions {
            primary_signer: Some(key_b.clone()),
            legacy_v2_signer: Some(key_a),
            lineage: Some(lineage.clone()),
            min_sdk: 24,
            rotation_min_sdk: Some(30),
            ..Default::default()
        };
        assert!(validate_signing_options(&opts).is_err());

        // Rotation with min_sdk < rotation_min_sdk without legacy_v2_signer rejected
        let opts_missing_legacy = ApkSigningOptions {
            primary_signer: Some(key_b),
            legacy_v2_signer: None,
            lineage: Some(lineage),
            min_sdk: 28,
            rotation_min_sdk: Some(33),
            ..Default::default()
        };
        assert!(validate_signing_options(&opts_missing_legacy).is_err());

        // V3Only with min_sdk < 28 rejected
        let opts_v3_low_sdk = ApkSigningOptions {
            min_sdk: 24,
            scheme: AndroidSigningScheme::V3Only,
            ..Default::default()
        };
        assert!(validate_signing_options(&opts_v3_low_sdk).is_err());
    }

    #[test]
    fn test_lowercase_manifest_mf_does_not_bypass_v1_continuity() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let apk_path = dir.path().join("lowercase_v1.apk");
        {
            let file = File::create(&apk_path)?;
            let mut zip = zip::ZipWriter::new(file);
            let opts = zip::write::SimpleFileOptions::default();
            zip.start_file("AndroidManifest.xml", opts)?;
            zip.write_all(b"manifest-payload-bytes")?;
            zip.start_file("meta-inf/manifest.mf", opts)?;
            zip.write_all(b"Manifest-Version: 1.0\r\n\r\n")?;
            zip.finish()?;
        }

        let key = IdentityKeypair::test_ecdsa_p256_identity();
        let opts = ApkSigningOptions {
            primary_signer: Some(key),
            min_sdk: 24,
            scheme: AndroidSigningScheme::V2V3,
            ..Default::default()
        };
        seal_apk_signing_block_with_options(&apk_path, &opts)?;

        let err = verify_apk_signature(&apk_path)
            .expect_err("lowercase meta-inf/manifest.mf without valid v1 signature must fail");
        assert!(
            err.to_string()
                .contains("Missing paired JAR signature files"),
            "unexpected error: {err}"
        );
        Ok(())
    }

    #[test]
    fn test_duplicate_v2_and_v3_additional_attributes_rejected() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let raw_apk = dir.path().join("raw.apk");
        make_dummy_apk(&raw_apk)?;
        let apk_bytes = std::fs::read(&raw_apk)?;
        let meta = inspect_signing_block_envelope(&mut Cursor::new(&apk_bytes))?;
        let digests = compute_apk_digests_parallel(
            &mut Cursor::new(&apk_bytes),
            meta.sb_start,
            meta.cd_start,
            meta.cde_start,
            true,
            false,
        )?;
        let key = IdentityKeypair::debug_identity();
        let digest_256 = digests.sha256.unwrap();
        let cert_der = key.leaf_certificate_der();

        // 1. Duplicate attribute in v2 signed_data
        let mut v2_attrs = Vec::new();
        for _ in 0..2 {
            write_u32_le(&mut v2_attrs, 8)?;
            write_u32_le(&mut v2_attrs, STRIPPING_PROTECTION_ATTR_ID)?;
            write_u32_le(&mut v2_attrs, 3)?;
        }
        let mut v2_sd = Vec::new();
        write_u32_le(&mut v2_sd, 44)?;
        write_u32_le(&mut v2_sd, 40)?;
        write_u32_le(&mut v2_sd, RSA_PKCS1V15_SHA2_256)?;
        write_u32_le(&mut v2_sd, 32)?;
        v2_sd.write_all(&digest_256)?;
        write_u32_le(&mut v2_sd, (cert_der.len() + 4) as u32)?;
        write_u32_le(&mut v2_sd, cert_der.len() as u32)?;
        v2_sd.write_all(cert_der)?;
        write_u32_le(&mut v2_sd, v2_attrs.len() as u32)?;
        v2_sd.write_all(&v2_attrs)?;

        let v2_sig = key.sign_with_algorithm(SigningKeyAlgorithm::RsaPkcs1v15Sha256, &v2_sd)?;
        let mut v2_signer = Vec::new();
        write_u32_le(&mut v2_signer, v2_sd.len() as u32)?;
        v2_signer.write_all(&v2_sd)?;
        let sig_entry_len = 8 + v2_sig.len() as u32;
        write_u32_le(&mut v2_signer, sig_entry_len + 4)?;
        write_u32_le(&mut v2_signer, sig_entry_len)?;
        write_u32_le(&mut v2_signer, RSA_PKCS1V15_SHA2_256)?;
        write_u32_le(&mut v2_signer, v2_sig.len() as u32)?;
        v2_signer.write_all(&v2_sig)?;
        write_u32_le(&mut v2_signer, key.spki_der().len() as u32)?;
        v2_signer.write_all(key.spki_der())?;

        let mut v2_payload = Vec::new();
        write_u32_le(&mut v2_payload, v2_signer.len() as u32 + 4)?;
        write_u32_le(&mut v2_payload, v2_signer.len() as u32)?;
        v2_payload.write_all(&v2_signer)?;

        let v2_block =
            assemble_signing_block_pairs(&[(APK_SIGNING_BLOCK_V2_ID, v2_payload)], false)?;
        let dup_v2_path = dir.path().join("dup_v2_attr.apk");
        write_apk_with_raw_signing_block(&apk_bytes, &meta, &v2_block, &dup_v2_path)?;
        let err = verify_apk_signature(&dup_v2_path)
            .expect_err("duplicate v2 additional attribute must fail");
        assert!(
            err.to_string().contains("duplicate additional attribute"),
            "unexpected error: {err}"
        );

        // 2. Duplicate attribute in v3 signed_data
        let v3_attrs = [
            (
                ROTATION_MIN_SDK_VERSION_ATTR_ID,
                33u32.to_le_bytes().to_vec(),
            ),
            (
                ROTATION_MIN_SDK_VERSION_ATTR_ID,
                33u32.to_le_bytes().to_vec(),
            ),
        ];
        let mut v3_payload = Vec::new();
        build_apk_v3_signature_block(
            &digests,
            key,
            RSA_PKCS1V15_SHA2_256,
            SigningKeyAlgorithm::RsaPkcs1v15Sha256,
            28,
            APK_MAX_SDK_SIGNED_INT,
            &v3_attrs,
            &mut v3_payload,
        )?;
        let v3_block =
            assemble_signing_block_pairs(&[(APK_SIGNING_BLOCK_V3_ID, v3_payload)], false)?;
        let dup_v3_path = dir.path().join("dup_v3_attr.apk");
        write_apk_with_raw_signing_block(&apk_bytes, &meta, &v3_block, &dup_v3_path)?;
        let err = verify_apk_signature(&dup_v3_path)
            .expect_err("duplicate v3 additional attribute must fail");
        assert!(
            err.to_string().contains("duplicate additional attribute"),
            "unexpected error: {err}"
        );

        Ok(())
    }

    #[test]
    fn test_verify_apk_authenticity_pinned_fingerprints_and_debug_key() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let p256 = IdentityKeypair::test_ecdsa_p256_identity();
        let p256_fp = hex::encode(Sha256::digest(p256.leaf_certificate_der()));

        let prod_apk = dir.path().join("prod.apk");
        make_dummy_apk(&prod_apk)?;
        sign_apk_with_options(
            &prod_apk,
            &ApkSigningOptions {
                primary_signer: Some(p256),
                min_sdk: 24,
                scheme: AndroidSigningScheme::Auto,
                ..Default::default()
            },
        )?;

        let ok_report = verify_apk_authenticity(
            &prod_apk,
            &TrustPolicy::PinnedFingerprints(vec![p256_fp.clone()]),
        )?;
        assert!(ok_report.verified_integrity);
        assert_eq!(ok_report.trust_status, TrustStatus::Trusted);
        assert_eq!(
            ok_report
                .signer
                .as_ref()
                .map(|s| s.fingerprint_sha256.as_str()),
            Some(p256_fp.as_str())
        );

        let wrong_report = verify_apk_authenticity(
            &prod_apk,
            &TrustPolicy::PinnedFingerprints(vec!["00".repeat(32)]),
        )?;
        assert!(wrong_report.verified_integrity);
        assert_eq!(wrong_report.trust_status, TrustStatus::Untrusted);

        let debug_apk = dir.path().join("debug.apk");
        make_dummy_apk(&debug_apk)?;
        sign_apk_file(&debug_apk, None)?;

        let debug_report = verify_apk_authenticity(&debug_apk, &TrustPolicy::IntegrityOnly)?;
        assert!(debug_report.verified_integrity);
        assert_eq!(debug_report.trust_status, TrustStatus::DebugKey);

        let debug_unpinned =
            verify_apk_authenticity(&debug_apk, &TrustPolicy::PinnedFingerprints(vec![p256_fp]))?;
        assert!(debug_unpinned.verified_integrity);
        assert_eq!(debug_unpinned.trust_status, TrustStatus::DebugKey);

        Ok(())
    }

    #[test]
    fn test_key_rotation_without_legacy_v2_signer_roundtrip_succeeds() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = IdentityKeypair::test_ecdsa_p256_identity();
        let rotated = IdentityKeypair::test_ecdsa_p384_identity();
        let lineage = SigningCertificateLineage::create_rotation(&root, &rotated, None)?;

        let apk_path = dir.path().join("v3_only_rotated.apk");
        make_dummy_apk(&apk_path)?;
        sign_apk_with_options(
            &apk_path,
            &ApkSigningOptions {
                primary_signer: Some(rotated.clone()),
                legacy_v2_signer: None,
                lineage: Some(lineage.clone()),
                min_sdk: 28,
                rotation_min_sdk: Some(28),
                scheme: AndroidSigningScheme::Auto,
                ..Default::default()
            },
        )?;

        let certs = verify_apk_signature(&apk_path)?;
        assert_eq!(certs.len(), 1);

        // V1V2V3 without legacy_v2_signer must be rejected cleanly.
        let v1v2v3_apk = dir.path().join("v1v2v3_no_legacy.apk");
        make_dummy_apk(&v1v2v3_apk)?;
        let err = sign_apk_with_options(
            &v1v2v3_apk,
            &ApkSigningOptions {
                primary_signer: Some(rotated),
                legacy_v2_signer: None,
                lineage: Some(lineage),
                min_sdk: 28,
                rotation_min_sdk: Some(28),
                scheme: AndroidSigningScheme::V1V2V3,
                ..Default::default()
            },
        )
        .expect_err("V1V2V3 with rotation lineage and no legacy_v2_signer must fail");
        assert!(
            err.to_string().contains("legacy_v2_signer"),
            "unexpected error: {err}"
        );

        Ok(())
    }

    #[test]
    fn test_duplicate_v2_block_id_rejected() -> Result<()> {
        use std::io::Read;
        let dir = tempfile::tempdir()?;
        let apk_path = dir.path().join("dup_v2.apk");
        make_dummy_apk(&apk_path)?;
        let signer = IdentityKeypair::test_ecdsa_p256_identity();
        sign_apk_with_options(
            &apk_path,
            &ApkSigningOptions {
                primary_signer: Some(signer),
                scheme: AndroidSigningScheme::V2Only,
                ..Default::default()
            },
        )?;

        // Extract existing v2 block payload and re-assemble with duplicate v2 pair.
        let mut reader = BufReader::new(File::open(&apk_path)?);
        let env = inspect_signing_block_envelope(&mut reader)?;
        let v2_rec = env
            .blocks
            .iter()
            .find(|b| b.id == APK_SIGNING_BLOCK_V2_ID)
            .expect("v2 block");
        let mut v2_payload = vec![0u8; v2_rec.length as usize];
        reader.seek(SeekFrom::Start(v2_rec.start))?;
        reader.read_exact(&mut v2_payload)?;
        drop(reader);

        let all_bytes = std::fs::read(&apk_path)?;
        let mut new_apk_bytes = Vec::new();
        new_apk_bytes.extend_from_slice(&all_bytes[..env.sb_start as usize]);
        let dup_block = assemble_signing_block_pairs(
            &[
                (APK_SIGNING_BLOCK_V2_ID, v2_payload.clone()),
                (APK_SIGNING_BLOCK_V2_ID, v2_payload),
            ],
            false,
        )?;
        let new_cd_start = new_apk_bytes.len() as u64;
        new_apk_bytes.extend_from_slice(&dup_block);
        let cd_len = (env.cde_start - env.cd_start) as usize;
        new_apk_bytes.extend_from_slice(&all_bytes[env.cd_start as usize..env.cde_start as usize]);
        let mut eocd = all_bytes[env.cde_start as usize..].to_vec();
        eocd[16..20].copy_from_slice(&(new_cd_start as u32 + dup_block.len() as u32).to_le_bytes());
        let _ = cd_len;
        new_apk_bytes.extend_from_slice(&eocd);

        let dup_apk = dir.path().join("dup_v2_injected.apk");
        std::fs::write(&dup_apk, new_apk_bytes)?;
        let err = verify_apk_signature(&dup_apk).expect_err("duplicate v2 block must fail");
        assert!(
            err.to_string().contains("duplicate v2 block"),
            "unexpected error: {err}"
        );
        Ok(())
    }

    #[test]
    fn test_two_signer_v1_continuity_rejects_dropped_signer() -> Result<()> {
        use crate::package::jar_sign::{generate_jar_signature_from_digests, JarSignOptions};
        use std::collections::BTreeMap;

        let dir = tempfile::tempdir()?;
        let signer1 = IdentityKeypair::test_ecdsa_p256_identity();
        let signer2 = IdentityKeypair::test_ecdsa_p384_identity();

        let payload = b"dex-payload";
        let mut digests = BTreeMap::new();
        let mut h = [0u8; 32];
        h.copy_from_slice(&Sha256::digest(payload));
        digests.insert("classes.dex".to_string(), h);

        let f1 = generate_jar_signature_from_digests(
            &digests,
            Some(&signer1),
            &JarSignOptions::apk_v1_with_v2(),
        )?;
        let f2 = generate_jar_signature_from_digests(
            &digests,
            Some(&signer2),
            &JarSignOptions::apk_v1_with_v2(),
        )?;

        let apk_path = dir.path().join("two_v1_one_v2.apk");
        {
            let f = File::create(&apk_path)?;
            let mut w = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();
            w.start_file("classes.dex", opts)?;
            w.write_all(payload)?;
            w.start_file("META-INF/MANIFEST.MF", opts)?;
            w.write_all(&f1[0].1)?;
            w.start_file("META-INF/CERT.SF", opts)?;
            w.write_all(&f1[1].1)?;
            w.start_file("META-INF/CERT.EC", opts)?;
            w.write_all(&f1[2].1)?;
            w.start_file("META-INF/SECOND.SF", opts)?;
            w.write_all(&f2[1].1)?;
            w.start_file("META-INF/SECOND.EC", opts)?;
            w.write_all(&f2[2].1)?;
            w.finish()?;
        }

        // Seal v2 directly with only signer1 (dropping signer2 from v2) while keeping stale v1
        // intact so the verifier's v1/v2 signer continuity check is exercised.
        seal_apk_signing_block_with_options(
            &apk_path,
            &ApkSigningOptions {
                primary_signer: Some(signer1),
                scheme: AndroidSigningScheme::V2Only,
                ..Default::default()
            },
        )?;

        let err = verify_apk_signature(&apk_path)
            .expect_err("2-signer v1 with only 1-signer v2 must fail continuity");
        assert!(
            err.to_string().contains("ancestor signer certificate"),
            "unexpected error: {err}"
        );
        Ok(())
    }

    #[test]
    fn test_resign_without_v1_strips_stale_meta_inf_and_pinning_debug_pem_in_x509_store_is_trusted(
    ) -> Result<()> {
        let dir = tempfile::tempdir()?;
        let apk_path = dir.path().join("resign_v2.apk");
        make_dummy_apk(&apk_path)?;

        // Initial sign with v1 + v2 + v3 using the built-in debug identity.
        sign_apk_file(&apk_path, None)?;
        {
            let archive = zip::ZipArchive::new(File::open(&apk_path)?)?;
            assert!(
                archive
                    .file_names()
                    .any(|n| n.is_ok_and(|s| crate::package::jar_sign::is_jar_signature_file(&s))),
                "initial v1+v2+v3 APK must contain META-INF v1 signature files"
            );
        }

        // Policy-before-debug ordering:
        // 1. Pinning DEFAULT_DEBUG_PEM via PinnedFingerprints yields Trusted.
        let debug_fp = hex::encode(Sha256::digest(
            IdentityKeypair::debug_identity().leaf_certificate_der(),
        ));
        let pinned_debug_report = verify_apk_authenticity_reader(
            File::open(&apk_path)?,
            &TrustPolicy::PinnedFingerprints(vec![debug_fp]),
        )?;
        assert!(pinned_debug_report.verified_integrity);
        assert_eq!(pinned_debug_report.trust_status, TrustStatus::Trusted);

        // 2. X509TrustStore evaluates X.509 chain rules BEFORE falling back to DebugKey
        //    (DEFAULT_DEBUG_PEM is a non-CA leaf cert, so X.509 validation runs and reports
        //    its chain diagnostic before falling back to DebugKey).
        let x509_debug_report = verify_apk_authenticity_reader(
            File::open(&apk_path)?,
            &TrustPolicy::X509TrustStore {
                roots_pem: vec![crorust_common::DEFAULT_DEBUG_PEM.as_bytes().to_vec()],
                check_time: None,
                clock_skew: std::time::Duration::from_secs(300),
                require_publisher_match: false,
            },
        )?;
        assert!(x509_debug_report.verified_integrity);
        assert_eq!(x509_debug_report.trust_status, TrustStatus::DebugKey);
        assert!(
            x509_debug_report
                .diagnostics
                .iter()
                .any(|d| d.contains("X.509 trust validation failed")),
            "X509TrustStore must run X.509 validation before DebugKey fallback: {:?}",
            x509_debug_report.diagnostics
        );

        // Re-sign the v1-signed APK with min_sdk=24 (!should_sign_v1()) using a different key.
        let new_key = IdentityKeypair::test_ecdsa_p256_identity();
        let new_cert_der = new_key.leaf_certificate_der().to_vec();
        let new_fp = hex::encode(Sha256::digest(&new_cert_der));
        sign_apk_with_options(
            &apk_path,
            &ApkSigningOptions {
                primary_signer: Some(new_key),
                min_sdk: 24,
                scheme: AndroidSigningScheme::Auto,
                ..Default::default()
            },
        )?;

        // All stale v1 META-INF signature entries must have been stripped.
        {
            let archive = zip::ZipArchive::new(File::open(&apk_path)?)?;
            assert!(
                !archive
                    .file_names()
                    .any(|n| n.is_ok_and(|s| crate::package::jar_sign::is_jar_signature_file(&s))),
                "re-signing with min_sdk=24 must strip stale META-INF v1 signature entries"
            );
        }

        let report = verify_apk_authenticity_reader(
            File::open(&apk_path)?,
            &TrustPolicy::PinnedFingerprints(vec![new_fp]),
        )?;
        assert!(report.verified_integrity);
        assert_eq!(report.trust_status, TrustStatus::Trusted);

        let x509_trusted = verify_apk_authenticity_reader(
            File::open(&apk_path)?,
            &TrustPolicy::X509TrustStore {
                roots_pem: vec![new_cert_der],
                check_time: None,
                clock_skew: std::time::Duration::from_secs(300),
                require_publisher_match: false,
            },
        )?;
        assert!(x509_trusted.verified_integrity);
        assert_eq!(x509_trusted.trust_status, TrustStatus::Trusted);
        Ok(())
    }

    #[test]
    fn test_v2_only_apk_rejects_duplicate_zip_cd_entries() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut raw = Cursor::new(Vec::new());
        {
            let mut w = zip::ZipWriter::new(&mut raw);
            let opts = zip::write::SimpleFileOptions::default();
            w.start_file("classes.dex", opts)?;
            w.write_all(b"real-dex")?;
            w.start_file("classes.dax", opts)?;
            w.write_all(b"evil-dex")?;
            w.finish()?;
        }
        let mut patched = raw.into_inner();
        for i in 0..patched.len().saturating_sub(11) {
            if &patched[i..i + 11] == b"classes.dax" {
                patched[i..i + 11].copy_from_slice(b"classes.dex");
            }
        }
        let apk_path = dir.path().join("dup_cd_v2_only.apk");
        std::fs::write(&apk_path, patched)?;

        let key = IdentityKeypair::test_ecdsa_p256_identity();
        seal_apk_signing_block_with_options(
            &apk_path,
            &ApkSigningOptions {
                primary_signer: Some(key),
                min_sdk: 24,
                scheme: AndroidSigningScheme::V2Only,
                ..Default::default()
            },
        )?;

        let err =
            verify_apk_authenticity_reader(File::open(&apk_path)?, &TrustPolicy::IntegrityOnly)
                .expect_err("duplicate ZIP CD entry must be rejected on v2-only APK");
        assert!(
            err.to_string().contains("Duplicate ZIP entry"),
            "unexpected error: {err}"
        );
        Ok(())
    }

    #[test]
    fn test_v30_to_v31_multihop_lineage_continuity() -> Result<()> {
        let key_a = IdentityKeypair::debug_identity().clone();
        let key_b = IdentityKeypair::test_ecdsa_p256_identity();
        let key_c = IdentityKeypair::test_ecdsa_p384_identity();

        let lin_ab = SigningCertificateLineage::create_rotation(&key_a, &key_b, None)?;
        let mut lin_abc = lin_ab.clone();
        lin_abc.extend_rotation(&key_b, &key_c, None)?;
        let lin_ac = SigningCertificateLineage::create_rotation(&key_a, &key_c, None)?;

        let mk_signer = |key: &IdentityKeypair, lin: Option<SigningCertificateLineage>| {
            let der = key.leaf_certificate_der().to_vec();
            VerifiedSignerInfo {
                leaf_cert_der: der.clone(),
                cert_chain_der: vec![der],
                stripping_protection_scheme: None,
                rotation_min_sdk_attr: None,
                lineage: lin,
                min_sdk: Some(28),
            }
        };
        let mk_res = |signer: VerifiedSignerInfo| VerifiedSchemeResult {
            certs: Vec::new(),
            signers: vec![signer],
        };

        let v30_ab = mk_res(mk_signer(&key_b, Some(lin_ab)));
        let v31_abc = mk_res(mk_signer(&key_c, Some(lin_abc)));
        verify_v30_v31_continuity(&v30_ab, &v31_abc)?;

        let v30_ac = mk_res(mk_signer(&key_c, Some(lin_ac)));
        let err = verify_v30_v31_continuity(&v30_ac, &v31_abc)
            .expect_err("mismatched v3.0 lineage [A->C] must fail against v3.1 [A->B->C]");
        assert!(
            err.to_string().contains("lineage"),
            "unexpected error: {err:#}"
        );
        Ok(())
    }

    #[test]
    fn test_v3_multi_signer_disjoint_and_overlapping_sdk_ranges() -> Result<()> {
        use super::super::select_apk_signing_algorithm;

        let dir = tempfile::tempdir()?;
        let raw_apk = dir.path().join("disjoint_v3.apk");
        make_dummy_apk(&raw_apk)?;
        let apk_bytes = std::fs::read(&raw_apk)?;
        let mut cursor = Cursor::new(&apk_bytes);
        let meta = inspect_signing_block_envelope(&mut cursor)?;
        let digests = compute_apk_digests_parallel(
            &mut cursor,
            meta.sb_start,
            meta.cd_start,
            meta.cde_start,
            true,
            false,
        )?;

        let key_a = IdentityKeypair::debug_identity().clone();
        let key_b = IdentityKeypair::test_ecdsa_p256_identity();
        let (alg_a_id, alg_a) = select_apk_signing_algorithm(&key_a, false);
        let (alg_b_id, alg_b) = select_apk_signing_algorithm(&key_b, false);

        let build_multi_v3_val = |ranges: &[(
            u32,
            u32,
            &IdentityKeypair,
            u32,
            SigningKeyAlgorithm,
        )]|
         -> Result<Vec<u8>> {
            let mut entries = Vec::new();
            for &(min_sdk, max_sdk, key, alg_id, alg) in ranges {
                let mut single = Vec::new();
                build_apk_v3_signature_block(
                    &digests,
                    key,
                    alg_id,
                    alg,
                    min_sdk,
                    max_sdk,
                    &[],
                    &mut single,
                )?;
                // `build_apk_v3_signature_block` prepends the 4-byte outer signers-sequence length;
                // strip it so multiple signers share one outer sequence length prefix.
                entries.extend_from_slice(&single[4..]);
            }
            let mut val = Vec::with_capacity(4 + entries.len());
            write_u32_le(&mut val, entries.len() as u32)?;
            val.extend_from_slice(&entries);
            Ok(val)
        };

        // 1. Disjoint ranges [28..=32] and [33..=i32::MAX] must pass verification.
        let disjoint_val = build_multi_v3_val(&[
            (28, 32, &key_a, alg_a_id, alg_a),
            (33, APK_MAX_SDK_SIGNED_INT, &key_b, alg_b_id, alg_b),
        ])?;
        let parsed_disjoint = super::super::v2_v3_codec::read_v3_signature_block(
            &mut Cursor::new(&disjoint_val),
            disjoint_val.len() as u64,
        )?;
        let res = verify_v3_block(&parsed_disjoint, &digests, "v3", 28)?;
        assert_eq!(res.signers.len(), 2);

        // 2. Overlapping ranges [28..=33] and [33..=i32::MAX] must be rejected.
        let overlap_val = build_multi_v3_val(&[
            (28, 33, &key_a, alg_a_id, alg_a),
            (33, APK_MAX_SDK_SIGNED_INT, &key_b, alg_b_id, alg_b),
        ])?;
        let parsed_overlap = super::super::v2_v3_codec::read_v3_signature_block(
            &mut Cursor::new(&overlap_val),
            overlap_val.len() as u64,
        )?;
        let err = verify_v3_block(&parsed_overlap, &digests, "v3", 28)
            .err()
            .expect("overlapping SDK ranges must fail");
        assert!(
            err.to_string().contains("overlapping"),
            "unexpected error: {err:#}"
        );
        Ok(())
    }
}
