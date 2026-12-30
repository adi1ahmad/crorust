use crate::package::authenticity::evaluate_x509_trust_policy;
use anyhow::{bail, Context, Result};
use base64::prelude::*;
use crorust_common::crypto::cms::{
    split_der_tlv, strip_der_tlv_header, verify_cms_signed_data_detailed, CmsContentMode,
    CmsSignedDataBuilder, RsaCmsSigOidMode,
};
use crorust_common::crypto::{validate_x509_certificate_der, TrustPolicy, VerificationReport};
use crorust_common::identity_keypair::{IdentityKeypair, SigningKeyAlgorithm};
use crorust_common::{atomic_replace_file, ArchiveEntryOptions, BoundaryZipArchive};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const OID_PKCS7_DATA: &[u32] = &[1, 2, 840, 113549, 1, 7, 1];

#[non_exhaustive]
#[derive(Clone, Debug, Default)]
pub struct JarSignOptions {
    /// APK signature scheme IDs to declare in `X-Android-APK-Signed` inside `META-INF/CERT.SF`.
    /// Empty for AABs (v1-only); `[2]` for v1+v2 APKs; `[2, 3]` for v1+v2+v3 (and v3.1) APKs.
    pub apk_signed_schemes: Vec<u32>,
}

impl JarSignOptions {
    pub fn aab_v1_only() -> Self {
        Self {
            apk_signed_schemes: Vec::new(),
        }
    }

    pub fn apk_v1_with_v2() -> Self {
        Self {
            apk_signed_schemes: vec![2],
        }
    }

    /// Declares `X-Android-APK-Signed: 2, 3` (never `31`, even when v3.1 is present, matching AOSP).
    pub fn apk_v1_with_v2_and_v3() -> Self {
        Self {
            apk_signed_schemes: vec![2, 3],
        }
    }

    pub fn apk_v1_with_schemes(apk_signed_schemes: Vec<u32>) -> Self {
        Self { apk_signed_schemes }
    }
}

#[non_exhaustive]
#[derive(Debug)]
pub struct JarVerificationResult {
    /// APK signature scheme IDs declared in `X-Android-APK-Signed`.
    pub x_android_apk_signed: Vec<u32>,
    /// DER-encoded matched signer leaf certificate.
    pub certificate_der: Vec<u8>,
    /// DER-encoded signer certificate chain ordered `[leaf, intermediates...]`.
    pub certificate_chain_der: Vec<Vec<u8>>,
}

/// Returns the JAR signature block filename (`META-INF/CERT.RSA` or `META-INF/CERT.EC`)
/// and the CMS signing algorithm to use for `signer`.
///
/// RSA keys (even when RSA-PSS is enabled for APK v2/v3) always sign v1 JAR / `.aab`
/// `META-INF/CERT.RSA` with `RSA-PKCS#1 v1.5 + SHA-256` (`sha256WithRSAEncryption`) for
/// maximum compatibility with JDK `jarsigner` and Google Play `.aab` ingestion.
pub fn jar_signature_block_spec(signer: &IdentityKeypair) -> (&'static str, SigningKeyAlgorithm) {
    match signer.algorithm() {
        SigningKeyAlgorithm::RsaPkcs1v15Sha256
        | SigningKeyAlgorithm::RsaPkcs1v15Sha384
        | SigningKeyAlgorithm::RsaPkcs1v15Sha512
        | SigningKeyAlgorithm::RsaPssSha256
        | SigningKeyAlgorithm::RsaPssSha512 => {
            ("META-INF/CERT.RSA", SigningKeyAlgorithm::RsaPkcs1v15Sha256)
        }
        SigningKeyAlgorithm::EcdsaP256Sha256 => {
            ("META-INF/CERT.EC", SigningKeyAlgorithm::EcdsaP256Sha256)
        }
        SigningKeyAlgorithm::EcdsaP384Sha384 | SigningKeyAlgorithm::EcdsaP384Sha512 => {
            ("META-INF/CERT.EC", SigningKeyAlgorithm::EcdsaP384Sha512)
        }
    }
}

/// Returns `true` if `name` is a JAR signature metadata file under `META-INF/`
/// that must not be listed in `META-INF/MANIFEST.MF` and must be stripped before
/// re-signing an archive. Non-signature metadata under `META-INF/` (such as
/// `META-INF/androidx.core_core.version` or `META-INF/services/*`) returns `false`
/// so it remains protected by `MANIFEST.MF`.
pub fn is_jar_signature_file(name: &str) -> bool {
    if name.len() <= 9 || !name[..9].eq_ignore_ascii_case("META-INF/") {
        return false;
    }
    let rest = &name[9..];
    if rest.contains('/') {
        return false;
    }
    let upper = rest.to_ascii_uppercase();
    upper == "MANIFEST.MF"
        || upper.ends_with(".SF")
        || upper.ends_with(".RSA")
        || upper.ends_with(".DSA")
        || upper.ends_with(".EC")
        || upper.starts_with("SIG-")
}

/// Scans the raw ZIP Central Directory directly so duplicate entry names are caught
/// even though `zip::ZipArchive` deduplicates its internal name map on load.
pub(crate) fn reject_duplicate_zip_cd_entries<R: Read + Seek>(file: &mut R) -> Result<()> {
    let zip_loc = crorust_common::CentralDirectoryLocator::new(file)?;
    let cd_offset = zip_loc.cd_start;
    let cd_end = cd_offset
        .checked_add(zip_loc.cd_size)
        .context("ZIP Central Directory range overflow")?;

    file.seek(SeekFrom::Start(cd_offset))?;
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    let mut seen_meta_inf_upper: HashSet<String> = HashSet::new();
    let mut pos = cd_offset;
    let mut hdr = [0u8; 46];
    while pos < cd_end {
        anyhow::ensure!(
            cd_end - pos >= 46,
            "Truncated ZIP Central Directory file header"
        );
        file.read_exact(&mut hdr)?;
        anyhow::ensure!(
            &hdr[0..4] == b"PK\x01\x02",
            "Invalid ZIP Central Directory entry signature"
        );
        let name_len = u16::from_le_bytes([hdr[28], hdr[29]]) as usize;
        let extra_len = u16::from_le_bytes([hdr[30], hdr[31]]) as u64;
        let comment_len = u16::from_le_bytes([hdr[32], hdr[33]]) as u64;
        let entry_total = 46u64
            .checked_add(name_len as u64)
            .and_then(|n| n.checked_add(extra_len))
            .and_then(|n| n.checked_add(comment_len))
            .context("ZIP Central Directory header length overflow")?;
        anyhow::ensure!(
            cd_end - pos >= entry_total,
            "ZIP Central Directory entry extends past Central Directory end"
        );
        let mut name_bytes = vec![0u8; name_len];
        file.read_exact(&mut name_bytes)?;
        if !seen.insert(name_bytes.clone()) {
            let display = String::from_utf8_lossy(&name_bytes);
            bail!("Duplicate ZIP entry `{display}` rejected");
        }
        if let Ok(name_str) = std::str::from_utf8(&name_bytes) {
            if name_str.len() >= 9 && name_str[..9].eq_ignore_ascii_case("META-INF/") {
                let upper = name_str.to_ascii_uppercase();
                if !seen_meta_inf_upper.insert(upper) {
                    bail!("Case-colliding META-INF ZIP entry `{name_str}` rejected");
                }
            }
        }
        let skip = extra_len + comment_len;
        if skip > 0 {
            file.seek(SeekFrom::Current(skip as i64))?;
        }
        pos += entry_total;
    }

    Ok(())
}

const MAX_JAR_SIG_METADATA_BYTES: u64 = 16 * 1024 * 1024;

fn read_bounded_zip_entry<R: Read + Seek>(
    archive: &mut zip::ZipArchive<R>,
    idx: usize,
    max_bytes: u64,
    label: &str,
) -> Result<Vec<u8>> {
    let entry = archive.by_index(idx)?;
    let mut buf = Vec::new();
    let mut limited = entry.take(max_bytes.saturating_add(1));
    limited.read_to_end(&mut buf)?;
    anyhow::ensure!(
        (buf.len() as u64) <= max_bytes,
        "JAR signature metadata entry `{label}` exceeds maximum allowed size ({max_bytes} bytes)"
    );
    Ok(buf)
}

fn copy_bounded_and_hash(
    reader: &mut impl Read,
    tracker: &mut crorust_common::ExtractionLimitTracker,
    label: &str,
) -> Result<[u8; 32]> {
    let cap = tracker
        .remaining_entry_cap(label)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let mut limited = reader.take(cap.saturating_add(1));
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut written: u64 = 0;
    loop {
        let n = limited.read(&mut buf)?;
        if n == 0 {
            break;
        }
        written = written.saturating_add(n as u64);
        anyhow::ensure!(
            written <= cap,
            "JAR entry `{label}` exceeded extraction byte limit ({cap} bytes)"
        );
        hasher.update(&buf[..n]);
    }
    tracker
        .record_bytes(written, label)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&hasher.finalize());
    Ok(out)
}

/// Computes SHA-256 digests for all non-signature file entries in an existing ZIP archive.
pub fn compute_zip_entry_digests(zip_path: &Path) -> Result<BTreeMap<String, [u8; 32]>> {
    let mut file = std::fs::File::open(zip_path).with_context(|| {
        format!(
            "Failed opening archive for JAR digest: {}",
            zip_path.display()
        )
    })?;
    reject_duplicate_zip_cd_entries(&mut file)?;
    file.seek(SeekFrom::Start(0))?;

    let mut archive = zip::ZipArchive::new(file)?;
    let mut digests = BTreeMap::new();
    let mut seen_names = HashSet::with_capacity(archive.len());
    let mut tracker = crorust_common::ExtractionLimitTracker::new(
        crorust_common::ArchiveExtractionLimits::DEFAULT,
    );
    tracker
        .check_entry_count(archive.len(), "JAR archive")
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    for i in 0..archive.len() {
        let mut entry = archive.by_index(i)?;
        let name = entry.name()?.into_owned();
        anyhow::ensure!(
            seen_names.insert(name.clone()),
            "Duplicate ZIP entry `{name}` rejected during JAR digest calculation"
        );
        if entry.is_dir() || is_jar_signature_file(&name) {
            continue;
        }
        tracker
            .record_entry(&name)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let out = copy_bounded_and_hash(&mut entry, &mut tracker, &name)?;
        digests.insert(name, out);
    }

    Ok(digests)
}

pub fn generate_jar_signature_from_digests(
    entry_digests_raw: &BTreeMap<String, [u8; 32]>,
    signer: Option<&IdentityKeypair>,
    opts: &JarSignOptions,
) -> Result<Vec<(String, Vec<u8>)>> {
    let signer = signer.unwrap_or_else(|| IdentityKeypair::debug_identity());

    let main_section = "Manifest-Version: 1.0\r\nCreated-By: 1.0 (crorust)\r\n\r\n";
    let main_section_digest = Sha256::digest(main_section.as_bytes());

    let mut manifest_mf = String::from(main_section);
    let mut section_digests = BTreeMap::new();

    for (name, raw_sha256) in entry_digests_raw {
        if is_jar_signature_file(name) {
            continue;
        }
        let b64_digest = BASE64_STANDARD.encode(raw_sha256);
        let name_line = format_jar_header_line("Name", name);
        let section = format!("{name_line}SHA-256-Digest: {b64_digest}\r\n\r\n");
        manifest_mf.push_str(&section);

        let section_digest = Sha256::digest(section.as_bytes());
        section_digests.insert(name.clone(), BASE64_STANDARD.encode(section_digest));
    }

    let manifest_mf_bytes = manifest_mf.into_bytes();
    let manifest_digest = Sha256::digest(&manifest_mf_bytes);

    let mut cert_sf = String::new();
    cert_sf.push_str("Signature-Version: 1.0\r\n");
    cert_sf.push_str("Created-By: 1.0 (crorust)\r\n");
    cert_sf.push_str(&format_jar_header_line(
        "SHA-256-Digest-Manifest",
        &BASE64_STANDARD.encode(manifest_digest),
    ));
    cert_sf.push_str(&format_jar_header_line(
        "SHA-256-Digest-Manifest-Main-Attributes",
        &BASE64_STANDARD.encode(main_section_digest),
    ));
    if !opts.apk_signed_schemes.is_empty() {
        let schemes = opts
            .apk_signed_schemes
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        cert_sf.push_str(&format_jar_header_line("X-Android-APK-Signed", &schemes));
    }
    cert_sf.push_str("\r\n");

    for (name, section_b64) in section_digests {
        let name_line = format_jar_header_line("Name", &name);
        cert_sf.push_str(&format!("{name_line}SHA-256-Digest: {section_b64}\r\n\r\n"));
    }

    let cert_sf_bytes = cert_sf.into_bytes();
    let (sig_block_name, _) = jar_signature_block_spec(signer);
    let cert_sig_bytes = build_jar_pkcs7(signer, &cert_sf_bytes)?;

    Ok(vec![
        ("META-INF/MANIFEST.MF".to_string(), manifest_mf_bytes),
        ("META-INF/CERT.SF".to_string(), cert_sf_bytes),
        (sig_block_name.to_string(), cert_sig_bytes),
    ])
}

fn rewrite_apk_entries_without_v1(
    apk_path: &Path,
    staging_path: &Path,
    extra_entries: &[(String, Vec<u8>)],
    label: &str,
) -> Result<()> {
    let mut src_file = std::fs::File::open(apk_path)
        .with_context(|| format!("Failed opening APK `{}` for {label}", apk_path.display()))?;
    reject_duplicate_zip_cd_entries(&mut src_file)?;
    let mut archive = zip::ZipArchive::new(src_file)
        .with_context(|| format!("Failed parsing APK `{}` as ZIP", apk_path.display()))?;
    let mut new_zip = BoundaryZipArchive::new(staging_path)
        .with_context(|| format!("Failed creating staged APK `{}`", staging_path.display()))?;

    let mut tracker = crorust_common::ExtractionLimitTracker::new(
        crorust_common::ArchiveExtractionLimits::DEFAULT,
    );
    tracker
        .check_entry_count(archive.len(), label)
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    for i in 0..archive.len() {
        let (name, is_stored, is_dir, declared_size, compressed_size) = {
            let entry = archive.by_index_raw(i)?;
            (
                entry.name()?.into_owned(),
                entry.compression() == zip::CompressionMethod::Stored,
                entry.is_dir(),
                entry.size(),
                entry.compressed_size(),
            )
        };
        if is_dir || is_jar_signature_file(&name) {
            continue;
        }
        tracker
            .record_entry(&name)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let effective_cap = tracker
            .remaining_entry_cap(&name)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        if is_stored {
            let align = if name.starts_with("lib/") && name.ends_with(".so") {
                16384
            } else {
                4
            };
            let mut entry = archive.by_index(i)?;
            let mut limited = std::io::Read::take(&mut entry, effective_cap.saturating_add(1));
            new_zip.start_file(Path::new(&name), ArchiveEntryOptions::Aligned(align))?;
            let copied = std::io::copy(&mut limited, &mut new_zip)
                .with_context(|| format!("Failed copying APK entry `{name}` during {label}"))?;
            anyhow::ensure!(
                copied <= effective_cap,
                "APK entry `{name}` exceeded extraction byte limit ({effective_cap} bytes)"
            );
            tracker
                .record_bytes(copied, label)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
        } else {
            let charged_size = compressed_size.max(declared_size);
            anyhow::ensure!(
                charged_size <= effective_cap,
                "APK entry `{name}` size ({charged_size} bytes) exceeded extraction byte limit ({effective_cap} bytes)"
            );
            tracker
                .record_bytes(charged_size, label)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            let entry = archive.by_index_raw(i)?;
            new_zip.add_zip_file(entry)?;
        }
    }

    for (name, data) in extra_entries {
        new_zip.create_file(Path::new(name), ArchiveEntryOptions::Compressed, data)?;
    }
    new_zip.finalize_archive()?;
    Ok(())
}

/// Rewrites an existing APK archive with fresh v1 JAR signature files using explicit `JarSignOptions`.
pub fn inject_v1_jar_signature_with_options(
    apk_path: &Path,
    signer: &IdentityKeypair,
    opts: &JarSignOptions,
) -> Result<()> {
    let digests = compute_zip_entry_digests(apk_path)?;
    let jar_entries = generate_jar_signature_from_digests(&digests, Some(signer), opts)?;

    let parent_dir = apk_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut staging_guard = crorust_common::TempPathGuard::new(crorust_common::unique_temp_path(
        parent_dir,
        ".apk-v1sign",
    ));
    let staging_path = staging_guard.path().to_path_buf();
    rewrite_apk_entries_without_v1(apk_path, &staging_path, &jar_entries, "v1 signing")?;

    atomic_replace_file(&staging_path, apk_path)
        .context("Failed replacing APK after v1 JAR signing")?;
    staging_guard.disarm();

    Ok(())
}

/// Strips any stale v1 JAR signature entries (`META-INF/MANIFEST.MF`, `*.SF`, `*.RSA`,
/// `*.DSA`, `*.EC`, `SIG-*`) from an APK when re-signing without v1 (`!should_sign_v1()`).
/// Returns `Ok(true)` if the archive was rewritten, or `Ok(false)` if no stale entries existed.
pub(crate) fn strip_v1_jar_signature_files(apk_path: &Path) -> Result<bool> {
    let has_v1 = {
        let mut src_file = std::fs::File::open(apk_path).with_context(|| {
            format!(
                "Failed opening APK `{}` to check for stale v1 signatures",
                apk_path.display()
            )
        })?;
        reject_duplicate_zip_cd_entries(&mut src_file)?;
        let archive = zip::ZipArchive::new(src_file)
            .with_context(|| format!("Failed parsing APK `{}` as ZIP", apk_path.display()))?;
        let found = archive
            .file_names()
            .any(|name| name.is_ok_and(|n| is_jar_signature_file(&n)));
        found
    };
    if !has_v1 {
        return Ok(false);
    }

    let parent_dir = apk_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut staging_guard = crorust_common::TempPathGuard::new(crorust_common::unique_temp_path(
        parent_dir,
        ".apk-v1strip",
    ));
    let staging_path = staging_guard.path().to_path_buf();
    rewrite_apk_entries_without_v1(apk_path, &staging_path, &[], "v1 stripping")?;

    atomic_replace_file(&staging_path, apk_path)
        .context("Failed replacing APK after stripping stale v1 JAR signatures")?;
    staging_guard.disarm();

    Ok(true)
}

/// Builds a detached RFC 5652 CMS / PKCS#7 `SignedData` signature block for `META-INF/CERT.{RSA,EC}`
/// using the canonical `crorust_common::crypto::cms::CmsSignedDataBuilder`.
pub fn build_jar_pkcs7(signer: &IdentityKeypair, data_to_sign: &[u8]) -> Result<Vec<u8>> {
    let (_, algorithm) = jar_signature_block_spec(signer);
    CmsSignedDataBuilder {
        signer,
        algorithm,
        content_type_oid: OID_PKCS7_DATA,
        content_mode: CmsContentMode::Detached {
            external_data: data_to_sign,
        },
        rsa_oid_mode: RsaCmsSigOidMode::Sha256WithRsa,
        timestamp_attr_oid: None,
    }
    .build_der(None)
    .context("Failed building detached CMS SignedData for JAR signature")
}

pub fn verify_jar_pkcs7(cert_sig_bytes: &[u8], cert_sf_bytes: &[u8]) -> Result<()> {
    verify_jar_pkcs7_and_cert(cert_sig_bytes, cert_sf_bytes)?;
    Ok(())
}

pub fn verify_jar_pkcs7_and_cert(cert_sig_bytes: &[u8], cert_sf_bytes: &[u8]) -> Result<Vec<u8>> {
    let (certificate_der, _chain) = verify_jar_pkcs7_and_chain(cert_sig_bytes, cert_sf_bytes)?;
    Ok(certificate_der)
}

pub(crate) fn verify_jar_pkcs7_and_chain(
    cert_sig_bytes: &[u8],
    cert_sf_bytes: &[u8],
) -> Result<(Vec<u8>, Vec<Vec<u8>>)> {
    let detailed = verify_cms_signed_data_detailed(cert_sig_bytes, Some(cert_sf_bytes), false)
        .context("CMS SignedData verification failed for JAR signature block")?;
    validate_x509_certificate_der(&detailed.cert_der)
        .context("Failed decoding matched JAR signer certificate")?;

    // Inspect the DER SignedData envelope to confirm the signature block is genuinely detached
    // (PKCS#7 JAR signatures must omit eContent). The matched signer certificate itself is
    // returned by the CMS verifier, which selects it via SignerInfo.sid rather than blindly
    // taking the first certificate in the [0] certificates bag.
    let ci_body = strip_der_tlv_header(cert_sig_bytes)
        .context("Invalid DER ContentInfo in JAR signature block")?;
    let (_ci_oid, ci_rest) = split_der_tlv(ci_body)?;
    let (explicit_0, _) = split_der_tlv(ci_rest)?;
    anyhow::ensure!(
        explicit_0.first() == Some(&0xA0),
        "JAR CMS ContentInfo missing [0] EXPLICIT SignedData"
    );
    let sd_tlv = strip_der_tlv_header(explicit_0)?;
    let sd_body = strip_der_tlv_header(sd_tlv)?;

    let (_version, sd_rest) = split_der_tlv(sd_body)?;
    let (_digest_algs, sd_rest) = split_der_tlv(sd_rest)?;
    let (encap_ci_tlv, _) = split_der_tlv(sd_rest)?;

    let encap_body = strip_der_tlv_header(encap_ci_tlv)?;
    let (_encap_oid, encap_rest) = split_der_tlv(encap_body)?;
    anyhow::ensure!(
        encap_rest.is_empty(),
        "JAR signature block must be a detached PKCS#7 signature (eContent must be omitted)"
    );

    // Order chain as [matched_leaf_der, intermediates...].
    let mut ordered_chain = Vec::with_capacity(detailed.chain_der.len().max(1));
    ordered_chain.push(detailed.cert_der.clone());
    for cert_der in detailed.chain_der {
        if cert_der != detailed.cert_der {
            ordered_chain.push(cert_der);
        }
    }

    Ok((detailed.cert_der, ordered_chain))
}

/// Verifies the v1 JAR signature (`META-INF/MANIFEST.MF`, `META-INF/<ALIAS>.SF`, and
/// `META-INF/<ALIAS>.{RSA,EC,DSA}`) of an APK or AAB archive: all CMS signatures, every
/// `.SF` manifest digest, and every non-signature ZIP entry's SHA-256 digest.
pub fn verify_jar_signature_archive(zip_path: &Path) -> Result<JarVerificationResult> {
    let mut results = verify_jar_signature_archive_all(zip_path)?;
    Ok(results.remove(0))
}

/// Verifies a JAR/AAB archive's v1 signatures and evaluates all verified signer certificates
/// against `policy`.
pub fn verify_jar_authenticity(
    zip_path: &Path,
    policy: &TrustPolicy,
) -> Result<VerificationReport> {
    let results = verify_jar_signature_archive_all(zip_path)?;
    let chains: Vec<Vec<Vec<u8>>> = results
        .into_iter()
        .map(|r| r.certificate_chain_der)
        .collect();
    evaluate_x509_trust_policy(zip_path, &chains, policy)
}

/// Verifies a JAR/AAB archive's v1 signatures from any seekable reader against `policy`.
pub fn verify_jar_authenticity_reader<R: Read + Seek>(
    reader: R,
    policy: &TrustPolicy,
) -> Result<VerificationReport> {
    let results = verify_jar_signature_archive_all_reader(reader)?;
    let chains: Vec<Vec<Vec<u8>>> = results
        .into_iter()
        .map(|r| r.certificate_chain_der)
        .collect();
    evaluate_x509_trust_policy(Path::new("<reader>"), &chains, policy)
}

pub(crate) fn verify_jar_signature_archive_all(
    zip_path: &Path,
) -> Result<Vec<JarVerificationResult>> {
    let file = std::fs::File::open(zip_path)
        .with_context(|| format!("Failed opening archive `{}`", zip_path.display()))?;
    verify_jar_signature_archive_all_reader(file)
}

pub(crate) fn verify_jar_signature_archive_all_reader<R: Read + Seek>(
    mut reader: R,
) -> Result<Vec<JarVerificationResult>> {
    // Reject truncated files with the canonical locator error first, then reject prepended
    // bytes (Janus-style polyglot prefix) on v1-only archives/AABs even if EOCD offsets are patched.
    let file_len = reader.seek(SeekFrom::End(0))?;
    anyhow::ensure!(
        file_len >= 22,
        "ZIP archive too small ({file_len} bytes < 22 bytes)"
    );
    reader.seek(SeekFrom::Start(0))?;
    let mut magic = [0u8; 4];
    reader
        .read_exact(&mut magic)
        .context("Archive too short to contain ZIP magic header")?;
    anyhow::ensure!(
        magic == *b"PK\x03\x04" || magic == *b"PK\x05\x06",
        "Archive does not start with a valid ZIP header (rejected possible Janus prefix)"
    );
    reader.seek(SeekFrom::Start(0))?;
    reject_duplicate_zip_cd_entries(&mut reader)?;
    reader.seek(SeekFrom::Start(0))?;
    let mut archive = zip::ZipArchive::new(reader)?;

    let max_entries = crorust_common::ArchiveExtractionLimits::DEFAULT.max_entries;
    anyhow::ensure!(
        archive.len() <= max_entries,
        "Archive entry count ({}) exceeds limit ({max_entries})",
        archive.len()
    );

    // Single-pass central directory scan before skipping signature files so duplicate
    // entries (including shadowed META-INF/MANIFEST.MF or *.SF/*.RSA) are always rejected.
    let mut entries: Vec<(usize, String)> = Vec::with_capacity(archive.len());
    let mut seen_names = HashSet::with_capacity(archive.len());
    for i in 0..archive.len() {
        let entry = archive.by_index(i)?;
        let name = entry.name()?.into_owned();
        anyhow::ensure!(
            seen_names.insert(name.clone()),
            "Duplicate ZIP entry `{name}` rejected during JAR signature verification"
        );
        entries.push((i, name));
    }

    let manifest_idx = entries
        .iter()
        .find(|(_, name)| name.eq_ignore_ascii_case("META-INF/MANIFEST.MF"))
        .map(|(i, _)| *i)
        .context("Missing META-INF/MANIFEST.MF")?;

    // Locate all top-level META-INF/<ALIAS>.SF and META-INF/<ALIAS>.{RSA,EC,DSA} entries
    // and ensure every signature file is paired (no orphaned .SF or .RSA/.EC/.DSA files).
    let mut sf_entries: Vec<(usize, String, String)> = Vec::new();
    let mut seen_sf_aliases: HashSet<String> = HashSet::new();
    let mut sig_entries: Vec<(usize, String, String)> = Vec::new();

    for &(idx, ref name) in &entries {
        if name.len() <= 9 || !name[..9].eq_ignore_ascii_case("META-INF/") {
            continue;
        }
        let rest = &name[9..];
        if rest.contains('/') {
            continue;
        }
        if rest.len() >= 4 && rest[..4].eq_ignore_ascii_case("SIG-") {
            bail!("Unsupported/unverified JAR signature entry `{name}` rejected");
        }
        if rest.len() > 3 && rest[rest.len() - 3..].eq_ignore_ascii_case(".SF") {
            let alias = &rest[..rest.len() - 3];
            anyhow::ensure!(
                seen_sf_aliases.insert(alias.to_ascii_uppercase()),
                "Duplicate JAR signature file alias `{alias}` (`{name}`)"
            );
            sf_entries.push((idx, alias.to_string(), name.clone()));
        } else if let Some((c_alias, c_ext)) = rest.rsplit_once('.') {
            if !c_alias.is_empty()
                && (c_ext.eq_ignore_ascii_case("RSA")
                    || c_ext.eq_ignore_ascii_case("EC")
                    || c_ext.eq_ignore_ascii_case("DSA"))
            {
                sig_entries.push((idx, c_alias.to_string(), name.clone()));
            }
        }
    }

    for (_, sf_alias, sf_name) in &sf_entries {
        let has_sig = sig_entries
            .iter()
            .any(|(_, sig_alias, _)| sig_alias.eq_ignore_ascii_case(sf_alias));
        anyhow::ensure!(
            has_sig,
            "Orphaned JAR signature file `{sf_name}` without matching .RSA, .EC, or .DSA block"
        );
    }

    let mut pairs: Vec<(usize, usize, String)> = Vec::with_capacity(sig_entries.len());
    for (sig_idx, sig_alias, sig_name) in &sig_entries {
        let (sf_idx, _, _) = sf_entries
            .iter()
            .find(|(_, sf_alias, _)| sf_alias.eq_ignore_ascii_case(sig_alias))
            .with_context(|| {
                format!("Orphaned JAR signature block `{sig_name}` without matching .SF file")
            })?;
        pairs.push((*sf_idx, *sig_idx, sig_alias.clone()));
    }

    anyhow::ensure!(
        !pairs.is_empty(),
        "Missing paired JAR signature files (expected META-INF/<ALIAS>.SF with matching .RSA, .EC, or .DSA)"
    );

    let manifest_mf_bytes = read_bounded_zip_entry(
        &mut archive,
        manifest_idx,
        MAX_JAR_SIG_METADATA_BYTES,
        "META-INF/MANIFEST.MF",
    )?;

    let manifest_mf_str =
        std::str::from_utf8(&manifest_mf_bytes).context("MANIFEST.MF is not valid UTF-8")?;
    let expected_mf_b64 = BASE64_STANDARD.encode(Sha256::digest(&manifest_mf_bytes));

    let raw_mf_sections = split_raw_jar_sections(manifest_mf_str);
    let mf_sections = parse_jar_sections(manifest_mf_str)?;
    let expected_main_attrs_b64 = raw_mf_sections
        .first()
        .map(|raw| BASE64_STANDARD.encode(Sha256::digest(raw.as_bytes())));
    let mut mf_digests: BTreeMap<String, String> = BTreeMap::new();
    let mut mf_section_digests: BTreeMap<String, String> = BTreeMap::new();
    let mut seen_mf_names: HashSet<String> = HashSet::new();
    for (idx, sec) in mf_sections.iter().enumerate().skip(1) {
        if let Some(name) = sec.get("name") {
            anyhow::ensure!(
                seen_mf_names.insert(name.clone()),
                "Duplicate Name section `{name}` in META-INF/MANIFEST.MF"
            );
            if let Some(digest) = sec.get("sha-256-digest") {
                mf_digests.insert(name.clone(), digest.trim().to_string());
            }
            if let Some(raw_sec) = raw_mf_sections.get(idx) {
                let sec_digest = BASE64_STANDARD.encode(Sha256::digest(raw_sec.as_bytes()));
                mf_section_digests.insert(name.clone(), sec_digest);
            }
        }
    }

    let mut tracker = crorust_common::ExtractionLimitTracker::new(
        crorust_common::ArchiveExtractionLimits::DEFAULT,
    );
    tracker
        .check_entry_count(entries.len(), "JAR archive")
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let mut zip_digests: BTreeMap<String, [u8; 32]> = BTreeMap::new();
    for &(idx, ref name) in &entries {
        let mut entry = archive.by_index(idx)?;
        if entry.is_dir() || is_jar_signature_file(name) {
            continue;
        }
        tracker
            .record_entry(name)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let out = copy_bounded_and_hash(&mut entry, &mut tracker, name)?;
        zip_digests.insert(name.clone(), out);
    }
    anyhow::ensure!(
        mf_digests.len() == zip_digests.len(),
        "MANIFEST.MF contains extra entries not present in archive"
    );
    for (entry_name, sha256_bytes) in &zip_digests {
        let expected_b64 = BASE64_STANDARD.encode(sha256_bytes);
        let listed = mf_digests.get(entry_name).with_context(|| {
            format!("Archive entry `{entry_name}` is missing from META-INF/MANIFEST.MF")
        })?;
        anyhow::ensure!(
            listed == &expected_b64,
            "SHA-256 digest mismatch in META-INF/MANIFEST.MF for `{entry_name}`"
        );
    }

    let mut results = Vec::with_capacity(pairs.len());
    for (sf_idx, sig_idx, alias) in pairs {
        let sf_label = format!("META-INF/{alias}.SF");
        let cert_sf_bytes =
            read_bounded_zip_entry(&mut archive, sf_idx, MAX_JAR_SIG_METADATA_BYTES, &sf_label)?;

        let sig_label = format!("META-INF/{alias}.RSA/.EC/.DSA");
        let cert_sig_bytes = read_bounded_zip_entry(
            &mut archive,
            sig_idx,
            MAX_JAR_SIG_METADATA_BYTES,
            &sig_label,
        )?;

        let (certificate_der, certificate_chain_der) =
            verify_jar_pkcs7_and_chain(&cert_sig_bytes, &cert_sf_bytes)?;

        let cert_sf_str = std::str::from_utf8(&cert_sf_bytes)
            .with_context(|| format!("META-INF/{alias}.SF is not valid UTF-8"))?;

        let sf_sections = parse_jar_sections(cert_sf_str)?;
        let sf_main = sf_sections
            .first()
            .with_context(|| format!("META-INF/{alias}.SF is missing main attributes section"))?;

        let actual_mf_b64 = sf_main
            .get("sha-256-digest-manifest")
            .with_context(|| format!("META-INF/{alias}.SF missing SHA-256-Digest-Manifest"))?;
        anyhow::ensure!(
            actual_mf_b64.trim() == expected_mf_b64,
            "META-INF/{alias}.SF SHA-256-Digest-Manifest mismatch"
        );
        if let Some(actual_main_b64) = sf_main.get("sha-256-digest-manifest-main-attributes") {
            let expected_main = expected_main_attrs_b64.as_deref().unwrap_or("");
            anyhow::ensure!(
                actual_main_b64.trim() == expected_main,
                "META-INF/{alias}.SF SHA-256-Digest-Manifest-Main-Attributes mismatch"
            );
        }
        let mut sf_verified_entries: HashSet<String> = HashSet::new();
        for sec in sf_sections.iter().skip(1) {
            if let Some(name) = sec.get("name") {
                let sf_entry_digest = sec.get("sha-256-digest").with_context(|| {
                    format!("META-INF/{alias}.SF entry `{name}` is missing SHA-256-Digest")
                })?;
                let expected_sec = mf_section_digests.get(name).with_context(|| {
                    format!("META-INF/{alias}.SF references `{name}` missing from MANIFEST.MF")
                })?;
                anyhow::ensure!(
                    sf_entry_digest.trim() == expected_sec,
                    "META-INF/{alias}.SF per-entry SHA-256-Digest mismatch for `{name}`"
                );
                anyhow::ensure!(
                    sf_verified_entries.insert(name.clone()),
                    "META-INF/{alias}.SF contains duplicate entry `{name}`"
                );
            }
        }
        for name in mf_section_digests.keys() {
            anyhow::ensure!(
                sf_verified_entries.contains(name),
                "META-INF/{alias}.SF is missing digest entry for `{name}`"
            );
        }

        let x_android_apk_signed = sf_main
            .get("x-android-apk-signed")
            .map(|raw| {
                raw.split(',')
                    .filter_map(|part| part.trim().parse::<u32>().ok())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();

        results.push(JarVerificationResult {
            x_android_apk_signed,
            certificate_der,
            certificate_chain_der,
        });
    }

    Ok(results)
}

fn jar_line_ending_len(bytes: &[u8]) -> Option<usize> {
    if bytes.starts_with(b"\r\n") {
        Some(2)
    } else if bytes.starts_with(b"\n") || bytes.starts_with(b"\r") {
        Some(1)
    } else {
        None
    }
}

/// Splits a JAR manifest or signature file into raw non-empty sections, preserving each
/// section's exact trailing blank line across `\r\n`, `\n`, and bare `\r` line endings
/// so SHA-256 digests stay 1-to-1 with [`parse_jar_sections`].
fn split_raw_jar_sections(content: &str) -> Vec<&str> {
    let mut sections = Vec::new();
    let bytes = content.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(le1) = jar_line_ending_len(&bytes[i..]) {
            if i == start {
                start += le1;
                i += le1;
                continue;
            }
            if let Some(le2) = jar_line_ending_len(&bytes[i + le1..]) {
                let end = i + le1 + le2;
                let slice = &content[start..end];
                if !slice.trim().is_empty() {
                    sections.push(slice);
                }
                start = end;
                i = end;
                continue;
            }
            i += le1;
        } else {
            i += 1;
        }
    }
    if start < content.len() {
        let tail = &content[start..];
        if !tail.trim().is_empty() {
            sections.push(tail);
        }
    }
    sections
}

/// Parses unfolded JAR manifest / signature sections using [`split_raw_jar_sections`] so section
/// indices align 1-to-1 across `\r\n`, `\n`, and bare `\r` line endings.
fn parse_jar_sections(content: &str) -> Result<Vec<BTreeMap<String, String>>> {
    let mut sections = Vec::new();

    for raw_section in split_raw_jar_sections(content) {
        let normalized = raw_section.replace("\r\n", "\n").replace('\r', "\n");
        let mut unfolded: Vec<String> = Vec::new();
        for line in normalized.split('\n') {
            if line.is_empty() {
                continue;
            }
            if let Some(cont) = line.strip_prefix(' ') {
                let last = unfolded
                    .last_mut()
                    .context("Invalid JAR manifest: continuation line without header")?;
                last.push_str(cont);
            } else {
                unfolded.push(line.to_string());
            }
        }
        let mut map = BTreeMap::new();
        for line in unfolded {
            let (k, v) = line
                .split_once(':')
                .with_context(|| format!("Invalid JAR manifest header line `{line}`"))?;
            let key = k.trim().to_ascii_lowercase();
            let val = v.strip_prefix(' ').unwrap_or(v).to_string();
            anyhow::ensure!(
                map.insert(key.clone(), val).is_none(),
                "Duplicate JAR manifest header `{key}` in section"
            );
        }
        if !map.is_empty() {
            sections.push(map);
        }
    }
    Ok(sections)
}

/// Formats a JAR manifest header (`<key>: <value>\r\n`), wrapping lines at <= 72 UTF-8 bytes
/// using `\r\n ` continuation lines per the JAR File Specification.
pub fn format_jar_header_line(key: &str, value: &str) -> String {
    let full = format!("{key}: {value}");
    let mut out = String::with_capacity(full.len() + 8);
    let mut line_bytes = 0usize;
    let mut is_first_line = true;

    for ch in full.chars() {
        let ch_len = ch.len_utf8();
        let limit = if is_first_line { 70 } else { 69 };
        if line_bytes + ch_len > limit {
            out.push_str("\r\n ");
            line_bytes = 0;
            is_first_line = false;
        }
        out.push(ch);
        line_bytes += ch_len;
    }
    out.push_str("\r\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crorust_common::crypto::cms::encode_der_tlv;

    fn find_cms_certificates_set_tlv(cms_der: &[u8]) -> Result<&[u8]> {
        let ci_body = strip_der_tlv_header(cms_der)?;
        let (_ci_oid, ci_rest) = split_der_tlv(ci_body)?;
        let (explicit_0, _) = split_der_tlv(ci_rest)?;
        anyhow::ensure!(
            explicit_0.first() == Some(&0xA0),
            "JAR CMS ContentInfo missing [0] EXPLICIT SignedData"
        );
        let sd_tlv = strip_der_tlv_header(explicit_0)?;
        let sd_body = strip_der_tlv_header(sd_tlv)?;
        let (_version, sd_rest) = split_der_tlv(sd_body)?;
        let (_digest_algs, sd_rest) = split_der_tlv(sd_rest)?;
        let (_encap_ci, mut sd_rest) = split_der_tlv(sd_rest)?;
        while !sd_rest.is_empty() {
            let (tlv, next) = split_der_tlv(sd_rest)?;
            sd_rest = next;
            if tlv.first() == Some(&0xA0) {
                return Ok(tlv);
            }
            if tlv.first() == Some(&0x31) {
                break;
            }
        }
        anyhow::bail!("JAR CMS SignedData has no [0] certificates set")
    }

    fn put_certificate_first_in_cms(cms_der: &[u8], cert_der: &[u8]) -> Result<Vec<u8>> {
        let certs_tlv = find_cms_certificates_set_tlv(cms_der)?;
        let body = strip_der_tlv_header(certs_tlv)?;
        let mut new_body = Vec::new();
        new_body.extend_from_slice(cert_der);
        let mut cursor = body;
        while !cursor.is_empty() {
            let (tlv, rest) = split_der_tlv(cursor)?;
            cursor = rest;
            if tlv != cert_der {
                new_body.extend_from_slice(tlv);
            }
        }
        let new_tlv = encode_der_tlv(0xA0, &new_body);
        let start = certs_tlv.as_ptr() as usize - cms_der.as_ptr() as usize;
        let end = start + certs_tlv.len();
        let mut out = Vec::with_capacity(cms_der.len() - certs_tlv.len() + new_tlv.len());
        out.extend_from_slice(&cms_der[..start]);
        out.extend_from_slice(&new_tlv);
        out.extend_from_slice(&cms_der[end..]);
        Ok(out)
    }

    fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        haystack.windows(needle.len()).position(|w| w == needle)
    }

    #[test]
    fn test_is_jar_signature_file_distinguishes_metadata_from_sigs() {
        assert!(is_jar_signature_file("META-INF/MANIFEST.MF"));
        assert!(is_jar_signature_file("META-INF/CERT.SF"));
        assert!(is_jar_signature_file("META-INF/CERT.RSA"));
        assert!(is_jar_signature_file("META-INF/cert.ec"));
        assert!(is_jar_signature_file("META-INF/SIG-CUSTOM"));

        assert!(!is_jar_signature_file(
            "META-INF/androidx.core_core.version"
        ));
        assert!(!is_jar_signature_file("META-INF/services/java.lang.Object"));
        assert!(!is_jar_signature_file("META-INF/nested/CERT.RSA"));
        assert!(!is_jar_signature_file("classes.dex"));
    }

    #[test]
    fn test_jar_signature_includes_x_android_apk_signed_only_when_configured() -> Result<()> {
        let mut digests = BTreeMap::new();
        let mut h = [0u8; 32];
        h.copy_from_slice(&Sha256::digest(b"dex-bytes"));
        digests.insert("classes.dex".to_string(), h);

        let apk_files = generate_jar_signature_from_digests(
            &digests,
            None,
            &JarSignOptions::apk_v1_with_v2_and_v3(),
        )?;
        let apk_sf = std::str::from_utf8(&apk_files[1].1)?;
        assert!(apk_sf.contains("X-Android-APK-Signed: 2, 3\r\n"));
        assert!(apk_sf.contains("SHA-256-Digest-Manifest-Main-Attributes: "));
        assert_eq!(apk_files[2].0, "META-INF/CERT.RSA");
        verify_jar_pkcs7(&apk_files[2].1, &apk_files[1].1)?;

        let aab_files =
            generate_jar_signature_from_digests(&digests, None, &JarSignOptions::aab_v1_only())?;
        let aab_sf = std::str::from_utf8(&aab_files[1].1)?;
        assert!(!aab_sf.contains("X-Android-APK-Signed"));
        assert!(aab_sf.contains("SHA-256-Digest-Manifest-Main-Attributes: "));
        verify_jar_pkcs7(&aab_files[2].1, &aab_files[1].1)?;

        Ok(())
    }

    #[test]
    fn test_jar_signature_multi_algorithm_rsa_ecdsa_p256_and_p384() -> Result<()> {
        let mut digests = BTreeMap::new();
        let mut h = [0u8; 32];
        h.copy_from_slice(&Sha256::digest(b"dex-bytes"));
        digests.insert("classes.dex".to_string(), h);

        for (signer, expected_name) in [
            (
                IdentityKeypair::debug_identity().clone(),
                "META-INF/CERT.RSA",
            ),
            (
                IdentityKeypair::test_ecdsa_p256_identity(),
                "META-INF/CERT.EC",
            ),
            (
                IdentityKeypair::test_ecdsa_p384_identity(),
                "META-INF/CERT.EC",
            ),
        ] {
            let files = generate_jar_signature_from_digests(
                &digests,
                Some(&signer),
                &JarSignOptions::aab_v1_only(),
            )?;
            assert_eq!(files[2].0, expected_name);
            let cert_der = verify_jar_pkcs7_and_cert(&files[2].1, &files[1].1)?;
            assert_eq!(cert_der, signer.leaf_certificate_der());
        }
        Ok(())
    }

    #[test]
    fn test_verify_jar_pkcs7_and_cert_returns_signer_not_decoy_certificate() -> Result<()> {
        let real_id = IdentityKeypair::test_ecdsa_p256_identity();
        let decoy_id = IdentityKeypair::debug_identity().clone();
        let cert_sf = b"Signature-Version: 1.0\r\n\r\n";
        let real_der = real_id.leaf_certificate_der().to_vec();
        let decoy_der = decoy_id.leaf_certificate_der().to_vec();
        assert_ne!(real_der, decoy_der);

        let cms_der = CmsSignedDataBuilder {
            signer: &real_id,
            algorithm: SigningKeyAlgorithm::EcdsaP256Sha256,
            content_type_oid: OID_PKCS7_DATA,
            content_mode: CmsContentMode::Detached {
                external_data: cert_sf,
            },
            rsa_oid_mode: RsaCmsSigOidMode::Sha256WithRsa,
            timestamp_attr_oid: None,
        }
        .build_der_with_extras(None, &[], &[decoy_der.as_slice()])?;

        // CmsSignedDataBuilder emits signer certificates before extras, so actually reorder the
        // [0] certificates SET to make the decoy precede the signer's real certificate.
        let decoy_first = put_certificate_first_in_cms(&cms_der, &decoy_der)?;
        let decoy_pos = find_subslice(&decoy_first, &decoy_der).expect("decoy cert present");
        let real_pos = find_subslice(&decoy_first, &real_der).expect("real cert present");
        assert!(
            decoy_pos < real_pos,
            "test setup must place the decoy cert before the real signer cert"
        );

        let matched_der = verify_jar_pkcs7_and_cert(&decoy_first, cert_sf)?;
        assert_eq!(
            matched_der, real_der,
            "verification must return the cert matched by SignerInfo.sid, not the first certificate"
        );
        assert_ne!(matched_der, decoy_der);
        assert_eq!(matched_der.as_slice(), real_id.leaf_certificate_der());
        Ok(())
    }

    #[test]
    fn test_jar_signature_wraps_long_entry_names_at_72_bytes() -> Result<()> {
        let long_name = "res/drawable-xxhdpi-v4/very_long_resource_asset_name_with_utf8_ééé_that_exceeds_72_bytes_easily.png";
        let mut digests = BTreeMap::new();
        let mut h = [0u8; 32];
        h.copy_from_slice(&Sha256::digest(b"png-bytes"));
        digests.insert(long_name.to_string(), h);

        let files =
            generate_jar_signature_from_digests(&digests, None, &JarSignOptions::apk_v1_with_v2())?;
        let mf = std::str::from_utf8(&files[0].1)?;
        let sf = std::str::from_utf8(&files[1].1)?;

        for (label, content) in [("MANIFEST.MF", mf), ("CERT.SF", sf)] {
            for line in content.split("\r\n") {
                assert!(
                    line.len() <= 70,
                    "{label} line exceeds 72 bytes (with CRLF): len={} line={line:?}",
                    line.len() + 2
                );
            }
            assert!(
                content.contains("\r\n "),
                "{label} must emit continuation line for long entry name"
            );
        }

        verify_jar_pkcs7(&files[2].1, &files[1].1)?;
        Ok(())
    }

    #[test]
    fn test_verify_jar_custom_alias_and_reject_duplicate_zip_entries() -> Result<()> {
        use std::io::Write;

        let tmp = tempfile::tempdir()?;
        let payload = b"dex-payload-bytes";
        let mut digests = BTreeMap::new();
        let mut h = [0u8; 32];
        h.copy_from_slice(&Sha256::digest(payload));
        digests.insert("classes.dex".to_string(), h);

        let sig_files =
            generate_jar_signature_from_digests(&digests, None, &JarSignOptions::aab_v1_only())?;
        let mf_bytes = &sig_files[0].1;
        let sf_bytes = &sig_files[1].1;
        let rsa_bytes = &sig_files[2].1;

        // 1. Custom alias META-INF/UPLOAD.SF + META-INF/UPLOAD.RSA must verify cleanly.
        let custom_jar = tmp.path().join("custom_alias.jar");
        {
            let f = std::fs::File::create(&custom_jar)?;
            let mut w = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();
            w.start_file("classes.dex", opts)?;
            w.write_all(payload)?;
            w.start_file("META-INF/MANIFEST.MF", opts)?;
            w.write_all(mf_bytes)?;
            w.start_file("META-INF/UPLOAD.SF", opts)?;
            w.write_all(sf_bytes)?;
            w.start_file("META-INF/UPLOAD.RSA", opts)?;
            w.write_all(rsa_bytes)?;
            w.finish()?;
        }
        verify_jar_signature_archive(&custom_jar)?;

        // Helper to replace an equal-length placeholder filename in raw ZIP bytes
        // so we can craft an archive with duplicate central-directory entry names.
        fn patch_zip_name(raw: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
            assert_eq!(from.len(), to.len());
            let mut out = raw.to_vec();
            let mut i = 0;
            while i + from.len() <= out.len() {
                if &out[i..i + from.len()] == from {
                    out[i..i + from.len()].copy_from_slice(to);
                    i += from.len();
                } else {
                    i += 1;
                }
            }
            out
        }

        // 2. Duplicate ZIP entry (shadowing META-INF/MANIFEST.MF) must be rejected.
        let dup_sig_jar = tmp.path().join("dup_manifest.jar");
        {
            let mut cursor = std::io::Cursor::new(Vec::new());
            {
                let mut w = zip::ZipWriter::new(&mut cursor);
                let opts = zip::write::SimpleFileOptions::default();
                w.start_file("classes.dex", opts)?;
                w.write_all(payload)?;
                w.start_file("META-INF/MANIFEST.MF", opts)?;
                w.write_all(mf_bytes)?;
                w.start_file("META-INF/MANIFEST.MX", opts)?;
                w.write_all(mf_bytes)?;
                w.start_file("META-INF/UPLOAD.SF", opts)?;
                w.write_all(sf_bytes)?;
                w.start_file("META-INF/UPLOAD.RSA", opts)?;
                w.write_all(rsa_bytes)?;
                w.finish()?;
            }
            let patched = patch_zip_name(
                cursor.get_ref(),
                b"META-INF/MANIFEST.MX",
                b"META-INF/MANIFEST.MF",
            );
            std::fs::write(&dup_sig_jar, patched)?;
        }
        let err = verify_jar_signature_archive(&dup_sig_jar)
            .expect_err("duplicate META-INF/MANIFEST.MF must be rejected");
        assert!(
            err.to_string().contains("Duplicate ZIP entry"),
            "unexpected error: {err}"
        );

        // 3. Duplicate non-signature entry must also be rejected.
        let dup_entry_jar = tmp.path().join("dup_dex.jar");
        {
            let mut cursor = std::io::Cursor::new(Vec::new());
            {
                let mut w = zip::ZipWriter::new(&mut cursor);
                let opts = zip::write::SimpleFileOptions::default();
                w.start_file("classes.dex", opts)?;
                w.write_all(payload)?;
                w.start_file("classes.dax", opts)?;
                w.write_all(b"evil-payload")?;
                w.start_file("META-INF/MANIFEST.MF", opts)?;
                w.write_all(mf_bytes)?;
                w.start_file("META-INF/UPLOAD.SF", opts)?;
                w.write_all(sf_bytes)?;
                w.start_file("META-INF/UPLOAD.RSA", opts)?;
                w.write_all(rsa_bytes)?;
                w.finish()?;
            }
            let patched = patch_zip_name(cursor.get_ref(), b"classes.dax", b"classes.dex");
            std::fs::write(&dup_entry_jar, patched)?;
        }
        let err = verify_jar_signature_archive(&dup_entry_jar)
            .expect_err("duplicate classes.dex must be rejected");
        assert!(
            err.to_string().contains("Duplicate ZIP entry"),
            "unexpected error: {err}"
        );

        // 4. Truncated (< 22-byte) files must return an error rather than panicking.
        let tiny_jar = tmp.path().join("tiny.jar");
        std::fs::write(&tiny_jar, b"short")?;
        let err = verify_jar_signature_archive(&tiny_jar)
            .expect_err("truncated <22-byte archive must fail cleanly");
        assert!(
            err.to_string().contains("too small"),
            "unexpected error: {err}"
        );

        Ok(())
    }

    #[test]
    fn test_verify_jar_verifies_all_signers_and_rejects_orphans() -> Result<()> {
        use std::io::Write;

        let tmp = tempfile::tempdir()?;
        let payload = b"dex-payload-bytes";
        let mut digests = BTreeMap::new();
        let mut h = [0u8; 32];
        h.copy_from_slice(&Sha256::digest(payload));
        digests.insert("classes.dex".to_string(), h);

        let key1 = IdentityKeypair::debug_identity().clone();
        let key2 = IdentityKeypair::test_ecdsa_p256_identity();
        let files1 = generate_jar_signature_from_digests(
            &digests,
            Some(&key1),
            &JarSignOptions::aab_v1_only(),
        )?;
        let files2 = generate_jar_signature_from_digests(
            &digests,
            Some(&key2),
            &JarSignOptions::aab_v1_only(),
        )?;

        // 1. Two valid signer pairs must both verify cleanly.
        let dual_jar = tmp.path().join("dual.jar");
        {
            let f = std::fs::File::create(&dual_jar)?;
            let mut w = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();
            w.start_file("classes.dex", opts)?;
            w.write_all(payload)?;
            w.start_file("META-INF/MANIFEST.MF", opts)?;
            w.write_all(&files1[0].1)?;
            w.start_file("META-INF/CERT.SF", opts)?;
            w.write_all(&files1[1].1)?;
            w.start_file("META-INF/CERT.RSA", opts)?;
            w.write_all(&files1[2].1)?;
            w.start_file("META-INF/SECOND.SF", opts)?;
            w.write_all(&files2[1].1)?;
            w.start_file("META-INF/SECOND.EC", opts)?;
            w.write_all(&files2[2].1)?;
            w.finish()?;
        }
        verify_jar_signature_archive(&dual_jar)?;

        // 2. Tampering the second signer's signature block must fail even when the first is valid.
        let bad_second_jar = tmp.path().join("bad_second.jar");
        {
            let mut tampered_ec = files2[2].1.clone();
            let last = tampered_ec.len() - 1;
            tampered_ec[last] ^= 0xFF;
            let f = std::fs::File::create(&bad_second_jar)?;
            let mut w = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();
            w.start_file("classes.dex", opts)?;
            w.write_all(payload)?;
            w.start_file("META-INF/MANIFEST.MF", opts)?;
            w.write_all(&files1[0].1)?;
            w.start_file("META-INF/CERT.SF", opts)?;
            w.write_all(&files1[1].1)?;
            w.start_file("META-INF/CERT.RSA", opts)?;
            w.write_all(&files1[2].1)?;
            w.start_file("META-INF/SECOND.SF", opts)?;
            w.write_all(&files2[1].1)?;
            w.start_file("META-INF/SECOND.EC", opts)?;
            w.write_all(&tampered_ec)?;
            w.finish()?;
        }
        assert!(
            verify_jar_signature_archive(&bad_second_jar).is_err(),
            "tampered second signer must be rejected"
        );

        // 3. Orphaned .SF file must be rejected.
        let orphan_sf_jar = tmp.path().join("orphan_sf.jar");
        {
            let f = std::fs::File::create(&orphan_sf_jar)?;
            let mut w = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();
            w.start_file("classes.dex", opts)?;
            w.write_all(payload)?;
            w.start_file("META-INF/MANIFEST.MF", opts)?;
            w.write_all(&files1[0].1)?;
            w.start_file("META-INF/CERT.SF", opts)?;
            w.write_all(&files1[1].1)?;
            w.start_file("META-INF/CERT.RSA", opts)?;
            w.write_all(&files1[2].1)?;
            w.start_file("META-INF/ORPHAN.SF", opts)?;
            w.write_all(&files2[1].1)?;
            w.finish()?;
        }
        let err = verify_jar_signature_archive(&orphan_sf_jar)
            .expect_err("orphaned .SF file must be rejected");
        assert!(
            err.to_string().contains("Orphaned"),
            "unexpected error: {err}"
        );

        // 4. Orphaned .RSA file must be rejected.
        let orphan_rsa_jar = tmp.path().join("orphan_rsa.jar");
        {
            let f = std::fs::File::create(&orphan_rsa_jar)?;
            let mut w = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();
            w.start_file("classes.dex", opts)?;
            w.write_all(payload)?;
            w.start_file("META-INF/MANIFEST.MF", opts)?;
            w.write_all(&files1[0].1)?;
            w.start_file("META-INF/CERT.SF", opts)?;
            w.write_all(&files1[1].1)?;
            w.start_file("META-INF/CERT.RSA", opts)?;
            w.write_all(&files1[2].1)?;
            w.start_file("META-INF/ORPHAN.RSA", opts)?;
            w.write_all(&files2[2].1)?;
            w.finish()?;
        }
        let err = verify_jar_signature_archive(&orphan_rsa_jar)
            .expect_err("orphaned .RSA file must be rejected");
        assert!(
            err.to_string().contains("Orphaned"),
            "unexpected error: {err}"
        );

        Ok(())
    }

    #[test]
    fn test_verify_jar_authenticity_pinned_fingerprints() -> Result<()> {
        use crorust_common::crypto::TrustStatus;
        use std::io::Write;

        let tmp = tempfile::tempdir()?;
        let payload = b"aab-entry-bytes";
        let mut digests = BTreeMap::new();
        let mut h = [0u8; 32];
        h.copy_from_slice(&Sha256::digest(payload));
        digests.insert("base/manifest/AndroidManifest.xml".to_string(), h);

        let signer = IdentityKeypair::test_ecdsa_p256_identity();
        let fp = hex::encode(Sha256::digest(signer.leaf_certificate_der()));
        let sig_files = generate_jar_signature_from_digests(
            &digests,
            Some(&signer),
            &JarSignOptions::aab_v1_only(),
        )?;

        let aab_path = tmp.path().join("test.aab");
        {
            let f = std::fs::File::create(&aab_path)?;
            let mut w = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();
            w.start_file("base/manifest/AndroidManifest.xml", opts)?;
            w.write_all(payload)?;
            for (name, bytes) in &sig_files {
                w.start_file(name, opts)?;
                w.write_all(bytes)?;
            }
            w.finish()?;
        }

        let ok_report =
            verify_jar_authenticity(&aab_path, &TrustPolicy::PinnedFingerprints(vec![fp]))?;
        assert!(ok_report.verified_integrity);
        assert_eq!(ok_report.trust_status, TrustStatus::Trusted);

        let bad_report = verify_jar_authenticity(
            &aab_path,
            &TrustPolicy::PinnedFingerprints(vec!["ff".repeat(32)]),
        )?;
        assert!(bad_report.verified_integrity);
        assert_eq!(bad_report.trust_status, TrustStatus::Untrusted);

        Ok(())
    }

    #[test]
    fn test_lowercase_x_android_apk_signed_header_enforced() -> Result<()> {
        use std::io::Write;

        let tmp = tempfile::tempdir()?;
        let payload = b"dex-bytes";
        let mut digests = BTreeMap::new();
        let mut h = [0u8; 32];
        h.copy_from_slice(&Sha256::digest(payload));
        digests.insert("classes.dex".to_string(), h);

        let signer = IdentityKeypair::test_ecdsa_p256_identity();
        let mut sig_files = generate_jar_signature_from_digests(
            &digests,
            Some(&signer),
            &JarSignOptions::apk_v1_with_v2(),
        )?;

        // Rewrite CERT.SF header key to lowercase and re-sign with CMS.
        let sf_idx = sig_files
            .iter()
            .position(|(n, _)| n == "META-INF/CERT.SF")
            .unwrap();
        let orig_sf = String::from_utf8(sig_files[sf_idx].1.clone())?;
        let lower_sf = orig_sf.replace("X-Android-APK-Signed:", "x-android-apk-signed:");
        sig_files[sf_idx].1 = lower_sf.as_bytes().to_vec();

        let (block_name, _) = jar_signature_block_spec(&signer);
        let new_cms = build_jar_pkcs7(&signer, lower_sf.as_bytes())?;
        let sig_idx = sig_files.iter().position(|(n, _)| n == block_name).unwrap();
        sig_files[sig_idx].1 = new_cms;

        let jar_path = tmp.path().join("lowercase_header.apk");
        {
            let f = std::fs::File::create(&jar_path)?;
            let mut w = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();
            w.start_file("classes.dex", opts)?;
            w.write_all(payload)?;
            for (name, bytes) in &sig_files {
                w.start_file(name, opts)?;
                w.write_all(bytes)?;
            }
            w.finish()?;
        }

        let res = verify_jar_signature_archive(&jar_path)?;
        assert_eq!(res.x_android_apk_signed, vec![2]);
        Ok(())
    }

    #[test]
    fn test_jar_sections_handle_bare_cr_and_reject_missing_sf_entry() -> Result<()> {
        use std::io::Write;

        // 1. Bare `\r` line endings keep `split_raw_jar_sections` and `parse_jar_sections` 1-to-1.
        let cr_mf = "Manifest-Version: 1.0\r\rName: classes.dex\rSHA-256-Digest: abc\r\r";
        let raw = split_raw_jar_sections(cr_mf);
        let parsed = parse_jar_sections(cr_mf)?;
        assert_eq!(raw.len(), 2);
        assert_eq!(parsed.len(), 2);
        assert_eq!(
            parsed[1].get("name").map(String::as_str),
            Some("classes.dex")
        );

        // 2. A `.SF` omitting an entry listed in `MANIFEST.MF` must be rejected even if the
        //    overall `SHA-256-Digest-Manifest` matches.
        let tmp = tempfile::tempdir()?;
        let payload = b"dex-bytes";
        let mut digests = BTreeMap::new();
        let mut h = [0u8; 32];
        h.copy_from_slice(&Sha256::digest(payload));
        digests.insert("classes.dex".to_string(), h);

        let signer = IdentityKeypair::test_ecdsa_p256_identity();
        let mut sig_files = generate_jar_signature_from_digests(
            &digests,
            Some(&signer),
            &JarSignOptions::aab_v1_only(),
        )?;
        let mf_bytes = sig_files[0].1.clone();
        let sf_main_only = format!(
            "Signature-Version: 1.0\r\nCreated-By: 1.0 (test)\r\nSHA-256-Digest-Manifest: {}\r\n\r\n",
            BASE64_STANDARD.encode(Sha256::digest(&mf_bytes))
        );
        sig_files[1].1 = sf_main_only.as_bytes().to_vec();
        sig_files[2].1 = build_jar_pkcs7(&signer, &sig_files[1].1)?;

        let jar_path = tmp.path().join("missing_sf_entry.jar");
        {
            let f = std::fs::File::create(&jar_path)?;
            let mut w = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();
            w.start_file("classes.dex", opts)?;
            w.write_all(payload)?;
            for (name, bytes) in &sig_files {
                w.start_file(name, opts)?;
                w.write_all(bytes)?;
            }
            w.finish()?;
        }
        let err = verify_jar_signature_archive(&jar_path)
            .expect_err("SF missing per-entry digest must be rejected");
        assert!(
            err.to_string().contains("missing digest entry"),
            "unexpected error: {err}"
        );
        Ok(())
    }

    #[test]
    fn test_strip_v1_jar_signature_files_rejects_duplicate_zip_cd_entries() -> Result<()> {
        use std::io::Write;
        let tmp = tempfile::tempdir()?;
        let mut raw = std::io::Cursor::new(Vec::new());
        {
            let mut w = zip::ZipWriter::new(&mut raw);
            let opts = zip::write::SimpleFileOptions::default();
            w.start_file("META-INF/MANIFEST.MF", opts)?;
            w.write_all(b"Manifest-Version: 1.0\r\n\r\n")?;
            w.start_file("classes.dex", opts)?;
            w.write_all(b"real")?;
            w.start_file("classes.dax", opts)?;
            w.write_all(b"dup")?;
            w.finish()?;
        }
        let mut patched = raw.into_inner();
        for i in 0..patched.len().saturating_sub(11) {
            if &patched[i..i + 11] == b"classes.dax" {
                patched[i..i + 11].copy_from_slice(b"classes.dex");
            }
        }
        let apk_path = tmp.path().join("dup_strip_v1.apk");
        std::fs::write(&apk_path, patched)?;

        let err = strip_v1_jar_signature_files(&apk_path)
            .expect_err("duplicate ZIP CD entry must be rejected by strip_v1_jar_signature_files");
        assert!(
            err.to_string().to_lowercase().contains("duplicate"),
            "unexpected error: {err:#}"
        );
        Ok(())
    }
}
