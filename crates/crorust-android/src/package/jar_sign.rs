use anyhow::{bail, Context, Result};
use crorust_common::identity_keypair::{verify_rsa_pkcs1_sha256, IdentityKeypair};
use crorust_common::{atomic_replace_file, ArchiveEntryOptions, BoundaryZipArchive};
use rasn::prelude::*;
use rasn_cms::{
    AlgorithmIdentifier, CertificateChoices, ContentInfo, EncapsulatedContentInfo,
    IssuerAndSerialNumber, SignedData, SignerIdentifier, SignerInfo,
};
use rasn_pkix::{Attribute, Certificate};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::Path;

#[derive(Clone, Debug, Default)]
pub struct JarSignOptions {
    /// APK signature scheme IDs to declare in `X-Android-APK-Signed` inside `META-INF/CERT.SF`.
    /// Empty for AABs (v1-only); `[2]` for v1+v2 dual-signed APKs.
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
}

#[derive(Debug)]
pub struct JarVerificationResult {
    pub x_android_apk_signed: Vec<u32>,
    pub certificate: Certificate,
    pub certificate_der: Vec<u8>,
}

/// Returns `true` if `name` is a JAR signature metadata file under `META-INF/`
/// that must not be listed in `META-INF/MANIFEST.MF` and must be stripped before
/// re-signing an archive. Non-signature metadata under `META-INF/` (such as
/// `META-INF/androidx.core_core.version` or `META-INF/services/*`) returns `false`
/// so it remains protected by `MANIFEST.MF`.
pub fn is_jar_signature_file(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("META-INF/") else {
        return false;
    };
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

/// Computes SHA-256 digests for all non-signature file entries in an existing ZIP archive.
pub fn compute_zip_entry_digests(zip_path: &Path) -> Result<BTreeMap<String, [u8; 32]>> {
    let file = std::fs::File::open(zip_path).with_context(|| {
        format!(
            "Failed opening archive for JAR digest: {}",
            zip_path.display()
        )
    })?;
    let mut archive = zip::ZipArchive::new(file)?;
    let mut digests = BTreeMap::new();

    for i in 0..archive.len() {
        let mut entry = archive.by_index(i)?;
        let name = entry.name().to_string();
        if entry.is_dir() || is_jar_signature_file(&name) {
            continue;
        }
        let mut hasher = Sha256::new();
        std::io::copy(&mut entry, &mut hasher)?;
        let mut out = [0u8; 32];
        out.copy_from_slice(&hasher.finalize());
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
        let b64_digest = base64::encode(raw_sha256);
        let name_line = format_jar_header_line("Name", name);
        let section = format!("{name_line}SHA-256-Digest: {b64_digest}\r\n\r\n");
        manifest_mf.push_str(&section);

        let section_digest = Sha256::digest(section.as_bytes());
        section_digests.insert(name.clone(), base64::encode(section_digest));
    }

    let manifest_mf_bytes = manifest_mf.into_bytes();
    let manifest_digest = Sha256::digest(&manifest_mf_bytes);

    let mut cert_sf = String::new();
    cert_sf.push_str("Signature-Version: 1.0\r\n");
    cert_sf.push_str("Created-By: 1.0 (crorust)\r\n");
    cert_sf.push_str(&format_jar_header_line(
        "SHA-256-Digest-Manifest",
        &base64::encode(manifest_digest),
    ));
    cert_sf.push_str(&format_jar_header_line(
        "SHA-256-Digest-Manifest-Main-Attributes",
        &base64::encode(main_section_digest),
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
    let cert_rsa_bytes = build_jar_pkcs7(signer, &cert_sf_bytes)?;

    Ok(vec![
        ("META-INF/MANIFEST.MF".to_string(), manifest_mf_bytes),
        ("META-INF/CERT.SF".to_string(), cert_sf_bytes),
        ("META-INF/CERT.RSA".to_string(), cert_rsa_bytes),
    ])
}

/// Rewrites an existing APK archive with fresh v1 JAR signature files (`META-INF/MANIFEST.MF`,
/// `META-INF/CERT.SF` with `X-Android-APK-Signed: 2`, and `META-INF/CERT.RSA`) while stripping
/// any stale JAR signature entries and preserving 4-byte / 16 KiB page alignments on stored files.
pub fn inject_v1_jar_signature(
    apk_path: &Path,
    signer: &IdentityKeypair,
    compress: bool,
) -> Result<()> {
    let digests = compute_zip_entry_digests(apk_path)?;
    let jar_entries = generate_jar_signature_from_digests(
        &digests,
        Some(signer),
        &JarSignOptions::apk_v1_with_v2(),
    )?;

    let staging_path = apk_path.with_extension(format!("apk.v1sign.{}", std::process::id()));
    let write_res = (|| -> Result<()> {
        let src_file = std::fs::File::open(apk_path).with_context(|| {
            format!("Failed opening APK `{}` for v1 signing", apk_path.display())
        })?;
        let mut archive = zip::ZipArchive::new(src_file)?;
        let mut new_zip = BoundaryZipArchive::new(&staging_path, compress)?;

        for i in 0..archive.len() {
            let (name, is_stored, is_dir) = {
                let entry = archive.by_index_raw(i)?;
                (
                    entry.name().to_string(),
                    entry.compression() == zip::CompressionMethod::Stored,
                    entry.is_dir(),
                )
            };
            if is_dir || is_jar_signature_file(&name) {
                continue;
            }
            if is_stored {
                let align = if name.starts_with("lib/") && name.ends_with(".so") {
                    16384
                } else {
                    4
                };
                let mut entry = archive.by_index(i)?;
                new_zip.start_file(Path::new(&name), ArchiveEntryOptions::Aligned(align))?;
                std::io::copy(&mut entry, &mut new_zip)?;
            } else {
                let entry = archive.by_index_raw(i)?;
                new_zip.add_zip_file(entry)?;
            }
        }

        for (name, data) in jar_entries {
            new_zip.create_file(Path::new(&name), ArchiveEntryOptions::Compressed, &data)?;
        }
        new_zip.finalize_archive()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&staging_path);
        return Err(err);
    }

    if let Err(err) = atomic_replace_file(&staging_path, apk_path) {
        let _ = std::fs::remove_file(&staging_path);
        return Err(err).context("Failed replacing APK after v1 JAR signing");
    }

    Ok(())
}

pub fn build_jar_pkcs7(signer: &IdentityKeypair, data_to_sign: &[u8]) -> Result<Vec<u8>> {
    let digest = Sha256::digest(data_to_sign);
    let cert = signer.x509_certificate();

    let digest_algorithm = AlgorithmIdentifier {
        algorithm:
            Oid::JOINT_ISO_ITU_T_COUNTRY_US_ORGANIZATION_GOV_CSOR_NIST_ALGORITHMS_HASH_SHA256.into(),
        parameters: Some(Any::new(vec![5, 0])),
    };

    let content_type_oid = ObjectIdentifier::from(Oid::ISO_MEMBER_BODY_US_RSADSI_PKCS7_DATA);
    let content_type_der = rasn::der::encode(&content_type_oid)
        .map_err(|e| anyhow::anyhow!("Failed DER-encoding PKCS#7 ContentType OID: {e}"))?;
    let mut content_type_values = BTreeSet::default();
    content_type_values.insert(Any::new(content_type_der));

    let digest_octet = OctetString::from(digest.to_vec());
    let digest_octet_der = rasn::der::encode(&digest_octet)
        .map_err(|e| anyhow::anyhow!("Failed DER-encoding PKCS#7 MessageDigest: {e}"))?;
    let mut digest_values = BTreeSet::default();
    digest_values.insert(Any::new(digest_octet_der));

    let mut signed_attrs = SetOf::default();
    signed_attrs.insert(Attribute {
        r#type: Oid::ISO_MEMBER_BODY_US_RSADSI_PKCS9_CONTENT_TYPE.into(),
        values: content_type_values,
    });
    signed_attrs.insert(Attribute {
        r#type: Oid::ISO_MEMBER_BODY_US_RSADSI_PKCS9_MESSAGE_DIGEST.into(),
        values: digest_values,
    });

    let encoded_signed_attrs = rasn::der::encode(&signed_attrs)
        .map_err(|e| anyhow::anyhow!("Failed DER-encoding signedAttributes set: {e}"))?;
    let signature = signer
        .sign_payload_digest(&encoded_signed_attrs)
        .context("Failed signing DER-encoded signedAttributes for JAR signature")?;

    let signer_info = SignerInfo {
        version: 1.into(),
        sid: SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
            issuer: cert.tbs_certificate.issuer.clone(),
            serial_number: cert.tbs_certificate.serial_number.clone(),
        }),
        digest_algorithm: digest_algorithm.clone(),
        signed_attrs: Some(signed_attrs),
        signature_algorithm: AlgorithmIdentifier {
            algorithm: Oid::ISO_MEMBER_BODY_US_RSADSI_PKCS1_RSA.into(),
            parameters: Some(Any::new(vec![5, 0])),
        },
        signature: OctetString::from(signature),
        unsigned_attrs: None,
    };

    // JAR File Specification: META-INF/*.RSA is a detached PKCS#7 SignedData
    // with id-data contentType and omitted eContent.
    let encap_content_info = EncapsulatedContentInfo {
        content_type: ObjectIdentifier::from(Oid::ISO_MEMBER_BODY_US_RSADSI_PKCS7_DATA),
        content: None,
    };

    let signed_data = SignedData {
        version: 1.into(),
        digest_algorithms: {
            let mut digest_algorithms = SetOf::default();
            digest_algorithms.insert(digest_algorithm);
            digest_algorithms
        },
        encap_content_info,
        certificates: Some({
            let mut certs = SetOf::default();
            certs.insert(CertificateChoices::Certificate(Box::new(cert.clone())));
            certs
        }),
        crls: None,
        signer_infos: {
            let mut signer_infos = SetOf::default();
            signer_infos.insert(signer_info);
            signer_infos
        },
    };

    let signed_data_der = rasn::der::encode(&signed_data)
        .map_err(|e| anyhow::anyhow!("Failed encoding PKCS#7 SignedData: {e}"))?;
    let content_info = ContentInfo {
        content_type: rasn_cms::CONTENT_SIGNED_DATA.into(),
        content: Any::new(signed_data_der),
    };

    rasn::der::encode(&content_info)
        .map_err(|e| anyhow::anyhow!("Failed encoding PKCS#7 ContentInfo: {e}"))
}

pub fn verify_jar_pkcs7(cert_rsa_bytes: &[u8], cert_sf_bytes: &[u8]) -> Result<()> {
    verify_jar_pkcs7_and_cert(cert_rsa_bytes, cert_sf_bytes)?;
    Ok(())
}

pub fn verify_jar_pkcs7_and_cert(
    cert_rsa_bytes: &[u8],
    cert_sf_bytes: &[u8],
) -> Result<(Certificate, Vec<u8>)> {
    let content_info: ContentInfo = rasn::der::decode(cert_rsa_bytes)
        .map_err(|e| anyhow::anyhow!("Failed decoding ContentInfo from CERT.RSA: {e}"))?;
    anyhow::ensure!(
        rasn_cms::CONTENT_SIGNED_DATA == content_info.content_type,
        "Unexpected ContentInfo OID in CERT.RSA"
    );
    let signed_data: SignedData = rasn::der::decode(content_info.content.as_bytes())
        .map_err(|e| anyhow::anyhow!("Failed decoding SignedData from CERT.RSA: {e}"))?;
    anyhow::ensure!(
        Oid::ISO_MEMBER_BODY_US_RSADSI_PKCS7_DATA == signed_data.encap_content_info.content_type,
        "Unexpected EncapsulatedContentInfo contentType in CERT.RSA"
    );
    anyhow::ensure!(
        signed_data.encap_content_info.content.is_none(),
        "CERT.RSA must be a detached PKCS#7 signature (eContent must be omitted)"
    );

    let signer_info = signed_data
        .signer_infos
        .iter()
        .next()
        .context("CERT.RSA SignedData contains no SignerInfo")?;

    let rsa_oid = ObjectIdentifier::from(Oid::ISO_MEMBER_BODY_US_RSADSI_PKCS1_RSA);
    let sha256_rsa_oid = ObjectIdentifier::new_unchecked(vec![1, 2, 840, 113549, 1, 1, 11].into());
    anyhow::ensure!(
        signer_info.signature_algorithm.algorithm == rsa_oid
            || signer_info.signature_algorithm.algorithm == sha256_rsa_oid,
        "Invalid SignerInfo signatureAlgorithm OID in CERT.RSA: {:?}",
        signer_info.signature_algorithm.algorithm
    );

    let signed_attrs = signer_info
        .signed_attrs
        .as_ref()
        .context("CERT.RSA SignerInfo missing signed_attrs")?;

    let expected_sf_digest = Sha256::digest(cert_sf_bytes);
    let msg_digest_oid =
        ObjectIdentifier::from(Oid::ISO_MEMBER_BODY_US_RSADSI_PKCS9_MESSAGE_DIGEST);
    let mut found_matching_digest = false;
    for attr in signed_attrs.iter() {
        if attr.r#type == msg_digest_oid {
            if let Some(any_val) = attr.values.iter().next() {
                let octet: OctetString = rasn::der::decode(any_val.as_bytes())
                    .map_err(|e| anyhow::anyhow!("Invalid MessageDigest attribute DER: {e}"))?;
                anyhow::ensure!(
                    octet.as_ref() == expected_sf_digest.as_slice(),
                    "MessageDigest attribute in CERT.RSA does not match SHA-256 of CERT.SF"
                );
                found_matching_digest = true;
            }
        }
    }
    anyhow::ensure!(
        found_matching_digest,
        "CERT.RSA signed_attrs missing PKCS#9 MessageDigest attribute"
    );

    let certs = signed_data
        .certificates
        .as_ref()
        .context("CERT.RSA contains no embedded certificates")?;
    let cert = match certs
        .iter()
        .next()
        .context("Empty certificate set in CERT.RSA")?
    {
        CertificateChoices::Certificate(c) => (**c).clone(),
        _ => bail!("Unsupported certificate choice in CERT.RSA"),
    };

    let pubkey_pkcs1 = cert
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .as_raw_slice();

    let encoded_attrs = rasn::der::encode(signed_attrs)
        .map_err(|e| anyhow::anyhow!("Failed DER-encoding signed_attrs for verification: {e}"))?;
    verify_rsa_pkcs1_sha256(pubkey_pkcs1, &encoded_attrs, signer_info.signature.as_ref())
        .context("RSA signature verification over DER-encoded signed_attrs failed")?;

    let cert_der = rasn::der::encode(&cert)
        .map_err(|e| anyhow::anyhow!("Failed DER-encoding certificate from CERT.RSA: {e}"))?;
    Ok((cert, cert_der))
}

/// Verifies the v1 JAR signature (`META-INF/MANIFEST.MF`, `META-INF/CERT.SF`, `META-INF/CERT.RSA`)
/// of an APK or AAB archive: PKCS#7 signature, `CERT.SF` manifest digest, and every non-signature
/// ZIP entry's SHA-256 digest.
pub fn verify_jar_signature_archive(zip_path: &Path) -> Result<JarVerificationResult> {
    let file = std::fs::File::open(zip_path)
        .with_context(|| format!("Failed opening archive `{}`", zip_path.display()))?;
    let mut archive = zip::ZipArchive::new(file)?;

    let mut manifest_mf_bytes = Vec::new();
    archive
        .by_name("META-INF/MANIFEST.MF")
        .context("Missing META-INF/MANIFEST.MF")?
        .read_to_end(&mut manifest_mf_bytes)?;

    let mut cert_sf_bytes = Vec::new();
    archive
        .by_name("META-INF/CERT.SF")
        .context("Missing META-INF/CERT.SF")?
        .read_to_end(&mut cert_sf_bytes)?;

    let mut cert_rsa_bytes = Vec::new();
    archive
        .by_name("META-INF/CERT.RSA")
        .context("Missing META-INF/CERT.RSA")?
        .read_to_end(&mut cert_rsa_bytes)?;

    let (certificate, certificate_der) =
        verify_jar_pkcs7_and_cert(&cert_rsa_bytes, &cert_sf_bytes)?;

    let cert_sf_str = std::str::from_utf8(&cert_sf_bytes).context("CERT.SF is not valid UTF-8")?;
    let manifest_mf_str =
        std::str::from_utf8(&manifest_mf_bytes).context("MANIFEST.MF is not valid UTF-8")?;

    let sf_sections = parse_jar_sections(cert_sf_str);
    let sf_main = sf_sections
        .first()
        .context("CERT.SF is missing main attributes section")?;

    let expected_mf_b64 = base64::encode(Sha256::digest(&manifest_mf_bytes));
    let actual_mf_b64 = sf_main
        .get("SHA-256-Digest-Manifest")
        .context("CERT.SF missing SHA-256-Digest-Manifest")?;
    anyhow::ensure!(
        actual_mf_b64 == &expected_mf_b64,
        "CERT.SF SHA-256-Digest-Manifest mismatch"
    );

    let x_android_apk_signed = sf_main
        .get("X-Android-APK-Signed")
        .map(|raw| {
            raw.split(',')
                .filter_map(|part| part.trim().parse::<u32>().ok())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let mf_sections = parse_jar_sections(manifest_mf_str);
    let mut mf_digests: BTreeMap<String, String> = BTreeMap::new();
    for sec in mf_sections.iter().skip(1) {
        if let (Some(name), Some(digest)) = (sec.get("Name"), sec.get("SHA-256-Digest")) {
            mf_digests.insert(name.clone(), digest.clone());
        }
    }

    let zip_digests = compute_zip_entry_digests(zip_path)?;
    for (entry_name, sha256_bytes) in &zip_digests {
        let expected_b64 = base64::encode(sha256_bytes);
        let listed = mf_digests.get(entry_name).with_context(|| {
            format!("Archive entry `{entry_name}` is missing from META-INF/MANIFEST.MF")
        })?;
        anyhow::ensure!(
            listed == &expected_b64,
            "SHA-256 digest mismatch in META-INF/MANIFEST.MF for `{entry_name}`"
        );
    }

    Ok(JarVerificationResult {
        x_android_apk_signed,
        certificate,
        certificate_der,
    })
}

/// Parses unfolded JAR manifest / signature sections separated by blank lines.
fn parse_jar_sections(content: &str) -> Vec<BTreeMap<String, String>> {
    let normalized = content.replace("\r\n", "\n");
    let mut sections = Vec::new();

    for raw_section in normalized.split("\n\n") {
        let trimmed = raw_section.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut unfolded: Vec<String> = Vec::new();
        for line in trimmed.lines() {
            if let Some(cont) = line.strip_prefix(' ') {
                if let Some(last) = unfolded.last_mut() {
                    last.push_str(cont);
                }
            } else {
                unfolded.push(line.to_string());
            }
        }
        let mut map = BTreeMap::new();
        for line in unfolded {
            if let Some((k, v)) = line.split_once(':') {
                map.insert(k.trim().to_string(), v.trim().to_string());
            }
        }
        if !map.is_empty() {
            sections.push(map);
        }
    }
    sections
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

        let apk_files =
            generate_jar_signature_from_digests(&digests, None, &JarSignOptions::apk_v1_with_v2())?;
        let apk_sf = std::str::from_utf8(&apk_files[1].1)?;
        assert!(apk_sf.contains("X-Android-APK-Signed: 2\r\n"));
        assert!(apk_sf.contains("SHA-256-Digest-Manifest-Main-Attributes: "));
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
}
