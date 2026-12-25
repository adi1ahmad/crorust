use super::AabEntrySource;
use crate::package::jar_sign::{
    generate_jar_signature_from_digests, is_jar_signature_file, JarSignOptions,
};
use anyhow::{Context, Result};
use crorust_common::identity_keypair::IdentityKeypair;
use crorust_common::ArchiveEntryOptions;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub use crate::package::jar_sign::verify_jar_pkcs7;

pub fn generate_jar_signature(
    entries: &BTreeMap<String, (AabEntrySource, ArchiveEntryOptions)>,
    signer: Option<IdentityKeypair>,
) -> Result<Vec<(String, Vec<u8>)>> {
    let mut entry_digests = BTreeMap::new();

    for (name, (source, _)) in entries {
        if is_jar_signature_file(name) {
            continue;
        }
        let raw_digest = match source {
            AabEntrySource::InMemory(data) => {
                let mut out = [0u8; 32];
                out.copy_from_slice(&Sha256::digest(data));
                out
            }
            AabEntrySource::FilePath(path) => {
                let mut file = std::fs::File::open(path).with_context(|| {
                    format!(
                        "Failed opening AAB entry for JAR digest: {}",
                        path.display()
                    )
                })?;
                let mut hasher = Sha256::new();
                let mut buf = [0u8; 64 * 1024];
                loop {
                    let n = std::io::Read::read(&mut file, &mut buf)?;
                    if n == 0 {
                        break;
                    }
                    hasher.update(&buf[..n]);
                }
                let mut out = [0u8; 32];
                out.copy_from_slice(&hasher.finalize());
                out
            }
        };
        entry_digests.insert(name.clone(), raw_digest);
    }

    generate_jar_signature_from_digests(
        &entry_digests,
        signer.as_ref(),
        &JarSignOptions::aab_v1_only(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_jar_manifest_wraps_long_entry_names_at_72_bytes() -> Result<()> {
        let long_name = "base/res/drawable-xxhdpi-v4/very_long_resource_asset_name_with_utf8_ééé_that_exceeds_72_bytes_easily.png";
        let mut entries = BTreeMap::new();
        entries.insert(
            long_name.to_string(),
            (
                AabEntrySource::InMemory(b"png-bytes".to_vec()),
                ArchiveEntryOptions::Unaligned,
            ),
        );

        let files = generate_jar_signature(&entries, None)?;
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
