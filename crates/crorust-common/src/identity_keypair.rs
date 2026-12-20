use anyhow::{Context, Result};
use rasn_pkix::Certificate;
use ring::rand::SystemRandom;
use ring::signature::{
    RsaKeyPair, UnparsedPublicKey, RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_SHA256,
};
use std::path::Path;
use std::sync::Arc;

#[derive(Clone)]
pub struct IdentityKeypair {
    pub valid_span_utc: (i64, i64),
    pub serial_number: u64,
    pub certificate_chain_der: Vec<u8>,
    pub subject_distinguished_name: String,
    key: Arc<RsaKeyPair>,
    private_key_pkcs8_der: Vec<u8>,
    spki_der: Vec<u8>,
    rsa_pubkey_pkcs1_der: Vec<u8>,
    cert: Certificate,
}

impl IdentityKeypair {
    pub fn new(pem: &str) -> Result<Self> {
        let pem_blocks =
            pem::parse_many(pem).context("failed to parse PEM blocks for identity keypair")?;

        let (key, private_key_pkcs8_der) = if let Some(key_pem) = pem_blocks
            .iter()
            .find(|p| p.tag == "PRIVATE KEY" || p.tag == "RSA PRIVATE KEY")
        {
            let (parsed_key, pkcs8_der) = match RsaKeyPair::from_pkcs8(&key_pem.contents) {
                Ok(kp) => (kp, key_pem.contents.clone()),
                Err(_) => {
                    let kp = RsaKeyPair::from_der(&key_pem.contents).map_err(|err| {
                        anyhow::anyhow!(
                            "failed to decode private key from PKCS#8 or PKCS#1 DER: {err}"
                        )
                    })?;
                    let wrapped = wrap_pkcs1_rsa_in_pkcs8_der(&key_pem.contents);
                    (kp, wrapped)
                }
            };
            (parsed_key, pkcs8_der)
        } else {
            anyhow::bail!("no private key found in PEM payload");
        };

        let (cert_der, cert) = if let Some(cert_pem) =
            pem_blocks.iter().find(|p| p.tag == "CERTIFICATE")
        {
            let parsed_cert = rasn::der::decode::<Certificate>(&cert_pem.contents)
                .map_err(|err| anyhow::anyhow!("failed to parse X.509 certificate DER: {err}"))?;
            (cert_pem.contents.clone(), parsed_cert)
        } else {
            anyhow::bail!("no certificate found in PEM payload");
        };

        let spki_der = rasn::der::encode(&cert.tbs_certificate.subject_public_key_info)
            .map_err(|err| anyhow::anyhow!("failed to encode certificate SPKI DER: {err}"))?;
        let rsa_pubkey_pkcs1_der = cert
            .tbs_certificate
            .subject_public_key_info
            .subject_public_key
            .as_raw_slice()
            .to_vec();
        let subject_distinguished_name = format_x509_name_rfc4514(&cert.tbs_certificate.subject);

        Ok(Self {
            valid_span_utc: (0, 0),
            serial_number: 1,
            certificate_chain_der: cert_der,
            subject_distinguished_name,
            key: Arc::new(key),
            private_key_pkcs8_der,
            spki_der,
            rsa_pubkey_pkcs1_der,
            cert,
        })
    }

    pub fn subject_dn(&self) -> &str {
        &self.subject_distinguished_name
    }

    pub fn load_identity_or_default(path: Option<&Path>, default_pem: &str) -> Result<Self> {
        match path {
            Some(p) => Self::load_from_pem_file(p),
            None => Self::new(default_pem),
        }
    }

    pub fn default_debug() -> Result<Self> {
        Self::new(DEFAULT_DEBUG_PEM)
    }

    pub fn debug_identity() -> &'static Self {
        static INSTANCE: std::sync::OnceLock<IdentityKeypair> = std::sync::OnceLock::new();
        INSTANCE.get_or_init(|| {
            Self::default_debug()
                .expect("Built-in CroRust development keypair must parse successfully")
        })
    }

    pub fn load_from_pem_file(path: &Path) -> Result<Self> {
        let content = std::fs::read_to_string(path).with_context(|| {
            format!("failed to read identity keypair PEM at {}", path.display())
        })?;
        Self::new(&content)
    }

    pub fn sign_payload_digest(&self, bytes: &[u8]) -> Result<Vec<u8>> {
        let rng = SystemRandom::new();
        let mut sig = vec![0u8; self.key.public().modulus_len()];
        self.key
            .sign(&RSA_PKCS1_SHA256, &rng, bytes, &mut sig)
            .map_err(|_| anyhow::anyhow!("RSA PKCS#1 v1.5 SHA-256 signing failed"))?;
        Ok(sig)
    }

    pub fn verify_payload_signature(&self, bytes: &[u8], signature: &[u8]) -> Result<()> {
        verify_rsa_pkcs1_sha256(&self.rsa_pubkey_pkcs1_der, bytes, signature)
    }

    pub fn spki_der(&self) -> &[u8] {
        &self.spki_der
    }

    pub fn private_key_pkcs8_der(&self) -> &[u8] {
        &self.private_key_pkcs8_der
    }

    pub fn rsa_pubkey_pkcs1_der(&self) -> &[u8] {
        &self.rsa_pubkey_pkcs1_der
    }

    pub fn x509_certificate(&self) -> &Certificate {
        &self.cert
    }
}

/// Verifies an RSASSA-PKCS1-v1_5 SHA-256 signature using raw PKCS#1 RSAPublicKey DER bytes
/// (such as `cert.tbs_certificate.subject_public_key_info.subject_public_key.as_raw_slice()`).
pub fn verify_rsa_pkcs1_sha256(
    rsa_pubkey_pkcs1_der: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<()> {
    let verifier = UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, rsa_pubkey_pkcs1_der);
    verifier
        .verify(message, signature)
        .map_err(|_| anyhow::anyhow!("RSA PKCS#1 v1.5 SHA-256 signature verification failed"))
}

fn encode_der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 6);
    out.push(tag);
    let len = value.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else if len <= 0xff_ffff {
        out.push(0x83);
        let bytes = (len as u32).to_be_bytes();
        out.extend_from_slice(&bytes[1..4]);
    } else {
        out.push(0x84);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
    out.extend_from_slice(value);
    out
}

/// Wraps a PKCS#1 `RSAPrivateKey` DER blob in a PKCS#8 `PrivateKeyInfo` ASN.1 SEQUENCE
/// (`version = 0`, `rsaEncryption` OID `1.2.840.113549.1.1.1` + `NULL`, `OCTET STRING`).
fn wrap_pkcs1_rsa_in_pkcs8_der(pkcs1_der: &[u8]) -> Vec<u8> {
    // INTEGER 0
    let version = [0x02u8, 0x01, 0x00];
    // SEQUENCE { OID 1.2.840.113549.1.1.1, NULL }
    let alg_id = [
        0x30u8, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    ];
    let key_octet = encode_der_tlv(0x04, pkcs1_der);
    let mut inner = Vec::with_capacity(version.len() + alg_id.len() + key_octet.len());
    inner.extend_from_slice(&version);
    inner.extend_from_slice(&alg_id);
    inner.extend_from_slice(&key_octet);
    encode_der_tlv(0x30, &inner)
}

impl std::fmt::Debug for IdentityKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentityKeypair")
            .field("serial_number", &self.serial_number)
            .field("subject", &self.subject_distinguished_name)
            .finish_non_exhaustive()
    }
}

pub const DEFAULT_DEBUG_PEM: &str = r#"-----BEGIN CERTIFICATE-----
MIIDPjCCAiagAwIBAgIUIfyO8ywPQi0s8y3/qnbfQavWgikwDQYJKoZIhvcNAQEL
BQAwTzELMAkGA1UEBhMCVVMxHDAaBgNVBAoME0Nyb1J1c3QgRGV2ZWxvcG1lbnQx
IjAgBgNVBAMMGUNyb1J1c3QgRGVidWcgQ2VydGlmaWNhdGUwIBcNMjUwMTAxMDAw
MDAwWhgPMjA1NTAxMDEwMDAwMDBaME8xCzAJBgNVBAYTAlVTMRwwGgYDVQQKDBND
cm9SdXN0IERldmVsb3BtZW50MSIwIAYDVQQDDBlDcm9SdXN0IERlYnVnIENlcnRp
ZmljYXRlMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAx8JH1VlvmLsY
p7RogfCouup1AfABXNhnTp7dhK4T6ENZ+4w/OnaQkuqW8RThT309uDfjbMd5gCJK
h4p1BJV5evDK7tj5nHkgVFJnpj7jAsxkMM9T7LXBn3BiyiB9AOKLE85e2lxg6wNY
7eBUzn3bFIe3Q5Ura0ZMymHn3QuT2ndPLHzLQZyeVLWQ0PI2AN+ShR4drySfmfpS
IIiMmKxdXGK2Nm3rh2uMAgfNGxcs1yqSEqe2Z0KHbeMoVK+l4mYJyDguvyO1zu4n
gXYbmqdKOBSMgm4RLqmLziB3j2niU7rjuD0vid8fgtcewHNJD4lSYrjJX4rJ7xy2
z2yofnfqJQIDAQABoxAwDjAMBgNVHRMBAf8EAjAAMA0GCSqGSIb3DQEBCwUAA4IB
AQA0C3RFs8Q2S2ch5HYq0TgKaIXkyWq9zaSI4MBiXvwBIVqHZgJcaHbG3zaKYEhU
NWKm1oEtAKN2YXYTSrZwCUPPB7alxWVKnFuxFYNJz8faefteoJmjFgkM7xSXcKZs
g7jTJ/M52v0h3eo5JuOKMPcBGM9sKM84kbvKpTGXendf5OuNX/HfQ4h2u554aXk+
TksLNPMF3joOqF2hOZPKjXPRmmZJvG0OXya6mZMOjDex6LVAA9Mt/iu6BmR6P9aG
cQz8lGkQehnNh4rxTZi52oVFPDAKmruRJXfuM46V0lY2Ht6xlh8/H1w1IksGcPcG
j+Ijh7ivu+HU3VwrOaTTeAj7
-----END CERTIFICATE-----

-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDHwkfVWW+Yuxin
tGiB8Ki66nUB8AFc2GdOnt2ErhPoQ1n7jD86dpCS6pbxFOFPfT24N+Nsx3mAIkqH
inUElXl68Mru2PmceSBUUmemPuMCzGQwz1PstcGfcGLKIH0A4osTzl7aXGDrA1jt
4FTOfdsUh7dDlStrRkzKYefdC5Pad08sfMtBnJ5UtZDQ8jYA35KFHh2vJJ+Z+lIg
iIyYrF1cYrY2beuHa4wCB80bFyzXKpISp7ZnQodt4yhUr6XiZgnIOC6/I7XO7ieB
dhuap0o4FIyCbhEuqYvOIHePaeJTuuO4PS+J3x+C1x7Ac0kPiVJiuMlfisnvHLbP
bKh+d+olAgMBAAECggEABzVQakWVs4zCJo6isXTI07JRSwZiG4nOOzJGmWjbI30j
lTe7siN9JPOaJsZBqyCkDYPzN6Ic3EpgfFZJYApNq+mXKRLVFiYqkyd9M1dwtTUk
tNjbv8INgGIJ0h665AhlLwwBJnR6etXeTzOZlLgt6sLZLwFbcfanAyvmJ8xFYD4M
tAkjb0hpVovgwcgzqllB0xoeNRsOjztFplmmyeeu308vTQhbI6gB12dVRotmlaJp
xrW8GsZv8Sa+K63SuF59MJlQOregJz84cSyqqE35lUeKllfwfeQuhi2hzJs50MZl
W2DgDqZjBasCFxjf+5Wh9ys63I/CbqLCkESdYBHusQKBgQDoPPBmnUh1EqaWL+qI
k4pEp9xo7o2K36z5PF3O8UGt9M+qGN8vFIr++xMr4fgYsKMYjh+K6FnVFNO7rd1G
bL9pMlVJkgM43mZWgKGmIX3b6vO/ORLShaGkEGK+Czqe3CURnnTr6IbFfaZItALE
T5tj9lySQo1zMHieHCde4E6MhwKBgQDcMpvMRqw72HeNVT9IHgrPJgHRIDHXz81S
8TuNfpdkghoBaUYRy/mx/gYqO7G+ctJmS8P0yUEepIt7A+rwRxe2YeVOrlJC2NTT
/dK+vOHUVGpg4Vrjxbp/Uyhjx8QlchPhyQzukqWtiRWhnrarC279iifwaYogBgFZ
wXTJtkrK8wKBgQCa8r262UnUwsLfBc1HnpjsQcsvP6q0c5RnHj3AqvsVY3eCl+Gg
+eXbRg1+g+ASKRhIc9rbxTbaknDKkbBHIpt7Rpfc5Ey+DrTdFinEPChLKLHEbgH+
8CXu3vfisH9GKr+Yx85e79+ruK/PZjtKW4rj4SXWeA0EQ9zWMRabmLEP1QKBgAKY
BgXN/1FlJ2Ne0bQDxpTSGctg2bV1GTIU7WKpTxc8ARprJwwmnvZdy6zLrzhTGe9i
jRhhFodJ4Oq+DRJvg/P+Czl2DDoFW9xzbPwaNX7Oz8H8ZZmxRpUhYaRrQgA+68UJ
HUHiMFlu9/ZDbFtvcwtBiV7nn1zpNTLdeIa3wwHJAoGANAK09uilYmWAXElIfAzn
DtxnjIRgAR3k/fb1JoRf3KKL7PRDBbJ2jQo3ciP4liEmGy7kd9yxxoTHMkbs1PiH
LGQtIl5hQKRyYNHMxINWOM1xCUzwfO6r4kfNqiU8uY/xmKyKxhazNeT1XL++Kkdk
gubxDfSt3tMzvhbKR8cI5Fo=
-----END PRIVATE KEY-----
"#;

fn format_x509_name_rfc4514(name: &rasn_pkix::Name) -> String {
    let rasn_pkix::Name::RdnSequence(rdns) = name;
    let mut parts = Vec::new();
    // RFC 4514 & Windows CertNameToStr list RDNs from most-specific (CN) to least-specific (C).
    for rdn in rdns.iter().rev() {
        let mut rdn_attrs = Vec::new();
        for atv in rdn.iter() {
            let oid_arcs: &[u32] = atv.r#type.as_ref();
            let attr_key = match oid_arcs {
                [2, 5, 4, 3] => "CN".to_string(),
                [2, 5, 4, 10] => "O".to_string(),
                [2, 5, 4, 11] => "OU".to_string(),
                [2, 5, 4, 7] => "L".to_string(),
                [2, 5, 4, 8] => "S".to_string(),
                [2, 5, 4, 6] => "C".to_string(),
                other => other
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("."),
            };
            let attr_val = decode_x509_directory_string(atv.value.as_bytes());
            rdn_attrs.push(format!("{attr_key}={attr_val}"));
        }
        if !rdn_attrs.is_empty() {
            parts.push(rdn_attrs.join("+"));
        }
    }
    parts.join(", ")
}

fn decode_x509_directory_string(der: &[u8]) -> String {
    if let Ok(s) = rasn::der::decode::<rasn::types::Utf8String>(der) {
        return s;
    }
    if let Ok(s) = rasn::der::decode::<rasn::types::PrintableString>(der) {
        return String::from_utf8_lossy(s.as_bytes()).into_owned();
    }
    if let Ok(s) = rasn::der::decode::<rasn::types::Ia5String>(der) {
        return String::from_utf8_lossy(s.as_bytes()).into_owned();
    }
    if let Ok(s) = rasn::der::decode::<rasn::types::BmpString>(der) {
        return s.to_string();
    }
    // Fallback: strip simple DER tag+length if it's an unrecognized string type.
    if der.len() >= 2 && (der[1] as usize) + 2 == der.len() {
        return String::from_utf8_lossy(&der[2..]).into_owned();
    }
    String::from_utf8_lossy(der).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_debug_identity_subject_dn_rfc4514() {
        let kp = IdentityKeypair::debug_identity();
        assert_eq!(
            kp.subject_dn(),
            "CN=CroRust Debug Certificate, O=CroRust Development, C=US"
        );
    }

    #[test]
    fn test_pkcs1_rsa_private_key_wraps_to_pkcs8_and_signs() -> Result<()> {
        let blocks = pem::parse_many(DEFAULT_DEBUG_PEM)?;
        let cert_pem = blocks
            .iter()
            .find(|p| p.tag == "CERTIFICATE")
            .expect("debug cert");
        let pkcs8_pem = blocks
            .iter()
            .find(|p| p.tag == "PRIVATE KEY")
            .expect("debug pkcs8 key");

        // Extract inner PKCS#1 RSAPrivateKey bytes from PKCS#8 PrivateKeyInfo OCTET STRING.
        // Locate the rsaEncryption AlgorithmIdentifier sequence (15 bytes) followed by OCTET STRING (0x04).
        let alg_id: [u8; 15] = [
            0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05,
            0x00,
        ];
        let alg_pos = pkcs8_pem
            .contents
            .windows(alg_id.len())
            .position(|w| w == alg_id)
            .expect("rsaEncryption alg_id in PKCS#8");
        let octet_pos = alg_pos + alg_id.len();
        assert_eq!(pkcs8_pem.contents[octet_pos], 0x04);
        let len_byte = pkcs8_pem.contents[octet_pos + 1];
        let (pkcs1_start, pkcs1_len) = if len_byte < 0x80 {
            (octet_pos + 2, len_byte as usize)
        } else {
            let num_len_bytes = (len_byte & 0x7f) as usize;
            let mut len = 0usize;
            for b in &pkcs8_pem.contents[octet_pos + 2..octet_pos + 2 + num_len_bytes] {
                len = (len << 8) | (*b as usize);
            }
            (octet_pos + 2 + num_len_bytes, len)
        };
        let pkcs1_der = &pkcs8_pem.contents[pkcs1_start..pkcs1_start + pkcs1_len];

        let pkcs1_bundle = format!(
            "{}\n{}",
            pem::encode(cert_pem),
            pem::encode(&pem::Pem {
                tag: "RSA PRIVATE KEY".to_string(),
                contents: pkcs1_der.to_vec(),
            })
        );

        let kp = IdentityKeypair::new(&pkcs1_bundle)?;
        assert_eq!(kp.private_key_pkcs8_der(), pkcs8_pem.contents.as_slice());

        let msg = b"crorust pkcs1 signing test payload";
        let sig = kp.sign_payload_digest(msg)?;
        kp.verify_payload_signature(msg, &sig)?;
        Ok(())
    }
}
