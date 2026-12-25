//! Apple Public Software Update Catalog resolver.
//! Queries swscan.apple.com without authentication to locate official
//! Command Line Tools packages directly on Apple's CDN.

use anyhow::Result;
use serde::Deserialize;
use std::collections::HashMap;
use std::io::Read;

pub const APPLE_SUCATALOG_URLS: &[&str] = &[
    "https://swscan.apple.com/content/catalogs/others/index-15.merged-1.sucatalog",
    "https://swscan.apple.com/content/catalogs/others/index-10.16.merged-1.sucatalog",
    "https://swscan.apple.com/content/catalogs/others/index-10.15.merged-1.sucatalog",
];

pub const VERIFIED_FALLBACK_APPLE_SDK_URL: &str =
    "https://swcdn.apple.com/content/downloads/52/01/082-41241-A_0747ZN8FHV/dectd075r63pppkkzsb75qk61s0lfee22j/CLTools_macOSNMOS_SDK.pkg";

pub const VERIFIED_FALLBACK_APPLE_SDK_SHA256: &str =
    "ba3453d62b3d2babf67f3a4a44e8073d6555c85f114856f4390a1f53bd76e24a";

/// Pinned Apple Root CA (`CN=Apple Root CA`, SHA-256 `b0b1730ecbc7ff4505142c49f1295e6eda6bcaed7e2c68c5be91b5a11001f024`)
/// used to anchor `<x-signature style="CMS">` chains on Apple Software Update `.pkg` downloads.
pub const APPLE_SOFTWARE_UPDATE_ROOT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIEuzCCA6OgAwIBAgIBAjANBgkqhkiG9w0BAQUFADBiMQswCQYDVQQGEwJVUzET
MBEGA1UEChMKQXBwbGUgSW5jLjEmMCQGA1UECxMdQXBwbGUgQ2VydGlmaWNhdGlv
biBBdXRob3JpdHkxFjAUBgNVBAMTDUFwcGxlIFJvb3QgQ0EwHhcNMDYwNDI1MjE0
MDM2WhcNMzUwMjA5MjE0MDM2WjBiMQswCQYDVQQGEwJVUzETMBEGA1UEChMKQXBw
bGUgSW5jLjEmMCQGA1UECxMdQXBwbGUgQ2VydGlmaWNhdGlvbiBBdXRob3JpdHkx
FjAUBgNVBAMTDUFwcGxlIFJvb3QgQ0EwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAw
ggEKAoIBAQDkkakJH5HbHkdQ6wXtXnmELes2oldMVeyLGYne+Uts9QerIjAC6Bg+
+FAJ039BqJj50cpmnCRrEdCju+QbKsMflZ56DKRHi1vUFjczy8QPTc4UadHJGXL1
XQ7Vf1+b8iUDulWPTV0N8WQ1IxVLFVkds5T39pyez1C6wVhQZ48ItCD3y6wsIG9w
tj8BMIy3Q88PnT3zK0koGsj+zrW5DtleHNbLPbU6rfQPDgCSC7EhFi501TwN22IW
q6NxkkdTVcGvL0Gz+PvjcM3mo0xFfh9Ma1CWQYnEdGILEINBhzOKgbEwWOxaBDKM
aLOPHd5lc/9nXmW8Sdh2nzMUZaF3lMktAgMBAAGjggF6MIIBdjAOBgNVHQ8BAf8E
BAMCAQYwDwYDVR0TAQH/BAUwAwEB/zAdBgNVHQ4EFgQUK9BpR5R2Cf70a40uQKb3
R01/CF4wHwYDVR0jBBgwFoAUK9BpR5R2Cf70a40uQKb3R01/CF4wggERBgNVHSAE
ggEIMIIBBDCCAQAGCSqGSIb3Y2QFATCB8jAqBggrBgEFBQcCARYeaHR0cHM6Ly93
d3cuYXBwbGUuY29tL2FwcGxlY2EvMIHDBggrBgEFBQcCAjCBthqBs1JlbGlhbmNl
IG9uIHRoaXMgY2VydGlmaWNhdGUgYnkgYW55IHBhcnR5IGFzc3VtZXMgYWNjZXB0
YW5jZSBvZiB0aGUgdGhlbiBhcHBsaWNhYmxlIHN0YW5kYXJkIHRlcm1zIGFuZCBj
b25kaXRpb25zIG9mIHVzZSwgY2VydGlmaWNhdGUgcG9saWN5IGFuZCBjZXJ0aWZp
Y2F0aW9uIHByYWN0aWNlIHN0YXRlbWVudHMuMA0GCSqGSIb3DQEBBQUAA4IBAQBc
NplMLXi37Yyb3PN3m/J20ncwT8EfhYOFG5k9RzfyqZtAjizUsZAS2L70c5vu0mQP
y3lPNNiiPvl4/2vIB+x9OYOLUyDTOMSxv5pPCmv/K/xZpwUJfBdAVhEedNO3iyM7
R6PVbyTi69G3cN8PReEnyvFteO3ntRcXqNx+IjXKJdXZD9Zr1KIkIxH3oayPc4Fg
xhtbCS+SsvhESPBgOJ4V9T0mZyCKM2r3DYLP3uujL/lTaltkwGMzd/c6ByxW69oP
IQ7aunMZT7XZNn/Bh1XZp5m5MkL72NVxnn6hUrcbvZNCJBIqxw8dtk2cXmPIS4AX
UKqK1drk/NAJBzewdXUh
-----END CERTIFICATE-----
";

pub const MINIMUM_MACOS_SDK_PKG_SIZE_BYTES: u64 = 20_000_000; // 20 MB

#[derive(Debug, Deserialize)]
pub struct SucatalogRoot {
    #[serde(rename = "Products")]
    pub products: HashMap<String, SucatalogProduct>,
}

#[derive(Debug, Deserialize)]
pub struct SucatalogProduct {
    #[serde(rename = "Packages")]
    pub packages: Option<Vec<SucatalogPackage>>,
    #[allow(dead_code)]
    #[serde(rename = "ServerMetadataURL")]
    pub server_metadata_url: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct SucatalogPackage {
    #[serde(rename = "URL")]
    pub url: String,
    #[serde(rename = "Size")]
    pub size: Option<u64>,
    #[allow(dead_code)]
    #[serde(rename = "Digest")]
    pub digest: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedApplePackage {
    pub url: String,
    /// Verified whole-file SHA-256 hex digest when the URL matches a pinned
    /// package. Apple's 40-char `sucatalog` `Digest` field is intentionally
    /// excluded because it does not reliably equal the raw `.pkg` SHA-1.
    pub digest: Option<String>,
    /// Expected package size in bytes from Apple's `sucatalog` `<key>Size</key>`,
    /// used to detect truncated downloads even for newly published SDK trains.
    pub expected_size: Option<u64>,
}

pub struct AppleCdnResolver;

impl AppleCdnResolver {
    /// Enforces `https` and an `apple.com` or `*.apple.com` hostname on resolved catalog URLs.
    pub fn is_trusted_apple_cdn_url(url: &str) -> bool {
        let Ok(parsed) = reqwest::Url::parse(url) else {
            return false;
        };
        parsed.scheme() == "https"
            && parsed
                .host_str()
                .is_some_and(|h| h == "apple.com" || h.ends_with(".apple.com"))
    }

    /// Validates whether a candidate package URL represents a genuine, complete macOS SDK package
    /// and not a removal stub, clean-up script, or empty receipt metapackage.
    pub fn is_genuine_sdk_package(url: &str, size: Option<u64>) -> bool {
        // Enforce minimum size if known: real macOS SDK packages are 50MB - 65MB
        if let Some(sz) = size {
            if sz < MINIMUM_MACOS_SDK_PKG_SIZE_BYTES {
                return false;
            }
        }

        let raw_filename = match url.rsplit_once('/') {
            Some((_, f)) => f,
            None => url,
        };

        // Strip any URL query parameters if present
        let filename = raw_filename.split('?').next().unwrap_or(raw_filename);

        // Reject removal and cleanup scripts (e.g. CLTools_macOS_DevSDK_Remove_macOS14.pkg)
        if filename.contains("Remove") {
            return false;
        }

        // Reject the 5KB stub receipt package
        if filename == "CLTools_macOS_SDK.pkg" {
            return false;
        }

        // Must end with .pkg
        if !filename.ends_with(".pkg") {
            return false;
        }

        // Legitimate Apple CLT SDK packages contain SDK marker
        filename.ends_with("_SDK.pkg") || filename.contains("_SDK_")
    }

    /// Evaluates a candidate package priority score. Higher score wins.
    /// Prefers newer OS versions (NMOS > LMOS, macOS 16 > 15 > 14 > 10.15) and larger packages.
    pub fn score_candidate_package(url: &str, size: u64) -> u64 {
        let raw_filename = url.rsplit_once('/').map(|(_, f)| f).unwrap_or(url);
        let filename = raw_filename.split('?').next().unwrap_or(raw_filename);

        // Tier 1: Apple train codenames
        // NMOS = "Next/Newer macOS" (modern primary SDK in CLT train)
        // LMOS = "Legacy/Lower macOS" (backwards-compatible secondary SDK)
        // Both NMOS and LMOS take precedence over older standalone numeric packages.
        let base_score: u64 = if filename.contains("NMOS") {
            3_000_000_000
        } else if filename.contains("LMOS") {
            2_000_000_000
        } else {
            Self::extract_numeric_version_score(filename).unwrap_or(500_000_000)
        };

        // Add size as tie-breaker (larger package contains more complete framework stubs)
        base_score + size
    }

    /// Extracts structured major/minor version numbers from Apple CLT package filenames.
    /// Handles:
    /// - CLTools_macOS1015_SDK.pkg -> macOS 10.15 -> 1_015_000_000
    /// - CLTools_macOS140_SDK.pkg  -> macOS 14.0  -> 1_400_000_000
    /// - CLTools_macOS150_SDK.pkg  -> macOS 15.0  -> 1_500_000_000
    /// - CLTools_macOS160_SDK.pkg  -> macOS 16.0  -> 1_600_000_000
    pub fn extract_numeric_version_score(filename: &str) -> Option<u64> {
        let prefix = "CLTools_macOS";
        let rest = filename.strip_prefix(prefix)?;
        let num_str: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        if num_str.is_empty() {
            return None;
        }

        if let Ok(num) = num_str.parse::<u64>() {
            // Distinguish macOS 10.x (e.g. 1015 for Catalina, 1014 for Mojave) from macOS 11+
            if (1000..1100).contains(&num) {
                // 1015 -> 1_015_000_000
                Some(num * 1_000_000)
            } else if (100..1000).contains(&num) {
                // 140 -> 14.0 -> 1_400_000_000, 150 -> 15.0 -> 1_500_000_000, 160 -> 16.0 -> 1_600_000_000
                Some(num * 10_000_000)
            } else if (11..100).contains(&num) {
                // 14 -> 1_400_000_000, 15 -> 1_500_000_000, 16 -> 1_600_000_000
                Some(num * 100_000_000)
            } else {
                Some(num * 1_000_000)
            }
        } else {
            None
        }
    }

    /// Returns a verified whole-file SHA-256 digest when `url` (ignoring any
    /// query parameters) matches a known pinned Apple CDN package.
    pub fn pinned_sha256_for_url(url: &str) -> Option<&'static str> {
        let base_url = url.split('?').next().unwrap_or(url);
        if base_url == VERIFIED_FALLBACK_APPLE_SDK_URL {
            Some(VERIFIED_FALLBACK_APPLE_SDK_SHA256)
        } else {
            None
        }
    }

    /// Resolves the integrity metadata (`digest`, `expected_size`) for a chosen
    /// `sucatalog` package. Intentionally ignores Apple's 40-char `Digest` field
    /// (which does not match whole-file SHA-1 on Apple CDN `.pkg` files) and
    /// applies our pinned SHA-256 whenever the URL matches a verified package.
    pub fn build_resolved_package(url: String, size: Option<u64>) -> ResolvedApplePackage {
        let digest = Self::pinned_sha256_for_url(&url).map(str::to_string);
        ResolvedApplePackage {
            url,
            digest,
            expected_size: size,
        }
    }

    /// Resolves the latest macOS SDK package URL and optional digest from Apple's public catalog.
    /// Exits early upon finding candidates in the latest catalog, sorting deterministically.
    pub fn resolve_clt_sdk_package() -> Result<ResolvedApplePackage> {
        let client = crate::core::services::BuildServices::shared_http_client()?;

        for catalog_url in APPLE_SUCATALOG_URLS {
            let mut candidates: Vec<(u64, String, Option<u64>)> = Vec::new();

            if let Ok(resp) = client
                .get(*catalog_url)
                .timeout(std::time::Duration::from_secs(15))
                .send()
            {
                if resp.status().is_success() {
                    const MAX_SUCATALOG_BYTES: usize = 32 * 1024 * 1024;
                    let mut bytes = Vec::new();
                    if std::io::Read::take(resp, (MAX_SUCATALOG_BYTES + 1) as u64)
                        .read_to_end(&mut bytes)
                        .is_ok()
                        && bytes.len() <= MAX_SUCATALOG_BYTES
                    {
                        if let Ok(catalog) = plist::from_bytes::<SucatalogRoot>(&bytes) {
                            for (_prod_id, prod) in catalog.products {
                                if let Some(packages) = prod.packages {
                                    for pkg in packages {
                                        if Self::is_trusted_apple_cdn_url(&pkg.url)
                                            && Self::is_genuine_sdk_package(&pkg.url, pkg.size)
                                        {
                                            let sz = pkg
                                                .size
                                                .unwrap_or(MINIMUM_MACOS_SDK_PKG_SIZE_BYTES);
                                            let score = Self::score_candidate_package(&pkg.url, sz);
                                            candidates.push((score, pkg.url, pkg.size));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // If this catalog yielded candidates, sort deterministically (score descending, URL ascending)
            if !candidates.is_empty() {
                candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
                if let Some((_, best_url, best_size)) = candidates.into_iter().next() {
                    return Ok(Self::build_resolved_package(best_url, best_size));
                }
            }
        }

        // Return verified official Apple CDN direct package link with pinned SHA-256
        Ok(ResolvedApplePackage {
            url: VERIFIED_FALLBACK_APPLE_SDK_URL.to_string(),
            digest: Some(VERIFIED_FALLBACK_APPLE_SDK_SHA256.to_string()),
            expected_size: Some(58_513_026),
        })
    }
}
