use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

pub const OPC_CONTENT_TYPES_XMLNS: &str =
    "http://schemas.openxmlformats.org/package/2006/content-types";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename = "Types")]
pub struct OpcContentTypesManifest {
    #[serde(rename = "@xmlns")]
    pub xmlns: String,
    #[serde(rename = "Default", default)]
    pub defaults: Vec<DefaultContentType>,
    #[serde(rename = "Override", default)]
    pub overrides: Vec<OverrideContentType>,
}

impl Default for OpcContentTypesManifest {
    fn default() -> Self {
        Self {
            xmlns: OPC_CONTENT_TYPES_XMLNS.to_string(),
            defaults: Vec::new(),
            overrides: Vec::new(),
        }
    }
}

impl OpcContentTypesManifest {
    pub fn to_xml_string(&self) -> anyhow::Result<String> {
        let body = quick_xml::se::to_string(self)?;
        Ok(format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>{body}"))
    }

    pub fn from_xml(xml_bytes: &[u8]) -> anyhow::Result<Self> {
        use anyhow::Context as _;
        let xml_bytes = xml_bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(xml_bytes);
        let xml_str = std::str::from_utf8(xml_bytes)
            .context("MSIX [Content_Types].xml is not valid UTF-8")?;
        quick_xml::de::from_str(xml_str)
            .context("Failed to parse MSIX [Content_Types].xml as OPC ContentTypes manifest")
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DefaultContentType {
    #[serde(rename = "@Extension")]
    pub extension: String,
    #[serde(rename = "@ContentType")]
    pub content_type: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct OverrideContentType {
    #[serde(rename = "@PartName")]
    pub part_name: String,
    #[serde(rename = "@ContentType")]
    pub content_type: String,
}

#[derive(Clone, Debug)]
pub struct OpcContentTypesBuilder {
    extensions: BTreeMap<String, String>,
    overrides: BTreeMap<String, (String, String)>,
}

pub fn guess_opc_content_type(extension: &str) -> &'static str {
    match extension.to_ascii_lowercase().as_str() {
        "xml" => "application/xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "svg" => "image/svg+xml",
        "exe" | "dll" => "application/x-msdownload",
        "json" => "application/json",
        "txt" => "text/plain",
        "html" | "htm" => "text/html",
        "css" => "text/css",
        "js" => "application/javascript",
        "wasm" => "application/wasm",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "otf" => "font/otf",
        "cat" => "application/vnd.ms-pkiseccat",
        "pri" | "bin" | "dat" => "application/octet-stream",
        _ => "application/octet-stream",
    }
}

impl Default for OpcContentTypesBuilder {
    fn default() -> Self {
        let mut builder = Self {
            extensions: BTreeMap::new(),
            overrides: BTreeMap::new(),
        };

        builder.register_extension("xml", "application/xml");
        builder.register_extension("png", "image/png");
        builder.register_extension("pri", "application/octet-stream");
        builder.register_extension("exe", "application/x-msdownload");
        builder.register_extension("dll", "application/x-msdownload");

        builder.register_override("/AppxManifest.xml", "application/vnd.ms-appx.manifest+xml");
        builder.register_override("/AppxBlockMap.xml", "application/vnd.ms-appx.blockmap+xml");
        builder.register_override("/AppxSignature.p7x", "application/vnd.ms-appx.signature");

        builder
    }
}

/// Percent-encodes an OPC `PartName` URI path per ECMA-376 Part 2 §A.3 / RFC 3986.
///
/// Normalizes backslashes to forward slashes, ensures a leading `/`, and percent-encodes
/// any byte outside `/` and RFC 3986 `pchar` (such as spaces, `#`, `%`, `?`, `[`, `]`,
/// and non-ASCII UTF-8 bytes) using uppercase hex escapes.
pub fn encode_opc_part_name(part_name: &str) -> String {
    encode_opc_part_name_inner(part_name, true)
}

fn encode_opc_part_name_inner(part_name: &str, preserve_percent_escapes: bool) -> String {
    let slash_norm = part_name.replace('\\', "/");
    let mut clean = slash_norm.as_str();
    while let Some(rest) = clean.strip_prefix("./") {
        clean = rest;
    }
    let mut out = String::with_capacity(clean.len() + 1);
    if !clean.starts_with('/') {
        out.push('/');
    }
    let bytes = clean.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if preserve_percent_escapes
            && b == b'%'
            && i + 2 < bytes.len()
            && bytes[i + 1].is_ascii_hexdigit()
            && bytes[i + 2].is_ascii_hexdigit()
        {
            out.push('%');
            out.push((bytes[i + 1] as char).to_ascii_uppercase());
            out.push((bytes[i + 2] as char).to_ascii_uppercase());
            i += 3;
            continue;
        }
        let is_unencoded = matches!(
            b,
            b'/' | b'A'..=b'Z'
                | b'a'..=b'z'
                | b'0'..=b'9'
                | b'-'
                | b'.'
                | b'_'
                | b'~'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b':'
                | b'@'
        );
        if is_unencoded {
            out.push(b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut out, "%{b:02X}");
        }
        i += 1;
    }
    out
}

impl OpcContentTypesBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn seed_from_manifest(&mut self, manifest: &OpcContentTypesManifest) {
        for default in &manifest.defaults {
            self.register_extension(&default.extension, &default.content_type);
        }
        for ov in &manifest.overrides {
            self.register_override(&ov.part_name, &ov.content_type);
        }
    }

    pub fn register_extension(&mut self, extension: &str, content_type: &str) {
        let trimmed = extension.trim_start_matches('.');
        if trimmed.is_empty() {
            return;
        }
        self.extensions
            .insert(trimmed.to_lowercase(), content_type.to_string());
    }

    pub fn register_override(&mut self, part_name: &str, content_type: &str) {
        let encoded = encode_opc_part_name(part_name);
        let key = encoded.to_ascii_lowercase();
        self.overrides
            .insert(key, (encoded, content_type.to_string()));
    }

    pub fn register_path(&mut self, path: &Path) {
        let raw_norm = path.to_string_lossy().replace('\\', "/");
        let mut clean = raw_norm.as_str();
        loop {
            if let Some(rest) = clean.strip_prefix("./") {
                clean = rest;
            } else if let Some(rest) = clean.strip_prefix('/') {
                clean = rest;
            } else {
                break;
            }
        }
        if clean.is_empty() {
            return;
        }

        let file_name = clean.rsplit('/').next().unwrap_or(clean);
        let ext = Path::new(file_name)
            .extension()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty());

        if let Some(ext) = ext {
            let ext_lower = ext.to_lowercase();
            self.extensions
                .entry(ext_lower.clone())
                .or_insert_with(|| guess_opc_content_type(&ext_lower).to_string());
        } else {
            let encoded = encode_opc_part_name_inner(clean, false);
            let key = encoded.to_ascii_lowercase();
            self.overrides
                .entry(key)
                .or_insert_with(|| (encoded, "application/octet-stream".to_string()));
        }
    }

    pub fn finish(self) -> OpcContentTypesManifest {
        let defaults = self
            .extensions
            .into_iter()
            .map(|(extension, content_type)| DefaultContentType {
                extension,
                content_type,
            })
            .collect();

        let overrides = self
            .overrides
            .into_values()
            .map(|(part_name, content_type)| OverrideContentType {
                part_name,
                content_type,
            })
            .collect();

        OpcContentTypesManifest {
            xmlns: OPC_CONTENT_TYPES_XMLNS.to_string(),
            defaults,
            overrides,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_guess_opc_content_type_standard_and_case_insensitive() {
        assert_eq!(guess_opc_content_type("xml"), "application/xml");
        assert_eq!(guess_opc_content_type("XML"), "application/xml");
        assert_eq!(guess_opc_content_type("png"), "image/png");
        assert_eq!(guess_opc_content_type("PNG"), "image/png");
        assert_eq!(guess_opc_content_type("jpg"), "image/jpeg");
        assert_eq!(guess_opc_content_type("jpeg"), "image/jpeg");
        assert_eq!(guess_opc_content_type("exe"), "application/x-msdownload");
        assert_eq!(guess_opc_content_type("dll"), "application/x-msdownload");
        assert_eq!(
            guess_opc_content_type("unknown_ext"),
            "application/octet-stream"
        );
    }
}
