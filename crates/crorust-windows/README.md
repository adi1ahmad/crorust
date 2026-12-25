<div align="center">
  <h1>crorust-windows</h1>
  <p><strong>Pure-Rust Windows MSIX Packaging, Open Packaging Conventions & Authenticode Signing Engine</strong></p>
  <p>
    <a href="https://crates.io/crates/crorust-windows"><img src="https://img.shields.io/crates/v/crorust-windows.svg?style=flat-square" alt="crates.io" /></a>
    <a href="https://docs.rs/crorust-windows"><img src="https://docs.rs/crorust-windows/badge.svg" alt="docs.rs" /></a>
    <img src="https://img.shields.io/badge/License-AGPL--3.0--only-blue?style=flat-square" alt="License" />
  </p>
  <p>
    Part of the <a href="https://crorust.com"><strong>CroRust Cross-Platform Build Engine</strong></a>.
  </p>
</div>

---

## Overview

`crorust-windows` packages Windows PE binaries (`.exe`), assets, and manifests into production-ready Microsoft Store and enterprise Windows Application Packages (`.msix`) **directly from Linux, macOS, or Windows**.

It replaces proprietary Windows SDK utilities (`MakeAppx.exe`, `MakePri.exe`, `signtool.exe`) with pure-Rust binary format encoders and cryptographic signers.

```mermaid
flowchart LR
    subgraph Inputs["Package Inputs"]
        EXE["Windows PE .exe"]
        XML["AppxManifest.xml"]
        PNG["Visual Assets (Logos & Tiles)"]
    end

    subgraph Assembly["OPC & Resource Compiler"]
        OPC["Open Packaging Conventions<br/><i>[Content_Types].xml & Parts</i>"]
        PRI["Optional MRM PRI Table Compiler<br/><i>experimental-mrm feature</i>"]
        BlockMap["64KB Block Map<br/><i>AppxBlockMap.xml SHA-256</i>"]
    end

    subgraph Signing["Authenticode Signing"]
        PKCS7["PKCS#7 / RSA Signature<br/><i>AppxSignature.p7x</i>"]
        Cert["Code Signing Certificate<br/><i>or Built-in Debug Identity</i>"]
    end

    Inputs --> Assembly --> Signing --> MSIX["Production .msix Package"]
    Cert --> Signing
```

---

## Core Features

- **Multi-Host Windows Packaging**: Build signed MSIX packages on Linux CI runners or macOS workstations without Windows virtual machines or Wine.
- **Open Packaging Conventions (OPC)**: Conforms to ECMA-376 / ISO-29500 container standards with valid package relationships and content type mappings.
- **64KB Block Map Calculation**: Computes byte-exact 64KB block digests for `AppxBlockMap.xml`, enabling zero-reallocation differential updates by the Windows OS installer.
- **Opt-In Experimental MRM PRI Builder**: Compiles binary Package Resource Index files (`resources.pri`) behind the `experimental-mrm` feature. Default MSIX assemblies omit `resources.pri`; callers can pass an index explicitly through `WindowsPackageSpec::resource_index` or `WindowsPackageContainer::add_pri`.
- **Authenticode Digital Signing & RFC 3161 Timestamping**: Signs MSIX packages using canonical DER PKCS#7 v1.5 / CMS (`AppxSignature.p7x`) with multi-algorithm RSA/ECDSA keys, full intermediate CA chain embedding, and optional RFC 3161 counter-signature timestamping (`szOID_RFC3161_counterSign` `1.3.6.1.4.1.311.3.3.1` via `windows.timestamp_url`).
- **Zero-Config Built-in Debug Identity**: Bundles an embedded RSA2048 debug identity for immediate local installation on Windows developer machines without generating certificates.

---

## Quickstart

Add `crorust-windows` to your `Cargo.toml`:

```toml
[dependencies]
crorust-windows = "0.0.4"
crorust-common = "0.0.4"
```

### Programmatic MSIX Creation Example

```rust,no_run
use crorust_common::IdentityKeypair;
use crorust_windows::{
    assemble_windows_package, PackageIdentityDescriptor, WindowsPackageManifestDocument,
    WindowsPackageSpec, WindowsPayloadEntry,
};
use std::path::Path;

fn create_msix() -> anyhow::Result<()> {
    let manifest = WindowsPackageManifestDocument {
        identity: PackageIdentityDescriptor {
            name: Some("MyCompany.MyApp".to_string()),
            version: Some("1.0.0.0".to_string()),
            publisher: Some("CN=MyCompany".to_string()),
            processor_architecture: Some("x64".to_string()),
        },
        ..Default::default()
    };

    let payload_files = vec![WindowsPayloadEntry {
        relative_path: "myapp.exe".to_string(),
        data: std::fs::read("target/x86_64-pc-windows-msvc/release/myapp.exe")?,
    }];

    let spec = WindowsPackageSpec {
        manifest: &manifest,
        payload_files: &payload_files,
        // Optional, opt-in experimental MRM PRI bytes (`experimental-mrm` feature).
        resource_index: None,
        signing_identity: IdentityKeypair::debug_identity(),
        output_path: Path::new("target/dist/myapp.msix"),
    };

    let descriptor = assemble_windows_package(&spec)?;
    println!(
        "Wrote {} ({} bytes)",
        descriptor.sha256, descriptor.file_size_bytes
    );

    // For large assets, pass `WindowsPackageOptions::streaming_files` to stream directly
    // from disk in 64 KiB chunks without loading payloads into memory:
    let _opts = crorust_windows::WindowsPackageOptions {
        streaming_files: &[(
            Path::new("assets/large.pak"),
            "assets/large.pak".to_string(),
        )],
        ..Default::default()
    };
    Ok(())
}
```

---

## Architectural Documentation

For full cross-compilation guides, sysroot management, and multi-platform orchestration:
- [**CroRust Official Website**](https://crorust.com)
- [**API Documentation on docs.rs**](https://docs.rs/crorust-windows)
- [**CroRust GitHub Repository**](https://github.com/adi1ahmad/crorust)

---

## License

Licensed under the [GNU Affero General Public License v3.0 (AGPL-3.0-only)](https://github.com/adi1ahmad/crorust/blob/main/LICENSE).
