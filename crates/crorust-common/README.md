<div align="center">
  <h1>crorust-common</h1>
  <p><strong>Core Zero-Copy Packaging, Aligned ZIP Streaming & Cryptographic Primitives</strong></p>
  <p>
    <a href="https://crates.io/crates/crorust-common"><img src="https://img.shields.io/crates/v/crorust-common.svg?style=flat-square" alt="crates.io" /></a>
    <a href="https://docs.rs/crorust-common"><img src="https://docs.rs/crorust-common/badge.svg" alt="docs.rs" /></a>
    <img src="https://img.shields.io/badge/License-AGPL--3.0--only-blue?style=flat-square" alt="License" />
  </p>
  <p>
    Part of the <a href="https://crorust.com"><strong>CroRust Cross-Platform Build Engine</strong></a>.
  </p>
</div>

---

## Overview

`crorust-common` provides shared cryptographic, archive streaming, and image processing primitives used across all platform packaging engines in CroRust.

It focuses on **zero-copy memory mapping performance**, **fixed-memory streaming verification**, and **cross-platform host portability** across Linux, macOS, and Windows.

```mermaid
flowchart TD
    subgraph Primitives["Core Shared Utilities"]
        Zip["Boundary Aligned ZIP<br/><i>4KB / 16KB mmap Alignment</i>"]
        Hash["Streaming Hasher<br/><i>128 KiB Bounded Memory SHA-256</i>"]
        Image["Parallel Raster Resizer<br/><i>OnceLock + Rayon Multi-Threading</i>"]
        Proc["Cross-Platform Process<br/><i>Direct .bat/.cmd Dispatch (CVE-2024-24576 Safe)</i>"]
        Crypto["Cryptographic Suite<br/><i>IdentityKeypair, Canonical DER CMS, TSA, CSR, ES256</i>"]
    end

    subgraph Consumers["Downstream CroRust Packagers"]
        Android["crorust-android (16KB Align & APK Sig v2/v3/v3.1)"]
        Windows["crorust-windows (64KB Block Map, PRI & RFC 3161)"]
        Apple["crorust-apple (ICNS Scaling, CMS Codesign & HFSX DMG)"]
        Linux["crorust-linux (AppDir Asset Extraction & OpenPGP v4)"]
    end

    Zip --> Android & Windows
    Hash --> Android & Windows & Linux
    Image --> Android & Apple & Windows
    Proc --> Android & Windows & Linux
    Crypto --> Android & Apple & Windows & Linux
```

---

## Core Features

- **Boundary Aligned ZIP Streams**: Writes ZIP entries with guaranteed physical byte alignment (e.g. 4096 or 16384 bytes), enabling Android zygote and Windows app runtime zero-copy memory mapping (`mmap`).
- **Bounded-Memory Streaming Hasher**: Calculates SHA-256 digests in 128 KiB NVMe cluster-aligned chunks, keeping peak RAM consumption strictly below 128 KiB even when processing multi-gigabyte distribution packages.
- **Thread-Safe Raster Resizer**: High-throughput bitmap scaling powered by Rayon and `std::sync::OnceLock<DynamicImage>`, avoiding image re-decoding across batch icon generation.
- **Cross-Platform Process Dispatch**: Resolves Windows batch scripts (`.bat` / `.cmd`) and executes via direct `Command::new`, preserving Rust std's CVE-2024-24576 argument escaping.
- **Unified Pure-Rust Cryptography (`crypto`)**: Multi-algorithm RSA and ECDSA (P-256/P-384 with SEC1 PEM auto-wrapping) `IdentityKeypair`, canonical RFC 5652 & PKCS#7 v1.5 DER `SET OF`-sorted `cms` engine, BER `.mobileprovision` payload decoder, RFC 3161 TSA client/encoder, X.509/PKCS#10 CSR + RSA-2048 keygen, and ES256/HMAC-SHA256 primitives.
- **Zip Slip Defense**: Archive extraction routines enforcing strict canonical path containment and safe symlink resolution.

---

## Quickstart

Add `crorust-common` to your `Cargo.toml`:

```toml
[dependencies]
crorust-common = "0.0.4"
```

### Streaming Checksum Example

```rust,no_run
use crorust_common::hash_file_streaming;
use std::path::Path;

fn verify_package() -> anyhow::Result<()> {
    let (digest, bytes_hashed) = hash_file_streaming(Path::new("target/app.apk"))?;
    println!("SHA-256 Digest: {digest} ({bytes_hashed} bytes)");
    Ok(())
}
```

---

## Architectural Documentation

For full cross-compilation guides, sysroot management, and multi-platform orchestration:
- [**CroRust Official Website**](https://crorust.com)
- [**API Documentation on docs.rs**](https://docs.rs/crorust-common)
- [**CroRust GitHub Repository**](https://github.com/adi1ahmad/crorust)

---

## License

Licensed under the [GNU Affero General Public License v3.0 (AGPL-3.0-only)](https://github.com/adi1ahmad/crorust/blob/main/LICENSE).
