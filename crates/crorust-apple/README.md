<div align="center">
  <h1>crorust-apple</h1>
  <p><strong>Clean-Room Pure-Rust macOS & iOS App Bundle Assembler, Mach-O Codesigner, HFSX UDIF DMG & CloudKit Stapling Engine</strong></p>
  <p>
    <a href="https://crates.io/crates/crorust-apple"><img src="https://img.shields.io/crates/v/crorust-apple.svg?style=flat-square" alt="crates.io" /></a>
    <a href="https://docs.rs/crorust-apple"><img src="https://docs.rs/crorust-apple/badge.svg" alt="docs.rs" /></a>
    <img src="https://img.shields.io/badge/License-AGPL--3.0--only-blue?style=flat-square" alt="License" />
  </p>
  <p>
    Part of the <a href="https://crorust.com"><strong>CroRust Cross-Platform Build Engine</strong></a>.
  </p>
</div>

---

## Overview

`crorust-apple` packages Mach-O binaries into production-ready macOS application bundles (`.app`), signed Apple Disk Images (`.dmg`), and iOS Application Packages (`.ipa`) **directly from Linux, Windows, or macOS**.

It bypasses Xcode GUI wrappers, `codesign`, `security`, and `hdiutil`/`create-dmg` with a 100% network-free, clean-room pure-Rust engine (network Notary v2, S3 SigV4, and TSA transport live in `crates/crorust`).

```mermaid
flowchart LR
    subgraph Assembly["Bundle Assembly"]
        MachO["Mach-O Thin / Universal Binary"] --> Director["AppBundleDirector"]
        PNG["PNG Application Icon"] --> ICNS["ICNS Converter"]
        Plist["Info.plist Serializer"] --> Director
        ICNS --> Director
    end

    subgraph Signing["Clean-Room Codesigning"]
        Director --> CodeSign["CS_SuperBlob Engine (v0x20500/v0x20400)"]
        Cert["Developer ID / Apple Dist Cert"] --> CodeSign
    end

    subgraph Artifacts["Distribution & Stapling"]
        CodeSign --> DMG["Streaming HFSX UDIF .dmg + koly Signer"]
        CodeSign --> IPA["Signed .ipa Container"]
        DMG --> Staple["Offline CloudKit Ticket Stapler (0x00010002)"]
    end
```

---

## Core Features

- **Multi-Host Apple Packaging**: Assemble and sign macOS and iOS applications on Linux and Windows workstations without requiring a macOS machine.
- **Clean-Room Mach-O Binary Signing**: Builds `CS_SuperBlob` (`v0x20500` with hardened runtime + entitlement-derived `execSegFlags`, `v0x20400`, `v0x20600`-compatible parser), XML (`0xfade7171`) and DER (`0xfade7172`) entitlements, and canonical DER RFC 5652 CMS envelopes via `crorust_common::crypto::cms`.
- **Pure-Rust ICNS Conversion**: Encodes PNG bitmaps into native Apple Icon Image format (`.icns`) across all required retina and standard resolutions.
- **Streaming Read-Only HFSX + UDIF `.dmg` Builder & Signer**: Generates temp-file-backed HFSX (`'HX'`, `kHFSBinaryCompare`) + GPT + UDZO `blkx` disk images with native POSIX permissions/symlinks and exact `koly` trailer signing (`v0x20200`/`v0x20300`, `pageSize = 0`, slot `-6`).
- **Offline CloudKit Ticket Stapling**: Staples notarization tickets (`CSSLOT_TICKETSLOT = 0x00010002`) onto both `.app` bundles and `.dmg` images without network dependencies inside `crorust-apple`.

---

## Quickstart

Add `crorust-apple` to your `Cargo.toml`:

```toml
[dependencies]
crorust-apple = "0.0.3"
```

### Programmatic App Bundle Creation Example

```rust,no_run
use crorust_apple::{assemble_darwin_package, DarwinPackageSpec, DarwinPropertyList};
use std::path::Path;

fn create_macos_app() -> anyhow::Result<()> {
    let metadata =
        DarwinPropertyList::new_macos_app("com.example.myapp", "MyApp", "myapp", "1.0.0");

    let spec = DarwinPackageSpec {
        bundle_name: "MyApp",
        executable_binary: Path::new("target/x86_64-apple-darwin/release/myapp"),
        metadata,
        icon_path: Some(Path::new("assets/icon.png")),
        frameworks: &[],
        provisioning_profile: None,
        output_dir: Path::new("target/dist"),
        signing_identity: None,
    };

    let descriptor = assemble_darwin_package(&spec)?;
    println!("Wrote {}", descriptor.path.display());
    Ok(())
}
```

---

## Architectural Documentation

For full cross-compilation guides, sysroot management, and multi-platform orchestration:
- [**CroRust Official Website**](https://crorust.com)
- [**API Documentation on docs.rs**](https://docs.rs/crorust-apple)
- [**CroRust GitHub Repository**](https://github.com/adi1ahmad/crorust)

---

## License

Licensed under the [GNU Affero General Public License v3.0 (AGPL-3.0-only)](https://github.com/adi1ahmad/crorust/blob/main/LICENSE).
