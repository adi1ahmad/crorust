<div align="center">
  <h1>crorust-android</h1>
  <p><strong>Pure-Rust Android Binary Packaging, Resource Compilation & APK Signature Scheme v2/v3/v3.1 Engine</strong></p>
  <p>
    <a href="https://crates.io/crates/crorust-android"><img src="https://img.shields.io/crates/v/crorust-android.svg?style=flat-square" alt="crates.io" /></a>
    <a href="https://docs.rs/crorust-android"><img src="https://docs.rs/crorust-android/badge.svg" alt="docs.rs" /></a>
    <img src="https://img.shields.io/badge/License-AGPL--3.0--only-blue?style=flat-square" alt="License" />
  </p>
  <p>
    Part of the <a href="https://crorust.com"><strong>CroRust Cross-Platform Build Engine</strong></a>.
  </p>
</div>

---

## Overview

`crorust-android` compiles raw ELF shared libraries (`.so`), Dalvik bytecode (`classes.dex`), and plaintext resources into production-ready Android Application Packages (`.apk`) and Android App Bundles (`.aab`) **completely in pure Rust**.

It eliminates external dependencies on Android Studio, the Android SDK build-tools, Gradle daemons, `aapt2`, `zipalign`, and `apksigner`.

```mermaid
flowchart LR
    subgraph Inputs["Compilation Inputs"]
        XML["AndroidManifest.xml"]
        SO["Native .so Libraries"]
        DEX["classes.dex Bytecode"]
        Res["Icons & Assets"]
    end

    subgraph Core["Pure-Rust Protocol Encoders"]
        AXML["AXML Encoder<br/><i>ResXMLTree Chunk Stream</i>"]
        ARSC["ARSC Compiler<br/><i>ResTable & TypeSpec</i>"]
        Align["Boundary Aligner<br/><i>16KB / 4KB Page mmap</i>"]
    end

    subgraph Cryptography["APK Signature Scheme v2 / v3 / v3.1"]
        Merkle["Rayon Parallel Merkle Tree<br/><i>1MB Chunk Hash Tree</i>"]
        SigBlock["APK Sig Block 42<br/><i>v2/v3/v3.1, Rotation, RSA/ECDSA</i>"]
    end

    Inputs --> Core --> Cryptography --> APK["Production .apk"]
```

---

## Core Features

- **Binary XML (AXML & ProtoXML) Serialization**: Directly encodes manifests and `res/*.xml` into Android `ResXMLTree` and ProtoXML streams using a two-namespace `StringPoolBuilder`, supporting `<aapt:attr>` inline resources and AOSP attribute resource ID mappings.
- **Resource Table (`resources.arsc`) Synthesis**: Compiles full AAR `values.xml` (including XLIFF, `<macro>`, resource qualifiers, and per-library sorted `<declare-styleable>` / `R$styleable` remapping), pure-Rust `.9.png` nine-patch `npTc`/`npLb` crunching, and dense/sparse type entries (`FLAG_SPARSE`, `FLAG_OFFSET16`).
- **16KB-Page Alignment**: Fully compliant with Android 15's mandatory 16KB-page boundary alignment for uncompressed shared libraries, enabling direct zero-copy memory mapping (`mmap`).
- **Dalvik 4-Byte Alignment**: Strictly aligns Dalvik executable files (`classes.dex`) to 4-byte boundaries per Dalvik runtime requirements.
- **APK Signature Scheme v2, v3 & v3.1 (APK Sig Block 42)**: Pure-Rust cryptographic signing with ZIP64 EOCD guard, Rayon-accelerated parallel Merkle tree hashing, multi-signer key rotation (`lineage_path`, `legacy_v2_key_path`, `rotation_min_sdk`), and RSA-PKCS#1 v1.5, RSA-PSS, and ECDSA (P-256/P-384, including SEC1 PEM auto-wrapping).
- **Built-in Zero-Config Debug Identity**: Bundles an embedded RSA2048 debug identity for instantaneous development builds without generating keystores.

---

## Quickstart

Add `crorust-android` to your `Cargo.toml`:

```toml
[dependencies]
crorust-android = "0.0.3"
```

### Programmatic APK Assembly Example

```rust,no_run
use crorust_android::{
    assemble_android_package, AndroidApplicationDescriptor, AndroidPackageSpec,
    AndroidXmlManifestDescriptor, IdentityKeypair, NativeLibraryArtifact,
};
use std::path::Path;

fn create_apk() -> anyhow::Result<()> {
    let manifest = AndroidXmlManifestDescriptor {
        package: Some("com.example.myapp".to_string()),
        version_code: Some(1),
        version_name: Some("1.0.0".to_string()),
        application: AndroidApplicationDescriptor {
            label: Some("My App".to_string()),
            ..Default::default()
        },
        ..Default::default()
    };

    let native_libraries = vec![NativeLibraryArtifact {
        abi: "arm64-v8a".to_string(),
        filename: "libapp.so".to_string(),
        data: Vec::new(), // Load the real ELF bytes in your build pipeline.
    }];

    let spec = AndroidPackageSpec {
        manifest: &manifest,
        bytecode_dex: &[],
        native_libraries: &native_libraries,
        assets_directory: None,
        resource_catalog: None,
        signing_identity: IdentityKeypair::debug_identity(),
        output_path: Path::new("target/app.apk"),
    };

    let descriptor = assemble_android_package(&spec)?;
    println!(
        "Wrote {} ({} bytes)",
        descriptor.sha256, descriptor.file_size_bytes
    );
    Ok(())
}
```

---

## Architectural Documentation

For full cross-compilation guides, sysroot management, and multi-platform orchestration:
- [**CroRust Official Website**](https://crorust.com)
- [**API Documentation on docs.rs**](https://docs.rs/crorust-android)
- [**CroRust GitHub Repository**](https://github.com/adi1ahmad/crorust)

---

## License

Licensed under the [GNU Affero General Public License v3.0 (AGPL-3.0-only)](https://github.com/adi1ahmad/crorust/blob/main/LICENSE).
