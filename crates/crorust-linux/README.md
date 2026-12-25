<div align="center">
  <h1>crorust-linux</h1>
  <p><strong>Pure-Rust Linux AppDir Assembler & SquashFS Type-2 AppImage Packaging Engine</strong></p>
  <p>
    <a href="https://crates.io/crates/crorust-linux"><img src="https://img.shields.io/crates/v/crorust-linux.svg?style=flat-square" alt="crates.io" /></a>
    <a href="https://docs.rs/crorust-linux"><img src="https://docs.rs/crorust-linux/badge.svg" alt="docs.rs" /></a>
    <img src="https://img.shields.io/badge/License-AGPL--3.0--only-blue?style=flat-square" alt="License" />
  </p>
  <p>
    Part of the <a href="https://crorust.com"><strong>CroRust Cross-Platform Build Engine</strong></a>.
  </p>
</div>

---

## Overview

`crorust-linux` packages Linux ELF binaries, desktop metadata, and icons into portable **Type-2 AppImages** and **AppDirs** **directly in pure Rust**, with no requirement for system `mksquashfs`, Docker, or `linuxdeploy`.

It utilizes `backhand` for cross-platform SquashFS compression, enabling developers on Windows, macOS, and Linux to build bit-for-bit identical AppImage distribution binaries.

```mermaid
flowchart LR
    subgraph Inputs["Binary & Desktop Assets"]
        ELF["Linux ELF Executable"]
        Desktop[".desktop Entry File"]
        Icon["PNG Application Icon"]
    end

    subgraph Assembly["AppDir Construction"]
        AppDir["AppDir Layout Generator"]
        AppRun["AppRun Launch Script"]
        ELF & Desktop & Icon --> AppDir
        AppRun --> AppDir
    end

    subgraph Bundler["Pure-Rust SquashFS Bundler"]
        Backhand["backhand SquashFS (Gzip)"]
        Stub["Type-2 ELF Runtime Stub"]
        AppDir --> Backhand
        Stub & Backhand --> AppImage["Standalone .AppImage"]
    end
```

---

## Core Features

- **Multi-Host Linux Packaging**: Build functional Linux AppImages on Windows or macOS workstations without running Linux virtual machines.
- **Pure-Rust SquashFS Generation**: Powered by `backhand >= 0.25`, abstracting Unix and Windows filesystem semantics cleanly.
- **No Native Link Conflicts**: Uses pure-Rust Gzip compression (`zlib-rs`) across both `pure-rust` (`backhand`) and `system` (`mksquashfs -comp gzip`) backends, matching the FUSE-free runtime stub for fast ~40–70 ms cold-start extraction and preventing `liblzma-sys` symbol collisions.
- **Hardened FUSE-Free Type-2 Runtime Stub**: Embeds `crorust-runtime-stub` (static-PIE musl ELF64) that extracts the Gzip SquashFS payload directly in user space without `libfuse.so.2`, enforcing `0o0777` permission masking and symlink-vs-directory containment defense.
- **16 KiB ELF OpenPGP v4 Signing**: Signs AppImages directly into the 16 KiB `.sha256_sig` and `.sig_key` ELF sections using spec-compliant RFC 4880 OpenPGP v4 detached packets over the 64-byte lowercase ASCII hex SHA-256 digest, verifiable by `verify_appimage_signature` and upstream `gpg`/`validate`.
- **System Toolchain Acceleration**: Seamlessly accelerates Gzip SquashFS creation via multi-core system `mksquashfs -comp gzip` when available, while retaining 100% pure-Rust fallback in air-gapped environments.

---

## Quickstart

Add `crorust-linux` to your `Cargo.toml`:

```toml
[dependencies]
crorust-linux = "0.0.4"
```

### Programmatic AppImage Creation Example

```rust,no_run
use crorust_linux::{
    assemble_linux_package, AppImageOptions, LinuxPackageSpec, SquashfsBackend,
    SquashfsCompression,
};
use std::path::Path;

fn create_appimage() -> anyhow::Result<()> {
    let spec = LinuxPackageSpec {
        application_name: "myapp",
        target_arch: "x86_64",
        binary_path: Path::new("target/x86_64-unknown-linux-gnu/release/myapp"),
        icon_path: Some(Path::new("assets/icon.png")),
        shared_libraries: &[],
        desktop_file_content: None,
        output_path: Path::new("target/dist/MyApp-x86_64.AppImage"),
        options: Some(AppImageOptions {
            backend: SquashfsBackend::PureRust,
            compression: SquashfsCompression::Gzip,
            ..Default::default()
        }),
        signing_identity: None,
    };

    let descriptor = assemble_linux_package(&spec)?;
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
- [**API Documentation on docs.rs**](https://docs.rs/crorust-linux)
- [**CroRust GitHub Repository**](https://github.com/adi1ahmad/crorust)

---

## License

Licensed under the [GNU Affero General Public License v3.0 (AGPL-3.0-only)](https://github.com/adi1ahmad/crorust/blob/main/LICENSE).
