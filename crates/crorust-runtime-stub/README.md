<div align="center">
  <h1>crorust-runtime-stub</h1>
  <p><strong>Clean-Room Pure-Rust AppImage Type-2 ELF Runtime Launcher Stub</strong></p>
  <p>
    Part of the <a href="https://crorust.com"><strong>CroRust Cross-Platform Build Engine</strong></a>.
  </p>
</div>

---

## Overview

`crorust-runtime-stub` is an in-tree clean-room implementation of the AppImage Type-2 runtime launcher executable. It is prepended directly to SquashFS payloads by `crorust-linux` to form standalone executable AppImages.

Upon execution, the FUSE-free user-space stub parses its own ELF64 section headers to locate the embedded Gzip SquashFS superblock, extracts the application payload into a temporary directory (enforcing `0o0777` permission masking and symlink-vs-directory containment defense), sets up environment variables (`APPDIR`, `APPIMAGE`, `ARGV0`, `OWD`), and executes `AppRun`. It also supports `--appimage-version`, `--appimage-offset`, `--appimage-extract`, `--appimage-extract-and-run`, and `--appimage-signature` inspection over the embedded 16 KiB `.sha256_sig` / `.sig_key` ELF sections.

---

## Architectural Documentation

For full cross-compilation guides, sysroot management, and multi-platform orchestration:
- [**CroRust Official Website**](https://crorust.com)
- [**CroRust GitHub Repository**](https://github.com/adi1ahmad/crorust)

---

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option.

Unlike the core `crorust` CLI and packaging crates (`AGPL-3.0-only`), this crate is permissively licensed so Linux `.AppImage` binaries produced by `crorust` can be distributed under any license without copyleft obligations from the embedded runtime stub.
