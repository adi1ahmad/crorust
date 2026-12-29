# crorust-path-policy

Dependency-free path containment, normalization, and archive entry sanitization policy for [CroRust](https://crorust.com).

## Purpose

`crorust-path-policy` has zero external dependencies so it can be shared identically by:
- `crorust-common` (ZIP/TAR archive extraction and type-safe build-time path containment via `ContainedRoot`)
- `crorust-linux` (AppImage ELF64 & SquashFS v4 superblock inspection via `elf_squashfs`)
- `crorust-runtime-stub` (AppImage Type 2 SquashFS launcher)

This guarantees identical Zip Slip, traversal, symlink-chain, and ELF64/SquashFS layout defenses across host tooling and minimal static runtime stubs.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option.

Unlike the core `crorust` CLI and packaging crates (`AGPL-3.0-only`), this crate is permissively licensed so Linux `.AppImage` binaries produced by `crorust` can be distributed under any license without copyleft obligations from the embedded runtime stub.
