# crorust-path-policy

Dependency-free path containment, normalization, and archive entry sanitization policy for [CroRust](https://crorust.com).

## Purpose

`crorust-path-policy` has zero external dependencies so it can be shared identically by:
- `crorust-common` (ZIP/TAR archive extraction and build-time path containment)
- `crorust-runtime-stub` (AppImage Type 2 SquashFS launcher)

This guarantees identical Zip Slip, traversal, and symlink-chain defenses across host tooling and minimal static runtime stubs.

## License

Licensed under `AGPL-3.0-only`.
