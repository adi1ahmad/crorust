# ADR-0005: Consolidated Shared Security & Format Primitives

- **Status:** Implemented (Phase 2 Stage E; hardened & amended in v0.0.4)
- **Date:** 2026-12-24 (amended 2026-12-26)

## Context

Across the workspace, multiple crates perform security-sensitive parsing, archive extraction, cryptographic encoding, compression, and XML/manifest manipulation. Historically, re-implementing path containment, bounded extraction, ASN.1/CMS encoding, or manifest traversal per crate risks subtle security regressions (Zip Slip, decompression bombs, non-canonical DER, divergent XML/ProtoXML output).

## Decision

Consolidate critical security and format primitives into single canonical implementations shared across the workspace:

1. **Path Policy & Contained Tree Walking (`crorust-path-policy`, `crorust-common`):** All archive entry normalization, type-safe root containment (`ContainedRoot`), symlink hop containment (`resolve_contained_path`), and relative path sanitization (`sanitize_relative_path`, `validate_safe_relative_tar_path`) route through `crates/crorust-path-policy`, shared by `crorust-common` and `crorust-runtime-stub`. Directory packaging walks route through `walk_contained_files` in `crorust-common` (see `ADR-0009`).
2. **Bounded Archive Extraction & Parse Budgets (`ExtractionLimitTracker`, `ParseBudget`, `decode_image_bounded`):** Defined in `crates/crorust-common` and enforced across ZIP (`boundary_archive.rs`), TAR (`tar_archive.rs`), CPIO (`apple_pkg/cpio.rs`), and YAA (`apple_pkg/yaa.rs`) to bound entry counts, individual file sizes, and total extracted bytes. `ParseBudget` tracks cumulative decoded bytes (including per-item struct overhead) and recursion depth across binary and XML parsers (ARSC/AXML, MRM PRI, POM interpolation), while `decode_image_bounded` verifies image header dimensions before allocating RGBA pixel buffers.
3. **Strict CMS / DER Encoding & Verification (`crorust_common::crypto::cms`):** `CmsSignedDataBuilder`, `verify_cms_signed_data`, and strict DER TLV helpers serve as the single CMS/PKCS#7 implementation for Android JAR/AAB signing (`jar_sign.rs`), Apple CodeDirectory/DMG signing (`codesign/cms.rs`, `dmg/sign.rs`), CloudKit ticket validation (`codesign/staple.rs`), and Windows Authenticode (`security/authenticode.rs`).
4. **MSIX Full-Flush Deflate Engine (`crorust-windows`):** `stream_deflate_blocks_full_flush` and `deflate_blocks_full_flush_with_algorithm` in `crates/crorust-windows/src/package/block_map.rs` are shared by both `msix_zip.rs` and `msix_container.rs` so 64 KiB `Z_FULL_FLUSH` (`FlushCompress::Full`) block streams and `AppxBlockMap.xml` hashes never diverge.
5. **Android Manifest DOM Visitor (`ManifestDomVisitor`):** `AndroidXmlManifestDescriptor::visit_dom` in `crates/crorust-android/src/manifest/manifest_dom.rs` is the single canonical traversal feeding both `XmlWriterVisitor` (text/AXML) and `ProtoManifestVisitor` (AAB `aab/proto/`), guaranteeing APK/AAB manifest parity.

## Consequences

- **Positive:** Security fixes (path traversal, decompression limits, DER validation) apply uniformly across every format and downloader.
- **Positive:** Guarantees structural parity between APK and AAB manifests and between MSIX ZIP streams and block maps.
- **Negative:** Changes to shared primitives require cross-crate verification across all downstream consumers.
