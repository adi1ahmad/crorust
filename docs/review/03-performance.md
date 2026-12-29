# 03 — Performance, Streaming & Binary Wire-Format Hazards

This report separates **structural bottlenecks and wire-format hazards** (`PERF-01`–`PERF-09`) from **lower-priority / theoretical overhead** (`PERF-10`). Note that the two critical pre-trust OOM/smuggling vulnerabilities are detailed in [`07-security.md`](./07-security.md) (`SEC-01`, `SEC-02`) and cross-referenced here rather than duplicated.

---

## Structural Bottlenecks & Wire-Format Hazards

### [PERF-01] DMG verifier allows `page_size_shift` `1..=9` + allocates 128 KiB stack buffer per page
- **Severity / Status**: `high` · `confirmed`
- **Location**: [`dmg/mod.rs`](../../crates/crorust-apple/src/dmg/mod.rs#L360-L364), [`dmg/mod.rs`](../../crates/crorust-apple/src/dmg/mod.rs#L389-L407), [`dmg/mod.rs`](../../crates/crorust-apple/src/dmg/mod.rs#L489-L497) (`AGENTS.md` Invariants 21, 38)
- **The Problem**: Unlike `macho.rs` and `blobs.rs` (which restrict `page_size_shift` to `0` or `10..=24`), `dmg/mod.rs` accepts `1..=9` (down to 2-byte pages!). Every page iteration calls `stream_hash_into`, which zeroes a fresh `[0u8; 128 * 1024]` array on the stack and calls unbuffered `read_exact` directly on `std::fs::File`.
- **Why It Matters**: A crafted DMG with `page_size_shift = 1` over a 64 MiB prefix triggers ~2,000,000 2-byte `read(2)` syscalls and ~256 GiB of stack zeroing. Even a valid 4 KiB-paged 100 MiB DMG zeroes 3.2 GiB of stack memory and issues 25,600 unbuffered reads.
- **Suggested Fix**: Enforce `cd.page_size_shift == 0 || (10..=24).contains(&cd.page_size_shift)`, wrap the reader in a buffered reader, lift a reusable heap `Vec<u8>` scratch buffer outside the loop, and consider Rayon-batching paged DMGs like `macho.rs`.
- **Effort & Risk**: `S` · regression risk `low`

### [PERF-02] `BufWriter::stream_position()` called twice per chunk on spilled MSIX entries (>4 MiB)
- **Severity / Status**: `high` · `confirmed`
- **Location**: [`msix_zip.rs`](../../crates/crorust-windows/src/package/msix_zip.rs#L325-L339) (`AGENTS.md` Invariant 21)
- **The Problem**: On entries larger than `SMALL_STREAMED_ENTRY_THRESHOLD` (4 MiB), `emit_chunk` calls `self.file.stream_position()?` before and after `self.file.write_all(slice)?` on every 64 KiB block. In Rust's `std::io::BufWriter`, `stream_position()` calls `seek(SeekFrom::Current(0))`, which **flushes the entire internal buffer on every call**.
- **Why It Matters**: Every compressed chunk triggers two buffer flushes and two `lseek` syscalls, completely defeating the 64 KiB `BufWriter` on large game/desktop MSIX payloads.
- **Suggested Fix**: Maintain a local `current_pos: u64` counter initialized from `local_header_offset_u64 + lfh_total_len + flushed_len` and advance it by `slice.len() as u64` after each write.
- **Effort & Risk**: `S` · regression risk `low`

### [PERF-03] `ParseBudget` gaps in `AndroidChunk` and missing budget/pre-EOF allocation caps in APK Sig Block parsers
- **Severity / Status**: `high` · `confirmed`
- **Location**: [`chunks.rs`](../../crates/crorust-android/src/protocol/chunks.rs#L698-L731), [`chunks.rs`](../../crates/crorust-android/src/protocol/chunks.rs#L817-L888), [`chunks.rs`](../../crates/crorust-android/src/protocol/chunks.rs#L916-L921), [`chunks.rs`](../../crates/crorust-android/src/protocol/chunks.rs#L1005-L1100), [`v2_v3_codec.rs`](../../crates/crorust-android/src/package/authenticity/v2_v3_codec.rs#L472-L559), [`v2_v3_codec.rs`](../../crates/crorust-android/src/package/authenticity/v2_v3_codec.rs#L589-L900) (`AGENTS.md` Invariant 38)
- **The Problem**:
  - In `chunks.rs`, `FLAG_OFFSET16` (`0xffff`) and dense 32-bit `TableType` (`0xffff_ffff`) push `None` slots (~48+ bytes each) without charging `ParseBudget`, allowing ~28× memory amplification. `TableTypeSpec`, `XmlResourceMap`, `XmlStartElement` attributes, and container nodes (`Table`, `TablePackage`, `Xml`) also bypass `budget.charge(...)`.
  - In `v2_v3_codec.rs`, `read_bounded_bytes` eagerly allocates `vec![0u8; n]` (up to 16 MiB) before reading, so a 20-byte malformed APK triggers a 16 MiB allocation before hitting EOF. Signer/certificate/digest/attribute loops lack cumulative `ParseBudget` and record-count caps. Several offsets use `saturating_add(4)` (masking `u32::MAX` overflow) and unchecked `as u32` writes.
- **Why It Matters**: Crafted ARSC/AXML/APK inputs (including continuous fuzzing) can amplify RAM usage sharply or fail with OOM before EOF.
- **Suggested Fix**: Charge `ParseBudget` with non-zero `STRUCT_OVERHEAD` for all `TableType` slot tables, `TableTypeSpec`, `XmlResourceMap`, attributes, and tree nodes; add cumulative `ParseBudget` + chunked reads (no pre-EOF `vec![0u8; n]`) in `v2_v3_codec.rs`; switch `saturating_add(4)` to `checked_add(4)` and `as u32` to `u32::try_from`.
- **Effort & Risk**: `M` · regression risk `low`

### [PERF-04] Unbounded reads of `Info.plist`, provisioning profiles, Maven sidecars, EOCD, and `RasterResizer::open`
- **Severity / Status**: `high` · `confirmed`
- **Location**:
  - Apple: [`property_list.rs`](../../crates/crorust-apple/src/plist/property_list.rs#L290-L296), [`codesign/bundle.rs`](../../crates/crorust-apple/src/codesign/bundle.rs#L65-L67), [`codesign/bundle.rs`](../../crates/crorust-apple/src/codesign/bundle.rs#L647-L654), [`codesign/mod.rs`](../../crates/crorust-apple/src/codesign/mod.rs#L75), [`ipa/mod.rs`](../../crates/crorust-apple/src/ipa/mod.rs#L128), [`bundle/pipeline.rs`](../../crates/crorust-apple/src/bundle/pipeline.rs#L70)
  - Android & Maven: [`pom_resolver.rs`](../../crates/crorust-mvn/src/registry/client/pom_resolver.rs#L20), [`pom_resolver.rs`](../../crates/crorust-mvn/src/registry/client/pom_resolver.rs#L450), [`transport.rs`](../../crates/crorust-mvn/src/registry/client/transport.rs#L385), [`transport.rs`](../../crates/crorust-mvn/src/registry/client/transport.rs#L569), [`checksum.rs`](../../crates/crorust-mvn/src/registry/client/checksum.rs#L95), [`merkle.rs`](../../crates/crorust-android/src/package/authenticity/merkle.rs#L140-L141), [`lineage.rs`](../../crates/crorust-android/src/package/lineage.rs#L200)
  - Common: [`raster_transform.rs`](../../crates/crorust-common/src/raster_transform.rs#L86-L92)
  - (`AGENTS.md` Invariants 21, 38)
- **The Problem**: `verify_bundle_inner` calls unbounded `DarwinPropertyList::read_from_file` *before* calling `read_file_bounded(&plist_path, MAX_PLIST_BYTES)`; `sign_bundle_inner` reads `Info.plist` twice (bounded then unbounded, creating a TOCTOU window); `ipa/mod.rs` and `bundle/pipeline.rs` call raw `std::fs::read`. In `crorust-mvn`, remote POMs, `.module` JSON, `maven-metadata.xml`, and `.sha256`/`.sha1` sidecars use unbounded `std::fs::read_to_string`. `compute_apk_digests_parallel` calls unbounded `read_to_end(&mut eocd_record)` (valid EOCDs cap at `65,557` bytes). `RasterResizer::open` checks pixel dimensions only, then calls unbounded `std::fs::read` (vulnerable to huge PNG `zTXt`/`iCCP` ancillary chunks) and retains `raw_bytes`.
- **Why It Matters**: Compromised mirrors, crafted `.app`/`.ipa`/APKs, or padded icon PNGs can trigger unbounded RAM allocation before downstream bounds checks execute.
- **Suggested Fix**: Bound `DarwinPropertyList::read_from_file` to `MAX_PLIST_BYTES` (16 MiB) and parse from a single bounded slice; add `read_to_string_bounded` in `crorust-mvn` (4 KiB checksums, 16 MiB POM/`.module`/metadata); cap `eocd_record` at `65,557` bytes in `merkle.rs`; cap `RasterResizer::open` at 64 MiB via `.take(MAX_ICON_BYTES + 1)`.
- **Effort & Risk**: `S` · regression risk `low`

### [PERF-05] ARSC `u8` type-ID overflow/collision and Mach-O `align_up` panic / 16 MiB `batch_buf` over-allocation
- **Severity / Status**: `medium` · `confirmed`
- **Location**: [`table_compiler.rs`](../../crates/crorust-android/src/resources/table_compiler.rs#L196-L243), [`table_compiler.rs`](../../crates/crorust-android/src/resources/table_compiler.rs#L362), [`macho.rs`](../../crates/crorust-apple/src/codesign/macho.rs#L1576-L1580), [`macho.rs`](../../crates/crorust-apple/src/codesign/macho.rs#L1937-L1948), [`requirements.rs`](../../crates/crorust-apple/src/codesign/requirements.rs#L298) (`AGENTS.md` Invariants 15, 38)
- **The Problem**: `table_compiler.rs` computes `next_tid = max + 1u8` without checking `< 255` (panics in debug, wraps to illegal `0` in release) and omits collision checks on `sym.id_map`. In `crorust-apple`, `align_up`/`align_up_u64` panic via `.expect()` on overflow; `verify_macho_file_authenticity_with_cds` allocates `batch_aligned = (batch_bytes / page_size).max(1) * page_size` (16 MiB even for a 4 KiB file when `page_size_shift == 24`); `push_req_data` casts `data.len() as u32` unchecked.
- **Why It Matters**: Crafted `<public>` pins or Mach-O headers trigger panics, silent `resources.arsc` corruption, or 4,000× memory amplification.
- **Suggested Fix**: Use `checked_add(1)` and validate `sym.id_map` collisions in `table_compiler.rs`; return `Result` from `align_up`/`align_up_u64`; clamp `batch_buf` to `batch_aligned.min(code_limit as usize)`; use `u32::try_from` in `push_req_data`.
- **Effort & Risk**: `S` · regression risk `low`

### [PERF-06] `pbzx` decompression writes full uncompressed payload (up to 48 GiB) to disk before extraction
- **Severity / Status**: `medium` · `confirmed`
- **Location**: [`xar_pbzx.rs`](../../crates/crorust/src/download/apple_pkg/xar_pbzx.rs#L391-L475)
- **The Problem**: `extract_pbzx_to_file` decompresses every `pbzx` chunk into an intermediate `staging/payload.cpio` file on disk (allocating up to a 256 MiB `chunk_buf` per chunk), and only afterward feeds that file into `CpioExtractor` or `YaaExtractor`.
- **Why It Matters**: Importing an Xcode `.xip` (~10–12 GiB compressed) doubles peak disk usage (~50–70+ GiB total) and write amplification, causing out-of-disk failures on CI runners and developer laptops.
- **Suggested Fix**: Wrap `pbzx` chunk decoding in a streaming `PbzxReader<R: Read>` adapter feeding directly into `CpioExtractor`/`YaaExtractor` with a reusable scratch buffer capped to the chunk size.
- **Effort & Risk**: `M` · regression risk `medium`

### [PERF-07] Unbounded CMS/X.509/OpenPGP packet loops and O(S × C) DER re-encoding
- **Severity / Status**: `medium` · `confirmed`
- **Location**: [`cms.rs`](../../crates/crorust-common/src/crypto/cms.rs#L399-L405), [`cms.rs`](../../crates/crorust-common/src/crypto/cms.rs#L438-L473), [`cms.rs`](../../crates/crorust-common/src/crypto/cms.rs#L658-L664), [`trust.rs`](../../crates/crorust-common/src/crypto/trust.rs#L370-L446), [`openpgp.rs`](../../crates/crorust-linux/src/appimage/openpgp.rs#L780-L817), [`openpgp.rs`](../../crates/crorust-linux/src/appimage/openpgp.rs#L1065-L1460) (`AGENTS.md` Invariant 38)
- **The Problem**: `cms.rs` places no count cap on certificates or `SignerInfo`s and re-encodes every certificate's `issuer` and `serial_number` for every `(SignerInfo, Certificate)` pair. `trust.rs` re-encodes root/intermediate `subject` DER and re-hashes intermediates inside every DFS step. `openpgp.rs` places no cap on total packets, Tag 2 verifications, or subpackets inside a 1 MiB `.sig_key` section.
- **Why It Matters**: Enables CPU amplification / DoS during `crorust verify` and fuzzing on crafted signatures.
- **Suggested Fix**: Add explicit caps (`MAX_CMS_CERTS = 64`, `MAX_CMS_SIGNERS = 16`, `MAX_PGP_PACKETS = 256`, `MAX_PGP_SUBPACKETS = 128`) and precompute `(subject_der, issuer_der, serial_der, sha256)` once outside inner loops.
- **Effort & Risk**: `S` · regression risk `low`

### [PERF-08] Redundant multi-pass hashing and Central Directory walks across MSIX, Linux, Windows, and Maven
- **Severity / Status**: `medium` · `confirmed`
- **Location**:
  - MSIX verifier: [`authenticode.rs`](../../crates/crorust-windows/src/security/authenticode.rs#L509-L523), [`authenticode.rs`](../../crates/crorust-windows/src/security/authenticode.rs#L641-L721), [`authenticode.rs`](../../crates/crorust-windows/src/security/authenticode.rs#L795), [`authenticode.rs`](../../crates/crorust-windows/src/security/authenticode.rs#L996-L1051), [`authenticode.rs`](../../crates/crorust-windows/src/security/authenticode.rs#L1239-L1296)
  - Multi-arch Linux/Windows orchestrators: [`packaging/linux.rs`](../../crates/crorust/src/packaging/linux.rs#L329-L403), [`packaging/windows.rs`](../../crates/crorust/src/packaging/windows.rs#L146-L224)
  - Maven batch downloader: [`transport.rs`](../../crates/crorust-mvn/src/registry/client/transport.rs#L183-L192), [`registry/client/mod.rs`](../../crates/crorust-mvn/src/registry/client/mod.rs#L664-L703), [`registry/client/mod.rs`](../../crates/crorust-mvn/src/registry/client/mod.rs#L929-L948)
  - (`AGENTS.md` Invariant 21)
- **The Problem**: MSIX verifiers construct `ZipArchive` twice and scan the Central Directory 3–4 times (opening Stored entries twice). `LinuxPackager` and `WindowsPackager` run `compute_arch_incremental` in `check_incremental`, discard `ResolvedArchInputs`, and recompute everything in `package_with_request`. `crorust-mvn` hashes downloaded `.mvn-part` files during download, re-hashes them in `resolve_detailed_with_warnings`/`materialize_locked`, and hashes a third time when the sidecar was `.sha1`.
- **Why It Matters**: Multiplies disk I/O and CPU time by 2×–3× on large MSIX archives, multi-arch desktop builds, and AndroidX/Compose graphs.
- **Suggested Fix**: Run `verify_axcd_and_axpc` before a single `ZipArchive::new` pass in `authenticode.rs`; cache per-arch `ResolvedArchInputs` between `check_incremental` and `package_with_request`; return verified SHA-256 digests directly from `download_batch_locked`.
- **Effort & Risk**: `M` · regression risk `low`

### [PERF-09] Scalar byte-by-byte CRC32 in `dmg/udif.rs` and false ZIP32 compressed preflight in `msix_zip.rs`
- **Severity / Status**: `medium` · `confirmed`
- **Location**: [`udif.rs`](../../crates/crorust-apple/src/dmg/udif.rs#L26-L77), [`udif.rs`](../../crates/crorust-apple/src/dmg/udif.rs#L313), [`udif.rs`](../../crates/crorust-apple/src/dmg/udif.rs#L371), [`msix_zip.rs`](../../crates/crorust-windows/src/package/msix_zip.rs#L112-L138), [`msix_zip.rs`](../../crates/crorust-windows/src/package/msix_zip.rs#L278), [`msix_container.rs`](../../crates/crorust-windows/src/package/msix_container.rs#L318-L331) (`AGENTS.md` Invariants 1, 39)
- **The Problem**: `udif.rs` runs a hand-rolled 1-byte-at-a-time CRC32 loop on both raw and compressed DMG forks instead of reusing `flate2::Crc` (`zlib-rs` SIMD, already used in `dmg/mod.rs#L274`). In `msix_zip.rs`, `preflight_zip32_entry` counts *uncompressed* `known_len` against the 4 GiB archive offset limit even when `compress == true`, rejecting valid compressed MSIX packages whose uncompressed total exceeds 4 GiB while the archive stays under 4 GiB.
- **Why It Matters**: Unnecessary single-threaded CPU overhead on large DMGs and false build failures on large compressible MSIX packages.
- **Suggested Fix**: Replace `Crc32Hasher` with `flate2::Crc`; when `compress == true`, check only `known_len <= self.max_zip32_bytes` in preflight and measure `normalized_name.len()`.
- **Effort & Risk**: `S` · regression risk `low`

---

## Lower-Priority / Theoretical Overhead

### [PERF-10] Unbuffered ELF header scan syscalls, unchecked integer widths, and 128 KiB stack arrays
- **Severity / Status**: `low` · `confirmed`
- **Location**: [`elf_squashfs.rs`](../../crates/crorust-path-policy/src/elf_squashfs.rs#L99-L125), [`elf_squashfs.rs`](../../crates/crorust-path-policy/src/elf_squashfs.rs#L185-L242), [`openpgp.rs`](../../crates/crorust-linux/src/appimage/openpgp.rs#L63), [`openpgp.rs`](../../crates/crorust-linux/src/appimage/openpgp.rs#L270-L283), [`tsa.rs`](../../crates/crorust-common/src/crypto/tsa.rs#L48), [`bundle/pipeline.rs`](../../crates/crorust-apple/src/bundle/pipeline.rs#L190), [`dmg/sign.rs`](../../crates/crorust-apple/src/dmg/sign.rs#L74)
- **The Problem**: `scan_elf64_appimage_layout` issues a separate `seek` + `read_exact` per ELF program/section header (up to ~130k syscalls on crafted `e_phnum`/`e_shnum`). `openpgp.rs` `encode_subpacket` omits the 5-byte `0xFF` branch (`> 8383` truncates), `encode_mpi` overflows `u16` above 8,192 bytes, and `tsa.rs` `encode_oid_der` can overflow `u32` on `arcs[0] == 2`. Several Apple routines allocate `[0u8; 131072]` on the stack, risking overflow on Windows' 1 MiB default thread stack or Rayon workers.
- **Why It Matters**: Mainly relevant to extreme/crafted inputs and Windows stack headroom; negligible on normal Linux/macOS builds.
- **Suggested Fix**: Cap/batch ELF header reads in `elf_squashfs.rs` (note: requires rebuilding `runtime-{x86_64,aarch64}`), add checked arithmetic and the `0xFF` branch in `openpgp.rs`/`tsa.rs`, and heap-allocate 128 KiB scratch buffers (`vec![0u8; 131072]`).
- **Effort & Risk**: `S` · regression risk `low`
