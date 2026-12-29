# Crate: `crorust-android` (Pure-Rust Android Packaging & Signer v2/v3/v3.1)

## 1. Overview & Architectural Role

`crorust-android` compiles raw ELF shared objects (`.so`) and plaintext manifests into production `.apk` and `.aab` packages without delegating to `aapt2`, Gradle, `zipalign`, or `apksigner`.

```mermaid
flowchart TB
    %% Styling Classes (Dark Mode & Dual-Theme High Contrast)
    classDef input fill:#1f3354,stroke:#388bfd,stroke-width:1.5px,color:#e6edf3
    classDef encoder fill:#3d2e14,stroke:#d29922,stroke-width:1.5px,color:#e6edf3
    classDef signer fill:#163824,stroke:#3fb950,stroke-width:1.5px,color:#e6edf3
    classDef out fill:#2f1f4a,stroke:#a371f7,stroke-width:1.5px,color:#e6edf3

    subgraph RawInputs["Compiler & Asset Inputs"]
        XML["AndroidManifest.xml"]
        SO["libapp.so (ELF 64-bit arm64/x86_64)"]
        Icons["PNG Application Icons"]
        AAR["Third-Party AAR Libraries"]
    end

    subgraph Encoders["Format Encoders (Pure Rust)"]
        AXML["axml_encoder.rs & aab/proto/xml_proto.rs<br/><i>Two-namespace AXML & ProtoXML</i>"]
        ARSC["table_compiler.rs<br/><i>AAR values.xml, .9.png npTc & qualifiers</i>"]
        Align["boundary_align.rs<br/><i>Verifies 4KB / 16KB page offsets</i>"]
        Merge["merger.rs<br/><i>Merges library manifests</i>"]
    end

    subgraph Assembly["APK Assembly & Cryptography"]
        Zip["package/container.rs & apk_container.rs<br/><i>Aligned ZIP stream (ZIP64 guard)</i>"]
        Sig["package/authenticity/mod.rs<br/><i>APK Sig v2 / v3 / v3.1 + Key Rotation</i>"]
    end

    XML & AAR --> Merge --> AXML
    Icons & AAR --> ARSC
    SO --> Align
    AXML & ARSC & Align --> Zip --> Sig --> Out[Production .apk]

    %% Subgraph Styling
    style RawInputs fill:none,stroke:#388bfd,stroke-width:1.5px,stroke-dasharray:4 4,color:#e6edf3
    style Encoders fill:none,stroke:#d29922,stroke-width:1.5px,stroke-dasharray:4 4,color:#e6edf3
    style Assembly fill:none,stroke:#3fb950,stroke-width:1.5px,stroke-dasharray:4 4,color:#e6edf3

    %% Class Assignments
    class XML,SO,Icons,AAR input
    class AXML,ARSC,Align,Merge encoder
    class Zip,Sig signer
    class Out out
```

---

## 2. Binary XML Encoding (AXML)

Android zygote and system services reject plaintext XML files. `crorust-android` encodes manifests into the binary chunk stream format expected by the Android framework:

```text
┌────────────────────────────────────────────────────────┐
│ Chunk Header: RES_XML_TYPE (0x0003)                   │
├────────────────────────────────────────────────────────┤
│ String Pool Chunk: RES_STRING_POOL_TYPE (0x0001)       │
│ - Global UTF-8 string pool deduplicating all names     │
├────────────────────────────────────────────────────────┤
│ Resource Map Chunk: RES_XML_RESOURCE_MAP_TYPE (0x0180) │
│ - Maps string pool indices to framework attribute IDs │
├────────────────────────────────────────────────────────┤
│ Namespace Start Chunk: RES_XML_START_NAMESPACE (0x0100)│
│ - "android" -> "http://schemas.android.com/apk/res/..."│
├────────────────────────────────────────────────────────┤
│ Start Element Chunks: RES_XML_START_ELEMENT (0x0102)   │
│ - Tag: <manifest>, <application>, <activity>           │
│ - Attributes: name, exported, theme, launchMode        │
├────────────────────────────────────────────────────────┤
│ End Element Chunks: RES_XML_END_ELEMENT (0x0103)       │
└────────────────────────────────────────────────────────┘
```

---

## 3. Dynamic Page Alignment (`mmap`)

The Android dynamic linker loads uncompressed native libraries (`.so`) directly out of the APK container using the `mmap()` syscall. To enable this without runtime page faults, the payload data must begin at a file offset that aligns to the target CPU's page size:
- **4096 bytes (4KB)**: ARMv7 and legacy 64-bit Android kernels.
- **16384 bytes (16KB)**: Android 15+ kernels with 16KB page support. Aligning to 16KB satisfies both 4KB and 16KB page configurations.

`crorust_common::BoundaryZipArchive` (wrapping `AlignedArchiveSink`) calculates the local file header length:
$$\text{Local Header Size} = 30 + \text{Length of Filename} + \text{Length of Extra Field}$$
It configures `SimpleFileOptions::with_alignment(align)` to pad the ZIP local header extra field so uncompressed `.so` payloads start on exact page boundaries for zero-copy memory mapping.

---

## 4. APK Signature Scheme v2, v3 & v3.1 (APK Sig Block 42)

Schemes v2 (`0x7109871a`), v3 (`0xf05368c0`), and v3.1 (`0x1b93ad61`, `POR_ATTR_VERSION = 1`) protect against ZIP metadata tampering by signing the entire binary file, with an explicit ZIP64 EOCD locator guard (`0x07064b50`) and multi-signer key rotation (`lineage_path`, `legacy_v2_key_path`, `rotation_min_sdk`).

```text
┌────────────────────────────────────────────────────────┐
│ Section 1: Local File Headers & Entry Payloads         │
├────────────────────────────────────────────────────────┤
│ Section 2: APK Signing Block (Magic: "APK Sig Block 42")│
│ - Size of Block (8 bytes)                              │
│ - ID-Value Pairs (v2 0x7109871a, v3 0xf05368c0,        │
│                   v3.1 0x1b93ad61)                     │
│   ├── Signer Sequence                                  │
│   │   ├── Signed Data (Digests of Sec 1, 3, 4)         │
│   │   ├── X.509 Certificate (DER-encoded ASN.1)        │
│   │   └── Signature (RSA PKCS#1 v1.5 / PSS / ECDSA)    │
│ - Size of Block (8 bytes)                              │
│ - Magic Bytes: "APK Sig Block 42"                      │
├────────────────────────────────────────────────────────┤
│ Section 3: Central Directory                           │
├────────────────────────────────────────────────────────┤
│ Section 4: End of Central Directory (EOCD)             │
│ (Offset to Central Directory adjusted to skip Sec 2)   │
└────────────────────────────────────────────────────────┘
```

### Merkle Tree Hashing with Rayon
To minimize signing latency on multi-gigabyte games or media applications, `crorust-android` splits Section 1, Section 3, and Section 4 into 1MB chunks. Parallel Rayon worker threads compute SHA-256 or SHA-512 digests of each chunk concurrently (per algorithm ID in `package/authenticity/merkle.rs`). The leaf hashes are concatenated and hashed into a final root digest, which is signed by the developer's private key.

---

## 5. Module Layout & `R$styleable` Responsibility

- `manifest/`: `manifest_dom.rs` (`AndroidXmlManifestDescriptor`, `visit_dom`, `to_xml_string`), `merger.rs` (`merge_manifests`, `merge_manifest_xml_str`), `axml_encoder.rs`, `typed_values.rs`.
- `protocol/`: `chunks.rs`, `chunk_stream.rs`, `string_pool.rs` (`StringPoolBuilder`).
- `resources/`: `ir.rs`, `tree_ir.rs`, `aapt_attr.rs`, `values_parser.rs` (`ResourceTableIr`, `<public>` ID pins, `clean_android_string`), `table_compiler.rs`, `xml_resource_compiler.rs`, `nine_patch.rs`, `config_qualifier.rs`, `symbol_catalog.rs`, `attribute_index.rs`, `framework_ids_gen.rs`. Note: `ResourceTableIr::styleables` collects `<declare-styleable>` metadata without allocating a `0x7f` runtime `TypeId` (matching AOSP `aapt2`), while `R$styleable` Java/bytecode arrays are emitted by `crates/crorust`'s `RClassGenerator`.
- `package/`: `container.rs`, `apk_container.rs`, `boundary_align.rs`, `jar_sign.rs`, `lineage.rs`, `authenticity/` (`mod.rs`, `merkle.rs`, `v2_v3_codec.rs`, `verify.rs`).
- `aab/`: `mod.rs`, `proto/` (`mod.rs`, `table_proto.rs`, `wire.rs`, `xml_proto.rs`), `sign.rs`.
