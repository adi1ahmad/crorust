# Pure-Rust Packaging Internals & Format Specifications

## 1. The Packaging Bottleneck

When cross-compiling, producing a raw executable (`ELF`, `Mach-O`, or `PE/COFF`) is only half the battle. Operating systems do not install raw binaries; they demand structured application containers:

| Target Platform | Package Format | Native Vendor Toolchain | crorust In-Tree Crate |
| :--- | :--- | :--- | :--- |
| **Android** | `.apk` (v2/v3/v3.1 signed) | `aapt2`, `apksigner`, `zipalign` | `crorust-android` |
| **Apple macOS** | `.app` bundle / `.dmg` | `codesign`, `altool`, `hdiutil` | `crorust-apple` |
| **Apple iOS** | `.app` bundle / `.ipa` | Xcode, `codesign`, `security` | `crorust-apple` |
| **Windows** | `.msix` / `.exe` | `MakeAppx.exe`, `SignTool.exe` | `crorust-windows` |
| **Linux** | Type 2 `.AppImage` | `mksquashfs`, `appimagetool` | `crorust-linux` |

If an engine shells out to native vendor tools, building an iOS app requires macOS, building an MSIX requires Windows, and building an AppImage requires Linux with FUSE/root. `crorust` bypasses vendor tools by implementing format packaging in pure Rust.

---

## 2. Android: AXML, ARSC & Page Alignment

An Android APK is a ZIP container containing compiled resources, native libraries, and cryptographic signatures.

```mermaid
flowchart TB
    %% Styling Classes (Dark Mode & Dual-Theme High Contrast)
    classDef apkNode fill:#1f3354,stroke:#388bfd,stroke-width:1.5px,color:#e6edf3
    classDef sigNode fill:#421d22,stroke:#f85149,stroke-width:1.5px,color:#e6edf3
    classDef zipNode fill:#3d2e14,stroke:#d29922,stroke-width:1.5px,color:#e6edf3

    subgraph APK["Android APK Container Structure"]
        Manifest["AndroidManifest.xml<br/><i>Binary XML (AXML chunks)</i>"]
        Resources["resources.arsc<br/><i>Compiled string pools & types</i>"]
        ResDir["res/mipmap-.../<br/><i>Icons & graphical assets</i>"]
        Libs["lib/arm64-v8a/libapp.so<br/><i>Page-aligned uncompressed ELF (4KB/16KB)</i>"]
        Sig["APK Signing Block (ID 0x7109871a)<br/><i>Rayon parallel Merkle tree</i>"]
        CD["ZIP Central Directory"]
        EOCD["End of Central Directory"]

        Manifest --> Resources --> ResDir --> Libs --> Sig --> CD --> EOCD
    end

    %% Subgraph Styling
    style APK fill:none,stroke:#3fb950,stroke-width:1.5px,stroke-dasharray:4 4,color:#e6edf3

    %% Class Assignments
    class Manifest,Resources,ResDir,Libs apkNode
    class Sig sigNode
    class CD,EOCD zipNode
```

### 1. Binary XML (AXML)
Android rejects plaintext XML. `crorust-android` converts `AndroidManifest.xml` into binary chunks:
- `RES_XML_TYPE` (`0x0003`): Root XML chunk header.
- `RES_STRING_POOL_TYPE` (`0x0001`): UTF-8 string pool storing all tag names and string values.
- `RES_XML_RESOURCE_MAP_TYPE` (`0x0180`): Maps string pool indices to Android framework resource IDs (e.g. `0x01010003` for `android:name`).
- `RES_XML_START_ELEMENT_TYPE` (`0x0102`) & `END_ELEMENT_TYPE` (`0x0103`): Nested element tree.

### 2. Page Alignment (`mmap`)
To conserve RAM on mobile devices, Android's dynamic linker does not extract shared libraries (`.so`) to disk. Instead, it calls `mmap()` directly on the APK archive. Because the CPU Memory Management Unit (MMU) operates on physical pages, uncompressed shared libraries must start at a byte offset that is a multiple of the OS page size (4096 bytes on older kernels; 16384 bytes on Android 15+ kernels).

`AlignedArchiveSink` calculates the exact length of the ZIP local header:
$$\text{Header Length} = 30 + \text{Filename Length} + \text{Extra Field Length}$$
It injects dynamic padding into the extra field so the file data lands precisely on the page boundary.

### 3. APK Signature Scheme v2, v3 & v3.1 (APK Sig Block 42)
Instead of hashing individual files like legacy JAR signatures, Schemes v2, v3 (`0xf05368c0`), and v3.1 (`0x1b93ad61`, `POR_ATTR_VERSION = 1`) treat the entire APK file as three contiguous byte regions:
1. Local File Headers and file payloads.
2. ZIP Central Directory.
3. ZIP End of Central Directory (EOCD).

`crorust-android` guards against ZIP64 EOCD locators (`0x07064b50`), divides these regions into 1MB chunks, computes SHA-256 Merkle tree leaves using parallel Rayon workers, hashes the roots together, and signs the digest using RSA-PKCS#1 v1.5, RSA-PSS, or ECDSA (P-256/P-384, including SEC1 PEM auto-wrapping). Multi-signer key rotation (`lineage_path`, `legacy_v2_key_path`, and `rotation_min_sdk` for Android 13+) is supported directly in the APK Signing Block injected between the file payloads and the Central Directory.

---

## 3. Apple: Darwin Bundles & Codesigning

Apple executables are wrapped in structured `.app` directory trees:

```text
MyApp.app/
├── Contents/                             # macOS bundle layout
│   ├── MacOS/
│   │   └── my_app                       # Mach-O 64-bit executable (0o755)
│   ├── Resources/
│   │   └── AppIcon.icns                 # Pure-Rust converted multi-res icon
│   ├── Frameworks/
│   │   └── libhelper.dylib              # Embedded dynamic libraries
│   └── Info.plist                       # Property list metadata
```

### Clean-Room Pure-Rust Mach-O Codesigning & HFSX UDIF `.dmg`
Apple's kernel validates Mach-O binaries using code signature blobs embedded in the executable's `LC_CODE_SIGNATURE` load command. `crorust-apple`:
1. Parses thin and Universal (`arm64`/`x86_64`) Mach-O headers.
2. Computes SHA-256 hashes of every 4096-byte executable code page (`CS_CodeDirectory` `v0x20500` with hardened runtime + entitlement-derived `execSegFlags`, `v0x20400`, and `v0x20600`-compatible parser).
3. Embeds both XML (`0xfade7171`) and DER (`0xfade7172`) entitlements blobs.
4. Generates a canonical DER-encoded RFC 5652 Cryptographic Message Syntax (CMS) signature envelope via `crorust_common::crypto::cms` (with optional RFC 3161 timestamping and offline CloudKit ticket stapling via `CSSLOT_TICKETSLOT = 0x00010002`).
5. Builds streaming Read-Only HFSX (`'HX'`, `kHFSBinaryCompare`) + GPT + UDIF (`UDZO` `blkx` + `koly`) `.dmg` images and signs the `koly` trailer (`v0x20200`/`v0x20300`, unpaged `pageSize = 0`, slot `-6` `koly` digest) without macOS or `hdiutil`.

---

## 4. Windows: MSIX, 64KB Block Maps & Authenticode

Windows MSIX containers conform to ECMA-376 Open Packaging Conventions (OPC):

```mermaid
flowchart LR
    %% Styling Classes (Dark Mode & Dual-Theme High Contrast)
    classDef msixNode fill:#1f3354,stroke:#388bfd,stroke-width:1.5px,color:#e6edf3
    classDef sigNode fill:#421d22,stroke:#f85149,stroke-width:1.5px,color:#e6edf3

    subgraph MSIX["MSIX Package Anatomy"]
        CT["[Content_Types].xml<br/><i>MIME type mappings</i>"]
        Man["AppxManifest.xml<br/><i>Capabilities & Identity</i>"]
        BM["AppxBlockMap.xml<br/><i>64KB chunk SHA-256 hashes</i>"]
        PRI["resources.pri<br/><i>Optional experimental MRM PRI</i>"]
        Exe["my_app.exe<br/><i>PE/COFF Executable</i>"]
        Sig["AppxSignature.p7x<br/><i>Authenticode PKCS#7 Signature</i>"]
    end

    CT & Man & BM & PRI & Exe --> Sig

    %% Subgraph Styling
    style MSIX fill:none,stroke:#a371f7,stroke-width:1.5px,stroke-dasharray:4 4,color:#e6edf3

    %% Class Assignments
    class CT,Man,BM,PRI,Exe msixNode
    class Sig sigNode
```

- **64KB Block Map (`AppxBlockMap.xml`)**: Windows downloads updates by fetching only altered 64KB chunks. `crorust-windows` computes SHA-256 hashes for every 64KB segment of every file.
- **Optional experimental MRM PRI (`resources.pri`)**: The pure-Rust MRM PRI v2 compiler is opt-in behind the `experimental-mrm` Cargo feature. Default MSIX builds omit `resources.pri`; callers that need one pass prebuilt bytes to `WindowsPackageSpec::resource_index`, and production indexes should be validated with `MakePri dump`.
- **Authenticode PKCS#7 (`AppxSignature.p7x`)**: The manifest, block map, and content types are signed with an X.509 certificate (including full intermediate CA chain embedding and optional RFC 3161 timestamping via `szOID_RFC3161_counterSign` `1.3.6.1.4.1.311.3.3.1`) and stored uncompressed as `AppxSignature.p7x`.

---

## 5. Linux: Type 2 AppImage Composite Binary

A Type 2 AppImage is an ELF executable that contains its own compressed filesystem:

```text
┌────────────────────────────────────────────────────────┐
│  ~550–680 KiB Precompiled Static-PIE ELF Runtime Stub  │
│  (Contains AppImage Magic bytes at offset 8)           │
├────────────────────────────────────────────────────────┤
│  SquashFS v4 Compressed Filesystem ('hsqs')           │
│  ├── AppRun (Executable launcher script)               │
│  ├── TestApp.desktop (Freedesktop menu entry)          │
│  ├── .DirIcon (Application icon)                       │
│  ├── my_app (Compiled Rust binary at AppDir root)      │
│  └── usr/lib/ (Bundled dynamic libraries)              │
└────────────────────────────────────────────────────────┘
```

When run, the FUSE-free user-space `crorust-runtime-stub` inspects its own ELF64 section headers to locate the embedded Gzip SquashFS payload, extracts it directly to a temporary directory in user space without `libfuse.so.2` (with `0o0777` permission masking and symlink-vs-directory containment defense), and executes `AppRun`. `crorust-linux` builds this composite binary using pure-Rust `backhand` (or multi-core host `mksquashfs -comp gzip`) and supports spec-compliant 16 KiB ELF `.sha256_sig`/`.sig_key` OpenPGP v4 detached signing without requiring root privileges.
