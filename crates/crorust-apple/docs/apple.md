# Crate: `crorust-apple` (Clean-Room macOS/iOS Bundles, Codesigning, HFSX DMG & CloudKit Stapling)

## 1. Overview & Architectural Role

`crorust-apple` provides 100% network-free, clean-room pure-Rust application packaging, Mach-O codesigning, streaming Read-Only HFSX + UDIF `.dmg` generation, and offline CloudKit ticket stapling for macOS and iOS without requiring macOS hardware, Xcode, or Apple proprietary command-line tools. Network Notary v2, S3 SigV4 upload, and RFC 3161 TSA transport are isolated in `crates/crorust::apple_notary`.

```mermaid
flowchart TB
    %% Styling Classes (Dark Mode & Dual-Theme High Contrast)
    classDef input fill:#1f3354,stroke:#388bfd,stroke-width:1.5px,color:#e6edf3
    classDef assembly fill:#3d2e14,stroke:#d29922,stroke-width:1.5px,color:#e6edf3
    classDef crypto fill:#421d22,stroke:#f85149,stroke-width:1.5px,color:#e6edf3
    classDef output fill:#163824,stroke:#3fb950,stroke-width:1.5px,color:#e6edf3

    subgraph Inputs["Compiler & Configuration Inputs"]
        Bin["Mach-O Binary (aarch64 / x86_64)"]
        Icon["PNG Application Icon (1024x1024)"]
        Man["manifest.toml [macos] / [ios]"]
        Cert["Developer ID / Apple Distribution Cert & Key"]
    end

    subgraph Assembly["Bundle Assembly Engine"]
        Plist["plist::DarwinPropertyList<br/><i>Generates Info.plist</i>"]
        ICNS["bundle::director<br/><i>Pure-Rust ICNS icon converter</i>"]
        Bundle["bundle::AppBundleDirector<br/><i>macOS Contents/ (PkgInfo, CodeResources) or iOS flat layout</i>"]
        Plist & ICNS & Bin --> Bundle
    end

    subgraph Cryptography["Codesigning, Universal Binaries & Offline Stapling"]
        Sign["codesign::mod.rs<br/><i>Clean-room Mach-O CS_SuperBlob (v0x20500/v0x20400) & verify_*</i>"]
        Lipo["codesign::create_universal_macho_file<br/><i>Pure-Rust Fat/Universal Mach-O builder</i>"]
        Staple["codesign::staple_ticket_to_{app,dmg}<br/><i>Offline CloudKit Ticket Stapling (0x00010002)</i>"]
        Bundle --> Lipo --> Sign
        Cert --> Sign
        Sign --> Staple
    end

    subgraph Outputs["Distribution Artifacts"]
        Sign --> DMG["dmg::create_disk_image + DmgOptions + sign_disk_image<br/><i>Streaming HFSX + UDIF UDZO + koly signer</i>"]
        Sign --> IPA["ipa::create_ipa (.ipa)"]
    end

    %% Subgraph Styling
    style Inputs fill:none,stroke:#388bfd,stroke-width:1.5px,stroke-dasharray:4 4,color:#e6edf3
    style Assembly fill:none,stroke:#d29922,stroke-width:1.5px,stroke-dasharray:4 4,color:#e6edf3
    style Cryptography fill:none,stroke:#f85149,stroke-width:1.5px,stroke-dasharray:4 4,color:#e6edf3
    style Outputs fill:none,stroke:#3fb950,stroke-width:1.5px,stroke-dasharray:4 4,color:#e6edf3

    %% Class Assignments
    class Bin,Icon,Man,Cert input
    class Plist,ICNS,Bundle assembly
    class Sign,Staple crypto
    class DMG,IPA output
```

---

## 2. Darwin Application Bundle Layouts

macOS and iOS enforce distinct directory conventions:

### macOS Application Bundle (`MyApp.app/`)
macOS bundles use a nested `Contents/` hierarchy:
```text
MyApp.app/
└── Contents/
    ├── MacOS/
    │   └── my_app                    # 64-bit Mach-O executable (0o755 permissions)
    ├── Resources/
    │   └── AppIcon.icns              # Multi-resolution ICNS icon (16x16 to 1024x1024)
    ├── Frameworks/
    │   └── libhelper.dylib           # Dynamic link libraries
    ├── PkgInfo                       # 8-byte bundle type/creator signature (`APPL????`)
    ├── _CodeSignature/
    │   └── CodeResources             # Sealed XML plist of bundle resource hashes
    └── Info.plist                    # Bundle metadata (CFBundleIdentifier, etc.)
```

### iOS Application Bundle (`MyApp.app/`)
iOS bundles use a flat structure without `Contents/`:
```text
MyApp.app/
├── my_app                            # Mach-O executable
├── Info.plist                        # Bundle metadata
├── icon_120x120.png                  # Pre-scaled iOS icons (icon_{size}x{size}.png)
├── embedded.mobileprovision          # Apple mobile provisioning profile
└── _CodeSignature/
    └── CodeResources                 # XML plist containing resource SHA-256 hashes
```

---

## 3. Clean-Room Pure-Rust Mach-O Codesigning

Apple's kernel verifies thin and Universal (`arm64`/`x86_64`) executables by inspecting the `LC_CODE_SIGNATURE` load command at runtime. `crorust-apple` builds the signature SuperBlob directly in pure Rust (backed by `crorust_common::crypto::cms` for canonical RFC 5652 DER CMS envelopes):

```text
┌────────────────────────────────────────────────────────┐
│ Mach-O Binary Header (64-bit, CPU_TYPE_ARM64 / X86_64) │
├────────────────────────────────────────────────────────┤
│ __TEXT Segment (Executable code pages)                 │
├────────────────────────────────────────────────────────┤
│ __DATA Segment                                         │
├────────────────────────────────────────────────────────┤
│ LC_CODE_SIGNATURE Load Command (Points to SuperBlob)   │
├────────────────────────────────────────────────────────┤
│ Code Signature SuperBlob (Magic: 0xfade0cc0)          │
│ ├── CSSLOT_CODEDIRECTORY (0x0000)                      │
│ │   └── v0x20500 (runtime + execSegFlags) / v0x20400   │
│ │       SHA-256 hashes of every 4096-byte code page    │
│ ├── CSSLOT_REQUIREMENTS (0x0002)                       │
│ │   └── Designated Requirement bytecode                │
│ ├── CSSLOT_ENTITLEMENTS (0x0005)                       │
│ │   └── XML Entitlements plist (0xfade7171)            │
│ ├── CSSLOT_DER_ENTITLEMENTS (0x0007)                   │
│ │   └── DER Entitlements (0xfade7172)                  │
│ └── CSSLOT_SIGNATURESLOT (0x10000)                     │
│     └── Canonical DER CMS / PKCS#7 Signature Envelope  │
├────────────────────────────────────────────────────────┤
│ Offline CloudKit Notarization Stapling:                │
│ ├── .app bundle -> <App>.app/Contents/CodeResources    │
│ └── .dmg image  -> CSSLOT_TICKETSLOT (0x00010002) in   │
│                    koly-referenced CS_SuperBlob        │
└────────────────────────────────────────────────────────┘
```

Because the signature is computed directly on the Mach-O binary bytes, **this codesigning pipeline runs identically on Linux, Windows, and macOS**.

---

## 4. Streaming HFSX UDIF `.dmg` Builder & Offline CloudKit Stapling

`crorust-apple` constructs and signs macOS `.dmg` disk images without `hdiutil` or macOS:
1. Builds a temp-file-backed streaming Read-Only HFSX (`'HX'`, `kHFSBinaryCompare`) filesystem with native POSIX permissions and symlinks, wrapped in GPT + UDIF (`UDZO` `blkx` + `koly` trailer).
2. Signs the `koly` trailer (`v0x20200`/`v0x20300`, unpaged `pageSize = 0`, slot `-6` `koly` digest) and writes the signature offsets at `koly` `+296`/`+304`.
3. Supports dual-artifact offline CloudKit ticket stapling (`2/2/<cdhash>`, `CSSLOT_TICKETSLOT = 0x00010002`), while single-pass Notary v2 + S3 SigV4 submission and CloudKit lookup live in `crates/crorust::apple_notary`.
