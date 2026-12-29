# Crate: `crorust-common` (Cross-Cutting Primitives & Systems Utilities)

## 1. Overview & Architectural Role

`crorust-common` provides low-level systems utilities shared across all platform bundler crates and toolchain drivers.

```mermaid
flowchart TB
    subgraph Archives["ZIP Boundary Alignment"]
        Sink["boundary_archive::AlignedArchiveSink<br/><i>Calculates local header length</i>"]
        Pad["Dynamic Extra Field Padding<br/><i>Pads payload to 4KB / 16KB boundary</i>"]
        Sink --> Pad
    end

    subgraph ELF["Dynamic Library Resolution"]
        Parser["elf_resolver::read_elf_dt_needed_direct<br/><i>Reads PT_DYNAMIC & DT_NEEDED</i>"]
    end

    subgraph VFS["Clang Case-Insensitive VFS"]
        Overlay["fs::generate_clang_vfs_overlay<br/><i>YAML virtual mount mapping</i>"]
    end

    subgraph Security["Cryptography & Signing Primitives"]
        Key["crypto::identity_keypair<br/><i>RSA / ECDSA (P-256/P-384, SEC1) & X.509</i>"]
        CMS["crypto::{cms, pki, trust, tsa}<br/><i>Canonical DER CMS, X.509/PKI, TrustPolicy, RFC 3161 TSA</i>"]
    end

    subgraph Containment["Containment, Parsing & Imaging"]
        Tar["tar_archive, tree_walk & crorust-path-policy<br/><i>Safe TAR/ZIP extraction & ContainedRoot</i>"]
        Guards["parse_budget, lock, temp & raster_transform<br/><i>ParseBudget, fd-lock, TempPathGuard, RasterResizer</i>"]
    end

    Archives & ELF & VFS & Security & Containment --> CrorustEngine["crorust & Platform Bundlers"]

    style Archives fill:#1a2332,stroke:#388bfd,stroke-width:1.5px,color:#e6edf3
    style ELF fill:#3d2e14,stroke:#d29922,stroke-width:1.5px,color:#e6edf3
    style VFS fill:#421d22,stroke:#f85149,stroke-width:1.5px,color:#e6edf3
    style Security fill:#163824,stroke:#3fb950,stroke-width:1.5px,color:#e6edf3
    style Containment fill:#2f1f4a,stroke:#a371f7,stroke-width:1.5px,color:#e6edf3
```

---

## 2. Dynamic Extra-Field Alignment (`AlignedArchiveSink`)

Operating systems that memory-map native libraries directly out of archives (such as Android's Bionic dynamic linker) require the payload bytes of uncompressed `.so` files to be aligned to OS page boundaries (4096 or 16384 bytes).

Standard ZIP libraries compute alignment on compressed data sizes, but cannot account for the variable-length ZIP Local File Header preceding each file.

[`boundary_archive::AlignedArchiveSink`](https://github.com/adi1ahmad/crorust/blob/main/crates/crorust-common/src/boundary_archive.rs) solves this dynamically:
1. Configures `zip::write::SimpleFileOptions::with_alignment(align)` so `zip` computes and inserts the exact Local File Header extra-field padding needed for the file data payload to start on the requested memory page boundary.
2. Enforces `ZIP32_MAX_BYTES` bounds (rejecting ZIP64 EOCD locators when building APK-compatible ZIP32 containers) unless ZIP64 is explicitly opted into via `AlignedArchiveSink::with_zip64(true)`.

---

## 3. Pure-Rust ELF `DT_NEEDED` Resolver

When packaging native libraries into application bundles (such as an Android APK or Linux AppDir), the bundler must identify which shared libraries the main binary depends on.

[`elf_resolver::read_elf_dt_needed_direct`](https://github.com/adi1ahmad/crorust/blob/main/crates/crorust-common/src/elf_resolver.rs):
1. Reads the ELF 64-bit/32-bit header to find program headers (`e_phoff`).
2. Iterates through program headers to locate the `PT_DYNAMIC` segment.
3. Traverses dynamic entries looking for `DT_NEEDED` tags containing string table offsets.
4. Reads the string table (`DT_STRTAB`) to retrieve library names (e.g. `libc.so`, `libm.so`, `liblog.so`) without calling external tools like `readelf` or `objdump`.

---

## 4. Clang Virtual Filesystem (VFS) Overlays

On macOS and Windows, filesystems are case-insensitive by default. SDK headers frequently contain mixed-case includes like `#include <Foundation/Foundation.h>` or `#include <windows.h>`.

When compiling on Linux (case-sensitive ext4), Clang fails if the file on disk is named `foundation.h` or `Windows.h`.

[`fs::generate_clang_vfs_overlay`](https://github.com/adi1ahmad/crorust/blob/main/crates/crorust-common/src/fs.rs):
1. Scans the sysroot directory tree.
2. Emits a Clang JSON/YAML VFS overlay with `'type': 'directory-remap'`:
   ```yaml
   {
     'version': 0,
     'case-sensitive': 'false',
     'roots': [
       {
         'type': 'directory',
         'name': '/path/to/sysroots/MacOSX.sdk',
         'contents': [
           {
             'type': 'directory-remap',
             'name': '.',
             'external-contents': '/path/to/sysroots/MacOSX.sdk'
           }
         ]
       }
     ]
   }
   ```
3. Passes `-ivfsoverlay` to Clang, enabling case-insensitive header compilation on Linux workstations.
