# Crate: `crorust-windows` (MSIX Packaging, Block Maps & Authenticode)

## 1. Overview & Architectural Role

`crorust-windows` implements Windows Modern application packaging (64 KiB `Z_FULL_FLUSH` block maps, `repackage_windows_binaries`) and cryptographic signing/verification (`verify_msix_*` with `TrustPolicy`) in pure Rust, removing dependencies on Microsoft Visual Studio, `MakeAppx.exe`, and `SignTool.exe`.

```mermaid
flowchart TB
    %% Styling Classes (Dark Mode & Dual-Theme High Contrast)
    classDef input fill:#1f3354,stroke:#388bfd,stroke-width:1.5px,color:#e6edf3
    classDef assembly fill:#3d2e14,stroke:#d29922,stroke-width:1.5px,color:#e6edf3
    classDef crypto fill:#421d22,stroke:#f85149,stroke-width:1.5px,color:#e6edf3
    classDef out fill:#163824,stroke:#3fb950,stroke-width:1.5px,color:#e6edf3

    subgraph Inputs["Compiler & Configuration Inputs"]
        Exe["my_app.exe (PE/COFF 64-bit)"]
        Icons["PNG Assets & Visual Elements"]
        Man["manifest.toml [windows]"]
        Cert["Code Signing Certificate & RSA Key"]
    end

    subgraph Assembly["MSIX Container (ECMA-376 OPC)"]
        CT["[Content_Types].xml<br/><i>MIME type mappings</i>"]
        Manifest["AppxManifest.xml<br/><i>Package identity & capabilities</i>"]
        PRI["resources.pri<br/><i>Optional experimental MRM PRI</i>"]
        Block["AppxBlockMap.xml<br/><i>64 KiB SHA-256/SHA-384 Z_FULL_FLUSH blocks</i>"]
        Manifest & PRI & Exe --> Block
    end

    subgraph Security["Authenticode Signing"]
        Auth["compute_authenticode_envelope<br/><i>PKCS#7 / CMS Envelope</i>"]
        Block --> Auth
        CT -->|AXCT| Auth
        Cert --> Auth
        Auth --> P7X["AppxSignature.p7x"]
    end

    P7X --> Out[Production .msix Package]

    %% Subgraph Styling
    style Inputs fill:none,stroke:#388bfd,stroke-width:1.5px,stroke-dasharray:4 4,color:#e6edf3
    style Assembly fill:none,stroke:#d29922,stroke-width:1.5px,stroke-dasharray:4 4,color:#e6edf3
    style Security fill:none,stroke:#f85149,stroke-width:1.5px,stroke-dasharray:4 4,color:#e6edf3

    %% Class Assignments
    class Exe,Icons,Man,Cert input
    class CT,Manifest,PRI,Block assembly
    class Auth,P7X crypto
    class Out out
```

---

## 2. Open Packaging Conventions (OPC) Anatomy

An MSIX container is an uncompressed or deflated ZIP archive structured according to ECMA-376 Open Packaging Conventions:

```text
MyApp.msix/
├── [Content_Types].xml               # Declares MIME types for all extensions
├── AppxManifest.xml                  # Identity, capabilities, and visual elements
├── AppxBlockMap.xml                  # 64KB block cryptographic digests
├── resources.pri                     # Optional experimental MRM PRI (opt-in)
├── AppxSignature.p7x                 # Uncompressed Authenticode PKCS#7 signature
└── my_app.exe                        # Windows PE/COFF executable
```

### The 64 KiB Block Map (`AppxBlockMap.xml`)
Windows AppX Deployment Service does not re-download entire multi-gigabyte packages during updates. Instead, it inspects `AppxBlockMap.xml`:
- Every file in the package is partitioned into contiguous 64 KiB (`65536` byte) blocks compressed with `Z_FULL_FLUSH` via `deflate_blocks_full_flush*`.
- Each block is hashed using SHA-256 or SHA-384 (`MsixDigestAlgorithm`).
- During updates or streaming installs, the client requests only the modified 64 KiB blocks over HTTP range requests.

### Experimental MRM PRI (`resources.pri`)

The Modern Resource Management (MRM) PRI compiler in `crorust-windows` is **experimental and opt-in**. It is gated behind the `experimental-mrm` Cargo feature (`crorust-windows = { version = "0.0.5", features = ["experimental-mrm"] }`) and the `MrmPriPackage` / `MrmPriPackageBuilder` APIs.

MSIX packages assembled by default omit `resources.pri`. Callers can explicitly opt in by passing PRI bytes to `WindowsPackageSpec::resource_index` (or `WindowsPackageContainer::add_pri`). The compiler serializes the in-tree MRM PRI v2 structure; validate generated indexes with `MakePri dump` before shipping them in production.

---

## 3. Authenticode PKCS#7 Signature Envelope

Windows validates MSIX packages at install time. If `AppxSignature.p7x` is missing or invalid, installation aborts with `TRUST_E_NOSIGNATURE` (`0x800B0100`).

`crorust-windows` builds the Authenticode envelope in pure Rust (`MsixDigestAlgorithm::Sha256` or `MsixDigestAlgorithm::Sha384`):
1. Computes the Microsoft APPX/MSIX SIP digests over the container:
   - `AXPC`: ZIP Local File Headers and payloads preceding `AppxSignature.p7x`.
   - `AXCD`: Pre-signature ZIP Central Directory and EOCD tail.
   - `AXCT`: `[Content_Types].xml`.
   - `AXBM`: `AppxBlockMap.xml`.
   - `AXCI` *(optional)*: `AppxMetadata/CodeIntegrity.cat` when bundled.
2. Wraps these digests inside an ASN.1 `SpcIndirectDataContent` structure.
3. Signs the structure using RSA or ECDSA (`IdentityKeypair`) with canonical DER PKCS#7 v1.5 / CMS encoding, embedding the full intermediate CA certificate chain and optional RFC 3161 counter-signature timestamp (`szOID_RFC3161_counterSign` `1.3.6.1.4.1.311.3.3.1`, configured via `windows.timestamp_url`).
4. Writes the signature as an uncompressed (`CompressionMethod::Stored`) ZIP entry named `AppxSignature.p7x`.
5. `verify_msix_integrity*` and `verify_msix_authenticity*` verify ZIP64/block bounds, CRC32s, `AXPC`/`AXCD`/`AXCT`/`AXBM`/`AXCI` digests, RFC 3161 timestamps, and `Identity/@Publisher` DN equality (`format_windows_x500_dn_from_cert_der`) against a caller-supplied `TrustPolicy`.

---

## 4. Development Signing & Certificate Export

For local testing on Windows machines:
1. Export the built-in development certificate:
   ```sh
   crorust cert export-debug --platform windows --out crorust-debug.cer
   ```
2. Import the certificate into the Windows **Trusted People** certificate store (requires admin):
   ```powershell
   Import-Certificate -FilePath crorust-debug.cer -CertStoreLocation Cert:\LocalMachine\TrustedPeople
   ```
3. MSIX packages built with `crorust build --platform windows --format msix` (or `--store microsoft`) can now be double-clicked and installed without warnings.
