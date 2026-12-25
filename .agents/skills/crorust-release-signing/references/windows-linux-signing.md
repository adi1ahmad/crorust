# Windows MSIX & Linux AppImage Release Signing

## 1. Windows MSIX: Authenticode PKCS#7 & RFC 3161 Timestamping

### 1.1 Publisher DN Matching (Avoiding `0x80073CF0`)

Windows rejects any MSIX whose `AppxManifest.xml` `Identity/@Publisher` does not **exactly** match the signing certificate's X.500 Subject DN (`0x80073CF0`). `crorust` validates this before writing the MSIX.

Understand the two distinct manifest fields:
- `[windows] publisher`: Only seeds `Properties/PublisherDisplayName` (uses the `CN=` value). **Not** compared against the cert DN.
- `[windows.manifest.identity] publisher`: Sets `Identity/@Publisher`. **Recommended:** omit this field so `crorust` automatically derives the exact Windows-formatted Subject DN from your signing certificate.

### 1.2 Build & Timestamp the MSIX

Windows defaults to `.exe`; pass `--format msix` or `--store microsoft` to package an MSIX:

```bash
crorust build -p windows -a x64 --format msix --release \
  --pem codesign.pem \
  --timestamp-url http://timestamp.digicert.com

# Or via Microsoft Store pipeline (implies --release and --format msix):
crorust build -p windows --store microsoft \
  --pem codesign.pem \
  --timestamp-url http://timestamp.digicert.com
```

- `--timestamp-url` can also be set under `[windows] timestamp_url` in `manifest.toml` (CLI flag overrides).
- Common public RFC 3161 TSA endpoints: `http://timestamp.digicert.com`, `http://timestamp.sectigo.com`.
- Offline mode (`--offline` or `toolchain.offline = true`) rejects a configured `timestamp_url` with an explicit error.

### 1.3 Verify Windows MSIX

```bash
# Pure-Rust verification on any host OS
crorust verify MyApp.msix --trust-roots root-ca.pem --json
crorust verify MyApp.msix --pin-sha256 <SHA256_HEX> --json
```

```powershell
# Native Windows PowerShell verification
$sig = Get-AuthenticodeSignature .\MyApp.msix
$sig.Status
$sig.SignerCertificate.Subject
$sig.TimeStamperCertificate.Subject
signtool verify /pa /v MyApp.msix
```

---

## 2. Linux AppImage: OpenPGP v4 ELF Section Signing

### 2.1 How AppImage Signing Works in `crorust`

Every embedded FUSE-free Type-2 AppImage runtime stub includes two 16,384-byte (`0x4000`) non-`SHF_ALLOC` ELF sections:
- `.sha256_sig`: ASCII-armored detached OpenPGP v4 signature (Tag 2 binary document signature) over the 64-byte lowercase hex SHA-256 digest of the AppImage with both sections zeroed.
- `.sig_key`: ASCII-armored OpenPGP v4 public key whose User ID is the signing certificate's subject DN.

Supports RSA (SHA-256), ECDSA P-256 (SHA-256), and ECDSA P-384 (SHA-384).

### 2.2 Build a Signed AppImage

```bash
# Dynamic glibc AppImage
crorust build -p linux -a x64 --release --pem linux-signer.pem

# Static Musl AppImage for maximum distro portability
crorust build -p linux -a x64 --musl --release --pem linux-signer.pem
```

> **Note:** On Linux, `--release` defaults to `.AppImage`. AppImage signing is **opt-in**: without `--pem` / `CRORUST_PEM`, both ELF signature sections remain cleanly zeroed and the release guard does not block the build. Always pass `--pem` / `CRORUST_PEM` for distributable Linux releases.

### 2.3 Verify Linux AppImage

```bash
# Pure-Rust verification on any host OS
crorust verify MyApp.AppImage --pgp-key signing-key.asc --json
crorust verify MyApp.AppImage --pgp-key signing-key.asc --pin-sha256 <PGP_FINGERPRINT> --json
```
