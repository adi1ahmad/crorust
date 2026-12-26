# Production Release Signing & Code Signing

`crorust` can package, sign, notarize, and verify production artifacts for every supported target from any host
operating system. This guide covers the release signing guards, credential injection in CI, and the exact signing
and verification workflow for Android, Apple, Windows, and Linux packages.

All signing identities are resolved from the same cross-platform inputs:

| Input | CLI flag | Environment variable | Notes |
| :--- | :--- | :--- | :--- |
| Signing identity (certificate + private key) | `--pem <PATH>` | `CRORUST_PEM` (raw PEM text) | `--pem` wins when both are supplied. |
| Apple provisioning profile | `--provisioning-profile <PATH>` | `CRORUST_PROVISIONING_PROFILE` (Base64 `.mobileprovision`) | `--provisioning-profile` wins when both are supplied. |
| Apple App Store Connect API key | `--api-key <PATH>` | *(no environment variable)* | Path to the unified API key JSON created by `crorust cert apple-api-key`. |
| Windows RFC 3161 timestamp authority | `--timestamp-url <URL>` | *(no environment variable)* | Can also be set as `[windows] timestamp_url` in `manifest.toml`. |

A single PEM file may contain one or more `CERTIFICATE` blocks (the leaf certificate first, followed by any
intermediate certificates) plus the matching private key, labelled `PRIVATE KEY`, `RSA PRIVATE KEY`, or
`EC PRIVATE KEY`. RSA keys (PKCS#1 or PKCS#8) and ECDSA P-256/P-384 keys are supported. The private key must
match the leaf certificate.

---

## 1. Release Signing Guards & `--allow-debug-signing` (CLI-Only)

A build is treated as a **release** build when any of the following is true:

- `--release` (or `-r`) is passed to `crorust build`;
- the `crorust deploy` subcommand is used;
- `--store <apple|microsoft|play|sideload>` is used (`--store` always selects the release pipeline).

For release builds, `crorust` refuses to silently fall back to the publicly committed debug certificate, an
ad-hoc identity, or an unsigned DMG/IPA:

| Package format | Release guard | Required credentials |
| :--- | :--- | :--- |
| `apk`, `aab` | Refuses to sign without a production identity | `--pem` or `CRORUST_PEM` |
| `msix` | Refuses to sign without a production identity | `--pem` or `CRORUST_PEM` |
| `dmg` | Refuses to package an unsigned DMG | `--pem` or `CRORUST_PEM` |
| `ipa` | Refuses to package an ad-hoc IPA | `--pem`/`CRORUST_PEM` **and** `--provisioning-profile`/`CRORUST_PROVISIONING_PROFILE` |
| `appimage`, `appdir`, `appbundle`, `exe`, `web` | Not blocked | Optional; see the Linux AppImage OpenPGP signing section |

The error messages name the missing flag or environment variable. In addition, the Android packager refuses to
produce a release APK/AAB when the manifest explicitly sets `android.manifest.application.debuggable = true`.
Delete or comment out that setting (release builds already default `debuggable` to `false`).

```mermaid
flowchart LR
    CLI["crorust build --release<br/>crorust deploy<br/>--store ..."] --> GUARD{"Production signing<br/>identity present?"}
    GUARD -->|"yes"| SIGN["Platform signing pipeline"]
    GUARD -->|"no, without --allow-debug-signing"| FAIL["Hard error with remediation"]
    GUARD -->|"no, with --allow-debug-signing"| DEBUG["Built-in debug / ad-hoc identity"]
    SIGN --> AND["Android APK / AAB<br/>v2 / v3 / v3.1"]
    SIGN --> APPLE["Apple codesign + notarization"]
    SIGN --> WIN["Windows MSIX PKCS#7 + RFC 3161"]
    SIGN --> LIN["Linux AppImage OpenPGP v4"]
```

### 1.1 The CLI-only escape hatch

For local smoke tests and non-production CI builds, pass `--allow-debug-signing`:

```bash
crorust build -p android -a arm64 --release --allow-debug-signing
```

This flag is intentionally **CLI-only**. It is not a `manifest.toml` key; adding
`allow_debug_signing = true` to the manifest is rejected by the strict manifest schema (`deny_unknown_fields`).
That prevents an insecure override from being committed to source control and silently inherited by production
builds. `--allow-debug-signing` falls back to the built-in debug certificate (or ad-hoc signing) and must not be
used for store or customer-facing releases.

### 1.2 CI secret injection

Pass long-lived credentials through environment variables rather than committing PEM files or provisioning
profiles:

```yaml
# Example GitHub Actions step
env:
  CRORUST_PEM: ${{ secrets.CRORUST_PEM }}                                      # raw multi-line PEM
  CRORUST_PROVISIONING_PROFILE: ${{ secrets.CRORUST_PROVISIONING_PROFILE_B64 }} # base64 -w0 output
run: crorust build -p ios -a arm64 --release
```

`CRORUST_PEM` contains the raw PEM text (newlines intact). `CRORUST_PROVISIONING_PROFILE` contains the
Base64-encoded contents of the `.mobileprovision` file; whitespace in the value is stripped before decoding:

```bash
base64 -w0 App.mobileprovision > profile.b64
# Store the contents of profile.b64 in CRORUST_PROVISIONING_PROFILE
```

When both a CLI flag and an environment variable are present, the CLI flag takes precedence. If `--pem` is
provided but the file does not exist, the build fails immediately instead of silently falling back to
`CRORUST_PEM` or the debug key.

### 1.3 Inspecting certificates and exporting the debug identity

```bash
# Inspect a PEM or DER certificate (supports bundles containing multiple certificates)
crorust cert inspect release.pem

# Export the built-in development/debug certificate for local debugging only
crorust cert export-debug --platform android --out debug.pem
crorust cert export-debug --platform windows --out debug.pem
```

`crorust cert inspect` prints the encoding, subject, issuer, serial number, validity window, key algorithm, and
SHA-256/SHA-1 DER fingerprints, without contacting the network. `crorust cert export-debug` exports the built-in
RSA-2048 debug PEM (`--platform` accepts `android` or `windows`). The same publicly known debug identity is
embedded in the workspace; it is never suitable for production signing.

---

## 2. Android: APK Signature Scheme v2 / v3 / v3.1 & Key Rotation

### 2.1 Standard release APK and AAB

```bash
# Release APK signed with your production identity
crorust build -p android -a arm64 --release --pem release.pem

# Android App Bundle for Google Play (--store play implies release and selects .aab)
crorust build -p android --store play --pem release.pem

# Explicit format form if you do not use a store pipeline
crorust build -p android -a arm64 --format aab --release --pem release.pem
```

The APK is signed with APK Signature Scheme v2, v3, and (for supported legacy devices) v1 JAR signing.
AABs receive a JAR v1 signature over the bundle entries.

### 2.2 Signature scheme and RSA-PSS selection

Use `--signing-scheme` on the command line (or `[android.signing] signing_scheme` in `manifest.toml`) to
control which APK Signature Scheme blocks are emitted:

| Value | Behaviour |
| :--- | :--- |
| `auto` | Default. Emits v2 + v3; adds v1 only when `min_sdk < 24`; adds v3.1 when rotating with `rotation_min_sdk >= 33`. |
| `v2-v3` | v2 + v3, never v1 JAR signing. |
| `v1-v2-v3` | Forces v1 JAR signing in addition to v2 + v3 even when `min_sdk >= 24`. |
| `v3-only` | v3 only; requires `min_sdk >= 28`. |
| `v2-only` | Legacy v2 only, no v3 block; cannot be combined with a key-rotation lineage. |

```bash
# Example: v1 + v2 + v3 for an app that still supports API 23
crorust build -p android -a arm64 --release --pem release.pem --signing-scheme v1-v2-v3

# Example: prefer RSA-PSS (0x0101 / 0x0102) for backends that require it
crorust build -p android -a arm64 --release --pem release.pem --rsa-pss
```

`--rsa-pss` (manifest: `rsa_pss = true`) selects RSA-PSS over RSA-PKCS#1 v1.5 for RSA signing keys. It does
not change ECDSA signing. The manifest's `rsa_pss = true` setting is also honoured when the CLI flag is omitted.

### 2.3 v3.1 key rotation (Android 13+ / API >= 33)

Key rotation uses an `apksigner`-compatible **Proof-of-Rotation lineage** file that cryptographically links the
legacy signing certificate to the new signing certificate. Keep the old private key available: it is required to
keep pre-rotation devices (Android <= 12 / API <= 32) able to verify and update the app.

#### Generate the lineage with `apksigner rotate`

Prepare one combined PEM per identity for `crorust` (certificate and private key in the same file) and, for
`apksigner`, a PKCS#8 DER private key plus the certificate:

```bash
# Combined PEMs consumed by crorust --pem and --legacy-v2-signer
cat new.key new.crt > new-signer.pem
cat old.key old.crt > old-signer.pem

# apksigner's --key option expects PKCS#8 DER; --cert accepts PEM or DER
openssl pkcs8 -topk8 -nocrypt -in old.key -outform DER -out old.pk8
openssl pkcs8 -topk8 -nocrypt -in new.key -outform DER -out new.pk8

apksigner rotate --out lineage.bin \
  --old-signer --key old.pk8 --cert old.crt \
  --new-signer --key new.pk8 --cert new.crt
```

If your keys live in Java keystores instead, pass `--ks <file> --ks-key-alias <alias>` (and `--ks-pass` /
`--key-pass` as needed) for each signer:

```bash
apksigner rotate --out lineage.bin \
  --old-signer --ks old.p12 --ks-key-alias old --ks-pass pass:changeit \
  --new-signer --ks new.p12 --ks-key-alias new --ks-pass pass:changeit
```

`apksigner rotate` writes a binary lineage that crorust validates before signing: every link signature must
verify, the new signer's certificate must equal the terminal node of the lineage, and the legacy signer's
certificate must equal the root ancestor.

#### Build the rotated APK

```bash
crorust build -p android -a arm64 --release \
  --pem new-signer.pem \
  --legacy-v2-signer old-signer.pem \
  --lineage lineage.bin \
  --rotation-min-sdk 33
```

With `rotation_min_sdk = 33` (the default for rotation), `crorust` emits:

- a v3.0 block signed by the legacy signer, selected on API 28–32 (with v2 covering older devices);
- a v3.1 block signed by the new signer, carrying the Proof-of-Rotation lineage, selected on Android 13+ (API >= 33);
- a v2 block signed by the legacy signer for pre-API-28 devices;
- v1 JAR signing signed by the legacy signer when the selected scheme includes v1.

The legacy signer is required whenever `min_sdk < rotation_min_sdk`; otherwise crorust fails with an actionable
error because pre-rotation devices would have no valid signature. Setting `--rotation-min-sdk 28` applies the
rotation directly in v3.0 (Android 9+) instead of emitting a v3.1 block; intermediate values 29 through 32 are
rejected. `--signing-scheme v2-only` cannot be combined with a lineage.

The same configuration can live in `manifest.toml`:

```toml
[android.signing]
signing_scheme = "auto"          # "auto" | "v2-v3" | "v1-v2-v3" | "v3-only" | "v2-only"
lineage_path = "signing/rotation.lineage"
legacy_v2_key_path = "signing/legacy-v2.pem"
rotation_min_sdk = 33            # 28 (v3.0 rotation) or >= 33 (v3.1 rotation); default 33
rsa_pss = false                  # true prefers RSA-PSS for RSA v2/v3 blocks
```

Relative `lineage_path` and `legacy_v2_key_path` values are resolved against the project root (unless they already
exist relative to the current working directory). Explicit CLI flags override the manifest values.

#### Verify the rotation

```bash
# Built-in pure-Rust verification (cross-platform, supports pinned SHA-256 & JSON output)
crorust verify rotated.apk --pin-sha256 <CERT_SHA256> --json

# Full verification: v2, v3, and v3.1 (when present) plus certificate details
apksigner verify --verbose --print-certs app.apk

# Android 13+ must select the rotated (new) signer
apksigner verify --verbose --print-certs --min-sdk-version 33 app.apk

# Android <= 12 must still verify with the legacy signer
apksigner verify --verbose --print-certs --max-sdk-version 32 app.apk
```

The `--verbose` output reports separate `Verified using v2 scheme`, `v3 scheme`, and `v3.1 scheme` lines and
lists the signer certificate for each SDK range. crorust's CI helper automates those checks:

```bash
bash scripts/verify-containers/verify_android.sh --expect-v31-rotation rotated.apk
```

### 2.4 AAB validation

```bash
bundletool validate --bundle=app.aab
bundletool dump resources --bundle=app.aab
```

`bundletool validate` checks the bundle structure, manifest, and resource table. `bundletool dump resources`
must produce a non-empty resource table; CI asserts this to catch proto resource-table regressions.

---

## 3. Apple: Developer ID, Notary v2, CloudKit Stapling & iOS Distribution

### 3.1 Create an App Store Connect API key and fetch certificates

`crorust cert` can mint the unified App Store Connect API key JSON and request code-signing certificates without
the legacy `app-store-connect` tool:

```bash
# Convert the downloaded AuthKey_<KEYID>.p8 into the unified API key JSON
crorust cert apple-api-key \
  --issuer-id "11111111-2222-3333-4444-555555555555" \
  --key-id "KEY1234567" \
  --private-key AuthKey.p8 \
  --api-key asc-api-key.json

# Request a Developer ID Application certificate and save the combined key + certificate PEM
crorust cert apple-cert \
  --api-key asc-api-key.json \
  --type developer-id-application \
  --pem dev-id.pem
```

`crorust cert apple-api-key` validates that the `.p8` private key is an ECDSA P-256 PKCS#8 key and writes the
JSON consumed by `--api-key`. `crorust cert apple-cert`:

- generates a PKCS#10 CSR and calls the App Store Connect certificates API;
- uses `--private-key <PATH>` when supplied; otherwise generates a fresh RSA-2048 PKCS#8 key through the host
  `openssl` binary (OpenSSL must be on `PATH`);
- writes the private key plus the issued leaf certificate to the `--pem` destination as a combined PEM suitable
  for `crorust build --pem`.

`--type` accepts the App Store Connect certificate types, including `developer-id-application`,
`developer-id-installer`, `mac-app-distribution`, `mac-installer-distribution`, `ios-distribution`,
`ios-development`, `development`, `distribution`, `mac-app-development`, and `developer-id-k-ext`. Run
`crorust cert apple-cert --help` for the complete list.

### 3.2 macOS release, DMG signing, Notary v2, and CloudKit stapling

```bash
crorust build -p macos -a arm64 --release \
  --pem dev-id.pem \
  --api-key asc-api-key.json
```

For macOS, `--release` defaults to the `.dmg` container. If you need an app bundle instead, pass
`--format appbundle`. Supplying `--api-key` triggers the notarization pipeline:

1. The `.app` is code-signed with the Developer ID identity, hardened runtime, and an Apple RFC 3161 timestamp.
2. For a DMG, the disk image is created and signed with the same identity.
3. The outer artifact (DMG or app bundle) is submitted to Apple's Notary v2 service using a short-lived ES256 JWT
   minted from `asc-api-key.json`.
4. After acceptance, crorust fetches the notarization ticket from Apple CloudKit and staples it into the outer
   artifact; for a DMG the nested `.app` is also stapled without a second upload.

Notarization requires a release build (Hardened Runtime + Developer ID), a signing identity, and network access.
It fails fast if `--api-key` is combined with a debug build, an ad-hoc identity, or `--offline` /
`toolchain.offline = true`.

### 3.3 iOS physical-device distribution IPA

```bash
crorust build -p ios -a arm64 --release \
  --pem ios-dist.pem \
  --provisioning-profile App.mobileprovision
```

For iOS, `--release` defaults to the `.ipa` container. The release guard requires both a signing identity and a
provisioning profile. In CI, inject them as environment variables:

```bash
export CRORUST_PEM="$(cat ios-dist.pem)"
export CRORUST_PROVISIONING_PROFILE="$(base64 -w0 App.mobileprovision)"
crorust build -p ios -a arm64 --release
```

The provisioning profile is embedded as `embedded.mobileprovision` in the app bundle. Its `Entitlements`
dictionary is extracted and its application-identifier wildcard is resolved against the app's
`CFBundleIdentifier`:

- `TEAMID.*` matches any bundle identifier and becomes `TEAMID.<CFBundleIdentifier>`;
- `TEAMID.com.example.*` matches `com.example.foo` (at the dot boundary, not `com.example`) and becomes
  `TEAMID.<CFBundleIdentifier>`;
- any other pattern must match `CFBundleIdentifier` exactly.

The profile's `get-task-allow` entitlement (or `com.apple.security.get-task-allow`) is also used to determine
whether the embedded build is a development build. `--simulator` produces a simulator `.app` bundle rather than
an IPA and never invokes the IPA release guard.

### 3.4 Apple intermediate certificate chain

When the PEM supplied to `--pem` contains only the leaf certificate, crorust automatically completes the chain
using the official Apple intermediate CA certificates embedded in `crorust-apple`:

- `DeveloperIDG2CA` (Developer ID G2);
- `AppleWWDRCAG3`, `AppleWWDRCAG4`, and `AppleWWDRCAG6` (WWDR G3/G4/G6).

Chain completion matches the leaf/intermediate issuer DN together with Authority Key Identifier / Subject Key
Identifier when present, so renewed Apple intermediates with identical subject names remain distinguishable. If
the PEM already includes the intermediate certificates, they are used as supplied and deduplicated.

### 3.5 Apple verification

```bash
# Built-in pure-Rust verification (works on Linux, macOS, and Windows)
crorust verify MyApp.app --pin-sha256 <CERT_SHA256> --json
crorust verify MyApp.dmg --trust-roots apple-roots.pem --json
crorust verify MyApp.ipa --pin-sha256 <CERT_SHA256> --json

# Verify a signed app bundle and a signed DMG (native macOS tools)
/usr/bin/codesign --verify --deep --strict --verbose=4 MyApp.app
/usr/bin/codesign --verify --strict --verbose=4 MyApp.dmg

# Gatekeeper assessment
spctl --assess --type execute --verbose=4 MyApp.app
spctl --assess --type open --context context:primary-signature --verbose=4 MyApp.dmg

# Confirm the CloudKit notarization ticket is stapled
xcrun stapler validate MyApp.app
xcrun stapler validate MyApp.dmg

# For an IPA, verify the embedded app after extracting Payload/
unzip -q MyApp.ipa -d ipa-unpacked
/usr/bin/codesign --verify --deep --strict --verbose=4 ipa-unpacked/Payload/MyApp.app
```

---

## 4. Windows: MSIX Authenticode PKCS#7 & RFC 3161 Timestamping

### 4.1 Publisher DN matching

Windows requires the MSIX manifest's `Identity/@Publisher` attribute to exactly match the signing certificate's
X.500 Subject DN (in Windows `CertNameToStrW(CERT_X500_NAME_STR)` form, for example `CN=Acme Code Signing, O=Acme`).
A package signed with a mismatched publisher fails Windows installation with `0x80073CF0`. `crorust` validates
this before writing the package and returns an error naming both DNs.

Two manifest surfaces matter:

- `[windows.manifest.identity] publisher` is the AppxManifest `Identity/@Publisher`. When omitted, `crorust`
  fills it from the signing certificate's Subject DN, which always matches.
- `[windows] publisher` only seeds the default `Properties/PublisherDisplayName` (the `CN=` value is used). It is
  **not** the value compared with the certificate DN.

For production, prefer omitting `[windows.manifest.identity] publisher` and letting crorust derive it from your
Authenticode certificate, or set it to the exact Windows-formatted Subject DN:

```toml
[windows.manifest.identity]
publisher = "CN=Acme Code Signing, O=Acme"
```

### 4.2 Sign the MSIX with an RFC 3161 timestamp

```bash
crorust build -p windows -a x64 --format msix --release \
  --pem codesign.pem \
  --timestamp-url http://timestamp.digicert.com
```

Windows builds default to the portable `.exe` container; use `--format msix` (or `--store microsoft`) to create
an MSIX package. The MSIX is signed with a PKCS#7 / CMS Authenticode signature (`AppxSignature.p7x`) that covers
the package block map and content types. When `--timestamp-url` is supplied, crorust sends an RFC 3161
`application/timestamp-query` request to the TSA and embeds the returned timestamp token as an unsigned
counter-signature attribute, so the signature remains valid after the leaf certificate expires.

The timestamp URL can also be set in `manifest.toml`; the CLI flag overrides it:

```toml
[windows]
publisher = "CN=Acme"
timestamp_url = "http://timestamp.digicert.com"
```

Offline mode (`--offline` or `toolchain.offline = true`) rejects a configured timestamp authority with an explicit
error because the TSA cannot be contacted. Common public RFC 3161 endpoints include
`http://timestamp.digicert.com` and `http://timestamp.sectigo.com`; fall back to a second endpoint in automation
if the first is transiently unreachable.

### 4.3 Verify Authenticode and the timestamp

```bash
# Built-in pure-Rust verification (works on Linux, macOS, and Windows)
crorust verify MyApp.msix --pin-sha256 <CERT_SHA256> --json
crorust verify MyApp.msix --trust-roots enterprise-roots.pem --json
```

```powershell
$sig = Get-AuthenticodeSignature .\MyApp.msix
$sig.Status
$sig.SignerCertificate.Subject
$sig.TimeStamperCertificate.Subject   # populated only when an RFC 3161 timestamp is present
```

```powershell
# Structured verification (status, signer, and timestamp certificate presence)
signtool verify /pa /v MyApp.msix

# Repository helper used by Tier 3 CI
.\scripts\verify-containers\verify_msix.ps1 -MsixPath .\MyApp.msix -RequireTimestamp
```

The helper checks the OPC manifest and block map, validates `resources.pri` with `MakePri dump` whenever the
package contains one (use `-RequirePri` to require it; default MSIX packages intentionally omit experimental PRI
tables), allows the `UnknownError` status produced by untrusted self-signed development certificates while
rejecting all other unexpected statuses, and asserts the RFC 3161 `TimeStamperCertificate` when
`-RequireTimestamp` is set.

---

## 5. Linux: AppImage OpenPGP v4 ELF Section Signing

### 5.1 Section layout and signing model

Every embedded AppImage runtime stub contains two 16,384-byte (`0x4000`) ELF sections:

- `.sha256_sig`: the ASCII-armored detached OpenPGP v4 signature (Tag 2 binary document signature);
- `.sig_key`: the ASCII-armored OpenPGP v4 public key (Tag 6 public key, Tag 13 user ID, and a Tag 2
  self-certification signature) whose user ID is the signing certificate's subject DN.

Both sections are non-`SHF_ALLOC` `SHT_PROGBITS` sections. They are zeroed during the hashing step, so the
signature commits to the exact bytes of the AppImage with both sections replaced by 16 KiB of zero bytes. The
signed message is the 64-byte lowercase ASCII hex SHA-256 digest of that zeroed image (no trailing newline).
The public key and signature are ASCII-armored, NUL-padded to the full section size.

RSA keys are represented as OpenPGP RSA with SHA-256; ECDSA P-256 uses ECDSA/SHA-256 and ECDSA P-384 uses
ECDSA/SHA-384.

### 5.2 Sign the AppImage

```bash
crorust build -p linux -a x64 --release --pem linux-signer.pem
```

For Linux, `--release` defaults to the `.AppImage` container. AppImage signing is opt-in: without `--pem` (or
`CRORUST_PEM`) the release AppImage is produced with both signature sections cleanly zeroed. Supplying `--pem`
signs the AppImage in place after the SquashFS payload has been assembled. The release guard does not block an
unsigned AppImage, so always pass a signing identity when producing a distributable artifact.

### 5.3 Independent verification with `crorust verify` and GNU `gpg`

Verify the embedded OpenPGP v4 signature directly on any host with `crorust verify`, or use the repository helper with GNU `gpg`:

```bash
# Built-in pure-Rust verification against an armored public key
crorust verify MyApp.AppImage --pgp-key release-pubkey.asc --json

# Full container + GNU gpg verification helper
bash scripts/verify-containers/verify_appimage.sh --expect-signed MyApp.AppImage
```

The script checks the AppImage Type 2 magic, the ELF section properties, that both sections are populated,
recomputes the SHA-256 digest with both sections zeroed, imports `.sig_key`, and runs
`gpg --batch --verify` against `.sha256_sig`. It also verifies the `--appimage-offset` SquashFS superblock,
`unsquashfs -l`, `--appimage-extract` (AppRun present), and a headless `xvfb-run` smoke launch.

To verify manually, extract the two sections using their offsets from `readelf`, compute the canonical digest,
and run `gpg`:

```bash
APPIMAGE=MyApp.AppImage
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

sh_out="$(readelf -SW "$APPIMAGE" | sed 's/\[[ 0-9]*\]//')"
SIG_OFF=$((16#$(echo "$sh_out" | awk '$1 == ".sha256_sig" { print $4 }')))
KEY_OFF=$((16#$(echo "$sh_out" | awk '$1 == ".sig_key" { print $4 }')))

# ASCII-armored payloads, trimming the NUL padding at the end of each 16 KiB section
dd if="$APPIMAGE" bs=1 skip="$KEY_OFF" count=16384 status=none | tr -d '\0' > "$WORK/pub.asc"
dd if="$APPIMAGE" bs=1 skip="$SIG_OFF" count=16384 status=none | tr -d '\0' > "$WORK/sig.asc"

# Canonical SHA-256: hash the image with both signature sections replaced by zero bytes
python3 - "$APPIMAGE" "$SIG_OFF" "$KEY_OFF" "$WORK/digest.txt" <<'PY'
import hashlib, sys
path, sig_off, key_off, out_path = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
spans = sorted([(sig_off, sig_off + 16384), (key_off, key_off + 16384)])
h = hashlib.sha256()
with open(path, "rb") as f:
    pos = 0
    for start, end in spans:
        while pos < start:
            chunk = f.read(min(65536, start - pos))
            if not chunk:
                break
            h.update(chunk)
            pos += len(chunk)
        h.update(b"\x00" * (end - start))
        f.seek(end)
        pos = end
    while True:
        chunk = f.read(65536)
        if not chunk:
            break
        h.update(chunk)
with open(out_path, "w", encoding="ascii") as out:
    out.write(h.hexdigest())
PY

export GNUPGHOME="$WORK/gnupg"
mkdir -p "$GNUPGHOME"
chmod 700 "$GNUPGHOME"
gpg --batch --import "$WORK/pub.asc"
gpg --batch --verify "$WORK/sig.asc" "$WORK/digest.txt"
```

A successful run ends with `gpg: Good signature from ...`. The key is imported into a temporary keyring, so
`gpg` reports an untrusted key warning unless you also certify the key in your own trust store; the
cryptographic verification itself is what matters.
