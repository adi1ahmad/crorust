# Apple Signing, Notary v2, CloudKit Stapling & iOS Distribution

`crorust` signs Mach-O binaries, `.app` bundles, HFSX UDIF `.dmg` disk images, and `.ipa` archives in pure Rust on Linux, macOS, and Windows — and handles App Store Connect API keys, Notary v2, and CloudKit ticket stapling directly.

---

## 1. Create App Store Connect API Key JSON & Request Certificates

```bash
# Convert Apple's AuthKey_<KEYID>.p8 (ECDSA P-256 PKCS#8) to unified JSON
crorust cert apple-api-key \
  --issuer-id "11111111-2222-3333-4444-555555555555" \
  --key-id "KEY1234567" \
  --private-key AuthKey.p8 \
  --api-key asc-api-key.json

# Request a certificate and save combined key + leaf cert PEM
crorust cert apple-cert \
  --api-key asc-api-key.json \
  --type developer-id-application \
  --pem dev-id.pem
```

- Supported `--type` values: `developer-id-application`, `developer-id-installer`, `developer-id-k-ext`, `mac-app-distribution`, `mac-installer-distribution`, `mac-app-development`, `ios-distribution`, `ios-development`, `development`, `distribution`.
- If `--private-key` is omitted on `apple-cert`, `crorust` generates a fresh RSA-2048 PKCS#8 key via host `openssl` (must be on `PATH`).
- **Automatic intermediate CA completion:** If your PEM contains only the leaf certificate, `crorust` automatically completes the chain using embedded Apple intermediate CAs (`DeveloperIDG2CA`, `AppleWWDRCAG3`, `AppleWWDRCAG4`, `AppleWWDRCAG6`).

---

## 2. macOS Release, Signed DMG, Notary v2 & CloudKit Stapling

```bash
crorust build -p macos -a arm64 --release \
  --pem dev-id.pem \
  --api-key asc-api-key.json
```

- `--release` on macOS defaults to `.dmg` (pass `--format appbundle` if you only want `.app`).
- Supplying `--api-key` executes the full notarization pipeline:
  1. Signs `.app` with Developer ID, Hardened Runtime (`v0x20500`), and an Apple RFC 3161 timestamp.
  2. Builds and signs the read-only HFSX (`UDZO`) `.dmg` with the same identity.
  3. Submits the outer artifact to Apple Notary v2 using a short-lived ES256 JWT minted from `asc-api-key.json`.
  4. Fetches the notarization ticket from Apple CloudKit and staples it (`CSSLOT_TICKETSLOT`) into both the outer `.dmg` and nested `.app`.
- **Fail-fast guards:** Notarization refuses debug builds, ad-hoc identities, and `--offline` / `toolchain.offline = true`.
- **Single-arch note:** Universal fat Mach-O (`-a arm64 -a x64`) is not yet implemented; build `-a arm64` and `-a x64` separately.

---

## 3. iOS Physical-Device Release (`.ipa`)

```bash
crorust build -p ios -a arm64 --release \
  --pem ios-dist.pem \
  --provisioning-profile App.mobileprovision
```

In CI, inject both via environment variables:

```bash
export CRORUST_PEM="$(cat ios-dist.pem)"
export CRORUST_PROVISIONING_PROFILE="$(base64 -w0 App.mobileprovision)"
crorust build -p ios -a arm64 --release
```

- `--release` on physical iOS defaults to `.ipa` and requires **both** a signing identity and a provisioning profile.
- Provisioning profile wildcard resolution against `CFBundleIdentifier`:
  - `TEAMID.*` -> matches any bundle ID.
  - `TEAMID.com.example.*` -> matches `com.example.foo` at the dot boundary (not `com.example`).
  - Literal patterns must match `CFBundleIdentifier` exactly.
- `--simulator` produces a simulator `.app` bundle (never `.ipa`) and never triggers the IPA release guard.

---

## 4. Verification Commands

```bash
# Pure-Rust verification on any host OS
crorust verify MyApp.dmg --pin-sha256 <SHA256_HEX> --json
crorust verify MyApp.ipa --pin-sha256 <SHA256_HEX> --json
crorust verify MyApp.app --pin-sha256 <SHA256_HEX> --json

# Native macOS Gatekeeper & stapler verification
/usr/bin/codesign --verify --deep --strict --verbose=4 MyApp.app
/usr/bin/codesign --verify --strict --verbose=4 MyApp.dmg
spctl --assess --type execute --verbose=4 MyApp.app
spctl --assess --type open --context context:primary-signature --verbose=4 MyApp.dmg
xcrun stapler validate MyApp.app
xcrun stapler validate MyApp.dmg
```
