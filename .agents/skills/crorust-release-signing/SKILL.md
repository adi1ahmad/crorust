---
name: crorust-release-signing
description: >-
  Sign, notarize, staple, verify, and publish production releases with crorust across
  Android (APK v2/v3/v3.1 key rotation, AAB/Play Store), Apple (Developer ID, Notary v2,
  CloudKit stapling, macOS DMG, iOS IPA & .mobileprovision), Windows (MSIX Authenticode
  PKCS#7, Publisher DN, RFC 3161 TSA), and Linux (AppImage OpenPGP v4). Use when handling
  --release signing errors, --pem, CRORUST_PEM, --store, crorust cert, crorust verify, or
  setting up release CI pipelines.
license: AGPL-3.0-only
compatibility: Requires crorust CLI; works on Linux, macOS, and Windows hosts.
metadata:
  author: crorust
  version: "0.0.4"
  homepage: "https://crorust.com"
  repository: "https://github.com/adi1ahmad/crorust"
---

# croRust Release Signing, Notarization & Verification

`crorust` performs pure-Rust cryptographic signing and verification for Android, Apple, Windows, and Linux from any host OS.

## 1. Release Mode & Signing Guard Matrix

Release mode activates whenever you pass `--release` (`-r`), run `crorust deploy`, or pass `--store <play|apple|microsoft|sideload>`.

| Format | Guard Behavior | Required Production Credentials |
| :--- | :--- | :--- |
| `apk`, `aab` | Refuses release without production key | `--pem <PATH>` or `CRORUST_PEM` |
| `msix` | Refuses release without production key | `--pem <PATH>` or `CRORUST_PEM` |
| `dmg` | Refuses unsigned DMG | `--pem <PATH>` or `CRORUST_PEM` |
| `ipa` | Refuses ad-hoc IPA | `--pem`/`CRORUST_PEM` **and** `--provisioning-profile`/`CRORUST_PROVISIONING_PROFILE` |
| `appimage`, `appdir`, `appbundle`, `exe`, `web` | Not blocked | Optional (`--pem` enables AppImage OpenPGP v4 signing) |

- **Smoke-test escape hatch:** Pass `--allow-debug-signing` on the CLI for non-production smoke tests only. It is **CLI-only** (rejected in `manifest.toml`) and must never be used for store or customer releases.
- **Fail-closed precedence:** CLI flags always win over env vars. If `--pem` points to a missing file, `crorust` fails immediately rather than falling back to `CRORUST_PEM` or the debug key.

## 2. Credential Formats & `crorust cert`

- **Combined PEM (`--pem` / `CRORUST_PEM`):** One or more `CERTIFICATE` blocks (leaf first, then intermediates) plus the matching private key (`PRIVATE KEY`, `RSA PRIVATE KEY`, or `EC PRIVATE KEY`; RSA PKCS#1/PKCS#8 or ECDSA P-256/P-384).
- **Provisioning profile (`--provisioning-profile` / `CRORUST_PROVISIONING_PROFILE`):** File path on CLI, or Base64-encoded `.mobileprovision` in env (whitespace stripped).

```bash
crorust cert inspect release.pem                                # Subject, issuer, expiry, SHA-256 fingerprint
crorust cert export-debug --platform android --out debug.pem    # Local debug only (android | windows)
```

## 3. Verifying Packaged Artifacts (`crorust verify`)

Supported extensions: `.apk`, `.aab`, `.msix`, `.AppImage`, `.app`, `.dmg`, `.ipa`.

```bash
crorust verify app.apk                                          # IntegrityOnly (structure & digests)
crorust verify app.apk --pin-sha256 <HEX> --json                # Pin exact signer cert SHA-256
crorust verify app.msix --trust-roots root-ca.pem --json        # Full X.509 chain + expiry + publisher check
crorust verify App.AppImage --pgp-key signing-key.asc           # OpenPGP v4 verification (+ optional --pin-sha256)
```

> `--trust-roots` cannot be combined with `--pin-sha256` or `--pgp-key`.

## 4. Platform & CI Guides (Read On Demand)

- **Android APK v1/v2/v3/v3.1, RSA-PSS, key rotation (`--lineage`), AAB:** [Android Signing](references/android-signing.md)
- **Apple API keys, Developer ID, macOS DMG + Notary v2 + stapling, iOS IPA:** [Apple Signing & Notary](references/apple-signing-and-notary.md)
- **Windows MSIX Publisher DN + RFC 3161 TSA & Linux AppImage OpenPGP v4:** [Windows & Linux Signing](references/windows-linux-signing.md)
- **GitHub Actions secret injection, caching, and `verify --json` gates:** [CI Publishing Recipes](references/ci-publishing-recipes.md)
