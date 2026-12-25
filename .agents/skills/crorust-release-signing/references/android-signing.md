# Android Release Signing (APK v1/v2/v3/v3.1, Key Rotation & AAB)

## 1. Standard Release APK & Google Play AAB

```bash
# Signed release APK
crorust build -p android -a arm64 --release --pem release.pem

# Google Play App Bundle (--store play implies --release and selects .aab)
crorust build -p android --store play --pem release.pem

# Explicit AAB without --store
crorust build -p android -a arm64 --format aab --release --pem release.pem
```

> **Release Guard:** The Android packager refuses to build a release APK/AAB if `manifest.toml` explicitly sets `android.manifest.application.debuggable = true`. Remove or comment out that line (release builds default `debuggable` to `false`).

---

## 2. Signature Scheme & RSA-PSS Selection

Pass `--signing-scheme` on the CLI or set `[android.signing] signing_scheme` in `manifest.toml`:

| Scheme | Behavior |
| :--- | :--- |
| `auto` *(default)* | Emits v2 + v3; adds v1 JAR signing only when `min_sdk < 24`; adds v3.1 when rotating with `rotation_min_sdk >= 33`. |
| `v2-v3` | v2 + v3, never v1 JAR signing. |
| `v1-v2-v3` | Forces v1 JAR signing alongside v2 + v3 even when `min_sdk >= 24`. |
| `v3-only` | v3 only (requires `min_sdk >= 28`). |
| `v2-only` | Legacy v2 only; cannot be combined with a key-rotation lineage. |

Pass `--rsa-pss` (or `[android.signing] rsa_pss = true`) to prefer RSA-PSS (`0x0101` / `0x0102`) over RSA-PKCS#1 v1.5 for RSA keys (ECDSA keys are unaffected).

---

## 3. APK Signature Scheme v3.1 Key Rotation (Android 13+ / API >= 33)

Key rotation requires an `apksigner`-compatible **Proof-of-Rotation lineage** file and both the old (legacy) and new combined PEMs so Android <= 12 devices can still verify updates.

### Step 1: Prepare Combined PEMs & Generate `lineage.bin`

```bash
cat new.key new.crt > new-signer.pem
cat old.key old.crt > old-signer.pem

# apksigner expects PKCS#8 DER private keys
openssl pkcs8 -topk8 -nocrypt -in old.key -outform DER -out old.pk8
openssl pkcs8 -topk8 -nocrypt -in new.key -outform DER -out new.pk8

apksigner rotate --out lineage.bin \
  --old-signer --key old.pk8 --cert old.crt \
  --new-signer --key new.pk8 --cert new.crt
```

### Step 2: Build the Rotated APK

```bash
crorust build -p android -a arm64 --release \
  --pem new-signer.pem \
  --legacy-v2-signer old-signer.pem \
  --lineage lineage.bin \
  --rotation-min-sdk 33
```

Equivalent `manifest.toml` config (CLI flags override these):

```toml
[android.signing]
signing_scheme = "auto"
lineage_path = "signing/lineage.bin"
legacy_v2_key_path = "signing/old-signer.pem"
rotation_min_sdk = 33       # 28 (v3.0 rotation) or >= 33 (v3.1 rotation); 29..=32 rejected
rsa_pss = false
```

- `--legacy-v2-signer` is required whenever `min_sdk < rotation_min_sdk`.
- `crorust` validates every link in `lineage.bin` before signing (terminal node == new cert, root ancestor == legacy cert).

---

## 4. Verification Commands

```bash
# Pure-Rust verification on any host OS
crorust verify app-release.apk --pin-sha256 <SHA256_HEX> --json
crorust verify app-release.aab --pin-sha256 <SHA256_HEX> --json

# Native Android SDK verification (optional)
apksigner verify --verbose --print-certs app-release.apk
apksigner verify --verbose --print-certs --min-sdk-version 33 app-release.apk
apksigner verify --verbose --print-certs --max-sdk-version 32 app-release.apk
bundletool validate --bundle=app-release.aab
bundletool dump resources --bundle=app-release.aab
```
