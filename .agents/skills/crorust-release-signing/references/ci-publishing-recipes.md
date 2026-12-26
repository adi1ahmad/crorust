# CI Release & Publishing Recipes

## 1. Secret Injection Rules

1. Never commit `.pem`, `.p8`, `.mobileprovision`, or `asc-api-key.json` files to source control.
2. Never ship `--allow-debug-signing` in a release or publish workflow.
3. Inject secrets via environment variables or `$RUNNER_TEMP` files with `chmod 600`:
   - `CRORUST_PEM`: Raw multi-line PEM text (leaf cert + optional intermediates + private key).
   - `CRORUST_PROVISIONING_PROFILE`: Single-line Base64 (`base64 -w0 App.mobileprovision`).
   - `asc-api-key.json`: Write to `$RUNNER_TEMP/asc-api-key.json` with `chmod 600` and pass `--api-key`.
4. Set `CRORUST_CACHE_DIR: ${{ github.workspace }}/.cache/crorust-tools` so cache paths are identical across Linux, macOS, and Windows runners.

---

## 2. GitHub Actions Release Workflow Examples

### Android Google Play AAB + Post-Build Verification Gate

```yaml
- name: Build & verify Android AAB
  env:
    CRORUST_CACHE_DIR: ${{ github.workspace }}/.cache/crorust-tools
    CRORUST_PEM: ${{ secrets.ANDROID_RELEASE_PEM }}
  run: |
    crorust build -p android --store play
    crorust verify target/crorust/android/arm64/*.aab \
      --pin-sha256 "${{ vars.ANDROID_CERT_SHA256 }}" --json
```

### macOS Developer ID Signed & Notarized DMG

```yaml
- name: Build, notarize, staple & verify macOS DMG
  env:
    CRORUST_CACHE_DIR: ${{ github.workspace }}/.cache/crorust-tools
    CRORUST_PEM: ${{ secrets.APPLE_DEV_ID_PEM }}
    ASC_API_KEY_JSON: ${{ secrets.APPLE_ASC_API_KEY_JSON }}
  run: |
    umask 077
    printf '%s' "$ASC_API_KEY_JSON" > "$RUNNER_TEMP/asc-api-key.json"
    crorust build -p macos -a arm64 --release --api-key "$RUNNER_TEMP/asc-api-key.json"
    rm -f "$RUNNER_TEMP/asc-api-key.json"
    crorust verify target/crorust/macos/arm64/*.dmg \
      --pin-sha256 "${{ vars.APPLE_DEV_ID_SHA256 }}" --json
```

### iOS Distribution IPA

```yaml
- name: Build & verify iOS IPA
  env:
    CRORUST_CACHE_DIR: ${{ github.workspace }}/.cache/crorust-tools
    CRORUST_PEM: ${{ secrets.IOS_DIST_PEM }}
    CRORUST_PROVISIONING_PROFILE: ${{ secrets.IOS_PROVISIONING_PROFILE_B64 }}
  run: |
    crorust build -p ios -a arm64 --release
    crorust verify target/crorust/ios/arm64/*.ipa \
      --pin-sha256 "${{ vars.IOS_DIST_SHA256 }}" --json
```

### Windows MSIX with RFC 3161 Timestamp

```yaml
- name: Build & verify Windows MSIX
  env:
    CRORUST_CACHE_DIR: ${{ github.workspace }}/.cache/crorust-tools
    CRORUST_PEM: ${{ secrets.WINDOWS_CODESIGN_PEM }}
  run: |
    crorust build -p windows --store microsoft --timestamp-url http://timestamp.digicert.com
    crorust verify target/crorust/windows/x64/*.msix \
      --pin-sha256 "${{ vars.WINDOWS_CERT_SHA256 }}" --json
```

### Linux Signed Musl AppImage

```yaml
- name: Build & verify Linux AppImage
  env:
    CRORUST_CACHE_DIR: ${{ github.workspace }}/.cache/crorust-tools
    CRORUST_PEM: ${{ secrets.LINUX_APPIMAGE_PEM }}
  run: |
    crorust build -p linux -a x64 --musl --release
    crorust verify target/crorust/linux/x64/*.AppImage \
      --pgp-key signing/release-pubkey.asc --json
```

---

## 3. Air-Gapped / Enterprise Mirror CI

For isolated networks, pre-stage toolchains or point to an internal mirror in `manifest.toml`:

```toml
[toolchain]
mirror_url = "https://artifactory.internal.corp/crorust-mirrors"
offline = true
```

Generate the exact list of upstream toolchain URLs and SHA-256 hashes to mirror:

```bash
crorust i --emit-sideload-manifest --sideload-out sideload_tools.sh  # Also writes companion sideload_tools.ps1
```
