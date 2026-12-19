#!/usr/bin/env bash
# Verifies Android .apk and .aab containers using official Android SDK tools
# (zipalign, apksigner, aapt2) and Google bundletool.
set -euo pipefail

if [ "$#" -lt 1 ]; then
  echo "Usage: $0 <path-to-apk> [path-to-aab] [path-to-bundletool.jar]" >&2
  exit 2
fi

APK="$1"
AAB="${2:-}"
BUNDLETOOL_JAR="${3:-${BUNDLETOOL_JAR:-}}"

test -f "$APK"

# Locate Android SDK build-tools
ANDROID_ROOT="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-/usr/local/lib/android/sdk}}"
BUILD_TOOLS_DIR=$(find "$ANDROID_ROOT/build-tools" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | sort -V | tail -n 1 || true)

if [ -z "$BUILD_TOOLS_DIR" ]; then
  echo "FAIL: Could not locate Android SDK build-tools under '$ANDROID_ROOT/build-tools'" >&2
  exit 1
fi

ZIPALIGN="$BUILD_TOOLS_DIR/zipalign"
APKSIGNER="$BUILD_TOOLS_DIR/apksigner"
AAPT2="$BUILD_TOOLS_DIR/aapt2"

echo "==> Verifying APK alignment (4-byte + 16 KiB page alignment): $APK"
"$ZIPALIGN" -c -P 16 4 "$APK"

echo "==> Verifying APK signature (apksigner): $APK"
"$APKSIGNER" verify --verbose --print-certs "$APK"

echo "==> Verifying AXML & ARSC parsing (aapt2 dump badging + resources): $APK"
"$AAPT2" dump badging "$APK" >/dev/null
"$AAPT2" dump resources "$APK" >/dev/null

# Verify resources.arsc is Stored (uncompressed) for Android 11+ (API >= 30)
ARSC_LINE=$(unzip -lv "$APK" resources.arsc | grep 'resources.arsc' || true)
if ! echo "$ARSC_LINE" | grep -qi 'Stored'; then
  echo "FAIL: resources.arsc must be Stored (uncompressed), got: $ARSC_LINE" >&2
  exit 1
fi

echo "PASS: APK verified ($APK)"

if [ -n "$AAB" ]; then
  test -f "$AAB"
  if [ -n "$BUNDLETOOL_JAR" ] && [ -f "$BUNDLETOOL_JAR" ]; then
    echo "==> Verifying AAB with bundletool validate: $AAB"
    java -jar "$BUNDLETOOL_JAR" validate --bundle="$AAB"
    echo "PASS: AAB verified ($AAB)"
  else
    echo "FAIL: bundletool jar not found at '${BUNDLETOOL_JAR:-<unset>}' for AAB validation" >&2
    exit 1
  fi
fi
