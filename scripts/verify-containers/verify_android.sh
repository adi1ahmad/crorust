#!/usr/bin/env bash
# Verifies Android .apk and .aab containers using official Android SDK tools
# (zipalign, apksigner, aapt2) and Google bundletool.
set -euo pipefail

if [ "$#" -lt 1 ]; then
  echo "Usage: $0 [--expect-v31-rotation] <path-to-apk> [path-to-aab] [path-to-bundletool.jar]" >&2
  exit 2
fi

EXPECT_V31_ROTATION=0
if [ "${1:-}" = "--expect-v31-rotation" ]; then
  EXPECT_V31_ROTATION=1
  shift
fi

if [ "$#" -lt 1 ]; then
  echo "Usage: $0 [--expect-v31-rotation] <path-to-apk> [path-to-aab] [path-to-bundletool.jar]" >&2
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

echo "==> Verifying APK v2 & v3 signatures (apksigner): $APK"
APKSIGNER_OUT="$("$APKSIGNER" verify --verbose --print-certs "$APK")"
echo "$APKSIGNER_OUT"
echo "$APKSIGNER_OUT" | grep -q "Verified using v2 scheme (APK Signature Scheme v2): true" || {
  echo "FAIL: APK missing verified v2 signature" >&2
  exit 1
}
echo "$APKSIGNER_OUT" | grep -q "Verified using v3 scheme (APK Signature Scheme v3): true" || {
  echo "FAIL: APK missing verified v3 signature" >&2
  exit 1
}

if [ "$EXPECT_V31_ROTATION" -eq 1 ]; then
  # The v3.1 block is selected for API >= 33, so verify it through the min-sdk-version 33
  # invocation rather than relying on the default (minSdk=23..MAX_INT) verification output.
  echo "==> Verifying APK v3.1 rotated signer (API >= 33) and legacy signer (API <= 32): $APK"
  V31_OUT="$("$APKSIGNER" verify --verbose --print-certs --min-sdk-version 33 "$APK")"
  echo "$V31_OUT" | grep -q "Verified using v3.1 scheme (APK Signature Scheme v3.1): true" || {
    echo "FAIL: Rotated APK missing verified v3.1 signature on API >= 33" >&2
    exit 1
  }
  "$APKSIGNER" verify --verbose --print-certs --max-sdk-version 32 "$APK" >/dev/null
fi

echo "==> Verifying AXML & ARSC parsing (aapt2 dump badging + resources + configurations + xmltree): $APK"
"$AAPT2" dump badging "$APK" >/dev/null
"$AAPT2" dump resources "$APK" >/dev/null
CONFIGS_OUT="$("$AAPT2" dump configurations "$APK")"
test -n "$CONFIGS_OUT" || { echo "FAIL: aapt2 dump configurations returned empty output" >&2; exit 1; }
"$AAPT2" dump xmltree --file AndroidManifest.xml "$APK" >/dev/null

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
    echo "==> Verifying AAB resource table with bundletool dump resources: $AAB"
    DUMP_RES="$(java -jar "$BUNDLETOOL_JAR" dump resources --bundle="$AAB")"
    test -n "$DUMP_RES" || { echo "FAIL: bundletool dump resources returned empty output" >&2; exit 1; }
    echo "PASS: AAB verified ($AAB)"
  else
    echo "FAIL: bundletool jar not found at '${BUNDLETOOL_JAR:-<unset>}' for AAB validation" >&2
    exit 1
  fi
fi
