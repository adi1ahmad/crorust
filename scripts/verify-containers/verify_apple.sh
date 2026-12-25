#!/usr/bin/env bash
# Verifies macOS (.app, .dmg) and iOS (.app, .ipa) bundles using Apple's native tools.
set -euo pipefail

if [ "$#" -lt 2 ]; then
  echo "Usage: $0 <macos|ios> <artifact-dir>" >&2
  exit 2
fi

PLATFORM="$1"
DIR="$2"

DISK_DEV=""
TMP_KC_DIR=""
TMP_KEYCHAIN=""
CI_CERT=""
ORIG_KEYCHAINS=()

# Portable timeout helper (stock macOS has no GNU timeout, but always ships perl).
run_with_timeout() {
  local secs="$1"
  shift
  perl -e 'my $t = shift; $SIG{ALRM} = sub { exit 124 }; alarm $t; exec @ARGV or exit 127;' "$secs" "$@"
}

cleanup() {
  if [ -n "$DISK_DEV" ]; then
    run_with_timeout 20 hdiutil detach "$DISK_DEV" -force >/dev/null 2>&1 || true
    DISK_DEV=""
  fi
  if [ -n "$CI_CERT" ]; then
    run_with_timeout 20 sudo -n security remove-trusted-cert -d "$CI_CERT" >/dev/null 2>&1 || true
    CI_CERT=""
  fi
  if [ -n "$TMP_KEYCHAIN" ]; then
    if [ "${#ORIG_KEYCHAINS[@]}" -gt 0 ]; then
      run_with_timeout 15 security list-keychains -d user -s "${ORIG_KEYCHAINS[@]}" >/dev/null 2>&1 || true
    fi
    run_with_timeout 15 security delete-keychain "$TMP_KEYCHAIN" >/dev/null 2>&1 || true
    TMP_KEYCHAIN=""
  fi
  if [ -n "$TMP_KC_DIR" ]; then
    rm -rf "$TMP_KC_DIR" >/dev/null 2>&1 || true
    TMP_KC_DIR=""
  fi
}
trap cleanup EXIT

if [ "$PLATFORM" = "macos" ] && [ -f "$DIR/ci-test-signer.crt" ]; then
  CI_CERT="$DIR/ci-test-signer.crt"
  echo "==> Importing ephemeral CI signer cert into temporary keychain: $CI_CERT"
  # Pre-authorize admin trust-settings edits so headless macOS runners never block on a GUI SecurityAgent prompt.
  run_with_timeout 15 sudo -n security authorizationdb write com.apple.trust-settings.admin allow >/dev/null 2>&1 || true
  # macOS BSD mktemp only expands trailing X characters, so allocate a directory.
  TMP_KC_DIR="$(mktemp -d /tmp/crorust-ci-verify.XXXXXX)"
  TMP_KEYCHAIN="$TMP_KC_DIR/verify.keychain-db"
  security create-keychain -p "ci-temp-pass" "$TMP_KEYCHAIN"
  security unlock-keychain -p "ci-temp-pass" "$TMP_KEYCHAIN"
  while IFS= read -r kc; do
    kc="${kc#\"}"
    kc="${kc%\"}"
    [ -n "$kc" ] && ORIG_KEYCHAINS+=("$kc")
  done < <(security list-keychains -d user | sed 's/^[[:space:]]*//')
  security list-keychains -d user -s "$TMP_KEYCHAIN" ${ORIG_KEYCHAINS[@]+"${ORIG_KEYCHAINS[@]}"}
  run_with_timeout 20 sudo -n security add-trusted-cert -d -r trustRoot -k "$TMP_KEYCHAIN" "$CI_CERT"
fi

APP=$(find "$DIR" -maxdepth 2 -type d -name "*.app" -print | awk 'NR==1{print}')
if [ -z "$APP" ]; then
  echo "FAIL: No .app bundle found in $DIR" >&2
  exit 1
fi

if [ "$PLATFORM" = "macos" ]; then
  PLIST="$APP/Contents/Info.plist"
else
  PLIST="$APP/Info.plist"
fi

echo "==> Validating Info.plist: $PLIST"
plutil -lint "$PLIST"

echo "==> Verifying code signature (codesign --verify --deep --strict --verbose=4): $APP"
/usr/bin/codesign --verify --deep --strict --verbose=4 "$APP"
/usr/bin/codesign -d -r - "$APP"
/usr/bin/codesign -d --entitlements :- --der "$APP" >/dev/null 2>&1 || true

if [ "$PLATFORM" = "macos" ]; then
  # Inspect executable name from Info.plist and run deterministic non-GUI --smoke check
  EXE_NAME="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' "$PLIST")"
  EXE_PATH="$APP/Contents/MacOS/$EXE_NAME"
  test -x "$EXE_PATH"
  echo "==> Running deterministic macOS Apple Silicon --smoke execution check: $EXE_PATH --smoke"
  "$EXE_PATH" --smoke

  DMG=$(find "$DIR" -maxdepth 2 -type f -name "*.dmg" -print | awk 'NR==1{print}')
  test -n "$DMG"
  echo "==> Verifying macOS DMG structure (hdiutil verify): $DMG"
  hdiutil verify "$DMG"

  echo "==> Verifying macOS DMG container code signature: $DMG"
  /usr/bin/codesign --verify --verbose=4 "$DMG"

  echo "==> Attaching Read-Only HFSX DMG & verifying filesystem (fsck_hfs -n) + mounted .app: $DMG"
  ATTACH_OUT="$(hdiutil attach -readonly -nobrowse "$DMG")"
  echo "$ATTACH_OUT"
  DISK_DEV="$(echo "$ATTACH_OUT" | awk '/Apple_HFS/{print $1; exit}')"
  MOUNT_PT="$(echo "$ATTACH_OUT" | awk -F'\t' '/\/Volumes\//{print $NF; exit}')"
  test -n "$DISK_DEV" || { echo "FAIL: could not determine attached HFSX device node for $DMG" >&2; exit 1; }
  test -n "$MOUNT_PT" && test -d "$MOUNT_PT" || { echo "FAIL: could not determine mountpoint for $DMG" >&2; exit 1; }

  fsck_hfs -n "$DISK_DEV"

  MOUNTED_APP="$(find "$MOUNT_PT" -maxdepth 1 -type d -name "*.app" -print | awk 'NR==1{print}')"
  test -n "$MOUNTED_APP" && test -d "$MOUNTED_APP" || { echo "FAIL: no .app inside mounted DMG $MOUNT_PT" >&2; exit 1; }
  test -L "$MOUNT_PT/Applications" || { echo "FAIL: missing /Applications symlink inside mounted DMG $MOUNT_PT" >&2; exit 1; }
  /usr/bin/codesign --verify --deep --strict --verbose=4 "$MOUNTED_APP"
  test -x "$MOUNTED_APP/Contents/MacOS/$EXE_NAME" || { echo "FAIL: mounted executable lost +x mode" >&2; exit 1; }

  run_with_timeout 20 hdiutil detach "$DISK_DEV" -force >/dev/null 2>&1 || true
  DISK_DEV=""
  echo "PASS: macOS .app, --smoke execution, HFSX .dmg, and mounted bundle verified ($DIR)"
else
  IPA=$(find "$DIR" -maxdepth 2 -type f -name "*.ipa" -print | awk 'NR==1{print}')
  test -n "$IPA"
  echo "==> Verifying iOS IPA permissions & structure: $IPA"
  python3 - "$IPA" <<'PY'
import plistlib, sys, zipfile
ipa = sys.argv[1]
with zipfile.ZipFile(ipa, "r") as zf:
    infos = zf.infolist()
    app_dirs = {i.filename.split("/")[1] for i in infos if i.filename.startswith("Payload/") and ".app/" in i.filename}
    if not app_dirs:
        raise SystemExit(f"FAIL: {ipa} contains no Payload/*.app/ entries")
    app_dir = next(iter(app_dirs))
    app_name = app_dir.removesuffix(".app")
    plist_entry = f"Payload/{app_dir}/Info.plist"
    if plist_entry in zf.namelist():
        plist_data = plistlib.loads(zf.read(plist_entry))
        exe_name = plist_data.get("CFBundleExecutable", app_name)
    else:
        exe_name = app_name
    exe_entry = f"Payload/{app_dir}/{exe_name}"
    info = zf.getinfo(exe_entry)
    unix_mode = (info.external_attr >> 16) & 0o777
    if (unix_mode & 0o111) == 0:
        raise SystemExit(f"FAIL: {exe_entry} in {ipa} is not executable (mode={oct(unix_mode)})")
    print(f"Verified IPA executable {exe_entry} mode={oct(unix_mode)}")
PY
  echo "PASS: iOS .app and .ipa verified ($DIR)"
fi
