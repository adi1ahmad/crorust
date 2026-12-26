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
CERT_SHA1=""

# Portable process-group timeout helper (stock macOS has no GNU timeout, but always ships python3).
run_with_timeout() {
  local secs="$1"
  shift
  python3 - "$secs" "$@" <<'PY'
import os, signal, subprocess, sys

secs = float(sys.argv[1])
cmd = sys.argv[2:]
proc = subprocess.Popen(cmd, start_new_session=True)
try:
    sys.exit(proc.wait(timeout=secs))
except subprocess.TimeoutExpired:
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(proc.pid, sig)
        except (ProcessLookupError, PermissionError):
            try:
                proc.terminate() if sig == signal.SIGTERM else proc.kill()
            except (ProcessLookupError, PermissionError):
                pass
        try:
            proc.wait(timeout=5)
            break
        except subprocess.TimeoutExpired:
            continue
    sys.exit(124)
PY
}

cleanup() {
  if [ -n "$DISK_DEV" ]; then
    run_with_timeout 20 hdiutil detach "$DISK_DEV" -force >/dev/null 2>&1 || true
    DISK_DEV=""
  fi
  if [ -n "$CERT_SHA1" ]; then
    # Delete by SHA-1 directly from System.keychain instead of `security remove-trusted-cert -d`,
    # which blocks headlessly in SecTrustSettingsRemoveTrustSettings on macOS 15 Sequoia and
    # wedges subsequent trust-settings calls on the same VM.
    run_with_timeout 20 sudo -n security delete-certificate -Z "$CERT_SHA1" /Library/Keychains/System.keychain >/dev/null 2>&1 || true
    CERT_SHA1=""
  fi
}
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM
trap cleanup EXIT

if [ "$PLATFORM" = "macos" ] && [ -f "$DIR/ci-test-signer.crt" ]; then
  CI_CERT="$DIR/ci-test-signer.crt"
  echo "==> Importing ephemeral CI signer cert into System keychain: $CI_CERT"
  # Pre-authorize admin trust-settings edits so headless macOS runners never block on a GUI SecurityAgent prompt.
  run_with_timeout 15 sudo -n security authorizationdb write com.apple.trust-settings.admin allow >/dev/null 2>&1 || true
  CERT_SHA1="$(openssl x509 -in "$CI_CERT" -noout -fingerprint -sha1 | sed -E 's/^.*=//; s/://g')"
  run_with_timeout 20 sudo -n security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "$CI_CERT"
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
run_with_timeout 60 /usr/bin/codesign --verify --deep --strict --verbose=4 "$APP"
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
  run_with_timeout 60 hdiutil verify "$DMG"

  echo "==> Verifying macOS DMG container code signature: $DMG"
  run_with_timeout 60 /usr/bin/codesign --verify --verbose=4 "$DMG"

  echo "==> Attaching Read-Only HFSX DMG & verifying filesystem (fsck_hfs -n) + mounted .app: $DMG"
  ATTACH_OUT="$(run_with_timeout 60 hdiutil attach -readonly -nobrowse "$DMG")"
  echo "$ATTACH_OUT"
  DISK_DEV="$(echo "$ATTACH_OUT" | awk '/Apple_HFS/{print $1; exit}')"
  MOUNT_PT="$(echo "$ATTACH_OUT" | awk -F'\t' '/\/Volumes\//{print $NF; exit}')"
  test -n "$DISK_DEV" || { echo "FAIL: could not determine attached HFSX device node for $DMG" >&2; exit 1; }
  test -n "$MOUNT_PT" && test -d "$MOUNT_PT" || { echo "FAIL: could not determine mountpoint for $DMG" >&2; exit 1; }

  run_with_timeout 60 fsck_hfs -n "$DISK_DEV"

  MOUNTED_APP="$(find "$MOUNT_PT" -maxdepth 1 -type d -name "*.app" -print | awk 'NR==1{print}')"
  test -n "$MOUNTED_APP" && test -d "$MOUNTED_APP" || { echo "FAIL: no .app inside mounted DMG $MOUNT_PT" >&2; exit 1; }
  test -L "$MOUNT_PT/Applications" || { echo "FAIL: missing /Applications symlink inside mounted DMG $MOUNT_PT" >&2; exit 1; }
  run_with_timeout 60 /usr/bin/codesign --verify --deep --strict --verbose=4 "$MOUNTED_APP"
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
