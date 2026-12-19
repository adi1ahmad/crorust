#!/usr/bin/env bash
# Verifies macOS (.app, .dmg) and iOS (.app, .ipa) bundles using Apple's native tools.
set -euo pipefail

if [ "$#" -lt 2 ]; then
  echo "Usage: $0 <macos|ios> <artifact-dir>" >&2
  exit 2
fi

PLATFORM="$1"
DIR="$2"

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

echo "==> Verifying code signature (codesign --verify --deep --strict): $APP"
codesign --verify --deep --strict --verbose=2 "$APP"

if [ "$PLATFORM" = "macos" ]; then
  DMG=$(find "$DIR" -maxdepth 2 -type f -name "*.dmg" -print | awk 'NR==1{print}')
  test -n "$DMG"
  echo "==> Verifying macOS DMG structure (hdiutil verify): $DMG"
  hdiutil verify "$DMG"
  echo "PASS: macOS .app and .dmg verified ($DIR)"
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
