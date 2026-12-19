#!/usr/bin/env bash
# Verifies a Linux .AppImage container using real ELF/SquashFS/AppImage runtime checks.
set -euo pipefail

if [ "$#" -lt 1 ]; then
  echo "Usage: $0 <path-to-AppImage>" >&2
  exit 2
fi

APPIMAGE="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
test -f "$APPIMAGE"
chmod +x "$APPIMAGE"

# 1. Verify Type 2 AppImage magic ("AI\x02") at ELF e_ident[8..11]
MAGIC=$(od -An -tx1 -j8 -N3 "$APPIMAGE" | tr -d ' \n')
if [ "$MAGIC" != "414902" ]; then
  echo "FAIL: $APPIMAGE missing AppImage Type 2 magic at e_ident[8..11] (got '$MAGIC')" >&2
  exit 1
fi

# 2. Verify --appimage-offset and little-endian SquashFS v4 superblock ('hsqs')
OFFSET=$("$APPIMAGE" --appimage-offset)
if ! [[ "$OFFSET" =~ ^[0-9]+$ ]] || [ "$OFFSET" -le 0 ]; then
  echo "FAIL: invalid --appimage-offset output: '$OFFSET'" >&2
  exit 1
fi

SQFS_MAGIC=$(od -An -tx1 -j"$OFFSET" -N4 "$APPIMAGE" | tr -d ' \n')
if [ "$SQFS_MAGIC" != "68737173" ]; then
  echo "FAIL: expected little-endian 'hsqs' (68737173) at offset $OFFSET, got '$SQFS_MAGIC'" >&2
  exit 1
fi

if command -v unsquashfs >/dev/null 2>&1; then
  unsquashfs -l -o "$OFFSET" "$APPIMAGE" >/dev/null
fi

# 3. Verify --appimage-extract unpacks AppRun cleanly
WORK_DIR=$(mktemp -d)
trap 'rm -rf "$WORK_DIR"' EXIT
(cd "$WORK_DIR" && "$APPIMAGE" --appimage-extract >/dev/null)
test -e "$WORK_DIR/squashfs-root/AppRun"

# 4. Headless runtime smoke execution (timeout exit 124 = launched and stayed alive)
if command -v xvfb-run >/dev/null 2>&1; then
  set +e
  LIBGL_ALWAYS_SOFTWARE=1 MESA_LOADER_DRIVER_OVERRIDE=llvmpipe \
    timeout 3s xvfb-run -a -s "-screen 0 1024x768x24 +extension GLX" "$APPIMAGE"
  RC=$?
  set -e
  if [ "$RC" -ne 124 ] && [ "$RC" -ne 0 ]; then
    echo "FAIL: AppImage exited abnormally during smoke launch with code $RC" >&2
    exit 1
  fi
fi

echo "PASS: AppImage verified ($APPIMAGE, offset=$OFFSET)"
