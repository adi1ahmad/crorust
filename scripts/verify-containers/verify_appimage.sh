#!/usr/bin/env bash
# Verifies a Linux .AppImage container using real ELF/SquashFS/AppImage runtime checks.
# Pass --expect-signed to additionally verify the embedded OpenPGP v4 signature with gpg.
# Pass --expect-static for statically linked musl AppImages (verifies zero PT_INTERP/NEEDED
# and runs deterministic `--smoke` execution instead of Xvfb/X11 dlopen launch).
set -euo pipefail

usage() {
  echo "Usage: $0 [--expect-signed] [--expect-static] <path-to-AppImage>" >&2
  exit 2
}

EXPECT_SIGNED=0
EXPECT_STATIC=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --expect-signed)
      EXPECT_SIGNED=1
      shift
      ;;
    --expect-static)
      EXPECT_STATIC=1
      shift
      ;;
    --)
      shift
      break
      ;;
    -*)
      usage
      ;;
    *)
      break
      ;;
  esac
done

if [ "$#" -lt 1 ]; then
  usage
fi

APPIMAGE="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
test -f "$APPIMAGE"
chmod +x "$APPIMAGE"

WORK_DIR="$(mktemp -d)"
CLEANUP_DONE=0
cleanup() {
  if [ "$CLEANUP_DONE" -eq 1 ]; then
    return
  fi
  CLEANUP_DONE=1
  rm -rf "$WORK_DIR"
}
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM
trap cleanup EXIT

# 1. Verify Type 2 AppImage magic ("AI\x02") at ELF e_ident[8..11]
MAGIC=$(od -An -tx1 -j8 -N3 "$APPIMAGE" | tr -d ' \n')
if [ "$MAGIC" != "414902" ]; then
  echo "FAIL: $APPIMAGE missing AppImage Type 2 magic at e_ident[8..11] (got '$MAGIC')" >&2
  exit 1
fi

# 2. Verify 16,384-byte non-ALLOC SHT_PROGBITS .sha256_sig and .sig_key ELF sections
#    (default unsigned --release AppImages must leave both sections cleanly zeroed;
#    --expect-signed requires both sections to be populated with OpenPGP v4 payloads)
READELF="$(command -v readelf || command -v llvm-readelf || true)"
if [ -z "$READELF" ]; then
  echo "FAIL: neither 'readelf' nor 'llvm-readelf' found in PATH (install binutils or llvm)" >&2
  exit 1
fi
sh_out="$("$READELF" -SW "$APPIMAGE" | sed 's/\[[ 0-9]*\]//')"
SIG_OFF=""
KEY_OFF=""
for sec in .sha256_sig .sig_key; do
  line="$(echo "$sh_out" | awk -v s="$sec" '$1 == s { print $0 }')"
  test -n "$line" || { echo "FAIL: $APPIMAGE missing ELF section $sec" >&2; exit 1; }
  echo "$line" | awk '{print $2}' | grep -qx 'PROGBITS' || { echo "FAIL: $APPIMAGE $sec not PROGBITS" >&2; exit 1; }
  echo "$line" | awk '{print $5}' | grep -qi '^0*4000$' || { echo "FAIL: $APPIMAGE $sec size != 0x4000 (16384)" >&2; exit 1; }
  if ! echo "$line" | awk 'NF >= 10 && $7 ~ /A/ { exit 1 }'; then
    echo "FAIL: $APPIMAGE $sec must not have SHF_ALLOC flag (line: $line)" >&2
    exit 1
  fi
  off_hex="$(echo "$line" | awk '{print $4}')"
  off_dec=$((16#${off_hex}))
  if [ "$sec" = ".sha256_sig" ]; then
    SIG_OFF="$off_dec"
  else
    KEY_OFF="$off_dec"
  fi
  nonzero="$(od -v -An -tx1 -j"$off_dec" -N16384 "$APPIMAGE" | tr -d ' \n' | tr -d '0')"
  if [ "$EXPECT_SIGNED" -eq 0 ] && [ -n "$nonzero" ]; then
    echo "FAIL: default unsigned AppImage section $sec must be cleanly zeroed" >&2
    exit 1
  elif [ "$EXPECT_SIGNED" -eq 1 ] && [ -z "$nonzero" ]; then
    echo "FAIL: signed AppImage section $sec must be populated (found all zeroes)" >&2
    exit 1
  fi
done

if [ "$EXPECT_SIGNED" -eq 1 ]; then
  if ! command -v gpg >/dev/null 2>&1; then
    echo "FAIL: required tool 'gpg' not found in PATH for --expect-signed verification" >&2
    exit 1
  fi
  if ! command -v python3 >/dev/null 2>&1; then
    echo "FAIL: required tool 'python3' not found in PATH for --expect-signed digest computation" >&2
    exit 1
  fi

  GNUPGHOME="$WORK_DIR/gnupg"
  export GNUPGHOME
  mkdir -p "$GNUPGHOME"
  chmod 700 "$GNUPGHOME"

  # Extract NUL-trimmed ASCII-armored public key and detached signature from ELF sections.
  dd if="$APPIMAGE" bs=1 skip="$KEY_OFF" count=16384 status=none | tr -d '\0' > "$WORK_DIR/pub.asc"
  dd if="$APPIMAGE" bs=1 skip="$SIG_OFF" count=16384 status=none | tr -d '\0' > "$WORK_DIR/sig.asc"
  test -s "$WORK_DIR/pub.asc" || { echo "FAIL: extracted .sig_key payload is empty" >&2; exit 1; }
  test -s "$WORK_DIR/sig.asc" || { echo "FAIL: extracted .sha256_sig payload is empty" >&2; exit 1; }

  # Compute canonical AppImage SHA-256 hex digest with both 16 KiB sections zeroed.
  python3 - "$APPIMAGE" "$SIG_OFF" "$KEY_OFF" "$WORK_DIR/digest.txt" <<'PY'
import hashlib, sys
path, sig_off, key_off, out_path = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
spans = sorted([(sig_off, sig_off + 16384), (key_off, key_off + 16384)])
h = hashlib.sha256()
with open(path, "rb") as f:
    pos = 0
    for start, end in spans:
        while pos < start:
            chunk = f.read(min(65536, start - pos))
            if not chunk:
                break
            h.update(chunk)
            pos += len(chunk)
        h.update(b"\x00" * (end - start))
        f.seek(end)
        pos = end
    while True:
        chunk = f.read(65536)
        if not chunk:
            break
        h.update(chunk)
with open(out_path, "w", encoding="ascii") as out:
    out.write(h.hexdigest())
PY

  gpg --batch --import "$WORK_DIR/pub.asc"
  gpg --batch --verify "$WORK_DIR/sig.asc" "$WORK_DIR/digest.txt"
  echo "==> OpenPGP v4 AppImage signature verified cleanly via gpg"
fi

# 3. Verify --appimage-offset and little-endian SquashFS v4 superblock ('hsqs')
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

if ! command -v unsquashfs >/dev/null 2>&1; then
  echo "FAIL: required tool 'unsquashfs' not found in PATH (install squashfs-tools)" >&2
  exit 1
fi
unsquashfs -l -o "$OFFSET" "$APPIMAGE" >/dev/null

# 4. Verify --appimage-extract unpacks AppRun cleanly
EXTRACT_DIR="$WORK_DIR/extract"
mkdir -p "$EXTRACT_DIR"
(cd "$EXTRACT_DIR" && "$APPIMAGE" --appimage-extract >/dev/null)
test -e "$EXTRACT_DIR/squashfs-root/AppRun"

# 5. Runtime smoke execution
if [ "$EXPECT_STATIC" -eq 1 ]; then
  # Verify the extracted AppRun payload is a genuinely static ELF binary (no PT_INTERP,
  # zero DT_NEEDED). Static musl binaries (+crt-static) cannot dlopen host X11/Wayland
  # shared libraries (libX11.so.6 / libwayland-client.so.0), so exercise the full Type-2
  # FUSE-free launcher + SquashFS extraction + AppRun forwarding via `--smoke`.
  APP_BIN="$(readlink -f "$EXTRACT_DIR/squashfs-root/AppRun")"
  test -f "$APP_BIN"
  ELF_MAGIC="$(od -An -tx1 -N4 "$APP_BIN" | tr -d ' \n')"
  if [ "$ELF_MAGIC" != "7f454c46" ]; then
    echo "FAIL: --expect-static requires AppRun target to be an ELF binary (got magic '$ELF_MAGIC' at $APP_BIN)" >&2
    exit 1
  fi
  if "$READELF" -lW "$APP_BIN" | awk '$1 == "INTERP" { found=1 } END { exit !found }'; then
    echo "FAIL: --expect-static binary unexpectedly contains a PT_INTERP dynamic linker segment ($APP_BIN)" >&2
    exit 1
  fi
  if "$READELF" -dW "$APP_BIN" 2>/dev/null | grep -q '(NEEDED)'; then
    echo "FAIL: --expect-static binary unexpectedly declares DT_NEEDED shared libraries ($APP_BIN)" >&2
    exit 1
  fi
  SMOKE_OUT="$(timeout --kill-after=10s 10s "$APPIMAGE" --smoke)"
  if [ -z "$SMOKE_OUT" ]; then
    echo "FAIL: static AppImage --smoke produced empty output" >&2
    exit 1
  fi
  echo "==> Static musl AppImage --smoke verified: $SMOKE_OUT"
else
  # Dynamically linked glibc AppImages can dlopen X11/GLX; verify headless GUI launch
  # under Xvfb (timeout exit 124 = launched and stayed alive).
  if ! command -v xvfb-run >/dev/null 2>&1; then
    echo "FAIL: required tool 'xvfb-run' not found in PATH (install xvfb)" >&2
    exit 1
  fi
  set +e
  LIBGL_ALWAYS_SOFTWARE=1 MESA_LOADER_DRIVER_OVERRIDE=llvmpipe \
    timeout --kill-after=10s 3s xvfb-run -a -s "-screen 0 1024x768x24 +extension GLX" "$APPIMAGE"
  RC=$?
  set -e
  if [ "$RC" -ne 124 ] && [ "$RC" -ne 0 ]; then
    echo "FAIL: AppImage exited abnormally during smoke launch with code $RC" >&2
    exit 1
  fi
fi

echo "PASS: AppImage verified ($APPIMAGE, offset=$OFFSET)"
