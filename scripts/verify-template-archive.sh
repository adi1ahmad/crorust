#!/usr/bin/env bash
set -euo pipefail

case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) PYTHON="python" ;;
    *) PYTHON="python3" ;;
esac

OUT_DIR="$(cargo build -p crorust --lib --locked --message-format=json | "$PYTHON" -c '
import json, sys
out = ""
for line in sys.stdin:
    try:
        msg = json.loads(line)
    except Exception:
        continue
    if msg.get("reason") == "build-script-executed":
        pkg = msg.get("package_id", "")
        if "crorust " in pkg or "crorust#" in pkg:
            od = msg.get("out_dir", "")
            if od.endswith("/out") or od.endswith("\\out"):
                out = od
sys.stdout.write(out)
')"
OUT_DIR="${OUT_DIR%$'\r'}"

OUT_ARCHIVE="${OUT_DIR}/template.tar.zst"
COMMITTED_ARCHIVE="crates/crorust/assets/template.tar.zst"

test -f "$OUT_ARCHIVE" || { echo "ERROR: generated archive not found at '$OUT_ARCHIVE'" >&2; exit 1; }
test -f "$COMMITTED_ARCHIVE" || { echo "ERROR: committed archive missing at '$COMMITTED_ARCHIVE'" >&2; exit 1; }

if ! cmp -s "$OUT_ARCHIVE" "$COMMITTED_ARCHIVE"; then
    echo "ERROR: $COMMITTED_ARCHIVE is out of sync with templates/minimal!" >&2
    echo "Run: CRORUST_REFRESH_TEMPLATE_ARCHIVE=1 cargo build -p crorust --lib" >&2
    exit 1
fi
echo "OK: $COMMITTED_ARCHIVE matches templates/minimal byte-for-byte."

for live in templates/*/template.toml; do
    test -f "$live" || continue
    id="$("$PYTHON" -c '
import sys
in_tpl = False
with open(sys.argv[1], "r", encoding="utf-8") as f:
    for line in f:
        s = line.strip()
        if s.startswith("[") and s.endswith("]"):
            in_tpl = (s == "[template]")
            continue
        if in_tpl and s.startswith("id") and "=" in s:
            val = s.split("=", 1)[1].strip().strip("\"")
            if val:
                print(val)
                break
' "$live")"
    if [ -z "$id" ]; then
        echo "ERROR: could not parse [template].id from $live" >&2
        exit 1
    fi
    bundled="crates/crorust/assets/template_manifests/${id}.toml"
    if ! cmp -s "$live" "$bundled"; then
        echo "ERROR: $bundled is out of sync with $live!" >&2
        echo "Run: CRORUST_REFRESH_TEMPLATE_ARCHIVE=1 cargo build -p crorust --lib" >&2
        exit 1
    fi
done

# Bidirectional orphan check: ensure no stale manifests exist in crates/crorust/assets/template_manifests/
for bundled in crates/crorust/assets/template_manifests/*.toml; do
    test -f "$bundled" || continue
    bundled_id="$(basename "$bundled" .toml)"
    found=0
    for live in templates/*/template.toml; do
        test -f "$live" || continue
        live_id="$("$PYTHON" -c '
import sys
in_tpl = False
with open(sys.argv[1], "r", encoding="utf-8") as f:
    for line in f:
        s = line.strip()
        if s.startswith("[") and s.endswith("]"):
            in_tpl = (s == "[template]")
            continue
        if in_tpl and s.startswith("id") and "=" in s:
            val = s.split("=", 1)[1].strip().strip("\"")
            if val:
                print(val)
                break
' "$live")"
        if [ "$live_id" = "$bundled_id" ]; then
            found=1
            break
        fi
    done
    if [ "$found" -eq 0 ]; then
        echo "ERROR: orphan bundled template manifest '$bundled' has no matching templates/*/template.toml!" >&2
        exit 1
    fi
done
echo "OK: all bundled template manifests match live templates/*/template.toml."
