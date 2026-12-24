#!/usr/bin/env bash
set -euo pipefail

case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) PYTHON="python" ;;
    *) PYTHON="python3" ;;
esac

OUT_DIR="$(cargo build -p crorust --lib --message-format=json | "$PYTHON" -c '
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

for pair in \
  "minimal:templates/minimal/template.toml" \
  "showcase:templates/crorust.ruxt/template.toml" \
  "bevy:templates/bevy/template.toml" \
  "slint:templates/slint/template.toml" \
  "gpui:templates/gpui/template.toml" \
  "iced:templates/iced/template.toml" \
  "dioxus:templates/dioxus/template.toml"; do
    id="${pair%%:*}"
    live="${pair##*:}"
    bundled="crates/crorust/assets/template_manifests/${id}.toml"
    if ! cmp -s "$live" "$bundled"; then
        echo "ERROR: $bundled is out of sync with $live!" >&2
        echo "Run: CRORUST_REFRESH_TEMPLATE_ARCHIVE=1 cargo build -p crorust --lib" >&2
        exit 1
    fi
done
echo "OK: all bundled template manifests match live templates/*/template.toml."
