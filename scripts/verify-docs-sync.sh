#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STATUS=0

if ! python3 "${ROOT}/scripts/sync-docs.py" --check; then
  STATUS=1
fi

CANON_MERMAID="${ROOT}/docs/mermaid-header.html"
MERMAID_COPIES=(
  "crates/crorust/docs/mermaid-header.html"
  "crates/crorust-common/docs/mermaid-header.html"
  "crates/crorust-android/docs/mermaid-header.html"
  "crates/crorust-apple/docs/mermaid-header.html"
  "crates/crorust-windows/docs/mermaid-header.html"
  "crates/crorust-linux/docs/mermaid-header.html"
  "crates/crorust-mvn/docs/mermaid-header.html"
  "templates/crorust.ruxt/docs/mermaid-header.html"
)
for copy in "${MERMAID_COPIES[@]}"; do
  if ! cmp -s "$CANON_MERMAID" "${ROOT}/${copy}"; then
    echo "DRIFT: docs/mermaid-header.html != ${copy}"
    STATUS=1
  fi
done

exit "$STATUS"
