#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STATUS=0

PAIRS=(
  "docs/overview.md:crates/crorust/docs/overview.md"
  "docs/configuration-guide.md:crates/crorust/docs/configuration-guide.md"
  "docs/devices-and-debugging.md:crates/crorust/docs/devices-and-debugging.md"
  "docs/toolchains-and-sysroots.md:crates/crorust/docs/toolchains-and-sysroots.md"
  "docs/cache-and-ci.md:crates/crorust/docs/cache-and-ci.md"
  "docs/packaging-internals.md:crates/crorust/docs/packaging-internals.md"
  "docs/template-guide.md:crates/crorust/docs/template-guide.md"
  "docs/signing-and-release.md:crates/crorust/docs/signing-and-release.md"
  "docs/crates/crorust-common.md:crates/crorust-common/docs/crorust-common.md"
  "docs/crates/android.md:crates/crorust-android/docs/android.md"
  "docs/crates/apple.md:crates/crorust-apple/docs/apple.md"
  "docs/crates/windows.md:crates/crorust-windows/docs/windows.md"
  "docs/crates/linux.md:crates/crorust-linux/docs/linux.md"
  "docs/crates/mvn.md:crates/crorust-mvn/docs/mvn.md"
)

for pair in "${PAIRS[@]}"; do
  src="${ROOT}/${pair%%:*}"
  dst="${ROOT}/${pair##*:}"
  if ! cmp -s "$src" "$dst"; then
    echo "DRIFT: $pair"
    STATUS=1
  fi
done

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
