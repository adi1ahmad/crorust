#!/usr/bin/env bash
set -euo pipefail
DIST_DIR="${1:?Usage: verify_web.sh <dist_dir>}"
[[ -f "${DIST_DIR}/index.html" ]] || { echo "FAIL: missing index.html"; exit 1; }

# 1. Validate every emitted .wasm binary with wabt's wasm-validate
wasm_count=0
while IFS= read -r -d '' wasm_file; do
  wasm-validate "$wasm_file"
  wasm_count=$((wasm_count + 1))
done < <(find "$DIST_DIR" -name '*.wasm' -print0)
[[ "$wasm_count" -gt 0 ]] || { echo "FAIL: no .wasm files found in $DIST_DIR"; exit 1; }

# 2. Serve dist/ locally on an ephemeral port using an isolated temp dir
WORK_DIR="$(mktemp -d)"
SRV_PID=""
cleanup() {
  if [[ -n "$SRV_PID" ]]; then
    kill "$SRV_PID" 2>/dev/null || true
    wait "$SRV_PID" 2>/dev/null || true
  fi
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"
python3 -m http.server "$PORT" --bind 127.0.0.1 --directory "$DIST_DIR" >"$WORK_DIR/web_srv.log" 2>&1 &
SRV_PID=$!

SERVER_READY=0
for _ in $(seq 1 40); do
  if curl -sSf "http://127.0.0.1:${PORT}/index.html" >/dev/null 2>&1; then
    SERVER_READY=1
    break
  fi
  sleep 0.25
done
if [[ "$SERVER_READY" -ne 1 ]]; then
  echo "FAIL: local HTTP server did not become ready on 127.0.0.1:${PORT}" >&2
  cat "$WORK_DIR/web_srv.log" >&2 || true
  exit 1
fi

# Verify HTTP 200 on index.html and emitted .wasm/.js assets
curl -sSfI "http://127.0.0.1:${PORT}/index.html" >/dev/null
while IFS= read -r -d '' asset_file; do
  rel_path="${asset_file#"$DIST_DIR"/}"
  curl -sSfI "http://127.0.0.1:${PORT}/${rel_path}" >/dev/null
done < <(find "$DIST_DIR" -maxdepth 2 \( -name '*.wasm' -o -name '*.js' \) -print0)

CHROME="$(command -v google-chrome || command -v chromium-browser || command -v chromium || true)"
if [[ -z "$CHROME" ]]; then
  echo "FAIL: headless Chromium/Chrome binary not found in PATH" >&2
  exit 1
fi
"$CHROME" --headless=new --no-sandbox --disable-dev-shm-usage \
  --enable-logging=stderr --v=1 \
  --use-gl=angle --use-angle=swiftshader --enable-unsafe-swiftshader --ignore-gpu-blocklist \
  --virtual-time-budget=8000 --dump-dom "http://127.0.0.1:${PORT}/index.html" >"$WORK_DIR/web_dom.html" 2>"$WORK_DIR/web_err.log"

grep -qi '<canvas' "$WORK_DIR/web_dom.html" || { echo "FAIL: no <canvas> mounted" >&2; cat "$WORK_DIR/web_err.log" >&2; exit 1; }
if grep -qiE 'Uncaught|RuntimeError|CompileError' "$WORK_DIR/web_err.log"; then
  echo "FAIL: uncaught JS/WASM error" >&2; cat "$WORK_DIR/web_err.log" >&2; exit 1
fi
echo "OK: verify_web.sh passed (${wasm_count} valid .wasm files, <canvas> mounted, zero JS/WASM errors)"
