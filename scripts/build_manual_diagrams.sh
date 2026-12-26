#!/usr/bin/env bash
# ==============================================================================
# scripts/build_manual_diagrams.sh
# High-Performance, Incremental Mermaid-to-SVG Compiler for Ruxt Manual
#
# Supports:
#   --check     Verify that all committed SVGs are fresh and valid (for CI)
#   --force     Force recompilation of all diagrams regardless of hash cache
#   --clean     Remove compiled SVGs and hash cache
# ==============================================================================

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIAGRAMS_DIR="$ROOT_DIR/templates/crorust.ruxt/assets/manual/diagrams"
OUTPUT_DIR="$ROOT_DIR/templates/crorust.ruxt/assets/manual/svg"
CACHE_DIR="$ROOT_DIR/.cache/diagrams"
MANIFEST_FILE="$ROOT_DIR/scripts/manual-diagrams.sha256"

hash_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    else
        shasum -a 256 "$1" | awk '{print $1}'
    fi
}

recorded_hash_for() {
    local name="$1"
    local svg="$2"
    local embedded=""
    if [ -f "$svg" ]; then
        embedded="$(sed -nE 's/.*<!-- crorust-mmd-sha256: ([0-9a-f]{64}) -->.*/\1/p' "$svg" | head -n1)"
    fi
    if [ -n "$embedded" ]; then
        echo "$embedded"
        return 0
    fi
    if [ -f "$MANIFEST_FILE" ]; then
        awk -v target="${name}.mmd" '$2 == target {print $1; exit}' "$MANIFEST_FILE"
        return 0
    fi
    if [ -f "$CACHE_DIR/$name.sha256" ]; then
        cat "$CACHE_DIR/$name.sha256"
        return 0
    fi
    echo ""
}

validate_svg() {
    local svg="$1"
    if [ ! -s "$svg" ]; then
        echo "❌ Validation failed: $svg is empty!" >&2
        return 1
    fi
    if ! grep -q "<svg" "$svg" || ! grep -q "</svg>" "$svg"; then
        echo "❌ Validation failed: $svg does not contain valid <svg> root element!" >&2
        return 1
    fi
    if grep -q "Syntax error in graph" "$svg"; then
        echo "❌ Mermaid syntax error detected inside $svg!" >&2
        return 1
    fi
    if grep -q "@keyframes" "$svg"; then
        echo "❌ Rejection: $svg contains @keyframes CSS rules which cannot be rendered by simplecss!" >&2
        return 1
    fi
    if grep -q ":root" "$svg"; then
        echo "❌ Rejection: $svg contains :root CSS selectors which cannot be parsed by simplecss!" >&2
        return 1
    fi
    if grep -q "<foreignObject" "$svg"; then
        echo "❌ Rejection: $svg contains <foreignObject> HTML elements which cannot be rendered by resvg!" >&2
        return 1
    fi
    if ! grep -q "<text" "$svg"; then
        echo "❌ Rejection: $svg does not contain any native <text> elements!" >&2
        return 1
    fi
    if grep -E '<rect[ >]' "$svg" | grep -v 'width=' | grep -q .; then
        echo "❌ Rejection: $svg contains <rect> tags lacking a valid width attribute!" >&2
        return 1
    fi
    return 0
}

CHECK_MODE=false
FORCE_MODE=false

for arg in "$@"; do
    case "$arg" in
        --check) CHECK_MODE=true ;;
        --force) FORCE_MODE=true ;;
        --clean)
            echo "Cleaning SVG output and cache..."
            rm -rf "$OUTPUT_DIR"/*.svg "$CACHE_DIR"
            exit 0
            ;;
        *)
            echo "Unknown argument: $arg"
            echo "Usage: $0 [--check | --force | --clean]"
            exit 1
            ;;
    esac
done

mkdir -p "$OUTPUT_DIR" "$CACHE_DIR"

# 1. Verify Mermaid CLI Availability (not required in --check mode)
MMDC_CMD=""
if [ "$CHECK_MODE" = false ]; then
    if command -v mmdc >/dev/null 2>&1; then
        MMDC_CMD="mmdc"
    elif command -v npx >/dev/null 2>&1; then
        MMDC_CMD="npx -y @mermaid-js/mermaid-cli"
    else
        echo "⚠️  Warning: Neither 'mmdc' nor 'npx' was found."
        echo "   Using pre-existing compiled SVGs in $OUTPUT_DIR without rebuilding."
        exit 0
    fi
fi

echo "=== Ruxt Manual Vector Diagram Pipeline ==="
echo "Source: $DIAGRAMS_DIR"
echo "Target: $OUTPUT_DIR"
if [ "$CHECK_MODE" = true ]; then
    echo "Mode:   --check (zero-tooling SHA-256 + SVG validation)"
else
    echo "Tool:   $MMDC_CMD"
fi
echo ""

STALE_COUNT=0
COMPILED_COUNT=0

CHROME_BIN="$(command -v chromium 2>/dev/null || command -v google-chrome 2>/dev/null || command -v google-chrome-stable 2>/dev/null || command -v chrome 2>/dev/null || true)"

PUPPETEER_CFG="$CACHE_DIR/puppeteer-config.json"
if [ -n "$CHROME_BIN" ]; then
cat << EOF > "$PUPPETEER_CFG"
{
  "executablePath": "$CHROME_BIN",
  "args": ["--no-sandbox", "--disable-setuid-sandbox", "--disable-dev-shm-usage"]
}
EOF
else
cat << 'EOF' > "$PUPPETEER_CFG"
{
  "args": ["--no-sandbox", "--disable-setuid-sandbox", "--disable-dev-shm-usage"]
}
EOF
fi

MERMAID_CFG="$CACHE_DIR/mermaid-config.json"
cat << 'EOF' > "$MERMAID_CFG"
{
  "theme": "dark",
  "htmlLabels": false,
  "flowchart": {
    "htmlLabels": false,
    "useMaxWidth": false,
    "curve": "basis"
  },
  "sequence": {
    "useMaxWidth": false
  },
  "themeVariables": {
    "darkMode": true,
    "background": "transparent",
    "fontFamily": "Inter, system-ui, sans-serif",
    "fontSize": "18px",
    "textColor": "#FFFFFF",
    "primaryTextColor": "#FFFFFF",
    "nodeTextColor": "#FFFFFF",
    "primaryColor": "#1E293B",
    "primaryBorderColor": "#60A5FA",
    "lineColor": "#38BDF8",
    "secondaryColor": "#1E3A8A",
    "tertiaryColor": "#0F172A",
    "clusterBkg": "#0B132B",
    "clusterBorder": "#475569",
    "edgeLabelBackground": "#1E293B"
  }
}
EOF

for mmd in "$DIAGRAMS_DIR"/*.mmd; do
    [ -f "$mmd" ] || continue
    name="$(basename "$mmd" .mmd)"
    svg="$OUTPUT_DIR/$name.svg"
    hash_file="$CACHE_DIR/$name.sha256"

    current_hash="$(hash_file "$mmd")"
    cached_hash="$(recorded_hash_for "$name" "$svg")"

    if [ "$CHECK_MODE" = true ]; then
        if [ ! -f "$svg" ] || [ "$current_hash" != "$cached_hash" ]; then
            echo "❌ [STALE] $name.svg is missing or out-of-date compared to $name.mmd"
            STALE_COUNT=$((STALE_COUNT + 1))
            continue
        fi
        if ! validate_svg "$svg"; then
            STALE_COUNT=$((STALE_COUNT + 1))
        fi
        continue
    fi

    if [ "$FORCE_MODE" = false ] && [ -f "$svg" ] && [ "$current_hash" = "$cached_hash" ]; then
        continue
    fi

    echo "⚙️  Compiling $name.mmd -> $name.svg..."
    $MMDC_CMD \
        -i "$mmd" \
        -o "$svg" \
        -b transparent \
        -p "$PUPPETEER_CFG" \
        -c "$MERMAID_CFG" \
        --quiet

    # Sanitize SVG for strict simplecss / resvg compatibility
    python3 "$ROOT_DIR/scripts/sanitize_svg.py" "$svg" >/dev/null

    # Embed source hash comment for zero-tooling --check verification
    printf '\n<!-- crorust-mmd-sha256: %s -->\n' "$current_hash" >> "$svg"

    validate_svg "$svg" || exit 1

    echo "$current_hash" > "$hash_file"
    COMPILED_COUNT=$((COMPILED_COUNT + 1))
    echo "✓ Generated $name.svg ($(wc -c < "$svg") bytes)"
done

if [ "$CHECK_MODE" = false ] && [ "$COMPILED_COUNT" -gt 0 ]; then
    tmp_manifest="$(mktemp)"
    for mmd in "$DIAGRAMS_DIR"/*.mmd; do
        [ -f "$mmd" ] || continue
        printf '%s  %s\n' "$(hash_file "$mmd")" "$(basename "$mmd")" >> "$tmp_manifest"
    done
    mv "$tmp_manifest" "$MANIFEST_FILE"
fi

if [ "$CHECK_MODE" = true ]; then
    if [ "$STALE_COUNT" -gt 0 ]; then
        echo "❌ CI Check Failed: $STALE_COUNT diagrams need recompilation. Run 'bash scripts/build_manual_diagrams.sh'."
        exit 1
    else
        echo "✅ CI Check Passed: All diagrams are up to date and valid."
        exit 0
    fi
fi

if [ "$COMPILED_COUNT" -eq 0 ]; then
    echo "✨ All diagrams are fresh (cache valid). Nothing to do."
else
    echo "✅ Successfully compiled $COMPILED_COUNT diagram(s)."
fi
