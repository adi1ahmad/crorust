#!/usr/bin/env bash
set -euo pipefail

if command -v readelf >/dev/null 2>&1; then
    READELF="readelf"
elif command -v llvm-readelf >/dev/null 2>&1; then
    READELF="llvm-readelf"
else
    echo "ERROR: neither readelf nor llvm-readelf found in PATH (required to verify static linking)" >&2
    exit 1
fi

TARGETS=("x86_64-unknown-linux-musl:runtime-x86_64" "aarch64-unknown-linux-musl:runtime-aarch64")

for entry in "${TARGETS[@]}"; do
    IFS=":" read -r target out_name <<< "$entry"
    echo "Building crorust-runtime-stub for $target..."
    CARGO_PROFILE_RELEASE_LTO=fat \
    CARGO_PROFILE_RELEASE_OPT_LEVEL=z \
    CARGO_PROFILE_RELEASE_PANIC=abort \
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 \
    RUSTFLAGS="-C target-feature=+crt-static -C relocation-model=pie -C linker=rust-lld -C linker-flavor=ld.lld" \
        cargo build --release -p crorust-runtime-stub --target "$target"

    if [[ -f ".cache/target/$target/release/crorust-runtime-stub" ]]; then
        src=".cache/target/$target/release/crorust-runtime-stub"
    else
        src="target/$target/release/crorust-runtime-stub"
    fi
    dst="crates/crorust-linux/assets/$out_name"
    cp "$src" "$dst"

    # Stamp AppImage Type 2 magic "AI\x02" into ELF e_ident[8..11] (EI_PAD)
    printf '\x41\x49\x02' | dd of="$dst" bs=1 seek=8 count=3 conv=notrunc status=none
    chmod 0755 "$dst"

    DYNAMIC_OUT=$("$READELF" -d "$dst" 2>/dev/null || true)
    if grep -q "(NEEDED)" <<<"$DYNAMIC_OUT"; then
        echo "ERROR: $dst has dynamic NEEDED dependencies!" >&2
        grep "(NEEDED)" <<<"$DYNAMIC_OUT" >&2
        exit 1
    fi
done
echo "Done: both static-pie musl runtime stubs built and stamped with AI\\x02."
