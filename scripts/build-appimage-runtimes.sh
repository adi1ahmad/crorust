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

if command -v llvm-objcopy >/dev/null 2>&1; then
    OBJCOPY="llvm-objcopy"
elif command -v objcopy >/dev/null 2>&1; then
    OBJCOPY="objcopy"
else
    echo "ERROR: neither llvm-objcopy nor objcopy found in PATH (required to embed .sha256_sig and .sig_key sections)" >&2
    exit 1
fi

zero16k="$(mktemp)"
aarch64_pie_wrapper="$(mktemp)"
trap 'rm -f "$zero16k" "$aarch64_pie_wrapper"' EXIT
dd if=/dev/zero of="$zero16k" bs=16384 count=1 status=none

# Upstream Rust's aarch64-unknown-linux-musl target spec omits
# `static-position-independent-executables: true` even though rcrt1.o ships in
# the sysroot. This wrapper swaps in the static-PIE CRT objects and passes
# `-static -pie --no-dynamic-linker` so runtime-aarch64 is emitted as ET_DYN.
cat > "$aarch64_pie_wrapper" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
args=()
for a in "$@"; do
    case "$a" in
        */crt1.o) args+=("${a%/crt1.o}/rcrt1.o") ;;
        */crtbegin.o) args+=("${a%/crtbegin.o}/crtbeginS.o") ;;
        */crtend.o) args+=("${a%/crtend.o}/crtendS.o") ;;
        -static) args+=(-static -pie --no-dynamic-linker) ;;
        *) args+=("$a") ;;
    esac
done
exec rust-lld "${args[@]}"
EOF
chmod +x "$aarch64_pie_wrapper"

TARGETS=("x86_64-unknown-linux-musl:runtime-x86_64" "aarch64-unknown-linux-musl:runtime-aarch64")

for entry in "${TARGETS[@]}"; do
    IFS=":" read -r target out_name <<< "$entry"
    echo "Building crorust-runtime-stub for $target..."
    if [[ "$target" == "aarch64-unknown-linux-musl" ]]; then
        linker_flag="-C linker=$aarch64_pie_wrapper -C linker-flavor=ld.lld"
    else
        linker_flag="-C linker=rust-lld -C linker-flavor=ld.lld"
    fi
    CARGO_PROFILE_RELEASE_LTO=fat \
    CARGO_PROFILE_RELEASE_OPT_LEVEL=z \
    CARGO_PROFILE_RELEASE_PANIC=abort \
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 \
    CARGO_PROFILE_RELEASE_STRIP=symbols \
    RUSTFLAGS="-C target-feature=+crt-static -C relocation-model=pie $linker_flag" \
        cargo build --release -p crorust-runtime-stub --target "$target"

    if [[ -f ".cache/target/$target/release/crorust-runtime-stub" ]]; then
        src=".cache/target/$target/release/crorust-runtime-stub"
    else
        src="target/$target/release/crorust-runtime-stub"
    fi
    dst="crates/crorust-linux/assets/$out_name"
    cp "$src" "$dst"

    # Inject 16 KiB non-ALLOC SHT_PROGBITS .sha256_sig and .sig_key sections BEFORE stamping AI\x02,
    # because llvm-objcopy reconstructs the 64-byte ELF header and zeros e_ident[8..15].
    "$OBJCOPY" \
        --add-section .sha256_sig="$zero16k" \
        --set-section-flags .sha256_sig=readonly \
        --add-section .sig_key="$zero16k" \
        --set-section-flags .sig_key=readonly \
        "$dst"

    # Stamp AppImage Type 2 magic "AI\x02" into ELF e_ident[8..11] (EI_PAD)
    printf '\x41\x49\x02' | dd of="$dst" bs=1 seek=8 count=3 conv=notrunc status=none
    chmod 0755 "$dst"

    if ! "$READELF" -h "$dst" | grep -q 'Type:[[:space:]]*DYN'; then
        echo "ERROR: $dst is not an ET_DYN static-PIE executable!" >&2
        "$READELF" -h "$dst" | grep 'Type:' >&2 || true
        exit 1
    fi

    DYNAMIC_OUT=$("$READELF" -d "$dst" 2>/dev/null || true)
    if grep -q "(NEEDED)" <<<"$DYNAMIC_OUT"; then
        echo "ERROR: $dst has dynamic NEEDED dependencies!" >&2
        grep "(NEEDED)" <<<"$DYNAMIC_OUT" >&2
        exit 1
    fi
done
echo "Done: both static-pie musl runtime stubs built with 16 KiB .sha256_sig/.sig_key and stamped with AI\\x02."
