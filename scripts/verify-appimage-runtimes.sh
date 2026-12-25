#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
READELF="$(command -v readelf || command -v llvm-readelf || true)"
[[ -n "$READELF" ]] || { echo "FAIL: neither readelf nor llvm-readelf found"; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "FAIL: python3 not found"; exit 1; }

VERSION="$(awk -F'"' '/^version =/{print $2; exit}' "$ROOT/Cargo.toml")"
[[ -n "$VERSION" ]] || { echo "FAIL: could not parse workspace version from Cargo.toml"; exit 1; }

check_runtime() {
  local arch="$1" expected_machine="$2"
  local bin="${ROOT}/crates/crorust-linux/assets/runtime-${arch}"
  [[ -f "$bin" ]] || { echo "FAIL: missing $bin"; exit 1; }

  local magic
  magic="$(od -An -tx1 -j8 -N3 "$bin" | tr -d ' \n')"
  [[ "$magic" == "414902" ]] || { echo "FAIL: $bin missing AI\\x02 magic (got $magic)"; exit 1; }

  local elf_hdr
  elf_hdr="$("$READELF" -h "$bin")"
  if ! grep -Eq '^[[:space:]]*Type:[[:space:]]+DYN([[:space:]]|$)' <<<"$elf_hdr"; then
    echo "FAIL: $bin is not an ET_DYN static-PIE executable"; exit 1
  fi
  if ! grep -Eq "^[[:space:]]*Machine:[[:space:]]+${expected_machine}" <<<"$elf_hdr"; then
    echo "FAIL: $bin wrong ELF Machine (expected ${expected_machine})"; exit 1
  fi
  if "$READELF" -d "$bin" 2>/dev/null | grep -q '(NEEDED)'; then
    echo "FAIL: $bin is dynamically linked"; exit 1
  fi

  if ! grep -aFq "CroRust Clean-Room AppImage Runtime v${VERSION}" "$bin"; then
    echo "FAIL: $bin missing expected runtime version string v${VERSION}"; exit 1
  fi
  if strings "$bin" | grep -Eq '/home/|\.cargo/registry/'; then
    echo "FAIL: $bin embeds machine-local build paths"; exit 1
  fi

  local sh_out
  sh_out="$("$READELF" -SW "$bin" | sed 's/\[[ 0-9]*\]//')"
  for sec in .sha256_sig .sig_key; do
    local line sec_off sec_size
    line="$(echo "$sh_out" | awk -v s="$sec" '$1 == s { print $0 }')"
    [[ -n "$line" ]] || { echo "FAIL: $bin missing section $sec"; exit 1; }
    echo "$line" | awk '{print $2}' | grep -qx 'PROGBITS' || { echo "FAIL: $bin $sec not PROGBITS"; exit 1; }
    sec_off="$(echo "$line" | awk '{print $4}')"
    sec_size="$(echo "$line" | awk '{print $5}')"
    echo "$sec_size" | grep -qi '^0*4000$' || { echo "FAIL: $bin $sec size != 0x4000 (16384)"; exit 1; }
    # Columns after stripping [Nr]: $1=Name $2=Type $3=Addr $4=Off $5=Size $6=ES; Flg is $7 when non-empty (NF >= 10)
    if ! echo "$line" | awk 'NF >= 10 && $7 ~ /A/ { exit 1 }'; then
      echo "FAIL: $bin $sec must not have SHF_ALLOC flag (line: $line)"; exit 1
    fi
    python3 -c '
import sys
path, off_hex, size_hex = sys.argv[1], sys.argv[2], sys.argv[3]
off, size = int(off_hex, 16), int(size_hex, 16)
with open(path, "rb") as f:
    f.seek(off)
    data = f.read(size)
assert len(data) == size, f"truncated section read ({len(data)} != {size})"
if any(b != 0 for b in data):
    sys.exit(f"FAIL: {path} section at 0x{off_hex} is not zero-filled")
' "$bin" "$sec_off" "$sec_size"
  done
  echo "OK: runtime-${arch} verified (v${VERSION}, ${expected_machine}, AI\\x02, static-PIE, zeroed 16 KiB .sha256_sig & .sig_key)"
}

check_runtime x86_64 "Advanced Micro Devices X86-64"
check_runtime aarch64 "AArch64"
