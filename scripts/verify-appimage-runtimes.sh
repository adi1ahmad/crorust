#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
READELF="$(command -v readelf || command -v llvm-readelf || true)"
[[ -n "$READELF" ]] || { echo "FAIL: neither readelf nor llvm-readelf found"; exit 1; }

for arch in x86_64 aarch64; do
  bin="${ROOT}/crates/crorust-linux/assets/runtime-${arch}"
  [[ -f "$bin" ]] || { echo "FAIL: missing $bin"; exit 1; }
  magic="$(od -An -tx1 -j8 -N3 "$bin" | tr -d ' \n')"
  [[ "$magic" == "414902" ]] || { echo "FAIL: $bin missing AI\\x02 magic (got $magic)"; exit 1; }
  if ! "$READELF" -h "$bin" | grep -q 'Type:[[:space:]]*DYN'; then
    echo "FAIL: $bin is not an ET_DYN static-PIE executable"; exit 1
  fi
  if "$READELF" -d "$bin" 2>/dev/null | grep -q '(NEEDED)'; then
    echo "FAIL: $bin is dynamically linked"; exit 1
  fi
  if ! "$READELF" -h "$bin" | grep -Eq '^[[:space:]]*Type:[[:space:]]+DYN([[:space:]]|$)'; then
    echo "FAIL: $bin is not a static-PIE ELF (expected Type: DYN)"; exit 1
  fi
  sh_out="$("$READELF" -SW "$bin" | sed 's/\[[ 0-9]*\]//')"
  for sec in .sha256_sig .sig_key; do
    line="$(echo "$sh_out" | awk -v s="$sec" '$1 == s { print $0 }')"
    [[ -n "$line" ]] || { echo "FAIL: $bin missing section $sec"; exit 1; }
    echo "$line" | awk '{print $2}' | grep -qx 'PROGBITS' || { echo "FAIL: $bin $sec not PROGBITS"; exit 1; }
    echo "$line" | awk '{print $5}' | grep -qi '^0*4000$' || { echo "FAIL: $bin $sec size != 0x4000 (16384)"; exit 1; }
    # Columns after stripping [Nr]: $1=Name $2=Type $3=Addr $4=Off $5=Size $6=ES; Flg is $7 only when non-empty (10 fields total vs 9 when blank)
    if echo "$line" | awk 'NF >= 10 && $7 ~ /A/ { exit 1 }'; then
      :
    else
      echo "FAIL: $bin $sec must not have SHF_ALLOC flag (line: $line)"; exit 1
    fi
  done
  echo "OK: runtime-${arch} verified (AI\\x02, static, 16 KiB non-ALLOC .sha256_sig & .sig_key)"
done
