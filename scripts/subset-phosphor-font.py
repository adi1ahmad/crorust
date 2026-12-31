#!/usr/bin/env python3
"""Subset templates/crorust.ruxt/assets/fonts/Phosphor.ttf to only the UiIcon glyphs."""

from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
ICONS_RS = ROOT / "templates/crorust.ruxt/src/ui/icons.rs"
FONT_TTF = ROOT / "templates/crorust.ruxt/assets/fonts/Phosphor.ttf"


def main() -> int:
    source = ICONS_RS.read_text(encoding="utf-8")
    codepoints = sorted(set(re.findall(r"'\\u\{([0-9a-fA-F]+)\}'", source)))
    if not codepoints:
        print(f"ERROR: no Unicode scalars found in {ICONS_RS}", file=sys.stderr)
        return 1

    unicodes = ",".join(f"U+{cp.upper()}" for cp in codepoints)
    before = FONT_TTF.stat().st_size
    tmp_out = FONT_TTF.with_suffix(".subset.ttf")

    cmd = [
        "uvx",
        "--from",
        "fonttools",
        "pyftsubset",
        str(FONT_TTF),
        f"--unicodes={unicodes}",
        f"--output-file={tmp_out}",
        "--no-hinting",
        "--desubroutinize",
    ]
    subprocess.run(cmd, check=True)
    after = tmp_out.stat().st_size
    tmp_out.replace(FONT_TTF)
    print(
        f"Subsetted {FONT_TTF.name}: {len(codepoints)} glyphs, "
        f"{before:,} -> {after:,} bytes ({100.0 * (1.0 - after / before):.1f}% smaller)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
