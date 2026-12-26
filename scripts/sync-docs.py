#!/usr/bin/env python3
"""Synchronize canonical docs/ files into crates/*/docs/ Rustdoc mirrors.

Rewrites relative Markdown links (e.g., `./configuration-guide.md`, `../...`)
into absolute GitHub repository URLs so `cargo doc` never emits broken relative
link warnings when embedding these files via `#![doc = include_str!(...)]`.

Usage:
  python3 scripts/sync-docs.py          # Sync all 17 pairs
  python3 scripts/sync-docs.py --check  # Verify mirrors are in sync & no unmapped docs (CI mode)
"""

from __future__ import annotations

import argparse
import os
import posixpath
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
GITHUB_BLOB_BASE = "https://github.com/adi1ahmad/crorust/blob/main"
GITHUB_TREE_BASE = "https://github.com/adi1ahmad/crorust/tree/main"

PAIRS: list[tuple[str, str]] = [
    ("docs/overview.md", "crates/crorust/docs/overview.md"),
    ("docs/configuration-guide.md", "crates/crorust/docs/configuration-guide.md"),
    ("docs/devices-and-debugging.md", "crates/crorust/docs/devices-and-debugging.md"),
    ("docs/toolchains-and-sysroots.md", "crates/crorust/docs/toolchains-and-sysroots.md"),
    ("docs/cache-and-ci.md", "crates/crorust/docs/cache-and-ci.md"),
    ("docs/packaging-internals.md", "crates/crorust/docs/packaging-internals.md"),
    ("docs/template-guide.md", "crates/crorust/docs/template-guide.md"),
    ("docs/signing-and-release.md", "crates/crorust/docs/signing-and-release.md"),
    ("docs/agent-skills.md", "crates/crorust/docs/agent-skills.md"),
    ("docs/crates/crorust.md", "crates/crorust/docs/crorust.md"),
    ("docs/crates/cargo-and-toolchains.md", "crates/crorust/docs/cargo-and-toolchains.md"),
    ("docs/crates/crorust-common.md", "crates/crorust-common/docs/crorust-common.md"),
    ("docs/crates/android.md", "crates/crorust-android/docs/android.md"),
    ("docs/crates/apple.md", "crates/crorust-apple/docs/apple.md"),
    ("docs/crates/windows.md", "crates/crorust-windows/docs/windows.md"),
    ("docs/crates/linux.md", "crates/crorust-linux/docs/linux.md"),
    ("docs/crates/mvn.md", "crates/crorust-mvn/docs/mvn.md"),
]

# Markdown files under docs/*.md or docs/crates/*.md that are intentionally not mirrored
# into crates/*/docs/ (keep empty unless a file is explicitly exempted).
EXCLUDED_DOCS: set[str] = set()

LINK_RE = re.compile(r"(!?\[[^\]]*\])\(([^)\s]+)(\s+\"[^\"]*\")?\)")


def rewrite_links(content: str, src_rel: str) -> str:
    src_dir = posixpath.dirname(src_rel)
    out_lines: list[str] = []
    in_fence = False
    fence_char = ""

    for line in content.splitlines(keepends=True):
        stripped = line.lstrip()
        if stripped.startswith("```") or stripped.startswith("~~~"):
            ch = stripped[:3]
            if not in_fence:
                in_fence = True
                fence_char = ch
            elif ch == fence_char:
                in_fence = False
            out_lines.append(line)
            continue

        if in_fence:
            out_lines.append(line)
            continue

        def _replace(match: re.Match[str]) -> str:
            prefix, target, title = match.group(1), match.group(2), match.group(3) or ""
            if (
                target.startswith(("http://", "https://", "mailto:", "#", "<"))
                or target.startswith("crate::")
            ):
                return match.group(0)

            path_part, sep, anchor = target.partition("#")
            if path_part.startswith("/"):
                repo_rel = path_part.lstrip("/")
            else:
                repo_rel = posixpath.normpath(posixpath.join(src_dir, path_part))

            resolved_fs = REPO_ROOT / repo_rel
            base = GITHUB_TREE_BASE if resolved_fs.is_dir() else GITHUB_BLOB_BASE
            new_target = f"{base}/{repo_rel}{sep}{anchor}"
            return f"{prefix}({new_target}{title})"

        out_lines.append(LINK_RE.sub(_replace, line))

    return "".join(out_lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Sync docs/ into crates/*/docs/ mirrors.")
    parser.add_argument("--check", action="store_true", help="Check for drift without modifying files.")
    args = parser.parse_args()

    status = 0

    mapped_sources = {src_rel for src_rel, _ in PAIRS}
    discovered_docs = sorted(
        p.relative_to(REPO_ROOT).as_posix()
        for pattern in ("docs/*.md", "docs/crates/*.md")
        for p in REPO_ROOT.glob(pattern)
        if p.is_file()
    )
    unmapped = [
        rel for rel in discovered_docs
        if rel not in mapped_sources and rel not in EXCLUDED_DOCS
    ]
    for rel in unmapped:
        print(
            f"UNMAPPED DOC: {rel} is not listed in PAIRS or EXCLUDED_DOCS in scripts/sync-docs.py",
            file=sys.stderr,
        )
        status = 1

    for src_rel, dst_rel in PAIRS:
        src_path = REPO_ROOT / src_rel
        dst_path = REPO_ROOT / dst_rel
        if not src_path.is_file():
            print(f"MISSING SOURCE: {src_rel}", file=sys.stderr)
            status = 1
            continue

        expected = rewrite_links(src_path.read_text(encoding="utf-8"), src_rel)
        current = dst_path.read_text(encoding="utf-8") if dst_path.is_file() else None

        if args.check:
            if current != expected:
                print(f"DRIFT: {src_rel} -> {dst_rel}")
                status = 1
        else:
            if current != expected:
                dst_path.parent.mkdir(parents=True, exist_ok=True)
                dst_path.write_text(expected, encoding="utf-8")
                print(f"SYNCED: {src_rel} -> {dst_rel}")

    return status


if __name__ == "__main__":
    raise SystemExit(main())
