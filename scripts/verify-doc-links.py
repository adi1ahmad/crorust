#!/usr/bin/env python3
"""Validate every local Markdown file link and #heading-anchor across README.md and docs/**/*.md."""

from __future__ import annotations

import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
HEADING_RE = re.compile(r"^\s{0,3}#{1,6}\s+(.+?)\s*#*\s*$")
LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
INLINE_CODE_RE = re.compile(r"`([^`]*)`")


def github_slug(heading: str) -> str:
    # Strip inline markdown formatting / code backticks for slug generation
    text = INLINE_CODE_RE.sub(r"\1", heading)
    text = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text)
    text = re.sub(r"[*_~]", "", text)
    text = text.strip().lower()
    out: list[str] = []
    for ch in text:
        if ch.isalnum() or ch in ("-", "_"):
            out.append(ch)
        elif ch in (" ", "\t"):
            out.append("-")
    return "".join(out)


def collect_anchors(md_path: Path) -> set[str]:
    anchors: set[str] = set()
    counts: dict[str, int] = {}
    in_fence = False
    fence_marker = ""

    for line in md_path.read_text(encoding="utf-8").splitlines():
        stripped = line.lstrip()
        if stripped.startswith("```") or stripped.startswith("~~~"):
            marker = stripped[:3]
            if not in_fence:
                in_fence = True
                fence_marker = marker
            elif marker == fence_marker:
                in_fence = False
            continue
        if in_fence:
            continue

        m = HEADING_RE.match(line)
        if not m:
            continue
        base = github_slug(m.group(1))
        if not base:
            continue
        idx = counts.get(base, 0)
        counts[base] = idx + 1
        slug = base if idx == 0 else f"{base}-{idx}"
        anchors.add(slug)

    return anchors


def main() -> int:
    doc_files = [
        p
        for p in sorted((REPO_ROOT / "docs").rglob("*.md"))
        if not p.relative_to(REPO_ROOT).parts[:2] in (("docs", "plan"), ("docs", "review"))
    ]
    files = [
        REPO_ROOT / "README.md",
        REPO_ROOT / "AGENTS.md",
        REPO_ROOT / "scripts" / "README.md",
        *doc_files,
        *sorted((REPO_ROOT / "docs" / "articles").glob("*.md")),
        *sorted((REPO_ROOT / "crates").glob("*/README.md")),
        *sorted((REPO_ROOT / "templates").glob("*/README.md")),
        *sorted((REPO_ROOT / ".agents" / "skills").rglob("*.md")),
    ]
    anchor_cache: dict[Path, set[str]] = {}
    errors: list[str] = []

    def get_anchors(path: Path) -> set[str]:
        resolved = path.resolve()
        if resolved not in anchor_cache:
            anchor_cache[resolved] = collect_anchors(resolved)
        return anchor_cache[resolved]

    for md_file in files:
        if not md_file.is_file():
            continue
        in_fence = False
        fence_marker = ""
        for lineno, line in enumerate(md_file.read_text(encoding="utf-8").splitlines(), start=1):
            stripped = line.lstrip()
            if stripped.startswith("```") or stripped.startswith("~~~"):
                marker = stripped[:3]
                if not in_fence:
                    in_fence = True
                    fence_marker = marker
                elif marker == fence_marker:
                    in_fence = False
                continue
            if in_fence:
                continue

            # Ignore inline code spans when scanning for markdown links
            cleaned = INLINE_CODE_RE.sub("", line)
            for match in LINK_RE.finditer(cleaned):
                target = match.group(1)
                if target.startswith("file://"):
                    rel_md = md_file.relative_to(REPO_ROOT)
                    errors.append(f"{rel_md}:{lineno}: forbidden file:// link '{target}'")
                    continue
                if target.startswith(("http://", "https://", "mailto:", "tel:")):
                    continue

                rel_md = md_file.relative_to(REPO_ROOT)
                if target.startswith("#"):
                    anchor = target[1:]
                    if anchor not in get_anchors(md_file):
                        errors.append(f"{rel_md}:{lineno}: broken self-anchor #{anchor}")
                    continue

                path_part, _, anchor = target.partition("#")
                target_path = (
                    (REPO_ROOT / path_part.lstrip("/"))
                    if path_part.startswith("/")
                    else (md_file.parent / path_part)
                ).resolve()

                if not target_path.exists():
                    errors.append(f"{rel_md}:{lineno}: broken file link '{target}'")
                    continue

                if anchor and target_path.is_file() and target_path.suffix.lower() == ".md":
                    if anchor not in get_anchors(target_path):
                        try:
                            rel_target = target_path.relative_to(REPO_ROOT)
                        except ValueError:
                            errors.append(
                                f"{rel_md}:{lineno}: link target '{target}' escapes repository root"
                            )
                            continue
                        errors.append(
                            f"{rel_md}:{lineno}: broken anchor '#{anchor}' in {rel_target}"
                        )

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    print(f"OK: verified local markdown links and anchors across {len(files)} files.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
