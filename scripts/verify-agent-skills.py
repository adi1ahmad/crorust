#!/usr/bin/env python3
"""Validate .agents/skills/* against the agentskills.io spec and crorust CLI/template parity."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SKILLS_ROOT = REPO_ROOT / ".agents" / "skills"

NAME_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
HEADING_RE = re.compile(r"^\s{0,3}#{1,6}\s+(.+?)\s*#*\s*$")
LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
INLINE_CODE_RE = re.compile(r"`([^`]*)`")
CLI_SUBCMD_RE = re.compile(r'#\[clap\(\s*name\s*=\s*"([a-z0-9_-]+)"')
TEMPLATE_ID_RE = re.compile(r'^\s*id\s*=\s*"([a-z0-9_-]+)"', re.MULTILINE)

MAX_NAME_LEN = 64
MAX_DESC_LEN = 1024
MAX_COMPAT_LEN = 500
MAX_SKILL_LINES = 350
WARN_SKILL_LINES = 250

INVISIBLE_CODEPOINTS = {
    0x200B,  # ZERO WIDTH SPACE
    0x200C,  # ZERO WIDTH NON-JOINER
    0x200D,  # ZERO WIDTH JOINER
    0x2060,  # WORD JOINER
    0xFEFF,  # ZERO WIDTH NO-BREAK SPACE / BOM
}


def find_invisible_chars(text: str) -> list[tuple[int, int, str]]:
    hits: list[tuple[int, int, str]] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for col, ch in enumerate(line, start=1):
            cp = ord(ch)
            if cp in INVISIBLE_CODEPOINTS or (0xE0000 <= cp <= 0xE007F):
                hits.append((lineno, col, f"U+{cp:04X}"))
    return hits


def parse_frontmatter(text: str) -> tuple[dict[str, object], str, list[str]]:
    """Parse strict YAML frontmatter subset used by agentskills.io without external deps."""
    errors: list[str] = []
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return {}, text, ["missing opening '---' YAML frontmatter delimiter on line 1"]

    end_idx = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        return {}, text, ["missing closing '---' YAML frontmatter delimiter"]

    fm_lines = lines[1:end_idx]
    body = "\n".join(lines[end_idx + 1 :])
    data: dict[str, object] = {}

    i = 0
    while i < len(fm_lines):
        raw = fm_lines[i]
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        if ":" not in raw or raw.startswith(" "):
            errors.append(f"frontmatter line {i + 2}: unexpected syntax '{raw}'")
            i += 1
            continue

        key, rest = raw.split(":", 1)
        key = key.strip()
        val = rest.strip()

        if val in (">", ">-", "|", "|-"):
            fold = val.startswith(">")
            block_lines: list[str] = []
            i += 1
            while i < len(fm_lines) and (fm_lines[i].startswith("  ") or fm_lines[i].strip() == ""):
                block_lines.append(fm_lines[i].strip())
                i += 1
            joined = " ".join(l for l in block_lines if l) if fold else "\n".join(block_lines).strip()
            data[key] = joined
            continue

        if val == "":
            nested: dict[str, str] = {}
            i += 1
            while i < len(fm_lines) and (fm_lines[i].startswith("  ") or fm_lines[i].strip() == ""):
                sub = fm_lines[i].strip()
                if not sub or sub.startswith("#"):
                    i += 1
                    continue
                if ":" not in sub:
                    errors.append(f"frontmatter line {i + 2}: expected 'key: value' under '{key}'")
                    i += 1
                    continue
                nk, nv = sub.split(":", 1)
                nested[nk.strip()] = nv.strip().strip('"').strip("'")
                i += 1
            data[key] = nested
            continue

        data[key] = val.strip('"').strip("'")
        i += 1

    return data, body, errors


def github_slug(heading: str) -> str:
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
        anchors.add(base if idx == 0 else f"{base}-{idx}")
    return anchors


def validate_skill_dir(skill_dir: Path) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    warnings: list[str] = []
    skill_md = skill_dir / "SKILL.md"
    if not skill_md.is_file():
        return [f"{skill_dir.name}: missing required SKILL.md"], warnings

    text = skill_md.read_text(encoding="utf-8")
    line_count = len(text.splitlines())
    if line_count > MAX_SKILL_LINES:
        errors.append(
            f"{skill_dir.name}/SKILL.md: {line_count} lines exceeds progressive-disclosure cap ({MAX_SKILL_LINES})"
        )
    elif line_count > WARN_SKILL_LINES:
        warnings.append(
            f"{skill_dir.name}/SKILL.md: {line_count} lines exceeds soft target ({WARN_SKILL_LINES})"
        )

    fm, _body, fm_errors = parse_frontmatter(text)
    for err in fm_errors:
        errors.append(f"{skill_dir.name}/SKILL.md: {err}")

    name = fm.get("name")
    if not isinstance(name, str) or not name:
        errors.append(f"{skill_dir.name}/SKILL.md: missing required 'name' field")
    else:
        if len(name) > MAX_NAME_LEN or not NAME_RE.match(name):
            errors.append(
                f"{skill_dir.name}/SKILL.md: invalid name '{name}' (must match ^[a-z0-9]+(-[a-z0-9]+)*$, <= {MAX_NAME_LEN} chars)"
            )
        if name != skill_dir.name:
            errors.append(
                f"{skill_dir.name}/SKILL.md: frontmatter name '{name}' must match directory name '{skill_dir.name}'"
            )

    desc = fm.get("description")
    if not isinstance(desc, str) or not desc.strip():
        errors.append(f"{skill_dir.name}/SKILL.md: missing required 'description' field")
    elif len(desc) > MAX_DESC_LEN:
        errors.append(
            f"{skill_dir.name}/SKILL.md: description length {len(desc)} exceeds {MAX_DESC_LEN} chars"
        )

    compat = fm.get("compatibility")
    if compat is not None:
        if not isinstance(compat, str) or len(compat) > MAX_COMPAT_LEN:
            errors.append(
                f"{skill_dir.name}/SKILL.md: compatibility must be a string <= {MAX_COMPAT_LEN} chars"
            )

    if "allowed-tools" in fm:
        errors.append(
            f"{skill_dir.name}/SKILL.md: omit experimental 'allowed-tools' to preserve cross-harness portability"
        )

    md_files = sorted(skill_dir.rglob("*.md"))
    linked_refs: set[Path] = set()
    anchor_cache: dict[Path, set[str]] = {}

    def get_anchors(p: Path) -> set[str]:
        rp = p.resolve()
        if rp not in anchor_cache:
            anchor_cache[rp] = collect_anchors(rp)
        return anchor_cache[rp]

    for md_file in md_files:
        content = md_file.read_text(encoding="utf-8")
        rel = md_file.relative_to(skill_dir.parent)
        for lineno, col, code in find_invisible_chars(content):
            errors.append(f"{rel}:{lineno}:{col}: forbidden invisible Unicode {code}")

        in_fence = False
        fence_marker = ""
        for lineno, line in enumerate(content.splitlines(), start=1):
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

            cleaned = INLINE_CODE_RE.sub("", line)
            for match in LINK_RE.finditer(cleaned):
                target = match.group(1)
                if target.startswith("file://"):
                    errors.append(f"{rel}:{lineno}: forbidden file:// link '{target}'")
                    continue
                if target.startswith(("http://", "https://", "mailto:", "tel:")):
                    continue
                if target.startswith("#"):
                    anchor = target[1:]
                    if anchor not in get_anchors(md_file):
                        errors.append(f"{rel}:{lineno}: broken self-anchor #{anchor}")
                    continue

                path_part, _, anchor = target.partition("#")
                target_path = (md_file.parent / path_part).resolve()
                if not target_path.exists():
                    errors.append(f"{rel}:{lineno}: broken relative link '{target}'")
                    continue
                if md_file == skill_md:
                    linked_refs.add(target_path)
                if anchor and target_path.is_file() and target_path.suffix.lower() == ".md":
                    if anchor not in get_anchors(target_path):
                        errors.append(f"{rel}:{lineno}: broken anchor '#{anchor}' in {target}")

    refs_dir = skill_dir / "references"
    if refs_dir.is_dir():
        for ref_file in sorted(refs_dir.glob("*.md")):
            if ref_file.resolve() not in linked_refs:
                errors.append(
                    f"{skill_dir.name}: orphan reference '{ref_file.name}' is not linked from SKILL.md"
                )

    return errors, warnings


def verify_cli_and_template_parity(repo_root: Path, skills_root: Path) -> list[str]:
    """Verify core 'crorust' skill mentions all top-level CLI subcommands and template IDs."""
    errors: list[str] = []
    core_dir = skills_root / "crorust"
    if not core_dir.is_dir():
        return ["missing core skill directory '.agents/skills/crorust'"]

    corpus = "\n".join(
        p.read_text(encoding="utf-8") for p in sorted(core_dir.rglob("*.md"))
    )

    cli_rs = repo_root / "crates" / "crorust" / "src" / "cli.rs"
    if cli_rs.is_file():
        cli_text = cli_rs.read_text(encoding="utf-8")
        subcmd_section = cli_text.split("pub enum TemplateCommands")[0]
        for subcmd in sorted(set(CLI_SUBCMD_RE.findall(subcmd_section))):
            token = f"crorust {subcmd}"
            if token not in corpus:
                errors.append(
                    f"CLI parity drift: top-level subcommand `{token}` from cli.rs is not documented in .agents/skills/crorust/"
                )

    templates_dir = repo_root / "templates"
    if templates_dir.is_dir():
        for tmpl_toml in sorted(templates_dir.glob("*/template.toml")):
            m = TEMPLATE_ID_RE.search(tmpl_toml.read_text(encoding="utf-8"))
            if m:
                tid = m.group(1)
                if tid not in corpus:
                    errors.append(
                        f"Template parity drift: template `{tid}` from {tmpl_toml.name} is not documented in .agents/skills/crorust/"
                    )

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate crorust Agent Skills.")
    parser.add_argument("--skills-root", type=Path, default=SKILLS_ROOT)
    parser.add_argument("--skip-parity", action="store_true")
    args = parser.parse_args(argv)

    if not args.skills_root.is_dir():
        print(f"ERROR: skills directory not found: {args.skills_root}", file=sys.stderr)
        return 1

    skill_dirs = sorted(p for p in args.skills_root.iterdir() if p.is_dir())
    if not skill_dirs:
        print(f"ERROR: no skill directories found in {args.skills_root}", file=sys.stderr)
        return 1

    all_errors: list[str] = []
    all_warnings: list[str] = []
    for sdir in skill_dirs:
        errs, warns = validate_skill_dir(sdir)
        all_errors.extend(errs)
        all_warnings.extend(warns)

    if not args.skip_parity:
        all_errors.extend(verify_cli_and_template_parity(REPO_ROOT, args.skills_root))

    for warn in all_warnings:
        print(f"WARNING: {warn}", file=sys.stderr)

    if all_errors:
        for err in all_errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    print(f"OK: validated {len(skill_dirs)} agent skills against agentskills.io spec and repo parity.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
