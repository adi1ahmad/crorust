#!/usr/bin/env python3
"""Verify workspace-wide Rust architectural and hygiene invariants.

Enforces ADR-0007 / ADR-0010 / Invariants 31, 42, and 44:
1. Zero production calls to `std::env::set_var` / `std::env::remove_var` in `crates/*/src/**`.
2. Zero production calls to `std::env::var` / `std::env::var_os` in Tier 2 pure-Rust crates
   (`crates/crorust-{path-policy,common,android,apple,windows,linux,mvn}/src/**`).
3. Zero calls to `ProgressDrawTarget::stdout` in `crates/crorust/src/**`.
"""

from pathlib import Path
import re
import sys

REPO_ROOT = Path(__file__).resolve().parents[1]

TIER2_CRATES = (
    "crorust-path-policy",
    "crorust-common",
    "crorust-android",
    "crorust-apple",
    "crorust-windows",
    "crorust-linux",
    "crorust-mvn",
)

ENV_MUTATION_RE = re.compile(
    r"\b(?:std::)?env::(?:set_var|remove_var)\s*\(|\buse\s+std::env::(?:\{[^}]*\b(?:set_var|remove_var)\b[^}]*\}|(?:set_var|remove_var)\b)"
)
ENV_READ_RE = re.compile(r"\b(?:std::)?env::(?:var|var_os|vars|vars_os)\s*\(")
PROGRESS_STDOUT_RE = re.compile(r"\bProgressDrawTarget::stdout\s*\(")
CFG_TEST_RE = re.compile(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]")


def strip_comments_and_strings(text: str) -> str:
    """Replace Rust comments and string literals with spaces while preserving newlines and braces."""
    out = []
    i = 0
    n = len(text)
    block_comment_depth = 0
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""

        if block_comment_depth > 0:
            if ch == "/" and nxt == "*":
                block_comment_depth += 1
                out.append("  ")
                i += 2
            elif ch == "*" and nxt == "/":
                block_comment_depth -= 1
                out.append("  ")
                i += 2
            elif ch == "\n":
                out.append("\n")
                i += 1
            else:
                out.append(" ")
                i += 1
            continue

        # Line comment
        if ch == "/" and nxt == "/":
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue

        # Block comment
        if ch == "/" and nxt == "*":
            block_comment_depth = 1
            out.append("  ")
            i += 2
            continue

        # Raw string literal: r#"..."# or br#"..."#
        if (ch == "r" or (ch == "b" and nxt == "r")) and i + 1 < n:
            start = i + (2 if ch == "b" else 1)
            hashes = 0
            j = start
            while j < n and text[j] == "#":
                hashes += 1
                j += 1
            if j < n and text[j] == '"':
                out.append(" " * (j - i + 1))
                i = j + 1
                closing = '"' + ("#" * hashes)
                while i < n:
                    if text.startswith(closing, i):
                        out.append(" " * len(closing))
                        i += len(closing)
                        break
                    out.append("\n" if text[i] == "\n" else " ")
                    i += 1
                continue

        # Normal or byte string literal
        if ch == '"' or (ch == "b" and nxt == '"'):
            if ch == "b":
                out.append("  ")
                i += 2
            else:
                out.append(" ")
                i += 1
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    out.append("  ")
                    i += 2
                elif text[i] == '"':
                    out.append(" ")
                    i += 1
                    break
                else:
                    out.append("\n" if text[i] == "\n" else " ")
                    i += 1
            continue

        # Character or byte-character literal: 'x', '\n', '\x7f', '\u{...}', b'{'
        if ch == "'" or (ch == "b" and nxt == "'"):
            start = i + 2 if ch == "b" else i + 1
            if start < n and text[start] == "\\":
                end = start + 2
                while end < n and text[end] not in ("'", "\n"):
                    end += 1
                if end < n and text[end] == "'":
                    out.append(" " * (end - i + 1))
                    i = end + 1
                    continue
            elif start + 1 < n and text[start] not in ("'", "\n") and text[start + 1] == "'":
                out.append(" " * (start + 2 - i))
                i = start + 2
                continue

        out.append(ch)
        i += 1
    return "".join(out)


def production_lines(path: Path) -> list[tuple[int, str]]:
    """Return (1-based line_no, cleaned_line) pairs outside #[cfg(test)] blocks."""
    raw = path.read_text(encoding="utf-8")
    cleaned = strip_comments_and_strings(raw)
    lines = cleaned.splitlines()

    result = []
    pending_cfg_test = False
    in_test_block = False
    test_brace_depth = 0

    for lineno, line in enumerate(lines, start=1):
        if in_test_block:
            test_brace_depth += line.count("{") - line.count("}")
            if test_brace_depth <= 0:
                in_test_block = False
                test_brace_depth = 0
            continue

        if CFG_TEST_RE.search(line):
            pending_cfg_test = True
            opens = line.count("{")
            closes = line.count("}")
            if opens > 0:
                depth = opens - closes
                if depth > 0:
                    in_test_block = True
                    test_brace_depth = depth
                pending_cfg_test = False
            continue

        if pending_cfg_test:
            stripped = line.strip()
            if not stripped or stripped.startswith("#["):
                continue
            opens = line.count("{")
            closes = line.count("}")
            if opens > 0:
                depth = opens - closes
                if depth > 0:
                    in_test_block = True
                    test_brace_depth = depth
                pending_cfg_test = False
                continue
            if ";" in stripped:
                # e.g. `#[cfg(test)] mod tests;` or `#[cfg(test)] use ...;`
                pending_cfg_test = False
                continue
            # Multi-line signature before `{`, stay pending
            continue

        result.append((lineno, line))

    return result


def check_workspace(repo_root: Path = REPO_ROOT) -> list[str]:
    violations: list[str] = []

    crates_dir = repo_root / "crates"
    for rs_file in sorted(crates_dir.glob("*/src/**/*.rs")):
        rel = rs_file.relative_to(repo_root).as_posix()
        crate_name = rs_file.relative_to(crates_dir).parts[0]
        is_tier2 = crate_name in TIER2_CRATES
        is_cli_crate = crate_name == "crorust"

        for lineno, line in production_lines(rs_file):
            if ENV_MUTATION_RE.search(line):
                violations.append(
                    f"{rel}:{lineno}: forbidden production std::env::set_var/remove_var call (ADR-0007)"
                )
            if is_tier2 and ENV_READ_RE.search(line):
                violations.append(
                    f"{rel}:{lineno}: forbidden production std::env::var/var_os call in Tier 2 crate '{crate_name}' (Invariant 42)"
                )
            if is_cli_crate and PROGRESS_STDOUT_RE.search(line):
                violations.append(
                    f"{rel}:{lineno}: forbidden ProgressDrawTarget::stdout call in crates/crorust (Invariant 44)"
                )

    return violations


def main() -> int:
    violations = check_workspace(REPO_ROOT)
    if violations:
        print("FAIL: Workspace invariant violations detected:", file=sys.stderr)
        for v in violations:
            print(f"  - {v}", file=sys.stderr)
        return 1
    print("OK: Workspace invariants verified (0 env mutations, 0 Tier-2 env reads, 0 ProgressDrawTarget::stdout calls)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
