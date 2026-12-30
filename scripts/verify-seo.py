#!/usr/bin/env python3
"""Verify SEO, backlink, template-parity, and agent-discoverability invariants."""

from __future__ import annotations

import json
import re
import struct
import sys
import tomllib
import xml.etree.ElementTree as ET
from pathlib import Path

BANNED_STALE_CLI_STRINGS = (
    "--non-interactive",
    "--check",
    "--apk",
    "--msix",
    "--dmg",
    "--appimage",
    "cert generate",
    "cache --stats",
    "cache --clean",
    "--platform apple",
)

BANNED_HYPE_PHRASES = (
    "revolutionary",
    "game-changing",
    "groundbreaking",
    "blazing-fast",
    "seamless",
    "effortless",
    "delve into",
    "tapestry",
    "testament",
    "beacon",
    "supercharge",
    "in today's fast-paced",
    "at its core",
    "without fluff",
    "30-second architecture summary",
    "in 30 seconds",
)

ROBOT_TAG_RE = re.compile(
    r"\[(?:\d+\.\d+\s*·\s*[A-Z0-9 /&,+-]+|[A-Z][A-Z0-9-]{1,}(?:\s+[A-Z0-9/&,+%-]+){1,4})\](?!\()"
)

INVISIBLE_CHARS = (
    "\u200b",  # zero-width space
    "\u200c",  # zero-width non-joiner
    "\u200d",  # zero-width joiner
    "\u2060",  # word joiner
    "\ufeff",  # BOM / ZWNBSP
    "\u00ad",  # soft hyphen
)

ECOSYSTEM_DOMAINS = (
    "https://crorust.com/",
    "https://crates.io/crates/crorust",
    "https://docs.rs/crorust",
    "https://github.com/adi1ahmad/crorust",
)

MAX_LLMS_TXT_LINES = 120
MAX_LLMS_TXT_BYTES = 8192
MAX_CRATES_IO_KEYWORDS = 5
MAX_CRATES_IO_KEYWORD_LEN = 20
EXPECTED_OG_CARD_DIMS = (1200, 630)


def discover_template_ids(repo_root: Path) -> list[str]:
    ids: list[str] = []
    templates_dir = repo_root / "templates"
    if not templates_dir.is_dir():
        return ids
    for manifest in sorted(templates_dir.glob("*/template.toml")):
        data = tomllib.loads(manifest.read_text(encoding="utf-8"))
        tpl_id = data.get("template", {}).get("id") or data.get("id")
        if tpl_id:
            ids.append(str(tpl_id))
    return sorted(ids)


def check_invisible_unicode(path: Path, text: str, errors: list[str]) -> None:
    for ch in INVISIBLE_CHARS:
        if ch in text:
            errors.append(f"{path}: contains forbidden invisible Unicode U+{ord(ch):04X}")


def check_stale_cli(path: Path, text: str, errors: list[str]) -> None:
    for flag in BANNED_STALE_CLI_STRINGS:
        if flag in text:
            errors.append(f"{path}: contains stale CLI string `{flag}`")


def check_hype_phrases(path: Path, text: str, errors: list[str]) -> None:
    lowered = text.lower()
    for phrase in BANNED_HYPE_PHRASES:
        if phrase in lowered:
            errors.append(f"{path}: contains hype/cliche phrase `{phrase}`")


def check_robot_taxonomy_tags(path: Path, text: str, errors: list[str]) -> None:
    # Strip fenced code blocks and <pre> sections so Rust attributes or array literals never false-positive
    prose_only = re.sub(r"```.*?```", "", text, flags=re.DOTALL)
    prose_only = re.sub(r"<pre\b.*?</pre>", "", prose_only, flags=re.DOTALL | re.IGNORECASE)
    for match in ROBOT_TAG_RE.finditer(prose_only):
        errors.append(f"{path}: contains robotic bracket tag `{match.group(0)}`")


def normalize_title(raw: str) -> str:
    return re.sub(r"\s+", " ", raw.replace("`", "").strip())


def check_article_parity(repo_root: Path, errors: list[str]) -> None:
    md_dir = repo_root / "docs" / "articles"
    html_dir = repo_root / "templates" / "crorust.ruxt" / "assets" / "articles"
    if not html_dir.is_dir():
        return
    for html_file in sorted(html_dir.glob("*.html")):
        if html_file.name == "index.html":
            continue
        slug = html_file.stem
        md_file = md_dir / f"{slug}.md"
        if not md_file.is_file():
            errors.append(f"{html_file}: missing matching Markdown draft {md_file}")
            continue
        md_text = md_file.read_text(encoding="utf-8")
        check_hype_phrases(md_file, md_text, errors)
        check_robot_taxonomy_tags(md_file, md_text, errors)
        check_invisible_unicode(md_file, md_text, errors)

        h1_match = re.search(r"^#\s+(.+)$", md_text, flags=re.MULTILINE)
        if not h1_match:
            errors.append(f"{md_file}: missing H1 `# ...` title")
            continue
        md_title = normalize_title(h1_match.group(1))

        html_text = html_file.read_text(encoding="utf-8")
        canonical_url = f"https://crorust.com/articles/{slug}.html"
        canonical_re = re.compile(
            rf'<link\s+rel="canonical"\s+href="{re.escape(canonical_url)}"\s*/?>',
            flags=re.IGNORECASE,
        )
        if not canonical_re.search(html_text):
            errors.append(f"{html_file}: missing canonical tag for {canonical_url}")

        check_robot_taxonomy_tags(html_file, html_text, errors)
        blocks = re.findall(
            r'<script\s+type="application/ld\+json"\s*>(.*?)</script>',
            html_text,
            flags=re.DOTALL | re.IGNORECASE,
        )
        headline = None
        for block in blocks:
            try:
                data = json.loads(block)
            except json.JSONDecodeError:
                continue
            if data.get("@type") == "TechArticle":
                headline = data.get("headline")
                break
        if headline is None:
            errors.append(f"{html_file}: missing TechArticle JSON-LD headline")
        elif normalize_title(str(headline)) != md_title:
            errors.append(
                f"{html_file}: title drift between HTML TechArticle headline ({headline!r}) "
                f"and {md_file.name} H1 ({h1_match.group(1)!r})"
            )


def check_json_ld(path: Path, html: str, errors: list[str]) -> None:
    blocks = re.findall(
        r'<script\s+type="application/ld\+json"\s*>(.*?)</script>',
        html,
        flags=re.DOTALL | re.IGNORECASE,
    )
    if not blocks:
        errors.append(f"{path}: missing JSON-LD <script type=\"application/ld+json\"> block")
        return
    for idx, block in enumerate(blocks, start=1):
        try:
            json.loads(block)
        except json.JSONDecodeError as exc:
            errors.append(f"{path}: invalid JSON-LD block #{idx}: {exc}")


def check_png_dimensions(path: Path, expected: tuple[int, int], errors: list[str]) -> None:
    if not path.is_file():
        errors.append(f"{path}: missing social card image")
        return
    header = path.read_bytes()[:24]
    if len(header) < 24 or header[:8] != b"\x89PNG\r\n\x1a\n":
        errors.append(f"{path}: not a valid PNG file")
        return
    dims = struct.unpack(">II", header[16:24])
    if dims != expected:
        errors.append(f"{path}: expected PNG dimensions {expected[0]}x{expected[1]}, got {dims[0]}x{dims[1]}")


def validate_repo(repo_root: Path) -> list[str]:
    errors: list[str] = []
    template_ids = discover_template_ids(repo_root)
    if not template_ids:
        errors.append("templates/*/template.toml: no templates discovered")
        return errors

    web_root = repo_root / "templates" / "crorust.ruxt"
    assets_dir = web_root / "assets"
    index_html_path = web_root / "index.html"
    sitemap_path = assets_dir / "sitemap.xml"
    robots_path = assets_dir / "robots.txt"
    llms_txt_path = assets_dir / "llms.txt"
    llms_full_path = assets_dir / "llms-full.txt"
    og_card_path = assets_dir / "og-card.png"

    # 1. sitemap.xml
    sitemap_locs: set[str] = set()
    if not sitemap_path.is_file():
        errors.append(f"{sitemap_path}: missing")
    else:
        try:
            tree = ET.parse(sitemap_path)
            root = tree.getroot()
            ns = {"sm": "http://www.sitemaps.org/schemas/sitemap/0.9"}
            for loc_el in root.findall("sm:url/sm:loc", ns):
                loc = (loc_el.text or "").strip()
                sitemap_locs.add(loc)
                if loc == "https://crorust.com/":
                    if not index_html_path.is_file():
                        errors.append(f"{sitemap_path}: {loc} target index.html missing")
                elif loc == "https://crorust.com/templates/":
                    if not (assets_dir / "templates" / "index.html").is_file():
                        errors.append(f"{sitemap_path}: {loc} target assets/templates/index.html missing")
                elif loc == "https://crorust.com/articles/":
                    if not (assets_dir / "articles" / "index.html").is_file():
                        errors.append(f"{sitemap_path}: {loc} target assets/articles/index.html missing")
                elif loc.startswith("https://crorust.com/"):
                    rel = loc.removeprefix("https://crorust.com/")
                    if not (assets_dir / rel).is_file():
                        errors.append(f"{sitemap_path}: {loc} does not resolve to {assets_dir / rel}")
        except ET.ParseError as exc:
            errors.append(f"{sitemap_path}: invalid XML: {exc}")

    # No orphan static HTML pages under assets/templates/ or top-level static pages
    templates_html_dir = assets_dir / "templates"
    if templates_html_dir.is_dir():
        for html_file in sorted(templates_html_dir.glob("*.html")):
            expected_url = (
                "https://crorust.com/templates/"
                if html_file.name == "index.html"
                else f"https://crorust.com/templates/{html_file.name}"
            )
            if expected_url not in sitemap_locs:
                errors.append(f"{html_file}: orphan page missing from sitemap.xml ({expected_url})")
            content = html_file.read_text(encoding="utf-8")
            check_json_ld(html_file, content, errors)
            check_stale_cli(html_file, content, errors)
            check_invisible_unicode(html_file, content, errors)
            check_hype_phrases(html_file, content, errors)

    # No orphan static HTML pages under assets/articles/
    articles_html_dir = assets_dir / "articles"
    if articles_html_dir.is_dir():
        for html_file in sorted(articles_html_dir.glob("*.html")):
            expected_url = (
                "https://crorust.com/articles/"
                if html_file.name == "index.html"
                else f"https://crorust.com/articles/{html_file.name}"
            )
            if expected_url not in sitemap_locs:
                errors.append(f"{html_file}: orphan article page missing from sitemap.xml ({expected_url})")
            content = html_file.read_text(encoding="utf-8")
            check_json_ld(html_file, content, errors)
            check_stale_cli(html_file, content, errors)
            check_invisible_unicode(html_file, content, errors)
            check_hype_phrases(html_file, content, errors)
        articles_assets_dir = articles_html_dir / "assets"
        if articles_assets_dir.is_dir():
            for og_file in sorted(articles_assets_dir.glob("*-og.png")):
                check_png_dimensions(og_file, EXPECTED_OG_CARD_DIMS, errors)

    check_article_parity(repo_root, errors)

    for static_name in ("existing-project.html", "platforms.html"):
        static_file = assets_dir / static_name
        expected_url = f"https://crorust.com/{static_name}"
        if not static_file.is_file():
            errors.append(f"{static_file}: missing required static page")
        else:
            if expected_url not in sitemap_locs:
                errors.append(f"{static_file}: missing from sitemap.xml ({expected_url})")
            content = static_file.read_text(encoding="utf-8")
            check_json_ld(static_file, content, errors)
            check_stale_cli(static_file, content, errors)
            check_invisible_unicode(static_file, content, errors)
            check_hype_phrases(static_file, content, errors)

    # 2. robots.txt
    if not robots_path.is_file():
        errors.append(f"{robots_path}: missing")
    else:
        robots_text = robots_path.read_text(encoding="utf-8")
        if "Sitemap: https://crorust.com/sitemap.xml" not in robots_text:
            errors.append(f"{robots_path}: missing Sitemap: https://crorust.com/sitemap.xml")
        for bot in ("GPTBot", "CCBot", "OAI-SearchBot", "ClaudeBot", "PerplexityBot"):
            if f"User-agent: {bot}" not in robots_text:
                errors.append(f"{robots_path}: missing explicit crawler rule for {bot}")

    # 3. llms.txt & llms-full.txt
    for llms_path in (llms_txt_path, llms_full_path):
        if not llms_path.is_file():
            errors.append(f"{llms_path}: missing")
            continue
        raw = llms_path.read_bytes()
        text = raw.decode("utf-8")
        if not text.strip():
            errors.append(f"{llms_path}: empty")
        if llms_path == llms_txt_path:
            line_count = len(text.splitlines())
            if line_count > MAX_LLMS_TXT_LINES:
                errors.append(f"{llms_path}: {line_count} lines exceeds budget ({MAX_LLMS_TXT_LINES})")
            if len(raw) > MAX_LLMS_TXT_BYTES:
                errors.append(f"{llms_path}: {len(raw)} bytes exceeds budget ({MAX_LLMS_TXT_BYTES})")
        for tpl_id in template_ids:
            if tpl_id not in text:
                errors.append(f"{llms_path}: missing template ID `{tpl_id}`")
        if "existing-project.html" not in text:
            errors.append(f"{llms_path}: missing link to existing-project.html")
        check_stale_cli(llms_path, text, errors)
        check_invisible_unicode(llms_path, text, errors)
        check_hype_phrases(llms_path, text, errors)

    # 4. index.html & og-card.png
    if not index_html_path.is_file():
        errors.append(f"{index_html_path}: missing")
    else:
        index_text = index_html_path.read_text(encoding="utf-8")
        if '<link rel="canonical" href="https://crorust.com/" />' not in index_text:
            errors.append(f"{index_html_path}: missing canonical link")
        if "https://crorust.com/assets/og-card.png" not in index_text:
            errors.append(f"{index_html_path}: missing og-card.png reference")
        check_json_ld(index_html_path, index_text, errors)
        check_stale_cli(index_html_path, index_text, errors)
        check_invisible_unicode(index_html_path, index_text, errors)
        for tpl_id in template_ids:
            if tpl_id not in index_text:
                errors.append(f"{index_html_path}: missing template ID `{tpl_id}`")
        for domain in ECOSYSTEM_DOMAINS:
            if domain not in index_text:
                errors.append(f"{index_html_path}: missing ecosystem link `{domain}`")

    check_png_dimensions(og_card_path, EXPECTED_OG_CARD_DIMS, errors)

    # 5. crates/*/Cargo.toml metadata limits
    for cargo_toml in sorted((repo_root / "crates").glob("*/Cargo.toml")):
        data = tomllib.loads(cargo_toml.read_text(encoding="utf-8"))
        pkg = data.get("package", {})
        if pkg.get("publish") is False:
            continue
        keywords = pkg.get("keywords", [])
        if len(keywords) > MAX_CRATES_IO_KEYWORDS:
            errors.append(
                f"{cargo_toml}: {len(keywords)} keywords exceeds crates.io max ({MAX_CRATES_IO_KEYWORDS})"
            )
        for kw in keywords:
            if len(kw) > MAX_CRATES_IO_KEYWORD_LEN:
                errors.append(
                    f"{cargo_toml}: keyword `{kw}` exceeds {MAX_CRATES_IO_KEYWORD_LEN} chars"
                )
        for field in ("homepage", "repository", "documentation"):
            if field not in pkg:
                errors.append(f"{cargo_toml}: missing `{field}`")

    # 6. README.md, crates/crorust/README.md, docs/template-guide.md
    for md_rel in ("README.md", "crates/crorust/README.md", "docs/template-guide.md"):
        md_path = repo_root / md_rel
        if not md_path.is_file():
            errors.append(f"{md_path}: missing")
            continue
        md_text = md_path.read_text(encoding="utf-8")
        check_invisible_unicode(md_path, md_text, errors)
        for tpl_id in template_ids:
            if tpl_id not in md_text:
                errors.append(f"{md_path}: missing template ID `{tpl_id}`")
        if md_rel == "crates/crorust/README.md":
            if "Web" not in md_text:
                errors.append(f"{md_path}: missing Web target mention")
            if "[Documentation](https://crorust.com)" in md_text:
                errors.append(f"{md_path}: contains placeholder generic [Documentation](https://crorust.com) link")

    # 7. Interactive showcase Rust UI parity (prevent stale CLI flags, version drift, or missing crates)
    workspace_cargo = tomllib.loads((repo_root / "Cargo.toml").read_text(encoding="utf-8"))
    workspace_version = workspace_cargo["workspace"]["package"]["version"]
    workspace_crates = sorted(
        tomllib.loads(p.read_text(encoding="utf-8"))["package"]["name"]
        for p in (repo_root / "crates").glob("*/Cargo.toml")
    )

    showcase_ui_files = [
        *(web_root / "src" / "site").rglob("*.rs"),
        web_root / "src" / "content" / "templates.rs",
        web_root / "src" / "content" / "articles.rs",
        web_root / "src" / "workspace" / "views" / "about.rs",
        web_root / "src" / "markdown" / "editor.rs",
    ]
    for rs_file in sorted(showcase_ui_files):
        if not rs_file.is_file():
            continue
        rs_text = rs_file.read_text(encoding="utf-8")
        # Ignore unit-test assertion blocks that intentionally list banned strings to guard against them
        prod_text = rs_text.split("#[cfg(test)]", 1)[0]
        check_stale_cli(rs_file, prod_text, errors)
        check_invisible_unicode(rs_file, rs_text, errors)
        if rs_file.name in ("templates.rs", "articles.rs"):
            check_hype_phrases(rs_file, prod_text, errors)

    hero_rs = web_root / "src" / "site" / "hero.rs"
    if hero_rs.is_file() and f"v{workspace_version}" not in hero_rs.read_text(encoding="utf-8"):
        errors.append(f"{hero_rs}: missing live workspace version `v{workspace_version}`")

    crate_data_rs = web_root / "src" / "site" / "views" / "crate_data.rs"
    if crate_data_rs.is_file():
        crate_data_text = crate_data_rs.read_text(encoding="utf-8")
        for crate_name in workspace_crates:
            if f'"{crate_name}"' not in crate_data_text:
                errors.append(f"{crate_data_rs}: missing workspace crate `{crate_name}`")

    return errors


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    errors = validate_repo(repo_root)
    if errors:
        print("SEO verification failed:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1
    template_ids = discover_template_ids(repo_root)
    print(f"OK: verified SEO, backlinks, JSON-LD, og-card, Cargo metadata, and {len(template_ids)} templates.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
