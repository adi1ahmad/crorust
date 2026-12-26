"""Unit tests for scripts/verify-seo.py failure modes."""

from __future__ import annotations

import importlib.util
import shutil
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
SCRIPT_PATH = REPO_ROOT / "scripts" / "verify-seo.py"

spec = importlib.util.spec_from_file_location("verify_seo", SCRIPT_PATH)
assert spec is not None and spec.loader is not None
verify_seo = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify_seo)


def make_fixture_repo(tmp: Path) -> Path:
    """Copy only the minimal SEO-checked files from the live repo into a temp workspace."""
    root = tmp / "repo"
    for rel in (
        "README.md",
        "crates/crorust/README.md",
        "docs/template-guide.md",
        "templates/crorust.ruxt/index.html",
        "templates/crorust.ruxt/assets/robots.txt",
        "templates/crorust.ruxt/assets/sitemap.xml",
        "templates/crorust.ruxt/assets/llms.txt",
        "templates/crorust.ruxt/assets/llms-full.txt",
        "templates/crorust.ruxt/assets/existing-project.html",
        "templates/crorust.ruxt/assets/platforms.html",
        "templates/crorust.ruxt/assets/og-card.png",
    ):
        src = REPO_ROOT / rel
        dst = root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)

    for src in (REPO_ROOT / "templates/crorust.ruxt/assets/templates").glob("*.html"):
        dst = root / "templates/crorust.ruxt/assets/templates" / src.name
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)

    for src in (REPO_ROOT / "templates").glob("*/template.toml"):
        dst = root / src.relative_to(REPO_ROOT)
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)

    for src in (REPO_ROOT / "crates").glob("*/Cargo.toml"):
        dst = root / src.relative_to(REPO_ROOT)
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)

    return root


class VerifySeoTests(unittest.TestCase):
    def test_live_repo_passes(self) -> None:
        errors = verify_seo.validate_repo(REPO_ROOT)
        self.assertEqual(errors, [])

    def test_rejects_invalid_json_ld(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = make_fixture_repo(Path(tmp))
            idx = root / "templates/crorust.ruxt/index.html"
            idx.write_text(
                idx.read_text(encoding="utf-8").replace('"@context": "https://schema.org",', '"@context": "https://schema.org",,'),
                encoding="utf-8",
            )
            errors = verify_seo.validate_repo(root)
            self.assertTrue(any("invalid JSON-LD" in e for e in errors), errors)

    def test_rejects_stale_cli_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = make_fixture_repo(Path(tmp))
            idx = root / "templates/crorust.ruxt/index.html"
            idx.write_text(idx.read_text(encoding="utf-8") + "\n<!-- crorust i --non-interactive -->\n", encoding="utf-8")
            errors = verify_seo.validate_repo(root)
            self.assertTrue(any("--non-interactive" in e for e in errors), errors)

    def test_rejects_orphan_template_page(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = make_fixture_repo(Path(tmp))
            orphan = root / "templates/crorust.ruxt/assets/templates/orphan.html"
            orphan.write_text('<script type="application/ld+json">{}</script>', encoding="utf-8")
            errors = verify_seo.validate_repo(root)
            self.assertTrue(any("orphan.html" in e for e in errors), errors)

    def test_rejects_crates_io_keyword_overflow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = make_fixture_repo(Path(tmp))
            cargo = root / "crates/crorust/Cargo.toml"
            text = cargo.read_text(encoding="utf-8")
            text = text.replace(
                'keywords = ["cross-platform", "android", "ios", "packaging", "cargo"]',
                'keywords = ["cross-platform", "android", "ios", "packaging", "cargo", "extra"]',
            )
            cargo.write_text(text, encoding="utf-8")
            errors = verify_seo.validate_repo(root)
            self.assertTrue(any("exceeds crates.io max" in e for e in errors), errors)

    def test_rejects_invisible_unicode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = make_fixture_repo(Path(tmp))
            readme = root / "README.md"
            readme.write_text(readme.read_text(encoding="utf-8") + "\u200b", encoding="utf-8")
            errors = verify_seo.validate_repo(root)
            self.assertTrue(any("U+200B" in e for e in errors), errors)

    def test_rejects_oversized_llms_txt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = make_fixture_repo(Path(tmp))
            llms = root / "templates/crorust.ruxt/assets/llms.txt"
            llms.write_text(llms.read_text(encoding="utf-8") + ("\nline" * 130), encoding="utf-8")
            errors = verify_seo.validate_repo(root)
            self.assertTrue(any("exceeds budget" in e for e in errors), errors)

    def test_rejects_missing_template_in_crate_readme(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = make_fixture_repo(Path(tmp))
            crate_readme = root / "crates/crorust/README.md"
            crate_readme.write_text(crate_readme.read_text(encoding="utf-8").replace("bevy", "removed"), encoding="utf-8")
            errors = verify_seo.validate_repo(root)
            self.assertTrue(any("crates/crorust/README.md" in e and "bevy" in e for e in errors), errors)


if __name__ == "__main__":
    unittest.main()
