import importlib.util
import tempfile
import unittest
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parent.parent / "verify-agent-skills.py"
spec = importlib.util.spec_from_file_location("verify_agent_skills", SCRIPT_PATH)
assert spec and spec.loader
vas = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vas)


class VerifyAgentSkillsTests(unittest.TestCase):
    def _write_skill(
        self, root: Path, dir_name: str, content: str, refs: dict[str, str] | None = None
    ) -> Path:
        sdir = root / dir_name
        sdir.mkdir(parents=True, exist_ok=True)
        (sdir / "SKILL.md").write_text(content, encoding="utf-8")
        if refs:
            rdir = sdir / "references"
            rdir.mkdir(exist_ok=True)
            for fname, body in refs.items():
                (rdir / fname).write_text(body, encoding="utf-8")
        return sdir

    def test_valid_skill_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sdir = self._write_skill(
                Path(tmp),
                "crorust",
                (
                    "---\n"
                    "name: crorust\n"
                    "description: >-\n"
                    "  Build apps with crorust.\n"
                    "license: AGPL-3.0-only\n"
                    "compatibility: Linux, macOS, Windows\n"
                    "metadata:\n"
                    "  author: crorust\n"
                    '  version: "0.0.4"\n'
                    "---\n\n"
                    "# croRust\n\n"
                    "See [CLI](references/cli.md#flags).\n"
                ),
                refs={"cli.md": "# CLI\n\n## Flags\n\nDetails.\n"},
            )
            errs, _warns = vas.validate_skill_dir(sdir)
            self.assertEqual(errs, [])

    def test_mismatched_name_and_dir_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sdir = self._write_skill(
                Path(tmp),
                "wrong-dir",
                "---\nname: crorust\ndescription: Valid desc.\n---\n\n# Body\n",
            )
            errs, _ = vas.validate_skill_dir(sdir)
            self.assertTrue(any("must match directory name" in e for e in errs))

    def test_invalid_name_chars_and_allowed_tools_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sdir = self._write_skill(
                Path(tmp),
                "Bad_Name",
                "---\nname: Bad_Name\ndescription: Test.\nallowed-tools: Bash(*)\n---\n\n# Body\n",
            )
            errs, _ = vas.validate_skill_dir(sdir)
            self.assertTrue(any("invalid name" in e for e in errs))
            self.assertTrue(any("allowed-tools" in e for e in errs))

    def test_orphan_reference_and_broken_link_detected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sdir = self._write_skill(
                Path(tmp),
                "demo",
                "---\nname: demo\ndescription: Demo.\n---\n\nSee [missing](references/nope.md).\n",
                refs={"orphan.md": "# Orphan\n"},
            )
            errs, _ = vas.validate_skill_dir(sdir)
            self.assertTrue(any("broken relative link" in e for e in errs))
            self.assertTrue(any("orphan reference 'orphan.md'" in e for e in errs))

    def test_invisible_unicode_and_file_uri_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sdir = self._write_skill(
                Path(tmp),
                "clean",
                "---\nname: clean\ndescription: Clean.\n---\n\nBad\u200b [link](file:///tmp/x).\n",
            )
            errs, _ = vas.validate_skill_dir(sdir)
            self.assertTrue(any("U+200B" in e for e in errs))
            self.assertTrue(any("file:// link" in e for e in errs))


if __name__ == "__main__":
    unittest.main()
