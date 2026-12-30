#!/usr/bin/env python3
"""Regression tests for CI workflow and container verification hygiene."""

import os
import re
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


class TestCiWorkflowHygiene(unittest.TestCase):
    def test_macos_ci_cert_uses_explicit_config_without_critical_basic_constraints(self):
        action = (REPO_ROOT / ".github/actions/dogfood-build/action.yml").read_text(encoding="utf-8")
        self.assertIn('-config "$CI_CERT_DIR/codesign.cnf"', action)
        self.assertNotIn("basicConstraints=critical,CA:FALSE", action)

        # Extract the embedded codesign.cnf heredoc and verify it with openssl if available.
        match = re.search(
            r"cat > \"\$CI_CERT_DIR/codesign\.cnf\" <<'EOF'\n(.*?)\n[ \t]*EOF",
            action,
            re.DOTALL,
        )
        self.assertIsNotNone(match, "Expected codesign.cnf heredoc in dogfood-build/action.yml")
        cnf_text = textwrap.dedent(match.group(1)).strip() + "\n"

        if shutil.which("openssl"):
            with tempfile.TemporaryDirectory() as tmp:
                cnf = os.path.join(tmp, "codesign.cnf")
                crt = os.path.join(tmp, "cert.crt")
                key = os.path.join(tmp, "key.pem")
                Path(cnf).write_text(cnf_text, encoding="utf-8")
                subprocess.check_call(
                    [
                        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-config", cnf, "-keyout", key, "-out", crt,
                    ],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                txt = subprocess.check_output(
                    ["openssl", "x509", "-in", crt, "-noout", "-text"],
                    text=True,
                )
                self.assertNotIn("Basic Constraints", txt)
                self.assertIn("X509v3 Key Usage: critical", txt)
                self.assertIn("Code Signing", txt)

    def test_verify_apple_uses_non_interactive_bounded_trust_commands(self):
        script = (REPO_ROOT / "scripts/verify-containers/verify_apple.sh").read_text(encoding="utf-8")
        macos_action = (REPO_ROOT / ".github/actions/macos-all-in-one/action.yml").read_text(encoding="utf-8")
        self.assertIn("com.apple.trust-settings.admin allow", script)
        self.assertIn("run_with_timeout", script)
        self.assertIn("start_new_session=True", script)
        self.assertIn(
            'sudo -n security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "$CI_CERT"',
            script,
        )
        self.assertIn(
            'sudo -n security delete-certificate -Z "$CERT_SHA1" /Library/Keychains/System.keychain',
            script,
        )
        non_comment_script = "\n".join(
            line for line in script.splitlines() if not line.lstrip().startswith("#")
        )
        self.assertNotIn("remove-trusted-cert", non_comment_script)
        self.assertNotIn("alarm $t; exec @ARGV", non_comment_script)
        self.assertNotIn("alarm $t; exec @ARGV", macos_action)

    def test_dogfood_build_prunes_crorust_cargo_target_dir(self):
        action = (REPO_ROOT / ".github/actions/dogfood-build/action.yml").read_text(encoding="utf-8")
        self.assertIn(
            'templates/crorust.ruxt/.cache/target/crorust/cargo/${{ inputs.rust_target }}',
            action,
        )

    def test_windows_linux_appdir_staging_avoids_cp_a_symlink_failure(self):
        action = (REPO_ROOT / ".github/actions/dogfood-build/action.yml").read_text(encoding="utf-8")
        self.assertIn('cp -RL "$APPDIR" "$STAGED_DIR/ruxt-linux-${ARCH}.AppDir"', action)

    def test_ci_yml_does_not_pin_orphaned_nix_action_sha(self):
        ci = (REPO_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        self.assertNotIn("3dc140bfc76c49fbd4dd958429132e7d3746bcb086", ci)

    def test_dogfood_android_ring_dump_supports_new_and_legacy_cargo_build_layouts(self):
        action = (REPO_ROOT / ".github/actions/dogfood-build/action.yml").read_text(encoding="utf-8")
        self.assertIn('for d in "$RING_BUILD_ROOT"/ring/* "$RING_BUILD_ROOT"/ring-*; do', action)
        self.assertIn('"$d/run/output" "$d/output"', action)
        self.assertIn('"$d/run/stderr" "$d/stderr"', action)

    def test_no_always_condition_on_fallback_or_tier3_jobs(self):
        ci = (REPO_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        nightly = (REPO_ROOT / ".github/workflows/nightly-matrix.yml").read_text(encoding="utf-8")
        for label, text in (("ci.yml", ci), ("nightly-matrix.yml", nightly)):
            self.assertNotIn("always() &&", text, f"{label} must use !cancelled() && instead of always() &&")
        self.assertIn("!cancelled() &&", ci)
        self.assertIn("!cancelled() &&", nightly)

    def test_all_nine_lockfiles_covered_by_cargo_audit(self):
        lockfiles = sorted(
            [REPO_ROOT / "Cargo.lock", REPO_ROOT / "fuzz/Cargo.lock"]
            + list((REPO_ROOT / "templates").glob("*/Cargo.lock"))
        )
        self.assertEqual(
            len(lockfiles),
            9,
            f"Expected 9 Cargo.lock files (root + fuzz + 7 templates), found {len(lockfiles)}",
        )
        for rel in (
            ".github/workflows/ci.yml",
            ".github/workflows/scheduled-health.yml",
            "scripts/local_ci_dogfood_test.sh",
        ):
            text = (REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertIn(
                "for lockfile in Cargo.lock fuzz/Cargo.lock templates/*/Cargo.lock; do",
                text,
                f"{rel} must dynamically audit all 9 lockfiles",
            )

    def test_verify_web_bundle_lookup_ignores_nested_static_index_html(self):
        action = (REPO_ROOT / ".github/actions/verify-ubuntu-host/action.yml").read_text(encoding="utf-8")
        self.assertNotIn(
            'find downloaded_artifacts/web -type f -name "index.html"',
            action,
            "verify-ubuntu-host must not assume only one index.html exists anywhere inside dist/",
        )
        self.assertIn('find downloaded_artifacts/web -type d -name "ruxt-web-*"', action)

        # Exercise the exact lookup logic against both flat (v8) and nested wrapper layouts
        # with nested static pages (templates/index.html).
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for layout in (
                root / "flat/downloaded_artifacts/web/ruxt-web-wasm",
                root / "wrapped/downloaded_artifacts/web/ruxt-web-wasm-via-linux-x64/ruxt-web-wasm",
            ):
                (layout / "templates").mkdir(parents=True)
                (layout / "index.html").write_text("<html>root</html>", encoding="utf-8")
                (layout / "templates/index.html").write_text("<html>hub</html>", encoding="utf-8")
                base = layout.parents[2] if "flat" in layout.parts else layout.parents[3]
                out = subprocess.check_output(
                    [
                        "bash",
                        "-c",
                        'find downloaded_artifacts/web -type d -name "ruxt-web-*" -print | while IFS= read -r d; do [[ -f "$d/index.html" ]] && printf "%s\\n" "$d"; done',
                    ],
                    cwd=base,
                    text=True,
                ).splitlines()
                self.assertEqual(len(out), 1, f"Expected 1 web bundle root in {base}, got {out}")
                self.assertTrue(out[0].endswith("ruxt-web-wasm"), out)

    def test_nightly_musl_appimage_uses_expect_static_smoke_verification(self):
        nightly = (REPO_ROOT / ".github/workflows/nightly-matrix.yml").read_text(encoding="utf-8")
        script = (REPO_ROOT / "scripts/verify-containers/verify_appimage.sh").read_text(encoding="utf-8")

        self.assertIn(
            'bash scripts/verify-containers/verify_appimage.sh --expect-static "$APPIMAGE"',
            nightly,
            "nightly-matrix.yml must verify static musl AppImages with --expect-static",
        )
        self.assertIn("--expect-static)", script)
        self.assertIn('"$APPIMAGE" --smoke', script)
        self.assertIn('"$READELF" -lW "$APP_BIN"', script)
        self.assertIn("'(NEEDED)'", script)

    def test_dogfood_build_verifies_musl_appdir_with_static_elf_and_smoke(self):
        action = (REPO_ROOT / ".github/actions/dogfood-build/action.yml").read_text(encoding="utf-8")

        # Must not use the broken arch != arm64 guard that sends x64-musl into xvfb-run.
        self.assertNotIn(
            '[ "${{ runner.os }}" = "Linux" ] && [ "${{ inputs.arch }}" != "arm64" ]',
            action,
            "dogfood-build must not route static musl targets through xvfb-run",
        )

        # Must detect musl targets, verify static ELF invariants, and execute --smoke.
        self.assertIn("*-musl) IS_MUSL=1 ;;", action)
        self.assertIn('"$READELF" -lW "$APP_ELF_REAL"', action)
        self.assertIn("'(NEEDED)'", action)
        self.assertIn('timeout --kill-after=10s 10s "$APPDIR/AppRun" --smoke', action)

        # Must preserve glibc Xvfb headless smoke verification on matching host/target CPU.
        self.assertIn('elif [ "$HOST_CPU" = "$TARGET_CPU" ]; then', action)
        self.assertIn(
            'timeout --kill-after=10s 2s xvfb-run -a -s "-screen 0 1024x768x24 +extension GLX" "$APPDIR/AppRun"',
            action,
        )


if __name__ == "__main__":
    unittest.main()
