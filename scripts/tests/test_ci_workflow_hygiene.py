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


if __name__ == "__main__":
    unittest.main()
