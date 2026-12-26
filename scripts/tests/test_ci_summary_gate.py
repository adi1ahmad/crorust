"""Unit tests for scripts/ci_summary_gate.py.

Run with: python3 -m unittest discover -s scripts/tests -v
"""

import importlib.util
import os
import unittest

_SPEC = importlib.util.spec_from_file_location(
    "ci_summary_gate",
    os.path.join(os.path.dirname(__file__), "..", "ci_summary_gate.py"),
)
gate = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(gate)


def _all_green_needs():
    macos_outputs = {
        "started": "true",
        "completed": "true",
        "smoke_ok": "true",
        "dogfood_macos_ok": "true",
        "dogfood_ios_ok": "true",
        "dogfood_android_ok": "true",
        "dogfood_web_ok": "true",
        "dogfood_linux_ok": "true",
        "dogfood_windows_ok": "true",
        "verify_apple_self_ok": "true",
        "verify_apple_linux_ok": "true",
        "verify_apple_windows_ok": "true",
    }
    return {
        "changes": {"result": "success", "outputs": {"code": "true"}},
        "tier1-linux": {"result": "success", "outputs": {}},
        "tier1-msrv": {"result": "success", "outputs": {}},
        "tier1-nix": {"result": "success", "outputs": {}},
        "tier1-windows": {"result": "success", "outputs": {}},
        "macos-ci": {"result": "success", "outputs": macos_outputs},
        "macos-ci-fallback": {"result": "skipped", "outputs": {}},
        "tier2-smoke-linux": {"result": "success", "outputs": {}},
        "tier2-smoke-windows": {"result": "success", "outputs": {}},
        "tier2-dogfood-linux": {"result": "success", "outputs": {}},
        "tier2-dogfood-windows": {"result": "success", "outputs": {}},
        "tier3-verify-ubuntu-via-linux": {"result": "success", "outputs": {}},
        "tier3-verify-ubuntu-via-windows": {"result": "success", "outputs": {}},
        "tier3-verify-ubuntu-via-macos": {"result": "success", "outputs": {}},
        "tier3-verify-windows-via-windows": {"result": "success", "outputs": {}},
        "tier3-verify-windows-via-linux": {"result": "success", "outputs": {}},
        "tier3-verify-windows-via-macos": {"result": "success", "outputs": {}},
    }


class CiSummaryGateTests(unittest.TestCase):
    def test_full_green_run_passes_in_full_mode(self):
        res = gate.evaluate_ci(
            _all_green_needs(),
            jobs_api=[],
            artifacts_api=[],
            macos_runner="macos-15",
            macos_fallback_runner="macos-26",
        )
        self.assertEqual(res["exit_code"], 0)
        self.assertEqual(res["mode"], "full")
        self.assertFalse(res["macos_starved"])
        self.assertIn("macOS Phase Breakdown (`macos-ci`)", res["summary_md"])

    def test_primary_macos_starved_and_fallback_succeeds_is_full_mode(self):
        needs = _all_green_needs()
        fb_outputs = dict(needs["macos-ci"]["outputs"])
        needs["macos-ci"] = {"result": "cancelled", "outputs": {}}
        needs["macos-ci-fallback"] = {"result": "success", "outputs": fb_outputs}
        jobs_api = [
            {
                "name": "Tier 1-3: Unified macOS CI (macos-15)",
                "conclusion": "cancelled",
                "steps": [{"name": "Set up job", "conclusion": "cancelled"}],
            },
            {
                "name": "Tier 1-3: Unified macOS CI Fallback (macos-26)",
                "conclusion": "success",
                "steps": [
                    {"name": "Set up job", "conclusion": "success"},
                    {"name": "Record macOS runner acquired", "conclusion": "success", "started_at": "2026-12-25T10:00:00Z"},
                ],
            },
        ]
        res = gate.evaluate_ci(
            needs,
            jobs_api=jobs_api,
            artifacts_api=[],
            macos_runner="macos-15",
            macos_fallback_runner="macos-26",
        )
        self.assertEqual(res["exit_code"], 0)
        self.assertEqual(res["mode"], "full-via-fallback")
        self.assertFalse(res["macos_starved"])
        self.assertIn("Automatic macOS Failover Succeeded", res["summary_md"])

    def test_both_macos_pools_starved_passes_in_degraded_mode(self):
        needs = _all_green_needs()
        needs["macos-ci"] = {"result": "cancelled", "outputs": {}}
        needs["macos-ci-fallback"] = {"result": "cancelled", "outputs": {}}
        needs["tier3-verify-ubuntu-via-macos"] = {"result": "skipped", "outputs": {}}
        needs["tier3-verify-windows-via-macos"] = {"result": "skipped", "outputs": {}}
        jobs_api = [
            {"name": "Tier 1-3: Unified macOS CI (macos-15)", "conclusion": "cancelled", "steps": []},
            {"name": "Tier 1-3: Unified macOS CI Fallback (macos-26)", "conclusion": "cancelled", "steps": []},
        ]
        res = gate.evaluate_ci(
            needs,
            jobs_api=jobs_api,
            artifacts_api=[],
            macos_runner="macos-15",
            macos_fallback_runner="macos-26",
        )
        self.assertEqual(res["exit_code"], 0)
        self.assertEqual(res["mode"], "degraded-no-macos-runner")
        self.assertTrue(res["macos_starved"])

    def test_macos_timeout_with_dropped_outputs_still_blocks_via_jobs_api(self):
        """Regression test: a real timeout on an acquired macOS runner must NEVER
        be misclassified as runner-unavailable even if GitHub drops job outputs."""
        needs = _all_green_needs()
        needs["macos-ci"] = {"result": "cancelled", "outputs": {}}
        needs["macos-ci-fallback"] = {"result": "skipped", "outputs": {}}
        needs["tier3-verify-ubuntu-via-macos"] = {"result": "skipped", "outputs": {}}
        needs["tier3-verify-windows-via-macos"] = {"result": "skipped", "outputs": {}}
        jobs_api = [
            {
                "name": "Tier 1-3: Unified macOS CI (macos-15)",
                "conclusion": "cancelled",
                "steps": [
                    {"name": "Set up job", "conclusion": "success", "started_at": "2026-12-25T10:00:00Z"},
                    {"name": "Record macOS runner acquired", "conclusion": "success", "started_at": "2026-12-25T10:00:02Z"},
                    {"name": "Phase 4.3 — Dogfood (macos -> android-arm64)", "conclusion": "cancelled", "started_at": "2026-12-25T11:30:00Z"},
                ],
            }
        ]
        res = gate.evaluate_ci(
            needs,
            jobs_api=jobs_api,
            artifacts_api=[],
            macos_runner="macos-15",
            macos_fallback_runner="macos-26",
        )
        self.assertEqual(res["exit_code"], 1)
        self.assertFalse(res["macos_starved"])
        self.assertTrue(any("macos-ci" in f and "Phase 4.3" in f for f in res["blocking_failures"]))

    def test_macos_step_failure_blocks_ci(self):
        needs = _all_green_needs()
        needs["macos-ci"] = {"result": "success", "outputs": {"started": "true", "completed": ""}}
        needs["tier3-verify-ubuntu-via-macos"] = {"result": "skipped", "outputs": {}}
        needs["tier3-verify-windows-via-macos"] = {"result": "skipped", "outputs": {}}
        res = gate.evaluate_ci(needs, jobs_api=[], artifacts_api=[])
        self.assertEqual(res["exit_code"], 1)
        self.assertTrue(any("macos-ci" in f for f in res["blocking_failures"]))

    def test_macos_disabled_passes_in_degraded_mode(self):
        needs = _all_green_needs()
        for jid in (
            "macos-ci",
            "macos-ci-fallback",
            "tier3-verify-ubuntu-via-macos",
            "tier3-verify-windows-via-macos",
        ):
            needs[jid] = {"result": "skipped", "outputs": {}}
        res = gate.evaluate_ci(
            needs,
            jobs_api=[],
            artifacts_api=[],
            macos_runner="disabled",
            macos_fallback_runner="disabled",
        )
        self.assertEqual(res["exit_code"], 0)
        self.assertEqual(res["mode"], "degraded-no-macos-runner")
        self.assertFalse(res["macos_starved"])

    def test_docs_only_pr_skips_code_jobs_and_passes(self):
        needs = {jid: {"result": "skipped", "outputs": {}} for jid, _ in gate.CI_STAGES}
        needs["changes"] = {"result": "success", "outputs": {"code": "false"}}
        needs["tier1-linux"] = {"result": "success", "outputs": {}}
        res = gate.evaluate_ci(needs, jobs_api=[], artifacts_api=[], code_changed="false")
        self.assertEqual(res["exit_code"], 0)
        self.assertEqual(res["mode"], "docs-only")

    def test_nightly_gate_catches_macos_timeout_via_jobs_api(self):
        needs = {
            "build-cli": {"result": "success", "outputs": {}},
            "secondary-matrix": {"result": "success", "outputs": {}},
            "tier3-verify-linux-x64-musl-and-android": {"result": "success", "outputs": {}},
            "tier3-verify-linux-arm64": {"result": "success", "outputs": {}},
            "tier3-verify-windows": {"result": "success", "outputs": {}},
            "macos-nightly": {"result": "cancelled", "outputs": {}},
            "macos-nightly-fallback": {"result": "skipped", "outputs": {}},
        }
        jobs_api = [
            {
                "name": "Nightly macOS All-in-One (macos-15)",
                "conclusion": "cancelled",
                "steps": [
                    {"name": "Record macOS runner acquired", "conclusion": "success", "started_at": "2026-12-25T03:00:00Z"},
                    {"name": "Build ios-sim", "conclusion": "cancelled", "started_at": "2026-12-25T03:40:00Z"},
                ],
            }
        ]
        res = gate.evaluate_nightly(needs, jobs_api, macos_runner="macos-15")
        self.assertEqual(res["exit_code"], 1)
        self.assertTrue(any("macos-nightly" in f for f in res["blocking_failures"]))

    def test_jobs_api_unavailable_blocks_ci_instead_of_runner_unavailable(self):
        needs = _all_green_needs()
        needs["macos-ci"] = {"result": "cancelled", "outputs": {}}
        needs["macos-ci-fallback"] = {"result": "skipped", "outputs": {}}
        needs["tier3-verify-ubuntu-via-macos"] = {"result": "skipped", "outputs": {}}
        needs["tier3-verify-windows-via-macos"] = {"result": "skipped", "outputs": {}}
        res = gate.evaluate_ci(
            needs,
            jobs_api=[],
            artifacts_api=[],
            macos_runner="macos-15",
            macos_fallback_runner="macos-26",
            jobs_api_ok=False,
        )
        self.assertEqual(res["exit_code"], 1)
        self.assertFalse(res["macos_starved"])
        self.assertTrue(
            any("macos-ci" in f and "Jobs API unavailable" in f for f in res["blocking_failures"])
        )

    def test_jobs_api_unavailable_blocks_nightly_instead_of_runner_unavailable(self):
        needs = {
            "build-cli": {"result": "success", "outputs": {}},
            "secondary-matrix": {"result": "success", "outputs": {}},
            "tier3-verify-linux-x64-musl-and-android": {"result": "success", "outputs": {}},
            "tier3-verify-linux-arm64": {"result": "success", "outputs": {}},
            "tier3-verify-windows": {"result": "success", "outputs": {}},
            "macos-nightly": {"result": "cancelled", "outputs": {}},
            "macos-nightly-fallback": {"result": "skipped", "outputs": {}},
        }
        res = gate.evaluate_nightly(needs, [], macos_runner="macos-15", jobs_api_ok=False)
        self.assertEqual(res["exit_code"], 1)
        self.assertTrue(
            any("macos-nightly" in f and "Jobs API unavailable" in f for f in res["blocking_failures"])
        )


if __name__ == "__main__":
    unittest.main()
