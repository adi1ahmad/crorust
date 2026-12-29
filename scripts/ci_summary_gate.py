#!/usr/bin/env python3
"""Evaluate CI / Nightly workflow gates and render GitHub Step Summaries.

Cross-checks both GitHub Actions `needs` outputs and the live Jobs REST API
step ledger so a macOS timeout or mid-run cancellation (which can drop job
outputs) is never misclassified as `runner-unavailable`.
"""

import argparse
import datetime
import json
import os
import sys

IGNORED_SYSTEM_STEPS = {"Set up job", "Complete job"}

CI_STAGES = [
    ("tier1-linux", "Tier 1: Tests, Quality & CLI (Ubuntu)"),
    ("tier1-msrv", "Tier 1: MSRV Check (Rust 1.92)"),
    ("tier1-nix", "Tier 1: Nix Flake & Shell Check (Ubuntu)"),
    ("tier1-windows", "Tier 1: Tests & CLI (Windows)"),
    ("macos-ci", "Tier 1-3: Unified macOS CI (Primary)"),
    ("macos-ci-fallback", "Tier 1-3: Unified macOS CI (Fallback)"),
    ("tier2-smoke-linux", "Tier 2: Scaffolding E2E Smoke Test (Linux)"),
    ("tier2-smoke-windows", "Tier 2: Scaffolding E2E Smoke Test (Windows)"),
    ("tier2-dogfood-linux", "Tier 2: Cross-Platform Dogfood Matrix (Linux Host)"),
    ("tier2-dogfood-windows", "Tier 2: Cross-Platform Dogfood Matrix (Windows Host)"),
    ("tier3-verify-ubuntu-via-linux", "Tier 3: Verify AppImage + APK/AAB + Web + Signing (via Linux)"),
    ("tier3-verify-ubuntu-via-windows", "Tier 3: Verify AppImage + APK/AAB + Web (via Windows)"),
    ("tier3-verify-ubuntu-via-macos", "Tier 3: Verify AppImage + APK/AAB + Web (via macOS)"),
    ("tier3-verify-windows-via-windows", "Tier 3: Verify Windows MSIX + RFC 3161 (via Windows)"),
    ("tier3-verify-windows-via-linux", "Tier 3: Verify Windows MSIX (via Linux)"),
    ("tier3-verify-windows-via-macos", "Tier 3: Verify Windows MSIX (via macOS)"),
]

MACOS_PREFIXES_CI = {
    "macos-ci": "Tier 1-3: Unified macOS CI (",
    "macos-ci-fallback": "Tier 1-3: Unified macOS CI Fallback (",
}

MACOS_PREFIXES_NIGHTLY = {
    "macos-nightly": "Nightly macOS All-in-One (",
    "macos-nightly-fallback": "Nightly macOS All-in-One Fallback (",
}

MACOS_PHASE_OUTPUTS = [
    ("smoke_ok", "Scaffolding E2E Smoke Test"),
    ("dogfood_macos_ok", "Dogfood: macOS arm64 (.app/.dmg)"),
    ("dogfood_ios_ok", "Dogfood: iOS arm64 (.app/.ipa)"),
    ("dogfood_android_ok", "Dogfood: Android arm64 (.apk/.aab)"),
    ("dogfood_web_ok", "Dogfood: Web x64 (WASM dist)"),
    ("dogfood_linux_ok", "Dogfood: Linux x64 (.AppDir/.AppImage)"),
    ("dogfood_windows_ok", "Dogfood: Windows x64 (.exe/.msix)"),
    ("verify_apple_self_ok", "Native Verify Apple (via macos-arm64)"),
    ("verify_apple_linux_ok", "Native Verify Apple (via linux-x64)"),
    ("verify_apple_windows_ok", "Native Verify Apple (via windows-x64)"),
]


def build_api_maps(jobs_api):
    """Extract per-job user-step execution and failure markers from Jobs API."""
    runner_acquired = {}
    step_failures = {}
    for job in jobs_api or []:
        jname = job.get("name", "")
        if not jname:
            continue
        user_steps = [
            s for s in (job.get("steps") or [])
            if s.get("name") not in IGNORED_SYSTEM_STEPS
        ]
        ran_user_step = any(
            s.get("started_at") is not None
            or s.get("conclusion") in ("success", "failure", "cancelled")
            for s in user_steps
        )
        runner_acquired[jname] = ran_user_step
        bad = [
            s.get("name")
            for s in user_steps
            if s.get("conclusion") in ("failure", "cancelled")
        ]
        if bad:
            step_failures[jname] = bad[0]
    return runner_acquired, step_failures


def classify_macos_job(
    job_id,
    display_prefix,
    needs,
    api_runner_acquired,
    api_step_failures,
    *,
    docs_only=False,
    macos_disabled=False,
    is_fallback=False,
    jobs_api_ok=True,
):
    """Classify a single macOS-hosted job using both `needs` outputs and Jobs API."""
    info = needs.get(job_id) or {}
    raw_res = info.get("result", "unknown")
    outputs = info.get("outputs") or {}

    matched_names = [n for n in api_runner_acquired if n.startswith(display_prefix)]
    api_acquired = any(api_runner_acquired[n] for n in matched_names)
    api_bad_step = next(
        (api_step_failures[n] for n in matched_names if n in api_step_failures),
        None,
    )

    started = (outputs.get("started") == "true") or api_acquired
    completed = (outputs.get("completed") == "true") and (api_bad_step is None)

    if completed:
        return ("success", "✅", "success", False)
    if started:
        detail = (
            f"step failed: {api_bad_step}"
            if api_bad_step
            else "step failed or timed out on macOS runner"
        )
        return ("failure", "❌", f"failure ({detail})", True)
    if raw_res == "skipped":
        if docs_only:
            return ("skipped", "⏭️", "skipped (docs-only)", False)
        if macos_disabled:
            return ("skipped", "⏭️", "skipped (MACOS_RUNNER=disabled)", False)
        if is_fallback:
            return (
                "skipped",
                "⏭️",
                "skipped (primary macOS acquired or fallback disabled)",
                False,
            )
        return ("skipped", "⏭️", "skipped", False)
    if not jobs_api_ok:
        return (
            "failure",
            "❌",
            "failure (Jobs API unavailable — cannot confirm macOS queue starvation)",
            True,
        )
    return (
        "runner-unavailable",
        "⚠️",
        "runner-unavailable (macOS queue timeout, 0 user steps ran)",
        False,
    )


def _macos_output_true(needs, key):
    for jid in ("macos-ci", "macos-ci-fallback"):
        out = (needs.get(jid) or {}).get("outputs") or {}
        if out.get(key) == "true":
            return True
    return False


def evaluate_ci(
    needs,
    jobs_api,
    artifacts_api,
    *,
    code_changed="true",
    macos_runner="macos-15",
    macos_fallback_runner="disabled",
    run_id="",
    jobs_api_ok=True,
):
    docs_only = code_changed == "false"
    macos_disabled = macos_runner == "disabled"
    api_acquired, api_failures = build_api_maps(jobs_api)

    def classify_job(job_id):
        info = needs.get(job_id) or {}
        raw_res = info.get("result", "unknown")

        if job_id in MACOS_PREFIXES_CI:
            return classify_macos_job(
                job_id,
                MACOS_PREFIXES_CI[job_id],
                needs,
                api_acquired,
                api_failures,
                docs_only=docs_only,
                macos_disabled=macos_disabled,
                is_fallback=(job_id == "macos-ci-fallback"),
                jobs_api_ok=jobs_api_ok,
            )

        if job_id == "tier3-verify-ubuntu-via-macos":
            if raw_res == "success":
                return ("success", "✅", "success", False)
            if raw_res == "skipped":
                any_artifact = any(
                    _macos_output_true(needs, k)
                    for k in ("dogfood_linux_ok", "dogfood_android_ok", "dogfood_web_ok")
                )
                if docs_only or macos_disabled or not any_artifact:
                    return (
                        "skipped",
                        "⏭️",
                        "skipped (upstream macOS artifacts unavailable)",
                        False,
                    )
            return (raw_res, "❌" if raw_res == "failure" else "⏹️", raw_res, True)

        if job_id == "tier3-verify-windows-via-macos":
            if raw_res == "success":
                return ("success", "✅", "success", False)
            if raw_res == "skipped":
                if docs_only or macos_disabled or not _macos_output_true(needs, "dogfood_windows_ok"):
                    return (
                        "skipped",
                        "⏭️",
                        "skipped (upstream macOS Windows artifact unavailable)",
                        False,
                    )
            return (raw_res, "❌" if raw_res == "failure" else "⏹️", raw_res, True)

        always_required = {"changes", "tier1-linux"}
        if raw_res == "success":
            return ("success", "✅", "success", False)
        if raw_res == "skipped" and docs_only and job_id not in always_required:
            return ("skipped", "⏭️", "skipped (docs-only)", False)
        icon = "❌" if raw_res == "failure" else ("⏹️" if raw_res == "cancelled" else "❔")
        return (raw_res, icon, raw_res, True)

    blocking_failures = []
    stage_results = {}

    chg_status, _, chg_label, chg_fail = classify_job("changes")
    if chg_fail:
        blocking_failures.append(f"changes ({chg_label})")

    lines = [
        "# CI Multi-Host & Multi-Platform Matrix Summary",
        "",
        f"**Code changed:** `{code_changed}` | **macOS runner:** `{macos_runner}` | **macOS fallback:** `{macos_fallback_runner}`",
        "",
        "| Stage | Result |",
        "| :--- | :--- |",
    ]

    for job_id, title in CI_STAGES:
        status, icon, label, is_blocking = classify_job(job_id)
        stage_results[job_id] = status
        lines.append(f"| {title} | {icon} `{label}` |")
        if is_blocking:
            blocking_failures.append(f"{job_id} ({label})")

    # Determine whether macOS coverage succeeded via primary or fallback
    macos_primary_status = stage_results.get("macos-ci")
    macos_fallback_status = stage_results.get("macos-ci-fallback")
    macos_succeeded = "success" in (macos_primary_status, macos_fallback_status)
    macos_failed = "failure" in (macos_primary_status, macos_fallback_status)
    macos_starved = (
        not docs_only
        and not macos_disabled
        and not macos_succeeded
        and not macos_failed
        and "runner-unavailable" in (macos_primary_status, macos_fallback_status)
    )

    # Show granular phase breakdown for whichever macOS job actually ran
    active_macos_job = None
    for jid in ("macos-ci", "macos-ci-fallback"):
        if stage_results.get(jid) in ("success", "failure"):
            active_macos_job = jid
            break
    if active_macos_job:
        out = (needs.get(active_macos_job) or {}).get("outputs") or {}
        lines.extend([
            "",
            f"## macOS Phase Breakdown (`{active_macos_job}`)",
            "",
            "| Sub-Check | Result |",
            "| :--- | :--- |",
        ])
        for key, label in MACOS_PHASE_OUTPUTS:
            val = out.get(key) or "not-reached"
            if val == "true":
                badge = "✅ `pass`"
            elif val in ("skipped", "skipped_upstream_failed"):
                badge = f"⏭️ `{val}`"
            else:
                badge = f"❌ `{val}`"
            lines.append(f"| {label} | {badge} |")

    lines.append("")
    if macos_starved:
        lines.extend([
            "> [!WARNING]",
            f"> **macOS Runner Shortage Degraded Mode:** No GitHub-hosted macOS runner (`{macos_runner}` / fallback `{macos_fallback_runner}`) was acquired (`runner-unavailable`). All Linux, Windows, and cross-compiled Apple deliverables passed verification.",
            "",
        ])
    elif macos_disabled and not docs_only:
        lines.extend([
            "> [!NOTE]",
            "> **macOS Host Runners Disabled (`MACOS_RUNNER=disabled`):** macOS-hosted jobs were skipped by configuration. Cross-compiled macOS `.app`/`.dmg` and iOS `.app`/`.ipa` bundles were still built on Linux and Windows hosts.",
            "",
        ])
    elif macos_fallback_status == "success" and macos_primary_status == "runner-unavailable":
        lines.extend([
            "> [!NOTE]",
            f"> **Automatic macOS Failover Succeeded:** Primary `{macos_runner}` was starved in queue, so `macos-ci-fallback` (`{macos_fallback_runner}`) ran automatically and completed 100% of macOS and cross-host Apple verification.",
            "",
        ])

    lines.extend([
        "## Jobs",
        "",
        "| Job | Result | Duration | Failed step |",
        "| :--- | :--- | ---: | :--- |",
    ])

    for j in jobs_api or []:
        jname = j.get("name", "")
        if jname in ("CI Run Summary", "Tier 5: CI Run Summary"):
            continue
        started_at = j.get("started_at")
        completed_at = j.get("completed_at")
        dur = "-"
        if started_at and completed_at:
            try:
                t0 = datetime.datetime.fromisoformat(started_at.replace("Z", "+00:00"))
                t1 = datetime.datetime.fromisoformat(completed_at.replace("Z", "+00:00"))
                secs = max(0, int((t1 - t0).total_seconds()))
                dur = f"{secs // 60}m {secs % 60}s"
            except Exception:
                dur = "-"
        steps = j.get("steps") or []
        failed_step = next(
            (s.get("name") for s in steps if s.get("conclusion") in ("failure", "cancelled")),
            "-",
        )
        concl = j.get("conclusion") or j.get("status") or "-"
        lines.append(f"| {jname} | {concl} | {dur} | {failed_step} |")

    lines.extend([
        "",
        "## Staged Deliverables & Artifacts",
        "",
        "| Artifact Name | Size | Expired |",
        "| :--- | ---: | :--- |",
    ])
    for a in artifacts_api or []:
        aname = a.get("name", "")
        mb = int((a.get("size_in_bytes", 0) / 1048576) * 100) / 100.0
        exp = a.get("expired", False)
        lines.append(f"| `{aname}` | {mb} MB | {exp} |")

    starved_count = 1 if macos_starved else 0
    lines.extend([
        "",
        f"**{len(blocking_failures)} blocking job(s) failed; {starved_count} macOS track soft-skipped due to runner unavailability.**",
        "",
        f"Reproduce the analysis locally with: `scripts/fetch-ci-logs.sh {run_id}`",
        "",
    ])

    if docs_only:
        mode = "docs-only"
    elif macos_starved or macos_disabled:
        mode = "degraded-no-macos-runner"
    elif macos_fallback_status == "success":
        mode = "full-via-fallback"
    else:
        mode = "full"

    return {
        "exit_code": 1 if blocking_failures else 0,
        "mode": mode,
        "blocking_failures": blocking_failures,
        "macos_starved": macos_starved,
        "summary_md": "\n".join(lines) + "\n",
    }


def evaluate_nightly(needs, jobs_api, *, macos_runner="macos-15", jobs_api_ok=True):
    macos_disabled = macos_runner == "disabled"
    api_acquired, api_failures = build_api_maps(jobs_api)
    blocking_failures = []
    starved = []

    for jid, info in sorted(needs.items()):
        if jid in MACOS_PREFIXES_NIGHTLY:
            status, _, label, is_blocking = classify_macos_job(
                jid,
                MACOS_PREFIXES_NIGHTLY[jid],
                needs,
                api_acquired,
                api_failures,
                macos_disabled=macos_disabled,
                is_fallback=(jid == "macos-nightly-fallback"),
                jobs_api_ok=jobs_api_ok,
            )
            if is_blocking:
                blocking_failures.append(f"{jid} ({label})")
            elif status == "runner-unavailable":
                starved.append(jid)
        else:
            res = (info or {}).get("result", "unknown")
            if res != "success":
                blocking_failures.append(f"{jid} ({res})")

    macos_ok = any(
        classify_macos_job(
            jid,
            prefix,
            needs,
            api_acquired,
            api_failures,
            macos_disabled=macos_disabled,
            is_fallback=(jid == "macos-nightly-fallback"),
            jobs_api_ok=jobs_api_ok,
        )[0]
        == "success"
        for jid, prefix in MACOS_PREFIXES_NIGHTLY.items()
        if jid in needs
    )
    degraded = (not macos_ok) and bool(starved) and (not blocking_failures)

    return {
        "exit_code": 1 if blocking_failures else 0,
        "mode": "degraded-no-macos-runner" if (degraded or macos_disabled) else "full",
        "blocking_failures": blocking_failures,
        "starved": starved if not macos_ok else [],
    }


def main():
    parser = argparse.ArgumentParser(description="Evaluate CI or Nightly gate.")
    parser.add_argument("--workflow", choices=["ci", "nightly"], default="ci")
    args = parser.parse_args()

    needs = json.loads(os.environ.get("NEEDS_JSON") or "{}")
    jobs_api = json.loads(os.environ.get("JOBS_JSON") or "[]")
    artifacts_api = json.loads(os.environ.get("ARTIFACTS_JSON") or "[]")
    jobs_api_ok = os.environ.get("JOBS_API_OK", "true").strip().lower() != "false"

    if args.workflow == "ci":
        res = evaluate_ci(
            needs,
            jobs_api,
            artifacts_api,
            code_changed=os.environ.get("CODE_CHANGED", "true"),
            macos_runner=os.environ.get("MACOS_RUNNER", "macos-15"),
            macos_fallback_runner=os.environ.get("MACOS_FALLBACK_RUNNER", "disabled"),
            run_id=os.environ.get("RUN_ID", ""),
            jobs_api_ok=jobs_api_ok,
        )
        summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary_path:
            with open(summary_path, "a", encoding="utf-8") as fh:
                fh.write(res["summary_md"])
        if res["exit_code"] != 0:
            print("CI Gate FAILED — required upstream jobs did not succeed:", file=sys.stderr)
            for item in res["blocking_failures"]:
                print(f"  - {item}", file=sys.stderr)
            sys.exit(1)
        print(f"CI Gate PASSED ({res['mode']} mode) — all required checks succeeded.")
    else:
        res = evaluate_nightly(
            needs,
            jobs_api,
            macos_runner=os.environ.get("MACOS_RUNNER", "macos-15"),
            jobs_api_ok=jobs_api_ok,
        )
        if res["starved"]:
            print(
                f"WARNING: macOS runner unavailable ({os.environ.get('MACOS_RUNNER')}): {', '.join(res['starved'])}"
            )
        if res["exit_code"] != 0:
            print("Nightly Gate FAILED:", file=sys.stderr)
            for item in res["blocking_failures"]:
                print(f"  - {item}", file=sys.stderr)
            sys.exit(1)
        print(f"Nightly Gate PASSED ({res['mode']} mode).")


if __name__ == "__main__":
    main()
