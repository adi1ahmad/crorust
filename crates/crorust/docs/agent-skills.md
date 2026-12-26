# AI Agent Skills (`agentskills.io`)

`crorust` ships standards-compliant [Agent Skills](https://agentskills.io) under [`.agents/skills/`](https://github.com/adi1ahmad/crorust/tree/main/.agents/skills) so LLM coding agents — **Antigravity, Claude Code, Hermes Agent, Cursor, and OpenAI Codex** — can install `crorust`, run every CLI command, scaffold all 7 templates, adopt `crorust` into existing Rust projects, diagnose gotchas, and sign/verify production releases.

For web-browsing agents that do not install local skill files, `crorust.com` also publishes zero-install machine-readable entry points at [https://crorust.com/llms.txt](https://crorust.com/llms.txt) (concise 3-persona router) and [https://crorust.com/llms-full.txt](https://crorust.com/llms-full.txt) (full CLI and architecture reference).

---

## 1. Included Skills

| Skill | Audience | What It Covers |
| :--- | :--- | :--- |
| [`crorust`](https://github.com/adi1ahmad/crorust/blob/main/.agents/skills/crorust/SKILL.md) | App developers (any Rust project) | Installation, `crorust i --fix`, all 11 CLI subcommands, `--dry-run --json`, all 7 templates, adding `crorust` to an existing Rust project, `manifest.toml`, devices/LLDB, and 20+ troubleshooting fixes. |
| [`crorust-release-signing`](https://github.com/adi1ahmad/crorust/blob/main/.agents/skills/crorust-release-signing/SKILL.md) | App developers shipping releases | Release guards, `--allow-debug-signing`, `CRORUST_PEM` / `CRORUST_PROVISIONING_PROFILE`, Android APK v2/v3/v3.1 key rotation & Play AAB, Apple Developer ID + Notary v2 + CloudKit stapling + iOS IPA, Windows MSIX Publisher DN & RFC 3161 TSA, Linux AppImage OpenPGP v4, `crorust verify`, and CI recipes. |
| [`crorust-workspace-dev`](https://github.com/adi1ahmad/crorust/blob/main/.agents/skills/crorust-workspace-dev/SKILL.md) | `crorust` repo contributors | 9-crate dependency DAG, mandatory committed asset/doc sync commands, ADRs 0001–0011, coding invariants, and `local_ci_dogfood_test.sh` tiers. |

---

## 2. Installing Skills Into Your Agent Harness

### Option A: Universal CLI (`npx skills` — Recommended)

Works with **Claude Code, Antigravity, Hermes Agent, Cursor, OpenAI Codex**, and other `agentskills.io`-compatible harnesses:

```bash
# Install the two end-user skills (recommended for app developers)
npx skills add adi1ahmad/crorust --skill crorust --skill crorust-release-signing

# Or install all 3 skills (including the crorust repo contributor skill)
npx skills add adi1ahmad/crorust
```

### Option B: Ask Your Agent Directly

Paste this prompt into Antigravity, Claude Code, Hermes, Cursor, or Codex:

> Install the `crorust` and `crorust-release-signing` agent skills from `https://github.com/adi1ahmad/crorust` (`.agents/skills/`) into my global skills directory.

### Option C: Zero-Node Manual Install (Linux, macOS, Windows)

Clone or download `.agents/skills/crorust` and `.agents/skills/crorust-release-signing` and copy them into your harness's global skills folder (no symlinks required):

| Harness | Global (Machine-Wide) Path | Project-Local Path |
| :--- | :--- | :--- |
| **Universal (`agentskills.io`)** | `~/.agents/skills/` | `.agents/skills/` |
| **Antigravity** | `~/.gemini/config/skills/` | `.agents/skills/` |
| **Claude Code** | `~/.claude/skills/` | `.claude/skills/` |
| **Hermes Agent** | `~/.hermes/skills/` or `~/.agents/skills/` | `.agents/skills/` or `.hermes/skills/` |
| **Cursor** | `~/.cursor/skills/` or `~/.agents/skills/` | `.agents/skills/` or `.cursor/skills/` |
| **OpenAI Codex** | `~/.codex/skills/` or `~/.agents/skills/` | `.agents/skills/` or `.codex/skills/` |

---

## 3. Validating Skills (Contributors)

Every pull request runs the automated spec and CLI/template parity validator in Tier 1 CI:

```bash
python3 scripts/verify-agent-skills.py
python3 -m unittest scripts/tests/test_verify_agent_skills.py
```

The validator checks `agentskills.io` YAML frontmatter compliance, progressive-disclosure line budgets, relative links/anchors, invisible-Unicode cleanliness, and live parity against `crates/crorust/src/cli.rs` and `templates/*/template.toml`.
