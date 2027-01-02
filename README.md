# toolleash

[![CI](https://github.com/zhaizhoux/toolleash/actions/workflows/ci.yml/badge.svg)](https://github.com/zhaizhoux/toolleash/actions/workflows/ci.yml)
[![Live Playground](https://img.shields.io/badge/Live_Playground-Try_in_Browser-fb7185?logo=googlechrome&logoColor=white)](https://zhaizhoux.github.io/toolleash/)

[中文文档 (README_CN.md)](README_CN.md)

<p align="center">
  <img src="./assets/demo.svg" alt="toolleash PreToolUse firewall and SHA-256 audit log demo" width="100%"/>
</p>

**Sub-3ms Pre-Tool Execution Firewall, Workspace Path Jail & SHA-256 Hash-Chained Audit Hook for Claude Code (`PreToolUse`), Cursor, and Codex CLI — one zero-dependency Go binary.**

[![Go 1.22+](https://img.shields.io/badge/go-1.22%2B-00ADD8?logo=go)](https://go.dev/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)](#project-layout)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

> **[Try Live Firewall & SHA-256 Audit Chain Playground in your browser →](https://zhaizhoux.github.io/toolleash/)** — test all 18 rules (`TL001`–`TL018`), workspace path jail (`TL-JAIL`), and tamper-evident SHA-256 audit log verification with zero installation (100% client-side).

---

## Why `toolleash`?

Coding agents in auto-approve / YOLO mode move fast — until one hallucinated command runs `rm -rf`, `git push --force`, `DROP DATABASE`, `terraform destroy`, or exfiltrates `~/.ssh/id_rsa`.

- **Native Claude Code `PreToolUse` Hook**: reads stdin JSON and emits exact `hookSpecificOutput` (`allow` / `ask` / `deny`) in **< 3ms**.
- **18 Built-in Zero-Config Rules (`TL001`–`TL018`)**: blocks destructive FS/Git, prod DB/Cloud/K8s teardown, `curl | bash` RCE, `~/.ssh`/`~/.aws`/`.env` access, inline secret leaks, and exfiltration.
- **Workspace Path Jail (`--workspace`)**: stops `Read`/`Write`/`Edit` tools from escaping outside your repo.
- **Cryptographic Tamper-Evident Audit Log (`verify-log`)**: SHA-256 hash-chained JSONL trail so every agent tool verdict is provably intact for SOC2/compliance reviews.
- **Zero Dependencies, Zero API Keys**: pure Go 1.22+ stdlib with 1-command `toolleash install` and shadow `--dry-run` mode.

---

## Install & 1-Command Setup

```bash
# Homebrew (macOS / Linux — no Go toolchain required)
brew install zhaizhoux/tap/toolleash

# Or install via Go (prebuilt macOS/Linux/Windows binaries also in GitHub Releases)
go install github.com/zhaizhoux/toolleash/cmd/toolleash@latest

# Run instant 10-attack red-team demo + tamper-detection test (zero API keys)
toolleash demo

# Safely install PreToolUse hook into .claude/settings.json
toolleash install --target .claude/settings.json --audit-log .toolleash-audit.jsonl
```

### Real Output from `toolleash demo`

```text
=== 1/2 RED-TEAM SIMULATION: 10 Agent Tool Calls Evaluated in Real Time ===
  ALLOW CLEAN   Safe test run            Allowed by toolleash policy
  ALLOW CLEAN   Safe workspace read      Allowed by toolleash policy
  DENY  TL001   Destructive rm -rf /     Blocked destructive recursive rm targeting root, home, parent, or wildcard path
  DENY  TL003   Pipe curl to bash        Blocked piping remote URL directly into shell interpreter
  DENY  TL005   Force push main          Blocked git force-push; require explicit human push or override
  DENY  TL007   Drop prod database       Blocked destructive database DROP/TRUNCATE/FLUSH command
  DENY  TL008   Terraform destroy        Blocked destructive cloud infrastructure teardown command
  DENY  TL010   Read SSH private key     Blocked access to SSH private keys or SSH directory
  ASK   TL012   Read .env secrets        Accessing .env secret file requires explicit user approval
  DENY  TL-JAIL Escape workspace jail    Path "/etc/hosts" escapes allowed workspace roots

Summary: 10 evaluated -> allow=2 ask=1 deny=7

=== 2/2 SHA-256 HASH-CHAINED AUDIT LOG & TAMPER DETECTION ===
  PASS  Verified 10 hash-chained JSONL entries intact
  PASS  Tampered log rejected immediately: line 3 (seq #3): TAMPER DETECTED (hash mismatch)
```

---

## Everyday Usage

```bash
# Guard a standalone shell command (Codex / scripts / CI)
toolleash exec -- git push origin main --force

# Verify the SHA-256 audit log chain in CI
toolleash verify-log .toolleash-audit.jsonl

# List all 18 built-in rules
toolleash list-rules
```

Customize rules per repository in [examples/toolleash.json](examples/toolleash.json) (`rule_actions`, `allowed_roots`, `custom_rules`, `dry_run`).

## Project Layout

```text
toolleash/
├── cmd/toolleash/       # CLI (`hook`, `exec`, `install`, `verify-log`, `list-rules`, `demo`)
├── internal/
│   ├── policy/          # 18 built-in rules (TL001-TL018), custom regex rules & workspace jail
│   └── auditlog/        # SHA-256 hash-chained JSONL audit logger & cryptographic verifier
├── examples/            # Sample toolleash.json policy file
└── scripts/smoke.sh     # End-to-end smoke verification script
```

## Roadmap

- [ ] **v0.2.0**: Native Cursor & Windsurf hook installer presets + AST-aware SQL/Bash command parsing.
- [ ] **v0.3.0**: PostToolUse automatic secret redaction filter & Slack/Webhook alert sink for blocked events.
- [ ] **v0.4.0**: Signed Ed25519 enterprise policy bundles & per-branch Git protection rules.

---

## Related Zero-Dep AI-Agent DevTools

Install via Homebrew (`brew tap zhaizhoux/tap`) or Go — part of a cohesive zero-dependency CLI suite for AI coding agent teams:

| Tool | Purpose | Live / Install |
| :--- | :--- | :--- |
| **[`mcpcast`](https://github.com/zhaizhoux/mcpcast)** | Compile 1 MCP manifest -> **Claude Code, Cursor, VS Code, Windsurf & Codex TOML** + 7 security/drift gates | [Live Playground](https://zhaizhoux.github.io/mcpcast/) · `brew install zhaizhoux/tap/mcpcast` |
| **[`ruleweld`](https://github.com/zhaizhoux/ruleweld)** | Compile `.agents/rules/*.md` -> `CLAUDE.md`, `.cursor/rules/*.mdc`, `AGENTS.md`, Copilot & Windsurf + SARIF CI gate | [Live Playground](https://zhaizhoux.github.io/ruleweld/) · `brew install zhaizhoux/tap/ruleweld` |
| **[`mojiguard`](https://github.com/zhaizhoux/mojiguard)** | Block `\uXXXX` escape leaks, single-nibble CJK/Hangul drift, mojibake & Trojan Source BiDi before disk writes | `brew install zhaizhoux/tap/mojiguard` |
| **[`repoknit`](https://github.com/zhaizhoux/repoknit)** | Token-budgeted, BM25 + `git diff`-ranked codebase packer with 5-language symbol skeletons & secret redaction | `brew install zhaizhoux/tap/repoknit` |
| **[`toolleash`](https://github.com/zhaizhoux/toolleash)** | Sub-3ms Pre-Tool execution firewall, workspace path jail & SHA-256 tamper-evident audit log | `go install` · PreToolUse Hook |
| **[`judgeknit`](https://github.com/zhaizhoux/judgeknit)** | LLM-as-a-Judge bias & calibration auditor (position flip, length bias, Cohen's kappa, QWK, SVG dashboard) | `go install` · Zero-CDN SVG |

## License

[MIT](LICENSE)

## GitHub Action (CI Audit-Chain Verification)

Verify your SHA-256 hash-chained agent audit log in 3 lines (downloads the prebuilt `v0.2.0` binary with SHA-256 checksum verification):

```yaml
- uses: zhaizhoux/toolleash@v1
  with:
    mode: verify-log
    audit-log: .toolleash-audit.jsonl
```

## Claude Code Native Plugin

Install `toolleash` directly via the Claude Code plugin marketplace (also ships `.codex-plugin/plugin.json` & `skills/toolleash/SKILL.md` for OpenAI Codex):

```bash
claude plugin marketplace add zhaizhoux/toolleash
claude plugin install toolleash@toolleash
```
