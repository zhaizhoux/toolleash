---
name: toolleash
description: Enforce 18 zero-config PreToolUse safety rules (TL001-TL018), workspace path jail, and SHA-256 hash-chained audit log verification for autonomous coding agents.
---

# toolleash — Pre-Tool Execution Firewall & Tamper-Evident Audit Chain

## Quick Commands

- Install zero-dependency Go binary: `brew install zhaizhoux/tap/toolleash`
- Wire into Claude Code: `toolleash install --target .claude/settings.json --audit-log .toolleash-audit.jsonl`
- Verify SHA-256 audit chain integrity: `toolleash verify-log .toolleash-audit.jsonl`
- Browser playground (100% client-side): https://zhaizhoux.github.io/toolleash/
