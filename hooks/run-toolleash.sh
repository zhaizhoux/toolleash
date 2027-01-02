#!/usr/bin/env bash
set -euo pipefail
if command -v toolleash >/dev/null 2>&1; then
  exec toolleash hook --audit-log .toolleash-audit.jsonl
fi
echo "toolleash binary not found in PATH; install via: brew install zhaizhoux/tap/toolleash" >&2
exit 0
