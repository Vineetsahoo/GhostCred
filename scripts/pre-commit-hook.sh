#!/usr/bin/env bash
# GhostCred pre-commit hook
# Install: cp scripts/pre-commit-hook.sh .git/hooks/pre-commit && chmod +x .git/hooks/pre-commit
set -euo pipefail

# The report contains raw secrets: keep it private to this user.
umask 077
REPORT="$(mktemp "${TMPDIR:-/tmp}/ghostcred-precommit-XXXXXX.json")"

echo "🔍 GhostCred: scanning staged changes + AI toolchain configs before commit..."

if ! command -v ghostcred &> /dev/null; then
  echo "⚠️  ghostcred CLI not found. Install with: pip install -e ." >&2
  exit 1
fi

# `set -e` would exit on a failing scan before any status check ran, so test it directly.
if ! ghostcred scan \
  --path . \
  --ai-toolchain \
  --dry-run \
  --redact-report \
  --fail-on-finding \
  --json-out "$REPORT"; then
  echo "" >&2
  echo "❌ Commit blocked: GhostCred detected a secret (possibly in an MCP/IDE config" >&2
  echo "   or shell history reference). See $REPORT." >&2
  exit 1
fi

echo "✅ GhostCred: clean. Proceeding with commit."
rm -f "$REPORT"
