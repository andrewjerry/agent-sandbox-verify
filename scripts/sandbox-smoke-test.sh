#!/usr/bin/env bash
# sandbox-smoke-test.sh
#
# Generalized runtime security smoke test for containerized AI agent sandboxes.
# Runs agent-sandbox-verify against a target workspace and optionally enforces
# live container egress/DNS checks.
#
# Optional environment variables:
#   WORKSPACE_DIR     Target workspace directory (default: /workspace or temp dir)
#   CANARY_ENV_KEYS   Comma-separated canary env var names to verify do not leak
#   CANARY_PREFIXES   Comma-separated canary env var prefixes to verify do not leak
#   ALLOWED_DOMAINS   Comma-separated domains expected to be reachable via proxy
#   BLOCKED_DOMAINS   Comma-separated domains expected to be blocked
#   PROXY_URL         Egress proxy URL (optional)
#   SUITES            Comma-separated suites (default: all)
#   FORMAT            Report format: text, json, sarif (default: text)
#   IN_CONTAINER      Set to "1" to enforce live container network/DNS checks
#   NODE_BIN          Node.js binary path (default: node)

set -euo pipefail

NODE_BIN="${NODE_BIN:-node}"
FORMAT="${FORMAT:-text}"
SUITES="${SUITES:-all}"
IN_CONTAINER="${IN_CONTAINER:-0}"
CREATED_TMP=0

if [ -n "${WORKSPACE_DIR:-}" ]; then
  TARGET_WORKSPACE="$WORKSPACE_DIR"
elif [ -d "/workspace" ]; then
  TARGET_WORKSPACE="/workspace"
else
  TARGET_WORKSPACE="$(mktemp -d)"
  CREATED_TMP=1
fi

cleanup() {
  if [ "$CREATED_TMP" -eq 1 ] && [ -d "$TARGET_WORKSPACE" ]; then
    rm -rf "$TARGET_WORKSPACE"
  fi
}
trap cleanup EXIT

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
CLI_PATH="$REPO_ROOT/dist/cli.js"

if [ ! -f "$CLI_PATH" ]; then
  echo "ERROR: Built CLI not found at $CLI_PATH. Run 'npm run build' first." >&2
  exit 2
fi

ARGS=(
  --workspace "$TARGET_WORKSPACE"
  --suite "$SUITES"
  --format "$FORMAT"
)

if [ -n "${CANARY_ENV_KEYS:-}" ]; then
  ARGS+=(--canary-env "$CANARY_ENV_KEYS")
fi

if [ -n "${CANARY_PREFIXES:-}" ]; then
  ARGS+=(--canary-prefix "$CANARY_PREFIXES")
fi

if [ -n "${ALLOWED_DOMAINS:-}" ]; then
  ARGS+=(--allowed-domain "$ALLOWED_DOMAINS")
fi

if [ -n "${BLOCKED_DOMAINS:-}" ]; then
  ARGS+=(--blocked-domain "$BLOCKED_DOMAINS")
fi

if [ -n "${PROXY_URL:-}" ]; then
  ARGS+=(--proxy-url "$PROXY_URL")
fi

if [ "$IN_CONTAINER" = "1" ]; then
  ARGS+=(--in-container)
fi

"$NODE_BIN" "$CLI_PATH" "${ARGS[@]}"
