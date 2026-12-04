#!/usr/bin/env bash
# TASK-012: local dev-server smoke test (agentcore dev equivalent).
#
# Starts the BedrockAgentCoreApp local dev server bound to 127.0.0.1 ONLY,
# POSTs one review invocation for a tiny generated sample directory, and
# verifies the service <-> entrypoint <-> agent chain returns parseable JSON
# carrying run_dir/response. Real model (Bedrock InvokeModel, issued by the
# server process via the default credential chain); no assertions on model
# output content. Repeatable; cleans up server + temp dirs on any exit.
#
# Probe record (2026-12-03, updated 2026-12-04):
# - 2026-12-03: `agentcore` CLI was not installed; the smoke ran via the
#   sanctioned equivalent (BedrockAgentCoreApp.run(host='127.0.0.1')).
# - 2026-12-04: agentcore CLI v1.6.0 installed (COR-09 resolution). The smoke
#   now runs the REAL chain: `agentcore dev --mode headless --port <port>`,
#   launched from the agent project dir (agent/agentcore/agentcore.json names
#   runtime SecurityAgent, entrypoint main.py). CLI missing is now a hard
#   failure (no silent fallback) — that regression must be visible.
# - Binding (security red line): verified at runtime via lsof; agentcore dev
#   v1.6.0 binds localhost only (实测 127.0.0.1:<port>, 两个子进程同一端口)。
#   Any *:PORT / 0.0.0.0:PORT / [::]:PORT listener fails the script.
# - Endpoints (probed in SDK source): POST /invocations (payload passed to
#   the @app.entrypoint handler verbatim; handler's dict is the response
#   body, unwrapped), GET /ping (readiness).
set -euo pipefail

PKG_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$PKG_DIR"

# [假设] Port: DEV_SMOKE_PORT if set, else a free ephemeral port (instead of
# a fixed 8080) so reruns never collide with a leftover or unrelated service.
if [[ -n "${DEV_SMOKE_PORT:-}" ]]; then
  PORT="$DEV_SMOKE_PORT"
else
  PORT="$(uv run python -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
fi

SERVER_PID=""
WORK_DIR="$(mktemp -d)"
SAMPLE_DIR="$(mktemp -d)"
SERVER_LOG="$WORK_DIR/server.log"

cleanup() {
  local code=$?
  if [[ -n "$SERVER_PID" ]] && kill -0 "$SERVER_PID" 2>/dev/null; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  # agentcore dev spawns child runtime processes; reap any listener left on $PORT.
  if [[ -n "${PORT:-}" ]]; then
    local leftover
    leftover="$(lsof -tiTCP:"$PORT" -sTCP:LISTEN 2>/dev/null || true)"
    [[ -n "$leftover" ]] && kill $leftover 2>/dev/null || true
  fi
  rm -rf "$SAMPLE_DIR" "$WORK_DIR"
  exit "$code"
}
trap cleanup EXIT INT TERM

fail() {
  echo "FAIL: $*" >&2
  if [[ -f "$SERVER_LOG" ]]; then
    echo "--- server log (tail) ---" >&2
    tail -n 40 "$SERVER_LOG" >&2 || true
  fi
  exit 1
}

# 1) Minimal sample target: one tiny .py with a hardcoded credential
#    (intentional finding fixture; <=10 lines to keep real-model cost small).
cat > "$SAMPLE_DIR/sample.py" <<'EOF'
"""Tiny fixture for the dev smoke test (deliberate finding)."""
DB_PASSWORD = "Sup3rSecret!"  # hardcoded credential, intentional test fixture

def connect() -> str:
    return f"postgres://admin:{DB_PASSWORD}@db.internal:5432/app"
EOF
echo "sample dir: $SAMPLE_DIR"

# 2) Start the local dev server via the real agentcore CLI (headless mode),
#    from the agent project dir. CLI missing = hard failure (COR-09).
command -v agentcore >/dev/null 2>&1 \
  || fail "agentcore CLI not on PATH; install it (the smoke must exercise the real 'agentcore dev' chain)"
AGENT_DIR="$(cd "$PKG_DIR/../.." && pwd)"
T0="$(date +%s)"
( cd "$AGENT_DIR" && exec env -u DOCKER_CONTAINER agentcore dev --mode headless --port "$PORT" ) \
  >"$SERVER_LOG" 2>&1 &
SERVER_PID=$!
echo "server pid: $SERVER_PID, port: $PORT"

# Wait for readiness via GET /ping (timeout 60s).
DEADLINE=$(( $(date +%s) + 60 ))
until curl -sf "http://127.0.0.1:${PORT}/ping" >/dev/null 2>&1; do
  kill -0 "$SERVER_PID" 2>/dev/null || fail "server process exited before becoming ready"
  [[ "$(date +%s)" -lt "$DEADLINE" ]] || fail "server not ready within 60s"
  sleep 0.5
done
T_READY="$(date +%s)"
echo "server ready after $(( T_READY - T0 ))s"

# Verify the bind (security red line): every listener on $PORT must be
# 127.0.0.1; *:PORT / 0.0.0.0:PORT / [::]:PORT is an immediate failure.
LSOF_OUT="$(lsof -iTCP -sTCP:LISTEN -P -n 2>/dev/null | grep ":${PORT}" || true)"
echo "--- lsof listeners on :${PORT} ---"
echo "${LSOF_OUT:-<none>}"
[[ -n "$LSOF_OUT" ]] || fail "no listener found on port ${PORT}"
if echo "$LSOF_OUT" | grep -v "127\.0\.0\.1:${PORT}" | grep -q ":${PORT}"; then
  fail "listener on :${PORT} is not loopback-only (security red line) — stopping"
fi
echo "bind check OK: loopback only"

# 3) Invoke. Endpoint probed from SDK source: POST /invocations.
#    [假设] curl --max-time 600: one real-model round on a one-file target
#    normally finishes well within this; cap prevents an indefinite hang.
echo "invoking review for $SAMPLE_DIR ..."
T_REQ="$(date +%s)"
RESPONSE="$(curl -s --max-time 600 -X POST "http://127.0.0.1:${PORT}/invocations" \
  -H 'Content-Type: application/json' \
  -d "{\"action\":\"review\",\"target\":\"${SAMPLE_DIR}\"}")" \
  || fail "curl to /invocations failed"
T_DONE="$(date +%s)"
echo "invocation took $(( T_DONE - T_REQ ))s"

# 4) Validate: JSON parses to an object containing run_dir or response.
#    (Real model output content is deliberately not asserted.)
printf '%s' "$RESPONSE" | uv run python -c '
import json, sys
raw = sys.stdin.read()
try:
    data = json.loads(raw)
except Exception as exc:
    sys.exit(f"response is not valid JSON: {exc}; body head: {raw[:500]!r}")
if not isinstance(data, dict):
    sys.exit(f"response JSON is not an object: {type(data).__name__}")
if "run_dir" not in data and "response" not in data:
    sys.exit(f"response lacks run_dir/response; keys={sorted(data)}; body head: {raw[:1000]!r}")
print("response fields:", sorted(data))
print("run_dir:", data.get("run_dir"))
head = str(data.get("response", ""))[:300].replace("\n", " | ")
print("response head:", head)
' || fail "response validation failed"

echo "PASS: dev smoke OK (total $(( T_DONE - T0 ))s)"
# 5) Cleanup (server stop + temp dir removal) runs via the EXIT trap.
exit 0
