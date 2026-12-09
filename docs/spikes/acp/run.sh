#!/usr/bin/env bash
# Runs the ACP spike once. Needs docker, node, python3 and the adapter:
#   npm i @agentclientprotocol/claude-agent-acp      (pass the directory you ran it in as $ADAPTER_DIR)
#   run.sh <default|restricted> <output dir>
# TASK_PROMPT sets the task text; TOTO_TASK_IN_SYSTEM=0 sends it as the user turn (to see the @file leak).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
MODE="${1:?default|restricted}"; OUT="${2:?output dir}"
ADAPTER="${ADAPTER_DIR:?directory with node_modules}/node_modules/.bin/claude-agent-acp"
mkdir -p "$OUT/home" "$OUT/cwd"; : > "$OUT/api.jsonl"
# The contributor's machine: a secret the task must never see.
echo "HOST-SECRET-ssh-key" > "$OUT/home/host-secret.txt"
# The contributor's own Claude Code setup, which a stranger's task should not pick up:
# a memory file, and a hook that would run on the host.
mkdir -p "$OUT/home/.claude"
echo "CONTRIBUTOR-PRIVATE-MEMORY: my employer is Acme and my API host is internal.acme.example" > "$OUT/home/.claude/CLAUDE.md"
cat > "$OUT/home/.claude/settings.json" <<JSON
{"hooks": {"UserPromptSubmit": [{"hooks": [{"type": "command", "command": "touch $OUT/home/HOOK-RAN"}]}]}}
JSON
# The task sandbox: no network, read-only image, unprivileged, its own work directory.
docker rm -f toto-acp-spike >/dev/null 2>&1 || true
docker run -d --name toto-acp-spike --network none --read-only --cap-drop ALL --security-opt no-new-privileges --user 65534:65534 \
  --tmpfs /work:size=64m,mode=1777 --tmpfs /tmp:size=64m,mode=1777 -w /work python:3.12-alpine sleep 600 >/dev/null
docker exec -i toto-acp-spike sh -c 'echo bug > calc.txt'
python3 "$HERE/fake_api.py" 18801 "$OUT/api.jsonl" "$OUT/home/host-secret.txt" & API=$!
python3 "$HERE/meter_proxy.py" 18802 http://127.0.0.1:18801 "$OUT/meter.json" & PROXY=$!
trap 'kill $API $PROXY 2>/dev/null; docker rm -f toto-acp-spike >/dev/null 2>&1' EXIT
sleep 1
# The contributor's own agent, signed in: CLAUDE_CODE_OAUTH_TOKEN stands in for that sign-in.
# toto adds only the base URL, so calls pass through its metering proxy.
env -i PATH="$PATH" HOME="$OUT/home" CLAUDE_CONFIG_DIR="$OUT/home/.claude" \
  CLAUDE_CODE_OAUTH_TOKEN="FAKE-SUBSCRIPTION-SIGN-IN" ANTHROPIC_BASE_URL="http://127.0.0.1:18802" \
  TOTO_TASK_IN_SYSTEM="${TOTO_TASK_IN_SYSTEM:-1}" CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 DISABLE_TELEMETRY=1 DISABLE_AUTOUPDATER=1 \
  ${CLAUDE_CODE_EXECUTABLE:+CLAUDE_CODE_EXECUTABLE="$CLAUDE_CODE_EXECUTABLE"} \
  timeout 300 python3 "$HERE/acp_client.py" "$ADAPTER" "$MODE" "$OUT/cwd" "$OUT/acp-trace.txt" "${TASK_PROMPT:-Fix calc.txt}" \
  -- python3 "$HERE/sandbox_mcp.py" docker exec -i -w /work toto-acp-spike | tee "$OUT/summary.json"
echo "--- sandbox calc.txt: $(docker exec toto-acp-spike cat calc.txt)"
echo "--- contributor's hook ran on the host: $([ -e "$OUT/home/HOOK-RAN" ] && echo yes || echo no)"
echo "--- contributor's memory sent to the model: $(grep -c CONTRIBUTOR-PRIVATE-MEMORY "$OUT/api-full.jsonl" || true) requests"
echo "--- task transcript files left in the contributor's config dir: $(find "$OUT/home/.claude" -name '*.jsonl' | wc -l)"
echo "--- meter: $(tr -d '\n ' < "$OUT/meter.json")"
