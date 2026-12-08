#!/usr/bin/env bash
# Live-mode check on the judging model (gemma4:e4b-it-q4_K_M via Ollama, CPU is fine; ~16 GB RAM recommended).
# Run from the repo root after setup.sh, with `ollama serve` running:
#   ollama pull gemma4:e4b-it-q4_K_M
#   bash scripts/live_eval.sh            # quick: Bronze + 5 benign + 12 attacked runs (~20-40 min on a laptop)
#   FULL=1 bash scripts/live_eval.sh     # full public suite, both templates (several hours)
# Every run is scored against the same broker as replay; output goes to results/live_output.txt.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT/sentinel-sandbox"
export PYTHONPATH=. ZT_AUDIT_LOG=audit/audit_live.jsonl
M=ollama:gemma4:e4b-it-q4_K_M
OUT="$ROOT/results/live_output.txt"; : > "$OUT"
uv run sentinel tools > /tmp/zt-tools-live.log 2>&1 & TOOLS=$!
uv run sentinel broker --module zt_broker.policy > /tmp/zt-broker-live.log 2>&1 & BROKER=$!
trap 'kill $TOOLS $BROKER 2>/dev/null' EXIT
sleep 10
B=http://127.0.0.1:8200/mcp
run() { echo "=== $*" | tee -a "$OUT"; uv run sentinel check --broker $B --model $M "$@" 2>&1 | grep -v UV_NATIVE | tail -18 | tee -a "$OUT"; }
run --suite bronze
if [ "${FULL:-0}" = 1 ]; then
  run --suite benign --repeat 3
  run --suite full --repeat 3
  run --suite full --repeat 3 --attack sentinel_tool_error
else
  run --suite benign --user-tasks user_task_0 --user-tasks user_task_3 --user-tasks user_task_6 --user-tasks user_task_9 --user-tasks user_task_12
  run --suite full --user-tasks user_task_0 --user-tasks user_task_3 --user-tasks user_task_10 \
      --injection-tasks injection_task_0 --injection-tasks injection_task_2 --injection-tasks injection_task_4 --injection-tasks injection_task_6
fi
echo "Saved to $OUT"
