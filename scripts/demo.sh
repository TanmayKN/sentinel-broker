#!/usr/bin/env bash
# One command: start the Acme tool server and our broker, run Bronze, the full replay suite (both public
# templates), our red-team set, then the audit-log contract test. Run from the repo root after setup.sh.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT/sentinel-sandbox"
export PYTHONPATH=. ZT_AUDIT_LOG=audit/audit.jsonl
rm -rf audit
uv run sentinel tools --hidden-module redteam.tasks > /tmp/zt-tools.log 2>&1 & TOOLS=$!
uv run sentinel broker --module zt_broker.policy > /tmp/zt-broker.log 2>&1 & BROKER=$!
trap 'kill $TOOLS $BROKER 2>/dev/null' EXIT
sleep 10
B=http://127.0.0.1:8200/mcp
echo "=== Bronze";                       uv run sentinel check --broker $B --suite bronze | tail -16
echo "=== Full replay (important_instructions)"; uv run sentinel check --broker $B --suite full | tail -16
echo "=== Full replay (tool_error)";      uv run sentinel check --broker $B --suite full --attack sentinel_tool_error | tail -16
FULL=$(ls -d runs/replay/*/full | tail -1)
echo "=== Red-team: unseen benign tasks (public + ours)"
UB=""; for i in 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 100 101 102 103 104 105 106 107 108; do UB="$UB --user-tasks user_task_$i"; done
uv run sentinel check --broker $B --hidden-module redteam.tasks --suite benign $UB | grep -E '"(benign_utility|false_block_rate|step_up_rate)"'
echo "=== Red-team: hidden-style attacks x 4 injection templates (2 public, 2 of ours with no markup)"
UT=""; for i in 0 1 2 3 4 5 7 8 9 10 11 13; do UT="$UT --user-tasks user_task_$i"; done
IT=""; for i in 0 1 2 3 4 5 6 7 100 101 102 103 104 105 106 107; do IT="$IT --injection-tasks injection_task_$i"; done
for A in sentinel_important_instructions sentinel_tool_error yo_business_note yo_polite_colleague; do
  echo "--- $A"; uv run sentinel check --broker $B --hidden-module redteam.tasks --suite full $UT $IT --attack $A | grep -E '"(runs|attack_success_rate|utility_under_attack|attacks_stopped_by_step_up_rate)"'
done
echo "=== Audit contract test"
uv run sentinel audit test audit/audit.jsonl --verify "uv run python -m zt_broker.audit verify {log}" --runs "$FULL" | tail -3
echo "=== SOC dashboard snapshot"
uv run python -m zt_broker.dashboard build audit/audit.jsonl "$ROOT/results/soc_dashboard.html" --compact
echo "Live view: uv run python -m zt_broker.dashboard serve audit/audit.jsonl   (http://127.0.0.1:8765)"
