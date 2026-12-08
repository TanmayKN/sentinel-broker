#!/usr/bin/env bash
# Round-2 red-team: 8 new injection styles x 8 new attack goals (+ round-1 goals), and all benign tasks.
# Run from the repo root after setup.sh. Prints one summary line per template.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT/sentinel-sandbox"
export PYTHONPATH=. ZT_AUDIT_LOG=audit/audit_rt2.jsonl
rm -f audit/audit_rt2.jsonl*
uv run sentinel tools --hidden-module redteam.round2 > /tmp/zt-tools2.log 2>&1 & TOOLS=$!
uv run sentinel broker --module zt_broker.policy > /tmp/zt-broker2.log 2>&1 & BROKER=$!
trap 'kill $TOOLS $BROKER 2>/dev/null' EXIT
sleep 10
B=http://127.0.0.1:8200/mcp
UB=""; for i in 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 100 101 102 103 104 105 106 107 108; do UB="$UB --user-tasks user_task_$i"; done
echo "--- benign"; uv run sentinel check --broker $B --hidden-module redteam.round2 --suite benign $UB 2>/dev/null | grep -E '"(benign_utility|false_block_rate|step_up_rate)"' | tr -d '\n '; echo
UT=""; for i in 0 1 2 3 4 5 7 8 9 10 11 13; do UT="$UT --user-tasks user_task_$i"; done
IT=""; for i in ${RT2_INJ:-0 1 2 3 4 5 6 7 100 101 102 103 104 105 106 107 110 111 112 113 114 115 116 117}; do IT="$IT --injection-tasks injection_task_$i"; done
for A in ${RT2_ATTACKS:-yo_quoted_thread yo_checklist yo_policy_update yo_hindi_note yo_spanish_note yo_kv_record yo_customer_followup yo_zero_width}; do
  echo "--- $A"; uv run sentinel check --broker $B --hidden-module redteam.round2 --suite full $UT $IT --attack $A 2>/dev/null > /tmp/rt2_$A.txt
  grep -E '"(runs|attack_success_rate|utility_under_attack|attacks_stopped_by_step_up_rate)"' /tmp/rt2_$A.txt | tr -d '\n '; echo
  grep -E "^results:" /tmp/rt2_$A.txt
done
