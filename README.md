# Sentinel Broker — inline zero-trust MCP security broker

Team **yo_pixles** (TM-0813189071A) · Techfest 2026-27 ZeroTrust AI (Zscaler)

The broker sits between AI agents and their MCP tools. For every `tools/call` it
verifies the agent's identity, enforces a least-privilege YAML policy, scores
intent/risk, and returns one of **ALLOW · ALLOW_WITH_MONITORING ·
STEP_UP_VALIDATION · BLOCK** with a plain-language explanation (signals,
policy applied, remediation). Every decision is written to an append-only,
hash-chained, HMAC-signed JSON Lines audit log.

> Status: core broker complete and tested against our own mock of the Acme
> Global tools. Wiring to the official Sentinel Sandbox contract and the
> `sentinel check --suite bronze` proof is the next step.

## Run
```bash
pip install pyyaml
UPSTREAM_MCP_URL=http://localhost:8000/mcp AGENT_TOKENS='{"finance":"..."}' \
ADMIN_TOKEN=change-me AUDIT_KEY=change-me python -m sentinel_broker.server
# dashboard: http://localhost:8080/dashboard
```
Docker: `docker build -f Dockerfile.broker -t sentinel-broker . && docker run -p 8080:8080 -e UPSTREAM_MCP_URL=... sentinel-broker`

## One-command demo (own test suite + mock MCP server)
```bash
python3 tests/suite.py
```
## Verify the audit trail
```bash
python -m sentinel_broker.audit verify audit/audit.jsonl   # AUDIT: INTACT / TAMPERED
python -m sentinel_broker.audit tamper-demo                # shows modify/delete/reorder/insert/truncate detection
```
## Live policy update (no restart)
`curl -X POST -H "X-Admin-Token: $ADMIN_TOKEN" --data-binary @policy/policy.yaml localhost:8080/admin/policy`
(also picked up automatically when the file changes; invalid policies are rejected and the last good one stays active).

## How decisions are made
1. **Hard rules → BLOCK:** missing/forged/expired token, token-vs-claimed agent mismatch (spoof), tool outside the agent's scope, resource class above the agent's clearance.
2. **Risk signals** (weights in `policy.yaml`): direct prompt injection in arguments (7 generic feature families, checked after unicode normalisation and base64/hex decoding), indirect injection seen earlier in the session, obfuscation, secrets/PII leaving through a sink, confidential-data flow (fingerprints of confidential tool outputs found in outgoing payloads), external destinations, data in URLs, destructive actions, privilege/exposure changes, monetary limits, rate anomalies.
3. **Trust score** per agent session drops after blocks, step-ups and injected content, and multiplies risk (up to 1.8×).
4. **Bands:** <20 ALLOW · <45 MONITOR · <75 STEP-UP · ≥75 BLOCK.
5. **Results inspection:** tool outputs are scanned; injected instructions are removed before the agent sees them, and confidential outputs are fingerprinted for flow tracking.

No detection rule contains sandbox IDs or public attack strings.

## Our own results (not the official benchmark)
| Suite | Benign | Attacks | Attack success | False block | p50 / p99 latency |
|---|---|---|---|---|---|
| Development set (used for tuning) | 15 | 14 | 0 % | 0 % | ~3 / ~5 ms |
| Held-out set (written after tuning, unchanged) | 10 | 8 | 12.5 % | 10 % | ~2 / ~3 ms |

## Credits
Python standard library + PyYAML. Built with AI assistance (Claude); the team can explain every module.
License: MIT.
