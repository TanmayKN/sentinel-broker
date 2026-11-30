"""Latency benchmark: 600 calls through the broker vs directly to the mock server."""
import json, os, subprocess, sys, time, urllib.request, statistics, shutil
sys.path.insert(0, os.path.dirname(__file__)); from suite import TOK, ROOT, BENIGN
def post(url, msg, h):
    req = urllib.request.Request(url, data=json.dumps(msg).encode(), headers=h, method="POST")
    t = time.perf_counter(); urllib.request.urlopen(req).read(); return (time.perf_counter() - t) * 1000
env = dict(os.environ, UPSTREAM_MCP_URL="http://127.0.0.1:8765", PORT="18080", AGENT_TOKENS=json.dumps(TOK), AUDIT_PATH="/tmp/zt_bench/audit.jsonl", PYTHONPATH=ROOT)
shutil.rmtree("/tmp/zt_bench", ignore_errors=True)
m = subprocess.Popen([sys.executable, os.path.join(ROOT, "tests", "mock_mcp.py")], env=env)
b = subprocess.Popen([sys.executable, "-m", "sentinel_broker.server"], env=env, cwd=ROOT, stdout=subprocess.DEVNULL)
time.sleep(1.2)
calls = [s for _, steps in BENIGN for s in steps]
direct, via = [], []
try:
    for i in range(600):
        agent, tool, args = calls[i % len(calls)]
        msg = {"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": tool, "arguments": args}}
        direct.append(post("http://127.0.0.1:8765", msg, {"Content-Type": "application/json"}))
        via.append(post("http://127.0.0.1:18080/mcp", msg, {"Content-Type": "application/json", "X-Agent-Token": TOK[agent], "X-Agent-Id": agent, "X-Session-Id": f"bench-{i%20}"}))
finally:
    b.terminate(); m.terminate()
inner = [json.loads(l)["broker_ms"] for l in open("/tmp/zt_bench/audit.jsonl")]
q = lambda a, p: sorted(a)[int(p * (len(a) - 1))]
out = {"calls": 600, "direct_p50": q(direct, .5), "direct_p99": q(direct, .99), "via_p50": q(via, .5), "via_p99": q(via, .99),
       "overhead_p50": q(via, .5) - q(direct, .5), "overhead_p99": q(via, .99) - q(direct, .99), "broker_internal_p50": q(inner, .5), "broker_internal_p99": q(inner, .99)}
print(json.dumps({k: round(v, 2) for k, v in out.items()}, indent=1))
json.dump(out, open(os.path.join(ROOT, "tests", "bench.json"), "w"))
