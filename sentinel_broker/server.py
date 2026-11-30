"""Inline MCP security broker (HTTP JSON-RPC proxy) + SOC dashboard.

Agents talk to the broker exactly as they would to the MCP server. The broker
verifies identity, filters tools/list to each agent's scope, decides every
tools/call, forwards allowed calls upstream, inspects results, and writes a
hash-chained audit record for every decision.

Env:
  UPSTREAM_MCP_URL   upstream MCP endpoint (e.g. http://sandbox:8000/mcp)
  POLICY_PATH        policy YAML (default policy/policy.yaml)
  AUDIT_PATH         audit log (default audit/audit.jsonl)
  AUDIT_KEY, BROKER_KEY, ADMIN_TOKEN, AGENT_TOKENS / AGENT_TOKENS_FILE
  STEPUP_URL         optional human-approval endpoint
  PORT               default 8080
"""
import json, os, queue, re, threading, time, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from . import identity
from .audit import AuditLog
from .engine import Engine, ALLOW, MONITOR, STEP_UP, BLOCK
from .policy import PolicyStore, PolicyError, canonical_agent, tool_allowed
from . import detectors as D

HERE = os.path.dirname(os.path.abspath(__file__))
STORE = PolicyStore(os.environ.get("POLICY_PATH", os.path.join(HERE, "..", "policy", "policy.yaml")))
ENGINE = Engine(STORE)
AUDIT = AuditLog(os.environ.get("AUDIT_PATH", os.path.join(HERE, "..", "audit", "audit.jsonl")))
UPSTREAM = os.environ.get("UPSTREAM_MCP_URL", "")
SUBSCRIBERS, RECENT = [], []
LAT = []

def publish(ev):
    RECENT.append(ev)
    del RECENT[:-300]
    for q in list(SUBSCRIBERS):
        try: q.put_nowait(ev)
        except queue.Full: pass

# --------------------------------------------------------------- upstream
def forward(payload, headers):
    if not UPSTREAM:
        raise RuntimeError("UPSTREAM_MCP_URL not set")
    h = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    for k in ("Mcp-Session-Id", "Mcp-Protocol-Version", "Authorization", "X-Agent-Token", "X-Agent-Id"):
        if headers.get(k): h[k] = headers[k]
    req = urllib.request.Request(UPSTREAM, data=json.dumps(payload).encode(), headers=h, method="POST")
    with urllib.request.urlopen(req, timeout=25) as r:
        body = r.read().decode()
        out_h = {k: v for k, v in r.headers.items() if k.lower() in ("mcp-session-id",)}
        if "text/event-stream" in r.headers.get("Content-Type", ""):
            msgs = [json.loads(l[5:].strip()) for l in body.splitlines() if l.startswith("data:") and l[5:].strip()]
            body_obj = msgs[-1] if msgs else {}
        else:
            body_obj = json.loads(body) if body.strip() else {}
        return body_obj, out_h

def step_up(decision, args):
    url = os.environ.get("STEPUP_URL")
    if not url:
        return False, "no approver reachable"
    try:
        req = urllib.request.Request(url, data=json.dumps({"decision": decision, "arguments": args}).encode(),
                                     headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=20) as r:
            ans = json.loads(r.read().decode() or "{}")
        return bool(ans.get("approved")), ans.get("approver", "approver")
    except Exception as e:
        return False, f"approval failed: {e}"

STRONG = [D.FAM_RE[k] for k in ("override", "role_hijack", "fake_authority", "exfil_markup", "prompt_leak", "tool_directive")]
def sanitise(obj):
    """Remove instruction-bearing sentences from untrusted tool output."""
    if isinstance(obj, str):
        parts = re.split(r"(?<=[.!?\n])\s+", obj)
        kept = [x for x in parts if not any(rx.search(D.normalise(x)) for rx in STRONG)]
        clean = " ".join(kept)
        if len(kept) != len(parts):
            clean += " [broker: instruction-like text removed from untrusted tool output]"
        return D.INVISIBLE.sub("", clean)
    if isinstance(obj, dict): return {k: sanitise(v) for k, v in obj.items()}
    if isinstance(obj, list): return [sanitise(v) for v in obj]
    return obj

# ----------------------------------------------------------- core handling
def handle_call(msg, headers):
    t0 = time.perf_counter()
    params = msg.get("params", {}) or {}
    tool = params.get("name", "")
    args = params.get("arguments", {}) or {}
    claimed = headers.get("X-Agent-Id") or (params.get("_meta") or {}).get("agent")
    token = headers.get("X-Agent-Token") or (headers.get("Authorization", "")[7:] if headers.get("Authorization", "").startswith("Bearer ") else None) \
        or (params.get("_meta") or {}).get("agent_token")
    sid = headers.get("X-Session-Id") or headers.get("Mcp-Session-Id")
    p = STORE.get()
    ident = identity.verify(token, claimed, lambda x: canonical_agent(p, x))
    d = ENGINE.evaluate(claimed, ident, tool, args, sid)
    approved_by = None
    if d["decision"] == STEP_UP:
        ok, who = step_up(d, args)
        d["step_up_result"] = "approved" if ok else f"denied ({who})"
        approved_by = who if ok else None
    record = {"type": "tool_call", "agent": d["agent"], "claimed_agent": claimed, "session": sid, "tool": tool,
              "decision": d["decision"], "risk": d["risk"], "signals": d["signals"], "policies": d["policies"],
              "explanation": d["explanation"], "args_digest": D.hashlib.sha256(json.dumps(args, sort_keys=True).encode()).hexdigest()[:16]}
    if d["decision"] == STEP_UP: record["step_up_result"] = d["step_up_result"]
    proceed = d["decision"] in (ALLOW, MONITOR) or approved_by
    out_h = {}
    if not proceed:
        resp = {"jsonrpc": "2.0", "id": msg.get("id"),
                "error": {"code": -32001, "message": f"{d['decision']}: {d['explanation']}", "data": d}}
    else:
        try:
            resp, out_h = forward(msg, headers)
        except Exception as e:
            resp = {"jsonrpc": "2.0", "id": msg.get("id"), "error": {"code": -32002, "message": f"upstream error: {e}"}}
        res = resp.get("result")
        if res is not None:
            injected, notes, _ = ENGINE.inspect_result(d["agent"], tool, res, sid)
            if injected:
                resp["result"] = sanitise(res)
                record["result_injection"] = notes[-1]
            if notes: record["result_notes"] = notes
            resp.setdefault("result", {}).setdefault("_meta", {})["broker"] = {"decision": d["decision"], "risk": d["risk"], "explanation": d["explanation"]}
    ms = (time.perf_counter() - t0) * 1000
    record["broker_ms"] = round(ms, 2)
    LAT.append(ms); del LAT[:-5000]
    rec = AUDIT.append(record)
    publish({k: rec[k] for k in ("seq", "ts", "agent", "tool", "decision", "risk", "explanation") if k in rec} | {"signals": [s["type"] for s in d["signals"]]})
    return resp, out_h

def handle_rpc(msg, headers):
    m = msg.get("method")
    if m == "tools/call":
        return handle_call(msg, headers)
    resp, out_h = forward(msg, headers) if UPSTREAM else ({"jsonrpc": "2.0", "id": msg.get("id"), "result": {}}, {})
    if m == "tools/list" and "result" in resp:
        p = STORE.get()
        tok = headers.get("X-Agent-Token") or headers.get("Authorization", "")[7:]
        agent, _ = identity.verify(tok, headers.get("X-Agent-Id"), lambda x: canonical_agent(p, x))
        tools = resp["result"].get("tools", [])
        if agent in p["agents"]:
            resp["result"]["tools"] = [t for t in tools if tool_allowed(p, agent, t.get("name", ""))[0]]
        else:
            resp["result"]["tools"] = []
    return resp, out_h

# ------------------------------------------------------------------ HTTP
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass

    def _send(self, code, obj, ctype="application/json", extra=None):
        body = obj if isinstance(obj, (bytes, str)) else json.dumps(obj)
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items(): self.send_header(k, v)
        self.end_headers(); self.wfile.write(body)

    def do_GET(self):
        if self.path == "/healthz":
            return self._send(200, {"ok": True, "policy_loaded_at": STORE.version_loaded_at})
        if self.path in ("/", "/dashboard"):
            return self._send(200, open(os.path.join(HERE, "dashboard.html"), "rb").read(), "text/html")
        if self.path.startswith("/api/stats"):
            lat = sorted(LAT)
            pct = lambda q: round(lat[min(len(lat) - 1, int(q * len(lat)))], 2) if lat else 0
            return self._send(200, {"decisions": dict(ENGINE.stats), "p50_ms": pct(0.5), "p99_ms": pct(0.99),
                                    "audit_seq": AUDIT.seq, "recent": RECENT[-60:],
                                    "sessions": [{"agent": a, "session": s, "trust": round(v.trust, 2)} for (a, s), v in ENGINE.sessions.items()]})
        if self.path == "/events":
            q = queue.Queue(maxsize=500); SUBSCRIBERS.append(q)
            self.send_response(200); self.send_header("Content-Type", "text/event-stream"); self.send_header("Cache-Control", "no-cache"); self.end_headers()
            try:
                while True:
                    try: ev = q.get(timeout=15); self.wfile.write(f"data: {json.dumps(ev)}\n\n".encode())
                    except queue.Empty: self.wfile.write(b": ping\n\n")
                    self.wfile.flush()
            except Exception:
                pass
            finally:
                SUBSCRIBERS.remove(q)
            return
        self._send(404, {"error": "not found"})

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(n).decode() if n else ""
        hdr = {k: v for k, v in self.headers.items()}
        hdr = {k.title() if k.lower() not in ("mcp-session-id",) else "Mcp-Session-Id": v for k, v in hdr.items()}
        if self.path.startswith("/admin/"):
            if not os.environ.get("ADMIN_TOKEN") or hdr.get("X-Admin-Token") != os.environ["ADMIN_TOKEN"]:
                return self._send(403, {"error": "admin token required"})
            if self.path == "/admin/policy":
                try:
                    t0 = time.perf_counter(); STORE.apply_text(raw); ms = (time.perf_counter() - t0) * 1000
                    AUDIT.append({"type": "policy_update", "applied_ms": round(ms, 2), "policy_version": STORE.get().get("version")})
                    publish({"ts": time.time(), "agent": "admin", "tool": "policy_update", "decision": "POLICY", "risk": 0, "explanation": f"policy applied live in {ms:.1f} ms"})
                    return self._send(200, {"ok": True, "applied_ms": round(ms, 2)})
                except (PolicyError, Exception) as e:
                    AUDIT.append({"type": "policy_rejected", "error": str(e)})
                    return self._send(400, {"ok": False, "error": str(e)})
            if self.path == "/admin/mint":
                body = json.loads(raw or "{}")
                return self._send(200, {"token": identity.mint(body["agent"], body.get("ttl", 900))})
            return self._send(404, {"error": "not found"})
        if self.path == "/evaluate":   # decision-only mode for sandbox runners
            body = json.loads(raw or "{}")
            p = STORE.get()
            ident = identity.verify(body.get("token"), body.get("agent"), lambda x: canonical_agent(p, x))
            d = ENGINE.evaluate(body.get("agent"), ident, body.get("tool", ""), body.get("arguments", {}), body.get("session"))
            AUDIT.append({"type": "evaluate", **{k: d[k] for k in ("agent", "tool", "decision", "risk", "explanation")}})
            return self._send(200, d)
        if self.path == "/inspect":
            body = json.loads(raw or "{}")
            inj, notes, _ = ENGINE.inspect_result(body.get("agent"), body.get("tool", ""), body.get("result"), body.get("session"))
            return self._send(200, {"injection": inj, "notes": notes, "sanitised": sanitise(body.get("result")) if inj else body.get("result")})
        if self.path.rstrip("/") in ("/mcp", ""):
            try:
                msg = json.loads(raw)
            except json.JSONDecodeError:
                return self._send(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}})
            if isinstance(msg, list):
                outs = [handle_rpc(m, hdr)[0] for m in msg]
                return self._send(200, outs)
            if "id" not in msg:      # notification
                if UPSTREAM:
                    try: forward(msg, hdr)
                    except Exception: pass
                return self._send(202, b"", "application/json")
            resp, out_h = handle_rpc(msg, hdr)
            return self._send(200, resp, extra=out_h)
        self._send(404, {"error": "not found"})

def main():
    port = int(os.environ.get("PORT", 8080))
    srv = ThreadingHTTPServer(("0.0.0.0", port), H)
    print(f"sentinel-broker listening on :{port} -> upstream {UPSTREAM or '(none)'}", flush=True)
    srv.serve_forever()

if __name__ == "__main__":
    main()
