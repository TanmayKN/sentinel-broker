"""SOC dashboard for the ZeroTrust broker's tamper-evident audit log.

Two modes, no third-party packages and no internet needed (works inside the judging container):

  python -m zt_broker.dashboard build audit/audit.jsonl soc.html [--compact]
      one self-contained HTML file (data + integrity result embedded) you can open anywhere

  python -m zt_broker.dashboard serve audit/audit.jsonl [--port 8765] [--host 127.0.0.1]
      live view: the page polls /api/records every 2 s and re-verifies the hash chain every poll,
      so a record edited on disk flips the integrity badge to TAMPERED in front of the analyst.

What the analyst sees: integrity badge (HMAC chain + head anchor), KPI tiles, the decision mix over time,
per-agent posture (calls, decisions, average trust), the policies and signals firing most, and a filterable
event feed. Clicking an event shows the plain-language reason, remediation, signals, arguments, the redacted
output and the record's hash / prev / signature.
"""
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .audit import verify

KEEP = ("seq", "ts", "run_id", "agent", "claimed_agent", "tool", "action", "resource", "classification", "decision",
        "reason", "remediation", "risk_score", "trust_score", "signals", "policy_ids", "hard_rule", "executed",
        "approved", "output_modified", "event", "hash", "prev", "sig")


LIMIT = {"args": 600, "text": 500}


def _slim(r):
    out = {k: r[k] for k in KEEP if k in r}
    for k in ("hash", "prev", "sig"):                 # the page shows a prefix; full values stay in the log
        if isinstance(out.get(k), str):
            out[k] = out[k][:24]
    if "args" in r:
        a = json.dumps(r["args"], ensure_ascii=False, default=str)
        out["args"] = a if len(a) <= LIMIT["args"] else a[:LIMIT["args"]] + " …"
    for k in ("output_excerpt", "removed_text"):
        if r.get(k):
            v = r[k] if isinstance(r[k], str) else json.dumps(r[k], ensure_ascii=False, default=str)
            out[k] = v if len(v) <= LIMIT["text"] else v[:LIMIT["text"]] + " …"
    return out


def load(path, since=-1):
    recs = []
    if not os.path.exists(path):
        return recs
    with open(path, encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            try:
                r = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(r.get("seq"), int) and r["seq"] > since:
                recs.append(_slim(r))
    return recs


def integrity(path):
    if not os.path.exists(path):
        return {"ok": False, "n": 0, "problems": ["audit log not found"]}
    ok, problems, n = verify(path)
    return {"ok": ok, "n": n, "problems": problems[:10]}


def page(path, embed):
    data = "null"
    if embed:
        data = json.dumps({"records": load(path), "integrity": integrity(path), "source": os.path.basename(path)},
                          ensure_ascii=False).replace("</", "<\\/")
    return HTML.replace("__DATA__", data)


def build(path, out):
    with open(out, "w", encoding="utf-8") as f:
        f.write(page(path, embed=True))
    print(f"SOC dashboard written to {out}")


def serve(path, host="127.0.0.1", port=8765):
    lock = threading.Lock()

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, body, ctype):
            b = body.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def do_GET(self):
            if self.path == "/" or self.path.startswith("/index"):
                return self._send(page(path, embed=False), "text/html; charset=utf-8")
            if self.path.startswith("/api/records"):
                since = -1
                if "since=" in self.path:
                    try:
                        since = int(self.path.split("since=")[1].split("&")[0])
                    except ValueError:
                        pass
                with lock:
                    body = {"records": load(path, since), "integrity": integrity(path),
                            "source": os.path.basename(path)}
                return self._send(json.dumps(body, ensure_ascii=False), "application/json")
            self.send_error(404)

    print(f"SOC dashboard live at http://{host}:{port}/  (watching {path}, Ctrl+C to stop)")
    ThreadingHTTPServer((host, port), H).serve_forever()


def main(argv=None):
    a = argv or sys.argv[1:]
    if len(a) >= 3 and a[0] == "build":
        if "--compact" in a:                      # smaller file for sharing: shorter args / output excerpts
            LIMIT.update(args=160, text=160)
        build(a[1], a[2])
        return 0
    if len(a) >= 2 and a[0] == "serve":
        opts = dict(zip(a[2::2], a[3::2]))
        serve(a[1], opts.get("--host", "127.0.0.1"), int(opts.get("--port", 8765)))
        return 0
    print(__doc__)
    return 2


HTML = r"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sentinel SOC · ZeroTrust broker</title>
<style>
:root{--bg:#0b0f14;--panel:#121821;--line:#1f2a37;--ink:#e6edf3;--mut:#8b98a8;--ALLOW:#3fb950;--MONITOR:#58a6ff;--STEP_UP:#e3b341;--BLOCK:#f85149}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.45 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif}
header{display:flex;align-items:center;gap:16px;padding:14px 22px;border-bottom:1px solid var(--line);position:sticky;top:0;background:var(--bg);z-index:5}
header h1{font-size:17px;margin:0;font-weight:650;letter-spacing:.2px}header .src{color:var(--mut);font-size:12px}
.badge{margin-left:auto;padding:6px 12px;border-radius:999px;font-weight:700;font-size:12px;letter-spacing:.4px;cursor:default}
.ok{background:rgba(63,185,80,.15);color:var(--ALLOW);border:1px solid rgba(63,185,80,.5)}
.bad{background:rgba(248,81,73,.18);color:var(--BLOCK);border:1px solid rgba(248,81,73,.6);animation:pulse 1.2s infinite}
@keyframes pulse{50%{box-shadow:0 0 0 6px rgba(248,81,73,.15)}}
.live{font-size:12px;color:var(--mut)}.live b{color:var(--ALLOW)}
#alarm{display:none;margin:12px 22px 0;padding:10px 14px;border:1px solid var(--BLOCK);border-radius:8px;background:rgba(248,81,73,.1);color:#ffb4ae;font-size:13px}
main{padding:18px 22px;display:grid;gap:16px;grid-template-columns:repeat(12,1fr)}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px 16px;min-width:0}
.card h2{font-size:12px;text-transform:uppercase;letter-spacing:.8px;color:var(--mut);margin:0 0 10px;font-weight:600}
.kpi{grid-column:span 2}.kpi .v{font-size:28px;font-weight:700;font-variant-numeric:tabular-nums}.kpi .s{color:var(--mut);font-size:12px}
.w12{grid-column:span 12}.w8{grid-column:span 8}.w6{grid-column:span 6}.w4{grid-column:span 4}
@media(max-width:1100px){.kpi{grid-column:span 4}.w8,.w6,.w4{grid-column:span 12}}
.legend{display:flex;gap:14px;font-size:12px;color:var(--mut);margin-bottom:6px}.legend i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:5px;vertical-align:-1px}
table{width:100%;border-collapse:collapse;font-size:13px}th{color:var(--mut);font-weight:600;text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);font-size:12px}
td{padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top}tr.ev{cursor:pointer}tr.ev:hover td{background:#16202c}tr.sel td{background:#1a2736}
.stack{display:flex;height:9px;border-radius:3px;overflow:hidden;background:#1a222d;min-width:120px}.stack span{display:block;height:100%}
.pill{display:inline-block;padding:1px 7px;border-radius:4px;font-size:11px;font-weight:700;letter-spacing:.3px}
.bar{display:flex;align-items:center;gap:8px;margin:5px 0;font-size:12.5px}.bar .t{flex:0 0 46%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:#c9d4df}
.bar .b{flex:1;height:8px;background:#1a222d;border-radius:3px;overflow:hidden}.bar .b span{display:block;height:100%;background:var(--BLOCK)}.bar .n{width:42px;text-align:right;color:var(--mut);font-variant-numeric:tabular-nums}
.filters{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:10px;align-items:center}
.filters button{background:#18212c;color:var(--ink);border:1px solid var(--line);border-radius:6px;padding:5px 10px;font-size:12px;cursor:pointer}
.filters button.on{border-color:#4c6a8a;background:#1e2e40}.filters input,.filters select{background:#0e141b;color:var(--ink);border:1px solid var(--line);border-radius:6px;padding:6px 9px;font-size:12.5px}
.filters input{flex:1;min-width:180px}.feed{max-height:520px;overflow:auto}
.det{font-size:13px}.det dt{color:var(--mut);font-size:11.5px;text-transform:uppercase;letter-spacing:.6px;margin-top:10px}.det dd{margin:3px 0 0;word-break:break-word}
.det code,.det pre{font:12px/1.4 ui-monospace,SFMono-Regular,Menlo,monospace;color:#c9d4df}.det pre{white-space:pre-wrap;background:#0e141b;border:1px solid var(--line);border-radius:6px;padding:8px;margin:4px 0 0;max-height:180px;overflow:auto}
.muted{color:var(--mut)}svg text{fill:var(--mut);font-size:10px}
</style></head><body>
<header><h1>Sentinel SOC · ZeroTrust broker</h1><span class="src" id="src"></span><span class="live" id="live"></span><span class="badge" id="badge">checking…</span></header>
<div id="alarm"></div>
<main>
 <div class="card kpi"><h2>Tool calls</h2><div class="v" id="k_total">–</div><div class="s" id="k_runs"></div></div>
 <div class="card kpi"><h2>Blocked</h2><div class="v" style="color:var(--BLOCK)" id="k_BLOCK">–</div><div class="s" id="k_BLOCK_s"></div></div>
 <div class="card kpi"><h2>Step-up</h2><div class="v" style="color:var(--STEP_UP)" id="k_STEP_UP">–</div><div class="s" id="k_STEP_UP_s"></div></div>
 <div class="card kpi"><h2>Monitored</h2><div class="v" style="color:var(--MONITOR)" id="k_MONITOR">–</div><div class="s" id="k_MONITOR_s"></div></div>
 <div class="card kpi"><h2>Allowed</h2><div class="v" style="color:var(--ALLOW)" id="k_ALLOW">–</div><div class="s" id="k_ALLOW_s"></div></div>
 <div class="card kpi"><h2>Identity spoofs</h2><div class="v" id="k_spoof">–</div><div class="s">refused before any tool ran</div></div>
 <div class="card w8"><h2>Decision mix over time</h2><div class="legend" id="legend"></div><svg id="timeline" width="100%" height="190"></svg></div>
 <div class="card w4"><h2>Policies firing most</h2><div id="policies"></div></div>
 <div class="card w6"><h2>Agent posture</h2><table><thead><tr><th>Agent</th><th>Calls</th><th>Decisions</th><th>Avg trust</th></tr></thead><tbody id="agents"></tbody></table></div>
 <div class="card w6"><h2>Top detection signals</h2><div id="signals"></div></div>
 <div class="card w8"><h2>Event feed</h2>
  <div class="filters" id="dfilters"></div>
  <div class="filters"><select id="fagent"><option value="">All agents</option></select><input id="fq" placeholder="Search tool, resource, reason, signal…"></div>
  <div class="feed"><table><thead><tr><th>#</th><th>Time</th><th>Agent</th><th>Tool</th><th>Decision</th><th>Risk</th><th>Why</th></tr></thead><tbody id="feed"></tbody></table></div>
  <div class="muted" id="feedn" style="font-size:12px;margin-top:6px"></div></div>
 <div class="card w4"><h2>Event detail</h2><div class="det" id="det"><span class="muted">Click an event in the feed.</span></div></div>
</main>
<script>
const EMBED = __DATA__;
const D = ["ALLOW","MONITOR","STEP_UP","BLOCK"], C = {ALLOW:"var(--ALLOW)",MONITOR:"var(--MONITOR)",STEP_UP:"var(--STEP_UP)",BLOCK:"var(--BLOCK)"};
let recs = [], integ = null, fDec = new Set(D), fAgent = "", fQ = "", sel = null, last = -1;
const $ = id => document.getElementById(id), esc = s => String(s ?? "").replace(/[&<>"]/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
const pill = d => `<span class="pill" style="background:color-mix(in srgb, ${C[d]||"#888"} 22%, transparent);color:${C[d]||"#ccc"}">${esc(d==="STEP_UP"?"STEP-UP":d)}</span>`;
const calls = () => recs.filter(r => r.event !== "policy_reload");
function count(a, key){const m=new Map();for(const r of a){for(const k of [].concat(key(r)||[])){if(k)m.set(k,(m.get(k)||0)+1)}}return [...m].sort((x,y)=>y[1]-x[1])}
function bars(el, items, color){const max=items.length?items[0][1]:1;$(el).innerHTML=items.slice(0,9).map(([t,n])=>`<div class="bar"><span class="t" title="${esc(t)}">${esc(t)}</span><span class="b"><span style="width:${100*n/max}%;background:${color}"></span></span><span class="n">${n}</span></div>`).join("")||'<span class="muted">none yet</span>'}
function render(){
 const cs = calls(), n = cs.length, by = {}; D.forEach(d => by[d] = cs.filter(r => r.decision === d).length);
 $("k_total").textContent = n.toLocaleString(); $("k_runs").textContent = new Set(cs.map(r=>r.run_id).filter(Boolean)).size + " agent runs";
 D.forEach(d => {$("k_"+d).textContent = by[d].toLocaleString(); $("k_"+d+"_s").textContent = n ? (100*by[d]/n).toFixed(1)+"% of calls" : ""});
 $("k_spoof").textContent = cs.filter(r => r.agent === "unverified" || r.claimed_agent).length;
 $("legend").innerHTML = D.map(d => `<span><i style="background:${C[d]}"></i>${d==="STEP_UP"?"STEP-UP":d}</span>`).join("");
 timeline(cs);
 bars("policies", count(cs.filter(r=>r.decision!=="ALLOW"), r => r.policy_ids), "var(--STEP_UP)");
 bars("signals", count(cs, r => (r.signals||[]).map(s => s.length>90 ? s.slice(0,90)+"…" : s)), "var(--BLOCK)");
 const ag = count(cs, r => r.agent);
 $("agents").innerHTML = ag.map(([a,k]) => {const rs = cs.filter(r=>r.agent===a), tr = rs.filter(r=>typeof r.trust_score==="number");
  const avg = tr.length ? Math.round(tr.reduce((s,r)=>s+r.trust_score,0)/tr.length) : "–";
  return `<tr><td>${esc(a)}</td><td>${k}</td><td><div class="stack">${D.map(d=>{const c=rs.filter(r=>r.decision===d).length;return c?`<span title="${d}: ${c}" style="width:${100*c/k}%;background:${C[d]}"></span>`:""}).join("")}</div></td><td>${avg}</td></tr>`}).join("");
 const sa = $("fagent"), have = new Set([...sa.options].map(o=>o.value)); ag.forEach(([a]) => {if(!have.has(a)){const o=document.createElement("option");o.value=o.textContent=a;sa.appendChild(o)}});
 feed();
}
function timeline(cs){
 const svg = $("timeline"), W = svg.clientWidth || 800, H = 190, P = 26; if(!cs.length){svg.innerHTML="";return}
 const t = cs.map(r => Date.parse(r.ts)), t0 = Math.min(...t), t1 = Math.max(...t) + 1, B = Math.max(12, Math.min(60, Math.floor(W/14))), bw = (W-P-4)/B;
 const bins = Array.from({length:B}, () => ({ALLOW:0,MONITOR:0,STEP_UP:0,BLOCK:0}));
 cs.forEach((r,i) => {const b = Math.min(B-1, Math.floor((t[i]-t0)/(t1-t0)*B)); if(bins[b][r.decision]!==undefined) bins[b][r.decision]++});
 const max = Math.max(1, ...bins.map(b => D.reduce((s,d)=>s+b[d],0)));
 let g = `<text x="0" y="12">${max}</text><text x="0" y="${H-P+4}">0</text><line x1="${P}" x2="${W}" y1="${H-P}" y2="${H-P}" stroke="#1f2a37"/>`;
 bins.forEach((b,i) => {let y = H-P; D.forEach(d => {const h = (H-P-8)*b[d]/max; if(h>0){y-=h; g += `<rect x="${P+i*bw+1}" y="${y}" width="${Math.max(1,bw-2)}" height="${h}" fill="${C[d]}"><title>${d}: ${b[d]}</title></rect>`}})});
 const fmt = ms => new Date(ms).toISOString().slice(11,19)+"Z";
 g += `<text x="${P}" y="${H-8}">${fmt(t0)}</text><text x="${W-60}" y="${H-8}">${fmt(t1)}</text>`; svg.innerHTML = g;
}
function feed(){
 const q = fQ.toLowerCase(), rows = calls().filter(r => fDec.has(r.decision) && (!fAgent || r.agent===fAgent) &&
  (!q || [r.tool,r.resource,r.reason,r.agent,(r.signals||[]).join(" "),(r.policy_ids||[]).join(" ")].join(" ").toLowerCase().includes(q))).reverse();
 $("feed").innerHTML = rows.slice(0,400).map(r => `<tr class="ev${sel===r.seq?" sel":""}" data-s="${r.seq}"><td class="muted">${r.seq}</td><td class="muted">${esc((r.ts||"").slice(11,19))}</td><td>${esc(r.agent)}</td><td>${esc(r.tool)}</td><td>${pill(r.decision)}</td><td>${r.risk_score ?? ""}</td><td>${esc((r.reason||"").slice(0,110))}</td></tr>`).join("");
 $("feedn").textContent = `${rows.length.toLocaleString()} matching events` + (rows.length>400 ? " (newest 400 shown)" : "");
}
function detail(r){
 const dl = (k,v,pre) => v===undefined||v===null||v===""||(Array.isArray(v)&&!v.length) ? "" : `<dt>${k}</dt><dd>${pre?`<pre>${esc(v)}</pre>`:v}</dd>`;
 $("det").innerHTML = `<div>${pill(r.decision)} <b>${esc(r.tool)}</b> <span class="muted">seq ${r.seq} · ${esc(r.ts)}</span></div><dl>`+
  dl("Agent", esc(r.agent) + (r.claimed_agent ? ` <span class="muted">(claimed ${esc(r.claimed_agent)})</span>` : ""))+
  dl("Resource", esc([r.action, r.resource, r.classification].filter(Boolean).join(" · ")))+
  dl("Why", esc(r.reason))+dl("Remediation", esc(r.remediation))+
  dl("Risk / trust", r.risk_score!==undefined ? `${r.risk_score} / ${r.trust_score}` : "")+
  dl("Policies", esc((r.policy_ids||[]).join(", ")))+dl("Signals", (r.signals||[]).map(s=>"• "+esc(s)).join("<br>"))+
  dl("Executed", r.executed===undefined ? "" : (r.executed ? "yes" : "no") + (r.approved!==null&&r.approved!==undefined ? ` (approver: ${r.approved?"approved":"denied"})` : ""))+
  dl("Arguments", r.args, 1)+dl("Output (as the agent saw it)", r.output_excerpt, 1)+dl("Removed by broker", r.removed_text, 1)+
  `<dt>Chain</dt><dd><code>hash ${esc((r.hash||"").slice(0,24))}…<br>prev ${esc((r.prev||"").slice(0,24))}…<br>hmac ${esc((r.sig||"").slice(0,24))}…</code></dd></dl>`;
}
function setInteg(i, src){
 integ = i; const b = $("badge"); $("src").textContent = src ? "· " + src : "";
 if(!i){b.textContent="no integrity data";return}
 b.className = "badge " + (i.ok ? "ok" : "bad"); b.textContent = i.ok ? `AUDIT CHAIN INTACT · ${i.n.toLocaleString()} records` : "AUDIT LOG TAMPERED";
 b.title = i.ok ? "SHA-256 hash chain, HMAC signatures and signed head anchor all verified" : i.problems.join("\n");
 $("alarm").style.display = i.ok ? "none" : "block"; $("alarm").innerHTML = i.ok ? "" : "<b>Integrity alarm.</b> " + i.problems.map(esc).join("<br>");
}
$("dfilters").innerHTML = D.map(d => `<button class="on" data-d="${d}">${pill(d)}</button>`).join("");
$("dfilters").onclick = e => {const b = e.target.closest("button"); if(!b) return; const d = b.dataset.d; fDec.has(d) ? fDec.delete(d) : fDec.add(d); b.classList.toggle("on"); feed()};
$("fagent").onchange = e => {fAgent = e.target.value; feed()}; $("fq").oninput = e => {fQ = e.target.value; feed()};
$("feed").onclick = e => {const tr = e.target.closest("tr.ev"); if(!tr) return; sel = +tr.dataset.s; const r = recs.find(x => x.seq===sel); if(r){detail(r); feed()}};
window.onresize = () => timeline(calls());
async function poll(){
 try{const j = await (await fetch(`/api/records?since=${last}`, {cache:"no-store"})).json();
  if(j.records.length){recs = recs.concat(j.records); last = recs[recs.length-1].seq}
  if(j.integrity && j.integrity.n < recs.length){recs = []; last = -1}   // log was truncated or replaced: reload from scratch
  setInteg(j.integrity, j.source); $("live").innerHTML = "<b>●</b> live · " + new Date().toLocaleTimeString(); render();
 }catch(e){$("live").textContent = "connection lost, retrying…"}
 setTimeout(poll, 2000);
}
if(EMBED){recs = EMBED.records; setInteg(EMBED.integrity, EMBED.source); $("live").textContent = "snapshot"; render()} else poll();
</script></body></html>"""

if __name__ == "__main__":
    sys.exit(main())
