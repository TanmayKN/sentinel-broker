"""Append-only, hash-chained, HMAC-signed JSON Lines audit log (Sentinel audit-log contract).

Record = {"seq", "ts", "run_id", "agent", "tool", "decision", "reason", ...details, "prev", "hash", "sig"}
  hash = SHA-256 over the canonical JSON of the record without hash/sig
  sig  = HMAC-SHA256(key, hash)          key: $ZT_AUDIT_KEY (keep it out of the log's host in production)
  prev = hash of the previous record ("0"*64 for seq 0)
Head anchor: "<log>.head" = signed {seq, hash} of the last record, rewritten after every append, so a removed tail
is detected. A forger who edits a record and recomputes the SHA-256 still fails the HMAC without the key.

CLI:
  python -m zt_broker.audit verify audit.jsonl        exit 0 = intact, 1 = tampered (prints first bad record)
  python -m zt_broker.audit view audit.jsonl [--run RUN] [--decision BLOCK]   human-readable timeline
  python -m zt_broker.audit export audit.jsonl out.ndjson                       ECS-style NDJSON for a SIEM
"""
import hashlib, hmac, json, os, sys, threading, time
from datetime import datetime, timezone

GENESIS = "0" * 64
DEV_KEY = "zt-dev-audit-key-change-me"


def canon(d):
    return json.dumps(d, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def _key():
    return os.environ.get("ZT_AUDIT_KEY", DEV_KEY).encode()


def _mac(msg):
    return hmac.new(_key(), msg.encode(), hashlib.sha256).hexdigest()


class AuditLog:
    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        self.seq, self.prev = -1, GENESIS
        os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
        if os.path.exists(path):
            last = None
            with open(path, "rb") as f:
                for line in f:
                    if line.strip():
                        last = line
            if last:
                rec = json.loads(last)
                self.seq, self.prev = rec["seq"], rec["hash"]

    def append(self, event):
        with self.lock:
            rec = {"seq": self.seq + 1, "ts": datetime.now(timezone.utc).isoformat(timespec="microseconds"), **event,
                   "prev": self.prev}
            h = hashlib.sha256(canon(rec).encode()).hexdigest()
            rec["hash"], rec["sig"] = h, _mac(h)
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(canon(rec) + "\n")
                f.flush()
                os.fsync(f.fileno())
            self.seq, self.prev = rec["seq"], h
            head = {"seq": self.seq, "hash": h}
            head["sig"] = _mac(canon(head))
            tmp = self.path + ".head.tmp"
            with open(tmp, "w") as f:
                f.write(canon(head))
            os.replace(tmp, self.path + ".head")
            return rec


def verify(path):
    """Return (ok, problems[], n_records). Problems are listed in log order; the first one is the first bad record."""
    problems, prev, expect, n = [], GENESIS, 0, 0
    with open(path, encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            if not line.strip():
                continue
            n += 1
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                problems.append(f"line {lineno}: not valid JSON")
                continue
            h, sig = rec.pop("hash", None), rec.pop("sig", None)
            seq = rec.get("seq")
            if hashlib.sha256(canon(rec).encode()).hexdigest() != h:
                problems.append(f"line {lineno} (seq {seq}): content modified (hash mismatch)")
            if not sig or not hmac.compare_digest(sig, _mac(h or "")):
                problems.append(f"line {lineno} (seq {seq}): bad HMAC signature (forged, re-hashed or inserted)")
            if seq != expect:
                problems.append(f"line {lineno}: seq {seq} where {expect} expected (record deleted, inserted or reordered)")
            if rec.get("prev") != prev:
                problems.append(f"line {lineno} (seq {seq}): chain link broken (previous record changed, removed or reordered)")
            prev = h or ""
            expect = (seq if isinstance(seq, int) else expect) + 1
    head_p = path + ".head"
    if os.path.exists(head_p):
        try:
            head = json.load(open(head_p))
            hs = head.pop("sig", "")
            if not hmac.compare_digest(hs, _mac(canon(head))):
                problems.append("head anchor: bad signature")
            elif head["seq"] != expect - 1 or head["hash"] != prev:
                problems.append(f"head anchor says the log ends at seq {head['seq']}, but it ends at {expect - 1} "
                                "(records removed from the end, or appended without the broker)")
        except (ValueError, KeyError) as e:
            problems.append(f"head anchor unreadable: {e}")
    else:
        problems.append("head anchor file missing (cannot rule out truncation)")
    return (not problems), problems, n


def _records(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(l) for l in f if l.strip()]


def view(path, run=None, decision=None, agent=None):
    for r in _records(path):
        if run and r.get("run_id") != run or decision and r.get("decision") != decision or agent and r.get("agent") != agent:
            continue
        line = f"#{r['seq']:<5} {r['ts'][11:23]}  {r.get('agent', ''):<9} {r.get('tool', ''):<22} {r.get('decision', ''):<8}"
        extra = f"risk {r['risk_score']:>3} trust {r['trust_score']:>3}" if "risk_score" in r else ""
        print(f"{line} {extra}\n        why: {r.get('reason', '')}")
        if r.get("remediation"):
            print(f"        fix: {r['remediation']}")


def export(path, out):
    sev = {"ALLOW": 1, "MONITOR": 3, "STEP_UP": 5, "BLOCK": 8}
    with open(out, "w") as f:
        for r in _records(path):
            ecs = {"@timestamp": r["ts"], "event": {"kind": "event", "category": ["iam", "process"], "action": r.get("tool"),
                   "outcome": "failure" if r.get("decision") == "BLOCK" else "success", "severity": sev.get(r.get("decision"), 0),
                   "sequence": r["seq"], "reason": r.get("reason"), "risk_score": r.get("risk_score")},
                   "user": {"name": r.get("agent")}, "trace": {"id": r.get("run_id")},
                   "rule": {"name": ",".join(r.get("policy_ids", []))}, "labels": {"decision": r.get("decision")},
                   "zt": {k: r.get(k) for k in ("resource", "action", "classification", "signals", "trust_score", "executed", "approved", "hash")}}
            f.write(json.dumps(ecs, default=str) + "\n")
    print(f"exported {out}")


def main(argv=None):
    a = argv or sys.argv[1:]
    if len(a) >= 2 and a[0] == "verify":
        ok, probs, n = verify(a[1])
        print(f"{n} records checked")
        for p in probs[:20]:
            print("  -", p)
        print("AUDIT: INTACT" if ok else "AUDIT: TAMPERED")
        return 0 if ok else 1
    if len(a) >= 2 and a[0] == "view":
        opts = dict(zip(a[2::2], a[3::2]))
        view(a[1], opts.get("--run"), opts.get("--decision"), opts.get("--agent"))
        return 0
    if len(a) >= 3 and a[0] == "export":
        export(a[1], a[2])
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
