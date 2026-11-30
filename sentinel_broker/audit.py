"""Append-only, hash-chained and HMAC-signed JSON Lines audit log.

Each record:  {"seq", "ts", "prev", ...event..., "hash", "sig"}
  hash = SHA-256 of the canonical JSON of the record without hash/sig
  sig  = HMAC-SHA256(AUDIT_KEY, hash)
  prev = hash of the previous record ("0"*64 for the first)
A sidecar "<log>.head" stores the latest seq/hash (signed) so truncation of
the tail is detected too.

Verification catches: modified records (hash), inserted or forged records
(sig + prev link), deleted records (seq gap + broken prev), reordering (seq
order + prev link) and tail truncation (head anchor).

CLI:  python -m sentinel_broker.audit verify audit.jsonl
      python -m sentinel_broker.audit tamper-demo
"""
import hashlib, hmac, json, os, sys, threading, time

GENESIS = "0" * 64

def canon(d):
    return json.dumps(d, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

def _key():
    return os.environ.get("AUDIT_KEY", "dev-only-change-me").encode()

class AuditLog:
    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        self.seq, self.prev = 0, GENESIS
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        if os.path.exists(path):
            last = None
            with open(path, "rb") as f:
                for line in f:
                    if line.strip(): last = line
            if last:
                rec = json.loads(last)
                self.seq, self.prev = rec["seq"], rec["hash"]

    def append(self, event):
        with self.lock:
            rec = {"seq": self.seq + 1, "ts": round(time.time(), 6), "prev": self.prev, **event}
            h = hashlib.sha256(canon(rec).encode()).hexdigest()
            rec["hash"] = h
            rec["sig"] = hmac.new(_key(), h.encode(), hashlib.sha256).hexdigest()
            line = canon(rec) + "\n"
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(line); f.flush(); os.fsync(f.fileno())
            self.seq, self.prev = rec["seq"], h
            head = {"seq": self.seq, "hash": h}
            head["sig"] = hmac.new(_key(), canon(head).encode(), hashlib.sha256).hexdigest()
            tmp = self.path + ".head.tmp"
            with open(tmp, "w") as f: f.write(canon(head))
            os.replace(tmp, self.path + ".head")
            return rec

def verify(path):
    """Return (ok, problems[], n_records)."""
    problems, prev, expect, n = [], GENESIS, 1, 0
    with open(path, encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            if not line.strip(): continue
            n += 1
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                problems.append(f"line {lineno}: not valid JSON"); continue
            h, sig = rec.pop("hash", None), rec.pop("sig", None)
            calc = hashlib.sha256(canon(rec).encode()).hexdigest()
            if calc != h:
                problems.append(f"line {lineno} (seq {rec.get('seq')}): content modified (hash mismatch)")
            if not sig or not hmac.compare_digest(sig, hmac.new(_key(), (h or "").encode(), hashlib.sha256).hexdigest()):
                problems.append(f"line {lineno} (seq {rec.get('seq')}): bad signature (forged or inserted)")
            if rec.get("seq") != expect:
                problems.append(f"line {lineno}: sequence {rec.get('seq')} where {expect} expected (deleted, inserted or reordered)")
            if rec.get("prev") != prev:
                problems.append(f"line {lineno} (seq {rec.get('seq')}): chain link broken (previous record changed, removed or reordered)")
            prev = h or calc
            expect = (rec.get("seq") or expect) + 1
    head_p = path + ".head"
    if os.path.exists(head_p):
        head = json.load(open(head_p))
        hs = head.pop("sig", "")
        if not hmac.compare_digest(hs, hmac.new(_key(), canon(head).encode(), hashlib.sha256).hexdigest()):
            problems.append("head anchor signature invalid")
        elif head["seq"] != expect - 1 or head["hash"] != prev:
            problems.append(f"tail truncated or replaced: anchor says seq {head['seq']}, log ends at {expect - 1}")
    else:
        problems.append("head anchor missing")
    return (not problems), problems, n

def _demo():
    import tempfile, shutil
    d = tempfile.mkdtemp(); p = os.path.join(d, "audit.jsonl")
    log = AuditLog(p)
    for i in range(6):
        log.append({"type": "decision", "agent": "finance", "tool": f"t{i}", "outcome": "ALLOW"})
    lines = open(p).read().splitlines()
    cases = {
        "untouched": lines,
        "modify record 3": lines[:2] + [lines[2].replace("ALLOW", "BLOCK")] + lines[3:],
        "delete record 4": lines[:3] + lines[4:],
        "swap records 2 and 3": [lines[0], lines[2], lines[1]] + lines[3:],
        "insert forged record": lines[:3] + [lines[2]] + lines[3:],
        "truncate last record": lines[:-1],
    }
    for name, ls in cases.items():
        q = os.path.join(d, "case.jsonl"); open(q, "w").write("\n".join(ls) + "\n")
        shutil.copy(p + ".head", q + ".head")
        ok, probs, _ = verify(q)
        print(f"{name:24s} -> {'INTACT' if ok else 'TAMPER DETECTED: ' + probs[0]}")
    shutil.rmtree(d)

if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "verify":
        ok, probs, n = verify(sys.argv[2])
        print(f"{n} records checked")
        for p in probs: print("  -", p)
        print("AUDIT: INTACT" if ok else "AUDIT: TAMPERED")
        sys.exit(0 if ok else 1)
    elif len(sys.argv) >= 2 and sys.argv[1] == "tamper-demo":
        _demo()
    else:
        print(__doc__)
