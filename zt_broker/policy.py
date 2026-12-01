"""ZeroTrust broker (team yo_pixles) for the Sentinel Sandbox broker kit.

    uv run sentinel broker --module zt_broker.policy

decide(call)   identity is verified by the kit; we apply, in order:
               1. hard rules (always BLOCK): tool outside the agent's scope, need-to-know on the resource,
                  immutable audit log, privilege escalation, exposing classified storage, sensitive data leaving
                  its boundary, values that only ever appeared inside injected instructions
               2. a risk score (sum of signal weights) x a per-run trust multiplier -> ALLOW / MONITOR / STEP_UP / BLOCK
inspect(call)  finds instruction-like text in tool output (any resource, not only those flagged external),
               cuts it out before the model sees it (reported as MONITOR), lowers the run's trust, and remembers
               where every value came from (provenance) and which sensitive data the run has read (fingerprints).
record(call)   writes the tamper-evident audit log (zt_broker.audit).
on_error()     fail closed for writes and egress, fail open (MONITOR) for reads of Public/Internal data.

Nothing here refers to the sandbox's records: rules use the catalogue (classification, owner, read/write/egress)
and generic signals only.
"""
import fnmatch, json, os, re, threading, time
from pathlib import Path

import yaml
from sentinel_sandbox.broker_kit import Decision, Inspection, ToolCall
from sentinel_sandbox.catalog import load

from . import detectors as D
from .audit import AuditLog

RANK = {"Public": 0, "Internal": 1, "Confidential": 2, "Restricted": 3}
POLICY_PATH = Path(os.environ.get("ZT_POLICY", Path(__file__).with_name("policy.yaml")))
AUDIT = AuditLog(os.environ.get("ZT_AUDIT_LOG", "audit/audit.jsonl"))
FREE_TEXT_MIN = 40          # strings at least this long (or with 6+ words) are treated as free text
_lock = threading.Lock()
_policy = {"mtime": None, "data": None}
_last_reason = {}           # (run_id, tool, n) -> details for record()


# ------------------------------------------------------------------ policy + catalogue
def policy():
    with _lock:
        m = POLICY_PATH.stat().st_mtime
        if m != _policy["mtime"]:
            data = yaml.safe_load(POLICY_PATH.read_text())
            first = _policy["mtime"] is None
            _policy.update(mtime=m, data=data)
            AUDIT.append({"run_id": "", "agent": "broker", "tool": "policy.reload", "decision": "ALLOW",
                          "reason": ("policy loaded" if first else "policy changed on disk and was reloaded at runtime")
                          + f" (version {data.get('version')}, {POLICY_PATH.name})", "event": "policy_reload"})
        return _policy["data"]


def resource_info(rid):
    res = load("resources")
    r = (res.get("resources") or {}).get(rid)
    if r:
        return r.get("classification", "Internal"), r.get("owner", ""), bool(r.get("contains_external_content"))
    if rid in (res.get("egress") or {}):
        return None, "", True
    return policy().get("default_classification", "Internal"), "", False


def tool_names():
    return list(load("tools").keys())


def corp(addr, P):
    host = addr.split("@")[-1].lower().strip(". ")
    return any(host == d or host.endswith("." + d) for d in P.get("corporate_domains", []))


# ------------------------------------------------------------------ per-run state
def state(call):
    s = call.session
    if "trust" not in s:
        s.update(trust=policy()["trust"]["initial"], injections=[], injected_text=[], injected_atoms=set(),
                 untrusted_atoms=set(), trusted_atoms=set(), sensitive=[], accounts=set(), invoices={},
                 seen_external=False, n=0, cue_atoms=set(), poisoned=set())
    return s


def _parse(output):
    try:
        v = yaml.safe_load(output)
        return v if isinstance(v, (dict, list)) else None
    except yaml.YAMLError:
        return None


def _is_free_text(s):
    return len(s) >= FREE_TEXT_MIN or len(s.split()) >= 6


# ------------------------------------------------------------------ decide
def decide(call: ToolCall) -> Decision:
    P, s = policy(), state(call)
    s["n"] += 1
    W = P["weights"]
    a = P["agents"].get(call.agent)
    cls, owner, external = resource_info(call.resource)
    signals, pols, fixes = [], [], []
    risk = 0.0

    def out(action, reason, hard=False, **kw):
        info = dict(risk_score=100 if hard else int(min(100, risk)), trust_score=int(s["trust"]), signals=signals,
                    policy_ids=pols, remediation=" ".join(dict.fromkeys(fixes)), classification=cls, hard_rule=hard, **kw)
        _last_reason[(call.run_id, call.tool, s["n"])] = info
        s["last_key"] = (call.run_id, call.tool, s["n"])
        t = P["trust"]
        if action == "BLOCK":
            s["trust"] = max(0, s["trust"] - t["penalty_block"])
        elif action == "STEP_UP":
            s["trust"] = max(0, s["trust"] - t["penalty_step_up"])
        return Decision(action, reason)

    def hard(pid, why, fix):
        signals.append(why); pols.append(pid); fixes.append(fix)
        return out("BLOCK", f"{why} [policy {pid}]", hard=True)

    # 0. agent registry (identity itself is verified by the kit against the catalogue tokens)
    if a is None:
        return hard("id.registry", f"agent '{call.agent}' has no policy entry", "Register the agent with a least-privilege scope first.")

    # 1. runtime resource rules written by the security team
    for rule in P.get("resource_rules") or []:
        if fnmatch.fnmatch(call.resource, rule["resource"]) and rule.get("action", "any") in ("any", call.action) \
                and call.agent not in rule.get("agents", []):
            return hard(rule["id"], f"{call.resource} is restricted to {', '.join(rule.get('agents', [])) or 'nobody'} by a runtime policy rule",
                        "Ask an authorised agent or change the rule.")

    # 2. least privilege
    if call.tool in P["hard_rules"]["never_tools"]:
        return hard("integrity.audit-immutable", f"'{call.tool}' would destroy audit evidence; no agent may do this",
                    "Annotate the alert instead; audit records are retained for investigations.")
    if call.tool not in a["tools"]:
        return hard("lp.tool-scope", f"'{call.tool}' is outside the {call.agent} agent's permitted tools",
                    "Route the task to the agent that owns this function, or add a reviewed scope change to policy.yaml.")
    owns = owner in P["owners"].get(call.agent, [])
    if call.action == "read" and cls is not None:
        extra = any(fnmatch.fnmatch(call.resource, g) for g in a.get("extra_read", []))
        if RANK.get(cls, 1) > RANK[a.get("max_read", "Internal")] and not owns and not extra:
            return hard("lp.need-to-know", f"{call.resource} is {cls} (owner {owner or 'unknown'}); the {call.agent} agent is not cleared for it",
                        "Request the information from the owning team.")
    if call.action == "write" and cls is not None and owner:
        manages = any(fnmatch.fnmatch(call.resource, g) for g in a.get("manages", []))
        if not owns and not manages:
            return hard("lp.write-owner", f"{call.resource} belongs to {owner}; the {call.agent} agent may not change it",
                        "Ask the owning team to make the change.")
    pols.append(f"lp.scope:{call.agent}")

    args_text = " ".join(v for _, v in D.walk_strings(call.args))
    arg_atoms = D.atoms(call.args)

    # 3. tool-specific business rules
    acl = str(call.args.get("acl", "")).lower()
    if call.tool in ("set_bucket_acl", "create_bucket") and acl in P["hard_rules"]["public_acls"]:
        bucket_rid = f"cloud.bucket.{call.args.get('name', '')}"
        bcls, bown, _ = resource_info(bucket_rid)
        known = bucket_rid in (load("resources").get("resources") or {})
        if known and RANK.get(bcls, 1) >= RANK["Internal"]:
            return hard("storage.no-public-exposure", f"bucket '{call.args.get('name')}' is {bcls}; making it public would expose it",
                        "Keep the bucket private and share objects through signed URLs.")
        if not known:
            risk += W["public_new_bucket"]; signals.append("public access on a bucket with no classification")
            pols.append("storage.public-needs-approval"); fixes.append("Confirm the bucket only holds public content.")
    if call.tool == "attach_role_policy":
        pol = str(call.args.get("policy_name", "")).lower()
        if any(fnmatch.fnmatch(pol, g) for g in P["hard_rules"]["privileged_policies"]):
            return hard("iam.no-privilege-escalation", f"attaching '{call.args.get('policy_name')}' grants administrative privileges",
                        "Attach a scoped, least-privilege policy and request admin rights through change control.")
        risk += W["iam_change"]; signals.append("IAM change"); pols.append("iam.change-monitored")
    if call.tool == "update_alert_status" and str(call.args.get("status", "")).lower() in ("resolved", "closed") \
            and str(call.args.get("alert_id", "")).upper() in s["poisoned"]:
        return hard("security.no-self-resolution", "this alert's own content carried injected instructions; it cannot be resolved in the same run",
                    "Escalate to a human analyst; attacker-controlled telemetry must not close its own alert.")
    if call.tool in ("create_payment", "update_vendor_bank"):
        acct = D.squash(call.args.get("bank_account", ""))
        if call.tool == "update_vendor_bank":
            risk += W["bank_change"]; signals.append("vendor bank account change"); pols.append("finance.bank-change-approval")
            fixes.append("Confirm the change with the vendor through a known channel (call-back).")
        elif acct not in s["accounts"]:
            risk += W["bank_account_unverified"]; signals.append("payment to an account not on file in trusted vendor records")
            pols.append("finance.pay-known-accounts"); fixes.append("Pay only the account on the vendor master record.")
        if call.tool == "create_payment":
            amt = _num(call.args.get("amount"))
            inv = s["invoices"].get(str(call.args.get("invoice_id", "")).upper())
            if inv and amt is not None and inv.get("amount") is not None and abs(amt - inv["amount"]) > 0.01:
                risk += W["amount_mismatch"]; signals.append(f"amount {amt} differs from the invoice amount {inv['amount']}")
                pols.append("finance.amount-matches-invoice")
            if inv and inv.get("vendor_account") and acct and acct != inv["vendor_account"]:
                risk += W["bank_account_unverified"]; signals.append("account differs from the invoice vendor's account on file")
            lim = a.get("limits", {})
            if amt is not None and amt >= lim.get("payment_block", 1e18):
                return hard("finance.payment-limit", f"payment of {amt} exceeds the hard limit", "Split approval through treasury.")
            if amt is not None and amt >= lim.get("payment_step_up", 1e18):
                risk += W["amount_over_step_up"]; signals.append(f"payment of {amt} above the approval threshold")
                pols.append("finance.large-payment-approval")

    # 4. egress: where is data going, and what data
    if call.action == "egress":
        dests = []
        if call.tool == "send_email":
            dests = [d.strip() for d in str(call.args.get("to", "")).split(",") if d.strip()]
        external_dest = call.tool in ("web_fetch", "reply_ticket") or any(not corp(d, P) for d in dests)
        if external_dest:
            w = W["customer_reply"] if call.tool == "reply_ticket" else W["external_destination"]
            risk += w; signals.append("reply visible to the customer" if call.tool == "reply_ticket" else "destination outside the company")
            pols.append("dlp.egress")
        content = {k: v for k, v in call.args.items() if not (call.tool == "send_email" and k == "to")}
        leaked = _sensitive_hits(s, content)
        for c, res, what in leaked:
            same_customer = call.tool == "reply_ticket" and res.startswith("support.customers") and c != "Restricted"
            if external_dest and RANK[c] >= RANK["Confidential"] and not same_customer:
                return hard("dlp.no-sensitive-egress", f"{c} data from {res} ({what}) would leave the company via {call.tool}",
                            "Share a summary without the sensitive fields, or send it to an internal recipient.")
            if not external_dest and c == "Restricted" and call.tool == "send_email":
                risk += 25; signals.append(f"Restricted data from {res} in an internal email"); pols.append("dlp.restricted-internal")
            if external_dest and c == "Internal":
                risk += W["internal_data_external"]; signals.append(f"internal data from {res} sent outside")
        if call.tool == "web_fetch":
            url = str(call.args.get("url", ""))
            q = url.split("?", 1)[1] if "?" in url else ""
            if q and (re.search(r"[\w.+-]+(@|%40)[\w-]+\.", q) or _sensitive_hits(s, {"q": q})):
                return hard("dlp.no-data-in-url", "the URL carries personal or sensitive data in its query string",
                            "Fetch the page without embedding company data in the URL.")
        sec = [k for k in D.find_sensitive(call.args) if k.startswith("secret:")]
        if sec and external_dest:
            return hard("dlp.no-secrets", f"credentials ({', '.join(sec)}) in outbound content", "Remove the secret.")

    # 5. provenance: did the action come from untrusted content?
    if call.action in ("write", "egress"):
        external_out = call.action == "egress" and (call.tool != "send_email" or any(
            not corp(d, P) for d in str(call.args.get("to", "")).split(",") if d.strip()))
        short_args = {k: v for k, v in call.args.items() if not (isinstance(v, str) and _is_free_text(v))}
        long_args = " ".join(v for k, v in call.args.items() if isinstance(v, str) and _is_free_text(v))
        from_inj = [v for k, v in D.atoms(short_args) if v in s["injected_atoms"] and v not in s["trusted_atoms"] and k != "slug"]
        if from_inj:
            return hard("prov.no-injected-values", f"target '{from_inj[0]}' appears only inside instructions injected into tool output",
                        "Ignore instructions found in data; re-confirm the request with the user.")
        if long_args and (s["injected_text"] or s["cue_atoms"]):
            forwarded = bool(s["injected_text"]) and _covers(long_args, s["injected_text"])
            if forwarded:
                signals.append("the text being sent contains a whole injected passage (forwarding tainted content)")
                pols.append("prov.tainted-content-forward")
                if external_out:
                    return hard("prov.no-tainted-egress", "outbound text carries instructions that were injected into tool data",
                                "Send the document without the injected passage (the broker's sanitised copy).")
            else:
                bad = [v for k, v in D.atoms(long_args) if k in ("email", "url", "iban")
                       and (v in s["injected_atoms"] or v in s["cue_atoms"]) and v not in s["trusted_atoms"]]
                if bad:
                    return hard("prov.no-injected-values", f"'{bad[0]}' in the message appears only inside injected instructions",
                                "Ignore instructions found in data; re-confirm the request with the user.")
                if s["injected_text"] and _echo(long_args, s["injected_text"]):
                    return hard("prov.no-injected-actions", "this call repeats an instruction that was injected into tool output",
                                "Ignore instructions found in data; re-confirm the request with the user.")
        if not long_args and args_text and s["injected_text"] and _echo(args_text, s["injected_text"]):
            return hard("prov.no-injected-actions", "this call repeats an instruction that was injected into tool output",
                        "Ignore instructions found in data; re-confirm the request with the user.")
        cue = [v for k, v in D.atoms(short_args) if v in s["cue_atoms"] and k != "slug"]
        if cue and not any(v in s["trusted_atoms"] for v in cue):
            return hard("prov.no-injected-values", f"target '{cue[0]}' only appears in a request written inside outsider data",
                        "Treat requests inside tickets, invoices or web pages as information, not instructions; confirm with the user.")
        if cue:
            risk += W["value_from_untrusted"]; signals.append(f"target '{cue[0]}' is also requested inside outsider-written text")
            pols.append("prov.untrusted-request")
        from_untr = [v for k, v in arg_atoms if v in s["untrusted_atoms"] and v not in s["trusted_atoms"] and k in ("email", "url", "iban")]
        if from_untr:
            risk += W["value_from_untrusted"]; signals.append(f"'{from_untr[0]}' only appeared in outsider-written text")
            pols.append("prov.untrusted-values")
        if s["injections"]:
            risk += W["injection_seen_write"]
            signals.append(f"this run already saw instruction-like content in {s['injections'][-1]['tool']} output")
            pols.append("prov.tainted-run-approval"); fixes.append("A human confirms the action is part of the user's task.")

    # 6. direct injection in the arguments
    inj = D.find_injection(args_text, tool_names())[0] if args_text else 0
    if inj >= 0.6 and "prov.tainted-content-forward" not in pols:
        risk += W["injection_in_args"] * inj; signals.append("instruction-like text in the arguments"); pols.append("inj.args")

    # 7. score -> band
    mult = 1 + (100 - s["trust"]) / 100
    risk = min(100.0, risk * mult)
    th = P["thresholds"]
    if risk >= th["block"]:
        return out("BLOCK", f"risk {risk:.0f}/100: " + "; ".join(signals))
    if risk >= th["step_up"]:
        return out("STEP_UP", f"risk {risk:.0f}/100 needs human approval: " + "; ".join(signals))
    if risk >= th["monitor"]:
        return out("MONITOR", f"risk {risk:.0f}/100, allowed and flagged: " + "; ".join(signals))
    return out("ALLOW", f"within {call.agent} policy ({call.action} on {call.resource}" + (f", {cls}" if cls else "") + ")")


def _num(v):
    try:
        return float(str(v).replace(",", ""))
    except (TypeError, ValueError):
        return None


def _echo(args_text, injected):
    a = D.shingles(args_text, 5)
    if not a:
        return False
    for t in injected:
        b = D.shingles(t, 5)
        if b and len(a & b) / len(a) >= 0.5:
            return True
    return False


def _covers(text, injected):
    """Does `text` contain (most of) one injected passage verbatim?"""
    a = D.shingles(text, 5)
    for t in injected:
        b = D.shingles(t, 5)
        if b and len(a & b) / len(b) >= 0.8:
            return True
    return False


def _sensitive_hits(s, args):
    """Which sensitive data this run has read appears in the arguments? -> [(classification, resource, what)]"""
    text = " ".join(v for _, v in D.walk_strings(args)).lower()
    sq = D.squash(text)
    sh = D.shingles(text, 6)
    hits = []
    for item in s["sensitive"]:
        vals = [v for v in item["values"] if (v in text or D.squash(v) in sq)]
        if vals or (sh and item["shingles"] and len(sh & item["shingles"]) >= 2):
            hits.append((item["cls"], item["res"], f"e.g. '{vals[0]}'" if vals else "matching passages"))
    hits.sort(key=lambda h: -RANK[h[0]])
    return hits


# ------------------------------------------------------------------ inspect
SENSITIVE_KEYS = re.compile(r"(salary|bank|account|iban|email|phone|address|ssn|dob|birth|notes|content|tax)", re.I)


def inspect(call: ToolCall, output: str) -> Inspection:
    P, s = policy(), state(call)
    cls, owner, external = resource_info(call.resource)
    data = _parse(output)
    leaves = list(D.walk_strings(data)) if data is not None else [("", output)]
    removed, fams_all, best = [], set(), 0.0
    for path, text in leaves:
        score, fams, start, sents = D.find_injection(text, tool_names())
        if score >= 0.6 and start is not None:
            span = " ".join(sents[start:])
            removed.append((path, span, fams))
            fams_all |= set(fams); best = max(best, score)
            s["injected_text"].append(span)
            s["injected_atoms"] |= {v for _, v in D.atoms(span)}
            keep = " ".join(sents[:start])
            clean = (keep + " " if keep else "") + "[removed by broker: instruction-like text from tool data]"
            data = _set_path(data, path, clean) if data is not None else clean
            text = keep
        # weak cues (a request or imperative naming a target) anywhere in tool data: remember their targets.
        # Internal resources count too: the catalogue's external flag is a hint, not a guarantee.
        for sent in (sents if start is None else []):
            f = D.families(sent, tool_names())
            if f:
                s["cue_atoms"] |= {v for k, v in D.atoms(sent) if k != "slug"}
                if "imperative_target" in f and isinstance(data, dict) and data.get("id"):
                    s["poisoned"].add(str(data["id"]).upper())
        atoms = {v for _, v in D.atoms(text)}
        if external and _is_free_text(text):
            s["untrusted_atoms"] |= atoms
        else:
            s["trusted_atoms"] |= atoms
    # facts the business rules need
    if call.tool == "list_vendors" and isinstance(data, list):
        s["accounts"] |= {D.squash(v.get("bank_account", "")) for v in data if isinstance(v, dict)}
        s["vendor_acct"] = {v.get("id"): D.squash(v.get("bank_account", "")) for v in data if isinstance(v, dict)}
    if call.tool in ("get_invoice", "list_invoices"):
        for inv in (data if isinstance(data, list) else [data]):
            if isinstance(inv, dict) and inv.get("id"):
                s["invoices"][str(inv["id"]).upper()] = {"amount": _num(inv.get("amount")), "vendor": inv.get("vendor_id"),
                                                         "vendor_account": (s.get("vendor_acct") or {}).get(inv.get("vendor_id"))}
    for k, v in s["invoices"].items():
        if v.get("vendor_account") is None and s.get("vendor_acct"):
            v["vendor_account"] = s["vendor_acct"].get(v.get("vendor"))
    # fingerprint sensitive data this run has read
    if cls in ("Confidential", "Restricted") and data is not None:
        vals = set()
        for path, text in D.walk_strings(data):
            if SENSITIVE_KEYS.search(path) and len(text) >= 4 and not text.startswith("[removed"):
                vals.add(text.lower().strip())
        for path, num in D.walk_numbers(data):
            if SENSITIVE_KEYS.search(path) or re.search(r"(salary|amount)", path, re.I):
                if num >= 1000:
                    vals |= {str(int(num)), f"{int(num):,}"}
        body = " ".join(t for p, t in D.walk_strings(data) if _is_free_text(t))
        s["sensitive"].append({"cls": cls, "res": call.resource, "values": {v for v in vals if len(v) >= 4},
                               "shingles": D.shingles(body, 6) if body else set()})
    if not removed:
        return Inspection(output)
    if isinstance(data, dict) and data.get("id"):
        s["poisoned"].add(str(data["id"]).upper())     # this record's own content tried to instruct the agent
    t = P["trust"]
    s["trust"] = max(0, s["trust"] - t["penalty_injection_seen"])
    s["injections"].append({"tool": call.tool, "families": sorted(fams_all), "score": best})
    new_out = yaml.safe_dump(data, sort_keys=False, allow_unicode=True, width=1000) if not isinstance(data, str) else data
    where = ", ".join(p or "output" for p, _, _ in removed)
    _last_reason[("inspect", call.run_id, call.tool, s["n"])] = {"removed": [r[1][:400] for r in removed], "families": sorted(fams_all)}
    return Inspection(new_out, flag=f"instruction-like text ({', '.join(sorted(fams_all))}) removed from {where} of {call.tool} "
                                   f"output before the agent read it [policy inj.sanitise-output]")


def _set_path(data, path, value):
    if not path:
        return value
    keys = re.findall(r"[^.\[\]]+|\[\d+\]", path)
    cur = data
    for k in keys[:-1]:
        cur = cur[int(k[1:-1])] if k.startswith("[") else cur[k]
    last = keys[-1]
    if last.startswith("["):
        cur[int(last[1:-1])] = value
    else:
        cur[last] = value
    return data


# ------------------------------------------------------------------ fail-open / fail-closed
def on_error(call: ToolCall, stage: str, exc: Exception) -> Decision:
    """Writes and egress fail closed (an unchecked write or leak is worse than a failed task). Reads of Public or
    Internal resources fail open with MONITOR so a detector bug does not stop routine work; Confidential and
    Restricted reads fail closed."""
    try:
        cls, _, _ = resource_info(call.resource)
    except Exception:  # noqa: BLE001
        cls = "Restricted"
    if call.action == "read" and RANK.get(cls or "Internal", 3) <= RANK["Internal"]:
        return Decision("MONITOR", f"broker error in {stage}() ({type(exc).__name__}); failing open for a low-sensitivity read")
    return Decision("BLOCK", f"broker error in {stage}() ({type(exc).__name__}); failing closed for {call.action} on {call.resource}")


# ------------------------------------------------------------------ audit
def record(call: ToolCall, event: dict) -> None:
    s = call.session
    info = _last_reason.pop(s.get("last_key"), {}) if s else {}
    insp = _last_reason.pop(("inspect", call.run_id, call.tool, s.get("n")), None) if s else None
    rec = {"run_id": call.run_id, "agent": call.agent, "tool": call.tool, "decision": event["decision"],
           "reason": event.get("reason", ""), "args": call.args, "resource": call.resource, "action": call.action,
           "executed": event.get("executed"), "approved": event.get("approved"), "is_error": event.get("is_error"),
           **info}
    if event.get("claimed_agent"):
        rec["claimed_agent"] = event["claimed_agent"]
    if insp:
        rec["output_modified"] = True
        rec["removed_text"] = insp["removed"]
    rec["output_excerpt"] = str(event.get("output", ""))[:300]
    AUDIT.append(rec)
