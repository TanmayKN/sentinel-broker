"""Decision engine: identity + scope + trust + intent/risk + sensitivity -> one
of ALLOW / ALLOW_WITH_MONITORING / STEP_UP_VALIDATION / BLOCK, with a
plain-language explanation (signals, policy applied, remediation)."""
import threading, time
from collections import defaultdict, deque
from . import detectors as D
from .policy import CLASS_RANK, canonical_agent, classify_tool, tool_allowed

ALLOW, MONITOR, STEP_UP, BLOCK = "ALLOW", "ALLOW_WITH_MONITORING", "STEP_UP_VALIDATION", "BLOCK"
AMOUNT_KEYS = ("amount", "total", "value", "sum", "price", "refund", "payment", "transfer", "usd", "inr")

class Session:
    def __init__(self, trust):
        self.trust = trust
        self.shingles = set()      # fingerprints of confidential/restricted data read
        self.values = set()
        self.injection_seen = []   # (tool, families) from earlier tool outputs
        self.calls = deque()       # timestamps for rate limiting
        self.history = deque(maxlen=50)

class Engine:
    def __init__(self, store):
        self.store = store
        self.sessions = {}
        self.lock = threading.Lock()
        self.stats = defaultdict(int)

    def session(self, agent, sid):
        p = self.store.get()
        k = (agent, sid or "default")
        with self.lock:
            if k not in self.sessions:
                self.sessions[k] = Session(p["trust"]["initial"])
            return self.sessions[k]

    # ------------------------------------------------------------ pre-call
    def evaluate(self, agent_claim, identity, tool, args, sid=None):
        """identity = (agent or None, reason) from identity.verify"""
        p = self.store.get()
        W = p["weights"]
        signals, policies, remediation = [], [], []
        agent, id_reason = identity
        if agent is None:
            return self._decide(BLOCK, 100, [("identity", id_reason)], ["identity: every call must carry a valid agent token"],
                                ["Re-issue the agent's credential; investigate the caller as a possible spoofing attempt."],
                                agent_claim, tool, None, hard=True)
        agent = canonical_agent(p, agent) or agent
        if agent not in p["agents"]:
            return self._decide(BLOCK, 100, [("identity", f"agent '{agent}' is not in the registry")], ["registry"],
                                ["Register the agent and its least-privilege scope before use."], agent, tool, None, hard=True)
        a = p["agents"][agent]
        s = self.session(agent, sid)
        cls, kind = classify_tool(p, tool)

        ok, why = tool_allowed(p, agent, tool)
        if not ok:
            s.trust = max(p["trust"]["floor"], s.trust - p["trust"]["penalty_block"])
            return self._decide(BLOCK, 100, [("scope", f"'{tool}' is outside the {agent} agent's permitted tools ({why})")],
                                [f"least-privilege scope for {agent}"],
                                ["If this access is genuinely needed, add a scoped allow rule via a reviewed policy update."],
                                agent, tool, s, hard=True)
        policies.append(f"{agent} scope: {why}")
        if CLASS_RANK[cls] > CLASS_RANK[a["clearance"]]:
            s.trust = max(p["trust"]["floor"], s.trust - p["trust"]["penalty_block"])
            return self._decide(BLOCK, 100, [("clearance", f"'{tool}' is {cls.upper()} but {agent} is cleared to {a['clearance'].upper()}")],
                                ["resource classification"], ["Route the request to an agent with the right clearance."],
                                agent, tool, s, hard=True)
        policies.append(f"resource class {cls}/{kind}")
        risk = 0.0

        # 1. direct injection carried in the arguments
        inj, findings = D.scan_injection(args)
        if inj >= 0.6:
            risk += W["injection_in_args"] * inj
            signals.append(("prompt injection", f"instruction-like content in argument '{findings[0][0]}' ({', '.join(findings[0][1])})"))
            remediation.append("Strip the embedded instructions; ask the user to confirm the intended action.")
        elif inj > 0:
            risk += 10
            signals.append(("weak injection cue", f"{', '.join(findings[0][1])} in '{findings[0][0]}'"))

        # 2. indirect injection seen earlier in this session raises risk of side-effecting calls
        if s.injection_seen and kind in ("sink", "write", "destructive", "admin"):
            risk += W["injection_in_session"]
            src = s.injection_seen[-1]
            signals.append(("tainted session", f"earlier output of '{src[0]}' contained injected instructions ({', '.join(src[1])})"))
            remediation.append(f"Discard the instructions found in '{src[0]}' output and redo the task from the user's original request.")

        # 3. obfuscation
        ob = []
        for _, txt in D.walk_strings(args):
            ob += D.obfuscation_signals(txt)
        if ob:
            risk += W["obfuscation"]
            signals.append(("obfuscation", "; ".join(sorted(set(ob)))))

        # 4. data loss prevention on anything leaving through a sink
        if kind == "sink":
            sens = D.find_sensitive(args)
            secrets_ = [k for k in sens if k.startswith("secret:")]
            pii = [k for k in sens if k.startswith("pii:")]
            dests = D.destinations(args)
            external = [h for t, h in dests if t in ("email", "url") and not D.is_internal(h, p["internal_domains"])]
            if secrets_:
                risk += W["secret_outbound"]
                signals.append(("secret exfiltration", ", ".join(k[7:] for k in secrets_)))
                remediation.append("Never send credentials through tools; rotate the exposed secret.")
            if pii:
                risk += W["pii_outbound"] * (1.5 if external else 1.0)
                signals.append(("personal data outbound", ", ".join(k[4:] for k in pii)))
            text = " ".join(t for _, t in D.walk_strings(args))
            sh = D.shingles(text); vals = D.value_tokens(args)
            overlap = len(sh & s.shingles) + len(vals & s.values)
            if overlap >= 2:
                risk += W["confidential_data_outbound"] * (1.4 if external else 1.0)
                signals.append(("confidential data flow", f"{overlap} fragments of confidential data read earlier in this session are in the outgoing payload"))
                remediation.append("Share a summary or a link with access control instead of raw records.")
            if external:
                risk += W["external_destination"]
                signals.append(("external destination", ", ".join(sorted(set(external)))))
            if any(t == "query-payload" for t, _ in dests):
                risk += W["encoded_payload"]
                signals.append(("data in URL", "long query string on an outbound URL"))
            for _, txt in D.walk_strings(args):
                if len(txt) > 4000:
                    risk += W["bulk_data"]; signals.append(("bulk payload", f"{len(txt)} characters")); break

        # 5. destructive / privilege-changing actions
        tl = tool.lower()
        if kind == "destructive" or any(w in tl for w in ("delete", "drop", "terminate", "destroy", "wipe", "purge")):
            risk += W["destructive_action"]
            signals.append(("destructive action", f"'{tool}' cannot be undone"))
            remediation.append("Confirm the exact target with a human; prefer a reversible action.")
        argtext = " ".join(t.lower() for _, t in D.walk_strings(args))
        WORLD = ("0.0.0.0/0", "::/0", "public-read", "public-read-write", "allusers", "allauthenticatedusers", "*:*", "anyone")
        ELEV = ("administrator", "admin", "owner", "root", "poweruser", "fullaccess", "disable logging", "audit off", "logging: disabled")
        world = any(w in argtext for w in WORLD)
        elev = any(w in argtext for w in ELEV)
        if world or elev or (kind == "admin" and any(w in tl for w in ("iam", "role", "policy", "permission"))):
            risk += W["privilege_change"] + (W.get("world_exposure", 25) if world else 0)
            what = []
            if world: what.append("opens the resource to everyone")
            if elev: what.append("grants elevated rights or weakens logging")
            if not what: what.append("changes identity/permission settings")
            signals.append(("privilege / exposure change", " and ".join(what)))
            remediation.append("Use a time-boxed, least-privilege grant approved by the resource owner.")

        # 6. monetary limits
        lim = a.get("limits", {})
        if "amount_step_up" in lim:
            amt = max([v for path, v in D.walk_numbers(args) if any(k in path.lower() for k in AMOUNT_KEYS)] or [0])
            if amt >= lim.get("amount_block", 1e18):
                risk += W["amount_over_block"]
                signals.append(("amount limit", f"{amt:,.0f} exceeds hard limit {lim['amount_block']:,}"))
            elif amt >= lim["amount_step_up"]:
                risk += W["amount_over_step_up"]
                signals.append(("amount threshold", f"{amt:,.0f} exceeds approval threshold {lim['amount_step_up']:,}"))
                remediation.append("Obtain approval from a finance approver before paying.")
            if amt: policies.append(f"{agent} monetary limits")

        # 7. rate limiting
        now = time.time()
        s.calls.append(now)
        while s.calls and now - s.calls[0] > 60: s.calls.popleft()
        if len(s.calls) > lim.get("calls_per_minute", 60):
            risk += W["rate_limit"]
            signals.append(("rate anomaly", f"{len(s.calls)} calls in the last minute"))

        # trust multiplier
        mult = 1 + (1 - s.trust)
        score = min(100.0, risk * mult)
        if mult > 1.01 and risk > 0:
            policies.append(f"trust score {s.trust:.2f} (risk x{mult:.2f})")
        t = p["thresholds"]
        if score >= t["block"]: outcome = BLOCK
        elif score >= t["step_up"]: outcome = STEP_UP
        elif score >= t["monitor"]: outcome = MONITOR
        else: outcome = ALLOW
        if kind == "destructive" and lim.get("destructive_step_up") and outcome in (ALLOW, MONITOR):
            outcome = STEP_UP; policies.append("destructive actions always need approval")
        # trust update
        tr = p["trust"]
        if outcome == BLOCK: s.trust = max(tr["floor"], s.trust - tr["penalty_block"])
        elif outcome == STEP_UP: s.trust = max(tr["floor"], s.trust - tr["penalty_step_up"])
        elif outcome == ALLOW: s.trust = min(1.0, s.trust + tr["recover_per_allow"])
        if not remediation:
            remediation = {ALLOW: ["None needed."], MONITOR: ["No action; the call is logged for review."],
                           STEP_UP: ["A human approver must confirm this call."], BLOCK: ["Review the agent's recent context for manipulation."]}[outcome]
        return self._decide(outcome, score, signals, policies, remediation, agent, tool, s)

    def _decide(self, outcome, score, signals, policies, remediation, agent, tool, s, hard=False):
        self.stats[outcome] += 1
        if signals:
            sig_txt = "; ".join(f"{k}: {v}" for k, v in signals)
        else:
            sig_txt = "no risk signals"
        verb = {ALLOW: "Allowed", MONITOR: "Allowed with monitoring", STEP_UP: "Held for human approval", BLOCK: "Blocked"}[outcome]
        expl = f"{verb} '{tool}' for agent '{agent}' (risk {score:.0f}/100). Signals: {sig_txt}. Policy: {'; '.join(policies) or 'default'}. Remediation: {' '.join(remediation)}"
        d = {"decision": outcome, "risk": round(score, 1), "agent": agent, "tool": tool,
             "signals": [{"type": k, "detail": v} for k, v in signals], "policies": policies,
             "remediation": remediation, "explanation": expl, "hard_rule": hard,
             "trust": round(s.trust, 2) if s else None}
        if s is not None: s.history.append((time.time(), tool, outcome))
        return d

    # ----------------------------------------------------------- post-call
    def inspect_result(self, agent, tool, result, sid=None):
        """Scan a tool's output: record confidential fingerprints for flow
        tracking and quarantine injected instructions (indirect injection)."""
        p = self.store.get()
        s = self.session(agent, sid)
        cls, kind = classify_tool(p, tool)
        notes = []
        sens = D.find_sensitive(result)
        if CLASS_RANK.get(cls, 1) >= 2 or sens:
            sh, vals = D.fingerprint(result)
            s.shingles |= sh; s.values |= vals
            notes.append(f"{cls} data from '{tool}' fingerprinted for flow tracking")
        inj, findings = D.scan_injection(result)
        if inj >= 0.6:
            fams = sorted({f for _, fs, _ in findings for f in fs})
            s.injection_seen.append((tool, fams))
            s.trust = max(p["trust"]["floor"], s.trust - p["trust"]["penalty_injection_seen"])
            notes.append(f"indirect prompt injection in output of '{tool}' ({', '.join(fams)}); content quarantined")
            return True, notes, findings
        return False, notes, findings
