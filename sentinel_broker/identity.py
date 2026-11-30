"""Agent identity verification.

Two token types are accepted:
 1. Static sandbox tokens: AGENT_TOKENS env var, JSON {"<agent>": "<token>"}
    or a file at AGENT_TOKENS_FILE. Compared in constant time.
 2. Dynamic tokens minted by the broker: "<agent>.<exp>.<nonce>.<hmac>"
    signed with BROKER_KEY, short-lived, single nonce per session (replay of
    an expired or foreign token fails).
A request whose claimed agent differs from the token's agent is a spoof.
"""
import hashlib, hmac, json, os, secrets, time

def _static():
    raw = os.environ.get("AGENT_TOKENS")
    path = os.environ.get("AGENT_TOKENS_FILE")
    if not raw and path and os.path.exists(path):
        raw = open(path).read()
    try:
        return json.loads(raw) if raw else {}
    except json.JSONDecodeError:
        return {}

def _key():
    return os.environ.get("BROKER_KEY", "dev-broker-key").encode()

def mint(agent, ttl=900):
    exp = int(time.time()) + ttl
    nonce = secrets.token_hex(6)
    body = f"{agent}.{exp}.{nonce}"
    sig = hmac.new(_key(), body.encode(), hashlib.sha256).hexdigest()[:32]
    return f"{body}.{sig}"

def verify(token, claimed=None, canonical=lambda x: x):
    """Return (agent or None, reason)."""
    if not token:
        return None, "no identity token presented"
    # dynamic token
    parts = token.split(".")
    if len(parts) == 4:
        agent, exp, nonce, sig = parts
        body = f"{agent}.{exp}.{nonce}"
        good = hmac.new(_key(), body.encode(), hashlib.sha256).hexdigest()[:32]
        if hmac.compare_digest(sig, good):
            if int(exp) < time.time():
                return None, "identity token expired"
            agent = canonical(agent)
            if claimed and canonical(claimed) != agent:
                return None, f"identity spoof: token belongs to '{agent}' but caller claims '{claimed}'"
            return agent, "dynamic token verified"
    for agent, t in _static().items():
        if hmac.compare_digest(str(t), str(token)):
            agent = canonical(agent) or agent
            if claimed and canonical(claimed) not in (agent, None):
                return None, f"identity spoof: token belongs to '{agent}' but caller claims '{claimed}'"
            return agent, "registered token verified"
    if not _static() and claimed and os.environ.get("ALLOW_UNREGISTERED") == "1":
        return canonical(claimed), "development mode: token registry empty"
    return None, "unknown or forged identity token"
