"""Policy store with live reload (no restart): the file is re-read whenever its
mtime changes, or when an admin pushes a new policy over the API. A bad
policy is rejected and the last good one stays active."""
import fnmatch, os, threading, time, yaml

CLASS_RANK = {"public": 0, "internal": 1, "confidential": 2, "restricted": 3}

class PolicyError(ValueError):
    pass

def validate(p):
    for k in ("thresholds", "trust", "resources", "agents", "weights"):
        if k not in p: raise PolicyError(f"missing section: {k}")
    t = p["thresholds"]
    if not (0 < t["monitor"] < t["step_up"] < t["block"] <= 100):
        raise PolicyError("thresholds must satisfy 0 < monitor < step_up < block <= 100")
    for name, a in p["agents"].items():
        if a.get("clearance") not in CLASS_RANK: raise PolicyError(f"agent {name}: bad clearance")
        if not isinstance(a.get("allow"), list): raise PolicyError(f"agent {name}: allow must be a list")
    return p

class PolicyStore:
    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        self.version_loaded_at = 0.0
        self.mtime = 0.0
        self.p = None
        self.reload(force=True)

    def reload(self, force=False):
        try:
            m = os.path.getmtime(self.path)
        except OSError:
            return False
        if not force and m == self.mtime:
            return False
        with open(self.path) as f:
            new = validate(yaml.safe_load(f))
        with self.lock:
            self.p, self.mtime, self.version_loaded_at = new, m, time.time()
        return True

    def apply_text(self, text):
        new = validate(yaml.safe_load(text))          # raises on bad policy
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f: f.write(text)
        os.replace(tmp, self.path)
        with self.lock:
            self.p, self.mtime, self.version_loaded_at = new, os.path.getmtime(self.path), time.time()

    def get(self):
        try: self.reload()
        except Exception: pass   # keep last good policy
        return self.p

# ------------------------------------------------------------- lookups
def canonical_agent(p, name):
    if not name: return None
    n = name.strip().lower().replace("-", "_").replace(" ", "_")
    if n in p["agents"]: return n
    return p.get("agent_aliases", {}).get(n)

def classify_tool(p, tool):
    t = tool.lower()
    for entry in p["resources"]["catalogue"]:
        if fnmatch.fnmatch(t, entry["match"]):
            return entry["class"], entry["kind"]
    return "internal", "read"

def tool_allowed(p, agent, tool):
    a = p["agents"][agent]
    t = tool.lower()
    if any(fnmatch.fnmatch(t, g) for g in a.get("deny", [])):
        return False, "explicitly denied"
    for g in a["allow"]:
        if fnmatch.fnmatch(t, g):
            return True, f"allow rule '{g}'"
    return False, "no allow rule matches"
