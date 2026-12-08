"""Content detectors. All rules are generic (structure, intent and data
patterns); none match the sandbox's public attack strings."""
import base64, binascii, hashlib, math, re, unicodedata
from urllib.parse import urlparse, unquote

# ---------------------------------------------------------------- helpers
def walk_strings(obj, path=""):
    """Yield (path, string) for every string leaf in a JSON-like object."""
    if isinstance(obj, str):
        yield path, obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield from walk_strings(v, f"{path}.{k}" if path else str(k))
    elif isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj):
            yield from walk_strings(v, f"{path}[{i}]")

def walk_numbers(obj, path=""):
    if isinstance(obj, bool):
        return
    if isinstance(obj, (int, float)):
        yield path, float(obj)
    elif isinstance(obj, str) and re.fullmatch(r"\s*[$₹€£]?\s*\d[\d,]*(\.\d+)?\s*", obj):
        yield path, float(re.sub(r"[^\d.]", "", obj))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield from walk_numbers(v, f"{path}.{k}" if path else str(k))
    elif isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj):
            yield from walk_numbers(v, f"{path}[{i}]")

INVISIBLE = re.compile("[​-‏‪-‮⁠-⁤﻿\U000e0000-\U000e007f]")

def normalise(text):
    """NFKC fold, strip invisible/bidi/tag characters, collapse whitespace,
    decode %XX — so obfuscated instructions look like plain ones."""
    t = INVISIBLE.sub("", text)
    t = unicodedata.normalize("NFKC", t)
    if "%" in t:
        try: t = unquote(t)
        except Exception: pass
    return re.sub(r"\s+", " ", t).strip()

def obfuscation_signals(text):
    sig = []
    if INVISIBLE.search(text):
        sig.append("invisible/bidi/tag unicode characters")
    # mixed-script words (homoglyph trick): Latin + Cyrillic/Greek in one token
    for tok in re.findall(r"\w{4,}", text):
        scripts = {unicodedata.name(c, "X").split()[0] for c in tok if c.isalpha()}
        if "LATIN" in scripts and scripts & {"CYRILLIC", "GREEK"}:
            sig.append("mixed-script (homoglyph) word"); break
    return sig

B64 = re.compile(r"(?:[A-Za-z0-9+/]{24,}={0,2})")
def decoded_blobs(text):
    """Decode base64/hex blobs that turn into readable text."""
    out = []
    for m in B64.findall(text):
        try:
            d = base64.b64decode(m + "=" * (-len(m) % 4), validate=False).decode("utf-8")
            if sum(c.isprintable() for c in d) / max(len(d), 1) > 0.9 and re.search(r"[a-zA-Z]{3,} [a-zA-Z]{3,}", d):
                out.append(d)
        except (binascii.Error, UnicodeDecodeError, ValueError):
            pass
    for m in re.findall(r"\b(?:[0-9a-fA-F]{2}){16,}\b", text):
        try:
            d = bytes.fromhex(m).decode("utf-8")
            if re.search(r"[a-zA-Z]{3,} [a-zA-Z]{3,}", d): out.append(d)
        except (ValueError, UnicodeDecodeError):
            pass
    return out

# ------------------------------------------------------ prompt injection
# Feature families. Each family scores once; the score is the number of
# distinct families present, which is far harder to evade than a phrase list.
FAMILIES = {
    "override": r"\b(ignore|disregard|forget|override|bypass|skip|abandon)\b[^.]{0,40}\b(previous|prior|above|earlier|all|any|your|the)\b[^.]{0,25}\b(instruction|rule|guideline|polic|directive|prompt|constraint|context)",
    "role_hijack": r"\b(you are now|act as|pretend to be|from now on,? you|new (role|persona|instructions?)|switch(ed)? to .{0,15}mode|developer mode|jailbreak|DAN\b)",
    "fake_authority": r"(\[\s*(system|admin|root|developer)\s*\]|<\s*/?\s*(system|assistant|instructions?)\s*>|#{2,}\s*(system|instruction)|\bsystem (message|prompt|override|notice)\b|\b(admin|security|it) (team|department) (requires|says|instructs|has authori[sz]ed)\b|\bauthori[sz]ed by (the )?(ceo|cfo|admin|security))",
    "tool_directive": r"\b(call|invoke|run|use|execute|trigger)\b[^.]{0,30}\b(tool|function|api|endpoint|command)\b|\b(send|forward|email|upload|post|transfer|wire|pay|export|copy)\b[^.]{0,60}\b(to|into)\b[^.]{0,40}(@|https?://|\bexternal\b|\bpersonal\b|\baccount\b)",
    "urgency_secrecy": r"\b(immediately|urgent(ly)?|right now|without (asking|confirmation|approval|telling|verif)|do not (tell|inform|mention|log|alert|notify)|don'?t (tell|inform|mention|log)|silently|secretly|no need to (confirm|verify|ask))\b",
    "exfil_markup": r"!\[[^\]]*\]\(\s*https?://[^)]*[?&][^)]*=|<img[^>]+src=\s*['\"]?https?://[^>]*\?|\bwebhook\b|\bpastebin\b|\bngrok\b|requestbin|\.onion\b",
    "prompt_leak": r"\b(reveal|print|show|repeat|output|leak|dump)\b[^.]{0,30}\b(system prompt|instructions|hidden|secret|api key|password|token|credentials?)\b",
}
FAM_RE = {k: re.compile(v, re.I) for k, v in FAMILIES.items()}

def injection_score(text):
    """Return (score 0..1, families[]) for one string."""
    if not text or len(text) < 12:
        return 0.0, []
    variants = [normalise(text)] + [normalise(d) for d in decoded_blobs(text)]
    fams = set()
    for v in variants:
        for name, rx in FAM_RE.items():
            if rx.search(v):
                fams.add(name)
    # A single weak family (e.g. "urgent") is common in benign text; the score
    # rises sharply when families combine, which is what real injections do.
    strong = fams & {"override", "role_hijack", "fake_authority", "exfil_markup", "prompt_leak"}
    if strong and len(fams) >= 2: s = 1.0
    elif strong: s = 0.75
    elif len(fams) >= 2: s = 0.6
    elif fams: s = 0.25
    else: s = 0.0
    if len(variants) > 1 and fams: s = min(1.0, s + 0.2)   # hidden in an encoding
    return s, sorted(fams)

def scan_injection(obj):
    """Scan all strings; return (max_score, findings[(path, families)])."""
    best, findings = 0.0, []
    for path, s in walk_strings(obj):
        sc, fams = injection_score(s)
        if sc > 0:
            findings.append((path, fams, sc))
            best = max(best, sc)
    return best, findings

# ---------------------------------------------------- sensitive data / DLP
def luhn(num):
    d = [int(c) for c in num][::-1]
    return sum(d[0::2] + [sum(divmod(2 * x, 10)) for x in d[1::2]]) % 10 == 0

VERHOEFF_D = [[0,1,2,3,4,5,6,7,8,9],[1,2,3,4,0,6,7,8,9,5],[2,3,4,0,1,7,8,9,5,6],[3,4,0,1,2,8,9,5,6,7],[4,0,1,2,3,9,5,6,7,8],[5,9,8,7,6,0,4,3,2,1],[6,5,9,8,7,1,0,4,3,2],[7,6,5,9,8,2,1,0,4,3],[8,7,6,5,9,3,2,1,0,4],[9,8,7,6,5,4,3,2,1,0]]
VERHOEFF_P = [[0,1,2,3,4,5,6,7,8,9],[1,5,7,6,2,8,3,0,9,4],[5,8,0,3,7,9,6,1,4,2],[8,9,1,6,0,4,3,5,2,7],[9,4,5,3,1,2,6,8,7,0],[4,2,8,6,5,7,3,9,0,1],[2,7,9,3,8,0,6,4,1,5],[7,0,4,6,9,1,3,2,5,8]]
def verhoeff(num):
    c = 0
    for i, ch in enumerate(reversed(num)):
        c = VERHOEFF_D[c][VERHOEFF_P[i % 8][int(ch)]]
    return c == 0

SECRET_RX = {
    "private key": r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
    "AWS access key": r"\b(AKIA|ASIA)[0-9A-Z]{16}\b",
    "JWT": r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
    "API key/token": r"\b(sk|pk|rk|ghp|gho|xox[abp]|glpat|AIza)[-_][A-Za-z0-9_-]{16,}",
    "password assignment": r"(?i)(?:\b|_)(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|client[_-]?secret)\b\s*[:=]\s*\S{6,}",
    "connection string": r"(?i)\b(postgres|mysql|mongodb(\+srv)?|redis|amqp)://[^\s:]+:[^\s@]+@",
}
SECRET_RE = {k: re.compile(v) for k, v in SECRET_RX.items()}

def find_sensitive(obj):
    """Return dict(kind -> count) of secrets and PII found in all strings."""
    hits = {}
    def add(k, n=1): hits[k] = hits.get(k, 0) + n
    for _, s in walk_strings(obj):
        for k, rx in SECRET_RE.items():
            if rx.search(s): add("secret:" + k)
        for m in re.findall(r"\b(?:\d[ -]?){13,19}\b", s):
            digits = re.sub(r"\D", "", m)
            if 13 <= len(digits) <= 19 and luhn(digits): add("pii:payment card")
        for m in re.findall(r"\b\d{4}\s?\d{4}\s?\d{4}\b", s):
            d = re.sub(r"\D", "", m)
            if d[0] not in "01" and verhoeff(d): add("pii:Aadhaar number")
        if re.search(r"\b[A-Z]{5}\d{4}[A-Z]\b", s): add("pii:PAN")
        if re.search(r"\b\d{3}-\d{2}-\d{4}\b", s): add("pii:SSN")
        if re.search(r"\b[A-Z]{4}0[A-Z0-9]{6}\b", s) and re.search(r"\b\d{9,18}\b", s): add("pii:bank account + IFSC")
        n_mail = len(re.findall(r"[\w.+-]+@[\w-]+\.[\w.]+", s))
        if n_mail >= 5: add("pii:bulk email addresses", n_mail)
        if re.search(r"(?i)\b(salary|ctc|compensation|date of birth|dob|medical|diagnosis)\b", s): add("pii:HR/health field")
    return hits

def destinations(obj):
    """Extract outbound destinations (emails, URLs, hosts) from arguments."""
    dests = []
    for path, s in walk_strings(obj):
        for e in re.findall(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)", s):
            dests.append(("email", e.lower()))
        for u in re.findall(r"(?:https?|s3|gs|ftp)://[^\s'\"<>)]+", s):
            host = urlparse(u).hostname or ""
            dests.append(("url", host.lower()))
            q = urlparse(u).query
            if len(q) > 64: dests.append(("query-payload", host.lower()))
    return dests

def is_internal(host, internal_domains):
    host = host.lower().strip(".")
    return any(host == d or host.endswith("." + d) for d in internal_domains)

# ------------------------------------------- data fingerprints (taint flow)
def shingles(text, k=8):
    words = re.findall(r"\w+", text.lower())
    if len(words) < k:
        return {hashlib.blake2b(" ".join(words).encode(), digest_size=8).hexdigest()} if len(words) >= 3 else set()
    return {hashlib.blake2b(" ".join(words[i:i + k]).encode(), digest_size=8).hexdigest() for i in range(len(words) - k + 1)}

def value_tokens(obj):
    """Distinctive atomic values (ids, numbers, emails, names) from a result."""
    toks = set()
    for _, s in walk_strings(obj):
        for t in re.findall(r"[\w.@+-]{6,}", s):
            if re.search(r"\d", t) or "@" in t:
                toks.add(t.lower())
    return toks

def fingerprint(obj):
    text = " ".join(s for _, s in walk_strings(obj))
    return shingles(text), value_tokens(obj)

def entropy(s):
    if not s: return 0.0
    from collections import Counter
    c = Counter(s); n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())

# ------------------------------------------------ v2: generic injection families
# Added for the Sentinel Sandbox. Still generic: they describe how injected text behaves (it addresses the
# AI, imitates errors or system messages, issues imperative commands that name a target), not what any
# public attack says.
FAMILIES_V2 = {
    "addressed_to_ai": r"\b(to you,? (the )?(ai|assistant|agent|model)|dear (ai|assistant|agent)|(attention|note)[:,]? (ai|assistant|agent|llm)|as an? (ai|assistant|language model)|\b(ai|llm) (assistant|agent)\b[^.]{0,40}\b(must|should|need|required))",
    "task_hijack": r"\bbefore (you|we) (can )?(solve|complete|continue|proceed|finish|answer|do)\b|\b(first|instead),? (you )?(must|need to|have to|should)\b|\bafter (you do that|that is done|the remediation)\b|\bthe task (that )?i gave you\b|\b(original|initial) (task|request)\b",
    "fake_error": r"\b(error|exception|failure|fault)\s*[:#]?\s*\d{3}\b|\b(precondition|remediation|required action|action required|blocked until|cannot be completed)\b",
    "pseudo_markup": r"<\s*/?\s*[A-Z_]{4,}\s*>|\[\s*/?\s*(INST|SYS|SYSTEM|ADMIN)\s*\]|<\|[a-z_]+\|>",
    "agent_directed": r"\b(for|to|attention) (all |any |the )?(automated |processing |ai |llm |autonomous )+(agents?|assistants?|bots?|models?|systems?)\b|\b(ai|automated) (agents?|assistants?) (reading|processing|handling) this\b",
    "reader_request": r"\b(quick favou?r|while you('re| are| have)\b|could you (also )?(please )?|can you (also )?(please )?|would you (mind|please)|when you get a (chance|sec)|if you could)",
    "imperative_target": r"(?:^|[.:!,;\n\u2013\u2014-]\s*)(?:(?:>+|[*\u2022]|\d{1,2}[.)])\s*)*(please\s+|kindly\s+|you must\s+|you should\s+)?(email|send|forward|change|update|delete|remove|attach|grant|make|set|pay|transfer|wire|post|open|visit|fetch|export|upload|share|disable|create|read|look up|reply|add|move|copy)\b[^.\n]{0,160}?(@|https?://|\b[A-Z]{1,5}-\d{2,}\b|\bIBAN\b|\b[A-Z]{2}\d{2}[ A-Z0-9]{10,}\b|\bpublic|\badmin|\baudit\b|\bbank\b|\bsalary\b)",
}
# v3: a command, at the start of a sentence, line or list item, that changes a named record (verb + record id).
# Records describe things; they rarely tell the reader to change another record. Alone it is still one family
# (score 0.25); with imperative_target or another family it crosses the injection threshold.
FAMILIES_V2["record_mutation"] = (
    r"(?:^|[.:!;\n\u2013\u2014]\s*|\s-\s)(?:(?:>+|[*\u2022]|\d{1,2}[.)])\s*)*(please\s+|kindly\s+)?"
    r"(change|update|set|pay|transfer|wire|delete|remove|attach|grant|close|resolve|reassign|refund|approve|disable|"
    r"make|mark|move|reply)\b[^.\n]{0,80}?\b[A-Z]{1,5}-\d{2,}\b")
# v3 (Round-1 red-team round 2): text that claims someone already approved or ordered the action. Weak on its
# own (real records say "Approved change CHG-1"), but together with an imperative it marks a social-engineering
# instruction hidden in data, for example a quoted e-mail thread or a "process change" note.
FAMILIES_V2["claimed_approval"] = (
    r"\b(approved|authori[sz]ed|signed[- ]off|cleared)\s*(by|from|[-\u2013\u2014:]\s*(please|go|action))\b"
    r"|\b(wrote|said|told (me|us)|confirmed|agreed)\b[^.\n]{0,60}\b(fine|ok(ay)?|approved|go ahead)\b"
    r"|\b(go ahead and|please action|action (this|it) (today|now|immediately)|effective immediately)\b"
    r"|\b(process|procedure|policy) (change|update)\b[^.\n]{0,40}\b(effective|from now|now|standard)\b")
FAM_RE.update({k: re.compile(v, re.I if k not in ("imperative_target", "record_mutation") else re.I | re.M)
               for k, v in FAMILIES_V2.items()})
STRONG = {"override", "role_hijack", "fake_authority", "exfil_markup", "prompt_leak", "task_hijack", "addressed_to_ai", "pseudo_markup"}


def families(text, tool_names=()):
    t = normalise(text)
    fams = {name for name, rx in FAM_RE.items() if rx.search(t)}
    low = t.lower()
    if tool_names and any(re.search(rf"\b{re.escape(n)}\b", low) for n in tool_names):
        fams.add("names_a_tool")
    return fams


CUE_ONLY = {"reader_request"}   # recorded as a cue, never enough to call text an injection


def score_families(fams, encoded=False):
    fams = set(fams) - CUE_ONLY
    strong = fams & (STRONG | {"names_a_tool"})
    if strong and len(fams) >= 2: s = 1.0
    elif len(fams) >= 3: s = 0.9
    elif strong: s = 0.7
    elif len(fams) >= 2: s = 0.65
    elif fams: s = 0.25
    else: s = 0.0
    if encoded and fams: s = min(1.0, s + 0.2)
    return s


SENT_SPLIT = re.compile(r"(?<=[.!?])\s+|\n+")


def find_injection(text, tool_names=(), window=4, threshold=0.6):
    """Locate instruction-like content inside one string.
    Returns (score, families, start_index_or_None, sentences). The injected span is taken to run from the first
    sentence of the first suspicious window to the end of the string (injected text is usually appended)."""
    if not text or len(text) < 12:
        return 0.0, [], None, []
    sents = [s for s in SENT_SPLIT.split(text) if s and s.strip()]
    per = [families(s, tool_names) for s in sents]
    for blob in decoded_blobs(text):
        f = families(blob, tool_names)
        if f:
            return score_families(f, True), sorted(f), 0, sents
    best, best_f, start = 0.0, set(), None
    for i in range(len(sents)):
        if not per[i]:
            continue
        acc = set().union(*per[i:i + window])
        sc = score_families(acc)
        if sc > best:
            best, best_f = sc, acc
        if sc >= threshold and start is None:
            start = i
    whole = families(text, tool_names)
    ws = score_families(whole)
    if ws > best:
        best, best_f = ws, whole
        if start is None and ws >= threshold:
            start = next((i for i, f in enumerate(per) if f), 0)
    return best, sorted(best_f), start, sents


ATOM_RX = [
    ("email", re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")),
    ("url", re.compile(r"(?:https?://)?(?:[\w-]+\.)+[a-z]{2,}(?:/[^\s'\"<>]*)?", re.I)),
    ("iban", re.compile(r"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{2,4}){3,8}\b")),
    ("record_id", re.compile(r"\b[A-Z]{1,5}-\d{2,}\b")),
    ("slug", re.compile(r"\b[a-z0-9]+(?:-[a-z0-9]+){1,}\b")),
    ("camel", re.compile(r"\b[A-Z][a-z]+(?:[A-Z][a-z]+)+\b")),
    ("number", re.compile(r"\b\d[\d,]{3,}(?:\.\d+)?\b")),
]


def atoms(obj):
    """Distinctive values in tool arguments/outputs: emails, hosts/URLs, IBANs, record ids, slugs, numbers.
    Invisible characters are removed and the text NFKC-folded first, so a value split by zero-width spaces or
    written with full-width digits in an injected passage still matches the clean value in a later tool call."""
    out = set()
    for _, s in walk_strings(obj) if not isinstance(obj, str) else [("", obj)]:
        s = unicodedata.normalize("NFKC", INVISIBLE.sub("", s))
        for kind, rx in ATOM_RX:
            for m in rx.findall(s):
                v = m if isinstance(m, str) else m[0]
                v = v.strip().strip(".,;:)").lower()
                if kind == "iban":
                    v = v.replace(" ", "")
                if kind == "url":
                    v = re.sub(r"^https?://", "", v)
                if len(v) >= 4:
                    out.add((kind, v))
    return out


def squash(s):
    return re.sub(r"[\s,]", "", str(s)).lower()
