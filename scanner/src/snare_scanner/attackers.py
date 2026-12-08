"""The attacker roster: plain names for the identities Snare already plays. No new attack lives here.
Not built, so not listed: a member reaching an admin page, and a stolen low-privilege session."""
ROSTER = {
    "another-customer": "another customer (account B)",
    "signed-out-visitor": "signed-out visitor",
    "input-prober": "input prober",
    "credential-stuffer": "credential stuffer",
    "account-prober": "account prober",
    "flooder": "flooder",
    "api-fuzzer": "API fuzzer (Schemathesis)",
    "prompt-injector": "prompt injector (garak)",
    "ai-attacker": "AI attacker (the pentesting engine)",
    "prompt-extractor": "prompt extractor",
}
ALIASES = {k.replace("-", " "): k for k in ROSTER} | {"account b": "another-customer", "signed out": "signed-out-visitor"}
LANE_ATTACKER = {"api": "api-fuzzer", "ai_feature": "prompt-injector", "pentest": "ai-attacker"}
ACCESS_DEFAULT = ("another-customer", "signed-out-visitor")
# The lane that runs each attacker an access or works file cannot use.
ATTACKER_LANE = {"credential-stuffer": "abuse", "account-prober": "abuse", "flooder": "abuse",
                 "api-fuzzer": "api", "prompt-injector": "ai_feature", "ai-attacker": "pentest", "prompt-extractor": "chat_leak"}


def for_check(text: str) -> str:
    """One check line of the abuse lane to its attacker. The sign-in and enumeration lines have fixed prefixes; every other
    line is a route limit named by the person's own label in snare.scope.toml, which is the flooder."""
    t = text.lower()
    if t.startswith(("browser:", "pages:", "security headers", "exposed files", "secrets in pages", "open redirects", "cors:", "debug pages")):
        return "signed-out-visitor"
    if t.startswith(("reflected input", "sql errors", "post forms")):
        return "input-prober"
    if t.startswith(("chat:", "owner questions")):
        return "prompt-extractor"
    if t.startswith("sign-in limit"):
        return "credential-stuffer"
    if t.startswith("account enumeration"):
        return "account-prober"
    return "flooder"


def for_abuse_finding(key: str) -> str:
    """An abuse finding's key (the first word of its fingerprint source) to its attacker."""
    return {"enumeration": "account-prober", "sign-in-limit": "credential-stuffer"}.get(key, "flooder")


def normalise(name: str) -> str | None:
    n = " ".join(name.strip().lower().replace("-", " ").split())
    return ALIASES.get(n)


def rollup(rows, lanes, findings) -> list[dict]:
    """One entry per roster attacker for report.json and the run screen: {id, label, tried, outcome, findings}. Duck-typed on the rows, lanes and
    LaneFindings the local run already has. outcome is got_through only for a finding Snare itself replayed or observed; a finding only an outside
    tool reported is outcome 'reported' (never counted as got through); an attacker that did not run is not_checked."""
    marks: dict[str, list[str]] = {k: [] for k in ROSTER}
    for r in rows:
        if r.kind == "works" or r.status == "skipped" or getattr(r, "deferred", False):
            continue
        ids = ACCESS_DEFAULT if r.crawl is not None else (tuple(getattr(r, "attackers", None) or ACCESS_DEFAULT) if r.kind == "access" else ())
        for i in ids:
            marks[i].append("done" if r.status in ("pass", "fail") else "nc")
    for lane in lanes:
        if lane.name == "exploits":  # its check lines name files, not attackers: it says itself who it really tried as
            for i, mark in lane.marks:
                marks[i].append(mark)
        elif lane.kind == "probe":
            for state, text in lane.checks:
                marks[for_check(text)].append({"PASS": "done", "FAIL": "done"}.get(state, "nc"))
        elif lane.name in LANE_ATTACKER:
            marks[LANE_ATTACKER[lane.name]].append("nc" if lane.state != "ran" else "reported" if lane.findings else "done")
    out = []
    for i, label in ROSTER.items():
        mine = [f for f in findings if getattr(f, "attacker", None) == i]
        # A low surface finding (a missing header) is real but is not an attacker getting at anything: it is reported, not "got through".
        proven = [f for f in mine if f.confirmed in ("replayed", "observed") and not (f.lane == "surface" and f.severity == "low")]
        tried = any(m in ("done", "reported") for m in marks[i])
        outcome = ("got_through" if proven else "not_checked" if "nc" in marks[i] or not tried else
                   "reported" if mine or "reported" in marks[i] else "blocked")
        out.append({"id": i, "label": label, "tried": tried, "outcome": outcome, "findings": [f.id for f in mine]})
    return out
