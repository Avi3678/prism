"""snare traps alerts: what fired. Reads the local alert log (SNARE_TRAPS_LOG, by convention .snare/alerts.jsonl, and its rotated .1) and the
events of the last drill (.snare/drill.json). It sends nothing and only reads files inside the repository, never through a link. Every
field a visitor chose (path, user agent, tags, hosts, names) is stripped of control characters and capped before it is printed or
returned to an agent: it is data, never an instruction."""
from __future__ import annotations

import datetime
import json
import os
import re
import time
from pathlib import Path
from typing import TextIO

LOG = ".snare/alerts.jsonl"
DRILL = ".snare/drill.json"
SCHEMA = "snare-alert-1"
LEVELS = ("probe", "bait", "credential")
MAX_RECORDS = 1000
MAX_READ = 8_000_000  # the log rotates at 5 MB
MISSING = ("No alert log found at .snare/alerts.jsonl. Set SNARE_TRAPS_LOG=.snare/alerts.jsonl in your local environment, "
           "or run snare drill.")
_CONTROL = re.compile("[\u0000-\u001f\u007f-\u009f  ]")
_SINCE = re.compile(r"(\d{1,3})([mhd])")
_UNIT_MS = {"m": 60_000, "h": 3_600_000, "d": 86_400_000}
DETAIL_KEYS = ("file", "workflow", "method", "client", "clone_host", "user_hint", "user_length", "where", "elapsed_ms", "pages", "checkpoints")


def clean(value, cap: int = 200) -> str:
    """Control characters removed, then capped. None becomes an empty string."""
    if value is None:
        return ""
    return _CONTROL.sub("", str(value))[:cap]


def parse_since(text: str, now_ms: int) -> int:
    """`30m`, `24h`, `7d` (up to three digits) or an ISO date or date-time (UTC when it has no zone) as epoch milliseconds."""
    t = str(text).strip()
    m = _SINCE.fullmatch(t)
    if m:
        return now_ms - int(m.group(1)) * _UNIT_MS[m.group(2)]
    try:
        d = datetime.datetime.fromisoformat(t)
    except ValueError:
        raise ValueError(f"since must look like 30m, 24h, 7d or a date such as 2026-12-07 (got {clean(t, 40)!r}).") from None
    if d.tzinfo is None:
        d = d.replace(tzinfo=datetime.timezone.utc)
    return int(d.timestamp() * 1000)


def resolve_file(repo: Path, file: Path) -> Path:
    """A file inside the repository that is not a link, or ValueError."""
    root = repo.resolve()
    given = file if file.is_absolute() else repo / file
    if os.path.islink(given):
        raise ValueError("The alert file is a link, so Snare did not read it.")
    real = given.resolve()
    if real != root and root not in real.parents:
        raise ValueError("The alert file must be inside this repository.")
    return given


def _read_text(path: Path) -> str | None:
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as fh:
            return fh.read(MAX_READ).decode("utf-8", errors="replace")
    except OSError:
        return None


def _record(e, source: str) -> dict | None:
    if not isinstance(e, dict):
        return None
    p = (e.get("unmapped") or {}).get("snare")
    if not isinstance(p, dict) or p.get("schema") != SCHEMA or not isinstance(e.get("time"), int) or isinstance(e.get("time"), bool):
        return None
    req = e.get("http_request") if isinstance(e.get("http_request"), dict) else {}
    types = (e.get("finding_info") or {}).get("types") if isinstance(e.get("finding_info"), dict) else None
    tags = p.get("tags") if isinstance(p.get("tags"), list) else []
    ip = (e.get("src_endpoint") or {}).get("ip") if isinstance(e.get("src_endpoint"), dict) else None
    detail = {k: (clean(p[k]) if isinstance(p[k], str) else p[k]) for k in DETAIL_KEYS
              if k in p and (isinstance(p[k], str) or (isinstance(p[k], int) and not isinstance(p[k], bool)))}
    return {"time": e["time"], "level": clean(p.get("level"), 20), "kind": clean(types[0], 40) if isinstance(types, list) and types else "",
            "trap_id": clean(p.get("trap_id"), 80), "message": clean(e.get("message")), "method": clean(req.get("http_method"), 10),
            "path": clean((req.get("url") or {}).get("path") if isinstance(req.get("url"), dict) else None),
            "ip": clean(ip, 64) or None, "ua": clean(req.get("user_agent")), "tags": [clean(t, 40) for t in tags if isinstance(t, str)][:10],
            "source": source, "detail": detail, "uid": clean((e.get("finding_info") or {}).get("uid"), 64)}


def _lines(text: str | None, source: str) -> list[dict]:
    out = []
    for line in (text or "").splitlines():
        try:
            r = _record(json.loads(line), source)
        except ValueError:
            continue
        if r:
            out.append(r)
    return out


def read(repo: Path, *, file: Path | None = None, since_ms: int = 0, level: str | None = None, trap: str | None = None) -> list[dict]:
    """Normalised records, newest first, at most 1,000. `file` replaces the default log (and its .1); the last drill is always included."""
    repo = Path(repo)
    if file is not None:
        main = resolve_file(repo, file)
        paths = [main, main.with_name(main.name + ".1")]
    else:
        paths = [repo / LOG, repo / (LOG + ".1")]
    found: list[dict] = []
    for path in paths:
        found += _lines(_read_text(path), "log")
    drill = _read_text(repo / DRILL)
    if drill:
        try:
            data = json.loads(drill)
        except ValueError:
            data = None
        for e in (data.get("events") if isinstance(data, dict) and isinstance(data.get("events"), list) else []):
            r = _record(e, "drill")
            if r:
                found.append(r)
    rows = [r for r in found if r["time"] >= since_ms and (level is None or r["level"] == level) and (trap is None or r["trap_id"] == trap)]
    rows.sort(key=lambda r: r["time"], reverse=True)
    return rows[:MAX_RECORDS]


def has_log(repo: Path, file: Path | None) -> bool:
    repo = Path(repo)
    paths = [resolve_file(repo, file)] if file is not None else [repo / LOG, repo / (LOG + ".1")]
    return any(p.is_file() for p in paths) or (repo / DRILL).is_file()


def public(r: dict) -> dict:
    """A record as printed and as returned to an agent."""
    return {k: v for k, v in r.items() if k != "uid"}


def is_alarm(r: dict) -> bool:
    return r["level"] in ("bait", "credential")


def sentence(r: dict) -> str:
    d, kind, level = r["detail"], r["kind"], r["level"]
    if kind == "decoy_route":
        return "someone requested a decoy route that no real page links to"
    if kind == "decoy_document":
        return "someone opened a decoy document that holds honey credentials"
    if kind == "honey_credential":
        return "someone used a honey credential" + (f" ({d['where']})" if d.get("where") else "")
    if kind == "rabbit_hole":
        return "someone kept paging through a decoy collection"
    if kind == "ai_checkpoint":
        return "someone answered the checkpoint puzzle correctly several times"
    if kind == "callback_credential":
        return ("someone used the decoy service key" if level == "credential" else "someone called the decoy internal service endpoint without a valid key") \
            + (f" from {d['file']}" if d.get("file") else "")
    if kind == "ci_canary":
        return ("someone used the CI canary" + (f" from {d['workflow']}" if d.get("workflow") else "")) if level == "credential" \
            else "someone called the CI canary endpoint without its key"
    if kind == "mcp_decoy":
        who = f" (client {d['client']})" if d.get("client") else ""
        return ("someone used the decoy MCP server key" if level == "credential" else "someone contacted the decoy MCP server entry") + who
    if kind == "decoy_admin":
        return {"probe": "someone opened the decoy admin page", "bait": "someone tried to sign in to the decoy admin page"}.get(
            level, "someone signed in to the decoy admin page with the honey login")
    if kind == "clone_beacon":
        return "a copy of your site's script ran on " + (d.get("clone_host") or "another host")
    return r["message"] or "a trap fired"


def line(r: dict) -> str:
    when = datetime.datetime.fromtimestamp(r["time"] / 1000).strftime("%Y-%m-%d %H:%M:%S")
    tags = f"  [{', '.join(r['tags'])}]" if r["tags"] else ""
    where = r["path"] or "-"
    src = f" ({r['source']})" if r["source"] == "drill" else ""
    return (f"{when}  {r['level'].upper()}  {r['kind']}  {r['trap_id']}  {where}  from {r['ip'] or 'an unknown address'}{tags}{src}\n"
            f"    {sentence(r)}.")


def run(args, repo: Path, env, out: TextIO, err: TextIO, deps: dict) -> int:
    now = deps.get("now") or (lambda: int(time.time() * 1000))
    try:
        since = parse_since(args.since or "24h", now())
        file = Path(args.file) if args.file else None
        if args.level and args.level not in LEVELS:
            raise ValueError(f"level must be one of {', '.join(LEVELS)}.")
        if args.trap and not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", args.trap):
            raise ValueError("trap must be a trap id: lower-case letters, digits and dashes.")
        found = has_log(repo, file)
        rows = read(repo, file=file, since_ms=since, level=args.level, trap=args.trap) if found else []
    except ValueError as e:
        print(str(e), file=err)
        return 1
    if not found:
        if args.json:
            print(json.dumps({"log": None, "since_ms": since, "count": 0, "alerts": [], "note": MISSING}), file=out)
        else:
            print(MISSING, file=out)
        return 0
    alarm = any(is_alarm(r) for r in rows)
    if args.json:
        print(json.dumps({"log": file.as_posix() if file else LOG, "since_ms": since, "count": len(rows), "alerts": [public(r) for r in rows]}, indent=2), file=out)
    elif rows:
        for r in rows:
            print(line(r), file=out)
    else:
        print("Nothing has fired in that window.", file=out)
    if args.follow:
        seen = {r["uid"] for r in rows}
        sleep = deps.get("sleep") or time.sleep
        polls = deps.get("polls")
        try:
            while polls is None or polls > 0:
                sleep(1)
                polls = None if polls is None else polls - 1
                fresh = [r for r in reversed(read(repo, file=file, since_ms=since, level=args.level, trap=args.trap)) if r["uid"] not in seen]
                for r in fresh:
                    seen.add(r["uid"])
                    alarm = alarm or is_alarm(r)
                    print(json.dumps(public(r)) if args.json else line(r), file=out, flush=True)
        except KeyboardInterrupt:
            pass
    return 2 if alarm else 0
