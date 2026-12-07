"""prism request send | prove | replay (early): the command line of the safe request tool. Every answer is one JSON object on stdout, with
secrets masked. See request_tool.py for the limits and request_prove.py for how a proof is decided."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Mapping, TextIO

from prism_scanner import request_prove
from prism_scanner.request_tool import Refused, Requester, load, masked, refusal

MAX_JSON = 8_000


def add_parser(sub) -> None:
    tool = sub.add_parser("request", help="Send one request to your own app as a chosen role, or prove a suspected flaw with Prism's own rules (early).")
    verbs = tool.add_subparsers(dest="verb", required=True)
    send = verbs.add_parser("send", help="One request as signed_out, A, B, member or admin. Loopback only, redirects not followed, secrets masked.")
    send.add_argument("--as", dest="role", required=True, choices=("signed_out", "A", "B", "member", "admin"))
    send.add_argument("--method", default="GET", help="GET, HEAD, OPTIONS; POST, PUT, PATCH, DELETE only when you turned writes on in .prism/local.env.")
    send.add_argument("--path", required=True, help="A path on your app, like /api/posts/7.")
    send.add_argument("--json", dest="body", help="A JSON body for a write. It must hold {marker} in a text value; Prism puts its own marker there.")
    send.add_argument("--marker", help="A marker Prism made earlier: for a DELETE of a record this session wrote.")
    prove = verbs.add_parser("prove", help="Decide proven, not proven or not checked for one suspect and one candidate request, with no model.")
    prove.add_argument("--candidate", required=True, help="The candidate request as JSON (kind read or write).")
    prove.add_argument("--suspect", help="A suspect id from .prism/suspects.json. It is marked proven only when this command proves it.")
    prove.add_argument("--save", metavar="NAME", help="Keep a proven write as .prism/proofs/<name>.json so it can be replayed with no model.")
    again = verbs.add_parser("replay", help="Run a saved proof again, with no model.")
    again.add_argument("name")
    for p in (send, prove, again):
        p.add_argument("--url", help="The address of your running app (default: PRISM_APP_URL). Loopback only, or a staging copy you allowed with prism staging allow.")
        p.add_argument("--allow-remote", action="store_true", help="The app is a remote staging copy. Needs a valid consent (prism staging allow) for that exact host; the flag alone allows nothing.")
        p.add_argument("--dir", default=".", help="The repository that holds .prism (default: this folder).")
        p.add_argument("--session", help="A session id for the request caps (the MCP server passes its own).")


def _say(out: TextIO, data: dict) -> None:
    print(json.dumps(data, indent=2), file=out, flush=True)


def run(args, repo: Path, env: Mapping[str, str], out: TextIO, err: TextIO, *, resolve=None, client_factory=None) -> int:
    """send: 0 answered, 3 no answer, 2 refused (nothing sent). prove and replay: 1 proven, 0 not proven, 3 not checked."""
    options = {k: v for k, v in (("resolve", resolve), ("client_factory", client_factory)) if v is not None}
    if args.verb == "send":
        body = None
        if args.body is not None:
            if len(args.body) > MAX_JSON:
                _say(out, refusal(f"--json is larger than {MAX_JSON} characters."))
                return 2
            try:
                body = json.loads(args.body)
            except ValueError:
                _say(out, refusal("--json is not valid JSON."))
                return 2
        try:
            config = load(repo, env, args.url, session=args.session, allow_remote=args.allow_remote, **({"resolve": resolve} if resolve else {}))
            req = Requester(repo, config, **({"client_factory": client_factory} if client_factory else {}))
            result = req.send(args.role, args.method, args.path, body, args.marker)
        except Refused as e:
            _say(out, refusal(str(e)))
            return 2
        if config.notes:
            result["notes"] = config.notes
        _say(out, result)
        return 0 if result["ok"] else 3
    if args.verb == "prove":
        if len(args.candidate) > MAX_JSON:
            _say(out, {"state": "not_checked", "reason": f"--candidate is larger than {MAX_JSON} characters."})
            return 3
        try:
            candidate = json.loads(args.candidate)
        except ValueError:
            _say(out, {"state": "not_checked", "reason": "--candidate is not valid JSON."})
            return 3
        result = request_prove.prove(repo, env, args.url, candidate, suspect=args.suspect, session=args.session, allow_remote=args.allow_remote, **options)
        if args.save and result["state"] == "proven":
            try:
                secrets = load(repo, env, args.url, session=args.session, allow_remote=args.allow_remote, **({"resolve": resolve} if resolve else {})).secrets
            except Refused:
                secrets = []
            problem = request_prove.save(repo, args.save, candidate, result, secrets, args.suspect)
            result["saved"] = f"saved as .prism/proofs/{args.save}.json (replay: prism request replay {args.save})" if problem is None else f"not saved: {problem}"
        elif args.save:
            result["saved"] = "not saved: only a proven write is saved."
    else:
        result = request_prove.replay(repo, env, args.url, args.name, session=args.session, allow_remote=args.allow_remote, **options)
    _say(out, result)
    return {"proven": 1, "not_proven": 0}.get(result["state"], 3)
