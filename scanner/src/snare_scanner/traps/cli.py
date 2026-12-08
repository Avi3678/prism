"""snare traps <verb> (early): plan, list and rotate here; install, verify, lock and test-alert are added by their own modules."""
from __future__ import annotations

import argparse
import datetime
import json
from pathlib import Path
from typing import TextIO


HEADLINE = "Plant traps in your app (early): decoy routes, honey credentials, rabbit holes and an AI checkpoint, each verified and locked."


def add_parser(sub) -> None:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--dir", default=".", help="The repository (default: this folder).")
    p = sub.add_parser("traps", help=HEADLINE, description=HEADLINE)
    verbs = p.add_subparsers(dest="verb", required=True)
    pl = verbs.add_parser("plan", parents=[common], help="Plan traps from your routes and write snare.traps.toml. No network.")
    pl.add_argument("--app", help="The app's name in alerts (default: the folder name).")
    pl.add_argument("--check", action="store_true", help="Write nothing; exit 1 when a planned trap clashes with a real route (for CI).")
    pl.add_argument("--origin", help="Your deployed site's address, like https://app.example.com (https, a host name, nothing after it).")
    pl.add_argument("--near", help="Words that say where to place traps (used by the protect flow).")
    pl.add_argument("--add", help="Trap kinds to add, comma separated (used by the protect flow).")
    ls = verbs.add_parser("list", parents=[common], help="The register of every trap: id, type, path, level, dates, ATT&CK ids.")
    ls.add_argument("--json", action="store_true", help="Print one JSON object.")
    verbs.add_parser("rotate", parents=[common], help="Change every honey value (bump the version). Old values still raise an alert.")
    ver = verbs.add_parser("verify", parents=[common], help="Check every trap on your own machine (app running with SNARE_TRAPS_SINK=memory).")
    ver.add_argument("--url", help="Your running app, like http://localhost:3000 (default: SNARE_APP_URL).")
    ver.add_argument("--no-attack", action="store_true", help="Skip the surface attack after the checks.")
    al = verbs.add_parser("alerts", parents=[common], help="What fired: your local alert log and the last drill. Sends nothing.",
                          description="What fired: your local alert log and the last drill. Sends nothing. Exit 0 when nothing in the window was bait or "
                                      "a credential, 2 when something was, 1 on an error.")
    al.add_argument("--since", default="24h", help="How far back: 30m, 24h, 7d or a date like 2026-12-07 (default 24h).")
    al.add_argument("--level", choices=("probe", "bait", "credential"), help="Show only this level.")
    al.add_argument("--trap", help="Show only this trap id.")
    al.add_argument("--file", help="An alert log inside this repository (default .snare/alerts.jsonl).")
    al.add_argument("--json", action="store_true", help="Print one JSON object (with --follow, one JSON line per new alert).")
    al.add_argument("--follow", action="store_true", help="Keep watching the file and print new alerts (stops on Ctrl-C).")
    verbs.add_parser("lock", parents=[common], help="Write security-tests/traps.e2e.ts, which keeps every trap true.")
    verbs.add_parser("test-alert", parents=[common], help="Send one marked test alert to each sink set in your shell (webhook, Splunk).")
    ins = verbs.add_parser("install", parents=[common], help="Copy the runtime into this repository and print the wiring. Never edits your app's files.")
    ins.add_argument("--framework", choices=("next", "express", "node", "asgi", "wsgi", "python-http"), help="Skip detection.")


def _today(deps: dict) -> str:
    return deps.get("today") or datetime.date.today().isoformat()


def run(args, repo: Path, env, out: TextIO, err: TextIO, deps: dict) -> int:
    if args.verb == "plan":
        return _plan(args, repo, env, out, err, deps)
    if args.verb == "list":
        return _list(args, repo, out, err)
    if args.verb == "rotate":
        return _rotate(repo, out, err, deps)
    if args.verb == "install":
        return _install(args, repo, env, out, err)
    if args.verb == "alerts":
        from snare_scanner.traps import alerts  # lazy, like the other verbs
        return alerts.run(args, repo, env, out, err, deps)
    under_next = args.verb in ("lock", "verify") and _is_next(repo)
    def _set(name: str) -> bool:
        return bool(str(env.get(name) or "").strip())

    if under_next and not (_set("SNARE_TRAPS_CLIENT_IP_HEADER") and (_set("SNARE_TRAPS_TRUSTED_PROXIES") or _set("SNARE_TRAPS_PLATFORM"))):
        print(NEXT_LINE.format(verb=args.verb), file=err)
        return 2
    if under_next and args.verb == "verify" and not str(env.get("SNARE_TRAPS_EVENTS_URL") or "").strip():
        print(NEXT_EVENTS_LINE, file=err)
        return 2
    if args.verb == "lock":
        code = _lock(repo, env, out, err, deps)
        if under_next and code in (0, 1) and not _set("SNARE_TRAPS_EVENTS_URL"):
            print(NEXT_LOCK_HINT, file=out)
        return code
    if args.verb == "test-alert":
        return _test_alert(repo, env, out, err, deps)
    if args.verb == "verify":
        from snare_scanner.traps import verify as verifier
        return verifier.run(repo, env, args.url, out, err, attack=not args.no_attack, deps=deps)
    print(f"snare traps {args.verb} is not available in this version.", file=err)
    return 2


NEXT_LINE = ("{verb} under Next.js needs SNARE_TRAPS_CLIENT_IP_HEADER with SNARE_TRAPS_TRUSTED_PROXIES or SNARE_TRAPS_PLATFORM set in this "
             "shell; see Traps in docs/self-host.md.")
NEXT_EVENTS_LINE = ("verify under Next.js reads alerts from the local alerts endpoint: start your app with SNARE_TRAPS_SINK=memory and "
                    "SNARE_TRAPS_MEMORY_PORT=<port>, then set SNARE_TRAPS_EVENTS_URL=http://127.0.0.1:<port>/__snare_traps/events.")
NEXT_LOCK_HINT = ("Under Next.js, run the lock with SNARE_TRAPS_EVENTS_URL=http://127.0.0.1:<port>/__snare_traps/events, the port your app's "
                  "SNARE_TRAPS_MEMORY_PORT names.")


def _is_next(repo: Path) -> bool:
    from snare_scanner.traps import install as installer
    try:
        return installer.detect(repo) == "next"
    except OSError:
        return False


def _load_or_report(repo: Path, err: TextIO):
    from snare_scanner.traps import schema  # lazy: add_parser must not need schema.py (the Codex profile keeps it unreadable)
    plan, problems = schema.load(repo)
    if problems:
        print(f"{schema.PLAN_FILE} has problems, so Snare changed nothing:", file=err)
        for p in problems:
            print(f"  - {p}", file=err)
        return None, False
    return plan, True


def _routes(repo: Path, env, deps: dict):
    load = deps.get("routes")
    if load is None:
        from snare_scanner.matrix import load_routes
        load = load_routes
    return load(repo, env)


def _plan(args, repo: Path, env, out: TextIO, err: TextIO, deps: dict) -> int:
    from snare_scanner.traps import schema  # lazy: add_parser must not need schema.py (the Codex profile keeps it unreadable)
    if args.origin is not None:
        why = schema.origin_problem(args.origin)
        if why:
            print(f"--origin: {why}", file=err)
            return 2
    prior, ok = _load_or_report(repo, err)
    if not ok:
        return 2
    from snare_scanner.traps import planner  # lazy: the request tool's parser setup imports this module and must not need the planner
    routes, notes = _routes(repo, env, deps)
    if not routes:
        print("Snare found no routes in this repository, so it cannot place traps beside them." + (f" ({notes[0]})" if notes else ""), file=err)
        return 2
    plan, problems = planner.plan(routes, app=args.app or (prior.app if prior else planner.app_name(repo)), prior=prior, today=_today(deps),
                                  origin=args.origin, near=args.near, add=tuple(a for a in (args.add or "").split(",") if a), repo=repo)
    if args.check:
        for p in problems:
            print(p, file=out)
        if not problems:
            print(f"No planned trap clashes with your {len(routes)} routes.", file=out)
        return 1 if problems else 0
    changed = prior is not None and bool(args.add or args.near or args.origin is not None)
    if prior is None or changed:
        try:
            schema.save(repo, plan)
        except ValueError as e:
            print(str(e), file=err)
            return 2
    for t in plan.traps:
        print(f"{t.id}  {t.type}  {t.level}  {t.path or ('-> ' + t.target if t.target else '-')}", file=out)
    for p in problems:
        print(p, file=out)
    print(("Wrote " if prior is None else "Updated " if changed else "Kept ") + f"{schema.PLAN_FILE} ({len(plan.traps)} traps). Commit it, then run snare traps install.", file=out)
    return 1 if (prior is not None and problems) else 0


def _list(args, repo: Path, out: TextIO, err: TextIO) -> int:
    from snare_scanner.traps import schema  # lazy: add_parser must not need schema.py (the Codex profile keeps it unreadable)
    plan, ok = _load_or_report(repo, err)
    if not ok:
        return 2
    if plan is None:
        print("No traps yet. Run snare traps plan.", file=out)
        return 0
    rows = [{"id": t.id, "type": t.type, "path": t.path, "level": t.level, "enabled": t.enabled, "created": t.created or None,
             "rotated": plan.rotated or None, "attack": schema.ATTACK.get(t.type, [])} for t in plan.traps]
    if args.json:
        print(json.dumps({"app": plan.app, "version": plan.version, "traps": rows}, indent=2), file=out)
        return 0
    for r in rows:
        print(f"{r['id']}  {r['type']}  {r['level']}  {r['path'] or '-'}  {'on' if r['enabled'] else 'off'}  {' '.join(r['attack'])}", file=out)
    return 0


def _rotate(repo: Path, out: TextIO, err: TextIO, deps: dict) -> int:
    from snare_scanner.traps import schema  # lazy: add_parser must not need schema.py (the Codex profile keeps it unreadable)
    plan, ok = _load_or_report(repo, err)
    if not ok:
        return 2
    if plan is None:
        print("No traps yet. Run snare traps plan.", file=err)
        return 2
    if plan.version >= 255:
        print("The version is already 255, the highest. Change token.prefix in snare.traps.toml and set version = 1 to start a new series.", file=err)
        return 2
    plan.version += 1
    plan.rotated = _today(deps)
    try:
        schema.save(repo, plan)
    except ValueError as e:
        print(str(e), file=err)
        return 2
    print(f"Version {plan.version}: every honey value changes after you run snare traps install and redeploy. "
          f"Values from versions 1 to {plan.version - 1} still raise an alert if anyone uses them.", file=out)
    return 0


SECRET_HINT = ("Set SNARE_TRAPS_SECRET in the app's environment from your own secret store: at least 32 bytes, for example the output of "
               "`openssl rand -hex 32`. Snare never makes or prints one. Without it the traps stay off.")


def _install(args, repo: Path, env, out: TextIO, err: TextIO) -> int:
    from snare_scanner.traps import install as installer
    plan, ok = _load_or_report(repo, err)
    if not ok:
        return 2
    if plan is None:
        print("No traps planned yet. Run snare traps plan first.", file=err)
        return 2
    r = installer.install(repo, plan, args.framework, runtime_dir=installer.runtime_dir(env))
    for f in r.written:
        print(f"Wrote: {f}", file=out)
    for f in r.kept:
        print(f"Kept: {f} is not Snare's file, so Snare did not overwrite it. Move it away and run snare traps install again.", file=out)
    for f in r.refused:
        why = r.refused_why.get(f)
        print(f"Refused: {f}, because {why}, so nothing was written there." if why else f"Refused: {f} is a link or not a file, so nothing was written there.", file=out)
    print(f"\nFramework: {r.framework}. Snare never edits your app's own files: ask your coding agent to add these lines.\n\n{r.wiring}\n", file=out)
    if r.breadcrumbs:
        print("Breadcrumbs (they point a curious attacker at a trap; a real user never follows them):", file=out)
        for b in r.breadcrumbs:
            print(f"  {b}", file=out)
    print(f"\n{SECRET_HINT}\nThen start the app with SNARE_TRAPS_SINK=memory on your own machine and run snare traps verify.", file=out)
    return 1 if (r.kept or r.refused) else 0


def _lock(repo: Path, env, out: TextIO, err: TextIO, deps: dict) -> int:
    from snare_scanner import lock
    from snare_scanner.traps import lockgen
    plan, ok = _load_or_report(repo, err)
    if not ok:
        return 2
    if plan is None:
        print("No traps planned yet. Run snare traps plan first.", file=err)
        return 2
    routes, _ = _routes(repo, env, deps)
    try:
        report = lockgen.generate(repo, plan, routes)
    except lock.CannotLock as e:
        print(f"Not written: {e}", file=err)
        return 1
    for label, rows in (("Wrote", report.written), ("Updated", report.updated), ("Already current", report.unchanged)):
        for f in rows:
            print(f"{label}: {f}", file=out)
    for f in report.edited:
        print(f"Kept: {f} is not Snare's text any more, so Snare did not overwrite it.", file=out)
    for p in report.problems:
        print(p, file=out)
    print("Start your local copy with SNARE_TRAPS_SINK=memory and SNARE_TRAPS_SECRET set, then run: npx e2e run --config security-tests/e2e.config.ts", file=out)
    return 1 if (report.edited or report.problems) else 0


def _test_alert(repo: Path, env, out: TextIO, err: TextIO, deps: dict) -> int:
    import shutil
    import subprocess
    import sys
    node_file, py_file = repo / "snare-traps" / "snare-traps.mjs", repo / "snare_traps.py"
    if node_file.is_file() and not node_file.is_symlink():
        argv = [env.get("SNARE_NODE") or shutil.which("node") or "node", str(node_file), "--test-alert"]
    elif py_file.is_file() and not py_file.is_symlink():
        argv = [sys.executable, "-I", str(py_file), "--test-alert"]
    else:
        print("No traps runtime in this repository. Run snare traps install first.", file=err)
        return 2
    keys = ("PATH", "SNARE_TRAPS_WEBHOOK", "SNARE_TRAPS_SPLUNK_URL", "SNARE_TRAPS_SPLUNK_TOKEN", "SNARE_TRAPS_ALLOW_PRIVATE_SINK")
    child_env = {k: env[k] for k in keys if env.get(k)}
    runner = deps.get("runner") or (lambda a, e: subprocess.run(a, env=e, timeout=30).returncode)
    try:
        return runner(argv, child_env)
    except subprocess.TimeoutExpired:
        print("The traps runtime did not finish its test alert in 30 seconds.", file=err)
        return 2
    except FileNotFoundError:
        print("Could not start the traps runtime (is node installed? Set SNARE_NODE to its path).", file=err)
        return 2
