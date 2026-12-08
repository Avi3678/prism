"""snare deep-scan: show what the install is, install it only after a yes, then run the pentest lane. Exit 0 clean, 1 error, 2 findings,
3 not installed or not published."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import TextIO

from snare_scanner import deep_scan
from snare_scanner.deep_scan import install

NOT_PUBLISHED = "The deep scan is not published yet."
HOW = "Run snare scan --deep --install to install it (it asks first)."


def add_parser(sub) -> None:
    p = sub.add_parser("deep-scan", help="The deep scan: an AI attacker against your running app. Installs on demand, after your yes.")
    p.add_argument("--url", help="The address of your running app, like http://localhost:3000.")
    p.add_argument("--dir", default=".", help="The repository to read (default: this folder).")
    p.add_argument("--mode", choices=("quick", "standard", "deep"), default="quick", help="How long it works (default quick).")
    p.add_argument("--install", action="store_true", help="Install the deep scan if it is not here (shows what it is, then asks).")
    p.add_argument("--yes", action="store_true", help="With --install: answer yes (needed when there is no terminal).")
    p.add_argument("--json", action="store_true", help="Print the result as JSON.")


def _uv(argv, env):
    done = subprocess.run(argv, env=dict(env), capture_output=True, text=True, timeout=1800, stdin=subprocess.DEVNULL)
    return done.returncode, done.stdout


def _docker(argv, env):
    try:
        done = subprocess.run(["docker", *argv], env=dict(env), capture_output=True, text=True, timeout=3600, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return 127
    return done.returncode


def _image(pin: dict, folder: Path | None, args, env, out: TextIO, err: TextIO, deps: dict, asked: bool) -> int | None:
    """With --install: pull the pentesting engine's sandbox image when it is not here. None when it is in place; otherwise an exit code.
    A fresh install's yes covers the pull (its plan lines say so); an engine that was already installed asks again."""
    docker = deps.get("docker") or _docker
    from snare_scanner.engines import pentest_engine
    image = pentest_engine.sandbox_image(folder, pin)
    if not image or docker(["image", "inspect", image], env) == 0:
        return None
    if docker(["info"], env) != 0:
        print("Docker is not running, so the pentesting engine's sandbox image was not pulled. Start Docker and run "
              "snare scan --deep --install again.", file=err)
        return 1
    if not (asked or args.yes):
        isatty = deps.get("isatty") or (lambda: sys.stdin.isatty())
        if not isatty():
            print("There is no terminal to ask in. Add --yes to pull the pentesting engine's sandbox image.", file=err)
            return 3
        ask = deps.get("ask") or input
        if (ask("Pull the pentesting engine's sandbox image (several GB) with Docker? [y/N] ") or "").strip().lower() not in ("y", "yes"):
            print("Not pulled.", file=err)
            return 3
    print("Pulling the pentesting engine's sandbox image with Docker (several GB)...", file=out)
    if docker(["pull", image], env) != 0:
        print("Docker could not pull the pentesting engine's sandbox image. Run snare scan --deep --install again.", file=err)
        return 1
    return None


def run(args, repo: Path, env, out: TextIO, err: TextIO, deps: dict | None = None) -> int:
    deps = deps or {}
    pin = deps.get("pin") or deep_scan.load_pin()
    folder = deep_scan.engine_dir(env, pin)
    if folder is None:
        if not deep_scan.published(pin):
            print(NOT_PUBLISHED, file=err)
            return 3
        lines = install.plan(pin)
        for line in lines:
            print(line, file=out)
        if not args.install:
            print(HOW, file=out)
            return 3
        if not args.yes:
            isatty = deps.get("isatty") or (lambda: sys.stdin.isatty())
            if not isatty():
                print("There is no terminal to ask in. Add --yes to install it.", file=err)
                return 3
            ask = deps.get("ask") or input
            if (ask("Install the deep scan? [y/N] ") or "").strip().lower() not in ("y", "yes"):
                print("Not installed.", file=err)
                return 3
        try:
            folder = install.run(pin, fetch=deps.get("fetch") or install.fetch_https, uv=deps.get("uv") or _uv, env=env)
        except (install.InstallError, OSError) as exc:
            print(f"The deep scan was not installed: {exc}", file=err)
            return 1
        print(f"Installed the deep scan in {folder}.", file=out)
        fresh = True
    else:
        fresh = False
    if args.install:
        stop = _image(pin, folder, args, env, out, err, deps, asked=fresh)
        if stop is not None:
            return stop
    if not args.url:
        print("Give the address of your running app with --url.", file=err)
        return 1
    runner = deps.get("runner")
    if runner is None:
        from snare_scanner import local
        runner = lambda argv: local.main(argv, env=env, out=out, err=err)  # noqa: E731
    argv = ["check", "--deep", "--yes", "--url", args.url, "--dir", str(repo)]
    return runner(argv)
