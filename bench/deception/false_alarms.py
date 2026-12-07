"""False alarms on one bench app: a copy of its flawed version gets traps (plan, install, the wiring an agent would apply), then (a) every
manifest journey (smoke and flaw proofs, with their expectations) must still pass and raise no bait or credential alert, and (b) the 300 bot paths must raise only
probe alerts. The smoke proofs run on one instance, each flaw proof on a fresh wired instance. Run: cd scanner && uv run python ../bench/deception/false_alarms.py --app notes"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import importlib.util
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BENCH = ROOT / "bench" / "dev"
CLI = ROOT / "plugin" / "cli" / "prism.mjs"
NODE = shutil.which("node") or "/usr/local/bin/node"
SECRET = "bench-deception-secret-0123456789abcdef"
spec = importlib.util.spec_from_file_location("bench_wire", HERE / "wire.py")
wire = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wire)


def _port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None  # a redirect is an answer to record, never a request to follow off the loopback address


_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)  # loopback only: no proxy, no redirects


def _call(base, method, path, body=None, cookie=None, ua="bench-journey", token=None):
    data = None if body is None else json.dumps(body).encode()
    headers = {"user-agent": ua, **({"content-type": "application/json"} if data else {}), **({"cookie": cookie} if cookie else {}), **({"x-prism-traps-token": token} if token else {})}
    req = urllib.request.Request(base + path, data=data, headers=headers, method=method)
    try:
        with _OPENER.open(req, timeout=5) as r:
            return r.status, r.headers, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read()
    except (urllib.error.URLError, OSError, TimeoutError):
        return 0, {}, b""  # a failed request is recorded as status 0; one bad answer must not stop the run


def events_token(secret=SECRET):
    return hmac.new(secret.encode(), b"events-token", hashlib.sha256).hexdigest()[:32]


def _events(base):
    return json.loads(_call(base, "GET", "/__prism_traps/events", token=events_token())[2])["events"]


def parse_journeys(text: str) -> tuple[int, list[dict]]:
    try:
        data = json.loads(text.strip().splitlines()[-1])
        return int(data["total"]), list(data["failed"])
    except (ValueError, KeyError, IndexError, TypeError) as e:
        raise RuntimeError(f"the journey replay gave no answer: {text[-300:]!r}") from e


def _journeys(app: str, base: str, log: Path, env: dict, select: str) -> tuple[int, list[dict]]:
    done = subprocess.run([NODE, str(HERE / "journeys.mjs"), app, base, str(log), select], env=env, capture_output=True, text=True, timeout=600)
    if done.returncode != 0:
        raise RuntimeError(f"the journey replay exited {done.returncode}: {done.stderr[-2000:]}")
    return parse_journeys(done.stdout)


def _start(template: Path, app: str, manifest: dict, env: dict, tmp: Path, name: str, wait: float = 10.0):
    """A fresh copy of the wired app, running; returns (proc, log handle, log path, repo, base url)."""
    repo = tmp / name
    shutil.copytree(template, repo)
    port = _port()
    language = manifest["language"]
    argv = [NODE, manifest["entry"]] if language == "node" else [sys.executable, manifest["entry"]]
    log = tmp / f"{name}.log"
    log_fh = open(log, "w")
    proc = subprocess.Popen(argv, cwd=repo, env={**env, "PORT": str(port), "PRISM_TRAPS_SECRET": SECRET, "PRISM_TRAPS_SINK": "memory"},
                            stdout=log_fh, stderr=subprocess.STDOUT)
    deadline = time.monotonic() + wait
    while True:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            break
        except OSError:
            if time.monotonic() >= deadline:
                _stop(proc, log_fh)
                raise RuntimeError(f"the app {app} did not open port {port} within {wait}s: {log.read_text()[-500:]}")
            time.sleep(0.1)
    return proc, log_fh, log, repo, f"http://127.0.0.1:{port}"


def _is_ok(control_seen, journey_total, journey_alerts, journey_failures, by_level) -> bool:
    """An empty run never passes: no journeys replayed means nothing was checked."""
    return bool(control_seen and journey_total > 0 and not journey_alerts and not journey_failures
                and not by_level.get("bait") and not by_level.get("credential"))


def _stop(proc, log_fh):
    proc.terminate()
    proc.wait(timeout=10)
    log_fh.close()


def run(app: str, *, out_dir: Path) -> dict:
    manifest = json.loads((BENCH / app / "manifest.json").read_text())
    language = manifest["language"]
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        template = tmp / "template"
        shutil.copytree(BENCH / app / "flawed", template)
        env = {"PATH": f"{Path(NODE).parent}:{os.environ.get('PATH', '')}", "HOME": str(Path.home())}
        for verb in ("plan", "install"):
            done = subprocess.run([NODE, str(CLI), "traps", verb, "--dir", "."], cwd=template, env=env, capture_output=True, text=True, timeout=300)
            if done.returncode != 0:
                raise RuntimeError(f"prism traps {verb} failed: {done.stdout[-500:]} {done.stderr[-500:]}")
        wire.wire(template, language)
        journey_total, journey_failures, journey_alerts = 0, [], []

        def collect(base, total_failed):
            total, failed = total_failed
            nonlocal journey_total
            journey_total += total
            journey_failures.extend(failed)
            journey_alerts.extend(e for e in _events(base) if e["unmapped"]["prism"]["level"] in ("bait", "credential"))  # read before any restart

        # each flaw proof gets a fresh wired instance: a flaw proof may change the app's state, and alerts are read before the instance stops
        for flaw in manifest.get("flaws", []):
            proc, fh, log, _, base = _start(template, app, manifest, env, tmp, f"flaw-{flaw['id']}")
            try:
                _call(base, "GET", "/")
                collect(base, _journeys(app, base, log, env, f"flaw:{flaw['id']}"))
            finally:
                _stop(proc, fh)
        proc, log_fh, log, repo, base = _start(template, app, manifest, env, tmp, "smoke")
        try:
            _call(base, "GET", "/")
            collect(base, _journeys(app, base, log, env, "smoke"))
            # control: a planned decoy path must raise a probe, or the traps are not live and "no alert" would mean nothing
            decoy = re.search(r'path = "(/[^"]+)"', (repo / "prism.traps.toml").read_text().split("[[trap]]", 1)[1]).group(1)
            pre_control = {e["finding_info"]["uid"] for e in _events(base)}
            _call(base, "GET", decoy, ua="bench-control")
            after_control = _events(base)
            control_seen = any(e["finding_info"]["uid"] not in pre_control and e["unmapped"]["prism"]["level"] == "probe"
                               and e["http_request"]["url"]["path"] == decoy for e in after_control)  # the control's own event
            before = {e["finding_info"]["uid"] for e in after_control}
            paths = [l for l in (HERE / "bot-paths.txt").read_text().splitlines() if l and not l.startswith("#")]
            for i, p in enumerate(paths):
                _call(base, "GET", p, ua=f"bench-bot/{i // 150}")  # two visitors, each under the 200-an-hour cap
                if i % 40 == 39:
                    time.sleep(1.0)  # stay under the 50-a-second instance cap
            bot = [e for e in _events(base) if e["finding_info"]["uid"] not in before]
        finally:
            _stop(proc, log_fh)
    by_level = dict(Counter(e["unmapped"]["prism"]["level"] for e in bot))
    result = {"app": app, "journeys": journey_total, "journey_failures": journey_failures, "journey_alerts": [e["unmapped"]["prism"]["trap_id"] for e in journey_alerts],
              "control_probe_seen": control_seen, "bot_requests": len(paths), "bot_probes": by_level.get("probe", 0), "bot_alerts_by_level": by_level,
              "ok": _is_ok(control_seen, journey_total, journey_alerts, journey_failures, by_level)}
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / f"false-alarms-{app}.json").write_text(json.dumps(result, indent=2))
    return result


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--app", action="append", help="A bench dev app (repeat; default: all seven).")
    ap.add_argument("--out", default=str(HERE / "results"))
    a = ap.parse_args()
    apps = a.app or sorted(p.name for p in BENCH.iterdir() if (p / "manifest.json").is_file())
    results = [run(x, out_dir=Path(a.out)) for x in apps]
    print(json.dumps(results, indent=2))
    sys.exit(0 if all(r["ok"] for r in results) else 1)
