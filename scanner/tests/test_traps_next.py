"""Traps under a real `next dev` (examples/next-app), only when next is installed in that folder: plan, install, the client address header
behind a trusted proxy, the alerts endpoint on its own loopback port, and verify reading from it. The example is copied, never changed."""
import json
import os
import shutil
import signal
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest
from prism_scanner.traps import verify
from test_wiring_cli_e2e import PATH, free_port, prism

ROOT = Path(__file__).resolve().parents[2]
EXAMPLE = ROOT / "examples" / "next-app"
NEXT_BIN = EXAMPLE / "node_modules" / ".bin" / "next"
SECRET = "next-integration-secret-0123456789abcdef"
pytestmark = [pytest.mark.skipif(not NEXT_BIN.exists(), reason="next is not installed in examples/next-app (run npm install there to enable this test)"),
              pytest.mark.skipif(shutil.which("uv") is None, reason="uv is not installed")]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)


def get(url, headers=None):
    try:
        with OPENER.open(urllib.request.Request(url, headers=headers or {}), timeout=60) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except (urllib.error.URLError, OSError):
        return 0, b""


def get_status(request):
    try:
        with OPENER.open(request, timeout=30) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


def test_traps_under_next_dev_with_the_header_setting_and_the_memory_port(tmp_path):
    repo = tmp_path / "next-app"
    shutil.copytree(EXAMPLE, repo, ignore=shutil.ignore_patterns("node_modules", ".next", "prism-traps", "prism.traps*"))
    (repo / "node_modules").symlink_to(EXAMPLE / "node_modules")
    code, out, err = prism(["traps", "plan", "--dir", "."], repo)
    assert code == 0, (out, err)
    code, out, err = prism(["traps", "install", "--dir", "."], repo)
    assert code == 0 and "Framework: next" in out, (out, err)
    plan = json.loads((repo / "prism-traps" / "prism-traps.plan.json").read_text())
    decoy = next(t["path"] for t in plan["traps"] if t["type"] == "decoy_document" and t.get("path"))
    port, mport = free_port(), free_port()
    env = {"PATH": PATH, "HOME": str(Path.home()), "NEXT_TELEMETRY_DISABLED": "1", "PRISM_TRAPS_SECRET": SECRET, "PRISM_TRAPS_SINK": "memory",
           "PRISM_TRAPS_MEMORY_PORT": str(mport), "PRISM_TRAPS_CLIENT_IP_HEADER": "x-forwarded-for", "PRISM_TRAPS_PLATFORM": "vercel"}  # test only: the platform setting is for apps that run on that platform
    proc = subprocess.Popen([str(NEXT_BIN), "dev", "-p", str(port), "-H", "127.0.0.1"], cwd=repo, env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    base, events = f"http://127.0.0.1:{port}", f"http://127.0.0.1:{mport}/__prism_traps/events"
    tok = {"x-prism-traps-token": verify.events_token(SECRET)}
    try:
        for _ in range(240):
            if get(base + "/")[0] == 200:
                break
            time.sleep(0.5)
        else:
            pytest.fail("next dev did not answer in 120 seconds")
        status, _ = get(base + decoy, {"x-forwarded-for": "198.51.100.7", "user-agent": "next-test"})
        assert status == 200
        nothing = get(f"http://127.0.0.1:{mport}/__prism_nothing_here")
        assert nothing[0] == 404 and get(events) == nothing, "no token: same answer as an unknown path"
        st, body = get(events, tok)
        assert st == 200
        mine = [e for e in json.loads(body)["events"] if e["http_request"]["url"]["path"] == decoy]
        assert mine and mine[-1]["src_endpoint"]["ip"] == "198.51.100.7"
        assert get(events, {**tok, "x-forwarded-for": "127.0.0.1"})[0] == 404
        reset = urllib.request.Request(f"http://127.0.0.1:{mport}/__prism_traps/reset", method="POST", headers=tok)
        foreign = urllib.request.Request(f"http://127.0.0.1:{mport}/__prism_traps/reset", method="POST", headers={**tok, "Host": "evil.example"})
        assert get_status(foreign) != 200  # a foreign Host is refused and clears nothing
        assert json.loads(get(events, tok)[1])["events"], "a refused reset must leave the events in place"
        assert OPENER.open(reset, timeout=30).status in (200, 204)  # forget the request above: verify refuses to run over earlier bait events
        code, out, err = prism(["traps", "verify", "--url", base, "--no-attack", "--dir", "."], repo,
                               {"PRISM_TRAPS_CLIENT_IP_HEADER": "x-forwarded-for", "PRISM_TRAPS_PLATFORM": "vercel", "PRISM_TRAPS_EVENTS_URL": events, "PRISM_REQUEST_WRITES": "yes", "PRISM_TRAPS_SECRET": SECRET})
        assert code == 0, (out, err)
        assert "PASS  " in out and "FAIL" not in out
        code, out, err = prism(["traps", "verify", "--url", base, "--no-attack", "--dir", "."], repo, {})
        assert code == 2 and "under Next.js needs" in err
    finally:
        os.killpg(proc.pid, signal.SIGTERM)
        try:
            proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(timeout=20)
