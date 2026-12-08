"""The two-sided proof on the sample invoices app, in its three modes. The browser is faked; the app, its sessions and every answer are real:
the fake recorder signs in as Ana and reads the pages, the fake replay signs in again as Ana (a fresh session), as Ben, and signed out."""
import http.client
import importlib.util
import io
import json
import re
import threading
from pathlib import Path
from urllib.parse import urlencode, urlparse

import pytest
from e2e_fakes import make_report

from snare_scanner.attack import AttackEngines
from snare_scanner.local import run_local

SERVER = Path(__file__).resolve().parents[2] / "examples" / "invoices-app" / "server.py"
PASSWORDS = {"ana@example.test": "ana-test-password", "ben@example.test": "ben-test-password"}


@pytest.fixture
def sample():
    spec = importlib.util.spec_from_file_location("invoices_app_scenarios", SERVER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    srv = mod.make_server(0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()
    srv.server_close()


def get(port, path, cookie=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    c.request("GET", path, headers={"Cookie": cookie} if cookie else {})
    r = c.getresponse()
    status, body = r.status, r.read().decode()
    c.close()
    return (302, "") if 300 <= status < 400 else (status, body)


def sign_in(port, email):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    c.request("POST", "/login", body=urlencode({"email": email, "password": PASSWORDS[email]}), headers={"Content-Type": "application/x-www-form-urlencoded"})
    r = c.getresponse()
    r.read()
    cookie = (r.getheader("Set-Cookie") or "").split(";")[0]
    c.close()
    return cookie


def app_engines(port, crawl):
    base = f"http://127.0.0.1:{port}"
    pages = ["/", "/invoices", "/invoices/4821", "/api/invoices/4821"]

    def record(check, d, env):
        ana = sign_in(port, "ana@example.test")
        rows = [(base + p, *get(port, p, ana)) for p in pages]
        (d / "requests.jsonl").write_text("".join(json.dumps({"method": "GET", "url": u, "headers": {}, "postData": None}) + "\n" for u, _, _ in rows))
        (d / "recorded-A.json").write_text(json.dumps([{"url": u, "status": s, "body": b} for u, s, b in rows]))
        if crawl:
            (d / "crawl.json").write_text(json.dumps({"visited": [{"url": base + p, "depth": i} for i, p in enumerate(pages[:3])], "failed": [], "skipped": [],
                                                      "blocked": 0, "clicked": 0, "capped": False, "maxPages": 30, "maxDepth": 3, "click": False}))
        return make_report("passed", title="crawl" if crawl else "check")

    def replay(d, env):
        wanted = json.loads(re.search(r"const REQUESTS = (\[.*\]);", (d / "tests" / "replay.e2e.ts").read_text()).group(1))
        for who, cookie in (("A", sign_in(port, "ana@example.test")), ("B", sign_in(port, "ben@example.test")), ("anon", None)):
            out = [{"url": r["url"], "status": s, "body": b} for r in wanted for s, b in [get(port, urlparse(r["url"]).path, cookie)]]
            (d / f"replay-{who}.json").write_text(json.dumps(out))

    never = lambda *a: pytest.fail("the local command must not run Nuclei or the pentesting engine")
    return AttackEngines(nuclei=never, record=record, replay=replay, pentest=never)


def attack(tmp_path, port, crawl):
    (tmp_path / "attacks").mkdir(exist_ok=True)
    (tmp_path / "attacks" / "private-data.md").write_text("A signed-in user cannot open another account's invoices\n")
    env = {"SNARE_A_USERNAME": "ana@example.test", "SNARE_A_PASSWORD": PASSWORDS["ana@example.test"],
           "SNARE_B_USERNAME": "ben@example.test", "SNARE_B_PASSWORD": PASSWORDS["ben@example.test"],
           **({"SNARE_MODEL_PROVIDER": "none"} if crawl else {"ANTHROPIC_API_KEY": "sk-ant-test"})}
    out, err = io.StringIO(), io.StringIO()
    code = run_local(tmp_path, f"http://127.0.0.1:{port}", env=env, out=out, err=err, engines=app_engines(port, crawl), reach=lambda u, h: None)
    text = out.getvalue() + err.getvalue()
    assert PASSWORDS["ana@example.test"] not in text and PASSWORDS["ben@example.test"] not in text
    return code, out.getvalue()


@pytest.mark.parametrize("crawl", [False, True], ids=["model", "no-model crawl"])
def test_the_sample_as_shipped_leaks_and_regular_use_is_fine(tmp_path, sample, monkeypatch, crawl):
    monkeypatch.delenv("FIXED", raising=False)
    monkeypatch.delenv("OVERBLOCK", raising=False)
    code, out = attack(tmp_path, sample, crawl)
    assert code == 1 and "Another account's data is readable by account B: /api/invoices/4821" in out
    assert "Regular use: account A's own pages still load (2 of 2)." in out and "Attackers blocked, regular use intact" not in out and re.search(r"Attackers blocked\s+FAIL", out)  # the verdict block names the line


@pytest.mark.parametrize("crawl", [False, True], ids=["model", "no-model crawl"])
def test_the_correct_fix_blocks_attackers_and_keeps_regular_use(tmp_path, sample, monkeypatch, crawl):
    monkeypatch.setenv("FIXED", "1")
    code, out = attack(tmp_path, sample, crawl)
    assert "Regular use: account A's own pages still load (2 of 2)." in out and "Another account's data" not in out and "BREAKS" not in out
    if crawl:
        # Ruling 5 (2026-11-19): a crawl that covered the access lane passes the attackers line with its limits printed, so it exits 0 (CLEAR).
        assert code == 0 and "CLEAR" in out and "your attack sentences were not read" in out
    else:
        assert code == 0 and "Attackers blocked, regular use intact." in out


@pytest.mark.parametrize("crawl", [False, True], ids=["model", "no-model crawl"])
def test_an_overblock_present_when_recorded_is_not_a_break_in_a_fresh_folder(tmp_path, sample, monkeypatch, crawl):
    # Ruling 19 (2026-11-18): a refusal that was already there when recorded is not a break. The recording session is refused too in this
    # scenario, so a fresh folder has nothing to compare with. Snare catches an over-block with a baseline from an earlier run (see the
    # two-run test in test_crawl_controls.py), and says so. It must not hold the merge on a refusal it cannot tell from the app's own rule.
    monkeypatch.setenv("OVERBLOCK", "1")
    code, out = attack(tmp_path, sample, crawl)
    assert "BREAKS REGULAR USE" not in out and "Another account's data" not in out
    assert "refused when recorded too" in out


def test_an_overblock_is_caught_in_the_crawl_when_an_earlier_run_saved_what_opened(tmp_path, sample, monkeypatch):
    monkeypatch.setenv("FIXED", "1")
    attack(tmp_path, sample, True)  # the correct fix first: its answers become the baseline
    monkeypatch.delenv("FIXED")
    monkeypatch.setenv("OVERBLOCK", "1")
    code, out = attack(tmp_path, sample, True)
    assert code == 1 and "BREAKS REGULAR USE" in out and "GET /api/invoices/4821 returned 403 for account A in a fresh signed-in session (200 when recorded)." in out
