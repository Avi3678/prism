import io
import json
import os
import re

from test_local_run import ENV, PRIVATE, engines, repo_with

from snare_scanner.lanes import runlog
from snare_scanner.lanes.shape import LaneFinding
from snare_scanner.local import main, run_local, run_rerun
from snare_scanner.lanes.tool import ToolRun

URL = "http://localhost:3000"


def first_run(repo, leak=True):
    out, err = io.StringIO(), io.StringIO()
    code = run_local(repo, URL, env=ENV, out=out, err=err, engines=engines([], leak=leak), reach=lambda u, h: None)
    return code, out.getvalue()


def rerun(repo, fid, eng, **options):
    out, err = io.StringIO(), io.StringIO()
    code = run_rerun(repo, fid, url=None, env=ENV, out=out, err=err, engines=eng, reach=lambda u, h: None, **options)
    return code, out.getvalue(), err.getvalue()


def lf(fid="f-1a2b3c4", lane="access", attack="attacks/private-data.md"):
    return LaneFinding(fid, lane, "attackers_blocked", "critical", "Another account's data is readable by account B: /api/invoices/4821",
                       "GET /api/invoices/4821 as account B", '{"email": "ana.****"}', "replayed", "fix", "fp", attack)


def test_the_log_keeps_ids_and_never_evidence_or_secrets(tmp_path):
    (tmp_path / ".snare").mkdir()
    assert runlog.save(tmp_path, URL, [lf()], ["pw-aaaaaa"])
    text = (tmp_path / ".snare" / "runs" / "latest.json").read_text()
    assert "ana.****" not in text and "evidence" not in text
    entry, problem = runlog.find(tmp_path, "f-1a2b3c4", ["access"])
    assert problem is None and entry["attack_file"] == "attacks/private-data.md" and entry["url"] == URL
    assert runlog.save(tmp_path, URL, [lf().__class__(**{**lf().__dict__, "title": "pw-aaaaaa leaked"})], ["pw-aaaaaa"]) is False


def test_bad_unknown_or_tampered_ids_stop_with_a_plain_line(tmp_path):
    repo = repo_with(tmp_path, PRIVATE)
    code, _, err = rerun(repo, "not-an-id", engines([]))
    assert code == 2 and "Ids look like f-1a2b3c4" in err
    code, _, err = rerun(repo, "f-0000000", engines([]))
    assert code == 2 and "snare attack" in err
    (repo / ".snare" / "runs").mkdir(parents=True, exist_ok=True)
    (repo / ".snare" / "runs" / "latest.json").write_text(json.dumps({"version": 1, "url": URL, "findings": [
        {"id": "f-1111111", "lane": "nmap", "fingerprint": "x", "title": "t", "attack_file": None},
        {"id": "f-2222222", "lane": "access", "fingerprint": "x", "title": "t", "attack_file": "../escape.md"}]}))
    assert rerun(repo, "f-1111111", engines([]))[0] == 2 and rerun(repo, "f-2222222", engines([]))[0] == 2


def test_a_fix_is_shown_by_rerunning_the_one_finding(tmp_path):
    repo = repo_with(tmp_path, PRIVATE)
    code, out = first_run(repo)
    fid = re.search(r"Id: (f-[0-9a-f]{7})", out).group(1)
    assert code == 1 and f"Rerun: snare rerun {fid}" in out
    before = (repo / ".snare" / "runs" / "latest.json").read_text()
    code, out, _ = rerun(repo, fid, engines([], leak=True))
    assert code == 1 and out.strip().startswith(f"{fid} still reproduces on {URL}:") and out.strip().endswith("Exit code 1.")
    code, out, _ = rerun(repo, fid, engines([], leak=False))
    assert code == 0 and out.strip() == f"{fid} no longer reproduces on {URL}. Exit code 0."
    code, out, _ = rerun(repo, fid, engines([], record_ok=False))
    assert code == 3 and "could not be checked again" in out
    assert (repo / ".snare" / "runs" / "latest.json").read_text() == before  # a rerun never rewrites the log


def test_the_stored_address_never_grants_allow_remote(tmp_path):
    repo = repo_with(tmp_path, PRIVATE)
    (repo / ".snare" / "runs").mkdir(parents=True)
    (repo / ".snare" / "runs" / "latest.json").write_text(json.dumps({"version": 1, "url": "https://staging.example.com", "findings": [
        {"id": "f-3333333", "lane": "access", "fingerprint": "x", "title": "t", "attack_file": "attacks/private-data.md"}]}))
    calls = []
    code, _, err = rerun(repo, "f-3333333", engines(calls))
    assert code == 2 and calls == [] and "--allow-remote" in err


def test_a_scanner_finding_reruns_only_its_lane(tmp_path):
    leak = json.dumps([{"RuleID": "stripe-access-token", "StartLine": 3, "File": "lib/pay.ts"}])

    def tools(text):
        def runner(inv, workdir, timeout_s, max_bytes, which):
            out = workdir / "stdout.out"
            out.write_text(text)
            return ToolRun(0, out)
        return {"runner": runner, "which": lambda n: f"/usr/bin/{n}", "probe": lambda b, a: "8.30.1"}

    out, err = io.StringIO(), io.StringIO()
    run_local(tmp_path, URL, env={}, out=out, err=err, reach=lambda u, h: None, lanes="secrets", tools=tools(leak))
    fid = re.search(r"Id: (f-[0-9a-f]{7})", out.getvalue()).group(1)
    assert rerun(tmp_path, fid, None, tools=tools(leak))[0] == 1
    code, out, _ = rerun(tmp_path, fid, None, tools=tools("[]"))
    assert code == 0 and out.strip() == f"{fid} no longer reproduces on {URL}. Exit code 0."
    out2, err2 = io.StringIO(), io.StringIO()
    run_local(tmp_path, None, env={}, out=out2, err=err2, reach=lambda u, h: None, lanes="secrets", tools=tools(leak))
    code, out, _ = rerun(tmp_path, fid, None, tools=tools("[]"))
    assert code == 0 and out.strip() == f"{fid} no longer reproduces. Exit code 0."  # a run with no app address has none to name


def test_a_dry_run_writes_no_log_and_main_routes_rerun(tmp_path):
    repo = repo_with(tmp_path, PRIVATE)
    out, err = io.StringIO(), io.StringIO()
    run_local(repo, URL, env=ENV, out=out, err=err, engines=engines([]), reach=lambda u, h: None, dry_run=True)
    assert not (repo / ".snare" / "runs" / "latest.json").exists()
    assert main(["rerun", "f-0000000", "--dir", str(repo)], env=ENV, out=out, err=err) == 2


import io as _io
import json as _json

from crowd_fakes import ANA, Sample
from test_replay_access import save_pages

from snare_scanner import local_cache
from snare_scanner.lanes import runlog as _runlog
from snare_scanner.lanes.shape import LaneFinding, finding_id
from snare_scanner.local import main as _main

SAMPLE_ENV = {"SNARE_A_USERNAME": "ana@example.test", "SNARE_A_PASSWORD": "ana-test-password", "SNARE_B_USERNAME": "ben@example.test",
              "SNARE_B_PASSWORD": "ben-test-password", "SNARE_MODEL_PROVIDER": "none"}


def pentest_finding(confirmed="observed"):
    fp = "a" * 32
    return LaneFinding(finding_id("pentest", fp), "pentest", "attackers_blocked", "critical",
                       "Another account's data is readable by account B: /api/invoices/4821 (found by the pentesting engine, replayed by Snare)",
                       "GET /api/invoices/4821", "", confirmed, "", fp)


def test_the_log_keeps_the_replay_path_of_an_observed_pentest_finding_only(tmp_path):
    local_cache.prepare(tmp_path)
    _runlog.save(tmp_path, "http://127.0.0.1:3000", [pentest_finding(), pentest_finding("tool-reported")], [])
    rows = _json.loads((tmp_path / ".snare" / "runs" / "latest.json").read_text())["findings"]
    assert rows[0]["replay"] == "/api/invoices/4821" and "replay" not in rows[1]
    entry, problem = _runlog.find(tmp_path, rows[0]["id"], ["pentest"])
    assert problem is None and entry["replay"] == "/api/invoices/4821"
    data = _json.loads((tmp_path / ".snare" / "runs" / "latest.json").read_text())
    data["findings"][0]["replay"] = "http://evil.example.com/x"
    (tmp_path / ".snare" / "runs" / "latest.json").write_text(_json.dumps(data))
    assert "not one Snare wrote" in _runlog.find(tmp_path, rows[0]["id"], ["pentest"])[1]


def test_a_replayed_engine_finding_reruns_by_replaying_only_its_request(tmp_path, monkeypatch):
    for fixed, want in (("0", 1), ("1", 0)):
        with Sample(env={"FIXED": fixed}, monkeypatch=monkeypatch) as app:
            repo = tmp_path / fixed
            repo.mkdir()
            local_cache.prepare(repo)
            f = pentest_finding()
            _runlog.save(repo, app.url, [f], [])
            save_pages(repo, app.url)  # the run that proved it had account A's saved pages
            out, err = _io.StringIO(), _io.StringIO()
            code = _main(["rerun", f.id, "--dir", str(repo)], env=SAMPLE_ENV, out=out, err=err)
        assert code == want, err.getvalue()
        assert ("still reproduces" if want else "no longer reproduces") in out.getvalue()
        assert "ana-test-password" not in out.getvalue() + err.getvalue()


def test_a_engine_finding_snare_did_not_replay_cannot_be_rerun_alone(tmp_path):
    local_cache.prepare(tmp_path)
    f = pentest_finding("tool-reported")
    _runlog.save(tmp_path, "http://127.0.0.1:3000", [f], [])
    out = _io.StringIO()
    code = _main(["rerun", f.id, "--dir", str(tmp_path)], env=SAMPLE_ENV, out=out, err=_io.StringIO())
    assert code == 3 and "reported by the pentesting engine" in out.getvalue() and "snare attack --lanes pentest" in out.getvalue()


def api_finding(confirmed="observed"):
    fp = "b" * 32
    return LaneFinding(finding_id("api", fp), "api", "attackers_blocked", "critical",
                       "Another account's data is readable by account B: /api/invoices/4821 (found by Schemathesis, replayed by Snare)",
                       "GET /api/invoices/4821", "", confirmed, "", fp)


def test_a_replayed_api_finding_reruns_by_replaying_only_its_request(tmp_path, monkeypatch):
    for fixed, want in (("0", 1), ("1", 0)):
        with Sample(env={"FIXED": fixed}, monkeypatch=monkeypatch) as app:
            repo = tmp_path / fixed
            repo.mkdir()
            local_cache.prepare(repo)
            f = api_finding()
            _runlog.save(repo, app.url, [f], [])
            save_pages(repo, app.url)  # the run that proved it had account A's saved pages
            assert _json.loads((repo / ".snare" / "runs" / "latest.json").read_text())["findings"][0]["replay"] == "/api/invoices/4821"
            out, err = _io.StringIO(), _io.StringIO()
            code = _main(["rerun", f.id, "--dir", str(repo)], env=SAMPLE_ENV, out=out, err=err)
        assert code == want, err.getvalue()


def test_an_api_finding_snare_did_not_replay_cannot_be_rerun_alone(tmp_path):
    local_cache.prepare(tmp_path)
    f = api_finding("tool-reported")
    _runlog.save(tmp_path, "http://127.0.0.1:3000", [f], [])
    out = _io.StringIO()
    code = _main(["rerun", f.id, "--dir", str(tmp_path)], env=SAMPLE_ENV, out=out, err=_io.StringIO())
    assert code == 3 and "reported by Schemathesis" in out.getvalue() and "snare attack --lanes api again" in out.getvalue()


def test_the_log_keeps_the_request_and_plan_id_beside_the_findings(tmp_path):
    (tmp_path / ".snare").mkdir()
    assert runlog.save(tmp_path, URL, [lf()], ["pw-aaaaaa"], request="check my login", plan_id="7c1e9a04")
    data = json.loads((tmp_path / ".snare" / "runs" / "latest.json").read_text())
    assert data["request"] == "check my login" and data["plan_id"] == "7c1e9a04"
    assert runlog.read_meta(tmp_path) == {"url": URL, "request": "check my login", "plan_id": "7c1e9a04"}
    assert runlog.save(tmp_path, URL, [lf()], ["pw-aaaaaa"])  # snare attack: no request
    assert runlog.read_meta(tmp_path) == {"url": URL, "request": "", "plan_id": ""}
    assert runlog.find(tmp_path, lf().id, ["access"])[1] is None  # snare rerun still reads it
