"""The None model: Snare signs in by filling the form, follows same-origin links as account A, and replays what it saw as B and signed out."""
import io
import json
import re

import pytest
from e2e_fakes import make_report
from list_fakes import list_rows, list_url

from snare_scanner import attack, local
from snare_scanner.attack import AttackEngines
from snare_scanner.local import main, run_local

URL = "http://localhost:3000"
ENV = {"SNARE_A_USERNAME": "ana@example.test", "SNARE_A_PASSWORD": "pw-aaaaaa", "SNARE_B_USERNAME": "ben@example.test",
       "SNARE_B_PASSWORD": "pw-bbbbbb", "SNARE_MODEL_PROVIDER": "none"}
PRIVATE = {"private-data.md": "A signed-in user cannot open another account's invoices\n"}
SECOND = {"orders.md": "A signed-in user cannot open another account's orders\n"}
ABUSE = {"ai-bill.md": "The AI assistant cannot be used to run up the AI bill\nkind: abuse\n"}
ACCOUNT_A = f"{URL}/api/invoices/4821"
CRAWL = {"visited": [{"url": f"{URL}/", "depth": 0}, {"url": f"{URL}/invoices", "depth": 1}, {"url": f"{URL}/invoices/4821", "depth": 2}],
         "failed": [], "skipped": [], "blocked": 0, "clicked": 0, "capped": False, "maxPages": 30, "maxDepth": 3, "click": False}


def repo_with(tmp_path, files):
    (tmp_path / "attacks").mkdir()
    for name, text in files.items():
        (tmp_path / "attacks" / name).write_text(text)
    return tmp_path


def engines(calls, leak=True, setup="passed", crawl=None, files=None, a_status=200, recorded=True, a_rows=True):
    """Fake e2e for the crawl: it records the pages it reached, then replays them as A, B and signed out."""
    def record(check, d, env):
        calls.append(("record", check["id"]))
        if files is not None:
            files.update({str(p.relative_to(d)): p.read_text() for p in d.rglob("*.ts")})
        (d / "requests.jsonl").write_text("".join(json.dumps({"method": "GET", "url": u, "headers": {}, "postData": None}) + "\n"
                                                  for u in (f"{URL}/invoices", ACCOUNT_A)))
        (d / "crawl.json").write_text(json.dumps(CRAWL if crawl is None else crawl))
        if recorded:
            (d / "recorded-A.json").write_text(json.dumps([{"url": ACCOUNT_A, "status": 200, "body": json.dumps({"email": "ana.billing@example.test", "customer": "Ana Lopez"})}]))
        return make_report("passed", setup, title="crawl")

    def replay(d, env):
        calls.append(("replay",))
        body = json.dumps({"email": "ana.billing@example.test", "customer": "Ana Lopez"})
        row = lambda status, text: [{"url": ACCOUNT_A, "status": status, "body": text}]
        lists = lambda who: list_rows(ACCOUNT_A, who)
        if a_rows:
            (d / "replay-A.json").write_text(json.dumps(row(a_status, body if a_status == 200 else '{"error": "Forbidden"}') + lists("A")))
        (d / "replay-B.json").write_text(json.dumps((row(200, body) if leak else row(403, "")) + lists("B")))
        (d / "replay-anon.json").write_text(json.dumps(row(401, "") + lists("anon")))

    def never(*args):
        pytest.fail("the local command must not run Nuclei or the pentesting engine")

    return AttackEngines(nuclei=never, record=record, replay=replay, pentest=never)


def run(repo, eng, env=ENV, url=URL, args=None, **options):
    out, err = io.StringIO(), io.StringIO()
    code = run_local(repo, url, env=env, out=out, err=err, engines=eng, reach=lambda u, h: None, **options)
    return code, out.getvalue(), err.getvalue()


def test_a_leak_found_by_the_crawl_exits_1_and_names_it_a_crawl(tmp_path):
    repo = repo_with(tmp_path, PRIVATE)
    calls = []
    code, out, err = run(repo, engines(calls))
    assert code == 1 and calls == [("record", "crawl"), ("replay",)]
    assert "FAIL        Pages reached by following links (no model)" in out and "Finding (critical, proven)" in out
    assert "/api/invoices/4821" in out
    assert "This was a crawl, not a model-driven session" in out
    assert "NOT CHECKED attacks/private-data.md" in out
    assert "not checked: no model chose its pages; the crawl checked every linked page instead" in out
    assert "does not read this sentence" in out
    assert "no AI" not in out + err and "pw-aaaaaa" not in out + err


def test_a_clean_crawl_that_covered_access_exits_0_with_its_limits(tmp_path):
    code, out, _ = run(repo_with(tmp_path, PRIVATE), engines([], leak=False))
    assert code == 0 and re.search(r"Attackers blocked\s+PASS\s+A crawl with no model replayed 1 page", out)
    assert "your attack sentences were not read" in out and "NOT CHECKED attacks/private-data.md" in out
    assert "NO LEAK     Pages reached by following links (no model)" in out and "PASS        Pages reached" not in out
    assert "No leak found on the pages this crawl could reach" in out and "does not mean your app is safe" in out
    assert "Every attack that ran passed" not in out


def test_the_report_says_what_was_visited_and_what_could_not_be_reached(tmp_path):
    crawl = {**CRAWL, "failed": [f"{URL}/broken"], "skipped": [f"{URL}/logout", f"{URL}/orders/delete"], "blocked": 2, "capped": True}
    _, out, _ = run(repo_with(tmp_path, PRIVATE), engines([], leak=False, crawl=crawl))
    assert "Visited 3 pages, up to 2 links deep (limits: 30 pages, 3 links deep)" in out
    assert "The limit of 30 pages was reached" in out
    assert "Could not load: 1 page" in out and f"{URL}/broken" in out
    assert "Left alone because of its name: 2 pages" in out and f"{URL}/logout" in out
    assert "2 requests that could change data were blocked" in out
    assert "buttons, menus or search" in out


def test_one_crawl_serves_every_access_file_and_abuse_and_load_files_stay_skipped(tmp_path):
    calls = []
    code, out, _ = run(repo_with(tmp_path, {**PRIVATE, **SECOND, **ABUSE}), engines(calls))
    assert calls == [("record", "crawl"), ("replay",)] and code == 1
    assert out.count("NOT CHECKED attacks/") == 2 and "SKIPPED     attacks/ai-bill.md" in out


def test_with_no_access_file_nothing_is_crawled(tmp_path):
    calls = []
    code, out, _ = run(repo_with(tmp_path, ABUSE), engines(calls))
    assert code == 3 and calls == [] and "Nothing was checked" in out


def test_a_sign_in_form_that_could_not_be_filled_is_not_checked_with_the_reason(tmp_path):
    code, out, _ = run(repo_with(tmp_path, PRIVATE), engines([], setup="failed"))
    assert code == 3 and "NOT CHECKED Pages reached by following links (no model)" in out
    assert "could not fill in the sign-in form" in out and "SNARE_SIGN_IN_URL" in out and "NO LEAK" not in out and "PASS" not in out


def test_fewer_than_two_pages_is_not_checked_never_clean(tmp_path):
    one = {**CRAWL, "visited": CRAWL["visited"][:1]}
    code, out, _ = run(repo_with(tmp_path, PRIVATE), engines([], leak=False, crawl=one))
    assert code == 3 and "NOT CHECKED Pages reached by following links (no model)" in out and "only 1 page" in out and "NO LEAK" not in out


def test_a_crawl_with_no_crawl_file_is_not_checked(tmp_path):
    code, out, _ = run(repo_with(tmp_path, PRIVATE), engines([], leak=False, crawl={}))
    assert code == 3 and "NOT CHECKED Pages reached" in out and "NO LEAK" not in out


def test_pages_with_no_record_id_are_not_checked_either(tmp_path):
    eng = engines([], leak=False)
    def record(check, d, env):
        (d / "requests.jsonl").write_text(json.dumps({"method": "GET", "url": f"{URL}/invoices", "headers": {}, "postData": None}) + "\n")
        (d / "crawl.json").write_text(json.dumps(CRAWL))
        return make_report("passed", title="crawl")
    code, out, _ = run(repo_with(tmp_path, PRIVATE), AttackEngines(nuclei=eng.nuclei, record=record, replay=eng.replay, pentest=eng.pentest))
    assert code == 3 and "NOT CHECKED Pages reached" in out and "with an id in the address" in out


def test_the_crawl_writes_no_recording_and_the_project_never_holds_the_sentence_or_a_password(tmp_path):
    repo, files = repo_with(tmp_path, PRIVATE), {}
    run(repo, engines([], files=files))
    assert list((repo / ".snare" / "cache").glob("*.json")) == []
    assert set(files) == {"e2e.config.ts", "tests/auth.setup.e2e.ts", "tests/crawl.e2e.ts"}
    text = "".join(files.values())
    assert "another account" not in text and "pw-aaaaaa" not in text and "pw-bbbbbb" not in text and "agent." not in text
    assert 'const ORIGIN = "http://localhost:3000"' in text and "const CLICK = false" in text


def test_the_click_flag_reaches_the_crawl_project_and_needs_the_none_model(tmp_path):
    files = {}
    run(repo_with(tmp_path, PRIVATE), engines([], files=files), click=True)
    assert "const CLICK = true" in files["tests/crawl.e2e.ts"]
    other = tmp_path / "other"
    other.mkdir()
    code, _, err = run(repo_with(other, PRIVATE), engines([]),
                       env={**ENV, "SNARE_MODEL_PROVIDER": "anthropic", "ANTHROPIC_API_KEY": "sk-ant-test"}, click=True)
    assert code == 2 and "--click" in err and "SNARE_MODEL_PROVIDER=none" in err


def test_a_dry_run_says_what_the_crawl_would_do_and_sends_nothing(tmp_path):
    calls, sent = [], []
    out, err = io.StringIO(), io.StringIO()
    code = run_local(repo_with(tmp_path, {**PRIVATE, **ABUSE}), URL, env=ENV, out=out, err=err, engines=engines(calls), dry_run=True,
                     reach=lambda u, h: sent.append(u))
    text = out.getvalue()
    assert code == 0 and calls == [] and sent == []
    assert "no model: the crawl checks the pages it reaches by links" in text and "does not read" in text and "skipped: Abuse sentences are not read" in text
    assert "records with" not in text and "replays from" not in text


def test_the_sign_in_host_rule_still_applies_to_the_crawl(tmp_path):
    env = {**ENV, "SNARE_SIGN_IN_URL": "https://evil.example.com/login"}
    calls = []
    code, _, err = run(repo_with(tmp_path, PRIVATE), engines(calls), env=env)
    assert code == 2 and calls == [] and "same host" in err


def test_a_remote_address_is_still_refused_for_the_crawl(tmp_path):
    calls = []
    code, _, err = run(repo_with(tmp_path, PRIVATE), engines(calls), url="https://app.example.com")
    assert code == 2 and calls == []


def test_the_hosted_path_never_uses_the_crawl(tmp_path, monkeypatch):
    from snare_scanner.runs import JobSecrets, RunJob
    import time
    monkeypatch.setattr("snare_scanner.engines.e2e.write_crawl_project", lambda *a, **k: pytest.fail("the hosted path must not crawl"))
    monkeypatch.setattr(attack, "execute_crawl", lambda *a, **k: pytest.fail("the hosted path must not crawl"))
    accounts = {"A": {"sign_in_url": f"{URL}/login", "username": "a", "password": "pw-aaaaaa"}, "B": {"sign_in_url": f"{URL}/login", "username": "b", "password": "pw-bbbbbb"}}
    job = RunJob(run_id="r1", workspace_id="w1", kind="attack", target_id="t1", target_url=URL, mode="quick", base_url=URL,
                 checks=[{"id": "c1", "sentence": "A user cannot open another account's invoice", "kind": "access", "users": None}],
                 caps={"minutes": 15, "budgetUsd": 2}, callback_url="u", secrets_url="s", expires_at=int(time.time()) + 60)
    eng = engines([])
    def record(check, d, env):
        (d / "requests.jsonl").write_text(json.dumps({"method": "GET", "url": ACCOUNT_A, "headers": {}, "postData": None}) + "\n")
        return make_report("passed")
    for provider in ("openrouter", "anthropic", "none"):
        out = attack.execute_attack(job, JobSecrets(accounts=accounts, model_provider=provider, model_key="k"), tmp_path / provider,
                                    AttackEngines(nuclei=lambda u, w: [], record=record, replay=eng.replay, pentest=lambda *a: []), scanners=False)
        assert out.status == "done"


def test_main_accepts_click(tmp_path):
    out, err = io.StringIO(), io.StringIO()
    code = main(["attack", "--url", URL, "--dir", str(repo_with(tmp_path, PRIVATE)), "--dry-run", "--click"], env=ENV, out=out, err=err, engines=engines([]))
    assert code == 0 and "Ready." in out.getvalue()


def crawl_result(repo_files, tmp_path, **options):
    from snare_scanner.attack import execute_crawl
    from snare_scanner.runs import JobSecrets, RunJob
    accounts = {"A": {"sign_in_url": f"{URL}/login", "username": "ana@example.test", "password": "pw-aaaaaa"},
                "B": {"sign_in_url": f"{URL}/login", "username": "ben@example.test", "password": "pw-bbbbbb"}}
    job = RunJob(run_id="local", workspace_id="local", kind="attack", target_id="local", target_url=URL, base_url=URL, checks=[], recordings={}, callback_url="local", expires_at=0)
    return execute_crawl(job, JobSecrets(accounts=accounts, model_provider="none"), tmp_path, engines([], **options))


def test_the_crawl_replays_a_in_a_fresh_session_and_counts_regular_use(tmp_path):
    out = crawl_result(None, tmp_path, leak=False)
    r = out.results[0]
    assert r["outcome"] == "pass" and r["detail"]["regular_use"] == {"state": "ok", "checked": 1, "total": 1, "broken": []}


def test_a_crawl_where_a_is_blocked_too_breaks_regular_use_and_names_the_request(tmp_path):
    out = crawl_result(None, tmp_path, leak=False, a_status=403)
    r = out.results[0]
    assert r["outcome"] == "fail" and r["detail"]["regular_use"]["state"] == "broken"
    assert len(out.findings) == 1 and "Breaks regular use" in out.findings[0].title and "/api/invoices/4821" in out.findings[0].title
    assert "200 when recorded" in out.findings[0].proofs[0].summary and "403" in out.findings[0].proofs[0].summary


def test_a_crawl_that_could_not_replay_as_a_is_not_checked_with_that_reason(tmp_path):
    out = crawl_result(None, tmp_path, leak=False, a_rows=False)
    r = out.results[0]
    assert r["outcome"] == "needs_look" and "Snare could not replay as account A" in r["detail"]["reason"] and r["detail"]["regular_use"]["state"] == "not_checked"


def test_a_leak_and_the_control_are_both_reported_by_the_crawl(tmp_path):
    out = crawl_result(None, tmp_path, leak=True)
    assert out.results[0]["outcome"] == "fail" and out.results[0]["detail"]["regular_use"]["state"] == "ok"


def test_a_crawl_counts_zero_model_calls(tmp_path):
    out = crawl_result(None, tmp_path)
    assert out.summary["model_calls"] == 0


def test_the_crawl_row_in_report_json_keeps_each_replay_as_a_step_and_the_visited_pages(tmp_path):
    repo = repo_with(tmp_path, PRIVATE)
    (tmp_path / ".snare").mkdir(exist_ok=True)
    code, _, _ = run(repo, engines([]))
    assert code == 1
    row = json.loads((tmp_path / ".snare" / "report" / "report.json").read_text())["rows"][0]
    labels = [s["label"] for s in row["steps"]]
    assert labels == ["GET /api/invoices/4821 as account A -> 200", "GET /api/invoices/4821 as account B -> 200", "GET /api/invoices/4821 as signed out -> 401"]
    assert [s["status"] for s in row["steps"]] == ["passed", "answered", "refused"]
    assert [v["depth"] for v in row["visited"]] == [0, 1, 2] and row["visited"][1]["url"] == f"{URL}/invoices"
