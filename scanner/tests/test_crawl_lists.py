import json

from e2e_fakes import make_report

from snare_scanner.attack import AttackEngines, execute_crawl
from snare_scanner.engines import e2e
from snare_scanner.engines.access import find_list_leaks
from snare_scanner.runs import JobSecrets, RunJob

URL = "http://localhost:3000"
CHECK = {"id": "crawl", "sentence": "s", "kind": "access"}
LIST = f"{URL}/invoices"
OTHER = f"{URL}/settings"
A_LIST = "<li>ana.billing@example.test 4821</li><li>mia@example.test 4822</li>"
# What shows which record is account A's: A's own page links it (nobody else's does), and A's answer for it holds the listed value.
RECORD, MINE = f"{URL}/api/invoices/4821", '{"email": "ana.billing@example.test", "other": "mia@example.test"}'
OWN = f"{URL}/account"
A_OWN, B_OWN = '<a href="/invoices/4821">Mine</a>', "<p>nothing</p>"
ACC = {"A": {"username": "ana@example.test", "password": "pw-aaaaaa", "sign_in_url": f"{URL}/login"},
       "B": {"username": "ben@example.test", "password": "pw-bbbbbb", "sign_in_url": f"{URL}/login"}}


def r(url, status, body=""):
    return {"url": url, "status": status, "body": body}


def test_b_reading_a_list_of_a_s_records_is_a_leak():
    (f,) = find_list_leaks([r(LIST, 200, A_LIST), r(RECORD, 200, MINE), r(OWN, 200, A_OWN)],
                           [r(LIST, 200, A_LIST + "<li>ben@example.test</li>"), r(OTHER, 200, "ben@example.test"), r(OWN, 200, B_OWN)],
                           [r(LIST, 302), r(OWN, 302)], CHECK, [LIST], {LIST, OTHER})
    assert f.title == "Another account's data is listed for account B: /invoices" and f.severity == "critical" and f.proven
    assert f.proofs[0].summary == "GET /invoices as account B returned A's data (2 value(s))" and "ana.****" in f.proofs[0].detail["excerpt"]


def test_values_the_signed_out_page_shows_too_are_not_a_leak():
    assert find_list_leaks([r(LIST, 200, A_LIST)], [r(LIST, 200, A_LIST)], [r(LIST, 200, A_LIST)], CHECK, [LIST], {LIST}) == []


def test_values_b_sees_on_its_other_pages_and_refused_lists_are_not_compared():
    assert find_list_leaks([r(LIST, 200, A_LIST)], [r(LIST, 200, A_LIST), r(OTHER, 200, A_LIST)], [], CHECK, [LIST], {LIST, OTHER}) == []
    assert find_list_leaks([r(LIST, 200, A_LIST)], [r(LIST, 403, A_LIST)], [], CHECK, [LIST], {LIST}) == []
    assert find_list_leaks([r(LIST, 404, A_LIST)], [r(LIST, 200, A_LIST)], [], CHECK, [LIST], {LIST}) == []


def test_extra_paths_start_the_crawl_and_stay_inert_text(tmp_path):
    e2e.write_crawl_project(tmp_path, URL, ACC, paths=("/admin/users", "/export/invoices.csv?year=2026", "/x\"); evil(\""))
    text = (tmp_path / "tests" / "crawl.e2e.ts").read_text()
    assert 'const EXTRA: string[] = ["/admin/users", "/export/invoices.csv?year=2026", "/x\\"); evil(\\""];' in text
    assert "...EXTRA.map((p: string): [string, number] => [ORIGIN + p, 0])" in text


def test_the_crawl_reports_a_list_leak_and_counts_the_lists_it_compared(tmp_path):
    def record(check, d, env):
        (d / "requests.jsonl").write_text("".join(json.dumps({"method": "GET", "url": u, "headers": {}, "postData": None}) + "\n"
                                                  for u in (RECORD, OWN, LIST)))
        (d / "crawl.json").write_text(json.dumps({"visited": [{"url": f"{URL}/", "depth": 0}, {"url": LIST, "depth": 1}], "maxPages": 30, "maxDepth": 3}))
        (d / "recorded-A.json").write_text(json.dumps([r(RECORD, 200, MINE)]))
        return make_report("passed", title="crawl")

    def replay(d, env):
        (d / "replay-A.json").write_text(json.dumps([r(RECORD, 200, MINE), r(OWN, 200, A_OWN), r(LIST, 200, A_LIST)]))
        (d / "replay-B.json").write_text(json.dumps([r(RECORD, 403), r(OWN, 200, B_OWN), r(LIST, 200, A_LIST)]))
        (d / "replay-anon.json").write_text(json.dumps([r(RECORD, 401), r(OWN, 302), r(LIST, 302)]))

    eng = AttackEngines(nuclei=None, record=record, replay=replay, pentest=None)
    job = RunJob(run_id="local", workspace_id="local", kind="attack", target_id="local", target_url=URL, base_url=URL, checks=[], recordings={},
                 callback_url="local", expires_at=0)
    out = execute_crawl(job, JobSecrets(accounts=ACC, model_provider="none"), tmp_path, eng)
    result = out.results[0]
    assert result["outcome"] == "fail" and result["detail"]["listed"] == 2
    assert [f.title for f in out.findings] == ["Another account's data is listed for account B: /invoices"]
