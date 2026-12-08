import hashlib
import io
import json

import pytest
from e2e_fakes import make_report

from snare_scanner.attack import AttackEngines
from snare_scanner.engines import e2e
from snare_scanner.engines.common import set_extra_headers
from snare_scanner.lanes import baseline
from snare_scanner.local import run_local
from snare_scanner.local_settings import read_settings

URL = "http://localhost:3000"
ENV = {"SNARE_A_USERNAME": "ana@example.test", "SNARE_A_PASSWORD": "pw-aaaaaa", "SNARE_B_USERNAME": "ben@example.test",
       "SNARE_B_PASSWORD": "pw-bbbbbb", "SNARE_MODEL_PROVIDER": "none"}
ROLES = {**ENV, "SNARE_ADMIN_USERNAME": "ada@example.test", "SNARE_ADMIN_PASSWORD": "pw-dddddd",
         "SNARE_MEMBER_USERNAME": "mia@example.test", "SNARE_MEMBER_PASSWORD": "pw-mmmmmm"}
INVOICE = f"{URL}/invoices/4821"
ADMIN = f"{URL}/admin/users"
CRAWL = {"visited": [{"url": f"{URL}/", "depth": 0}, {"url": INVOICE, "depth": 1}, {"url": ADMIN, "depth": 1}], "failed": [], "skipped": [],
         "blocked": 0, "clicked": 0, "capped": False, "maxPages": 30, "maxDepth": 3, "click": False}
A_BODY = json.dumps({"email": "ana.billing@example.test", "customer": "Ana Lopez"})


def setup_report(failed=()):
    report = make_report("passed", title="crawl")
    results = report["run"]["results"]
    for label in ("B", "ADMIN", "MEMBER"):
        status = "failed" if label in failed else "passed"
        results.append({"kind": "setup", "titlePath": [f"authenticate {label}"], "status": status, "attempts": []})
    return report


def engines(calls, admin_status=200, failed=(), anon_public=200, member_status=403, a_status=200):
    def record(check, d, env):
        calls.append(("record", sorted(k for k in env if k.startswith("SNARE_") and k.endswith("_PASSWORD"))))
        (d / "requests.jsonl").write_text("".join(json.dumps({"method": "GET", "url": u, "headers": {}, "postData": None}) + "\n" for u in (INVOICE, ADMIN)))
        (d / "crawl.json").write_text(json.dumps(CRAWL))
        (d / "recorded-A.json").write_text(json.dumps([{"url": INVOICE, "status": 200, "body": A_BODY}]))
        return setup_report(failed)

    def replay(d, env):
        text = (d / "tests" / "replay.e2e.ts").read_text()
        calls.append(("replay", [w for w in ("ADMIN", "MEMBER") if f"replay {w}" in text]))
        rows = lambda inv, adm, share=None: [{"url": INVOICE, "status": inv, "body": A_BODY if inv == 200 else ""},
                                             {"url": ADMIN, "status": adm, "body": "<p>people</p>" if adm == 200 else ""}] + (
                                             [{"url": f"{URL}/share/4821-test-token", "status": share, "body": "<p>Invoice</p>"}] if share else [])
        (d / "replay-A.json").write_text(json.dumps(rows(a_status, 200)))
        (d / "replay-B.json").write_text(json.dumps(rows(403, 200)))
        (d / "replay-anon.json").write_text(json.dumps(rows(401, 302, anon_public)))
        (d / "replay-ADMIN.json").write_text(json.dumps(rows(200, admin_status)))
        (d / "replay-MEMBER.json").write_text(json.dumps(rows(200, member_status)))

    def never(*a):
        pytest.fail("no scanner in the crawl")

    return AttackEngines(nuclei=never, record=record, replay=replay, pentest=never)


def run(repo, eng, env=ROLES, **options):
    out, err = io.StringIO(), io.StringIO()
    code = run_local(repo, URL, env=env, out=out, err=err, engines=eng, reach=lambda u, h: None, **options)
    return code, out.getvalue(), err.getvalue()


def repo_with(tmp_path):
    (tmp_path / "attacks").mkdir()
    (tmp_path / "attacks" / "private-data.md").write_text("A signed-in user cannot open another account's invoices\n")
    return tmp_path


def test_role_accounts_are_optional_need_both_values_and_are_masked():
    settings, problems = read_settings(ROLES, URL)
    assert problems == [] and set(settings.accounts) == {"A", "B", "ADMIN", "MEMBER"} and "pw-dddddd" in settings.secrets()
    _, problems = read_settings({**ENV, "SNARE_ADMIN_USERNAME": "ada@example.test"}, URL)
    assert problems == ["Set both SNARE_ADMIN_USERNAME and SNARE_ADMIN_PASSWORD for the admin account, or neither."]
    _, problems = read_settings({**ENV, "SNARE_MEMBER_USERNAME": "mia@example.test", "SNARE_MEMBER_PASSWORD": "short"}, URL)
    assert "SNARE_MEMBER_PASSWORD must be at least 8 characters" in problems[0]
    assert set(read_settings(ENV, URL)[0].accounts) == {"A", "B"}


def test_the_hosted_generated_files_are_byte_for_byte_the_same(tmp_path):
    # Computed with the code at 6b00208 on 2026-11-18; the replay, auth setup and crawl files were recomputed on 2026-11-27 when browser.route('**/*') became browser.route(/.*/) for e2e 0.25.0. If HEAD moved before this task, recompute them at HEAD first, before editing e2e.py. All four were recomputed on 2026-11-30, when every run was held to the app's own origin (engines/origin_guard), which changes each file on purpose.
    set_extra_headers({})
    reqs = [{"method": "GET", "url": "http://localhost:3000/api/invoices/4821", "headers": {"accept": "application/json", "cookie": "s=1"}, "postData": None}]
    (tmp_path / "r").mkdir()
    e2e.write_replay(tmp_path / "r", reqs, None, url="http://localhost:3000")
    digest = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
    assert digest(tmp_path / "r" / "tests" / "replay.e2e.ts") == "93d2394653ebdaecdea88f004b836cc86c592600aab2eba47c4b9c2009ed3b9c"
    acc = {"A": {"username": "ana@example.test", "password": "x", "sign_in_url": "http://localhost:3000/login"},
           "B": {"username": "ben@example.test", "password": "y", "sign_in_url": "http://localhost:3000/login"}}
    (tmp_path / "c").mkdir()
    e2e.write_crawl_project(tmp_path / "c", "http://localhost:3000", acc)
    assert digest(tmp_path / "c" / "e2e.config.ts") == "ec4e9a354ba769d12f196153326f309ff6cb5942cfd0f92641d7f3372f78dda9"
    assert digest(tmp_path / "c" / "tests" / "auth.setup.e2e.ts") == "b3923a6a67434f32c89e4ca46ab3014e98702e4573756cbd1e130126d721ee9d"
    assert digest(tmp_path / "c" / "tests" / "crawl.e2e.ts") == "e63b2e78251c83bfd92205280f1d7d27cc8b9d8f7c3fddb9bee0a6d75d849de0"


def test_extra_sessions_replay_and_read_back(tmp_path):
    e2e.write_replay(tmp_path, [{"method": "GET", "url": INVOICE, "headers": {}, "postData": None}], None, extra=("ADMIN",), url=URL)
    text = (tmp_path / "tests" / "replay.e2e.ts").read_text()
    assert "test('replay ADMIN', { session: 'ADMIN' }" in text and "replay-ADMIN.json" in text
    (tmp_path / "replay-ADMIN.json").write_text(json.dumps([{"url": INVOICE, "status": 200, "body": "x"}]))
    assert e2e.read_replay(tmp_path, extra=("ADMIN",))["ADMIN"][0]["status"] == 200
    with pytest.raises(ValueError):
        e2e.write_replay(tmp_path, [], None, extra=("x'); evil('",), url=URL)
    assert e2e.failed_setups(setup_report(failed=("ADMIN",))) == {"ADMIN"}


def test_the_first_run_saves_each_role_and_the_second_compares(tmp_path):
    repo = repo_with(tmp_path)
    calls = []
    code, out, err = run(repo, engines(calls))
    assert ("replay", ["ADMIN", "MEMBER"]) in calls
    assert "the admin account (ADMIN) has no earlier run to compare with; its pages were saved" in out
    assert "pw-dddddd" not in out + err and "pw-mmmmmm" not in out + err
    assert baseline.load(repo, URL, "ADMIN", "ada@example.test")
    code, out, _ = run(repo, engines([]))
    assert "Regular use: the admin account (ADMIN) still opens its pages (2 of 2)." in out
    assert "Regular use: the member account (MEMBER) still opens its pages (1 of 1)." in out  # it was refused /admin/users before too


def test_an_admin_locked_out_of_a_page_it_opened_last_run_breaks_regular_use(tmp_path):
    repo = repo_with(tmp_path)
    run(repo, engines([]))
    code, out, _ = run(repo, engines([], admin_status=403))
    assert code == 1 and "BREAKS REGULAR USE: GET /admin/users returned 403 for the admin account (ADMIN) (200 in its last finished run)." in out
    assert "Breaks regular use: the admin account (ADMIN) can no longer open /admin/users" in out
    code, out, _ = run(repo, engines([], admin_status=403))
    assert code == 1  # the break was not absorbed into the baseline


def test_a_role_that_cannot_sign_in_is_not_checked_and_the_crawl_still_runs(tmp_path):
    calls = []
    code, out, _ = run(repo_with(tmp_path), engines(calls, failed=("ADMIN",)))
    assert ("replay", ["MEMBER"]) in calls and code == 3
    assert "the admin account (ADMIN) was not checked: Snare could not sign in as ADMIN by filling the form" in out
    assert "NOT CHECKED Pages reached" not in out


def test_a_public_path_must_still_open_signed_out(tmp_path):
    from snare_scanner.local import crawl_row
    from snare_scanner.runner import Reporter
    from snare_scanner.runs import JobSecrets

    settings, _ = read_settings(ENV, URL)
    secrets = JobSecrets(accounts=settings.accounts, model_provider="none")
    ok = crawl_row(URL, secrets, tmp_path, engines([]), Reporter(), False, [], {}, repo=None, public=("/share/4821-test-token",))
    assert {"who": "a signed-out visitor (public paths)", "kind": "public", "state": "ok", "checked": 1, "total": 1, "broken": []} in ok.controls
    (tmp_path / "again").mkdir()
    shut = crawl_row(URL, secrets, tmp_path / "again", engines([], anon_public=404), Reporter(), False, [], {}, repo=None, public=("/share/4821-test-token",))
    assert shut.status == "fail" and any(f.title == "Breaks regular use: a signed-out visitor (public paths) can no longer open /share/4821-test-token" for f in shut.findings)
    assert not any("readable while signed out" in f.title for f in ok.findings)  # a public page is never compared as a leak


def test_model_driven_runs_get_only_accounts_a_and_b(tmp_path):
    from test_local_run import engines as model_engines

    (tmp_path / "attacks").mkdir()
    (tmp_path / "attacks" / "private-data.md").write_text("A signed-in user cannot open another account's invoices\n")
    configs = []
    env = {**ROLES, "SNARE_MODEL_PROVIDER": "anthropic", "ANTHROPIC_API_KEY": "sk-ant-test"}
    out, err = io.StringIO(), io.StringIO()
    run_local(tmp_path, URL, env=env, out=out, err=err, engines=model_engines([], configs=configs), reach=lambda u, h: None)
    assert configs and "ada@example.test" not in configs[0] and "mia@example.test" not in configs[0]


SCOPE = "snare.scope.toml"


def test_a_correct_fix_that_refuses_the_member_is_a_false_hold_until_the_path_is_declared_intended(tmp_path):
    # The bug let a member open /admin/users; the fix refuses the member and keeps the admin. The saved baseline says the member opened it.
    repo = repo_with(tmp_path)
    run(repo, engines([], member_status=200))  # the original, recorded
    code, out, _ = run(repo, engines([], member_status=403))
    assert code == 1 and "BREAKS REGULAR USE: GET /admin/users returned 403 for the member account (MEMBER) (200 in its last finished run)." in out
    assert "If this restriction is intended, add the path to intended_refusals in snare.scope.toml." in out
    (repo / SCOPE).write_text('intended_refusals = ["/admin"]\n')
    code, out, _ = run(repo, engines([], member_status=403))
    assert code == 0 and "CLEAR" in out and "BREAKS REGULAR USE" not in out
    assert "1 refusal declared intended in snare.scope.toml" in out
    assert {r["url"]: r["status"] for r in baseline.load(repo, URL, "MEMBER", "mia@example.test")}[ADMIN] == 403  # no longer compared as open
    code, out, _ = run(repo, engines([], member_status=403))
    assert code == 0 and "declared intended" not in out  # nothing left to declare
    code, out, _ = run(repo, engines([], member_status=403, admin_status=403))
    assert code == 0 and "2 refusals declared intended" not in out  # the admin was refused too, and it had no 403 baseline yet
    assert "1 refusal declared intended in snare.scope.toml" in out


def test_an_unlisted_path_or_account_a_own_page_is_never_declared_intended(tmp_path):
    repo = repo_with(tmp_path)
    run(repo, engines([], member_status=200))
    (repo / SCOPE).write_text('intended_refusals = ["/export"]\n')
    code, out, _ = run(repo, engines([], member_status=403))
    assert code == 1 and "BREAKS REGULAR USE: GET /admin/users returned 403 for the member account (MEMBER)" in out
    (repo / SCOPE).write_text('intended_refusals = ["/admin", "/invoices"]\n')
    code, out, _ = run(repo, engines([], member_status=403, a_status=403))
    assert code == 1 and "BREAKS REGULAR USE: GET /invoices/4821 returned 403 for account A" in out
    assert "declared intended" in out and "the member account (MEMBER) can no longer open" not in out
