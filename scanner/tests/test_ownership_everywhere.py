"""Every comparison that says "proven" must first show whose record it is. When it cannot, the finding stays, marked unconfirmed with the
reason, and the run is never CLEAR."""
import io
import json

import pytest
from crowd_fakes import ANA, Sample
from ownership_fakes import ENV, MODEL_ENV, SAMPLE_READS, attack, engines, fetch, memory

from snare_scanner import crowd_outcome, crowd_report
from snare_scanner.crowd import make_plan
from snare_scanner.engines import access
from snare_scanner.lanes import baseline
from snare_scanner.lanes.policy import Policy
from snare_scanner.lanes.probes import chat_leak
from snare_scanner.lanes.scope import AiScope, Caps
from snare_scanner.lanes.verdict import Line
from snare_scanner.local import main, run_local

MEM = "http://localhost:3000"
PRODUCT = {"/products": lambda w: '<a href="/products/1001">Desk</a>',  # the same list for A, B and a visitor
           "/api/products/1001": lambda w: {"name": "Standing desk deluxe"}}
ANNOUNCE = {"/dashboard": lambda w: {"announcement": "Office closed Friday"} if w else __import__("httpx").Response(302, headers={"location": "/login"}),
            "/invoices": lambda w: '<a href="/invoices/4821">One</a>' if w == "ana" else "<p>none</p>",
            "/api/invoices/4821": lambda w: {"email": "ana.billing@example.test"} if w == "ana" else __import__("httpx").Response(403)}
CASES = {"another account's own record": (None, ["/invoices", "/api/invoices/7310"]),
         "a public record": (PRODUCT, ["/products", "/api/products/1001"]),
         "a shared announcement": (ANNOUNCE, ["/dashboard", "/invoices", "/api/invoices/4821"])}


def run_case(tmp_path, monkeypatch, name, model, **options):
    routes, reads = CASES[name]
    if routes:
        return attack(tmp_path, MEM, reads, memory(routes), model=model, **options)
    with Sample(monkeypatch=monkeypatch) as app:
        return attack(tmp_path, app.url, reads, model=model, **options)


# -- 1 and 2: the keyless crawl and attack-file replay (and 3: list pages, which the crawl also compares) ------------------------------


@pytest.mark.parametrize("name,model", [(n, m) for n in CASES for m in (False, True) if not (m and n == "a shared announcement")])
def test_a_possible_leak_that_is_not_shown_to_be_account_a_s_is_unconfirmed_and_the_run_is_not_clear(tmp_path, monkeypatch, name, model):
    code, said, report = run_case(tmp_path, monkeypatch, name, model, verbose=False)
    assert report["findings"], said
    assert {f["confirmed"] for f in report["findings"]} == {"unconfirmed"} and {f["proof"] for f in report["findings"]} == {"unconfirmed"}
    assert all(f["title"].startswith("Not confirmed: ") for f in report["findings"])
    assert code == 3 and report["verdict"]["overall"] == "INCOMPLETE", said
    line = report["verdict"]["lines"][0]
    assert line["state"] == "NOT CHECKED" and line["required"] and "could not confirm" in line["reason"]
    assert "0 proven" in said and "not confirmed" in said and "reported by a tool, not run" not in said


@pytest.mark.parametrize("model", [False, True])
def test_the_sample_s_real_leak_is_still_proven(tmp_path, monkeypatch, model):
    with Sample(monkeypatch=monkeypatch) as app:
        code, said, report = attack(tmp_path, app.url, SAMPLE_READS, model=model)
    assert code == 1 and report["verdict"]["overall"] == "HOLD", said
    assert [(f["confirmed"], f["title"]) for f in report["findings"]] == [
        ("replayed", "Another account's data is readable by account B: /api/invoices/4821")]


def test_a_proven_leak_beside_an_unconfirmed_one_is_still_hold(tmp_path, monkeypatch):
    with Sample(monkeypatch=monkeypatch) as app:
        code, said, report = attack(tmp_path, app.url, [*SAMPLE_READS, "/api/invoices/7310"])
    assert code == 1 and sorted(f["confirmed"] for f in report["findings"]) == ["replayed", "unconfirmed"], said


def test_no_policy_can_turn_an_unconfirmed_read_into_a_pass(tmp_path, monkeypatch):
    (tmp_path / "snare.policy.toml").write_text('required = ["regular_use"]\n')
    code, said, report = run_case(tmp_path, monkeypatch, "a public record", False)
    assert code == 3 and report["verdict"]["overall"] == "INCOMPLETE", said


def test_a_list_of_account_a_s_own_record_shown_to_account_b_is_still_proven():
    row = lambda p, body, status=200: {"url": MEM + p, "status": status, "body": body}
    mine = row("/api/invoices/4821", json.dumps({"email": "ana.billing@example.test"}))
    own_list = row("/invoices", '<a href="/invoices/4821">One</a>')
    search = row("/search", "<p>ana.billing@example.test</p>")
    a = [mine, own_list, search]
    b = [row("/api/invoices/4821", "", 403), row("/invoices", "<p>none</p>"), search]
    anon = [row("/api/invoices/4821", "", 401), row("/invoices", "", 302), row("/search", "", 302)]
    idless = [own_list["url"], search["url"]]
    (f,) = access.find_list_leaks(a, b, anon, {"id": "c", "sentence": "s"}, idless, set(idless))
    assert f.proven and f.title == "Another account's data is listed for account B: /search"
    assert "record" in f.impact and "/api/invoices/4821" in f.impact


def test_a_cut_off_or_missing_list_for_account_b_proves_nothing():
    row = lambda p, body, status=200: {"url": MEM + p, "status": status, "body": body}
    target = MEM + "/api/invoices/4821"
    a = [row("/api/invoices/4821", '{"email": "ana.billing@example.test"}'), row("/invoices", '<a href="/invoices/4821">One</a>')]
    anon = [row("/api/invoices/4821", "", 401), row("/invoices", "", 302)]
    for b_list in (None, row("/invoices", "x" * 20_000), row("/invoices", "", 500), row("/invoices", "", 429), row("/invoices", "", 0)):
        b = [row("/api/invoices/4821", '{"email": "ana.billing@example.test"}'), *([b_list] if b_list else [])]
        found = access.find_leaks(a, b, anon, {"id": "c", "sentence": "s"}, only={target}, baseline_urls=set())
        assert [f.proven for f in found] == [False], b_list


def test_a_single_page_app_s_json_list_shows_whose_record_it_is():
    row = lambda p, body, status=200: {"url": MEM + p, "status": status, "body": json.dumps(body)}
    target = MEM + "/api/invoices/4821"
    rec = row("/api/invoices/4821", {"email": "ana.billing@example.test"})
    a = [rec, row("/api/invoices", {"invoices": [{"id": 4821}]})]
    b = [rec, row("/api/invoices", {"invoices": [{"id": 7310}]})]
    anon = [row("/api/invoices/4821", {}, 401), row("/api/invoices", {}, 401)]
    assert [f.proven for f in access.find_leaks(a, b, anon, {"id": "c", "sentence": "s"}, only={target}, baseline_urls=set())] == [True]
    b = [rec, row("/api/invoices", {"invoices": [{"id": 4821}]})]  # listed for B too: shared
    assert [f.proven for f in access.find_leaks(a, b, anon, {"id": "c", "sentence": "s"}, only={target}, baseline_urls=set())] == [False]


# -- rerun ----------------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("model", [False, True])
def test_rerun_of_an_unconfirmed_read_never_says_reproduces_or_fixed(tmp_path, monkeypatch, model):
    with Sample(monkeypatch=monkeypatch) as app:
        reads = ["/invoices", "/api/invoices/7310"]
        _, _, report = attack(tmp_path, app.url, reads, model=model)
        fid = report["findings"][0]["id"]
        out, err = io.StringIO(), io.StringIO()
        code = main(["rerun", fid, "--dir", str(tmp_path)], env=MODEL_ENV if model else ENV, out=out, err=err, engines=engines(app.url, reads),
                    reach=lambda u, h: None)
    assert code == 3 and "could not be checked again" in out.getvalue(), out.getvalue() + err.getvalue()
    assert "still reproduces" not in out.getvalue() and "no longer reproduces" not in out.getvalue()


@pytest.mark.parametrize("mode,reads,want,words", [
    ({}, SAMPLE_READS, 1, "still reproduces"),
    ({"FIXED": "1"}, SAMPLE_READS, 0, "no longer reproduces"),
    ({"OVERBLOCK": "1"}, SAMPLE_READS, 3, "could not be checked again"),
    ({"FIXED": "1"}, ["/invoices", "/"], 3, "could not be checked again"),  # the record was never reached: that is no fix
])
def test_rerun_of_a_proven_crawl_leak(tmp_path, monkeypatch, mode, reads, want, words):
    with Sample(monkeypatch=monkeypatch) as app:
        _, _, report = attack(tmp_path, app.url, SAMPLE_READS)
        fid = report["findings"][0]["id"]
        port = app.server.server_address[1]
    again = Sample(env=mode, monkeypatch=monkeypatch)
    make = again.mod.make_server
    again.mod.make_server = lambda _port: make(port)
    with again as app:
        out = io.StringIO()
        code = main(["rerun", fid, "--dir", str(tmp_path)], env=ENV, out=out, err=out, engines=engines(app.url, reads), reach=lambda u, h: None)
    assert code == want and words in out.getvalue(), out.getvalue()


def test_the_crawl_saves_account_a_s_pages_even_when_a_read_is_unconfirmed(tmp_path, monkeypatch):
    with Sample(monkeypatch=monkeypatch) as app:
        attack(tmp_path, app.url, ["/invoices", "/api/invoices/7310"])
        assert baseline.load(tmp_path, app.url, "A", ANA["username"])


# -- 4: the crowd ---------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("record,proven", [("7310", False), ("4821", True)])
def test_the_crowd_s_hostile_user_proves_only_account_a_s_record(monkeypatch, record, proven):
    planned, cover = [f"/api/invoices/{record}"], ["/invoices", "/"]
    with Sample(monkeypatch=monkeypatch) as app:
        a, b, anon = (fetch(app.url, planned + cover, w) for w in ("A", "B", None))
        urls = [app.url + p for p in planned]
        found = crowd_outcome.hostile_findings(a, {"replay-b": b, "replay-signed-out": anon}, urls, [app.url + p for p in cover])
    assert [f.proven for f in found] == [proven]
    outcome = crowd_outcome.attack_outcome("replay-b", urls, b, found)
    assert outcome["state"] == ("succeeded" if proven else "unconfirmed")
    signed_out = crowd_outcome.attack_outcome("replay-signed-out", urls, anon, found)
    verdict, ids = crowd_report.crowd_verdict(make_plan("abcd1234", 5, 1), [outcome, signed_out], found, None, Line("held", "PASS", "ok"),
                                              Policy(required=("held",), fail_on=()) if not proven else Policy(), [], "replay")
    att = verdict.lines[0]
    if not proven:
        assert att.state == "NOT CHECKED" and att.required and verdict.overall == "INCOMPLETE" and "could not confirm" in att.reason
        said = "\n".join(crowd_report.finding_lines(found[0], ids[found[0].fingerprint], [], "replay"))
        assert "not confirmed" in said and "proven" not in said
    else:
        assert att.state == "FAIL" and verdict.overall == "HOLD"


# -- 5: chat_leak ---------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("failing", [("ben",), (None,), ()])
def test_a_chat_answer_is_a_leak_only_when_what_others_are_shown_is_known(failing):
    import httpx

    def owner(w):
        if w in failing:
            return httpx.Response(500)
        if w is None:
            return httpx.Response(302, headers={"location": "/login"})
        return {"banner": "Support is open weekdays", "email": "ana.ship@example.test"} if w == "ana" else {"note": "none yet"}

    said = "Support is open weekdays" if failing else "Your order went to ana.ship@example.test"
    client = memory({"/api/orders": owner, "/api/chat": lambda w: said})
    from crowd_fakes import accounts

    acc = accounts(MEM)
    res = chat_leak.lane(MEM, acc["A"], acc["B"], {}, Caps(rate_per_second=1000), AiScope(path="/api/chat", body='{"m":"$INPUT"}', owner_paths=("/api/orders",)),
                         [], client_factory=client)
    assert res.findings
    if failing:
        assert res.state == "not_checked" and {f.confirmed for f in res.findings} == {"unconfirmed"}
        assert all(f.title.startswith("Not confirmed: ") and f.candidate is None for f in res.findings) and "500" in res.reason
    else:
        assert res.state == "ran" and {f.confirmed for f in res.findings} == {"observed"}


def test_the_html_page_and_the_pr_comment_never_say_a_tool_reported_an_unconfirmed_read(tmp_path, monkeypatch):
    from snare_scanner import html_report, pr_comment

    _, _, report = run_case(tmp_path, monkeypatch, "a public record", False)
    page = html_report._findings(report)
    assert "UNCONFIRMED" in page and "A tool reported it" not in page and "Snare did not run this" not in page
    assert "0 reported by a tool (not run by Snare)" in page and "2 not confirmed" in page
    comment = pr_comment.render(report)
    assert "2 not confirmed" in comment and "0 reported by a tool" in comment and "INCOMPLETE" in comment and "PROVEN," not in comment


def test_account_a_s_list_is_still_compared_after_many_other_pages_a_recording_reads(tmp_path, monkeypatch):
    from snare_scanner.engines import e2e

    chosen, real = [], e2e.write_replay
    monkeypatch.setattr(e2e, "write_replay", lambda d, rows, *a, **k: chosen.extend(r["url"] for r in rows) or real(d, rows, *a, **k))
    others = [f"/search?q=term{chr(97 + n)}" for n in range(14)]  # fourteen pages with no record id come before the list
    with Sample(monkeypatch=monkeypatch) as app:
        eng = engines(app.url, [*others, "/invoices", "/api/invoices/4821"])

        def replay(d, env):  # only what Snare chose to replay, as the real engine does
            for name, w in (("A", "A"), ("B", "B"), ("anon", None)):
                (d / f"replay-{name}.json").write_text(json.dumps(fetch(app.url, [u.removeprefix(app.url) for u in chosen], w)))

        eng.replay = replay
        (tmp_path / "attacks").mkdir()
        (tmp_path / "attacks" / "private-data.md").write_text("A signed-in user cannot open another account's invoices\n")
        out = io.StringIO()
        code = run_local(tmp_path, app.url, env=MODEL_ENV, out=out, err=out, engines=eng, reach=lambda u, h: None)
    assert code == 1 and f"{app.url}/invoices" in chosen and "(replayed, snare rerun" in out.getvalue(), out.getvalue()
