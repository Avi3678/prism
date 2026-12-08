import io
import json

import pytest
from test_attack_run import ACCOUNTS, SECRETS, fake_engines, job

from snare_scanner import approve
from snare_scanner.attack import execute_attack

ITEM = {"method": "GET", "path": "/api/invoices/4821", "as": "account B", "why": "account A read this while recording attacks/invoices.md"}
BASE = "http://127.0.0.1:3000"


def answers(*texts):
    left = list(texts)
    return lambda question: left.pop(0)


def gate(*texts, url=BASE):
    out = io.StringIO()
    return approve.Approver(url, answers(*texts), out), out


def test_the_screen_shows_the_target_the_payload_and_why():
    a, out = gate("y")
    assert a.review([ITEM]) == [ITEM]
    text = out.getvalue()
    assert "GET http://127.0.0.1:3000/api/invoices/4821" in text and "as account B" in text and "payload: none" in text and ITEM["why"] in text
    assert "snare-deep-scan" not in text and "Nuclei" not in text


def test_y_sends_and_n_skips_and_a_sends_the_rest():
    items = [dict(ITEM, path=f"/api/invoices/{n}") for n in range(4821, 4825)]
    a, _ = gate("y", "n", "a")
    got = a.review(items)
    assert [None if g is None else g["path"] for g in got] == ["/api/invoices/4821", None, "/api/invoices/4823", "/api/invoices/4824"]
    assert a.review([ITEM]) == [ITEM]  # a stays on for a later batch, with no question asked


def test_e_edits_the_path_and_a_refused_path_asks_again():
    a, out = gate("e", "https://evil.example/x", "//evil.example/x", "/logout", "/has space", "/api/invoices/4822", )
    got = a.review([ITEM])
    assert got == [dict(ITEM, path="/api/invoices/4822")]
    assert out.getvalue().count("Refused") == 4


def test_a_bad_edit_then_the_person_can_still_skip_by_typing_nothing_useful():
    a, _ = gate("e", "/delete-everything", "/api/invoices/9")
    assert a.review([ITEM])[0]["path"] == "/api/invoices/9"


def test_q_stops_the_run():
    a, _ = gate("q")
    with pytest.raises(approve.StopRun):
        a.review([ITEM])
    assert approve.STOPPED == "Stopped at your request; nothing after this was sent."


def test_no_answer_at_all_stops_the_run():
    def eof(question):
        raise EOFError

    with pytest.raises(approve.StopRun):
        approve.Approver(BASE, eof, io.StringIO()).review([ITEM])


def test_an_unknown_answer_is_asked_again():
    a, _ = gate("maybe", "", "y")
    assert a.review([ITEM]) == [ITEM]


def test_the_start_question_shows_the_budget_and_only_y_starts():
    asked = []
    a = approve.Approver(BASE, lambda q: asked.append(q) or "y", io.StringIO())
    assert a.start("Start the AI attacker (at most $1.00 of your model)? [y/N] ") is True
    assert "$1.00" in asked[0]
    assert approve.Approver(BASE, answers(""), io.StringIO()).start("x") is False
    assert approve.Approver(BASE, answers("q"), io.StringIO()).start("x") is False


def test_resolve_asserts_the_origin_again():
    assert approve.resolve(BASE, dict(ITEM)) == "http://127.0.0.1:3000/api/invoices/4821"
    for bad in ("//evil.example/x", "http://evil.example/x", "/a b", "/x\\y"):
        assert approve.resolve(BASE, dict(ITEM, path=bad)) is None


# --- execute_attack ---

CHECK = {"id": "c1", "sentence": "A user cannot open another account's invoice", "kind": "access", "users": None}


def run_attack(tmp_path, approver, calls):
    return execute_attack(job([CHECK]), SECRETS, tmp_path, fake_engines(calls), scanners=False, approve=approver)


def test_a_y_replays_and_the_leak_is_still_proven(tmp_path):
    calls, seen = [], []
    out = run_attack(tmp_path, lambda items: seen.append(items) or items, calls)
    assert ("replay",) in calls and any("account B" in f.title for f in out.findings)
    assert seen[0][0]["method"] == "GET" and seen[0][0]["path"] == "/api/invoices/4821"
    assert "account A read this while recording" in seen[0][0]["why"] and "invoice" in seen[0][0]["why"]
    assert seen[0][0]["as"] == "account B and signed out"


def test_skipping_everything_sends_nothing_and_is_not_checked(tmp_path):
    calls = []
    out = run_attack(tmp_path, lambda items: [None] * len(items), calls)
    assert ("replay",) not in calls and out.findings == []
    row = next(r for r in out.results if r["engine"] == "e2e")
    assert row["outcome"] == "needs_look" and "skipped by you" in row["detail"]["reason"]


def test_an_edit_changes_what_is_replayed(tmp_path):
    calls = []
    out = run_attack(tmp_path, lambda items: [dict(items[0], path="/api/invoices/4822")], calls)
    text = "".join(p.read_text() for p in (tmp_path / "check-c1").rglob("*") if p.is_file() and p.suffix in (".ts", ".json") and "node_modules" not in str(p))
    assert "/api/invoices/4822" in text
    assert out.status == "done"


def test_an_item_that_comes_back_off_origin_is_dropped_not_sent(tmp_path):
    calls = []
    out = run_attack(tmp_path, lambda items: [dict(items[0], path="//evil.example/x")], calls)
    assert ("replay",) not in calls
    row = next(r for r in out.results if r["engine"] == "e2e")
    assert row["outcome"] == "needs_look" and "skipped by you" not in row["detail"]["reason"] and "refused" in row["detail"]["reason"].lower()


def test_q_raises_out_of_the_attack(tmp_path):
    def quit_(items):
        raise approve.StopRun()

    calls = []
    with pytest.raises(approve.StopRun):
        run_attack(tmp_path, quit_, calls)
    assert ("replay",) not in calls


def test_no_approver_changes_nothing(tmp_path):
    calls = []
    out = execute_attack(job([CHECK]), SECRETS, tmp_path, fake_engines(calls), scanners=False)
    assert ("replay",) in calls and out.findings
