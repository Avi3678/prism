import io

import pytest
from test_approve import ACCOUNTS, answers
from test_check import MODEL_ENV, NO_TOOLS, run
from test_local_run import PRIVATE, URL, engines, repo_with

from snare_scanner.findings import Finding
from snare_scanner.lanes.scanners import pentest
from snare_scanner.lanes.scope import Caps
from snare_scanner.lanes.tool import Parsed


# --- the pentest lane ---

class CTX:
    url = "http://127.0.0.1:3000"
    account = ACCOUNTS["A"]
    account_b = ACCOUNTS["B"]
    secrets: list = []
    repo = scope = None  # replay_access is stood in for here, so they are only passed through
    caps = Caps()

    def __init__(self, approve=None):
        self.approve = approve


def reported(path="/api/invoices/4821"):
    f = Finding(fingerprint="fp1", lane="security", kind="pentest-access", title="Reported by the pentesting engine: IDOR", impact="", severity="high", proven=False,
                proof_level=None, proofs=[], locations=[], fix="")
    return Parsed(findings=[f], targets={"fp1": f"GET {path}"})


def test_pentest_confirm_shows_each_replay_and_a_skip_is_not_replayed(monkeypatch):
    monkeypatch.setattr(pentest.replay_access, "replay", lambda *a, **k: pytest.fail("a skipped request must not be sent"))
    seen = []
    parsed = pentest.confirm(reported(), CTX(approve=lambda items: seen.append(items) or [None]))
    assert seen[0][0]["path"] == "/api/invoices/4821" and seen[0][0]["method"] == "GET"
    assert "skipped by you" in parsed.note and len(parsed.findings) == 1 and parsed.findings[0].title.startswith("Reported by the pentesting engine")


def test_pentest_confirm_sends_what_the_person_approved(monkeypatch):
    sent = []
    monkeypatch.setattr(pentest.replay_access, "replay", lambda url, target, *a, **k: sent.append(target) or ([], None))
    pentest.confirm(reported(), CTX(approve=lambda items: [dict(items[0], path="/api/invoices/4822")]))
    assert sent == ["http://127.0.0.1:3000/api/invoices/4822"]


def test_pentest_confirm_without_an_approver_is_unchanged(monkeypatch):
    sent = []
    monkeypatch.setattr(pentest.replay_access, "replay", lambda url, target, *a, **k: sent.append(target) or ([], None))
    pentest.confirm(reported(), CTX())
    assert sent == ["http://127.0.0.1:3000/api/invoices/4821"]


# --- snare check --approve ---

def test_approve_with_no_terminal_still_exits_2(tmp_path, monkeypatch):
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    code, _, err = run(["check", "login", "--approve"], repo=tmp_path, tools=NO_TOOLS)
    assert code == 2 and "--approve needs a person at a terminal" in err


def test_a_keyless_plan_has_nothing_to_approve_and_still_runs(tmp_path):
    repo = repo_with(tmp_path, PRIVATE)
    asked = []
    code, out, err = run(["check", "try to read another customer's orders", "--url", URL, "--approve", "--yes"], repo=repo, tools=NO_TOOLS,
                         engines=engines([]), reach=lambda u, h: None, ask=lambda q: asked.append(q) or "y")
    assert "Nothing to approve: no AI attacker in this plan." in err and asked == []


def run_approved(tmp_path, texts, calls, extra=()):
    repo = repo_with(tmp_path, PRIVATE)
    return run(["check", "can another customer open my invoices", "--url", URL, "--approve", "--yes", *extra], env=MODEL_ENV, repo=repo,
               tools=NO_TOOLS, engines=engines(calls), reach=lambda u, h: None, ask=answers(*texts))


def test_y_runs_the_replay_and_the_verdict_stands(tmp_path):
    calls = []
    code, out, err = run_approved(tmp_path, ["y", "y"], calls)  # the record, then the list page that shows whose it is
    assert ("replay",) in calls and code == 1 and "HOLD" in out
    assert "GET http://localhost:3000/api/invoices/4821" in out + err


def test_n_skips_the_replay_and_reads_not_checked_never_clear(tmp_path):
    calls = []
    code, out, err = run_approved(tmp_path, ["n", "n"], calls)
    assert ("replay",) not in calls and code == 3 and "skipped by you" in out + err and "CLEAR" not in out.replace("NOT CLEAR", "")


def test_q_ends_the_run_incomplete_exit_3(tmp_path):
    calls = []
    code, out, err = run_approved(tmp_path, ["q"], calls)
    assert code == 3 and ("replay",) not in calls
    assert "Stopped at your request; nothing after this was sent." in out + err


def test_a_check_with_no_tty_and_approve_sends_nothing(tmp_path, monkeypatch):
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    calls = []
    repo = repo_with(tmp_path, PRIVATE)
    code, out, err = run(["check", "can another customer open my invoices", "--url", URL, "--approve", "--yes"], env=MODEL_ENV, repo=repo,
                         tools=NO_TOOLS, engines=engines(calls), reach=lambda u, h: pytest.fail("nothing may be sent"))
    assert code == 2 and calls == []


# --- snare attack --approve ---

def run_attack(repo, argv, calls, texts=(), **options):
    from snare_scanner.local import main
    out, err = io.StringIO(), io.StringIO()
    code = main(["attack", "--url", URL, "--dir", str(repo), *argv], env=MODEL_ENV, out=out, err=err, engines=engines(calls), reach=lambda u, h: None,
                tools=NO_TOOLS, **options)
    return code, out.getvalue(), err.getvalue()


def test_attack_approve_with_no_terminal_exits_2_and_sends_nothing(tmp_path, monkeypatch):
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    calls = []
    code, out, err = run_attack(repo_with(tmp_path, PRIVATE), ["--approve"], calls)
    assert code == 2 and "--approve needs a person at a terminal" in err and calls == []


def test_attack_approve_n_skips_the_replay(tmp_path):
    calls = []
    code, out, err = run_attack(repo_with(tmp_path, PRIVATE), ["--approve"], calls, ask=answers("n", "n"))
    assert ("replay",) not in calls and code == 3 and "skipped by you" in out + err


def test_attack_approve_y_replays_and_q_stops(tmp_path):
    calls = []
    code, out, err = run_attack(repo_with(tmp_path, PRIVATE), ["--approve"], calls, ask=answers("y", "y"))
    assert ("replay",) in calls and code == 1
    other = tmp_path / "second"
    other.mkdir()
    calls2 = []
    code, out, err = run_attack(repo_with(other, PRIVATE), ["--approve"], calls2, ask=answers("q"))
    assert code == 3 and ("replay",) not in calls2 and "Stopped at your request; nothing after this was sent." in out + err


def test_the_ai_attacker_start_question_shows_the_budget_and_n_leaves_it_not_checked(tmp_path):
    asked = []
    code, out, err = run_attack(repo_with(tmp_path, PRIVATE), ["--approve", "--lanes", "pentest"], [], ask=lambda q: asked.append(q) or "n")
    assert len(asked) == 1 and asked[0].startswith("Start the AI attacker (at most $") and "of your model)? [y/N]" in asked[0]
    assert "skipped by you" in out + err and code == 3
    assert "snare-deep-scan" not in asked[0]


# --- snare recheck --approve: a request the AI attacker lane reported is replayed again only if the person says so ---

def recheck_repo(tmp_path):
    import json
    (tmp_path / ".snare" / "runs").mkdir(parents=True)
    (tmp_path / ".snare/runs/latest.json").write_text(json.dumps({"version": 1, "url": "http://127.0.0.1:3000", "request": "deep", "findings": [
        {"id": "f-1a2b3c4", "lane": "pentest", "fingerprint": "fp", "title": "IDOR on invoices", "attack_file": None, "replay": "/api/invoices/4821"}]}))
    return tmp_path


def run_recheck(repo, texts, monkeypatch, sent):
    from snare_scanner import local
    from snare_scanner.lanes import replay_access
    from sample_server import SAMPLE_ENV
    monkeypatch.setattr(replay_access, "replay", lambda url, target, *a, **k: sent.append(target) or ([], None))
    monkeypatch.setattr(local, "sign_in_problems", lambda *a, **k: [])
    out, err = io.StringIO(), io.StringIO()
    code = local.main(["recheck", "--yes", "--approve", "--dir", str(repo)], env=SAMPLE_ENV, out=out, err=err, tools=NO_TOOLS, reach=lambda u, h: None,
                      ask=answers(*texts))
    return code, out.getvalue(), err.getvalue()


def test_recheck_approve_n_does_not_replay(tmp_path, monkeypatch):
    sent = []
    code, out, err = run_recheck(recheck_repo(tmp_path), ["n"], monkeypatch, sent)
    assert sent == [] and code == 3 and "skipped by you" in out + err


def test_recheck_approve_e_replays_the_edited_path_and_q_stops(tmp_path, monkeypatch):
    sent = []
    code, out, err = run_recheck(recheck_repo(tmp_path), ["e", "/api/invoices/7310"], monkeypatch, sent)
    assert sent == ["http://127.0.0.1:3000/api/invoices/7310"], (code, out, err)
    other = tmp_path / "q"
    other.mkdir()
    sent2 = []
    code, out, err = run_recheck(recheck_repo(other), ["q"], monkeypatch, sent2)
    assert sent2 == [] and code == 3 and "Stopped at your request; nothing after this was sent." in out + err
