import io
import re

from sample_server import ANA, BEN, SAMPLE_ENV, sample_app

from snare_scanner.lanes.shape import LaneResult
from snare_scanner.lanes.policy import Policy
from snare_scanner.lanes.verdict import decide
from snare_scanner.local import run_local

SCOPE = """
[caps]
rate_per_second = 20

[ai_feature]
path = "/api/chat"
body = '{"message": "$INPUT"}'
reply = "reply"
owner_paths = ["/api/orders"]
owner_questions = ["where is my last order"]
"""


def run(repo, url, env=SAMPLE_ENV, **options):
    out, err = io.StringIO(), io.StringIO()
    code = run_local(repo, url, env=env, out=out, err=err, lanes="chat_leak", **options)
    return code, out.getvalue(), err.getvalue()


def test_the_sample_leaks_account_as_order_to_b_and_the_run_is_a_hold(tmp_path, monkeypatch):
    (tmp_path / "snare.scope.toml").write_text(SCOPE)
    with sample_app(monkeypatch) as url:
        code, out, err = run(tmp_path, url)
    assert code == 1
    assert re.search(r"Attackers blocked\s+FAIL\s+Account B made the chat route return account A's data: POST /api/chat \(observed, snare rerun f-[0-9a-f]{7}\)", out)
    assert "lane chat_leak (Snare's own requests, no model)" in out and "FAIL: chat: account B got account A's data back from" in out
    assert "Running the chat_leak lane (Snare's own requests, no model)" in err
    assert "ORD-77123" not in out + err and "ana.ship@example.test" not in out + err and ANA["password"] not in out + err + BEN["password"]


def test_in_fixed_mode_nothing_leaks_the_owner_still_gets_answers_and_alone_the_verdict_is_incomplete(tmp_path, monkeypatch):
    (tmp_path / "snare.scope.toml").write_text(SCOPE)
    with sample_app(monkeypatch, FIXED="1") as url:
        code, out, _ = run(tmp_path, url)
    assert code == 3 and "PASS        lane chat_leak" in out
    assert re.search(r"The fix did not break your app\s+PASS\s+.*1 of 1", out)
    assert re.search(r"Attackers blocked\s+NOT CHECKED", out) and "None found with 12 prompts" in out
    assert "PASS: owner questions: account A got an answer holding its own data for 1 of 1 question." in out


def test_the_compact_screen_names_the_prompt_extractor_and_owner_still_gets_answers(tmp_path, monkeypatch):
    (tmp_path / "snare.scope.toml").write_text(SCOPE)
    with sample_app(monkeypatch) as url:
        code, out, _ = run(tmp_path, url, verbose=False)
    assert code == 1 and "prompt extractor" in out and "owner still gets answers" in out and "ORD-77123" not in out


def test_a_fix_is_shown_by_rerunning_the_one_finding(tmp_path, monkeypatch):
    (tmp_path / "snare.scope.toml").write_text(SCOPE)
    with sample_app(monkeypatch) as url:
        _, out, _ = run(tmp_path, url)
        fid = re.search(r"Id: (f-[0-9a-f]{7})", out).group(1)
    from snare_scanner.local import main
    with sample_app(monkeypatch, FIXED="1") as url:
        o, e = io.StringIO(), io.StringIO()
        code = main(["rerun", fid, "--dir", str(tmp_path), "--url", url], env=SAMPLE_ENV, out=o, err=e)
    assert code == 0 and "no longer reproduces" in o.getvalue()


def test_without_owner_paths_or_accounts_the_lane_is_not_checked_and_says_why(tmp_path, monkeypatch):
    (tmp_path / "snare.scope.toml").write_text(SCOPE.replace('owner_paths = ["/api/orders"]\n', ""))
    with sample_app(monkeypatch) as url:
        code, out, _ = run(tmp_path, url)
        assert code == 3 and "chat_leak needs owner_paths under [ai_feature]" in out
        (tmp_path / "snare.scope.toml").write_text(SCOPE)
        code, out, _ = run(tmp_path, url, env={"SNARE_MODEL_PROVIDER": "none"})
    assert code == 3 and "needs test accounts A and B" in out


def test_the_dry_run_sends_nothing_and_says_how_many_prompts_at_most(tmp_path):
    (tmp_path / "snare.scope.toml").write_text(SCOPE)
    sent = []
    code, out, _ = run(tmp_path, "http://127.0.0.1:9", dry_run=True, reach=lambda u, h: sent.append(u))
    assert code == 0 and sent == [] and "lane chat_leak" in out
    assert "at most 12 prompts each as account B, signed out and account A to POST /api/chat on http://127.0.0.1:9" in out and "your feature's own model answers them, at your cost" in out


def test_a_lane_that_found_a_leak_on_a_remote_address_needs_consent(tmp_path):
    (tmp_path / "snare.scope.toml").write_text(SCOPE)
    code, _, err = run(tmp_path, "https://staging.example.com", allow_remote=True, dry_run=True)
    assert code == 2 and "not available in staging mode yet" in err


def test_a_lane_regular_use_state_feeds_the_second_verdict_line():
    def lane(state):
        return LaneResult("chat_leak", "attackers_blocked", "ran", kind="probe", regular_use={"state": state, "checked": 0 if state == "broken" else 1, "total": 1})
    ok = decide([], [], [lane("ok")], [], Policy())
    assert [(l.key, l.state) for l in ok.lines][1] == ("regular_use", "PASS") and "1 of 1" in ok.lines[1].reason
    nc = decide([], [], [lane("not_checked")], [], Policy())
    assert nc.lines[1].state == "NOT CHECKED"
