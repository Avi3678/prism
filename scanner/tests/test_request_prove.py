"""prism request prove: Prism decides, with no model. A proof that cannot be completed is NOT CHECKED, never a pass."""
import io
import json

import pytest
from request_fixtures import ENV, app
from sample_server import ANA, BEN, sample_app
from test_request_tool import repo_with

from prism_scanner import local, request_prove, suspects
from prism_scanner.lanes import registry  # noqa: F401  (the lanes register themselves)

WRITE = {"kind": "write", "as": "signed_out", "method": "POST", "path": "/api/publish", "json": {"title": "{marker}"},
         "read_back": {"as": "A", "path": "/api/published"}}


def prove(repo, url, candidate=WRITE, **options):
    return request_prove.prove(repo, {}, url, candidate, session="p1", **options)


def suspect_file(repo, sid="s-1234567"):
    (repo / ".prism").mkdir(exist_ok=True)
    item = {"id": sid, "route": "/api/publish", "method": "POST", "who": "a signed-out visitor", "reason": "no permission check on publish",
            "file": "src/publish.ts", "line": 4, "status": "open", "resolution": "", "label": suspects.LABEL, "createdAt": "2026-12-01T00:00:00.000Z"}
    (repo / ".prism" / "suspects.json").write_text(json.dumps({"schemaVersion": suspects.SCHEMA, "label": suspects.LABEL, "suspects": [item]}))
    return sid


# -- writes ---------------------------------------------------------------------------------------------------------------------------

def test_a_missing_permission_write_is_proven_by_the_marker_appearing_where_it_was_not(tmp_path):
    repo = repo_with(tmp_path, writes=True)
    sid = suspect_file(repo)
    with app("flawed") as (url, state):
        out = prove(repo, url, suspect=sid)
        assert out["state"] == "proven" and out["writes_sent"] == 1
        assert state.items == out["markers"] and out["markers"][0] in out["cleanup"] and "deleted nothing" in out["cleanup"]
    stored = json.loads((repo / ".prism" / "suspects.json").read_text())["suspects"][0]
    assert stored["proof"]["by"] == "prism_prove" and stored["status"] == "open"  # proven, and still open until it is fixed and resolved
    lane = suspects.lane(repo, [])
    assert lane.state == "not_checked" and lane.must_run and "Prism's own proof showed 1 of them" in lane.reason


def test_a_correct_route_is_not_proven_and_the_refusal_is_backed_by_a_control_write(tmp_path):
    repo = repo_with(tmp_path, writes=True)
    sid = suspect_file(repo)
    for weak, status in (("signed_out", 401), ("B", 403)):
        with app("correct") as (url, state):
            out = prove(repo, url, {**WRITE, "as": weak}, suspect=sid)
            assert out["state"] == "not_proven" and out["status"] == status and out["writes_sent"] == 2
            assert state.items == [out["markers"][1]]  # only the authorised control wrote anything
            assert "stays suspected" in out["suspect"]
    assert "proof" not in json.loads((repo / ".prism" / "suspects.json").read_text())["suspects"][0]


def test_writes_off_is_not_checked_and_nothing_is_sent(tmp_path):
    repo = repo_with(tmp_path)
    with app("flawed") as (url, state):
        out = prove(repo, url)
        assert out["state"] == "not_checked" and "Writes are off" in out["reason"] and "stays suspected" in out["reason"]
        assert state.hits == [] and state.items == []


@pytest.mark.parametrize("mode,why", [("dropper", "no record with the marker shows up"), ("badreq", "does not say it was refused"),
                                      ("crash", "not a real answer|not the question|which is not")])
def test_a_proof_that_cannot_be_completed_is_not_checked_with_a_reason(tmp_path, mode, why):
    repo = repo_with(tmp_path, writes=True)
    with app(mode) as (url, state):
        out = prove(repo, url)
    assert out["state"] == "not_checked" and out["state"] != "not_proven"
    if mode == "crash":
        assert "500" in out["reason"]
    else:
        assert why.split("|")[0] in out["reason"]


def test_a_read_back_that_cannot_see_the_record_is_not_checked(tmp_path):
    repo = repo_with(tmp_path, writes=True)
    with app("correct") as (url, state):
        out = prove(repo, url, {**WRITE, "read_back": {"as": "B", "path": "/api/published"}})  # B cannot read the list
        assert out["state"] == "not_checked" and "no baseline" in out["reason"] and out["writes_sent"] == 0 and state.items == []
        out = prove(repo, url, {**WRITE, "read_back": {"as": "A", "path": "/api/nothing-here"}})
        assert out["state"] == "not_checked" and "no baseline" in out["reason"]
        out = prove(repo, url, {**WRITE, "path": "/api/missing"})
        assert out["state"] == "not_checked" and "does not say it was refused" in out["reason"]  # a 404 is not a refusal for lack of permission


def test_a_read_back_that_repeats_what_it_is_asked_is_not_checked(tmp_path):
    repo = repo_with(tmp_path, writes=True)
    with app("flawed") as (url, state):
        out = prove(repo, url, {**WRITE, "read_back": {"as": "A", "path": "/api/echo/{marker}"}})
        assert out["state"] == "not_checked" and "repeats what it is asked" in out["reason"] and state.items == []


def test_a_keyed_read_back_proves_or_not_by_whether_the_record_exists(tmp_path):
    repo = repo_with(tmp_path, writes=True)
    keyed = {**WRITE, "read_back": {"as": "A", "path": "/api/item/{marker}"}}
    with app("flawed") as (url, _):
        assert prove(repo, url, keyed)["state"] == "proven"
    with app("correct") as (url, state):
        out = prove(repo, url, keyed)
        assert out["state"] == "not_proven" and len(state.items) == 1


def test_a_sign_in_that_fails_is_not_checked(tmp_path):
    repo = repo_with(tmp_path, writes=True)
    (repo / ".prism" / "local.env").write_text("PRISM_REQUEST_WRITES=yes\nPRISM_A_USERNAME=nobody@example.test\nPRISM_A_PASSWORD=wrong-password-1\n")
    with app("flawed") as (url, state):
        out = prove(repo, url)
        assert out["state"] == "not_checked" and "wrong-password-1" not in json.dumps(out) and state.items == []


@pytest.mark.parametrize("change,why", [
    ({"as": "A"}, "different roles"), ({"as": "admin", "read_back": {"as": "A", "path": "/api/published"}}, "not weaker"),
    ({"method": "DELETE"}, "does not prove a DELETE"), ({"extra": 1}, "key Prism does not use"), ({"json": {"title": "x" * 5000}}, "at most"),
    ({"path": "/api/purchase"}, "changes something"), ({"read_back": {"as": "signed_out", "path": "/x"}}, "read_back.as"),
    ({"read_back": {"as": "A", "path": "http://evil.test/"}}, "read_back.path")])
def test_a_malformed_candidate_is_refused_before_anything_is_sent(tmp_path, change, why):
    repo = repo_with(tmp_path, writes=True)
    with app("flawed") as (url, state):
        out = prove(repo, url, {**WRITE, **change})
    assert out["state"] == "not_checked" and why in out["reason"] and state.hits == []


def test_a_candidate_cannot_name_another_address_or_widen_a_limit(tmp_path):
    repo = repo_with(tmp_path, writes=True)
    for extra in ({"url": "http://8.8.8.8"}, {"cap": 1000}, {"writes": True}, {"headers": {"X": "1"}}):
        assert prove(repo, "http://127.0.0.1:1", {**WRITE, **extra})["state"] == "not_checked"
    out = prove(repo, "http://8.8.8.8:80")
    assert out["state"] == "not_checked" and "loopback" in out["reason"]


# -- reads: the saved exploits' ownership rules ------------------------------------------------------------------------------------------

def sample_repo(tmp_path):
    (tmp_path / ".prism").mkdir()
    (tmp_path / ".prism" / "local.env").write_text(f"PRISM_A_USERNAME={ANA['username']}\nPRISM_A_PASSWORD={ANA['password']}\n"
                                                   f"PRISM_B_USERNAME={BEN['username']}\nPRISM_B_PASSWORD={BEN['password']}\n")
    return tmp_path


READ = {"kind": "read", "as": "B", "path": "/api/invoices/4821", "list_path": "/invoices", "list_link": "/invoices/{id}"}


def test_a_read_is_proven_by_the_ownership_rules(monkeypatch, tmp_path):
    repo = sample_repo(tmp_path)
    with sample_app(monkeypatch) as url:
        out = prove(repo, url, READ)
        assert out["state"] == "proven" and "account A" in out["reason"]
        assert prove(repo, url, {**READ, "as": "signed_out"})["state"] == "proven"
    with sample_app(monkeypatch, FIXED="1") as url:
        assert prove(repo, url, READ)["state"] == "not_proven"


def test_a_read_never_calls_a_record_account_as_unless_it_is_shown(monkeypatch, tmp_path):
    repo = sample_repo(tmp_path)
    with sample_app(monkeypatch) as url:
        no_page = prove(repo, url, {**READ, "list_path": "/"})
        assert no_page["state"] == "not_checked"
        bare = prove(repo, url, {**READ, "path": "/api/invoices"})
        assert bare["state"] == "not_checked" and "record" in bare["reason"]
        both = prove(repo, url, {**READ, "list_link": None, "list_json": None})
        assert both["state"] == "not_checked" and "exactly one" in both["reason"]


def test_a_read_is_logged_and_counted(monkeypatch, tmp_path):
    repo = sample_repo(tmp_path)
    with sample_app(monkeypatch) as url:
        prove(repo, url, READ)
    rows = [json.loads(x) for x in (repo / ".prism" / "request-log.jsonl").read_text().splitlines()]
    assert rows[-1]["role"] == "prove" and rows[-1]["n"] > 3


# -- saving and replaying a proven write -----------------------------------------------------------------------------------------------

def test_a_proven_write_is_saved_and_replayed_with_no_model(tmp_path):
    repo = repo_with(tmp_path, writes=True)
    with app("flawed") as (url, state):
        out = request_prove.prove(repo, {}, url, WRITE, session="s1")
        secrets = ["editor-test-password"]
        assert request_prove.save(repo, "publish-signed-out", WRITE, out, secrets, "s-1234567") is None
        assert "already exists" in request_prove.save(repo, "publish-signed-out", WRITE, out, secrets, None)
        again = request_prove.replay(repo, {}, url, "publish-signed-out", session="s2")
        assert again["state"] == "proven" and again["replayed"] == "publish-signed-out"
    saved = json.loads((repo / ".prism" / "proofs" / "publish-signed-out.json").read_text())
    assert "password" not in json.dumps(saved) and saved["candidate"]["json"] == {"title": "{marker}"}
    with app("correct") as (url, state):  # after the fix the same file says not proven, and only with the control write
        fixed = request_prove.replay(repo, {}, url, "publish-signed-out", session="s3")
        assert fixed["state"] == "not_proven" and fixed["writes_sent"] == 2
    with app("flawed") as (url, state):  # writes switched off: never a pass
        (repo / ".prism" / "local.env").write_text("\n".join(f"{k}={v}" for k, v in ENV.items()))
        off = request_prove.replay(repo, {}, url, "publish-signed-out", session="s4")
        assert off["state"] == "not_checked" and state.items == []


def test_only_a_proven_write_is_saved(tmp_path):
    repo = repo_with(tmp_path, writes=True)
    for state in ("not_proven", "not_checked"):
        assert "Only a proven write" in request_prove.save(repo, "x", WRITE, {"state": state, "reason": "r"}, [], None)
    assert "Only a proven write" in request_prove.save(repo, "x", {"kind": "read"}, {"state": "proven", "reason": "r"}, [], None)
    secret_body = {**WRITE, "json": {"title": "{marker}", "token": "sk_live_abcdefghijklmnop1234"}}
    assert "secret" in request_prove.save(repo, "y", secret_body, {"state": "proven", "reason": "r"}, [], None)
    assert not (repo / ".prism" / "proofs").exists() or not list((repo / ".prism" / "proofs").iterdir())


@pytest.mark.parametrize("text", [
    '{"prism_write_proof": 1, "name": "bad", "candidate": {"kind": "write"}}',
    '{"prism_write_proof": 1, "name": "bad", "url": "http://8.8.8.8", "candidate": {}}',
    '{"prism_write_proof": 2, "name": "bad", "candidate": {}}',
    '{"prism_write_proof": 1, "name": "other", "candidate": {}}',
    '[1]', 'not json'])
def test_a_hostile_proof_file_is_refused_and_sends_nothing(tmp_path, text):
    repo = repo_with(tmp_path, writes=True)
    (repo / ".prism" / "proofs").mkdir()
    (repo / ".prism" / "proofs" / "bad.json").write_text(text)
    with app("flawed") as (url, state):
        out = request_prove.replay(repo, {}, url, "bad")
        assert out["state"] == "not_checked" and state.hits == []


def test_a_proof_file_that_is_a_link_or_names_a_path_outside_the_app_is_refused(tmp_path):
    repo = repo_with(tmp_path, writes=True)
    (repo / ".prism" / "proofs").mkdir()
    (tmp_path / "real.json").write_text("{}")
    (repo / ".prism" / "proofs" / "link.json").symlink_to(tmp_path / "real.json")
    assert request_prove.replay(repo, {}, "http://127.0.0.1:1", "link")["state"] == "not_checked"
    hostile = {"prism_write_proof": 1, "name": "away", "candidate": {**WRITE, "path": "//evil.test/x"}}
    (repo / ".prism" / "proofs" / "away.json").write_text(json.dumps(hostile))
    out = request_prove.replay(repo, {}, "http://127.0.0.1:1", "away")
    assert out["state"] == "not_checked" and "path" in out["reason"]


# -- the command line -------------------------------------------------------------------------------------------------------------------

def test_the_command_exit_codes_and_save(tmp_path):
    repo = repo_with(tmp_path, writes=True)

    def cli(*argv):
        out = io.StringIO()
        code = local.main(["request", *argv, "--dir", str(repo)], env={}, out=out, err=io.StringIO())
        return code, json.loads(out.getvalue())

    with app("flawed") as (url, _):
        code, out = cli("prove", "--candidate", json.dumps(WRITE), "--url", url, "--save", "publish-open")
        assert code == 1 and out["state"] == "proven" and "saved as .prism/proofs/publish-open.json" in out["saved"]
        code, out = cli("replay", "publish-open", "--url", url)
        assert code == 1
        code, out = cli("prove", "--candidate", "{bad", "--url", url)
        assert code == 3 and out["state"] == "not_checked"
    with app("correct") as (url, _):
        code, out = cli("prove", "--candidate", json.dumps(WRITE), "--url", url, "--save", "nope")
        assert code == 0 and out["state"] == "not_proven" and "not saved" in out["saved"]
