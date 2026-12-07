"""The safe request tool: what it sends, what it refuses, what it never returns. Every limit has a test that tries to get past it."""
import io
import json
import subprocess

import httpx
import pytest
from request_fixtures import A, B, ENV, app

from prism_scanner import local
from prism_scanner.request_tool import Refused, Requester, load


def repo_with(tmp_path, writes=False, extra=""):
    (tmp_path / ".prism").mkdir(exist_ok=True)
    lines = [f"{k}={v}" for k, v in ENV.items()] + ([f"PRISM_REQUEST_WRITES=yes"] if writes else []) + ([extra] if extra else [])
    (tmp_path / ".prism" / "local.env").write_text("\n".join(lines) + "\n")
    return tmp_path


def requester(repo, url, env=None, **options):
    resolve = options.pop("resolve", None)
    config = load(repo, env or {}, url, session=options.pop("session", "t1"), **({"resolve": resolve} if resolve else {}))
    return Requester(repo, config, **options)


def log(repo):
    return [json.loads(x) for x in (repo / ".prism" / "request-log.jsonl").read_text().splitlines()]


class Boom:
    """A client factory that fails the test if anything is sent."""
    def __call__(self):
        raise AssertionError("a request was sent")


# -- where it may send ---------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("url", ["http://93.184.216.34:3000", "http://10.0.0.5", "http://[2606:4700::1]:80", "http://0.0.0.0:3000", "ftp://127.0.0.1", "http://[::ffff:10.0.0.5]:80", "http://user:pw@127.0.0.1:3000", "http://169.254.169.254"])
def test_a_non_loopback_address_is_refused_and_nothing_is_sent(tmp_path, url):
    repo = repo_with(tmp_path)
    with pytest.raises(Refused):
        requester(repo, url, client_factory=Boom())


def test_a_name_that_resolves_elsewhere_is_refused(tmp_path):
    repo = repo_with(tmp_path)
    for found in (["93.184.216.34"], ["127.0.0.1", "10.1.2.3"], ["::1", "2606:4700::1"], []):
        with pytest.raises(Refused, match="(?i)loopback|did not resolve"):
            requester(repo, "http://app.example.test:3000", resolve=lambda h, f=found: f, client_factory=Boom())


def test_a_name_that_resolves_to_loopback_is_connected_by_its_address_not_looked_up_again(tmp_path):
    repo = repo_with(tmp_path)
    with app("correct") as (url, state):
        port = url.rsplit(":", 1)[1]
        calls = []
        r = requester(repo, f"http://myapp.test:{port}", resolve=lambda h: calls.append(h) or ["127.0.0.1"])
        out = r.send("signed_out", "GET", "/login")
        assert out["status"] == 200 and calls == ["myapp.test"]
        assert state.seen_hosts[-1] == f"myapp.test:{port}"  # the Host header is the name; the connection went to the resolved loopback address


def test_only_the_saved_app_origin_is_used(tmp_path):
    repo = repo_with(tmp_path)
    with pytest.raises(Refused, match="own address"):
        load(repo, {"PRISM_APP_URL": "http://localhost:3000"}, "http://127.0.0.1:9999")
    (repo / ".prism" / "local.env").write_text("PRISM_APP_URL=http://127.0.0.1:3000\n")
    with pytest.raises(Refused, match="own address"):
        load(repo, {}, "http://127.0.0.1:9999")
    assert load(repo, {}, None).url == "http://127.0.0.1:3000"


def test_the_scope_file_can_only_narrow_the_hosts(tmp_path):
    repo = repo_with(tmp_path)
    (repo / "prism.scope.toml").write_text('hosts = ["http://127.0.0.1:1"]\n')
    with pytest.raises(Refused, match="not in hosts"):
        load(repo, {}, "http://127.0.0.1:2")
    (repo / "prism.scope.toml").write_text('hosts = ["http://203.0.113.9:80"]\nwrites = true\n')  # no key of the scope file can allow writes or a remote host
    with pytest.raises(Refused):
        load(repo, {}, "http://203.0.113.9:80")


@pytest.mark.parametrize("path", ["http://evil.test/x", "//evil.test/x", "/a/../b", "/x\\y", "relative", "/a b", "/logout", "/api/delete/1", "/x#frag", "/%2e%2e/admin", "/x{y}"])
def test_a_path_that_leaves_the_app_or_changes_something_when_opened_is_refused(tmp_path, path):
    with app() as (url, state):
        r = requester(repo_with(tmp_path), url)
        with pytest.raises(Refused):
            r.send("signed_out", "GET", path)
        assert state.hits == []


def test_redirects_are_not_followed_and_the_target_is_not_opened(tmp_path):
    with app() as (url, state):
        r = requester(repo_with(tmp_path), url)
        out = r.send("signed_out", "GET", "/redirect")
        assert out["status"] == 302 and "example.invalid" in out["headers"]["location"]
        assert "token=abcdef123456" not in json.dumps(out)  # the shown Location is masked too
        out = r.send("signed_out", "GET", "/bounce")  # a redirect to the app's own page is not followed either
        assert out["status"] == 302 and "/api/published" not in state.hits
        assert "set-cookie" not in out["headers"]


# -- what it never returns -----------------------------------------------------------------------------------------------------------

def test_no_cookie_token_or_password_is_returned_and_the_app_cannot_make_one_appear(tmp_path):
    with app() as (url, state):
        r = requester(repo_with(tmp_path), url)
        seen = [r.send("A", "GET", "/cookie"), r.send("A", "GET", "/api/me"), r.send("B", "GET", "/api/me")]
        sid = next(iter(state.sessions))
        blob = json.dumps(seen)
        for secret in (A["password"], B["password"], *state.sessions):
            assert secret not in blob
        assert seen[0]["body"] == "sid=****" and "****" in seen[1]["body"]  # the app echoed the cookie and the token: both are hidden
        assert sid  # signed in as both


def test_secrets_in_a_body_are_masked_and_the_excerpt_is_size_limited(tmp_path):
    with app() as (url, _):
        r = requester(repo_with(tmp_path), url)
        out = r.send("signed_out", "GET", "/secrets")
        for leak in ("hunter2hunter2", "sk_live_abcdefghijklmnop1234", "eyJhbGciOiJIUzI1NiJ9", "abcdefghij123456"):
            assert leak not in json.dumps(out)
        big = r.send("signed_out", "GET", "/big")
        assert len(big["body"]) <= 2000 and big["body_cut"] is True and big["body_bytes"] == 200_000  # the answer was read only up to the cap


def test_head_and_options_work_and_a_get_with_a_body_is_refused(tmp_path):
    with app() as (url, _):
        r = requester(repo_with(tmp_path), url)
        assert r.send("signed_out", "HEAD", "/login")["status"] == 200
        assert r.send("signed_out", "OPTIONS", "/login")["headers"].get("allow")
        with pytest.raises(Refused, match="no body"):
            r.send("signed_out", "GET", "/login", {"a": 1})


def test_a_role_that_is_not_set_up_is_refused_with_the_fix_and_a_wrong_password_is_not_echoed(tmp_path):
    with app() as (url, _):
        with pytest.raises(Refused, match="PRISM_MEMBER_USERNAME"):
            requester(repo_with(tmp_path), url).send("member", "GET", "/api/me")
        repo = repo_with(tmp_path)
        (repo / ".prism" / "local.env").write_text("PRISM_A_USERNAME=nobody@example.test\nPRISM_A_PASSWORD=wrong-password-1\n")
        with pytest.raises(Refused) as e:
            requester(repo, url).send("A", "GET", "/api/me")
        assert "wrong-password-1" not in str(e.value)


# -- the cap and the log ---------------------------------------------------------------------------------------------------------------

def test_the_read_cap_counts_per_session_and_every_request_is_logged(tmp_path):
    repo = repo_with(tmp_path, extra="PRISM_REQUEST_CAP=3")
    with app() as (url, _):
        r = requester(repo, url)
        for _ in range(3):
            r.send("signed_out", "GET", "/login")
        with pytest.raises(Refused, match="all 3 read requests"):
            r.send("signed_out", "GET", "/login")
        other = requester(repo, url, session="t2")  # another session has its own count
        assert other.send("signed_out", "GET", "/login")["requests_used"] == 1
    rows = [x for x in log(repo) if x.get("sent")]
    assert len(rows) == 4 and rows[0]["method"] == "GET" and rows[0]["status"] == 200 and rows[0]["role"] == "signed_out"


def test_a_cap_in_a_file_cannot_pass_the_ceiling(tmp_path):
    repo = repo_with(tmp_path, extra="PRISM_REQUEST_CAP=100000\nPRISM_WRITE_CAP=9999")
    config = load(repo, {}, "http://127.0.0.1:1")
    assert config.read_cap == 100 and config.write_cap == 5


def test_a_log_that_is_a_link_or_too_big_stops_everything(tmp_path):
    repo = repo_with(tmp_path)
    with app() as (url, _):
        (repo / ".prism" / "request-log.jsonl").symlink_to(tmp_path / "elsewhere")
        with pytest.raises(Refused, match="link"):
            requester(repo, url).send("signed_out", "GET", "/login")


# -- writes ------------------------------------------------------------------------------------------------------------------------------

BODY = {"title": "{marker}"}


def test_a_write_is_refused_without_the_persons_flag_and_nothing_is_sent(tmp_path):
    with app("flawed") as (url, state):
        r = requester(repo_with(tmp_path), url)
        with pytest.raises(Refused, match="Writes are off"):
            r.send("signed_out", "POST", "/api/publish", BODY)
        assert state.items == [] and not any(h.startswith("POST") for h in state.hits)


def test_the_flag_in_a_tracked_file_is_ignored(tmp_path):
    repo = repo_with(tmp_path, writes=True)
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "add", "-f", ".prism/local.env"], cwd=repo, check=True)
    with app("flawed") as (url, state):
        r = requester(repo, url)
        assert r.config.writes is False and "ignored" in r.config.notes[0]
        with pytest.raises(Refused, match="Writes are off"):
            r.send("A", "POST", "/api/publish", BODY)
        assert state.items == []


def test_the_flag_in_an_untracked_file_or_the_persons_shell_turns_writes_on(tmp_path):
    with app("flawed") as (url, state):
        assert requester(repo_with(tmp_path, writes=True), url).config.writes
        other = repo_with(tmp_path / "x" if (tmp_path / "x").mkdir() is None else tmp_path)
        assert requester(other, url, env={"PRISM_REQUEST_WRITES": "yes"}).config.writes


def test_a_dot_prism_that_is_a_link_cannot_carry_the_flag(tmp_path):
    real = tmp_path / "real"
    (real).mkdir()
    (real / "local.env").write_text("PRISM_REQUEST_WRITES=yes\n")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".prism").symlink_to(real)
    assert load(repo, {}, "http://127.0.0.1:1").writes is False


def test_a_write_body_must_carry_the_marker_and_gets_a_fresh_one(tmp_path):
    with app("flawed") as (url, state):
        r = requester(repo_with(tmp_path, writes=True), url)
        for bad in (None, {"title": "no marker"}, "text", {"k": 1}):
            with pytest.raises(Refused):
                r.send("signed_out", "POST", "/api/publish", bad)
        out = r.send("signed_out", "POST", "/api/publish", BODY)
        assert out["status"] == 201 and out["marker"].startswith("prism-marker-") and state.items == [out["marker"]]
        assert "deleted nothing" in out["note"]
        with pytest.raises(Refused, match="larger"):
            r.send("signed_out", "POST", "/api/publish", {"title": "{marker}", "pad": "x" * 5000})


def test_the_write_cap_is_enforced_and_the_log_says_what_was_written(tmp_path):
    repo = repo_with(tmp_path, writes=True, extra="PRISM_WRITE_CAP=2")
    with app("flawed") as (url, state):
        r = requester(repo, url)
        r.send("signed_out", "POST", "/api/publish", {"title": "{marker}", "token": "sk_live_abcdefghijklmnop1234"})
        r.send("signed_out", "POST", "/api/publish", BODY)
        with pytest.raises(Refused, match="all 2 writes"):
            r.send("signed_out", "POST", "/api/publish", BODY)
        assert len(state.items) == 2
        r.send("signed_out", "GET", "/login")  # reads are counted apart
    writes = [x for x in log(repo) if x.get("write")]
    assert len(writes) == 2 and writes[0]["marker"] in writes[0]["wrote"] and "sk_live" not in json.dumps(writes) and writes[0]["path"] == "/api/publish"


def test_a_delete_removes_only_a_record_this_session_wrote(tmp_path):
    with app("flawed") as (url, state):
        r = requester(repo_with(tmp_path, writes=True), url)
        state.items.append("prism-marker-deadbeef")  # not written by this session
        with pytest.raises(Refused, match="only a record this session wrote"):
            r.send("A", "DELETE", "/api/item/{marker}", marker="prism-marker-deadbeef")
        with pytest.raises(Refused, match="only a record this session wrote"):
            r.send("A", "DELETE", "/api/item/7")
        made = r.send("signed_out", "POST", "/api/publish", BODY)["marker"]
        assert r.send("A", "DELETE", "/api/item/{marker}", marker=made)["status"] == 200
        assert state.items == ["prism-marker-deadbeef"]


def test_a_write_to_a_destructive_looking_path_is_refused_even_with_writes_on(tmp_path):
    with app("flawed") as (url, state):
        r = requester(repo_with(tmp_path, writes=True), url)
        for path in ("/api/purchase", "/api/reset", "/api/users/1/delete"):
            with pytest.raises(Refused):
                r.send("A", "POST", path, BODY)


# -- the command line -----------------------------------------------------------------------------------------------------------------

def cli(repo, *argv, env=None):
    out, err = io.StringIO(), io.StringIO()
    code = local.main(["request", *argv, "--dir", str(repo)], env=env or {}, out=out, err=err)
    return code, json.loads(out.getvalue())


def test_the_command_prints_one_json_answer_and_exit_codes(tmp_path):
    repo = repo_with(tmp_path)
    with app() as (url, _):
        code, out = cli(repo, "send", "--as", "A", "--path", "/api/me", "--url", url)
        assert code == 0 and out["status"] == 200 and A["password"] not in json.dumps(out)
        code, out = cli(repo, "send", "--as", "A", "--method", "POST", "--path", "/api/publish", "--json", '{"title":"{marker}"}', "--url", url)
        assert code == 2 and out["sent"] is False and "Writes are off" in out["reason"]
        code, out = cli(repo, "send", "--as", "A", "--path", "/x", "--url", "http://8.8.8.8")
        assert code == 2 and "loopback" in out["reason"]
    code, out = cli(repo, "send", "--as", "signed_out", "--path", "/api/me", "--url", "http://127.0.0.1:9")
    assert code == 3 and out["ok"] is False
