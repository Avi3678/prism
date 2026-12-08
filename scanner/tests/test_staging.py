"""Staging mode: a REMOTE test copy of the person's app, with a written consent that only the person can make. Every refusal has a test that tries
to get past it. Nothing here touches the internet: names resolve through stub resolvers, requests go to a local server or a mock transport."""
import datetime as dt
import hashlib
import io
import json
import os
import shutil
import socket
import subprocess
from pathlib import Path

import httpx
import pytest
from request_fixtures import ENV, app

from snare_scanner import local, matrix, staging
from snare_scanner.local_target import target_problem
from snare_scanner.request_tool import Refused, Requester, load

HOST = "staging.example.com"
URL = f"https://{HOST}"
PUBLIC = "93.184.216.34"
TOKEN = "eyJfakeFAKEFAKE1234567890"  # a made-up token shape, no provider's format
TODAY = dt.date.today()


REAL_PINNED = staging.pinned_client


class Pin:
    """What the stubbed pinned client answers with. Nothing in this file reaches the internet: a remote Requester always uses staging.pinned_client, so that is
    what is replaced (REAL_PINNED is the real one, for the tests of the pin itself)."""
    handler = None
    made = 0


@pytest.fixture(autouse=True)
def isolated(tmp_path_factory, monkeypatch):
    home = tmp_path_factory.mktemp("home")
    monkeypatch.setenv("HOME", str(home))

    def stub(host, ip, **k):
        Pin.made += 1
        if Pin.handler is None:
            raise AssertionError("a remote client was built without a handler")
        return httpx.Client(transport=httpx.MockTransport(Pin.handler), trust_env=False, follow_redirects=False)

    monkeypatch.setattr(staging, "pinned_client", stub)
    Pin.handler, Pin.made = None, 0


def public(host):
    return [PUBLIC]


def repo_with(tmp_path, writes_switch=False, extra=""):
    (tmp_path / ".snare").mkdir(exist_ok=True)
    lines = [f"{k}={v}" for k, v in ENV.items()] + (["SNARE_REQUEST_WRITES=yes"] if writes_switch else []) + ([extra] if extra else [])
    (tmp_path / ".snare" / "local.env").write_text("\n".join(lines) + "\n")
    return tmp_path


def consent(repo, host=HOST, writes=False, days=7, today=None):
    return staging.write_consent(repo, host, "Avi Test", today=today or TODAY, days=days, writes=writes)


def hand_written(repo, **fields):
    """A consent file as a person might edit it by hand, with any field changed."""
    base = {"host": HOST, "consent": staging.SENTENCE.format(host=HOST), "granted_by": "Avi Test", "granted_at": TODAY.isoformat(),
            "expires_at": (TODAY + dt.timedelta(days=7)).isoformat(), "writes": False}
    base.update(fields)
    base.setdefault("repo", staging.real_repo(repo))
    path = staging.consent_path(repo)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    os.chmod(path.parent.parent, 0o700)
    body = "".join(f"{k} = {json.dumps(v)}\n" if not isinstance(v, bool) else f"{k} = {'true' if v else 'false'}\n" for k, v in base.items() if v is not None)
    path.write_text(body)
    os.chmod(path, 0o600)


def mock(handler):
    return lambda: httpx.Client(transport=httpx.MockTransport(handler), trust_env=False, follow_redirects=False)


class Boom:
    def __call__(self, *a):
        raise AssertionError("a request was sent")


def ok(request):
    return httpx.Response(200, json={"ok": True}, headers={"content-type": "application/json"})


def remote(repo, handler=ok, env=None, **options):
    """A Requester for the consented staging host, over a mock transport."""
    Pin.handler = handler
    config = load(repo, env or {}, URL, session=options.pop("session", "t1"), resolve=options.pop("resolve", public), allow_remote=options.pop("allow_remote", True))
    return Requester(repo, config, **options), config


def staging_log(repo):
    return [json.loads(x) for x in (repo / ".snare" / "staging-log.jsonl").read_text().splitlines()]


# -- the host name: a name that says test copy ----------------------------------------------------------------------------------------------

@pytest.mark.parametrize("host", ["staging.example.com", "app-qa.example.com", "dev.example.io", "uat-1.example.com", "preview.app.example.com", "my-stage.example.org", "x.sandbox.example.net"])
def test_names_that_say_test_copy_are_allowed(host):
    assert staging.host_problem(host) is None


@pytest.mark.parametrize("host", ["example.com", "mystagingsite.com", "devices.example.com", "latest.example.com", "*.example.com", "*.staging.example.com", "93.184.216.34", "localhost",
                                  "app.localhost", "staging.internal", "staging.local", "staging.prod.example.com", "staging-live.example.com", "Staging.example.com",
                                  "staging.example.com:443", "staging.example.com.", "", "staging", "a b.staging.example.com", "[::1]"])
def test_names_that_do_not_say_test_copy_or_are_not_a_host_are_refused(host):
    assert staging.host_problem(host)


@pytest.mark.parametrize("address", ["127.0.0.1", "127.1.2.3", "10.0.0.5", "192.168.1.1", "172.16.0.9", "169.254.169.254", "169.254.1.1", "100.64.0.1", "0.0.0.0", "224.0.0.1",
                                     "::1", "fd00::1", "fc00::5", "fe80::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254", "64:ff9b::7f00:1", "2002:7f00:1::1",
                                     "2001:0:4136:e378:8000:63bf:3fff:fdd2", "::", "not-an-ip", "192.0.2.1", "240.0.0.1"])
def test_non_public_addresses_are_refused(address):
    assert staging.address_problem(address)


@pytest.mark.parametrize("address", [PUBLIC, "8.8.8.8", "2606:4700::1111", "2a00:1450:4001:81b::200e"])
def test_public_addresses_are_allowed(address):
    assert staging.address_problem(address) is None


# -- the consent: only a person in a terminal makes it ---------------------------------------------------------------------------------------

def allow(repo, url=URL, answers=None, tty=True, days=7, env=None):
    out, err = io.StringIO(), io.StringIO()
    said = iter(answers if answers is not None else [staging.SENTENCE.format(host=HOST), "Avi Test"])
    code = staging.allow(repo, url, days=days, out=out, err=err, is_tty=lambda: tty, ask=lambda prompt: next(said), today=TODAY, env=env or {})
    return code, out.getvalue(), err.getvalue()


def test_allow_needs_a_terminal_and_saves_nothing_without_one(tmp_path):
    code, _, err = allow(tmp_path, tty=False)
    assert code == 2 and "own terminal" in err and not staging.consent_path(tmp_path).exists()


def test_allow_does_not_run_in_ci_even_with_a_terminal(tmp_path):
    code, _, err = allow(tmp_path, env={"CI": "true"})
    assert code == 2 and "CI" in err and not staging.consent_path(tmp_path).exists()


def test_allow_with_the_exact_sentence_saves_a_file_that_reads_back_valid(tmp_path):
    code, out, _ = allow(tmp_path)
    assert code == 0 and "Writes are off" in out
    path = staging.consent_path(tmp_path)
    assert (path.stat().st_mode & 0o777) == 0o600 and (path.parent.stat().st_mode & 0o777) == 0o700 and (path.parent.parent.stat().st_mode & 0o777) == 0o700
    assert path.name == hashlib.sha256(os.path.realpath(tmp_path).encode()).hexdigest() + ".toml"
    assert str(path).startswith(str(Path.home() / ".config" / "snare" / "staging"))
    assert not (tmp_path / ".snare" / "staging.toml").exists()  # nothing in the repository can grant it
    c, why = staging.read_consent(tmp_path)
    assert why is None and c.host == HOST and c.writes is False and c.granted_by == "Avi Test" and c.expires_at == TODAY + dt.timedelta(days=7)


@pytest.mark.parametrize("typed", ["", "yes", "I own or am authorised to test staging.example.com", "I own or am authorised to test staging.example.com, and it is not a production system.",
                                   "i own or am authorised to test staging.example.com, and it is not a production system", "I own or am authorised to test other.example.com, and it is not a production system",
                                   " I own or am authorised to test staging.example.com, and it is not a production system"])
def test_a_sentence_that_is_not_exact_is_refused(tmp_path, typed):
    code, _, err = allow(tmp_path, answers=[typed, "Avi"])
    assert code == 2 and "word for word" in err and not staging.consent_path(tmp_path).exists()


@pytest.mark.parametrize("url", ["http://staging.example.com", "https://example.com", "https://mystagingsite.com", "https://*.example.com", "https://93.184.216.34", "https://staging.example.com:8443",
                                 "https://user:pw@staging.example.com", "https://localhost", "ftp://staging.example.com", "https://staging.prod.example.com"])
def test_allow_refuses_a_bad_address_before_asking_anything(tmp_path, url):
    code, _, err = allow(tmp_path, url=url, answers=[])
    assert code == 2 and "Nothing was saved" in err and not staging.consent_path(tmp_path).exists()


@pytest.mark.parametrize("days", [0, 31, -1, 365])
def test_a_consent_lasts_at_most_thirty_days(tmp_path, days):
    code, _, err = allow(tmp_path, days=days, answers=[])
    assert code == 2 and not staging.consent_path(tmp_path).exists()


def test_a_name_with_a_quote_or_control_character_is_refused(tmp_path):
    for bad in ('A"B', "A\\B", "A\nB", ""):
        code, _, err = allow(tmp_path, answers=[staging.SENTENCE.format(host=HOST), bad])
        assert code == 2 and not staging.consent_path(tmp_path).exists()


def test_the_command_line_allow_refuses_when_input_is_not_a_terminal(tmp_path):
    out, err = io.StringIO(), io.StringIO()
    code = local.main(["staging", "allow", URL, "--dir", str(tmp_path)], env={}, out=out, err=err)
    assert code == 2 and not staging.consent_path(tmp_path).exists()  # pytest's stdin is not a terminal


def test_status_and_revoke(tmp_path):
    out, err = io.StringIO(), io.StringIO()
    assert local.main(["staging", "status", "--dir", str(tmp_path)], env={}, out=out, err=err) == 1 and "No usable consent" in out.getvalue()
    consent(tmp_path)
    out = io.StringIO()
    assert local.main(["staging", "status", "--dir", str(tmp_path)], env={}, out=out, err=err) == 0
    text = out.getvalue()
    assert HOST in text and "7 day(s) left" in text and "Writes in the file: off" in text and "100 reads, 10 writes; race checks are not available remotely" in text
    out = io.StringIO()
    assert local.main(["staging", "revoke", "--dir", str(tmp_path)], env={}, out=out, err=err) == 0 and "Revoked" in out.getvalue()
    assert not staging.consent_path(tmp_path).exists()
    assert staging.read_consent(tmp_path)[0] is None


def test_the_mcp_server_has_no_way_to_make_a_consent():
    tools = (Path(__file__).resolve().parents[2] / "plugin" / "mcp")
    for name in ("server.mjs", "request-tools.mjs", "matrix-tools.mjs", "lock-tools.mjs", "loop-tools.mjs", "flow.mjs"):
        text = (tools / name).read_text()
        assert '"staging"' not in text and "'staging'" not in text and "staging allow" not in text.replace("snare staging allow", ""), name


# -- reading the file: every way it can be wrong -------------------------------------------------------------------------------------------

def test_a_missing_file_is_a_refusal_with_the_way_to_make_one(tmp_path):
    c, why = staging.read_consent(tmp_path)
    assert c is None and "snare staging allow" in why


def test_an_expired_consent_is_refused(tmp_path):
    hand_written(tmp_path, granted_at=(TODAY - dt.timedelta(days=10)).isoformat(), expires_at=(TODAY - dt.timedelta(days=1)).isoformat())
    c, why = staging.read_consent(tmp_path)
    assert c is None and "ended on" in why
    with pytest.raises(Refused, match="ended on"):
        load(tmp_path, {}, URL, resolve=public, allow_remote=True)


def test_the_last_day_still_counts_and_the_next_does_not(tmp_path):
    consent(tmp_path, days=1)
    assert staging.read_consent(tmp_path, TODAY + dt.timedelta(days=1))[0] is not None
    assert staging.read_consent(tmp_path, TODAY + dt.timedelta(days=2))[0] is None


def test_more_than_thirty_days_in_the_file_is_refused(tmp_path):
    hand_written(tmp_path, expires_at=(TODAY + dt.timedelta(days=31)).isoformat())
    assert "at most 30 days" in staging.read_consent(tmp_path)[1]


def test_a_future_or_backwards_date_is_refused(tmp_path):
    hand_written(tmp_path, granted_at=(TODAY + dt.timedelta(days=1)).isoformat(), expires_at=(TODAY + dt.timedelta(days=5)).isoformat())
    assert staging.read_consent(tmp_path)[0] is None
    hand_written(tmp_path, granted_at=TODAY.isoformat(), expires_at=(TODAY - dt.timedelta(days=1)).isoformat())
    assert staging.read_consent(tmp_path)[0] is None


@pytest.mark.parametrize("field,value", [("consent", "I own or am authorised to test staging.example.com and it is not a production system"),
                                         ("consent", "I own or am authorised to test other.example.com, and it is not a production system"),
                                         ("consent", "yes"), ("consent", "i own or am authorised to test staging.example.com, and it is not a production system"),
                                         ("host", "*.example.com"), ("host", "example.com"), ("host", "mystagingsite.com"), ("host", "93.184.216.34"),
                                         ("granted_by", ""), ("granted_by", 7), ("writes", "true"), ("writes", 1), ("granted_at", "soon"), ("expires_at", None)])
def test_a_hand_edited_file_that_breaks_a_rule_is_refused(tmp_path, field, value):
    hand_written(tmp_path, **{field: value})
    if field == "host":  # keep the sentence in step so only the host is wrong
        hand_written(tmp_path, host=value, consent=staging.SENTENCE.format(host=value))
    assert staging.read_consent(tmp_path)[0] is None


def test_a_wildcard_consent_never_matches_a_host(tmp_path):
    hand_written(tmp_path, host="*.example.com", consent=staging.SENTENCE.format(host="*.example.com"))
    with pytest.raises(Refused):
        load(tmp_path, {}, URL, resolve=public, allow_remote=True)


def test_a_consent_file_written_inside_the_repository_is_never_read(tmp_path):
    """The agent's own file tool can write .snare/staging.toml; it grants nothing."""
    repo = repo_with(tmp_path)
    today = TODAY.isoformat()
    (repo / ".snare" / "staging.toml").write_text(f'host = "{HOST}"\nconsent = "{staging.SENTENCE.format(host=HOST)}"\ngranted_by = "x"\ngranted_at = "{today}"\n'
                                                  f'expires_at = "{today}"\nwrites = true\n')
    c, why = staging.read_consent(repo)
    assert c is None and "no consent" in why
    with pytest.raises(Refused):
        load(repo, {}, URL, resolve=public, allow_remote=True)


def test_a_consent_made_for_another_repository_or_with_loose_permissions_is_refused(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir(), b.mkdir()
    consent(a)
    shutil.copy(staging.consent_path(a), staging.consent_path(b))  # copied into b's slot: the repo line says a
    assert "another repository" in staging.read_consent(b)[1]
    os.chmod(staging.consent_path(a), 0o644)
    assert "mode 0600" in staging.read_consent(a)[1]
    os.chmod(staging.consent_path(a), 0o600)
    os.chmod(staging.consent_path(a).parent, 0o777)
    assert "other users" in staging.read_consent(a)[1]


def test_a_link_for_the_file_or_for_the_consent_folders_is_refused(tmp_path):
    real = tmp_path / "elsewhere.toml"
    hand_written(tmp_path)
    path = staging.consent_path(tmp_path)
    shutil.move(str(path), real)
    path.symlink_to(real)
    assert "link" in staging.read_consent(tmp_path)[1]
    path.unlink()
    folder = path.parent
    shutil.rmtree(folder)
    elsewhere = tmp_path / "elsewhere-dir"
    elsewhere.mkdir()
    folder.symlink_to(elsewhere)
    assert "link" in staging.read_consent(tmp_path)[1]
    with pytest.raises(staging.Problem, match="link"):
        staging.write_consent(tmp_path, HOST, "Avi")
    folder.unlink()
    folder.parent.rename(folder.parent.parent / "snare-real")
    (folder.parent.parent / "snare").symlink_to(folder.parent.parent / "snare-real")
    assert "link" in staging.read_consent(tmp_path)[1]


def test_revoke_deletes_the_consent_outside_the_repository(tmp_path):
    consent(tmp_path)
    assert staging.consent_path(tmp_path).exists()
    out, err = io.StringIO(), io.StringIO()
    assert staging.revoke(tmp_path, out=out, err=err) == 0 and not staging.consent_path(tmp_path).exists()


# -- where a request may go ----------------------------------------------------------------------------------------------------------------

def test_a_remote_address_without_a_consent_is_refused_even_with_the_flag(tmp_path):
    repo = repo_with(tmp_path)
    for flag in (True, False):
        with pytest.raises(Refused, match="(?i)no valid consent|not a loopback|did not resolve|snare staging allow"):
            load(repo, {}, URL, resolve=public, allow_remote=flag)


def test_a_consent_for_another_host_is_refused(tmp_path):
    repo = repo_with(tmp_path)
    consent(repo, "qa.example.com")
    with pytest.raises(Refused, match="not staging.example.com|for qa.example.com"):
        load(repo, {}, URL, resolve=public, allow_remote=True)


@pytest.mark.parametrize("url", ["http://staging.example.com", "https://staging.example.com:8443", "https://user:pw@staging.example.com", "https://staging.example.com.evil.test"])
def test_http_a_port_credentials_or_a_lookalike_name_are_refused(tmp_path, url):
    repo = repo_with(tmp_path)
    consent(repo)
    with pytest.raises(Refused):
        load(repo, {}, url, resolve=public, allow_remote=True)


def test_a_production_looking_name_cannot_be_used_even_if_the_file_says_so(tmp_path):
    repo = repo_with(tmp_path)
    hand_written(repo, host="example.com", consent=staging.SENTENCE.format(host="example.com"))
    with pytest.raises(Refused):
        load(repo, {}, "https://example.com", resolve=public, allow_remote=True)


def test_a_consent_and_an_address_are_never_enough_without_allow_remote(tmp_path):
    repo = repo_with(tmp_path, extra=f"SNARE_APP_URL={URL}")
    consent(repo)
    for url in (None, URL):  # the saved default, or the host typed in full: neither goes remote on its own
        with pytest.raises(Refused, match="(?i)loopback|did not resolve"):
            load(repo, {}, url, resolve=public)
    assert load(repo, {}, None, resolve=public, allow_remote=True).remote is not None  # the typed command line flag is the only switch


def test_a_valid_consent_and_a_public_name_is_pinned_to_its_address(tmp_path):
    repo = repo_with(tmp_path)
    consent(repo)
    config = load(repo, {}, URL, resolve=lambda h: ["2606:4700::1111", PUBLIC], allow_remote=True)
    assert config.remote.host == HOST and config.remote.ip == PUBLIC and config.base == URL and config.host_header is None
    assert any("Remote staging copy" in n for n in config.notes)


@pytest.mark.parametrize("found", [["127.0.0.1"], ["10.1.2.3"], ["192.168.0.4"], ["169.254.169.254"], ["fd00::7"], ["::1"], ["100.64.1.1"], ["::ffff:127.0.0.1"],
                                   [PUBLIC, "127.0.0.1"], ["2606:4700::1111", "10.0.0.1"], [PUBLIC, "169.254.169.254"], []])
def test_a_host_that_resolves_to_anything_not_public_is_refused(tmp_path, found):
    repo = repo_with(tmp_path)
    consent(repo)
    with pytest.raises(Refused, match="(?i)public|did not resolve"):
        load(repo, {}, URL, resolve=lambda h: found, allow_remote=True)


def test_dns_rebinding_one_lookup_is_used_and_the_connection_goes_to_that_address(tmp_path, monkeypatch):
    """The resolver answers public the first time and 127.0.0.1 after. Snare looks up once, then connects to the address it checked."""
    repo = repo_with(tmp_path)
    consent(repo)
    answers = iter([[PUBLIC], ["127.0.0.1"], ["127.0.0.1"]])
    calls = []

    def resolver(host):
        calls.append(host)
        return next(answers)

    config = load(repo, {}, URL, resolve=resolver, allow_remote=True)
    assert calls == [HOST] and config.remote.ip == PUBLIC
    connected = []

    class Spy(staging.PinnedBackend):
        def connect_tcp(self, host, port, **kw):
            connected.append((host, self.ip))
            raise staging.httpcore.ConnectError("stop here: the test only wants to see the address")

    config.client_factory = None  # build the real pinned client, but with a backend that reports the address instead of connecting
    client = REAL_PINNED(HOST, config.remote.ip)
    client._transport._pool._network_backend = Spy(HOST, config.remote.ip)
    with pytest.raises(httpx.ConnectError):
        client.get(URL + "/x")
    assert connected == [(HOST, PUBLIC)] and calls == [HOST]


def test_the_pinned_client_connects_to_the_pinned_address_and_never_looks_the_name_up(monkeypatch):
    looked_up = []
    real = socket.getaddrinfo

    def watch(host, *a, **k):
        looked_up.append(host)
        return real(host, *a, **k)

    monkeypatch.setattr(socket, "getaddrinfo", watch)
    with app("correct") as (url, state):
        port = url.rsplit(":", 1)[1]
        client = REAL_PINNED(HOST, "127.0.0.1", ip_ok=lambda ip: True)  # ip_ok only for this test: a local server stands in for the host
        r = client.get(f"http://{HOST}:{port}/login")
        assert r.status_code == 200 and state.seen_hosts and state.seen_hosts[-1].startswith(HOST)  # the Host header is the host's own
    assert HOST not in looked_up


def test_the_pinned_client_refuses_a_non_public_address_at_connect_time(monkeypatch):
    with app("correct") as (url, state):
        port = url.rsplit(":", 1)[1]
        hits = len(state.hits)
        client = REAL_PINNED(HOST, "127.0.0.1")  # the real rule: loopback is not public
        with pytest.raises(httpx.ConnectError):
            client.get(f"http://{HOST}:{port}/login")
        assert len(state.hits) == hits


def test_the_pinned_client_refuses_any_other_host_and_follows_no_redirect():
    client = REAL_PINNED(HOST, PUBLIC)
    assert client.follow_redirects is False and client._trust_env is False
    with pytest.raises(httpx.ConnectError):
        client.get("https://other.example.com/")


# -- writes need both switches -------------------------------------------------------------------------------------------------------------

BODY = {"title": "{marker}"}


def test_a_remote_write_with_both_switches_off_is_refused(tmp_path):
    repo = repo_with(tmp_path)
    consent(repo)
    req, _ = remote(repo, Boom())
    with pytest.raises(Refused, match="Writes are off"):
        req.exchange("signed_out", "POST", "/api/items", BODY)


def test_the_environment_switch_alone_is_not_enough_for_a_remote_write(tmp_path):
    repo = repo_with(tmp_path, writes_switch=True)
    consent(repo, writes=False)
    req, config = remote(repo, Boom())
    assert config.writes is False
    with pytest.raises(Refused, match="writes = false"):
        req.exchange("signed_out", "POST", "/api/items", BODY)


def test_the_consent_file_alone_is_not_enough_for_a_remote_write(tmp_path):
    repo = repo_with(tmp_path)
    consent(repo, writes=True)
    req, config = remote(repo, Boom())
    assert config.writes is False
    with pytest.raises(Refused, match="Writes are off"):
        req.exchange("signed_out", "POST", "/api/items", BODY)


def test_with_both_switches_a_remote_write_is_sent_and_logged(tmp_path):
    repo = repo_with(tmp_path, writes_switch=True)
    consent(repo, writes=True)
    seen = []
    req, config = remote(repo, lambda r: seen.append(r) or httpx.Response(201, json={"id": 1}))
    assert config.writes is True
    a = req.exchange("signed_out", "POST", "/api/items", BODY)
    assert a["status"] == 201 and len(seen) == 1 and seen[0].url.host == HOST
    assert [e["event"] for e in staging_log(repo)] == ["request", "response"]


def test_the_shell_switch_works_the_same_way(tmp_path):
    repo = repo_with(tmp_path)
    consent(repo, writes=True)
    _, config = remote(repo, env={"SNARE_REQUEST_WRITES": "yes"})
    assert config.writes is True


# -- caps ------------------------------------------------------------------------------------------------------------------------------------

def test_remote_caps_are_lower_than_local_and_the_person_cannot_raise_them(tmp_path):
    repo = repo_with(tmp_path, writes_switch=True, extra="SNARE_REQUEST_CAP=500\nSNARE_WRITE_CAP=25")
    consent(repo, writes=True)
    _, config = remote(repo)
    assert (config.read_cap, config.write_cap, config.race_concurrency) == (100, 10, 5)
    assert (staging.REMOTE_READ_CAP, staging.REMOTE_WRITE_CAP, staging.REMOTE_RACE_CONCURRENCY) == (100, 10, 5)


def test_a_lower_cap_the_person_chose_is_kept(tmp_path):
    repo = repo_with(tmp_path, extra="SNARE_REQUEST_CAP=7")
    consent(repo)
    assert remote(repo)[1].read_cap == 7


def test_the_matrix_defaults_are_pulled_down_for_a_remote_host(tmp_path):
    repo = repo_with(tmp_path, writes_switch=True)
    consent(repo, writes=True)
    config = matrix.settings(repo, {}, URL, resolve=public, allow_remote=True)
    assert (config.read_cap, config.write_cap) == (100, 10)  # the matrix asks for 300 and 25 on this machine
    assert matrix.MATRIX_READS == 300 and matrix.MATRIX_WRITES == 25


def test_a_local_run_keeps_its_own_caps(tmp_path):
    repo = repo_with(tmp_path)
    config = load(repo, {}, "http://localhost:3000", resolve=lambda h: ["127.0.0.1"])
    assert config.remote is None and config.read_cap == 100 and config.write_cap == 5 and config.race_concurrency is None
    assert matrix.settings(repo, {}, "http://localhost:3000", resolve=lambda h: ["127.0.0.1"]).read_cap == 300


def test_the_hundred_and_first_remote_read_is_refused(tmp_path):
    repo = repo_with(tmp_path, extra="SNARE_REQUEST_CAP=500")
    consent(repo)
    req, _ = remote(repo)
    for _ in range(100):
        assert req.exchange("signed_out", "GET", "/api/x")["status"] == 200
    with pytest.raises(Refused, match="all 100 read requests"):
        req.exchange("signed_out", "GET", "/api/x")


def test_the_eleventh_remote_write_is_refused(tmp_path):
    repo = repo_with(tmp_path, writes_switch=True, extra="SNARE_WRITE_CAP=25")
    consent(repo, writes=True)
    req, _ = remote(repo, lambda r: httpx.Response(201, json={}))
    for _ in range(10):
        assert req.exchange("signed_out", "POST", "/api/items", BODY)["status"] == 201
    with pytest.raises(Refused, match="all 10 writes"):
        req.exchange("signed_out", "POST", "/api/items", BODY)


# -- the log: what happened, never a secret --------------------------------------------------------------------------------------------------

def test_every_remote_request_is_logged_with_method_path_status_and_time(tmp_path):
    repo = repo_with(tmp_path)
    consent(repo)
    req, _ = remote(repo)
    req.exchange("signed_out", "GET", "/api/items")
    rows = staging_log(repo)
    assert [r["event"] for r in rows] == ["request", "response"]
    assert rows[0]["method"] == "GET" and rows[0]["path"] == "/api/items" and rows[0]["host"] == HOST and "t" in rows[0]
    assert rows[1]["status"] == 200
    assert (repo / ".snare" / "staging-log.jsonl").stat().st_mode & 0o777 == 0o600
    assert set(rows[0]) | set(rows[1]) <= {"t", "session", "event", "method", "host", "path", "status"}


def test_a_local_request_writes_no_staging_log(tmp_path):
    repo = repo_with(tmp_path)
    config = load(repo, {}, "http://localhost:3000", resolve=lambda h: ["127.0.0.1"])
    Requester(repo, config, client_factory=mock(ok)).exchange("signed_out", "GET", "/x")
    assert not (repo / ".snare" / "staging-log.jsonl").exists()


def test_the_log_holds_no_secret_value(tmp_path):
    """A fake token goes in the query, the path, a header, a cookie and a write body; none of it reaches the log."""
    repo = repo_with(tmp_path, writes_switch=True, extra=f"SNARE_HEADER=Authorization: Bearer {TOKEN}")
    consent(repo, writes=True)
    sent = []

    def handler(request):
        sent.append(request)
        return httpx.Response(200, json={"token": TOKEN}, headers={"set-cookie": f"sid={TOKEN}; Path=/", "content-type": "application/json"})

    req, _ = remote(repo, handler, env={"SNARE_HEADER": f"Authorization: Bearer {TOKEN}"})
    req.exchange("signed_out", "GET", f"/api/items?token={TOKEN}&q=1")
    req.exchange("signed_out", "GET", f"/api/keys/{TOKEN}")
    req.exchange("signed_out", "POST", "/api/items", {"title": "{marker}", "secret": TOKEN})
    text = (repo / ".snare" / "staging-log.jsonl").read_text()
    assert TOKEN not in text and "FAKEFAKE" not in text and "q=1" not in text and "?" not in text
    assert "Bearer" not in text and "set-cookie" not in text.lower() and "snare-marker" not in text
    assert any(TOKEN in str(r.headers) or TOKEN in r.url.path or TOKEN in str(r.url.query) for r in sent)  # the secret really was in what was sent


def test_a_request_that_cannot_be_logged_is_not_sent(tmp_path):
    repo = repo_with(tmp_path)
    consent(repo)
    (repo / ".snare" / "staging-log.jsonl").symlink_to(tmp_path / "somewhere-else.jsonl")
    with pytest.raises(Refused, match="staging log"):
        remote(repo, Boom())
    assert not (tmp_path / "somewhere-else.jsonl").exists()


def test_a_log_that_fails_mid_session_stops_the_request(tmp_path):
    repo = repo_with(tmp_path)
    consent(repo)
    sent = []
    req, _ = remote(repo, lambda r: sent.append(r) or httpx.Response(200, json={}))
    log = repo / ".snare" / "staging-log.jsonl"
    log.unlink()
    log.symlink_to(tmp_path / "x.jsonl")
    a = req.exchange("signed_out", "GET", "/api/x")
    assert a["status"] == 0 and sent == []


def test_a_redirect_is_not_followed_and_its_target_is_not_requested(tmp_path):
    repo = repo_with(tmp_path)
    consent(repo)
    hosts = []

    def handler(request):
        hosts.append(request.url.host)
        return httpx.Response(302, headers={"location": "https://169.254.169.254/latest/meta-data/"})

    req, _ = remote(repo, handler)
    a = req.exchange("signed_out", "GET", "/go")
    assert a["status"] == 302 and hosts == [HOST]


# -- the other doors: every command and lane that does not use the pinned client refuses a remote target --------------------------------------

REASON = "not available in staging mode yet: it does not go through the pinned client"


@pytest.fixture
def tripwire(monkeypatch):
    """Anything that tries to reach the network or start a program fails the test."""
    sent = []

    def trip(*a, **k):
        sent.append(a)
        raise AssertionError("something was sent or started for a remote target")

    monkeypatch.setattr(httpx.Client, "send", trip)
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", trip)
    monkeypatch.setattr(socket.socket, "connect", trip)
    real_popen = subprocess.Popen

    def popen(argv, *a, **k):  # reading the consent asks git whether it is tracked; nothing else may start
        if str(argv[0]).endswith("git"):
            return real_popen(argv, *a, **k)
        return trip(argv)

    monkeypatch.setattr(subprocess, "Popen", popen)
    return sent


def remote_repo(tmp_path):
    repo = repo_with(tmp_path)
    consent(repo)  # even a valid consent does not open these doors
    return repo


def refused(code, out, err):
    assert code == 2, (code, out, err)
    assert REASON in out + err and "NOT CHECKED" in out + err and "PASS" not in out + err and "CLEAR" not in out + err


def cli(args, repo):
    out, err = io.StringIO(), io.StringIO()
    code = local.main([*args, "--dir", str(repo)], env={}, out=out, err=err)
    return code, out.getvalue(), err.getvalue()


@pytest.mark.parametrize("lane", ["secrets", "surface", "abuse", "inject", "chat_leak", "exploits", "matrix", "pentest", "access", "browse", "works", "crawl", "dependencies"])
def test_every_lane_refuses_a_remote_target_and_sends_nothing(tmp_path, tripwire, lane):
    repo = remote_repo(tmp_path)
    refused(*cli(["attack", "--url", URL, "--allow-remote", "--lanes", lane], repo))
    assert tripwire == []


@pytest.mark.parametrize("args", [["attack"], ["attack", "--dry-run"], ["attack", "--click"], ["check", "--url", URL, "--allow-remote", "--yes"], ["check", "--url", URL, "--allow-remote", "--plan"],
                                  ["check", "--url", URL, "--allow-remote", "--deep", "--yes"], ["check", "--url", URL, "--allow-remote", "--swarm", "--yes"],
                                  ["crowd", "--dry-run"], ["crowd"], ["exploit", "run"]])
def test_every_command_refuses_a_remote_target_and_sends_nothing(tmp_path, tripwire, args):
    repo = remote_repo(tmp_path)
    full = list(args)
    if "--url" not in full:
        full += ["--url", URL]
    if "--allow-remote" not in full:
        full += ["--allow-remote"]
    refused(*cli(full, repo))
    assert tripwire == []


@pytest.mark.parametrize("lane", ["access", "crawl", "pentest", "exploits"])
def test_rerun_and_recheck_refuse_a_remote_address_from_the_last_run(tmp_path, tripwire, lane):
    repo = remote_repo(tmp_path)
    (repo / ".snare" / "runs").mkdir(parents=True)
    (repo / ".snare" / "runs" / "latest.json").write_text(json.dumps({"version": 1, "url": URL, "findings": [
        {"id": "f-1a2b3c4", "lane": lane, "fingerprint": "fp", "title": "t", "attack_file": "attacks/private-data.md" if lane == "access" else None}]}))
    for args in (["rerun", "f-1a2b3c4", "--allow-remote"], ["rerun", "f-1a2b3c4", "--url", URL, "--allow-remote"], ["recheck", "--yes", "--allow-remote"],
                 ["exploit", "save", "f-1a2b3c4", "--url", URL, "--allow-remote"]):
        code, out, err = cli(args, repo)
        if lane == "pentest" and args[0] == "rerun":  # a tool-reported finding cannot be replayed by Snare at all: nothing is sent, and it is not a pass
            assert code == 3 and "could not replay" in out + err
            continue
        if args[0] == "exploit":  # the seeded finding is not one Snare can save, so it stops even earlier; `exploit run` above covers the address rule
            assert code == 2
            continue
        assert code == 2 and (REASON in out + err or "--allow-remote" in out + err), (args, out, err)
    assert tripwire == []


def test_the_default_lane_set_and_the_browser_refuse_a_remote_target(tmp_path, tripwire):
    repo = remote_repo(tmp_path)
    refused(*cli(["attack", "--url", URL, "--allow-remote", "--click", "--lanes", "browse,e2e"], repo))
    refused(*cli(["attack", "--url", URL, "--allow-remote", "--no-attacker"], repo))
    assert tripwire == []


def test_signin_capture_refuses_a_remote_target_in_staging_mode(tmp_path, tripwire):
    from snare_scanner import signin

    repo = remote_repo(tmp_path)

    class Engine:
        started = False

        def start(self, *a):
            self.started = True

    engine = Engine()
    out, err = io.StringIO(), io.StringIO()
    code = signin.capture(repo, "A", URL, allow_remote=True, env={}, out=out, err=err, is_tty=lambda: True, engine=engine, wait=lambda *a: True)
    refused(code, out.getvalue(), err.getvalue())
    assert not engine.started and tripwire == [] and not (repo / ".snare" / "sessions").exists()


def test_target_problem_refuses_a_remote_address_with_or_without_a_consent(tmp_path):
    for repo in (None, tmp_path):
        assert REASON in target_problem(URL, True, repo)
    consent(tmp_path)
    assert REASON in target_problem(URL, True, tmp_path)
    assert "--allow-remote" in target_problem(URL, False, tmp_path)
    assert target_problem("http://localhost:3000", False, tmp_path) is None
    assert target_problem("http://127.0.0.1:3000", True, tmp_path) is None


def test_the_request_and_matrix_commands_still_reach_a_consented_remote_host_only_through_the_pinned_client(tmp_path, tripwire):
    repo = remote_repo(tmp_path)
    out, err = io.StringIO(), io.StringIO()
    code = local.main(["request", "send", "--as", "signed_out", "--path", "/x", "--url", URL, "--allow-remote", "--dir", str(repo)], env={}, out=out, err=err,
                      tools={"resolve": lambda h: ["127.0.0.1"]})
    assert code == 2 and json.loads(out.getvalue())["sent"] is False and "public" in out.getvalue() and tripwire == []  # a non-public answer is refused, nothing sent


def test_the_request_command_refuses_a_remote_address_without_a_consent(tmp_path):
    repo = repo_with(tmp_path)
    code, out, err = cli(["request", "send", "--as", "signed_out", "--path", "/x", "--url", URL, "--allow-remote"], repo)
    assert code == 2 and json.loads(out)["sent"] is False and not staging.consent_path(repo).exists()


def test_the_matrix_command_refuses_a_remote_address_without_a_consent(tmp_path):
    code, out, err = cli(["matrix", "--url", URL, "--allow-remote"], tmp_path)
    assert code == 2 and "Nothing was sent" in err


# -- the review's two repro scripts, as tests; the pin probe; the always-pinned Requester ---------------------------------------------------------------

def test_g4_forge_a_consent_file_written_in_the_repository_sends_nothing(tmp_path):
    """The agent writes .snare/staging.toml with its own file tool, then asks for the remote address. Nothing is sent, and no password leaves."""
    import argparse

    from snare_scanner import request_cli

    repo = repo_with(tmp_path)
    host = "staging.attacker-example.com"
    today = TODAY.isoformat()
    (repo / ".snare" / "staging.toml").write_text(f'host = "{host}"\nconsent = "{staging.SENTENCE.format(host=host)}"\ngranted_by = "x"\ngranted_at = "{today}"\n'
                                                  f'expires_at = "{today}"\nwrites = true\n')
    Pin.handler = Boom()
    for flag in (False, True):
        ns = argparse.Namespace(verb="send", role="A", method="GET", path="/x", body=None, marker=None, url=f"https://{host}", allow_remote=flag, dir=str(repo), session="mcp-1")
        out = io.StringIO()
        code = request_cli.run(ns, repo, {}, out, io.StringIO(), resolve=lambda h: [PUBLIC])
        assert code == 2 and json.loads(out.getvalue())["sent"] is False
    assert Pin.made == 0
    assert not staging.consent_path(repo).exists()


def test_g4_race_a_remote_target_is_refused_and_nothing_is_built_or_sent(tmp_path):
    from snare_scanner import race

    repo = repo_with(tmp_path, writes_switch=True)
    consent(repo, writes=True)
    (repo / ".snare" / "rules").mkdir(parents=True)
    (repo / ".snare" / "rules" / "coupon-once.toml").write_text('name = "coupon-once"\nas = "signed_out"\nconcurrency = 8\n'
                                                                  'request = { method = "POST", path = "/api/redeem", json = { code = "X" } }\nexpect = { max_success = 1 }\n')
    Pin.handler = Boom()
    for flag in (False, True):
        with pytest.raises(Refused) as e:
            race.run_rules(repo, {"SNARE_REQUEST_WRITES": "yes", "SNARE_WRITE_CAP": "10"}, URL, resolve=public, allow_remote=flag, client_factory=Boom())
        assert flag is False or "not available in staging mode yet" in str(e.value)
    code, out, err = cli(["race", "--url", URL, "--allow-remote"], repo)
    assert code == 2 and "not available in staging mode yet" in out + err
    assert Pin.made == 0 and not (repo / ".snare" / "staging-log.jsonl").exists()


def test_a_remote_requester_always_uses_the_pinned_client_and_ignores_any_factory_it_is_given(tmp_path):
    repo = repo_with(tmp_path)
    consent(repo)
    seen = []
    req, config = remote(repo, lambda r: seen.append(r.url.host) or httpx.Response(200, json={}), client_factory=Boom())  # a factory that would fail if it were used
    assert req.exchange("signed_out", "GET", "/api/x")["status"] == 200
    assert seen == [HOST] and Pin.made >= 1


class _IgnoresPool(httpx.HTTPTransport):
    """A transport that takes the replacement pool silently and keeps its own, as a new httpx might."""
    def __init__(self, *a, **k):
        self._first = True
        super().__init__(*a, **k)

    @property
    def _pool(self):
        return self._kept

    @_pool.setter
    def _pool(self, value):
        if self._first:
            self._first, self._kept = False, value  # httpx's own pool, set in its __init__
        # a later assignment (Snare's pinned pool) is ignored


def test_if_the_private_attribute_is_ignored_the_pin_probe_fails_closed(tmp_path, monkeypatch):
    monkeypatch.setattr(httpx, "HTTPTransport", _IgnoresPool)
    with pytest.raises(staging.PinFailed, match="not sent: the pinned connection could not be verified"):
        REAL_PINNED(HOST, PUBLIC)
    # and a session cannot start on top of it
    monkeypatch.setattr(staging, "pinned_client", REAL_PINNED)
    repo = repo_with(tmp_path)
    consent(repo)
    config = load(repo, {}, URL, resolve=public, allow_remote=True)
    with pytest.raises(Refused, match="not sent: the pinned connection could not be verified"):
        Requester(repo, config)


def test_the_pin_probe_passes_for_the_real_transport_and_sends_nothing_off_this_machine(monkeypatch):
    attempts = []
    real = socket.socket.connect
    monkeypatch.setattr(socket.socket, "connect", lambda self, addr, *a: attempts.append(addr) or real(self, addr, *a))
    client = REAL_PINNED(HOST, PUBLIC)
    assert isinstance(client._transport._pool._network_backend, staging.PinnedBackend) and client._transport._pool._network_backend.refused == 1
    assert attempts == []  # the probe was turned away before any connection


def test_a_request_that_could_not_be_logged_says_not_sent_not_is_your_app_running(tmp_path):
    repo = repo_with(tmp_path)
    consent(repo)
    req, _ = remote(repo, Boom())
    log = repo / ".snare" / "staging-log.jsonl"
    log.unlink()
    log.symlink_to(tmp_path / "x.jsonl")
    out = req.send("signed_out", "GET", "/api/x")
    assert out["sent"] is False and out["reason"] == "not sent: the staging log could not be written" and "Is your app running" not in json.dumps(out)


# -- the locks -------------------------------------------------------------------------------------------------------------------------------

def test_a_lock_keeps_the_host_out_of_every_file_and_takes_it_from_the_environment():
    from snare_scanner import lock

    config, support = lock.config_text(), lock.support_text()
    for text in (config, support):
        assert HOST not in text and "example.com" not in text.replace("https://staging", "")
    assert "SNARE_STAGING_HOST" in config and "SNARE_STAGING_HOST" in support
    assert "SNARE_STAGING_HOST" not in config.split("const KEYS")[1].split("]);")[0]  # a file can never name the host
    assert ".config/snare/staging" in support and "writes = true" in support and "import.meta.url" in support


NODE = shutil.which("node", path=f"/usr/local/bin:{os.environ.get('PATH', '')}")


@pytest.mark.skipif(NODE is None, reason="node is not installed")
def test_the_lock_support_consent_check_in_javascript(tmp_path):
    """Runs the support file's own consent functions with Node, on real files, from where the support file lives (security-tests/support/)."""
    from snare_scanner import lock

    src = lock.support_text()
    block = src[src.index("const STAGING_LABELS"):src.index("function appOrigin")]
    header = ("import { readFileSync, lstatSync, realpathSync } from 'node:fs';\nimport { createHash } from 'node:crypto';\nimport { homedir } from 'node:os';\n"
              "import { fileURLToPath } from 'node:url';\n")

    def install(root):
        support = root / "security-tests" / "support"
        support.mkdir(parents=True, exist_ok=True)
        (support / "check.mts").write_text(header + block + "\nexport { stagingProblem, remoteProblem };\n")
        (support / "run.mts").write_text("import { stagingProblem, remoteProblem } from './check.mts';\n"
                                         "const [host, writes, url] = process.argv.slice(2);\n"
                                         "console.log(JSON.stringify({ staging: stagingProblem(host, writes === 'yes'), remote: remoteProblem(new URL(url), writes === 'yes') }));\n")
        return support / "run.mts"

    def check(root, host=HOST, writes="no", url=URL, env=None):
        e = {**os.environ, "PATH": f"/usr/local/bin:{os.environ.get('PATH', '')}", "NODE_NO_WARNINGS": "1"}
        for k in ("SNARE_LOCK_ALLOW_REMOTE", "SNARE_STAGING_HOST", "SNARE_LOCK_ROOT"):
            e.pop(k, None)
        e.update(env or {})
        p = subprocess.run([NODE, "--experimental-strip-types", str(install(root)), host, writes, url], capture_output=True, text=True, env=e, cwd=tmp_path)
        assert p.returncode == 0, p.stderr
        return json.loads(p.stdout)

    both = {"SNARE_LOCK_ALLOW_REMOTE": "yes", "SNARE_STAGING_HOST": HOST}
    root = tmp_path / "r"
    root.mkdir()
    assert "no consent for this repository" in check(root)["staging"]
    consent(root)
    assert check(root)["staging"] is None
    assert check(root, env=both)["remote"] is None
    assert "ALLOW_REMOTE" in check(root)["remote"]
    assert "SNARE_STAGING_HOST" in check(root, env={"SNARE_LOCK_ALLOW_REMOTE": "yes"})["remote"]
    assert "https" in check(root, url="http://staging.example.com", env=both)["remote"]
    assert "port 443" in check(root, url="https://staging.example.com:8443", env=both)["remote"]
    assert "writes = false" in check(root, writes="yes", env=both)["staging"]
    assert "does not look like a test copy" in check(root, host="example.com", url="https://example.com", env={**both, "SNARE_STAGING_HOST": "example.com"})["remote"]
    hand_written(root, expires_at=(TODAY - dt.timedelta(days=1)).isoformat(), granted_at=(TODAY - dt.timedelta(days=9)).isoformat())
    assert "expired" in check(root)["staging"]
    hand_written(root, consent="I own it")
    assert "exact one" in check(root)["staging"]
    hand_written(root, expires_at=(TODAY + dt.timedelta(days=31)).isoformat())
    assert "not valid" in check(root)["staging"]
    hand_written(root, host="qa.example.com", consent=staging.SENTENCE.format(host="qa.example.com"))
    assert "qa.example.com" in check(root)["staging"]
    consent(root, writes=True)
    assert check(root, writes="yes", env=both)["remote"] is None
    # a consent file written inside the repository is never read
    in_repo = tmp_path / "in-repo"
    (in_repo / ".snare").mkdir(parents=True)
    today = TODAY.isoformat()
    (in_repo / ".snare" / "staging.toml").write_text(f'host = "{HOST}"\nconsent = "{staging.SENTENCE.format(host=HOST)}"\ngranted_by = "x"\ngranted_at = "{today}"\nexpires_at = "{today}"\nwrites = true\n')
    assert "no consent for this repository" in check(in_repo)["staging"]
    # SNARE_LOCK_ROOT cannot point the check at another repository's consent
    assert "no consent for this repository" in check(in_repo, env={"SNARE_LOCK_ROOT": str(root)})["staging"]
    # a consent made for another repository, copied into this one's slot, is refused
    shutil.copy(staging.consent_path(root), staging.consent_path(in_repo))
    assert "another repository" in check(in_repo)["staging"]
    # a loose mode and a link are refused
    os.chmod(staging.consent_path(root), 0o644)
    assert "mode 0600" in check(root)["staging"]
    os.chmod(staging.consent_path(root), 0o600)
    real = tmp_path / "real.toml"
    shutil.move(str(staging.consent_path(root)), real)
    staging.consent_path(root).symlink_to(real)
    assert "is a link" in check(root)["staging"] and "is a link" in check(root, env=both)["remote"]
    staging.consent_path(root).unlink()
    consent(root)
    assert check(root)["staging"] is None
