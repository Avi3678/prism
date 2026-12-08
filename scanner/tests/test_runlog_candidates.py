"""The run log keeps what is needed to save a proven finding as an exploit: the method, the path, who got through and which check.
Never a value, a query string, a body or a header."""
import io
import json

from exploit_fixtures import SCOPE_TEXT
from list_fakes import list_rows
from sample_server import ANA, BEN, SAMPLE_ENV, sample_app
from test_local_crawl import ENV, PRIVATE, URL, engines, repo_with, run

from snare_scanner.engines import access
from snare_scanner.findings import Finding
from snare_scanner.lanes import runlog
from snare_scanner.lanes.shape import LaneFinding, from_row, from_tool
from snare_scanner.local import run_local

CHECK = {"id": "crawl", "sentence": "s"}


def rows(repo) -> list[dict]:
    return json.loads((repo / ".snare" / "runs" / "latest.json").read_text())["findings"]


def leak(url: str, who="B") -> Finding:
    body = json.dumps({"email": "ana.billing@example.test", "customer": "Ana Lopez"})
    ok = [{"url": url, "status": 200, "body": body}]
    none = [{"url": url, "status": 403, "body": ""}]
    got = access.find_leaks(ok + list_rows(url, "A"), (ok if who == "B" else none) + list_rows(url, "B"),
                            (ok if who == "signed-out" else none) + list_rows(url, "anon"), CHECK, only={url})
    assert len(got) == 1
    return got[0]


def test_a_crawl_leak_row_keeps_the_candidate(tmp_path):
    repo = repo_with(tmp_path, PRIVATE)
    code, *_ = run(repo, engines([]))
    assert code == 1
    row = next(r for r in rows(repo) if r["lane"] == "crawl")
    assert row["candidate"] == {"class": "access-read", "method": "GET", "path": "/api/invoices/4821", "as": "B"}
    assert "ana.billing" not in json.dumps(rows(repo))


def test_a_signed_out_leak_and_a_tool_leak_snare_replayed():
    a = from_row("access", "attacks/private-data.md", "access", leak(f"{URL}/api/invoices/4821", "signed-out"), [])
    assert a.candidate == {"class": "access-read", "method": "GET", "path": "/api/invoices/4821", "as": "signed-out"}
    seen = from_tool("pentest", "attackers_blocked", leak(f"{URL}/api/invoices/4821"), [], confirmed="observed")
    assert seen.candidate == {"class": "access-read", "method": "GET", "path": "/api/invoices/4821", "as": "B"}
    said = from_tool("pentest", "attackers_blocked", leak(f"{URL}/api/invoices/4821"), [])
    assert said.candidate is None  # tool-reported: Snare did not send it
    assert "candidate" not in a.to_dict()


def test_a_query_string_is_never_stored():
    got = from_row("crawl", "x", "access", leak(f"{URL}/invoice?id=4821&token=abc"), [])
    assert got.candidate is None
    assert "token=abc" not in json.dumps(got.to_dict())


def sample_run(tmp_path, monkeypatch, lanes, scope=None):
    if scope:
        (tmp_path / "snare.scope.toml").write_text(scope)
    out, err = io.StringIO(), io.StringIO()
    with sample_app(monkeypatch) as url:
        run_local(tmp_path, url, env=SAMPLE_ENV, out=out, err=err, lanes=lanes, verbose=False, tools={"which": lambda n: None})
    text = (tmp_path / ".snare" / "runs" / "latest.json").read_text()
    for secret in (ANA["password"], BEN["password"], ANA["username"], "ana.billing", "ana.ship", "ORD-77123", "session="):
        assert secret not in text, secret
    return {(r.get("candidate") or {}).get("class"): r.get("candidate") for r in rows(tmp_path)}


def test_inject_candidates_name_the_path_and_the_parameter_only(tmp_path, monkeypatch):
    got = sample_run(tmp_path, monkeypatch, "inject")
    assert got["reflected-input"] == {"class": "reflected-input", "path": "/search", "param": "q"}
    assert got["sql-error"] == {"class": "sql-error", "path": "/orders", "param": "id"}


def test_the_chat_candidate_names_the_route_the_prompt_number_and_the_owner_page(tmp_path, monkeypatch):
    got = sample_run(tmp_path, monkeypatch, "chat_leak", SCOPE_TEXT)
    c = got["chat-leak"]
    assert c["route"] == "/api/chat" and c["owner_path"] == "/api/orders" and c["as"] == "B" and 1 <= c["prompt"] <= 12
    assert set(c) == {"class", "route", "prompt", "owner_path", "as"}


def test_an_exposed_file_candidate_names_the_matcher(tmp_path):
    import httpx
    from snare_scanner.lanes.probes import surface
    from snare_scanner.lanes.scope import Caps

    def app(request):
        if request.url.path == "/.git/config":
            return httpx.Response(200, text="[core]\n\trepositoryformatversion = 0\n")
        if request.url.path == "/":
            return httpx.Response(200, headers={"content-type": "text/html"}, text="<p>hello</p>")
        return httpx.Response(404, text="no")

    got = surface.lane(URL, {}, Caps(), [], tmp_path, which=lambda n: None, sleep=lambda s: None,
                       client_factory=lambda: httpx.Client(transport=httpx.MockTransport(app)))
    found = {f.target: f.candidate for f in got.findings}
    assert found["GET /.git/config"] == {"class": "exposed-file", "path": "/.git/config", "matcher": "git-config"}
    assert all(c is None for t, c in found.items() if t != "GET /.git/config")  # a missing header cannot be saved


def test_tool_reported_rows_get_none_and_a_candidate_holding_a_secret_stops_the_save(tmp_path):
    (tmp_path / ".snare").mkdir()
    plain = LaneFinding("f-1111111", "secrets", "attackers_blocked", "high", "t", "x:1", "", "tool-reported", "fix", "fp")
    assert runlog.save(tmp_path, URL, [plain], []) and "candidate" not in rows(tmp_path)[0]
    leaky = LaneFinding("f-2222222", "crawl", "attackers_blocked", "high", "t", "GET /s/****", "", "replayed", "fix", "fp",
                        candidate={"class": "access-read", "method": "GET", "path": "/s/hunter2-secret", "as": "B"})
    assert runlog.save(tmp_path, URL, [leaky], ["hunter2-secret"]) is False
    assert "hunter2" not in (tmp_path / ".snare" / "runs" / "latest.json").read_text()
    assert hash(leaky) is not None
