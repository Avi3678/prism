import subprocess

from crowd_fakes import ANA, Sample, accounts, pages
from engine_fakes import FakeDocker, fake_engine, report

from snare_scanner.lanes import baseline, replay_access
from snare_scanner.lanes.scanners import pentest
from snare_scanner.lanes.scope import Caps, PentestScope
from snare_scanner.lanes.tool import LaneContext, run_lane

MODEL = {"provider": "anthropic", "key": "sk-ant-test-123456", "model_id": None, "endpoint": None, "local_key": None}


def ctx(tmp_path, url, acc):
    repo, wd = tmp_path / "repo", tmp_path / "work"
    repo.mkdir(parents=True, exist_ok=True)
    wd.mkdir(parents=True, exist_ok=True)
    return LaneContext(repo=repo, url=url, workdir=wd, caps=Caps(), secrets=["ana-test-password", "ben-test-password", MODEL["key"]], model=MODEL,
                       account=(acc or {}).get("A"), account_b=(acc or {}).get("B"),
                       pentest=PentestScope(input_price=3.0, output_price=15.0))  # sample prices: the lane does not start without them


def save_pages(repo, url):
    """The pages a crawl saves for account A (addresses only, no bodies): where Snare reads which records are account A's."""
    (repo / ".snare").mkdir(parents=True, exist_ok=True)
    assert baseline.save(repo, url, "A", ANA["username"], [{**row, "body": ""} for row in pages(url)], set(), [])


def lane(tmp_path, monkeypatch, app, vulns, acc="both", saved=True):
    monkeypatch.setattr(pentest, "CALL", FakeDocker())
    c = ctx(tmp_path, app.url, accounts(app.url) if acc == "both" else None)
    if saved:
        save_pages(c.repo, app.url)
    return run_lane(pentest, c, **fake_engine(vulns)), c


def sandbox(app):
    return app.url.replace("127.0.0.1", "host.docker.internal")


def test_only_a_plain_get_of_a_concrete_path_on_the_url_is_replayable():
    url = "http://127.0.0.1:3000"
    assert replay_access.replayable(url, "GET", "/api/invoices/4821") == "http://127.0.0.1:3000/api/invoices/4821"
    for method, path in (("POST", "/api/invoices/4821"), ("GET", "/api/invoices/{id}"), ("GET", "/api/invoices/:id"),
                         ("GET", "/api/x?token=1"), ("GET", "https://other.example.com/a"), ("GET", "")):
        assert replay_access.replayable(url, method, path) is None


def test_a_engine_idor_becomes_observed_when_account_b_reads_account_a_s_invoice(tmp_path, monkeypatch):
    with Sample(monkeypatch=monkeypatch) as app:
        r, c = lane(tmp_path, monkeypatch, app, [report(endpoint=f"{sandbox(app)}/api/invoices/4821", target=sandbox(app))])
    seen = [f for f in r.findings if f.confirmed == "observed"]
    assert r.state == "ran" and len(seen) == 1 and not [f for f in r.findings if f.confirmed == "tool-reported"]
    f = seen[0]
    assert f.title == "Another account's data is readable by account B: /api/invoices/4821 (found by the pentesting engine, replayed by Snare)"
    assert f.target == "GET /api/invoices/4821" and f.severity == "critical" and "ana.billing@example.test" not in f.evidence
    assert "1 of 1 access finding" in r.note and not any("test-password" in s for s in [f.title, f.evidence, f.target, r.note or ""])
    assert len(c.secrets) > 3  # the session cookies Snare signed in with are masked like any secret


def test_a_fixed_app_leaves_the_report_tool_reported_with_the_reason(tmp_path, monkeypatch):
    with Sample(env={"FIXED": "1"}, monkeypatch=monkeypatch) as app:
        r, _ = lane(tmp_path, monkeypatch, app, [report(endpoint="/api/invoices/4821", target=app.url)])
    assert [f.confirmed for f in r.findings] == ["tool-reported"] and r.findings[0].title.startswith("Reported by the pentesting engine: ")
    assert "no data of account A came back" in r.note


def test_a_placeholder_or_missing_accounts_are_not_replayed_and_say_so(tmp_path, monkeypatch):
    with Sample(monkeypatch=monkeypatch) as app:
        pattern, _ = lane(tmp_path / "p", monkeypatch, app, [report(endpoint="/api/invoices/{id}", target=app.url)])
        alone, _ = lane(tmp_path / "a", monkeypatch, app, [report(endpoint="/api/invoices/4821", target=app.url)], acc=None)
    assert [f.confirmed for f in pattern.findings] == ["tool-reported"] and "not a plain GET of a concrete path" in pattern.note
    assert [f.confirmed for f in alone.findings] == ["tool-reported"] and "set test accounts A and B" in alone.note
