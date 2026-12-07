import io
import json
import os
import stat
from pathlib import Path

from crowd_fakes import Sample, accounts
from schemathesis_fakes import bola, fake_schemathesis, interaction, server_error
from test_replay_access import save_pages

from prism_scanner.lanes import registry
from prism_scanner.lanes.scanners import api
from prism_scanner.lanes.scope import ApiScope, Caps
from prism_scanner.lanes.tool import LaneContext, run_lane

SPEC = ApiScope("openapi.yaml")


def ctx(tmp_path, url, acc, scope=SPEC, spec_file=True, headers=None):
    repo, wd = tmp_path / "repo", tmp_path / "work"
    repo.mkdir(parents=True, exist_ok=True)
    wd.mkdir(parents=True, exist_ok=True)
    if spec_file:
        (repo / "openapi.yaml").write_text("openapi: 3.0.0\ninfo: {title: x, version: '1'}\npaths: {}\n")
    return LaneContext(repo=repo, url=url, workdir=wd, caps=Caps(), headers=headers or {}, secrets=["ana-test-password", "ben-test-password"],
                       account=(acc or {}).get("A"), account_b=(acc or {}).get("B"), api=scope)


def test_the_manifest_is_a_keyless_opt_in_scanner():
    m = registry.manifests()["api"]
    assert (m.kind, m.tool, m.licence, m.keyless, m.touches, m.line, m.min_version) == ("scanner", "schemathesis", "MIT", True, "url", "attackers_blocked", "4.34.0")
    assert "uv tool install schemathesis" in m.install and "GET only unless writes = true" in m.sends
    assert "api" not in registry.DEFAULT and "api" not in registry.FUTURE and registry.registry_problems() == []


def test_no_table_no_file_or_no_accounts_is_not_checked_with_the_reason(tmp_path, monkeypatch):
    with Sample(monkeypatch=monkeypatch) as app:
        acc = accounts(app.url)
        assert run_lane(api, ctx(tmp_path / "a", app.url, acc, scope=None), **fake_schemathesis()).reason == api.NO_SPEC
        missing = run_lane(api, ctx(tmp_path / "b", app.url, acc, spec_file=False), **fake_schemathesis())
        alone = run_lane(api, ctx(tmp_path / "c", app.url, None), **fake_schemathesis())
    assert missing.state == "not_checked" and "openapi.yaml is not a plain file in this repository" in missing.reason
    assert alone.state == "not_checked" and "PRISM_B_PASSWORD" in alone.reason


def test_sessions_and_headers_go_in_private_files_and_only_get_requests_are_sent_by_default(tmp_path, monkeypatch):
    calls = []
    with Sample(monkeypatch=monkeypatch) as app:
        c = ctx(tmp_path, app.url, accounts(app.url), headers={"x-vercel-protection-bypass": "tok-bypass-99"})
        run_lane(api, c, **fake_schemathesis(calls=calls))
    argv = calls[0][0].argv
    assert argv[:5] == ["schemathesis", "--config-file", str(c.workdir / api.CONFIG), "--no-color", "run"]
    assert argv[5] == str((c.repo / "openapi.yaml").resolve()) and argv[argv.index("--url") + 1] == c.url
    assert argv[argv.index("--include-method") + 1] == "GET" and "stateful" not in argv[argv.index("--phases") + 1]
    assert argv[argv.index("--checks") + 1] == api.CHECKS and argv[argv.index("--rate-limit") + 1] == "10/s"
    for name in (api.CONFIG, api.AUTH):
        assert stat.S_IMODE(os.stat(c.workdir / name).st_mode) == 0o600
    config = (c.workdir / api.CONFIG).read_text()
    assert "auto-signup = false" in config and 'peers = ["A", "B"]' in config and 'user = "A"' in config and "enabled = false" in config
    assert '"X-Prism-Test" = "true"' in config and "tok-bypass-99" in config
    users = json.loads((c.workdir / api.AUTH).read_text())["auth"]
    assert [u["name"] for u in users] == ["A", "B"] and all(u["fixedHeaders"][0]["name"] == "Cookie" for u in users)
    assert not any(s in " ".join(argv) for s in ("tok-bypass-99", "ana-test-password", users[0]["fixedHeaders"][0]["value"]))


def test_writes_true_lets_schemathesis_send_writes_and_chain_them(tmp_path, monkeypatch):
    calls = []
    with Sample(monkeypatch=monkeypatch) as app:
        run_lane(api, ctx(tmp_path, app.url, accounts(app.url), scope=ApiScope("/openapi.json", True, 5)), **fake_schemathesis(calls=calls))
    argv = calls[0][0].argv
    assert "--include-method" not in argv and argv[argv.index("--phases") + 1].endswith("stateful")
    assert argv[5].endswith("/openapi.json") and argv[argv.index("--max-examples") + 1] == "5"


def test_failures_are_tool_reported_and_an_unfinished_or_empty_run_is_not_checked(tmp_path, monkeypatch):
    with Sample(monkeypatch=monkeypatch) as app:
        acc = accounts(app.url)
        r = run_lane(api, ctx(tmp_path / "a", app.url, acc), **fake_schemathesis([server_error()]))
        cut = run_lane(api, ctx(tmp_path / "b", app.url, acc), **fake_schemathesis([server_error()], complete=False))
        empty = run_lane(api, ctx(tmp_path / "c", app.url, acc), **fake_schemathesis(tested=0))
        refused = run_lane(api, ctx(tmp_path / "d", app.url, acc), **fake_schemathesis(code=2))
    f = r.findings[0]
    assert r.state == "ran" and f.confirmed == "tool-reported" and f.title == "Reported by Schemathesis: Server error (ST101)"
    assert f.target == "GET /api/search" and f.severity == "critical" and "tested 3 of 3 operations" in r.note
    assert cut.state == "not_checked" and "stopped before it finished" in cut.reason and len(cut.findings) == 1
    assert empty.state == "not_checked" and "tested no operation" in empty.reason
    assert refused.state == "not_checked" and "exit code 2" in refused.reason


def test_an_access_failure_becomes_observed_when_account_b_reads_account_a_s_record(tmp_path, monkeypatch):
    with Sample(monkeypatch=monkeypatch) as app:
        c = ctx(tmp_path, app.url, accounts(app.url))
        save_pages(c.repo, app.url)
        r = run_lane(api, c, **fake_schemathesis([bola()], [interaction(f"{app.url}/api/invoices/4821")]))
    seen = [f for f in r.findings if f.confirmed == "observed"]
    assert len(seen) == 1 and not [f for f in r.findings if f.confirmed == "tool-reported"]
    assert seen[0].title.endswith("(found by Schemathesis, replayed by Prism)") and seen[0].target == "GET /api/invoices/4821"
    assert "Prism replayed 1 of 1 access finding" in r.note and "ana.billing@example.test" not in seen[0].evidence


def test_a_fixed_app_or_no_recorded_address_leaves_the_report_tool_reported_with_the_reason(tmp_path, monkeypatch):
    with Sample(env={"FIXED": "1"}, monkeypatch=monkeypatch) as app:
        c = ctx(tmp_path / "f", app.url, accounts(app.url))
        save_pages(c.repo, app.url)
        fixed = run_lane(api, c, **fake_schemathesis([bola()], [interaction(f"{app.url}/api/invoices/4821")]))
    with Sample(monkeypatch=monkeypatch) as app:
        blind = run_lane(api, ctx(tmp_path / "b", app.url, accounts(app.url)),
                         **fake_schemathesis([bola()], [interaction(f"{app.url}/api/invoices/4821", status="SUCCESS")]))
    assert [f.confirmed for f in fixed.findings] == ["tool-reported"] and "no data of account A came back" in fixed.note
    assert [f.confirmed for f in blind.findings] == ["tool-reported"] and "no concrete GET address" in blind.note


def test_a_get_only_run_switches_off_schemathesis_s_unexpected_method_probes(tmp_path, monkeypatch):
    # Real Schemathesis 4.34.4 sent one TRACE request in its coverage phase although only GET operations were selected.
    with Sample(monkeypatch=monkeypatch) as app:
        c = ctx(tmp_path / "a", app.url, accounts(app.url))
        run_lane(api, c, **fake_schemathesis())
        w = ctx(tmp_path / "b", app.url, accounts(app.url), scope=ApiScope("openapi.yaml", True, 5))
        run_lane(api, w, **fake_schemathesis())
    assert "[phases.coverage]\nunexpected-methods = []" in (c.workdir / api.CONFIG).read_text()
    assert "unexpected-methods" not in (w.workdir / api.CONFIG).read_text()


def test_the_real_schemathesis_4_34_4_report_parses(tmp_path, monkeypatch):
    text = (Path(__file__).parent / "fixtures" / "schemathesis_real_4_34_4.json").read_text()
    with Sample(monkeypatch=monkeypatch) as app:
        parsed = api.parse(text, ctx(tmp_path, app.url, accounts(app.url)))
    (f,) = parsed.findings
    assert f.title == "Reported by Schemathesis: Server error (ST101)" and parsed.problem is None and "tested 1 of 1" in parsed.note


def test_account_b_s_own_record_in_a_schemathesis_report_is_never_called_account_a_s(tmp_path, monkeypatch):
    with Sample(monkeypatch=monkeypatch) as app:
        r = run_lane(api, ctx(tmp_path, app.url, accounts(app.url)),
                     **fake_schemathesis([bola()], [interaction(f"{app.url}/api/invoices/7310")]))
    assert [f.confirmed for f in r.findings] == ["tool-reported"] and "could not show this record belongs to account A" in r.note
