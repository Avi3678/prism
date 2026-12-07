import io
import os
import stat

from katana_fakes import fake_katana, hit
from test_local_crawl import ENV, PRIVATE, engines, repo_with

from prism_scanner.crowd_session import Session
from prism_scanner.lanes import registry
from prism_scanner.lanes.scanners import spider
from prism_scanner.lanes.scope import Caps, SpiderScope
from prism_scanner.lanes.tool import LaneContext, run_lane
from prism_scanner.local import run_local

URL = "http://localhost:3000"
A = {"username": "ana@example.test", "password": "pw-aaaaaa-secret", "sign_in_url": f"{URL}/login"}
COOKIE = "sid=tok-session-123456"


def signed_in(monkeypatch):
    monkeypatch.setattr(spider, "SIGN_IN", lambda label, account, url, headers: (Session(label, {"sid": "tok-session-123456"}), None))


def ctx(tmp_path, account=A, scope=None, headers=None):
    return LaneContext(repo=tmp_path, url=URL, workdir=tmp_path, caps=Caps(), headers=headers or {}, secrets=["pw-aaaaaa-secret"],
                       account=account, spider=scope)


def test_the_manifest_is_a_keyless_opt_in_scanner_that_sends_only_to_the_url():
    m = registry.manifests()["spider"]
    assert (m.kind, m.tool, m.licence, m.keyless, m.touches, m.line, m.min_version) == ("scanner", "katana", "MIT", True, "url", "attackers_blocked", "1.8.0")
    assert "github.com/projectdiscovery/katana/releases" in m.install and "--url address only" in m.sends
    assert "spider" not in registry.DEFAULT and registry.registry_problems() == []


def test_without_katana_or_account_a_the_lane_is_not_checked(tmp_path, monkeypatch):
    assert "katana is not installed" in run_lane(spider, ctx(tmp_path), **{**fake_katana(), "which": lambda n: None}).reason
    r = run_lane(spider, ctx(tmp_path, account=None), **fake_katana())
    assert r.state == "not_checked" and "PRISM_A_USERNAME" in r.reason


def test_the_cookie_and_header_values_go_in_a_private_file_never_on_the_command_line(tmp_path, monkeypatch):
    signed_in(monkeypatch)
    calls = []
    c = ctx(tmp_path, headers={"x-vercel-protection-bypass": "tok-bypass-99"})
    run_lane(spider, c, **fake_katana(calls=calls))
    argv = calls[0][0].argv
    assert argv[:3] == ["katana", "-u", URL] and "-jc" in argv and argv[argv.index("-d") + 1] == "3"
    assert argv[argv.index("-rl") + 1] == "10" and "-duc" in argv and "-jsonl" in argv and "-or" in argv and "-ob" in argv
    assert "-hl" not in argv and "-kb" not in argv and "-dr" in argv
    headers = argv[argv.index("-H") + 1]
    assert stat.S_IMODE(os.stat(headers).st_mode) == 0o600
    text = open(headers).read()
    assert "X-Prism-Test: true" in text and f"Cookie: {COOKIE}" in text and "x-vercel-protection-bypass: tok-bypass-99" in text
    assert not any(s in " ".join(argv) for s in ("tok-session-123456", "tok-bypass-99", "pw-aaaaaa-secret"))
    assert "tok-session-123456" in c.secrets  # the session is masked like any secret


def test_headless_is_not_checked_because_that_browser_would_send_the_cookie_elsewhere(tmp_path, monkeypatch):
    signed_in(monkeypatch)
    calls = []
    r = run_lane(spider, ctx(tmp_path, scope=SpiderScope(2, True)), **fake_katana(calls=calls))
    assert r.state == "not_checked" and "headless = true is switched off" in r.reason and calls == []


def test_same_origin_get_paths_become_seeds_and_nothing_else_does(tmp_path, monkeypatch):
    signed_in(monkeypatch)
    lines = [hit(f"{URL}/"), hit(f"{URL}/app/projects"), hit(f"{URL}/api/projects/42?expand=1"), hit(f"{URL}/app/projects"),
             hit(f"{URL}/static/app.js"), hit(f"{URL}/logo.png"), hit(f"{URL}/logout"), hit(f"{URL}/api/projects", "POST"),
             hit("https://cdn.example.com/x.js"), hit("http://localhost:4000/other"), {"request": "odd"}]
    r = run_lane(spider, ctx(tmp_path), **fake_katana(lines))
    assert r.state == "ran" and r.findings == [] and r.seeds == ["/app/projects", "/api/projects/42"] and r.dropped == 2
    assert "2 same-origin paths" in r.note and "start paths" in r.note


def test_the_seeds_are_capped(tmp_path, monkeypatch):
    signed_in(monkeypatch)
    r = run_lane(spider, ctx(tmp_path), **fake_katana([hit(f"{URL}/p/{i}") for i in range(40)]))
    assert len(r.seeds) == spider.MAX_SEEDS and r.seeds[0] == "/p/0"


def test_with_the_crawl_the_paths_katana_found_become_its_start_paths(tmp_path, monkeypatch):
    signed_in(monkeypatch)
    repo, files = repo_with(tmp_path, PRIVATE), {}
    out, err = io.StringIO(), io.StringIO()
    code = run_local(repo, URL, env=ENV, out=out, err=err, engines=engines([], leak=False, files=files), reach=lambda u, h: None,
                     lanes="crawl,spider", tools=fake_katana([hit(f"{URL}/app/projects")]))
    crawl = next(text for name, text in files.items() if name.endswith("crawl.e2e.ts"))
    assert 'const EXTRA: string[] = ["/app/projects"]' in crawl
    text = out.getvalue()
    assert code == 0 and "lane spider (katana 1.8.0)" in text and "the paths katana found" in text


def test_the_spider_lane_without_the_crawl_or_with_a_model_stops_and_says_why(tmp_path):
    repo = repo_with(tmp_path, PRIVATE)
    for lanes, env in (("spider", ENV), ("access,spider", {**ENV, "PRISM_MODEL_PROVIDER": "anthropic", "ANTHROPIC_API_KEY": "sk-ant-test-123456"})):
        out, err = io.StringIO(), io.StringIO()
        code = run_local(repo, URL, env=env, out=out, err=err, engines=engines([]), reach=lambda u, h: None, lanes=lanes, tools=fake_katana())
        assert code == 2 and "The spider lane only gives the crawl extra start paths" in err.getvalue(), lanes
