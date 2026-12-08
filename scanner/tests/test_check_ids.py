"""A probe's check line shows the ids of its own findings, never another check's: each finding says which line it belongs to."""
import httpx

from sample_server import sample_app
from test_abuse_probe import CHAT, probe
from test_chat_leak_probe import SAFE, leaks_to_b, run as chat_run
from test_inject_probe import PG_ERROR, echo, run as inject_run, tokens
from test_surface_probe import BUNDLE, gitleaks, run as surface_run

from snare_scanner.lanes.verdict import Verdict
from snare_scanner.run_screen import render_screen

ENV_FILE = (200, {"content-type": "text/plain"}, b"SECRET_KEY=abc\n")


def owners(result) -> dict[str, list[str]]:
    """Each finding's title to the check lines that claim it."""
    return {f.title: [text for _, text in result.checks if f.check and text.startswith(f.check)] for f in result.findings}


def screen_lines(result) -> list[str]:
    return render_screen("http://localhost:3000", [], [result], Verdict((), "HOLD"), [], [], model_label=None, duration=1.0, version="0",
                         where="here", env={"SNARE_ASCII": "1"}).split("\n")


def every_finding_has_one_failed_line(result):
    assert result.findings
    for title, lines in owners(result).items():
        assert len(lines) == 1, (title, lines)
        assert ("FAIL", lines[0]) in result.checks, (title, lines)


def test_surface_headers_exposed_files_and_secrets_each_keep_their_own_ids(tmp_path):
    routes = {**BUNDLE, "/": (200, {"content-type": "text/html"}, BUNDLE["/"][2]), "/.env": ENV_FILE}
    res = surface_run(routes, tmp_path, which=lambda n: f"/usr/bin/{n}", runner=gitleaks([{"RuleID": "openai-api-key", "File": "001.js", "StartLine": 1}]))
    every_finding_has_one_failed_line(res)
    by = {kind: [f.id for f in res.findings if f.title.startswith(kind)] for kind in ("Missing security header", "Exposed file", "Possible secret")}
    lines = screen_lines(res)
    for word, kind in (("security headers:", "Missing security header"), ("exposed files:", "Exposed file"), ("secrets in pages:", "Possible secret")):
        line = next(l for l in lines if word in l)
        shown = [i for ids in by.values() for i in ids if i in line]
        assert shown and set(shown) <= set(by[kind]), (word, line)
    headers = next(l for l in lines if "security headers:" in l)
    assert len(by["Missing security header"]) == 4 and "+1 more" in headers
    for line in lines:
        if "cors:" in line or "pages: read" in line:
            assert not any(i in line for ids in by.values() for i in ids), line


def test_a_line_with_no_finding_of_its_own_shows_no_id(tmp_path):
    res = surface_run({"/": (200, {"content-type": "text/html"}, b"<html></html>")}, tmp_path, which=lambda n: f"/usr/bin/{n}",
                      runner=gitleaks([]))
    assert all(" f-" not in l for l in screen_lines(res) if "secrets in pages" in l or "exposed files" in l)


def test_inject_reflected_and_sql_findings_each_keep_their_own_line(tmp_path):
    def both(request):
        if "'" in request.url.params.get("id", "") and request.url.params["id"].count("'") == 1:
            return httpx.Response(500, headers={"content-type": "text/html"}, content=PG_ERROR)
        return echo(param="q")(request)
    res = inject_run(both, ["/search?q=x", "/orders?id=7"], tmp_path, token=tokens("aaaa1111", "bbbb2222"))
    assert len(res.findings) == 2
    every_finding_has_one_failed_line(res)


def test_abuse_findings_each_keep_their_own_line(monkeypatch):
    with sample_app(monkeypatch, TELLS="1") as url:
        res = probe(url, routes=[CHAT])
    assert len(res.findings) == 3
    every_finding_has_one_failed_line(res)


def test_a_chat_leak_belongs_to_the_identity_that_got_it():
    res = chat_run(chat=leaks_to_b())
    every_finding_has_one_failed_line(res)


def test_two_hits_of_one_rule_in_one_file_show_their_shared_id_once(tmp_path):
    hit = {"RuleID": "openai-api-key", "File": "001.js", "StartLine": 1}
    res = surface_run(BUNDLE, tmp_path, which=lambda n: f"/usr/bin/{n}", runner=gitleaks([hit, {**hit, "StartLine": 2}]))
    fid = next(f.id for f in res.findings if f.title.startswith("Possible secret"))
    line = next(l for l in screen_lines(res) if "secrets in pages:" in l)
    assert line.count(fid) == 1 and "more" not in line.split(fid)[1]
