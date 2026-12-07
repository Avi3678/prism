import io
import json
import re

import pytest
from sample_server import ANA, BEN, SAMPLE_ENV, sample_app
from test_local_run import ENV as _ENV
from test_local_crawl import engines as crawl_engines
from test_local_run import PRIVATE, URL, engines, repo_with

from prism_scanner.local import main

MODEL_ENV = {**_ENV, "PRISM_MODEL_PROVIDER": "anthropic"}
NO_TOOLS = {"which": lambda name: None}


def run(argv, *, env=SAMPLE_ENV, repo=None, **options):
    out, err = io.StringIO(), io.StringIO()
    args = list(argv) + (["--dir", str(repo)] if repo is not None else [])
    code = main(args, env=env, out=out, err=err, **options)
    return code, out.getvalue(), err.getvalue()


def never_reach(url, headers):
    pytest.fail("--plan must send nothing")


def test_plan_prints_the_plan_and_sends_nothing(tmp_path):
    code, out, err = run(["check", "try to read another customer's orders", "--url", "http://127.0.0.1:9", "--plan"], repo=tmp_path,
                         reach=never_reach, tools=NO_TOOLS)
    assert code == 0 and "Plan for \"try to read another customer's orders\"" in out and "  ON   crawl" in out and "Plan id: " in out
    assert "Estimate: 0 Prism model calls" in out and out.count("Plan id:") == 1 and err == ""


def test_the_plan_for_login_words_reads_like_flow_a(tmp_path):
    code, out, _ = run(["check", "check my login flow on all fronts", "--plan"], repo=tmp_path, tools=NO_TOOLS)
    assert code == 0 and "  ON   surface" in out and "  ON   abuse" in out and "  OFF  pentest     only when asked by name (--deep)" in out


def test_a_model_plan_asks_first_and_n_runs_nothing(tmp_path):
    repo = repo_with(tmp_path, PRIVATE)
    asked = []
    code, out, err = run(["check", "can another customer open my invoices", "--url", URL], env=MODEL_ENV, repo=repo, tools=NO_TOOLS,
                         engines=engines([]), reach=never_reach, ask=lambda q: asked.append(q) or "n")
    assert code == 0 and "Not run." in err and len(asked) == 1 and re.search(r"Run this plan\? It may use up to \d+ model calls\. \[y/N\]", asked[0])


def test_a_model_plan_with_no_terminal_is_refused_unless_yes_or_a_matching_plan_id(tmp_path, monkeypatch):
    repo = repo_with(tmp_path, PRIVATE)
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    words = ["check", "can another customer open my invoices", "--url", URL]
    code, out, err = run(words, env=MODEL_ENV, repo=repo, tools=NO_TOOLS, engines=engines([]), reach=never_reach)
    assert code == 2 and "no terminal to ask" in err
    pid = re.search(r"Plan id: ([0-9a-f]{8})", err).group(1)
    calls = []
    code, out, err = run([*words, "--plan-id", pid], env=MODEL_ENV, repo=repo, tools=NO_TOOLS, engines=engines(calls), reach=lambda u, h: None)
    assert code == 1 and calls and "no terminal" not in err


def test_yes_runs_and_exits_with_the_verdict(tmp_path):
    repo = repo_with(tmp_path, PRIVATE)
    calls = []
    code, out, err = run(["check", "can another customer open my invoices", "--url", URL, "--yes"], env=MODEL_ENV, repo=repo, tools=NO_TOOLS,
                         engines=engines(calls), reach=lambda u, h: None)
    assert code == 1 and "HOLD" in out and calls[0][0] == "record"
    assert err.index("Plan for") < err.index("Reports:")  # the plan is printed before anything runs


def test_a_stale_plan_id_is_refused(tmp_path):
    code, out, err = run(["check", "try to read another customer's orders", "--url", "http://127.0.0.1:9", "--plan-id", "deadbeef"], repo=tmp_path,
                         tools=NO_TOOLS, reach=never_reach)
    assert code == 2 and "The plan changed since it was shown" in err


@pytest.mark.parametrize("flags,message", [(["--max-model-calls", "-1"], "--max-model-calls"), (["--budget", "0m"], "--budget"), (["--budget", "soon"], "--budget")])
def test_bad_budgets_exit_2(tmp_path, flags, message):
    code, _, err = run(["check", "login", "--plan", *flags], repo=tmp_path, tools=NO_TOOLS)
    assert code == 2 and message in err


def test_a_remote_address_needs_allow_remote(tmp_path):
    code, _, err = run(["check", "login", "--url", "https://example.com", "--plan"], repo=tmp_path, tools=NO_TOOLS)
    assert code == 2 and "--allow-remote" in err


def test_swarm_without_k6_is_listed_off_and_the_attacks_still_run(tmp_path, monkeypatch):
    repo = repo_with(tmp_path, PRIVATE)
    code, out, err = run(["check", "try to read another customer's orders", "--url", URL, "--swarm", "--yes"], repo=repo, tools=NO_TOOLS,
                         engines=crawl_engines([]), reach=lambda u, h: None)
    assert "OFF  swarm" in err and "k6 not installed" in err
    assert code == 1 and "HOLD" in out


def test_approve_with_no_terminal_exits_2(tmp_path, monkeypatch):
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    code, _, err = run(["check", "login", "--approve"], repo=tmp_path, tools=NO_TOOLS)
    assert code == 2 and "--approve needs a person at a terminal" in err


def test_pr_comment_goes_to_stdout_and_the_plan_and_screen_to_stderr(tmp_path):
    from prism_scanner import pr_comment
    repo = repo_with(tmp_path, PRIVATE)
    code, out, err = run(["check", "try to read another customer's orders", "--url", URL, "--yes", "--format", "pr-comment"], repo=repo,
                         tools=NO_TOOLS, engines=crawl_engines([]), reach=lambda u, h: None)
    assert code == 1 and out.startswith(pr_comment.MARKER) and "/api/invoices/4821" in out
    assert "Plan for" in err and "Prism verdict for" in err and "Plan for" not in out and "Prism verdict for" not in out and "Plan id:" not in out
    assert ANA["password"] not in out + err


def test_pr_comment_limit_is_checked_and_applied(tmp_path):
    repo = repo_with(tmp_path, PRIVATE)
    code, _, err = run(["check", "login", "--format", "pr-comment", "--limit", "9"], repo=repo, tools=NO_TOOLS)
    assert code == 2 and "--limit must be a whole number from 1 to 5" in err
    code, out, _ = run(["check", "try to read another customer's orders", "--url", URL, "--yes", "--format", "pr-comment", "--limit", "1"], repo=repo,
                       tools=NO_TOOLS, engines=crawl_engines([]), reach=lambda u, h: None)
    assert code == 1 and out.startswith("<!--")


def test_report_writes_the_page_and_opens_it_only_when_asked(tmp_path):
    repo = repo_with(tmp_path, PRIVATE)
    run(["check", "try to read another customer's orders", "--url", URL, "--yes"], repo=repo, tools=NO_TOOLS, engines=crawl_engines([]), reach=lambda u, h: None)
    opened = []
    code, out, _ = run(["report"], repo=repo, opener=opened.append)
    assert code == 0 and "HTML report: " in out and opened == [] and (repo / ".prism" / "report" / "index.html").is_file()
    code, out, _ = run(["report", "--open"], repo=repo, opener=opened.append)
    assert code == 0 and len(opened) == 1 and opened[0].startswith("file://")
    page = (repo / ".prism" / "report" / "index.html").read_text()
    assert "The plan" in page and "try to read another customer" in page


def test_report_without_a_run_says_so(tmp_path):
    code, _, err = run(["report"], repo=tmp_path)
    assert code == 2 and "no report" in err.lower()


def test_check_writes_the_page_after_every_check_when_scope_asks_for_it(tmp_path):
    repo = repo_with(tmp_path, PRIVATE)
    args = ["check", "try to read another customer's orders", "--url", URL, "--yes"]
    run(args, repo=repo, tools=NO_TOOLS, engines=crawl_engines([]), reach=lambda u, h: None)
    page = repo / ".prism" / "report" / "index.html"
    assert not page.exists()
    (repo / "prism.scope.toml").write_text("version = 1\n[report]\nhtml = true\n")
    run(args, repo=repo, tools=NO_TOOLS, engines=crawl_engines([]), reach=lambda u, h: None)
    assert page.is_file() and "<!doctype html>" in page.read_text().lower()
    data = json.loads((repo / ".prism" / "report" / "report.json").read_text())
    assert data["plan"]["request"] == "try to read another customer's orders" and len(data["plan"]["id"]) == 8


def test_report_scope_key_is_validated(tmp_path):
    from prism_scanner.lanes.scope import parse_scope
    assert parse_scope("version = 1\n[report]\nhtml = true\n", ["access"])[0].report.html is True
    assert parse_scope("version = 1\n", ["access"])[0].report.html is False
    for bad in ('html = "yes"', "htm = true"):
        scope, problems = parse_scope(f"version = 1\n[report]\n{bad}\n", ["access"])
        assert problems and "report" in problems[0]
    assert parse_scope("version = 1\nreport = 3\n", ["access"])[1]


def test_a_keyless_plan_never_writes_an_agent_into_an_e2e_project(tmp_path, monkeypatch):
    """Review focus 1: with no model (or a budget of 0) the crawl answers and no e2e project with an agent is written."""
    repo = repo_with(tmp_path, PRIVATE)
    configs = []
    env = {**MODEL_ENV}
    code, out, err = run(["check", "can another customer open my invoices", "--url", URL, "--yes", "--max-model-calls", "0"], env=env, repo=repo,
                         tools=NO_TOOLS, engines=engines([], configs=configs), reach=lambda u, h: None)
    assert "  ON   crawl" in err and "attacks/private-data.md" not in err.split("Estimate")[0].split("ON   crawl")[0]
    assert all("agents: { default: { model:" not in c for c in configs)


def test_a_docs_only_change_never_reads_clear(tmp_path, monkeypatch):
    import subprocess
    git = lambda *a: subprocess.run(["git", "-C", str(tmp_path), "-c", "user.email=a@b.c", "-c", "user.name=t", *a], check=True, capture_output=True)
    git("init", "-q"); (tmp_path / "README.md").write_text("x"); git("add", "."); git("commit", "-qm", "x")
    (tmp_path / "README.md").write_text("changed")
    code, out, err = run(["check", "--yes"], repo=tmp_path, tools={"which": lambda n: "/bin/true" if n == "gitleaks" else None},
                         reach=lambda u, h: None)
    assert code == 3 and "CLEAR" not in out.replace("cannot read CLEAR", "")


def test_nothing_on_is_incomplete_not_clear(tmp_path):
    import subprocess
    git = lambda *a: subprocess.run(["git", "-C", str(tmp_path), "-c", "user.email=a@b.c", "-c", "user.name=t", *a], check=True, capture_output=True)
    git("init", "-q"); (tmp_path / "README.md").write_text("x"); git("add", "."); git("commit", "-qm", "x")
    (tmp_path / "README.md").write_text("changed")
    code, out, _ = run(["check", "--yes"], repo=tmp_path, tools=NO_TOOLS)  # gitleaks is not installed: the only lane is off
    assert code == 3 and "Verdict: INCOMPLETE" in out and "CLEAR" not in out.replace("cannot read CLEAR", "")


def test_the_crawl_runs_keyless_and_the_leak_is_a_hold_and_nothing_secret_is_printed(tmp_path):
    repo = repo_with(tmp_path, PRIVATE)
    for leak, expect in ((True, 1), (False, None)):
        code, out, err = run(["check", "try to read another customer's orders", "--url", URL, "--yes"], repo=repo, tools=NO_TOOLS,
                             engines=crawl_engines([], leak=leak), reach=lambda u, h: None)
        assert ANA["password"] not in out + err and BEN["password"] not in out + err and "ana.billing@example.test" not in out + err
        assert (code == expect) if expect else code != 1
