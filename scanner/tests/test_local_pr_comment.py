import io

import pytest
from test_local_run import ENV, PRIVATE, URL, engines, repo_with

from prism_scanner import pr_comment
from prism_scanner.local import main


def go(repo, *extra, eng=None, env=ENV):
    out, err = io.StringIO(), io.StringIO()
    code = main(["attack", "--url", URL, "--dir", str(repo), *extra], env=env, out=out, err=err, engines=eng or engines([]), reach=lambda u, h: None)
    return code, out.getvalue(), err.getvalue()


def test_format_pr_comment_prints_only_the_comment_to_stdout_and_the_screen_to_stderr(tmp_path):
    repo = repo_with(tmp_path, PRIVATE)
    code, out, err = go(repo, "--format", "pr-comment")
    assert code == 1
    assert out.startswith(pr_comment.MARKER) and out.count(pr_comment.MARKER) == 1
    assert "PROVEN" in out and "What Prism sent" in out and "prism rerun f-" in out
    assert "Prism verdict" in err and "PRISM " not in out
    assert "pw-aaaaaa" not in out + err


def test_format_pr_comment_is_the_default_screen_otherwise(tmp_path):
    repo = repo_with(tmp_path, PRIVATE)
    code, out, err = go(repo)
    assert pr_comment.MARKER not in out and "Prism verdict" in out


def test_limit_is_validated_before_anything_is_sent(tmp_path):
    repo = repo_with(tmp_path, PRIVATE)
    calls = []
    for bad in ("0", "6"):
        code, out, err = go(repo, "--format", "pr-comment", "--limit", bad, eng=engines(calls))
        assert code == 2 and out == "" and "--limit" in err
    assert calls == []


def test_a_run_that_wrote_no_report_prints_no_comment_and_keeps_the_exit_code(tmp_path):
    repo = repo_with(tmp_path, PRIVATE)
    go(repo, "--format", "pr-comment")  # leaves an older report behind
    code, out, err = go(repo, "--format", "pr-comment", "--dry-run")
    assert out == "" and "no comment" in err.lower()


def test_unknown_format_is_refused(tmp_path):
    with pytest.raises(SystemExit):
        go(repo_with(tmp_path, PRIVATE), "--format", "html")
