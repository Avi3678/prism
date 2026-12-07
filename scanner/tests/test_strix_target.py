"""What Prism hands Strix as its target. Strix runs one request of its own on this machine, outside the sandbox and so outside the fence:
for an address with two or more path segments and no query it asks whether it is a git repository, follows redirects, and on a yes
clones it. Prism only ever targets a running app, so what it passes must never reach that probe. The vendored function itself is run
here, cut out of its file, with a probe that records instead of sending."""
import ast
import ipaddress
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest
from strix_fakes import fake_strix
from test_lane_pentest import ctx, docker_ok

from prism_scanner.lanes.scanners import pentest
from prism_scanner.lanes.tool import run_lane

SOURCE = Path(__file__).resolve().parents[2] / "vendor" / "strix" / "strix" / "interface" / "utils.py"


def vendored_reading(target):
    """(what the vendored Strix takes the target for, the addresses it would have asked from this machine)."""
    function = next(n for n in ast.parse(SOURCE.read_text()).body if isinstance(n, ast.FunctionDef) and n.name == "infer_target_type")
    asked = []
    names = {"urlparse": urlparse, "parse_qs": parse_qs, "ipaddress": ipaddress, "Path": Path,
             "_is_http_git_repo": lambda url: asked.append(url) or True}  # an app that answers 401 reads as a repository
    exec(compile("from __future__ import annotations\n" + ast.unparse(function), str(SOURCE), "exec"), names)
    return names["infer_target_type"](target)[0], asked


def test_the_vendored_probe_is_still_what_this_guards_against():
    assert vendored_reading("http://localhost:3000/app/v1") == ("repository", ["http://localhost:3000/app/v1"])
    assert vendored_reading("http://localhost:3000/app.git") == ("repository", [])  # no probe, and a clone on this machine


@pytest.mark.parametrize("url,origin", [("http://localhost:3000", "http://localhost:3000"), ("http://localhost:3000/", "http://localhost:3000"),
                                        ("http://localhost:3000/app/v1", "http://localhost:3000"), ("http://localhost:3000/a/b/c/", "http://localhost:3000"),
                                        ("http://localhost:3000/team/app.git", "http://localhost:3000"), ("http://127.0.0.1:8080/a/b?x=1#y", "http://127.0.0.1:8080"),
                                        ("HTTP://[::1]:3000/a/b", "http://[::1]:3000")])
def test_strix_gets_the_apps_origin_only_so_it_asks_nothing_from_this_machine_and_clones_nothing(tmp_path, monkeypatch, url, origin):
    docker_ok(monkeypatch)
    calls = []
    c = ctx(tmp_path, url=url)
    assert run_lane(pentest, c, **fake_strix(calls=calls)).state == "ran"
    argv = calls[0][0].argv
    targets = [argv[i + 1] for i, a in enumerate(argv) if a == "--target"]
    assert targets == [origin] and vendored_reading(targets[0]) == ("web_application", [])
    assert f"Test only {url}." in (c.workdir / pentest.INSTRUCTIONS).read_text()  # the path still reaches the agent, as words
