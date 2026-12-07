"""prism suspects import: SARIF from Semgrep, CodeQL and hostile files becomes suspects labelled reported by the tool, not proven."""
import io
import json
import shutil
from pathlib import Path

import pytest
from test_local_crawl import PRIVATE, engines, repo_with
from test_local_crawl import run as run_crawl

from prism_scanner import local, pr_comment, sarif_import, suspects

FIX = Path(__file__).parent / "fixtures" / "sarif"


def put(tmp_path, name, content, folder=".prism/sarif"):
    d = tmp_path / folder
    d.mkdir(parents=True, exist_ok=True)
    p = d / name
    p.write_text(content if isinstance(content, str) else json.dumps(content))
    return p


def fixture(tmp_path, name):
    d = tmp_path / ".prism" / "sarif"
    d.mkdir(parents=True, exist_ok=True)
    shutil.copy(FIX / name, d / name)
    return d / name


def stored(tmp_path):
    return json.loads((tmp_path / ".prism" / "suspects.json").read_text())["suspects"]


def doc(results, name="Semgrep", **run):
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": name}}, "results": results, **run}]}


def result(msg="m", uri="src/a.ts", line=3, rule="r.one", **kw):
    return {"ruleId": rule, "message": {"text": msg}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": line}}}], **kw}


def test_semgrep_results_become_suspects_labelled_with_the_tool(tmp_path):
    msg, code = sarif_import.import_file(tmp_path, fixture(tmp_path, "semgrep.sarif"))
    assert code == 0 and "Imported 2 suspects" in msg and "1 suppressed by the tool itself" in msg, msg
    items = stored(tmp_path)
    one = next(i for i in items if i["file"] == "src/routes/posts.ts")
    assert one["line"] == 42 and one["status"] == "open" and one["label"] == "reported by Semgrep OSS, not proven"
    assert one["who"] == "reported by Semgrep OSS" and "direct-response-write" in one["reason"] and one["source"]["rule"].endswith("direct-response-write")
    assert suspects.label_of(one) == "reported by Semgrep OSS, not proven"
    assert (tmp_path / ".prism" / "suspects.json").stat().st_mode & 0o777 == 0o600


def test_codeql_results_merge_duplicates_and_drop_outside_paths_and_passes(tmp_path):
    msg, code = sarif_import.import_file(tmp_path, fixture(tmp_path, "codeql.sarif"))
    assert code == 0, msg
    items = stored(tmp_path)
    assert len(items) == 2  # the rate-limit result appears in both runs: one suspect; the pass is not imported
    rate = next(i for i in items if i["file"] == "src/api/login.js")
    assert rate["line"] == 9 and rate["label"] == "reported by CodeQL, not proven"
    cred = next(i for i in items if i["file"] == "")
    assert "Hard-coded credential" in cred["reason"] and "outside the repository" in msg and "1 not failures" in msg
    msg2, code2 = sarif_import.import_file(tmp_path, tmp_path / ".prism/sarif/codeql.sarif")
    assert code2 == 0 and "Imported 0 suspects" in msg2 and len(stored(tmp_path)) == 2


def test_an_imported_suspect_keeps_a_clean_run_from_clear_and_is_named_by_its_tool(tmp_path):
    repo = repo_with(tmp_path, PRIVATE)
    sarif_import.import_file(repo, fixture(repo, "semgrep.sarif"))
    code, out, err = run_crawl(repo, engines([], leak=False))
    assert code == 3 and "INCOMPLETE" in out and "reported by a scanner" in out, out + err
    report = json.loads((repo / ".prism" / "report" / "report.json").read_text())
    lane = next(l for l in report["lanes"] if l["name"] == "suspects")
    assert lane["suspects"][0]["label"] == "reported by Semgrep OSS, not proven" and report["findings"] == []
    comment = pr_comment.render(report)
    assert "Suspected, not proven" in comment and "src/routes/posts.ts:42" in comment
    # the agent's own suspects keep their wording
    assert suspects.label_of({"id": "s-1"}) == suspects.LABEL


def test_the_configured_folder_is_read_on_every_run_and_a_bad_file_makes_it_not_checked(tmp_path):
    repo = repo_with(tmp_path, PRIVATE)
    fixture(repo, "codeql.sarif")
    code, out, err = run_crawl(repo, engines([], leak=False), env={"PRISM_SARIF_DIR": ".prism/sarif"})
    assert code == 3 and "CodeQL" in (repo / ".prism" / "suspects.json").read_text(), out + err
    put(repo, "broken.sarif", "{not json")
    code, out, err = run_crawl(repo, engines([], leak=False), env={"PRISM_SARIF_DIR": ".prism/sarif"})
    assert code == 3 and "SARIF report was not read" in out and "not valid JSON" in out, out + err
    report = json.loads((repo / ".prism" / "report" / "report.json").read_text())
    assert next(l for l in report["lanes"] if l["name"] == "suspects")["state"] == "not_checked"


def test_a_folder_outside_the_repository_is_refused_not_read(tmp_path):
    assert "relative path inside the repository" in sarif_import.import_folder(tmp_path, "/etc")[0]
    assert "relative path inside the repository" in sarif_import.import_folder(tmp_path, "../x")[0]
    assert sarif_import.import_folder(tmp_path, "nothing-here") == []


# ---- hostile input ----

REFUSED = [
    ("not json", "{{{", "not valid JSON"),
    ("a list", "[]", "not SARIF 2.1.0"),
    ("wrong version", json.dumps({"version": "2.0.0", "runs": []}), "not SARIF 2.1.0"),
    ("no runs", json.dumps({"version": "2.1.0"}), "no \"runs\""),
    ("no driver", json.dumps({"version": "2.1.0", "runs": [{"tool": {}}]}), "tool.driver"),
    ("results not objects", json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "x"}}, "results": [1]}]}), "results"),
    ("deep nesting", "[" * 100000, "not valid JSON"),
    ("binary", None, "not valid JSON"),
]


@pytest.mark.parametrize("label,content,reason", REFUSED)
def test_malformed_files_are_refused_with_a_reason_and_nothing_is_written(tmp_path, label, content, reason):
    p = put(tmp_path, "bad.sarif", "")
    p.write_bytes(b"\xff\xfe\x00bad" if content is None else content.encode())
    msg, code = sarif_import.import_file(tmp_path, p)
    assert code == 2 and reason in msg and msg.startswith("Prism did not import bad.sarif"), msg
    assert not (tmp_path / ".prism" / "suspects.json").exists()


def test_too_big_too_many_and_wrong_name_are_refused(tmp_path):
    big = put(tmp_path, "big.sarif", "")
    big.write_bytes(b" " * (sarif_import.MAX_BYTES + 1))
    assert "larger than 5 MB" in sarif_import.import_file(tmp_path, big)[0]
    many = put(tmp_path, "many.sarif", doc([result(msg=str(i)) for i in range(sarif_import.MAX_RESULTS + 1)]))
    msg, code = sarif_import.import_file(tmp_path, many)
    assert code == 2 and "more than the 2000" in msg
    runs = put(tmp_path, "runs.sarif", {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "x"}}}] * 21})
    assert "more than 20 runs" in sarif_import.import_file(tmp_path, runs)[0]
    txt = put(tmp_path, "report.txt", doc([]))
    assert "not named *.sarif" in sarif_import.import_file(tmp_path, txt)[0]
    assert not (tmp_path / ".prism" / "suspects.json").exists()


def test_a_file_outside_the_repository_or_behind_a_link_is_refused(tmp_path):
    repo, other = tmp_path / "repo", tmp_path / "other"
    repo.mkdir()
    other.mkdir()
    out = other / "x.sarif"
    out.write_text(json.dumps(doc([result()])))
    assert "outside the repository" in sarif_import.import_file(repo, out)[0]
    (repo / "link.sarif").symlink_to(out)
    assert sarif_import.import_file(repo, repo / "link.sarif")[1] == 2
    (repo / "dir").symlink_to(other)
    assert sarif_import.import_file(repo, repo / "dir" / "x.sarif")[1] == 2
    assert sarif_import.import_file(repo, repo / "missing.sarif")[1] == 2
    env = repo / ".env"
    env.write_text("x")
    assert sarif_import.import_file(repo, env)[1] == 2


@pytest.mark.parametrize("uri", ["../../etc/passwd", "/etc/passwd", "C:\\Windows\\win.ini", "https://evil.test/x.js", "file:///etc/passwd",
                                 ".env", "config/.env.local", "keys/server.pem", "a/../../b", "~/secret", "src/\x00x.ts"])
def test_a_path_outside_the_repository_or_at_a_secret_file_is_dropped_but_the_suspect_is_kept(tmp_path, uri):
    p = put(tmp_path, "h.sarif", doc([result(uri=uri)]))
    msg, code = sarif_import.import_file(tmp_path, p)
    assert code == 0 and "kept without a file" in msg, msg
    item = stored(tmp_path)[0]
    assert item["file"] == "" and item["line"] is None


def test_a_file_uri_inside_the_repository_becomes_a_relative_path(tmp_path):
    inside = f"file://{tmp_path.resolve()}/src/a.ts"
    sarif_import.import_file(tmp_path, put(tmp_path, "h.sarif", doc([result(uri=inside)])))
    assert stored(tmp_path)[0]["file"] == "src/a.ts"


def test_text_is_masked_capped_and_stripped_of_control_characters(tmp_path):
    fake = "sk_live_" + "x" * 24  # built here so no file in the repository holds a secret-shaped value
    gh = "ghp_" + "y" * 30
    msg = f"leaks {fake} and {gh} and password=hunter22222 owner@example.test\x1b[31m {'z' * 900}\nsecond line"
    sarif_import.import_file(tmp_path, put(tmp_path, "h.sarif", doc([result(msg=msg, rule="r." + "q" * 500)], name="Tool\x07" + "N" * 100)))
    item = stored(tmp_path)[0]
    text = json.dumps(item)
    for bad in (fake, gh, "hunter22222", "owner@example.test", "\\u001b", "\\u0007"):
        assert bad not in text, bad
    assert len(item["reason"]) <= 300 and len(item["who"]) <= 60 and len(item["source"]["rule"]) <= 80 and len(item["source"]["tool"]) <= 40


def test_hostile_values_never_crash_or_run_anything(tmp_path):
    odd = [{"ruleId": 5, "message": "text", "locations": "x"}, {"message": {}, "locations": [None]}, {"message": {"text": 7}, "locations": [{"physicalLocation": []}]},
           {"ruleId": "r", "message": {"text": "ok"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": 9}, "region": {"startLine": True}}}]},
           {"ruleId": "r2", "message": {"text": "big line"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a.ts"}, "region": {"startLine": 10**9}}}]},
           {"ruleId": "$(touch pwned)", "message": {"text": "`touch pwned` ; rm -rf /"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "`touch pwned`"}}}]}]
    msg, code = sarif_import.import_file(tmp_path, put(tmp_path, "h.sarif", doc(odd)))
    assert code == 0, msg
    assert not (tmp_path / "pwned").exists() and all(i["line"] is None for i in stored(tmp_path))


def test_over_the_cap_the_rest_is_counted_in_one_open_suspect(tmp_path):
    p = put(tmp_path, "h.sarif", doc([result(msg=f"finding {i}", line=i + 1) for i in range(150)]))
    msg, code = sarif_import.import_file(tmp_path, p)
    items = stored(tmp_path)
    assert code == 0 and len(items) == sarif_import.MAX_SUSPECTS and "51 over the cap" in msg
    assert "51 more results" in items[-1]["reason"] and items[-1]["status"] == "open"
    again, _ = sarif_import.import_file(tmp_path, p)
    assert len(stored(tmp_path)) == sarif_import.MAX_SUSPECTS


def test_a_resolved_suspect_is_not_reopened_by_importing_again(tmp_path):
    p = put(tmp_path, "h.sarif", doc([result()]))
    sarif_import.import_file(tmp_path, p)
    items = stored(tmp_path)
    items[0].update(status="resolved", resolution="checked")
    assert suspects.write(tmp_path, items) is None
    sarif_import.import_file(tmp_path, p)
    assert [i["status"] for i in stored(tmp_path)] == ["resolved"]


def test_an_unreadable_store_stops_the_import(tmp_path):
    (tmp_path / ".prism").mkdir()
    (tmp_path / ".prism" / "suspects.json").write_text("nope")
    msg, code = sarif_import.import_file(tmp_path, put(tmp_path, "h.sarif", doc([result()])))
    assert code == 2 and "could not be read" in msg


def test_the_command_line_imports_and_refuses(tmp_path):
    p = fixture(tmp_path, "semgrep.sarif")
    out, err = io.StringIO(), io.StringIO()
    assert local.main(["suspects", "import", ".prism/sarif/semgrep.sarif", "--dir", str(tmp_path)], env={}, out=out, err=err) == 0 and "Imported 2" in out.getvalue()
    out, err = io.StringIO(), io.StringIO()
    assert local.main(["suspects", "import", "/etc/hosts", "--dir", str(tmp_path)], env={}, out=out, err=err) == 2 and "Prism did not import" in err.getvalue()
