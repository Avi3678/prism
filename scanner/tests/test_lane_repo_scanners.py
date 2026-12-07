import json
import os
import shutil
from pathlib import Path

import pytest

from prism_scanner.lanes import registry
from prism_scanner.lanes.scanners import config, deps, secrets
from prism_scanner.lanes.scope import Caps
from prism_scanner.lanes.tool import LaneContext, ToolRun, run_lane

FX = Path(__file__).parent / "fixtures"
# What gitleaks 8.30.1 wrote with --redact on a scratch file, 2026-11-18 (fields as observed).
GITLEAKS = [{"RuleID": "stripe-access-token", "Description": "Found a Stripe Access Token.", "StartLine": 1, "EndLine": 1, "StartColumn": 12,
             "EndColumn": 46, "Match": "REDACTED\"", "Secret": "REDACTED", "File": "src/pay.ts", "SymlinkFile": "", "Commit": "", "Entropy": 4.9,
             "Author": "", "Email": "", "Date": "", "Message": "", "Tags": [], "Fingerprint": "src/pay.ts:stripe-access-token:1"}]
RAW = "sk_live_" + "51H" + "x7Qd2Lm9Rt4Vb8Nc3Kp6Wz1Ys5Fg0Jh2"  # made up, in Stripe's live format; built here so this file holds no key


def ctx(repo, exclude_paths=(), **caps):
    wd = repo.parent / f"{repo.name}-work"  # outside the scanned folder, as the real run's temporary folder is
    wd.mkdir(exist_ok=True)
    return LaneContext(repo=repo, url="http://localhost:3000", workdir=wd, caps=Caps(**caps), exclude_paths=tuple(exclude_paths))


def fake(text, code=0):
    def runner(inv, workdir, timeout_s, max_bytes, which):
        runner.inv = inv
        out = workdir / ("stdout.out" if inv.output == "stdout" else inv.output)
        out.write_text(text)
        return ToolRun(code, out)
    return runner


def lane(mod, repo, text, code=0, version="8.30.1", **caps):
    r = fake(text, code)
    return run_lane(mod, ctx(repo, **caps), runner=r, which=lambda n: f"/usr/bin/{n}", probe=lambda b, a: version), r


def test_the_three_lanes_are_registered_with_their_licences():
    ms = registry.manifests()
    assert (ms["secrets"].tool, ms["secrets"].licence, ms["secrets"].min_version) == ("gitleaks", "MIT", "8.19.0")
    assert (ms["deps"].tool, ms["deps"].licence) == ("osv-scanner", "Apache-2.0") and "osv.dev" in ms["deps"].sends
    assert (ms["config"].tool, ms["config"].licence) == ("trivy", "Apache-2.0")
    assert all(ms[n].touches == "repo" and ms[n].kind == "scanner" for n in ("secrets", "deps", "config"))
    assert registry.registry_problems() == []


def test_each_command_reads_only_this_folder_and_never_asks_for_a_download(tmp_path):
    c = ctx(tmp_path)
    g = secrets.prepare(c)
    assert g.argv[:3] == ["gitleaks", "dir", "."] and g.cwd == tmp_path and "--redact" in g.argv and "--follow-symlinks" not in g.argv
    assert g.argv[g.argv.index("--exit-code") + 1] == "0" and g.argv[g.argv.index("--report-path") + 1] == "-"
    o = deps.prepare(c)
    assert o.argv == ["osv-scanner", "scan", "source", "-r", "--format", "json", "."] and o.ok_codes == (0, 1) and o.nothing_codes == (128,)
    t = config.prepare(c)
    assert t.argv[:2] == ["trivy", "config"] and "--skip-check-update" in t.argv and t.argv[t.argv.index("--exit-code") + 1] == "0"
    assert ".prism" in t.argv[t.argv.index("--skip-dirs") + 1]


GENERATED = ("node_modules", ".next", ".vercel", ".turbo", ".nuxt", ".svelte-kit", "dist", "build", "out", "coverage", ".venv", "venv",
             "__pycache__", ".git", ".prism", "vendor", "target")


def test_gitleaks_runs_with_a_generated_config_in_the_work_folder_that_skips_build_and_vendor_folders(tmp_path):
    import re
    import tomllib
    c = ctx(tmp_path, exclude_paths=("docs/fixtures", "tests/data.v2"))
    g = secrets.prepare(c)
    cfg = Path(g.argv[g.argv.index("--config") + 1])
    assert cfg.parent == c.workdir and tmp_path not in cfg.parents  # never written into the repository
    data = tomllib.loads(cfg.read_text())
    assert data["extend"] == {"useDefault": True}
    rules = [re.compile(x) for x in data["allowlist"]["paths"]]
    hit = lambda path: any(r.search(path) for r in rules)
    for d in GENERATED:
        assert hit(f"{d}/a/b.js") and hit(f"app/{d}/b.js"), d
    assert hit("docs/fixtures/k.txt") and hit("tests/data.v2/k.txt") and not hit("tests/dataxv2/k.txt") and not hit("docs/fixtures2/k.txt")
    for ok in ("src/pay.ts", "builder/x.ts", "outside/x.ts", "distance/x.ts", "src/vendors.ts", "app/targets/x.ts"):
        assert not hit(ok), ok
    assert not list(tmp_path.iterdir())


def test_trivy_skips_the_same_folders_and_the_users(tmp_path):
    t = config.prepare(ctx(tmp_path, exclude_paths=("docs/fixtures",)))
    skip = t.argv[t.argv.index("--skip-dirs") + 1].split(",")
    for d in GENERATED:
        assert f"**/{d}" in skip, d
    assert "docs/fixtures" in skip and t.argv[-1] == "."


def test_osv_needs_no_exclude_flags_because_it_skips_node_modules_and_ignored_folders_itself(tmp_path):
    assert "--x-exclude" not in deps.prepare(ctx(tmp_path, exclude_paths=("a",))).argv


def test_a_gitleaks_match_is_shown_by_rule_and_place_only(tmp_path):
    result, _ = lane(secrets, tmp_path, json.dumps(GITLEAKS))
    (f,) = result.findings
    assert result.state == "ran" and result.version == "8.30.1"
    assert (f.lane, f.confirmed, f.severity, f.target) == ("secrets", "tool-reported", "critical", "src/pay.ts:1")
    assert f.evidence == "Rule stripe-access-token matched at src/pay.ts:1. gitleaks ran with --redact, so the value never reached Prism."


def test_a_raw_secret_in_the_report_never_reaches_the_output(tmp_path):
    raw = [{**GITLEAKS[0], "Secret": RAW, "Match": f'const k = "{RAW}"', "Description": "Stripe token"}]
    result, _ = lane(secrets, tmp_path, json.dumps(raw))
    assert RAW not in json.dumps([f.to_dict() for f in result.findings]) and RAW[:12] not in json.dumps([f.to_dict() for f in result.findings])


def test_gitleaks_results_outside_the_repository_or_in_prism_are_dropped_and_counted(tmp_path):
    bad = [{**GITLEAKS[0], "File": f} for f in ("/etc/passwd", "../other/x.ts", ".prism/local.env", "node_modules/a/b.js", ".git/config")]
    result, _ = lane(secrets, tmp_path, json.dumps(bad + GITLEAKS))
    assert result.dropped == 5 and [f.target for f in result.findings] == ["src/pay.ts:1"]


def test_an_old_gitleaks_or_a_report_that_is_not_a_list_is_not_checked(tmp_path):
    assert "gitleaks 8.19.0 or newer" in lane(secrets, tmp_path, "[]", version="8.18.0")[0].reason
    result, _ = lane(secrets, tmp_path, '{"leaks": []}')
    assert result.state == "not_checked" and "could not read gitleaks's output" in result.reason


def test_osv_lockfiles_outside_the_repository_are_dropped(tmp_path):
    report = json.loads((FX / "osv.json").read_text())
    report["results"][0]["source"]["path"] = str(tmp_path / "package-lock.json")
    outside = json.loads(json.dumps(report["results"][0]))
    outside["source"]["path"] = "/somewhere/else/package-lock.json"
    report["results"].append(outside)
    result, _ = lane(deps, tmp_path, json.dumps(report), code=1)
    assert result.state == "ran" and result.dropped == 2  # both packages of the outside lockfile
    assert {f.target for f in result.findings} == {"lodash 4.17.15 (package-lock.json)", "minimist 1.2.0 (package-lock.json)"}
    assert all(f.confirmed == "tool-reported" for f in result.findings)


def test_osv_with_nothing_to_scan_is_a_finished_lane_with_a_note(tmp_path):
    result, _ = lane(deps, tmp_path, "", code=128)
    assert result.state == "ran" and result.findings == [] and "no lockfile" in result.note


def test_trivy_keeps_failures_inside_the_repository_only(tmp_path):
    report = {"SchemaVersion": 2, "Results": [
        {"Target": "Dockerfile", "Class": "config", "Type": "dockerfile", "Misconfigurations": [
            {"ID": "DS-0002", "Title": "Image user should not be 'root'", "Severity": "HIGH", "Status": "FAIL", "Resolution": "Add USER",
             "CauseMetadata": {"StartLine": 1}},
            {"ID": "DS-0026", "Title": "No HEALTHCHECK defined", "Severity": "LOW", "Status": "PASS", "CauseMetadata": {}}]},
        {"Target": "../elsewhere/Dockerfile", "Misconfigurations": [{"ID": "DS-0001", "Severity": "HIGH", "Status": "FAIL"}]}]}
    result, _ = lane(config, tmp_path, json.dumps(report))
    (f,) = result.findings
    assert f.target == "Dockerfile:1" and f.severity == "high" and result.dropped == 1


@pytest.mark.skipif(shutil.which("gitleaks") is None, reason="gitleaks not installed")
def test_the_real_gitleaks_finds_a_planted_key_and_never_shows_it(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "pay.ts").write_text(f'export const key = "{RAW}";\n')
    (tmp_path / ".prism").mkdir()
    (tmp_path / ".prism" / "local.env").write_text(f"OTHER={RAW}\n")
    result = run_lane(secrets, ctx(tmp_path))
    assert result.state == "ran", result.reason
    assert [f.target for f in result.findings] == ["src/pay.ts:1"]
    assert RAW not in json.dumps([f.to_dict() for f in result.findings])


@pytest.mark.skipif(shutil.which("gitleaks") is None or shutil.which("trivy") is None,
                    reason="needs both gitleaks and trivy on PATH for the generated-folder test; install them to run it")
def test_the_real_tools_report_only_the_source_folder_and_skip_generated_ones(tmp_path):
    import subprocess
    repo = tmp_path / "repo"
    key = "sk_live_" + "51H" + "x7Qd2Lm9Rt4Vb8Nc3Kp6Wz1Ys5Fg0Jh2"  # made up; built here so no key is in the file
    for d in ("src", ".next/static", "node_modules/pkg", "docs/fixtures", "build"):
        (repo / d).mkdir(parents=True)
        (repo / d / "a.ts").write_text(f'export const key = "{key}";\n')
        (repo / d / "Dockerfile").write_text("FROM alpine\nUSER root\n")
    (repo / ".gitignore").write_text(".next\nnode_modules\n")
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    only_src = lambda r: sorted({f.target.split(":")[0] for f in r.findings})
    r = run_lane(secrets, ctx(repo, exclude_paths=("docs/fixtures",)))
    assert r.state == "ran", r.reason
    assert only_src(r) == ["src/a.ts"], only_src(r)
    assert key not in json.dumps([f.to_dict() for f in r.findings])
    t = run_lane(config, ctx(repo, exclude_paths=("docs/fixtures",)))
    assert t.state == "ran", t.reason
    assert {f.target.split(":")[0] for f in t.findings} == {"src/Dockerfile"}, [f.target for f in t.findings]


@pytest.mark.skipif(not os.environ.get("PRISM_TOOL_TESTS"), reason="set PRISM_TOOL_TESTS=1 to run the real OSV-Scanner and Trivy (they may use the network)")
def test_the_real_osv_scanner_and_trivy_finish_on_an_empty_folder(tmp_path):
    (tmp_path / "Dockerfile").write_text("FROM alpine:3.19\nRUN apk add curl\n")
    assert run_lane(deps, ctx(tmp_path)).state == "ran"
    t = run_lane(config, ctx(tmp_path))
    assert t.state == "ran", t.reason
    assert any(f.target.startswith("Dockerfile") for f in t.findings)


def test_osv_says_what_it_sends_and_offline_in_scope_keeps_everything_on_this_machine(tmp_path):
    # Founder ruling 9 (2026-11-19): a plain line before the lane runs, and offline = true in prism.scope.toml.
    from prism_scanner.lanes.scope import parse_scope
    c = ctx(tmp_path)
    assert "names and versions of your dependencies" in deps.notice(c) and "offline = true" in deps.notice(c) and "--offline" not in deps.prepare(c).argv
    scope, problems = parse_scope("offline = true\n", ["deps"])
    assert problems == [] and scope.offline is True
    c.offline = scope.offline
    argv = deps.prepare(c).argv
    assert "--offline" in argv and "--offline-vulnerabilities" in argv and "--download-offline-databases" not in argv
    assert "nothing is sent out" in deps.notice(c)
    assert "offline must be true or false" in parse_scope('offline = "yes"\n', ["deps"])[1][0]
