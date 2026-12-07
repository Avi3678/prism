import json
import stat
from pathlib import Path
from types import SimpleNamespace

from prism_scanner.lanes import registry
from prism_scanner.lanes.scanners import web, zap
from prism_scanner.lanes.scope import Caps
from prism_scanner.lanes.tool import LaneContext, ToolRun, run_lane

FX = Path(__file__).parent / "fixtures"
ZAP = {"@version": "2.16.1", "site": [{"@name": "http://host.docker.internal:3000", "@host": "host.docker.internal", "@port": "3000", "alerts": [
    {"pluginid": "10038", "alert": "Content Security Policy (CSP) Header Not Set", "name": "Content Security Policy (CSP) Header Not Set",
     "riskcode": "2", "confidence": "3", "riskdesc": "Medium (High)", "desc": "<p>Content Security Policy is an added layer.</p>",
     "solution": "<p>Set the Content-Security-Policy header.</p>",
     "instances": [{"uri": "http://host.docker.internal:3000/invoices", "method": "GET", "evidence": "owner ana.billing@example.test"}]},
    {"pluginid": "10096", "name": "Timestamp Disclosure", "riskcode": "0", "instances": [{"uri": "http://host.docker.internal:3000/", "method": "GET"}]},
    {"pluginid": "10020", "name": "Missing Anti-clickjacking Header", "riskcode": "2",
     "instances": [{"uri": "https://cdn.example.com/x.js", "method": "GET"}]}]}]}


def ctx(tmp_path, url="http://localhost:3000", platform="darwin", headers=None, **caps):
    wd = tmp_path / "work"
    wd.mkdir(exist_ok=True)
    return LaneContext(repo=tmp_path, url=url, workdir=wd, caps=Caps(**caps), headers=headers or {}, platform=platform)


def fake(text, code=0):
    def runner(inv, workdir, timeout_s, max_bytes, which):
        runner.inv = inv
        out = workdir / ("stdout.out" if inv.output == "stdout" else inv.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text)
        return ToolRun(code, out)
    return runner


def test_both_lanes_are_registered_and_send_only_to_the_url():
    ms = registry.manifests()
    assert (ms["web"].tool, ms["web"].licence, ms["web"].max_rate, ms["web"].touches) == ("nuclei", "MIT", 20, "url")
    assert (ms["zap"].tool, ms["zap"].licence, ms["zap"].touches) == ("docker", "Apache-2.0", "url") and ms["zap"].max_rate is None
    assert "docker pull ghcr.io/zaproxy/zaproxy:stable" in ms["zap"].install and registry.registry_problems() == []


def test_nuclei_runs_capped_without_callbacks_or_downloads_and_keeps_header_values_off_the_command_line(tmp_path):
    c = ctx(tmp_path, headers={"x-vercel-protection-bypass": "tok-123456"}, rate_per_second=15)
    inv = web.prepare(c)
    assert inv.argv[:3] == ["nuclei", "-u", "http://localhost:3000"]
    for flag in ("-ni", "-duc", "-jsonl", "-silent"):
        assert flag in inv.argv
    assert inv.argv[inv.argv.index("-rl") + 1] == "15" and inv.argv[inv.argv.index("-etags") + 1] == web.EXCLUDED_TAGS
    assert inv.env == {"DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD": "true"}
    headers = Path(inv.argv[inv.argv.index("-H") + 1])
    assert stat.S_IMODE(headers.stat().st_mode) == 0o600 and "tok-123456" in headers.read_text() and "X-Prism-Test: true" in headers.read_text()
    assert "tok-123456" not in " ".join(inv.argv)


def test_nuclei_results_off_the_url_origin_are_dropped(tmp_path):
    text = (FX / "nuclei.jsonl").read_text() + "\nnot json\n" + json.dumps({"template-id": "x", "info": {"name": "y", "severity": "high"},
                                                                            "matched-at": "https://other.example.com/.env"}) + "\n"
    result = run_lane(web, ctx(tmp_path, url="https://app.example.com"), runner=fake(text), which=lambda n: "/usr/bin/nuclei", probe=lambda b, a: "3.4.0")
    assert result.state == "ran" and result.dropped == 1
    assert sorted(f.target for f in result.findings) == ["GET /.env", "GET /.git/config"]  # the info-level line is left out by engines/nuclei.py
    assert result.findings[0].severity == "critical" and all(f.confirmed == "tool-reported" for f in result.findings)
    elsewhere = run_lane(web, ctx(tmp_path, url="http://localhost:3000"), runner=fake(text), which=lambda n: "/usr/bin/nuclei", probe=lambda b, a: "3.4.0")
    assert elsewhere.findings == [] and elsewhere.dropped == 4


def test_zap_reaches_this_machine_the_way_docker_allows():
    assert zap.target_for("http://localhost:3000/app", "linux") == ("http://localhost:3000/app", ["--network", "host"])
    assert zap.target_for("http://127.0.0.1:3000/", "darwin") == ("http://host.docker.internal:3000/", [])
    assert zap.target_for("https://staging.example.com", "darwin") == ("https://staging.example.com", [])


def test_zap_runs_the_baseline_in_a_named_container_with_a_bounded_time(tmp_path):
    inv = zap.prepare(ctx(tmp_path, minutes_per_lane=5, headers={"x-bypass": "tok-123456"}))
    name = inv.argv[inv.argv.index("--name") + 1]
    assert inv.argv[:3] == ["docker", "run", "--rm"] and name.startswith("prism-zap-") and zap.IMAGE in inv.argv
    assert inv.argv[inv.argv.index("-t") + 1] == "http://host.docker.internal:3000"
    assert inv.argv[inv.argv.index("-m") + 1] == "1" and inv.argv[inv.argv.index("-T") + 1] == "4" and "-I" in inv.argv
    assert inv.output == "zap/zap.json" and inv.ok_codes == (0, 1, 2) and "pull" not in inv.argv
    assert "tok-123456" not in " ".join(inv.argv) and "X-Prism-Test" in " ".join(inv.argv)


def test_zap_cleanup_kills_the_named_container(tmp_path):
    inv = zap.prepare(ctx(tmp_path))
    assert inv.cleanup == ["docker", "kill", inv.argv[inv.argv.index("--name") + 1]]


def test_a_missing_image_or_stopped_docker_is_not_checked_and_never_pulled(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(zap, "CALL", lambda argv, **kw: calls.append(argv) or SimpleNamespace(returncode=1))
    result = run_lane(zap, ctx(tmp_path), runner=fake("{}"), which=lambda n: "/usr/bin/docker")
    assert result.state == "not_checked" and "docker pull ghcr.io/zaproxy/zaproxy:stable yourself; Prism never downloads it" in result.reason
    assert calls == [["/usr/bin/docker", "image", "inspect", zap.IMAGE]]

    def broken(argv, **kw):
        raise OSError("no daemon")
    monkeypatch.setattr(zap, "CALL", broken)
    assert run_lane(zap, ctx(tmp_path), runner=fake("{}"), which=lambda n: "/usr/bin/docker").state == "not_checked"


def test_zap_alerts_on_the_target_become_masked_tool_reported_findings(tmp_path, monkeypatch):
    monkeypatch.setattr(zap, "CALL", lambda argv, **kw: SimpleNamespace(returncode=0))
    result = run_lane(zap, ctx(tmp_path, headers={"x-bypass": "tok-123456"}), runner=fake(json.dumps(ZAP), code=2), which=lambda n: "/usr/bin/docker")
    assert result.state == "ran" and result.dropped == 1
    (f,) = result.findings
    assert (f.severity, f.target, f.confirmed) == ("medium", "GET /invoices", "tool-reported")
    assert f.title == "Content Security Policy (CSP) Header Not Set" and "<p>" not in f.fix and "ana.****" in f.evidence
    assert "without PRISM_HEADER" in result.note


def test_nuclei_runs_in_automatic_mode_so_it_finishes_inside_the_lane_time_cap(tmp_path):
    # Real nuclei 3.11.1 loads about 6,600 http templates; at Prism's 10 requests a second that never finished inside 5 minutes
    # against the sample app (the lane was NOT CHECKED). -as picks only the templates that match the technology it detects (6 seconds).
    inv = web.prepare(ctx(tmp_path))
    assert "-as" in inv.argv
    assert "automatic" in web.AUTO_NOTE and "technology" in web.AUTO_NOTE


def test_a_real_nuclei_3_11_1_record_becomes_one_tool_reported_finding(tmp_path):
    text = (FX / "nuclei_real_3_11_1.jsonl").read_text()
    result = run_lane(web, ctx(tmp_path, url="http://127.0.0.1:8012"), runner=fake(text), which=lambda n: "/usr/bin/nuclei", probe=lambda b, a: "3.11.1")
    assert result.state == "ran" and result.dropped == 0
    (f,) = result.findings
    assert (f.severity, f.target, f.confirmed, f.title) == ("medium", "GET /.git/config", "tool-reported", "Git Configuration - Detect")
    assert web.AUTO_NOTE in (result.note or "")
