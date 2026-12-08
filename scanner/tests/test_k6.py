import json
import subprocess
from pathlib import Path

import pytest

from snare_scanner.engines import k6


def r(url, method="GET", body=None, headers=None):
    return {"method": method, "url": url, "headers": headers or {}, "postData": body}


def test_risky_routes_and_other_hosts_are_removed():
    kept = k6.keep_for_load([
        r("https://app.example.com/api/cart"),
        r("https://app.example.com/api/signup", "POST", "{}"),
        r("https://app.example.com/api/invite/send", "POST", "{}"),
        r("https://auth.example.com/token", "POST", "{}"),
        r("https://tracker.other.net/collect"),
    ], {"app.example.com", "auth.example.com"})
    assert [x["url"] for x in kept] == ["https://app.example.com/api/cart", "https://auth.example.com/token"]


def test_the_har_holds_each_request_with_the_test_header():
    har = k6.to_har([r("https://app.example.com/api/cart", "POST", '{"sku":1}', {"content-type": "application/json"})])
    e = har["log"]["entries"][0]["request"]
    assert har["log"]["version"] == "1.2" and e["method"] == "POST" and e["url"] == "https://app.example.com/api/cart"
    assert {"name": "X-Snare-Test", "value": "true"} in e["headers"] and e["postData"]["text"] == '{"sku":1}'


def test_the_config_never_exceeds_the_caps_and_aborts_on_errors_or_slowness():
    cfg = k6.k6_config(5000, 60, max_users=50, max_minutes=3)
    assert max(s["target"] for s in cfg["stages"]) == 50
    total = sum(int(s["duration"].rstrip("s")) for s in cfg["stages"])
    assert total <= 180
    th = cfg["thresholds"]
    assert th["http_req_failed"][0] == {"threshold": "rate<0.05", "abortOnFail": True, "delayAbortEval": "10s"}
    assert th["http_req_duration"][0]["threshold"] == "p(95)<5000" and th["http_req_duration"][0]["abortOnFail"] is True


def test_the_script_loses_its_options_and_writes_a_summary():
    text = 'import http from "k6/http";\nexport const options = {\n  maxRedirects: 4,\n};\nexport default function main() {\n  http.get("https://app.example.com/");\n}\n'
    out = k6.prepare_script(text)
    assert "export const options" not in out and "handleSummary" in out and "summary.json" in out


SUMMARY_HOLDS = {"metrics": {"http_req_duration": {"values": {"p(95)": 640.2, "med": 210.0}}, "http_req_failed": {"values": {"rate": 0.004}},
                             "http_reqs": {"values": {"count": 9120, "rate": 50.6}}, "vus_max": {"values": {"max": 50}}}}
SUMMARY_BREAKS = {"metrics": {"http_req_duration": {"values": {"p(95)": 6100.0, "med": 1900.0}}, "http_req_failed": {"values": {"rate": 0.12}},
                              "http_reqs": {"values": {"count": 1400, "rate": 30.1}}, "vus_max": {"values": {"max": 18}}},
                  "root_group": {}, "state": {"testRunDurationMs": 40000}}


def test_summaries_read_as_holds_or_breaks():
    h = k6.parse_summary(SUMMARY_HOLDS, users=50)
    assert h == {"verdict": "holds", "max_users": 50, "p95_ms": 640, "p50_ms": 210, "error_rate": 0.004, "requests": 9120, "rps": 50.6}
    b = k6.parse_summary(SUMMARY_BREAKS, users=50)
    assert b["verdict"] == "breaks" and b["max_users"] == 18


def test_a_break_below_the_goal_is_a_finding():
    check = {"id": "c9", "sentence": "Checkout still works with 50 people at once", "users": 50}
    f = k6.load_finding(check, k6.parse_summary(SUMMARY_BREAKS, 50))
    assert f.lane == "load" and f.severity == "high" and "18" in f.title
    assert k6.load_finding(check, k6.parse_summary(SUMMARY_HOLDS, 50)) is None
    late = k6.parse_summary({**SUMMARY_BREAKS, "metrics": {**SUMMARY_BREAKS["metrics"], "vus_max": {"values": {"max": 40}}}}, 50)
    assert k6.load_finding(check, late).severity == "medium"


def test_run_converts_runs_and_reads_the_summary(tmp_path):
    calls = []

    def fake(cmd, **kw):
        calls.append(cmd)
        if cmd[:2] == ["npx", "har-to-k6"]:
            Path(cmd[cmd.index("-o") + 1]).write_text('import http from "k6/http";\nexport default function main() { http.get("https://app.example.com/"); }\n')
        if cmd[0] == "k6":
            (tmp_path / "summary.json").write_text(json.dumps(SUMMARY_HOLDS))
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    out = k6.run([r("https://app.example.com/api/cart")], {"app.example.com"}, 50, 3, tmp_path, run_cmd=fake)
    assert out["verdict"] == "holds"
    assert calls[1][:2] == ["k6", "run"] and "--config" in calls[1] and "--no-usage-report" in calls[1]


def test_run_reports_a_plain_error_when_k6_is_missing(tmp_path):
    def missing(cmd, **kw):
        raise FileNotFoundError(cmd[0])

    with pytest.raises(RuntimeError) as e:
        k6.run([r("https://app.example.com/")], {"app.example.com"}, 5, 1, tmp_path, run_cmd=missing)
    assert str(e.value) == "The load test did not run."


def test_breaks_reports_the_peak_people_not_the_allocated_cap():
    data = {"metrics": {**SUMMARY_BREAKS["metrics"], "vus": {"values": {"max": 12}}, "vus_max": {"values": {"max": 50}}}}
    assert k6.parse_summary(data, users=50)["max_users"] == 12


def test_sign_in_failures_do_not_decide_the_verdict():
    target = ["https://app.example.com/api/cart"]
    cfg = k6.k6_config(50, 3, 50, 3, target_urls=target)
    assert "http_req_failed{name:https://app.example.com/api/cart}" in cfg["thresholds"] and "http_req_failed" not in cfg["thresholds"]
    data = {"metrics": {"http_req_failed": {"values": {"rate": 0.4}}, "http_req_failed{name:https://app.example.com/api/cart}": {"values": {"rate": 0.0}},
                        "http_req_duration": {"values": {"p(95)": 300, "med": 100}},
                        "http_req_duration{name:https://app.example.com/api/cart}": {"values": {"p(95)": 300, "med": 100}},
                        "http_reqs": {"values": {"count": 10, "rate": 1}}, "vus": {"values": {"max": 50}}}}
    s = k6.parse_summary(data, users=50, target_urls=target)
    assert s["verdict"] == "holds" and s["error_rate"] == 0.0


def test_more_risky_routes_are_removed_including_by_query():
    kept = k6.keep_for_load([r("https://app.example.com/v1/client/sign_ups", "POST"), r("https://app.example.com/auth/v1/recover", "POST"),
                             r("https://app.example.com/auth/v1/resend", "POST"), r("https://app.example.com/forgot-password", "POST"),
                             r("https://app.example.com/api/action?op=send_email", "POST"), r("https://app.example.com/api/cart")], {"app.example.com"})
    assert [x["url"] for x in kept] == ["https://app.example.com/api/cart"]
