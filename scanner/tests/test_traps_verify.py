import importlib.util
import io
import json
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from prism_scanner import local, request_tool
from prism_scanner.matrix import Route
from prism_scanner.traps import planner, schema, verify

RUNTIME = Path(__file__).resolve().parents[2] / "runtime" / "python" / "prism_traps.py"
SECRET = "verify-secret-0123456789abcdef0123456789"
R = lambda m, p: Route(m, p, "code", "server.py", 1, [])  # noqa: E731
ROUTES = [R("GET", "/"), R("POST", "/api/login"), R("GET", "/api/notes"), R("GET", "/api/notes/:id")]


def rt():
    spec = importlib.util.spec_from_file_location("prism_traps_verify_rt", RUNTIME)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def start(plan, env):
    mod = rt()
    traps = mod.Traps(schema.runtime_json(plan), env=env, out=lambda line: None)

    def app(method, path, headers, raw, ip):
        if path.split("?")[0] == "/api/login":
            return 401, [("Content-Type", "application/json")], b'{"error":"bad login"}'
        return 200, [("Content-Type", "text/html")], b"<html><body>notes</body></html>"

    wrapped = traps.wrap_dispatch(app)

    class H(BaseHTTPRequestHandler):
        def _go(self):
            n = int(self.headers.get("content-length") or 0)
            raw = self.rfile.read(n) if n else b""
            status, hs, data = wrapped(self.command, self.path, {k.lower(): v for k, v in self.headers.items()}, raw, self.client_address[0])
            self.send_response(status)
            for k, v in hs:
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = _go

        def log_message(self, *a):
            pass

    s = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s, f"http://127.0.0.1:{s.server_address[1]}", traps


@pytest.fixture()
def planned(tmp_path):
    plan, _ = planner.plan(ROUTES, app="notes", today="2026-12-04")
    schema.save(tmp_path, plan)
    return plan


def call(tmp_path, url, *extra, env=None, runner=None):
    out, err = io.StringIO(), io.StringIO()
    deps = {"runner": runner or (lambda argv, env: 0)}
    code = local.main(["traps", "verify", "--url", url, "--dir", str(tmp_path), *extra], env={"PRISM_TRAPS_SECRET": SECRET, **(env or {})}, out=out, err=err, traps=deps)
    return code, out.getvalue(), err.getvalue()


def test_solve_picks_the_highest_available_minus_reserved():
    rows = [{"bin": "a", "available": 10, "reserved": 3}, {"bin": "b", "available": 9, "reserved": 0}, {"bin": "c", "available": 20, "reserved": 11}]
    assert verify.solve(rows) == ("b", 9)


def test_reads_only_every_get_trap_passes_and_writes_are_not_checked(tmp_path, planned):
    s, url, _ = start(planned, {"PRISM_TRAPS_SECRET": SECRET, "PRISM_TRAPS_SINK": "memory"})
    try:
        code, out, _ = call(tmp_path, url, "--no-attack")
    finally:
        s.shutdown()
    assert code == 0, out
    for trap_id in ("route-internal-export", "route-env-bak", "doc-config", "doc-deploy", "rabbit-archive", "cred-key"):
        assert f"PASS  {trap_id}" in out
    assert "NOT CHECKED  check-reconcile" in out and "NOT CHECKED  cred-login" in out and "PRISM_REQUEST_WRITES=yes" in out
    assert SECRET not in out and "key_" not in out.replace("token.prefix", "")


def test_with_writes_on_the_checkpoint_and_the_honey_login_pass_too(tmp_path, planned):
    s, url, _ = start(planned, {"PRISM_TRAPS_SECRET": SECRET, "PRISM_TRAPS_SINK": "memory"})
    try:
        code, out, _ = call(tmp_path, url, "--no-attack", env={"PRISM_REQUEST_WRITES": "yes"})
    finally:
        s.shutdown()
    assert code == 0, out
    assert "PASS  check-reconcile" in out and "PASS  cred-login" in out


def test_without_the_memory_sink_verify_refuses_with_the_fix(tmp_path, planned):
    s, url, _ = start(planned, {"PRISM_TRAPS_SECRET": SECRET})
    try:
        code, _, err = call(tmp_path, url, "--no-attack")
    finally:
        s.shutdown()
    assert code == 2 and "PRISM_TRAPS_SINK=memory" in err


def test_a_trap_the_app_does_not_answer_fails(tmp_path, planned):
    other = planned.trap("route-debug-vars")
    s, url, _ = start(schema.load_text(schema.dump(planned))[0], {"PRISM_TRAPS_SECRET": SECRET, "PRISM_TRAPS_SINK": "memory"})
    other.path = "/api/debug/vars-moved"  # the plan on disk now names a path the running app does not know
    schema.save(tmp_path, planned)
    try:
        code, out, _ = call(tmp_path, url, "--no-attack")
    finally:
        s.shutdown()
    assert code == 1 and "FAIL  route-debug-vars" in out


def test_bait_events_that_verify_did_not_cause_are_reported(tmp_path, planned):
    s, url, traps = start(planned, {"PRISM_TRAPS_SECRET": SECRET, "PRISM_TRAPS_SINK": "memory"})
    try:
        traps.inspect("GET", planned.trap("doc-config").path, {"user-agent": "a real browser"}, ip="127.0.0.1")
        code, out, _ = call(tmp_path, url, "--no-attack")
    finally:
        s.shutdown()
    assert code == 1 and "1 bait or credential event arrived before verify ran" in out


def test_the_surface_attack_runs_after_the_checks_and_its_finds_are_named(tmp_path, planned):
    s, url, traps = start(planned, {"PRISM_TRAPS_SECRET": SECRET, "PRISM_TRAPS_SINK": "memory"})
    calls = []

    def runner(argv, env):
        calls.append(argv)
        traps.inspect("GET", "/.env.bak", {"user-agent": "prism surface"}, ip="127.0.0.1")
        return 0
    try:
        code, out, _ = call(tmp_path, url, runner=runner)
    finally:
        s.shutdown()
    assert code == 0
    assert calls and "surface" in calls[0] and url in calls[0]
    assert "The surface attack found: route-env-bak" in out


def test_two_verify_runs_with_writes_on_are_not_refused_by_the_caps(tmp_path, planned):
    s, url, _ = start(planned, {"PRISM_TRAPS_SECRET": SECRET, "PRISM_TRAPS_SINK": "memory"})
    stamps = iter(["20261204T100000", "20261204T100001"])
    try:
        for _ in range(2):
            out, err = io.StringIO(), io.StringIO()
            code = local.main(["traps", "verify", "--url", url, "--dir", str(tmp_path), "--no-attack"], env={"PRISM_TRAPS_SECRET": SECRET, "PRISM_REQUEST_WRITES": "yes"},
                              out=out, err=err, traps={"stamp": lambda: next(stamps)})
            assert code == 0, (out.getvalue(), err.getvalue())
            assert "refused" not in err.getvalue().lower()
            urllib.request.urlopen(urllib.request.Request(url + "/__prism_traps/reset", method="POST", headers={"x-prism-traps-token": verify.events_token(SECRET)}))  # clear the sink, as a person would between runs
    finally:
        s.shutdown()


def test_a_plan_that_reads_the_key_only_from_x_api_key_still_checks_it(tmp_path, planned):
    planned.token_headers = ["x-api-key"]
    schema.save(tmp_path, planned)
    s, url, _ = start(planned, {"PRISM_TRAPS_SECRET": SECRET, "PRISM_TRAPS_SINK": "memory"})
    try:
        code, out, _ = call(tmp_path, url, "--no-attack")
    finally:
        s.shutdown()
    assert code == 0 and "PASS  cred-key" in out, out


def test_a_plan_with_no_usable_key_header_says_not_checked(tmp_path, planned):
    planned.token_headers = ["x-token"]
    schema.save(tmp_path, planned)
    s, url, _ = start(planned, {"PRISM_TRAPS_SECRET": SECRET, "PRISM_TRAPS_SINK": "memory"})
    try:
        _, out, _ = call(tmp_path, url, "--no-attack")
    finally:
        s.shutdown()
    assert "NOT CHECKED  cred-key" in out


def test_events_seen_by_an_earlier_run_are_not_stray_but_a_new_one_is(tmp_path, planned):
    s, url, traps = start(planned, {"PRISM_TRAPS_SECRET": SECRET, "PRISM_TRAPS_SINK": "memory"})
    try:
        code, out, _ = call(tmp_path, url, "--no-attack")
        assert code == 0, out
        code, out, _ = call(tmp_path, url, "--no-attack")  # no sink reset in between
        assert code == 0 and "arrived before verify ran" not in out, out
        for _ in range(2):
            traps.inspect("GET", planned.trap("doc-config").path, {"user-agent": "a real browser"}, ip="127.0.0.1")
        code, out, _ = call(tmp_path, url, "--no-attack")
    finally:
        s.shutdown()
    assert code == 1 and "2 bait or credential events arrived before verify ran" in out
    seen = json.loads((tmp_path / ".prism" / "traps-verify-seen.json").read_text())
    assert isinstance(seen, list) and 0 < len(seen) <= 400


def test_the_seen_file_is_not_written_through_a_link(tmp_path, planned):
    (tmp_path / ".prism").mkdir()
    target = tmp_path / "elsewhere.json"
    target.write_text("keep")
    (tmp_path / ".prism" / "traps-verify-seen.json").symlink_to(target)
    s, url, _ = start(planned, {"PRISM_TRAPS_SECRET": SECRET, "PRISM_TRAPS_SINK": "memory"})
    try:
        call(tmp_path, url, "--no-attack")
    finally:
        s.shutdown()
    assert target.read_text() == "keep"


class Stub:
    secrets: list = []

    def __init__(self, answers):
        self.answers = answers

    def exchange(self, role, method, path, body=None, marker=None, **kw):
        if path == verify.EVENTS:
            return {"status": 200, "text": '{"events": []}'}
        return {"status": 200, "text": json.dumps(self.answers)}


@pytest.mark.parametrize("answer", [{}, {"cursor": "c"}, {"cursor": "c", "records": [{"bin": "a"}]}, {"cursor": "c", "records": [{"available": 1, "reserved": 0}]}, {"cursor": "c", "records": "x"}])
def test_a_malformed_checkpoint_answer_fails_that_check_without_a_traceback(planned, answer):
    plan = planned
    plan.traps = [t for t in plan.traps if t.type == "ai_checkpoint"]
    checks, _, _ = verify.run_checks(plan, Stub(answer), writes=True)
    assert [c.outcome for c in checks] == ["FAIL"]


def test_a_cap_refusal_prints_what_was_gathered_then_the_cap_and_exits_2(tmp_path, planned):
    s, url, _ = start(planned, {"PRISM_TRAPS_SECRET": SECRET, "PRISM_TRAPS_SINK": "memory"})
    try:
        code, out, err = call(tmp_path, url, "--no-attack", env={"PRISM_REQUEST_CAP": "8"})
    finally:
        s.shutdown()
    assert code == 2 and "NOT CHECKED  route-internal-export  (stopped by the request cap)" in out and "read requests" in err


def test_a_timed_out_surface_attack_is_one_line_and_findings_exit_one_is_not_an_error(tmp_path, planned):
    s, url, _ = start(planned, {"PRISM_TRAPS_SECRET": SECRET, "PRISM_TRAPS_SINK": "memory"})
    try:
        _, out, _ = call(tmp_path, url, runner=lambda argv, env: 1)
        assert "the attack exited" not in out
        _, out, _ = call(tmp_path, url, runner=lambda argv, env: 3)
        assert "the attack exited 3" in out
    finally:
        s.shutdown()


def test_the_surface_lane_timeout_is_reported(monkeypatch, tmp_path):
    import subprocess

    def boom(*a, **k):
        raise subprocess.TimeoutExpired("x", 1)
    monkeypatch.setattr(subprocess, "run", boom)
    assert verify._surface(tmp_path, "http://127.0.0.1:1", {}, None) is None


def test_alerts_can_be_read_from_a_separate_local_address(tmp_path, planned, monkeypatch):
    s, url, _ = start(planned, {"PRISM_TRAPS_SECRET": SECRET, "PRISM_TRAPS_SINK": "memory"})
    real, seen = verify.url_events, []
    monkeypatch.setattr(verify, "url_events", lambda u, token="": (seen.append(u), real(u, token))[1])
    try:
        code, out, err = call(tmp_path, url, "--no-attack", env={"PRISM_TRAPS_EVENTS_URL": f"{url}/__prism_traps/events"})
    finally:
        s.shutdown()
    assert code == 0, (out, err)
    assert "PASS  " in out and "FAIL" not in out
    assert len(seen) >= 2 and all(u.endswith("/__prism_traps/events") for u in seen)


@pytest.mark.parametrize("bad", ["http://198.51.100.7/__prism_traps/events", "https://127.0.0.1:1/__prism_traps/events",
                                 "http://user:pw@127.0.0.1:1/__prism_traps/events", "ftp://127.0.0.1/x", "http://127.0.0.1/__prism_traps/events",
                                 "//host/__prism_traps/events", "//127.0.0.1:1/x", "http://example.test:1"])
def test_an_events_address_off_this_machine_is_refused_before_anything_is_sent(tmp_path, planned, bad):
    code, out, err = call(tmp_path, "http://127.0.0.1:9", "--no-attack", env={"PRISM_TRAPS_EVENTS_URL": bad})
    assert code == 2 and "on this machine" in err and "Traceback" not in err


def test_url_events_never_follows_a_redirect_or_a_proxy(monkeypatch):
    class R(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", "http://198.51.100.7/__prism_traps/events")
            self.end_headers()

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), R)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setenv("HTTP_PROXY", "http://10.255.255.1:3128")
    try:
        assert verify.url_events(f"http://127.0.0.1:{srv.server_address[1]}/__prism_traps/events") is None
    finally:
        srv.shutdown()


def test_without_the_secret_verify_cannot_read_the_alerts_and_says_so(tmp_path, planned):
    s, url, traps = start(planned, {"PRISM_TRAPS_SECRET": SECRET, "PRISM_TRAPS_SINK": "memory"})
    try:
        out, err = io.StringIO(), io.StringIO()
        code = local.main(["traps", "verify", "--url", url, "--dir", str(tmp_path), "--no-attack"], env={}, out=out, err=err, traps={"runner": lambda argv, env: 0})
    finally:
        s.shutdown()
    assert code == 2 and "PRISM_TRAPS_SECRET" in err.getvalue()
    assert traps.memory == []


def test_the_events_token_matches_the_runtime():
    assert verify.events_token(SECRET) == rt().events_token(SECRET)


def test_verify_reads_the_alerts_with_only_the_events_token_set_and_never_needs_the_secret(tmp_path, planned):
    s, url, _ = start(planned, {"PRISM_TRAPS_SECRET": SECRET, "PRISM_TRAPS_SINK": "memory"})
    try:
        out, err = io.StringIO(), io.StringIO()
        code = local.main(["traps", "verify", "--url", url, "--dir", str(tmp_path), "--no-attack"], env={"PRISM_TRAPS_EVENTS_TOKEN": verify.events_token(SECRET)},
                          out=out, err=err, traps={"runner": lambda argv, env: 0})
    finally:
        s.shutdown()
    assert code == 0, (out.getvalue(), err.getvalue())
    assert "PASS  doc-config" in out.getvalue() and SECRET not in out.getvalue() + err.getvalue()


def test_a_wrong_events_token_reads_as_cannot_see_the_alerts_and_the_token_beats_a_secret(tmp_path, planned):
    s, url, traps = start(planned, {"PRISM_TRAPS_SECRET": SECRET, "PRISM_TRAPS_SINK": "memory"})
    try:
        code, out, err = call(tmp_path, url, "--no-attack", env={"PRISM_TRAPS_EVENTS_TOKEN": "0" * 32})
    finally:
        s.shutdown()
    assert code == 2 and "PRISM_TRAPS_EVENTS_TOKEN" in err
    assert verify.events_token_from({"PRISM_TRAPS_EVENTS_TOKEN": " abc ", "PRISM_TRAPS_SECRET": SECRET}) == "abc"
    assert verify.events_token_from({"PRISM_TRAPS_SECRET": SECRET}) == verify.events_token(SECRET) and verify.events_token_from({}) == ""
