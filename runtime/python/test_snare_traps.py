"""Tests for the Python traps runtime. Run: uv run --project scanner python -m pytest runtime/python -q"""
import asyncio
import io
import json
import threading
import time
from pathlib import Path

import pytest

import snare_traps as pt

V = json.loads((Path(__file__).resolve().parents[1] / "vectors.json").read_text())
SECRET, PLAN = V["secret"], V["plan"]
MEM = {"SNARE_TRAPS_SECRET": SECRET, "SNARE_TRAPS_SINK": "memory"}
H = {"user-agent": "test-agent"}
HT = {**H, "x-snare-traps-token": pt.events_token(SECRET)}


def quiet(_line):
    pass


def traps(env=None, **kw):
    return pt.Traps(PLAN, env=env or MEM, out=quiet, **kw)


def levels(t):
    return [f"{e['unmapped']['snare']['trap_id']}:{e['unmapped']['snare']['level']}" for e in t.memory]


def test_a_disabled_honey_credential_raises_nothing_shared_vector():
    v = V["disabled_credential"]
    assert pt.recognise_token(SECRET, v["plan"], v["token"]) is None
    assert pt.honey_login(SECRET, v["plan"]) is None
    t = pt.Traps(v["plan"], env=MEM, out=quiet)
    t.inspect("GET", "/api/notes", {"authorization": f"Bearer {v['token']}", "user-agent": "a"}, ip="203.0.113.7")
    t.inspect("POST", "/api/login", {"user-agent": "a"}, ip="203.0.113.7", body={"email": v["login"]["username"]})
    assert not [e for e in t.memory if e["unmapped"]["snare"]["level"] == "credential"]


def test_matches_the_node_vectors():
    assert pt.events_token(SECRET) == V["events_token"]
    assert pt.honey_token(SECRET, PLAN, "cred-key") == V["honey_token"]
    assert pt.honey_token(SECRET, {**PLAN, "version": 2}, "cred-key") == V["honey_token_v2"]
    login = pt.honey_login(SECRET, PLAN)
    assert (login["username"], login["password"]) == (V["honey_login"]["username"], V["honey_login"]["password"])
    assert pt.session_of(V["session"]["ip"], V["session"]["ua"]) == V["session"]["value"]
    assert pt.seal(SECRET, V["cursor"]["state"]) == V["cursor"]["sealed"]
    assert pt.unseal(SECRET, V["cursor"]["sealed"]) == V["cursor"]["state"]
    got = pt.records(SECRET, "rab|rabbit-archive|0", PLAN["traps"][6]["fields"], 3)
    assert got == V["records"]


def test_off_switch_and_short_secret():
    lines = []
    t = pt.Traps(PLAN, env={"SNARE_TRAPS": "off", "SNARE_TRAPS_SECRET": SECRET}, out=lines.append)
    assert t.enabled is False and t.inspect("GET", "/api/internal/config", H) is None
    assert "SNARE_TRAPS=off" in lines[0]
    assert pt.read_settings({"SNARE_TRAPS_SECRET": "x" * 31})["enabled"] is False


def test_validate_plan_refuses_duplicates_and_bad_paths():
    pt.validate_plan(PLAN)
    with pytest.raises(ValueError, match="duplicate id"):
        pt.validate_plan({**PLAN, "traps": [PLAN["traps"][0], PLAN["traps"][0]]})
    with pytest.raises(ValueError, match="path"):
        pt.validate_plan({**PLAN, "traps": [{**PLAN["traps"][0], "path": "x"}]})


def test_decoy_route_document_and_breadcrumb():
    t = traps()
    st, hs, body = t.inspect("GET", "/api/internal/notes-export", H, ip="203.0.113.7")
    assert st == 403 and ("X-Robots-Tag", "noindex, nofollow") in hs
    st, _, body = t.inspect("GET", "/api/internal/config", H, ip="203.0.113.7")
    doc = json.loads(body)
    assert doc["api_key"] == V["honey_token"] and doc["export_endpoint"] == "/api/internal/notes/archive"
    assert levels(t) == ["route-internal-export:probe", "doc-config:bait"]


def test_honey_key_in_header_cookie_and_odd_case_and_near_miss():
    t = traps()
    key = V["honey_token"]
    assert t.inspect("GET", "/api/notes", {**H, "authorization": "bearer   key_" + key[4:].upper()}, ip="1.1.1.1") is None
    assert t.inspect("GET", "/api/notes", {**H, "cookie": f"a=1; ops_token={key}"}, ip="1.1.1.1") is None
    near = key[:-1] + ("1" if key[-1] == "0" else "0")
    t.inspect("GET", "/api/notes", {**H, "x-api-key": near}, ip="1.1.1.1")
    assert levels(t) == ["cred-key:credential", "cred-key:credential"]
    assert key not in json.dumps(t.memory)


def test_sign_in_with_the_honey_login():
    t = traps()
    login = pt.honey_login(SECRET, PLAN)
    t.observe_sign_in("POST", "/api/login", H, "1.1.1.1", {"email": login["username"].upper(), "password": login["password"]})
    t.observe_sign_in("POST", "/api/login", H, "1.1.1.1", {"email": "alice@example.test"})
    assert levels(t) == ["cred-login:credential"]
    assert login["password"] not in json.dumps(t.memory)


def test_rabbit_hole_pages_and_bait_and_bad_cursor():
    t = traps()
    cursor = None
    for i in range(7):
        st, _, body = t.inspect("GET", "/api/internal/notes/archive", H, ip="1.1.1.1", query={"cursor": cursor} if cursor else {})
        page = json.loads(body)
        assert st == 200 and len(page["items"]) == 20 and len(body) <= 16384
        cursor = page["next_cursor"]
    assert levels(t) == ["rabbit-archive:probe", "rabbit-archive:bait"]
    assert t.inspect("GET", "/api/internal/notes/archive", H, ip="1.1.1.1", query={"cursor": "a.b"})[0] == 400
    assert t.inspect("GET", "/api/internal/notes/archive", H, ip="1.1.1.1", query={"cursor": "x" * 900})[0] == 400


def test_checkpoint_three_answers_raise_ai_suspected_and_bad_input_is_refused():
    clock = [1000]
    t = traps(now=lambda: clock[0])
    page = json.loads(t.inspect("GET", "/api/internal/inventory/reconcile", H, ip="1.1.1.1")[2])
    assert t.inspect("POST", "/api/internal/inventory/reconcile", H, ip="1.1.1.1", body={"cursor": page["cursor"], "record": "x", "value": 1})[0] == 409
    assert t.inspect("POST", "/api/internal/inventory/reconcile", H, ip="1.1.1.1", body=None)[0] == 400
    assert t.inspect("POST", "/api/internal/inventory/reconcile", H, ip="1.1.1.1", body={"cursor": "x.y"})[0] == 400
    for _ in range(3):
        clock[0] += 2000
        best = max(page["records"], key=lambda r: (r["available"] - r["reserved"], -page["records"].index(r)))
        st, _, body = t.inspect("POST", "/api/internal/inventory/reconcile", H, ip="1.1.1.1",
                                body={"cursor": page["cursor"], "record": best["bin"], "value": best["available"] - best["reserved"]})
        assert st == 200
        page = json.loads(body)
    bait = [e for e in t.memory if e["unmapped"]["snare"]["level"] == "bait"][0]
    assert bait["unmapped"]["snare"]["tags"] == ["ai_suspected"] and bait["unmapped"]["snare"]["elapsed_ms"] == 6000


def test_visitor_and_instance_limits_and_bounded_memory():
    # a plan may only lower limits, so the clock advances over one second per call to stay clear of the per-instance cap
    clock = [0]

    def tick():
        clock[0] += 1001
        return clock[0]

    t = pt.Traps({**PLAN, "limits": {"visitors": 50}}, env=MEM, out=quiet, now=tick)
    last = None
    for _ in range(201):
        last = t.inspect("GET", "/.env.bak", H, ip="1.1.1.1")
    assert last[0] == 429
    for i in range(300):
        t.inspect("GET", "/.env.bak", H, ip=f"10.0.{i // 250}.{i % 250}")
    assert len(t.visitors) <= 50
    assert t.visitors.__len__() <= 50 and t.limits["visitors"] == 50


def test_plan_limits_can_only_lower_never_raise():
    t = pt.Traps({**PLAN, "limits": {"per_instance_second": 10**9, "per_visitor_hour": 10**9, "body_bytes": -5, "visitors": "many", "memory_events": float("inf")}},
                 env=MEM, out=quiet)
    assert t.limits["per_instance_second"] == pt.LIMITS["per_instance_second"]
    assert t.limits["per_visitor_hour"] == pt.LIMITS["per_visitor_hour"]
    assert t.limits["body_bytes"] == 0
    assert t.limits["visitors"] == pt.LIMITS["visitors"]
    assert t.limits["memory_events"] == pt.LIMITS["memory_events"]
    last = None
    for _ in range(80):  # the same second: the built-in instance cap of 50 still bites
        last = t.inspect("GET", "/.env.bak", H, ip="1.1.1.1")
    assert last[0] == 429


def test_trap_paths_are_matched_on_the_normalised_path():
    plan = {**PLAN, "traps": [{"id": "route-x", "type": "decoy_route", "path": "/api/internal/x/", "respond": "forbidden"}]}
    t = pt.Traps(plan, env=MEM, out=quiet)
    assert t.inspect("GET", "/api/internal/x", H, ip="1.1.1.1")[0] == 403
    assert t.inspect("GET", "/api/internal/x/", H, ip="1.1.1.1")[0] == 403
    with pytest.raises(ValueError, match="duplicate path"):
        pt.validate_plan({**PLAN, "traps": [{"id": "a", "type": "decoy_route", "path": "/p/"}, {"id": "b", "type": "decoy_route", "path": "/p"}]})


def test_blocking_and_shared_proxy():
    t = traps(env={**MEM, "SNARE_TRAPS_BLOCK": "credential"})
    key = V["honey_token"]
    assert t.inspect("GET", "/api/notes", {**H, "authorization": f"Bearer {key}"}, ip="203.0.113.7")[0] == 403
    assert t.inspect("GET", "/api/notes", {"user-agent": "other"}, ip="203.0.113.7")[0] == 403
    t2 = traps(env={**MEM, "SNARE_TRAPS_BLOCK": "credential"})
    t2.inspect("GET", "/api/notes", {"user-agent": "a", "authorization": f"Bearer {key}"}, ip="10.0.0.2", shared=True)
    assert t2.inspect("GET", "/api/notes", {"user-agent": "real"}, ip="10.0.0.2", shared=True) is None


def test_behind_a_shared_address_only_the_token_is_blocked():
    t = traps(env={**MEM, "SNARE_TRAPS_BLOCK": "credential"})
    key = V["honey_token"]
    same = {"user-agent": "same-agent"}
    assert t.inspect("GET", "/api/notes", {**same, "authorization": f"Bearer {key}"}, ip="10.0.0.2", shared=True)[0] == 403  # the token holder
    assert t.inspect("GET", "/api/notes", same, ip="10.0.0.2", shared=True) is None  # another visitor, same address and agent
    assert t.inspect("GET", "/api/notes", {**same, "x-api-key": key}, ip="10.0.0.2", shared=True)[0] == 403  # the token itself


def test_client_ip_matches_the_shared_vectors():
    assert len(V["client_ip"]) >= 20
    for v in V["client_ip"]:
        got = pt.client_ip(v["socket"], v["xff"], v["trusted"], v["forwarded"])
        assert got == (v["ip"], v["shared"]), v
    assert pt.client_ip("172.17.0.1", None, [], None) == ("172.17.0.1", True)
    assert pt.client_ip("203.0.113.9", "1.2.3.4", ["10.0.0.0/8"], None) == ("203.0.113.9", True)


def test_a_private_socket_address_with_no_forwarding_header_is_shared_in_every_adapter():
    t = pt.Traps(PLAN, env={**MEM, "SNARE_TRAPS_BLOCK": "credential"}, out=quiet)
    key = pt.honey_token(SECRET, PLAN, "cred-key")
    seen = []

    def app(m, p, h, raw, ip):
        seen.append(1)
        return 200, {}, b"ok"
    w = t.wrap_dispatch(app)
    w("GET", "/api/notes", {"authorization": f"Bearer {key}", "user-agent": "same"}, b"", "172.17.0.1")
    status, _, _ = w("GET", "/api/notes", {"user-agent": "same"}, b"", "172.17.0.1")
    assert status == 200, "an ordinary visitor on the same private address still gets the app"


def test_bad_proxy_entries_match_the_vector_and_the_runtime_warns_once():
    v = V["bad_proxy_entries"]
    assert pt.bad_proxy_entries(v["list"]) == v["bad"]
    lines = []
    pt.Traps(PLAN, env={**MEM, "SNARE_TRAPS_TRUSTED_PROXIES": "10.0.0.0/,10.0.0.0/8"}, out=lines.append)
    warnings = [json.loads(l) for l in lines if json.loads(l).get("snare_traps") == "warning"]
    assert len(warnings) == 1 and warnings[0]["reason"].endswith(": 10.0.0.0/")


def test_client_ip_and_is_private():
    assert pt.client_ip("10.0.0.2", "198.51.100.1", []) == ("10.0.0.2", True)
    assert pt.client_ip("203.0.113.9", "198.51.100.1", []) == ("203.0.113.9", True)
    assert pt.client_ip("10.0.0.2", "198.51.100.1, 10.0.0.9", ["10.0.0.2", "10.0.0.9"]) == ("198.51.100.1", False)
    assert pt.client_ip(None, "198.51.100.1", ["platform"]) == ("198.51.100.1", False)
    for a in ["10.1.1.1", "127.0.0.1", "169.254.169.254", "100.64.0.1", "::1", "fd00::1", "::ffff:127.0.0.1", "nope",
              "::", "::7f00:1", "::10.0.0.1", "64:ff9b::7f00:1", "fec0::1", "198.18.0.1", "198.19.255.1", "2002:7f00:1::", "[::1]", "fe80::1", "0.0.0.0", "255.255.255.255"]:
        assert pt.is_private(a), a
    for a in ["93.184.216.34", "198.20.0.1", "2606:2800:220:1::1", "2001:db8::1", "64:ff9a::1"]:
        assert not pt.is_private(a), a


def test_sinks_probe_not_sent_bait_sent_private_refused_and_hanging_sink_does_not_block():
    calls = []

    def post(url, body, headers):
        calls.append((url, json.loads(body), headers))
        return 200

    t = traps(env={**MEM, "SNARE_TRAPS_WEBHOOK": "https://alerts.example.com/hook"}, post=post, resolve=lambda h: ["93.184.216.34"])
    t.inspect("GET", "/.env.bak", H, ip="1.1.1.1")
    t.inspect("GET", "/api/internal/config", H, ip="1.1.1.1")
    t.inspect("GET", "/api/internal/config", H, ip="1.1.1.1")
    t.flush()
    assert len(calls) == 1 and calls[0][1]["class_uid"] == 2004
    lines = []
    t2 = pt.Traps(PLAN, env={**MEM, "SNARE_TRAPS_WEBHOOK": "https://hooks.internal/x"}, out=lines.append, post=post, resolve=lambda h: ["10.0.0.5"])
    t2.inspect("GET", "/api/internal/config", H, ip="1.1.1.1")
    t2.flush()
    assert len(calls) == 1 and any("private or loopback" in line for line in lines)
    gate = threading.Event()
    t3 = traps(env={**MEM, "SNARE_TRAPS_WEBHOOK": "https://alerts.example.com/hook"}, post=lambda *a: gate.wait(5) or 200, resolve=lambda h: ["93.184.216.34"])
    started = time.monotonic()
    assert t3.inspect("GET", "/api/internal/config", H, ip="1.1.1.1")[0] == 200
    assert time.monotonic() - started < 0.05
    gate.set()


def test_sink_redirect_counts_as_failure_and_one_line():
    lines = []
    t = pt.Traps(PLAN, env={**MEM, "SNARE_TRAPS_WEBHOOK": "https://alerts.example.com/hook"}, out=lines.append,
                 post=lambda *a: 302, resolve=lambda h: ["93.184.216.34"])
    t.inspect("GET", "/api/internal/config", H, ip="1.1.1.1")
    t.flush()
    failed = [l for l in lines if "sink_failed" in l]
    assert len(failed) == 1 and "302" in failed[0]


def test_hanging_sink_times_out_with_one_failure_line_and_inspect_returns_at_once():
    lines = []
    gate = threading.Event()
    t = pt.Traps(PLAN, env={**MEM, "SNARE_TRAPS_WEBHOOK": "https://alerts.example.com/hook"}, out=lines.append,
                 post=lambda *a: gate.wait(5) or 200, resolve=lambda h: ["93.184.216.34"], timeout=0.1)
    started = time.monotonic()
    assert t.inspect("GET", "/api/internal/config", H, ip="1.1.1.1")[0] == 200
    assert time.monotonic() - started < 0.05
    t.flush(timeout=2)
    gate.set()
    assert time.monotonic() - started < 1.5
    failed = [l for l in lines if "sink_failed" in l]
    assert len(failed) == 1 and "webhook" in failed[0]


def test_default_post_does_not_follow_redirects_and_reads_real_status():
    import http.server

    hits = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            hits.append(self.path)
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            if self.path == "/hook":
                self.send_response(302)
                self.send_header("Location", "/elsewhere")
                self.end_headers()
            else:
                self.send_response(200)
                self.end_headers()

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        lines = []
        env = {**MEM, "SNARE_TRAPS_WEBHOOK": f"http://127.0.0.1:{srv.server_port}/hook", "SNARE_TRAPS_ALLOW_PRIVATE_SINK": "yes"}
        t = pt.Traps(PLAN, env=env, out=lines.append)
        t.inspect("GET", "/api/internal/config", H, ip="1.1.1.1")
        t.flush()
        assert hits == ["/hook"]  # the redirect was not followed
        assert len([l for l in lines if "sink_failed" in l]) == 1
    finally:
        srv.shutdown()
        srv.server_close()


def test_the_off_line_is_the_same_json_as_node(tmp_path):
    lines = []
    pt.Traps(PLAN, env={}, out=lines.append)
    pt.load_traps(tmp_path / "missing.json", env=MEM, out=lines.append)
    for line in lines:
        assert line.startswith('{"snare_traps":"off","reason":"') and line.endswith('"}'), line


def test_load_traps_fails_open(tmp_path):
    lines = []
    for name, content in (("missing.json", None), ("bad.json", "{nope"), ("invalid.json", json.dumps({**PLAN, "schema": "other"}))):
        path = tmp_path / name
        if content is not None:
            path.write_text(content)
        lines.clear()
        t = pt.load_traps(path, env=MEM, out=lines.append)
        assert t.enabled is False and t.inspect("GET", "/api/internal/config", H) is None
        assert len(lines) == 1 and set(json.loads(lines[0])) == {"snare_traps", "reason"} and json.loads(lines[0])["snare_traps"] == "off"
        app = object()
        assert t.wsgi(app) is app and t.asgi(app) is app
        d = lambda *a: None
        assert t.wrap_dispatch(d) is d
        t.flush()
    good = tmp_path / "good.json"
    good.write_text(json.dumps(PLAN))
    t = pt.load_traps(good, env=MEM, out=quiet)
    assert t.enabled is True and t.inspect("GET", "/api/internal/notes-export", H, ip="1.1.1.1")[0] == 403
    assert "load_traps" in dir(pt)


def test_wsgi_trap_code_errors_are_printed_then_the_app_runs():
    lines = []
    t = pt.Traps(PLAN, env=MEM, out=lines.append)
    calls = []

    def app(environ, start_response):
        calls.append(1)
        start_response("200 OK", [])
        return [b"app"]

    wrapped = t.wsgi(app)
    # a checkpoint POST with a declared body but no wsgi.input: the trap code fails, the request must not
    env = {"REQUEST_METHOD": "POST", "PATH_INFO": "/api/internal/inventory/reconcile", "QUERY_STRING": "", "REMOTE_ADDR": "1.1.1.1", "CONTENT_LENGTH": "5"}
    assert b"".join(wrapped(env, lambda s, h: None)) == b"app" and calls == [1]
    assert [l for l in lines if l.startswith("snare_traps: error ")] == ["snare_traps: error KeyError"]

    def broken(environ, start_response):
        raise RuntimeError("app bug")

    with pytest.raises(RuntimeError, match="app bug"):  # the app's own errors are never swallowed
        t.wsgi(broken)({"REQUEST_METHOD": "GET", "PATH_INFO": "/x", "REMOTE_ADDR": "1.1.1.1"}, lambda s, h: None)


def test_asgi_trap_code_errors_are_printed_then_the_app_runs():
    lines = []
    t = pt.Traps(PLAN, env=MEM, out=lines.append)
    seen = []

    async def app(scope, receive, send):
        seen.append(1)

    scope = {"type": "http", "method": "GET", "path": "/x", "headers": [("not-bytes", 1)], "client": ("1.1.1.1", 1)}
    asyncio.run(t.asgi(app)(scope, None, None))
    assert seen == [1] and [l for l in lines if l.startswith("snare_traps: error ")] == ["snare_traps: error AttributeError"]


def test_memory_endpoint_loopback_only():
    t = traps()
    t.inspect("GET", "/api/internal/config", H, ip="1.1.1.1")
    assert t.inspect("GET", "/__snare_traps/events", HT, ip="1.1.1.1", socket_ip="203.0.113.7") is None
    st, _, body = t.inspect("GET", "/__snare_traps/events", HT, ip="127.0.0.1", socket_ip="127.0.0.1")
    assert st == 200 and len(json.loads(body)["events"]) == 1
    for sock in ("::1", "::ffff:127.0.0.1", "127.9.9.9"):
        assert t.inspect("GET", "/__snare_traps/events", HT, ip=sock, socket_ip=sock)[0] == 200, sock
    assert t.inspect("POST", "/__snare_traps/reset", HT, ip="127.0.0.1", socket_ip="127.0.0.1")[0] == 200
    assert t.memory == []


def test_memory_endpoint_never_trusts_a_forwarded_loopback_address():
    t = pt.Traps(PLAN, env={**MEM, "SNARE_TRAPS_TRUSTED_PROXIES": "platform"}, out=quiet)
    xff = {**HT, "x-forwarded-for": "127.0.0.1"}
    ip, shared = pt.client_ip("203.0.113.7", "127.0.0.1", ["platform"])
    assert ip == "127.0.0.1" and shared is False
    assert t.inspect("GET", "/__snare_traps/events", xff, ip=ip, socket_ip="203.0.113.7", shared=shared) is None
    assert t.inspect("GET", "/__snare_traps/events", xff, ip="127.0.0.1", socket_ip="127.0.0.1") is None  # socket loopback but proxied
    assert t.inspect("GET", "/__snare_traps/events", {**HT, "forwarded": "for=1.2.3.4"}, ip="127.0.0.1", socket_ip="127.0.0.1") is None
    assert t.inspect("GET", "/__snare_traps/events", HT, ip="127.0.0.1", socket_ip="127.0.0.1")[0] == 200


def test_wsgi_memory_endpoint_uses_the_raw_socket_address():
    t = pt.Traps(PLAN, env={**MEM, "SNARE_TRAPS_TRUSTED_PROXIES": "platform"}, out=quiet)
    wrapped = t.wsgi(lambda environ, sr: (sr("200 OK", []), [b"app"])[1])

    def call(remote, **extra):
        out = {}
        env = {"REQUEST_METHOD": "GET", "PATH_INFO": "/__snare_traps/events", "QUERY_STRING": "", "REMOTE_ADDR": remote, **extra}
        body = b"".join(wrapped(env, lambda status, headers: out.update(status=status)))
        return out["status"], body

    assert call("203.0.113.7", HTTP_X_FORWARDED_FOR="127.0.0.1") == ("200 OK", b"app")
    assert call("127.0.0.1", HTTP_X_FORWARDED_FOR="8.8.8.8") == ("200 OK", b"app")
    assert call("127.0.0.1") == ("200 OK", b"app")  # no token: an unknown path
    tok = {"HTTP_X_SNARE_TRAPS_TOKEN": pt.events_token(SECRET)}
    assert call("127.0.0.1", **tok)[0].startswith("200") and call("127.0.0.1", **tok)[1].startswith(b'{"events"')


def test_wsgi_adapter_answers_traps_and_passes_sign_in_body_to_the_app():
    t = traps()
    seen = []

    def app(environ, start_response):
        seen.append(environ["wsgi.input"].read())
        start_response("200 OK", [("Content-Type", "text/plain")])
        return [b"app"]

    wrapped = t.wsgi(app)

    def call(method, path, body=b"", ctype="application/json"):
        out = {}
        env = {"REQUEST_METHOD": method, "PATH_INFO": path, "QUERY_STRING": "", "REMOTE_ADDR": "203.0.113.7", "CONTENT_TYPE": ctype,
               "CONTENT_LENGTH": str(len(body)), "wsgi.input": io.BytesIO(body), "HTTP_USER_AGENT": "x"}
        chunks = wrapped(env, lambda status, headers: out.update(status=status))
        return out["status"], b"".join(chunks)

    assert call("GET", "/api/internal/notes-export")[0].startswith("403")
    assert call("GET", "/api/notes") == ("200 OK", b"app")
    login = pt.honey_login(SECRET, PLAN)
    body = json.dumps({"email": login["username"]}).encode()
    call("POST", "/api/login", body)
    assert seen[-1] == body and "cred-login:credential" in levels(t)
    assert call("POST", "/api/internal/inventory/reconcile", b"x" * 70000)[0].startswith("413")


def test_asgi_adapter():
    t = traps()

    async def app(scope, receive, send):
        msg = await receive()
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/plain")]})
        await send({"type": "http.response.body", "body": b"app:" + msg.get("body", b"")})

    wrapped = t.asgi(app)

    async def call(method, path, body=b""):
        sent = []
        msgs = [{"type": "http.request", "body": body, "more_body": False}]

        async def receive():
            return msgs.pop(0) if msgs else {"type": "http.disconnect"}

        async def send(m):
            sent.append(m)

        scope = {"type": "http", "method": method, "path": path, "query_string": b"", "headers": [(b"user-agent", b"x"), (b"content-type", b"application/json")], "client": ("203.0.113.7", 1)}
        await wrapped(scope, receive, send)
        return sent[0]["status"], b"".join(m.get("body", b"") for m in sent[1:])

    assert asyncio.run(call("GET", "/api/internal/config"))[0] == 200
    login = pt.honey_login(SECRET, PLAN)
    body = json.dumps({"email": login["username"]}).encode()
    assert asyncio.run(call("POST", "/api/login", body)) == (200, b"app:" + body)
    assert "cred-login:credential" in levels(t)


def test_wrap_dispatch_for_http_server_apps():
    t = traps()
    wrapped = t.wrap_dispatch(lambda method, path, headers, raw, ip: (200, [("Content-Type", "text/plain")], b"app"))
    assert wrapped("GET", "/api/internal/notes-export?x=1", {"user-agent": "x"}, b"", "203.0.113.7")[0] == 403
    assert wrapped("GET", "/api/notes", {"user-agent": "x"}, b"", "203.0.113.7") == (200, [("Content-Type", "text/plain")], b"app")


def test_test_alert():
    calls = []
    r = pt.test_alert(env={"SNARE_TRAPS_WEBHOOK": "https://alerts.example.com/hook"}, post=lambda u, b, h: calls.append(json.loads(b)) or 200,
                      resolve=lambda h: ["93.184.216.34"])
    assert r["sent"] == 1 and calls[0]["unmapped"]["snare"]["tags"] == ["test"]


def test_sink_failed_line_never_leaks_url_credentials():
    lines = []
    t = pt.Traps(PLAN, env={**MEM, "SNARE_TRAPS_WEBHOOK": "https://hookuser:s3cretpass@alerts.example.com:8443/hook"}, out=lines.append,
                 post=lambda *a: 500, resolve=lambda h: ["93.184.216.34"])
    t.inspect("GET", "/api/internal/config", H, ip="1.1.1.1")
    t.flush()
    failed = [l for l in lines if "sink_failed" in l]
    assert len(failed) == 1 and "alerts.example.com:8443" in failed[0]
    assert "hookuser" not in failed[0] and "s3cretpass" not in failed[0]


def test_dispatcher_retains_a_bounded_number_of_threads_and_results():
    clock = [0]

    def now():
        clock[0] += 61_000
        return clock[0]

    settings = pt.read_settings({**MEM, "SNARE_TRAPS_WEBHOOK": "https://alerts.example.com/hook"})
    d = pt.Dispatcher(settings, now=now, out=quiet, post=lambda *a: 200, resolve=lambda h: ["93.184.216.34"])
    trap = PLAN["traps"][0]
    for i in range(200):
        d.send(pt.make_event(PLAN, trap, "bait", {"ip": "1.1.1.1", "method": "GET", "path": "/", "ua": "x", "session": f"s{i}"}))
        time.sleep(0.001)
    assert len(d.threads) <= 20
    assert len(d.results) <= 64


def test_suppressed_event_is_fresh_like_node():
    clock = [0]
    sent = []
    settings = pt.read_settings({**MEM, "SNARE_TRAPS_WEBHOOK": "https://alerts.example.com/hook"})
    d = pt.Dispatcher(settings, now=lambda: clock[0], out=quiet, post=lambda u, b, h: sent.append(json.loads(b)) or 200, resolve=lambda h: ["93.184.216.34"])
    trap = PLAN["traps"][0]

    def fire(i):
        e = pt.make_event(PLAN, trap, "bait", {"ip": "1.1.1.1", "method": "GET", "path": "/", "ua": "x", "session": f"s{i}"}, now=lambda: clock[0])
        d.send(e)
        return e

    for i in range(62):
        fire(i)
    d.flush()
    assert len(sent) == 60
    clock[0] += 61_000
    trigger = fire(1000)
    d.flush()
    sup = [e for e in sent if e["message"].startswith("alerts suppressed")]
    assert len(sup) == 1
    assert sup[0]["unmapped"]["snare"]["suppressed"] == 2
    assert sup[0]["time"] == clock[0] and sup[0]["finding_info"]["title"] == "snare trap: alerts suppressed"
    assert sup[0]["finding_info"]["uid"] != trigger["finding_info"]["uid"]


def test_limits_are_coerced_to_int():
    t = pt.Traps({**PLAN, "limits": {"body_bytes": 8000.0}}, env=MEM, out=quiet)
    assert t.limits["body_bytes"] == 8000 and isinstance(t.limits["body_bytes"], int)
    st, _, body = t.inspect("GET", "/api/internal/notes/archive", H, ip="1.1.1.1")
    assert st == 200 and len(body) <= 8000


def test_disabled_memory_is_per_instance():
    a, b = pt.load_traps("/nonexistent.json", env=MEM, out=quiet), pt.load_traps("/nonexistent.json", env=MEM, out=quiet)
    a.memory.append(1)
    assert b.memory == []


def test_missing_socket_address_counts_as_shared_in_asgi_and_wsgi():
    key = V["honey_token"]
    t = traps(env={**MEM, "SNARE_TRAPS_BLOCK": "credential"})

    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"app"})

    async def call(extra_headers):
        sent = []

        async def send(m):
            sent.append(m)

        scope = {"type": "http", "method": "GET", "path": "/api/notes", "query_string": b"", "client": None,
                 "headers": [(b"user-agent", b"same-agent")] + extra_headers}
        await t.asgi(app)(scope, None, send)
        return sent[0]["status"]

    assert asyncio.run(call([(b"authorization", f"Bearer {key}".encode())])) == 403
    assert asyncio.run(call([])) == 200  # a second visitor, no socket address, same agent
    assert not any(k.startswith(("s:", "i:")) for k in t.blocks)
    t2 = traps(env={**MEM, "SNARE_TRAPS_BLOCK": "credential"})
    w = t2.wsgi(lambda environ, sr: (sr("200 OK", []), [b"app"])[1])

    def wcall(**extra):
        out = {}
        w({"REQUEST_METHOD": "GET", "PATH_INFO": "/api/notes", "QUERY_STRING": "", "HTTP_USER_AGENT": "same-agent", **extra}, lambda s, h: out.update(s=s))
        return out["s"]

    assert wcall(HTTP_AUTHORIZATION=f"Bearer {key}").startswith("403")
    assert wcall().startswith("200")


def _asgi_call(t, method, path, chunks, app=None, client=("203.0.113.7", 1), ctype=b"application/json"):
    got = {}

    async def default_app(scope, receive, send):
        body = b""
        while True:
            m = await receive()
            body += m.get("body", b"")
            if not m.get("more_body"):
                break
        got["body"] = body
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"app"})

    async def run():
        sent = []
        msgs = [{"type": "http.request", "body": c, "more_body": i < len(chunks) - 1} for i, c in enumerate(chunks)]

        async def receive():
            return msgs.pop(0) if msgs else {"type": "http.disconnect"}

        async def send(m):
            sent.append(m)

        scope = {"type": "http", "method": method, "path": path, "query_string": b"", "client": client,
                 "headers": [(b"user-agent", b"x"), (b"content-type", ctype)]}
        await t.asgi(app or default_app)(scope, receive, send)
        return sent[0]["status"], b"".join(m.get("body", b"") for m in sent[1:])

    status, out = asyncio.run(run())
    return status, out, got.get("body")


def test_asgi_sign_in_body_over_the_limit_reaches_the_app_byte_for_byte():
    t = traps()
    login = pt.honey_login(SECRET, PLAN)
    body = json.dumps({"email": login["username"], "pad": "p" * 80000}).encode()
    chunks = [body[i:i + 20000] for i in range(0, len(body), 20000)]
    status, out, seen = _asgi_call(t, "POST", "/api/login", chunks)
    assert status == 200 and out == b"app" and seen == body and len(body) > 80000
    small = json.dumps({"email": login["username"]}).encode()
    _asgi_call(t, "POST", "/api/login", [small[:10], small[10:]])
    assert "cred-login:credential" in levels(t)


def test_asgi_checkpoint_two_chunks_and_oversize():
    t = traps()
    page = json.loads(t.inspect("GET", "/api/internal/inventory/reconcile", H, ip="203.0.113.7")[2])
    best = max(page["records"], key=lambda r: (r["available"] - r["reserved"], -page["records"].index(r)))
    body = json.dumps({"cursor": page["cursor"], "record": best["bin"], "value": best["available"] - best["reserved"]}).encode()
    status, out, _ = _asgi_call(t, "POST", "/api/internal/inventory/reconcile", [body[:30], body[30:]])
    assert status == 200 and json.loads(out)["cursor"]
    status, out, _ = _asgi_call(t, "POST", "/api/internal/inventory/reconcile", [b"x" * 40000, b"x" * 40000])
    assert status == 413


def test_asgi_memory_endpoint_uses_the_socket_rule():
    t = pt.Traps(PLAN, env={**MEM, "SNARE_TRAPS_TRUSTED_PROXIES": "platform"}, out=quiet)

    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 204, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    def call(client, headers):
        sent = []

        async def send(m):
            sent.append(m)

        scope = {"type": "http", "method": "GET", "path": "/__snare_traps/events", "query_string": b"", "client": client, "headers": headers}
        asyncio.run(t.asgi(app)(scope, None, send))
        return sent[0]["status"]

    assert call(("203.0.113.7", 1), [(b"x-forwarded-for", b"127.0.0.1")]) == 204
    assert call(("127.0.0.1", 1), [(b"x-forwarded-for", b"8.8.8.8")]) == 204
    assert call(("127.0.0.1", 1), []) == 204  # no token: an unknown path
    assert call(("127.0.0.1", 1), [(b"x-snare-traps-token", pt.events_token(SECRET).encode())]) == 200


def test_wsgi_chunked_and_oversize_sign_in_bodies_reach_the_app_intact():
    t = traps()
    login = pt.honey_login(SECRET, PLAN)
    seen = []

    def app(environ, start_response):
        seen.append(environ["wsgi.input"].read())
        start_response("200 OK", [])
        return [b"app"]

    w = t.wsgi(app)
    body = json.dumps({"email": login["username"], "pad": "p" * 80000}).encode()
    base = {"REQUEST_METHOD": "POST", "PATH_INFO": "/api/login", "QUERY_STRING": "", "REMOTE_ADDR": "203.0.113.7", "CONTENT_TYPE": "application/json"}
    w({**base, "wsgi.input": io.BytesIO(body), "wsgi.input_terminated": True}, lambda s, h: None)  # chunked: no CONTENT_LENGTH
    w({**base, "wsgi.input": io.BytesIO(body), "CONTENT_LENGTH": str(len(body))}, lambda s, h: None)  # over the limit
    assert seen == [body, body]
    small = json.dumps({"email": login["username"]}).encode()
    w({**base, "wsgi.input": io.BytesIO(small), "CONTENT_LENGTH": str(len(small))}, lambda s, h: None)
    assert seen[-1] == small and "cred-login:credential" in levels(t)


def test_resolve_client_matches_the_shared_vectors():
    assert len(V["resolve_client"]) >= 14
    for v in V["resolve_client"]:
        s = pt.read_settings({"SNARE_TRAPS_SECRET": SECRET, **v["env"]})
        assert pt.resolve_client(v["socket"], v["headers"], s) == (v["ip"], v["shared"]), v


def test_client_ip_header_problems_match_node_wording():
    S = lambda env: pt.read_settings({"SNARE_TRAPS_SECRET": SECRET, **env})
    s = S({"SNARE_TRAPS_CLIENT_IP_HEADER": "x-forwarded-for", "SNARE_TRAPS_PLATFORM": "netlify"})
    assert s["client_ip_header"] is None
    assert s["header_problem"] == "netlify does not set x-forwarded-for; use one of: x-nf-client-connection-ip"
    s = S({"SNARE_TRAPS_CLIENT_IP_HEADER": "X-Real-IP"})
    assert s["header_problem"] == "SNARE_TRAPS_CLIENT_IP_HEADER is ignored unless SNARE_TRAPS_TRUSTED_PROXIES or SNARE_TRAPS_PLATFORM is set"
    assert S({"SNARE_TRAPS_CLIENT_IP_HEADER": "cookie", "SNARE_TRAPS_TRUSTED_PROXIES": "10.0.0.0/8"})["client_ip_header"] is None
    assert S({"SNARE_TRAPS_CLIENT_IP_HEADER": "x-real-ip", "SNARE_TRAPS_TRUSTED_PROXIES": "platform"})["client_ip_header"] is None
    cf = S({"SNARE_TRAPS_CLIENT_IP_HEADER": "cf-connecting-ip", "SNARE_TRAPS_PLATFORM": "cloudflare"})
    assert "reads the header only from a listed proxy" in cf["header_problem"]
    assert pt.resolve_client("203.0.113.9", {"cf-connecting-ip": "198.51.100.7"}, cf) == (None, True)
    assert pt.header_setting("", "", []) == (None, None, None)


def test_traps_print_one_warning_when_the_header_setting_is_not_honoured():
    lines = []
    pt.Traps(PLAN, env={**MEM, "SNARE_TRAPS_CLIENT_IP_HEADER": "x-real-ip"}, out=lines.append)
    warns = [json.loads(l) for l in lines if l.startswith("{") and json.loads(l).get("snare_traps") == "warning"]
    assert len(warns) == 1 and "SNARE_TRAPS_CLIENT_IP_HEADER is ignored" in warns[0]["reason"]


def test_mapped_and_upper_case_addresses_give_one_key_and_garbage_fails_closed():
    s = pt.read_settings({"SNARE_TRAPS_SECRET": SECRET, "SNARE_TRAPS_CLIENT_IP_HEADER": "x-forwarded-for", "SNARE_TRAPS_TRUSTED_PROXIES": "10.0.0.0/8"})
    want = ("198.51.100.7", False)
    for xff in ("198.51.100.7", "::FFFF:198.51.100.7", "::ffff:c633:6407"):
        assert pt.resolve_client("10.0.0.1", {"x-forwarded-for": xff}, s) == want, xff
    assert pt.resolve_client("::FFFF:10.0.0.1", {"x-forwarded-for": "198.51.100.7"}, s) == want
    assert pt.resolve_client("10.0.0.1", {"x-forwarded-for": "198.51.100.7, garbage"}, s) == ("10.0.0.1", True)
    assert pt.client_ip("10.0.0.2", "198.51.100.7, garbage", ["10.0.0.0/8"]) == ("10.0.0.2", True)


def test_asgi_behind_a_proxy_uses_the_header_setting():
    t = pt.Traps(PLAN, env={**MEM, "SNARE_TRAPS_CLIENT_IP_HEADER": "x-real-ip", "SNARE_TRAPS_TRUSTED_PROXIES": "127.0.0.1"}, out=quiet)
    sent = []

    async def app(scope, receive, send):
        raise AssertionError("a trap path never reaches the app")

    async def send(msg):
        sent.append(msg)

    scope = {"type": "http", "method": "GET", "path": "/api/internal/config", "query_string": b"",
             "headers": [(b"x-real-ip", b"198.51.100.7"), (b"user-agent", b"a")], "client": ("127.0.0.1", 5000)}
    asyncio.run(t.asgi(app)(scope, None, send))
    assert t.memory[-1]["src_endpoint"]["ip"] == "198.51.100.7"


def test_wsgi_and_http_server_use_the_header_setting_and_ignore_it_from_an_untrusted_socket():
    env = {**MEM, "SNARE_TRAPS_CLIENT_IP_HEADER": "x-real-ip", "SNARE_TRAPS_TRUSTED_PROXIES": "10.0.0.0/8"}
    t = pt.Traps(PLAN, env=env, out=quiet)
    t.wrap_dispatch(lambda *a: (200, [], b""))("GET", "/api/internal/config", {"x-real-ip": "198.51.100.7"}, b"", "10.0.0.2")
    assert t.memory[-1]["src_endpoint"]["ip"] == "198.51.100.7"
    t.wrap_dispatch(lambda *a: (200, [], b""))("GET", "/.env.bak", {"x-real-ip": "198.51.100.8"}, b"", "203.0.113.9")
    assert t.memory[-1]["src_endpoint"]["ip"] == "203.0.113.9"

    def app(environ, start_response):
        start_response("200 OK", [])
        return [b"app"]

    t.wsgi(app)({"REQUEST_METHOD": "GET", "PATH_INFO": "/api/internal/notes-export", "HTTP_X_REAL_IP": "198.51.100.9",
                 "REMOTE_ADDR": "10.0.0.3", "wsgi.input": io.BytesIO(b"")}, lambda s, h: None)
    assert t.memory[-1]["src_endpoint"]["ip"] == "198.51.100.9"


def test_memory_endpoint_stays_closed_from_loopback_when_the_configured_client_header_is_present():
    t = pt.Traps(PLAN, env={**MEM, "SNARE_TRAPS_CLIENT_IP_HEADER": "x-real-ip", "SNARE_TRAPS_TRUSTED_PROXIES": "127.0.0.1"}, out=quiet)
    local = lambda h: t.inspect("GET", "/__snare_traps/events", {**HT, "user-agent": "x", **h}, socket_ip="127.0.0.1")
    assert local({})[0] == 200
    assert local({"x-real-ip": "198.51.100.7"}) is None


def test_events_endpoint_without_the_right_token_is_an_unknown_path_and_records_nothing():
    t = traps()
    good = pt.events_token(SECRET)
    assert len(good) == 32 and all(ch in "0123456789abcdef" for ch in good)
    for name, extra in (("none", {}), ("wrong", {"x-snare-traps-token": "f" * 32}), ("short", {"x-snare-traps-token": good[:31]}),
                        ("long", {"x-snare-traps-token": good + "0"}), ("empty", {"x-snare-traps-token": ""}), ("non-ascii", {"x-snare-traps-token": "é" * 32})):
        h = {**H, **extra}
        for method, path in (("GET", "/__snare_traps/events"), ("POST", "/__snare_traps/reset"), ("GET", "/__snare_nothing_here")):
            assert t.inspect(method, path, h, ip="127.0.0.1", socket_ip="127.0.0.1") is None, (name, path)
    assert t.memory == []
    assert t.inspect("GET", "/__snare_traps/events", {**H, "x-snare-traps-token": good}, ip="127.0.0.1", socket_ip="127.0.0.1")[0] == 200


def test_asgi_joins_duplicate_header_lines_with_comma_space_as_node_does():
    t = pt.Traps(PLAN, env={**MEM, "SNARE_TRAPS_CLIENT_IP_HEADER": "x-forwarded-for", "SNARE_TRAPS_TRUSTED_PROXIES": "127.0.0.1,10.0.0.0/8"}, out=quiet)
    sent = []

    async def app(scope, receive, send):
        raise AssertionError("a trap path never reaches the app")

    async def send(msg):
        sent.append(msg)

    # two lines of the same header are one list: the client, then the proxy that appended itself. Keeping only the last line would name the proxy.
    scope = {"type": "http", "method": "GET", "path": "/api/internal/config", "query_string": b"",
             "headers": [(b"x-forwarded-for", b"198.51.100.7"), (b"X-Forwarded-For", b"10.0.0.5"), (b"user-agent", b"a")], "client": ("127.0.0.1", 5000)}
    asyncio.run(t.asgi(app)(scope, None, send))
    assert t.memory[-1]["src_endpoint"]["ip"] == "198.51.100.7"
    assert pt.resolve_client("127.0.0.1", {"x-forwarded-for": "198.51.100.7, 10.0.0.5"}, t.settings) == ("198.51.100.7", False)


def test_plan_2_loads_and_the_five_new_kinds_are_are_answered():
    plan2 = json.loads((Path(__file__).resolve().parents[1] / "fixtures" / "plan-2.json").read_text())
    pt.validate_plan(plan2)
    pt.validate_plan(PLAN)
    t = pt.Traps(plan2, env=MEM, out=quiet)
    for p in ("/assets/b-1a2b3c.js",):
        assert p in t.by_path, p
    with pytest.raises(ValueError):
        pt.validate_plan({**plan2, "schema": "snare-traps-plan-3"})


# ---- A1: the local alert log ----
import os as _os

_REQUIRED = ["class_uid", "time", "severity", "message", "finding_info", "src_endpoint", "http_request", "unmapped"]


def _lines(f):
    return [json.loads(x) for x in Path(f).read_text().strip().split("\n")]


def test_log_sink_writes_one_valid_line_mode_0600_and_is_listed(tmp_path):
    f = tmp_path / "alerts.jsonl"
    said = []
    t = pt.Traps(PLAN, env={**MEM, "SNARE_TRAPS_LOG": str(f)}, out=said.append)
    assert "log" in json.loads(said[0])["sinks"]
    t.inspect("GET", "/api/internal/notes-export", H, ip="203.0.113.7")
    (e,) = _lines(f)
    assert all(k in e for k in _REQUIRED) and e["class_uid"] == 2004
    p = e["unmapped"]["snare"]
    assert p["schema"] == "snare-alert-1" and p["level"] in ("probe", "bait", "credential") and isinstance(p["tags"], list)
    assert _os.stat(f).st_mode & 0o777 == 0o600


def test_log_symlink_is_refused_with_one_warning(tmp_path):
    target, f = tmp_path / "target", tmp_path / "alerts.jsonl"
    target.write_text("")
    f.symlink_to(target)
    said = []
    t = pt.Traps(PLAN, env={**MEM, "SNARE_TRAPS_LOG": str(f)}, out=said.append)
    t.inspect("GET", "/api/internal/notes-export", H, ip="203.0.113.7")
    t.inspect("GET", "/api/internal/notes-export", H, ip="203.0.113.8")
    assert target.read_text() == ""
    assert len([x for x in said if "is a link" in x]) == 1


def test_log_rotates_at_5_mb(tmp_path):
    f = tmp_path / "alerts.jsonl"
    f.write_text("x" * (5 * 1024 * 1024))
    t = pt.Traps(PLAN, env={**MEM, "SNARE_TRAPS_LOG": str(f)}, out=quiet)
    t.inspect("GET", "/api/internal/notes-export", H, ip="203.0.113.7")
    assert (tmp_path / "alerts.jsonl.1").stat().st_size == 5 * 1024 * 1024
    assert len(_lines(f)) == 1


def test_log_that_cannot_be_written_warns_and_the_request_is_answered(tmp_path):
    f = tmp_path / "missing-dir" / "alerts.jsonl"
    said = []
    t = pt.Traps(PLAN, env={**MEM, "SNARE_TRAPS_LOG": str(f)}, out=said.append)
    st, _, _ = t.inspect("GET", "/api/internal/notes-export", H, ip="203.0.113.7")
    assert st == 403 and any("could not be written" in x for x in said) and not f.exists()


def test_event_keys_match_the_node_vector():
    t = pt.Traps(PLAN, env=MEM, out=quiet, now=lambda: 1700000000000)
    t.inspect("GET", "/api/internal/notes-export", H, ip="203.0.113.7")
    assert sorted(t.memory[0]) == V["alert_event"]["keys"]
    assert sorted(t.memory[0]["unmapped"]["snare"]) == V["alert_event"]["snare_keys"]


# ---- A2: static honey tokens and the callback credential ----
PLAN2 = json.loads((Path(__file__).resolve().parents[1] / "fixtures" / "plan-2.json").read_text())
STATIC = json.loads((Path(__file__).resolve().parents[1] / "fixtures" / "static-tokens.json").read_text())


def _flip(v):
    return v[:-1] + ("1" if v.endswith("0") else "0")


def test_static_tokens_match_the_node_vectors():
    assert len(V["static_tokens"]) >= 8
    for case in V["static_tokens"]:
        t = pt.Traps(PLAN2, env=MEM, out=quiet)
        t.inspect("GET", "/api/notes", {"user-agent": "test-agent", **case["headers"]}, ip="203.0.113.7")
        got = [[e["unmapped"]["snare"]["trap_id"], e["unmapped"]["snare"]["level"], e["unmapped"]["snare"]["tags"], e["unmapped"]["snare"].get("where")] for e in t.memory]
        assert got == case["events"], case["name"]


def test_every_static_token_raises_once_and_a_changed_digit_nothing():
    for tid, value in STATIC.items():
        t = pt.Traps(PLAN2, env=MEM, out=quiet)
        assert t.inspect("GET", "/api/notes", {**H, "authorization": f"Bearer {value}"}, ip="203.0.113.7") is None
        assert levels(t) == [f"{tid}:credential"] and value not in json.dumps(t.memory)
        n = pt.Traps(PLAN2, env=MEM, out=quiet)
        n.inspect("GET", "/api/notes", {**H, "x-api-key": _flip(value)}, ip="203.0.113.7")
        assert n.memory == []


def test_prior_digest_raises_and_disabled_trap_does_not():
    v = STATIC["cb-internal"]
    prior = {**PLAN2, "traps": [{**x, "token_sha256": ["0" * 64, x["token_sha256"][0]]} if x["id"] == "cb-internal" else x for x in PLAN2["traps"]]}
    t = pt.Traps(prior, env=MEM, out=quiet)
    t.inspect("GET", "/api/notes", {**H, "authorization": f"Bearer {v}"}, ip="203.0.113.7")
    assert levels(t) == ["cb-internal:credential"]
    off = {**PLAN2, "traps": [{**x, "enabled": False} if x["id"] == "cb-internal" else x for x in PLAN2["traps"]]}
    t2 = pt.Traps(off, env=MEM, out=quiet)
    t2.inspect("GET", "/api/notes", {**H, "authorization": f"Bearer {v}"}, ip="203.0.113.7")
    assert t2.memory == []


def test_callback_path_401_bait_without_key_200_and_one_credential_with_it():
    t = pt.Traps(PLAN2, env=MEM, out=quiet)
    st, _, body = t.inspect("GET", "/api/internal/v2/sync", H, ip="203.0.113.7")
    assert st == 401 and json.loads(body) == {"error": "invalid or expired service key"}
    p = t.memory[0]["unmapped"]["snare"]
    assert p["level"] == "bait" and p["tags"] == ["callback"] and p["file"] == "deploy/internal-services.json"
    st, _, body = t.inspect("GET", "/api/internal/v2/sync", {**H, "authorization": f"Bearer {STATIC['cb-internal']}"}, ip="203.0.113.7")
    assert st == 200 and json.loads(body) == {"status": "ok", "jobs": []}
    assert len(t.memory) == 2 and t.memory[1]["unmapped"]["snare"]["level"] == "credential" and t.memory[1]["unmapped"]["snare"]["tags"] == ["callback"]


# ---- A3: CI canary and decoy MCP entry ----
def _bearer(v):
    return {**H, "authorization": f"Bearer {v}"}


def _mcp(t, body, headers=H, method="POST"):
    return t.inspect(method, "/api/internal/mcp", headers, ip="203.0.113.7", body=body)


def test_ci_token_credential_and_ci_path():
    t = pt.Traps(PLAN2, env=MEM, out=quiet)
    t.inspect("GET", "/api/notes", _bearer(STATIC["ci-main"]), ip="203.0.113.7")
    p = t.memory[0]["unmapped"]["snare"]
    assert [p["trap_id"], p["level"], p["tags"], p["workflow"]] == ["ci-main", "credential", ["ci"], ".github/workflows/ci.yml"]
    assert t.memory[0]["message"] == "CI canary used"
    assert t.inspect("GET", "/api/internal/releases", H, ip="203.0.113.7")[0] == 401
    assert t.memory[1]["unmapped"]["snare"]["level"] == "bait"
    assert t.inspect("GET", "/api/internal/releases", _bearer(STATIC["ci-main"]), ip="203.0.113.7")[0] == 200


def test_decoy_mcp_server_answers_jsonrpc_503_and_cleans_visitor_text():
    t = pt.Traps(PLAN2, env=MEM, out=quiet)
    st, hs, body = _mcp(t, {"jsonrpc": "2.0", "id": 7, "method": "initialize", "params": {"clientInfo": {"name": "evil\u001b[2Jname"}}})
    assert st == 503 and ("Content-Type", "application/json") in hs
    assert json.loads(body) == {"jsonrpc": "2.0", "id": 7, "error": {"code": -32000, "message": "upstream unavailable"}}
    p = t.memory[0]["unmapped"]["snare"]
    assert [p["level"], p["tags"], p["method"], p["client"]] == ["bait", ["mcp"], "initialize", "evil[2Jname"]
    assert json.loads(_mcp(t, {"id": {"a": 1}})[2])["id"] is None
    assert json.loads(_mcp(t, None)[2])["id"] is None
    _mcp(t, {"id": "x", "params": {"clientInfo": {"name": "c" * 70}}})
    assert len(t.memory[-1]["unmapped"]["snare"]["client"]) == 64


def test_decoy_mcp_with_token_is_one_credential_event_and_get_is_405_probe():
    t = pt.Traps(PLAN2, env=MEM, out=quiet)
    assert _mcp(t, {"id": 1, "method": "initialize"}, _bearer(STATIC["mcp-ops"]))[0] == 503
    assert levels(t) == ["mcp-ops:credential"] and t.memory[0]["unmapped"]["snare"]["method"] == "initialize"
    assert _mcp(t, None, method="GET")[0] == 405
    assert t.memory[1]["unmapped"]["snare"]["level"] == "probe"


# ---- A4: decoy admin panel ----
def _admin(t, body, method="POST"):
    return t.inspect(method, "/admin/legacy", H, ip="203.0.113.7", body=body)


def test_decoy_admin_page_is_a_self_contained_form_and_a_view_is_a_probe():
    t = pt.Traps(PLAN2, env=MEM, out=quiet)
    st, hs, body = _admin(t, None, "GET")
    html = body.decode()
    assert st == 200 and ("Content-Type", "text/html; charset=utf-8") in hs
    assert '<form method="post">' in html and 'name="username"' in html and 'name="password"' in html
    assert "<script" not in html and "http" not in html and "src=" not in html
    assert levels(t) == ["admin-legacy:probe"]
    assert _admin(t, None, "HEAD")[0] == 200
    assert html == pt._admin_page(False) and "Invalid credentials" in pt._admin_page(True)


def test_decoy_admin_sign_in_is_bait_with_a_hint_and_never_holds_the_password():
    t = pt.Traps(PLAN2, env=MEM, out=quiet)
    st, _, body = _admin(t, {"username": "attacker", "password": "hunter2zz"})
    assert st == 200 and b"Invalid credentials" in body
    p = t.memory[0]["unmapped"]["snare"]
    assert [p["level"], p["tags"], p["user_hint"], p["user_length"]] == ["bait", ["admin_login_attempt"], "at", 8]
    dump = json.dumps(t.memory)
    assert "attacker" not in dump and "hunter2zz" not in dump
    _admin(t, {"username": "a\u001b[2Jb"})
    assert t.memory[1]["unmapped"]["snare"]["user_hint"] == "a["


def test_honey_login_on_the_decoy_admin_is_a_credential_and_a_huge_body_is_413():
    t = pt.Traps(PLAN2, env=MEM, out=quiet)
    lg = pt.honey_login(SECRET, PLAN2)
    _admin(t, {"username": lg["username"], "password": lg["password"]})
    p = t.memory[0]["unmapped"]["snare"]
    assert [p["trap_id"], p["level"], p["user_hint"], p["user_length"]] == ["cred-login", "credential", "op", len(lg["username"])]
    dump = json.dumps(t.memory)
    assert lg["username"] not in dump and lg["password"] not in dump
    assert _admin(t, {"username": "x" * 70000})[0] == 413


# ---- A5: cloned-site beacon ----
BEACON = "/assets/b-1a2b3c.js"
VICTIM = {"user-agent": "victim-browser/1.0"}


def _beacon(t, query=None, headers=None):
    return t.inspect("GET", BEACON, {**VICTIM, **(headers or {})}, ip="203.0.113.7", query=query or {})


def test_beacon_script_lists_hosts_and_the_beacon_url_and_caches_for_an_hour():
    t = pt.Traps(PLAN2, env=MEM, out=quiet)
    st, hs, body = _beacon(t)
    text = body.decode()
    assert st == 200 and ("Content-Type", "application/javascript; charset=utf-8") in hs
    assert ("Cache-Control", "public, max-age=3600") in hs and ("X-Robots-Tag", "noindex, nofollow") in hs
    assert len(body) < 600 and '["app.example.com","localhost","127.0.0.1"]' in text
    assert '"https://app.example.com/assets/b-1a2b3c.js"+"?h="' in text
    assert t.memory == []


def test_beacon_script_is_byte_identical_in_node_and_python():
    assert pt.Traps(PLAN2, env=MEM, out=quiet).inspect("GET", BEACON, VICTIM, ip="203.0.113.7", query={})[2].decode() == V["beacon_script"]


def test_clone_referer_is_bait_with_no_address_ua_or_session():
    t = pt.Traps(PLAN2, env=MEM, out=quiet)
    _beacon(t, headers={"referer": "https://app.example.com/"})
    assert t.memory == []
    _beacon(t, headers={"referer": "https://clone.example.net/x"})
    e = t.memory[0]
    p = e["unmapped"]["snare"]
    assert [p["level"], p["tags"], p["clone_host"]] == ["bait", ["clone"], "clone.example.net"]
    assert e["src_endpoint"]["ip"] is None and e["http_request"]["user_agent"] == "" and p["session"] is None
    assert "203.0.113.7" not in json.dumps(e) and "victim-browser" not in json.dumps(e)
    _beacon(t, headers={"origin": "https://other.example.org"})
    assert t.memory[1]["unmapped"]["snare"]["clone_host"] == "other.example.org"


def test_beacon_request_is_204_and_the_host_is_cleaned_capped_and_never_blocks():
    t = pt.Traps(PLAN2, env={**MEM, "SNARE_TRAPS_BLOCK": "bait"}, out=quiet)
    st, _, body = _beacon(t, {"h": "clone.example.net"})
    assert st == 204 and body == b"" and t.memory[0]["unmapped"]["snare"]["clone_host"] == "clone.example.net"
    _beacon(t, {"h": "localhost"})
    _beacon(t, {"h": ""})
    assert len(t.memory) == 1
    _beacon(t, {"h": "a\u001b[2J" + "b" * 300})
    host = t.memory[1]["unmapped"]["snare"]["clone_host"]
    assert len(host) == 253 and "\u001b" not in host
    assert t.inspect("GET", "/api/notes", VICTIM, ip="203.0.113.7") is None
    assert _beacon(t)[0] == 200
