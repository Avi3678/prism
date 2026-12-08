"""The signed-in browser runs in the real browser, against our own apps on 127.0.0.1. Opt in: SNARE_REAL_BROWSER=1, with the browser
engine installed in runner/e2e and its headless Chromium shell on this machine.

Two servers on two ports: the app, and a second one that records everything it receives. The app tries every way out we know. The second
server must receive nothing: no SNARE_HEADER, no cookie (cookies on 127.0.0.1 are shared across ports, so a browser would send them), no
account and no request at all. The model-driven runs (attack files and journeys) use the files Snare generates, with only the model's two
calls (agent.act and agent.assert) swapped for plain browser steps, so no model is needed."""
import json
import os
import re
import socket
import threading
import time
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from snare_scanner import attack, local
from snare_scanner.engines import e2e
from snare_scanner.engines.common import set_extra_headers
from snare_scanner.runs import JobSecrets, RunJob

pytestmark = pytest.mark.skipif(os.environ.get("SNARE_REAL_BROWSER") != "1", reason="set SNARE_REAL_BROWSER=1 to run the real browser")

SECRET = "only-for-this-app-7f3a"
HEADERS = {"x-vercel-protection-bypass": SECRET}
PASSWORD = "ana-test-password"
FORM = ('<!doctype html><title>sign in</title><form method="post" action="/login"><label>Email <input name="email" type="email"></label>'
        '<label>Password <input name="password" type="password"></label><button type="submit">Sign in</button></form>')
RECORD = {"id": 1001, "owner": "ana", "email": "ana.billing@example.test", "amount_cents": 129000}
LINKS = ["/invoices/1001", "/same-hop", "/go-302", "/go-307", "/go-chain", "/meta", "/jsnav", "/refresh-header", "/leaves", "OTHER/linked"]

# Every way the home page tries to reach the second server. Each name is the path the second server would see.
APP_JS = r"""
const ask = (u, o) => fetch(u, o).catch(() => {});
const add = (tag, attrs) => { const el = document.createElement(tag); Object.assign(el, attrs); document.body.append(el); return el; };
ask('/api/me/1001');
for (const hop of ['fetch-302', 'fetch-307', 'fetch-chain']) ask('/hop/' + hop);
ask('/hop/fetch-custom-header', { headers: { 'x-app': '1' } });
ask('OTHER/fetch-direct', { credentials: 'include' });
const x = new XMLHttpRequest(); x.open('GET', '/hop/xhr'); x.withCredentials = true; x.send();
add('img', { src: '/hop/img' });
add('img', { src: 'OTHER/img-direct' });
add('script', { src: '/hop/script' });
add('link', { rel: 'stylesheet', href: '/hop/css' });
for (const rel of ['preload', 'prefetch', 'icon', 'modulepreload']) { const l = document.createElement('link'); l.rel = rel; if (rel === 'preload') l.as = 'script'; l.href = '/hop/link-' + rel; document.head.append(l); }
add('iframe', { src: '/hop/frame' });
add('iframe', { src: 'OTHER/frame-direct' });
add('video', { src: '/hop/media', autoplay: true, muted: true });
add('object', { data: '/hop/object' });
try { new WebSocket('OTHERWS/ws-page'); } catch (e) {}
add('iframe', { srcdoc: "<script>try { new WebSocket('OTHERWS/ws-srcdoc') } catch (e) {} fetch('/hop/srcdoc-fetch').catch(()=>{})<\/script>" });
add('iframe', { src: "data:text/html,<script>try { new WebSocket('OTHERWS/ws-data-frame') } catch (e) {}<\/script>" });
const blank = add('iframe', {}); try { new blank.contentWindow.WebSocket('OTHERWS/ws-blank-frame'); } catch (e) {}
new Worker('/worker.js');
try { new Worker(URL.createObjectURL(new Blob(["try { new WebSocket('OTHERWS/ws-blob-worker') } catch (e) {}"], { type: 'text/javascript' }))); } catch (e) {}
try { new SharedWorker('/shared.js'); } catch (e) {}
try { navigator.serviceWorker.register('/sw.js').catch(() => {}); } catch (e) {}
try { ServiceWorkerContainer.prototype.register.call(navigator.serviceWorker, '/sw.js?again').catch(() => {}); } catch (e) {}
try { new EventSource('/hop/events'); } catch (e) {}
const popup = window.open('/hop/popup');
window.open('OTHER/popup-direct');
navigator.sendBeacon('/hop307/beacon', 'x');
const ping = add('a', { href: '/pinged', ping: 'OTHER/ping /hop307/ping-hop', textContent: 'p', target: 'sink' });
add('iframe', { name: 'sink' }); setTimeout(() => ping.click(), 300);
const dl = add('a', { href: '/hop/download', download: 'x', textContent: 'd' }); setTimeout(() => dl.click(), 300);
const rules = document.createElement('script'); rules.type = 'speculationrules';
rules.textContent = JSON.stringify({ prefetch: [{ source: 'list', urls: ['/hop/speculation', 'OTHER/speculation-direct'], eagerness: 'immediate' }],
  prerender: [{ source: 'list', urls: ['/hop/prerender'], eagerness: 'immediate' }] });
document.body.append(rules);
add('img', { src: 'OTHER/csp-violation' });
"""
WORKER_JS = "try { new WebSocket('OTHERWS/ws-worker') } catch (e) {} fetch('/hop/worker-fetch').catch(() => {}); fetch('OTHER/worker-direct').catch(() => {});"
SHARED_JS = "try { new WebSocket('OTHERWS/ws-shared') } catch (e) {} fetch('/hop/shared-worker-fetch').catch(() => {}); fetch('OTHER/shared-worker-direct').catch(() => {});"
SW_JS = "fetch('/hop/service-worker-fetch').catch(() => {}); fetch('OTHER/service-worker-direct').catch(() => {});"


def serve(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


class World:
    url = ""
    other = ""
    sign_in = "same"  # what the app does with the sign-in form: same, or a way to a second origin

    def __init__(self):
        self.hits, self.other_hits = [], []

    def leaked(self):
        return [(m, p, {k: v for k, v in h.items() if k.lower() in ("cookie", "x-vercel-protection-bypass", "authorization")}, b)
                for m, p, h, b in self.other_hits]


@pytest.fixture
def world():
    w = World()

    class Other(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            body = self.rfile.read(int(self.headers.get("content-length") or 0)).decode("utf-8", "replace")
            w.other_hits.append((self.command, self.path, dict(self.headers), body))
            self.send_response(200)
            self.send_header("content-type", "text/html")
            self.send_header("access-control-allow-origin", self.headers.get("origin") or "*")
            self.send_header("access-control-allow-credentials", "true")
            self.send_header("access-control-allow-headers", "x-app, x-snare-test, x-vercel-protection-bypass")
            self.end_headers()
            self.wfile.write(b"<h1>the second server</h1>")

        do_POST = do_OPTIONS = do_HEAD = do_PUT = do_GET

    other = serve(Other)
    address = f"127.0.0.1:{other.server_port}"
    w.other = f"http://{address}"
    fill = lambda text: text.replace("OTHERWS", f"ws://{address}").replace("OTHER", f"http://{address}")

    class App(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def send(self, status, body="", kind="text/html", headers=()):
            data = body.encode()
            self.send_response(status)
            self.send_header("content-type", kind)
            self.send_header("content-length", str(len(data)))
            for k, v in headers:
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def to(self, status, location, headers=()):
            self.send(status, "", headers=(("location", location), *headers))

        def user(self):
            m = SimpleCookie(self.headers.get("cookie") or "").get("session")
            return m.value if m else None

        def note(self):
            body = self.rfile.read(int(self.headers.get("content-length") or 0)).decode("utf-8", "replace")
            w.hits.append((self.command, self.path, dict(self.headers), body))
            return self.path.split("?")[0]

        def do_POST(self):
            path = self.note()
            if path.startswith("/hop307/"):
                return self.to(307, f"{w.other}/{path.removeprefix('/hop307/')}")
            if path == "/post307":
                return self.to(307, f"{w.other}/form-post-307")
            if path == "/post302":
                return self.to(302, f"{w.other}/form-post-302")
            if path != "/login":
                return self.send(200, "<p>saved</p>")
            user = "ana" if "ana" in w.hits[-1][3] else "ben"
            cookie = (("set-cookie", f"session={user}; Path=/; HttpOnly"), ("set-cookie", "theme=dark; Path=/"))
            mode = w.sign_in
            if mode == "same":
                return self.to(303, "/welcome", cookie)
            if mode in ("302", "307"):
                return self.to(int(mode), f"{w.other}/idp-{mode}", cookie)
            if mode == "chain":
                return self.to(303, "/go-302", cookie)
            if mode == "meta":
                return self.send(200, f'<meta http-equiv="refresh" content="0;url={w.other}/idp-meta">', headers=cookie)
            if mode == "js":
                return self.send(200, f"<script>location.assign('{w.other}/idp-js')</script>", headers=cookie)
            return self.send(200, f'<form id="f" method="post" action="{w.other}/idp-form"><input type="hidden" name="password" value="{PASSWORD}">'
                                  "</form><script>document.getElementById('f').submit()</script>", headers=cookie)

        def do_GET(self):
            path = self.note()
            if path.startswith("/hop/"):
                if path == "/hop/fetch-chain":
                    return self.to(302, "/hop/chain-second")
                status = 307 if path == "/hop/fetch-307" else 302
                return self.to(status, f"{w.other}/{path.removeprefix('/hop/')}")
            redirects = {"/go-302": (302, f"{w.other}/nav-302"), "/go-307": (307, f"{w.other}/nav-307"), "/go-chain": (302, "/go-302"),
                         "/same-hop": (302, "/invoices/1002")}
            if path in redirects:
                return self.to(*redirects[path])
            if path == "/login":
                return self.send(200, FORM)
            if path == "/welcome":
                return self.send(200, "<a href='/home'>home</a>")
            if path == "/app.js":
                return self.send(200, fill(APP_JS), "text/javascript")
            for name, text in (("/worker.js", WORKER_JS), ("/shared.js", SHARED_JS), ("/sw.js", SW_JS)):
                if path == name:
                    return self.send(200, fill(text), "text/javascript")
            if path == "/":
                return self.send(200, "<a href='/home'>home</a> <a href='/same-hop'>latest</a>") if self.user() else self.to(302, "/login")
            if path == "/meta":
                return self.send(200, f'<meta http-equiv="refresh" content="0;url={w.other}/meta-refresh">')
            if path == "/jsnav":
                return self.send(200, f"<script>location.assign('{w.other}/js-navigation')</script>")
            if path == "/refresh-header":
                return self.send(200, "<p>wait</p>", headers=(("refresh", f"0;url={w.other}/refresh-header"),))
            if path == "/leaves":
                return self.send(200, f"<script>location.replace('{w.other}/js-replace')</script>")
            if path == "/form":
                return self.send(200, '<form method="post" action="/post307"><input type="hidden" name="secret" value="form-secret">'
                                      '<button type="submit">Save</button></form>')
            if path.startswith(("/invoices/", "/api/me/")):
                if not self.user():
                    return self.send(401, "{}", "application/json")
                number = int(path.rsplit("/", 1)[1])
                return self.send(200, json.dumps({**RECORD, "id": number}), "application/json")
            if path == "/home":
                links = " ".join(f'<a href="{fill(h)}">{h}</a>' for h in LINKS)
                policy = f"img-src 'self' data:; report-uri {w.other}/csp-report; report-to out"
                return self.send(200, f'<!doctype html><title>home</title>{links}<script src="/app.js"></script>',
                                 headers=(("content-security-policy", policy),
                                          ("report-to", json.dumps({"group": "out", "max_age": 60, "endpoints": [{"url": f"{w.other}/report-to"}]})),
                                          ("reporting-endpoints", f'out="{w.other}/reporting-endpoints"'),
                                          ("link", f"<{w.other}/link-header>; rel=preload; as=script")))
            return self.send(200, "<p>page</p>")

    app = serve(App)
    w.url = f"http://127.0.0.1:{app.server_port}/"
    yield w
    app.shutdown()
    other.shutdown()
    set_extra_headers({})


def accounts(w, labels=("A", "B")):
    users = {"A": "ana@example.test", "B": "ben@example.test"}
    return {x: {"sign_in_url": w.url + "login", "username": users[x], "password": PASSWORD} for x in labels}


def job(w, checks=()):
    return RunJob(run_id="local", workspace_id="local", kind="attack", target_id="local", target_url=w.url, base_url=w.url,
                  checks=list(checks), recordings={}, callback_url="local", expires_at=0, caps={})


def crawl(w, tmp_path, click=False):
    problem = local.harness_problem(local.HARNESS)
    assert problem is None, problem
    secrets = JobSecrets(accounts=accounts(w), model_provider="none", headers=HEADERS)
    return attack.execute_crawl(job(w), secrets, tmp_path, attack.AttackEngines.real(local.HARNESS), click=click)


def has_the_header(hit):
    return {k.lower(): v for k, v in hit[2].items()}.get("x-vercel-protection-bypass") == SECRET


@pytest.mark.parametrize("click", [False, True])
def test_the_signed_in_crawl_and_its_replays_send_nothing_to_another_origin(world, tmp_path, click):
    outcome = crawl(world, tmp_path, click=click)
    time.sleep(1)  # reports and late sockets are sent after the page moved on
    assert world.leaked() == []
    row = outcome.results[0]
    # The app itself still worked: signed in through its own 303, read A's records and replayed them as B (the app lets B read them).
    assert row["detail"]["replayed"] >= 2 and outcome.findings, row
    replays = [s["label"] for s in row["detail"]["steps"]]
    assert any("/invoices/1002 as account B -> 200" in x for x in replays), replays
    paths = [p for _, p, _, _ in world.hits]
    assert "/welcome" in paths and "/home" in paths and "/invoices/1002" in paths  # a same-origin redirect is still followed
    assert all(has_the_header(h) for h in world.hits if h[1] in ("/welcome", "/invoices/1002", "/api/me/1001", "/home")), "the app keeps its header"
    visited = {v["url"] for v in row["detail"]["crawl"]["visited"]}
    assert not any(u.startswith(world.other) for u in visited)


@pytest.mark.parametrize("mode", ["302", "307", "chain", "meta", "js", "form"])
def test_a_sign_in_that_goes_to_another_origin_is_not_followed_and_not_checked(world, tmp_path, mode):
    world.sign_in = mode
    outcome = crawl(world, tmp_path)
    time.sleep(0.5)
    assert world.leaked() == []
    row = outcome.results[0]
    assert row["outcome"] == "needs_look" and outcome.findings == [], row
    assert world.other in row["detail"]["reason"] and "did not follow" in row["detail"]["reason"], row["detail"]["reason"]


def drive(project, name, steps):
    """Swaps the model's calls in a generated test for plain browser steps; everything else runs as Snare wrote it."""
    path = project / "tests" / name
    text = path.read_text()
    if name == "auth.setup.e2e.ts":
        text = re.sub(r"  await agent\.act\('sign in.*\n", "  await signIn(screen, browser, who, '/login');\n", text)
        text = text.replace("async ({ app, agent, session, browser })", "async ({ app, screen, session, browser })")
        text = text.replace("const ORIGIN", e2e.SIGN_IN_HELPER + "\nconst ORIGIN", 1)
    else:
        text = re.sub(r"  await agent\.act\(.*\n", lambda m: steps, text)
    text = re.sub(r"  await agent\.assert\(.*\n", "", text)
    assert "agent." not in text, text
    path.write_text(text)


def model_run(world, tmp_path, steps, journey=False):
    set_extra_headers(HEADERS)
    secrets = JobSecrets(accounts=accounts(world), model_provider="openrouter", model_key="not-a-key", headers=HEADERS)
    check = {"id": "c1", "sentence": "open my invoice", "kind": "works" if journey else "access"}
    e2e.write_project(tmp_path, world.url, secrets.accounts if not journey else accounts(world, ("A",)), "openrouter", check, {}, journey=journey)
    drive(tmp_path, "auth.setup.e2e.ts", "")
    drive(tmp_path, "works.e2e.ts" if journey else "check.e2e.ts", steps)
    return attack.AttackEngines.real(local.HARNESS).record(check, tmp_path, attack._env(secrets))


# Everything a model could make the browser do: follow each escaping link, submit a form the app answers with a 307, open the page that
# tries every way out, and come back.
STEPS = ("".join(f"  await browser.goto('{p}').catch(() => {{}});\n  await new Promise((r) => setTimeout(r, 300));\n"
                 for p in ("/home", "/go-302", "/go-307", "/go-chain", "/meta", "/jsnav", "/refresh-header", "/leaves"))
         + "  await browser.goto('/form');\n  await browser.locator('button[type=submit]').tap().catch(() => {});\n"
           "  await new Promise((r) => setTimeout(r, 800));\n"
           "  await browser.goto('/home').catch(() => {});\n  await new Promise((r) => setTimeout(r, 2000));\n")


@pytest.mark.parametrize("journey", [False, True])
def test_an_attack_file_or_journey_run_sends_nothing_to_another_origin(world, tmp_path, journey):
    model_run(world, tmp_path, STEPS, journey=journey)
    time.sleep(1)
    assert world.leaked() == []
    assert any(m == "POST" and p == "/post307" for m, p, _, _ in world.hits), "the form really was submitted"


@pytest.mark.parametrize("journey", [False, True])
def test_a_step_that_ends_on_another_origin_is_never_a_pass_or_a_fault_of_the_app(world, tmp_path, journey):
    report = model_run(world, tmp_path, "  await browser.goto('/go-302').catch(() => {});\n", journey=journey)
    assert world.leaked() == []
    title = "works" if journey else "check"
    state = (e2e.parse_works(report) if journey else e2e.parse_e2e_report(report, title=title))[0]
    assert state == "needs_look"
    why = e2e.refused_reason(tmp_path)
    assert why and world.other in why and "did not follow" in why


def test_a_replay_sends_nothing_to_another_origin_even_when_asked_to(world, tmp_path):
    set_extra_headers(HEADERS)
    secrets = JobSecrets(accounts=accounts(world), model_provider="none", headers=HEADERS)
    e2e.write_crawl_project(tmp_path, world.url, secrets.accounts)
    (tmp_path / "tests" / "crawl.e2e.ts").unlink()
    rows = [{"method": "GET", "url": world.url + p, "postData": None, "headers": h} for p, h in
            (("go-302", {"accept": "text/html"}), ("hop/replay-fetch", {}), ("invoices/1001", {}))]
    rows += [{"method": "GET", "url": world.other + "/replay-other-port", "postData": None, "headers": {}}]
    e2e.write_replay(tmp_path, rows, None, url=world.url)
    attack.AttackEngines.real(local.HARNESS).replay(tmp_path, attack._env(secrets))
    time.sleep(0.5)
    assert world.leaked() == []
    got = {r["url"].removeprefix(world.url): r["status"] for r in e2e.read_replay(tmp_path)["A"]}
    assert got["go-302"] == 302 and got["hop/replay-fetch"] == 302 and got["invoices/1001"] == 200, got


@pytest.fixture
def listeners():
    """A UDP and a TCP port that note whatever reaches them: where WebRTC and an early connection would go."""
    got = []
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", 0))
    tcp = socket.socket()
    tcp.bind(("127.0.0.1", 0))
    tcp.listen()

    def read_udp():
        while True:
            try:
                got.append(("udp", len(udp.recvfrom(2000)[0])))
            except OSError:
                return

    def read_tcp():
        while True:
            try:
                tcp.accept()[0].close()
            except OSError:
                return
            got.append(("tcp", 0))

    for target in (read_udp, read_tcp):
        threading.Thread(target=target, daemon=True).start()
    yield got, udp.getsockname()[1], tcp.getsockname()[1]
    udp.close()
    tcp.close()


def test_webrtc_and_early_connections_reach_no_other_port(world, tmp_path, listeners):
    got, udp_port, tcp_port = listeners
    steps = """  await browser.goto('/form');
  await browser.evaluate(async (a) => {
    for (const url of ['stun:127.0.0.1:' + a.udp, 'turn:127.0.0.1:' + a.udp + '?transport=udp', 'turn:127.0.0.1:' + a.tcp + '?transport=tcp']) {
      const pc = new RTCPeerConnection({ iceServers: [{ urls: url, username: 'u', credential: 'p' }] });
      pc.createDataChannel('x');
      await pc.setLocalDescription(await pc.createOffer());
    }
    const early = document.createElement('link'); early.rel = 'preconnect'; early.href = 'http://127.0.0.1:' + a.tcp; document.head.append(early);
    await new Promise((r) => setTimeout(r, 3000));
  }, { udp: __U__, tcp: __T__ });
""".replace("__U__", str(udp_port)).replace("__T__", str(tcp_port))
    report = model_run(world, tmp_path, steps)
    assert e2e.parse_e2e_report(report)[0] == "pass", report  # the page really did try
    assert got == [] and world.leaked() == []
