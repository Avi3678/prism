"""The signed-out look in the real browser, against our own apps on 127.0.0.1. Opt in: SNARE_REAL_BROWSER=1, with the browser engine
installed in runner/e2e and its headless Chromium shell on this machine.

APP is a single-page app: its HTML is an empty shell, and its links and data requests appear only after JavaScript runs. It also tries every
way out we know: redirects (one hop and two) and requests to a second server, a WebSocket from the page and from a worker, a service worker,
a POST, a log-out link, a button that would write, and a form."""
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from snare_scanner import local
from snare_scanner.lanes.probes import browse, surface
from snare_scanner.lanes.scope import Caps

pytestmark = pytest.mark.skipif(os.environ.get("SNARE_REAL_BROWSER") != "1", reason="set SNARE_REAL_BROWSER=1 to run the real browser")

SHELL = b'<!doctype html><title>spa</title><div id="root"></div><script src="/app.js"></script>'
APP_JS = """
const root = document.getElementById('root');
const ask = (u, o) => fetch(u, o).catch(() => {});
setTimeout(() => {
  if (location.pathname === '/') {
    root.innerHTML = ['/products', '/logout', '/go-away', '/go-about', '/poll', '#/hash-one', '#/hash-two', 'OTHER/linked']
      .map((h) => '<a href="' + h + '">' + h + '</a>').join(' ') + '<button onclick="fetch(\\'/api/wipe\\', {method: \\'POST\\'})">go</button>'
      + '<form action="/search"><input name="q" value="x"><button type="submit">find</button></form>'
      + '<img src="OTHER/image.png"><iframe src="OTHER/frame"></iframe><a href="/leave">leave</a><a href="/sign-me-up">more</a>';
    document.head.insertAdjacentHTML('beforeend', ['stylesheet', 'preload" as="script', 'prefetch', 'icon', 'modulepreload']
      .map((rel, i) => '<link rel="' + rel + '" href="OTHER/link-' + i + '">').join(''));
    const tag = document.createElement('script'); tag.src = 'OTHER/script.js'; document.body.append(tag);
    navigator.sendBeacon('OTHER/beacon', 'x');
    window.open('OTHER/popup');
    window.open('/logout?from=popup');
    ask('/api/me');
    ask('/api/track', { method: 'POST', body: 'x' });
    ask('/api/hop-out');
    ask('/api/hop-chain');
    ask('OTHER/direct');
    try { new WebSocket('OTHERWS/ws-page'); } catch (e) {}
    new Worker('/worker.js');
    navigator.serviceWorker && navigator.serviceWorker.register('/sw.js').catch(() => {});
    new EventSource('/api/events');
  }
  if (location.pathname === '/products') {
    root.innerHTML = '<a href="/products/7">seven</a>';
    ask('/api/products?token=a-query-value');
    const x = new XMLHttpRequest(); x.open('GET', '/api/stock'); x.send();
  }
  if (location.pathname === '/leave') location.replace('OTHER/script-sent-away');
  if (location.pathname === '/sign-me-up') root.innerHTML = '<meta http-equiv="refresh" content="0;url=OTHER/meta-refresh">';
  if (location.pathname === '/products/7') location.assign('/account/delete');
  if (location.pathname === '/poll') setInterval(() => ask('/api/ping'), 100);
}, 50);
"""
WORKER_JS = "new WebSocket('OTHERWS/ws-worker'); fetch('OTHER/worker-fetch').catch(() => {});"


def serve(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@pytest.fixture
def apps():
    hits, other_hits = [], []

    class Other(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            other_hits.append((self.command, self.path, dict(self.headers)))
            self.send_response(200)
            self.end_headers()

        do_POST = do_OPTIONS = do_HEAD = do_GET

    other = serve(Other)
    address = f"127.0.0.1:{other.server_port}"
    fill = lambda text: text.replace("OTHERWS", f"ws://{address}").replace("OTHER", f"http://{address}").encode()
    redirects = {"/go-away": f"http://{address}/nav-redirected", "/api/hop-out": f"http://{address}/redirected",
                 "/api/hop-chain": "/api/hop-out", "/go-about": "/about"}
    files = {"/app.js": ("text/javascript", fill(APP_JS)), "/worker.js": ("text/javascript", fill(WORKER_JS)),
             "/sw.js": ("text/javascript", b""), "/about": ("text/html", b"<h1>about</h1>")}

    class App(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            hits.append((self.command, self.path, dict(self.headers)))
            path = self.path.split("?")[0]
            if path in redirects:
                self.send_response(302)
                self.send_header("location", redirects[path])
                self.end_headers()
                return
            if path.startswith("/api/"):
                kind, body = "application/json", json.dumps({"ok": True}).encode()
            else:
                kind, body = files.get(path, ("text/html", SHELL))
            self.send_response(200)
            self.send_header("content-type", kind)
            self.end_headers()
            self.wfile.write(body)

        do_POST = do_OPTIONS = do_HEAD = do_GET

    app = serve(App)
    yield f"http://127.0.0.1:{app.server_port}/", hits, other_hits
    app.shutdown()
    other.shutdown()


def look(url, tmp_path, headers=None):
    return browse.explore(url, tmp_path, harness=local.HARNESS, headers=headers or {}, remote=False, rate=10, seconds=100,
                          problem=lambda: local.harness_problem(local.HARNESS))


def test_a_single_page_app_is_explored_and_nothing_leaves_the_origin_or_writes(apps, tmp_path):
    url, hits, other_hits = apps
    found = look(url, tmp_path, {"X-Snare-Test": "true", "x-secret-header": "only-for-this-app"})
    assert found.ran, found.reason
    pages = {p["path"] for p in found.pages}
    assert {"/", "/products", "/products/7", "/about", "/poll"} <= pages, pages
    data = {(d["method"], d["path"], d["status"], d["note"]) for d in found.data}
    assert ("GET", "/api/me", 200, "") in data and ("GET", "/api/stock", 200, "") in data
    assert ("GET", "/api/products?token=a-query-value", 200, "") in data
    assert ("POST", "/api/track", 0, "blocked") in data and ("GET", "/api/hop-out", 302, "redirect") in data
    assert "/app.js" in found.scripts and "/logout" in found.skipped and found.hash_routes == 2 and found.buttons >= 2 and found.forms == 1
    assert other_hits == [], [(m, p) for m, p, _ in other_hits]  # no request, redirect hop or socket reached the other server
    sent = [(m, p) for m, p, _ in hits]
    assert all(m == "GET" for m, _ in sent), sent
    assert not [p for _, p in sent if p.startswith(("/logout", "/account/delete", "/search", "/api/wipe", "/api/track", "/sw.js"))], sent
    app_headers = next(h for _, p, h in hits if p == "/api/me")
    assert {k.lower(): v for k, v in app_headers.items()}.get("x-secret-header") == "only-for-this-app"


def test_the_whole_first_run_lane_reads_the_routes_the_browser_found(apps, tmp_path):
    url, hits, other_hits = apps
    res = surface.lane(url, {}, Caps(), [], tmp_path / "lane", which=lambda n: None,
                       explore=lambda wd, seconds: look(url, wd))
    text = "\n".join(f"{t}: {i}" for t, items in res.sections for i in items)
    assert "/api/products?..." in text and "a-query-value" not in text and "/products/7" in text and "Not explored" in text
    assert any(s == "PASS" and t.startswith("browser:") for s, t in res.checks)
    assert any(t.startswith("pages: read") and "data answer" in t and " 0 data" not in t for _, t in res.checks)
    assert other_hits == [] and all(m == "GET" for m, _, _ in hits)
