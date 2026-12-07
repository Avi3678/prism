"""Loopback apps for the prism signin tests: an app that accepts one session cookie (sid), and a second server that records everything it receives."""
from __future__ import annotations

import json
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOKEN = "sess-9f3a1c7d2b8e4a60"
ADMIN_TOKEN = "sess-admin-5d1c0b7e3f9a2468"
FORM = '<form method="post" action="/login"><input name="email" type="email"><input name="password" type="password"><button>Sign in</button></form>'


class Hits:
    def __init__(self):
        self.rows: list[tuple[str, str, dict]] = []
        self.lock = threading.Lock()

    def add(self, method, path, headers):
        with self.lock:
            self.rows.append((method, path, {k.lower(): v for k, v in headers.items()}))


def _serve(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@contextmanager
def other_server():
    """A second site on its own port: the identity provider, or a place the app might redirect to. Records every request it gets."""
    hits = Hits()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            hits.add(self.command, self.path, dict(self.headers))
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<h1>identity provider</h1>")

        do_POST = do_HEAD = do_OPTIONS = do_GET

    server = _serve(Handler)
    try:
        yield f"http://127.0.0.1:{server.server_port}", hits
    finally:
        server.shutdown()


@contextmanager
def app(elsewhere: str = "http://127.0.0.1:1", valid=(TOKEN, ADMIN_TOKEN)):
    """sid=<valid token> is signed in. /dashboard redirects to /login without it; /api/* answer 401 without it. /api/admin refuses the ordinary user with a 401."""
    hits = Hits()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def sid(self):
            for part in (self.headers.get("Cookie") or "").split(";"):
                k, _, v = part.strip().partition("=")
                if k == "sid" and v in valid:
                    return v
            return None

        def reply(self, status, body="", kind="application/json", headers=()):
            data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(data)))
            for k, v in headers:
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        def do_GET(self):
            hits.add(self.command, self.path, dict(self.headers))
            path, who = self.path.split("?")[0], self.sid()
            if path == "/login":
                return self.reply(200, FORM, "text/html")
            if path == "/dashboard":
                return self.reply(200, "<h1>welcome</h1>", "text/html") if who else self.reply(302, headers=(("Location", "/login"),))
            if path == "/api/me":
                return self.reply(200, {"user": "x", "cookie_echo": self.headers.get("Cookie") or ""}) if who else self.reply(401, {"error": "sign in"})
            if path == "/api/admin":
                return self.reply(200, {"secret": "admin things"}) if who == ADMIN_TOKEN else self.reply(401, {"error": "not allowed"})
            if path == "/api/away":
                return self.reply(302, headers=(("Location", elsewhere + "/stolen"),))
            if path == "/api/to-login":
                return self.reply(302, headers=(("Location", "/login?next=/api/data"),))
            return self.reply(404, {"error": "no"})

        do_HEAD = do_GET

    server = _serve(Handler)
    try:
        yield f"http://127.0.0.1:{server.server_port}", hits
    finally:
        server.shutdown()


def cookie(name="sid", value=TOKEN, domain="127.0.0.1", **more):
    return {"name": name, "value": value, "domain": domain, "path": "/", "expires": -1, "secure": False, "httpOnly": True, "sameSite": "Lax", **more}


class FakeEngine:
    """Stands in for the browser engine: opens nothing. It writes what the real test writes (ready, then captured.json after done)."""

    def __init__(self, cookies, final_path="/dashboard", base=""):
        self.cookies, self.final_path, self.base = cookies, final_path, base
        self.started = False
        self.env = None
        self.project = {}
        self.stopped = False

    def start(self, folder, env):
        self.started, self.env, self.folder = True, env, folder
        self.project = {p.name: p.read_text() for p in [folder / "e2e.config.ts", folder / "tests" / "signin.e2e.ts"]}
        (folder / "ready").write_text("1")

    def alive(self):
        return not self.stopped

    def finish(self, seconds=60):
        assert (self.folder / "done").exists()
        (self.folder / "captured.json").write_text(json.dumps({"url": self.base + self.final_path, "cookies": self.cookies}))
        return True

    def stop(self):
        self.stopped = True
