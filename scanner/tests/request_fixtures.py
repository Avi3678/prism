"""Small local apps on 127.0.0.1 for the request tool's tests. One has a missing-permission publish route (mode flawed), one is correct.
Other modes break one thing each so a proof has to say NOT CHECKED."""
from __future__ import annotations

import json
import secrets
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

A = {"username": "editor@example.test", "password": "editor-test-password"}
B = {"username": "member@example.test", "password": "member-test-password"}
ENV = {"PRISM_A_USERNAME": A["username"], "PRISM_A_PASSWORD": A["password"], "PRISM_B_USERNAME": B["username"], "PRISM_B_PASSWORD": B["password"]}
FORM = ('<form method="post" action="/login"><input name="email" type="email"><input name="password" type="password">'
        '<button>Sign in</button></form>')


class State:
    def __init__(self, mode: str):
        self.mode = mode
        self.sessions: dict[str, str] = {}
        self.items: list[str] = []
        self.hits: list[str] = []
        self.seen_hosts: list[str] = []
        self.lock = threading.Lock()


def make(state: State):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def who(self):
            for part in (self.headers.get("Cookie") or "").split(";"):
                k, _, v = part.strip().partition("=")
                if k == "sid" and v in state.sessions:
                    return state.sessions[v]
            return None

        def send(self, status, body="", kind="application/json", headers=()):
            data = body if isinstance(body, bytes) else (json.dumps(body) if not isinstance(body, str) else body).encode()
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(data)))
            for k, v in headers:
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        def body(self):
            n = int(self.headers.get("Content-Length") or 0)
            return self.rfile.read(n) if n else b""

        def do_HEAD(self):
            self.do_GET()

        def do_OPTIONS(self):
            self.send(204, "", headers=(("Allow", "GET, POST, OPTIONS"),))

        def do_GET(self):
            state.hits.append(self.path)
            state.seen_hosts.append(self.headers.get("Host", ""))
            path, user = self.path.split("?")[0], self.who()
            if path == "/login":
                return self.send(200, FORM, "text/html")
            if path == "/api/published":
                if user != "A":
                    return self.send(401 if user is None else 403, {"error": "sign in as the editor"})
                return self.send(200, {"items": [{"title": t} for t in state.items]})
            if path.startswith("/api/item/"):  # 200 only when it exists; the 404 does not repeat the id
                if user != "A":
                    return self.send(401, {"error": "no"})
                key = path.rsplit("/", 1)[1]
                return self.send(200, {"title": key}) if key in state.items else self.send(404, {"error": "none"})
            if path.startswith("/api/echo/"):  # the 404 repeats the id: a keyed read-back that always "finds" the marker
                return self.send(404, {"error": f"no item {path.rsplit('/', 1)[1]}"})
            if path == "/api/me":
                sid = next((k for k, v in state.sessions.items() if v == user), "")
                return self.send(200, {"user": user, "token": sid, "email": "someone@example.test"})
            if path == "/cookie":
                return self.send(200, self.headers.get("Cookie") or "", "text/plain")
            if path == "/redirect":
                return self.send(302, "", headers=(("Location", "http://example.invalid/elsewhere?token=abcdef123456"),))
            if path == "/bounce":
                return self.send(302, "", headers=(("Location", "/api/published"), ("Set-Cookie", "tracker=zzz; Path=/")))
            if path == "/big":
                return self.send(200, "x" * 400_000, "text/plain")
            if path == "/secrets":
                jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r"
                return self.send(200, {"password": "hunter2hunter2", "api_key": "sk_live_abcdefghijklmnop1234", "jwt": jwt, "note": "Bearer abcdefghij123456"})
            self.send(404, {"error": "not found"})

        def do_POST(self):
            state.hits.append(f"POST {self.path}")
            raw, user = self.body(), self.who()
            if self.path == "/login":
                form = dict(p.split("=", 1) for p in raw.decode().split("&") if "=" in p)
                email = form.get("email", "").replace("%40", "@")
                who = {A["username"]: "A", B["username"]: "B"}.get(email)
                if who is None:
                    return self.send(200, FORM, "text/html")
                sid = secrets.token_hex(12)
                state.sessions[sid] = who
                return self.send(302, "", headers=(("Location", "/"), ("Set-Cookie", f"sid={sid}; Path=/")))
            if self.path == "/api/publish":
                if state.mode == "badreq" and user is None:
                    return self.send(400, {"error": "title needed"})
                if state.mode == "crash" and user is None:
                    return self.send(500, {"error": "boom"})
                if state.mode != "flawed" and state.mode != "dropper" and state.mode != "oracle" and user != "A":
                    return self.send(401 if user is None else 403, {"error": "forbidden"})
                try:
                    title = json.loads(raw)["title"]
                except (ValueError, KeyError, TypeError):
                    return self.send(400, {"error": "title needed"})
                if state.mode == "dropper":
                    return self.send(201, {"ok": True})
                state.items.append(title)
                return self.send(201, {"ok": True})
            self.send(404, {"error": "not found"})

        def do_DELETE(self):
            state.hits.append(f"DELETE {self.path}")
            key = self.path.rsplit("/", 1)[-1]
            if key in state.items:
                state.items.remove(key)
                return self.send(200, {"ok": True})
            self.send(404, {"error": "none"})

        do_PUT = do_PATCH = do_POST

    return Handler


@contextmanager
def app(mode: str = "correct"):
    state = State(mode)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), make(state))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{srv.server_address[1]}", state
    finally:
        srv.shutdown()
        srv.server_close()
