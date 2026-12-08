"""A small loopback app for the race tests: a coupon that should redeem once. Modes:
  racy    check, then (after a pause) write: a burst of identical requests all pass the check
  atomic  the same endpoint with the check and the write under one lock (the fixed twin)
  limited a rate limiter that answers 429 to everything
  crash   answers 500 to the redeem
  liar    answers 200 to every redeem but changes the balance only once (the read-back tells it apart)
  used    the code was already redeemed before the test: every redeem answers 409"""
from __future__ import annotations

import json
import secrets
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from request_fixtures import A, B, ENV, FORM

PAUSE = 0.08


class State:
    def __init__(self, mode: str):
        self.mode = mode
        self.sessions: dict[str, str] = {}
        self.credits = 0
        self.redeemed: set[str] = {"SAVE10"} if mode == "used" else set()
        self.lock = threading.Lock()
        self.redeems = 0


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
            data = (json.dumps(body) if not isinstance(body, str) else body).encode()
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(data)))
            for k, v in headers:
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            path, user = self.path.split("?")[0], self.who()
            if path == "/login":
                return self.send(200, FORM, "text/html")
            if path == "/api/me/credits":
                if user != "A":
                    return self.send(401, {"error": "sign in"})
                return self.send(200, {"credits": state.credits, "name": "x"})
            if path == "/api/me/text":
                return self.send(200, {"credits": "lots"})
            self.send(404, {"error": "not found"})

        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(n) if n else b""
            user = self.who()
            if self.path == "/login":
                form = dict(p.split("=", 1) for p in raw.decode().split("&") if "=" in p)
                who = {A["username"]: "A", B["username"]: "B"}.get(form.get("email", "").replace("%40", "@"))
                if who is None:
                    return self.send(200, FORM, "text/html")
                sid = secrets.token_hex(12)
                state.sessions[sid] = who
                return self.send(302, "", headers=(("Location", "/"), ("Set-Cookie", f"sid={sid}; Path=/")))
            if self.path != "/api/coupons/redeem":
                return self.send(404, {"error": "not found"})
            if user != "A":
                return self.send(401, {"error": "sign in"})
            state.redeems += 1
            if state.mode == "limited":
                return self.send(429, {"error": "slow down"}, headers=(("Retry-After", "1"),))
            if state.mode == "crash":
                return self.send(500, {"error": "boom"})
            try:
                code = json.loads(raw)["code"]
            except (ValueError, KeyError, TypeError):
                return self.send(400, {"error": "code needed"})
            if state.mode == "atomic":
                with state.lock:
                    if code in state.redeemed:
                        return self.send(409, {"error": "already redeemed"})
                    state.redeemed.add(code)
                    state.credits += 10
                return self.send(200, {"ok": True})
            if state.mode == "liar":
                with state.lock:
                    if code not in state.redeemed:
                        state.redeemed.add(code)
                        state.credits += 10
                return self.send(200, {"ok": True})
            if code in state.redeemed:  # racy (and "used")
                return self.send(409, {"error": "already redeemed"})
            time.sleep(PAUSE)  # the await between the check and the write
            state.redeemed.add(code)
            state.credits += 10
            self.send(200, {"ok": True})

    return Handler


@contextmanager
def app(mode: str = "racy"):
    state = State(mode)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), make(state))
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{srv.server_address[1]}", state
    finally:
        srv.shutdown()
        srv.server_close()
