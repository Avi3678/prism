"""A small local app on 127.0.0.1 for the route matrix's tests: a blog (drafts, publish, delete), notes (one owner each), an admin export and a
public contact form. mode "flawed" has the missing-permission routes (one that no page links to, POST /api/posts/:id/publish); "fixed" refuses
every lower role. Sessions are made directly (the matrix is given them), so no sign-in form is needed."""
from __future__ import annotations

import json
import secrets
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from prism_scanner.crowd_session import Session

USERS = {"A": "alice@example.test", "B": "bob@example.test", "ADMIN": "admin@example.test"}
ENV = {"PRISM_A_USERNAME": USERS["A"], "PRISM_A_PASSWORD": "alice-test-pw", "PRISM_B_USERNAME": USERS["B"], "PRISM_B_PASSWORD": "bob-test-pw",
       "PRISM_ADMIN_USERNAME": USERS["ADMIN"], "PRISM_ADMIN_PASSWORD": "admin-test-pw"}


class State:
    def __init__(self, mode: str):
        self.mode = mode
        self.sessions: dict[str, str] = {}
        self.posts = [{"id": "p1", "title": "Hello", "body": "open", "status": "published"}]
        self.notes = [{"id": "n1", "owner": "A", "title": "alice seed", "body": "x"}, {"id": "n2", "owner": "B", "title": "bob seed", "body": "y"}]
        self.contact: list[dict] = []
        self.n = 10
        self.hits: list[str] = []

    def sessions_for(self, roles=("A", "B", "ADMIN")) -> dict[str, Session]:
        out = {}
        for r in roles:
            sid = secrets.token_hex(8)
            self.sessions[sid] = r
            out[r] = Session(r, {"sid": sid})
        return out


def make(state: State):
    flawed = state.mode == "flawed"

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def who(self):
            for part in (self.headers.get("Cookie") or "").split(";"):
                k, _, v = part.strip().partition("=")
                if k == "sid" and v in state.sessions:
                    return state.sessions[v]
            return None

        def send(self, status, body=None, kind="application/json"):
            data = (body if isinstance(body, str) else json.dumps(body if body is not None else {})).encode()
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def body(self):
            n = int(self.headers.get("Content-Length") or 0)
            try:
                return json.loads(self.rfile.read(n)) if n else {}
            except ValueError:
                return {}

        def handle_any(self):
            path, user, verb = self.path.split("?")[0], self.who(), self.command
            body = self.body() if verb in ("POST", "PUT", "PATCH") else {}
            state.hits.append(f"{verb} {path} as {user}")
            parts = path.strip("/").split("/")
            if path == "/api/posts" and verb == "GET":
                return self.send(200, {"posts": [p for p in state.posts if p["status"] == "published"]})
            if path == "/api/posts" and verb == "POST":
                if user != "ADMIN":
                    return self.send(401 if user is None else 403, {"error": "admins only"})
                state.n += 1
                p = {"id": f"p{state.n}", "title": str(body.get("title", "")), "body": str(body.get("body", "")), "status": "draft"}
                state.posts.append(p)
                return self.send(201, {"post": p})
            if len(parts) >= 3 and parts[:2] == ["api", "posts"]:
                p = next((x for x in state.posts if x["id"] == parts[2]), None)
                if len(parts) == 3 and verb == "GET":
                    if p is None or (p["status"] != "published" and not flawed and user != "ADMIN"):
                        return self.send(404, {"error": "no such post"})
                    return self.send(200, {"post": p})
                if len(parts) == 4 and parts[3] == "publish" and verb == "POST":
                    if (not flawed and user != "ADMIN") or user is None:
                        return self.send(401 if user is None else 403, {"error": "admins only"})
                    if p is None:
                        return self.send(404, {})
                    p["status"] = "published"
                    return self.send(200, {"post": p})
                if len(parts) == 3 and verb == "DELETE":
                    if not flawed and user != "ADMIN":
                        return self.send(401 if user is None else 403, {"error": "admins only"})
                    if p is None:
                        return self.send(404, {})
                    state.posts.remove(p)
                    return self.send(200, {"ok": True})
            if path == "/api/notes" and verb == "GET":
                if user is None:
                    return self.send(401, {})
                return self.send(200, {"notes": [n for n in state.notes if n["owner"] == user]})
            if path == "/api/notes" and verb == "POST":
                if user is None:
                    return self.send(401, {})
                state.n += 1
                n = {"id": f"n{state.n}", "owner": user, "title": str(body.get("title", "")), "body": str(body.get("body", ""))}
                state.notes.append(n)
                return self.send(201, {"note": n})
            if len(parts) == 3 and parts[:2] == ["api", "notes"]:
                n = next((x for x in state.notes if x["id"] == parts[2]), None)
                if user is None:
                    return self.send(401, {})
                if n is None or (not flawed and n["owner"] != user):
                    return self.send(404, {"error": "no such note"})
                if verb == "GET":
                    return self.send(200, {"note": n})
                if verb == "PATCH":
                    n["title"] = str(body.get("title", n["title"]))
                    return self.send(200, {"note": n})
            if path == "/api/admin/export" and verb == "GET":
                if not flawed and user != "ADMIN":
                    return self.send(401 if user is None else 403, {})
                return self.send(200, {"users": [{"email": e} for e in USERS.values()]})
            if path == "/api/contact" and verb == "POST":
                state.contact.append(body)
                return self.send(201, {"ok": True})
            self.send(404, {"error": "not found"})

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = handle_any

    return H


@contextmanager
def app(mode: str = "flawed"):
    state = State(mode)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), make(state))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{srv.server_address[1]}", state
    finally:
        srv.shutdown()
        srv.server_close()


ROUTES = [("GET", "/api/posts"), ("GET", "/api/posts/:id"), ("POST", "/api/posts"), ("POST", "/api/posts/:id/publish"), ("DELETE", "/api/posts/:id"),
          ("GET", "/api/notes"), ("POST", "/api/notes"), ("GET", "/api/notes/:id"), ("PATCH", "/api/notes/:id"), ("GET", "/api/admin/export"),
          ("POST", "/api/contact"), ("POST", "/api/login")]
FIELDS = {"POST /api/posts": ["title", "body"], "POST /api/notes": ["title", "body"], "PATCH /api/notes/:id": ["title", "body"], "POST /api/contact": ["message"]}
