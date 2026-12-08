"""Small web helpers shared by the bench apps. Standard library only."""
import hashlib
import hmac
import json
import os
import re
import secrets
import signal
import sys
from html import escape as _escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, unquote, urlsplit


def hash_pw(pw):
    return hashlib.sha256(("bench-salt:" + pw).encode()).hexdigest()


def esc(s):
    return _escape(str(s), quote=True)


def same_text(a, b):
    return hmac.compare_digest(str(a).encode(), str(b).encode())


def _resp(status, ctype, body, headers=None):
    data = body if isinstance(body, bytes) else str(body).encode()
    hs = [("Content-Type", ctype), ("Content-Length", str(len(data)))] + list(headers or [])
    return status, hs, data


def json_resp(status, obj, headers=None):
    return _resp(status, "application/json", json.dumps(obj), headers)


def html_resp(status, body, headers=None):
    return _resp(status, "text/html; charset=utf-8", body, headers)


def js_resp(body):
    return _resp(200, "application/javascript", body)


def redirect(location, status=302, headers=None):
    return status, [("Location", location), ("Content-Length", "0")] + list(headers or []), b""


class Req:
    pass


class App:
    def __init__(self):
        self.routes = []
        self.sessions = {}

    def route(self, method, pattern):
        keys = []

        def sub(m):
            keys.append(m.group(1))
            return "([^/]+)"

        rx = re.compile("^" + re.sub(r":([a-zA-Z_]+)", sub, pattern) + "/?$")

        def deco(fn):
            self.routes.append((method, rx, keys, fn))
            return fn

        return deco

    def get(self, p):
        return self.route("GET", p)

    def post(self, p):
        return self.route("POST", p)

    def put(self, p):
        return self.route("PUT", p)

    def patch(self, p):
        return self.route("PATCH", p)

    def delete(self, p):
        return self.route("DELETE", p)

    def start_session(self, user_id):
        sid = secrets.token_hex(16)
        self.sessions[sid] = user_id
        return ("Set-Cookie", "sid=%s; HttpOnly; Path=/; SameSite=Lax" % sid)

    def end_session(self, req):
        self.sessions.pop(req.cookies.get("sid"), None)
        return ("Set-Cookie", "sid=; Max-Age=0; Path=/")

    def dispatch(self, method, raw_path, headers, raw, ip=""):
        parts = urlsplit(raw_path)
        req = Req()
        req.method, req.path, req.headers, req.raw, req.ip = method, parts.path, headers, raw, ip
        req.query = dict(parse_qsl(parts.query, keep_blank_values=True))
        req.cookies = {}
        for part in headers.get("cookie", "").split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                req.cookies[k.strip()] = v.strip()
        req.user_id = self.sessions.get(req.cookies.get("sid"))
        req.body = {}
        ctype = headers.get("content-type", "")
        if raw and "json" in ctype:
            try:
                req.body = json.loads(raw)
            except ValueError:
                return json_resp(400, {"error": "bad json"})
        elif raw and "urlencoded" in ctype:
            req.body = dict(parse_qsl(raw.decode("utf-8", "replace"), keep_blank_values=True))
        if not isinstance(req.body, dict):
            req.body = {}
        matched = False
        for m, rx, keys, fn in self.routes:
            hit = rx.match(req.path)
            if not hit:
                continue
            matched = True
            if m != method:
                continue
            req.params = {k: unquote(v) for k, v in zip(keys, hit.groups())}
            return fn(req)
        return json_resp(405 if matched else 404, {"error": "method not allowed" if matched else "not found"})

    def listen(self):
        port = int(os.environ.get("PORT") or 0)
        if not port:
            sys.stderr.write("PORT is required\n")
            sys.exit(2)
        app = self

        class Handler(BaseHTTPRequestHandler):
            def _handle(self):
                n = min(int(self.headers.get("content-length") or 0), 200000)
                raw = self.rfile.read(n) if n else b""
                headers = {k.lower(): v for k, v in self.headers.items()}
                try:
                    status, hs, data = app.dispatch(self.command, self.path, headers, raw, self.client_address[0])
                except Exception:
                    status, hs, data = json_resp(500, {"error": "server error"})
                self.send_response(status)
                for k, v in hs:
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _handle

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        server.daemon_threads = True

        def stop(*_):
            raise SystemExit(0)

        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGINT, stop)
        print("listening on 127.0.0.1:%d" % port, flush=True)
        try:
            server.serve_forever()
        finally:
            server.server_close()
