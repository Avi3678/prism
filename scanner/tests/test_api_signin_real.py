"""prism signin captures a bearer token the app keeps in local storage, in the real browser against a loopback page.
Opt in: PRISM_REAL_BROWSER=1, with the browser engine installed in runner/e2e and its headless Chromium shell on this machine."""
import io
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from prism_scanner import local, signin
from prism_scanner.request_tool import Requester, load

pytestmark = pytest.mark.skipif(os.environ.get("PRISM_REAL_BROWSER") != "1", reason="set PRISM_REAL_BROWSER=1 to run the real browser")


def make_jwt(exp):
    import base64

    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
    return f"{enc({'alg': 'HS256'})}.{enc({'sub': 'alice', 'exp': exp})}.ZmFrZS1zaWduYXR1cmUtMTIzNDU2"


ACCESS = make_jwt(int(time.time()) + 3600)
REFRESH = "fake-refresh-token-4f1a9c7e2b8d0365"


@pytest.fixture
def app():
    hits = []
    page = ("<!doctype html><title>App</title><h1>Signed in</h1><script>"
            f"localStorage.setItem('sb-fakeref-auth-token', JSON.stringify({{access_token: '{ACCESS}', refresh_token: '{REFRESH}', token_type: 'bearer'}}));"
            "localStorage.setItem('theme', 'dark');</script>").encode()

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            hits.append((self.path, self.headers.get("Authorization")))
            if self.path == "/api/me":
                ok = self.headers.get("Authorization") == f"Bearer {ACCESS}"
                body = json.dumps({"name": "alice"} if ok else {"error": "sign in"}).encode()
                self.send_response(200 if ok else 401)
                self.send_header("Content-Type", "application/json")
            else:
                body = page
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}", hits
    server.shutdown()


def test_a_token_in_local_storage_is_saved_and_used_as_a_bearer_and_never_printed(app, tmp_path):
    url, hits = app
    out, err = io.StringIO(), io.StringIO()
    code = signin.capture(tmp_path, "A", url, allow_remote=False, env={k: v for k, v in os.environ.items() if k in ("PATH", "HOME")}, out=out, err=err,
                          is_tty=lambda: True, engine=signin.Browser(local.HARNESS, headed=False), wait=lambda *a: time.sleep(1.5) or True)
    assert code == 0, err.getvalue()
    path = tmp_path / ".prism" / "sessions" / "A.json"
    saved = json.loads(path.read_text())
    assert saved["cookies"] == [] and list(saved["tokens"]) == ["local:sb-fakeref-auth-token"] and saved["tokens"]["local:sb-fakeref-auth-token"] == ACCESS
    assert REFRESH not in path.read_text() and oct(path.stat().st_mode & 0o777) == "0o600"
    assert "1 token" in out.getvalue() and ACCESS not in out.getvalue() + err.getvalue()
    assert ("/login", None) in hits  # the browser's own page load carried no token of Prism's
    answer = Requester(tmp_path, load(tmp_path, {}, url, session="real")).send("A", "GET", "/api/me")
    assert answer["status"] == 200 and ACCESS not in json.dumps(answer)
    assert (f"/api/me", f"Bearer {ACCESS}") in hits
