"""snare signin in the real browser, against two loopback servers: an app, and a second one that plays the identity provider (Okta, Auth0 and so on).
Opt in: SNARE_REAL_BROWSER=1, with the browser engine installed in runner/e2e and its headless Chromium shell on this machine.

The person is played by the identity provider's own page: it presses its own "Continue" button a moment after it loads, and the test presses Enter
(the answer to "come back here and press Enter") once the app shows the signed-in page. Snare types and clicks nothing itself, as in real use."""
import io
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from snare_scanner import local, signin
from snare_scanner.request_tool import Requester, SessionExpired, load

pytestmark = pytest.mark.skipif(os.environ.get("SNARE_REAL_BROWSER") != "1", reason="set SNARE_REAL_BROWSER=1 to run the real browser")

TOKEN = "app-session-7c1e9a4b3d2f5860"


def serve(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@pytest.fixture
def two_sites():
    idp_hits, app_hits, valid = [], [], [TOKEN]
    box = {}

    class Idp(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            idp_hits.append((self.command, self.path, {k.lower(): v for k, v in self.headers.items()}))
            if self.path.startswith("/authorize"):
                page = (b'<!doctype html><title>Identity provider</title><form method="post" action="/token"><input name="code" value="one-time-code">'
                        b'<button id="go" type="submit">Continue</button></form>'
                        b"<script>setTimeout(function(){document.getElementById('go').click()}, 400)</script>")
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Set-Cookie", "idp_session=idp-secret-value-aaaaaaaa; Path=/; HttpOnly")
                self.end_headers()
                self.wfile.write(page)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self):
            idp_hits.append((self.command, self.path, {k.lower(): v for k, v in self.headers.items()}))
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            self.send_response(302)
            self.send_header("Location", f"{box['app']}/callback?code=one-time-code")
            self.end_headers()

    class App(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def sid(self):
            for part in (self.headers.get("Cookie") or "").split(";"):
                k, _, v = part.strip().partition("=")
                if k == "sid" and v in valid:
                    return v

        def send(self, status, body=b"", headers=(), kind="text/html"):
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            for k, v in headers:
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            app_hits.append((self.command, self.path, {k.lower(): v for k, v in self.headers.items()}))
            path = self.path.split("?")[0]
            if path == "/login":
                return self.send(302, headers=(("Location", f"{box['idp']}/authorize?client=app&redirect={box['app']}/callback"),))
            if path == "/callback":
                return self.send(302, headers=(("Set-Cookie", f"sid={TOKEN}; Path=/; HttpOnly; SameSite=Lax"), ("Location", "/dashboard")))
            if path == "/dashboard":
                return self.send(200, b"<h1>Signed in</h1>") if self.sid() else self.send(302, headers=(("Location", "/login"),))
            if path == "/api/me":
                return self.send(200, json.dumps({"user": "sso-user", "echo": self.headers.get("Cookie")}).encode(), kind="application/json") if self.sid() \
                    else self.send(401, b'{"error":"sign in"}', kind="application/json")
            return self.send(404, b"no")

    idp, app = serve(Idp), serve(App)
    # a different HOST, as a real identity provider is: cookies are shared across ports of one host, so 127.0.0.1 for both would make the test lie
    box["idp"], box["app"] = f"http://localhost:{idp.server_port}", f"http://127.0.0.1:{app.server_port}"
    yield box["app"], box["idp"], app_hits, idp_hits, valid
    idp.shutdown()
    app.shutdown()


def test_the_person_signs_in_through_a_second_origin_and_snare_keeps_only_the_apps_session(two_sites, tmp_path):
    url, idp_url, app_hits, idp_hits, valid = two_sites

    def person_presses_enter(engine, err, stdin, seconds):
        end = time.monotonic() + 60
        while time.monotonic() < end:
            if any(p == "/dashboard" and "cookie" in h for _, p, h in app_hits):  # the signed-in page was shown
                return True
            time.sleep(0.2)
        return False

    out, err = io.StringIO(), io.StringIO()
    code = signin.capture(tmp_path, "A", url, allow_remote=False, env={k: v for k, v in os.environ.items() if k in ("PATH", "HOME")}, out=out, err=err,
                          is_tty=lambda: True, engine=signin.Browser(local.HARNESS, headed=False), wait=person_presses_enter)
    assert code == 0, err.getvalue()

    # the second origin was really visited, and what it received came from the browser alone: nothing of Snare's
    assert any(p.startswith("/authorize") for _, p, _ in idp_hits) and any(m == "POST" for m, _, _ in idp_hits)
    for _, _, headers in idp_hits:
        text = json.dumps(headers).lower()
        assert "snare" not in text and TOKEN not in text and "authorization" not in headers and "x-secret" not in text
    assert any(k.startswith("sec-fetch") or k == "user-agent" for _, _, h in idp_hits for k in h)  # a real browser's own headers, nothing added

    # saved: the app's cookie only, mode 0600, nothing printed
    path = tmp_path / ".snare" / "sessions" / "A.json"
    saved = json.loads(path.read_text())
    assert [c["name"] for c in saved["cookies"]] == ["sid"] and "idp-secret-value" not in path.read_text()
    assert oct(path.stat().st_mode & 0o777) == "0o600" and saved["landing"] == "/dashboard"
    assert TOKEN not in out.getvalue() + err.getvalue()

    # the saved session works with the request tool, and the second origin never receives it or any of Snare's headers
    before = len(idp_hits)
    req = Requester(tmp_path, load(tmp_path, {}, url, session="real"))
    answer = req.send("A", "GET", "/api/me")
    assert answer["status"] == 200 and TOKEN not in json.dumps(answer)
    assert len(idp_hits) == before
    assert not any(TOKEN in json.dumps(h) or "snare" in json.dumps(h).lower() for _, _, h in idp_hits)

    # and when the app ends the session, the next result is NOT CHECKED
    valid.clear()
    with pytest.raises(SessionExpired, match="snare signin A again"):
        Requester(tmp_path, load(tmp_path, {}, url, session="real2")).exchange("A", "GET", "/api/me")
    assert len(idp_hits) == before


def test_the_browser_crawl_starts_signed_in_from_the_saved_session_with_no_password(two_sites, tmp_path):
    from snare_scanner import attack
    from snare_scanner.engines import e2e
    from snare_scanner.local_settings import read_settings
    from snare_scanner.runs import JobSecrets

    url, idp_url, app_hits, idp_hits, valid = two_sites
    signin.save(tmp_path, "A", url, [{"name": "sid", "value": TOKEN, "domain": "127.0.0.1", "path": "/", "expires": None, "secure": False,
                                       "httpOnly": True, "sameSite": "Lax"}], "/dashboard")
    settings, problems = read_settings({}, url, tmp_path)
    accounts = {"A": settings.accounts["A"]}
    project = tmp_path / "crawl"
    e2e.write_crawl_project(project, url, accounts)
    attack.link_modules(local.HARNESS, project)
    env = attack._env(JobSecrets(accounts=accounts, model_provider="none"))
    report = e2e.run_project(project, env)
    crawl = e2e.read_crawl(project)
    assert not report.get("error") and crawl, report
    seen = [(p, h.get("cookie", "")) for _, p, h in app_hits if p.startswith("/dashboard")]
    assert seen and all(TOKEN in c for _, c in seen), seen  # the page that needs the session was opened with it
    assert not any("/login" in p for _, p, _ in app_hits)  # and nothing was sent to the sign-in page: no password sign-in was tried
    assert idp_hits == []
