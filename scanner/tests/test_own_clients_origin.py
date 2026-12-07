"""Prism's own HTTP requests (no browser), against two real servers on two ports: the second records everything and must get nothing."""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from prism_scanner import crowd_session, local

HEADERS = {"x-vercel-protection-bypass": "only-for-this-app-7f3a"}
FORM = b'<form method="post" action="/login"><input name="email" type="email"><input name="password" type="password"></form>'


def serve(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@pytest.fixture
def world():
    other_hits, mode = [], {"page": 200, "post": None}  # post: None is the app's own 303, else a redirect to the other server

    class Other(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            other_hits.append((self.command, self.path, dict(self.headers)))
            self.send_response(200)
            self.end_headers()

        do_POST = do_HEAD = do_GET

    other = serve(Other)
    away = f"http://127.0.0.1:{other.server_port}"

    class App(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def answer(self, status, headers=(), body=b""):
            self.send_response(status)
            for k, v in headers:
                self.send_header(k, v)
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path == "/login" and mode["page"] == 200:
                return self.answer(200, (("content-type", "text/html"),), FORM)
            self.answer(302, (("location", away + "/from-get"),))

        def do_POST(self):
            self.rfile.read(int(self.headers.get("content-length") or 0))
            status, where = (303, "/home") if mode["post"] is None else (mode["post"], away + "/from-post")
            self.answer(status, (("location", where), ("set-cookie", "session=ana; Path=/")))

    app = serve(App)
    yield f"http://127.0.0.1:{app.server_port}/", away, mode, other_hits
    app.shutdown()
    other.shutdown()


def account(url):
    return {"sign_in_url": url + "login", "username": "ana@example.test", "password": "ana-test-password"}


def test_a_sign_in_on_the_apps_own_address_still_works(world):
    url, _, _, other_hits = world
    session, problem = crowd_session.sign_in("A", account(url), url, HEADERS)
    assert problem is None and session.cookies == {"session": "ana"} and other_hits == []


@pytest.mark.parametrize("step,status", [("post", 302), ("post", 303), ("post", 307), ("page", 302)])
def test_a_sign_in_that_redirects_to_another_origin_is_not_followed_and_is_no_session(world, step, status):
    url, away, mode, other_hits = world
    mode[step] = status
    session, problem = crowd_session.sign_in("A", account(url), url, HEADERS)
    assert session is None and away in problem and "did not follow" in problem
    assert other_hits == []


def test_reads_and_the_reach_check_follow_no_redirect(world):
    url, _, _, other_hits = world
    session = crowd_session.Session("A", {"session": "ana"})
    rows = crowd_session.fetch([url + "invoices/1"], session, HEADERS, sleep=lambda s: None)
    assert rows[0]["status"] == 302 and local.reach(url, HEADERS) is None and other_hits == []


def test_the_abuse_lanes_sign_in_does_not_count_a_redirect_elsewhere_as_signed_in(world):
    from prism_scanner.lanes.probes import abuse

    url, _, mode, other_hits = world
    mode["post"] = 302
    with crowd_session.open_client() as client:
        form = crowd_session.find_sign_in_form(FORM.decode())
        ctx = type("Ctx", (), {"headers": HEADERS, "url": url})()
        answer = abuse._SignIn(ctx, client, form, url + "login").send("ana@example.test", "ana-test-password")
    assert answer.signed_in is False and other_hits == []
