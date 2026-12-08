import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from snare_scanner import request_tool


@pytest.fixture()
def server():
    seen = []

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append({k.lower(): v for k, v in self.headers.items()})
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *a):
            pass

    s = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{s.server_address[1]}", seen
    s.shutdown()


def requester(tmp_path, url):
    cfg = request_tool.load(tmp_path, {}, url, session="extra-headers")
    return request_tool.Requester(tmp_path, cfg)


def test_an_allowed_header_is_sent(tmp_path, server):
    url, seen = server
    requester(tmp_path, url).exchange("signed_out", "GET", "/x", extra_headers={"authorization": "Bearer key_" + "a" * 48})
    assert seen[-1]["authorization"] == "Bearer key_" + "a" * 48


def test_the_value_is_masked_when_it_shows_up_in_a_later_log_line(tmp_path, server):
    url, seen = server
    rq = requester(tmp_path, url)
    rq.exchange("signed_out", "GET", "/x", extra_headers={"x-api-key": "k" * 40})
    rq.exchange("signed_out", "GET", "/echo/" + "k" * 40)  # the value reaches the log through a path: it must be masked there
    log = "".join(p.read_text() for p in (tmp_path / ".snare").rglob("*") if p.is_file())
    assert "k" * 40 not in log and "/echo/" in log


def test_a_configured_header_of_the_same_name_is_replaced_not_duplicated(tmp_path, server):
    url, seen = server
    rq = requester(tmp_path, url)
    rq.config.headers["Authorization"] = "Bearer configured"
    rq.exchange("signed_out", "GET", "/x", extra_headers={"authorization": "Bearer mine"})
    assert seen[-1]["authorization"] == "Bearer mine"


@pytest.mark.parametrize("headers", [{"cookie": "sid=1"}, {"host": "evil"}, {"x-api-key": "a\r\nb"}, {"authorization": "x" * 600}, {"X-Up": "1"}, {"x-http-method-override": "DELETE"}, {"x-method-override": "POST"}, {"x-original-url": "/admin"}, {"x-rewrite-url": "/admin"}, {"x-client-ip": "1.1.1.1"}, {"x-custom": "1"}, {"X-Api-Key": "abcd"}])
def test_other_headers_or_bad_values_are_refused_before_anything_is_sent(tmp_path, server, headers):
    url, seen = server
    with pytest.raises(request_tool.Refused):
        requester(tmp_path, url).exchange("signed_out", "GET", "/x", extra_headers=headers)
    assert seen == []


@pytest.mark.parametrize("name", ["x-forwarded-for", "x-real-ip", "forwarded", "x-forwarded-host"])
def test_forwarding_headers_are_refused_so_the_memory_endpoints_stay_loopback_only(tmp_path, server, name):
    url, seen = server
    with pytest.raises(request_tool.Refused):
        requester(tmp_path, url).exchange("signed_out", "GET", "/x", extra_headers={name: "1.2.3.4"})
    assert seen == []
