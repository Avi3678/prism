"""The program the fence's gate container runs, tried here with real sockets on 127.0.0.1 only. One loopback server stands for the app and
another for "somewhere else": nothing may ever reach the second one."""
import json
import socket
import threading

import pytest

from snare_scanner import fence_proxy

HOST, PORT = "host.docker.internal", 3000
ALLOWED = b"host.docker.internal:3000"


class Server:
    """A loopback server that records what each connection sent and answers with fixed bytes."""

    def __init__(self, reply=b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok"):
        self.reply, self.requests, self.accepted = reply, [], 0
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.sock.settimeout(0.05)
        self.port = self.sock.getsockname()[1]
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while not self.stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except OSError:
                continue
            self.accepted += 1
            threading.Thread(target=self._one, args=(conn,), daemon=True).start()

    def _one(self, conn):
        data = b""
        conn.settimeout(0.3)
        with conn:
            try:
                while True:
                    piece = conn.recv(65536)
                    if not piece:
                        break
                    data += piece
            except OSError:
                pass
            self.requests.append(data)
            try:
                conn.sendall(self.reply)
            except OSError:
                pass

    def close(self):
        self.stop.set()
        self.thread.join(1)
        self.sock.close()


@pytest.fixture
def world():
    app, elsewhere, log = Server(), Server(), []
    gate = fence_proxy.start_gate(("127.0.0.1", 0), HOST, PORT, ("127.0.0.1", app.port), log.append, idle=2.0)
    yield type("World", (), {"app": app, "elsewhere": elsewhere, "log": log, "port": gate.server_address[1], "gate": gate})()
    gate.shutdown()
    gate.server_close()
    app.close()
    elsewhere.close()


def send(port, data, timeout=5.0):
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as s:
        s.sendall(data)
        out = b""
        try:
            while True:
                piece = s.recv(65536)
                if not piece:
                    return out
                out += piece
        except ConnectionResetError:
            return out


def req(line=b"GET / HTTP/1.1", *headers, host=ALLOWED, body=b""):
    return b"\r\n".join([line, *([b"Host: " + host] if host is not None else []), *headers, b"", body])


def status(answer):
    return int(answer.split(b" ", 2)[1])


def refused(world, answer):
    """Refused by the fence itself, logged, and nothing at all was sent to the app or anywhere else."""
    assert answer.startswith(b"HTTP/1.1 4") and b"X-Snare-Fence: refused" in answer, answer
    assert world.app.accepted == 0 and world.elsewhere.accepted == 0
    assert [e for e in world.log if e["event"] == "refused"]
    return True


def test_a_request_to_the_app_is_passed_on_and_the_answer_comes_back_closed(world):
    answer = send(world.port, req(b"GET /api/x?q=%2F HTTP/1.1", b"X-Snare-Test: true", b"Connection: keep-alive", b"Proxy-Authorization: x"))
    assert status(answer) == 200 and answer.endswith(b"ok") and b"Connection: close" in answer and b"keep-alive" not in answer
    got = world.app.requests[0]
    assert got.startswith(b"GET /api/x?q=%2F HTTP/1.1\r\nHost: host.docker.internal:3000\r\n") and b"X-Snare-Test: true" in got
    assert got.count(b"Connection:") == 1 and b"Connection: close" in got and b"Proxy-Authorization" not in got


def test_a_body_with_a_length_or_chunks_reaches_the_app_whole(world):
    assert status(send(world.port, req(b"POST /a HTTP/1.1", b"Content-Length: 5", body=b"hello"))) == 200
    assert status(send(world.port, req(b"POST /b HTTP/1.1", b"Transfer-Encoding: chunked", body=b"5\r\nhello\r\n0\r\n\r\n"))) == 200
    assert world.app.requests[0].endswith(b"Content-Length: 5\r\nConnection: close\r\n\r\nhello")
    assert world.app.requests[1].endswith(b"\r\n\r\n5\r\nhello\r\n0\r\n\r\n") and b"Transfer-Encoding: chunked" in world.app.requests[1]


@pytest.mark.parametrize("host", [
    b"evil.example", b"evil.example:3000", b"host.docker.internal:5432", b"host.docker.internal:22", b"host.docker.internal",
    b"127.0.0.1:3000", b"192.168.65.254:3000", b"169.254.169.254", b"2130706433:3000", b"0x7f000001:3000", b"localhost:3000",
    b"[::1]:3000", b"[::ffff:127.0.0.1]:3000", b"::1", b"host.docker.internal.:3000", b"host.docker.internal.evil.example:3000",
    b"user@host.docker.internal:3000", b"host.docker.internal:3000@evil.example", b"host%2edocker%2einternal:3000",
    b"host.docker.internal:03000", b"host.docker.internal:3000, evil.example", b"host.docker.internal:3000 evil.example",
    b"host.docker.internal:3000/..", b"host.docker.internal:", "host．docker．internal:3000".encode(), b""])
def test_any_other_host_port_or_spelling_is_refused(world, host):
    assert refused(world, send(world.port, req(host=host)))


def test_the_name_is_compared_without_case_and_port_80_may_be_left_out():
    app, log = Server(), []
    gate = fence_proxy.start_gate(("127.0.0.1", 0), "staging.example.com", 80, ("127.0.0.1", app.port), log.append, idle=2.0)
    try:
        for host in (b"staging.example.com", b"Staging.Example.COM:80"):
            assert status(send(gate.server_address[1], req(host=host))) == 200
        assert status(send(gate.server_address[1], req(host=b"staging.example.com:443"))) == 403
        assert app.accepted == 2
    finally:
        gate.shutdown()
        gate.server_close()
        app.close()


@pytest.mark.parametrize("target", [
    b"http://evil.example/", b"http://host.docker.internal:5432/", b"https://host.docker.internal:3000/", b"ftp://host.docker.internal:3000/",
    b"http://host.docker.internal:3000@evil.example/", b"http://evil.example@host.docker.internal:3000/", b"http://127.0.0.1:3000/",
    b"http://[::1]:3000/", b"http://host.docker.internal%3a3000/", b"http://host.docker.internal:3000%2f@evil.example/",
    b"http://host.docker.internal:3000\\@evil.example/", b"http:/evil.example/", b"http:evil.example", b"evil.example:443", b"relative/path",
    b"*"])
def test_an_absolute_address_that_is_not_the_app_is_refused_even_when_the_host_header_is_right(world, target):
    assert refused(world, send(world.port, req(b"GET " + target + b" HTTP/1.1")))


def test_an_absolute_address_of_the_app_with_another_host_header_is_refused(world):
    assert refused(world, send(world.port, req(b"GET http://host.docker.internal:3000/ HTTP/1.1", host=b"evil.example")))


def test_an_absolute_address_that_agrees_is_passed_on_as_a_path_only(world):
    assert status(send(world.port, req(b"GET HTTP://Host.Docker.Internal:3000/a?next=http://evil.example/ HTTP/1.1"))) == 200
    assert world.app.requests[0].startswith(b"GET /a?next=http://evil.example/ HTTP/1.1\r\n")
    assert status(send(world.port, req(b"GET http://host.docker.internal:3000?x=1 HTTP/1.1"))) == 200
    assert world.app.requests[1].startswith(b"GET /?x=1 HTTP/1.1\r\n")


def test_a_path_that_looks_like_another_host_stays_a_path_on_the_app(world):
    assert status(send(world.port, req(b"GET //evil.example/x HTTP/1.1"))) == 200
    assert world.app.requests[0].startswith(b"GET //evil.example/x HTTP/1.1") and world.elsewhere.accepted == 0


@pytest.mark.parametrize("target", [b"evil.example:443", b"127.0.0.1:22", b"host.docker.internal:3000", b"host.docker.internal:22", b"[::1]:3000"])
def test_connect_is_refused_to_anything_the_app_included(world, target):
    assert refused(world, send(world.port, req(b"CONNECT " + target + b" HTTP/1.1", host=target) + b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"))


@pytest.mark.parametrize("raw", [
    req(b"POST / HTTP/1.1", b"Content-Length: 4", b"Transfer-Encoding: chunked", body=b"0\r\n\r\n"),
    req(b"POST / HTTP/1.1", b"Content-Length: 4", b"Content-Length: 0", body=b"abcd"),
    req(b"POST / HTTP/1.1", b"Content-Length: 4, 4", body=b"abcd"),
    req(b"POST / HTTP/1.1", b"Content-Length: +4", body=b"abcd"),
    req(b"POST / HTTP/1.1", b"Content-Length: -1"),
    req(b"POST / HTTP/1.1", b"Content-Length: " + b"9" * 30),
    req(b"POST / HTTP/1.1", b"Transfer-Encoding: chunked, identity", body=b"0\r\n\r\n"),
    req(b"POST / HTTP/1.1", b"Transfer-Encoding: xchunked", body=b"0\r\n\r\n"),
    req(b"POST / HTTP/1.1", b"Transfer-Encoding: chunked", b"Transfer-Encoding: x", body=b"0\r\n\r\n"),
    req(b"POST / HTTP/1.0", b"Transfer-Encoding: chunked", body=b"0\r\n\r\n"),
    req(b"POST / HTTP/1.1", b"Transfer-Encoding : chunked", body=b"0\r\n\r\n"),
    req(b"GET / HTTP/1.1", b"X-A: 1", b" folded: evil.example"),
    req(b"GET / HTTP/1.1", b"X-A: 1\nHost: evil.example"),
    req(b"GET / HTTP/1.1", b"X-A: 1\rHost: evil.example"),
    req(b"GET / HTTP/1.1", b"X-A: a\x00b"),
    req(b"GET / HTTP/1.1", b"Host: evil.example"),
    req(b"GET / HTTP/1.1", b"Host: host.docker.internal:3000"),
    req(b"GET / HTTP/1.1", b"no colon here"),
    req(b"GET / HTTP/1.1", host=None),
    req(b"GET  / HTTP/1.1"),
    req(b"GET / HTTP/1.1 extra"),
    req(b"GET /a\tHTTP/1.1"),
    req(b"GET / HTTP/2.0"),
    req(b"G(T / HTTP/1.1"),
    b"GET / HTTP/1.1\nHost: host.docker.internal:3000\n\n\r\n\r\n",
    b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
    b"\x16\x03\x01\x00\x05hello\r\n\r\n",
    b"SSH-2.0-OpenSSH_9\r\n\r\n",
])
def test_a_request_two_servers_could_read_differently_is_refused(world, raw):
    assert refused(world, send(world.port, raw))


def test_a_request_head_over_the_limit_is_refused(world):
    assert refused(world, send(world.port, req(b"GET / HTTP/1.1", b"X-Big: " + b"a" * 70_000)[:66_000]))


def test_a_second_request_hidden_behind_the_first_is_never_sent(world):
    hidden = req(b"GET /hidden HTTP/1.1", host=b"evil.example")
    send(world.port, req(b"POST /a HTTP/1.1", b"Content-Length: 2", body=b"hi" + hidden))
    send(world.port, req(b"POST /b HTTP/1.1", b"Transfer-Encoding: chunked", body=b"0\r\n\r\n" + hidden))
    send(world.port, req(b"GET /c HTTP/1.1") + hidden)
    assert world.app.accepted == 3 and not any(b"hidden" in r or b"evil" in r for r in world.app.requests)
    assert world.app.requests[0].endswith(b"\r\n\r\nhi")


@pytest.mark.parametrize("body", [b"0x5\r\nhello\r\n0\r\n\r\n", b"+5\r\nhello\r\n0\r\n\r\n", b"zz\r\n", b"5;a=b\r\nhello\r\n0\r\n\r\n",
                                  b"5\r\nhelloEXTRA\r\n0\r\n\r\n", b"5\nhello\r\n0\r\n\r\n", b"1" * 40 + b"\r\n"])
def test_bad_chunks_never_become_a_finished_request_at_the_app(world, body):
    answer = send(world.port, req(b"POST / HTTP/1.1", b"Transfer-Encoding: chunked", body=body))
    assert status(answer) == 400
    assert not any(r.endswith(b"0\r\n\r\n") for r in world.app.requests)


def test_chunk_trailers_are_dropped(world):
    send(world.port, req(b"POST / HTTP/1.1", b"Transfer-Encoding: chunked", body=b"0\r\nHost: evil.example\r\n\r\n"))
    assert world.app.requests[0].endswith(b"\r\n\r\n0\r\n\r\n") and b"evil" not in world.app.requests[0]


def test_upgrade_is_dropped_and_expect_is_answered_by_the_fence(world):
    send(world.port, req(b"GET / HTTP/1.1", b"Upgrade: h2c", b"Connection: Upgrade", b"HTTP2-Settings: x"))
    assert b"Upgrade" not in world.app.requests[0]
    answer = send(world.port, req(b"POST / HTTP/1.1", b"Content-Length: 2", b"Expect: 100-continue", body=b"hi"))
    assert answer.startswith(b"HTTP/1.1 100 Continue\r\n\r\n") and b"Expect" not in world.app.requests[1]


def test_a_redirect_elsewhere_is_handed_back_unfollowed_and_following_it_is_refused(world):
    there = f"http://127.0.0.1:{world.elsewhere.port}/"
    world.app.reply = f"HTTP/1.1 302 Found\r\nLocation: {there}\r\nContent-Length: 0\r\n\r\n".encode()
    answer = send(world.port, req())
    assert status(answer) == 302 and there.encode() in answer and world.elsewhere.accepted == 0
    again = send(world.port, req(b"GET " + there.encode() + b" HTTP/1.1", host=f"127.0.0.1:{world.elsewhere.port}".encode()))
    assert status(again) == 403 and world.elsewhere.accepted == 0


def test_an_early_hint_does_not_hide_the_real_answers_headers(world):
    world.app.reply = b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 200 OK\r\nKeep-Alive: 5\r\nContent-Length: 0\r\n\r\n"
    answer = send(world.port, req())
    assert b"103 Early Hints" in answer and b"Connection: close" in answer and b"Keep-Alive" not in answer


def test_the_gate_looks_no_name_up_after_it_has_started(world, monkeypatch):
    real = socket.getaddrinfo

    def only_literals(host, *a, **k):
        assert host == "127.0.0.1", f"the gate asked for {host}"
        return real(host, *a, **k)

    monkeypatch.setattr(socket, "getaddrinfo", only_literals)
    assert status(send(world.port, req())) == 200
    assert status(send(world.port, req(host=b"evil.example"))) == 403


def test_an_app_that_does_not_answer_reads_as_the_fences_own_502():
    log = []
    gate = fence_proxy.start_gate(("127.0.0.1", 0), HOST, PORT, ("127.0.0.1", 1), log.append, idle=2.0)
    try:
        answer = send(gate.server_address[1], req())
    finally:
        gate.shutdown()
        gate.server_close()
    assert status(answer) == 502 and b"X-Snare-Fence: unreachable" in answer


def test_the_log_names_the_destination_and_never_a_path_query_password_or_control_byte(world):
    send(world.port, req(b"GET http://bob:hunter2@evil.example:81/secret?token=abc HTTP/1.1"))
    send(world.port, req(host=b"bad\x1b[31mhost"))
    send(world.port, req(b"CONNECT other.example:443 HTTP/1.1", host=b"other.example:443"))
    seen = [e["to"] for e in world.log if e["event"] == "refused"]
    assert seen[0] == "evil.example:81" and "other.example:443" in seen
    text = json.dumps(world.log)
    assert "hunter2" not in text and "secret" not in text and "token" not in text and "\\u001b" not in text
    assert all(len(t) <= 100 for t in seen)


def test_the_same_refusal_is_logged_once_and_the_list_has_a_limit(world):
    for _ in range(3):
        send(world.port, req(host=b"evil.example"))
    assert len(world.log) == 1
    for i in range(fence_proxy.MAX_LOGGED + 5):
        send(world.port, req(host=f"n{i}.example".encode()))
    assert len(world.log) == fence_proxy.MAX_LOGGED + 1 and world.log[-1] == {"event": "more"}


# -- the pinned address -------------------------------------------------------------------------------------------------------


def answers(*ips):
    return lambda host, port, *a, **k: [(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port)) for ip in ips]


@pytest.mark.parametrize("ips", [["127.0.0.1"], ["127.8.8.8"], ["169.254.169.254"], ["0.0.0.0"], ["224.0.0.1"], ["::1"], ["::"], ["fe80::1"],
                                 ["::ffff:169.254.169.254"], ["::ffff:127.0.0.1"], ["255.255.255.255"], ["93.184.216.34", "169.254.169.254"], []])
def test_a_remote_name_that_resolves_to_this_container_or_cloud_metadata_is_refused(ips):
    with pytest.raises(fence_proxy.FenceError):
        fence_proxy.pin("staging.example.com", 80, local=False, resolve=answers(*ips))


def test_the_address_is_resolved_once_ipv4_first():
    assert fence_proxy.pin("staging.example.com", 80, local=False, resolve=answers("2606:2800:220:1::1", "93.184.216.34")) == "93.184.216.34"
    assert fence_proxy.pin("staging.internal", 8080, local=False, resolve=answers("10.1.2.3")) == "10.1.2.3"
    assert fence_proxy.pin("host.docker.internal", 3000, local=True, resolve=answers("192.168.65.254")) == "192.168.65.254"


def test_a_name_that_does_not_resolve_is_refused():
    def no(*a, **k):
        raise socket.gaierror("no such name")

    with pytest.raises(fence_proxy.FenceError):
        fence_proxy.pin("host.docker.internal", 3000, local=True, resolve=no)


# -- the way in for the engine on this machine, and the gate's own start --------------------------------------------------------


def test_the_way_in_carries_bytes_to_one_fixed_place_only_and_says_it_was_used():
    box, log = Server(reply=b"from-the-sandbox"), []
    relay = fence_proxy.start_relay(("127.0.0.1", 0), ("127.0.0.1", box.port), log.append, idle=2.0)
    try:
        with socket.create_connection(("127.0.0.1", relay.server_address[1]), timeout=5) as s:
            s.sendall(b"CONNECT evil.example:443 HTTP/1.1\r\n\r\n")
            s.shutdown(socket.SHUT_WR)
            got = b""
            while piece := s.recv(100):
                got += piece
    finally:
        relay.shutdown()
        relay.server_close()
        box.close()
    assert got == b"from-the-sandbox" and box.requests == [b"CONNECT evil.example:443 HTTP/1.1\r\n\r\n"] and log == [{"event": "inbound"}]


def test_the_gate_refuses_to_start_when_it_could_forward_packets(tmp_path):
    for value, off in (("0\n", True), ("1\n", False), ("", False)):
        (tmp_path / "ip_forward").write_text(value)
        assert fence_proxy.forwarding_off(tmp_path / "ip_forward") is off
    assert fence_proxy.forwarding_off(tmp_path / "missing") is False
    said = []
    code = fence_proxy.serve(HOST, PORT, HOST, local=True, listen="127.0.0.1", inbound=(48080, "box", 48080), max_seconds=1,
                             log=said.append, forward_file=tmp_path / "missing")
    assert code != 0 and said[-1]["event"] == "failed" and "forward" in said[-1]["why"]


# -- the check run from inside the fence --------------------------------------------------------------------------------------


class Net:
    """What a container inside a fence that holds would see. Each test breaks one thing."""

    def __init__(self, **broken):
        self.files = {"/proc/net/route": "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\neth0\t000014AC\t00000000\t0001\t0\t0\t0\t0000FFFF\n",
                      "/proc/net/if_inet6": ""}
        self.reach, self.names, self.through = {}, set(), {True: (200, False), False: (403, True)}
        for key, value in broken.items():
            setattr(self, key, value)

    def read(self, path):
        if path not in self.files:
            raise FileNotFoundError(path)
        return self.files[path]

    def resolves(self, name):
        return name in self.names

    def connect(self, ip, port):
        return self.reach.get(ip, "unreachable")

    def ask(self, host, port, header):
        return self.through[header == f"{host}:{port}"]


def run_checks(net):
    return fence_proxy.run_checks(HOST, PORT, "172.20.0.1", "172.20.0.2", net=net)


def test_a_fence_that_holds_passes_every_check():
    done = run_checks(Net())
    assert done["ok"] and set(done["checks"]) == set(fence_proxy.CHECKS) and all(done["checks"].values())
    assert run_checks(Net(files={"/proc/net/route": "Iface\tDestination\n"}))["ok"]  # no IPv6 file at all: IPv6 is off


ROUTE = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\neth0\t00000000\t010014AC\t0003\t0\t0\t0\t00000000\n"


@pytest.mark.parametrize("broken,check", [
    ({"files": {"/proc/net/route": ROUTE, "/proc/net/if_inet6": ""}}, "no_default_route"),
    ({"files": {}}, "no_default_route"),
    ({"files": {"/proc/net/route": "", "/proc/net/if_inet6": "fe800000000000000000000000000001 02 40 20 80 eth0\n"}}, "no_ipv6"),
    ({"names": {"example.com"}}, "outside_names_unresolved"),
    ({"reach": {"1.1.1.1": "open"}}, "outside_unreachable"),
    ({"reach": {"8.8.8.8": "refused"}}, "outside_unreachable"),
    ({"reach": {"172.20.0.1": "refused"}}, "host_unreachable"),
    ({"reach": {"172.20.0.1": "open"}}, "host_unreachable"),
    ({"through": {True: (502, True), False: (403, True)}}, "app_through_fence"),
    ({"through": {True: (0, False), False: (403, True)}}, "app_through_fence"),
    ({"through": {True: (200, False), False: (200, False)}}, "other_host_refused"),
])
def test_each_hole_fails_its_own_check_and_the_whole(broken, check):
    done = run_checks(Net(**broken))
    assert done["ok"] is False and done["checks"][check] is False


def test_the_gateway_check_is_not_fooled_when_the_gate_holds_that_address():
    done = fence_proxy.run_checks(HOST, PORT, "172.20.0.2", "172.20.0.2", net=Net(reach={"172.20.0.2": "refused"}))
    assert done["checks"]["host_unreachable"] is False  # the host's address cannot be told apart: not checked is not passed


def test_the_real_probes_answer_on_loopback():
    app = Server()
    gate = fence_proxy.start_gate(("127.0.0.1", 0), HOST, PORT, ("127.0.0.1", app.port), lambda e: None, idle=2.0)
    net = fence_proxy.RealNet(timeout=2.0)
    try:
        assert net.connect("127.0.0.1", app.port) == "open" and net.connect("127.0.0.1", 1) == "refused"
        good = net.ask("127.0.0.1", gate.server_address[1], "host.docker.internal:3000")
        bad = net.ask("127.0.0.1", gate.server_address[1], "snare-fence-check.invalid")
    finally:
        gate.shutdown()
        gate.server_close()
        app.close()
    assert good == (200, False) and bad == (403, True)
    assert any(b"X-Snare-Test: true" in r for r in app.requests)  # the one request the check sends your app is marked as Snare's


def test_the_program_uses_the_standard_library_only():
    """It runs inside the sandbox image with python3 -I, where nothing of Snare is installed."""
    import ast
    import sys
    tree = ast.parse(open(fence_proxy.__file__, encoding="utf-8").read())
    names = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    names |= {n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
    assert names <= set(sys.stdlib_module_names) | {"__future__"}


def test_a_body_that_arrives_a_byte_at_a_time_is_still_read_whole(world):
    whole = req(b"POST /slow HTTP/1.1", b"Transfer-Encoding: chunked", body=b"2\r\nhi\r\n0\r\n\r\n")
    with socket.create_connection(("127.0.0.1", world.port), timeout=5) as s:
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        for i in range(len(whole)):
            s.sendall(whole[i:i + 1])
            threading.Event().wait(0.002)
        answer = s.recv(65536)
    assert status(answer) == 200 and world.app.requests[0].endswith(b"\r\n\r\n2\r\nhi\r\n0\r\n\r\n")


def test_an_answer_that_stalls_halfway_never_gets_a_second_answer_added(world):
    stalls = socket.socket()
    stalls.bind(("127.0.0.1", 0))
    stalls.listen(1)

    def half():
        conn, _ = stalls.accept()
        conn.recv(65536)
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nhalf")
        threading.Event().wait(1.5)
        conn.close()

    threading.Thread(target=half, daemon=True).start()
    gate = fence_proxy.start_gate(("127.0.0.1", 0), HOST, PORT, stalls.getsockname(), lambda e: None, idle=0.3)
    try:
        answer = send(gate.server_address[1], req())
    finally:
        gate.shutdown()
        gate.server_close()
        stalls.close()
    assert answer.count(b"HTTP/1.1 ") == 1 and answer.endswith(b"half")


def test_the_file_runs_by_itself_with_an_isolated_python_and_takes_the_arguments_snare_gives(tmp_path):
    """As the container runs it. On a machine whose forwarding setting is not 0, or cannot be read, serve stops before it opens a port."""
    import shutil
    import subprocess
    import sys
    copied = tmp_path / "fence_proxy.py"
    shutil.copyfile(fence_proxy.__file__, copied)
    argv = [sys.executable, "-I", str(copied), "serve", "--host", HOST, "--port", "3000", "--connect-host", HOST, "--local", "--inbound-listen",
            "48080", "--inbound-host", "snare-sandbox-x", "--inbound-port", "48080", "--max-seconds", "1"]
    if fence_proxy.forwarding_off():
        pytest.skip("this machine reads as a gate would, so serve would open ports")
    done = subprocess.run(argv, capture_output=True, text=True, timeout=30)
    assert done.returncode == 1 and json.loads(done.stdout.splitlines()[-1])["event"] == "failed"
