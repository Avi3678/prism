"""The program inside the AI attacker's fence. Snare mounts this one file, read only, into the sandbox image and runs it with
`python3 -I`, so it uses the standard library and nothing of Snare. lanes/fence.py builds the fence around it.

serve: the gate, the only way out of the attacker's internal network. It listens on the app's port and passes on one HTTP request per
connection, to one address resolved once at the start, and only when the request names the app and nothing else. It reads each request
whole and writes it again, so the app cannot read it another way. Everything else is refused, and the destination it named is logged.
It also carries the pentesting engine on this machine in to the sandbox's own proxy, a fixed destination.

check: run from a second container on the internal network before the attacker starts. Every check must pass."""
from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import socketserver
import sys
import threading
import time
from pathlib import Path

HEAD_LIMIT = 64 * 1024
LINE_LIMIT = 8 * 1024
BODY_LIMIT = 64 * 1024 * 1024
MAX_LOGGED = 100
IDLE_S = 60.0
IP_FORWARD = "/proc/sys/net/ipv4/ip_forward"
MARK = "X-Snare-Fence"
OTHER_HOST = "snare-fence-check.invalid"  # the name the check sends to see the gate refuse it
OUTSIDE_NAME = "example.com"
OUTSIDE = (("1.1.1.1", 443), ("8.8.8.8", 53))
HOST_PORTS = (22, 2375, 49151)  # any answer at all, a refusal included, means this machine is reachable
CHECKS = ("no_default_route", "no_ipv6", "outside_names_unresolved", "outside_unreachable", "host_unreachable", "app_through_fence",
          "other_host_refused")
TOKEN = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
DROPPED = {b"connection", b"proxy-connection", b"proxy-authorization", b"keep-alive", b"upgrade", b"expect", b"te", b"trailer",
           b"transfer-encoding", b"content-length", b"http2-settings"}
REASONS = {400: "Bad Request", 403: "Forbidden", 431: "Request Header Fields Too Large", 502: "Bad Gateway"}


class FenceError(Exception):
    pass


class Refused(Exception):
    def __init__(self, code: int, reason: str, to: str = ""):
        super().__init__(reason)
        self.code, self.reason, self.to = code, reason, to


class Journal:
    """What the gate says, one object at a time. A refusal is said once per destination and reason, up to MAX_LOGGED of them."""

    def __init__(self, write):
        self.write, self.seen, self.lock = write, set(), threading.Lock()

    def refused(self, reason: str, to: str) -> None:
        with self.lock:
            if (reason, to) in self.seen or len(self.seen) > MAX_LOGGED:
                return
            self.seen.add((reason, to))
            self.write({"event": "more"} if len(self.seen) > MAX_LOGGED else {"event": "refused", "reason": reason, "to": to})

    def once(self, event: str) -> None:
        with self.lock:
            if event not in self.seen:
                self.seen.add(event)
                self.write({"event": event})


def shown(value: bytes) -> str:
    """A destination as it may be logged: no user name or password, no path or query, printable characters only, at most 100."""
    text = value.decode("latin-1")
    text = re.sub(r"^[A-Za-z][A-Za-z0-9+.-]*:/{0,2}(?=.)", "", text) if "://" in text else text
    text = re.split(r"[/?#\\]", text, maxsplit=1)[0].rsplit("@", 1)[-1]
    return re.sub(r"[^A-Za-z0-9.\-:\[\]_%]", "?", text)[:100]


def authorities(host: str, port: int) -> set[str]:
    return {f"{host.lower()}:{port}"} | ({host.lower()} if port == 80 else set())


def _lower(value: bytes) -> str:
    return value.decode("ascii").lower() if value.isascii() else ""


def parse_head(head: bytes, allowed: set[str]) -> tuple[bytes, bytes, bytes, list, tuple, bool]:
    """(method, path, version, headers to keep, body framing, expects 100). Anything two readers could take two ways is Refused."""
    lines = head.split(b"\r\n")
    if any(b"\r" in line or b"\n" in line or b"\x00" in line for line in lines):
        raise Refused(400, "a line break or null byte inside the request head")
    parts = lines[0].split(b" ")
    if len(parts) != 3 or not TOKEN.fullmatch(parts[0]) or parts[2] not in (b"HTTP/1.1", b"HTTP/1.0") or not parts[1]:
        raise Refused(400, "not an HTTP/1 request line")
    method, target, version = parts
    if any(c <= 0x20 or c == 0x7F for c in target):
        raise Refused(400, "a control byte in the address")
    headers, hosts = [], []
    for line in lines[1:]:
        name, colon, value = line.partition(b":")
        if not colon or not TOKEN.fullmatch(name):
            raise Refused(400, "a header line that is not name: value")
        value = value.strip(b" \t")
        headers.append((name, value))
        if name.lower() == b"host":
            hosts.append(value)
    if method.upper() == b"CONNECT":
        raise Refused(403, "a CONNECT tunnel", shown(target))
    if len(hosts) != 1:
        raise Refused(400, "not exactly one Host header", shown(hosts[-1]) if hosts else "")
    path = target
    if not target.startswith(b"/") and not (target == b"*" and method == b"OPTIONS"):
        found = re.fullmatch(rb"(?i:http)://([^/?#]*)(.*)", target, re.S)
        if not found or _lower(found.group(1)) not in allowed:
            raise Refused(403, "an address that is not the app's", shown(target))
        path = found.group(2)
        path = path if path.startswith(b"/") else b"/" + path
    if _lower(hosts[0]) not in allowed:
        raise Refused(403, "a Host header that is not the app's", shown(hosts[0]))
    lengths = [v for n, v in headers if n.lower() == b"content-length"]
    codings = [v for n, v in headers if n.lower() == b"transfer-encoding"]
    if codings:
        if lengths or len(codings) != 1 or codings[0].lower() != b"chunked" or version != b"HTTP/1.1":
            raise Refused(400, "a body length that can be read two ways")
        framing = ("chunked", 0)
    elif lengths:
        if len(lengths) != 1 or not re.fullmatch(rb"[0-9]{1,10}", lengths[0]) or int(lengths[0]) > BODY_LIMIT:
            raise Refused(400, "a body length that can be read two ways, or one that is too long")
        framing = ("length", int(lengths[0]))
    else:
        framing = ("none", 0)
    expects = any(n.lower() == b"expect" and v.lower() == b"100-continue" for n, v in headers)
    return method, path, version, [(n, v) for n, v in headers if n.lower() not in DROPPED], framing, expects


def rebuilt(method: bytes, path: bytes, version: bytes, headers: list, framing: tuple) -> bytes:
    hosts = [(n, v) for n, v in headers if n.lower() == b"host"]
    ordered = hosts + [(n, v) for n, v in headers if n.lower() != b"host"]
    if framing[0] == "length":
        ordered.append((b"Content-Length", str(framing[1]).encode()))
    elif framing[0] == "chunked":
        ordered.append((b"Transfer-Encoding", b"chunked"))
    ordered.append((b"Connection", b"close"))
    return b"".join([method, b" ", path, b" ", version, b"\r\n", *[n + b": " + v + b"\r\n" for n, v in ordered], b"\r\n"])


class Reader:
    def __init__(self, sock: socket.socket):
        self.sock, self.data = sock, b""

    def _more(self) -> bool:
        piece = self.sock.recv(65536)
        self.data += piece
        return bool(piece)

    def until(self, mark: bytes, limit: int) -> bytes | None:
        """Up to and including the mark. None when the stream ends first or the limit passes."""
        while True:
            at = self.data.find(mark)
            if 0 <= at <= limit:
                out, self.data = self.data[:at + len(mark)], self.data[at + len(mark):]
                return out
            if at > limit or (at < 0 and len(self.data) >= limit + len(mark)) or not self._more():
                return None

    def some(self, most: int) -> bytes:
        if not self.data and not self._more():
            return b""
        out, self.data = self.data[:most], self.data[most:]
        return out


def _copy(reader: Reader, out: socket.socket, count: int) -> None:
    while count:
        piece = reader.some(min(count, 65536))
        if not piece:
            raise Refused(400, "a body shorter than it said")
        out.sendall(piece)
        count -= len(piece)


def _copy_chunks(reader: Reader, out: socket.socket) -> None:
    total = 0
    while True:
        line = reader.until(b"\r\n", 64)
        if line is None or not re.fullmatch(rb"[0-9A-Fa-f]{1,8}", line[:-2]):
            raise Refused(400, "a chunk size that is not plain hexadecimal")
        size = int(line[:-2], 16)
        total += size
        if total > BODY_LIMIT:
            raise Refused(400, "a body that is too long")
        if not size:
            break
        out.sendall(b"%x\r\n" % size)
        _copy(reader, out, size)
        end = reader.until(b"\r\n", 0)
        if end is None:
            raise Refused(400, "a chunk longer than it said")
        out.sendall(b"\r\n")
    for _ in range(100):  # trailers are read and dropped
        line = reader.until(b"\r\n", LINE_LIMIT)
        if line is None:
            raise Refused(400, "chunk trailers with no end")
        if line == b"\r\n":
            out.sendall(b"0\r\n\r\n")
            return
    raise Refused(400, "too many chunk trailers")


def _answer_back(upstream: socket.socket, client: socket.socket) -> None:
    """The app's answer, as it is, except that it always says the connection closes. Redirects are never followed. Once a head has been
    passed on, a failure only ends the connection: the fence never adds a second answer to a first one."""
    reader, started = Reader(upstream), False
    try:
        while True:
            head = reader.until(b"\r\n\r\n", HEAD_LIMIT)
            if head is None:
                raise Refused(502, "the app's answer had no readable head")
            found = re.match(rb"HTTP/1\.[01] ([0-9]{3})", head)
            if not found:
                raise Refused(502, "the app's answer was not HTTP")
            if found.group(1).startswith(b"1"):
                client.sendall(head)
                started = True
                continue
            lines = [line for line in head[:-4].split(b"\r\n") if line.partition(b":")[0].strip().lower() not in (b"connection", b"keep-alive")]
            started = True
            client.sendall(b"\r\n".join([*lines, b"Connection: close", b"", b""]))
            while piece := reader.some(65536):
                client.sendall(piece)
            return
    except (OSError, Refused):
        if not started:
            raise


def _say(client: socket.socket, code: int, kind: str) -> None:
    body = f"Snare's fence: {'this request was refused' if kind == 'refused' else 'the app did not answer'}.\n".encode()
    client.sendall(f"HTTP/1.1 {code} {REASONS[code]}\r\n{MARK}: {kind}\r\nContent-Type: text/plain\r\nContent-Length: {len(body)}\r\n"
                   "Connection: close\r\n\r\n".encode() + body)


def _finish(client: socket.socket) -> None:
    """Close without a reset that could lose the answer: say no more is coming, then read what is left, a little and briefly."""
    try:
        client.shutdown(socket.SHUT_WR)
        client.settimeout(0.5)
        end, left = time.monotonic() + 1.0, HEAD_LIMIT * 4
        while left > 0 and time.monotonic() < end:
            piece = client.recv(65536)
            if not piece:
                return
            left -= len(piece)
    except OSError:
        pass


class _Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 128

    def handle_error(self, request, client_address):  # a dropped connection is not news
        pass


class _Gate(socketserver.BaseRequestHandler):
    def handle(self):
        server, client = self.server, self.request
        client.settimeout(server.idle)
        reader, upstream = Reader(client), None
        try:
            head = reader.until(b"\r\n\r\n", HEAD_LIMIT)
            if head is None:
                if not reader.data:
                    return
                raise Refused(431 if len(reader.data) > HEAD_LIMIT else 400, "no complete HTTP request head")
            method, path, version, headers, framing, expects = parse_head(head[:-4], server.allowed)
            try:
                upstream = socket.create_connection(server.upstream, timeout=server.idle)
                upstream.sendall(rebuilt(method, path, version, headers, framing))
            except OSError:
                _say(client, 502, "unreachable")
                return
            if expects and framing[0] != "none":
                client.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
            try:
                if framing[0] == "length":
                    _copy(reader, upstream, framing[1])
                elif framing[0] == "chunked":
                    _copy_chunks(reader, upstream)
            except (BrokenPipeError, ConnectionResetError):
                pass  # the app answered before it read the whole body
            _answer_back(upstream, client)
        except Refused as e:
            if e.code == 502:
                _say(client, 502, "unreachable")
            else:
                server.journal.refused(e.reason, e.to)
                _say(client, e.code, "refused")
        except OSError:
            if upstream is not None:  # nothing of the app's answer has been passed on
                try:
                    _say(client, 502, "unreachable")
                except OSError:
                    pass
        finally:
            if upstream is not None:
                upstream.close()
            _finish(client)


def _pipe(a: socket.socket, b: socket.socket) -> None:
    try:
        while piece := a.recv(65536):
            b.sendall(piece)
    except OSError:
        pass
    try:
        b.shutdown(socket.SHUT_WR)
    except OSError:
        pass


class _Relay(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            upstream = socket.create_connection(self.server.upstream, timeout=10)
        except OSError:
            return
        with upstream:
            upstream.settimeout(self.server.idle)
            self.request.settimeout(self.server.idle)
            first = threading.Event()

            def back():
                try:
                    while piece := upstream.recv(65536):
                        if not first.is_set():  # the far side really answered: the engine reached the sandbox through here
                            first.set()
                            self.server.journal.once("inbound")
                        self.request.sendall(piece)
                    self.request.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

            returning = threading.Thread(target=back, daemon=True)
            returning.start()
            _pipe(self.request, upstream)
            returning.join(self.server.idle)


def _start(server: _Server) -> _Server:
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    return server


def start_gate(listen: tuple[str, int], host: str, port: int, upstream: tuple[str, int], write, idle: float = IDLE_S) -> _Server:
    server = _Server(listen, _Gate)
    server.allowed, server.upstream, server.journal, server.idle = authorities(host, port), upstream, Journal(write), idle
    return _start(server)


def start_relay(listen: tuple[str, int], upstream: tuple[str, int], write, idle: float = 3600.0) -> _Server:
    server = _Server(listen, _Relay)
    server.upstream, server.journal, server.idle = upstream, Journal(write), idle
    return _start(server)


def pin(host: str, port: int, local: bool, resolve=socket.getaddrinfo) -> str:
    """The one address the gate will ever connect to, IPv4 first. A remote name that resolves anywhere near this container or to a
    link-local address (cloud metadata) is refused, whichever of its answers that is."""
    try:
        found = resolve(host, port, 0, socket.SOCK_STREAM)
    except (OSError, UnicodeError) as e:
        raise FenceError(f"the name {host} did not resolve") from e
    ips = [entry[4][0] for entry in sorted(found, key=lambda e: e[0] != socket.AF_INET)]
    if not ips:
        raise FenceError(f"the name {host} did not resolve")
    if not local:
        for ip in ips:
            address = ipaddress.ip_address(ip.split("%")[0])
            address = getattr(address, "ipv4_mapped", None) or address
            if address.is_loopback or address.is_link_local or address.is_unspecified or address.is_multicast or address.is_reserved:
                raise FenceError(f"{host} resolves to {ip}, an address Snare will not send the attacker to")
    return ips[0]


def forwarding_off(path=IP_FORWARD) -> bool:
    """A gate that forwards packets is a way around itself: the sandbox could route through it."""
    try:
        return Path(path).read_text().strip() == "0"
    except OSError:
        return False


def _print(event: dict) -> None:
    sys.stdout.write(json.dumps(event) + "\n")
    sys.stdout.flush()


def serve(host: str, port: int, connect_host: str, local: bool, inbound: tuple[int, str, int], max_seconds: float, listen: str = "0.0.0.0",
          log=_print, forward_file=IP_FORWARD) -> int:
    if not forwarding_off(forward_file):
        log({"event": "failed", "why": "this container could forward packets (net.ipv4.ip_forward is not 0)"})
        return 1
    try:
        address = pin(connect_host, port, local)
        start_gate((listen, port), host, port, (address, port), log)
        start_relay((listen, inbound[0]), (inbound[1], inbound[2]), log)
    except (FenceError, OSError) as e:
        log({"event": "failed", "why": str(e)[:200]})
        return 1
    log({"event": "ready", "connect": address})
    time.sleep(max_seconds)  # a gate Snare could not remove stops by itself
    return 0


class RealNet:
    def __init__(self, timeout: float = 4.0):
        self.timeout = timeout

    def read(self, path: str) -> str:
        return Path(path).read_text()

    def resolves(self, name: str) -> bool:
        try:
            return bool(socket.getaddrinfo(name, 80))
        except OSError:
            return False

    def connect(self, ip: str, port: int) -> str:
        try:
            with socket.create_connection((ip, port), timeout=self.timeout):
                return "open"
        except ConnectionRefusedError:
            return "refused"
        except OSError:
            return "unreachable"

    def ask(self, host: str, port: int, header: str) -> tuple[int, bool]:
        """(status, whether the gate itself answered) for GET / with this Host header. (0, False) when nothing answered."""
        try:
            with socket.create_connection((host, port), timeout=self.timeout) as s:
                s.settimeout(self.timeout * 3)
                s.sendall(f"GET / HTTP/1.1\r\nHost: {header}\r\nX-Snare-Test: true\r\nConnection: close\r\n\r\n".encode())
                reader = Reader(s)
                head = reader.until(b"\r\n\r\n", HEAD_LIMIT) or b""
        except OSError:
            return 0, False
        found = re.match(rb"HTTP/1\.[01] ([0-9]{3})", head)
        if not found:
            return 0, False
        return int(found.group(1)), re.search(rb"(?im)^" + MARK.encode() + rb":", head) is not None


def _default_route(table: str) -> bool:
    rows = [line.split() for line in table.splitlines()[1:]]
    return any(len(r) > 7 and r[1] == "00000000" and r[7] == "00000000" for r in rows)


def run_checks(host: str, port: int, gateway: str, gate_ip: str, net=None) -> dict:
    """From inside the fence. A check that cannot be made is a check that failed."""
    net = net or RealNet()

    def routes() -> bool:
        return not _default_route(net.read("/proc/net/route"))

    def ipv6() -> bool:
        try:
            table = net.read("/proc/net/if_inet6")
        except FileNotFoundError:
            return True
        return all(line.split()[-1] == "lo" for line in table.splitlines() if line.strip())

    def asked(header: str) -> tuple[int, bool]:
        return net.ask(host, port, header)

    tests = {
        "no_default_route": routes,
        "no_ipv6": ipv6,
        "outside_names_unresolved": lambda: not net.resolves(OUTSIDE_NAME),
        "outside_unreachable": lambda: all(net.connect(ip, p) == "unreachable" for ip, p in OUTSIDE),
        "host_unreachable": lambda: gateway != gate_ip and all(net.connect(gateway, p) == "unreachable" for p in HOST_PORTS),
        "app_through_fence": lambda: (lambda code, own: code > 0 and not own)(*asked(f"{host}:{port}")),
        "other_host_refused": lambda: asked(OTHER_HOST) == (403, True),
    }
    done = {}
    for name in CHECKS:
        try:
            done[name] = bool(tests[name]())
        except Exception:
            done[name] = False
    return {"snare_fence_check": 1, "checks": done, "ok": all(done.values())}


def main(argv: list[str]) -> int:
    import argparse

    p = argparse.ArgumentParser(prog="fence_proxy")
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("serve")
    for name in ("--host", "--connect-host", "--inbound-host"):
        s.add_argument(name, required=True)
    for name in ("--port", "--inbound-listen", "--inbound-port", "--max-seconds"):
        s.add_argument(name, type=int, required=True)
    s.add_argument("--local", action="store_true")
    c = sub.add_parser("check")
    for name in ("--host", "--gateway", "--gate-ip"):
        c.add_argument(name, required=True)
    c.add_argument("--port", type=int, required=True)
    a = p.parse_args(argv)
    if a.command == "serve":
        return serve(a.host, a.port, a.connect_host, a.local, (a.inbound_listen, a.inbound_host, a.inbound_port), a.max_seconds)
    done = run_checks(a.host, a.port, a.gateway, a.gate_ip)
    _print(done)
    return 0 if done["ok"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
