# Added by Prism (2026). Copyright 2026 Prism AI. Licensed under the Apache License, Version 2.0.
"""Tests for the redacted HTTP evidence Prism has the reporting tool write (patch P1, see PRISM-CHANGES.md).

They run two ways. With this project's own environment (`uv run pytest`) nothing is stubbed. Where its dependencies are not
installed, the few third-party names the code under test imports are replaced by small stand-ins, so the real upstream proxy
helpers (parsing, URL building, the client lock) and the real reporting tool source still run. No test opens a socket, starts a
container or calls a model.
"""

from __future__ import annotations

import asyncio
import gzip
import importlib
import importlib.util
import json
import sys
import time
import zlib
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest


ROOT = Path(__file__).resolve().parents[1]


def _stand_ins() -> None:
    """Only when the agent SDK is not installed: stand-ins for the names the code under test imports."""

    def module(name: str, **names: Any) -> ModuleType:
        made = ModuleType(name)
        made.__dict__.update(names)
        sys.modules[name] = made
        return made

    def function_tool(*args: Any, **_kwargs: Any) -> Any:
        return args[0] if args and callable(args[0]) else (lambda fn: fn)

    module("agents", function_tool=function_tool, RunContextWrapper=type("RunContextWrapper", (), {}))
    module("caido_sdk_client", BaseError=type("BaseError", (Exception,), {}), __path__=[])
    module("caido_sdk_client.types", RequestGetOptions=lambda **options: options)
    # strix.report's own __init__ pulls in the settings stack; the tests need only the folder and the global state lookup.
    module("strix.report", __path__=[str(ROOT / "strix" / "report")])
    module("strix.report.state", get_global_report_state=lambda: None)


STUBBED = importlib.util.find_spec("agents") is None
if STUBBED:
    sys.path.insert(0, str(ROOT))
    _stand_ins()

prism_evidence = importlib.import_module("strix.report.prism_evidence")


JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiI0MiJ9.c2lnbmF0dXJlLXZhbHVlLTE"
UUID = "3f2b9c1e-7a4d-4e8b-9c21-5d6f7a8b9c0d"


def dumped(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False)


# -- B1: redaction helpers ------------------------------------------------------------------------------------------------


def test_redact_url_keeps_record_ids_and_masks_secret_query_values() -> None:
    url = prism_evidence.redact_url(
        f"http://localhost:3000/api/users/{UUID}/invoices/7?token=abc&view=full&q=eyJa.b.c"
    )
    assert url == (
        f"http://localhost:3000/api/users/{UUID}/invoices/7?token=[redacted]&view=full&q=[redacted]"
    )


@pytest.mark.parametrize(
    ("url", "secret"),
    [
        ("http://ana:hunter2-pass@localhost:3000/x", "hunter2-pass"),
        (f"http://localhost:3000/verify/{JWT}", JWT),
        ("http://localhost:3000/x#access_token=frag-secret-123456", "frag-secret-123456"),
        ("http://localhost:3000/reset-password/9f8e7d6c5b4a39281706", "9f8e7d6c5b4a39281706"),
        (
            "http://localhost:3000/dl/AbC123dEf456GhI789jKl012MnO345pQr678",
            "AbC123dEf456GhI789jKl012MnO345pQr678",
        ),
        ("http://localhost:3000/a;jsessionid=ZZsecretsession1/b", "ZZsecretsession1"),
        ("http://localhost:3000/cb?code=authcode998877", "authcode998877"),
        ("http://localhost:3000/cb?x=ghp_0123456789abcdefABCD", "ghp_0123456789abcdefABCD"),
        ("http://localhost:3000/cb?u=postgres://app:pw-in-query-9@db/x", "pw-in-query-9"),
        ("http://localhost:3000/cb?api%5Fkey=zz-key-value-1", "zz-key-value-1"),
        (
            "http://localhost:3000/cb?next=%2Fa%3Ftoken%3Dnested-token-value-7",
            "nested-token-value-7",
        ),
        ("/login?next=/x&session=relative-secret-55", "relative-secret-55"),
    ],
)
def test_redact_url_never_keeps_a_credential(url: str, secret: str) -> None:
    assert secret not in prism_evidence.redact_url(url)


def test_only_listed_request_headers_keep_a_value_and_credential_headers_are_names() -> None:
    headers = [
        ("Authorization", "Bearer aaaa-secret-1"),
        ("Cookie", "sid=bbbb-secret-2"),
        ("X-Api-Key", "cccc-secret-3"),
        ("X-Custom-Session", "dddd-secret-4"),
        ("X-Whatever", "eeee-secret-5"),
        ("Accept", "application/json"),
        ("X-Prism-Test", "true"),
    ]
    kept = prism_evidence.keep_headers(headers)
    names = prism_evidence.auth_names(headers)
    assert kept == {"accept": "application/json", "x-prism-test": "true"}
    assert names == ["authorization", "cookie", "x-api-key", "x-custom-session"]
    assert "secret" not in dumped([kept, names])


def test_a_kept_header_value_is_still_masked_and_capped() -> None:
    kept = prism_evidence.keep_headers(
        [("Accept", f"text/html {JWT} " + "a b " * 200), ("Origin", "http://u:origin-pw-77@x.test")]
    )
    assert JWT not in kept["accept"] and len(kept["accept"]) <= 200
    assert kept["origin"] == "http://x.test"


def test_a_header_name_that_is_really_a_value_is_not_listed() -> None:
    names = prism_evidence.auth_names(
        [(JWT, "x"), ("Bearer abcdef123456", "x"), ("x-token-" + "a1" * 30, "y")]
    )
    assert names == []


def test_set_cookie_gives_names_only() -> None:
    names = prism_evidence.cookie_names(
        ["sid=abcdef-secret; HttpOnly; Path=/", "theme=dark", "garbage", f"{JWT}=1"]
    )
    assert names == ["sid", "theme"]


def test_redact_body_masks_secret_named_keys_in_json_and_forms() -> None:
    body = '{"user":{"password":"x","name":"n"}}'
    assert json.loads(prism_evidence.redact_body(body, "application/json")) == {
        "user": {"password": "[redacted]", "name": "n"}
    }
    form = prism_evidence.redact_body(
        "name=n&password=pw-form-1&csrf_token=t0k3n", "application/x-www-form-urlencoded"
    )
    assert form == "name=n&password=[redacted]&csrf_token=[redacted]"


@pytest.mark.parametrize(
    "body",
    [
        '{"query":"mutation { login(password: \\"inline-pass-123\\") { id } }"}',
        '{"headers":[{"name":"Authorization","value":"inline-pass-123"}]}',
        '{"apiKey":["inline-pass-123"]}',
        '{"session":{"id":"inline-pass-123"}}',
        '{"note":"Bearer inline-pass-123"}',
    ],
)
def test_redact_body_masks_credentials_hidden_inside_json(body: str) -> None:
    assert "inline-pass-123" not in prism_evidence.redact_body(body, "application/json")


def test_other_content_types_and_broken_json_give_no_body() -> None:
    multipart = '--b\r\nContent-Disposition: form-data; name="password"\r\n\r\nx\r\n--b--'
    assert prism_evidence.redact_body(multipart, "multipart/form-data; boundary=b") is None
    assert prism_evidence.redact_body('{"password": "x"', "application/json") is None
    assert prism_evidence.redact_body("password=x", "text/plain") is None


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        ('<input type="hidden" name="csrf_token" value="csrf-html-9911">', "csrf-html-9911"),
        ('<input value="csrf-html-9911" name="authenticity_token">', "csrf-html-9911"),
        ('<meta name="csrf-token" content="csrf-meta-1122">', "csrf-meta-1122"),
        ("DB_PASSWORD=env-pass-33\nHOST=db", "env-pass-33"),
        ("SMTP_PW=env-pass-44", "env-pass-44"),
        ("export STRIPE=sk_live_abcDEF123456", "sk_live_abcDEF123456"),
        ('window.cfg = {apiKey: "js-key-5566"}', "js-key-5566"),
        ("password: hunter2-text", "hunter2-text"),
        ("url postgres://admin:db-pass-77@db:5432/app", "db-pass-77"),
        ("Authorization: Bearer short-bear-88", "short-bear-88"),
        (f"token is {JWT}.", JWT),
        ("hex 0123456789abcdef0123456789abcdef end", "0123456789abcdef0123456789abcdef"),
        ("-----BEGIN RSA PRIVATE KEY-----\nMIIEpemBODY\n-----END RSA PRIVATE KEY-----", "MIIEpemBODY"),
        ("key AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"),
    ],
)
def test_redact_text_masks_credentials_in_pages_and_files(text: str, secret: str) -> None:
    assert secret not in prism_evidence.redact_text(text)


@pytest.mark.parametrize(
    "text",
    [
        '<script>window.__DATA__ = {"session":{"id":"nested-in-page-1"}}</script>',
        "const tokens = ['nested-in-page-1'];",
        '<script>{\\"apiKeys\\":[\\"nested-in-page-1\\"]}</script>',
    ],
)
def test_a_list_or_object_under_a_secret_name_in_a_page_ends_the_kept_text(text: str) -> None:
    assert "nested-in-page-1" not in prism_evidence.redact_text(text)


def test_redact_text_keeps_ordinary_text_and_uuids() -> None:
    text = f"Invoice 4821 for Acme, record {UUID}, total 120.50"
    assert prism_evidence.redact_text(text) == text


def test_dechunk_joins_a_chunked_body() -> None:
    assert prism_evidence.dechunk(b"4\r\nWiki\r\n5;ext=1\r\npedia\r\n0\r\n\r\n") == b"Wikipedia"
    assert prism_evidence.dechunk(b"not chunked at all") == b"not chunked at all"


def test_decode_inflates_gzip_and_deflate_with_a_cap() -> None:
    assert prism_evidence.decode(gzip.compress(b"hello"), "gzip") == b"hello"
    assert prism_evidence.decode(zlib.compress(b"hello"), "deflate") == b"hello"
    assert prism_evidence.decode(b"hello", "") == b"hello"
    bomb = gzip.compress(b"A" * 20_000_000)
    assert len(prism_evidence.decode(bomb, "gzip")) == 1_000_000
    assert prism_evidence.decode(b"junk", "gzip") is None
    assert prism_evidence.decode(b"junk", "br") is None


def test_excerpt_is_capped_and_unreadable_encodings_and_types_give_none() -> None:
    text, truncated, encoding = prism_evidence.excerpt(
        b"word " * 5000, "text/plain", "", "/page"
    )
    assert len(text.encode()) <= 4096 and truncated and encoding is None
    assert prism_evidence.excerpt(b"x", "text/plain", "br", "/page") == (None, False, "br")
    assert prism_evidence.excerpt(b"\x89PNG\x00", "image/png", "", "/a.png")[0] is None
    assert prism_evidence.excerpt(b"a\x00b", "", "", "/a")[0] is None


@pytest.mark.parametrize(
    "path", ["/.env", "/app/.env.local", "/.git/config", "/keys/server.pem", "/.npmrc", "/%2eenv"]
)
def test_files_that_are_credentials_themselves_get_no_excerpt(path: str) -> None:
    assert prism_evidence.excerpt(b"ANY=thing-at-all-here", "text/plain", "", path)[0] is None


def test_hostile_bodies_are_redacted_quickly() -> None:
    started = time.monotonic()
    for body in (b"token" * 200_000, b"a://" * 200_000, b"<input " * 100_000, b"A" * 2_000_000,
                 b"[" * 100_000, b"-----BEGIN PRIVATE KEY-----" * 20_000, b" " * 500_000):
        prism_evidence.excerpt(body, "text/html", "", "/x")
        prism_evidence.redact_body(body.decode(), "application/json")
    assert time.monotonic() - started < 5


# -- B2: capture() ---------------------------------------------------------------------------------------------------------


def raw_request(
    line: str, headers: list[tuple[str, str]], body: bytes = b""
) -> bytes:
    head = "\r\n".join([line, *(f"{k}: {v}" for k, v in headers)])
    return head.encode() + b"\r\n\r\n" + body


def raw_response(
    status: int, headers: list[tuple[str, str]], body: bytes = b""
) -> bytes:
    head = "\r\n".join([f"HTTP/1.1 {status} X", *(f"{k}: {v}" for k, v in headers)])
    return head.encode() + b"\r\n\r\n" + body


def stored(request: bytes, response: bytes | None, *, host: str = "localhost", tls: bool = False) -> Any:
    return SimpleNamespace(
        request=SimpleNamespace(raw=request, host=host, port=3000, is_tls=tls),
        response=None if response is None else SimpleNamespace(raw=response),
    )


PLAIN = stored(
    raw_request("GET /api/invoices/7?view=full HTTP/1.1", [("Host", "host.docker.internal:3000"), ("Accept", "application/json")]),
    raw_response(200, [("Content-Type", "application/json")], b'{"owner":"ana","total":120}'),
)


class FakeClient:
    def __init__(self, rows: dict[str, Any] | None = None, *, fail: bool = False, sleep: float = 0) -> None:
        self.rows, self.fail, self.sleep, self.calls = rows or {}, fail, sleep, []
        self.request = SimpleNamespace(get=self._get)

    async def _get(self, request_id: str, _options: Any) -> Any:
        self.calls.append(request_id)
        if self.sleep:
            await asyncio.sleep(self.sleep)
        if self.fail:
            raise ValueError("secret-in-exception-text-42")
        return self.rows.get(request_id)


@pytest.fixture
def run_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    folder = tmp_path / "strix_runs" / "localhost-3000_ab12"
    folder.mkdir(parents=True)
    state = importlib.import_module("strix.report.state")
    monkeypatch.setattr(state, "get_global_report_state", lambda: SimpleNamespace(get_run_dir=lambda: folder))
    monkeypatch.setenv("STRIX_PRISM_EVIDENCE", "1")
    return folder


def ctx_for(client: Any) -> Any:
    return SimpleNamespace(context={"caido_client": client, "agent_id": "root"})


def evidence(run_dir: Path, report_id: str = "vuln-0001") -> dict[str, Any]:
    return json.loads((run_dir / "prism-evidence" / f"{report_id}.json").read_text("utf-8"))


def capture(client: Any, ids: list[str], report_id: str = "vuln-0001") -> None:
    asyncio.run(prism_evidence.capture(ctx_for(client), report_id, ids))


@pytest.mark.parametrize("value", [None, "", "0", "true"])
def test_nothing_is_written_or_asked_unless_the_flag_is_exactly_1(
    run_dir: Path, monkeypatch: pytest.MonkeyPatch, value: str | None
) -> None:
    if value is None:
        monkeypatch.delenv("STRIX_PRISM_EVIDENCE")
    else:
        monkeypatch.setenv("STRIX_PRISM_EVIDENCE", value)
    client = FakeClient({"1": PLAIN})
    capture(client, ["1"])
    assert client.calls == [] and not (run_dir / "prism-evidence").exists()


def test_the_file_matches_the_schema_and_lists_missing_ids(run_dir: Path) -> None:
    capture(FakeClient({"1042": PLAIN}), ["1042", "1088"])
    doc = evidence(run_dir)
    assert set(doc) == {"prism_evidence", "report_id", "captured_at", "exchanges", "missing", "truncated", "error"}
    assert (doc["prism_evidence"], doc["report_id"], doc["missing"], doc["truncated"], doc["error"]) == (
        1, "vuln-0001", ["1088"], False, None)
    assert doc["exchanges"] == [{
        "id": "1042",
        "method": "GET",
        "url": "http://host.docker.internal:3000/api/invoices/7?view=full",
        "status": 200,
        "request": {"headers": {"accept": "application/json"}, "auth": [], "body": None, "body_bytes": 0,
                    "body_type": None, "body_truncated": False},
        "response": {"headers": {"content-type": "application/json"}, "sets_cookies": [], "body_bytes": 27,
                     "excerpt": '{"owner":"ana","total":120}', "excerpt_truncated": False, "encoding": None},
    }]


@pytest.mark.parametrize(
    ("line", "headers", "url"),
    [
        ("GET /a HTTP/1.1", [("host", "localhost:3000")], "http://localhost:3000/a"),
        ("GET /a HTTP/1.1", [], "http://localhost:3000/a"),
        ("GET http://localhost:3000/a HTTP/1.1", [("Host", "other")], "http://localhost:3000/a"),
    ],
)
def test_the_address_is_built_from_the_stored_request(
    run_dir: Path, line: str, headers: list[tuple[str, str]], url: str
) -> None:
    capture(FakeClient({"1": stored(raw_request(line, headers), raw_response(200, []))}), ["1"])
    assert evidence(run_dir)["exchanges"][0]["url"] == url


def test_chunked_and_gzip_responses_are_read(run_dir: Path) -> None:
    packed = gzip.compress(b'{"owner":"ana"}')
    chunked = f"{len(packed):x}\r\n".encode() + packed + b"\r\n0\r\n\r\n"
    row = stored(
        raw_request("GET /a HTTP/1.1", []),
        raw_response(200, [("Content-Type", "application/json"), ("Transfer-Encoding", "chunked"),
                           ("Content-Encoding", "gzip")], chunked),
    )
    capture(FakeClient({"1": row}), ["1"])
    assert evidence(run_dir)["exchanges"][0]["response"]["excerpt"] == '{"owner":"ana"}'


def test_a_request_with_no_stored_response_is_missing(run_dir: Path) -> None:
    capture(FakeClient({"1": stored(raw_request("GET /a HTTP/1.1", []), None)}), ["1"])
    assert evidence(run_dir)["exchanges"] == [] and evidence(run_dir)["missing"] == ["1"]


def test_a_raising_client_gives_a_file_with_the_error_type_only(
    run_dir: Path, caplog: pytest.LogCaptureFixture
) -> None:
    capture(FakeClient(fail=True), ["1"])
    doc = evidence(run_dir)
    assert doc["error"] == "ValueError" and doc["exchanges"] == [] and doc["missing"] == ["1"]
    assert "secret-in-exception-text-42" not in dumped(doc) + caplog.text


def test_no_proxy_client_is_an_error_in_the_file(run_dir: Path) -> None:
    capture(None, ["1"])
    assert evidence(run_dir)["error"] == "NoProxyClient"


def test_a_slow_proxy_is_cut_off_and_what_was_read_is_kept(
    run_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert prism_evidence.TIMEOUT_S == 20
    monkeypatch.setattr(prism_evidence, "TIMEOUT_S", 0.2)

    class SlowSecond(FakeClient):
        async def _get(self, request_id: str, _options: Any) -> Any:
            if request_id == "2":
                await asyncio.sleep(30)
            return PLAIN

    started = time.monotonic()
    capture(SlowSecond(), ["1", "2", "3"])
    doc = evidence(run_dir)
    assert time.monotonic() - started < 5
    assert doc["error"] == "TimeoutError" and [x["id"] for x in doc["exchanges"]] == ["1"]
    assert doc["missing"] == ["2", "3"]


@pytest.mark.parametrize("report_id", ["../x", "a/b", "", "x" * 41, "vuln 1", "vuln-0001\n"])
def test_a_bad_report_id_writes_nothing(run_dir: Path, report_id: str) -> None:
    capture(FakeClient({"1": PLAIN}), ["1"], report_id)
    assert not (run_dir / "prism-evidence").exists() and not list(run_dir.parent.glob("*.json"))


def test_ids_are_capped_at_ten_and_must_be_numbers(run_dir: Path) -> None:
    client = FakeClient({str(i): PLAIN for i in range(30)})
    capture(client, ["x", "1;drop", *(str(i) for i in range(30))])
    assert client.calls == [str(i) for i in range(10)]


def test_the_file_is_capped_at_64_kb(run_dir: Path) -> None:
    big = stored(
        raw_request("POST /a HTTP/1.1", [("Content-Type", "application/json")],
                    json.dumps({"n": ["word"] * 250}).encode()),
        raw_response(200, [("Content-Type", "text/plain")], ('"\\ ' * 4000).encode()),
    )
    capture(FakeClient({str(i): big for i in range(10)}), [str(i) for i in range(10)])
    path = run_dir / "prism-evidence" / "vuln-0001.json"
    assert path.stat().st_size <= 65_536 and evidence(run_dir)["truncated"] is True


def test_an_empty_id_list_rewrites_the_file_with_no_exchanges(run_dir: Path) -> None:
    capture(FakeClient({"1": PLAIN}), ["1"])
    capture(FakeClient(), [])
    assert evidence(run_dir)["exchanges"] == []


def test_the_write_leaves_no_temporary_file_and_never_follows_a_linked_folder(
    run_dir: Path, tmp_path: Path
) -> None:
    capture(FakeClient({"1": PLAIN}), ["1"])
    assert [p.name for p in (run_dir / "prism-evidence").iterdir()] == ["vuln-0001.json"]
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (run_dir / "prism-evidence" / "vuln-0001.json").unlink()
    (run_dir / "prism-evidence").rmdir()
    (run_dir / "prism-evidence").symlink_to(elsewhere)
    capture(FakeClient({"1": PLAIN}), ["1"])
    assert list(elsewhere.iterdir()) == []


def test_capture_never_raises_even_when_the_run_folder_cannot_be_found(
    run_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = importlib.import_module("strix.report.state")

    def broken() -> Any:
        raise RuntimeError("no state")

    monkeypatch.setattr(state, "get_global_report_state", broken)
    capture(FakeClient({"1": PLAIN}), ["1"])
    monkeypatch.setattr(state, "get_global_report_state", lambda: None)
    capture(FakeClient({"1": PLAIN}), ["1"])
    capture(FakeClient({"1": PLAIN}), None)  # type: ignore[arg-type]


def test_no_credential_reaches_the_file_wherever_it_sits(run_dir: Path) -> None:
    """Every value below is a credential. Each is put where a real exchange could carry it, echoes included."""
    secret_headers = [
        "Authorization", "Proxy-Authorization", "Cookie", "X-Api-Key", "X-Auth-Token", "X-CSRF-Token",
        "X-XSRF-Token", "Api-Key", "X-Session-Id", "X-Secret", "X-Amz-Security-Token", "Authentication",
        "X-JWT", "X-Access-Key", "X-Password", "X-Bearer", "X-Whatever", "X-Forwarded-Credential",
        "Idempotency-Value", "X-Custom",
    ]
    values = [f"hdrval-{i:02d}-zq" for i in range(len(secret_headers))]
    # The custom headers' values are echoed by the page: dropped as headers, and unknown to any rule.
    echoed = "echoed-cookie-value-9"
    cookie2 = "second-cookie-val-3"
    set1, set2 = "setcookie-one-4411", "setcookie-two-5522"
    password, token, api = "pw-Typed-by-agent", "resp-token-6633", "query-apikey-7744"
    request = raw_request(
        f"POST /api/login/{echoed}?api_key={api}&page=2 HTTP/1.1",
        [("Host", f"user:hostpw-8855@localhost:3000"), *zip(secret_headers, values),
         ("Cookie", f"a={echoed}; b={cookie2}"), ("Content-Type", "application/json"),
         ("Origin", f"http://x:{password}@localhost:3000"), ("Referer", f"http://localhost/?t={token}")],
        json.dumps({"email": "ana@example.test", "password": password, "echo": echoed}).encode(),
    )
    page = (
        f'<html>welcome {echoed} {cookie2} {set1} {set2} you typed {password} '
        f'<a href="/x?t={token}">x</a> {api} {JWT}'
        f'<input type="hidden" name="csrf" value="{token}">'
    ).encode()
    response = raw_response(
        302,
        [("Content-Type", "text/html"), ("Set-Cookie", f"sid={set1}; HttpOnly"),
         ("Set-Cookie", f"rid={set2}"), ("Location", f"/home?access_token={token}&s={set1}"),
         ("WWW-Authenticate", f'Bearer realm="{token}"'), ("Authorization", f"Bearer {token}"),
         ("Access-Control-Allow-Origin", f"http://{echoed}.test"), ("X-Debug", password)],
        page,
    )
    second = stored(
        raw_request(f"GET /s/{set1}/file?plain={password} HTTP/1.1", [("Host", "localhost:3000")]),
        raw_response(200, [("Content-Type", "application/json")],
                     json.dumps({"access_token": token, "msg": f"hello {cookie2}", set2: 1}).encode()),
    )
    capture(FakeClient({"1": stored(request, response), "2": second}), ["1", "2"])
    text = (run_dir / "prism-evidence" / "vuln-0001.json").read_text("utf-8")
    for secret in [*values, echoed, cookie2, set1, set2, password, token, api, JWT, "hostpw-8855"]:
        assert secret not in text, secret
    first = json.loads(text)["exchanges"][0]
    assert first["url"] == "http://localhost:3000/api/login/[redacted]?api_key=[redacted]&page=2"
    assert first["response"]["sets_cookies"] == ["sid", "rid"]
    assert first["response"]["headers"]["www-authenticate"] == "Bearer"
    assert "authorization" in first["request"]["auth"] and "ana@example.test" in first["request"]["body"]


def test_a_secret_is_masked_before_the_excerpt_is_cut_so_no_part_of_it_stays(run_dir: Path) -> None:
    secret = "straddle-secret-value-001"
    body = ("x " * 2040 + secret + " tail").encode()
    row = stored(raw_request("GET /a HTTP/1.1", [("Cookie", f"s={secret}")]),
                 raw_response(200, [("Content-Type", "text/plain")], body))
    capture(FakeClient({"1": row}), ["1"])
    assert "straddle" not in evidence(run_dir)["exchanges"][0]["response"]["excerpt"]


def test_a_short_learned_value_does_not_wipe_an_ordinary_path(run_dir: Path) -> None:
    row = stored(raw_request("GET /api/members/7 HTTP/1.1", []),
                 raw_response(200, [("Content-Type", "application/json")], b'{"session":{"role":"member"}}'))
    capture(FakeClient({"1": row}), ["1"])
    assert evidence(run_dir)["exchanges"][0]["url"].endswith("/api/members/7")


@pytest.mark.parametrize(
    ("body", "content_type"),
    [
        ('{"tokens":["nested-secret-value-1"],"pad":"' + "w " * 200_000 + '"}', "application/json"),
        ('{"session":{"id":"nested-secret-value-1"},"pad":', "application/json"),
        (')]}\'\n{"session":["nested-secret-value-1"]}', "application/json"),
        ('[{"apiKeys":["nested-secret-value-1"]},', "text/plain"),
    ],
)
def test_json_that_cannot_be_read_whole_gives_no_excerpt(body: str, content_type: str) -> None:
    text, _, _ = prism_evidence.excerpt(body.encode(), content_type, "", "/x")
    assert text is None


def test_more_credential_values_than_can_be_tracked_keeps_no_text_and_stays_fast(run_dir: Path) -> None:
    flood = json.dumps({"tokens": [f"flood-value-{i:05d}" for i in range(2000)], "late": "x"}).encode()
    row = stored(
        raw_request("POST /a HTTP/1.1", [("Content-Type", "application/json")], b'{"note":"hello"}'),
        raw_response(302, [("Content-Type", "application/json"), ("Location", "/next")], flood),
    )
    started = time.monotonic()
    capture(FakeClient({str(i): row for i in range(10)}), [str(i) for i in range(10)])
    assert time.monotonic() - started < 5
    doc = evidence(run_dir)
    assert doc["truncated"] is True and len(doc["exchanges"]) == 10
    for item in doc["exchanges"]:
        assert item["response"]["excerpt"] is None and item["request"]["body"] is None
        assert "location" not in item["response"]["headers"]
    assert "flood-value" not in dumped(doc)


# -- B3: the reporting tool calls capture() --------------------------------------------------------------------------------

CREATE_ARGS: dict[str, Any] = {
    name: "x"
    for name in (
        "title", "description", "impact", "target", "technical_analysis", "poc_description", "poc_script_code",
        "remediation_steps", "evidence", "assumptions", "counterevidence", "confidence",
        "severity_change_conditions", "fix_effort",
    )
} | {"cvss_breakdown": {}}


@pytest.fixture
def reporting(monkeypatch: pytest.MonkeyPatch) -> Any:
    """The real reporting tool module, with its filing step and its id check replaced: only the hook is under test."""
    module = importlib.import_module("strix.tools.reporting.tool")

    async def existing(_ctx: Any, ids: list[str]) -> set[str]:
        return set(ids)

    async def do_create(**_kwargs: Any) -> dict[str, Any]:
        return {"success": True, "message": "created", "report_id": "vuln-0001"}

    def do_update(**kwargs: Any) -> dict[str, Any]:
        return {"success": True, "message": "updated", "report_id": kwargs["report_id"].strip()}

    monkeypatch.setattr(module, "existing_request_ids", existing)
    monkeypatch.setattr(module, "_do_create", do_create)
    monkeypatch.setattr(module, "_do_update", do_update)
    return module


def invoke(tool: Any, client: Any, args: dict[str, Any]) -> dict[str, Any]:
    context = {"caido_client": client, "agent_id": "root"}
    if not hasattr(tool, "on_invoke_tool"):  # the stand-in decorator leaves the plain function
        return json.loads(asyncio.run(tool(SimpleNamespace(context=context), **args)))
    from agents.tool_context import ToolContext

    ctx = ToolContext(context=context, tool_name=tool.name, tool_call_id="call-1", tool_arguments="{}")
    return json.loads(asyncio.run(tool.on_invoke_tool(ctx, json.dumps(args))))


def test_creating_a_finding_with_ids_writes_evidence_and_leaves_the_result_alone(run_dir: Path, reporting: Any) -> None:
    result = invoke(reporting.create_vulnerability_report, FakeClient({"1": PLAIN}), {**CREATE_ARGS, "http_exchange_ids": ["1"]})
    assert result == {"success": True, "message": "created", "report_id": "vuln-0001"}
    assert [x["id"] for x in evidence(run_dir)["exchanges"]] == ["1"]


@pytest.mark.parametrize("ids", [None, []])
def test_creating_a_finding_without_ids_writes_nothing(run_dir: Path, reporting: Any, ids: Any) -> None:
    client = FakeClient({"1": PLAIN})
    invoke(reporting.create_vulnerability_report, client, {**CREATE_ARGS, "http_exchange_ids": ids})
    assert client.calls == [] and not (run_dir / "prism-evidence").exists()


def test_with_the_flag_off_creating_writes_nothing(
    run_dir: Path, reporting: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("STRIX_PRISM_EVIDENCE")
    result = invoke(reporting.create_vulnerability_report, FakeClient({"1": PLAIN}), {**CREATE_ARGS, "http_exchange_ids": ["1"]})
    assert result["success"] is True and not (run_dir / "prism-evidence").exists()


def test_a_refused_finding_writes_nothing(run_dir: Path, reporting: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    async def refused(**_kwargs: Any) -> dict[str, Any]:
        return {"success": False, "error": "duplicate", "report_id": "vuln-0001"}

    monkeypatch.setattr(reporting, "_do_create", refused)
    invoke(reporting.create_vulnerability_report, FakeClient({"1": PLAIN}), {**CREATE_ARGS, "http_exchange_ids": ["1"]})
    assert not (run_dir / "prism-evidence").exists()


def test_updating_the_ids_rewrites_the_file_and_omitting_them_leaves_it(run_dir: Path, reporting: Any) -> None:
    client = FakeClient({"1": PLAIN, "2": PLAIN})
    tool = reporting.update_vulnerability_report
    invoke(tool, client, {"report_id": "vuln-0001", "update_reason": "r", "http_exchange_ids": ["1"]})
    invoke(tool, client, {"report_id": "vuln-0001", "update_reason": "r", "http_exchange_ids": ["2"]})
    assert [x["id"] for x in evidence(run_dir)["exchanges"]] == ["2"]
    before = (run_dir / "prism-evidence" / "vuln-0001.json").read_bytes()
    invoke(tool, client, {"report_id": "vuln-0001", "update_reason": "r", "title": "new"})
    assert (run_dir / "prism-evidence" / "vuln-0001.json").read_bytes() == before
    invoke(tool, client, {"report_id": "vuln-0001", "update_reason": "r", "http_exchange_ids": []})
    assert evidence(run_dir)["exchanges"] == []


def test_an_update_files_evidence_under_the_id_the_update_used(run_dir: Path, reporting: Any) -> None:
    args = {"report_id": " vuln-0001 ", "update_reason": "r", "http_exchange_ids": ["1"]}
    invoke(reporting.update_vulnerability_report, FakeClient({"1": PLAIN}), args)
    assert [x["id"] for x in evidence(run_dir)["exchanges"]] == ["1"]


@pytest.mark.parametrize("which", ["create", "update"])
def test_evidence_that_fails_inside_never_fails_the_finding(
    run_dir: Path, reporting: Any, monkeypatch: pytest.MonkeyPatch, which: str
) -> None:
    async def broken(*_args: Any) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(prism_evidence, "_capture", broken)
    args = {**CREATE_ARGS} if which == "create" else {"report_id": "vuln-0001", "update_reason": "r"}
    tool = reporting.create_vulnerability_report if which == "create" else reporting.update_vulnerability_report
    assert invoke(tool, FakeClient(), {**args, "http_exchange_ids": ["1"]})["success"] is True


def test_every_changed_or_added_python_file_says_so_on_its_first_line() -> None:
    first = {
        "strix/tools/reporting/tool.py": "# Modified by Prism (2026): see vendor/strix/PRISM-CHANGES.md (P1).",
        "strix/report/prism_evidence.py": "# Added by Prism (2026).",
        "tests/test_prism_evidence.py": "# Added by Prism (2026).",
    }
    for name, notice in first.items():
        assert (ROOT / name).read_text("utf-8").split("\n", 1)[0].startswith(notice), name


def test_a_cookie_set_by_an_exchange_that_is_dropped_is_still_removed_from_the_others(run_dir: Path) -> None:
    dropped = stored(raw_request("bad-method /login HTTP/1.1", []),
                     raw_response(200, [("Set-Cookie", "sid=cookie-of-dropped-1; Path=/")]))
    echo = stored(raw_request("GET /a HTTP/1.1", []),
                  raw_response(200, [("Content-Type", "text/plain")], b"you are cookie-of-dropped-1"))
    capture(FakeClient({"1": dropped, "2": echo}), ["1", "2"])
    assert evidence(run_dir)["missing"] == ["1"] and "cookie-of-dropped-1" not in dumped(evidence(run_dir))
