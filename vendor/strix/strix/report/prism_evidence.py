# Added by Prism (2026). Copyright 2026 Prism AI. Licensed under the Apache License, Version 2.0.
"""Redacted HTTP evidence for a filed finding (patch P1, see PRISM-CHANGES.md).

The one rule: a credential value is never written. Request headers are an allowlist (every other header is dropped, and a
credential header leaves only its name), cookies leave only their names, secret-named query and body values and anything
shaped like a token are masked, and every credential value seen in any of the finding's exchanges is then removed wherever
it was repeated. When in doubt a value is masked or left out.
"""

from __future__ import annotations

import asyncio
import html
import json
import logging
import os
import re
import tempfile
import zlib
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, quote, quote_plus, unquote, unquote_plus, urlsplit


logger = logging.getLogger(__name__)

ENABLE_ENV = "STRIX_PRISM_EVIDENCE"
FOLDER = "prism-evidence"
SCHEMA = 1
TIMEOUT_S: float = 20
MAX_FILE_BYTES = 65_536
MAX_IDS = 10
MAX_URL_CHARS = 2_000
_MAX_LOCATION_CHARS = 500
_REPORT_ID = re.compile(r"[A-Za-z0-9_-]{1,40}")
_REQUEST_ID = re.compile(r"[0-9]{1,20}")
_METHOD = re.compile(r"[A-Z]{1,10}")
_BLANK_LINE = re.compile(rb"\r?\n\r?\n")
MASK = "[redacted]"
MAX_BODY_BYTES = 2_048
MAX_EXCERPT_BYTES = 4_096
MAX_INFLATED_BYTES = 1_000_000
MAX_INPUT_BYTES = 2_000_000
_MAX_JSON_CHARS = 262_144
_MAX_HEAD_BYTES = 65_536
_MAX_REQUEST_BODY_CHARS = 32_768
_TEXT_WINDOW = 16_384
_WINDOW_TAIL = 512
_MAX_HEADER_CHARS = 200
_MAX_NAMES = 20
_MAX_DEPTH = 12
_MIN_LEARNED = 6
_MIN_LEARNED_IN_PATH = 16
_MAX_LEARNED = 300

KEPT_REQUEST_HEADERS = ("accept", "content-type", "origin", "x-requested-with", "x-prism-test")
_AUTH_SCHEMES = {"basic", "bearer", "digest", "negotiate", "ntlm", "hoba", "oauth", "apikey", "token"}

_WORDS = (
    r"auth|token|key|secret|session|cookie|csrf|xsrf|passw|passwd|pwd|passphrase|bearer|jwt|"
    r"credential|signature|sess_?id"
)
# Names that mean a secret anywhere inside them, and short names that mean one only as the whole word.
_SECRET_NAME = re.compile(
    rf"(?:{_WORDS})|(?:^|[_.\-\[])(?:pass|pw|sig|sid|otp|code|pin|api)(?:$|[_.\-\]])", re.IGNORECASE
)
_HEADER_NAME = re.compile(r"[a-z0-9_-]{1,40}")
_COOKIE_NAME = re.compile(r"[A-Za-z0-9_.\-\[\]]{1,64}")
_HOST = re.compile(r"[A-Za-z0-9._-]{1,253}|[0-9A-Fa-f:.]{2,45}")

_JWT = re.compile(r"eyJ[\w-]+\.[\w-]+\.[\w-]*")
_LONG_RUN = re.compile(r"[A-Za-z0-9+/=_-]{32,}")
_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_KNOWN_KEY = re.compile(
    r"(?<![A-Za-z0-9])(?:(?:sk|rk|pk)[-_](?:live|test|proj|ant)?[-_]?[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9]{16,}|"
    r"github_pat_[A-Za-z0-9_]{20,}|xox[abeoprs]-[A-Za-z0-9-]{8,}|(?:AKIA|ASIA)[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|"
    r"npm_[A-Za-z0-9]{30,}|glpat-[A-Za-z0-9_-]{16,}|whsec_[A-Za-z0-9]{16,}|ph[cx]_[A-Za-z0-9]{20,})"
)
_PEM = re.compile(r"-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----(?:(?!-----END)[\s\S])*(?:-----END[A-Z ]{0,40}-----|$)")
_USERINFO = re.compile(r"(://)[^/\s\"'<>@]{1,256}@")
_SCHEME_VALUE = re.compile(r"\b(bearer|basic|token|apikey)([ \t]{1,5})([A-Za-z0-9._~+/=-]{8,})", re.IGNORECASE)
# name = value or name: value, where the name holds a secret word: forms, config files, scripts, JSON that was not parsed.
_ASSIGNED = re.compile(
    rf"""((?<![\w.-])[\w.-]{{0,40}}?(?:{_WORDS}|_pw|_pass(?![a-z]))[\w.-]{{0,40}}(?:\\?["'])?[ \t]{{0,5}}[:=]>?[ \t]{{0,5}})"""
    r"""(\\?"(?:[^"\\\r\n]|\\.)*(?:\\?")?|'[^'\r\n]*'?|(?!\[redacted\])[^\s&;,<>"'}\]\\]+)""",
    re.IGNORECASE,
)
# A secret name that opens a list or an object: the values inside cannot be told apart in free text, so the text ends there.
_OPENS = re.compile(
    rf"""(?<![\w.-])[\w.-]{{0,40}}?(?:{_WORDS})[\w.-]{{0,40}}(?:\\?["'])?[ \t]{{0,5}}[:=][ \t]{{0,5}}(?=[\[{{](?!redacted\]))""",
    re.IGNORECASE,
)
# A line of an environment file: every value of one is treated as a credential.
_ENV_LINE = re.compile(r"(?m)^([ \t]{0,8}(?:export[ \t]{1,4})?[A-Z][A-Z0-9_]{2,64}=)([^\r\n]+)")
_TAG = re.compile(r"<(?:input|meta)\b[^<>]{0,1000}>", re.IGNORECASE)
_TAG_VALUE = re.compile(r"""\b(value|content)(\s{0,5}=\s{0,5})("[^"]*"|'[^']*'|[^\s>]+)""", re.IGNORECASE)
_TAG_WORDS = re.compile(rf"{_WORDS}", re.IGNORECASE)
_CREDENTIAL_FILE = re.compile(
    r"(?:^|/)(?:\.env[^/]*|[^/]*\.env|\.npmrc|\.netrc|\.htpasswd|\.pgpass|id_(?:rsa|dsa|ecdsa|ed25519)|[^/]*\.(?:pem|key|p12|pfx))$"
    r"|(?:^|/)(?:\.git|\.aws|\.ssh)/",
    re.IGNORECASE,
)
# The path segment after one of these words is often the credential itself (a reset link, an invitation).
_LINK_WORDS = {"reset", "reset-password", "password-reset", "token", "verify", "confirm", "invite", "invitation",
               "magic", "magic-link", "activate", "unsubscribe", "share", "session"}


class Learned:
    """The credential values seen in one finding's exchanges. They are removed wherever they are repeated."""

    def __init__(self) -> None:
        self.values: set[str] = set()
        # More values than can be removed from every field quickly: then no free text is kept at all.
        self.overflow = False
        self._cached: list[str] | None = None

    def add(self, value: Any) -> None:
        if not isinstance(value, str):
            return
        value = value.strip().strip("\"'")
        if len(value) < _MIN_LEARNED or value == MASK or value in self.values:
            return
        if len(self.values) >= _MAX_LEARNED:
            self.overflow = True
            return
        self.values.add(value)
        self._cached = None

    def _forms(self) -> list[str]:
        """Each value as written, URL-encoded or decoded, and as JSON or HTML would write it. Longest first."""
        if self._cached is not None:
            return self._cached
        forms: set[str] = set()
        for v in self.values:
            forms.update((v, quote(v, safe=""), quote_plus(v), unquote(v), html.escape(v), json.dumps(v)[1:-1]))
        self._cached = sorted((f for f in forms if len(f) >= _MIN_LEARNED), key=len, reverse=True)
        return self._cached

    def scrub(self, text: str) -> str:
        for form in self._forms():
            if form in text:
                text = text.replace(form, MASK)
        return text

    def scrub_url(self, url: str) -> str:
        """For an address: a short value goes only where it is a whole path segment or query value, so a word an app
        also uses in its paths does not wipe them; a long one goes wherever it appears."""
        forms = self._forms()
        for form in forms:
            if len(form) >= _MIN_LEARNED_IN_PATH and form in url:
                url = url.replace(form, MASK)
        whole = set(forms)
        pieces = re.split(r"([/?&=;])", url)
        return "".join(MASK if piece in whole else piece for piece in pieces)


def secret_name(name: str) -> bool:
    return bool(_SECRET_NAME.search(name))


def _long_run(match: re.Match[str]) -> str:
    run = match.group(0)
    return run if _UUID.fullmatch(run) else MASK


def mask_tokens(text: str) -> str:
    """Anything shaped like a token, whatever it is called."""
    text = _PEM.sub(MASK, text)
    text = _JWT.sub(MASK, text)
    text = _KNOWN_KEY.sub(MASK, text)
    return _LONG_RUN.sub(_long_run, text)


def redact_text(text: str, learned: Learned | None = None) -> str:
    """A page, a script, a config file or any string value: tokens, and values that sit next to a secret name."""
    learned = learned if learned is not None else Learned()

    def tag(match: re.Match[str]) -> str:
        found = match.group(0)
        if not _TAG_WORDS.search(found):
            return found

        def value(part: re.Match[str]) -> str:
            learned.add(part.group(3))
            return f'{part.group(1)}{part.group(2)}"{MASK}"'

        return _TAG_VALUE.sub(value, found)

    def userinfo(match: re.Match[str]) -> str:
        learned.add(match.group(0)[len(match.group(1)):-1].rpartition(":")[2])
        return f"{match.group(1)}{MASK}@"

    def keyed(match: re.Match[str]) -> str:
        learned.add(match.group(3))
        return f"{match.group(1)}{match.group(2)}{MASK}"

    def assigned(match: re.Match[str]) -> str:
        value = match.group(2)
        if MASK in value:
            return match.group(0)
        learned.add(value.strip("\\\"'"))
        quoted = value[: len(value) - len(value.lstrip("\\\"'"))]
        return f"{match.group(1)}{quoted}{MASK}{quoted}"

    def env_line(match: re.Match[str]) -> str:
        learned.add(match.group(2))
        return f"{match.group(1)}{MASK}"

    opened = _OPENS.search(text)
    if opened:
        text = text[: opened.end()] + MASK
    text = _TAG.sub(tag, text)
    text = _USERINFO.sub(userinfo, text)
    text = _SCHEME_VALUE.sub(keyed, text)
    text = _ENV_LINE.sub(env_line, text)
    text = _ASSIGNED.sub(assigned, text)
    return mask_tokens(text)


def _path_segment(segment: str, previous: str, learned: Learned) -> str:
    head, semi, params = segment.partition(";")
    plain = unquote(head)
    if _JWT.search(plain) or _KNOWN_KEY.search(plain):
        learned.add(plain)
        head = MASK
    elif not _UUID.fullmatch(plain) and (
        (len(plain) >= 32 and re.fullmatch(r"[A-Za-z0-9+=_-]+", plain) and re.search(r"[A-Za-z]", plain) and re.search(r"\d", plain))
        or (previous in _LINK_WORDS and len(plain) >= 16 and re.search(r"\d", plain))
    ):
        learned.add(plain)
        head = MASK
    if semi:
        kept = []
        for part in params.split(";"):
            name, eq, value = part.partition("=")
            if eq and (secret_name(unquote(name)) or mask_tokens(unquote(value)) != unquote(value)):
                learned.add(value)
                part = f"{name}={MASK}"
            kept.append(part)
        return f"{head};{';'.join(kept)}"
    return head


def _query(query: str, learned: Learned) -> str:
    out = []
    for pair in query.split("&"):
        name, eq, value = pair.partition("=")
        plain_name, plain = unquote_plus(name), unquote_plus(value)
        if mask_tokens(plain_name) != plain_name:
            name = MASK
        if eq:
            if secret_name(plain_name):
                learned.add(plain)
                value = MASK
            elif redact_text(plain, learned) != plain or redact_text(unquote(plain), learned) != unquote(plain):
                value = MASK
            pair = f"{name}={value}"
        else:
            pair = name
        out.append(pair)
    return "&".join(out)


def redact_url(url: str, learned: Learned | None = None) -> str:
    """Scheme, host, port, path and query parameter names. No user information, no fragment, no secret value."""
    learned = learned if learned is not None else Learned()
    try:
        parts = urlsplit(url)
        host, port = parts.hostname or "", parts.port
    except ValueError:
        return MASK
    if parts.password:
        learned.add(unquote(parts.password))
    out = ""
    if parts.netloc:
        if not _HOST.fullmatch(host) or mask_tokens(host) != host:
            return MASK
        netloc = f"[{host}]" if ":" in host else host
        out = f"{parts.scheme}://{netloc}" + (f":{port}" if port is not None else "")
    elif parts.scheme:
        return MASK
    previous, segments = "", []
    for segment in parts.path.split("/"):
        segments.append(_path_segment(segment, previous, learned))
        previous = unquote(segment).lower()
    out += "/".join(segments)
    return out + (f"?{_query(parts.query, learned)}" if parts.query else "")


def keep_headers(headers: list[tuple[str, str]], learned: Learned | None = None) -> dict[str, str]:
    """The request headers whose values are kept: an allowlist, never a list of what to drop."""
    learned = learned if learned is not None else Learned()
    kept: dict[str, str] = {}
    for name, value in headers:
        low = name.strip().lower()
        if low in KEPT_REQUEST_HEADERS:
            masked = redact_url(value, learned) if low == "origin" else redact_text(value, learned)
            kept[low] = masked[:_MAX_HEADER_CHARS]
    return kept


def auth_names(headers: list[tuple[str, str]]) -> list[str]:
    """The names, never the values, of the credential headers a request carried."""
    found = set()
    for name, _value in headers:
        low = name.strip().lower()
        if _HEADER_NAME.fullmatch(low) and secret_name(low) and mask_tokens(low) == low:
            found.add(low)
    return sorted(found)[:_MAX_NAMES]


def cookie_names(set_cookie_values: list[str]) -> list[str]:
    names: list[str] = []
    for line in set_cookie_values:
        name, eq, _ = line.partition(";")[0].partition("=")
        name = name.strip()
        if eq and _COOKIE_NAME.fullmatch(name) and mask_tokens(name) == name and name not in names:
            names.append(name)
    return names[:_MAX_NAMES]


def _learn_all(node: Any, learned: Learned, depth: int = 0) -> None:
    if isinstance(node, str):
        learned.add(node)
    elif depth < _MAX_DEPTH and isinstance(node, dict):
        for value in node.values():
            _learn_all(value, learned, depth + 1)
    elif depth < _MAX_DEPTH and isinstance(node, list):
        for value in node:
            _learn_all(value, learned, depth + 1)


def _mask_node(node: Any, learned: Learned, depth: int = 0) -> Any:
    if isinstance(node, str):
        return redact_text(node, learned)
    if depth >= _MAX_DEPTH:
        return MASK if isinstance(node, dict | list) else node
    if isinstance(node, list):
        return [_mask_node(value, learned, depth + 1) for value in node]
    if not isinstance(node, dict):
        return node
    # {"name": "Authorization", "value": "..."} names its secret in a sibling.
    named = any(
        str(k).lower() in ("name", "key", "header", "field") and isinstance(v, str) and secret_name(v)
        for k, v in node.items()
    )
    out = {}
    for key, value in node.items():
        if secret_name(str(key)) or (named and str(key).lower() == "value"):
            _learn_all(value, learned)
            out[mask_tokens(str(key))] = MASK
        else:
            out[mask_tokens(str(key))] = _mask_node(value, learned, depth + 1)
    return out


def _masked_json(text: str, learned: Learned) -> str | None:
    try:
        node = json.loads(text)
        return json.dumps(_mask_node(node, learned), ensure_ascii=False, separators=(",", ":"))
    except (ValueError, RecursionError):
        return None


def _main_type(content_type: str | None) -> str:
    return (content_type or "").split(";", 1)[0].strip().lower()


def redact_body(body: str, content_type: str | None, learned: Learned | None = None) -> str | None:
    """A JSON or form request body with its secrets masked. Any other kind of body is not kept."""
    learned = learned if learned is not None else Learned()
    if not body or len(body) > _MAX_REQUEST_BODY_CHARS:
        return None
    kind = _main_type(content_type)
    if kind == "application/json" or kind.endswith("+json"):
        return _masked_json(body, learned)
    if kind != "application/x-www-form-urlencoded":
        return None
    try:
        pairs = parse_qsl(body, keep_blank_values=True, max_num_fields=500)
    except ValueError:
        return None
    out = []
    for name, value in pairs:
        if secret_name(name):
            learned.add(value)
            value = MASK
        else:
            value = redact_text(value, learned)
        out.append(f"{quote_plus(mask_tokens(name), safe='[]')}={quote_plus(value, safe='[]')}")
    return "&".join(out)


def dechunk(data: bytes) -> bytes:
    """The body of a chunked message. Data that is not chunked comes back unchanged."""
    out, at = bytearray(), 0
    while True:
        end = data.find(b"\r\n", at)
        if end < 0 or end - at > 200:
            break
        size_text = data[at:end].split(b";", 1)[0].strip()
        if not re.fullmatch(rb"[0-9a-fA-F]{1,8}", size_text):
            break
        size = int(size_text, 16)
        if size == 0:
            return bytes(out)
        out += data[end + 2 : end + 2 + size]
        at = end + 2 + size + 2
    return bytes(out) if out else data


def decode(data: bytes, encoding: str) -> bytes | None:
    """The body without its content encoding, at most 1 MB. None for an encoding that cannot be read here."""
    encoding = encoding.strip().lower()
    if encoding in ("", "identity"):
        return data[:MAX_INFLATED_BYTES]
    if encoding in ("gzip", "x-gzip"):
        windows = (16 + zlib.MAX_WBITS,)
    elif encoding == "deflate":
        windows = (zlib.MAX_WBITS, -zlib.MAX_WBITS)
    else:
        return None
    for bits in windows:
        try:
            return zlib.decompressobj(bits).decompress(data, MAX_INFLATED_BYTES)
        except zlib.error:
            continue
    return None


def _textual(content_type: str) -> bool:
    kind = _main_type(content_type)
    return (not kind or kind.startswith("text/")
            or any(word in kind for word in ("json", "xml", "javascript", "x-www-form-urlencoded")))


def excerpt(
    body: bytes, content_type: str, encoding: str, path: str, learned: Learned | None = None
) -> tuple[str | None, bool, str | None]:
    """(masked text of at most 4 KB or None, whether it was cut, the content encoding that could not be read or None).

    Secrets are masked before the text is cut, so a cut can never leave part of one behind.
    """
    learned = learned if learned is not None else Learned()
    data = decode(body[:MAX_INPUT_BYTES], encoding)
    if data is None:
        name = re.sub(r"[^a-z0-9,-]", "", encoding.strip().lower())[:20]
        return None, False, mask_tokens(name) or "unknown"
    plain_path = unquote(unquote(path.split("?", 1)[0]))
    if not _textual(content_type) or b"\x00" in data or _CREDENTIAL_FILE.search(plain_path):
        return None, False, None
    text = data.decode("utf-8", errors="replace")
    cut = len(data) >= MAX_INFLATED_BYTES or len(body) > MAX_INPUT_BYTES
    start = text.lstrip()[:2]
    if "json" in _main_type(content_type) or start[:1] == "{" or start in ('[{', '["', "[["):
        # A secret-named key can hold a list or an object, which only a whole parse can mask. JSON that is too large or
        # cut off therefore leaves no excerpt.
        masked = _masked_json(text, learned) if len(text) <= _MAX_JSON_CHARS else None
        if masked is None:
            return None, True, None
    else:
        masked = redact_text(text[:_TEXT_WINDOW], learned)
        if len(text) > _TEXT_WINDOW:
            masked, cut = masked[:-_WINDOW_TAIL], True
    encoded = learned.scrub(masked).encode("utf-8", errors="replace")
    if len(encoded) > MAX_EXCERPT_BYTES:
        encoded, cut = encoded[:MAX_EXCERPT_BYTES], True
    return encoded.decode("utf-8", errors="ignore"), cut, None


def _split_message(raw: bytes) -> tuple[bytes, list[tuple[str, str]], bytes]:
    """(head, header lines in order with repeats kept, body) of a stored HTTP message."""
    parts = _BLANK_LINE.split(raw, maxsplit=1)
    head, body = parts[0][:_MAX_HEAD_BYTES], parts[1] if len(parts) > 1 else b""
    headers = []
    for line in head.decode("iso-8859-1", errors="replace").split("\n")[1:]:
        name, colon, value = line.partition(":")
        if colon and name.strip():
            headers.append((name.strip(), value.strip()))
    return head, headers, body


def _first(headers: list[tuple[str, str]], wanted: str) -> str:
    return next((value for name, value in headers if name.lower() == wanted), "")


def _learn_headers(headers: list[tuple[str, str]], learned: Learned) -> None:
    for name, value in headers:
        low = name.lower()
        if low == "cookie":
            for pair in value.split(";"):
                learned.add(pair.partition("=")[2])
        elif low == "set-cookie":
            learned.add(value.partition(";")[0].partition("=")[2])
        elif low == "referer":
            redact_url(value, learned)
        elif secret_name(low) and low not in ("www-authenticate", "proxy-authenticate"):
            learned.add(value)
            learned.add(value.rpartition(" ")[2])


def _address(stored: Any, components: dict[str, Any], headers: list[tuple[str, str]], caido_api: Any) -> str:
    path = str(components["url_path"])
    if path.lower().startswith(("http://", "https://")):
        return path
    if not path.startswith("/"):
        raise ValueError("no path")
    host = _first(headers, "host")
    port = getattr(stored, "port", None)
    if not host and isinstance(port, int) and port != (443 if stored.is_tls else 80):
        host = f"{stored.host}:{port}"
    # Upstream's builder looks the header up as "Host" only; a request may spell it any way.
    named = {**components, "headers": {"Host": host} if host else {}}
    return str(caido_api.full_url_from_components(stored, named, {}))


def _request_part(headers: list[tuple[str, str]], body: bytes, learned: Learned) -> dict[str, Any]:
    content_type = _first(headers, "content-type")
    text = None
    if body and len(body) <= _MAX_REQUEST_BODY_CHARS:
        text = redact_body(body.decode("utf-8", errors="replace"), content_type, learned)
    if text is not None:
        text = learned.scrub(text)
    kind = _main_type(content_type)
    readable = kind in ("application/json", "application/x-www-form-urlencoded") or kind.endswith("+json")
    too_long = text is not None and len(text.encode("utf-8", errors="replace")) > MAX_BODY_BYTES
    clean = [(name, learned.scrub(value)) for name, value in headers]
    return {
        "headers": keep_headers(clean, learned),
        "auth": [name for name in auth_names(headers) if learned.scrub(name) == name],
        "body": None if too_long else text,
        "body_bytes": len(body),
        "body_type": redact_text(learned.scrub(kind), learned)[:100] or None,
        "body_truncated": too_long or (readable and len(body) > _MAX_REQUEST_BODY_CHARS),
    }


def _response_headers(headers: list[tuple[str, str]], learned: Learned) -> dict[str, str]:
    kept: dict[str, str] = {}
    for name, raw in headers:
        low, value = name.lower(), learned.scrub(raw)
        if low == "content-type":
            kept[low] = redact_text(value, learned)[:_MAX_HEADER_CHARS]
        elif low == "content-length" and re.fullmatch(r"[0-9]{1,12}", value):
            kept[low] = value
        elif low == "location":
            where = learned.scrub_url(redact_url(value, learned))
            kept[low] = where if len(where) <= _MAX_LOCATION_CHARS else MASK
        elif low == "access-control-allow-origin":
            kept[low] = value if value in ("*", "null") else redact_url(value, learned)[:_MAX_HEADER_CHARS]
        elif low == "access-control-allow-credentials" and value.lower() in ("true", "false"):
            kept[low] = value.lower()
        elif low == "www-authenticate":
            scheme = value.split(" ", 1)[0].rstrip(",")
            if scheme.lower() in _AUTH_SCHEMES:
                kept[low] = scheme
    return kept


def _exchange(request_id: str, result: Any, caido_api: Any, learned: Learned) -> dict[str, Any]:
    request, response = result.request, result.response
    if request.raw is None or response is None or not response.raw:
        raise ValueError("the stored exchange has no raw request or response")
    head, headers, body = _split_message(bytes(request.raw))
    answer_head, answer_headers, answer = _split_message(bytes(response.raw))
    # Both sides first: an exchange that is dropped below must still have its credentials removed from the others.
    _learn_headers(headers, learned)
    _learn_headers(answer_headers, learned)
    components = caido_api.parse_raw_request(head.decode("utf-8", errors="replace"))
    method = str(components["method"])
    url = learned.scrub_url(redact_url(_address(request, components, headers, caido_api), learned))
    if not _METHOD.fullmatch(method) or url == MASK or len(url) > MAX_URL_CHARS:
        raise ValueError("the stored request is not one Prism can describe")

    parsed = caido_api.parse_raw_response(answer_head + b"\r\n\r\n")
    if parsed is None or not 100 <= parsed["status_code"] <= 599:
        raise ValueError("the stored response cannot be read")
    payload = answer[:MAX_INPUT_BYTES]
    if "chunked" in _first(answer_headers, "transfer-encoding").lower():
        payload = dechunk(payload)
    text, cut, unreadable = excerpt(
        payload, _first(answer_headers, "content-type"), _first(answer_headers, "content-encoding"),
        urlsplit(str(components["url_path"])).path, learned,
    )
    cookies = cookie_names([value for name, value in answer_headers if name.lower() == "set-cookie"])
    return {
        "id": request_id,
        "method": method,
        "url": url,
        "status": parsed["status_code"],
        "request": _request_part(headers, body, learned),
        "response": {
            "headers": _response_headers(answer_headers, learned),
            "sets_cookies": [name for name in cookies if learned.scrub(name) == name],
            "body_bytes": len(answer),
            "excerpt": text,
            "excerpt_truncated": cut,
            "encoding": unreadable,
        },
    }


def _without_text(item: dict[str, Any]) -> None:
    item["request"]["body"], item["request"]["body_truncated"] = None, item["request"]["body_bytes"] > 0
    item["response"]["excerpt"], item["response"]["excerpt_truncated"] = None, True
    item["response"]["headers"].pop("location", None)


def _exchanges(
    ids: list[str], fetched: dict[str, Any], caido_api: Any
) -> tuple[list[dict[str, Any]], str | None, bool]:
    """Two passes: the first only collects the credential values of every exchange, the second writes with all of them
    known, so a value from a later exchange is also removed from an earlier one."""
    learned = Learned()
    out: list[dict[str, Any]] = []
    error = None
    for final in (False, True):
        for request_id in ids:
            if request_id not in fetched:
                continue
            try:
                made = _exchange(request_id, fetched[request_id], caido_api, learned)
            except Exception as exc:  # noqa: BLE001 - one unreadable exchange must not lose the others
                if final:
                    error = type(exc).__name__
                continue
            if final:
                out.append(made)
    if learned.overflow:
        for item in out:
            _without_text(item)
    return out, error, learned.overflow


def _encode(doc: dict[str, Any]) -> bytes:
    return json.dumps(doc, ensure_ascii=False).encode("utf-8", errors="replace")


def _fit(doc: dict[str, Any]) -> bytes:
    """The file's bytes, at most 64 KB: excerpts are shortened first, then dropped, then bodies, then whole exchanges."""

    def shorten(item: dict[str, Any], limit: int) -> None:
        text = item["response"]["excerpt"]
        if text is not None and len(text.encode()) > limit:
            item["response"]["excerpt"] = text.encode()[:limit].decode("utf-8", errors="ignore") or None
            item["response"]["excerpt_truncated"] = True

    def drop_body(item: dict[str, Any]) -> None:
        if item["request"]["body"] is not None:
            item["request"]["body"], item["request"]["body_truncated"] = None, True

    data = _encode(doc)
    for step in (lambda x: shorten(x, 1_024), lambda x: shorten(x, 0), drop_body):
        for item in reversed(doc["exchanges"]):
            if len(data) <= MAX_FILE_BYTES:
                return data
            step(item)
            doc["truncated"] = True
            data = _encode(doc)
    while len(data) > MAX_FILE_BYTES and doc["exchanges"]:
        doc["exchanges"].pop()
        doc["truncated"] = True
        data = _encode(doc)
    return data


def _write(run_dir: Path, report_id: str, data: bytes) -> None:
    folder = run_dir / FOLDER
    if folder.is_symlink():
        raise OSError("the evidence folder is a link")
    folder.mkdir(exist_ok=True)
    handle, name = tempfile.mkstemp(dir=folder, prefix=".tmp-", suffix=".json")
    temporary = Path(name)
    try:
        with os.fdopen(handle, "wb") as out:
            out.write(data)
        temporary.replace(folder / f"{report_id}.json")
    finally:
        temporary.unlink(missing_ok=True)


async def _capture(ctx: Any, report_id: str, request_ids: list[str] | None) -> None:
    if not isinstance(report_id, str) or not _REPORT_ID.fullmatch(report_id):
        return
    from strix.report.state import get_global_report_state

    state = get_global_report_state()
    if state is None:
        return
    run_dir = Path(state.get_run_dir())
    ids = [i for i in (request_ids or []) if isinstance(i, str) and _REQUEST_ID.fullmatch(i)][:MAX_IDS]
    fetched: dict[str, Any] = {}
    exchanges: list[dict[str, Any]] = []
    error: str | None = None
    overflow = False
    try:
        from strix.tools.proxy import caido_api
        from strix.tools.proxy import tools as proxy

        async def fetch() -> None:
            nonlocal error
            client = await proxy._ctx_client(ctx)
            if client is None:
                error = "NoProxyClient"
                return
            for request_id in ids:
                try:
                    # Upstream's own helpers: one Caido call at a time, under the lock every proxy tool shares.
                    found = await proxy._call(
                        client, lambda c, rid=request_id: caido_api.get_request_with_client(c, rid)
                    )
                except Exception as exc:  # noqa: BLE001 - the others may still be readable
                    error = type(exc).__name__
                    continue
                if found is not None:
                    fetched[request_id] = found

        if ids:
            try:
                await asyncio.wait_for(fetch(), TIMEOUT_S)
            except Exception as exc:  # noqa: BLE001 - what was fetched in time is kept
                error = type(exc).__name__
        exchanges, unreadable, overflow = _exchanges(ids, fetched, caido_api)
        error = error or unreadable
    except Exception as exc:  # noqa: BLE001 - the file still says that evidence failed
        error = type(exc).__name__
        exchanges = []
    written = {item["id"] for item in exchanges}
    doc = {
        "prism_evidence": SCHEMA,
        "report_id": report_id,
        "captured_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "exchanges": exchanges,
        "missing": [i for i in ids if i not in written],
        "truncated": overflow,
        "error": error,
    }
    _write(run_dir, report_id, _fit(doc))


async def capture(ctx: Any, report_id: str, request_ids: list[str]) -> None:
    """Write the redacted evidence for one report. Does nothing unless STRIX_PRISM_EVIDENCE is 1, and never raises:
    filing a finding must not fail because of its evidence. Logs name the kind of error only, never its text."""
    if os.environ.get(ENABLE_ENV) != "1":
        return
    try:
        await _capture(ctx, report_id, request_ids)
    except Exception as exc:  # noqa: BLE001 - nothing from here may reach the agent
        logger.warning("Prism evidence was not written (%s)", type(exc).__name__)
