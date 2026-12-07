"""A lane's manifest: what it runs, under which licence, what it may touch and which verdict line it feeds.
Prism's own replays (access, crawl, works) and unmodified outside programs (scanners) share this one shape."""
from __future__ import annotations

import re
from dataclasses import dataclass

KINDS = ("replay", "scanner", "probe")  # probe: Prism's own requests, run as a lane with no attack file and no browser
TOUCHES = ("url", "repo")
LINES = ("attackers_blocked", "regular_use")
NAME = re.compile(r"[a-z][a-z0-9_]{1,23}")
SPDX = re.compile(r"[A-Za-z0-9.+-]{2,40}")
VERSION = re.compile(r"\d+\.\d+\.\d+")
MAX_RATE = 20  # Prism's ceiling for any lane, in requests per second (the spec's local rate ceiling)


@dataclass(frozen=True)
class Manifest:
    name: str  # what --lanes, prism.scope.toml and prism.policy.toml call it
    kind: str  # replay (Prism's own code) or scanner (an outside program run as is)
    tool: str  # the program looked up on PATH, or "prism"
    licence: str  # SPDX id of the tool, read from its repository
    keyless: bool  # runs with no model and no key
    max_rate: int | None  # requests per second at most; None when the lane sends nothing or its tool has no rate option
    needs_host_consent: bool  # a second confirmation that the host allows it (the gate itself comes with load and abuse lanes)
    touches: str  # url (sends requests to --url) or repo (reads the repository folder)
    line: str  # the verdict line its findings belong to
    family: str = ""  # a lane that is another form of an existing one (crawl is the keyless form of access)
    install: str = ""  # a plain install hint, printed and never run
    min_version: str | None = None
    sends: str = ""  # what leaves this machine besides requests to --url, said plainly
    order: int = 100

    @property
    def group(self) -> str:
        return self.family or self.name


def problems(m: Manifest) -> list[str]:
    out: list[str] = []
    if not NAME.fullmatch(m.name):
        out.append(f"The lane name {m.name!r} must be 2 to 24 lower case letters, digits or _.")
    if m.kind not in KINDS:
        out.append(f"{m.name}: kind must be one of {', '.join(KINDS)}.")
    if m.touches not in TOUCHES:
        out.append(f"{m.name}: touches must be one of {', '.join(TOUCHES)}.")
    if m.line not in LINES:
        out.append(f"{m.name}: the verdict line must be one of {', '.join(LINES)}.")
    if not SPDX.fullmatch(m.licence or ""):
        out.append(f"{m.name}: the licence must be an SPDX id, like MIT or Apache-2.0.")
    if m.max_rate is not None and not 0 < m.max_rate <= MAX_RATE:
        out.append(f"{m.name}: max_rate must be between 1 and {MAX_RATE} requests per second, or None.")
    if m.kind not in ("replay", "probe") and not m.install:
        out.append(f"{m.name}: a scanner needs an install hint, because Prism does not bundle scanners.")
    if m.kind not in ("replay", "probe") and m.tool == "prism":
        out.append(f"{m.name}: a scanner runs an outside program; only Prism's own replay and probe lanes use the tool name prism.")
    if m.kind == "probe" and m.tool != "prism":
        out.append(f"{m.name}: a probe is Prism's own code, so its tool must be prism.")
    if m.min_version is not None and not VERSION.fullmatch(m.min_version):
        out.append(f"{m.name}: min_version must look like 8.19.0.")
    return out
