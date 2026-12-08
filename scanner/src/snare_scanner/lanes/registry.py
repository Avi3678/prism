"""Every lane Snare knows. The three replay lanes are Snare's own code, already run by local.py; they are listed here so the verdict,
the scope file and --lanes can name them. Each scanner lane is one module in lanes/scanners/, found by file."""
from __future__ import annotations

import importlib
import pkgutil
from functools import lru_cache
from types import ModuleType

from snare_scanner.lanes.manifest import Manifest, problems

BUILTIN = (
    Manifest("exploits", "probe", "snare", "Apache-2.0", keyless=True, max_rate=10, needs_host_consent=True, touches="url",
             line="attackers_blocked", order=8,
             sends="nothing besides the requests in exploits/*.json to --url, as your test accounts and signed out: GET only, and for a chat exploit one of Snare's fixed prompts to the [ai_feature] route"),
    Manifest("access", "replay", "snare", "Apache-2.0", keyless=False, max_rate=None, needs_host_consent=False, touches="url",
             line="attackers_blocked", sends="nothing besides requests to --url, plus the model calls of the model you chose", order=10),
    Manifest("crawl", "replay", "snare", "Apache-2.0", keyless=True, max_rate=None, needs_host_consent=False, touches="url",
             line="attackers_blocked", family="access", sends="nothing besides requests to --url", order=11),
    Manifest("works", "replay", "snare", "Apache-2.0", keyless=False, max_rate=None, needs_host_consent=False, touches="url",
             line="regular_use", sends="nothing besides requests to --url, plus the model calls of the model you chose", order=12),
    Manifest("abuse", "probe", "snare", "Apache-2.0", keyless=True, max_rate=20, needs_host_consent=True, touches="url",
             line="attackers_blocked", order=13,
             sends="nothing besides requests to --url: one sign-in as account A, wrong sign-ins with made-up addresses, and the routes listed under [abuse]"),
    Manifest("surface", "probe", "snare", "Apache-2.0", keyless=True, max_rate=10, needs_host_consent=False, touches="url",
             line="attackers_blocked", order=9,
             sends="nothing outside --url's origin: when the browser engine is installed, what a browser sends when it opens up to 30 pages signed out (GET and HEAD only, no click, no form, at most 600 requests); then Snare's own GET requests, signed out, at most 103 in all: a crawl of up to 80 requests (30 pages and 30 scripts at most, every redirect counted), 6 well-known file paths, one request with a foreign Origin and at most 10 redirect tries"),
    Manifest("inject", "probe", "snare", "Apache-2.0", keyless=True, max_rate=10, needs_host_consent=False, touches="url",
             line="attackers_blocked", order=16,
             sends="nothing besides GET requests to --url: up to 20 parameters the crawl found, 2 requests each (a harmless marker, a single quote), at most 40 in all; after the surface crawl, or with its own crawl of up to 80 requests when the surface lane did not run"),
    Manifest("matrix", "probe", "snare", "Apache-2.0", keyless=True, max_rate=10, needs_host_consent=False, touches="url",
             line="attackers_blocked", order=14,
             sends="nothing besides requests to --url: every route found in your source as signed out, account A, account B and the member and admin accounts that are set (GET; a write only when you turned writes on in .snare/local.env, at most 25), at most 300 reads, at most 10 a second"),
    Manifest("race", "probe", "snare", "Apache-2.0", keyless=True, max_rate=None, needs_host_consent=False, touches="url",
             line="attackers_blocked", order=15,
             sends="nothing besides requests to --url: for each rule file in .snare/rules, one read before and after (when the rule names a read-back) and a burst of identical writes released together (at most 20 per rule, counted against the write cap of at most 25); only when you turned writes on in .snare/local.env"),
    Manifest("chat_leak", "probe", "snare", "Apache-2.0", keyless=True, max_rate=5, needs_host_consent=True, touches="url",
             line="attackers_blocked", order=54,
             sends="nothing besides requests to --url: account A's own pages you list (GET), then at most 12 prompts each as account B, signed out and account A to the [ai_feature] route; your feature's own model answers them, at your cost"),
)
# Probe lanes: Snare's own requests, one module each with run(ctx) -> LaneResult (the manifest stays in BUILTIN). Imported only when the lane runs.
PROBES = {"exploits": "snare_scanner.lanes.probes.exploits", "abuse": "snare_scanner.lanes.probes.abuse", "surface": "snare_scanner.lanes.probes.surface", "inject": "snare_scanner.lanes.probes.inject",
          "chat_leak": "snare_scanner.lanes.probes.chat_leak",
          "matrix": "snare_scanner.lanes.probes.matrix", "race": "snare_scanner.lanes.probes.race"}
# What runs without --lanes and without a lanes list in snare.scope.toml: the local command's replays, and the committed exploits when
# the repository has any (local.py leaves the exploits lane out when exploits/ is empty).
DEFAULT = ("access", "crawl", "works", "exploits")
# Names later lanes will use. snare.policy.toml may name them already (the spec's fail_on list does).
FUTURE = ("auth", "load", "ux")


@lru_cache(maxsize=1)
def _scanner_list() -> tuple[ModuleType, ...]:
    from snare_scanner.lanes import scanners

    found = []
    for info in sorted(pkgutil.iter_modules(scanners.__path__), key=lambda i: i.name):
        mod = importlib.import_module(f"{scanners.__name__}.{info.name}")
        if isinstance(getattr(mod, "MANIFEST", None), Manifest):
            found.append(mod)
    return tuple(found)


def manifests() -> dict[str, Manifest]:
    found = [*BUILTIN, *(mod.MANIFEST for mod in _scanner_list())]
    return {m.name: m for m in sorted(found, key=lambda m: (m.order, m.name))}


def names() -> list[str]:
    return list(manifests())


def scanner(name: str) -> ModuleType | None:
    return next((mod for mod in _scanner_list() if mod.MANIFEST.name == name), None)


def probe(name: str) -> ModuleType | None:
    return importlib.import_module(PROBES[name]) if name in PROBES else None


def groups() -> dict[str, str]:
    return {name: m.group for name, m in manifests().items()}


def registry_problems() -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for m in [*BUILTIN, *(mod.MANIFEST for mod in _scanner_list())]:
        if m.name in seen or m.name in FUTURE:
            out.append(f"The lane name {m.name} is used twice.")
        seen.add(m.name)
        out += problems(m)
    for name in PROBES:
        if not callable(getattr(probe(name), "run", None)):
            out.append(f"{name}: the probe module needs run().")
    for mod in _scanner_list():
        if mod.MANIFEST.kind != "scanner":
            out.append(f"{mod.MANIFEST.name}: a module in lanes/scanners must be a scanner.")
        for fn in ("prepare", "parse"):
            if not callable(getattr(mod, fn, None)):
                out.append(f"{mod.MANIFEST.name}: the scanner module needs {fn}().")
    return out
