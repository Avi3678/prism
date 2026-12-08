"""Stand-ins for the browser engine that fetch from a REAL app over HTTP (the invoices sample, or an in-memory one): `record` writes the
reads account A is said to have made, `replay` reads them again as A, B and signed out. So what Snare compares is what the app answered."""
from __future__ import annotations

import io
import json

import httpx
from crowd_fakes import ANA, BEN, accounts
from e2e_fakes import make_report

from snare_scanner import crowd_session
from snare_scanner.attack import AttackEngines
from snare_scanner.local import run_local

ENV = {"SNARE_A_USERNAME": ANA["username"], "SNARE_A_PASSWORD": ANA["password"], "SNARE_B_USERNAME": BEN["username"],
       "SNARE_B_PASSWORD": BEN["password"], "SNARE_MODEL_PROVIDER": "none"}
MODEL_ENV = {**ENV, "SNARE_MODEL_PROVIDER": "anthropic", "ANTHROPIC_API_KEY": "sk-ant-test-123456"}
SAMPLE_READS = ["/invoices", "/", "/invoices/4821", "/api/invoices/4821"]  # what a crawl of the sample reaches as account A
FORM = '<form method="post" action="/login"><input name="email" type="email"><input name="password" type="password"></form>'


def fetch(url, paths, who, client=None):
    options = {"client_factory": client} if client else {}
    session = None
    if who:
        session, problem = crowd_session.sign_in(who, accounts(url)[who], url, {}, client or crowd_session.open_client)
        assert session, problem
    return crowd_session.fetch([url + p for p in paths], session, {}, rate_per_second=1000, sleep=lambda s: None, **options)


def engines(url, reads, client=None):
    def record(check, d, env):
        (d / "requests.jsonl").write_text("".join(json.dumps({"method": "GET", "url": url + p, "headers": {}, "postData": None}) + "\n" for p in reads))
        (d / "crawl.json").write_text(json.dumps({"visited": [{"url": f"{url}/", "depth": 0}, {"url": url + reads[0], "depth": 1}], "maxPages": 30, "maxDepth": 3}))
        (d / "recorded-A.json").write_text(json.dumps(fetch(url, reads, "A", client)))
        return make_report("passed", title="crawl" if check["id"] == "crawl" else "check")

    def replay(d, env):
        for name, who in (("A", "A"), ("B", "B"), ("anon", None)):
            (d / f"replay-{name}.json").write_text(json.dumps(fetch(url, reads, who, client)))

    return AttackEngines(nuclei=None, record=record, replay=replay, pentest=None)


def attack(repo, url, reads, client=None, model=False, **options):
    """snare attack on this folder: the keyless crawl, or (model=True) the attack file's recorded reads."""
    (repo / "attacks").mkdir(parents=True, exist_ok=True)
    (repo / "attacks" / "private-data.md").write_text("A signed-in user cannot open another account's invoices\n")
    out, err = io.StringIO(), io.StringIO()
    code = run_local(repo, url, env=MODEL_ENV if model else ENV, out=out, err=err, engines=engines(url, reads, client),
                     reach=lambda u, h: None, **options)
    report = repo / ".snare" / "report" / "report.json"
    return code, out.getvalue() + err.getvalue(), json.loads(report.read_text()) if report.exists() else None


def who(request) -> str | None:
    cookie = request.headers.get("cookie", "")
    return "ana" if "session-of-ana" in cookie else "ben" if "session-of-ben" in cookie else None


def memory(routes):
    """A client factory for an in-memory app with the sample's sign-in; routes maps a path to a function of who asked."""
    def handle(request):
        if request.url.path == "/login":
            if request.method != "POST":
                return httpx.Response(200, text=FORM, headers={"content-type": "text/html"})
            name = "ana" if b"ana" in request.content else "ben"
            return httpx.Response(302, headers={"location": "/", "set-cookie": f"session=session-of-{name}; Path=/"})
        route = routes.get(request.url.path)
        if route is None:
            return httpx.Response(404, text="Not found")
        got = route(who(request))
        if isinstance(got, httpx.Response):
            return got
        if isinstance(got, str):
            return httpx.Response(200, text=got, headers={"content-type": "text/html"})
        return httpx.Response(200, json=got)

    return lambda: httpx.Client(transport=httpx.MockTransport(handle), trust_env=False, follow_redirects=False)
