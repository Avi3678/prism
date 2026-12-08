import dataclasses
import io
import json
import re

import pytest

from snare_scanner import local, lock
from snare_scanner.matrix import Route
from snare_scanner.traps import lockgen, planner, schema

R = lambda m, p: Route(m, p, "code", "server.mjs", 1, [])  # noqa: E731
ROUTES = [R("GET", "/"), R("POST", "/api/login"), R("GET", "/logout"), R("GET", "/api/me"), R("GET", "/api/notes"), R("GET", "/api/notes/:id")]


@pytest.fixture()
def plan():
    p, _ = planner.plan(ROUTES, app="notes", today="2026-12-04")
    return p


def spec_of(text: str) -> dict:
    return json.loads(re.search(r"const SPEC: Spec = (\{.*?\n\});", text, re.S).group(1))


def test_the_lock_is_snares_text_and_holds_the_plan_but_no_honey_value(plan, tmp_path):
    report = lockgen.generate(tmp_path, plan, ROUTES)
    text = (tmp_path / "security-tests" / "traps.e2e.ts").read_text()
    assert lock.state_of(text) == "ours" and text.startswith("// snare-lock v1 source=snare.traps.toml ")
    assert sorted(report.written) == ["security-tests/e2e.config.ts", "security-tests/traps.e2e.ts", "security-tests/tsconfig.json"]
    s = spec_of(text)
    assert s["prefix"] == "key_" and s["key_trap"] == "cred-key"
    assert {t["id"] for t in s["traps"]} == {t.id for t in plan.traps if t.path}
    assert s["breadcrumbs"] == sorted({"/api/internal/config", "/api/internal/deploy.env", "/api/internal/inventory/reconcile"})
    assert s["real"] == ["/", "/api/me", "/api/notes"]
    assert not re.search(r"key_[0-9a-f]{48}", text) and "SNARE_TRAPS_SECRET=" not in text
    assert "test.setTimeout(60000)" in text and "as any" not in text
    assert "'x-snare-traps-token': EVENTS_TOKEN" in text and "createHmac('sha256', process.env.SNARE_TRAPS_SECRET" in text  # the alerts need the token
    for name in ("each decoy route", "each decoy document", "rabbit hole", "AI checkpoint", "real pages never point at a trap", "429"):
        assert name in text


def test_a_clash_refuses_the_lock_and_names_it(plan, tmp_path):
    with pytest.raises(lock.CannotLock, match="doc-config: /api/internal/config is now a real route"):
        lockgen.generate(tmp_path, plan, ROUTES + [R("GET", "/api/internal/config")])
    assert not (tmp_path / "security-tests" / "traps.e2e.ts").exists()


def test_an_edited_lock_is_kept(plan, tmp_path):
    lockgen.generate(tmp_path, plan, ROUTES)
    f = tmp_path / "security-tests" / "traps.e2e.ts"
    f.write_text(f.read_text() + "// mine\n")
    report = lockgen.generate(tmp_path, plan, ROUTES)
    assert report.edited == ["security-tests/traps.e2e.ts"] and f.read_text().endswith("// mine\n")


def test_cli_lock_prints_how_to_run_it_and_exits_1_on_a_clash(plan, tmp_path):
    schema.save(tmp_path, plan)
    out, err = io.StringIO(), io.StringIO()
    deps = {"routes": lambda repo, env: (ROUTES, [])}
    assert local.main(["traps", "lock", "--dir", str(tmp_path)], env={}, out=out, err=err, traps=deps) == 0
    assert "npx e2e run --config security-tests/e2e.config.ts" in out.getvalue() and "SNARE_TRAPS_SINK=memory" in out.getvalue()
    deps = {"routes": lambda repo, env: (ROUTES + [R("GET", "/api/internal/config")], [])}
    out, err = io.StringIO(), io.StringIO()
    assert local.main(["traps", "lock", "--dir", str(tmp_path)], env={}, out=out, err=err, traps=deps) == 1
    assert "is now a real route" in err.getvalue()


def test_the_lock_presents_the_honey_key_in_the_header_the_plan_reads(plan, tmp_path):
    assert spec_of(lockgen.text(plan, ROUTES))["key_header"] == "authorization"
    only_key = dataclasses.replace(plan, token_headers=["x-api-key"])
    text = lockgen.text(only_key, ROUTES)
    assert spec_of(text)["key_header"] == "x-api-key"
    assert "[SPEC.key_header]: SPEC.key_header === 'authorization' ? `Bearer ${key}` : key" in text
    neither = dataclasses.replace(plan, token_headers=["x-token"])
    t = lockgen.text(neither, ROUTES)
    assert spec_of(t)["key_header"] is None
    assert "test.skip(" in t and "NOT CHECKED" in t and "neither authorization nor x-api-key" in t


def test_the_lock_reads_alerts_from_SNARE_TRAPS_EVENTS_URL_on_this_machine_only():
    plan, _ = planner.plan([Route("GET", "/", "code", "server.py", 1, []), Route("GET", "/api/notes", "code", "server.py", 2, [])],
                           app="notes", today="2026-12-04")
    t = lockgen.text(plan, [])
    assert "process.env.SNARE_TRAPS_EVENTS_URL" in t
    assert "127\\.0\\.0\\.1" in t and "must be an http address on this machine" in t


def test_the_locks_loopback_check_passes_only_loopback_with_a_port():
    t = lockgen.TEMPLATE
    src = re.search(r"&& !/(\^http:.*?)/i\.test\(EVENTS_URL\)", t).group(1)
    rx = re.compile(src, re.I)
    assert "redirect: 'manual'" in t and "maxRedirects" not in t
    for good in ("http://127.0.0.1:3000/__snare_traps/events", "http://localhost:3000/x", "http://[::1]:3000", "http://[::1]:3000/x"):
        assert rx.search(good), good
    for bad in ("http://127.0.0.1.evil.example", "http://127.0.0.1.evil.example:3000/x", "http://evil.example/127.0.0.1:3000",
                "http://user@evil.example:3000", "http://localhost.evil.example:3000", "http://127.0.0.1/x", "http://127.0.0.1:3000.evil.example/"):
        assert not rx.search(bad), bad


def test_the_lock_refuses_a_protocol_relative_or_off_machine_events_url_so_the_token_stays_here():
    import shutil
    import subprocess
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    t = lockgen.TEMPLATE
    own = re.search(r"const ownPath = (.*?); //", t).group(1)
    loop = re.search(r"&& !(/\^http:.*?/i)\.test\(EVENTS_URL\)", t).group(1)
    probe = f"const refuses = (EVENTS_URL) => !({own}) && !{loop}.test(EVENTS_URL); console.log(JSON.stringify(process.argv.slice(1).map(refuses)));"
    urls_ok = ["/__snare_traps/events", "/events?x=1", "http://127.0.0.1:47120/__snare_traps/events", "http://localhost:3000/x", "http://[::1]:3000/x"]
    urls_bad = ["//host/x", "//example.test", "/\\host/x", "/\t/host", "http://example.test:1", "http://example.test:1/__snare_traps/events",
                "https://127.0.0.1:3000/x", "http://user@127.0.0.1:3000/x", "events", "example.test:80/x", "http://127.0.0.1.evil.example:3000/"]
    out = subprocess.run([node, "-e", probe, "--", *urls_ok, *urls_bad], capture_output=True, text=True, timeout=30, check=True).stdout
    assert json.loads(out) == [False] * len(urls_ok) + [True] * len(urls_bad)


def test_the_lock_reads_the_events_token_first_and_derives_it_only_as_a_fallback():
    t = lockgen.TEMPLATE
    assert "process.env.SNARE_TRAPS_EVENTS_TOKEN" in t and t.index("SNARE_TRAPS_EVENTS_TOKEN") < t.index("createHmac('sha256', process.env.SNARE_TRAPS_SECRET")


def test_the_lock_has_a_check_per_new_kind_and_never_holds_a_honey_value(plan, tmp_path):
    p = dataclasses.replace(plan)
    p.traps = list(plan.traps) + [
        schema.Trap("cb-internal", "callback_credential", path="/api/internal/v2/sync", file="deploy/internal-services.json", created="2026-12-07"),
        schema.Trap("ci-main", "ci_canary", path="/api/internal/releases", workflow=".github/workflows/ci.yml", env_names=["RELEASE_API_URL", "RELEASE_API_TOKEN"], created="2026-12-07"),
        schema.Trap("mcp-ops", "mcp_decoy", path="/api/internal/mcp", file="config/agents/mcp.servers.json", server_name="internal-ops", created="2026-12-07"),
        schema.Trap("admin-legacy", "decoy_admin", path="/admin/legacy", created="2026-12-07"),
        schema.Trap("beacon", "clone_beacon", path="/assets/b-1a2b3c.js", allowed_hosts=["app.example.com"], created="2026-12-07"),
    ]
    lockgen.generate(tmp_path, p, ROUTES)
    text = (tmp_path / "security-tests" / "traps.e2e.ts").read_text()
    for name in ("the callback credential", "the CI canary", "the decoy MCP server", "the decoy admin", "the clone beacon"):
        assert name in text
    s = spec_of(text)
    assert {t["type"] for t in s["traps"]} >= {"callback_credential", "ci_canary", "mcp_decoy", "decoy_admin", "clone_beacon"}
    assert "/assets/b-1a2b3c.js" in s["breadcrumbs"]
    assert ".snare', 'honey'" in text and not re.search(r"key_[0-9a-f]{48}", text)
