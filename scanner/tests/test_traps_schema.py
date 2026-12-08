import importlib.util
from pathlib import Path

import pytest

from snare_scanner.traps import schema
from snare_scanner.traps.schema import Plan, Trap

RUNTIME = Path(__file__).resolve().parents[2] / "runtime" / "python" / "snare_traps.py"


def runtime():
    spec = importlib.util.spec_from_file_location("snare_traps_rt", RUNTIME)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def sample() -> Plan:
    return Plan(app="notes", created="2026-12-04", rotated="2026-12-04",
                sign_in={"method": "POST", "path": "/api/login", "username_fields": ["email", "username", "login"]},
                traps=[
                    Trap("route-internal-export", "decoy_route", path="/api/internal/notes-export", respond="forbidden", created="2026-12-04"),
                    Trap("doc-config", "decoy_document", path="/api/internal/config", format="json", credentials=["cred-key", "cred-login"],
                         breadcrumb_to="rabbit-archive", created="2026-12-04"),
                    Trap("cred-key", "honey_credential", kind="api_key", created="2026-12-04"),
                    Trap("cred-login", "honey_credential", kind="login", created="2026-12-04"),
                    Trap("rabbit-archive", "rabbit_hole", path="/api/internal/notes/archive", bait_after=5,
                         fields=[{"name": "id", "type": "id"}, {"name": "title", "type": "text"}], created="2026-12-04"),
                    Trap("check-reconcile", "ai_checkpoint", path="/api/internal/inventory/reconcile", bait_after=3, enabled=False, created="2026-12-04"),
                    Trap("crumb-config", "breadcrumb", target="doc-config", where="html_comment", created="2026-12-04"),
                ])


def test_dump_then_load_gives_the_same_plan():
    p = sample()
    text = schema.dump(p)
    assert text.startswith("# The traps Snare planned")
    back, problems = schema.load_text(text)
    assert problems == [] and back == p


def test_a_valid_plan_has_no_problems_and_levels_follow_the_type():
    p = sample()
    assert schema.validate(p) == []
    assert [t.level for t in p.traps] == ["probe", "bait", "credential", "credential", "bait", "bait", "none"]


def test_validate_names_each_mistake():
    p = sample()
    p.traps.append(Trap("doc-config", "decoy_document", path="x", format="pdf", credentials=["route-internal-export"]))
    p.traps.append(Trap("cred-login-2", "honey_credential", kind="login"))
    p.traps.append(Trap("crumb-bad", "breadcrumb", target="cred-key", where="html_comment"))
    p.honey_domain = "example.com"
    problems = " | ".join(schema.validate(p))
    for words in ("duplicate trap id doc-config", "path must start with /", "format", "route-internal-export is not a honey credential",
                  "at most one honey login", "crumb-bad: target cred-key has no path", "domain"):
        assert words in problems, words


def test_unknown_keys_and_bad_toml_are_problems_not_crashes():
    text = schema.dump(sample()).replace('respond = "forbidden"', 'respond = "forbidden"\ncolour = "red"')
    _, problems = schema.load_text(text)
    assert any("unknown key colour" in p for p in problems)
    plan, problems = schema.load_text("schema = [")
    assert plan is None and problems
    plan, problems = schema.load_text('schema = "other"')
    assert plan is None and "schema" in problems[0]


def test_load_refuses_a_linked_plan_file(tmp_path):
    (tmp_path / "elsewhere.toml").write_text(schema.dump(sample()))
    (tmp_path / schema.PLAN_FILE).symlink_to(tmp_path / "elsewhere.toml")
    plan, problems = schema.load(tmp_path)
    assert plan is None and "link" in problems[0]
    assert schema.load(tmp_path / "missing") == (None, [])


def test_runtime_json_puts_credentials_first_keeps_disabled_traps_and_passes_the_runtime_check():
    data = schema.runtime_json(sample())
    assert [t["id"] for t in data["traps"]][:2] == ["cred-key", "cred-login"]
    assert data["schema"] == "snare-traps-plan-2" and data["honey_login"] == {"local": "ops-admin", "domain": "example.test"}
    assert {"id": "check-reconcile", "type": "ai_checkpoint", "path": "/api/internal/inventory/reconcile", "bait_after": 3, "enabled": False} in data["traps"]
    assert "created" not in data["traps"][0]
    runtime().validate_plan(data)


def test_save_writes_the_file_and_refuses_a_link(tmp_path):
    schema.save(tmp_path, sample())
    assert schema.load(tmp_path) == (sample(), [])
    (tmp_path / schema.PLAN_FILE).unlink()
    (tmp_path / schema.PLAN_FILE).symlink_to(tmp_path / "x.toml")
    try:
        schema.save(tmp_path, sample())
        raise AssertionError("expected a refusal")
    except ValueError as e:
        assert "link" in str(e)


WRONG_TYPES = [
    ('target = "doc-config"', 'target = ["x"]'),
    ('breadcrumb_to = "rabbit-archive"', 'breadcrumb_to = ["x"]'),
    ('credentials = ["cred-key", "cred-login"]', 'credentials = [["x"]]'),
    ('credentials = ["cred-key", "cred-login"]', 'credentials = [{ a = 1 }]'),
    ('username_fields = ["email", "username", "login"]', 'username_fields = 5'),
    ('headers = ["authorization", "x-api-key"]', 'headers = 5'),
    ('cookies = []', 'cookies = 5'),
]


@pytest.mark.parametrize("old,new", WRONG_TYPES)
def test_wrong_value_types_are_problems_not_crashes(old, new):
    text = schema.dump(sample())
    assert text.count(old) == 1, old
    _, problems = schema.load_text(text.replace(old, new))
    assert problems and all(isinstance(p, str) for p in problems)


def test_save_renders_before_touching_the_file(tmp_path, monkeypatch):
    schema.save(tmp_path, sample())
    before = (tmp_path / schema.PLAN_FILE).read_text()

    def boom(plan):
        raise RuntimeError("no")

    monkeypatch.setattr(schema, "dump", boom)
    with pytest.raises(RuntimeError):
        schema.save(tmp_path, sample())
    assert (tmp_path / schema.PLAN_FILE).read_text() == before


def test_new_kinds_round_trip_and_compile_to_plan_2():
    p = sample()
    p.origin = "https://app.example.com"
    p.traps += [
        Trap("cb-internal", "callback_credential", path="/api/internal/v2/sync", file="deploy/internal-services.json", created="2026-12-07"),
        Trap("ci-main", "ci_canary", path="/api/internal/releases", workflow=".github/workflows/ci.yml",
             env_names=["RELEASE_API_URL", "RELEASE_API_TOKEN"], created="2026-12-07"),
        Trap("mcp-ops", "mcp_decoy", path="/api/internal/mcp", file="config/agents/mcp.servers.json", server_name="internal-ops", created="2026-12-07"),
        Trap("admin-legacy", "decoy_admin", path="/admin/legacy", created="2026-12-07"),
        Trap("beacon", "clone_beacon", path="/assets/b-1a2b3c.js", allowed_hosts=["app.example.com", "localhost", "127.0.0.1"], created="2026-12-07"),
    ]
    back, problems = schema.load_text(schema.dump(p))
    assert problems == [] and back == p and schema.validate(back) == []
    j = schema.runtime_json(back, {"cb-internal": ["a" * 64], "ci-main": ["b" * 64], "mcp-ops": ["c" * 64]})
    assert j["schema"] == "snare-traps-plan-2" and j["origin"] == "https://app.example.com"
    kinds = [t["type"] for t in j["traps"]]
    assert kinds[:5] == ["honey_credential", "honey_credential", "callback_credential", "ci_canary", "mcp_decoy"]
    assert next(t for t in j["traps"] if t["id"] == "cb-internal")["token_sha256"] == ["a" * 64]
    assert "token_sha256" not in schema.dump(p)


@pytest.mark.parametrize("url,ok", [("https://app.example.com", True), ("https://app.example.com/", True),
    ("http://app.example.com", False), ("https://127.0.0.1", False), ("https://localhost", False), ("https://[::1]", False),
    ("https://a.example.com/x", False), ("https://u:p@a.example.com", False), ("https://a.example.com:8443", False)])
def test_origin_rules(url, ok):
    assert (schema.origin_problem(url) is None) is ok


def test_static_token_has_the_derived_key_shape():
    t = schema.new_static_token("key_", 3, 1, rand=lambda n: bytes(range(n)))
    assert t.startswith("key_0301") and len(t) == len("key_") + 48 and set(t[4:]) <= set("0123456789abcdef")


def test_new_kind_fields_are_checked():
    p = sample()
    p.traps += [Trap("cb", "callback_credential", path="/a/b", file="../x", created="2026-12-07"),
                Trap("ci", "ci_canary", path="/a/c", workflow="ci.yml", env_names=["ONLY_ONE"], created="2026-12-07"),
                Trap("bc", "clone_beacon", path="/a/d", created="2026-12-07"),
                Trap("mc", "mcp_decoy", path="/a/e", file="x.json", server_name="Bad Name", created="2026-12-07")]
    text = "\n".join(schema.validate(p))
    for needle in ("cb: file", "ci: workflow", "ci: env_names", "bc: allowed_hosts", "mc: server_name"):
        assert needle in text


FIXTURES = Path(__file__).resolve().parents[2] / "runtime" / "fixtures"


def _fits(value, sch) -> bool:
    """A small JSON Schema subset check (const, enum, type, required, properties, items, minItems, minLength, minimum): no new dependency."""
    import json as _j
    if "const" in sch and value != sch["const"]:
        return False
    if "enum" in sch and value not in sch["enum"]:
        return False
    kinds = {"object": dict, "array": list, "string": str, "integer": int, "null": type(None)}
    want = sch.get("type")
    if want is not None:
        ok = any(isinstance(value, kinds[k]) and not (k == "integer" and isinstance(value, bool)) for k in ([want] if isinstance(want, str) else want))
        if not ok:
            return False
    if isinstance(value, dict):
        if any(k not in value for k in sch.get("required", [])):
            return False
        if any(k in value and not _fits(value[k], s) for k, s in sch.get("properties", {}).items()):
            return False
    if isinstance(value, list):
        if len(value) < sch.get("minItems", 0) or ("items" in sch and not all(_fits(x, sch["items"]) for x in value)):
            return False
    if isinstance(value, str) and len(value) < sch.get("minLength", 0):
        return False
    if isinstance(value, int) and not isinstance(value, bool) and value < sch.get("minimum", value):
        return False
    return True


def test_alert_schema_accepts_valid_lines_and_rejects_each_invalid_one():
    import json
    sch = json.loads((FIXTURES.parent / "alert-event.schema.json").read_text())
    assert sch["$schema"].endswith("2020-12/schema")
    good = [json.loads(x) for x in (FIXTURES / "alert-valid.jsonl").read_text().splitlines()]
    bad = [json.loads(x) for x in (FIXTURES / "alert-invalid.jsonl").read_text().splitlines()]
    assert len(good) >= 2 and len(bad) >= 13
    assert all(_fits(g, sch) for g in good)
    assert not any(_fits(b, sch) for b in bad)


def test_plan_2_fixture_matches_the_static_tokens_and_the_schema_output():
    import hashlib
    import json
    plan = json.loads((FIXTURES / "plan-2.json").read_text())
    toks = json.loads((FIXTURES / "static-tokens.json").read_text())
    assert plan["schema"] == "snare-traps-plan-2"
    for t in plan["traps"]:
        if t["id"] in toks:
            assert t["token_sha256"] == [hashlib.sha256(toks[t["id"]].encode()).hexdigest()]
            assert len(toks[t["id"]]) == len(plan["token"]["prefix"]) + 48
