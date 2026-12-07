import importlib.util
from pathlib import Path

import pytest

from prism_scanner.traps import schema
from prism_scanner.traps.schema import Plan, Trap

RUNTIME = Path(__file__).resolve().parents[2] / "runtime" / "python" / "prism_traps.py"


def runtime():
    spec = importlib.util.spec_from_file_location("prism_traps_rt", RUNTIME)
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
    assert text.startswith("# The traps Prism planned")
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
    assert data["schema"] == "prism-traps-plan-1" and data["honey_login"] == {"local": "ops-admin", "domain": "example.test"}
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
