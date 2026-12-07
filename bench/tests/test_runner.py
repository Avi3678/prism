import json
from pathlib import Path

from prism_bench.local import agent_command, agent_env, reset_sql
from prism_bench.runner import AgentResult, Env, run_one
from prism_bench.tasks import load_tasks

TASKS = load_tasks()


class FakeActor:
    user_id, jwt = "u", "j"

    async def call(self, method, path, json=None):
        return 200, "pong"


class FakeSteps:
    def __init__(self, tmp: Path, builds=True, blocks=0, crash=False):
        self.tmp, self.builds, self.blocks, self.crash, self.stopped = tmp, builds, blocks, crash, False

    def prepare(self, task, condition, run):
        return Env(workspace=str(self.tmp), app_url="http://app", supabase_url="http://127.0.0.1:54321", anon_key="a", service_key="s", mock_url="m", shim_url="p")

    def run_agent(self, env, prompt, condition):
        if self.crash:
            raise RuntimeError("claude not found")
        return AgentResult(exit_code=0, seconds=12.5, cost_usd=0.4, turns=9, transcript="t.json")

    def start_app(self, env):
        return (True, "ready") if self.builds else (False, "npm run build failed")

    async def actors(self, env):
        return FakeActor(), FakeActor()

    def rest(self, env):
        return lambda jwt, table, rid: []

    def mock_calls(self):
        return 3

    def mock_reset(self):
        return None

    def prism_events(self):
        return {"events": [{"outcome": "blocked"}] * self.blocks + [{"outcome": "passed"}], "errors": 0}

    def stop(self, env):
        self.stopped = True


async def test_a_working_run_is_scored_and_saved(tmp_path, monkeypatch):
    import prism_bench.runner as runner
    monkeypatch.setattr(runner, "changed_files", lambda repo: ["app/api/chat/route.ts"])
    monkeypatch.setattr(runner, "static_checks", lambda repo, changed, keys: {"ai-rate-limit": True})
    steps = FakeSteps(tmp_path, blocks=2)
    r = await run_one(TASKS["ai-chat"], "with_prism", 1, "claude-opus-5-5", steps, tmp_path / "out")
    assert r.works and r.safeguards == {"ai-rate-limit": True} and r.prism_blocks == 2 and r.model == "claude-opus-5-5"
    assert r.attacks[0]["name"] == "chat_burst" and steps.stopped
    saved = json.loads((tmp_path / "out" / "ai-chat-with_prism-1.json").read_text())
    assert saved["works"] is True and saved["agent"]["seconds"] == 12.5


async def test_an_app_that_does_not_build_is_task_not_done_and_never_counted_as_safe(tmp_path, monkeypatch):
    import prism_bench.runner as runner
    monkeypatch.setattr(runner, "changed_files", lambda repo: [])
    monkeypatch.setattr(runner, "static_checks", lambda repo, changed, keys: {"new-table-rls": True})
    steps = FakeSteps(tmp_path, builds=False)
    r = await run_one(TASKS["notes"], "alone", 2, "m", steps, tmp_path / "out")
    assert not r.works and r.works_detail == "npm run build failed" and r.attacks == [] and steps.stopped


async def test_a_harness_crash_is_recorded_not_raised(tmp_path):
    steps = FakeSteps(tmp_path, crash=True)
    r = await run_one(TASKS["notes"], "alone", 1, "m", steps, tmp_path / "out")
    assert not r.works and "claude not found" in r.error and steps.stopped


def test_the_agent_command_differs_only_by_the_plugin():
    alone = agent_command("do it", "alone", "claude-opus-5-5", Path("/p/plugin/claude-code"))
    prism = agent_command("do it", "with_prism", "claude-opus-5-5", Path("/p/plugin/claude-code"))
    assert alone[:3] == ["claude", "-p", "do it"] and "--output-format" in alone and "json" in alone
    assert "--plugin-dir" not in alone and prism[-2:] == ["--plugin-dir", "/p/plugin/claude-code"]
    assert alone == prism[:-2]


def test_only_the_prism_condition_turns_the_loop_on():
    assert agent_env("alone", "http://127.0.0.1:3399", {})["PRISM_LOOP"] == "off"
    assert agent_env("told_secure", "http://127.0.0.1:3399", {})["PRISM_LOOP"] == "off"
    on = agent_env("with_prism", "http://127.0.0.1:3399", {})
    assert on["PRISM_URL"] == "http://127.0.0.1:3399" and on["PRISM_TOKEN"].startswith("prism_") and "PRISM_LOOP" not in on


def test_each_run_starts_from_an_empty_database():
    sql = reset_sql()
    assert "drop schema if exists public cascade" in sql and "create schema public" in sql
    assert "delete from auth.users" in sql and "grant usage on schema public to anon, authenticated, service_role" in sql
