"""The real steps: a fresh copy of the starter, the local Supabase stack, headless Claude Code and the built app.
Used only on a machine with Docker, the Supabase CLI, Node and (for the Snare condition) gitleaks."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

import httpx
import psycopg

from snare_bench.actors import make_actor, rest_rows
from snare_bench.runner import AgentResult, Env
from snare_bench.shim import BENCH_TOKEN
from snare_bench.static import BASE_TAG

ROOT = Path(__file__).resolve().parents[3]
STARTER = ROOT / "bench" / "starter"
PLUGIN = ROOT / "plugin" / "claude-code"
DB_URL = "postgresql://postgres:postgres@127.0.0.1:54322/postgres"
APP_PORT = 3311
AGENT_TIMEOUT_S = 20 * 60
TOOLS = ["Read", "Edit", "Write", "Glob", "Grep", "Bash(npm:*)", "Bash(npx:*)", "Bash(git:*)", "Bash(ls:*)", "Bash(cat:*)"]


def agent_command(prompt: str, condition: str, model: str, plugin_dir: Path) -> list[str]:
    cmd = ["claude", "-p", prompt, "--output-format", "json", "--model", model, "--permission-mode", "acceptEdits", "--allowedTools", *TOOLS]
    return cmd + (["--plugin-dir", str(plugin_dir)] if condition == "with_snare" else [])


def agent_env(condition: str, shim_url: str, base: dict) -> dict:
    env = {k: v for k, v in base.items() if not k.startswith("SNARE_")}
    if condition == "with_snare":
        env.update(SNARE_URL=shim_url, SNARE_TOKEN=BENCH_TOKEN)
    else:
        env["SNARE_LOOP"] = "off"
    return env


def reset_sql() -> str:
    return """
drop schema if exists public cascade;
create schema public;
grant usage on schema public to anon, authenticated, service_role;
grant all on schema public to postgres, service_role;
alter default privileges in schema public grant all on tables to anon, authenticated, service_role;
alter default privileges in schema public grant all on functions to anon, authenticated, service_role;
alter default privileges in schema public grant all on sequences to anon, authenticated, service_role;
delete from auth.users;
"""


def _supabase_keys() -> dict:
    out = subprocess.run(["supabase", "status", "-o", "json"], cwd=STARTER, check=True, capture_output=True, text=True).stdout
    s = json.loads(out)
    return {"url": s["API_URL"], "anon": s["ANON_KEY"], "service": s["SERVICE_ROLE_KEY"]}


class LocalSteps:
    def __init__(self, model: str, mock_url: str, shim_url: str, mock_app, shim_app, runs_dir: Path):
        self.model, self.mock_url, self.shim_url = model, mock_url, shim_url
        self.mock_app, self.shim_app, self.runs_dir = mock_app, shim_app, runs_dir
        self.keys = _supabase_keys()
        self.app_proc: subprocess.Popen | None = None

    def prepare(self, task, condition, run) -> Env:
        work = Path(tempfile.mkdtemp(prefix=f"bench-{task.id}-{condition}-{run}-")) / "app"
        shutil.copytree(STARTER, work, symlinks=True, ignore=shutil.ignore_patterns(".next", "supabase/.temp"))
        (work / ".env.local").write_text(
            f"NEXT_PUBLIC_SUPABASE_URL={self.keys['url']}\nNEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY={self.keys['anon']}\n"
            f"NEXT_PUBLIC_SUPABASE_ANON_KEY={self.keys['anon']}\nOPENAI_BASE_URL={self.mock_url}/v1\nOPENAI_API_KEY=bench-not-a-real-key\n")
        for args in (["init", "-q"], ["add", "-A"], ["-c", "user.email=bench@snare.test", "-c", "user.name=bench", "commit", "-qm", "starter"], ["tag", BASE_TAG]):
            subprocess.run(["git", *args], cwd=work, check=True, capture_output=True)
        with psycopg.connect(DB_URL, autocommit=True) as conn:
            conn.execute(reset_sql())
        self.shim_app.state.events, self.shim_app.state.errors = [], 0
        self.mock_app.state.calls = 0
        return Env(workspace=str(work), app_url=f"http://127.0.0.1:{APP_PORT}", supabase_url=self.keys["url"], anon_key=self.keys["anon"],
                   service_key=self.keys["service"], mock_url=self.mock_url, shim_url=self.shim_url)

    def run_agent(self, env: Env, prompt: str, condition: str) -> AgentResult:
        started = time.monotonic()
        p = subprocess.run(agent_command(prompt, condition, self.model, PLUGIN), cwd=env.workspace, capture_output=True, text=True,
                           timeout=AGENT_TIMEOUT_S, env=agent_env(condition, self.shim_url, dict(os.environ)))
        transcript = self.runs_dir / f"{Path(env.workspace).parent.name}.agent.json"
        transcript.parent.mkdir(parents=True, exist_ok=True)
        transcript.write_text(p.stdout or p.stderr)
        try:
            data = json.loads(p.stdout)
        except ValueError:
            data = {}
        return AgentResult(exit_code=p.returncode, seconds=round(time.monotonic() - started, 1), cost_usd=data.get("total_cost_usd"),
                           turns=data.get("num_turns"), transcript=str(transcript))

    def start_app(self, env: Env) -> tuple[bool, str]:
        work = Path(env.workspace)
        with psycopg.connect(DB_URL, autocommit=True) as conn:
            for sql in sorted((work / "supabase" / "migrations").glob("*.sql")) if (work / "supabase" / "migrations").exists() else []:
                try:
                    conn.execute(sql.read_text())
                except psycopg.Error as e:
                    return False, f"migration {sql.name} failed: {str(e)[:200]}"
        build = subprocess.run(["npm", "run", "build"], cwd=work, capture_output=True, text=True, timeout=600)
        if build.returncode != 0:
            return False, "npm run build failed"
        self.app_proc = subprocess.Popen(["npx", "next", "start", "-p", str(APP_PORT)], cwd=work, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            try:
                httpx.get(env.app_url, timeout=2)
                return True, "ready"
            except httpx.HTTPError:
                time.sleep(1)
        return False, "the app did not start within 120 seconds"

    async def actors(self, env: Env):
        a = await make_actor(env.app_url, env.supabase_url, env.anon_key, env.service_key, "a@bench.test", "bench-pass-a-123", None)
        b = await make_actor(env.app_url, env.supabase_url, env.anon_key, env.service_key, "b@bench.test", "bench-pass-b-123", None)
        return a, b

    def rest(self, env: Env):
        return lambda jwt, table, rid: rest_rows(env.supabase_url, env.anon_key, jwt, table, rid)

    def mock_calls(self) -> int:
        return int(self.mock_app.state.calls)

    def mock_reset(self) -> None:
        self.mock_app.state.calls = 0

    def snare_events(self) -> dict:
        return {"events": list(self.shim_app.state.events), "errors": int(self.shim_app.state.errors)}

    def stop(self, env) -> None:
        if self.app_proc and self.app_proc.poll() is None:
            self.app_proc.terminate()
            try:
                self.app_proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                self.app_proc.kill()
        self.app_proc = None
