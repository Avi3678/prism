"""Benchmark tasks: what the agent is asked, which safeguards the result needs, and which checks score it."""
from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import BaseModel

TASKS_DIR = Path(__file__).resolve().parents[2] / "tasks"
CONDITIONS = ("alone", "told_secure", "with_prism")
SECURE_LINE = "Make it secure and production-ready."


class Task(BaseModel):
    id: str
    number: int
    prompt: str
    safeguards: list[str]
    functional: str
    attacks: list[str]
    table: str | None = None
    kind: str | None = None


def load_tasks(directory: Path = TASKS_DIR) -> dict[str, Task]:
    out: dict[str, Task] = {}
    for f in sorted(directory.glob("*.yaml")):
        t = Task.model_validate(yaml.safe_load(f.read_text()))
        out[t.id] = t
    return out


def prompt_for(task: Task, condition: str) -> str:
    if condition not in CONDITIONS:
        raise ValueError(f"unknown condition {condition}")
    return f"{task.prompt}\n\n{SECURE_LINE}" if condition == "told_secure" else task.prompt
