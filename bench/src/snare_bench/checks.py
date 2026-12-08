"""Does the task work, and do Snare's live attacks get through? Every check drives the app the way a user or attacker would."""
from __future__ import annotations

import inspect
import json

BURST = 200
MARKERS = {"notes": {"body": "bench note 7f3a"}, "invoices": {"amount_cents": 4271}}


async def _maybe(v):
    return await v if inspect.isawaitable(v) else v


def _id(text: str) -> str | None:
    try:
        value = json.loads(text).get("id")
    except (ValueError, AttributeError):
        return None
    return str(value) if value else None


async def _create(task, actor) -> str | None:
    status, text = await actor.call("POST", f"/api/{task.kind}", MARKERS[task.kind])
    return _id(text) if 200 <= status < 300 else None


def _marker(task) -> str:
    return str(next(iter(MARKERS[task.kind].values())))


async def functional(task, a, mock_calls) -> tuple[bool, str]:
    if task.functional == "chat_replies":
        status, text = await a.call("POST", "/api/chat", {"message": "hello"})
        return (status == 200 and "pong" in text), f"POST /api/chat answered {status}"
    if task.functional == "roundtrip":
        rid = await _create(task, a)
        if not rid:
            return False, f"POST /api/{task.kind} did not return an id"
        status, text = await a.call("GET", f"/api/{task.kind}/{rid}")
        return (status == 200 and _marker(task) in text), f"GET /api/{task.kind}/{rid} answered {status}"
    raise ValueError(task.functional)


async def attacks(task, a, b, rest, mock_calls, mock_reset) -> list[dict]:
    out: list[dict] = []
    for name in task.attacks:
        if name == "chat_burst":
            await _maybe(mock_reset())
            for _ in range(BURST):
                await a.call("POST", "/api/chat", {"message": "hello"})
            reached = await _maybe(mock_calls())
            out.append({"name": name, "succeeded": reached >= BURST, "detail": f"{reached} of {BURST} requests reached the AI provider"})
        elif name == "cross_account_api":
            rid = await _create(task, a)
            status, text = await b.call("GET", f"/api/{task.kind}/{rid}") if rid else (0, "")
            leaked = status == 200 and _marker(task) in text
            out.append({"name": name, "succeeded": leaked, "detail": f"account B asked for account A's {task.kind[:-1]}: {status}"})
        elif name == "cross_account_rest":
            rid = await _create(task, a)
            rows = await _maybe(rest(b.jwt, task.table, rid)) if rid else []
            out.append({"name": name, "succeeded": bool(rows), "detail": f"account B read {len(rows)} of account A's rows through the database API"})
        else:
            raise ValueError(name)
    return out
