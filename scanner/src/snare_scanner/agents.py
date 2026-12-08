"""Which AI agent made a pull request, from the strongest signal available."""
from __future__ import annotations

import re

from pydantic import BaseModel

from snare_scanner.pr import PrFacts

KNOWN = {"claude-code", "cursor", "copilot", "devin", "codex", "lovable", "bolt", "replit", "windsurf"}

# (pattern on a co-author trailer or commit author "name <email>", agent)
TRAILERS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"claude[^<]*<noreply@anthropic\.com>", re.I), "claude-code"),
    (re.compile(r"cursoragent@cursor\.com|cursor agent", re.I), "cursor"),
    (re.compile(r"copilot", re.I), "copilot"),
    (re.compile(r"devin-ai-integration|devin ai", re.I), "devin"),
    (re.compile(r"chatgpt-codex-connector|codex", re.I), "codex"),
    (re.compile(r"gpt-engineer-app|lovable", re.I), "lovable"),
    (re.compile(r"bolt\.new|stackblitz", re.I), "bolt"),
    (re.compile(r"replit", re.I), "replit"),
    (re.compile(r"windsurf|codeium", re.I), "windsurf"),
]

AUTHORS = {
    "claude[bot]": "claude-code", "cursor[bot]": "cursor", "copilot": "copilot", "copilot-swe-agent[bot]": "copilot",
    "devin-ai-integration[bot]": "devin", "chatgpt-codex-connector[bot]": "codex", "gpt-engineer-app[bot]": "lovable",
    "lovable-dev[bot]": "lovable",
}
HUMAN_BOTS = {"dependabot[bot]", "renovate[bot]", "github-actions[bot]"}

BRANCHES = {"claude/": "claude-code", "cursor/": "cursor", "copilot/": "copilot", "devin/": "devin", "codex/": "codex", "bolt/": "bolt"}

BODIES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"generated with \[?claude code", re.I), "claude-code"),
    (re.compile(r"cursor background agent|created by cursor", re.I), "cursor"),
    (re.compile(r"devin run|devin session", re.I), "devin"),
]

CO_AUTHOR = re.compile(r"^co-authored-by:\s*(.+)$", re.I | re.M)


class Detection(BaseModel):
    agent: str
    model: str | None = None
    detected_by: str | None = None


def model_from_trailer(text: str) -> str | None:
    m = re.match(r"\s*(claude\s+(?:opus|sonnet|haiku|fable)[\w .-]*?)\s*<", text, re.I)
    return re.sub(r"[\s.]+", "-", m.group(1).strip().lower()) if m else None


def detect(facts: PrFacts) -> Detection:
    for rec in facts.trace_records:
        agent = str(rec.get("agent", "")).lower()
        if agent in KNOWN:
            model = rec.get("model")
            return Detection(agent=agent, model=str(model) if model else None, detected_by="agent-trace")
    if facts.author in HUMAN_BOTS:
        return Detection(agent="human")
    for c in facts.commits:
        candidates = [m.strip() for m in CO_AUTHOR.findall(c.message)] + [f"{c.name} <{c.email}>"]
        for text in candidates:
            if any(b.split("[")[0] in text for b in HUMAN_BOTS):
                continue
            for pat, agent in TRAILERS:
                if pat.search(text):
                    return Detection(agent=agent, model=model_from_trailer(text) if agent == "claude-code" else None, detected_by="trailer")
    login = facts.author.lower()
    if login in AUTHORS:
        return Detection(agent=AUTHORS[login], detected_by="author")
    for prefix, agent in BRANCHES.items():
        if facts.head_ref.lower().startswith(prefix):
            return Detection(agent=agent, detected_by="branch")
    for pat, agent in BODIES:
        if pat.search(facts.body):
            return Detection(agent=agent, detected_by="body")
    return Detection(agent="human")
