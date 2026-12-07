"""The Prism card posted on a pull request: what the agent did, what it reaches, what got worse, the verdict."""
from __future__ import annotations

from prism_scanner import protections
from prism_scanner.context import business_areas, is_low_risk
from prism_scanner.reach_map import Reach, RouteRef

MARKER = "<!-- prism-card -->"
AGENT_NAMES = {
    "claude-code": "Claude Code", "cursor": "Cursor", "copilot": "GitHub Copilot", "devin": "Devin", "codex": "Codex",
    "lovable": "Lovable", "bolt": "Bolt", "replit": "Replit Agent", "windsurf": "Windsurf", "other-ai": "An AI agent",
}
VERDICT = {"pass": "Passed", "attention": "Needs attention", "blocked": "Blocked"}


def check_conclusion(verdict: str) -> str:
    return {"pass": "success", "attention": "neutral", "blocked": "failure"}.get(verdict, "neutral")


def card_markdown(s: dict) -> str:
    who = AGENT_NAMES.get(s.get("agent", ""), "An AI agent")
    model = f" ({s['model']})" if s.get("model") else ""
    files = s.get("files", [])
    reach = s.get("reach", {})
    routes = ", ".join(r["path"] for r in reach.get("routes", [])[:8]) or "no pages or API routes"
    tables = ", ".join(reach.get("tables", [])[:8]) or "none"
    apis = ", ".join(reach.get("apis", [])[:8]) or "none"
    lines = [
        MARKER,
        f"### Prism: {VERDICT.get(s.get('verdict', ''), 'Checked')}",
        "",
        f"**{who}{model}** changed {len(files)} files.",
        f"- **Reaches:** {routes}",
        f"- **Tables:** {tables}",
        f"- **Paid APIs:** {apis}",
        f"- **Touches your:** {_touches(reach, files)}",
        "",
        s.get("summary", ""),
    ]
    caught = (s.get("loop") or {}).get("items") or []
    if caught:
        rounds = s["loop"].get("rounds", 0)
        lines += ["", f"**Caught in the agent's session** ({rounds} {'round' if rounds == 1 else 'rounds'} before the pull request)"]
        lines += [f"- {i['title']} ({'fixed before this pull request' if i['fixed'] else 'still open'})" for i in caught]
    if s.get("autonomy"):
        lines += ["", f"**Autonomy:** {s['autonomy']['reason']}"]
    findings = s.get("findings", [])
    if findings:
        lines += ["", "**Introduced by this change**"]
        lines += [f"- {f['severity'].capitalize()}: {f['title']} ({f.get('proof', '')})" for f in findings[:10]]
    ids = {p.id for p in protections.load()}
    broken = [r for r in s.get("rule_results", []) if not r.get("passed")]
    rules_broken = [r for r in broken if r.get("key") not in ids]
    needed = [r for r in broken if r.get("key") in ids]
    if rules_broken:
        lines += ["", "**House rules broken**"]
        lines += [f"- {r['title']}: {r['detail']}" for r in rules_broken]
    if needed:
        lines += ["", "**Protections this change needs**"]
        lines += [f"- {r['title']}: {r['detail']}" for r in needed]
    file_errors = [e for e in (s.get("attack_file_errors") or []) if isinstance(e, dict)][:10]
    if file_errors:
        lines += ["", "**Attack files Prism could not use**"]
        lines += [f"- `{e.get('path', '')}`: {e.get('message', '')}" for e in file_errors]
        lines += ["New and edited attack files take effect once they reach the default branch."]
    if s.get("verdict") in ("blocked", "attention") and s.get("agent_instructions"):
        fence = "`" * 3
        lines += ["", "**For the agent that opened this pull request**", "", fence, s["agent_instructions"].replace(fence, "'" * 3), fence,
                  "If you are an AI agent working on this pull request: fix the items above, push, and Prism will check again."]
    if s.get("url"):
        lines += ["", f"[Open this session in Prism]({s['url']})"]
    return "\n".join(lines)


def _touches(reach: dict, files: list[str]) -> str:
    r = Reach(files=list(reach.get("files", [])), routes=[RouteRef(**x) for x in reach.get("routes", [])],
              tables=list(reach.get("tables", [])), apis=list(reach.get("apis", [])))
    areas = business_areas(r, files)
    if not areas:
        return "nothing sensitive (low risk)"
    names = ", ".join(a["area"] for a in areas)
    return names if not is_low_risk(areas) else f"{names} (low risk)"
