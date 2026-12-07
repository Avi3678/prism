"""Built-in house rules, checked deterministically on a pull request."""
from __future__ import annotations

import json
import re
from pathlib import Path

from pydantic import BaseModel

from prism_scanner.findings import Finding
from prism_scanner.pr import PrFacts, read_small
from prism_scanner.reach_map import AI_APIS, Reach

MAX_READ = 512_000
TITLES = {
    "ai-rate-limit": "AI endpoints are rate limited",
    "new-table-rls": "New tables have row-level security",
    "no-new-deps": "No new packages without review",
    "no-committed-secrets": "No secrets in code",
    "no-env-files": "No environment files in git",
}
LIMITER = re.compile(r"ratelimit|rate-limit|rateLimit|limiter|@upstash/ratelimit|express-rate-limit", re.I)
_AI = "|".join(map(re.escape, AI_APIS))
AI_IMPORT = re.compile(rf"""from\s+['"]({_AI})['"]|require\(\s*['"]({_AI})['"]""")
CREATE = re.compile(r"create\s+table\s+(?:if\s+not\s+exists\s+)?(?:public\.)?\"?([A-Za-z0-9_]+)", re.I)
RLS = re.compile(r"alter\s+table\s+(?:public\.)?\"?([A-Za-z0-9_]+)\"?\s+enable\s+row\s+level\s+security", re.I)
ENV_FILE = re.compile(r"(^|/)\.env(\.[\w-]+)?$")
ENV_OK = re.compile(r"\.(example|sample|template)$")


class RuleResult(BaseModel):
    key: str
    title: str
    passed: bool
    detail: str


def _read(repo: Path, f: str) -> str:
    return read_small(repo / f, MAX_READ) or ""


def _deps(text: str | None) -> set[str]:
    if not text:
        return set()
    try:
        d = json.loads(text)
    except ValueError:
        return set()
    return set(d.get("dependencies", {})) | set(d.get("devDependencies", {}))


def evaluate(repo: Path, facts: PrFacts, reach: Reach, introduced: list[Finding], enabled: list[str]) -> list[RuleResult]:
    out: list[RuleResult] = []
    for key in enabled:
        if key not in TITLES:
            continue
        bad: list[str] = []
        if key == "ai-rate-limit":
            for r in reach.routes:
                text = _read(repo, r.file)
                if r.kind == "api" and AI_IMPORT.search(text) and not LIMITER.search(text):
                    bad.append(r.path)
            detail = f"{', '.join(bad)} call an AI API without a rate limit." if bad else ""
        elif key == "new-table-rls":
            for f in facts.changed_files:
                if f.endswith(".sql"):
                    text = _read(repo, f)
                    protected = {t.lower() for t in RLS.findall(text)}
                    bad += [t for t in CREATE.findall(text) if t.lower() not in protected]
            detail = f"New tables without row-level security: {', '.join(sorted(set(bad)))}." if bad else ""
        elif key == "no-new-deps":
            if "package.json" in facts.changed_files:
                bad = sorted(_deps(_read(repo, "package.json")) - _deps(facts.base_files.get("package.json")))
            detail = f"Adds {', '.join(bad)}. A person should approve new packages." if bad else ""
        elif key == "no-committed-secrets":
            bad = [x.title for x in introduced if x.kind == "secret"]
            detail = f"{len(bad)} secret(s) committed. Roll them with the provider, then remove them." if bad else ""
        else:  # no-env-files
            bad = [f for f in facts.changed_files if ENV_FILE.search(f) and not ENV_OK.search(f)]
            detail = f"Commits {', '.join(bad)}." if bad else ""
        out.append(RuleResult(key=key, title=TITLES[key], passed=not bad, detail=detail))
    return out
