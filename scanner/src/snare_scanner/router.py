"""The test router: reads a change and its reach and picks only the proof that change can break. Rules, not a model."""
from __future__ import annotations

import re

from pydantic import BaseModel

from snare_scanner.reach_map import Reach

ALL_TESTS = ["secrets", "dependencies", "rules", "access", "pentest", "database", "load", "cost"]
TEXT_ONLY = re.compile(r"\.(md|mdx|txt|css|scss|svg|png|jpe?g|gif|webp|ico)$|(^|/)(docs?|__tests__|tests?)/|\.(test|spec)\.[jt]sx?$", re.I)
MANIFESTS = re.compile(r"(^|/)(package\.json|package-lock\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lockb|requirements\.txt|poetry\.lock|uv\.lock)$")
SENSITIVE = re.compile(r"auth|login|sign-?in|session|password|checkout|pay|billing|stripe|upload|webhook|admin", re.I)
PAID_AI = {"openai", "anthropic", "vercel-ai", "google-ai"}
BUSY_DEFAULT = re.compile(r"checkout|sign-?up|search|cart", re.I)


class TestPlan(BaseModel):
    fast: list[str]
    live: list[str]
    reasons: dict[str, str]


def plan_tests(changed: list[str], reach: Reach, busy_paths: list[str] | None = None, protections: list[str] | None = None) -> TestPlan:
    fast, live, reasons = ["secrets"], [], {"secrets": "Always runs: keys and passwords must never be committed."}
    code = [f for f in changed if not TEXT_ONLY.search(f)]
    if not code:
        for t in ALL_TESTS[1:]:
            reasons[t] = "Skipped: this change touches only text, styles, images, docs or tests."
        return TestPlan(fast=fast, live=live, reasons=reasons)

    manifests = [f for f in changed if MANIFESTS.search(f)]
    if manifests:
        fast.append("dependencies")
        reasons["dependencies"] = f"Runs: {', '.join(manifests)} changed."
    else:
        reasons["dependencies"] = "Skipped: no package list changed."
    fast.append("rules")
    reasons["rules"] = "Runs: your house rules apply to every code change."

    api_routes = [r.path for r in reach.routes if r.kind == "api"]
    data_routes = [r.path for r in reach.routes] if reach.tables else []
    if api_routes or data_routes:
        live.append("access")
        reasons["access"] = f"Runs at the pull request: {', '.join(sorted(set(api_routes + data_routes))[:5])} can return data."
    else:
        reasons["access"] = "Skipped: no route or page that reads data is affected."

    sensitive = [r.path for r in reach.routes if SENSITIVE.search(r.path)] + (["payments"] if "stripe" in reach.apis else [])
    if sensitive:
        live.append("pentest")
        reasons["pentest"] = f"Runs at the pull request, on {', '.join(sorted(set(sensitive))[:5])} only."
    else:
        reasons["pentest"] = "Skipped: no sign-in, payment, upload or admin route is affected."

    if any(f.endswith(".sql") for f in changed):
        live.append("database")
        reasons["database"] = "Runs at the pull request: a database migration changed."
    else:
        reasons["database"] = "Skipped: no database migration changed."

    busy = [p for p in [r.path for r in reach.routes] if p in (busy_paths or []) or BUSY_DEFAULT.search(p)]
    if busy:
        live.append("load")
        reasons["load"] = f"Runs at the pull request: {', '.join(sorted(set(busy))[:3])} is a busy path."
    else:
        reasons["load"] = "Skipped: this change does not touch a busy path like checkout, signup or search."

    if PAID_AI & set(reach.apis):
        live.append("cost")
        reasons["cost"] = "Runs: this change reaches a paid AI API, so Snare estimates the cost per user."
    else:
        reasons["cost"] = "Skipped: no paid AI API is reached."

    if protections:
        live.append("protections")
        reasons["protections"] = f"Runs at the pull request: this change needs {', '.join(protections)}, so Snare tries the abuse each one stops."
    else:
        reasons["protections"] = "Skipped: this change adds no sign-up that gives something away, paid AI route or payment webhook."
    return TestPlan(fast=fast, live=live, reasons=reasons)
