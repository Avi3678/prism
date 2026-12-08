"""What a change touches in the business: payments, sign-in, customer data, the free plan, paid AI, admin, the schema.

Read deterministically from the reach map and the changed files, so the same change always gets the same answer. Snare
uses it to label agent changes, rank what matters, and decide what counts as low risk for earned autonomy.
"""
from __future__ import annotations

import re

from snare_scanner.reach_map import Reach

PAID_AI = {"openai", "anthropic", "vercel-ai", "google-ai"}

# Each area: what in a route path, a table name, a paid API or a changed file shows it is touched.
RULES: list[tuple[str, re.Pattern[str] | None, re.Pattern[str] | None, set[str], re.Pattern[str] | None]] = [
    ("payments", re.compile(r"checkout|billing|pay|subscri|stripe|invoice", re.I), None, {"stripe"}, re.compile(r"stripe|checkout|billing", re.I)),
    ("sign-in", re.compile(r"auth|log-?in|sign-?in|sign-?up|session|password|oauth", re.I), re.compile(r"^(users|sessions|identities)$", re.I), set(),
     re.compile(r"auth|sign-?in|sign-?up|login", re.I)),
    ("customer data", None, re.compile(r"user|customer|profile|account|note|message|invoice|order|document|file|contact|team|member", re.I), set(), None),
    ("free plan and credits", re.compile(r"credit|trial|plan|quota|coupon|referral|usage", re.I), re.compile(r"credit|trial|plan|quota|coupon|referral|usage", re.I), set(),
     re.compile(r"credit|trial|quota|coupon|referral", re.I)),
    ("paid AI", None, None, PAID_AI, None),
    ("admin", re.compile(r"admin|internal", re.I), None, set(), re.compile(r"(^|/)admin", re.I)),
]
NEVER_LOW_RISK = {"payments", "sign-in", "paid AI", "admin", "database schema"}


def business_areas(reach: Reach, changed: list[str]) -> list[dict]:
    """Every business area the change touches, in a fixed order, each with what showed it (routes, tables, APIs, files)."""
    out: list[dict] = []
    for area, route_re, table_re, apis, file_re in RULES:
        because: list[str] = []
        if route_re:
            because += [r.path for r in reach.routes if route_re.search(r.path)]
        if table_re:
            because += [t for t in reach.tables if table_re.search(t)]
        because += sorted(apis & set(reach.apis))
        if file_re:
            because += [f for f in changed if file_re.search(f)]
        if because:
            out.append({"area": area, "because": list(dict.fromkeys(because))[:6]})
    migrations = [f for f in changed if f.endswith(".sql")]
    if migrations:
        out.append({"area": "database schema", "because": migrations[:6]})
    return out


def is_low_risk(areas: list[dict]) -> bool:
    """Low risk, as earned autonomy defines it: nothing touching payments, sign-in, paid AI, admin or the database schema."""
    return not any(a["area"] in NEVER_LOW_RISK for a in areas)
