"""Prism's one finding format. Every engine's output becomes these; proof decides whether it is shown."""
from __future__ import annotations

import hashlib
from typing import Literal

from pydantic import BaseModel, model_validator

Lane = Literal["security", "ai", "load", "basics"]
Severity = Literal["critical", "high", "medium", "low"]


class Location(BaseModel):
    file: str | None = None
    line: int | None = None
    package: str | None = None
    version: str | None = None


class Proof(BaseModel):
    kind: Literal["reachable_dependency", "committed_secret", "config_rule", "database_lint", "live_request"]
    summary: str
    detail: dict = {}


class Finding(BaseModel):
    fingerprint: str
    lane: Lane
    kind: str
    title: str
    impact: str
    severity: Severity
    proven: bool
    proof_level: Literal["live", "code"] | None
    proofs: list[Proof]
    locations: list[Location]
    fix: str

    @model_validator(mode="after")
    def _proof_rules(self) -> "Finding":
        if self.proven and (self.proof_level is None or not self.proofs):
            raise ValueError("a proven finding needs a proof level and at least one proof")
        if not self.proven and self.proof_level is not None:
            raise ValueError("an unproven finding has no proof level")
        return self


def fingerprint(kind: str, *parts: str) -> str:
    text = "|".join([kind, *parts]).lower()
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:32]


def severity_from_cvss(score: float | None) -> Severity:
    if score is None:
        return "medium"
    if score >= 9:
        return "critical"
    if score >= 7:
        return "high"
    if score >= 4:
        return "medium"
    return "low"


def mask_secret(value: str) -> str:
    return value[:4] + "****" if len(value) > 4 else "****"
