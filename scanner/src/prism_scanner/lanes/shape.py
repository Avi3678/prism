"""The one finding shape every lane reports in, and each lane's result. Built from today's Finding (findings.py, unchanged, still what
the hosted runner sends), so no hosted shape changes: a LaneFinding is a view for the local report, the verdict and prism rerun."""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from urllib.parse import urlparse

from prism_scanner.attackers import LANE_ATTACKER
from prism_scanner.engines.common import scrub
from prism_scanner.findings import Finding

ID = re.compile(r"f-[0-9a-f]{7}")
RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}
SAVE_HINT = "Save it as a test that runs on every pull request: prism exploit save {fid}"
REGULAR_USE = "Breaks regular use"  # the title prefix attack.regular_use_findings gives a request of account A that no longer works
EXCLUDED = (".prism", ".git", "node_modules")  # .prism holds the test passwords and recordings


def finding_id(lane: str, fingerprint: str) -> str:
    return "f-" + hashlib.sha256(f"{lane}|{fingerprint}".encode("utf-8")).hexdigest()[:7]


def hide(text: str, secrets: list[str]) -> str:
    for s in sorted((s for s in secrets if s), key=len, reverse=True):
        text = text.replace(s, "****")
    return text


@dataclass(frozen=True)
class LaneFinding:
    id: str
    lane: str
    line: str
    severity: str
    title: str
    target: str
    evidence: str
    confirmed: str  # "replayed": Prism sent the request again and saw it; "observed": a probe sent it and saw the answer; "tool-reported": a tool said so
    # "unconfirmed": Prism sent it and saw account A's values come back, but could not show whose data they are. Never counted as proven.
    fix: str
    fingerprint: str
    attack_file: str | None = None
    attacker: str | None = None  # a roster id from attackers.py: who got through (None when no named attacker did it)
    # What prism exploit save needs to send this proven finding again: a class, a path and a label, never a value. Kept in the run log only
    # (not in to_dict). None when it cannot be saved.
    candidate: dict | None = field(default=None, compare=False)
    check: str = field(default="", compare=False)  # a probe's finding: how its check line begins, so that line shows only its own ids

    @property
    def save_hint(self) -> str | None:
        return SAVE_HINT.format(fid=self.id) if self.candidate else None

    @property
    def rerun(self) -> str:
        return f"prism rerun {self.id}"

    def to_dict(self) -> dict:
        return {"id": self.id, "lane": self.lane, "line": self.line, "severity": self.severity, "title": self.title, "target": self.target,
                "evidence": self.evidence, "confirmed": self.confirmed, "fix": self.fix, "fingerprint": self.fingerprint,
                "attack_file": self.attack_file, "attacker": self.attacker, "rerun": self.rerun}


@dataclass
class LaneResult:
    name: str
    line: str
    state: str  # "ran" (finished) or "not_checked" (did not run, or did not finish)
    reason: str | None = None
    findings: list[LaneFinding] = field(default_factory=list)
    tool: str = ""
    version: str | None = None
    dropped: int = 0  # results outside the repository folder, in .prism, or off the --url origin, left out
    more: int = 0  # results past findings_per_lane, not shown
    note: str | None = None
    kind: str = "scanner"  # scanner (an outside program) or probe (Prism's own requests)
    checks: list[tuple[str, str]] = field(default_factory=list)  # a probe's checks: (PASS, FAIL or NOT CHECKED, one plain line)
    proof: str | None = None  # a probe whose checks all passed: what it saw the app do, said on the verdict line
    seeds: list[str] = field(default_factory=list)  # paths a lane found for the crawl to start from (the spider lane); never findings
    regular_use: dict | None = None  # a probe's fix check (chat_leak's owner questions): state ok, broken or not_checked, with checked and total
    seconds: float | None = None  # wall clock of this lane's run (time.monotonic)
    must_run: bool = False  # the person turned this lane on (the AI attacker): if it did not run, no policy file can make the run CLEAR
    exploits: list[dict] = field(default_factory=list)  # the exploits lane: one {path, name, state, reason, id, notes} per file in exploits/
    marks: list[tuple[str, str]] = field(default_factory=list)  # (attacker id, done): who the exploits lane really tried as
    sections: list[tuple[str, list[str]]] = field(default_factory=list)  # (title, lines): what the lane explored, left out and did not reach
    suspects: list[dict] = field(default_factory=list)  # the suspects lane: what the agent recorded (suspects.describe), never proven by Prism


def _evidence(f: Finding, secrets: list[str]) -> str:
    if not f.proofs:
        return ""
    p = f.proofs[0]
    return hide(scrub(str((p.detail or {}).get("excerpt") or p.summary), 200), secrets)


IDENTITY_OF = {"another-customer": "B", "signed-out-visitor": "signed-out"}


def plain_path(path) -> bool:
    """A path with no query, fragment, space or brace: the only kind of address a candidate may keep."""
    return (isinstance(path, str) and path.startswith("/") and not path.startswith("//") and len(path) <= 200
            and not any(c in path or c.isspace() for c in "?#{}"))


def access_candidate(f: Finding) -> dict | None:
    """For a leak Prism's own comparison found (engines/access): one account read another's record with a GET it can send again."""
    detail = (f.proofs[0].detail or {}) if f.proofs else {}
    who, path = IDENTITY_OF.get(detail.get("as")), detail.get("replay_path")
    return {"class": "access-read", "method": "GET", "path": path, "as": who} if who and plain_path(path) else None


def proven_candidate(f: Finding) -> dict | None:
    """The candidate a lane's confirm() attached after replaying it with Prism's exploit replay, when prism exploit save could build it."""
    candidate = ((f.proofs[0].detail or {}).get("candidate")) if f.proofs else None
    if not isinstance(candidate, dict) or candidate.get("replay_with") != "exploit":
        return None
    from prism_scanner import exploit_cli  # here: exploit_cli imports this module

    try:
        exploit_cli.build(candidate, "pentest", None)
    except exploit_cli._No:
        return None
    return candidate


def _replay_target(f: Finding) -> str:
    summary = f.proofs[0].summary if f.proofs else ""
    if f.title.startswith(REGULAR_USE):
        # "GET /x as account A in a fresh signed-in session returned 403": who was refused, account A or a role account (Task 9).
        if " in a fresh" in summary:
            return summary.split(" in a fresh", 1)[0]
        path = (f.proofs[0].detail or {}).get("path") if f.proofs else None
        return f"GET {path} as account A" if path else f.title
    return summary.split(" returned ", 1)[0] if " returned " in summary else (summary or f.title)


def row_lane(row, f: Finding) -> str:
    """The lane a finding in one of the local report's rows came from."""
    if getattr(row, "crawl", None) is not None:
        return "crawl"
    if getattr(row, "kind", "access") == "works":
        return "works"
    return "abuse" if f.kind == "abuse" else "access"


def from_row(lane: str, row_path: str, kind: str, f: Finding, secrets: list[str]) -> LaneFinding:
    """A finding from Prism's own replay. Access and crawl findings are replayed (the request was sent again as B, signed out or A). A works
    journey's failure is e2e's own assertion on a model run, so it stays tool-reported until journeys get a replay check of their own."""
    works = kind == "works"
    unsure = bool(f.proofs and f.proofs[0].detail.get("unconfirmed"))  # Prism saw it, but could not show whose data it is
    line = "regular_use" if works or f.title.startswith(REGULAR_USE) else "attackers_blocked"
    target = f"journey {row_path}" if works else _replay_target(f)
    attack_file = row_path if row_path.startswith("attacks/") else None
    return LaneFinding(finding_id(lane, f.fingerprint), lane, line, f.severity, hide(f.title, secrets), hide(target, secrets),
                       _evidence(f, secrets), "tool-reported" if works else "unconfirmed" if unsure else "replayed", hide(f.fix, secrets),
                       f.fingerprint, attack_file,
                       (f.proofs[0].detail or {}).get("as") if f.proofs else None, None if works else access_candidate(f))


def from_tool(lane: str, line: str, f: Finding, secrets: list[str], target: str | None = None, confirmed: str = "tool-reported") -> LaneFinding:
    """A finding an outside scanner reported. Prism did not replay it, so it is tool-reported whatever the tool's own proof says, unless the
    lane's confirm() step sent the requests itself and saw the answer (observed)."""
    if target is None:
        loc = next((l for l in f.locations if l.file or l.package), None)
        if loc is not None and loc.package:
            target = f"{loc.package} {loc.version or ''}".strip() + (f" ({loc.file})" if loc.file else "")
        elif loc is not None:
            target = f"{loc.file}:{loc.line}" if loc.line else str(loc.file)
        else:
            target = f.title
    return LaneFinding(finding_id(lane, f.fingerprint), lane, line, f.severity, hide(f.title[:200], secrets), hide(target[:200], secrets),
                       _evidence(f, secrets), confirmed, hide(f.fix[:400], secrets), f.fingerprint,
                       attacker=LANE_ATTACKER.get(lane),
                       candidate=(proven_candidate(f) or access_candidate(f)) if confirmed == "observed" else None)


def contained(repo: Path, path: str | None) -> str | None:
    """The repository-relative POSIX path when `path` names a file inside `repo` (after resolving links), else None. Files under .prism
    (test passwords, recordings), .git and node_modules count as outside: a scanner result there is never shown or used."""
    if not path or "\x00" in path:
        return None
    try:
        root = repo.resolve()
        p = Path(path)
        rel = (p if p.is_absolute() else root / p).resolve(strict=False).relative_to(root)
    except (ValueError, OSError, RuntimeError):
        return None
    parts = PurePosixPath(rel.as_posix()).parts
    if not parts or parts == (".",) or parts[0] in EXCLUDED:
        return None
    return rel.as_posix()


def origin(url: str) -> str:
    u = urlparse(url)
    port = u.port or {"http": 80, "https": 443}.get(u.scheme)
    return f"{u.scheme}://{(u.hostname or '').lower()}:{port}"


def same_origin(a: str, b: str) -> bool:
    try:
        return bool(urlparse(a).hostname) and origin(a) == origin(b)
    except ValueError:
        return False


def cut(findings: list[LaneFinding], limit: int) -> tuple[list[LaneFinding], int]:
    """The most severe `limit` findings, and how many were left out. The most severe always stays, so cutting never changes a verdict."""
    if limit < 1:
        raise ValueError("limit must be at least 1")
    ordered = sorted(findings, key=lambda f: (-RANK.get(f.severity, 0), f.id))
    return ordered[:limit], max(0, len(ordered) - limit)
