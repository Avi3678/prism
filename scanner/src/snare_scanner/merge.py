from __future__ import annotations

from snare_scanner.findings import Finding

RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def merge(findings: list[Finding]) -> list[Finding]:
    by: dict[str, Finding] = {}
    for f in findings:
        if f.fingerprint not in by:
            by[f.fingerprint] = f.model_copy(deep=True)
            continue
        m = by[f.fingerprint]
        proofs = m.proofs + [p for p in f.proofs if p not in m.proofs]
        locations = m.locations + [l for l in f.locations if l not in m.locations]
        proven = m.proven or f.proven
        better = f if RANK[f.severity] > RANK[m.severity] else m
        by[f.fingerprint] = m.model_copy(update={
            "proofs": proofs, "locations": locations, "proven": proven,
            "proof_level": "code" if proven and m.proof_level is None else m.proof_level,
            "severity": better.severity,
            "title": f.title if f.proven and not m.proven else m.title,
        })
    return list(by.values())
