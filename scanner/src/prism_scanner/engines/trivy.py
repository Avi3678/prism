from __future__ import annotations

from prism_scanner.findings import Finding, Location, Proof, fingerprint

SEV = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low", "UNKNOWN": "low"}


def parse(report: dict) -> list[Finding]:
    out: list[Finding] = []
    for result in report.get("Results", []):
        target = result.get("Target")
        for m in result.get("Misconfigurations", []) or []:
            line = (m.get("CauseMetadata") or {}).get("StartLine")
            out.append(Finding(
                fingerprint=fingerprint("config", m["ID"], target or ""),
                lane="basics", kind="config",
                title=m.get("Title") or m["ID"],
                impact=m.get("Description") or m.get("Title") or m["ID"],
                severity=SEV.get(m.get("Severity", "UNKNOWN"), "low"),
                proven=False, proof_level=None,  # a config rule the scanner matched; Prism replayed nothing
                proofs=[Proof(kind="config_rule", summary=f"Rule {m['ID']} matched in {target}", detail={"rule": m["ID"]})],
                locations=[Location(file=target, line=line)],
                fix=m.get("Resolution") or "",
            ))
    return out
