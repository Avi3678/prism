from __future__ import annotations

from pathlib import Path

from prism_scanner.engines.reach import imports_package
from prism_scanner.findings import Finding, Location, Proof, fingerprint, severity_from_cvss


def _score(pkg: dict) -> float | None:
    for g in pkg.get("groups", []):
        try:
            return float(g.get("max_severity"))
        except (TypeError, ValueError):
            continue
    return None


def parse(report: dict, repo_dir: Path) -> list[Finding]:
    out: list[Finding] = []
    for result in report.get("results", []):
        lockfile = result.get("source", {}).get("path")
        for pkg in result.get("packages", []):
            name, version = pkg["package"]["name"], pkg["package"]["version"]
            ids = sorted(v["id"] for v in pkg.get("vulnerabilities", []))
            if not ids:
                continue
            summary = pkg["vulnerabilities"][0].get("summary") or ids[0]
            uses = imports_package(repo_dir, name)
            pkg_loc = Location(file=lockfile, package=name, version=version)
            out.append(Finding(
                fingerprint=fingerprint("dependency", name, version, *ids),
                lane="basics", kind="dependency",
                title=f"{name} {version} has a known vulnerability" + (" the code uses" if uses else ""),
                impact=summary,
                severity=severity_from_cvss(_score(pkg)),
                proven=False, proof_level=None,  # an import check shows the package is used, not that the vulnerability can be reached
                proofs=[Proof(kind="reachable_dependency", summary=f"Imported in {uses[0].file}:{uses[0].line}",
                              detail={"advisories": ids})] if uses else [],
                locations=[pkg_loc, *uses],
                fix=f"Upgrade {name} past the affected versions listed in {', '.join(ids)}.",
            ))
    return out
