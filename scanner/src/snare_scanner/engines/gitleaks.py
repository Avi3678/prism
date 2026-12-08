from __future__ import annotations

from snare_scanner.findings import Finding, Location, Proof, fingerprint, mask_secret


def parse(report: list[dict]) -> list[Finding]:
    by_secret: dict[tuple[str, str], list[dict]] = {}
    for leak in report:
        by_secret.setdefault((leak["RuleID"], leak["Secret"]), []).append(leak)
    out: list[Finding] = []
    for (rule, secret), leaks in by_secret.items():
        masked = mask_secret(secret)
        desc = leaks[0].get("Description") or rule
        out.append(Finding(
            fingerprint=fingerprint("secret", rule, secret),
            lane="basics", kind="secret",
            title=f"{desc} committed to the repository",
            impact="Anyone with read access to the code or its history can use this secret.",
            severity="critical",
            proven=False, proof_level=None,  # the secrets scanner matched it; Snare did not try the secret
            proofs=[Proof(kind="committed_secret", summary=f"{masked} found in {len(leaks)} place(s)",
                          detail={"rule": rule, "commits": sorted({l.get("Commit", "") for l in leaks})})],
            locations=[Location(file=l["File"], line=l.get("StartLine")) for l in leaks],
            fix="Revoke and rotate the secret with its provider, remove it from the code, and load it from an environment variable.",
        ))
    return out
