from snare_scanner.findings import Finding, Location, Proof
from snare_scanner.lifecycle import Previous, transitions
from snare_scanner.merge import merge


def f(fp, proven, sev, file):
    return Finding(fingerprint=fp, lane="basics", kind="dependency", title="t", impact="i", severity=sev,
                   proven=proven, proof_level="code" if proven else None,
                   proofs=[Proof(kind="reachable_dependency", summary=file)] if proven else [],
                   locations=[Location(file=file)], fix="")


def test_merge_keeps_one_finding_per_root_cause_with_every_location():
    (m,) = merge([f("a", False, "low", "x.ts"), f("a", True, "high", "y.ts"), f("a", True, "medium", "y.ts")])
    assert m.proven and m.severity == "high" and {l.file for l in m.locations} == {"x.ts", "y.ts"} and len(m.proofs) == 1


def test_lifecycle_new_fixed_back():
    prev = [Previous("old", "new"), Previous("gone", "back"), Previous("returns", "fixed"), Previous("ok", "accepted")]
    t = transitions(prev, {"old", "returns", "ok", "fresh"})
    assert t == {"fresh": "new", "gone": "fixed", "returns": "back"}
