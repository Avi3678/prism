import pytest

from prism_scanner.findings import Finding, fingerprint, mask_secret, severity_from_cvss


def test_fingerprint_is_stable_and_case_insensitive():
    a = fingerprint("dependency", "lodash", "GHSA-1")
    assert a == fingerprint("dependency", "LODASH", "ghsa-1") and len(a) == 32
    assert a != fingerprint("dependency", "lodash", "GHSA-2")


def test_severity_from_cvss():
    assert [severity_from_cvss(s) for s in (9.8, 7.0, 4.0, 3.9, None)] == ["critical", "high", "medium", "low", "medium"]


def test_mask_secret_never_keeps_more_than_four_characters():
    assert mask_secret("sk_live_abcdef123") == "sk_l****"
    assert mask_secret("abc") == "****"


def test_unproven_findings_have_no_proof_level():
    f = Finding(fingerprint="x", lane="basics", kind="dependency", title="t", impact="i", severity="low",
                proven=False, proof_level=None, proofs=[], locations=[], fix="")
    assert f.proof_level is None and not f.proven


def test_a_proven_finding_without_proof_is_refused():
    with pytest.raises(ValueError):
        Finding(fingerprint="x", lane="basics", kind="secret", title="t", impact="i", severity="high",
                proven=True, proof_level="code", proofs=[], locations=[], fix="")
