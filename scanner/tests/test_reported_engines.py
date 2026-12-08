"""Only what Snare replayed itself is proven. A result another program judged (a scanner, a lint, a load tool) is saved as reported, with
its evidence kept, and demoting it must not stop it from blocking a pull request."""
import json
from pathlib import Path

from snare_scanner import verdict
from snare_scanner.data_check import lint_to_finding
from snare_scanner.engines import gitleaks, k6, nuclei, osv, pentest_engine, trivy

FX = Path(__file__).parent / "fixtures"
ROW = {"name": "rls_disabled_in_public", "title": "RLS Disabled in Public", "level": "ERROR", "facing": "EXTERNAL", "categories": ["SECURITY"],
       "description": "d", "detail": "Table public.invoices is public", "remediation": "https://r", "metadata": {}, "cache_key": "k"}
NUCLEI = json.dumps({"template-id": "env-file", "info": {"name": "Exposed .env file", "severity": "critical"},
                     "matched-at": "https://app.example.com/.env", "response": "HTTP/1.1 200 OK\r\n\r\nA=1"})
BREAKS = {"verdict": "breaks", "max_users": 10, "p95_ms": 6000, "p50_ms": 900, "error_rate": 0.2, "requests": 100, "rps": 3.0}


def load(name):
    return json.loads((FX / name).read_text())


def every_reported_finding():
    return {
        "known-issue scan": nuclei.parse(NUCLEI),
        "secrets scan": gitleaks.parse(load("gitleaks.json")),
        "dependency scan": osv.parse(load("osv.json"), FX / "repo"),
        "config scan": trivy.parse(load("trivy.json")),
        "database lint": [lint_to_finding(ROW)],
        "load test": [k6.load_finding({"id": "c1", "sentence": "25 people can sign in", "users": 25}, BREAKS)],
        "AI pentest": pentest_engine.parse(load("engine_findings.json"), "app.example.com"),
    }


def test_no_result_another_program_judged_is_saved_as_proven():
    for engine, found in every_reported_finding().items():
        assert found, engine
        assert [(f.proven, f.proof_level) for f in found] == [(False, None)] * len(found), engine


def test_what_the_program_reported_is_still_kept_as_evidence():
    for engine, found in every_reported_finding().items():
        assert any(f.proofs and f.proofs[0].summary for f in found), engine


def test_a_reported_critical_still_blocks_the_pull_request():
    found = gitleaks.parse(load("gitleaks.json"))
    assert verdict.verdict(found, [])[0] == "blocked"
