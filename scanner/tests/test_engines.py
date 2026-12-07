import json
import sys
from pathlib import Path

from prism_scanner.engines import gitleaks, osv, reach, trivy
from prism_scanner.engines.run import run_engine

FX = Path(__file__).parent / "fixtures"


def load(name):
    return json.loads((FX / name).read_text())


def test_reach_finds_imports_and_skips_node_modules(tmp_path):
    (tmp_path / "node_modules" / "x").mkdir(parents=True)
    (tmp_path / "node_modules" / "x" / "i.js").write_text('require("lodash")')
    (tmp_path / "a.py").write_text("from requests import get\n")
    assert reach.imports_package(tmp_path, "lodash") == []
    assert [l.file for l in reach.imports_package(tmp_path, "requests")] == ["a.py"]


def test_osv_keeps_import_evidence_for_reached_packages_and_calls_none_proven():
    fs = {f.locations[0].package: f for f in osv.parse(load("osv.json"), FX / "repo")}
    assert not fs["lodash"].proven and fs["lodash"].proof_level is None and fs["lodash"].severity == "high"
    assert fs["lodash"].proofs[0].kind == "reachable_dependency" and fs["lodash"].title.endswith("the code uses")
    assert not fs["minimist"].proven and fs["minimist"].severity == "critical" and fs["minimist"].proofs == []


def test_gitleaks_one_finding_per_secret_with_every_location_masked():
    fs = gitleaks.parse(load("gitleaks.json"))
    assert len(fs) == 1
    f = fs[0]
    assert not f.proven and f.proof_level is None and f.severity == "critical" and {l.file for l in f.locations} == {"lib/pay.ts", "scripts/seed.ts"}
    assert "sk_l****" in f.proofs[0].summary and "51HxAbCdEf" not in json.dumps(f.model_dump())


def test_trivy_config_findings_are_reported_not_proven():
    (f,) = trivy.parse(load("trivy.json"))
    assert not f.proven and f.proof_level is None and f.proofs[0].kind == "config_rule" and f.severity == "high" and f.locations[0].file == "Dockerfile" and f.fix.startswith("Add")


async def test_a_missing_binary_is_not_run_not_failed():
    r = await run_engine("ghost", ["definitely-not-a-binary-xyz"], lambda _: [], 5)
    assert r.status == "not_run" and r.reason == "binary not installed"


async def test_a_timeout_is_failed_with_the_reason():
    r = await run_engine("slow", [sys.executable, "-c", "import time; time.sleep(5)"], lambda _: [], 0.5)
    assert r.status == "failed" and "timed out" in r.reason


async def test_json_output_is_parsed():
    r = await run_engine("echo", [sys.executable, "-c", "print('[]')"], lambda data: [] if data == [] else None, 5)
    assert r.status == "ok" and r.findings == []
