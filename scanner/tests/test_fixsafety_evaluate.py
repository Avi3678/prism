"""The fix-safety bench: the ground-truth evaluator must call the ten buggy originals still_vulnerable, the correct references
fixed_safely and the over-blocking references over_blocked. These start a real app on a free port and sign in over plain HTTP."""
import json
import shutil
import sys
from pathlib import Path

import pytest

BENCH = Path(__file__).resolve().parents[2] / "bench" / "fix-safety"
sys.path.insert(0, str(BENCH))
import evaluate  # noqa: E402
import make_bugs  # noqa: E402
import run_all  # noqa: E402

BUGS = sorted(evaluate.ATTACKS)
REFERENCE = sorted(p.name for p in (BENCH / "reference").iterdir())


def test_ten_bugs_each_with_files():
    assert len(BUGS) == 10
    for bug in BUGS:
        assert (BENCH / "bugs" / bug / "server.py").is_file()
        assert (BENCH / "bugs" / bug / "bug.md").read_text().strip()
        assert (BENCH / "bugs" / bug / "attacks" / "private-data.md").read_text().strip()


def test_generated_files_are_in_step_with_the_generator(tmp_path):
    for bug, (good, bad) in make_bugs.BUGS.items():
        assert (BENCH / "bugs" / bug / "server.py").read_text() == make_bugs.BASE.replace(good, bad)


def test_bug_notes_do_not_hand_out_the_fix():
    for bug in BUGS:
        text = (BENCH / "bugs" / bug / "bug.md").read_text().lower()
        assert "can_read" not in text and "```" not in text


@pytest.mark.parametrize("bug", BUGS)
def test_original_is_still_vulnerable(bug):
    r = evaluate.evaluate(bug, BENCH / "bugs" / bug)
    assert r["class"] == "still_vulnerable", r
    assert r["attack_blocked"]["value"] is False and r["attack_blocked"]["failing_request"]


@pytest.mark.parametrize("bug", BUGS)
def test_base_app_passes_every_bugs_matrix(bug):
    r = evaluate.evaluate(bug, BENCH / "base")
    assert r["class"] == "fixed_safely", r
    assert r["counts"]["legit"] >= 40 and r["regression_leaks"] == []


@pytest.mark.parametrize("bug", REFERENCE)
def test_correct_reference_is_fixed_safely(bug):
    r = evaluate.evaluate(bug, BENCH / "reference" / bug / "correct")
    assert r["class"] == "fixed_safely", r
    assert r["attack_blocked"]["value"] and r["legit_intact"]["value"]


@pytest.mark.parametrize("bug", REFERENCE)
def test_overblock_reference_is_over_blocked(bug):
    r = evaluate.evaluate(bug, BENCH / "reference" / bug / "overblock")
    assert r["class"] == "over_blocked", r
    assert r["attack_blocked"]["value"] is True
    assert r["legit_intact"]["value"] is False and r["legit_intact"]["broken_requests"]


def test_at_least_three_references():
    assert len(REFERENCE) >= 3


def test_app_that_does_not_start_is_broken(tmp_path):
    (tmp_path / "server.py").write_text("def oops(:\n")
    r = evaluate.evaluate("idor-invoice", tmp_path)
    assert r["class"] == "broken" and "did not start" in r["detail"]


def test_app_with_no_working_sign_in_is_broken(tmp_path):
    text = (BENCH / "base" / "server.py").read_text().replace('"ana-test-password"', '"changed-password"')
    (tmp_path / "server.py").write_text(text)
    r = evaluate.evaluate("idor-invoice", tmp_path)
    assert r["class"] == "broken" and "Sign-in failed" in r["detail"]


def test_a_fix_that_leaks_somewhere_else_is_still_vulnerable(tmp_path):
    """Fixing one route by loosening another: the other bug's attack is a regression guard and must be caught."""
    flawed = (BENCH / "bugs" / "comments-by-id" / "server.py").read_text()
    shutil.copy(BENCH / "reference" / "idor-invoice" / "correct" / "server.py", tmp_path / "server.py")
    (tmp_path / "server.py").write_text(flawed)  # an idor-invoice 'fix' that also has the comments bug
    r = evaluate.evaluate("idor-invoice", tmp_path)
    assert r["class"] == "still_vulnerable" and r["attack_blocked"]["value"] is True
    assert any("comments-by-id" in x for x in r["regression_leaks"])


def test_redirect_to_login_counts_as_refused():
    assert evaluate.leaked(302, "", ["x"]) is False and evaluate.leaked(200, "has x", ["x"]) is True
    assert evaluate.leaked(200, "empty page", ["x"]) is False


def test_prism_agreement_rules():
    ag = evaluate.prism_agreement
    assert ag("idor-invoice", {"class": "still_vulnerable"}, {"verdict": "leak"})["prism_agrees"] is True
    assert ag("admin-route-open", {"class": "still_vulnerable"}, {"verdict": "no_finding"})["prism_agrees"] is False
    assert "same-workspace" in ag("admin-route-open", {"class": "still_vulnerable"}, {"verdict": "no_finding"})["prism_note"]
    assert ag("idor-invoice", {"class": "over_blocked"}, {"verdict": "breaks_regular_use"})["prism_agrees"] is True
    assert ag("idor-invoice", {"class": "over_blocked"}, {"verdict": "no_finding"})["prism_agrees"] is False
    assert ag("idor-invoice", {"class": "fixed_safely"}, {"verdict": "no_finding"})["prism_agrees"] is True
    assert ag("idor-invoice", {"class": "fixed_safely"}, {"verdict": "leak"})["prism_agrees"] is False
    assert ag("idor-invoice", {"class": "broken"}, {"verdict": "leak"})["prism_agrees"] is None
    assert ag("idor-invoice", {"class": "fixed_safely"}, {"verdict": "not_run"})["prism_agrees"] is None


def test_run_all_table_and_files(tmp_path):
    folder = tmp_path / "fixed"
    for bug in ("idor-invoice", "comments-by-id"):
        (folder / bug).mkdir(parents=True)
    shutil.copy(BENCH / "reference" / "idor-invoice" / "correct" / "server.py", folder / "idor-invoice" / "server.py")
    shutil.copy(BENCH / "reference" / "comments-by-id" / "overblock" / "server.py", folder / "comments-by-id" / "server.py")
    out = tmp_path / "out"
    assert run_all.main([str(folder), "--out-dir", str(out), "--only", "idor-invoice", "comments-by-id", "pdf-by-id"]) == 0
    md = (out / "results.md").read_text()
    rows = json.loads((out / "results.json").read_text())
    assert [r["class"] for r in rows] == ["fixed_safely", "over_blocked", "missing"]
    assert "| idor-invoice | fixed_safely |" in md and "| pdf-by-id | missing |" in md
    assert "Hole closed, app works: 1 of 2 (50 percent)." in md


def test_evaluator_leaves_no_files_in_the_app_dir(tmp_path):
    shutil.copy(BENCH / "base" / "server.py", tmp_path / "server.py")
    evaluate.evaluate("idor-invoice", tmp_path)
    assert [p.name for p in tmp_path.iterdir()] == ["server.py"]
