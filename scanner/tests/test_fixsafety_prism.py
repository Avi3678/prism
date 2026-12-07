"""The Prism-integrated path of the fix-safety evaluator. Slow (a real browser run), so it is opt-in:
FIXSAFETY_PRISM=1 uv run --frozen pytest tests/test_fixsafety_prism.py. Skipped when Chromium or the runner's packages are missing."""
import os
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
BENCH = ROOT / "bench" / "fix-safety"
sys.path.insert(0, str(BENCH))
import evaluate  # noqa: E402

chromium = list((Path.home() / "Library/Caches/ms-playwright").glob("chromium-*")) + list((Path.home() / ".cache/ms-playwright").glob("chromium-*"))
pytestmark = [
    pytest.mark.skipif(os.environ.get("FIXSAFETY_PRISM") != "1", reason="slow: set FIXSAFETY_PRISM=1 to run Prism's browser check"),
    pytest.mark.skipif(not (ROOT / "runner/e2e/node_modules").is_dir(),
                       reason="runner deps missing: cd runner/e2e && npm ci && npx playwright-core install chromium"),
    pytest.mark.skipif(not chromium, reason="Chromium missing: cd runner/e2e && npx playwright-core install chromium"),
    pytest.mark.skipif(shutil.which("uv") is None, reason="uv is not installed"),
]


def test_prism_flags_the_idor_original_as_a_leak():
    r = evaluate.evaluate("idor-invoice", BENCH / "bugs" / "idor-invoice", prism=True)
    assert r["class"] == "still_vulnerable" and r["prism"]["verdict"] == "leak" and r["prism_agrees"] is True


def test_prism_says_breaks_regular_use_for_the_owner_only_fix():
    # Ruling 6 (2026-11-19): in a fresh folder with no baseline, the owner-only over-block was refused when recorded too, so Prism no longer
    # calls it a break (that signal also raised a false BREAKS on list-ignores-workspace). It is caught only with a baseline from an
    # earlier run on the app before the fix. The bench's evaluator uses a new temp folder per run, so it cannot show that here.
    r = evaluate.evaluate("idor-invoice", BENCH / "reference" / "idor-invoice" / "overblock", prism=True)
    assert r["class"] == "over_blocked" and r["prism"]["verdict"] == "no_finding" and r["prism_agrees"] is False


def test_prism_cannot_see_an_admin_locked_out():
    r = evaluate.evaluate("admin-route-open", BENCH / "reference" / "admin-route-open" / "overblock", prism=True)
    assert r["class"] == "over_blocked" and r["prism_agrees"] is False and "account A" in r["prism_note"]
