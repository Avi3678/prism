"""Real-runner scenario for intended_refusals (opt-in, slow: a real browser): the bench's admin-route-open bug, then its correct fix, in the SAME
folder and on the SAME port, so the member's saved answers from the buggy original are the baseline for the fix.
FIXSAFETY_SNARE=1 uv run --frozen pytest tests/test_fixsafety_intended.py"""
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
BENCH = ROOT / "bench" / "fix-safety"
sys.path.insert(0, str(BENCH))
import evaluate  # noqa: E402

chromium = list((Path.home() / "Library/Caches/ms-playwright").glob("chromium-*")) + list((Path.home() / ".cache/ms-playwright").glob("chromium-*"))
pytestmark = [
    pytest.mark.skipif(os.environ.get("FIXSAFETY_SNARE") != "1", reason="slow: set FIXSAFETY_SNARE=1 to run Snare's browser check"),
    pytest.mark.skipif(not (ROOT / "runner/e2e/node_modules").is_dir(), reason="runner deps missing: cd runner/e2e && npm ci"),
    pytest.mark.skipif(not chromium, reason="Chromium missing: cd runner/e2e && npx playwright-core install chromium"),
    pytest.mark.skipif(shutil.which("uv") is None, reason="uv is not installed"),
]


def attack(work, port, extra_env):
    env = {**os.environ, "PATH": f"/usr/local/bin:{os.environ['PATH']}", "SNARE_MODEL_PROVIDER": "none", "SNARE_SIGN_IN_URL": "/login",
           "SNARE_A_USERNAME": evaluate.EMAILS["ana"], "SNARE_A_PASSWORD": evaluate.PASSWORDS["ana"],
           "SNARE_B_USERNAME": evaluate.EMAILS["ben"], "SNARE_B_PASSWORD": evaluate.PASSWORDS["ben"],
           "SNARE_ADMIN_USERNAME": evaluate.EMAILS["ada"], "SNARE_ADMIN_PASSWORD": evaluate.PASSWORDS["ada"],
           "SNARE_MEMBER_USERNAME": evaluate.EMAILS["mia"], "SNARE_MEMBER_PASSWORD": evaluate.PASSWORDS["mia"], **extra_env}
    done = subprocess.run(["uv", "run", "--frozen", "--quiet", "python", "-m", "snare_scanner.local", "attack", "--url", f"http://127.0.0.1:{port}",
                           "--dir", str(work)], cwd=ROOT / "scanner", env=env, capture_output=True, text=True, timeout=600)
    return done.returncode, done.stdout + done.stderr


def serve(work, port):
    app = evaluate.App(work)
    app.port = port
    return app


def test_the_correct_admin_fix_is_a_false_hold_until_the_refusal_is_declared_intended(tmp_path):
    work, port = tmp_path / "app", evaluate.free_port()
    shutil.copytree(BENCH / "bugs" / "admin-route-open", work, ignore=shutil.ignore_patterns("__pycache__", "bug.md"))
    (work / "snare.scope.toml").write_text('paths = ["/admin/users"]\n')
    with serve(work, port) as app:
        assert app.wait()
        attack(work, port, {})  # the original: the member opens /admin/users, and the run saves that
    shutil.copy(BENCH / "reference" / "admin-route-open" / "correct" / "server.py", work / "server.py")
    with serve(work, port) as app:
        assert app.wait()
        code, out = attack(work, port, {})
        assert code == 1 and "BREAKS REGULAR USE: GET /admin/users returned 403 for the member account (MEMBER)" in out, out[-1500:]
        assert "add the path to intended_refusals in snare.scope.toml" in out
        (work / "snare.scope.toml").write_text('paths = ["/admin/users"]\nintended_refusals = ["/admin"]\n')
        code, out = attack(work, port, {})
        assert code == 0 and "CLEAR" in out and "1 refusal declared intended in snare.scope.toml" in out, out[-1500:]
