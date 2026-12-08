"""Runs the fast tier against the real engines. Skipped where gitleaks is not installed."""
import shutil
import time

import pytest

from snare_scanner.fast_check import AgentCheckJob, run_agent_check

pytestmark = pytest.mark.skipif(shutil.which("gitleaks") is None, reason="gitleaks not installed")

# A made-up key in Stripe's live format, so gitleaks recognises it. Not a real credential.
FAKE_KEY = "sk_live_" + "51H" + "x7Qd2Lm9Rt4Vb8Nc3Kp6Wz1Ys5Fg0Jh2"


def job(files):
    return AgentCheckJob(workspace_id="w", session_ref="s", round=1, files=files, rules=["no-committed-secrets"], expires_at=int(time.time()) + 60)


async def test_a_real_committed_secret_is_caught_and_masked():
    r = await run_agent_check(job([{"path": "src/lib/stripe.ts", "content": f'export const key = "{FAKE_KEY}";\n'}]))
    assert r.outcome == "blocked", r
    assert "src/lib/stripe.ts" in r.instructions
    assert FAKE_KEY not in r.instructions and FAKE_KEY not in str(r.findings)
    assert "snare-agent-" not in r.instructions


async def test_a_clean_change_passes_with_the_real_engines():
    r = await run_agent_check(job([{"path": "src/app/page.tsx", "content": "export default function P() { return null }\n"}]))
    assert r.outcome == "passed", r
