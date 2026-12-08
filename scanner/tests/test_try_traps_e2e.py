"""snare try --traps through the real command line: the bundled sample, real plan, install, wiring, verify and one decoy request.
Needs node and uv; no browser engine, no account, no key."""
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from test_wiring_cli_e2e import CLI, NODE, PATH


@pytest.mark.skipif(not Path(NODE).exists() or shutil.which("uv") is None, reason="node or uv is not here")
def test_snare_try_traps_end_to_end(tmp_path):
    done = subprocess.run([NODE, str(CLI), "try", "--traps"], cwd=tmp_path, env={"PATH": PATH, "HOME": str(Path.home())},
                          capture_output=True, text=True, timeout=600)
    said = done.stdout + done.stderr
    assert done.returncode == 0, said[-4000:]
    assert "ALERT  bait" in said and "What happened:" in said and "PASS  " in said
    assert not re.search(r"\b[0-9a-f]{64}\b", said), "the throwaway secret is never printed"
    assert list(tmp_path.iterdir()) == [], "nothing is written where it runs"
