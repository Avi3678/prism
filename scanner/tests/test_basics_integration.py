import shutil
import subprocess
from pathlib import Path

import pytest

from prism_scanner.basics import scan

pytestmark = pytest.mark.skipif(not all(shutil.which(b) for b in ("osv-scanner", "gitleaks", "trivy")), reason="engines not installed")


async def test_a_real_repo_with_a_secret_and_a_root_dockerfile(tmp_path: Path):
    (tmp_path / "Dockerfile").write_text("FROM node:20\nCMD node app.js\n")
    (tmp_path / "pay.js").write_text('const api_key = "q8Zr2Lm9Vx4Kt7Pw1Ns6Hy3Bd5Jc0Fg";\n')
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(["git", "add", "-A"], cwd=tmp_path, check=True)
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "add"], cwd=tmp_path, check=True)
    findings, engines = await scan(tmp_path)
    assert engines["gitleaks"]["status"] == "ok" and engines["trivy"]["status"] == "ok"
    assert {f.kind for f in findings} >= {"secret", "config"}
