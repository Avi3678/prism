"""Does the code reach a package? A plain import check: proof that the vulnerable package is used, not just installed."""
from __future__ import annotations

import re
from pathlib import Path

from prism_scanner.findings import Location

SKIP = {"node_modules", ".git", "dist", "build", ".next", ".venv", "venv", "__pycache__"}
CODE = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py"}


def _patterns(package: str) -> list[re.Pattern[str]]:
    p = re.escape(package)
    return [
        re.compile(rf"""(?:import\s[^'"]*from\s|import\s|require\()\s*['"]{p}(?:/[^'"]*)?['"]"""),
        re.compile(rf"^\s*(?:from\s+{p}(?:\.\w+)*\s+import|import\s+{p}\b)", re.MULTILINE),
    ]


def imports_package(repo_dir: Path, package: str) -> list[Location]:
    pats = _patterns(package)
    found: list[Location] = []
    for path in sorted(repo_dir.rglob("*")):
        if path.suffix not in CODE or any(part in SKIP for part in path.relative_to(repo_dir).parts):
            continue
        try:
            text = path.read_text("utf-8", errors="ignore")
        except OSError:
            continue
        for pat in pats:
            m = pat.search(text)
            if m:
                found.append(Location(file=str(path.relative_to(repo_dir)), line=text[: m.start()].count("\n") + 1))
                break
    return found
