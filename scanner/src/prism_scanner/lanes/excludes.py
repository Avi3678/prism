"""Folders the secrets and config lanes skip: generated, installed and vendored code that is not the user's own source. Scanning them buried
real findings under hundreds of hits in build output (.next, .vercel and the like). The user's own folders come from exclude_paths in
prism.scope.toml. The deps lane needs none of this: OSV-Scanner skips node_modules and git-ignored folders itself."""
from __future__ import annotations

import re
from pathlib import Path

GENERATED = ("node_modules", ".next", ".vercel", ".turbo", ".nuxt", ".svelte-kit", "dist", "build", "out", "coverage", ".venv", "venv",
             "__pycache__", ".git", ".prism", "vendor", "target")


def gitleaks_config(workdir: Path, extra=()) -> Path:
    """Write a gitleaks config to the lane's work folder (outside the repository): the default rules plus a path allowlist.
    gitleaks dir does not read .gitignore, so the allowlist is what keeps generated folders out."""
    names = "|".join(re.escape(d) for d in GENERATED)
    paths = [f"(^|/)({names})(/|$)"] + [f"^{re.escape(p)}(/|$)" for p in extra]
    body = "\n".join(f"'''{p}'''," for p in paths)  # literal strings: no escaping rules to trip over
    path = workdir / "gitleaks.toml"
    path.write_text(f'[extend]\nuseDefault = true\n\n[allowlist]\ndescription = "Prism: generated and vendored folders, and exclude_paths"\npaths = [\n{body}\n]\n', encoding="utf-8")
    return path


def trivy_skip_dirs(extra=()) -> str:
    return ",".join([f"**/{d}" for d in GENERATED] + list(extra))
