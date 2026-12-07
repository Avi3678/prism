"""gitleaks (MIT), run as an unmodified separate program: secrets in the files of the repository folder, committed or not.
Run with --redact, so the secret itself never reaches Prism or the disk; Prism shows the rule and the file and line only."""
from __future__ import annotations

import json

from prism_scanner.findings import Finding, Location, Proof, fingerprint
from prism_scanner.lanes.excludes import gitleaks_config
from prism_scanner.lanes.manifest import Manifest
from prism_scanner.lanes.shape import contained
from prism_scanner.lanes.tool import Invocation, Parsed

MANIFEST = Manifest("secrets", "scanner", "gitleaks", "MIT", keyless=True, max_rate=None, needs_host_consent=False, touches="repo",
                    line="attackers_blocked", install="brew install gitleaks, or a release from https://github.com/gitleaks/gitleaks/releases",
                    min_version="8.19.0", sends="nothing: it reads the files in this folder on this machine", order=20)
VERSION_ARGS = ["version"]
MAX_FILE_MB = 5
FIX = ("If it is a real secret: revoke and rotate it with its provider, remove it from the code and its history, and load it from an "
       "environment variable. If it is a test value, add its fingerprint to .gitleaksignore.")


def prepare(ctx) -> Invocation:
    # dir (gitleaks 8.19 and newer) reads the folder as it is now; cwd is the repository so every File is relative to it.
    # gitleaks dir does not read .gitignore, so a generated config (default rules plus a path allowlist) keeps build output out; it lives in the work folder.
    cfg = gitleaks_config(ctx.workdir, getattr(ctx, "exclude_paths", ()))
    return Invocation(["gitleaks", "dir", ".", "--config", str(cfg), "--redact", "--report-format", "json", "--report-path", "-", "--no-banner",
                       "--exit-code", "0", "--max-target-megabytes", str(MAX_FILE_MB)], cwd=ctx.repo)


def parse(text: str, ctx) -> Parsed:
    data = json.loads(text) if text.strip() else []
    if not isinstance(data, list):
        raise ValueError("gitleaks did not write a list")
    out: list[Finding] = []
    dropped, seen = 0, set()
    for leak in data:
        if not isinstance(leak, dict):
            continue
        rule = str(leak.get("RuleID") or "unknown-rule")[:80]
        raw_file = leak.get("File")
        file = contained(ctx.repo, raw_file if isinstance(raw_file, str) else None)
        if file is None:
            dropped += 1
            continue
        line = leak.get("StartLine") if type(leak.get("StartLine")) is int else None
        fp = fingerprint("secret-local", rule, file, str(line or ""))
        if fp in seen:
            continue
        seen.add(fp)
        where = f"{file}:{line}" if line else file
        # Secret and Match are never read: with --redact they say REDACTED, and if a version ignored the flag they would hold the value.
        out.append(Finding(fingerprint=fp, lane="basics", kind="secret", title=f"Possible secret ({rule}) in {file}",
                           impact=str(leak.get("Description") or rule)[:200], severity="critical", proven=False, proof_level=None,
                           proofs=[Proof(kind="committed_secret", summary=f"Rule {rule} matched at {where}. gitleaks ran with --redact, so the value never reached Prism.")],
                           locations=[Location(file=file, line=line)], fix=FIX))
    return Parsed(out, dropped)
