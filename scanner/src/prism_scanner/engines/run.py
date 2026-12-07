from __future__ import annotations

import asyncio
import json
import shutil
from dataclasses import dataclass, field
from typing import Any, Callable, Literal

from prism_scanner.findings import Finding


@dataclass
class EngineResult:
    name: str
    status: Literal["ok", "not_run", "failed"]
    reason: str | None = None
    findings: list[Finding] = field(default_factory=list)


async def run_engine(name: str, argv: list[str], parse: Callable[[Any], list[Finding]], timeout_s: float) -> EngineResult:
    if shutil.which(argv[0]) is None:
        return EngineResult(name, "not_run", "binary not installed")
    proc = await asyncio.create_subprocess_exec(*argv, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout_s)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        return EngineResult(name, "failed", f"timed out after {timeout_s:g}s")
    except BaseException:
        if proc.returncode is None:  # cancelled: never leave the engine running
            proc.kill()
            await asyncio.shield(proc.wait())
        raise
    text = out.decode("utf-8", errors="ignore").strip()
    try:
        data = json.loads(text) if text else None
    except json.JSONDecodeError:
        data = None
    if data is None:
        if proc.returncode == 0:
            data = []
        else:
            return EngineResult(name, "failed", (err.decode("utf-8", errors="ignore").strip() or f"exit {proc.returncode}")[:300])
    try:
        return EngineResult(name, "ok", None, parse(data))
    except Exception as e:  # a parser bug must not sink the scan
        return EngineResult(name, "failed", f"could not read output: {e}"[:300])
