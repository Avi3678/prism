"""A stand-in for katana in tests: it writes the JSON lines katana -jsonl prints (shape from katana's README) to stdout.out and returns a
ToolRun. Real katana is never run by the suite."""
from __future__ import annotations

import json

from prism_scanner.lanes.tool import ToolRun


def hit(url: str, method: str = "GET", status: int = 200) -> dict:
    return {"timestamp": "2026-11-28T10:00:00Z", "request": {"method": method, "endpoint": url}, "response": {"status_code": status}}


def fake_katana(lines=None, code=0, calls=None):
    def runner(inv, workdir, timeout_s, max_bytes, which):
        if calls is not None:
            calls.append((inv, timeout_s))
        out = workdir / "stdout.out"
        out.write_text("".join(json.dumps(x) + "\n" for x in (lines or [])))
        return ToolRun(code, out)
    return {"runner": runner, "which": lambda n: f"/usr/bin/{n}", "probe": lambda b, a: "1.8.0"}
