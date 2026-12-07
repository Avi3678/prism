"""Applies the wiring `prism traps install` prints to a COPY of a bench dev app, the way a person's coding agent would. Never run it on
bench/dev itself: the bench apps are scored and stay unchanged."""
from __future__ import annotations

from pathlib import Path

NODE_TOP = 'import { loadTraps } from "./prism-traps/prism-traps.mjs";\nconst _PRISM_TRAPS = loadTraps();\n'
NODE_OPEN = ("  const server = http.createServer((req, res) => {", "  const server = http.createServer(_PRISM_TRAPS.node((req, res) => {")
NODE_CLOSE = ("  });\n\n  return {", "  }));\n\n  return {")
PY_TOP = "from prism_traps import load_traps as _prism_load_traps\n_PRISM_TRAPS = _prism_load_traps()\n"
PY_CALL = ("app.dispatch(self.command", "_PRISM_TRAPS.wrap_dispatch(app.dispatch)(self.command")
PY_AFTER = "from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer\n"


def _swap(text: str, old: str, new: str, name: str) -> str:
    if text.count(old) != 1:
        raise ValueError(f"{name}: expected one {old!r}, found {text.count(old)}")
    return text.replace(old, new)


def wire(app_dir: Path, language: str) -> None:
    if "bench/dev" in str(app_dir.resolve()):
        raise ValueError("wire only a copy of a bench app, never bench/dev itself")
    if language == "node":
        f = app_dir / "http.mjs"
        t = f.read_text()
        t = _swap(t, *NODE_OPEN, "http.mjs")
        t = _swap(t, *NODE_CLOSE, "http.mjs")
        last_import = t.rfind("\nimport ")
        end = t.index("\n", last_import + 1) + 1
        f.write_text(t[:end] + NODE_TOP + t[end:])
    elif language == "python":
        f = app_dir / "lib.py"
        t = f.read_text()
        t = _swap(t, *PY_CALL, "lib.py")
        t = _swap(t, PY_AFTER, PY_AFTER + PY_TOP, "lib.py")
        f.write_text(t)
    else:
        raise ValueError(f"unknown language {language}")
